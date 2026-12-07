use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Display, Formatter},
    io::{Read, Write},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use crate::{
    model::{HexBytes, SolverResult, SourceId},
    path_predicate::{PathCondition, variable},
};

#[repr(C)]
struct RLimit {
    current: u64,
    maximum: u64,
}

unsafe extern "C" {
    fn setrlimit(resource: i32, limit: *const RLimit) -> i32;
}

const RLIMIT_AS: i32 = 9;

#[derive(Debug)]
pub enum SolverError {
    Io(std::io::Error),
    Invalid(String),
}
impl Display for SolverError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => Display::fmt(error, formatter),
            Self::Invalid(error) => formatter.write_str(error),
        }
    }
}
impl Error for SolverError {}
impl From<std::io::Error> for SolverError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Debug, Clone)]
pub struct SolverOutput {
    pub result: SolverResult,
    pub model: BTreeMap<SourceId, HexBytes>,
    pub duration_ms: u64,
    pub diagnostic: String,
}

#[derive(Debug, Clone)]
pub struct Z3Solver {
    pub executable: PathBuf,
    pub max_output_bytes: usize,
    pub max_memory_bytes: u64,
}

struct ChildGuard(std::process::Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Z3Solver {
    pub fn new(executable: impl Into<PathBuf>) -> Self {
        Self {
            executable: executable.into(),
            max_output_bytes: 1024 * 1024,
            max_memory_bytes: 256 * 1024 * 1024,
        }
    }

    pub fn solve(
        &self,
        condition: &PathCondition,
        timeout: Duration,
    ) -> Result<SolverOutput, SolverError> {
        if timeout.is_zero() {
            return Err(SolverError::Invalid(
                "solver timeout must be positive".to_owned(),
            ));
        }
        if self.max_memory_bytes == 0 {
            return Err(SolverError::Invalid(
                "solver memory limit must be positive".to_owned(),
            ));
        }
        let mut input = String::from("(set-logic QF_BV)\n");
        input.push_str(&condition.declarations().map_err(SolverError::Invalid)?);
        input.push_str(&format!(
            "(assert {})\n(check-sat)\n(get-model)\n",
            condition.expression
        ));
        let started = Instant::now();
        let mut command = Command::new(&self.executable);
        command
            .args(["-smt2", "-in"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let memory_limit = RLimit {
            current: self.max_memory_bytes,
            maximum: self.max_memory_bytes,
        };
        unsafe {
            command.pre_exec(move || {
                if setrlimit(RLIMIT_AS, &memory_limit) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            });
        }
        let mut child = ChildGuard(command.spawn()?);
        child
            .0
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(input.as_bytes())?;
        let stdout = child.0.stdout.take().expect("piped stdout");
        let stderr = child.0.stderr.take().expect("piped stderr");
        let limit = self.max_output_bytes;
        let out_reader = thread::spawn(move || read_limited(stdout, limit));
        let err_reader = thread::spawn(move || read_limited(stderr, limit));
        let mut timed_out = false;
        loop {
            if let Some(_status) = child.0.try_wait()? {
                break;
            }
            if started.elapsed() >= timeout {
                timed_out = true;
                child.0.kill()?;
                child.0.wait()?;
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        let (stdout, stdout_total) = out_reader
            .join()
            .map_err(|_| SolverError::Invalid("solver output reader panicked".to_owned()))??;
        let (stderr, stderr_total) = err_reader
            .join()
            .map_err(|_| SolverError::Invalid("solver error reader panicked".to_owned()))??;
        let duration_ms = started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
        if timed_out {
            return Ok(SolverOutput {
                result: SolverResult::Timeout,
                model: BTreeMap::new(),
                duration_ms,
                diagnostic: "solver process exceeded its timeout".to_owned(),
            });
        }
        if stdout_total > limit || stderr_total > limit {
            return Ok(SolverOutput {
                result: SolverResult::Error,
                model: BTreeMap::new(),
                duration_ms,
                diagnostic: "solver output limit exceeded".to_owned(),
            });
        }
        let stdout =
            String::from_utf8(stdout).map_err(|error| SolverError::Invalid(error.to_string()))?;
        let diagnostic = String::from_utf8_lossy(&stderr).trim().to_owned();
        let status = stdout
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("");
        let result = match status {
            "sat" => SolverResult::Sat,
            "unsat" => SolverResult::Unsat,
            "unknown" if stdout.contains(":timeout") || stdout.contains("canceled") => {
                SolverResult::Timeout
            }
            "unknown" => SolverResult::Unknown,
            _ => SolverResult::Error,
        };
        if result == SolverResult::Error && diagnostic.is_empty() {
            return Err(SolverError::Invalid(format!(
                "unrecognized solver output: {}",
                stdout.lines().next().unwrap_or("")
            )));
        }
        let model = if result == SolverResult::Sat {
            parse_model(&stdout, condition)?
        } else {
            BTreeMap::new()
        };
        Ok(SolverOutput {
            result,
            model,
            duration_ms,
            diagnostic,
        })
    }
}

fn read_limited<R: Read>(mut reader: R, limit: usize) -> std::io::Result<(Vec<u8>, usize)> {
    let mut output = Vec::new();
    let mut total = 0usize;
    let mut buffer = [0u8; 8192];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read);
        let remaining = limit.saturating_sub(output.len());
        output.extend_from_slice(&buffer[..remaining.min(read)]);
    }
    Ok((output, total))
}

fn parse_model(
    stdout: &str,
    condition: &PathCondition,
) -> Result<BTreeMap<SourceId, HexBytes>, SolverError> {
    let mut model = BTreeMap::new();
    for source in &condition.sources {
        let name = variable(source);
        let Some(start) = stdout.find(&format!("(define-fun {name}")) else {
            return Err(SolverError::Invalid(format!(
                "solver model lacks declared source {name}"
            )));
        };
        let tail = &stdout[start..];
        let end = tail[1..]
            .find("(define-fun")
            .map(|position| position + 1)
            .unwrap_or(tail.len());
        let definition = &tail[..end];
        let width = usize::try_from(source.length * 8)
            .map_err(|_| SolverError::Invalid("source width overflow".to_owned()))?;
        let value = if let Some(position) = definition.find("#x") {
            parse_radix(&definition[position + 2..], 16, width)?
        } else if let Some(position) = definition.find("#b") {
            parse_radix(&definition[position + 2..], 2, width)?
        } else if let Some(position) = definition.find("(_ bv") {
            parse_radix(&definition[position + 5..], 10, width)?
        } else {
            return Err(SolverError::Invalid(format!(
                "solver model lacks a bitvector value for {name}"
            )));
        };
        model.insert(source.clone(), HexBytes::from(value));
    }
    Ok(model)
}

fn parse_radix(text: &str, radix: u32, width: usize) -> Result<Vec<u8>, SolverError> {
    let digits = text
        .chars()
        .take_while(|character| {
            character.is_ascii_hexdigit() && !character.is_whitespace() && *character != ')'
        })
        .collect::<String>();
    if digits.is_empty() {
        return Err(SolverError::Invalid("empty solver model value".to_owned()));
    }
    let value = u128::from_str_radix(&digits, radix)
        .map_err(|error| SolverError::Invalid(error.to_string()))?;
    if width < 128 && value >= (1u128 << width) {
        return Err(SolverError::Invalid(
            "solver value exceeds SourceId width".to_owned(),
        ));
    }
    let length = width / 8;
    Ok(value.to_le_bytes()[..length].to_vec())
}

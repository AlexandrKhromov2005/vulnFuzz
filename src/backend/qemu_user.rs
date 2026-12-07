use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::{
    agent::{
        ActionOutput, CapturedOutput, ProcessMapping, ProcessObservation, ProcessStatus,
        ProcessWait,
    },
    coverage::{CoverageRequest, normalize_coverage},
    episode::{EpisodeBackend, EpisodeError, EpisodeErrorKind},
    loader::{CodeImage, vF_load},
    model::{
        Action, AddressSpaceIdentity, Backend, CoverageSnapshot, EpisodeId, ErrorRecord, HexBytes,
        HexU64, MappingRecord, ProcessIdentity, Quality, Sha256 as DigestId, StepId,
    },
};

#[derive(Debug)]
struct UserProcess {
    child: Child,
    identity: ProcessIdentity,
    stdout: PathBuf,
    stderr: PathBuf,
    execution_log: Option<PathBuf>,
    trace_log: Option<PathBuf>,
    mappings: Vec<ProcessMapping>,
}

#[derive(Debug)]
struct UserTraceConfig {
    plugin: PathBuf,
    start: u64,
    end: u64,
    load_bias: u64,
}

#[derive(Debug)]
pub struct QemuUserBackend {
    qemu: PathBuf,
    target: PathBuf,
    target_digest: DigestId,
    image: CodeImage,
    workspace: PathBuf,
    environment: BTreeMap<String, Vec<u8>>,
    processes: BTreeMap<String, UserProcess>,
    next_generation: u64,
    output_limit: usize,
    execution_logging: bool,
    trace: Option<UserTraceConfig>,
}

impl QemuUserBackend {
    pub fn new(
        qemu: impl Into<PathBuf>,
        target: impl Into<PathBuf>,
        workspace: impl Into<PathBuf>,
    ) -> Result<Self, EpisodeError> {
        let qemu = qemu.into().canonicalize().map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("cannot resolve qemu-user executable: {error}"),
            )
        })?;
        let target = target.into().canonicalize().map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("cannot resolve user target: {error}"),
            )
        })?;
        let workspace = workspace.into();
        let bytes = fs::read(&target).map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("cannot read user-mode target: {error}"),
            )
        })?;
        let image = vF_load(&target).map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("unsupported user target: {error}"),
            )
        })?;
        fs::create_dir_all(&workspace)
            .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
        let workspace = workspace
            .canonicalize()
            .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
        Ok(Self {
            qemu,
            target,
            target_digest: digest(&bytes).as_str().parse().expect("valid digest"),
            image,
            workspace,
            environment: BTreeMap::new(),
            processes: BTreeMap::new(),
            next_generation: 1,
            output_limit: 64 * 1024,
            execution_logging: false,
            trace: None,
        })
    }

    pub fn enable_execution_logging(&mut self) {
        self.execution_logging = true;
    }

    pub fn enable_execution_trace(
        &mut self,
        plugin: impl Into<PathBuf>,
    ) -> Result<(), EpisodeError> {
        let plugin = plugin.into().canonicalize().map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("cannot resolve user trace plugin: {error}"),
            )
        })?;
        let load_bias: u64 = if self.image.is_pie() {
            0x5555_5555_6000
        } else {
            0
        };
        let mut start = u64::MAX;
        let mut end = 0u64;
        for section in self
            .image
            .executable_ranges()
            .iter()
            .filter(|section| !section.bytes.is_empty())
        {
            let section_start = load_bias.checked_add(section.address).ok_or_else(|| {
                EpisodeError::new(EpisodeErrorKind::Backend, "user trace window overflow")
            })?;
            let section_end = section_start
                .checked_add(section.bytes.len() as u64)
                .ok_or_else(|| {
                    EpisodeError::new(EpisodeErrorKind::Backend, "user trace window overflow")
                })?;
            start = start.min(section_start);
            end = end.max(section_end);
        }
        if start == u64::MAX || start >= end || end - start > 64 * 1024 * 1024 {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "user executable trace window is empty or exceeds 64 MiB",
            ));
        }
        self.execution_logging = true;
        self.trace = Some(UserTraceConfig {
            plugin,
            start,
            end,
            load_bias,
        });
        Ok(())
    }

    pub fn execution_trace(
        &self,
        process_ref: &str,
        model: &crate::model::AnalysisModel,
        _episode_id: &EpisodeId,
        step_id: &StepId,
    ) -> Result<(MappingRecord, crate::trace::ParsedTrace), EpisodeError> {
        let config = self.trace.as_ref().ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Unsupported, "user trace was not enabled")
        })?;
        let process = self.processes.get(process_ref).ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Backend, "unknown user trace process")
        })?;
        let trace = process.trace_log.as_ref().ok_or_else(|| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                "user trace process has no output",
            )
        })?;
        let mapping = build_user_mapping(&self.image, &model.binary_id, process, step_id)?;
        if mapping.load_bias.0 != config.load_bias {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!(
                    "user trace load bias changed: configured {:#x}, observed {:#x}",
                    config.load_bias, mapping.load_bias.0
                ),
            ));
        }
        let metadata = fs::metadata(trace)
            .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
        if metadata.len() > 100_001 * 80 + 56 {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "user trace exceeds the ABI record limit",
            ));
        }
        let bytes = fs::read(trace)
            .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
        Ok((mapping, crate::trace::parse_trace_stream(&bytes)))
    }

    pub fn normalized_coverage(
        &self,
        process_ref: &str,
        model: &crate::model::AnalysisModel,
        episode_id: &EpisodeId,
        step_id: &StepId,
    ) -> Result<(MappingRecord, CoverageSnapshot), EpisodeError> {
        let process = self.processes.get(process_ref).ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Backend, "unknown user coverage process")
        })?;
        let log = process.execution_log.as_ref().ok_or_else(|| {
            EpisodeError::new(
                EpisodeErrorKind::Unsupported,
                "execution logging was not enabled",
            )
        })?;
        let mapping = build_user_mapping(&self.image, &model.binary_id, process, step_id)?;
        let parsed = parse_user_execution_log(log)?;
        let snapshot = normalize_coverage(CoverageRequest {
            episode_id: episode_id.clone(),
            step_id: step_id.clone(),
            model,
            mapping: &mapping,
            executed_pcs: &parsed.pcs,
            quality: parsed.quality,
            errors: parsed.errors,
            unknown_overflow: parsed.overflow,
        });
        Ok((mapping, snapshot))
    }

    fn refresh_mappings(&mut self, process_ref: &str) -> Result<(), EpisodeError> {
        let target = self.target.as_os_str().as_bytes().to_vec();
        let process = self
            .processes
            .get_mut(process_ref)
            .ok_or_else(|| EpisodeError::new(EpisodeErrorKind::Backend, "unknown user process"))?;
        process.mappings = read_proc_maps(process.identity.pid, &target)?;
        for mapping in &mut process.mappings {
            let executable = self
                .image
                .executable_ranges()
                .iter()
                .any(|range| range.file_offset & !0xfff == mapping.offset.0);
            if executable {
                mapping.permissions = "r-xp".to_owned();
            }
        }
        Ok(())
    }

    fn await_mappings_before_stdin_close(&mut self, process_ref: &str) -> Result<(), EpisodeError> {
        let deadline = Instant::now() + Duration::from_millis(500);
        loop {
            {
                let process = self.processes.get_mut(process_ref).ok_or_else(|| {
                    EpisodeError::new(EpisodeErrorKind::Backend, "unknown user process")
                })?;
                if process
                    .child
                    .try_wait()
                    .map_err(|error| {
                        EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                    })?
                    .is_some()
                {
                    return Err(EpisodeError::new(
                        EpisodeErrorKind::Backend,
                        "target exited before mappings could be captured before stdin close",
                    ));
                }
            }
            self.refresh_mappings(process_ref)?;
            if !self
                .processes
                .get(process_ref)
                .expect("refreshed process")
                .mappings
                .is_empty()
            {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(EpisodeError::new(
                    EpisodeErrorKind::Backend,
                    "target mappings were not ready before stdin close",
                ));
            }
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn host_path(&self, guest: &str) -> Result<PathBuf, EpisodeError> {
        let relative = guest
            .strip_prefix("/tmp/vf-work/")
            .or_else(|| guest.strip_prefix("/tmp/vf-work"))
            .unwrap_or_else(|| guest.trim_start_matches('/'));
        let relative = Path::new(relative);
        if relative.as_os_str().is_empty() {
            return Ok(self.workspace.clone());
        }
        if relative.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Contract,
                "guest path escapes user workspace",
            ));
        }
        let path = self.workspace.join(relative);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
            let canonical = parent
                .canonicalize()
                .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
            if !canonical.starts_with(&self.workspace) {
                return Err(EpisodeError::new(
                    EpisodeErrorKind::Contract,
                    "guest path follows a symlink outside user workspace",
                ));
            }
        }
        if path.exists() {
            let canonical = path
                .canonicalize()
                .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
            if !canonical.starts_with(&self.workspace) {
                return Err(EpisodeError::new(
                    EpisodeErrorKind::Contract,
                    "guest path resolves outside user workspace",
                ));
            }
        }
        Ok(path)
    }

    fn translate_argument(&self, value: &HexBytes) -> Result<OsString, EpisodeError> {
        let bytes = value.as_bytes();
        let Ok(argument) = std::str::from_utf8(bytes) else {
            return Ok(OsString::from_vec(bytes.to_vec()));
        };
        if argument == "/tmp/vf-work" || argument.starts_with("/tmp/vf-work/") {
            return Ok(self.host_path(argument)?.into_os_string());
        }
        Ok(OsString::from_vec(bytes.to_vec()))
    }

    fn observation(
        &mut self,
        process_ref: &str,
        status: ProcessStatus,
    ) -> Result<ProcessObservation, EpisodeError> {
        let process = self
            .processes
            .get(process_ref)
            .ok_or_else(|| EpisodeError::new(EpisodeErrorKind::Backend, "unknown user process"))?;
        Ok(ProcessObservation {
            process_ref: process_ref.to_owned(),
            identity: process.identity.clone(),
            status,
            executable_sha256: self.target_digest.clone(),
            mappings: process.mappings.clone(),
            stdout: capture_user_output(&process.stdout, self.output_limit, &self.workspace)?,
            stderr: capture_user_output(&process.stderr, self.output_limit, &self.workspace)?,
        })
    }

    fn finish(
        &mut self,
        process_ref: &str,
        timeout: Duration,
    ) -> Result<(ProcessStatus, bool), EpisodeError> {
        if !self.processes.contains_key(process_ref) {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "unknown user process",
            ));
        }
        let started = Instant::now();
        loop {
            let needs_mappings = self.execution_logging
                && self
                    .processes
                    .get(process_ref)
                    .expect("checked user process")
                    .mappings
                    .is_empty();
            if needs_mappings {
                self.refresh_mappings(process_ref)?;
            }
            let process = self
                .processes
                .get_mut(process_ref)
                .expect("checked user process");
            if let Some(status) = process
                .child
                .try_wait()
                .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?
            {
                return Ok((process_status(status), false));
            }
            if started.elapsed() >= timeout {
                process.child.kill().map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                })?;
                process.child.wait().map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                })?;
                return Ok((ProcessStatus::Signaled { signal: 9 }, true));
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}

impl EpisodeBackend for QemuUserBackend {
    fn backend(&self) -> Backend {
        Backend::QemuUser
    }

    fn execute(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        action: &Action,
    ) -> Result<ActionOutput, EpisodeError> {
        match action {
            Action::WriteFile {
                action_id,
                path,
                data_hex,
                mode,
            } => {
                let path = self.host_path(path)?;
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let mut file = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .custom_flags(0o400000)
                    .open(&path)
                    .map_err(|error| {
                        EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                    })?;
                file.write_all(data_hex.as_bytes()).map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                })?;
                file.set_permissions(fs::Permissions::from_mode(*mode))
                    .map_err(|error| {
                        EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                    })?;
                Ok(ActionOutput::WriteFile {
                    action_id: action_id.clone(),
                    bytes_written: data_hex.len(),
                    digest: digest(data_hex.as_bytes()).as_str().parse().unwrap(),
                })
            }
            Action::SetEnv {
                action_id,
                name,
                value_hex,
            } => {
                self.environment
                    .insert(name.clone(), value_hex.as_bytes().to_vec());
                Ok(ActionOutput::SetEnv {
                    action_id: action_id.clone(),
                })
            }
            Action::SpawnProcess {
                action_id,
                process_ref,
                argv_hex,
                cwd,
            } => {
                if self.processes.contains_key(process_ref) {
                    return Err(EpisodeError::new(
                        EpisodeErrorKind::Spawn,
                        "duplicate user process_ref",
                    ));
                }
                let generation = self.next_generation;
                self.next_generation = self.next_generation.checked_add(1).ok_or_else(|| {
                    EpisodeError::new(
                        EpisodeErrorKind::Backend,
                        "user process generation exhausted",
                    )
                })?;
                let stdout = self.workspace.join(format!("stdout-{generation}"));
                let stderr = self.workspace.join(format!("stderr-{generation}"));
                let out = File::create(&stdout).map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                })?;
                let err = File::create(&stderr).map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
                })?;
                let mut command = Command::new(&self.qemu);
                let cwd_path = self.host_path(cwd)?;
                fs::create_dir_all(&cwd_path).map_err(|error| {
                    EpisodeError::new(
                        EpisodeErrorKind::Spawn,
                        format!("cannot create user working directory: {error}"),
                    )
                })?;
                let cwd_path = cwd_path.canonicalize().map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Spawn, error.to_string())
                })?;
                if !cwd_path.starts_with(&self.workspace) {
                    return Err(EpisodeError::new(
                        EpisodeErrorKind::Contract,
                        "user working directory escapes its workspace",
                    ));
                }
                let mut arguments = Vec::new();
                for value in argv_hex.iter().skip(1) {
                    arguments.push(self.translate_argument(value)?);
                }
                let execution_log = self
                    .execution_logging
                    .then(|| self.workspace.join(format!("exec-{generation}.log")));
                if let Some(log) = &execution_log {
                    command.args(["-d", "exec", "-D"]).arg(log);
                }
                let trace_log = self
                    .trace
                    .as_ref()
                    .map(|_| self.workspace.join(format!("trace-{generation}.bin")));
                if let (Some(config), Some(log)) = (&self.trace, &trace_log) {
                    let plugin = config.plugin.to_str().ok_or_else(|| {
                        EpisodeError::new(EpisodeErrorKind::Spawn, "trace plugin path is not UTF-8")
                    })?;
                    let output = log.to_str().ok_or_else(|| {
                        EpisodeError::new(EpisodeErrorKind::Spawn, "trace output path is not UTF-8")
                    })?;
                    if plugin.contains(',') || output.contains(',') {
                        return Err(EpisodeError::new(
                            EpisodeErrorKind::Spawn,
                            "QEMU trace plugin paths cannot contain commas",
                        ));
                    }
                    command.arg("-plugin").arg(format!(
                        "{plugin},out={output},start={:#x},end={:#x},cr3=0",
                        config.start, config.end
                    ));
                }
                command
                    .arg(&self.target)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::from(out))
                    .stderr(Stdio::from(err))
                    .current_dir(cwd_path)
                    .env_clear()
                    .args(arguments);
                for (name, value) in &self.environment {
                    command.env(
                        OsString::from_vec(name.as_bytes().to_vec()),
                        OsString::from_vec(value.clone()),
                    );
                }
                let child = command.spawn().map_err(|error| {
                    EpisodeError::new(
                        EpisodeErrorKind::Spawn,
                        format!("qemu-user spawn failed: {error}"),
                    )
                })?;
                let identity = ProcessIdentity {
                    pid: child.id(),
                    start_generation: generation,
                    tgid: Some(child.id()),
                };
                self.processes.insert(
                    process_ref.clone(),
                    UserProcess {
                        child,
                        identity,
                        stdout,
                        stderr,
                        execution_log,
                        trace_log,
                        mappings: Vec::new(),
                    },
                );
                let process = self.processes.get(process_ref).expect("inserted process");
                Ok(ActionOutput::SpawnProcess {
                    action_id: action_id.clone(),
                    process: Box::new(ProcessObservation {
                        process_ref: process_ref.clone(),
                        identity: process.identity.clone(),
                        status: ProcessStatus::Running,
                        executable_sha256: self.target_digest.clone(),
                        mappings: Vec::new(),
                        stdout: captured_empty(),
                        stderr: captured_empty(),
                    }),
                })
            }
            Action::WriteStdin {
                action_id,
                process_ref,
                data_hex,
                close_after,
            } => {
                let process = self.processes.get_mut(process_ref).ok_or_else(|| {
                    EpisodeError::new(EpisodeErrorKind::Agent, "unknown user stdin process")
                })?;
                let stdin = process.child.stdin.as_mut().ok_or_else(|| {
                    EpisodeError::new(EpisodeErrorKind::Agent, "user stdin is closed")
                })?;
                stdin.write_all(data_hex.as_bytes()).map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Agent, error.to_string())
                })?;
                stdin.flush().map_err(|error| {
                    EpisodeError::new(EpisodeErrorKind::Agent, error.to_string())
                })?;
                let needs_mappings =
                    *close_after && self.execution_logging && process.mappings.is_empty();
                if needs_mappings {
                    self.await_mappings_before_stdin_close(process_ref)?;
                }
                if *close_after {
                    let process = self
                        .processes
                        .get_mut(process_ref)
                        .expect("stdin process still exists");
                    process.child.stdin.take();
                }
                Ok(ActionOutput::WriteStdin {
                    action_id: action_id.clone(),
                    process_ref: process_ref.clone(),
                    bytes_written: data_hex.len(),
                    closed: *close_after,
                })
            }
            Action::AdvanceClock { .. } => Err(EpisodeError::new(
                EpisodeErrorKind::Unsupported,
                "advance_clock requires qemu-system",
            )),
            Action::Checkpoint { .. } => Err(EpisodeError::new(
                EpisodeErrorKind::Unsupported,
                "checkpoint requires qemu-system",
            )),
        }
    }

    fn wait_process(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        process_ref: &str,
        timeout: Duration,
    ) -> Result<ProcessWait, EpisodeError> {
        let (status, timed_out) = self.finish(process_ref, timeout)?;
        if self.execution_logging
            && self
                .processes
                .get(process_ref)
                .expect("finished user process")
                .mappings
                .is_empty()
        {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "target exited before its user mappings were observed",
            ));
        }
        Ok(ProcessWait {
            process: self.observation(process_ref, status)?,
            timed_out,
        })
    }

    fn terminate_process(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        process_ref: &str,
    ) -> Result<ProcessObservation, EpisodeError> {
        let process = self
            .processes
            .get_mut(process_ref)
            .ok_or_else(|| EpisodeError::new(EpisodeErrorKind::Backend, "unknown user process"))?;
        process
            .child
            .kill()
            .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
        process
            .child
            .wait()
            .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
        self.observation(process_ref, ProcessStatus::Signaled { signal: 9 })
    }
}

impl Drop for QemuUserBackend {
    fn drop(&mut self) {
        for process in self.processes.values_mut() {
            let _ = process.child.kill();
            let _ = process.child.wait();
        }
    }
}

fn build_user_mapping(
    image: &CodeImage,
    binary_id: &crate::model::BinaryId,
    process: &UserProcess,
    step_id: &StepId,
) -> Result<MappingRecord, EpisodeError> {
    let sections = image
        .executable_ranges()
        .iter()
        .filter(|section| !section.bytes.is_empty())
        .collect::<Vec<_>>();
    if sections.is_empty() {
        return Err(EpisodeError::new(
            EpisodeErrorKind::Backend,
            "user target has no executable PT_LOAD",
        ));
    }
    let mut candidates = std::collections::BTreeSet::new();
    for section in &sections {
        let aligned_va = section.address & !0xfff;
        let aligned_offset = section.file_offset & !0xfff;
        for raw in &process.mappings {
            if raw.offset.0 > aligned_offset {
                continue;
            }
            let delta = aligned_offset - raw.offset.0;
            let Some(mapped) = raw.guest_start.0.checked_add(delta) else {
                continue;
            };
            if mapped < raw.guest_start.0 || mapped >= raw.guest_end.0 {
                continue;
            }
            let Some(bias) = mapped.checked_sub(aligned_va) else {
                continue;
            };
            if bias & 0xfff == 0 {
                candidates.insert(bias);
            }
        }
    }
    let mut valid = Vec::new();
    for bias in candidates {
        if !image.is_pie() && bias != 0 {
            continue;
        }
        let mut ranges = Vec::new();
        let mut covered = true;
        for section in &sections {
            let Some(start) = bias.checked_add(section.address) else {
                covered = false;
                break;
            };
            let Some(end) = start.checked_add(section.bytes.len() as u64) else {
                covered = false;
                break;
            };
            let aligned_start = start & !0xfff;
            let aligned_end = (end + 0xfff) & !0xfff;
            let found = process.mappings.iter().any(|raw| {
                raw.guest_start.0 <= aligned_start
                    && raw.guest_end.0 >= aligned_end
                    && raw.offset.0 + (aligned_start - raw.guest_start.0)
                        == (section.file_offset & !0xfff)
            });
            if !found {
                covered = false;
                break;
            }
            ranges.push(crate::model::GuestRange {
                guest_start: HexU64(start),
                guest_end: HexU64(end),
            });
        }
        if covered {
            valid.push((bias, ranges));
        }
    }
    if valid.len() != 1 {
        return Err(EpisodeError::new(
            EpisodeErrorKind::Backend,
            format!(
                "{} user load biases match the target; mappings={:?}",
                valid.len(),
                process.mappings
            ),
        ));
    }
    let (bias, ranges) = valid.pop().expect("one user mapping");
    let guest_start = ranges.first().expect("nonempty ranges").guest_start;
    let guest_end = ranges.last().expect("nonempty ranges").guest_end;
    Ok(MappingRecord {
        mapping_id: format!("map-{:016}", process.identity.start_generation)
            .parse()
            .expect("valid MappingId"),
        binary_id: binary_id.clone(),
        load_bias: HexU64(bias),
        address_space: AddressSpaceIdentity {
            cr3: HexU64(0),
            generation: process.identity.start_generation,
            asid: None,
        },
        process: process.identity.clone(),
        guest_start,
        guest_end,
        executable_ranges: ranges,
        first_seen_step: step_id.clone(),
        last_seen_step: None,
        source: "qemu_user_proc_maps_and_execution_log".to_owned(),
        verification: vec![
            "elf_sha256".into(),
            "proc_maps".into(),
            "elf_exec_ranges".into(),
            "user_single_process".into(),
        ],
    })
}

#[derive(Debug)]
struct ParsedUserLog {
    pcs: Vec<HexU64>,
    quality: Quality,
    errors: Vec<ErrorRecord>,
    overflow: bool,
}

fn parse_user_execution_log(path: &Path) -> Result<ParsedUserLog, EpisodeError> {
    let metadata = fs::metadata(path)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
    if metadata.len() > 64 * 1024 * 1024 {
        return Ok(ParsedUserLog {
            pcs: Vec::new(),
            quality: Quality::Partial,
            overflow: true,
            errors: vec![user_log_error(
                "user_log_overflow",
                "execution log exceeds 64 MiB",
            )],
        });
    }
    let text = fs::read_to_string(path)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
    let mut pcs = std::collections::BTreeSet::new();
    for line in text.lines() {
        if line.is_empty() || line.starts_with("Linking TBs ") {
            continue;
        }
        if !line.starts_with("Trace ") {
            return Ok(ParsedUserLog {
                pcs: Vec::new(),
                quality: Quality::Invalid,
                overflow: false,
                errors: vec![user_log_error(
                    "invalid_user_log",
                    "unknown execution log record",
                )],
            });
        }
        let parsed = line
            .split_once('[')
            .and_then(|(_, fields)| fields.split_once(']'))
            .and_then(|(fields, _)| {
                let mut fields = fields.split('/');
                let _flags = fields.next()?;
                let pc = fields.next()?;
                u64::from_str_radix(pc, 16).ok().map(HexU64)
            });
        let Some(pc) = parsed else {
            return Ok(ParsedUserLog {
                pcs: Vec::new(),
                quality: Quality::Invalid,
                overflow: false,
                errors: vec![user_log_error(
                    "invalid_user_log",
                    "malformed Trace PC record",
                )],
            });
        };
        pcs.insert(pc);
    }
    let (quality, errors) = if pcs.is_empty() {
        (
            Quality::Partial,
            vec![user_log_error(
                "no_execution_records",
                "execution log has no target observations",
            )],
        )
    } else {
        (Quality::Complete, Vec::new())
    };
    Ok(ParsedUserLog {
        pcs: pcs.into_iter().collect(),
        quality,
        errors,
        overflow: false,
    })
}

fn user_log_error(kind: &str, message: &str) -> ErrorRecord {
    ErrorRecord {
        kind: kind.to_owned(),
        field: None,
        expected: None,
        actual: Some(message.to_owned()),
    }
}

fn read_proc_maps(pid: u32, target: &[u8]) -> Result<Vec<ProcessMapping>, EpisodeError> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps")).map_err(|error| {
        EpisodeError::new(
            EpisodeErrorKind::Backend,
            format!("cannot read user mappings: {error}"),
        )
    })?;
    let target = std::str::from_utf8(target)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
    let mut mappings = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(range) = fields.next() else {
            continue;
        };
        let Some(permissions) = fields.next() else {
            continue;
        };
        let Some(offset) = fields.next() else {
            continue;
        };
        let Some(device) = fields.next() else {
            continue;
        };
        let Some(inode) = fields.next() else {
            continue;
        };
        let Some(path) = fields.next() else {
            continue;
        };
        if path != target {
            continue;
        }
        let (start, end) = range.split_once('-').ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Backend, "malformed user mapping range")
        })?;
        mappings.push(ProcessMapping {
            guest_start: HexU64(u64::from_str_radix(start, 16).map_err(|error| {
                EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
            })?),
            guest_end: HexU64(u64::from_str_radix(end, 16).map_err(|error| {
                EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
            })?),
            permissions: permissions.to_owned(),
            offset: HexU64(u64::from_str_radix(offset, 16).map_err(|error| {
                EpisodeError::new(EpisodeErrorKind::Backend, error.to_string())
            })?),
            device: device.to_owned(),
            inode: inode.parse().map_err(|error| {
                EpisodeError::new(EpisodeErrorKind::Backend, format!("invalid inode: {error}"))
            })?,
            path_hex: Some(HexBytes::from(target.as_bytes().to_vec())),
        });
    }
    Ok(mappings)
}

fn process_status(status: std::process::ExitStatus) -> ProcessStatus {
    if status.success() {
        ProcessStatus::Exited { code: 0 }
    } else if let Some(code) = status.code() {
        ProcessStatus::Exited { code }
    } else {
        ProcessStatus::Signaled {
            signal: std::os::unix::process::ExitStatusExt::signal(&status)
                .map(|signal| signal as u32)
                .unwrap_or(9),
        }
    }
}

fn captured_empty() -> CapturedOutput {
    CapturedOutput {
        data_hex: HexBytes::default(),
        digest: digest(b"").as_str().parse().unwrap(),
        total_bytes: 0,
        truncated: false,
        complete: true,
        error: None,
    }
}
fn capture_user_output(
    path: &Path,
    limit: usize,
    workspace: &Path,
) -> Result<CapturedOutput, EpisodeError> {
    let mut file = File::open(path)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))?;
    data = replace_bytes(&data, workspace.as_os_str().as_bytes(), b"/tmp/vf-work");
    let total = data.len();
    let full_digest = digest(&data);
    data.truncate(limit);
    Ok(CapturedOutput {
        data_hex: data.into(),
        digest: full_digest.as_str().parse().unwrap(),
        total_bytes: total as u64,
        truncated: total > limit,
        complete: true,
        error: None,
    })
}

fn replace_bytes(data: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return data.to_vec();
    }
    let mut normalized = Vec::with_capacity(data.len());
    let mut offset = 0;
    while let Some(relative) = data[offset..]
        .windows(needle.len())
        .position(|window| window == needle)
    {
        let found = offset + relative;
        normalized.extend_from_slice(&data[offset..found]);
        normalized.extend_from_slice(replacement);
        offset = found + needle.len();
    }
    normalized.extend_from_slice(&data[offset..]);
    normalized
}

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

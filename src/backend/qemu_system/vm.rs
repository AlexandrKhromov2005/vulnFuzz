use std::{
    error::Error,
    ffi::OsString,
    fmt::{self, Display, Formatter},
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::PermissionsExt,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::AtomicU64,
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::agent::{AgentClient, QemuAgent, QemuAgentConfig, QemuAgentError};

use super::QemuSystemBackend;

const READY_MARKER: &[u8] = b"vf-agent-ready";
static NEXT_CONTROL_DIRECTORY: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct QemuSystemTraceConfig {
    pub plugin: PathBuf,
    pub output: PathBuf,
    pub start: u64,
    pub end: u64,
    pub cr3: u64,
}

#[derive(Debug, Clone)]
pub struct QemuSystemVmConfig {
    pub qemu: PathBuf,
    pub qemu_img: PathBuf,
    pub kernel: PathBuf,
    pub initramfs: PathBuf,
    pub source_image: PathBuf,
    pub work_directory: PathBuf,
    pub restore_snapshot: Option<String>,
    pub coverage_plugin: Option<PathBuf>,
    pub coverage_output: Option<PathBuf>,
    pub trace: Option<QemuSystemTraceConfig>,
    pub diagnostics_output: Option<PathBuf>,
    pub machine: String,
    pub cpu: String,
    pub memory_mb: u64,
    pub rtc_base: String,
    pub agent: QemuAgentConfig,
    pub startup_timeout: Duration,
    pub io_timeout: Duration,
    pub shutdown_timeout: Duration,
}

#[derive(Debug)]
pub enum QemuSystemVmError {
    Io(io::Error),
    Agent(QemuAgentError),
    InvalidConfiguration(String),
    CommandFailed { program: String, message: String },
    Timeout(&'static str),
    InputModified(&'static str),
}

impl Display for QemuSystemVmError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => Display::fmt(error, formatter),
            Self::Agent(error) => Display::fmt(error, formatter),
            Self::InvalidConfiguration(message) => formatter.write_str(message),
            Self::CommandFailed { program, message } => write!(formatter, "{program}: {message}"),
            Self::Timeout(operation) => write!(formatter, "QEMU operation timed out: {operation}"),
            Self::InputModified(name) => write!(formatter, "read-only VM input changed: {name}"),
        }
    }
}

impl Error for QemuSystemVmError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Agent(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for QemuSystemVmError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<QemuAgentError> for QemuSystemVmError {
    fn from(error: QemuAgentError) -> Self {
        Self::Agent(error)
    }
}

pub type QemuSystemVmResult<T> = Result<T, QemuSystemVmError>;

#[derive(Debug)]
pub struct QemuSystemVm {
    config: QemuSystemVmConfig,
    child: Option<Child>,
    backend: Option<QemuSystemBackend>,
    control_directory: PathBuf,
    disk_image: PathBuf,
    source_digest: [u8; 32],
    initramfs_digest: [u8; 32],
    finished: bool,
}

impl QemuSystemVm {
    pub fn start(config: QemuSystemVmConfig) -> QemuSystemVmResult<Self> {
        validate_config(&config)?;
        let source_digest = file_digest(&config.source_image)?;
        let initramfs_digest = file_digest(&config.initramfs)?;
        if let Some(parent) = config.work_directory.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::create_dir(&config.work_directory)?;
        let disk_image = config.work_directory.join("overlay.qcow2");
        let control_directory = std::env::temp_dir().join(format!(
            "vfq-vm-{}-{}",
            std::process::id(),
            NEXT_CONTROL_DIRECTORY.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let mut vm = Self {
            config,
            child: None,
            backend: None,
            control_directory,
            disk_image,
            source_digest,
            initramfs_digest,
            finished: false,
        };
        fs::create_dir(&vm.control_directory)?;
        vm.prepare_image()?;
        vm.spawn()?;
        vm.connect()?;
        if let Some(snapshot) = vm.config.restore_snapshot.clone() {
            vm.restore_checkpoint(&snapshot)?;
        }
        vm.verify_inputs()?;
        Ok(vm)
    }

    pub fn backend(&self) -> &QemuSystemBackend {
        self.backend
            .as_ref()
            .expect("QEMU backend is installed during startup")
    }

    pub fn backend_mut(&mut self) -> &mut QemuSystemBackend {
        self.backend
            .as_mut()
            .expect("QEMU backend is installed during startup")
    }

    pub fn restore_checkpoint(&mut self, label: &str) -> QemuSystemVmResult<()> {
        self.backend_mut().agent_mut().restore_checkpoint(label)?;
        Ok(())
    }

    pub fn coverage_path(&self) -> Option<PathBuf> {
        self.config.coverage_plugin.as_ref()?;
        Some(
            self.config
                .coverage_output
                .clone()
                .unwrap_or_else(|| self.config.work_directory.join("coverage.bin")),
        )
    }

    pub fn trace_path(&self) -> Option<PathBuf> {
        self.config.trace.as_ref().map(|trace| trace.output.clone())
    }

    pub fn export_disk_image(&mut self, destination: impl AsRef<Path>) -> QemuSystemVmResult<()> {
        if self
            .child
            .as_mut()
            .ok_or_else(|| {
                QemuSystemVmError::InvalidConfiguration(
                    "cannot export a disk before QEMU starts".to_owned(),
                )
            })?
            .try_wait()?
            .is_some()
        {
            return Err(QemuSystemVmError::InvalidConfiguration(
                "cannot export a disk after QEMU exits".to_owned(),
            ));
        }
        self.backend_mut().agent_mut().pause()?;
        let copy_result = self.copy_disk_image(destination.as_ref());
        let resume_result = self.backend_mut().agent_mut().resume();
        copy_result?;
        resume_result?;
        Ok(())
    }

    fn copy_disk_image(&self, destination: &Path) -> QemuSystemVmResult<()> {
        let mut reader = File::open(&self.disk_image)?;
        let mut writer = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        let result = io::copy(&mut reader, &mut writer)
            .and_then(|_| writer.sync_all())
            .map(|_| ());
        if let Err(error) = result {
            drop(writer);
            let _ = fs::remove_file(destination);
            return Err(QemuSystemVmError::Io(error));
        }
        Ok(())
    }

    pub fn finish(mut self) -> QemuSystemVmResult<()> {
        let result = self.teardown(true);
        self.finished = true;
        result
    }

    pub fn kill(mut self) -> QemuSystemVmResult<()> {
        let result = self.teardown(false);
        self.finished = true;
        result
    }

    fn prepare_image(&self) -> QemuSystemVmResult<()> {
        if self.config.restore_snapshot.is_some() {
            fs::copy(&self.config.source_image, &self.disk_image)?;
            let mut permissions = fs::metadata(&self.disk_image)?.permissions();
            permissions.set_mode(0o600);
            fs::set_permissions(&self.disk_image, permissions)?;
            return Ok(());
        }
        let source = self.config.source_image.canonicalize()?;
        let output = Command::new(&self.config.qemu_img)
            .args(["create", "-f", "qcow2", "-F", "qcow2", "-b"])
            .arg(source)
            .arg(&self.disk_image)
            .output()?;
        if !output.status.success() {
            return Err(QemuSystemVmError::CommandFailed {
                program: self.config.qemu_img.display().to_string(),
                message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        Ok(())
    }

    fn spawn(&mut self) -> QemuSystemVmResult<()> {
        let console_log = self.config.work_directory.join("console.log");
        let qemu_stderr = File::create(self.config.work_directory.join("qemu.stderr"))?;
        let child = Command::new(&self.config.qemu)
            .args(self.qemu_arguments()?)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(qemu_stderr))
            .spawn()?;
        self.child = Some(child);
        self.wait_until_ready(&console_log)?;
        Ok(())
    }

    fn qemu_arguments(&self) -> QemuSystemVmResult<Vec<OsString>> {
        let directory = path_text(&self.control_directory)?;
        let disk_image = path_text(&self.disk_image)?;
        let agent_socket = format!("{directory}/agent.sock");
        let qmp_socket = format!("{directory}/qmp.sock");
        let console_log = path_text(&self.config.work_directory.join("console.log"))?;
        let mut arguments = vec![
            "-no-user-config".into(),
            "-nodefaults".into(),
            "-machine".into(),
            format!("{},accel=tcg", self.config.machine).into(),
            "-cpu".into(),
            self.config.cpu.clone().into(),
            "-icount".into(),
            "shift=0,align=off".into(),
            "-smp".into(),
            "1".into(),
            "-m".into(),
            format!("{}M", self.config.memory_mb).into(),
            "-kernel".into(),
            self.config.kernel.clone().into_os_string(),
            "-initrd".into(),
            self.config.initramfs.clone().into_os_string(),
            "-append".into(),
            "console=ttyS0 rdinit=/init panic=-1 loglevel=3 norandmaps".into(),
            "-display".into(),
            "none".into(),
            "-monitor".into(),
            "none".into(),
            "-serial".into(),
            format!("file:{console_log}").into(),
            "-parallel".into(),
            "none".into(),
            "-nic".into(),
            "none".into(),
            "-no-reboot".into(),
            "-rtc".into(),
            format!("base={},clock=vm", self.config.rtc_base).into(),
            "-chardev".into(),
            format!("socket,id=agent,path={agent_socket},server=on,wait=off").into(),
            "-device".into(),
            "virtio-serial-pci".into(),
            "-device".into(),
            "virtconsole,chardev=agent".into(),
            "-qmp".into(),
            format!("unix:{qmp_socket},server=on,wait=off").into(),
            "-blockdev".into(),
            format!("driver=file,filename={disk_image},node-name=disk-file").into(),
            "-blockdev".into(),
            "driver=qcow2,file=disk-file,node-name=disk0".into(),
            "-device".into(),
            "virtio-blk-pci,drive=disk0".into(),
        ];
        if let Some(plugin) = &self.config.coverage_plugin {
            let plugin = path_text(plugin)?;
            let output = path_text(
                &self
                    .coverage_path()
                    .expect("coverage output exists with its plugin"),
            )?;
            arguments.extend(["-plugin".into(), format!("{plugin},out={output}").into()]);
        }
        if let Some(trace) = &self.config.trace {
            let plugin = path_text(&trace.plugin)?;
            let output = path_text(&trace.output)?;
            arguments.extend([
                "-plugin".into(),
                format!(
                    "{plugin},out={output},start={:#x},end={:#x},cr3={:#x}",
                    trace.start, trace.end, trace.cr3
                )
                .into(),
            ]);
        }
        Ok(arguments)
    }

    fn wait_until_ready(&mut self, console_log: &Path) -> QemuSystemVmResult<()> {
        let deadline = Instant::now()
            .checked_add(self.config.startup_timeout)
            .ok_or_else(|| {
                QemuSystemVmError::InvalidConfiguration(
                    "startup timeout overflows the monotonic clock".to_owned(),
                )
            })?;
        loop {
            let restored_qmp = self.config.restore_snapshot.is_some()
                && UnixStream::connect(self.control_directory.join("qmp.sock")).is_ok();
            if restored_qmp
                || fs::read(console_log).is_ok_and(|log| {
                    log.windows(READY_MARKER.len())
                        .any(|window| window == READY_MARKER)
                })
            {
                return Ok(());
            }
            if let Some(status) = self.child.as_mut().expect("QEMU was spawned").try_wait()? {
                return Err(QemuSystemVmError::CommandFailed {
                    program: self.config.qemu.display().to_string(),
                    message: format!("QEMU exited before agent readiness: {status}"),
                });
            }
            if Instant::now() >= deadline {
                let console = fs::read_to_string(console_log).unwrap_or_default();
                let stderr = fs::read_to_string(self.config.work_directory.join("qemu.stderr"))
                    .unwrap_or_default();
                return Err(QemuSystemVmError::CommandFailed {
                    program: self.config.qemu.display().to_string(),
                    message: format!(
                        "guest agent readiness timed out\nconsole:\n{console}\nQEMU stderr:\n{stderr}"
                    ),
                });
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn connect(&mut self) -> QemuSystemVmResult<()> {
        let qmp = UnixStream::connect(self.control_directory.join("qmp.sock"))?;
        let client = AgentClient::connect(
            self.control_directory.join("agent.sock"),
            self.config.io_timeout,
        )?;
        let agent = QemuAgent::from_client(
            client,
            qmp,
            self.config.agent.clone(),
            self.config.io_timeout,
        )?;
        let snapshot_identity = super::SnapshotIdentityProvider::new(
            self.disk_image.clone(),
            self.config.qemu_img.clone(),
            self.config.work_directory.join("snapshot-identity"),
            self.config.restore_snapshot.clone(),
            &self.config,
        );
        self.backend = Some(QemuSystemBackend::with_snapshot_identity(
            agent,
            snapshot_identity,
        ));
        Ok(())
    }

    fn verify_inputs(&self) -> QemuSystemVmResult<()> {
        if file_digest(&self.config.source_image)? != self.source_digest {
            return Err(QemuSystemVmError::InputModified("source image"));
        }
        if file_digest(&self.config.initramfs)? != self.initramfs_digest {
            return Err(QemuSystemVmError::InputModified("initramfs"));
        }
        Ok(())
    }

    fn teardown(&mut self, graceful: bool) -> QemuSystemVmResult<()> {
        if self.finished {
            return Ok(());
        }
        let mut first_error = None;
        if let Some(child) = &mut self.child {
            match child.try_wait() {
                Ok(None) => {
                    if graceful {
                        if let Some(backend) = &mut self.backend {
                            if let Err(error) = backend.agent_mut().quit() {
                                remember_error(&mut first_error, QemuSystemVmError::Agent(error));
                            }
                        }
                    }
                    let deadline = Instant::now().checked_add(self.config.shutdown_timeout);
                    let mut exited = false;
                    while graceful && let Some(deadline) = deadline {
                        match child.try_wait() {
                            Ok(Some(_)) => {
                                exited = true;
                                break;
                            }
                            Ok(None) if Instant::now() < deadline => {
                                thread::sleep(Duration::from_millis(10));
                            }
                            Ok(None) => break,
                            Err(error) => {
                                remember_error(&mut first_error, QemuSystemVmError::Io(error));
                                break;
                            }
                        }
                    }
                    if !exited {
                        if let Err(error) = child.kill() {
                            remember_error(&mut first_error, QemuSystemVmError::Io(error));
                        }
                    }
                }
                Ok(Some(_)) => {}
                Err(error) => remember_error(&mut first_error, QemuSystemVmError::Io(error)),
            }
            if let Err(error) = child.wait() {
                remember_error(&mut first_error, QemuSystemVmError::Io(error));
            }
        }
        if let Err(error) = self.verify_inputs() {
            remember_error(&mut first_error, error);
        }
        if let Some(output) = &self.config.diagnostics_output {
            let input = self.config.work_directory.join("qemu.stderr");
            if let Err(error) = fs::copy(input, output) {
                remember_error(&mut first_error, QemuSystemVmError::Io(error));
            }
            let console = self.config.work_directory.join("console.log");
            let console_output = output.with_extension("console.log");
            if let Err(error) = fs::copy(console, console_output) {
                remember_error(&mut first_error, QemuSystemVmError::Io(error));
            }
        }
        if let Err(error) = fs::remove_dir_all(&self.config.work_directory) {
            remember_error(&mut first_error, QemuSystemVmError::Io(error));
        }
        if let Err(error) = fs::remove_dir_all(&self.control_directory)
            && error.kind() != io::ErrorKind::NotFound
        {
            remember_error(&mut first_error, QemuSystemVmError::Io(error));
        }
        self.child = None;
        self.backend = None;
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

impl Drop for QemuSystemVm {
    fn drop(&mut self) {
        let _ = self.teardown(true);
    }
}

fn validate_config(config: &QemuSystemVmConfig) -> QemuSystemVmResult<()> {
    if config.work_directory.exists() {
        return Err(QemuSystemVmError::InvalidConfiguration(format!(
            "VM work directory already exists: {}",
            config.work_directory.display()
        )));
    }
    if config.memory_mb == 0
        || config.machine.is_empty()
        || config.cpu.is_empty()
        || config.rtc_base.is_empty()
        || config
            .restore_snapshot
            .as_ref()
            .is_some_and(|label| label.is_empty())
    {
        return Err(QemuSystemVmError::InvalidConfiguration(
            "invalid QEMU machine, CPU, memory, RTC, or snapshot configuration".to_owned(),
        ));
    }
    for (name, value) in [
        ("machine", &config.machine),
        ("cpu", &config.cpu),
        ("RTC base", &config.rtc_base),
    ] {
        if value.contains(['\0', '\n', '\r']) {
            return Err(QemuSystemVmError::InvalidConfiguration(format!(
                "{name} contains a forbidden character"
            )));
        }
    }
    path_text(&config.work_directory)?;
    if config.coverage_output.is_some() && config.coverage_plugin.is_none() {
        return Err(QemuSystemVmError::InvalidConfiguration(
            "coverage output requires a coverage plugin".to_owned(),
        ));
    }
    if let Some(plugin) = &config.coverage_plugin {
        path_text(plugin)?;
    }
    if let Some(output) = &config.coverage_output {
        path_text(output)?;
    }
    if let Some(output) = &config.diagnostics_output {
        path_text(output)?;
    }
    if let Some(trace) = &config.trace {
        path_text(&trace.plugin)?;
        path_text(&trace.output)?;
        if trace.start >= trace.end || trace.end - trace.start > 64 * 1024 * 1024 {
            return Err(QemuSystemVmError::InvalidConfiguration(
                "system trace requires a nonempty window of at most 64 MiB".to_owned(),
            ));
        }
    }
    Ok(())
}

fn path_text(path: &Path) -> QemuSystemVmResult<String> {
    let value = path.to_str().ok_or_else(|| {
        QemuSystemVmError::InvalidConfiguration(format!(
            "QEMU composite arguments require UTF-8 paths: {}",
            path.display()
        ))
    })?;
    if value.contains(['\0', '\n', '\r', ',']) {
        return Err(QemuSystemVmError::InvalidConfiguration(format!(
            "path contains a character that is ambiguous in QEMU arguments: {}",
            path.display()
        )));
    }
    Ok(value.to_owned())
}

fn file_digest(path: &Path) -> QemuSystemVmResult<[u8; 32]> {
    Ok(Sha256::digest(fs::read(path)?).into())
}

fn remember_error(slot: &mut Option<QemuSystemVmError>, error: QemuSystemVmError) {
    if slot.is_none() {
        *slot = Some(error);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hundred_forced_teardown_cycles_reap_processes_and_remove_resources() {
        let root =
            std::env::temp_dir().join(format!("vuln-fuzz-vm-teardown-test-{}", std::process::id()));
        assert!(!root.exists());
        fs::create_dir(&root).unwrap();
        let source = root.join("source.qcow2");
        let initramfs = root.join("agent.cpio");
        fs::write(&source, b"source").unwrap();
        fs::write(&initramfs, b"initramfs").unwrap();
        let source_digest = file_digest(&source).unwrap();
        let initramfs_digest = file_digest(&initramfs).unwrap();

        for index in 0..100 {
            let work = root.join(format!("run-{index}"));
            fs::create_dir(&work).unwrap();
            let child = Command::new("sleep")
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let config = QemuSystemVmConfig {
                qemu: PathBuf::from("unused-qemu"),
                qemu_img: PathBuf::from("unused-qemu-img"),
                kernel: PathBuf::from("unused-kernel"),
                initramfs: initramfs.clone(),
                source_image: source.clone(),
                work_directory: work.clone(),
                restore_snapshot: None,
                coverage_plugin: None,
                coverage_output: None,
                trace: None,
                diagnostics_output: None,
                machine: "pc".to_owned(),
                cpu: "qemu64".to_owned(),
                memory_mb: 128,
                rtc_base: "2000-01-01T00:00:00".to_owned(),
                agent: QemuAgentConfig {
                    vmstate_device: "disk0".to_owned(),
                    writable_devices: vec!["disk0".to_owned()],
                    snapshot_timeout: Duration::from_secs(1),
                },
                startup_timeout: Duration::from_secs(1),
                io_timeout: Duration::from_secs(1),
                shutdown_timeout: Duration::ZERO,
            };
            let vm = QemuSystemVm {
                config,
                child: Some(child),
                backend: None,
                control_directory: work.join("control"),
                disk_image: work.join("overlay.qcow2"),
                source_digest,
                initramfs_digest,
                finished: false,
            };
            vm.finish().unwrap();
            assert!(!work.exists());
        }
        fs::remove_dir_all(root).unwrap();
    }
}

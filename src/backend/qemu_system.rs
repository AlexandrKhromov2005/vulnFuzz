mod vm;

pub use vm::{
    QemuSystemTraceConfig, QemuSystemVm, QemuSystemVmConfig, QemuSystemVmError, QemuSystemVmResult,
};

use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    agent::{
        ActionOutput, AgentClientError, AgentErrorCode, ProcessObservation, ProcessWait, QemuAgent,
        QemuAgentError,
    },
    episode::{EpisodeBackend, EpisodeError, EpisodeErrorKind},
    model::{Action, Backend, EpisodeId, SnapshotId, StepId, TestCase},
};

#[derive(Debug, Clone)]
pub(crate) struct SnapshotIdentityProvider {
    disk_image: PathBuf,
    qemu_img: PathBuf,
    identity_directory: PathBuf,
    initial_snapshot: Option<String>,
    machine: String,
    cpu: String,
    memory_mb: u64,
    rtc_base: String,
}

impl SnapshotIdentityProvider {
    pub(crate) fn new(
        disk_image: PathBuf,
        qemu_img: PathBuf,
        identity_directory: PathBuf,
        initial_snapshot: Option<String>,
        config: &vm::QemuSystemVmConfig,
    ) -> Self {
        Self {
            disk_image,
            qemu_img,
            identity_directory,
            initial_snapshot,
            machine: config.machine.clone(),
            cpu: config.cpu.clone(),
            memory_mb: config.memory_mb,
            rtc_base: config.rtc_base.clone(),
        }
    }

    fn snapshot_id(&self, tag: &str, agent: &mut QemuAgent) -> Result<SnapshotId, EpisodeError> {
        fs::create_dir_all(&self.identity_directory).map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("cannot create snapshot identity directory: {error}"),
            )
        })?;
        let vmstate_path = self.identity_directory.join(format!("{tag}.vmstate"));
        let disk_path = self.identity_directory.join(format!("{tag}.raw"));
        let result = (|| {
            agent
                .export_vmstate(tag, &vmstate_path)
                .map_err(map_qemu_error)?;
            let output = Command::new(&self.qemu_img)
                .args(["convert", "-U", "-f", "qcow2", "-l", tag, "-O", "raw"])
                .arg(&self.disk_image)
                .arg(&disk_path)
                .output()
                .map_err(|error| {
                    EpisodeError::new(
                        EpisodeErrorKind::Backend,
                        format!("cannot run qemu-img snapshot conversion: {error}"),
                    )
                })?;
            if !output.status.success() {
                return Err(EpisodeError::new(
                    EpisodeErrorKind::Backend,
                    format!(
                        "qemu-img snapshot conversion failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    ),
                ));
            }
            let (vmstate_sha256, vmstate_bytes) = hash_file(&vmstate_path)?;
            let (disk_sha256, disk_bytes) = hash_file(&disk_path)?;
            let descriptor = json!({
                "schema": "vulnFuzz/v2-snapshot-normalized",
                "vmstate_sha256": vmstate_sha256,
                "vmstate_bytes": vmstate_bytes,
                "disk_sha256": disk_sha256,
                "disk_bytes": disk_bytes,
                "machine": self.machine,
                "cpu": self.cpu,
                "memory_mb": self.memory_mb,
                "rtc_base": self.rtc_base,
            });
            let encoded = serde_json::to_vec(&descriptor).map_err(|error| {
                EpisodeError::new(
                    EpisodeErrorKind::Backend,
                    format!("cannot encode snapshot descriptor: {error}"),
                )
            })?;
            let digest = Sha256::digest(encoded);
            format!("sha256:{}", hex_digest(&digest))
                .parse()
                .map_err(|error| {
                    EpisodeError::new(
                        EpisodeErrorKind::Backend,
                        format!("invalid generated SnapshotId: {error}"),
                    )
                })
        })();
        let vmstate_cleanup = fs::remove_file(&vmstate_path);
        let disk_cleanup = fs::remove_file(&disk_path);
        if result.is_ok() && (vmstate_cleanup.is_err() || disk_cleanup.is_err()) {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "cannot remove temporary normalized snapshot files",
            ));
        }
        result
    }
}

fn hash_file(path: &Path) -> Result<(String, u64), EpisodeError> {
    let mut file = File::open(path).map_err(|error| {
        EpisodeError::new(
            EpisodeErrorKind::Backend,
            format!("cannot open normalized snapshot stream: {error}"),
        )
    })?;
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer).map_err(|error| {
            EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("cannot hash normalized snapshot stream: {error}"),
            )
        })?;
        if read == 0 {
            break;
        }
        total = total.checked_add(read as u64).ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Backend, "snapshot stream length overflow")
        })?;
        hash.update(&buffer[..read]);
    }
    Ok((hex_digest(&hash.finalize()), total))
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn checkpoint_tag(episode_id: &EpisodeId, step_id: &StepId) -> String {
    format!("vf-{}-{}", episode_id.as_str(), step_id.as_str())
}

fn logical_clock(scenario: &TestCase, start_action: usize) -> Result<u64, EpisodeError> {
    scenario.actions.iter().take(start_action).try_fold(
        scenario.vm.initial_clock_ns.0,
        |clock, action| match action {
            Action::AdvanceClock { delta_ns, .. } => {
                clock.checked_add(delta_ns.0).ok_or_else(|| {
                    EpisodeError::new(
                        EpisodeErrorKind::Contract,
                        "scenario virtual clock overflows u64",
                    )
                })
            }
            _ => Ok(clock),
        },
    )
}

#[derive(Debug)]
pub struct QemuSystemBackend {
    agent: QemuAgent,
    snapshot_identity: Option<SnapshotIdentityProvider>,
    clock_origin_ns: Option<i128>,
}

impl QemuSystemBackend {
    pub fn new(agent: QemuAgent) -> Self {
        Self {
            agent,
            snapshot_identity: None,
            clock_origin_ns: None,
        }
    }

    pub(crate) fn with_snapshot_identity(
        agent: QemuAgent,
        snapshot_identity: SnapshotIdentityProvider,
    ) -> Self {
        Self {
            agent,
            snapshot_identity: Some(snapshot_identity),
            clock_origin_ns: None,
        }
    }

    pub fn agent(&self) -> &QemuAgent {
        &self.agent
    }

    pub fn agent_mut(&mut self) -> &mut QemuAgent {
        &mut self.agent
    }

    pub fn into_agent(self) -> QemuAgent {
        self.agent
    }

    fn snapshot_id(&mut self, tag: &str) -> Result<SnapshotId, EpisodeError> {
        let provider = self.snapshot_identity.clone().ok_or_else(|| {
            EpisodeError::new(
                EpisodeErrorKind::Unsupported,
                "checkpoint identity requires a QemuSystemVm disk provider",
            )
        })?;
        self.agent.pause().map_err(map_qemu_error)?;
        let identity = provider.snapshot_id(tag, &mut self.agent);
        let resumed = self.agent.resume().map_err(map_qemu_error);
        let identity = identity?;
        resumed?;
        Ok(identity)
    }

    fn restore_tag(&mut self, tag: &str, expected: &SnapshotId) -> Result<(), EpisodeError> {
        self.agent.restore_checkpoint(tag).map_err(map_qemu_error)?;
        let actual = self.snapshot_id(tag)?;
        if &actual != expected {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("restored SnapshotId {actual} differs from expected {expected}"),
            ));
        }
        Ok(())
    }

    pub fn restore_checkpoint(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        expected: &SnapshotId,
    ) -> Result<(), EpisodeError> {
        self.restore_tag(&checkpoint_tag(episode_id, step_id), expected)
    }

    pub fn restore_initial(&mut self, scenario: &TestCase) -> Result<(), EpisodeError> {
        let tag = self
            .snapshot_identity
            .as_ref()
            .and_then(|provider| provider.initial_snapshot.clone())
            .ok_or_else(|| {
                EpisodeError::new(
                    EpisodeErrorKind::Unsupported,
                    "full replay requires a VM created from an explicit initial internal snapshot",
                )
            })?;
        self.restore_tag(&tag, &scenario.vm.initial_snapshot_id)
    }
}

impl EpisodeBackend for QemuSystemBackend {
    fn backend(&self) -> Backend {
        Backend::QemuSystem
    }

    fn execute(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        action: &Action,
    ) -> Result<ActionOutput, EpisodeError> {
        if let Action::Checkpoint { action_id, label } = action {
            let tag = checkpoint_tag(episode_id, step_id);
            self.agent.save_checkpoint(&tag).map_err(map_qemu_error)?;
            self.agent
                .restore_checkpoint(&tag)
                .map_err(map_qemu_error)?;
            let snapshot_id = self.snapshot_id(&tag)?;
            return Ok(ActionOutput::Checkpoint {
                action_id: action_id.clone(),
                label: label.clone(),
                snapshot_id: Some(snapshot_id),
            });
        }
        let mut output = self
            .agent
            .execute(episode_id, step_id, action_index, action)
            .map_err(map_qemu_error)?;
        if let ActionOutput::AdvanceClock {
            virtual_time_ns, ..
        } = &mut output
        {
            let origin = self.clock_origin_ns.ok_or_else(|| {
                EpisodeError::new(
                    EpisodeErrorKind::Backend,
                    "scenario clock origin was not initialized",
                )
            })?;
            let logical = i128::from(virtual_time_ns.0) - origin;
            *virtual_time_ns = crate::model::HexU64(u64::try_from(logical).map_err(|_| {
                EpisodeError::new(
                    EpisodeErrorKind::Backend,
                    "logical virtual clock is out of range",
                )
            })?);
        }
        Ok(output)
    }

    fn wait_process(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        process_ref: &str,
        timeout: Duration,
    ) -> Result<ProcessWait, EpisodeError> {
        let deadline = Instant::now().checked_add(timeout).ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Contract, "process wait deadline overflow")
        })?;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait = self
                .agent
                .wait_process(
                    episode_id,
                    step_id,
                    action_index,
                    process_ref,
                    remaining.min(Duration::from_millis(100)),
                    false,
                )
                .map_err(map_client_error)?;
            if wait.process.status != crate::agent::ProcessStatus::Running {
                return Ok(wait);
            }
            if Instant::now() >= deadline {
                let process = self
                    .agent
                    .terminate_process(episode_id, step_id, action_index, process_ref)
                    .map_err(map_client_error)?;
                return Ok(ProcessWait {
                    process,
                    timed_out: true,
                });
            }
        }
    }

    fn terminate_process(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        process_ref: &str,
    ) -> Result<ProcessObservation, EpisodeError> {
        self.agent
            .terminate_process(episode_id, step_id, action_index, process_ref)
            .map_err(map_client_error)
    }

    fn restore_checkpoint(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        _label: &str,
        expected: &SnapshotId,
    ) -> Result<(), EpisodeError> {
        QemuSystemBackend::restore_checkpoint(self, episode_id, step_id, expected)
    }

    fn restore_initial(&mut self, scenario: &TestCase) -> Result<(), EpisodeError> {
        QemuSystemBackend::restore_initial(self, scenario)
    }

    fn begin_scenario(
        &mut self,
        scenario: &TestCase,
        start_action: usize,
    ) -> Result<(), EpisodeError> {
        if !scenario
            .actions
            .iter()
            .any(|action| matches!(action, Action::AdvanceClock { .. }))
        {
            return Ok(());
        }
        let logical = logical_clock(scenario, start_action)?;
        let actual = self.agent.advance_clock(0).map_err(map_qemu_error)?;
        self.clock_origin_ns = Some(i128::from(actual) - i128::from(logical));
        Ok(())
    }
}

fn map_client_error(error: AgentClientError) -> EpisodeError {
    map_qemu_error(error.into())
}

fn map_qemu_error(error: QemuAgentError) -> EpisodeError {
    match error {
        QemuAgentError::Client(AgentClientError::Agent(error)) => {
            let kind = match error.code {
                AgentErrorCode::SpawnError => EpisodeErrorKind::Spawn,
                AgentErrorCode::UnsupportedAction => EpisodeErrorKind::Unsupported,
                _ => EpisodeErrorKind::Agent,
            };
            EpisodeError::new(kind, error.message)
        }
        QemuAgentError::Client(error) => {
            EpisodeError::new(EpisodeErrorKind::Agent, error.to_string())
        }
        QemuAgentError::UnsupportedAction(action) => {
            EpisodeError::new(EpisodeErrorKind::Unsupported, action)
        }
        other => EpisodeError::new(EpisodeErrorKind::Backend, other.to_string()),
    }
}

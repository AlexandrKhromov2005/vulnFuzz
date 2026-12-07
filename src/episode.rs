use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use crate::{
    agent::{ActionOutput, ProcessObservation, ProcessWait},
    model::{
        Action, AnalysisRevision, Backend, EpisodeId, EpisodeResult, Sha256, SnapshotId, StateId,
        StepId, StepOutcome, TestCase,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpisodeErrorKind {
    Contract,
    Spawn,
    Agent,
    Backend,
    Unsupported,
}

impl EpisodeErrorKind {
    pub fn outcome(self) -> StepOutcome {
        match self {
            Self::Contract => StepOutcome::NotStarted,
            Self::Spawn => StepOutcome::SpawnError,
            Self::Agent => StepOutcome::AgentError,
            Self::Backend => StepOutcome::BackendError,
            Self::Unsupported => StepOutcome::UnsupportedRuntime,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Contract => "contract_error",
            Self::Spawn => "spawn_error",
            Self::Agent => "agent_error",
            Self::Backend => "backend_error",
            Self::Unsupported => "unsupported_runtime",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpisodeError {
    pub kind: EpisodeErrorKind,
    pub message: String,
}

impl EpisodeError {
    pub fn new(kind: EpisodeErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl Display for EpisodeError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.kind.name(), self.message)
    }
}

impl Error for EpisodeError {}

pub trait EpisodeBackend {
    fn backend(&self) -> Backend;

    fn execute(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        action: &Action,
    ) -> Result<ActionOutput, EpisodeError>;

    fn wait_process(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        process_ref: &str,
        timeout: Duration,
    ) -> Result<ProcessWait, EpisodeError>;

    fn terminate_process(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        process_ref: &str,
    ) -> Result<ProcessObservation, EpisodeError>;

    fn restore_checkpoint(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _label: &str,
        _expected: &SnapshotId,
    ) -> Result<(), EpisodeError> {
        Err(EpisodeError::new(
            EpisodeErrorKind::Unsupported,
            "this backend cannot restore and verify replay checkpoints",
        ))
    }

    fn restore_initial(&mut self, _scenario: &TestCase) -> Result<(), EpisodeError> {
        Err(EpisodeError::new(
            EpisodeErrorKind::Unsupported,
            "this backend cannot restore and verify the initial scenario snapshot",
        ))
    }

    fn begin_scenario(
        &mut self,
        _scenario: &TestCase,
        _start_action: usize,
    ) -> Result<(), EpisodeError> {
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct EpisodeConfig {
    pub episode_id: EpisodeId,
    pub qemu_sha256: Sha256,
    pub agent_sha256: Sha256,
    pub wall_timeout: Duration,
    pub process_timeout: Duration,
    pub cancelled: Arc<AtomicBool>,
}

#[derive(Debug)]
pub struct EpisodeRun {
    pub result: EpisodeResult,
    pub vm_episodes: u64,
    pub target_executions: u64,
}

pub(crate) struct ExecutionOptions {
    pub start_action: usize,
    pub end_action: usize,
    pub analysis_revision: AnalysisRevision,
    pub parent_state: StateId,
    pub record_states: bool,
}

impl ExecutionOptions {
    pub(crate) fn initial(scenario: &crate::model::TestCase, end_action: usize) -> Self {
        Self {
            start_action: 0,
            end_action,
            analysis_revision:
                "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    .parse()
                    .expect("fixed AnalysisRevision placeholder"),
            parent_state: scenario.vm.initial_snapshot_id.clone(),
            record_states: false,
        }
    }
}

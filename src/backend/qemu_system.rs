mod vm;

pub use vm::{QemuSystemVm, QemuSystemVmConfig, QemuSystemVmError, QemuSystemVmResult};

use std::time::Duration;

use crate::{
    agent::{
        ActionOutput, AgentClientError, AgentErrorCode, ProcessObservation, ProcessWait, QemuAgent,
        QemuAgentError,
    },
    episode::{EpisodeBackend, EpisodeError, EpisodeErrorKind},
    model::{Action, Backend, EpisodeId, StepId},
};

#[derive(Debug)]
pub struct QemuSystemBackend {
    agent: QemuAgent,
}

impl QemuSystemBackend {
    pub fn new(agent: QemuAgent) -> Self {
        Self { agent }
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
        self.agent
            .execute(episode_id, step_id, action_index, action)
            .map_err(map_qemu_error)
    }

    fn wait_process(
        &mut self,
        episode_id: &EpisodeId,
        step_id: &StepId,
        action_index: usize,
        process_ref: &str,
        timeout: Duration,
    ) -> Result<ProcessWait, EpisodeError> {
        self.agent
            .wait_process(
                episode_id,
                step_id,
                action_index,
                process_ref,
                timeout,
                true,
            )
            .map_err(map_client_error)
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

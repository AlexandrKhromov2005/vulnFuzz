use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    fs,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use sha2::{Digest, Sha256};

use crate::{
    backend::qemu_user::QemuUserBackend,
    dse::{ConcreteValidator, DseError},
    episode::{EpisodeConfig, EpisodeRun},
    model::{
        Action, AnalysisModel, EmbeddedCoverageSnapshot, EpisodeId, EpisodeResult, MappingRecord,
        TestCase,
    },
    runner::run_episode,
    trace::ParsedTrace,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserPipelineError(pub String);

impl Display for UserPipelineError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for UserPipelineError {}

#[derive(Debug)]
pub struct UserExecution {
    pub run: EpisodeRun,
    pub mapping: Option<MappingRecord>,
    pub trace: Option<ParsedTrace>,
}

#[derive(Debug)]
pub struct QemuUserExecutor {
    qemu: PathBuf,
    target: PathBuf,
    workspace_root: PathBuf,
    trace_plugin: Option<PathBuf>,
    timeout: Duration,
    qemu_sha256: String,
}

impl QemuUserExecutor {
    pub fn new(
        qemu: impl Into<PathBuf>,
        target: impl Into<PathBuf>,
        workspace_root: impl Into<PathBuf>,
        trace_plugin: Option<PathBuf>,
        timeout: Duration,
    ) -> Result<Self, UserPipelineError> {
        if timeout.is_zero() {
            return Err(UserPipelineError(
                "qemu-user episode timeout must be positive".to_owned(),
            ));
        }
        let qemu = qemu.into();
        let qemu_sha256 = digest(&fs::read(&qemu).map_err(|error| {
            UserPipelineError(format!("cannot read qemu-user executable: {error}"))
        })?);
        Ok(Self {
            qemu,
            target: target.into(),
            workspace_root: workspace_root.into(),
            trace_plugin,
            timeout,
            qemu_sha256,
        })
    }

    pub fn execute(
        &self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
    ) -> Result<UserExecution, UserPipelineError> {
        let spawn_count = scenario
            .actions
            .iter()
            .filter(|action| matches!(action, Action::SpawnProcess { .. }))
            .count();
        if self.trace_plugin.is_some() && spawn_count != 1 {
            return Err(UserPipelineError(
                "traced qemu-user execution requires exactly one spawn_process".to_owned(),
            ));
        }
        fs::create_dir_all(&self.workspace_root)
            .map_err(|error| UserPipelineError(error.to_string()))?;
        let workspace = self.workspace_root.join(episode_id.as_str());
        fs::create_dir(&workspace).map_err(|error| {
            UserPipelineError(format!(
                "cannot create fresh episode workspace {}: {error}",
                workspace.display()
            ))
        })?;
        let mut backend = QemuUserBackend::new(&self.qemu, &self.target, &workspace)
            .map_err(|error| UserPipelineError(error.to_string()))?;
        if let Some(plugin) = &self.trace_plugin {
            backend
                .enable_execution_trace(plugin)
                .map_err(|error| UserPipelineError(error.to_string()))?;
        } else {
            backend.enable_execution_logging();
        }
        let config = EpisodeConfig {
            episode_id: episode_id.clone(),
            qemu_sha256: self.qemu_sha256.parse().map_err(
                |error: crate::model::ContractError| UserPipelineError(error.to_string()),
            )?,
            agent_sha256: digest(b"not-applicable-qemu-user").parse().map_err(
                |error: crate::model::ContractError| UserPipelineError(error.to_string()),
            )?,
            wall_timeout: self.timeout,
            process_timeout: self.timeout,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let mut run = run_episode(&mut backend, scenario, &config)
            .map_err(|error| UserPipelineError(error.to_string()))?;
        let mut traced_mapping = None;
        for (action_index, action) in scenario.actions.iter().enumerate() {
            let Action::SpawnProcess { process_ref, .. } = action else {
                continue;
            };
            let Some(step) = run
                .result
                .steps
                .iter()
                .find(|step| step.action_index == action_index)
            else {
                continue;
            };
            if step.process_created != Some(true) {
                continue;
            }
            let step_id = step.step_id.clone();
            let (mapping, snapshot) = backend
                .normalized_coverage(process_ref, model, episode_id, &step_id)
                .map_err(|error| UserPipelineError(error.to_string()))?;
            attach_coverage(&mut run.result, action_index, mapping, snapshot)?;
        }
        let trace = match &self.trace_plugin {
            Some(_) => {
                let process_ref = scenario.actions.iter().find_map(|action| {
                    let Action::SpawnProcess { process_ref, .. } = action else {
                        return None;
                    };
                    Some(process_ref.as_str())
                });
                let step_id = run
                    .result
                    .steps
                    .iter()
                    .find(|step| {
                        matches!(
                            scenario.actions.get(step.action_index),
                            Some(Action::SpawnProcess { .. })
                        )
                    })
                    .map(|step| step.step_id.clone())
                    .ok_or_else(|| {
                        UserPipelineError("traced episode lacks its spawn step".to_owned())
                    })?;
                let (mapping, trace) = backend
                    .execution_trace(
                        process_ref.expect("one spawn was validated"),
                        model,
                        episode_id,
                        &step_id,
                    )
                    .map_err(|error| UserPipelineError(error.to_string()))?;
                traced_mapping = Some(mapping);
                Some(trace)
            }
            None => None,
        };
        run.result
            .validate_against(scenario, model)
            .map_err(|error| UserPipelineError(error.to_string()))?;
        Ok(UserExecution {
            run,
            mapping: traced_mapping,
            trace,
        })
    }
}

impl ConcreteValidator for QemuUserExecutor {
    fn validate(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
    ) -> Result<EpisodeRun, DseError> {
        self.execute(scenario, model, episode_id)
            .map(|execution| execution.run)
            .map_err(|error| DseError(error.to_string()))
    }
}

fn attach_coverage(
    episode: &mut EpisodeResult,
    action_index: usize,
    mapping: MappingRecord,
    snapshot: crate::model::CoverageSnapshot,
) -> Result<(), UserPipelineError> {
    let step = episode
        .steps
        .iter_mut()
        .find(|step| step.action_index == action_index)
        .ok_or_else(|| UserPipelineError("coverage spawn step disappeared".to_owned()))?;
    step.mapping = Some(mapping);
    step.coverage = Some(EmbeddedCoverageSnapshot {
        episode_id: snapshot.episode_id,
        step_id: snapshot.step_id,
        binary_id: snapshot.binary_id,
        mapping_id: snapshot.mapping_id,
        analysis_revision: snapshot.analysis_revision,
        covered_blocks: snapshot.covered_blocks,
        unmapped_guest_vas: snapshot.unmapped_guest_vas,
        unknown_overflow: snapshot.unknown_overflow,
        quality: snapshot.quality,
        errors: snapshot.errors,
    });
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

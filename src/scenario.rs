use crate::{
    episode::{
        EpisodeBackend, EpisodeConfig, EpisodeError, EpisodeErrorKind, EpisodeRun, ExecutionOptions,
    },
    model::{AnalysisModel, ContractArtifact, TestCase},
    runner::run_episode_with_options,
};

pub fn execute_scenario(
    backend: &mut dyn EpisodeBackend,
    scenario: &TestCase,
    model: &AnalysisModel,
    config: &EpisodeConfig,
) -> Result<EpisodeRun, EpisodeError> {
    let mut options = ExecutionOptions::initial(scenario, scenario.actions.len());
    options.analysis_revision = model.analysis_revision.clone();
    options.record_states = true;
    execute_range(backend, scenario, model, config, options)
}

pub(crate) fn execute_range(
    backend: &mut dyn EpisodeBackend,
    scenario: &TestCase,
    model: &AnalysisModel,
    config: &EpisodeConfig,
    options: ExecutionOptions,
) -> Result<EpisodeRun, EpisodeError> {
    scenario
        .validate()
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Contract, error.to_string()))?;
    model
        .validate()
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Contract, error.to_string()))?;
    let run = run_episode_with_options(backend, scenario, config, options)?;
    run.result
        .validate_against(scenario, model)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Contract, error.to_string()))?;
    Ok(run)
}

use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Display, Formatter},
};

use crate::{
    episode::{EpisodeBackend, EpisodeConfig, EpisodeError, EpisodeRun, ExecutionOptions},
    model::{
        AnalysisModel, ContractArtifact, CoverageSnapshot, EffectEvent, EpisodeResult, Quality,
        StateId, StepOutcome, StepResult, TestCase,
    },
    scenario::execute_range,
    state_graph::StateGraph,
};

#[derive(Debug)]
pub enum ReplayError {
    InvalidRequest(String),
    Episode(EpisodeError),
}

impl Display for ReplayError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => formatter.write_str(message),
            Self::Episode(error) => Display::fmt(error, formatter),
        }
    }
}

impl Error for ReplayError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Episode(error) => Some(error),
            Self::InvalidRequest(_) => None,
        }
    }
}

impl From<EpisodeError> for ReplayError {
    fn from(error: EpisodeError) -> Self {
        Self::Episode(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayMode {
    Full,
    FromCheckpoint(StateId),
}

#[derive(Debug)]
pub struct ReplayReport {
    pub run: EpisodeRun,
    pub start_action: usize,
    pub end_action: usize,
    pub mismatches: Vec<String>,
}

impl ReplayReport {
    pub fn matches_original(&self) -> bool {
        self.mismatches.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct ReplayRequest<'a> {
    pub scenario: &'a TestCase,
    pub model: &'a AnalysisModel,
    pub original: &'a EpisodeResult,
    pub graph: &'a StateGraph,
    pub end_action: usize,
    pub mode: ReplayMode,
}

pub fn replay(
    backend: &mut dyn EpisodeBackend,
    request: ReplayRequest<'_>,
    config: &EpisodeConfig,
) -> Result<ReplayReport, ReplayError> {
    let ReplayRequest {
        scenario,
        model,
        original,
        graph,
        end_action,
        mode,
    } = request;
    validate_prefix(scenario, model, original, end_action)?;
    let checkpoint = match mode {
        ReplayMode::Full => None,
        ReplayMode::FromCheckpoint(state_id) => {
            let node = graph.get(&state_id).ok_or_else(|| {
                ReplayError::InvalidRequest(format!("unknown replay SnapshotId {state_id}"))
            })?;
            if node.scenario_id != scenario.scenario_id
                || node.analysis_revision != model.analysis_revision
                || node.action_index >= end_action
                || node.quality == Quality::Invalid
            {
                return Err(ReplayError::InvalidRequest(
                    "checkpoint does not belong to the requested replay prefix".to_owned(),
                ));
            }
            Some(node)
        }
    };
    let (start_action, parent_state) = if let Some(node) = checkpoint {
        let label = match scenario.actions.get(node.action_index) {
            Some(crate::model::Action::Checkpoint { label, action_id })
                if action_id == &node.action_id =>
            {
                label
            }
            _ => {
                return Err(ReplayError::InvalidRequest(
                    "checkpoint action differs from StateGraph".to_owned(),
                ));
            }
        };
        backend.restore_checkpoint(&node.episode_id, &node.step_id, label, &node.snapshot_id)?;
        (node.action_index + 1, node.state_id.clone())
    } else {
        backend.restore_initial(scenario)?;
        (0, scenario.vm.initial_snapshot_id.clone())
    };

    let mut options = ExecutionOptions::initial(scenario, end_action);
    options.start_action = start_action;
    options.parent_state = parent_state;
    options.analysis_revision = model.analysis_revision.clone();
    options.record_states = true;
    let run = execute_range(backend, scenario, model, config, options)?;
    let mismatches = compare_steps(original, &run.result, start_action, end_action);
    Ok(ReplayReport {
        run,
        start_action,
        end_action,
        mismatches,
    })
}

fn validate_prefix(
    scenario: &TestCase,
    model: &AnalysisModel,
    original: &EpisodeResult,
    end_action: usize,
) -> Result<(), ReplayError> {
    scenario
        .validate()
        .map_err(|error| ReplayError::InvalidRequest(error.to_string()))?;
    model
        .validate()
        .map_err(|error| ReplayError::InvalidRequest(error.to_string()))?;
    original
        .validate_against(scenario, model)
        .map_err(|error| ReplayError::InvalidRequest(error.to_string()))?;
    if end_action > scenario.actions.len() {
        return Err(ReplayError::InvalidRequest(
            "replay prefix exceeds TestCase actions".to_owned(),
        ));
    }
    let steps = original
        .steps
        .iter()
        .map(|step| (step.action_index, step))
        .collect::<BTreeMap<_, _>>();
    for index in 0..end_action {
        let step = steps.get(&index).ok_or_else(|| {
            ReplayError::InvalidRequest(format!("original episode lacks action {index}"))
        })?;
        if step.outcome == StepOutcome::NotStarted {
            return Err(ReplayError::InvalidRequest(format!(
                "original episode has not executed action {index}"
            )));
        }
    }
    Ok(())
}

pub fn replay_mismatches(
    original: &EpisodeResult,
    replay: &EpisodeResult,
    start_action: usize,
    end_action: usize,
) -> Vec<String> {
    compare_steps(original, replay, start_action, end_action)
}

fn compare_steps(
    original: &EpisodeResult,
    replay: &EpisodeResult,
    start_action: usize,
    end_action: usize,
) -> Vec<String> {
    let original_steps = original
        .steps
        .iter()
        .map(|step| (step.action_index, step))
        .collect::<BTreeMap<_, _>>();
    let replay_steps = replay
        .steps
        .iter()
        .map(|step| (step.action_index, step))
        .collect::<BTreeMap<_, _>>();
    let mut mismatches = Vec::new();
    for index in start_action..end_action {
        let Some(expected) = original_steps.get(&index) else {
            mismatches.push(format!("action {index}: missing original step"));
            continue;
        };
        let Some(actual) = replay_steps.get(&index) else {
            mismatches.push(format!("action {index}: missing replay step"));
            continue;
        };
        compare_step(index, expected, actual, &mut mismatches);
    }
    mismatches
}

fn compare_step(
    index: usize,
    expected: &StepResult,
    actual: &StepResult,
    mismatches: &mut Vec<String>,
) {
    if expected.outcome != actual.outcome || expected.process_created != actual.process_created {
        mismatches.push(format!(
            "action {index}: outcome/process creation differs ({:?}/{:?} versus {:?}/{:?})",
            expected.outcome, expected.process_created, actual.outcome, actual.process_created
        ));
    }
    if normalized_effects(&expected.effects) != normalized_effects(&actual.effects) {
        mismatches.push(format!("action {index}: normalized effects differ"));
    }
    if error_kinds(expected) != error_kinds(actual) {
        mismatches.push(format!("action {index}: error kinds differ"));
    }
    match (&expected.coverage, &actual.coverage) {
        (None, None) => {}
        (Some(expected), Some(actual)) => {
            let expected = expected.as_standalone();
            let actual = actual.as_standalone();
            if normalized_coverage(&expected) != normalized_coverage(&actual) {
                mismatches.push(format!("action {index}: normalized coverage differs"));
            }
        }
        _ => mismatches.push(format!("action {index}: coverage presence differs")),
    }
}

fn normalized_effects(effects: &[EffectEvent]) -> Vec<EffectEvent> {
    effects
        .iter()
        .cloned()
        .map(|mut effect| {
            effect.episode_id = None;
            effect.step_id = None;
            effect.mapping_id = None;
            if effect.kind == crate::model::EffectKind::Process {
                effect.data_hex = None;
                effect.digest = None;
            }
            effect
        })
        .collect()
}

fn normalized_coverage(coverage: &CoverageSnapshot) -> serde_json::Value {
    serde_json::json!({
        "covered_blocks": coverage.covered_blocks,
        "unknown_overflow": coverage.unknown_overflow,
        "quality": coverage.quality,
        "error_kinds": coverage.errors.iter().map(|error| &error.kind).collect::<Vec<_>>(),
    })
}

fn error_kinds(step: &StepResult) -> Vec<&str> {
    step.errors
        .iter()
        .map(|error| error.kind.as_str())
        .collect()
}

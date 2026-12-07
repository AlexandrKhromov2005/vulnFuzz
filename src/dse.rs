use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    time::Duration,
};

use crate::{
    context_patch::context_patch_from_model,
    corpus::{Corpus, Novelty},
    episode::EpisodeRun,
    model::{
        AnalysisModel, ContractArtifact, DseAttempt, DseLimits, DseSource, DseTarget, EpisodeId,
        ErrorRecord, PatchOperation, SCHEMA_VERSION, SolverObservation, SolverResult, TestCase,
    },
    path_predicate::{PathCondition, variable},
    solver::Z3Solver,
    store::RunStore,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DseError(pub String);
impl Display for DseError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for DseError {}

pub trait ConcreteValidator {
    fn validate(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
    ) -> Result<EpisodeRun, DseError>;
}

pub struct DseRequest<'a> {
    pub scenario: &'a TestCase,
    pub model: &'a AnalysisModel,
    pub target: DseTarget,
    pub source: DseSource,
    pub condition: PathCondition,
    pub limits: DseLimits,
    pub unsupported_operations: Vec<String>,
    pub solver_name: String,
    pub solver_version: String,
    pub validation_episode_id: EpisodeId,
}

pub struct DseOutcome {
    pub attempt: DseAttempt,
    pub patched_scenario: Option<TestCase>,
    pub validation: Option<EpisodeRun>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DseRecordPhase {
    Candidate,
    Completed,
}

pub trait DseRecorder {
    fn record(
        &mut self,
        attempt: &DseAttempt,
        phase: DseRecordPhase,
        patched: Option<&TestCase>,
    ) -> Result<(), DseError>;
}

struct NoopRecorder;
impl DseRecorder for NoopRecorder {
    fn record(
        &mut self,
        _attempt: &DseAttempt,
        _phase: DseRecordPhase,
        _patched: Option<&TestCase>,
    ) -> Result<(), DseError> {
        Ok(())
    }
}

pub struct StoreDseRecorder<'a> {
    pub store: &'a RunStore,
    pub original: &'a TestCase,
    pub model: &'a AnalysisModel,
}
impl DseRecorder for StoreDseRecorder<'_> {
    fn record(
        &mut self,
        attempt: &DseAttempt,
        phase: DseRecordPhase,
        patched: Option<&TestCase>,
    ) -> Result<(), DseError> {
        match phase {
            DseRecordPhase::Candidate => self
                .store
                .save_dse_candidate(
                    self.original,
                    self.model,
                    attempt,
                    patched.ok_or_else(|| {
                        DseError("DSE candidate lacks its patched TestCase".to_owned())
                    })?,
                )
                .map(|_| ()),
            DseRecordPhase::Completed => self
                .store
                .save_dse_attempt(self.original, self.model, attempt)
                .map(|_| ()),
        }
        .map_err(|error| DseError(error.to_string()))
    }
}

pub fn run_dse_attempt(
    solver: &Z3Solver,
    validator: &mut dyn ConcreteValidator,
    request: DseRequest<'_>,
    attempt_id: crate::model::DseAttemptId,
) -> Result<DseOutcome, DseError> {
    run_dse_attempt_with_recorder(solver, validator, request, attempt_id, &mut NoopRecorder)
}

pub fn run_dse_attempt_with_recorder(
    solver: &Z3Solver,
    validator: &mut dyn ConcreteValidator,
    request: DseRequest<'_>,
    attempt_id: crate::model::DseAttemptId,
    recorder: &mut dyn DseRecorder,
) -> Result<DseOutcome, DseError> {
    if request.condition.sources.is_empty() {
        return Err(DseError(
            "independent concrete conditions are not symbolic DSE targets".to_owned(),
        ));
    }
    if request.model.block(&request.target.block_id).is_none()
        || request.source.scenario_id != request.scenario.scenario_id
        || request.source.analysis_revision != request.model.analysis_revision
    {
        return Err(DseError("foreign DSE target or source identity".to_owned()));
    }
    for source in &request.condition.sources {
        source
            .validate_against(request.scenario)
            .map_err(|error| DseError(error.to_string()))?;
    }
    let output = solver
        .solve(
            &request.condition,
            Duration::from_millis(request.limits.solver_timeout_ms),
        )
        .map_err(|error| DseError(error.to_string()))?;
    let solver_model: std::collections::BTreeMap<_, _> = output
        .model
        .iter()
        .map(|(source, value)| (variable(source), value.clone()))
        .collect();
    let mut errors = if output.diagnostic.is_empty() {
        Vec::new()
    } else {
        vec![ErrorRecord {
            kind: "solver_diagnostic".to_owned(),
            field: None,
            expected: None,
            actual: Some(output.diagnostic.clone()),
        }]
    };
    let mut patched_scenario = None;
    let mut context_patch = Vec::<PatchOperation>::new();
    let mut patched_scenario_id = None;
    let mut validation = None;
    let mut reached = false;
    let mut validation_episode_id = None;
    let stop_reason;
    if output.result == SolverResult::Sat {
        let (patched, patch) =
            context_patch_from_model(request.scenario, &request.condition.sources, &output.model)
                .map_err(DseError)?;
        patched_scenario_id = Some(patched.scenario_id.clone());
        context_patch = patch;
        let candidate = DseAttempt {
            schema_version: SCHEMA_VERSION.to_owned(),
            artifact: DseAttempt::ARTIFACT.to_owned(),
            dse_attempt_id: attempt_id.clone(),
            target: request.target.clone(),
            source: request.source.clone(),
            sources: request.condition.sources.iter().cloned().collect(),
            limits: request.limits.clone(),
            unsupported_operations: request.unsupported_operations.clone(),
            solver: SolverObservation {
                name: request.solver_name.clone(),
                version: request.solver_version.clone(),
                result: output.result,
                duration_ms: output.duration_ms,
                model: solver_model.clone(),
            },
            context_patch: context_patch.clone(),
            patched_scenario_id: patched_scenario_id.clone(),
            validation_episode_id: None,
            reached: false,
            stop_reason: "candidate_pending_concrete_validation".to_owned(),
            errors: errors.clone(),
        };
        candidate
            .validate()
            .map_err(|error| DseError(error.to_string()))?;
        candidate
            .validate_against(request.scenario, request.model)
            .map_err(|error| DseError(error.to_string()))?;
        recorder.record(&candidate, DseRecordPhase::Candidate, Some(&patched))?;
        let run = validator.validate(&patched, request.model, &request.validation_episode_id)?;
        if run.result.episode_id != request.validation_episode_id {
            return Err(DseError(
                "concrete validator returned a foreign EpisodeId".to_owned(),
            ));
        }
        run.result
            .validate_against(&patched, request.model)
            .map_err(|error| DseError(error.to_string()))?;
        reached = run
            .result
            .steps
            .iter()
            .filter(|step| step.step_id == request.source.step_id)
            .filter_map(|step| step.coverage.as_ref())
            .any(|coverage| coverage.as_standalone().reached(&request.target.block_id));
        stop_reason = if reached {
            "concrete_target_reached"
        } else {
            "sat_but_concrete_target_not_reached"
        }
        .to_owned();
        validation_episode_id = Some(request.validation_episode_id.clone());
        validation = Some(run);
        patched_scenario = Some(patched);
    } else {
        stop_reason = format!("solver_{:?}", output.result).to_lowercase();
    }
    let attempt = DseAttempt {
        schema_version: SCHEMA_VERSION.to_owned(),
        artifact: DseAttempt::ARTIFACT.to_owned(),
        dse_attempt_id: attempt_id,
        target: request.target,
        source: request.source,
        sources: request.condition.sources.iter().cloned().collect(),
        limits: request.limits,
        unsupported_operations: request.unsupported_operations,
        solver: SolverObservation {
            name: request.solver_name,
            version: request.solver_version,
            result: output.result,
            duration_ms: output.duration_ms,
            model: solver_model,
        },
        context_patch,
        patched_scenario_id,
        validation_episode_id,
        reached,
        stop_reason,
        errors: {
            if let Some(validation) = &validation {
                errors.extend(validation.result.errors.clone());
            }
            errors
        },
    };
    attempt
        .validate()
        .map_err(|error| DseError(error.to_string()))?;
    attempt
        .validate_against(request.scenario, request.model)
        .map_err(|error| DseError(error.to_string()))?;
    recorder.record(
        &attempt,
        DseRecordPhase::Completed,
        patched_scenario.as_ref(),
    )?;
    Ok(DseOutcome {
        attempt,
        patched_scenario,
        validation,
    })
}

pub fn integrate_dse_outcome(
    corpus: &mut Corpus,
    model: &AnalysisModel,
    outcome: &DseOutcome,
) -> Result<Option<Novelty>, DseError> {
    match (&outcome.patched_scenario, &outcome.validation) {
        (Some(scenario), Some(run)) => corpus
            .observe_dse(scenario, model, run, &outcome.attempt.dse_attempt_id)
            .map(Some)
            .map_err(|error| DseError(error.to_string())),
        (None, None) => Ok(None),
        _ => Err(DseError(
            "DSE outcome has incomplete concrete validation evidence".to_owned(),
        )),
    }
}

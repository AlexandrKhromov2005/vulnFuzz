use std::{sync::atomic::Ordering, time::Instant};

use crate::{
    agent::{ActionOutput, CapturedOutput, ProcessObservation, ProcessStatus},
    episode::{EpisodeBackend, EpisodeConfig, EpisodeError, EpisodeErrorKind, EpisodeRun},
    model::{
        Action, Attribution, ContractArtifact, EffectEvent, EffectKind, EpisodeResult, ErrorRecord,
        SCHEMA_VERSION, StepId, StepOutcome, StepResult, TestCase,
    },
};

#[derive(Debug)]
struct SpawnedProcess {
    process_ref: String,
    action_index: usize,
    step_id: StepId,
    finished: bool,
}

pub fn run_episode(
    backend: &mut dyn EpisodeBackend,
    scenario: &TestCase,
    config: &EpisodeConfig,
) -> Result<EpisodeRun, EpisodeError> {
    scenario
        .validate()
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Contract, error.to_string()))?;
    backend
        .backend()
        .validate_scenario(scenario)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Unsupported, error.to_string()))?;
    let step_ids = scenario
        .actions
        .iter()
        .enumerate()
        .map(|(index, _)| {
            let number = u64::try_from(index + 1)
                .map_err(|_| EpisodeError::new(EpisodeErrorKind::Contract, "too many actions"))?;
            format!("step-{number:016}").parse().map_err(|error| {
                EpisodeError::new(
                    EpisodeErrorKind::Contract,
                    format!("invalid StepId: {error}"),
                )
            })
        })
        .collect::<Result<Vec<StepId>, _>>()?;

    let started = Instant::now();
    let mut steps = Vec::with_capacity(scenario.actions.len());
    let mut spawned = Vec::new();
    let mut target_executions = 0;
    let mut outcome = StepOutcome::Completed;
    let mut episode_errors = Vec::new();
    let mut interrupted = false;

    for (index, action) in scenario.actions.iter().enumerate() {
        let step_started = Instant::now();
        if config.cancelled.load(Ordering::Relaxed) {
            outcome = StepOutcome::Cancelled;
            steps.push(step_result(
                scenario,
                index,
                &step_ids[index],
                step_started,
                StepOutcome::Cancelled,
            ));
            interrupted = true;
            break;
        }
        if started.elapsed() >= config.wall_timeout {
            outcome = StepOutcome::BackendError;
            let mut step = step_result(scenario, index, &step_ids[index], step_started, outcome);
            step.errors.push(error_record(
                "vm_timeout",
                "episode wall budget exhausted before action",
            ));
            episode_errors.extend(step.errors.clone());
            steps.push(step);
            interrupted = true;
            break;
        }

        match backend.execute(&config.episode_id, &step_ids[index], index, action) {
            Ok(output) => {
                if !output_matches(action, &output) {
                    let error = EpisodeError::new(
                        EpisodeErrorKind::Backend,
                        "backend returned an output that does not match the action",
                    );
                    outcome = error.kind.outcome();
                    let mut step =
                        step_result(scenario, index, &step_ids[index], step_started, outcome);
                    step.process_created =
                        matches!(action, Action::SpawnProcess { .. }).then_some(false);
                    step.errors
                        .push(error_record(error.kind.name(), error.message));
                    episode_errors.extend(step.errors.clone());
                    steps.push(step);
                    interrupted = true;
                    break;
                }
                let mut step = step_result(
                    scenario,
                    index,
                    &step_ids[index],
                    step_started,
                    StepOutcome::Completed,
                );
                if let ActionOutput::WriteFile { digest, .. } = &output {
                    step.effects.push(EffectEvent {
                        kind: EffectKind::FileWrite,
                        attribution: Attribution::Confirmed,
                        episode_id: Some(config.episode_id.clone()),
                        step_id: Some(step_ids[index].clone()),
                        mapping_id: None,
                        data_hex: None,
                        digest: Some(digest.clone()),
                        truncated: false,
                    });
                }
                if let Action::SpawnProcess { process_ref, .. } = action {
                    step.process_created = Some(true);
                    target_executions += 1;
                    spawned.push(SpawnedProcess {
                        process_ref: process_ref.clone(),
                        action_index: index,
                        step_id: step_ids[index].clone(),
                        finished: false,
                    });
                }
                steps.push(step);
            }
            Err(error) => {
                outcome = error.kind.outcome();
                let mut step =
                    step_result(scenario, index, &step_ids[index], step_started, outcome);
                step.process_created =
                    matches!(action, Action::SpawnProcess { .. }).then_some(false);
                step.errors
                    .push(error_record(error.kind.name(), error.message));
                episode_errors.extend(step.errors.clone());
                steps.push(step);
                interrupted = true;
                break;
            }
        }
    }

    if interrupted {
        add_not_started(scenario, &step_ids, &mut steps);
        let cleanup_outcome = if outcome == StepOutcome::Cancelled {
            StepOutcome::Cancelled
        } else {
            outcome
        };
        let cleanup = terminate_all(backend, config, &mut spawned, &mut steps, cleanup_outcome);
        if let Some(error) = cleanup.error {
            outcome = error.kind.outcome();
            episode_errors.push(error_record(error.kind.name(), error.message));
        }
        episode_errors.extend(cleanup.errors);
    } else {
        for process_index in 0..spawned.len() {
            if spawned[process_index].finished {
                continue;
            }
            let process = &spawned[process_index];
            let step_id = process.step_id.clone();
            let action_index = process.action_index;
            let process_ref = process.process_ref.clone();
            if config.cancelled.load(Ordering::Relaxed) {
                let cleanup = terminate_all(
                    backend,
                    config,
                    &mut spawned,
                    &mut steps,
                    StepOutcome::Cancelled,
                );
                outcome = StepOutcome::Cancelled;
                if let Some(error) = cleanup.error {
                    outcome = error.kind.outcome();
                    episode_errors.push(error_record(error.kind.name(), error.message));
                }
                episode_errors.extend(cleanup.errors);
                break;
            }
            let remaining = config.wall_timeout.saturating_sub(started.elapsed());
            let timeout = config.process_timeout.min(remaining);
            match backend.wait_process(
                &config.episode_id,
                &step_id,
                action_index,
                &process_ref,
                timeout,
            ) {
                Ok(wait)
                    if wait.process.status == ProcessStatus::Running
                        || wait.process.process_ref != process_ref =>
                {
                    let message = if wait.process.status == ProcessStatus::Running {
                        "backend returned a running process from a completed wait".to_owned()
                    } else {
                        format!(
                            "backend returned process {:?} while waiting for {process_ref:?}",
                            wait.process.process_ref
                        )
                    };
                    let error = EpisodeError::new(EpisodeErrorKind::Backend, message);
                    outcome = error.kind.outcome();
                    let step = &mut steps[action_index];
                    step.outcome = outcome;
                    step.errors
                        .push(error_record(error.kind.name(), error.message));
                    episode_errors.extend(step.errors.clone());
                    let cleanup = terminate_all(backend, config, &mut spawned, &mut steps, outcome);
                    if let Some(error) = cleanup.error {
                        outcome = error.kind.outcome();
                        episode_errors.push(error_record(error.kind.name(), error.message));
                    }
                    episode_errors.extend(cleanup.errors);
                    break;
                }
                Ok(wait) => {
                    let step = &mut steps[action_index];
                    step.outcome = wait_outcome(wait.timed_out, wait.process.status);
                    step.effects.extend(output_effects(
                        &config.episode_id,
                        &step_id,
                        &wait.process,
                    ));
                    if wait.timed_out {
                        episode_errors.push(error_record(
                            "target_timeout",
                            format!("process {process_ref:?} exceeded its execution budget"),
                        ));
                    }
                    note_target_outcome(&mut outcome, step.outcome);
                    spawned[process_index].finished = true;
                }
                Err(error) => {
                    outcome = error.kind.outcome();
                    let step = &mut steps[action_index];
                    step.outcome = outcome;
                    step.errors
                        .push(error_record(error.kind.name(), error.message));
                    episode_errors.extend(step.errors.clone());
                    let cleanup = terminate_all(backend, config, &mut spawned, &mut steps, outcome);
                    if let Some(error) = cleanup.error {
                        outcome = error.kind.outcome();
                        episode_errors.push(error_record(error.kind.name(), error.message));
                    }
                    episode_errors.extend(cleanup.errors);
                    break;
                }
            }
        }
    }

    Ok(EpisodeRun {
        result: EpisodeResult {
            schema_version: SCHEMA_VERSION.to_owned(),
            artifact: EpisodeResult::ARTIFACT.to_owned(),
            episode_id: config.episode_id.clone(),
            scenario_id: scenario.scenario_id.clone(),
            backend: backend.backend(),
            qemu_sha256: config.qemu_sha256.clone(),
            agent_sha256: config.agent_sha256.clone(),
            outcome,
            steps,
            state_nodes: Vec::new(),
            errors: episode_errors,
        },
        vm_episodes: 1,
        target_executions,
    })
}

struct CleanupResult {
    error: Option<EpisodeError>,
    errors: Vec<ErrorRecord>,
}

fn terminate_all(
    backend: &mut dyn EpisodeBackend,
    config: &EpisodeConfig,
    spawned: &mut [SpawnedProcess],
    steps: &mut [StepResult],
    cleanup_outcome: StepOutcome,
) -> CleanupResult {
    let mut first_error = None;
    let mut errors = Vec::new();
    for process in spawned.iter_mut().filter(|process| !process.finished) {
        match backend.terminate_process(
            &config.episode_id,
            &process.step_id,
            process.action_index,
            &process.process_ref,
        ) {
            Ok(observation)
                if observation.status == ProcessStatus::Running
                    || observation.process_ref != process.process_ref =>
            {
                let message = if observation.status == ProcessStatus::Running {
                    "backend left the process running after cleanup".to_owned()
                } else {
                    format!(
                        "backend returned process {:?} while cleaning up {:?}",
                        observation.process_ref, process.process_ref
                    )
                };
                let error = EpisodeError::new(EpisodeErrorKind::Backend, message);
                let record = error_record(
                    error.kind.name(),
                    format!(
                        "cleanup of {:?} failed: {}",
                        process.process_ref, error.message
                    ),
                );
                steps[process.action_index].errors.push(record.clone());
                errors.push(record);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            Ok(observation) => {
                let step = &mut steps[process.action_index];
                step.outcome = cleanup_outcome;
                step.effects.extend(output_effects(
                    &config.episode_id,
                    &process.step_id,
                    &observation,
                ));
                process.finished = true;
            }
            Err(error) => {
                let record = error_record(
                    error.kind.name(),
                    format!(
                        "cleanup of {:?} failed: {}",
                        process.process_ref, error.message
                    ),
                );
                steps[process.action_index].errors.push(record.clone());
                errors.push(record);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    CleanupResult {
        error: first_error,
        errors,
    }
}

fn output_matches(action: &Action, output: &ActionOutput) -> bool {
    match (action, output) {
        (
            Action::WriteFile {
                action_id,
                data_hex,
                ..
            },
            ActionOutput::WriteFile {
                action_id: output_id,
                bytes_written,
                ..
            },
        ) => action_id == output_id && data_hex.len() == *bytes_written,
        (
            Action::SetEnv { action_id, .. },
            ActionOutput::SetEnv {
                action_id: output_id,
            },
        ) => action_id == output_id,
        (
            Action::SpawnProcess {
                action_id,
                process_ref,
                ..
            },
            ActionOutput::SpawnProcess {
                action_id: output_id,
                process,
            },
        ) => {
            action_id == output_id
                && process_ref == &process.process_ref
                && process.identity.pid != 0
                && process.identity.start_generation != 0
        }
        (
            Action::WriteStdin {
                action_id,
                process_ref,
                data_hex,
                close_after,
            },
            ActionOutput::WriteStdin {
                action_id: output_id,
                process_ref: output_ref,
                bytes_written,
                closed,
            },
        ) => {
            action_id == output_id
                && process_ref == output_ref
                && data_hex.len() == *bytes_written
                && close_after == closed
        }
        (
            Action::Checkpoint { action_id, label },
            ActionOutput::Checkpoint {
                action_id: output_id,
                label: output_label,
            },
        ) => action_id == output_id && label == output_label,
        (Action::AdvanceClock { .. }, _) => false,
        _ => false,
    }
}

fn wait_outcome(timed_out: bool, status: ProcessStatus) -> StepOutcome {
    if timed_out {
        return StepOutcome::TimedOut;
    }
    match status {
        ProcessStatus::Running => StepOutcome::BackendError,
        ProcessStatus::Exited { code } => StepOutcome::Exited(code),
        ProcessStatus::Signaled { signal } => StepOutcome::Signaled(signal),
    }
}

fn note_target_outcome(overall: &mut StepOutcome, candidate: StepOutcome) {
    if *overall == StepOutcome::Completed
        && candidate != StepOutcome::Completed
        && candidate != StepOutcome::Exited(0)
    {
        *overall = candidate;
    }
}

fn output_effects(
    episode_id: &crate::model::EpisodeId,
    step_id: &StepId,
    process: &ProcessObservation,
) -> Vec<EffectEvent> {
    [
        (EffectKind::Stdout, &process.stdout),
        (EffectKind::Stderr, &process.stderr),
    ]
    .into_iter()
    .filter(|(_, output)| output.total_bytes != 0 || output.truncated)
    .map(|(kind, output)| captured_effect(episode_id, step_id, kind, output))
    .collect()
}

fn captured_effect(
    episode_id: &crate::model::EpisodeId,
    step_id: &StepId,
    kind: EffectKind,
    output: &CapturedOutput,
) -> EffectEvent {
    EffectEvent {
        kind,
        attribution: Attribution::Confirmed,
        episode_id: Some(episode_id.clone()),
        step_id: Some(step_id.clone()),
        mapping_id: None,
        data_hex: Some(output.data_hex.clone()),
        digest: None,
        truncated: output.truncated || !output.complete,
    }
}

fn step_result(
    scenario: &TestCase,
    action_index: usize,
    step_id: &StepId,
    started: Instant,
    outcome: StepOutcome,
) -> StepResult {
    StepResult {
        step_id: step_id.clone(),
        action_index,
        action_id: scenario.actions[action_index].action_id().to_owned(),
        duration_ms: started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
        process_created: None,
        outcome,
        coverage: None,
        mapping: None,
        effects: Vec::new(),
        errors: Vec::new(),
    }
}

fn add_not_started(scenario: &TestCase, step_ids: &[StepId], steps: &mut Vec<StepResult>) {
    let started = Instant::now();
    for (index, step_id) in step_ids.iter().enumerate().skip(steps.len()) {
        steps.push(step_result(
            scenario,
            index,
            step_id,
            started,
            StepOutcome::NotStarted,
        ));
    }
}

fn error_record(kind: &str, actual: impl Into<String>) -> ErrorRecord {
    ErrorRecord {
        kind: kind.to_owned(),
        field: None,
        expected: None,
        actual: Some(actual.into()),
    }
}

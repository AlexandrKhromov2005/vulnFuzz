use std::{sync::atomic::Ordering, time::Instant};

use crate::{
    agent::{ActionOutput, ProcessObservation, ProcessStatus},
    effects::{EffectCapture, EffectLimits, EffectOrigin, RawEffectObservation, normalize_effects},
    episode::{
        EpisodeBackend, EpisodeConfig, EpisodeError, EpisodeErrorKind, EpisodeRun, ExecutionOptions,
    },
    model::{
        Action, Attribution, ContractArtifact, EffectEvent, EffectKind, EpisodeResult, ErrorRecord,
        SCHEMA_VERSION, StepId, StepOutcome, StepResult, TestCase,
    },
    state_graph::checkpoint_node,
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
    let options = ExecutionOptions::initial(scenario, scenario.actions.len());
    run_episode_with_options(backend, scenario, config, options)
}

pub(crate) fn run_episode_with_options(
    backend: &mut dyn EpisodeBackend,
    scenario: &TestCase,
    config: &EpisodeConfig,
    options: ExecutionOptions,
) -> Result<EpisodeRun, EpisodeError> {
    scenario
        .validate()
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Contract, error.to_string()))?;
    backend
        .backend()
        .validate_scenario(scenario)
        .map_err(|error| EpisodeError::new(EpisodeErrorKind::Unsupported, error.to_string()))?;
    if options.start_action > options.end_action || options.end_action > scenario.actions.len() {
        return Err(EpisodeError::new(
            EpisodeErrorKind::Contract,
            "invalid scenario execution range",
        ));
    }
    backend.begin_scenario(scenario, options.start_action)?;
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
    let mut steps = Vec::with_capacity(options.end_action - options.start_action);
    let mut state_nodes = Vec::new();
    let mut spawned = Vec::new();
    let mut target_executions = 0;
    let mut outcome = StepOutcome::Completed;
    let mut episode_errors = Vec::new();
    let mut interrupted = false;

    for (index, action) in scenario
        .actions
        .iter()
        .enumerate()
        .take(options.end_action)
        .skip(options.start_action)
    {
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
                if !output_matches(action, &output)
                    || (options.record_states
                        && matches!(
                            &output,
                            ActionOutput::Checkpoint {
                                snapshot_id: None,
                                ..
                            }
                        ))
                {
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
                if let ActionOutput::AdvanceClock {
                    virtual_time_ns, ..
                } = &output
                {
                    step.effects.push(EffectEvent {
                        kind: EffectKind::Clock,
                        attribution: Attribution::Confirmed,
                        episode_id: Some(config.episode_id.clone()),
                        step_id: Some(step_ids[index].clone()),
                        mapping_id: None,
                        data_hex: Some(virtual_time_ns.0.to_le_bytes().to_vec().into()),
                        digest: None,
                        truncated: false,
                    });
                }
                if let ActionOutput::SpawnProcess { process, .. } = &output {
                    let mut data = process.identity.pid.to_le_bytes().to_vec();
                    data.extend_from_slice(&process.identity.start_generation.to_le_bytes());
                    step.effects.push(EffectEvent {
                        kind: EffectKind::Process,
                        attribution: Attribution::Confirmed,
                        episode_id: Some(config.episode_id.clone()),
                        step_id: Some(step_ids[index].clone()),
                        mapping_id: None,
                        data_hex: Some(data.into()),
                        digest: None,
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
                if options.record_states && matches!(action, Action::Checkpoint { .. }) {
                    let parent = state_nodes
                        .last()
                        .map(|node: &crate::model::StateNode| node.state_id.clone())
                        .unwrap_or_else(|| options.parent_state.clone());
                    match checkpoint_node(
                        scenario,
                        &config.episode_id,
                        &options.analysis_revision,
                        &parent,
                        &steps,
                        &output,
                    ) {
                        Ok(node) => state_nodes.push(node),
                        Err(error) => {
                            outcome = StepOutcome::BackendError;
                            let step = steps.last_mut().expect("checkpoint step was just pushed");
                            step.outcome = outcome;
                            step.errors
                                .push(error_record("backend_error", error.to_string()));
                            episode_errors.extend(step.errors.clone());
                            interrupted = true;
                            break;
                        }
                    }
                }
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
        let next_action = options.start_action + steps.len();
        add_not_started(
            scenario,
            &step_ids,
            &mut steps,
            next_action,
            options.end_action,
        );
        let cleanup_outcome = if outcome == StepOutcome::Cancelled {
            StepOutcome::Cancelled
        } else {
            outcome
        };
        let cleanup = terminate_all(
            backend,
            config,
            &mut spawned,
            &mut steps,
            options.start_action,
            cleanup_outcome,
        );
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
                    options.start_action,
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
                    let step = &mut steps[action_index - options.start_action];
                    step.outcome = outcome;
                    step.errors
                        .push(error_record(error.kind.name(), error.message));
                    episode_errors.extend(step.errors.clone());
                    let cleanup = terminate_all(
                        backend,
                        config,
                        &mut spawned,
                        &mut steps,
                        options.start_action,
                        outcome,
                    );
                    if let Some(error) = cleanup.error {
                        outcome = error.kind.outcome();
                        episode_errors.push(error_record(error.kind.name(), error.message));
                    }
                    episode_errors.extend(cleanup.errors);
                    break;
                }
                Ok(wait) => {
                    let step = &mut steps[action_index - options.start_action];
                    step.outcome = wait_outcome(wait.timed_out, wait.process.status);
                    let effects = match output_effects(&config.episode_id, &step_id, &wait.process)
                    {
                        Ok(effects) => effects,
                        Err(error) => {
                            outcome = error.kind.outcome();
                            step.outcome = outcome;
                            step.errors
                                .push(error_record(error.kind.name(), error.message));
                            episode_errors.extend(step.errors.clone());
                            let cleanup = terminate_all(
                                backend,
                                config,
                                &mut spawned,
                                &mut steps,
                                options.start_action,
                                outcome,
                            );
                            if let Some(error) = cleanup.error {
                                outcome = error.kind.outcome();
                                episode_errors.push(error_record(error.kind.name(), error.message));
                            }
                            episode_errors.extend(cleanup.errors);
                            break;
                        }
                    };
                    step.effects.extend(effects);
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
                    let step = &mut steps[action_index - options.start_action];
                    step.outcome = outcome;
                    step.errors
                        .push(error_record(error.kind.name(), error.message));
                    episode_errors.extend(step.errors.clone());
                    let cleanup = terminate_all(
                        backend,
                        config,
                        &mut spawned,
                        &mut steps,
                        options.start_action,
                        outcome,
                    );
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
            state_nodes,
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
    first_action_index: usize,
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
                steps[process.action_index - first_action_index]
                    .errors
                    .push(record.clone());
                errors.push(record);
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            Ok(observation) => {
                let step = &mut steps[process.action_index - first_action_index];
                step.outcome = cleanup_outcome;
                match output_effects(&config.episode_id, &process.step_id, &observation) {
                    Ok(effects) => step.effects.extend(effects),
                    Err(error) => {
                        let record = error_record(
                            error.kind.name(),
                            format!(
                                "effect normalization failed during cleanup: {}",
                                error.message
                            ),
                        );
                        step.errors.push(record.clone());
                        errors.push(record);
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                    }
                }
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
                steps[process.action_index - first_action_index]
                    .errors
                    .push(record.clone());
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
                && *bytes_written <= data_hex.len()
                && (*closed || !*close_after)
        }
        (
            Action::Checkpoint { action_id, label },
            ActionOutput::Checkpoint {
                action_id: output_id,
                label: output_label,
                ..
            },
        ) => action_id == output_id && label == output_label,
        (
            Action::AdvanceClock {
                action_id,
                delta_ns,
            },
            ActionOutput::AdvanceClock {
                action_id: output_id,
                delta_ns: output_delta,
                ..
            },
        ) => action_id == output_id && delta_ns == output_delta,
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
) -> Result<Vec<EffectEvent>, EpisodeError> {
    let mut observations = Vec::new();
    for (kind, output) in [
        (EffectKind::Stdout, &process.stdout),
        (EffectKind::Stderr, &process.stderr),
    ] {
        if output.total_bytes == 0 && !output.truncated {
            continue;
        }
        if let Some(error) = &output.error {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                format!("agent output capture failed: {error}"),
            ));
        }
        observations.push(RawEffectObservation {
            episode_id: episode_id.clone(),
            step_id: step_id.clone(),
            kind,
            origin: EffectOrigin::TargetProcess(process.identity.clone()),
            capture: EffectCapture {
                data: output.data_hex.as_bytes().to_vec(),
                total_bytes: output.total_bytes,
                complete: output.complete,
                full_digest: Some(output.digest.clone()),
            },
            unsupported_reason: None,
        });
    }
    let terminal = match process.status {
        ProcessStatus::Exited { code } => Some((EffectKind::Exit, code.to_le_bytes().to_vec())),
        ProcessStatus::Signaled { signal } => {
            Some((EffectKind::Signal, signal.to_le_bytes().to_vec()))
        }
        ProcessStatus::Running => None,
    };
    if let Some((kind, data)) = terminal {
        observations.push(RawEffectObservation {
            episode_id: episode_id.clone(),
            step_id: step_id.clone(),
            kind,
            origin: EffectOrigin::TargetProcess(process.identity.clone()),
            capture: EffectCapture::complete(data),
            unsupported_reason: None,
        });
    }
    normalize_effects(
        &observations,
        episode_id,
        step_id,
        Some(&process.identity),
        None,
        &EffectLimits::default(),
    )
    .map(|normalized| normalized.events)
    .map_err(|error| EpisodeError::new(EpisodeErrorKind::Backend, error.to_string()))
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

fn add_not_started(
    scenario: &TestCase,
    step_ids: &[StepId],
    steps: &mut Vec<StepResult>,
    start: usize,
    end: usize,
) {
    let started = Instant::now();
    for (index, step_id) in step_ids.iter().enumerate().take(end).skip(start) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HexBytes;

    #[test]
    fn write_stdin_output_accepts_early_close_but_rejects_overwrite() {
        fn action(close_after: bool) -> Action {
            Action::WriteStdin {
                action_id: "stdin".to_owned(),
                process_ref: "main".to_owned(),
                data_hex: HexBytes::from(b"abc".to_vec()),
                close_after,
            }
        }
        fn output(bytes_written: usize, closed: bool) -> ActionOutput {
            ActionOutput::WriteStdin {
                action_id: "stdin".to_owned(),
                process_ref: "main".to_owned(),
                bytes_written,
                closed,
            }
        }

        assert!(output_matches(&action(false), &output(0, true)));
        assert!(output_matches(&action(true), &output(3, true)));
        assert!(!output_matches(&action(false), &output(4, true)));
        assert!(!output_matches(&action(true), &output(3, false)));
    }
}

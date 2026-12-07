use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64},
    },
    time::Duration,
};

use sha2::{Digest as _, Sha256 as Sha256Hasher};

use crate::{
    agent::{ActionOutput, ProcessObservation},
    backend::qemu_system::{QemuSystemTraceConfig, QemuSystemVm, QemuSystemVmConfig},
    coverage::{
        CoverageRequest, ParsedCoverageStream, bind_mapping_to_execution, normalize_coverage,
        parse_coverage_stream,
    },
    dse::{ConcreteValidator, DseError},
    episode::{EpisodeConfig, EpisodeRun, ExecutionOptions},
    loader::{CodeImage, vF_load},
    mapping::{MappingSpec, MappingTracker},
    model::{
        Action, AddressSpaceIdentity, AnalysisModel, BinaryId, ContractArtifact,
        EmbeddedCoverageSnapshot, EpisodeId, EpisodeResult, HexU64, MappingRecord, Sha256, StepId,
        StepOutcome, TestCase,
    },
    runner::{run_episode, run_episode_with_options},
    state_graph::checkpoint_node,
    trace::{ParsedTrace, parse_trace_stream},
};

static NEXT_VM_ROOT: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct CoveragePipelineError(String);

impl Display for CoveragePipelineError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for CoveragePipelineError {}

#[derive(Debug, Clone)]
pub struct SpawnCoverage {
    pub action_index: usize,
    pub step_id: StepId,
    pub process: ProcessObservation,
}

pub fn attach_system_coverage(
    image: &CodeImage,
    scenario: &TestCase,
    model: &crate::model::AnalysisModel,
    episode: &mut EpisodeResult,
    stream: &ParsedCoverageStream,
    spawns: &[SpawnCoverage],
) -> Result<usize, CoveragePipelineError> {
    let mut tracker = MappingTracker::new();
    let mut bound = Vec::new();
    for (generation, spawn) in spawns.iter().enumerate() {
        let step = episode
            .steps
            .iter()
            .find(|step| step.action_index == spawn.action_index)
            .ok_or_else(|| {
                CoveragePipelineError(
                    "spawn coverage action index is outside episode steps".to_owned(),
                )
            })?;
        if step.step_id != spawn.step_id
            || !matches!(
                scenario.actions.get(spawn.action_index),
                Some(crate::model::Action::SpawnProcess { process_ref, .. })
                    if process_ref == &spawn.process.process_ref
            )
        {
            return Err(CoveragePipelineError(
                "spawn coverage identity does not match its action".to_owned(),
            ));
        }
        let binary_id = spawn
            .process
            .executable_sha256
            .as_str()
            .parse()
            .map_err(|error| {
                CoveragePipelineError(format!("invalid target BinaryId from agent: {error}"))
            })?;
        if binary_id != model.binary_id {
            return Err(CoveragePipelineError(
                "spawned executable and AnalysisModel BinaryIds differ".to_owned(),
            ));
        }
        let mut mapping = tracker
            .observe(
                MappingSpec {
                    image,
                    binary_id,
                    target_path: scenario.target.path.as_bytes().to_vec(),
                    address_space: AddressSpaceIdentity {
                        cr3: HexU64(0),
                        generation: (generation + 1) as u64,
                        asid: None,
                    },
                },
                spawn.step_id.clone(),
                &spawn.process,
            )
            .map_err(|error| CoveragePipelineError(error.to_string()))?;
        bind_mapping_to_execution(&mut mapping, image, stream)
            .map_err(|error| CoveragePipelineError(error.to_string()))?;
        bound.push((spawn, mapping));
    }

    let mut snapshots = Vec::new();
    for (spawn, mapping) in &bound {
        let snapshot = normalize_coverage(CoverageRequest {
            episode_id: episode.episode_id.clone(),
            step_id: spawn.step_id.clone(),
            model,
            mapping,
            executed_pcs: &stream.pcs_for_cr3(mapping.address_space.cr3),
            quality: stream.quality,
            errors: stream.errors.clone(),
            unknown_overflow: stream.unknown_overflow,
        });
        snapshots.push((spawn.action_index, mapping.clone(), snapshot));
    }
    for (action_index, mapping, snapshot) in &snapshots {
        let step = episode
            .steps
            .iter_mut()
            .find(|step| step.action_index == *action_index)
            .expect("indexes were validated");
        step.mapping = Some(mapping.clone());
        step.coverage = Some(EmbeddedCoverageSnapshot {
            episode_id: snapshot.episode_id.clone(),
            step_id: snapshot.step_id.clone(),
            binary_id: snapshot.binary_id.clone(),
            mapping_id: snapshot.mapping_id.clone(),
            analysis_revision: snapshot.analysis_revision.clone(),
            covered_blocks: snapshot.covered_blocks.clone(),
            unmapped_guest_vas: snapshot.unmapped_guest_vas.clone(),
            unknown_overflow: snapshot.unknown_overflow,
            quality: snapshot.quality,
            errors: snapshot.errors.clone(),
        });
    }
    Ok(snapshots.len())
}

#[derive(Debug)]
pub struct SystemPipelineError(String);

impl Display for SystemPipelineError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for SystemPipelineError {}

#[derive(Debug)]
pub struct SystemExecution {
    pub run: EpisodeRun,
    pub trace: Option<ParsedTrace>,
    pub raw_coverage: Vec<u8>,
    pub raw_coverage_segments: Vec<Vec<u8>>,
    pub raw_trace: Option<Vec<u8>>,
}

#[derive(Debug)]
pub struct QemuSystemExecutor {
    base: QemuSystemVmConfig,
    vm_root: PathBuf,
    image: CodeImage,
    binary_id: BinaryId,
    coverage_plugin: PathBuf,
    trace_plugin: Option<PathBuf>,
    timeout: Duration,
    qemu_sha256: Sha256,
    agent_sha256: Sha256,
}

impl QemuSystemExecutor {
    pub fn new(
        base: QemuSystemVmConfig,
        target: impl AsRef<Path>,
        coverage_plugin: impl Into<PathBuf>,
        trace_plugin: Option<PathBuf>,
        timeout: Duration,
        qemu_sha256: Sha256,
        agent_sha256: Sha256,
    ) -> Result<Self, SystemPipelineError> {
        if timeout.is_zero() {
            return Err(SystemPipelineError(
                "qemu-system episode timeout must be positive".to_owned(),
            ));
        }
        let image = vF_load(target.as_ref())
            .map_err(|error| SystemPipelineError(format!("cannot load VM target: {error}")))?;
        let target_bytes = fs::read(target.as_ref())
            .map_err(|error| SystemPipelineError(format!("cannot read VM target: {error}")))?;
        let encoded = Sha256Hasher::digest(&target_bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let binary_id = format!("sha256:{encoded}")
            .parse()
            .map_err(|error: crate::model::ContractError| SystemPipelineError(error.to_string()))?;
        let vm_root = std::env::temp_dir().join(format!(
            "vfq-{}-{}",
            std::process::id(),
            NEXT_VM_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        Ok(Self {
            base,
            vm_root,
            image,
            binary_id,
            coverage_plugin: coverage_plugin.into(),
            trace_plugin,
            timeout,
            qemu_sha256,
            agent_sha256,
        })
    }

    pub fn artifact_directory(&self, episode_id: &EpisodeId) -> PathBuf {
        self.base
            .work_directory
            .join("artifacts")
            .join(episode_id.as_str())
    }

    pub fn execute(
        &self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
    ) -> Result<SystemExecution, SystemPipelineError> {
        self.execute_inner(scenario, model, episode_id, None)
    }

    pub fn execute_traced(
        &self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
        source_step_id: &StepId,
        trace_mapping: &MappingRecord,
    ) -> Result<SystemExecution, SystemPipelineError> {
        if trace_mapping.binary_id != model.binary_id || trace_mapping.address_space.cr3.0 == 0 {
            return Err(SystemPipelineError(
                "system trace mapping has the wrong BinaryId or no CR3".to_owned(),
            ));
        }
        self.execute_inner(
            scenario,
            model,
            episode_id,
            Some((source_step_id, trace_mapping)),
        )
    }

    fn execute_inner(
        &self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
        trace_request: Option<(&StepId, &MappingRecord)>,
    ) -> Result<SystemExecution, SystemPipelineError> {
        scenario
            .validate()
            .map_err(|error| SystemPipelineError(error.to_string()))?;
        model
            .validate()
            .map_err(|error| SystemPipelineError(error.to_string()))?;
        if model.binary_id != self.binary_id {
            return Err(SystemPipelineError(
                "VM target and AnalysisModel BinaryIds differ".to_owned(),
            ));
        }
        if scenario
            .actions
            .iter()
            .any(|action| matches!(action, Action::Checkpoint { .. }))
        {
            return self.execute_checkpointed(scenario, model, episode_id, trace_request);
        }
        let artifacts = self.artifact_directory(episode_id);
        fs::create_dir_all(artifacts.parent().expect("artifact parent exists"))
            .map_err(|error| SystemPipelineError(error.to_string()))?;
        fs::create_dir(&artifacts).map_err(|error| {
            SystemPipelineError(format!(
                "cannot create fresh VM artifact directory {}: {error}",
                artifacts.display()
            ))
        })?;
        let coverage_output = artifacts.join("coverage.bin");
        let mut config = self.base.clone();
        config.work_directory = self.vm_root.join("vm").join(episode_id.as_str());
        config.coverage_plugin = Some(self.coverage_plugin.clone());
        config.coverage_output = Some(coverage_output);
        config.trace = match trace_request {
            Some((_, mapping)) => {
                let plugin = self.trace_plugin.clone().ok_or_else(|| {
                    SystemPipelineError("system trace plugin was not configured".to_owned())
                })?;
                let start = mapping
                    .executable_ranges
                    .iter()
                    .map(|range| range.guest_start.0)
                    .min()
                    .ok_or_else(|| {
                        SystemPipelineError("system trace mapping has no code ranges".to_owned())
                    })?;
                let end = mapping
                    .executable_ranges
                    .iter()
                    .map(|range| range.guest_end.0)
                    .max()
                    .expect("nonempty mapping ranges");
                Some(QemuSystemTraceConfig {
                    plugin,
                    output: artifacts.join("trace.bin"),
                    start,
                    end,
                    cr3: 0,
                })
            }
            None => None,
        };
        config.diagnostics_output = Some(artifacts.join("qemu.stderr"));
        let mut vm = QemuSystemVm::start(config)
            .map_err(|error| SystemPipelineError(format!("cannot start QEMU VM: {error}")))?;
        if self.base.restore_snapshot.is_some()
            && let Err(error) = vm.backend_mut().restore_initial(scenario)
        {
            let _ = vm.kill();
            return Err(SystemPipelineError(error.to_string()));
        }
        let episode_config = EpisodeConfig {
            episode_id: episode_id.clone(),
            qemu_sha256: self.qemu_sha256.clone(),
            agent_sha256: self.agent_sha256.clone(),
            wall_timeout: self.timeout.saturating_add(Duration::from_secs(30)),
            process_timeout: self.timeout,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let execution = run_episode(vm.backend_mut(), scenario, &episode_config);
        let (run, spawns) = match execution {
            Ok(run) => {
                let spawns = collect_system_spawns(vm.backend_mut(), scenario, &run.result);
                match spawns {
                    Ok(spawns) => (run, spawns),
                    Err(error) => {
                        let _ = vm.kill();
                        return Err(error);
                    }
                }
            }
            Err(error) => {
                let _ = vm.kill();
                return Err(SystemPipelineError(error.to_string()));
            }
        };
        let trace_output = vm.trace_path();
        let coverage_output = vm.coverage_path().expect("coverage was configured");
        vm.finish()
            .map_err(|error| SystemPipelineError(format!("cannot finish QEMU VM: {error}")))?;
        let raw_coverage = fs::read(&coverage_output).map_err(|error| {
            SystemPipelineError(format!("cannot read system coverage: {error}"))
        })?;
        let stream = parse_coverage_stream(&raw_coverage);
        let mut run = run;
        attach_system_coverage(
            &self.image,
            scenario,
            model,
            &mut run.result,
            &stream,
            &spawns,
        )
        .map_err(|error| SystemPipelineError(error.to_string()))?;
        let raw_trace = match trace_output {
            Some(path) => Some(
                fs::read(path)
                    .map_err(|error| SystemPipelineError(format!("cannot read trace: {error}")))?,
            ),
            None => None,
        };
        let trace = raw_trace.as_deref().map(parse_trace_stream);
        if let Some((source_step_id, expected)) = trace_request {
            let observed = run
                .result
                .steps
                .iter()
                .find(|step| step.step_id == *source_step_id)
                .and_then(|step| step.mapping.as_ref())
                .ok_or_else(|| {
                    SystemPipelineError("traced source step has no observed mapping".to_owned())
                })?;
            if observed.binary_id != expected.binary_id
                || observed.load_bias != expected.load_bias
                || observed.address_space.cr3.0 == 0
                || observed.executable_ranges != expected.executable_ranges
            {
                return Err(SystemPipelineError(format!(
                    "trace mapping changed between the baseline and traced VM runs: expected bias={} cr3={} ranges={:?}; observed bias={} cr3={} ranges={:?}",
                    expected.load_bias,
                    expected.address_space.cr3,
                    expected.executable_ranges,
                    observed.load_bias,
                    observed.address_space.cr3,
                    observed.executable_ranges
                )));
            }
        }
        run.result
            .validate_against(scenario, model)
            .map_err(|error| SystemPipelineError(error.to_string()))?;
        Ok(SystemExecution {
            run,
            trace,
            raw_coverage_segments: vec![raw_coverage.clone()],
            raw_coverage,
            raw_trace,
        })
    }

    fn execute_checkpointed(
        &self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
        trace_request: Option<(&StepId, &MappingRecord)>,
    ) -> Result<SystemExecution, SystemPipelineError> {
        let trace_action = trace_request
            .map(|(source_step_id, _)| {
                scenario
                    .actions
                    .iter()
                    .enumerate()
                    .position(|(index, _)| {
                        format!("step-{:016}", index + 1) == source_step_id.as_str()
                    })
                    .ok_or_else(|| {
                        SystemPipelineError("traced StepId is outside the scenario".to_owned())
                    })
            })
            .transpose()?;
        let mut ranges = Vec::new();
        let mut start = 0;
        for (checkpoint, action) in scenario.actions.iter().enumerate() {
            if !matches!(action, Action::Checkpoint { .. }) {
                continue;
            }
            ranges.push((start, checkpoint, Some(checkpoint)));
            start = checkpoint + 1;
        }
        if start < scenario.actions.len() {
            ranges.push((start, scenario.actions.len(), None));
        }
        let artifacts = self.artifact_directory(episode_id);
        fs::create_dir_all(artifacts.parent().expect("artifact parent exists"))
            .map_err(|error| SystemPipelineError(error.to_string()))?;
        fs::create_dir(&artifacts).map_err(|error| {
            SystemPipelineError(format!(
                "cannot create fresh VM artifact directory {}: {error}",
                artifacts.display()
            ))
        })?;
        let mut remaining = self.timeout.saturating_add(Duration::from_secs(30));
        let mut combined: Option<EpisodeResult> = None;
        let mut vm_episodes = 0u64;
        let mut target_executions = 0u64;
        let mut raw_coverage_segments = Vec::new();
        let mut raw_trace = None;
        let mut trace = None;
        let mut source_image = self.base.source_image.clone();
        let mut restore_snapshot = self.base.restore_snapshot.clone();
        let mut parent_snapshot = scenario.vm.initial_snapshot_id.clone();
        let mut restored_step: Option<StepId> = None;

        for (segment_index, (start, end, checkpoint)) in ranges.into_iter().enumerate() {
            if remaining.is_zero() {
                return Err(SystemPipelineError(
                    "qemu-system episode timeout exhausted across VM segments".to_owned(),
                ));
            }
            let coverage_output = artifacts.join(format!("coverage-{segment_index}.bin"));
            let trace_in_segment =
                trace_action.is_some_and(|action| action >= start && action < end);
            let mut config = self.base.clone();
            config.source_image = source_image.clone();
            config.restore_snapshot = restore_snapshot.clone();
            config.work_directory = self
                .vm_root
                .join("vm")
                .join(episode_id.as_str())
                .join(format!("segment-{segment_index}"));
            config.coverage_plugin = Some(self.coverage_plugin.clone());
            config.coverage_output = Some(coverage_output.clone());
            config.trace = if trace_in_segment {
                let (_, mapping) = trace_request.expect("trace action implies a mapping");
                let plugin = self.trace_plugin.clone().ok_or_else(|| {
                    SystemPipelineError("system trace plugin was not configured".to_owned())
                })?;
                let start_pc = mapping
                    .executable_ranges
                    .iter()
                    .map(|range| range.guest_start.0)
                    .min()
                    .ok_or_else(|| {
                        SystemPipelineError("system trace mapping has no code ranges".to_owned())
                    })?;
                let end_pc = mapping
                    .executable_ranges
                    .iter()
                    .map(|range| range.guest_end.0)
                    .max()
                    .expect("nonempty mapping ranges");
                Some(QemuSystemTraceConfig {
                    plugin,
                    output: artifacts.join(format!("trace-{segment_index}.bin")),
                    start: start_pc,
                    end: end_pc,
                    cr3: 0,
                })
            } else {
                None
            };
            config.diagnostics_output =
                Some(artifacts.join(format!("qemu-{segment_index}.stderr")));
            let mut vm = QemuSystemVm::start(config)
                .map_err(|error| SystemPipelineError(format!("cannot start QEMU VM: {error}")))?;
            let restored = if segment_index == 0 {
                if restore_snapshot.is_some() {
                    vm.backend_mut().restore_initial(scenario)
                } else {
                    Ok(())
                }
            } else {
                vm.backend_mut().restore_checkpoint(
                    episode_id,
                    restored_step.as_ref().expect("previous checkpoint step"),
                    &parent_snapshot,
                )
            };
            if let Err(error) = restored {
                let _ = vm.kill();
                return Err(SystemPipelineError(error.to_string()));
            }
            let execution = (|| {
                let mut run_range = |range_start, range_end| {
                    let mut options = ExecutionOptions::initial(scenario, range_end);
                    options.start_action = range_start;
                    options.analysis_revision = model.analysis_revision.clone();
                    options.parent_state = parent_snapshot.clone();
                    options.record_states = true;
                    let range_started = std::time::Instant::now();
                    let result = run_episode_with_options(
                        vm.backend_mut(),
                        scenario,
                        &EpisodeConfig {
                            episode_id: episode_id.clone(),
                            qemu_sha256: self.qemu_sha256.clone(),
                            agent_sha256: self.agent_sha256.clone(),
                            wall_timeout: remaining,
                            process_timeout: self.timeout.min(remaining),
                            cancelled: Arc::new(AtomicBool::new(false)),
                        },
                        options,
                    );
                    remaining = remaining.saturating_sub(range_started.elapsed());
                    result.map_err(|error| SystemPipelineError(error.to_string()))
                };
                let prefix = if start < end {
                    Some(run_range(start, end)?)
                } else {
                    None
                };
                let checkpoint_run = checkpoint
                    .map(|checkpoint| run_range(checkpoint, checkpoint + 1))
                    .transpose()?;
                Ok::<_, SystemPipelineError>((prefix, checkpoint_run))
            })();
            let (prefix, checkpoint_run) = match execution {
                Ok(runs) => runs,
                Err(error) => {
                    let _ = vm.kill();
                    return Err(error);
                }
            };
            let mut run = match (prefix, checkpoint_run) {
                (Some(mut prefix), Some(checkpoint_run)) => {
                    if prefix.result.outcome == StepOutcome::Completed {
                        prefix.result.outcome = checkpoint_run.result.outcome;
                    }
                    prefix.result.steps.extend(checkpoint_run.result.steps);
                    prefix
                        .result
                        .state_nodes
                        .extend(checkpoint_run.result.state_nodes);
                    prefix.result.errors.extend(checkpoint_run.result.errors);
                    let snapshot_id = prefix
                        .result
                        .state_nodes
                        .last()
                        .expect("checkpoint run created a StateNode")
                        .snapshot_id
                        .clone();
                    let Action::Checkpoint { action_id, label } =
                        &scenario.actions[checkpoint.expect("checkpoint index exists")]
                    else {
                        unreachable!("range was created at a checkpoint action")
                    };
                    let node = checkpoint_node(
                        scenario,
                        episode_id,
                        &model.analysis_revision,
                        &parent_snapshot,
                        &prefix.result.steps,
                        &ActionOutput::Checkpoint {
                            action_id: action_id.clone(),
                            label: label.clone(),
                            snapshot_id: Some(snapshot_id),
                        },
                    )
                    .map_err(|error| SystemPipelineError(error.to_string()))?;
                    prefix.result.state_nodes = vec![node];
                    prefix
                }
                (Some(prefix), None) => prefix,
                (None, Some(checkpoint_run)) => checkpoint_run,
                (None, None) => {
                    let _ = vm.kill();
                    return Err(SystemPipelineError("empty VM segment".to_owned()));
                }
            };
            if matches!(
                run.result.outcome,
                StepOutcome::AgentError
                    | StepOutcome::BackendError
                    | StepOutcome::SpawnError
                    | StepOutcome::NotStarted
                    | StepOutcome::UnsupportedRuntime
            ) {
                let outcome = run.result.outcome;
                let errors = run.result.errors.clone();
                let _ = vm.kill();
                return Err(SystemPipelineError(format!(
                    "scenario execution failed with {outcome:?}: {errors:?}"
                )));
            }
            let spawns = match collect_system_spawns(vm.backend_mut(), scenario, &run.result) {
                Ok(spawns) => spawns,
                Err(error) => {
                    let outcome = run.result.outcome;
                    let errors = run.result.errors.clone();
                    let _ = vm.kill();
                    return Err(SystemPipelineError(format!(
                        "{error}; episode outcome={outcome:?}, errors={errors:?}"
                    )));
                }
            };
            let trace_output = vm.trace_path();
            let coverage_output = vm.coverage_path().expect("coverage was configured");
            let next_state = if let Some(checkpoint) = checkpoint {
                let node = run.result.state_nodes.last().ok_or_else(|| {
                    SystemPipelineError("checkpoint segment has no StateNode".to_owned())
                })?;
                let step = run
                    .result
                    .steps
                    .iter()
                    .find(|step| step.action_index == checkpoint)
                    .ok_or_else(|| {
                        SystemPipelineError("checkpoint segment has no StepResult".to_owned())
                    })?;
                let state_image = artifacts.join(format!("state-{segment_index}.qcow2"));
                if let Err(error) = vm.export_disk_image(&state_image) {
                    let _ = vm.kill();
                    return Err(SystemPipelineError(error.to_string()));
                }
                Some((state_image, step.step_id.clone(), node.snapshot_id.clone()))
            } else {
                None
            };
            vm.finish()
                .map_err(|error| SystemPipelineError(format!("cannot finish QEMU VM: {error}")))?;
            let raw_coverage = fs::read(&coverage_output).map_err(|error| {
                SystemPipelineError(format!("cannot read system coverage: {error}"))
            })?;
            let stream = parse_coverage_stream(&raw_coverage);
            attach_system_coverage(
                &self.image,
                scenario,
                model,
                &mut run.result,
                &stream,
                &spawns,
            )
            .map_err(|error| SystemPipelineError(error.to_string()))?;
            if trace_in_segment {
                let bytes = fs::read(trace_output.expect("trace was configured"))
                    .map_err(|error| SystemPipelineError(format!("cannot read trace: {error}")))?;
                trace = Some(parse_trace_stream(&bytes));
                raw_trace = Some(bytes);
                let (source_step_id, expected) = trace_request.expect("trace request exists");
                let observed = run
                    .result
                    .steps
                    .iter()
                    .find(|step| step.step_id == *source_step_id)
                    .and_then(|step| step.mapping.as_ref())
                    .ok_or_else(|| {
                        SystemPipelineError("traced source step has no observed mapping".to_owned())
                    })?;
                if observed.binary_id != expected.binary_id
                    || observed.load_bias != expected.load_bias
                    || observed.address_space.cr3.0 == 0
                    || observed.executable_ranges != expected.executable_ranges
                {
                    return Err(SystemPipelineError(
                        "trace mapping changed between baseline and traced VM segments".to_owned(),
                    ));
                }
            }
            vm_episodes = vm_episodes
                .checked_add(run.vm_episodes)
                .ok_or_else(|| SystemPipelineError("VM episode counter overflow".to_owned()))?;
            target_executions = target_executions
                .checked_add(run.target_executions)
                .ok_or_else(|| {
                    SystemPipelineError("target execution counter overflow".to_owned())
                })?;
            raw_coverage_segments.push(raw_coverage);
            if let Some(result) = &mut combined {
                if result.outcome == StepOutcome::Completed {
                    result.outcome = run.result.outcome;
                }
                result.steps.extend(run.result.steps);
                result.state_nodes.extend(run.result.state_nodes);
                result.errors.extend(run.result.errors);
            } else {
                combined = Some(run.result);
            }
            if let Some((state_image, step_id, snapshot_id)) = next_state {
                source_image = state_image;
                restore_snapshot = Some(format!("vf-{episode_id}-{}", step_id.as_str()));
                restored_step = Some(step_id);
                parent_snapshot = snapshot_id;
            }
        }
        let result = combined.ok_or_else(|| {
            SystemPipelineError("checkpointed scenario produced no VM segments".to_owned())
        })?;
        let run = EpisodeRun {
            result,
            vm_episodes,
            target_executions,
        };
        run.result
            .validate_against(scenario, model)
            .map_err(|error| SystemPipelineError(error.to_string()))?;
        Ok(SystemExecution {
            run,
            trace,
            raw_coverage: Vec::new(),
            raw_coverage_segments,
            raw_trace,
        })
    }
}

impl Drop for QemuSystemExecutor {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.vm_root);
    }
}

impl ConcreteValidator for QemuSystemExecutor {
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

fn collect_system_spawns(
    backend: &mut crate::backend::qemu_system::QemuSystemBackend,
    scenario: &TestCase,
    episode: &EpisodeResult,
) -> Result<Vec<SpawnCoverage>, SystemPipelineError> {
    scenario
        .actions
        .iter()
        .enumerate()
        .filter_map(|(action_index, action)| {
            let Action::SpawnProcess { process_ref, .. } = action else {
                return None;
            };
            episode
                .steps
                .iter()
                .find(|step| {
                    step.action_index == action_index && step.process_created == Some(true)
                })
                .map(|step| (action_index, step.step_id.clone(), process_ref))
        })
        .map(|(action_index, step_id, process_ref)| {
            let process = backend
                .agent_mut()
                .observe_process(&episode.episode_id, &step_id, action_index, process_ref)
                .map_err(|error| {
                    SystemPipelineError(format!("cannot observe spawned process: {error}"))
                })?;
            Ok(SpawnCoverage {
                action_index,
                step_id,
                process,
            })
        })
        .collect()
}

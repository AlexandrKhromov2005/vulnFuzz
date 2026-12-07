use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{ActionOutput, QemuAgentConfig},
    analysis::{ControlledFindingRequest, build_controlled_finding},
    backend::qemu_system::{QemuSystemVm, QemuSystemVmConfig},
    campaign::{CampaignError, CampaignExecutor, CampaignSummary, run_campaign},
    dse::{DseError, DseRecordPhase, DseRecorder, DseRequest, run_dse_attempt_with_recorder},
    dynamic_cfg::DynamicCfg,
    episode::{EpisodeBackend, EpisodeRun},
    loader::vF_load,
    model::{
        Action, AnalysisModel, BinaryId, BlockId, CampaignConfig, ContractArtifact, EdgeKind,
        EffectKind, EpisodeId, EpisodeResult, FindingLevel, HexBytes, HexU64, MappingRecord,
        Quality, SnapshotId, SourceId, StepId, Target, TestCase, VmConfig,
    },
    propagation::{propagate_taint, select_condition_for_target},
    report::RunReport,
    scenario_mutations::MutationLimits,
    solver::Z3Solver,
    store::RunStore,
    symbolic::stdin_guest_sources,
    system_pipeline::{QemuSystemExecutor, SystemExecution},
};

type AnyError = Box<dyn Error>;
type Result<T> = std::result::Result<T, AnyError>;

#[derive(Serialize)]
struct FailureRecord {
    scenario: TestCase,
    error: String,
}

#[derive(Serialize)]
struct ArmSummary {
    arm: String,
    seed: u64,
    target_sha256: String,
    qemu_sha256: String,
    analysis_revision: String,
    denominator_blocks: usize,
    covered_blocks: usize,
    episodes: u64,
    target_executions: u64,
    attempts: u64,
    executor_failures: u64,
    invalid_coverage_episodes: u64,
    status: String,
    stop_reason: String,
    wall_time_ms: u64,
    trigger_episode: Option<EpisodeId>,
    dse_attempts: u64,
    solver_calls: u64,
    solver_sat: u64,
    solver_unsat: u64,
    solver_timeouts: u64,
    solver_time_ms: u64,
    dse_reached: bool,
}

#[derive(Serialize)]
struct DseStatus {
    arm: String,
    status: String,
    z3_available: bool,
    reason: String,
}

#[derive(Serialize)]
struct Comparison {
    schema_version: u32,
    backend: String,
    state_protocol: String,
    common_analysis_revision: String,
    common_denominator_blocks: usize,
    vm_image_id: vulnFuzz::model::VmImageId,
    initial_snapshot_id: SnapshotId,
    budgets: BudgetRecord,
    mutation_arms: Vec<ArmSummary>,
    dse_arms: Vec<ArmSummary>,
    dse: DseStatus,
    limitations: Vec<String>,
}

#[derive(Serialize)]
struct BudgetRecord {
    max_episodes: u64,
    max_target_execs: u64,
    max_wall_time_ms: u64,
    max_virtual_time_ns: u64,
    max_solver_calls: u64,
    max_solver_time_ms: u64,
    max_attempts: u64,
}

struct SystemCampaignExecutor {
    executor: QemuSystemExecutor,
    model: AnalysisModel,
    output: PathBuf,
    next_episode: u64,
    qemu_sha256: String,
    union_coverage: BTreeSet<BlockId>,
    invalid_coverage_episodes: u64,
    failures: u64,
    trigger_episode: Option<EpisodeId>,
    seed_scenario_id: vulnFuzz::model::ScenarioId,
    seed_source: Option<(EpisodeId, StepId, MappingRecord)>,
}

impl SystemCampaignExecutor {
    fn new(
        executor: QemuSystemExecutor,
        model: AnalysisModel,
        output: PathBuf,
        first_episode: u64,
        qemu_sha256: String,
        seed_scenario_id: vulnFuzz::model::ScenarioId,
    ) -> Result<Self> {
        for directory in [
            "episodes",
            "scenarios",
            "failures",
            "reports",
            "coverage",
            "traces",
        ] {
            fs::create_dir_all(output.join(directory))?;
        }
        Ok(Self {
            executor,
            model,
            output,
            next_episode: first_episode,
            qemu_sha256,
            union_coverage: BTreeSet::new(),
            invalid_coverage_episodes: 0,
            failures: 0,
            trigger_episode: None,
            seed_scenario_id,
            seed_source: None,
        })
    }

    fn allocate_episode(&mut self) -> Result<EpisodeId> {
        let number = self.next_episode;
        self.next_episode = self
            .next_episode
            .checked_add(1)
            .ok_or("evaluation EpisodeId space exhausted")?;
        Ok(format!("episode-{number:016}").parse()?)
    }

    fn execute_raw(&mut self, scenario: &TestCase) -> std::result::Result<EpisodeRun, String> {
        let episode_id = self.allocate_episode().map_err(|error| error.to_string())?;
        write_json(
            &self
                .output
                .join("scenarios")
                .join(format!("{episode_id}.json")),
            scenario,
        )
        .map_err(|error| error.to_string())?;
        let result = self
            .executor
            .execute(scenario, &self.model, &episode_id)
            .map_err(|error| error.to_string());
        match result {
            Ok(execution) => {
                persist_execution(&self.output, &self.model, scenario, &execution)
                    .map_err(|error| error.to_string())?;
                if self.seed_source.is_none() && scenario.scenario_id == self.seed_scenario_id {
                    let source = execution.run.result.steps.iter().find_map(|step| {
                        Some((
                            execution.run.result.episode_id.clone(),
                            step.step_id.clone(),
                            step.mapping.clone()?,
                        ))
                    });
                    self.seed_source = source;
                }
                Ok(execution.run)
            }
            Err(error) => {
                self.failures = self.failures.saturating_add(1);
                write_json(
                    &self
                        .output
                        .join("failures")
                        .join(format!("{episode_id}.json")),
                    &FailureRecord {
                        scenario: scenario.clone(),
                        error: error.clone(),
                    },
                )
                .map_err(|write_error| write_error.to_string())?;
                Err(error)
            }
        }
    }

    fn observe_metrics(&mut self, run: &EpisodeRun) {
        let mut invalid = false;
        for step in &run.result.steps {
            if let Some(coverage) = &step.coverage {
                if coverage.quality == Quality::Invalid {
                    invalid = true;
                } else {
                    self.union_coverage
                        .extend(coverage.covered_blocks.iter().cloned());
                }
            }
            if self.trigger_episode.is_none()
                && step.effects.iter().any(|effect| {
                    effect.kind == EffectKind::Stdout
                        && effect.data_hex.as_ref().is_some_and(|data| {
                            data.as_bytes()
                                .windows(b"trigger-reached\n".len())
                                .any(|window| window == b"trigger-reached\n")
                        })
                })
            {
                self.trigger_episode = Some(run.result.episode_id.clone());
            }
        }
        if invalid {
            self.invalid_coverage_episodes += 1;
        }
    }
}

impl CampaignExecutor for SystemCampaignExecutor {
    fn execute(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
    ) -> std::result::Result<EpisodeRun, CampaignError> {
        if model.analysis_revision != self.model.analysis_revision {
            return Err(CampaignError("executor AnalysisModel changed".to_owned()));
        }
        let run = self.execute_raw(scenario).map_err(CampaignError)?;
        self.observe_metrics(&run);
        Ok(run)
    }
}

struct EvaluationDseRecorder {
    output: PathBuf,
    validation_episode: EpisodeId,
}

impl DseRecorder for EvaluationDseRecorder {
    fn record(
        &mut self,
        attempt: &vulnFuzz::model::DseAttempt,
        phase: DseRecordPhase,
        patched: Option<&TestCase>,
    ) -> std::result::Result<(), DseError> {
        match phase {
            DseRecordPhase::Candidate => {
                write_json(&self.output.join("dse-candidate.json"), attempt)
                    .map_err(|error| DseError(error.to_string()))?;
                let patched =
                    patched.ok_or_else(|| DseError("candidate lacks patched scenario".into()))?;
                write_json(&self.output.join("dse-candidate-scenario.json"), patched)
                    .map_err(|error| DseError(error.to_string()))?;
                write_json(
                    &self
                        .output
                        .join("scenarios")
                        .join(format!("{}.json", self.validation_episode)),
                    patched,
                )
                .map_err(|error| DseError(error.to_string()))?;
            }
            DseRecordPhase::Completed => write_json(&self.output.join("dse-attempt.json"), attempt)
                .map_err(|error| DseError(error.to_string()))?,
        }
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(&data)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn write_text(path: &Path, text: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn write_bytes(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn persist_run(
    output: &Path,
    model: &AnalysisModel,
    scenario: &TestCase,
    run: &EpisodeRun,
) -> Result<()> {
    let episode_id = &run.result.episode_id;
    write_json(
        &output.join("episodes").join(format!("{episode_id}.json")),
        &run.result,
    )?;
    let report = RunReport::build(scenario, model, &run.result, run.target_executions)?;
    write_json(
        &output.join("reports").join(format!("{episode_id}.json")),
        &report,
    )?;
    write_text(
        &output.join("reports").join(format!("{episode_id}.md")),
        &report.markdown()?,
    )?;
    Ok(())
}

fn persist_execution(
    output: &Path,
    model: &AnalysisModel,
    scenario: &TestCase,
    execution: &SystemExecution,
) -> Result<()> {
    persist_run(output, model, scenario, &execution.run)?;
    let episode_id = &execution.run.result.episode_id;
    if execution.raw_coverage_segments.len() == 1 {
        write_bytes(
            &output.join("coverage").join(format!("{episode_id}.bin")),
            &execution.raw_coverage_segments[0],
        )?;
    } else {
        for (segment, coverage) in execution.raw_coverage_segments.iter().enumerate() {
            write_bytes(
                &output
                    .join("coverage")
                    .join(format!("{episode_id}-segment-{segment}.bin")),
                coverage,
            )?;
        }
    }
    if let Some(trace) = &execution.raw_trace {
        write_bytes(
            &output.join("traces").join(format!("{episode_id}.bin")),
            trace,
        )?;
    }
    Ok(())
}

fn campaign_config(seed: u64, episodes: u64) -> CampaignConfig {
    CampaignConfig {
        vm_profile: "linux-x86_64-deterministic-v1".to_owned(),
        rng_seed: seed,
        max_episodes: episodes,
        max_target_execs: episodes,
        max_wall_time_ms: 3_600_000,
        max_virtual_time_ns: HexU64(u64::MAX),
        max_solver_calls: 0,
        max_solver_time_ms: 0,
        max_actions_per_scenario: 8,
        max_input_bytes_per_field: 64,
    }
}

fn summarize_mutation_arm(
    seed: u64,
    executor: &SystemCampaignExecutor,
    summary: CampaignSummary,
    started: Instant,
) -> ArmSummary {
    ArmSummary {
        arm: "context_mutations".to_owned(),
        seed,
        target_sha256: executor.model.binary_id.as_str().to_owned(),
        qemu_sha256: executor.qemu_sha256.clone(),
        analysis_revision: executor.model.analysis_revision.as_str().to_owned(),
        denominator_blocks: executor.model.blocks.len(),
        covered_blocks: executor.union_coverage.len(),
        episodes: summary.progress.counters.episodes,
        target_executions: summary.progress.counters.target_execs,
        attempts: summary.attempts,
        executor_failures: executor.failures,
        invalid_coverage_episodes: executor.invalid_coverage_episodes,
        status: format!("{:?}", summary.progress.status),
        stop_reason: summary.progress.stop_reason,
        wall_time_ms: started.elapsed().as_millis() as u64,
        trigger_episode: executor.trigger_episode.clone(),
        dse_attempts: 0,
        solver_calls: 0,
        solver_sat: 0,
        solver_unsat: 0,
        solver_timeouts: 0,
        solver_time_ms: 0,
        dse_reached: false,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_dse_arm(
    base: &QemuSystemVmConfig,
    target: &Path,
    model: &AnalysisModel,
    scenario: &TestCase,
    output: &Path,
    coverage_plugin: &Path,
    trace_plugin: &Path,
    qemu_sha256: &str,
    agent_sha256: &str,
    config: &CampaignConfig,
) -> Result<ArmSummary> {
    let seed = config.rng_seed;
    let episodes = config.max_episodes;
    let arm_output = output.join(format!("dse-seed-{seed}"));
    fs::create_dir(&arm_output)?;
    let first_number = seed.saturating_mul(1_000_000).saturating_add(1);
    let started = Instant::now();
    let mutation_budget = episodes - 2;
    let mut arm_base = base.clone();
    arm_base.work_directory = arm_output.join("vm-work");
    let executor = QemuSystemExecutor::new(
        arm_base,
        target,
        coverage_plugin,
        Some(trace_plugin.to_owned()),
        Duration::from_secs(30),
        qemu_sha256.parse()?,
        agent_sha256.parse()?,
    )?;
    let mut executor = SystemCampaignExecutor::new(
        executor,
        model.clone(),
        arm_output.clone(),
        first_number,
        qemu_sha256.to_owned(),
        scenario.scenario_id.clone(),
    )?;
    let summary = run_campaign(
        std::slice::from_ref(scenario),
        model,
        &mut executor,
        campaign_config(seed, mutation_budget),
        MutationLimits {
            max_actions: 8,
            max_input_bytes: 64,
            max_clock_delta: 1_000_000_000,
        },
        mutation_budget,
    )?;
    let (_baseline_episode, source_step_id, baseline_mapping) = executor
        .seed_source
        .clone()
        .ok_or("mutation campaign did not execute the traced seed with a mapping")?;
    let traced_episode = executor.allocate_episode()?;
    write_json(
        &arm_output
            .join("scenarios")
            .join(format!("{traced_episode}.json")),
        scenario,
    )?;
    let traced = executor.executor.execute_traced(
        scenario,
        model,
        &traced_episode,
        &source_step_id,
        &baseline_mapping,
    )?;
    persist_execution(&arm_output, model, scenario, &traced)?;
    executor.observe_metrics(&traced.run);
    let trace = traced.trace.as_ref().ok_or("traced seed has no trace")?;
    if trace.quality == Quality::Invalid || trace.unknown_overflow {
        return Err(format!("traced seed is invalid or incomplete: {:?}", trace.errors).into());
    }
    let traced_step = traced
        .run
        .result
        .steps
        .iter()
        .find(|step| step.step_id == source_step_id)
        .ok_or("traced seed lost its source step")?;
    let mapping = traced_step
        .mapping
        .as_ref()
        .ok_or("traced seed has no mapping")?;
    let sources = stdin_guest_sources(scenario, mapping, trace)?;
    let propagation = propagate_taint(scenario, mapping, &sources, trace)?;
    let mut selected = None;
    for propagated in &propagation.conditions {
        let site = propagated.branch_pc.0 - mapping.load_bias.0;
        let Some(edge) = model
            .edges
            .iter()
            .find(|edge| edge.site_elf_va.0 == site && edge.kind == EdgeKind::Taken)
        else {
            continue;
        };
        if let Some(target) = &edge.to
            && let Ok(condition) = select_condition_for_target(model, mapping, &propagation, target)
        {
            selected = Some(condition);
            break;
        }
    }
    let selected = selected.ok_or("traced seed has no selectable symbolic target")?;
    let example = vulnFuzz::model::DseAttempt::from_json(include_str!(
        "../docs/contracts/examples/dse-attempt.json"
    ))?;
    let mut dse_target = example.target;
    dse_target.block_id = selected.target;
    dse_target.condition_elf_va = selected.site_elf_va;
    dse_target.desired_branch = vulnFuzz::model::DesiredBranch::Taken;
    let mut dse_source = example.source;
    dse_source.episode_id = traced_episode;
    dse_source.step_id = source_step_id;
    dse_source.scenario_id = scenario.scenario_id.clone();
    dse_source.analysis_revision = model.analysis_revision.clone();
    let validation_episode = executor.allocate_episode()?;
    let mut unsupported_operations = propagation.propagation_losses.clone();
    unsupported_operations.extend(trace.errors.iter().map(|error| {
        format!(
            "trace:{}:{}",
            error.kind,
            error.actual.as_deref().unwrap_or("")
        )
    }));
    let mut recorder = EvaluationDseRecorder {
        output: arm_output.clone(),
        validation_episode: validation_episode.clone(),
    };
    let outcome = run_dse_attempt_with_recorder(
        &Z3Solver::new("z3"),
        &mut executor.executor,
        DseRequest {
            scenario,
            model,
            target: dse_target,
            source: dse_source,
            condition: selected.condition,
            limits: example.limits,
            unsupported_operations,
            solver_name: "z3".into(),
            solver_version: "4.13.3".into(),
            validation_episode_id: validation_episode,
        },
        format!("dse-attempt-{seed}").parse()?,
        &mut recorder,
    )?;
    let mut validation_episodes = 0;
    let mut validation_targets = 0;
    if let Some(validation) = &outcome.validation {
        validation_episodes = validation.vm_episodes;
        validation_targets = validation.target_executions;
        if let Some(patched) = &outcome.patched_scenario {
            persist_run(&arm_output, model, patched, validation)?;
            let artifacts = executor
                .executor
                .artifact_directory(&validation.result.episode_id);
            write_bytes(
                &arm_output
                    .join("coverage")
                    .join(format!("{}.bin", validation.result.episode_id)),
                &fs::read(artifacts.join("coverage.bin"))?,
            )?;
        }
        executor.observe_metrics(validation);
    }
    let solver_result = outcome.attempt.solver.result;
    Ok(ArmSummary {
        arm: "context_mutations_plus_dse".into(),
        seed,
        target_sha256: model.binary_id.as_str().into(),
        qemu_sha256: executor.qemu_sha256.clone(),
        analysis_revision: model.analysis_revision.as_str().into(),
        denominator_blocks: model.blocks.len(),
        covered_blocks: executor.union_coverage.len(),
        episodes: summary.progress.counters.episodes + traced.run.vm_episodes + validation_episodes,
        target_executions: summary.progress.counters.target_execs
            + traced.run.target_executions
            + validation_targets,
        attempts: summary.attempts,
        executor_failures: executor.failures,
        invalid_coverage_episodes: executor.invalid_coverage_episodes,
        status: format!("{:?}", summary.progress.status),
        stop_reason: outcome.attempt.stop_reason.clone(),
        wall_time_ms: started.elapsed().as_millis() as u64,
        trigger_episode: executor.trigger_episode.clone(),
        dse_attempts: 1,
        solver_calls: 1,
        solver_sat: u64::from(solver_result == vulnFuzz::model::SolverResult::Sat),
        solver_unsat: u64::from(solver_result == vulnFuzz::model::SolverResult::Unsat),
        solver_timeouts: u64::from(solver_result == vulnFuzz::model::SolverResult::Timeout),
        solver_time_ms: outcome.attempt.solver.duration_ms,
        dse_reached: outcome.attempt.reached,
    })
}

fn base_config(
    options: &BTreeMap<String, String>,
    image: &Path,
    work: &Path,
) -> Result<QemuSystemVmConfig> {
    Ok(QemuSystemVmConfig {
        qemu: PathBuf::from(required(options, "qemu")?),
        qemu_img: PathBuf::from(required(options, "qemu-img")?),
        kernel: PathBuf::from(required(options, "kernel")?),
        initramfs: PathBuf::from(required(options, "initramfs")?),
        source_image: image.to_owned(),
        work_directory: work.to_owned(),
        restore_snapshot: Some("vf-episode-0000000000000000-step-0000000000000001".to_owned()),
        coverage_plugin: None,
        coverage_output: None,
        trace: None,
        diagnostics_output: None,
        machine: "pc-i440fx-9.2".to_owned(),
        cpu: "qemu64".to_owned(),
        memory_mb: 512,
        rtc_base: "2033-05-18T03:33:20".to_owned(),
        agent: QemuAgentConfig {
            vmstate_device: "disk0".to_owned(),
            writable_devices: vec!["disk0".to_owned()],
            snapshot_timeout: Duration::from_secs(30),
        },
        startup_timeout: Duration::from_secs(120),
        io_timeout: Duration::from_secs(120),
        shutdown_timeout: Duration::from_secs(10),
    })
}

fn bootstrap_snapshot(
    options: &BTreeMap<String, String>,
    output: &Path,
) -> Result<(PathBuf, SnapshotId, vulnFuzz::model::VmImageId)> {
    let qemu_img = required(options, "qemu-img")?;
    let empty = output.join("empty.qcow2");
    let status = Command::new(qemu_img)
        .args(["create", "-f", "qcow2"])
        .arg(&empty)
        .arg("1M")
        .status()?;
    if !status.success() {
        return Err("cannot create empty VM image".into());
    }
    let image_id = digest(&fs::read(&empty)?).parse()?;
    let mut config = base_config(options, &empty, &output.join("bootstrap-vm"))?;
    config.restore_snapshot = None;
    let mut vm = QemuSystemVm::start(config)?;
    let episode_id: EpisodeId = "episode-0000000000000000".parse()?;
    let step_id: StepId = "step-0000000000000001".parse()?;
    let output_action = vm.backend_mut().execute(
        &episode_id,
        &step_id,
        0,
        &Action::Checkpoint {
            action_id: "vf19-initial".to_owned(),
            label: "vf19-initial".to_owned(),
        },
    )?;
    let ActionOutput::Checkpoint {
        snapshot_id: Some(snapshot_id),
        ..
    } = output_action
    else {
        return Err("bootstrap checkpoint did not return SnapshotId".into());
    };
    let snapshot = output.join("initial-snapshot.qcow2");
    vm.export_disk_image(&snapshot)?;
    vm.finish()?;
    Ok((snapshot, snapshot_id, image_id))
}

fn initial_scenario(
    model: &AnalysisModel,
    guest_target: &str,
    image_id: vulnFuzz::model::VmImageId,
    snapshot_id: SnapshotId,
) -> Result<TestCase> {
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: TestCase::ARTIFACT.to_owned(),
        scenario_id: digest(b"vf19-system-placeholder").parse()?,
        vm: VmConfig {
            image_id,
            initial_snapshot_id: snapshot_id,
            profile: "linux-x86_64-deterministic-v1".to_owned(),
            machine: "pc-i440fx-9.2".to_owned(),
            cpu: "qemu64".to_owned(),
            memory_bytes: 512 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: vec!["virtio-blk-pci".to_owned(), "virtconsole".to_owned()],
        },
        target: Target {
            path: guest_target.to_owned(),
            binary_id: Some(model.binary_id.clone()),
        },
        actions: vec![
            Action::SpawnProcess {
                action_id: "spawn".to_owned(),
                process_ref: "main".to_owned(),
                argv_hex: vec![HexBytes::from(guest_target.as_bytes().to_vec())],
                cwd: "/tmp/vf-work".to_owned(),
            },
            Action::WriteStdin {
                action_id: "stdin".to_owned(),
                process_ref: "main".to_owned(),
                data_hex: HexBytes::from(vec![0; 8]),
                close_after: true,
            },
        ],
    };
    scenario.refresh_scenario_id()?;
    scenario.validate()?;
    Ok(scenario)
}

fn compare(options: &BTreeMap<String, String>) -> Result<()> {
    let target = PathBuf::from(required(options, "target")?);
    let guest_target = options
        .get("guest-target")
        .map(String::as_str)
        .unwrap_or("/fixtures/trigger");
    let output = PathBuf::from(required(options, "output")?);
    let coverage_plugin = PathBuf::from(required(options, "coverage-plugin")?);
    let trace_plugin = PathBuf::from(required(options, "trace-plugin")?);
    let episodes = options
        .get("episodes")
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(4);
    if episodes < 3 {
        return Err("system comparison needs at least three episodes per arm".into());
    }
    let seeds = match options.get("seeds") {
        Some(value) => value
            .split(',')
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()?,
        None => vec![0, 1],
    };
    if seeds.is_empty() {
        return Err("at least one seed is required".into());
    }
    if output.exists() {
        return Err(format!(
            "refusing to overwrite evaluation output: {}",
            output.display()
        )
        .into());
    }
    fs::create_dir_all(&output)?;
    let binary_id: BinaryId = digest(&fs::read(&target)?).parse()?;
    let image = vF_load(&target)?;
    let cfg = DynamicCfg::new(&image, binary_id)?;
    let model = cfg.model().clone();
    let (scenario, snapshot) = match (options.get("baseline-scenario"), options.get("snapshot")) {
        (Some(baseline), Some(snapshot)) => {
            let scenario: TestCase = read_contract(Path::new(baseline))?;
            let expected = initial_scenario(
                &model,
                guest_target,
                scenario.vm.image_id.clone(),
                scenario.vm.initial_snapshot_id.clone(),
            )?;
            if scenario != expected {
                return Err("baseline scenario differs from the comparison protocol".into());
            }
            (scenario, PathBuf::from(snapshot))
        }
        (None, None) => {
            let (snapshot, snapshot_id, image_id) = bootstrap_snapshot(options, &output)?;
            (
                initial_scenario(&model, guest_target, image_id, snapshot_id)?,
                snapshot,
            )
        }
        _ => {
            return Err(
                "--baseline-scenario and --snapshot must be supplied together or omitted".into(),
            );
        }
    };
    let qemu_sha256 = digest(&fs::read(required(options, "qemu")?)?);
    let agent_sha256 = digest(&fs::read(required(options, "agent")?)?);
    write_json(
        &output.join("inputs.json"),
        &serde_json::json!({
            "qemu_sha256": qemu_sha256,
            "qemu_img_sha256": digest(&fs::read(required(options, "qemu-img")?)?),
            "kernel_sha256": digest(&fs::read(required(options, "kernel")?)?),
            "initramfs_sha256": digest(&fs::read(required(options, "initramfs")?)?),
            "agent_sha256": agent_sha256,
            "target_sha256": model.binary_id,
            "coverage_plugin_sha256": digest(&fs::read(&coverage_plugin)?),
            "trace_plugin_sha256": digest(&fs::read(&trace_plugin)?),
            "vm_image_id": scenario.vm.image_id,
            "initial_snapshot_id": scenario.vm.initial_snapshot_id,
            "snapshot_container_sha256": digest(&fs::read(&snapshot)?),
        }),
    )?;
    let config = campaign_config(0, episodes);
    let budgets = BudgetRecord {
        max_episodes: config.max_episodes,
        max_target_execs: config.max_target_execs,
        max_wall_time_ms: config.max_wall_time_ms,
        max_virtual_time_ns: config.max_virtual_time_ns.0,
        max_solver_calls: 1,
        max_solver_time_ms: 5_000,
        max_attempts: episodes,
    };
    let base = base_config(options, &snapshot, &output.join("vm-work"))?;
    let mut mutation_arms = Vec::new();
    for &seed in &seeds {
        let arm_output = output.join(format!("mutation-seed-{seed}"));
        fs::create_dir(&arm_output)?;
        let mut arm_base = base.clone();
        arm_base.work_directory = arm_output.join("vm-work");
        let executor = QemuSystemExecutor::new(
            arm_base,
            &target,
            &coverage_plugin,
            Some(trace_plugin.clone()),
            Duration::from_secs(30),
            qemu_sha256.parse()?,
            agent_sha256.parse()?,
        )?;
        let mut executor = SystemCampaignExecutor::new(
            executor,
            model.clone(),
            arm_output,
            seed.saturating_mul(1_000_000).saturating_add(1),
            qemu_sha256.clone(),
            scenario.scenario_id.clone(),
        )?;
        let started = Instant::now();
        let summary = run_campaign(
            std::slice::from_ref(&scenario),
            &model,
            &mut executor,
            campaign_config(seed, episodes),
            MutationLimits {
                max_actions: 8,
                max_input_bytes: 64,
                max_clock_delta: 1_000_000_000,
            },
            episodes,
        )?;
        mutation_arms.push(summarize_mutation_arm(seed, &executor, summary, started));
    }
    let z3_available = Command::new("z3")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if !z3_available {
        return Err("system comparison requires real Z3 on PATH".into());
    }
    let mut dse_arms = Vec::new();
    for &seed in &seeds {
        dse_arms.push(run_dse_arm(
            &base,
            &target,
            &model,
            &scenario,
            &output,
            &coverage_plugin,
            &trace_plugin,
            &qemu_sha256,
            &agent_sha256,
            &campaign_config(seed, episodes),
        )?);
    }
    let comparison = Comparison {
        schema_version: 1,
        backend: "qemu_system".to_owned(),
        state_protocol: "every episode restores the same exported initial VM snapshot".to_owned(),
        common_analysis_revision: model.analysis_revision.as_str().to_owned(),
        common_denominator_blocks: model.blocks.len(),
        vm_image_id: scenario.vm.image_id.clone(),
        initial_snapshot_id: scenario.vm.initial_snapshot_id.clone(),
        budgets,
        mutation_arms,
        dse_arms,
        dse: DseStatus {
            arm: "context_mutations_plus_dse".to_owned(),
            status: "completed".to_owned(),
            z3_available,
            reason: "equal per-seed total episode cap: episodes-2 mutations, one traced seed, and one real Z3 concrete validation; CR3 comes from the already executed seed".to_owned(),
        },
        limitations: vec![
            "The small VM campaign is a controlled fixture result, not a statistical claim about DSE in general.".to_owned(),
            "The DSE arm reserves trace and validation episodes within the same total cap, so it performs fewer ordinary mutation attempts.".to_owned(),
            "The external trigger oracle is evaluated after execution and is not supplied to the mutator, corpus, or solver.".to_owned(),
            "Solver and trace/validation wall time are reported separately from the mutation campaign wall budget.".to_owned(),
        ],
    };
    write_json(&output.join("comparison.json"), &comparison)?;
    println!("{}", serde_json::to_string_pretty(&comparison)?);
    Ok(())
}

fn read_contract<T: ContractArtifact>(path: &Path) -> Result<T> {
    T::from_json(&fs::read_to_string(path)?)
        .map_err(|error| format!("cannot read contract {}: {error}", path.display()).into())
}

fn finding(options: &BTreeMap<String, String>) -> Result<()> {
    let run = PathBuf::from(required(options, "run")?);
    let output = options
        .get("output")
        .map(PathBuf::from)
        .unwrap_or_else(|| run.join("finding-run"));
    if output.exists() {
        return Err(format!("finding output already exists: {}", output.display()).into());
    }
    fs::create_dir_all(&output)?;
    let arm = run.join("dse-seed-0");
    let baseline: TestCase = read_contract(&arm.join("scenarios/episode-0000000000000001.json"))?;
    let trigger: TestCase = read_contract(&arm.join("dse-candidate-scenario.json"))?;
    let attempt: vulnFuzz::model::DseAttempt = read_contract(&arm.join("dse-attempt.json"))?;
    let baseline_first: EpisodeResult =
        read_contract(&arm.join("episodes/episode-0000000000000001.json"))?;
    let baseline_second: EpisodeResult =
        read_contract(&arm.join("episodes/episode-0000000000000003.json"))?;
    let trigger_first: EpisodeResult =
        read_contract(&arm.join("episodes/episode-0000000000000004.json"))?;
    let target = PathBuf::from(required(options, "target")?);
    let binary_id: BinaryId = digest(&fs::read(&target)?).parse()?;
    let image = vF_load(&target)?;
    let cfg = DynamicCfg::new(&image, binary_id)?;
    let model = cfg.model().clone();
    if model.analysis_revision != attempt.source.analysis_revision {
        return Err("finding model revision differs from the DSE attempt".into());
    }
    let snapshot = run.join("initial-snapshot.qcow2");
    let mut config = base_config(options, &snapshot, &output.join("vm-work"))?;
    config.work_directory = output.join("vm-work");
    let qemu_path = fs::canonicalize(required(options, "qemu")?)?;
    let qemu_img_path = fs::canonicalize(required(options, "qemu-img")?)?;
    let qemu_sha256 = digest(&fs::read(&qemu_path)?);
    let agent_sha256 = digest(&fs::read(required(options, "agent")?)?);
    let executor = QemuSystemExecutor::new(
        config,
        &target,
        required(options, "coverage-plugin")?,
        None,
        Duration::from_secs(30),
        qemu_sha256.parse()?,
        agent_sha256.parse()?,
    )?;
    let repeat_id: EpisodeId = "episode-0000000000000005".parse()?;
    let repeat = executor.execute(&trigger, &model, &repeat_id)?;
    let finding = build_controlled_finding(ControlledFindingRequest {
        finding_id: "finding-00000001".parse()?,
        title: "Linux VM composite DSE validated trigger".to_owned(),
        baseline: &baseline,
        trigger: &trigger,
        model: &model,
        changed_source: SourceId {
            action_index: 1,
            field: "stdin".to_owned(),
            offset: 0,
            length: 8,
        },
        block_id: attempt.target.block_id.clone(),
        baseline_episodes: &[baseline_first.clone(), baseline_second.clone()],
        trigger_episodes: &[trigger_first.clone(), repeat.run.result.clone()],
        level: FindingLevel::DseValidatedTrigger,
        dse_attempt: Some(&attempt),
    })?;
    let mut manifest = vulnFuzz::model::CampaignManifest::from_json(include_str!(
        "../docs/contracts/examples/campaign-manifest.json"
    ))?;
    manifest.vm_image_id = baseline.vm.image_id.clone();
    manifest.initial_snapshot_id = baseline.vm.initial_snapshot_id.clone();
    manifest.target_binary_id = model.binary_id.clone();
    manifest.initial_scenario_id = baseline.scenario_id.clone();
    manifest.analysis_revisions = vec![model.analysis_revision.clone()];
    manifest.config.vm_profile = baseline.vm.profile.clone();
    manifest.qemu_sha256 = qemu_sha256.parse()?;
    manifest.agent_sha256 = agent_sha256.parse()?;
    let store = RunStore::create(&output, &manifest)?;
    store.save_scenario(&baseline)?;
    store.save_scenario(&trigger)?;
    for episode in [
        &baseline_first,
        &baseline_second,
        &trigger_first,
        &repeat.run.result,
    ] {
        let scenario = if episode.scenario_id == baseline.scenario_id {
            &baseline
        } else {
            &trigger
        };
        store.save_episode(scenario, &model, episode)?;
    }
    store.save_dse_attempt(&baseline, &model, &attempt)?;
    store.save_finding(&finding)?;
    let analysis = output.join("analysis.json");
    write_text(&analysis, &model.to_json()?)?;
    let replay_id: EpisodeId = "episode-0000000000000006".parse()?;
    let replay = Command::new(required(options, "cli")?)
        .current_dir("/")
        .args(["replay", "--finding"])
        .arg(finding.finding_id.as_str())
        .args(["--replay-episode-id"])
        .arg(replay_id.as_str())
        .args(["--analysis"])
        .arg(&analysis)
        .args(["--run-dir"])
        .arg(&output)
        .args(["--qemu"])
        .arg(&qemu_path)
        .args(["--qemu-img"])
        .arg(&qemu_img_path)
        .args(["--kernel"])
        .arg(required(options, "kernel")?)
        .args(["--initramfs"])
        .arg(required(options, "initramfs")?)
        .args(["--image"])
        .arg(&snapshot)
        .args([
            "--restore-snapshot",
            "vf-episode-0000000000000000-step-0000000000000001",
            "--coverage-plugin",
        ])
        .arg(required(options, "coverage-plugin")?)
        .args(["--target-elf"])
        .arg(&target)
        .args(["--rtc-base", "2033-05-18T03:33:20", "--timeout-ms", "30000"])
        .output()?;
    if !replay.status.success() {
        return Err(format!(
            "finding replay failed: {}\n{}",
            replay.status,
            String::from_utf8_lossy(&replay.stderr)
        )
        .into());
    }
    let replayed = store.load_episode(&replay_id)?;
    replayed.validate_against(&trigger, &model)?;
    write_json(
        &run.join("finding-acceptance.json"),
        &serde_json::json!({
            "finding_id": finding.finding_id,
            "level": finding.level,
            "baseline_episode_ids": finding.minimal_pair.as_ref().map(|pair| pair.baseline_episodes.clone()),
            "trigger_episode_ids": finding.minimal_pair.as_ref().map(|pair| pair.trigger_episodes.clone()),
            "replay_episode_id": replay_id,
            "replay_validated": true,
        }),
    )?;
    Ok(())
}

fn required<'a>(options: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing --{name}").into())
}

fn main() -> Result<()> {
    let mut args = env::args().skip(1);
    let command = args
        .next()
        .ok_or("usage: evaluate_system compare --qemu ...")?;
    if !matches!(command.as_str(), "compare" | "finding") {
        return Err(format!("unsupported command {command:?}; expected compare or finding").into());
    }
    let mut options = BTreeMap::new();
    while let Some(option) = args.next() {
        let Some(name) = option.strip_prefix("--") else {
            return Err(format!("unexpected positional argument {option:?}").into());
        };
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {option}"))?;
        if options.insert(name.to_owned(), value).is_some() {
            return Err(format!("duplicate option {option}").into());
        }
    }
    match command.as_str() {
        "compare" => compare(&options),
        "finding" => finding(&options),
        _ => unreachable!(),
    }
}

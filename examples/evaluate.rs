use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    error::Error,
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};

use serde::Serialize;
use sha2::{Digest, Sha256};
use vulnFuzz::{
    backend::qemu_user::QemuUserBackend,
    campaign::{CampaignError, CampaignExecutor, CampaignSummary, run_campaign},
    discovery::{
        DiscoveryConfig, DiscoveryError, DiscoveryReport, ProbeExecutor, discover_interfaces,
    },
    dse::{DseError, DseRecordPhase, DseRecorder, DseRequest, run_dse_attempt_with_recorder},
    dynamic_cfg::DynamicCfg,
    episode::{EpisodeConfig, EpisodeRun},
    loader::vF_load,
    model::{
        Action, AnalysisModel, BinaryId, BlockId, CampaignConfig, ContractArtifact, EdgeKind,
        EffectKind, EmbeddedCoverageSnapshot, EpisodeId, ErrorRecord, HexBytes, HexU64, Quality,
        Target, TestCase, VmConfig,
    },
    probes::ProbeObservation,
    propagation::{propagate_taint, select_condition_for_target},
    report::RunReport,
    runner::run_episode,
    scenario_mutations::MutationLimits,
    solver::Z3Solver,
    symbolic::stdin_guest_sources,
    user_pipeline::QemuUserExecutor,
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

#[derive(Serialize)]
struct RealCliSummary {
    schema_version: u32,
    target: PathBuf,
    target_sha256: String,
    qemu_sha256: String,
    denominator_blocks: usize,
    probes_executed: usize,
    hints: usize,
    confirmed_hints: usize,
    errors: Vec<String>,
    limitations: Vec<String>,
}

struct UserExecutor {
    qemu: PathBuf,
    target: PathBuf,
    model: AnalysisModel,
    output: PathBuf,
    next_episode: u64,
    timeout: Duration,
    qemu_sha256: String,
    union_coverage: BTreeSet<BlockId>,
    invalid_coverage_episodes: u64,
    failures: u64,
    trigger_episode: Option<EpisodeId>,
}

impl UserExecutor {
    fn new(
        qemu: PathBuf,
        target: PathBuf,
        model: AnalysisModel,
        output: PathBuf,
        first_episode: u64,
        timeout: Duration,
    ) -> Result<Self> {
        for directory in ["episodes", "scenarios", "failures", "reports"] {
            fs::create_dir_all(output.join(directory))?;
        }
        let qemu_sha256 = digest(&fs::read(&qemu)?);
        Ok(Self {
            qemu,
            target,
            model,
            output,
            next_episode: first_episode,
            timeout,
            qemu_sha256,
            union_coverage: BTreeSet::new(),
            invalid_coverage_episodes: 0,
            failures: 0,
            trigger_episode: None,
        })
    }

    fn execute_raw(&mut self, scenario: &TestCase) -> std::result::Result<EpisodeRun, String> {
        let number = self.next_episode;
        self.next_episode = self
            .next_episode
            .checked_add(1)
            .ok_or_else(|| "evaluation EpisodeId space exhausted".to_owned())?;
        let episode_id: EpisodeId = format!("episode-{number:016}")
            .parse()
            .map_err(|error: vulnFuzz::model::ContractError| error.to_string())?;
        write_json(
            &self
                .output
                .join("scenarios")
                .join(format!("{episode_id}.json")),
            scenario,
        )
        .map_err(|error| error.to_string())?;
        let result = self.execute_at(&episode_id, scenario);
        match &result {
            Ok(run) => {
                write_json(
                    &self
                        .output
                        .join("episodes")
                        .join(format!("{episode_id}.json")),
                    &run.result,
                )
                .map_err(|error| error.to_string())?;
                let report =
                    RunReport::build(scenario, &self.model, &run.result, run.target_executions)
                        .map_err(|error| error.to_string())?;
                write_json(
                    &self
                        .output
                        .join("reports")
                        .join(format!("{episode_id}.json")),
                    &report,
                )
                .map_err(|error| error.to_string())?;
                write_text(
                    &self.output.join("reports").join(format!("{episode_id}.md")),
                    &report.markdown().map_err(|error| error.to_string())?,
                )
                .map_err(|error| error.to_string())?;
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
            }
        }
        result
    }

    fn execute_at(
        &self,
        episode_id: &EpisodeId,
        scenario: &TestCase,
    ) -> std::result::Result<EpisodeRun, String> {
        let workspace = self.output.join("workspaces").join(episode_id.as_str());
        let mut backend = QemuUserBackend::new(&self.qemu, &self.target, &workspace)
            .map_err(|error| error.to_string())?;
        backend.enable_execution_logging();
        let config = EpisodeConfig {
            episode_id: episode_id.clone(),
            qemu_sha256: self
                .qemu_sha256
                .parse()
                .map_err(|error: vulnFuzz::model::ContractError| error.to_string())?,
            agent_sha256: digest(b"not-applicable-qemu-user")
                .parse()
                .map_err(|error: vulnFuzz::model::ContractError| error.to_string())?,
            wall_timeout: self.timeout,
            process_timeout: self.timeout,
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let mut run =
            run_episode(&mut backend, scenario, &config).map_err(|error| error.to_string())?;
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
            match backend.normalized_coverage(process_ref, &self.model, episode_id, &step_id) {
                Ok((mapping, snapshot)) => {
                    let step = run
                        .result
                        .steps
                        .iter_mut()
                        .find(|step| step.action_index == action_index)
                        .expect("step was found");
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
                }
                Err(error) => {
                    let record = ErrorRecord {
                        kind: "coverage_error".to_owned(),
                        field: None,
                        expected: None,
                        actual: Some(error.to_string()),
                    };
                    run.result
                        .steps
                        .iter_mut()
                        .find(|step| step.action_index == action_index)
                        .expect("step was found")
                        .errors
                        .push(record.clone());
                    run.result.errors.push(record);
                }
            }
        }
        run.result
            .validate_against(scenario, &self.model)
            .map_err(|error| error.to_string())?;
        Ok(run)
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

impl CampaignExecutor for UserExecutor {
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

impl ProbeExecutor for UserExecutor {
    fn execute(
        &mut self,
        scenario: &TestCase,
    ) -> std::result::Result<ProbeObservation, DiscoveryError> {
        let run = self.execute_raw(scenario).map_err(DiscoveryError)?;
        self.observe_metrics(&run);
        let spawn_index = scenario
            .actions
            .iter()
            .position(|action| matches!(action, Action::SpawnProcess { .. }))
            .ok_or_else(|| DiscoveryError("discovery scenario lacks spawn".to_owned()))?;
        let step = run
            .result
            .steps
            .iter()
            .find(|step| step.action_index == spawn_index)
            .ok_or_else(|| DiscoveryError("probe episode lacks spawn step".to_owned()))?;
        let output = |kind| {
            step.effects
                .iter()
                .find(|effect| effect.kind == kind)
                .and_then(|effect| effect.data_hex.as_ref())
                .map(|data| data.as_bytes().to_vec())
                .unwrap_or_default()
        };
        Ok(ProbeObservation {
            episode_id: run.result.episode_id.clone(),
            step_id: step.step_id.clone(),
            outcome: step.outcome,
            stdout: output(EffectKind::Stdout),
            stderr: output(EffectKind::Stderr),
            covered_blocks: step
                .coverage
                .as_ref()
                .map(|coverage| coverage.covered_blocks.iter().cloned().collect())
                .unwrap_or_default(),
            quality: step
                .coverage
                .as_ref()
                .map(|coverage| coverage.quality)
                .unwrap_or(Quality::Invalid),
        })
    }
}

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn binary_id(path: &Path) -> Result<BinaryId> {
    Ok(digest(&fs::read(path)?).parse()?)
}

fn base_scenario(target: &Path, binary_id: BinaryId, stdin: Option<Vec<u8>>) -> Result<TestCase> {
    let mut actions = vec![Action::SpawnProcess {
        action_id: "spawn".to_owned(),
        process_ref: "main".to_owned(),
        argv_hex: vec![HexBytes::from(
            target.as_os_str().as_encoded_bytes().to_vec(),
        )],
        cwd: "/tmp/vf-work".to_owned(),
    }];
    if let Some(data) = stdin {
        actions.push(Action::WriteStdin {
            action_id: "stdin".to_owned(),
            process_ref: "main".to_owned(),
            data_hex: HexBytes::from(data),
            close_after: true,
        });
    }
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: TestCase::ARTIFACT.to_owned(),
        scenario_id: digest(b"evaluation-placeholder").parse()?,
        vm: VmConfig {
            image_id: digest(b"not-applicable-qemu-user").parse()?,
            initial_snapshot_id: digest(b"fresh-user-process").parse()?,
            profile: "qemu-user-fresh-process".to_owned(),
            machine: "none".to_owned(),
            cpu: "qemu64".to_owned(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: Vec::new(),
        },
        target: Target {
            path: target.to_string_lossy().into_owned(),
            binary_id: Some(binary_id),
        },
        actions,
    };
    scenario.refresh_scenario_id()?;
    scenario.validate()?;
    Ok(scenario)
}

fn analysis(target: &Path) -> Result<(BinaryId, AnalysisModel)> {
    let binary_id = binary_id(target)?;
    let image = vF_load(target)?;
    let cfg = DynamicCfg::new(&image, binary_id.clone())?;
    Ok((binary_id, cfg.model().clone()))
}

fn prepare_output(path: &Path) -> Result<()> {
    if path.exists() {
        return Err(format!(
            "refusing to overwrite evaluation output: {}",
            path.display()
        )
        .into());
    }
    fs::create_dir_all(path)?;
    Ok(())
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let data = serde_json::to_vec_pretty(value)?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    use std::io::Write;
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
    use std::io::Write;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn campaign_config(seed: u64, episodes: u64) -> CampaignConfig {
    CampaignConfig {
        vm_profile: "qemu-user-fresh-process".to_owned(),
        rng_seed: seed,
        max_episodes: episodes,
        max_target_execs: episodes,
        max_wall_time_ms: 120_000,
        max_virtual_time_ns: HexU64(u64::MAX),
        max_solver_calls: 0,
        max_solver_time_ms: 0,
        max_actions_per_scenario: 8,
        max_input_bytes_per_field: 64,
    }
}

fn summarize_arm(
    seed: u64,
    executor: &UserExecutor,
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

struct EvaluationDseRecorder {
    output: PathBuf,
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
                write_json(
                    &self.output.join("dse-candidate-scenario.json"),
                    patched.ok_or_else(|| DseError("candidate lacks patched scenario".into()))?,
                )
                .map_err(|error| DseError(error.to_string()))?;
            }
            DseRecordPhase::Completed => write_json(&self.output.join("dse-attempt.json"), attempt)
                .map_err(|error| DseError(error.to_string()))?,
        }
        Ok(())
    }
}

fn persist_external_run(
    output: &Path,
    model: &AnalysisModel,
    scenario: &TestCase,
    run: &EpisodeRun,
) -> Result<()> {
    let episode_id = &run.result.episode_id;
    write_json(
        &output.join("scenarios").join(format!("{episode_id}.json")),
        scenario,
    )?;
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

fn run_dse_arm(
    qemu: &Path,
    target: &Path,
    model: &AnalysisModel,
    scenario: &TestCase,
    output: &Path,
    plugin: &Path,
    config: &CampaignConfig,
) -> Result<ArmSummary> {
    let seed = config.rng_seed;
    let episodes = config.max_episodes;
    let arm_output = output.join(format!("dse-seed-{seed}"));
    fs::create_dir(&arm_output)?;
    for directory in ["episodes", "scenarios", "failures", "reports"] {
        fs::create_dir_all(arm_output.join(directory))?;
    }
    let first_number = seed.saturating_mul(1_000_000).saturating_add(1);
    let first_episode: EpisodeId = format!("episode-{first_number:016}").parse()?;
    let started = Instant::now();
    let traced = QemuUserExecutor::new(
        qemu,
        target,
        arm_output.join("workspaces"),
        Some(plugin.to_owned()),
        Duration::from_secs(2),
    )?;
    let seed_execution = traced.execute(scenario, model, &first_episode)?;
    let mapping = seed_execution
        .mapping
        .clone()
        .ok_or("traced seed has no mapping")?;
    let trace = seed_execution
        .trace
        .clone()
        .ok_or("traced seed has no trace")?;
    let sources = stdin_guest_sources(scenario, &mapping, &trace)?;
    let propagation = propagate_taint(scenario, &mapping, &sources, &trace)?;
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
            && let Ok(condition) =
                select_condition_for_target(model, &mapping, &propagation, target)
        {
            selected = Some(condition);
            break;
        }
    }
    let selected = selected.ok_or("traced seed has no selectable symbolic target")?;
    persist_external_run(&arm_output, model, scenario, &seed_execution.run)?;

    let mut executor = UserExecutor::new(
        qemu.to_owned(),
        target.to_owned(),
        model.clone(),
        arm_output.clone(),
        first_number + 1,
        Duration::from_secs(2),
    )?;
    executor.observe_metrics(&seed_execution.run);
    let seed_episodes = seed_execution.run.vm_episodes;
    let seed_targets = seed_execution.run.target_executions;
    let mutation_budget = episodes - 2;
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

    let example = vulnFuzz::model::DseAttempt::from_json(include_str!(
        "../docs/contracts/examples/dse-attempt.json"
    ))?;
    let mut dse_target = example.target;
    dse_target.block_id = selected.target;
    dse_target.condition_elf_va = selected.site_elf_va;
    dse_target.desired_branch = vulnFuzz::model::DesiredBranch::Taken;
    let mut dse_source = example.source;
    dse_source.episode_id = first_episode;
    dse_source.step_id = "step-0000000000000001".parse()?;
    dse_source.scenario_id = scenario.scenario_id.clone();
    dse_source.analysis_revision = model.analysis_revision.clone();
    let validation_episode: EpisodeId =
        format!("episode-{:016}", first_number + episodes - 1).parse()?;
    let mut validator = QemuUserExecutor::new(
        qemu,
        target,
        arm_output.join("dse-workspaces"),
        Some(plugin.to_owned()),
        Duration::from_secs(2),
    )?;
    let mut recorder = EvaluationDseRecorder {
        output: arm_output.clone(),
    };
    let outcome = run_dse_attempt_with_recorder(
        &Z3Solver::new("z3"),
        &mut validator,
        DseRequest {
            scenario,
            model,
            target: dse_target,
            source: dse_source,
            condition: selected.condition,
            limits: example.limits,
            unsupported_operations: propagation.propagation_losses.clone(),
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
            persist_external_run(&arm_output, model, patched, validation)?;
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
        episodes: summary.progress.counters.episodes + seed_episodes + validation_episodes,
        target_executions: summary.progress.counters.target_execs
            + seed_targets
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

fn compare(options: &BTreeMap<String, String>) -> Result<()> {
    let qemu = PathBuf::from(required(options, "qemu")?);
    let target = PathBuf::from(required(options, "target")?);
    let output = PathBuf::from(required(options, "output")?);
    let episodes = options
        .get("episodes")
        .map(|value| value.parse::<u64>())
        .transpose()?
        .unwrap_or(16);
    if episodes == 0 {
        return Err("episode budget must be positive".into());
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
    prepare_output(&output)?;
    let (_, model) = analysis(&target)?;
    let scenario = base_scenario(&target, model.binary_id.clone(), Some(vec![0; 8]))?;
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
    let mut arms = Vec::new();
    for &seed in &seeds {
        let arm_output = output.join(format!("mutation-seed-{seed}"));
        fs::create_dir(&arm_output)?;
        let mut executor = UserExecutor::new(
            qemu.clone(),
            target.clone(),
            model.clone(),
            arm_output,
            seed.saturating_mul(1_000_000).saturating_add(1),
            Duration::from_secs(2),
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
        arms.push(summarize_arm(seed, &executor, summary, started));
    }
    let z3_available = Command::new("z3")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    let mut dse_arms = Vec::new();
    if z3_available && episodes >= 3 {
        let plugin = output.join("trace.so");
        let built = Command::new("scripts/build-trace-plugin.sh")
            .arg(&plugin)
            .output()?;
        if !built.status.success() {
            return Err(String::from_utf8_lossy(&built.stderr).into_owned().into());
        }
        for &seed in &seeds {
            dse_arms.push(run_dse_arm(
                &qemu,
                &target,
                &model,
                &scenario,
                &output,
                &plugin,
                &campaign_config(seed, episodes),
            )?);
        }
    }
    let dse_completed = !dse_arms.is_empty();
    let comparison = Comparison {
        schema_version: 1,
        backend: "qemu_user".to_owned(),
        state_protocol: "fresh process and workspace per episode; VM snapshots are not applicable".to_owned(),
        common_analysis_revision: model.analysis_revision.as_str().to_owned(),
        common_denominator_blocks: model.blocks.len(),
        budgets,
        mutation_arms: arms,
        dse_arms,
        dse: DseStatus {
            arm: "context_mutations_plus_dse".to_owned(),
            status: if dse_completed { "completed" } else { "not_run" }.to_owned(),
            z3_available,
            reason: if dse_completed {
                "equal per-seed total episode cap: one traced seed, episodes-2 mutation attempts, and one real Z3 concrete validation".to_owned()
            } else {
                "DSE arm requires Z3 and an episode budget of at least three".to_owned()
            },
        },
        limitations: vec![
            "This is a qemu-user comparison, not the required Linux-VM fuzz/DSE comparison.".to_owned(),
            "The DSE arm reserves trace and validation episodes within the same total cap, so it performs fewer ordinary mutation attempts.".to_owned(),
            "The external trigger oracle is evaluated after execution and is not supplied to the mutator, corpus, or solver.".to_owned(),
            "Solver wall time is reported separately from the mutation campaign wall budget.".to_owned(),
        ],
    };
    write_json(&output.join("comparison.json"), &comparison)?;
    println!("{}", serde_json::to_string_pretty(&comparison)?);
    Ok(())
}

fn discover(options: &BTreeMap<String, String>) -> Result<()> {
    let qemu = PathBuf::from(required(options, "qemu")?);
    let target = PathBuf::from(required(options, "target")?);
    let output = PathBuf::from(required(options, "output")?);
    let max_probes = options
        .get("max-probes")
        .map(|value| value.parse::<usize>())
        .transpose()?
        .unwrap_or(48);
    prepare_output(&output)?;
    let (_, model) = analysis(&target)?;
    let mut scenario = base_scenario(&target, model.binary_id.clone(), None)?;
    for action in &mut scenario.actions {
        if let Action::SpawnProcess { argv_hex, .. } = action {
            argv_hex.push(HexBytes::from(b"/tmp/vf-work/vf-probe-input".to_vec()));
        }
    }
    scenario.refresh_scenario_id()?;
    let mut executor = UserExecutor::new(
        qemu,
        target.clone(),
        model.clone(),
        output.clone(),
        1,
        Duration::from_secs(2),
    )?;
    let result = discover_interfaces(
        &scenario,
        &mut executor,
        &DiscoveryConfig {
            max_probes,
            confirm_hints: true,
        },
    )?;
    let confirmed_hints = result
        .hints
        .iter()
        .filter(|hint| hint.confidence == vulnFuzz::model::HintConfidence::Confirmed)
        .count();
    let errors = result.errors.clone();
    let probes_executed = result.probes_executed;
    let report = DiscoveryReport::new(result);
    report.validate()?;
    write_json(&output.join("discovery.json"), &report)?;
    let summary = RealCliSummary {
        schema_version: 1,
        target,
        target_sha256: model.binary_id.as_str().to_owned(),
        qemu_sha256: executor.qemu_sha256.clone(),
        denominator_blocks: model.blocks.len(),
        probes_executed,
        hints: report.hints.len(),
        confirmed_hints,
        errors,
        limitations: vec![
            "Hints describe observed interface sensitivity, not undocumented or malicious behavior.".to_owned(),
            "Network/IPC are unsupported; clock probes are unsupported in qemu-user and remain visible as errors.".to_owned(),
            "No source code, symbols, or expected CLI response are supplied to discovery.".to_owned(),
        ],
    };
    write_json(&output.join("summary.json"), &summary)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn required<'a>(options: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str> {
    options
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| format!("missing --{name}").into())
}

fn parse_options(args: &[String], allowed: &[&str]) -> Result<BTreeMap<String, String>> {
    let mut options = BTreeMap::new();
    let mut index = 0;
    while index < args.len() {
        let name = args[index]
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument: {}", args[index]))?;
        if !allowed.contains(&name) || options.contains_key(name) || index + 1 >= args.len() {
            return Err(format!("invalid or duplicate option: --{name}").into());
        }
        options.insert(name.to_owned(), args[index + 1].clone());
        index += 2;
    }
    Ok(options)
}

fn run() -> Result<()> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let Some(command) = args.first() else {
        return Err(
            "usage: evaluate compare|discover --qemu PATH --target PATH --output DIR [...]".into(),
        );
    };
    match command.as_str() {
        "compare" => compare(&parse_options(
            &args[1..],
            &["qemu", "target", "output", "episodes", "seeds"],
        )?),
        "discover" => discover(&parse_options(
            &args[1..],
            &["qemu", "target", "output", "max-probes"],
        )?),
        _ => Err(format!("unknown evaluation command: {command}").into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("evaluation failed: {error}");
        std::process::exit(1);
    }
}

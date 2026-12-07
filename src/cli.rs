use std::{
    collections::BTreeMap,
    error::Error,
    ffi::{OsStr, OsString},
    fmt::{self, Display, Formatter},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use crate::{
    agent::QemuAgentConfig,
    backend::qemu_system::{QemuSystemVm, QemuSystemVmConfig},
    coverage::parse_coverage_stream,
    discovery::{DiscoveryConfig, DiscoveryReport, ProbeExecutor, discover_interfaces},
    episode::EpisodeConfig,
    loader::vF_load,
    model::{
        Action, AnalysisModel, CampaignManifest, ContractArtifact, EffectKind, EpisodeId, StateId,
        TestCase,
    },
    replay::{ReplayMode, ReplayRequest, replay, replay_mismatches},
    report::RunReport,
    scenario::execute_scenario,
    state_graph::StateGraph,
    store::RunStore,
    system_pipeline::{SpawnCoverage, attach_system_coverage},
    user_pipeline::QemuUserExecutor,
};

#[derive(Debug)]
pub struct CliError(String);

impl CliError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl Display for CliError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for CliError {}

type CliResult<T> = Result<T, CliError>;

const RUN_OPTIONS: &[&str] = &[
    "--scenario",
    "--analysis",
    "--manifest",
    "--episode-id",
    "--run-dir",
    "--backend",
    "--qemu",
    "--qemu-img",
    "--kernel",
    "--initramfs",
    "--image",
    "--restore-snapshot",
    "--coverage-plugin",
    "--trace-plugin",
    "--target-elf",
    "--rtc-base",
    "--timeout-ms",
];
const REPLAY_OPTIONS: &[&str] = &[
    "--episode-id",
    "--finding",
    "--replay-episode-id",
    "--analysis",
    "--end-action",
    "--state",
    "--run-dir",
    "--backend",
    "--qemu",
    "--qemu-img",
    "--kernel",
    "--initramfs",
    "--image",
    "--restore-snapshot",
    "--coverage-plugin",
    "--trace-plugin",
    "--target-elf",
    "--rtc-base",
    "--timeout-ms",
];

const DISCOVER_OPTIONS: &[&str] = &[
    "--scenario",
    "--analysis",
    "--episode-id",
    "--max-probes",
    "--run-dir",
    "--backend",
    "--qemu",
    "--qemu-img",
    "--kernel",
    "--initramfs",
    "--image",
    "--restore-snapshot",
    "--coverage-plugin",
    "--trace-plugin",
    "--target-elf",
    "--rtc-base",
    "--timeout-ms",
];

pub fn dispatch(args: Vec<OsString>) -> CliResult<bool> {
    let Some(command) = args.first().and_then(|arg| arg.to_str()) else {
        return Ok(false);
    };
    match command {
        "run" => run_command(&args[1..]).map(|_| true),
        "replay" => replay_command(&args[1..]).map(|_| true),
        "discover" => discover_command(&args[1..]).map(|_| true),
        _ => Ok(false),
    }
}

fn run_command(args: &[OsString]) -> CliResult<()> {
    let options = Options::parse(args, RUN_OPTIONS)?;
    let scenario = read_contract::<TestCase>(options.required("--scenario")?)?;
    let model = read_contract::<AnalysisModel>(options.required("--analysis")?)?;
    let manifest = read_contract::<CampaignManifest>(options.required("--manifest")?)?;
    validate_manifest(&manifest, &scenario)?;
    let episode_id = parse_id(options.value("--episode-id")?)?;
    let store = RunStore::create(options.path("--run-dir")?, &manifest)
        .map_err(|error| CliError::new(error.to_string()))?;
    store.save_scenario(&scenario).map_err(cli_store)?;
    store.save_analysis(&model).map_err(cli_store)?;
    let backend = options
        .get("--backend")
        .map(|value| {
            value
                .to_str()
                .ok_or_else(|| CliError::new("--backend must be UTF-8"))
        })
        .transpose()?
        .unwrap_or("qemu-system");
    match backend {
        "qemu-system" => {}
        "qemu-user" => {
            return run_user_command(&options, &store, &scenario, &model, episode_id);
        }
        backend => {
            return Err(CliError::new(format!(
                "unsupported backend {backend:?}; expected qemu-system or qemu-user"
            )));
        }
    }
    if options.get("--trace-plugin").is_some() {
        return Err(CliError::new("--trace-plugin requires --backend qemu-user"));
    }
    let mut vm = QemuSystemVm::start(vm_config(&options, &scenario, &episode_id)?)
        .map_err(|error| CliError::new(format!("cannot start QEMU VM: {error}")))?;
    let config = episode_config(&options, &manifest, episode_id)?;
    let execution = execute_scenario(vm.backend_mut(), &scenario, &model, &config);
    let (mut run, spawns, finish_error) = match execution {
        Ok(run) => {
            let spawns = if options.get("--coverage-plugin").is_some() {
                collect_spawns(vm.backend_mut(), &scenario, &config.episode_id, &run.result)?
            } else {
                Vec::new()
            };
            persist_checkpoint_image(&mut vm, &store, &run.result)?;
            let finish = vm.finish().err();
            (run, spawns, finish)
        }
        Err(error) => {
            let _ = vm.kill();
            return Err(CliError::new(error.to_string()));
        }
    };
    if options.get("--coverage-plugin").is_some() {
        attach_cli_coverage(&options, &scenario, &model, &mut run.result, &spawns)?;
    }
    store
        .save_episode(&scenario, &model, &run.result)
        .map_err(cli_store)?;
    let report = RunReport::build(&scenario, &model, &run.result, run.target_executions)
        .map_err(|error| CliError::new(error.to_string()))?;
    store
        .save_report(
            report
                .to_json()
                .map_err(|error| CliError::new(error.to_string()))?,
            &report
                .markdown()
                .map_err(|error| CliError::new(error.to_string()))?,
        )
        .map_err(cli_store)?;
    if let Some(error) = finish_error {
        return Err(CliError::new(format!("QEMU teardown failed: {error}")));
    }
    println!(
        "{}",
        report
            .to_json()
            .map_err(|error| CliError::new(error.to_string()))?
    );
    Ok(())
}

fn run_user_command(
    options: &Options,
    store: &RunStore,
    scenario: &TestCase,
    model: &AnalysisModel,
    episode_id: EpisodeId,
) -> CliResult<()> {
    reject_system_only_options(options)?;
    let timeout_ms = options
        .get("--timeout-ms")
        .map(parse_usize)
        .transpose()?
        .unwrap_or(30_000);
    let executor = QemuUserExecutor::new(
        options.path("--qemu")?,
        options.path("--target-elf")?,
        store.root().join("user-workspaces"),
        options.get("--trace-plugin").map(PathBuf::from),
        Duration::from_millis(timeout_ms as u64),
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    let execution = executor
        .execute(scenario, model, &episode_id)
        .map_err(|error| CliError::new(error.to_string()))?;
    let run = execution.run;
    store
        .save_episode(scenario, model, &run.result)
        .map_err(cli_store)?;
    let report = RunReport::build(scenario, model, &run.result, run.target_executions)
        .map_err(|error| CliError::new(error.to_string()))?;
    store
        .save_report(
            report
                .to_json()
                .map_err(|error| CliError::new(error.to_string()))?,
            &report
                .markdown()
                .map_err(|error| CliError::new(error.to_string()))?,
        )
        .map_err(cli_store)?;
    println!(
        "{}",
        report
            .to_json()
            .map_err(|error| CliError::new(error.to_string()))?
    );
    Ok(())
}

fn replay_command(args: &[OsString]) -> CliResult<()> {
    let options = Options::parse(args, REPLAY_OPTIONS)?;
    let store = RunStore::open(options.path("--run-dir")?).map_err(cli_store)?;
    let finding = match options.get("--finding") {
        Some(value) => {
            if options.get("--episode-id").is_some() {
                return Err(CliError::new(
                    "--finding and --episode-id are mutually exclusive",
                ));
            }
            let id = parse_id(value)?;
            Some(store.load_finding(&id).map_err(cli_store)?)
        }
        None => None,
    };
    let original_id: EpisodeId = if let Some(finding) = &finding {
        finding
            .minimal_pair
            .as_ref()
            .and_then(|pair| pair.trigger_episodes.last())
            .cloned()
            .or_else(|| finding.observed_episodes.last().cloned())
            .or_else(|| finding.repeated_episodes.last().cloned())
            .ok_or_else(|| CliError::new("Finding has no trigger episode for replay"))?
    } else {
        parse_id(options.value("--episode-id")?)?
    };
    let original = store.load_episode(&original_id).map_err(cli_store)?;
    let scenario = store
        .load_scenario(&original.scenario_id)
        .map_err(cli_store)?;
    let finding_end = if let Some(finding) = &finding {
        finding
            .validate()
            .map_err(|error| CliError::new(error.to_string()))?;
        if finding.scenario_id != scenario.scenario_id
            || finding.action_index >= scenario.actions.len()
        {
            return Err(CliError::new(
                "Finding scenario or prefix differs from its stored TestCase",
            ));
        }
        if let Some(attempt_id) = &finding.dse_attempt_id {
            let attempt = store.load_dse_attempt(attempt_id).map_err(cli_store)?;
            finding
                .validate_against_dse(&attempt)
                .map_err(|error| CliError::new(error.to_string()))?;
        }
        Some(finding.action_index + 1)
    } else {
        None
    };
    let model = read_contract::<AnalysisModel>(options.required("--analysis")?)?;
    let replay_id = parse_id(options.value("--replay-episode-id")?)?;
    let end_action = match options.get("--end-action") {
        Some(value) => {
            let end = parse_usize(value)?;
            if finding_end.is_some_and(|expected| expected != end) {
                return Err(CliError::new(
                    "replay --finding cannot override its evidence prefix",
                ));
            }
            end
        }
        None => finding_end.unwrap_or(original.steps.len()),
    };
    let mode = match options.get("--state") {
        Some(state) => ReplayMode::FromCheckpoint(
            state
                .to_str()
                .ok_or_else(|| CliError::new("StateId must be UTF-8"))?
                .parse::<StateId>()
                .map_err(|error| CliError::new(error.to_string()))?,
        ),
        None => ReplayMode::Full,
    };
    let mut graph = StateGraph::new();
    graph
        .import_episode(&scenario, &model, &original)
        .map_err(|error| CliError::new(error.to_string()))?;
    let backend = options
        .get("--backend")
        .map(|value| {
            value
                .to_str()
                .ok_or_else(|| CliError::new("--backend must be UTF-8"))
        })
        .transpose()?
        .unwrap_or("qemu-system");
    if backend == "qemu-user" {
        return replay_user_command(
            &options,
            &store,
            ReplayRequest {
                scenario: &scenario,
                model: &model,
                original: &original,
                graph: &graph,
                end_action,
                mode,
            },
            replay_id,
            finding.as_ref(),
        );
    }
    if backend != "qemu-system" {
        return Err(CliError::new(format!(
            "unsupported backend {backend:?}; expected qemu-system or qemu-user"
        )));
    }
    if options.get("--trace-plugin").is_some() {
        return Err(CliError::new("--trace-plugin requires --backend qemu-user"));
    }
    let manifest = store.manifest().map_err(cli_store)?;
    let mut config = vm_config(&options, &scenario, &replay_id)?;
    if let ReplayMode::FromCheckpoint(state_id) = &mode {
        let node = graph.get(state_id).ok_or_else(|| {
            CliError::new("checkpoint state disappeared from the imported StateGraph")
        })?;
        let image = store
            .root()
            .join("episodes")
            .join(original.episode_id.as_str())
            .join("checkpoints.qcow2");
        if !image.is_file() {
            return Err(CliError::new(format!(
                "checkpoint artifact is missing: {}",
                image.display()
            )));
        }
        config.source_image = image;
        config.restore_snapshot = Some(format!(
            "vf-{}-{}",
            node.episode_id.as_str(),
            node.step_id.as_str()
        ));
    }
    let mut vm = QemuSystemVm::start(config)
        .map_err(|error| CliError::new(format!("cannot start replay VM: {error}")))?;
    let config = episode_config(&options, &manifest, replay_id)?;
    let result = replay(
        vm.backend_mut(),
        ReplayRequest {
            scenario: &scenario,
            model: &model,
            original: &original,
            graph: &graph,
            end_action,
            mode,
        },
        &config,
    );
    let (mut report_result, spawns, finish_error) = match result {
        Ok(report) => {
            if options.get("--coverage-plugin").is_some() {
                let spawns = collect_spawns(
                    vm.backend_mut(),
                    &scenario,
                    &config.episode_id,
                    &report.run.result,
                )?;
                persist_checkpoint_image(&mut vm, &store, &report.run.result)?;
                let finish = vm.finish().err();
                (report, spawns, finish)
            } else {
                persist_checkpoint_image(&mut vm, &store, &report.run.result)?;
                let finish = vm.finish().err();
                (report, Vec::new(), finish)
            }
        }
        Err(error) => {
            let _ = vm.kill();
            return Err(CliError::new(error.to_string()));
        }
    };
    if options.get("--coverage-plugin").is_some() {
        attach_cli_coverage(
            &options,
            &scenario,
            &model,
            &mut report_result.run.result,
            &spawns,
        )?;
        report_result.mismatches = replay_mismatches(
            &original,
            &report_result.run.result,
            report_result.start_action,
            report_result.end_action,
        );
    }
    store
        .save_episode(&scenario, &model, &report_result.run.result)
        .map_err(cli_store)?;
    let mut report = RunReport::build(
        &scenario,
        &model,
        &report_result.run.result,
        report_result.run.target_executions,
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    if let Some(finding) = &finding {
        report.findings.push(finding.finding_id.clone());
    }
    store
        .save_report(
            report
                .to_json()
                .map_err(|error| CliError::new(error.to_string()))?,
            &report
                .markdown()
                .map_err(|error| CliError::new(error.to_string()))?,
        )
        .map_err(cli_store)?;
    if let Some(error) = finish_error {
        return Err(CliError::new(format!("QEMU teardown failed: {error}")));
    }
    if !report_result.matches_original() {
        return Err(CliError::new(format!(
            "replay mismatch: {}",
            report_result.mismatches.join("; ")
        )));
    }
    println!(
        "{}",
        report
            .to_json()
            .map_err(|error| CliError::new(error.to_string()))?
    );
    Ok(())
}

fn replay_user_command(
    options: &Options,
    store: &RunStore,
    request: ReplayRequest<'_>,
    replay_id: EpisodeId,
    finding: Option<&crate::model::Finding>,
) -> CliResult<()> {
    let ReplayRequest {
        scenario,
        model,
        original,
        end_action,
        mode,
        ..
    } = request;
    reject_system_only_options(options)?;
    if original.backend != crate::model::Backend::QemuUser {
        return Err(CliError::new(
            "qemu-user replay requires an original qemu-user episode",
        ));
    }
    if mode != ReplayMode::Full || end_action != scenario.actions.len() {
        return Err(CliError::new(
            "qemu-user supports only full replay without checkpoint state or a shortened prefix",
        ));
    }
    let timeout_ms = options
        .get("--timeout-ms")
        .map(parse_usize)
        .transpose()?
        .unwrap_or(30_000);
    let executor = QemuUserExecutor::new(
        options.path("--qemu")?,
        options.path("--target-elf")?,
        store.root().join("user-replay-workspaces"),
        options.get("--trace-plugin").map(PathBuf::from),
        Duration::from_millis(timeout_ms as u64),
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    let execution = executor
        .execute(scenario, model, &replay_id)
        .map_err(|error| CliError::new(error.to_string()))?;
    let run = execution.run;
    let expected = normalized_user_replay(original);
    let actual = normalized_user_replay(&run.result);
    let mismatches = replay_mismatches(&expected, &actual, 0, end_action);
    store
        .save_episode(scenario, model, &run.result)
        .map_err(cli_store)?;
    let mut report = RunReport::build(scenario, model, &run.result, run.target_executions)
        .map_err(|error| CliError::new(error.to_string()))?;
    if let Some(finding) = finding {
        report.findings.push(finding.finding_id.clone());
    }
    store
        .save_report(
            report
                .to_json()
                .map_err(|error| CliError::new(error.to_string()))?,
            &report
                .markdown()
                .map_err(|error| CliError::new(error.to_string()))?,
        )
        .map_err(cli_store)?;
    if !mismatches.is_empty() {
        return Err(CliError::new(format!(
            "replay mismatch: {}",
            mismatches.join("; ")
        )));
    }
    println!(
        "{}",
        report
            .to_json()
            .map_err(|error| CliError::new(error.to_string()))?
    );
    Ok(())
}

fn normalized_user_replay(episode: &crate::model::EpisodeResult) -> crate::model::EpisodeResult {
    let mut normalized = episode.clone();
    for step in &mut normalized.steps {
        if let Some(coverage) = &mut step.coverage {
            coverage.unmapped_guest_vas.clear();
        }
        for effect in &mut step.effects {
            if effect.kind == EffectKind::Process {
                effect.data_hex = None;
                effect.digest = None;
            }
        }
    }
    normalized
}

fn discover_command(args: &[OsString]) -> CliResult<()> {
    let options = Options::parse(args, DISCOVER_OPTIONS)?;
    let store = RunStore::open(options.path("--run-dir")?).map_err(cli_store)?;
    let scenario = read_contract::<TestCase>(options.required("--scenario")?)?;
    let model = read_contract::<AnalysisModel>(options.required("--analysis")?)?;
    let manifest = store.manifest().map_err(cli_store)?;
    validate_manifest(&manifest, &scenario)?;
    let first_episode = parse_id(options.value("--episode-id")?)?;
    let max_probes = options
        .get("--max-probes")
        .map(parse_usize)
        .transpose()?
        .unwrap_or(48);
    let backend = options
        .get("--backend")
        .map(|value| {
            value
                .to_str()
                .ok_or_else(|| CliError::new("--backend must be UTF-8"))
        })
        .transpose()?
        .unwrap_or("qemu-system");
    if backend == "qemu-user" {
        return discover_user_command(
            &options,
            store,
            &scenario,
            &model,
            first_episode,
            max_probes,
        );
    }
    if backend != "qemu-system" {
        return Err(CliError::new(format!(
            "unsupported backend {backend:?}; expected qemu-system or qemu-user"
        )));
    }
    if options.get("--trace-plugin").is_some() {
        return Err(CliError::new("--trace-plugin requires --backend qemu-user"));
    }
    let mut executor = QemuProbeExecutor {
        options: &options,
        store,
        model: &model,
        manifest: &manifest,
        next_episode: episode_number(&first_episode)?,
        timeout_ms: options
            .get("--timeout-ms")
            .map(parse_usize)
            .transpose()?
            .unwrap_or(30_000),
    };
    let result = discover_interfaces(
        &scenario,
        &mut executor,
        &DiscoveryConfig {
            max_probes,
            confirm_hints: true,
        },
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    let report = DiscoveryReport::new(result);
    executor.store.save_discovery(&report).map_err(cli_store)?;
    println!(
        "{}",
        report
            .to_json()
            .map_err(|error| CliError::new(error.to_string()))?
    );
    Ok(())
}

fn discover_user_command(
    options: &Options,
    store: RunStore,
    scenario: &TestCase,
    model: &AnalysisModel,
    first_episode: EpisodeId,
    max_probes: usize,
) -> CliResult<()> {
    reject_system_only_options(options)?;
    let timeout_ms = options
        .get("--timeout-ms")
        .map(parse_usize)
        .transpose()?
        .unwrap_or(30_000);
    let executor = QemuUserExecutor::new(
        options.path("--qemu")?,
        options.path("--target-elf")?,
        store.root().join("user-discovery-workspaces"),
        options.get("--trace-plugin").map(PathBuf::from),
        Duration::from_millis(timeout_ms as u64),
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    let mut executor = UserProbeExecutor {
        executor,
        store,
        model,
        next_episode: episode_number(&first_episode)?,
    };
    let result = discover_interfaces(
        scenario,
        &mut executor,
        &DiscoveryConfig {
            max_probes,
            confirm_hints: true,
        },
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    let report = DiscoveryReport::new(result);
    executor.store.save_discovery(&report).map_err(cli_store)?;
    println!(
        "{}",
        report
            .to_json()
            .map_err(|error| CliError::new(error.to_string()))?
    );
    Ok(())
}

fn reject_system_only_options(options: &Options) -> CliResult<()> {
    for option in [
        "--qemu-img",
        "--kernel",
        "--initramfs",
        "--image",
        "--restore-snapshot",
        "--coverage-plugin",
        "--rtc-base",
    ] {
        if options.get(option).is_some() {
            return Err(CliError::new(format!(
                "{option} requires --backend qemu-system"
            )));
        }
    }
    Ok(())
}

fn collect_spawns(
    backend: &mut crate::backend::qemu_system::QemuSystemBackend,
    scenario: &TestCase,
    episode_id: &EpisodeId,
    episode: &crate::model::EpisodeResult,
) -> CliResult<Vec<SpawnCoverage>> {
    scenario
        .actions
        .iter()
        .enumerate()
        .filter_map(|(index, action)| {
            if !episode
                .steps
                .iter()
                .any(|step| step.action_index == index && step.process_created == Some(true))
            {
                return None;
            }
            let Action::SpawnProcess { process_ref, .. } = action else {
                return None;
            };
            let step_id = format!("step-{:016}", index + 1).parse().ok()?;
            Some((index, step_id, process_ref))
        })
        .map(|(action_index, step_id, process_ref)| {
            let process = backend
                .agent_mut()
                .observe_process(episode_id, &step_id, action_index, process_ref)
                .map_err(|error| {
                    CliError::new(format!("cannot observe spawned process: {error}"))
                })?;
            Ok(SpawnCoverage {
                action_index,
                step_id,
                process,
            })
        })
        .collect()
}

fn attach_cli_coverage(
    options: &Options,
    scenario: &TestCase,
    model: &AnalysisModel,
    episode: &mut crate::model::EpisodeResult,
    spawns: &[SpawnCoverage],
) -> CliResult<()> {
    let target = options.required("--target-elf")?;
    let image =
        vF_load(target).map_err(|error| CliError::new(format!("{}: {error}", target.display())))?;
    let coverage_path = options
        .path("--run-dir")?
        .join("episodes")
        .join(episode.episode_id.as_str())
        .join("plugin-coverage.bin");
    let bytes = fs::read(&coverage_path)
        .map_err(|error| CliError::new(format!("{}: {error}", coverage_path.display())))?;
    let stream = parse_coverage_stream(&bytes);
    attach_system_coverage(&image, scenario, model, episode, &stream, spawns)
        .map_err(|error| CliError::new(error.to_string()))?;
    episode
        .validate_against(scenario, model)
        .map_err(|error| CliError::new(error.to_string()))?;
    Ok(())
}

fn persist_checkpoint_image(
    vm: &mut QemuSystemVm,
    store: &RunStore,
    episode: &crate::model::EpisodeResult,
) -> CliResult<()> {
    if episode.state_nodes.is_empty() {
        return Ok(());
    }
    let directory = store
        .root()
        .join("episodes")
        .join(episode.episode_id.as_str());
    fs::create_dir_all(&directory).map_err(|error| CliError::new(error.to_string()))?;
    vm.export_disk_image(directory.join("checkpoints.qcow2"))
        .map_err(|error| CliError::new(format!("cannot persist VM checkpoints: {error}")))
}

fn probe_observation(
    scenario: &TestCase,
    episode: &crate::model::EpisodeResult,
) -> Result<crate::probes::ProbeObservation, crate::discovery::DiscoveryError> {
    let spawn_index = scenario
        .actions
        .iter()
        .position(|action| matches!(action, Action::SpawnProcess { .. }))
        .ok_or_else(|| crate::discovery::DiscoveryError("probe scenario lacks spawn".into()))?;
    let step = episode
        .steps
        .iter()
        .find(|step| step.action_index == spawn_index)
        .ok_or_else(|| {
            crate::discovery::DiscoveryError("probe episode lacks its spawn step".into())
        })?;
    let output = |kind| {
        step.effects
            .iter()
            .find(|effect| effect.kind == kind)
            .and_then(|effect| effect.data_hex.as_ref())
            .map(|data| data.as_bytes().to_vec())
            .unwrap_or_default()
    };
    Ok(crate::probes::ProbeObservation {
        episode_id: episode.episode_id.clone(),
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
            .unwrap_or(crate::model::Quality::Invalid),
    })
}

struct UserProbeExecutor<'a> {
    executor: QemuUserExecutor,
    store: RunStore,
    model: &'a AnalysisModel,
    next_episode: u64,
}

impl ProbeExecutor for UserProbeExecutor<'_> {
    fn execute(
        &mut self,
        scenario: &TestCase,
    ) -> Result<crate::probes::ProbeObservation, crate::discovery::DiscoveryError> {
        let number = self.next_episode;
        self.next_episode = self.next_episode.checked_add(1).ok_or_else(|| {
            crate::discovery::DiscoveryError("probe EpisodeId space exhausted".into())
        })?;
        let episode_id: EpisodeId = format!("episode-{number:016}").parse().map_err(
            |error: crate::model::ContractError| {
                crate::discovery::DiscoveryError(error.to_string())
            },
        )?;
        self.store
            .save_scenario(scenario)
            .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        let execution = self
            .executor
            .execute(scenario, self.model, &episode_id)
            .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        self.store
            .save_episode(scenario, self.model, &execution.run.result)
            .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        probe_observation(scenario, &execution.run.result)
    }
}

struct QemuProbeExecutor<'a> {
    options: &'a Options,
    store: RunStore,
    model: &'a AnalysisModel,
    manifest: &'a CampaignManifest,
    next_episode: u64,
    timeout_ms: usize,
}

impl ProbeExecutor for QemuProbeExecutor<'_> {
    fn execute(
        &mut self,
        scenario: &TestCase,
    ) -> Result<crate::probes::ProbeObservation, crate::discovery::DiscoveryError> {
        let number = self.next_episode;
        self.next_episode = self.next_episode.checked_add(1).ok_or_else(|| {
            crate::discovery::DiscoveryError("probe EpisodeId space exhausted".into())
        })?;
        let episode_id: EpisodeId = format!("episode-{number:016}")
            .parse::<EpisodeId>()
            .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        self.store
            .save_scenario(scenario)
            .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        let mut vm = QemuSystemVm::start(
            vm_config(self.options, scenario, &episode_id)
                .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?,
        )
        .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        let config = EpisodeConfig {
            episode_id: episode_id.clone(),
            qemu_sha256: self.manifest.qemu_sha256.clone(),
            agent_sha256: self.manifest.agent_sha256.clone(),
            wall_timeout: Duration::from_millis(self.timeout_ms as u64)
                .saturating_add(Duration::from_secs(30)),
            process_timeout: Duration::from_millis(self.timeout_ms as u64),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let execution = execute_scenario(vm.backend_mut(), scenario, self.model, &config);
        let (mut run, spawns, finish) = match execution {
            Ok(run) => {
                let spawns = if self.options.get("--coverage-plugin").is_some() {
                    collect_spawns(vm.backend_mut(), scenario, &episode_id, &run.result)
                        .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?
                } else {
                    Vec::new()
                };
                persist_checkpoint_image(&mut vm, &self.store, &run.result)
                    .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
                let finish = vm.finish().err();
                (run, spawns, finish)
            }
            Err(error) => {
                let _ = vm.kill();
                return Err(crate::discovery::DiscoveryError(error.to_string()));
            }
        };
        if self.options.get("--coverage-plugin").is_some() {
            attach_cli_coverage(self.options, scenario, self.model, &mut run.result, &spawns)
                .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        }
        self.store
            .save_episode(scenario, self.model, &run.result)
            .map_err(|error| crate::discovery::DiscoveryError(error.to_string()))?;
        if let Some(error) = finish {
            return Err(crate::discovery::DiscoveryError(error.to_string()));
        }
        probe_observation(scenario, &run.result)
    }
}

fn episode_number(id: &EpisodeId) -> CliResult<u64> {
    id.as_str()
        .strip_prefix("episode-")
        .expect("validated EpisodeId")
        .parse()
        .map_err(|error| CliError::new(format!("invalid EpisodeId number: {error}")))
}

fn validate_manifest(manifest: &CampaignManifest, scenario: &TestCase) -> CliResult<()> {
    if manifest.initial_scenario_id != scenario.scenario_id
        || manifest.vm_image_id != scenario.vm.image_id
        || manifest.initial_snapshot_id != scenario.vm.initial_snapshot_id
        || scenario.target.binary_id.as_ref() != Some(&manifest.target_binary_id)
    {
        return Err(CliError::new("manifest and scenario identities differ"));
    }
    Ok(())
}

fn vm_config(
    options: &Options,
    scenario: &TestCase,
    episode_id: &EpisodeId,
) -> CliResult<QemuSystemVmConfig> {
    if scenario.vm.memory_bytes == 0 || !scenario.vm.memory_bytes.is_multiple_of(1024 * 1024) {
        return Err(CliError::new(
            "VM memory must be a positive whole number of MiB",
        ));
    }
    let run_dir = options.path("--run-dir")?;
    let coverage_plugin = options.get("--coverage-plugin").map(PathBuf::from);
    let coverage_output = coverage_plugin.as_ref().map(|_| {
        run_dir
            .join("episodes")
            .join(episode_id.as_str())
            .join("plugin-coverage.bin")
    });
    if let Some(output) = &coverage_output {
        fs::create_dir_all(output.parent().expect("coverage path has a parent"))
            .map_err(|error| CliError::new(error.to_string()))?;
    }
    let diagnostics_output = run_dir
        .join("episodes")
        .join(episode_id.as_str())
        .join("qemu.stderr");
    fs::create_dir_all(
        diagnostics_output
            .parent()
            .expect("diagnostics path has a parent"),
    )
    .map_err(|error| CliError::new(error.to_string()))?;
    Ok(QemuSystemVmConfig {
        qemu: options.path("--qemu")?,
        qemu_img: options.path("--qemu-img")?,
        kernel: options.path("--kernel")?,
        initramfs: options.path("--initramfs")?,
        source_image: options.path("--image")?,
        work_directory: run_dir.join("vm").join(episode_id.as_str()),
        restore_snapshot: options
            .get("--restore-snapshot")
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_owned)
                    .ok_or_else(|| CliError::new("snapshot label must be UTF-8"))
            })
            .transpose()?,
        coverage_plugin,
        coverage_output,
        trace: None,
        diagnostics_output: Some(diagnostics_output),
        machine: scenario.vm.machine.clone(),
        cpu: scenario.vm.cpu.clone(),
        memory_mb: scenario.vm.memory_bytes / (1024 * 1024),
        rtc_base: options.text("--rtc-base")?,
        agent: QemuAgentConfig {
            vmstate_device: "disk0".to_owned(),
            writable_devices: vec!["disk0".to_owned()],
            snapshot_timeout: Duration::from_secs(30),
        },
        startup_timeout: Duration::from_secs(60),
        io_timeout: Duration::from_millis(
            options
                .get("--timeout-ms")
                .map(parse_usize)
                .transpose()?
                .unwrap_or(30_000) as u64,
        )
        .saturating_add(Duration::from_secs(30)),
        shutdown_timeout: Duration::from_secs(10),
    })
}

fn episode_config(
    options: &Options,
    manifest: &CampaignManifest,
    episode_id: EpisodeId,
) -> CliResult<EpisodeConfig> {
    let timeout = options
        .get("--timeout-ms")
        .map(parse_usize)
        .transpose()?
        .unwrap_or(30_000);
    Ok(EpisodeConfig {
        episode_id,
        qemu_sha256: manifest.qemu_sha256.clone(),
        agent_sha256: manifest.agent_sha256.clone(),
        wall_timeout: Duration::from_millis(timeout as u64).saturating_add(Duration::from_secs(30)),
        process_timeout: Duration::from_millis(timeout as u64),
        cancelled: Arc::new(AtomicBool::new(false)),
    })
}

fn read_contract<T: ContractArtifact>(path: &Path) -> CliResult<T> {
    let json = fs::read_to_string(path)
        .map_err(|error| CliError::new(format!("{}: {error}", path.display())))?;
    T::from_json(&json).map_err(|error| CliError::new(format!("{}: {error}", path.display())))
}

fn parse_id<T: std::str::FromStr>(value: &OsStr) -> CliResult<T>
where
    T::Err: Display,
{
    value
        .to_str()
        .ok_or_else(|| CliError::new("identifier must be UTF-8"))?
        .parse::<T>()
        .map_err(|error| CliError::new(error.to_string()))
}

fn parse_usize(value: &OsStr) -> CliResult<usize> {
    value
        .to_str()
        .ok_or_else(|| CliError::new("number must be UTF-8"))?
        .parse::<usize>()
        .map_err(|error| CliError::new(format!("invalid number: {error}")))
}

fn cli_store(error: impl Display) -> CliError {
    CliError::new(error.to_string())
}

struct Options {
    values: BTreeMap<String, OsString>,
}

impl Options {
    fn parse(args: &[OsString], allowed: &[&str]) -> CliResult<Self> {
        let mut values = BTreeMap::new();
        let mut index = 0;
        while index < args.len() {
            let name = args[index]
                .to_str()
                .ok_or_else(|| CliError::new("option name must be UTF-8"))?;
            if !allowed.contains(&name) {
                return Err(CliError::new(format!("unknown option {name}")));
            }
            if index + 1 >= args.len() {
                return Err(CliError::new(format!("expected a value for {name}")));
            }
            if values
                .insert(name.to_owned(), args[index + 1].clone())
                .is_some()
            {
                return Err(CliError::new(format!("duplicate option {name}")));
            }
            index += 2;
        }
        Ok(Self { values })
    }

    fn get(&self, name: &str) -> Option<&OsStr> {
        self.values.get(name).map(OsString::as_os_str)
    }

    fn required(&self, name: &str) -> CliResult<&Path> {
        self.value(name).map(Path::new)
    }

    fn value(&self, name: &str) -> CliResult<&OsStr> {
        self.get(name)
            .ok_or_else(|| CliError::new(format!("missing {name}")))
    }

    fn path(&self, name: &str) -> CliResult<PathBuf> {
        Ok(self.required(name)?.to_owned())
    }

    fn text(&self, name: &str) -> CliResult<String> {
        self.get(name)
            .ok_or_else(|| CliError::new(format!("missing {name}")))?
            .to_str()
            .map(str::to_owned)
            .ok_or_else(|| CliError::new(format!("{name} must be UTF-8")))
    }
}

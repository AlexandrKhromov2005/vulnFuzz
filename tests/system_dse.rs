#![cfg(target_os = "linux")]

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{ActionOutput, QemuAgentConfig},
    backend::qemu_system::{QemuSystemVm, QemuSystemVmConfig},
    dse::{DseRequest, run_dse_attempt},
    dynamic_cfg::DynamicCfg,
    episode::EpisodeBackend,
    loader::vF_load,
    model::{
        Action, ContractArtifact, DesiredBranch, EdgeKind, EpisodeId, HexBytes, HexU64, Quality,
        StepOutcome, Target, TestCase, VmConfig,
    },
    propagation::{propagate_taint, select_condition_for_target},
    scenario_mutations::{MutationKind, MutationLimits, ScenarioMutator},
    solver::Z3Solver,
    symbolic::stdin_guest_sources_for_process,
    system_pipeline::QemuSystemExecutor,
};

struct TestRoot(PathBuf);

impl Drop for TestRoot {
    fn drop(&mut self) {
        if std::env::var_os("VF_TEST_KEEP").is_some() || std::thread::panicking() {
            eprintln!("preserving system DSE artifacts at {}", self.0.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn cargo_binary(name: &str) -> PathBuf {
    let output = Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    PathBuf::from(metadata["target_directory"].as_str().unwrap())
        .join("debug")
        .join(name)
}

fn episode(number: u64) -> EpisodeId {
    format!("episode-{number:016}").parse().unwrap()
}

fn run(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "command failed: {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn base_config(root: &Path, fixtures: &Path, base: &Path) -> QemuSystemVmConfig {
    QemuSystemVmConfig {
        qemu: std::env::var_os("VF_TEST_QEMU")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-system-x86_64")),
        qemu_img: std::env::var_os("VF_TEST_QEMU_IMG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-img")),
        kernel: std::env::var_os("VF_TEST_KERNEL")
            .map(PathBuf::from)
            .expect("VF_TEST_KERNEL is required"),
        initramfs: fixtures.join("vm/fixtures.cpio"),
        source_image: base.to_owned(),
        work_directory: root.join("executor"),
        restore_snapshot: None,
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
    }
}

fn stateful_scenario(model: &vulnFuzz::model::AnalysisModel) -> (TestCase, String, usize) {
    let mut base = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"system-stateful-base").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"system-image").parse().unwrap(),
            initial_snapshot_id: digest(b"system-initial").parse().unwrap(),
            profile: "linux-x86_64-deterministic-v1".into(),
            machine: "pc-i440fx-9.2".into(),
            cpu: "qemu64".into(),
            memory_bytes: 512 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: vec!["virtio-blk-pci".into(), "virtconsole".into()],
        },
        target: Target {
            path: "/fixtures/stateful".into(),
            binary_id: Some(model.binary_id.clone()),
        },
        actions: vec![
            Action::SpawnProcess {
                action_id: "spawn-first".into(),
                process_ref: "first".into(),
                argv_hex: vec![HexBytes::from(b"/fixtures/stateful".to_vec())],
                cwd: "/tmp/vf-work".into(),
            },
            Action::WriteStdin {
                action_id: "stdin-first".into(),
                process_ref: "first".into(),
                data_hex: HexBytes::from(vec![0; 4]),
                close_after: true,
            },
        ],
    };
    base.refresh_scenario_id().unwrap();
    for seed in 0..256 {
        let Ok(mutated) = ScenarioMutator::new(seed).mutate_with_kind(
            &base,
            &MutationLimits::default(),
            MutationKind::InsertAction,
        ) else {
            continue;
        };
        for index in 2..mutated.scenario.actions.len() - 1 {
            let Action::SpawnProcess { process_ref, .. } = &mutated.scenario.actions[index] else {
                continue;
            };
            let process_ref = process_ref.clone();
            if process_ref.starts_with("mut-")
                && matches!(
                    &mutated.scenario.actions[index + 1],
                    Action::WriteStdin { process_ref: stdin_ref, data_hex, .. }
                        if stdin_ref == &process_ref && data_hex.len() == 4
                )
            {
                return (mutated.scenario, process_ref, index);
            }
        }
    }
    panic!("mutator did not create the second stateful process")
}

#[test]
#[ignore = "requires VF_TEST_KERNEL, pinned QEMU, plugins, fixtures and real Z3"]
fn linux_vm_mutator_created_stateful_trigger_is_reached_through_real_dse() {
    let root =
        TestRoot(PathBuf::from("target").join(format!("vf16-system-dse-{}", std::process::id())));
    fs::create_dir(&root.0).unwrap();
    let fixtures = root.0.join("fixtures");
    run(Command::new("scripts/build-fixtures.sh")
        .arg(&fixtures)
        .arg("--agent")
        .arg(cargo_binary("vuln-fuzz-agent"))
        .arg("--busybox")
        .arg(
            std::env::var_os("VF_TEST_BUSYBOX")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/usr/bin/busybox")),
        ));
    let coverage_plugin = root.0.join("coverage.so");
    run(Command::new("scripts/build-coverage-plugin.sh").arg(&coverage_plugin));
    let trace_plugin = root.0.join("trace.so");
    run(Command::new("scripts/build-trace-plugin.sh").arg(&trace_plugin));
    let base = root.0.join("base.qcow2");
    run(Command::new("build/qemu/qemu-img")
        .args(["create", "-f", "qcow2"])
        .arg(&base)
        .arg("1M"));
    let mut bootstrap_config = base_config(&root.0, &fixtures, &base);
    bootstrap_config.work_directory = root.0.join("bootstrap");
    let mut bootstrap = QemuSystemVm::start(bootstrap_config).unwrap();
    let checkpoint = bootstrap.backend_mut().execute(
        &episode(0),
        &"step-0000000000000001".parse().unwrap(),
        0,
        &Action::Checkpoint {
            action_id: "initial".into(),
            label: "initial".into(),
        },
    );
    let ActionOutput::Checkpoint {
        snapshot_id: Some(snapshot_id),
        ..
    } = checkpoint.unwrap()
    else {
        panic!("bootstrap checkpoint has no SnapshotId")
    };
    let snapshot = root.0.join("initial.qcow2");
    bootstrap.export_disk_image(&snapshot).unwrap();
    bootstrap.finish().unwrap();

    let target = fixtures.join("bin/pie/stateful");
    let image = vF_load(&target).unwrap();
    let cfg =
        DynamicCfg::new(&image, digest(&fs::read(&target).unwrap()).parse().unwrap()).unwrap();
    let model = cfg.model();
    let (mut scenario, second_ref, mut second_index) = stateful_scenario(model);
    scenario.actions.insert(
        second_index,
        Action::Checkpoint {
            action_id: "state-armed".into(),
            label: "state-armed".into(),
        },
    );
    second_index += 1;
    scenario.actions.insert(
        second_index,
        Action::AdvanceClock {
            action_id: "stateful-clock".into(),
            delta_ns: HexU64(1),
        },
    );
    second_index += 1;
    scenario.vm.image_id = digest(&fs::read(&snapshot).unwrap()).parse().unwrap();
    scenario.vm.initial_snapshot_id = snapshot_id;
    scenario.refresh_scenario_id().unwrap();
    let mut config = base_config(&root.0, &fixtures, &snapshot);
    config.restore_snapshot = Some("vf-episode-0000000000000000-step-0000000000000001".into());
    let qemu_sha256 = digest(&fs::read(&config.qemu).unwrap()).parse().unwrap();
    let agent_sha256 = digest(&fs::read(cargo_binary("vuln-fuzz-agent")).unwrap())
        .parse()
        .unwrap();
    let mut executor = QemuSystemExecutor::new(
        config,
        &target,
        coverage_plugin,
        Some(trace_plugin),
        Duration::from_secs(30),
        qemu_sha256,
        agent_sha256,
    )
    .unwrap();

    let baseline = executor.execute(&scenario, model, &episode(1)).unwrap();
    assert_eq!(baseline.run.result.outcome, StepOutcome::Completed);
    let source_step = baseline
        .run
        .result
        .steps
        .iter()
        .find(|step| step.action_index == second_index)
        .unwrap();
    let baseline_mapping = source_step.mapping.as_ref().unwrap();
    let traced = executor
        .execute_traced(
            &scenario,
            model,
            &episode(2),
            &source_step.step_id,
            baseline_mapping,
        )
        .unwrap();
    assert_eq!(traced.run.result.outcome, StepOutcome::Completed);
    let trace = traced.trace.as_ref().unwrap();
    assert_ne!(trace.quality, Quality::Invalid, "{:?}", trace.errors);
    assert!(!trace.unknown_overflow, "{:?}", trace.errors);
    eprintln!(
        "system trace quality={:?}; errors={:?}; records={}; inputs={}",
        trace.quality,
        trace.errors,
        trace.records.len(),
        trace
            .records
            .iter()
            .filter(|record| matches!(record, vulnFuzz::trace::TraceRecord::Input { .. }))
            .count()
    );
    let traced_step = traced
        .run
        .result
        .steps
        .iter()
        .find(|step| step.action_index == second_index)
        .unwrap();
    let mapping = traced_step.mapping.as_ref().unwrap();
    let sources = stdin_guest_sources_for_process(&scenario, mapping, trace, &second_ref).unwrap();
    assert!(
        !sources.is_empty(),
        "system trace did not recover stdin sources"
    );
    let propagation = propagate_taint(&scenario, mapping, &sources, trace).unwrap();
    let propagated = propagation
        .conditions
        .iter()
        .find(|propagated| {
            propagated
                .condition
                .sources
                .iter()
                .any(|source| source.action_index == second_index + 1 && source.field == "stdin")
        })
        .unwrap_or_else(|| {
            panic!(
                "no stateful stdin condition: sources={sources:?}; conditions={:?}; losses={:?}",
                propagation.conditions, propagation.propagation_losses
            )
        });
    let site = propagated.branch_pc.0 - mapping.load_bias.0;
    let edge = model
        .edges
        .iter()
        .find(|edge| edge.site_elf_va.0 == site && edge.kind == EdgeKind::Taken)
        .expect("stateful condition must have a taken CFG edge");
    let selected =
        select_condition_for_target(model, mapping, &propagation, edge.to.as_ref().unwrap())
            .unwrap();
    let example = vulnFuzz::model::DseAttempt::from_json(include_str!(
        "../docs/contracts/examples/dse-attempt.json"
    ))
    .unwrap();
    let mut dse_target = example.target;
    dse_target.block_id = selected.target;
    dse_target.condition_elf_va = selected.site_elf_va;
    dse_target.desired_branch = DesiredBranch::Taken;
    let mut dse_source = example.source;
    dse_source.episode_id = episode(2);
    dse_source.step_id = traced_step.step_id.clone();
    dse_source.scenario_id = scenario.scenario_id.clone();
    dse_source.analysis_revision = model.analysis_revision.clone();
    let mut unsupported_operations = propagation.propagation_losses.clone();
    unsupported_operations.extend(trace.errors.iter().map(|error| {
        format!(
            "trace:{}:{}",
            error.kind,
            error.actual.as_deref().unwrap_or("")
        )
    }));
    let outcome = run_dse_attempt(
        &Z3Solver::new("z3"),
        &mut executor,
        DseRequest {
            scenario: &scenario,
            model,
            target: dse_target,
            source: dse_source,
            condition: selected.condition,
            limits: example.limits,
            unsupported_operations,
            solver_name: "z3".into(),
            solver_version: "4.13.3".into(),
            validation_episode_id: episode(3),
        },
        "dse-attempt-1".parse().unwrap(),
    )
    .unwrap();
    assert!(
        outcome.attempt.reached,
        "stop={}; losses={:?}",
        outcome.attempt.stop_reason, propagation.propagation_losses
    );
    let validation = outcome.validation.as_ref().unwrap();
    assert_eq!(validation.result.state_nodes.len(), 1);
    assert_eq!(
        validation.result.state_nodes[0].action_index,
        second_index - 2
    );
    assert_eq!(
        validation.result.state_nodes[0].parent_state_id,
        Some(scenario.vm.initial_snapshot_id.clone())
    );
    assert!(validation.result.steps.iter().any(|step| {
        step.action_index == second_index - 1
            && step
                .effects
                .iter()
                .any(|effect| effect.kind == vulnFuzz::model::EffectKind::Clock)
    }));
    let validated_step = validation
        .result
        .steps
        .iter()
        .find(|step| step.action_index == second_index)
        .unwrap();
    assert!(validated_step.effects.iter().any(|effect| {
        effect.kind == vulnFuzz::model::EffectKind::Stdout
            && effect.data_hex.as_ref().is_some_and(|data| {
                data.as_bytes()
                    .windows(b"stateful-trigger-reached\n".len())
                    .any(|window| window == b"stateful-trigger-reached\n")
            })
    }));
    let patched = outcome.patched_scenario.unwrap();
    let Action::WriteStdin { data_hex, .. } = &patched.actions[second_index + 1] else {
        panic!("missing second stdin")
    };
    assert_eq!(data_hex.as_bytes(), b"next");
}

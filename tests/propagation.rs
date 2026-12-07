use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    analysis::{ControlledFindingRequest, build_controlled_finding},
    backend::qemu_user::QemuUserBackend,
    dse::{ConcreteValidator, DseError, DseOutcome, DseRequest, run_dse_attempt},
    dynamic_cfg::DynamicCfg,
    episode::{EpisodeConfig, EpisodeRun},
    loader::vF_load,
    model::{
        Action, AddressSpaceIdentity, AnalysisModel, ContractArtifact, EdgeKind,
        EmbeddedCoverageSnapshot, GuestRange, HexBytes, HexU64, MappingRecord, ProcessIdentity,
        Quality, StepOutcome, Target, TestCase, VmConfig,
    },
    path_predicate::variable,
    propagation::{
        PropagationAnalysis, SelectedCondition, propagate_taint, select_condition_for_target,
    },
    runner::run_episode,
    scenario_mutations::{MutationKind, MutationLimits, ScenarioMutator},
    solver::Z3Solver,
    store::RunStore,
    symbolic::{GuestSourceRange, stdin_guest_sources, stdin_guest_sources_for_process},
    trace::{TRACE_FOOTER_LEN, TRACE_HEADER_LEN, TRACE_RECORD_LEN, parse_trace_stream},
    user_pipeline::QemuUserExecutor,
};

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn scenario() -> TestCase {
    TestCase::from_json(include_str!("../docs/contracts/examples/scenario.json")).unwrap()
}

fn model() -> AnalysisModel {
    AnalysisModel::from_json(include_str!(
        "../docs/contracts/examples/analysis-model.json"
    ))
    .unwrap()
}

fn mapping() -> MappingRecord {
    MappingRecord {
        mapping_id: "map-0000000000000001".parse().unwrap(),
        binary_id: model().binary_id,
        load_bias: HexU64(0x4000),
        address_space: AddressSpaceIdentity {
            cr3: HexU64(0x1000),
            generation: 1,
            asid: None,
        },
        process: ProcessIdentity {
            pid: 42,
            start_generation: 1,
            tgid: Some(42),
        },
        guest_start: HexU64(0x5000),
        guest_end: HexU64(0x6000),
        executable_ranges: vec![GuestRange {
            guest_start: HexU64(0x5000),
            guest_end: HexU64(0x6000),
        }],
        first_seen_step: "step-0000000000000001".parse().unwrap(),
        last_seen_step: None,
        source: "propagation-test".into(),
        verification: vec!["execution_bytes".into()],
    }
}

fn source(address: u64) -> GuestSourceRange {
    GuestSourceRange {
        mapping_id: "map-0000000000000001".parse().unwrap(),
        guest_start: HexU64(address),
        source_id: vulnFuzz::model::SourceId {
            action_index: 4,
            field: "stdin".into(),
            offset: 0,
            length: 2,
        },
    }
}

fn stream() -> Vec<u8> {
    let mut bytes = vec![0; TRACE_HEADER_LEN];
    bytes[..5].copy_from_slice(b"VFTRC");
    bytes[5] = 1;
    bytes[8..10].copy_from_slice(&(TRACE_HEADER_LEN as u16).to_le_bytes());
    bytes[12..16].copy_from_slice(&(TRACE_RECORD_LEN as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&32u64.to_le_bytes());
    bytes
}

fn record(bytes: &mut Vec<u8>, kind: u8, pc: u64, address: u64, size: u64, instruction: &[u8]) {
    let start = bytes.len();
    bytes.resize(start + TRACE_RECORD_LEN, 0);
    bytes[start] = kind;
    bytes[start + 1] = u8::from(kind == 2);
    bytes[start + 2] = instruction.len() as u8;
    bytes[start + 8..start + 16].copy_from_slice(&pc.to_le_bytes());
    bytes[start + 16..start + 24].copy_from_slice(&0x1000u64.to_le_bytes());
    bytes[start + 24..start + 32].copy_from_slice(&address.to_le_bytes());
    bytes[start + 32..start + 40].copy_from_slice(&size.to_le_bytes());
    bytes[start + 56..start + 56 + instruction.len()].copy_from_slice(instruction);
}

fn memory_write(bytes: &mut Vec<u8>, pc: u64, address: u64, instruction: &[u8]) {
    memory_write_sized(bytes, pc, address, 2, instruction);
}

fn memory_write_sized(bytes: &mut Vec<u8>, pc: u64, address: u64, size: u64, instruction: &[u8]) {
    record(bytes, 2, pc, address, size, instruction);
    let start = bytes.len() - TRACE_RECORD_LEN;
    bytes[start + 1] = 2;
}

fn footer(bytes: &mut Vec<u8>) {
    let count = (bytes.len() - TRACE_HEADER_LEN) / TRACE_RECORD_LEN;
    let start = bytes.len();
    bytes.resize(start + TRACE_FOOTER_LEN, 0);
    bytes[start..start + 5].copy_from_slice(b"VFTEN");
    bytes[start + 5] = 1;
    bytes[start + 8..start + 10].copy_from_slice(&(TRACE_FOOTER_LEN as u16).to_le_bytes());
    bytes[start + 16..start + 24].copy_from_slice(&(count as u64).to_le_bytes());
}

fn load_ax(bytes: &mut Vec<u8>) {
    record(bytes, 1, 0x5000, 0, 0, &[0x66, 0x8b, 0x03]);
    record(bytes, 2, 0x5000, 0x1000, 2, &[0x66, 0x8b, 0x03]);
}

#[test]
fn little_endian_condition_selects_taken_and_fallthrough_cfg_edges() {
    let mut bytes = stream();
    load_ax(&mut bytes);
    for pc in 0x5003..0x5007 {
        record(&mut bytes, 1, pc, 0, 0, &[0x90]);
    }
    record(&mut bytes, 1, 0x5007, 0, 0, &[0x66, 0x3d, 0x42, 0x41]);
    record(&mut bytes, 1, 0x500b, 0, 0, &[0x74, 0x05]);
    footer(&mut bytes);
    let parsed = parse_trace_stream(&bytes);
    assert_eq!(parsed.quality, Quality::Complete);
    let analysis = propagate_taint(&scenario(), &mapping(), &[source(0x1000)], &parsed).unwrap();
    assert_eq!(analysis.base.reads.len(), 1);
    assert_eq!(analysis.conditions.len(), 1);
    assert_eq!(analysis.conditions[0].branch_pc, HexU64(0x500b));
    let low = vulnFuzz::model::SourceId {
        action_index: 4,
        field: "stdin".into(),
        offset: 0,
        length: 1,
    };
    let mut high = low.clone();
    high.offset = 1;
    assert_eq!(
        analysis.conditions[0].condition.expression,
        format!("(= (concat {} {}) #x4142)", variable(&high), variable(&low))
    );

    let model = model();
    let taken = model
        .blocks
        .iter()
        .find(|block| block.id.start_elf_va.0 == 0x1020)
        .unwrap();
    let selected = select_condition_for_target(&model, &mapping(), &analysis, &taken.id).unwrap();
    assert_eq!(selected.site_elf_va, HexU64(0x100b));
    assert_eq!(selected.condition, analysis.conditions[0].condition);
    let fallthrough = model
        .blocks
        .iter()
        .find(|block| block.id.start_elf_va.0 == 0x1010)
        .unwrap();
    let selected =
        select_condition_for_target(&model, &mapping(), &analysis, &fallthrough.id).unwrap();
    assert_eq!(
        selected.condition.expression,
        analysis.conditions[0].condition.invert().expression
    );
}

#[test]
fn taint_survives_memory_spill_and_reload() {
    let mut bytes = stream();
    load_ax(&mut bytes);
    record(&mut bytes, 1, 0x5003, 0, 0, &[0x66, 0x89, 0x01]);
    memory_write(&mut bytes, 0x5003, 0x2000, &[0x66, 0x89, 0x01]);
    record(&mut bytes, 1, 0x5006, 0, 0, &[0x66, 0x8b, 0x11]);
    record(&mut bytes, 2, 0x5006, 0x2000, 2, &[0x66, 0x8b, 0x11]);
    record(&mut bytes, 1, 0x5009, 0, 0, &[0x66, 0x83, 0xfa, 0x42]);
    record(&mut bytes, 1, 0x500d, 0, 0, &[0x74, 0x02]);
    footer(&mut bytes);
    let parsed = parse_trace_stream(&bytes);
    let analysis = propagate_taint(&scenario(), &mapping(), &[source(0x1000)], &parsed).unwrap();
    assert_eq!(analysis.conditions.len(), 1);
    assert_eq!(analysis.conditions[0].condition.sources.len(), 2);
    assert!(analysis.propagation_losses.is_empty());
}

#[test]
fn setcc_condition_survives_a_call_and_uses_zero_extended_register_bytes() {
    let mut bytes = stream();
    load_ax(&mut bytes);
    record(&mut bytes, 1, 0x5003, 0, 0, &[0x45, 0x31, 0xe4]);
    record(&mut bytes, 1, 0x5006, 0, 0, &[0x66, 0x3d, 0x42, 0x41]);
    record(&mut bytes, 1, 0x500a, 0, 0, &[0x41, 0x0f, 0x94, 0xc4]);
    record(&mut bytes, 1, 0x500e, 0, 0, &[0xe8, 0, 0, 0, 0]);
    record(&mut bytes, 1, 0x5013, 0, 0, &[0xf3, 0x0f, 0x1e, 0xfa]);
    record(&mut bytes, 1, 0x5017, 0, 0, &[0x41, 0x54]);
    memory_write_sized(&mut bytes, 0x5017, 0x3000, 8, &[0x41, 0x54]);
    record(&mut bytes, 1, 0x5019, 0, 0, &[0x45, 0x31, 0xe4]);
    record(&mut bytes, 1, 0x501c, 0, 0, &[0x41, 0x5c]);
    record(&mut bytes, 2, 0x501c, 0x3000, 8, &[0x41, 0x5c]);
    record(&mut bytes, 1, 0x501e, 0, 0, &[0x45, 0x85, 0xe4]);
    record(&mut bytes, 1, 0x5021, 0, 0, &[0x75, 0x02]);
    footer(&mut bytes);
    let parsed = parse_trace_stream(&bytes);
    let analysis = propagate_taint(&scenario(), &mapping(), &[source(0x1000)], &parsed).unwrap();
    assert_eq!(analysis.conditions.len(), 1);
    assert_eq!(analysis.conditions[0].branch_pc, HexU64(0x5021));
    let low = vulnFuzz::model::SourceId {
        action_index: 4,
        field: "stdin".into(),
        offset: 0,
        length: 1,
    };
    let mut high = low.clone();
    high.offset = 1;
    assert_eq!(
        analysis.conditions[0].condition.expression,
        format!("(= (concat {} {}) #x4142)", variable(&high), variable(&low))
    );
    assert_eq!(
        analysis.propagation_losses,
        vec!["0x000000000000500e: propagation_taint_overwritten_by_untracked_operation".to_owned()]
    );
}

#[test]
fn setcc_condition_rejects_unknown_high_bytes() {
    let mut bytes = stream();
    load_ax(&mut bytes);
    record(&mut bytes, 1, 0x5003, 0, 0, &[0x66, 0x3d, 0x42, 0x41]);
    record(&mut bytes, 1, 0x5007, 0, 0, &[0x41, 0x0f, 0x94, 0xc4]);
    record(&mut bytes, 1, 0x500b, 0, 0, &[0x45, 0x85, 0xe4]);
    record(&mut bytes, 1, 0x500e, 0, 0, &[0x75, 0x02]);
    footer(&mut bytes);
    let parsed = parse_trace_stream(&bytes);
    let analysis = propagate_taint(&scenario(), &mapping(), &[source(0x1000)], &parsed).unwrap();
    assert!(analysis.conditions.is_empty());
    assert!(
        analysis
            .propagation_losses
            .iter()
            .any(|loss| loss.contains("boolean_register_has_unknown_bytes"))
    );
}

#[test]
fn setcc_condition_is_invalidated_by_a_register_write() {
    let mut bytes = stream();
    load_ax(&mut bytes);
    record(&mut bytes, 1, 0x5003, 0, 0, &[0x45, 0x31, 0xe4]);
    record(&mut bytes, 1, 0x5006, 0, 0, &[0x66, 0x3d, 0x42, 0x41]);
    record(&mut bytes, 1, 0x500a, 0, 0, &[0x41, 0x0f, 0x94, 0xc4]);
    record(&mut bytes, 1, 0x500e, 0, 0, &[0x41, 0xb4, 0x01]);
    record(&mut bytes, 1, 0x5011, 0, 0, &[0x45, 0x85, 0xe4]);
    record(&mut bytes, 1, 0x5014, 0, 0, &[0x75, 0x02]);
    footer(&mut bytes);
    let parsed = parse_trace_stream(&bytes);
    let analysis = propagate_taint(&scenario(), &mapping(), &[source(0x1000)], &parsed).unwrap();
    assert!(analysis.conditions.is_empty());
    assert!(analysis.propagation_losses.is_empty());
}

#[test]
fn unsupported_tainted_alu_cannot_create_a_fabricated_condition() {
    let mut bytes = stream();
    load_ax(&mut bytes);
    record(&mut bytes, 1, 0x5003, 0, 0, &[0x66, 0x83, 0xc0, 0x01]);
    record(&mut bytes, 1, 0x5007, 0, 0, &[0x66, 0x3d, 0x42, 0x41]);
    record(&mut bytes, 1, 0x500b, 0, 0, &[0x74, 0x05]);
    footer(&mut bytes);
    let parsed = parse_trace_stream(&bytes);
    let analysis = propagate_taint(&scenario(), &mapping(), &[source(0x1000)], &parsed).unwrap();
    assert!(analysis.conditions.is_empty());
    assert!(
        analysis
            .propagation_losses
            .iter()
            .any(|loss| { loss.contains("unsupported_tainted_transform") })
    );
}

struct RealAnalysis {
    root: PathBuf,
    target: PathBuf,
    plugin: PathBuf,
    model: AnalysisModel,
    scenario: TestCase,
    mapping: MappingRecord,
    analysis: PropagationAnalysis,
    baseline: vulnFuzz::model::EpisodeResult,
}

impl Drop for RealAnalysis {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn real_analysis(
    name: &str,
    source_text: &str,
    input: Vec<u8>,
    optimization: &str,
) -> RealAnalysis {
    let root =
        PathBuf::from("target").join(format!("vf-propagation-{name}-{}", std::process::id()));
    assert!(!root.exists());
    fs::create_dir(&root).unwrap();
    let target = root.join("target");
    let source = root.join("target.c");
    fs::write(&source, source_text).unwrap();
    let compiled = std::process::Command::new("cc")
        .args([optimization, "-fno-pie", "-no-pie", "-I", "tests/fixtures"])
        .arg(&source)
        .arg("-o")
        .arg(&target)
        .output()
        .unwrap();
    assert!(compiled.status.success());
    let target = target.canonicalize().unwrap();
    let plugin = root.join("trace.so");
    let built = std::process::Command::new("scripts/build-trace-plugin.sh")
        .arg(&plugin)
        .output()
        .unwrap();
    assert!(built.status.success());

    let image = vF_load(&target).unwrap();
    let binary_id = digest(&fs::read(&target).unwrap()).parse().unwrap();
    let cfg = DynamicCfg::new(&image, binary_id).unwrap();
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"real-propagation-placeholder").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"user-image").parse().unwrap(),
            initial_snapshot_id: digest(b"user-process").parse().unwrap(),
            profile: "qemu-user".into(),
            machine: "none".into(),
            cpu: "qemu64".into(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: Vec::new(),
        },
        target: Target {
            path: target.to_str().unwrap().into(),
            binary_id: Some(cfg.model().binary_id.clone()),
        },
        actions: vec![
            Action::SpawnProcess {
                action_id: "spawn".into(),
                process_ref: "main".into(),
                argv_hex: vec![HexBytes::from(target.to_str().unwrap().as_bytes().to_vec())],
                cwd: "/tmp/vf-work".into(),
            },
            Action::WriteStdin {
                action_id: "stdin".into(),
                process_ref: "main".into(),
                data_hex: HexBytes::from(input),
                close_after: true,
            },
        ],
    };
    scenario.refresh_scenario_id().unwrap();
    let mut backend =
        QemuUserBackend::new("build/qemu/qemu-x86_64", &target, root.join("workspace")).unwrap();
    backend.enable_execution_trace(&plugin).unwrap();
    let config = EpisodeConfig {
        episode_id: "episode-0000000000000001".parse().unwrap(),
        qemu_sha256: digest(&fs::read("build/qemu/qemu-x86_64").unwrap())
            .parse()
            .unwrap(),
        agent_sha256: digest(b"not-applicable").parse().unwrap(),
        wall_timeout: Duration::from_secs(5),
        process_timeout: Duration::from_secs(2),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let mut run = run_episode(&mut backend, &scenario, &config).unwrap();
    assert_eq!(run.result.outcome, StepOutcome::Completed);
    let (mapping, trace) = backend
        .execution_trace(
            "main",
            cfg.model(),
            &run.result.episode_id,
            &"step-0000000000000001".parse().unwrap(),
        )
        .unwrap();
    assert_eq!(trace.quality, Quality::Complete);
    let (coverage_mapping, snapshot) = backend
        .normalized_coverage(
            "main",
            cfg.model(),
            &run.result.episode_id,
            &"step-0000000000000001".parse().unwrap(),
        )
        .unwrap();
    assert_eq!(coverage_mapping, mapping);
    run.result.steps[0].mapping = Some(coverage_mapping);
    run.result.steps[0].coverage = Some(EmbeddedCoverageSnapshot {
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
    let sources = stdin_guest_sources(&scenario, &mapping, &trace).unwrap();
    assert_eq!(sources.len(), 1);
    let analysis = propagate_taint(&scenario, &mapping, &sources, &trace).unwrap();
    let model = cfg.model().clone();
    drop(backend);
    RealAnalysis {
        root,
        target,
        plugin,
        model,
        scenario,
        mapping,
        analysis,
        baseline: run.result.clone(),
    }
}

#[test]
fn real_user_trace_builds_a_condition_and_selects_a_cfg_target() {
    let real = real_analysis(
        "branch",
        "#include <unistd.h>\nint main(void){unsigned char b[2];if(read(0,b,2)!=2)return 2;if(b[0]==0x42&&b[1]==0x41)return 1;return 0;}\n",
        vec![0, 0],
        "-O0",
    );
    assert!(!real.analysis.conditions.is_empty());
    let selected = real.model.blocks.iter().find_map(|block| {
        select_condition_for_target(&real.model, &real.mapping, &real.analysis, &block.id).ok()
    });
    assert!(selected.is_some());
}

#[test]
fn optimized_composite_fixture_exposes_an_eight_byte_symbolic_comparison() {
    let real = real_analysis(
        "composite",
        include_str!("../tests/fixtures/trigger.c"),
        vec![0; 8],
        "-O2",
    );
    assert_eq!(real.analysis.conditions.len(), 1);
    assert_eq!(real.analysis.conditions[0].condition.sources.len(), 8);
    assert!(
        real.analysis.propagation_losses.is_empty(),
        "{:?}",
        real.analysis.propagation_losses
    );
}

fn selected_composite(real: &RealAnalysis) -> SelectedCondition {
    assert_eq!(real.analysis.conditions.len(), 1);
    let propagated = &real.analysis.conditions[0];
    let site = propagated.branch_pc.0 - real.mapping.load_bias.0;
    let edge = real
        .model
        .edges
        .iter()
        .find(|edge| edge.site_elf_va.0 == site && edge.kind == EdgeKind::Taken)
        .unwrap();
    select_condition_for_target(
        &real.model,
        &real.mapping,
        &real.analysis,
        edge.to.as_ref().unwrap(),
    )
    .unwrap()
}

fn composite_mock_solver(real: &RealAnalysis, selected: &SelectedCondition) -> Z3Solver {
    let expected = b"VF\0DSE\x7f\xff";
    let mut definitions = String::new();
    for source in &selected.condition.sources {
        assert_eq!(source.length, 1);
        use std::fmt::Write;
        writeln!(
            definitions,
            " (define-fun {} () (_ BitVec 8) #x{:02x})",
            variable(source),
            expected[source.offset as usize]
        )
        .unwrap();
    }
    let solver_path = real.root.join("mock-z3");
    fs::write(
        &solver_path,
        format!(
            "#!/bin/sh\ncat >/dev/null\nprintf 'sat\\n(\\n{} )\\n'\n",
            definitions
        ),
    )
    .unwrap();
    let mut permissions = fs::metadata(&solver_path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&solver_path, permissions).unwrap();
    Z3Solver::new(solver_path)
}

#[test]
fn composite_predicate_runs_dse_orchestration_with_real_concrete_validation() {
    let real = real_analysis(
        "composite-dse",
        include_str!("../tests/fixtures/trigger.c"),
        vec![0; 8],
        "-O2",
    );
    let selected = selected_composite(&real);

    let solver = composite_mock_solver(&real, &selected);

    run_composite_validation(&real, &solver, selected, "mock-z3", "1");
}

fn run_composite_validation(
    real: &RealAnalysis,
    solver: &Z3Solver,
    selected: SelectedCondition,
    solver_name: &str,
    solver_version: &str,
) -> DseOutcome {
    let example = vulnFuzz::model::DseAttempt::from_json(include_str!(
        "../docs/contracts/examples/dse-attempt.json"
    ))
    .unwrap();
    let mut dse_target = example.target;
    dse_target.block_id = selected.target;
    dse_target.condition_elf_va = selected.site_elf_va;
    dse_target.desired_branch = vulnFuzz::model::DesiredBranch::Taken;
    let mut dse_source = example.source;
    dse_source.episode_id = "episode-0000000000000001".parse().unwrap();
    dse_source.step_id = "step-0000000000000001".parse().unwrap();
    dse_source.scenario_id = real.scenario.scenario_id.clone();
    dse_source.analysis_revision = real.model.analysis_revision.clone();
    let mut validator = QemuUserExecutor::new(
        "build/qemu/qemu-x86_64",
        real.target.clone(),
        real.root.join("validation"),
        Some(real.plugin.clone()),
        Duration::from_secs(2),
    )
    .unwrap();
    let outcome = run_dse_attempt(
        solver,
        &mut validator,
        DseRequest {
            scenario: &real.scenario,
            model: &real.model,
            target: dse_target,
            source: dse_source,
            condition: selected.condition,
            limits: example.limits,
            unsupported_operations: real.analysis.propagation_losses.clone(),
            solver_name: solver_name.into(),
            solver_version: solver_version.into(),
            validation_episode_id: "episode-0000000000000002".parse().unwrap(),
        },
        "dse-attempt-1".parse().unwrap(),
    )
    .unwrap();
    assert!(
        outcome.attempt.reached,
        "target={:?}; stop={}; outcome={:?}; errors={:?}",
        outcome.attempt.target.block_id,
        outcome.attempt.stop_reason,
        outcome.validation.as_ref().unwrap().result.outcome,
        outcome.validation.as_ref().unwrap().result.errors
    );
    assert_eq!(
        outcome.validation.as_ref().unwrap().result.outcome,
        StepOutcome::Completed
    );
    let duplicate = validator.execute(
        &real.scenario,
        &real.model,
        &"episode-0000000000000002".parse().unwrap(),
    );
    assert!(duplicate.is_err());
    assert!(
        QemuUserExecutor::new(
            "build/qemu/qemu-x86_64",
            real.target.clone(),
            real.root.join("zero-timeout"),
            Some(real.plugin.clone()),
            Duration::ZERO,
        )
        .is_err()
    );
    let patched = outcome.patched_scenario.as_ref().unwrap();
    let Action::WriteStdin { data_hex, .. } = &patched.actions[1] else {
        panic!("missing patched stdin")
    };
    assert_eq!(data_hex.as_bytes(), b"VF\0DSE\x7f\xff");
    outcome
}

#[test]
#[ignore = "requires a real z3 executable on PATH"]
fn real_z3_composite_dse_reaches_target_with_real_concrete_validation() {
    let real = real_analysis(
        "composite-real-z3",
        include_str!("../tests/fixtures/trigger.c"),
        vec![0; 8],
        "-O2",
    );
    let selected = selected_composite(&real);
    run_composite_validation(&real, &Z3Solver::new("z3"), selected, "z3", "4.13.3");
}

#[test]
fn composite_dse_finding_is_persisted_and_replayed_through_user_cli() {
    let real = real_analysis(
        "composite-finding",
        include_str!("../tests/fixtures/trigger.c"),
        vec![0; 8],
        "-O2",
    );
    let selected = selected_composite(&real);
    let solver = composite_mock_solver(&real, &selected);
    let outcome = run_composite_validation(&real, &solver, selected, "mock-z3", "1");
    let trigger = outcome.patched_scenario.as_ref().unwrap();
    let repeats = QemuUserExecutor::new(
        "build/qemu/qemu-x86_64",
        real.target.clone(),
        real.root.join("repeats"),
        Some(real.plugin.clone()),
        Duration::from_secs(2),
    )
    .unwrap();
    let baseline_repeat = repeats
        .execute(
            &real.scenario,
            &real.model,
            &"episode-0000000000000003".parse().unwrap(),
        )
        .unwrap();
    let trigger_repeat = repeats
        .execute(
            trigger,
            &real.model,
            &"episode-0000000000000004".parse().unwrap(),
        )
        .unwrap();
    let changed_source = vulnFuzz::model::SourceId {
        action_index: 1,
        field: "stdin".into(),
        offset: 0,
        length: 8,
    };
    let baseline_episodes = vec![real.baseline.clone(), baseline_repeat.run.result.clone()];
    let trigger_episodes = vec![
        outcome.validation.as_ref().unwrap().result.clone(),
        trigger_repeat.run.result.clone(),
    ];
    let finding = build_controlled_finding(ControlledFindingRequest {
        finding_id: "finding-00000042".parse().unwrap(),
        title: "Composite DSE validated trigger".into(),
        baseline: &real.scenario,
        trigger,
        model: &real.model,
        changed_source,
        block_id: outcome.attempt.target.block_id.clone(),
        baseline_episodes: &baseline_episodes,
        trigger_episodes: &trigger_episodes,
        level: vulnFuzz::model::FindingLevel::DseValidatedTrigger,
        dse_attempt: Some(&outcome.attempt),
    })
    .unwrap();

    let store_root = real.root.join("finding-store");
    let mut manifest = vulnFuzz::model::CampaignManifest::from_json(include_str!(
        "../docs/contracts/examples/campaign-manifest.json"
    ))
    .unwrap();
    manifest.vm_image_id = real.scenario.vm.image_id.clone();
    manifest.initial_snapshot_id = real.scenario.vm.initial_snapshot_id.clone();
    manifest.target_binary_id = real.model.binary_id.clone();
    manifest.initial_scenario_id = real.scenario.scenario_id.clone();
    manifest.analysis_revisions = vec![real.model.analysis_revision.clone()];
    let store = RunStore::create(&store_root, &manifest).unwrap();
    store.save_scenario(trigger).unwrap();
    for episode in baseline_episodes.iter().chain(trigger_episodes.iter()) {
        let scenario = if episode.scenario_id == real.scenario.scenario_id {
            &real.scenario
        } else {
            trigger
        };
        store.save_episode(scenario, &real.model, episode).unwrap();
    }
    store
        .save_dse_attempt(&real.scenario, &real.model, &outcome.attempt)
        .unwrap();
    store.save_finding(&finding).unwrap();
    let analysis_path = real.root.join("finding-analysis.json");
    fs::write(&analysis_path, real.model.to_json().unwrap()).unwrap();
    let qemu = fs::canonicalize("build/qemu/qemu-x86_64").unwrap();
    let plugin = fs::canonicalize(&real.plugin).unwrap();
    let store_path = fs::canonicalize(&store_root).unwrap();
    let analysis_path = fs::canonicalize(analysis_path).unwrap();
    let replay = std::process::Command::new(env!("CARGO_BIN_EXE_vulnFuzz"))
        .current_dir("/")
        .args(["replay", "--backend", "qemu-user", "--finding"])
        .arg(finding.finding_id.as_str())
        .args([
            "--replay-episode-id",
            "episode-0000000000000005",
            "--analysis",
        ])
        .arg(analysis_path)
        .args(["--run-dir"])
        .arg(store_path)
        .args(["--qemu"])
        .arg(qemu)
        .args(["--target-elf"])
        .arg(&real.target)
        .args(["--trace-plugin"])
        .arg(plugin)
        .args(["--timeout-ms", "2000"])
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replayed = store
        .load_episode(&"episode-0000000000000005".parse().unwrap())
        .unwrap();
    assert_eq!(replayed.scenario_id, trigger.scenario_id);
    replayed.validate_against(trigger, &real.model).unwrap();
}

struct StatefulValidator {
    target: PathBuf,
    plugin: PathBuf,
    workspace: PathBuf,
}

impl ConcreteValidator for StatefulValidator {
    fn validate(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &vulnFuzz::model::EpisodeId,
    ) -> Result<EpisodeRun, DseError> {
        let mut backend =
            QemuUserBackend::new("build/qemu/qemu-x86_64", &self.target, &self.workspace)
                .map_err(|error| DseError(error.to_string()))?;
        backend
            .enable_execution_trace(&self.plugin)
            .map_err(|error| DseError(error.to_string()))?;
        let config = EpisodeConfig {
            episode_id: episode_id.clone(),
            qemu_sha256: digest(&fs::read("build/qemu/qemu-x86_64").unwrap())
                .parse()
                .unwrap(),
            agent_sha256: digest(b"not-applicable").parse().unwrap(),
            wall_timeout: Duration::from_secs(5),
            process_timeout: Duration::from_secs(2),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let mut run = run_episode(&mut backend, scenario, &config)
            .map_err(|error| DseError(error.to_string()))?;
        for (action_index, action) in scenario.actions.iter().enumerate() {
            let Action::SpawnProcess { process_ref, .. } = action else {
                continue;
            };
            let step_id = run
                .result
                .steps
                .iter()
                .find(|step| step.action_index == action_index)
                .unwrap()
                .step_id
                .clone();
            let (mapping, snapshot) = backend
                .normalized_coverage(process_ref, model, episode_id, &step_id)
                .map_err(|error| DseError(error.to_string()))?;
            let step = run
                .result
                .steps
                .iter_mut()
                .find(|step| step.action_index == action_index)
                .unwrap();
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
        run.result
            .validate_against(scenario, model)
            .map_err(|error| DseError(error.to_string()))?;
        Ok(run)
    }
}

struct StatefulRoot(PathBuf);
impl Drop for StatefulRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
#[ignore = "requires a real z3 executable on PATH"]
fn mutator_created_second_process_reaches_stateful_trigger_through_real_dse() {
    let root = StatefulRoot(
        PathBuf::from("target").join(format!("vf-stateful-dse-{}", std::process::id())),
    );
    fs::create_dir(&root.0).unwrap();
    let target = root.0.join("stateful");
    fs::write(
        root.0.join("stateful.c"),
        include_str!("../tests/fixtures/stateful.c"),
    )
    .unwrap();
    let compiled = std::process::Command::new("cc")
        .args(["-O2", "-fno-pie", "-no-pie", "-I", "tests/fixtures"])
        .arg(root.0.join("stateful.c"))
        .arg("-o")
        .arg(&target)
        .output()
        .unwrap();
    assert!(compiled.status.success());
    let target = target.canonicalize().unwrap();
    let plugin = root.0.join("trace.so");
    let built = std::process::Command::new("scripts/build-trace-plugin.sh")
        .arg(&plugin)
        .output()
        .unwrap();
    assert!(built.status.success());
    let image = vF_load(&target).unwrap();
    let binary_id = digest(&fs::read(&target).unwrap()).parse().unwrap();
    let cfg = DynamicCfg::new(&image, binary_id).unwrap();
    let mut base = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"stateful-base").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"user-image").parse().unwrap(),
            initial_snapshot_id: digest(b"fresh-process").parse().unwrap(),
            profile: "qemu-user".into(),
            machine: "none".into(),
            cpu: "qemu64".into(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: Vec::new(),
        },
        target: Target {
            path: target.to_str().unwrap().into(),
            binary_id: Some(cfg.model().binary_id.clone()),
        },
        actions: vec![
            Action::SpawnProcess {
                action_id: "spawn-first".into(),
                process_ref: "first".into(),
                argv_hex: vec![HexBytes::from(target.to_str().unwrap().as_bytes().to_vec())],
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
    let mut generated = None;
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
            if !process_ref.starts_with("mut-") {
                continue;
            }
            if matches!(
                &mutated.scenario.actions[index + 1],
                Action::WriteStdin { process_ref: stdin_ref, data_hex, .. }
                    if stdin_ref == process_ref && data_hex.len() == 4
            ) {
                generated = Some((mutated.scenario.clone(), process_ref.clone(), index));
                break;
            }
        }
        if generated.is_some() {
            break;
        }
    }
    let (scenario, second_ref, second_index) =
        generated.expect("mutator must create a stateful pair");
    let mut backend = QemuUserBackend::new(
        "build/qemu/qemu-x86_64",
        &target,
        root.0.join("baseline-workspace"),
    )
    .unwrap();
    backend.enable_execution_trace(&plugin).unwrap();
    let baseline_config = EpisodeConfig {
        episode_id: "episode-0000000000000001".parse().unwrap(),
        qemu_sha256: digest(&fs::read("build/qemu/qemu-x86_64").unwrap())
            .parse()
            .unwrap(),
        agent_sha256: digest(b"not-applicable").parse().unwrap(),
        wall_timeout: Duration::from_secs(5),
        process_timeout: Duration::from_secs(2),
        cancelled: Arc::new(AtomicBool::new(false)),
    };
    let baseline = run_episode(&mut backend, &scenario, &baseline_config).unwrap();
    assert_eq!(
        baseline.result.outcome,
        StepOutcome::Completed,
        "errors={:?}; steps={:?}",
        baseline.result.errors,
        baseline.result.steps
    );
    let step_id = baseline.result.steps[second_index].step_id.clone();
    let (mapping, trace) = backend
        .execution_trace(
            &second_ref,
            cfg.model(),
            &baseline.result.episode_id,
            &step_id,
        )
        .unwrap();
    let sources =
        stdin_guest_sources_for_process(&scenario, &mapping, &trace, &second_ref).unwrap();
    let propagation = propagate_taint(&scenario, &mapping, &sources, &trace).unwrap();
    let propagated = propagation.conditions.iter().find(|propagated| {
        propagated
            .condition
            .sources
            .iter()
            .any(|source| source.action_index == second_index + 1 && source.field == "stdin")
    });
    let propagated = propagated.unwrap_or_else(|| {
        panic!(
            "stateful stdin must produce a symbolic condition; sources={sources:?}; conditions={:?}; losses={:?}",
            propagation.conditions, propagation.propagation_losses
        )
    });
    let site = propagated.branch_pc.0 - mapping.load_bias.0;
    let edge = cfg
        .model()
        .edges
        .iter()
        .find(|edge| edge.site_elf_va.0 == site && edge.kind == EdgeKind::Taken)
        .expect("stateful symbolic condition must have a taken edge");
    let selected = select_condition_for_target(
        cfg.model(),
        &mapping,
        &propagation,
        edge.to.as_ref().unwrap(),
    )
    .unwrap();
    let example = vulnFuzz::model::DseAttempt::from_json(include_str!(
        "../docs/contracts/examples/dse-attempt.json"
    ))
    .unwrap();
    let mut dse_target = example.target;
    dse_target.block_id = selected.target;
    dse_target.condition_elf_va = selected.site_elf_va;
    let mut dse_source = example.source;
    dse_source.episode_id = baseline.result.episode_id.clone();
    dse_source.step_id = step_id;
    dse_source.scenario_id = scenario.scenario_id.clone();
    dse_source.analysis_revision = cfg.model().analysis_revision.clone();
    let mut validator = StatefulValidator {
        target: target.clone(),
        plugin: plugin.clone(),
        workspace: root.0.join("validation-workspace"),
    };
    let outcome = run_dse_attempt(
        &Z3Solver::new("z3"),
        &mut validator,
        DseRequest {
            scenario: &scenario,
            model: cfg.model(),
            target: dse_target,
            source: dse_source,
            condition: selected.condition,
            limits: example.limits,
            unsupported_operations: propagation.propagation_losses.clone(),
            solver_name: "z3".into(),
            solver_version: "4.13.3".into(),
            validation_episode_id: "episode-0000000000000002".parse().unwrap(),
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
    assert!(validation.result.steps.iter().any(|step| {
        step.effects.iter().any(|effect| {
            effect.kind == vulnFuzz::model::EffectKind::Stdout
                && effect.data_hex.as_ref().is_some_and(|data| {
                    data.as_bytes()
                        .windows(b"stateful-trigger-reached\n".len())
                        .any(|window| window == b"stateful-trigger-reached\n")
                })
        })
    }));
    let patched = outcome.patched_scenario.unwrap();
    let Action::WriteStdin { data_hex, .. } = &patched.actions[second_index + 1] else {
        panic!("missing second stdin")
    };
    assert_eq!(data_hex.as_bytes(), b"next");
}

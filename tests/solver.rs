use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    context_patch::context_patch_from_model,
    model::{
        Action, ContractArtifact, HexBytes, HexU64, SolverResult, SourceId, Target, TestCase,
        VmConfig,
    },
    path_predicate::{BitVector, Comparison, variable},
    solver::Z3Solver,
};

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "vulnFuzz-solver-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    TempDir(path)
}
fn source(length: u64) -> SourceId {
    SourceId {
        action_index: 4,
        field: "stdin".into(),
        offset: 0,
        length,
    }
}
fn condition(length: u64, comparison: Comparison) -> vulnFuzz::path_predicate::PathCondition {
    let input = BitVector::source(source(length)).unwrap();
    let constant = BitVector::constant_le(&vec![0x12; length as usize]).unwrap();
    input.compare(&constant, comparison).unwrap()
}
fn script(dir: &TempDir, name: &str, body: &str) -> PathBuf {
    let path = dir.0.join(name);
    fs::write(&path, format!("#!/bin/sh\ncat >/dev/null\n{body}\n")).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions).unwrap();
    path
}

#[test]
fn predicate_width_endian_sign_and_composition_are_explicit() {
    assert_eq!(
        BitVector::constant_le(&[0x34, 0x12]).unwrap().expression,
        "#x1234"
    );
    assert!(condition(1, Comparison::Slt).expression.contains("bvslt"));
    assert!(condition(1, Comparison::Ult).expression.contains("bvult"));
    let combined = condition(2, Comparison::Ule)
        .and(&condition(2, Comparison::Ne))
        .invert();
    assert!(combined.expression.starts_with("(not (and"));
    assert!(combined.declarations().unwrap().contains("(_ BitVec 16)"));
    assert!(BitVector::source(source(9)).is_err());
}

#[test]
fn solver_process_parses_little_endian_models_for_1_2_4_8_byte_sources() {
    let directory = temp();
    for (length, hex) in [
        (1, "01"),
        (2, "1234"),
        (4, "12345678"),
        (8, "0123456789abcdef"),
    ] {
        let name = variable(&source(length));
        let width = length * 8;
        let executable = script(
            &directory,
            &format!("sat-{length}"),
            &format!(
                "printf 'sat\\n(\\n (define-fun {name} () (_ BitVec {width}) #x{hex})\\n)\\n'"
            ),
        );
        let output = Z3Solver::new(executable)
            .solve(&condition(length, Comparison::Eq), Duration::from_secs(1))
            .unwrap();
        assert_eq!(output.result, SolverResult::Sat);
        let expected =
            u64::from_str_radix(hex, 16).unwrap().to_le_bytes()[..length as usize].to_vec();
        assert_eq!(output.model[&source(length)].as_bytes(), expected);
    }
}

#[test]
fn unsat_unknown_timeout_and_malformed_sat_are_distinguished() {
    let directory = temp();
    let unsat = Z3Solver::new(script(&directory, "unsat", "printf 'unsat\\n'"));
    assert_eq!(
        unsat
            .solve(&condition(1, Comparison::Eq), Duration::from_secs(1))
            .unwrap()
            .result,
        SolverResult::Unsat
    );
    let unknown = Z3Solver::new(script(&directory, "unknown", "printf 'unknown\\n'"));
    assert_eq!(
        unknown
            .solve(&condition(1, Comparison::Eq), Duration::from_secs(1))
            .unwrap()
            .result,
        SolverResult::Unknown
    );
    let timeout_path = directory.0.join("timeout");
    fs::write(&timeout_path, "#!/bin/sh\nexec sleep 5\n").unwrap();
    let mut permissions = fs::metadata(&timeout_path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&timeout_path, permissions).unwrap();
    let timeout = Z3Solver::new(timeout_path);
    assert_eq!(
        timeout
            .solve(&condition(1, Comparison::Eq), Duration::from_millis(10))
            .unwrap()
            .result,
        SolverResult::Timeout
    );
    let malformed = Z3Solver::new(script(&directory, "malformed", "printf 'sat\\n(\\n)\\n'"));
    assert!(
        malformed
            .solve(&condition(1, Comparison::Eq), Duration::from_secs(1))
            .is_err()
    );
}

#[test]
fn solver_memory_limit_rejects_allocation_failure_instead_of_sat() {
    let directory = temp();
    let executable = script(
        &directory,
        "memory-hog",
        "python3 -c 'x = bytearray(128 * 1024 * 1024); print(\"sat\")'",
    );
    let mut solver = Z3Solver::new(executable);
    solver.max_memory_bytes = 32 * 1024 * 1024;
    if let Ok(output) = solver.solve(&condition(1, Comparison::Eq), Duration::from_secs(5)) {
        assert_eq!(output.result, SolverResult::Error);
    }
    solver.max_memory_bytes = 0;
    assert!(
        solver
            .solve(&condition(1, Comparison::Eq), Duration::from_secs(1))
            .is_err()
    );
}

#[test]
fn model_becomes_only_a_declared_source_context_patch_and_round_trips() {
    let digest = |bytes: &[u8]| {
        let encoded = Sha256::digest(bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("sha256:{encoded}")
    };
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"placeholder").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"image").parse().unwrap(),
            initial_snapshot_id: digest(b"initial").parse().unwrap(),
            profile: "test".into(),
            machine: "pc".into(),
            cpu: "qemu64".into(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: vec!["disk0".into()],
        },
        target: Target {
            path: "/opt/target".into(),
            binary_id: Some(digest(b"target").parse().unwrap()),
        },
        actions: vec![
            Action::SpawnProcess {
                action_id: "spawn".into(),
                process_ref: "main".into(),
                argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
                cwd: "/tmp/vf-work".into(),
            },
            Action::WriteStdin {
                action_id: "stdin".into(),
                process_ref: "main".into(),
                data_hex: HexBytes::from(vec![0; 8]),
                close_after: true,
            },
        ],
    };
    scenario.actions.insert(
        0,
        Action::WriteFile {
            action_id: "f0".into(),
            path: "/tmp/vf-work/0".into(),
            data_hex: vec![0].into(),
            mode: 0o600,
        },
    );
    scenario.actions.insert(
        0,
        Action::WriteFile {
            action_id: "f1".into(),
            path: "/tmp/vf-work/1".into(),
            data_hex: vec![0].into(),
            mode: 0o600,
        },
    );
    scenario.actions.insert(
        0,
        Action::WriteFile {
            action_id: "f2".into(),
            path: "/tmp/vf-work/2".into(),
            data_hex: vec![0].into(),
            mode: 0o600,
        },
    );
    scenario.refresh_scenario_id().unwrap();
    let source = source(8);
    let value = HexBytes::from(b"trigger!".to_vec());
    let model = BTreeMap::from([(source.clone(), value.clone())]);
    let (patched, patch) =
        context_patch_from_model(&scenario, &BTreeSet::from([source]), &model).unwrap();
    assert_eq!(patch.len(), 1);
    assert!(
        patched.actions.iter().any(
            |action| matches!(action, Action::WriteStdin { data_hex, .. } if data_hex == &value)
        )
    );
    assert_eq!(
        patched.apply_context_patch(&patch).unwrap().scenario_id,
        patched.scenario_id
    );
    let foreign = BTreeMap::from([(
        SourceId {
            action_index: 0,
            field: "file:/tmp/vf-work/0".into(),
            offset: 0,
            length: 1,
        },
        HexBytes::from(vec![1]),
    )]);
    assert!(context_patch_from_model(&scenario, &BTreeSet::new(), &foreign).is_err());
}

#[test]
#[ignore = "requires a real z3 executable on PATH"]
fn real_z3_solves_sat_and_unsat_bitvector_conditions() {
    let solver = Z3Solver::new("z3");
    let sat = solver
        .solve(&condition(2, Comparison::Eq), Duration::from_secs(5))
        .unwrap();
    assert_eq!(sat.result, SolverResult::Sat);
    assert_eq!(sat.model[&source(2)].as_bytes(), [0x12, 0x12]);

    let base = condition(1, Comparison::Eq);
    let unsat = solver
        .solve(&base.and(&base.invert()), Duration::from_secs(5))
        .unwrap();
    assert_eq!(unsat.result, SolverResult::Unsat);
    assert!(unsat.model.is_empty());

    let mut limited = Z3Solver::new("z3");
    limited.max_memory_bytes = 8 * 1024 * 1024;
    if let Ok(output) = limited.solve(&condition(1, Comparison::Eq), Duration::from_secs(5)) {
        assert_eq!(output.result, SolverResult::Error);
    }
}

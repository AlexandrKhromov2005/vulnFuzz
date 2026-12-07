use sha2::{Digest, Sha256};
use vulnFuzz::{
    model::{
        Action, AnalysisModel, AnalyzerIdentity, AnalyzerParameters, Backend, ContractArtifact,
        EpisodeResult, HexBytes, HexU64, Quality, StateNode, StepOutcome, StepResult, Target,
        TestCase, VmConfig,
    },
    scenario_mutations::{MutationKind, MutationLimits, ScenarioMutator, minimize_actions},
    state_graph::StateGraph,
};

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn scenario() -> TestCase {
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
            Action::SetEnv {
                action_id: "env".into(),
                name: "MODE".into(),
                value_hex: HexBytes::from(b"0".to_vec()),
            },
            Action::WriteFile {
                action_id: "file".into(),
                path: "/tmp/vf-work/input".into(),
                data_hex: HexBytes::from(b"base".to_vec()),
                mode: 0o600,
            },
            Action::SpawnProcess {
                action_id: "spawn".into(),
                process_ref: "main".into(),
                argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
                cwd: "/tmp/vf-work".into(),
            },
            Action::WriteStdin {
                action_id: "stdin".into(),
                process_ref: "main".into(),
                data_hex: HexBytes::from(b"input".to_vec()),
                close_after: true,
            },
            Action::AdvanceClock {
                action_id: "clock".into(),
                delta_ns: HexU64(10),
            },
            Action::Checkpoint {
                action_id: "checkpoint".into(),
                label: "cp".into(),
            },
            Action::SetEnv {
                action_id: "extra".into(),
                name: "EXTRA".into(),
                value_hex: HexBytes::from(b"x".to_vec()),
            },
        ],
    };
    scenario.refresh_scenario_id().unwrap();
    scenario
}

fn model() -> AnalysisModel {
    let mut model = AnalysisModel {
        schema_version: "vulnFuzz/v2".into(),
        artifact: AnalysisModel::ARTIFACT.into(),
        binary_id: digest(b"target").parse().unwrap(),
        analysis_revision: digest(b"analysis").parse().unwrap(),
        analyzer: AnalyzerIdentity {
            name: "test".into(),
            version: "1".into(),
        },
        parameters: AnalyzerParameters {
            isa: "x86_64".into(),
            static_recursive_descent: true,
            dynamic_block_validation: true,
        },
        executable_ranges: Vec::new(),
        blocks: Vec::new(),
        edges: Vec::new(),
        unknown_regions: Vec::new(),
    };
    model.refresh_analysis_revision().unwrap();
    model
}

fn graph(scenario: &TestCase, model: &AnalysisModel) -> StateGraph {
    let steps = scenario
        .actions
        .iter()
        .enumerate()
        .map(|(index, action)| StepResult {
            step_id: format!("step-{:016}", index + 1).parse().unwrap(),
            action_index: index,
            action_id: action.action_id().into(),
            duration_ms: 0,
            process_created: matches!(action, Action::SpawnProcess { .. }).then_some(true),
            outcome: StepOutcome::Completed,
            coverage: None,
            mapping: None,
            effects: Vec::new(),
            errors: Vec::new(),
        })
        .collect();
    let episode = EpisodeResult {
        schema_version: "vulnFuzz/v2".into(),
        artifact: EpisodeResult::ARTIFACT.into(),
        episode_id: "episode-0000000000000001".parse().unwrap(),
        scenario_id: scenario.scenario_id.clone(),
        backend: Backend::QemuSystem,
        qemu_sha256: digest(b"qemu").parse().unwrap(),
        agent_sha256: digest(b"agent").parse().unwrap(),
        outcome: StepOutcome::Completed,
        steps,
        state_nodes: vec![StateNode {
            state_id: digest(b"cp").parse().unwrap(),
            snapshot_id: digest(b"cp").parse().unwrap(),
            scenario_id: scenario.scenario_id.clone(),
            parent_state_id: Some(scenario.vm.initial_snapshot_id.clone()),
            action_index: 5,
            action_id: "checkpoint".into(),
            episode_id: "episode-0000000000000001".parse().unwrap(),
            step_id: "step-0000000000000006".parse().unwrap(),
            analysis_revision: model.analysis_revision.clone(),
            effects_digest: digest(b"effects").parse().unwrap(),
            quality: Quality::Complete,
        }],
        errors: Vec::new(),
    };
    let mut graph = StateGraph::new();
    graph.import_episode(scenario, model, &episode).unwrap();
    graph
}

#[test]
fn every_fixed_mutation_is_valid_and_seed_sequences_are_reproducible() {
    let scenario = scenario();
    for kind in [
        MutationKind::FlipByte,
        MutationKind::InsertByte,
        MutationKind::DeleteByte,
        MutationKind::ReplaceBytes,
        MutationKind::ArithmeticByte,
        MutationKind::SpliceBytes,
        MutationKind::MutateArgv,
        MutationKind::MutateCwd,
        MutationKind::MutateClock,
        MutationKind::InsertAction,
        MutationKind::DeleteAction,
        MutationKind::ReorderActions,
        MutationKind::DuplicateAction,
    ] {
        let mutated = ScenarioMutator::new(42)
            .mutate_with_kind(&scenario, &MutationLimits::default(), kind)
            .unwrap();
        mutated.scenario.validate().unwrap();
        assert_eq!(mutated.record.kind, kind);
        assert_eq!(mutated.record.base_scenario_id, scenario.scenario_id);
        assert_ne!(
            mutated.record.result_scenario_id, scenario.scenario_id,
            "no-op {kind:?}"
        );
    }
    let mut left = ScenarioMutator::new(99);
    let mut right = ScenarioMutator::new(99);
    for _ in 0..20 {
        assert_eq!(
            left.mutate(&scenario, &MutationLimits::default())
                .unwrap()
                .record,
            right
                .mutate(&scenario, &MutationLimits::default())
                .unwrap()
                .record
        );
    }
}

#[test]
fn empty_inputs_and_resource_limits_fail_explicitly() {
    let scenario = scenario();
    let mut limits = MutationLimits {
        max_actions: scenario.actions.len(),
        ..MutationLimits::default()
    };
    assert!(
        ScenarioMutator::new(1)
            .mutate_with_kind(&scenario, &limits, MutationKind::InsertAction)
            .is_err()
    );
    assert!(
        ScenarioMutator::new(1)
            .mutate_with_kind(&scenario, &limits, MutationKind::DuplicateAction)
            .is_err()
    );
    limits.max_input_bytes = 1;
    assert!(
        ScenarioMutator::new(1)
            .mutate_with_kind(&scenario, &limits, MutationKind::InsertByte)
            .is_err()
    );
    let mut empty = scenario.clone();
    empty.actions.clear();
    empty.refresh_scenario_id().unwrap();
    assert!(
        ScenarioMutator::new(1)
            .mutate(&empty, &MutationLimits::default())
            .is_err()
    );
}

#[test]
fn checkpoint_branch_preserves_lineage_and_unknown_snapshot_is_rejected() {
    let scenario = scenario();
    let model = model();
    let graph = graph(&scenario, &model);
    let state = digest(b"cp").parse().unwrap();
    let branch = ScenarioMutator::new(7)
        .branch_from_checkpoint(
            &scenario,
            &graph,
            &state,
            &MutationLimits::default(),
            MutationKind::ReplaceBytes,
        )
        .unwrap();
    assert_eq!(branch.record.parent_state_id, Some(state));
    assert_eq!(branch.record.start_action, 6);
    assert_eq!(branch.scenario.actions[..6], scenario.actions[..6]);
    assert!(
        ScenarioMutator::new(7)
            .branch_from_checkpoint(
                &scenario,
                &graph,
                &digest(b"foreign").parse().unwrap(),
                &MutationLimits::default(),
                MutationKind::FlipByte,
            )
            .is_err()
    );
}

#[test]
fn minimization_keeps_only_actions_required_by_the_external_observation() {
    let scenario = scenario();
    let minimized = minimize_actions(&scenario, |candidate| {
        let has_input = candidate.actions.iter().any(|action| matches!(action, Action::WriteStdin { data_hex, .. } if data_hex.as_bytes() == b"input"));
        let has_clock = candidate.actions.iter().any(|action| matches!(action, Action::AdvanceClock { delta_ns, .. } if delta_ns.0 != 0));
        has_input && has_clock
    }).unwrap();
    assert_eq!(minimized.actions.len(), 3);
    assert!(
        minimized
            .actions
            .iter()
            .any(|action| matches!(action, Action::SpawnProcess { .. }))
    );
    assert!(minimize_actions(&scenario, |_| false).is_err());
}

#[test]
fn insert_action_can_create_a_unique_process_and_stdin_pair() {
    for seed in 0..64 {
        let Ok(mutated) = ScenarioMutator::new(seed).mutate_with_kind(
            &scenario(),
            &MutationLimits::default(),
            MutationKind::InsertAction,
        ) else {
            continue;
        };
        let Some(index) = mutated.scenario.actions.iter().position(|action| {
            matches!(action, Action::SpawnProcess { process_ref, .. } if process_ref.starts_with("mut-"))
        }) else {
            continue;
        };
        let Action::SpawnProcess { process_ref, .. } = &mutated.scenario.actions[index] else {
            unreachable!()
        };
        assert!(matches!(
            &mutated.scenario.actions[index + 1],
            Action::WriteStdin { process_ref: stdin_ref, close_after: true, .. }
                if stdin_ref == process_ref
        ));
        mutated.scenario.validate().unwrap();
        return;
    }
    panic!("no seed produced a process/stdin pair");
}

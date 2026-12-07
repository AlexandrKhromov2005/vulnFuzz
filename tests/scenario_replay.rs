use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{ActionOutput, CapturedOutput, ProcessObservation, ProcessStatus, ProcessWait},
    episode::{EpisodeBackend, EpisodeConfig, EpisodeError, EpisodeErrorKind},
    model::{
        Action, AnalysisModel, AnalyzerIdentity, AnalyzerParameters, Backend, ContractArtifact,
        EffectKind, EpisodeId, HexBytes, HexU64, ProcessIdentity, Sha256 as DigestId, SnapshotId,
        StepId, StepOutcome, Target, TestCase, VmConfig,
    },
    replay::{ReplayMode, ReplayRequest, replay, replay_mismatches},
    scenario::execute_scenario,
    state_graph::StateGraph,
};

#[derive(Debug, Clone)]
struct FakeBackend {
    executed: Vec<usize>,
    restored: Vec<String>,
    fail_execute: BTreeMap<usize, EpisodeErrorKind>,
    missing_snapshot: bool,
    wrong_restore: bool,
    wrong_initial: bool,
    stdout: Vec<u8>,
    clock: u64,
    saved_clocks: BTreeMap<String, u64>,
}

impl FakeBackend {
    fn new() -> Self {
        Self {
            executed: Vec::new(),
            restored: Vec::new(),
            fail_execute: BTreeMap::new(),
            missing_snapshot: false,
            wrong_restore: false,
            wrong_initial: false,
            stdout: b"target-output".to_vec(),
            clock: 100,
            saved_clocks: BTreeMap::new(),
        }
    }

    fn observation(&self, process_ref: &str, status: ProcessStatus) -> ProcessObservation {
        ProcessObservation {
            process_ref: process_ref.to_owned(),
            identity: ProcessIdentity {
                pid: 4242,
                start_generation: 1,
                tgid: Some(4242),
            },
            status,
            executable_sha256: digest(b"target"),
            mappings: Vec::new(),
            stdout: captured(&self.stdout),
            stderr: captured(&[]),
        }
    }
}

impl EpisodeBackend for FakeBackend {
    fn backend(&self) -> Backend {
        Backend::QemuSystem
    }

    fn execute(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        action_index: usize,
        action: &Action,
    ) -> Result<ActionOutput, EpisodeError> {
        self.executed.push(action_index);
        if let Some(kind) = self.fail_execute.get(&action_index) {
            return Err(EpisodeError::new(*kind, "injected action failure"));
        }
        match action {
            Action::WriteFile {
                action_id,
                data_hex,
                ..
            } => Ok(ActionOutput::WriteFile {
                action_id: action_id.clone(),
                bytes_written: data_hex.len(),
                digest: digest(data_hex.as_bytes()),
            }),
            Action::SetEnv { action_id, .. } => Ok(ActionOutput::SetEnv {
                action_id: action_id.clone(),
            }),
            Action::SpawnProcess {
                action_id,
                process_ref,
                ..
            } => Ok(ActionOutput::SpawnProcess {
                action_id: action_id.clone(),
                process: Box::new(self.observation(process_ref, ProcessStatus::Running)),
            }),
            Action::WriteStdin {
                action_id,
                process_ref,
                data_hex,
                close_after,
            } => Ok(ActionOutput::WriteStdin {
                action_id: action_id.clone(),
                process_ref: process_ref.clone(),
                bytes_written: data_hex.len(),
                closed: *close_after,
            }),
            Action::AdvanceClock {
                action_id,
                delta_ns,
            } => {
                self.clock = self.clock.checked_add(delta_ns.0).ok_or_else(|| {
                    EpisodeError::new(EpisodeErrorKind::Backend, "virtual clock overflow")
                })?;
                Ok(ActionOutput::AdvanceClock {
                    action_id: action_id.clone(),
                    delta_ns: *delta_ns,
                    virtual_time_ns: HexU64(self.clock),
                })
            }
            Action::Checkpoint { action_id, label } => {
                self.saved_clocks.insert(label.clone(), self.clock);
                Ok(ActionOutput::Checkpoint {
                    action_id: action_id.clone(),
                    label: label.clone(),
                    snapshot_id: (!self.missing_snapshot).then(|| snapshot(label)),
                })
            }
        }
    }

    fn wait_process(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        process_ref: &str,
        _timeout: Duration,
    ) -> Result<ProcessWait, EpisodeError> {
        Ok(ProcessWait {
            process: self.observation(process_ref, ProcessStatus::Exited { code: 0 }),
            timed_out: false,
        })
    }

    fn terminate_process(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        process_ref: &str,
    ) -> Result<ProcessObservation, EpisodeError> {
        Ok(self.observation(process_ref, ProcessStatus::Signaled { signal: 9 }))
    }

    fn restore_checkpoint(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        label: &str,
        expected: &SnapshotId,
    ) -> Result<(), EpisodeError> {
        if self.wrong_restore || expected != &snapshot(label) {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "restored snapshot identity mismatch",
            ));
        }
        self.clock = *self.saved_clocks.get(label).ok_or_else(|| {
            EpisodeError::new(EpisodeErrorKind::Backend, "unknown saved checkpoint")
        })?;
        self.restored.push(label.to_owned());
        Ok(())
    }

    fn restore_initial(&mut self, scenario: &TestCase) -> Result<(), EpisodeError> {
        if self.wrong_initial
            || scenario.vm.initial_snapshot_id != digest(b"initial").as_str().parse().unwrap()
        {
            return Err(EpisodeError::new(
                EpisodeErrorKind::Backend,
                "foreign initial snapshot",
            ));
        }
        self.clock = 100;
        self.restored.push("initial".to_owned());
        Ok(())
    }
}

fn digest(bytes: &[u8]) -> DigestId {
    let digest = Sha256::digest(bytes);
    let encoded = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}").parse().unwrap()
}

fn snapshot(label: &str) -> SnapshotId {
    digest(label.as_bytes()).as_str().parse().unwrap()
}

fn captured(bytes: &[u8]) -> CapturedOutput {
    CapturedOutput {
        data_hex: bytes.to_vec().into(),
        digest: digest(bytes),
        total_bytes: bytes.len() as u64,
        truncated: false,
        complete: true,
        error: None,
    }
}

fn file(id: &str, name: &str, data: &[u8]) -> Action {
    Action::WriteFile {
        action_id: id.to_owned(),
        path: format!("/tmp/vf-work/{name}"),
        data_hex: HexBytes::from(data.to_vec()),
        mode: 0o600,
    }
}

fn long_scenario() -> TestCase {
    scenario(vec![
        file("write-0", "zero", b"zero"),
        Action::SetEnv {
            action_id: "env".to_owned(),
            name: "MODE".to_owned(),
            value_hex: HexBytes::from(b"test".to_vec()),
        },
        Action::AdvanceClock {
            action_id: "clock-0".to_owned(),
            delta_ns: HexU64(10),
        },
        Action::SpawnProcess {
            action_id: "spawn".to_owned(),
            process_ref: "main".to_owned(),
            argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
            cwd: "/tmp/vf-work".to_owned(),
        },
        Action::WriteStdin {
            action_id: "stdin".to_owned(),
            process_ref: "main".to_owned(),
            data_hex: HexBytes::from(b"input".to_vec()),
            close_after: true,
        },
        Action::Checkpoint {
            action_id: "checkpoint-1".to_owned(),
            label: "cp1".to_owned(),
        },
        Action::AdvanceClock {
            action_id: "clock-1".to_owned(),
            delta_ns: HexU64(20),
        },
        file("write-1", "one", b"one"),
        Action::Checkpoint {
            action_id: "checkpoint-2".to_owned(),
            label: "cp2".to_owned(),
        },
        file("write-2", "two", b"two"),
    ])
}

fn scenario(actions: Vec<Action>) -> TestCase {
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: TestCase::ARTIFACT.to_owned(),
        scenario_id: digest(b"placeholder").as_str().parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"image").as_str().parse().unwrap(),
            initial_snapshot_id: digest(b"initial").as_str().parse().unwrap(),
            profile: "test-v1".to_owned(),
            machine: "pc".to_owned(),
            cpu: "qemu64".to_owned(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(100),
            devices: vec!["virtio-serial-agent".to_owned()],
        },
        target: Target {
            path: "/opt/target".to_owned(),
            binary_id: Some(digest(b"target").as_str().parse().unwrap()),
        },
        actions,
    };
    scenario.refresh_scenario_id().unwrap();
    scenario
}

fn analysis() -> AnalysisModel {
    let mut model = AnalysisModel {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: AnalysisModel::ARTIFACT.to_owned(),
        binary_id: digest(b"target").as_str().parse().unwrap(),
        analysis_revision: digest(b"analysis").as_str().parse().unwrap(),
        analyzer: AnalyzerIdentity {
            name: "test".to_owned(),
            version: "1".to_owned(),
        },
        parameters: AnalyzerParameters {
            isa: "x86_64".to_owned(),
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

fn config(number: u64) -> EpisodeConfig {
    EpisodeConfig {
        episode_id: format!("episode-{number:016}").parse().unwrap(),
        qemu_sha256: digest(b"qemu"),
        agent_sha256: digest(b"agent"),
        wall_timeout: Duration::from_secs(5),
        process_timeout: Duration::from_secs(2),
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}

#[test]
fn full_and_accelerated_replay_execute_the_expected_actions_and_match() {
    let scenario = long_scenario();
    let model = analysis();
    let mut original_backend = FakeBackend::new();
    let original = execute_scenario(&mut original_backend, &scenario, &model, &config(1))
        .unwrap()
        .result;
    assert_eq!(original.state_nodes.len(), 2);
    assert_eq!(original.state_nodes[0].action_index, 5);
    assert_eq!(original.state_nodes[1].action_index, 8);
    assert_eq!(
        original.state_nodes[1].parent_state_id,
        Some(original.state_nodes[0].state_id.clone())
    );
    assert_eq!(original.steps[2].effects[0].kind, EffectKind::Clock);
    assert_eq!(
        original.steps[2].effects[0]
            .data_hex
            .as_ref()
            .unwrap()
            .as_bytes(),
        110u64.to_le_bytes()
    );
    assert_eq!(
        original.steps[6].effects[0]
            .data_hex
            .as_ref()
            .unwrap()
            .as_bytes(),
        130u64.to_le_bytes()
    );

    let mut graph = StateGraph::new();
    graph.import_episode(&scenario, &model, &original).unwrap();
    assert_eq!(
        graph
            .lineage(&original.state_nodes[1].state_id)
            .unwrap()
            .len(),
        2
    );

    let mut full_backend = FakeBackend::new();
    let full = replay(
        &mut full_backend,
        ReplayRequest {
            scenario: &scenario,
            model: &model,
            original: &original,
            graph: &graph,
            end_action: scenario.actions.len(),
            mode: ReplayMode::Full,
        },
        &config(2),
    )
    .unwrap();
    assert!(full.matches_original(), "{:?}", full.mismatches);
    assert_eq!(full_backend.executed, (0..10).collect::<Vec<_>>());
    assert_eq!(full_backend.restored, ["initial"]);
    assert_eq!(
        original.state_nodes[0].effects_digest,
        full.run.result.state_nodes[0].effects_digest
    );

    let checkpoint = original.state_nodes[0].state_id.clone();
    let mut accelerated_backend = original_backend.clone();
    accelerated_backend.executed.clear();
    let accelerated = replay(
        &mut accelerated_backend,
        ReplayRequest {
            scenario: &scenario,
            model: &model,
            original: &original,
            graph: &graph,
            end_action: scenario.actions.len(),
            mode: ReplayMode::FromCheckpoint(checkpoint),
        },
        &config(3),
    )
    .unwrap();
    assert!(
        accelerated.matches_original(),
        "{:?}",
        accelerated.mismatches
    );
    assert_eq!(accelerated.start_action, 6);
    assert_eq!(accelerated_backend.restored, ["cp1"]);
    assert_eq!(accelerated_backend.executed, [6, 7, 8, 9]);
    assert_eq!(
        accelerated
            .run
            .result
            .steps
            .iter()
            .map(|step| step.action_index)
            .collect::<Vec<_>>(),
        [6, 7, 8, 9]
    );
    assert_eq!(accelerated.run.result.state_nodes.len(), 1);
    assert_eq!(
        accelerated.run.result.state_nodes[0].parent_state_id,
        Some(original.state_nodes[0].state_id.clone())
    );
}

#[test]
fn empty_prefix_and_empty_scenario_are_replayable() {
    let scenario = scenario(Vec::new());
    let model = analysis();
    let mut backend = FakeBackend::new();
    let original = execute_scenario(&mut backend, &scenario, &model, &config(1))
        .unwrap()
        .result;
    let graph = StateGraph::new();
    let report = replay(
        &mut backend,
        ReplayRequest {
            scenario: &scenario,
            model: &model,
            original: &original,
            graph: &graph,
            end_action: 0,
            mode: ReplayMode::Full,
        },
        &config(2),
    )
    .unwrap();
    assert!(report.matches_original());
    assert!(report.run.result.steps.is_empty());
    assert_eq!(report.run.target_executions, 0);
}

#[test]
fn state_graph_preserves_branches_and_rejects_foreign_lineage() {
    let model = analysis();
    let first_scenario = scenario(vec![Action::Checkpoint {
        action_id: "first".to_owned(),
        label: "first".to_owned(),
    }]);
    let second_scenario = scenario(vec![Action::Checkpoint {
        action_id: "second".to_owned(),
        label: "second".to_owned(),
    }]);
    let mut graph = StateGraph::new();
    let first = execute_scenario(&mut FakeBackend::new(), &first_scenario, &model, &config(1))
        .unwrap()
        .result;
    let second = execute_scenario(
        &mut FakeBackend::new(),
        &second_scenario,
        &model,
        &config(2),
    )
    .unwrap()
    .result;
    graph
        .import_episode(&first_scenario, &model, &first)
        .unwrap();
    graph
        .import_episode(&second_scenario, &model, &second)
        .unwrap();
    assert_eq!(
        graph.children(&first_scenario.vm.initial_snapshot_id).len(),
        2
    );

    let mut foreign = first.clone();
    foreign.state_nodes[0].parent_state_id = Some(digest(b"foreign").as_str().parse().unwrap());
    assert!(
        StateGraph::new()
            .import_episode(&first_scenario, &model, &foreign)
            .is_err()
    );
}

#[test]
fn mid_prefix_failure_is_replayed_but_unexecuted_suffix_is_rejected() {
    let scenario = long_scenario();
    let model = analysis();
    let mut original_backend = FakeBackend::new();
    original_backend
        .fail_execute
        .insert(7, EpisodeErrorKind::Agent);
    let original = execute_scenario(&mut original_backend, &scenario, &model, &config(1))
        .unwrap()
        .result;
    assert_eq!(original.steps[7].outcome, StepOutcome::AgentError);
    assert_eq!(original.steps[8].outcome, StepOutcome::NotStarted);
    let mut graph = StateGraph::new();
    graph.import_episode(&scenario, &model, &original).unwrap();

    let mut replay_backend = FakeBackend::new();
    replay_backend
        .fail_execute
        .insert(7, EpisodeErrorKind::Agent);
    let report = replay(
        &mut replay_backend,
        ReplayRequest {
            scenario: &scenario,
            model: &model,
            original: &original,
            graph: &graph,
            end_action: 8,
            mode: ReplayMode::Full,
        },
        &config(2),
    )
    .unwrap();
    assert!(report.matches_original(), "{:?}", report.mismatches);
    assert_eq!(replay_backend.executed, (0..8).collect::<Vec<_>>());

    assert!(
        replay(
            &mut FakeBackend::new(),
            ReplayRequest {
                scenario: &scenario,
                model: &model,
                original: &original,
                graph: &graph,
                end_action: 9,
                mode: ReplayMode::Full,
            },
            &config(3),
        )
        .is_err()
    );
}

#[test]
fn changed_scenario_and_wrong_restored_snapshot_are_rejected_before_actions() {
    let scenario = long_scenario();
    let model = analysis();
    let mut backend = FakeBackend::new();
    let original = execute_scenario(&mut backend, &scenario, &model, &config(1))
        .unwrap()
        .result;
    let mut graph = StateGraph::new();
    graph.import_episode(&scenario, &model, &original).unwrap();

    let mut changed = scenario.clone();
    changed.actions[0] = file("write-0", "zero", b"changed");
    changed.refresh_scenario_id().unwrap();
    let mut changed_backend = FakeBackend::new();
    assert!(
        replay(
            &mut changed_backend,
            ReplayRequest {
                scenario: &changed,
                model: &model,
                original: &original,
                graph: &graph,
                end_action: 1,
                mode: ReplayMode::Full,
            },
            &config(2),
        )
        .is_err()
    );
    assert!(changed_backend.executed.is_empty());

    let mut wrong_backend = backend.clone();
    wrong_backend.wrong_restore = true;
    wrong_backend.executed.clear();
    assert!(
        replay(
            &mut wrong_backend,
            ReplayRequest {
                scenario: &scenario,
                model: &model,
                original: &original,
                graph: &graph,
                end_action: scenario.actions.len(),
                mode: ReplayMode::FromCheckpoint(original.state_nodes[0].state_id.clone()),
            },
            &config(3),
        )
        .is_err()
    );
    assert!(wrong_backend.executed.is_empty());

    let mut wrong_initial = backend.clone();
    wrong_initial.wrong_initial = true;
    wrong_initial.executed.clear();
    assert!(
        replay(
            &mut wrong_initial,
            ReplayRequest {
                scenario: &scenario,
                model: &model,
                original: &original,
                graph: &graph,
                end_action: scenario.actions.len(),
                mode: ReplayMode::Full,
            },
            &config(4),
        )
        .is_err()
    );
    assert!(wrong_initial.executed.is_empty());
}

#[test]
fn missing_checkpoint_identity_and_nondeterministic_effects_are_visible() {
    let scenario = long_scenario();
    let model = analysis();
    let mut missing_backend = FakeBackend::new();
    missing_backend.missing_snapshot = true;
    let missing = execute_scenario(&mut missing_backend, &scenario, &model, &config(1))
        .unwrap()
        .result;
    assert_eq!(missing.outcome, StepOutcome::BackendError);
    assert!(missing.state_nodes.is_empty());

    let original = execute_scenario(&mut FakeBackend::new(), &scenario, &model, &config(2))
        .unwrap()
        .result;
    let mut graph = StateGraph::new();
    graph.import_episode(&scenario, &model, &original).unwrap();
    let mut different = FakeBackend::new();
    different.stdout = b"different".to_vec();
    let report = replay(
        &mut different,
        ReplayRequest {
            scenario: &scenario,
            model: &model,
            original: &original,
            graph: &graph,
            end_action: scenario.actions.len(),
            mode: ReplayMode::Full,
        },
        &config(3),
    )
    .unwrap();
    assert!(!report.matches_original());
    assert!(
        report
            .mismatches
            .iter()
            .any(|message| message.contains("effects"))
    );
}

#[test]
fn replay_ignores_transport_process_identity_and_out_of_scope_aslr_only() {
    let mut original = vulnFuzz::model::EpisodeResult::from_json(include_str!(
        "../docs/contracts/examples/episode-result.json"
    ))
    .unwrap();
    original.steps[4].effects[0].kind = EffectKind::Process;
    original.steps[4].effects[0].data_hex =
        Some(HexBytes::from(vec![88, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]));
    let mut transport = original.clone();
    transport.steps[4].effects[0].data_hex =
        Some(HexBytes::from(vec![92, 0, 0, 0, 200, 8, 0, 0, 0, 0, 0, 0]));
    for step in &mut transport.steps {
        if let Some(coverage) = &mut step.coverage {
            coverage.unmapped_guest_vas.push(HexU64(0xdead0000));
        }
    }
    assert!(replay_mismatches(&original, &transport, 0, original.steps.len()).is_empty());
    transport.steps[4]
        .coverage
        .as_mut()
        .unwrap()
        .unknown_overflow = true;
    assert!(!replay_mismatches(&original, &transport, 0, original.steps.len()).is_empty());
}

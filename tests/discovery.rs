use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    discovery::{
        DiscoveryConfig, DiscoveryError, DiscoveryReport, ProbeExecutor, discover_interfaces,
    },
    model::{
        Action, ContractArtifact, EpisodeId, HexBytes, HexU64, HintConfidence, InterfaceKind,
        Quality, ScenarioId, StepId, StepOutcome, Target, TestCase, VmConfig,
    },
    probes::ProbeObservation,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Sensitive,
    Benign,
    Unstable,
    AgentFailure,
}

struct FakeExecutor {
    mode: Mode,
    next: u64,
    calls: BTreeMap<ScenarioId, usize>,
}

impl FakeExecutor {
    fn new(mode: Mode) -> Self {
        Self {
            mode,
            next: 1,
            calls: BTreeMap::new(),
        }
    }
}

impl ProbeExecutor for FakeExecutor {
    fn execute(&mut self, scenario: &TestCase) -> Result<ProbeObservation, DiscoveryError> {
        let number = self.next;
        self.next += 1;
        let calls = self.calls.entry(scenario.scenario_id.clone()).or_default();
        *calls += 1;
        let mut stdout = Vec::new();
        if self.mode == Mode::Sensitive {
            if !scenario.actions.iter().any(|action| matches!(action, Action::WriteStdin { .. })) {
                stdout = b"no-stdin".to_vec();
            }
            for action in &scenario.actions {
                match action {
                    Action::WriteStdin { data_hex, .. } if !data_hex.is_empty() => stdout = b"stdin".to_vec(),
                    Action::WriteFile { .. } => stdout = b"file".to_vec(),
                    Action::SetEnv { value_hex, .. } if value_hex.as_bytes() == b"1" => stdout = b"env".to_vec(),
                    Action::SpawnProcess { cwd, .. } if cwd == "/tmp/vf-work/cwd" => stdout = b"cwd".to_vec(),
                    Action::AdvanceClock { delta_ns, .. } if delta_ns.0 != 0 => stdout = b"time".to_vec(),
                    _ => {}
                }
            }
        } else if self.mode == Mode::Unstable
            && *calls == 1
            && scenario.actions.iter().any(|action| matches!(action, Action::WriteStdin { data_hex, .. } if data_hex.as_bytes() == b"A"))
        {
            stdout = b"unstable".to_vec();
        }
        let (outcome, quality) = if self.mode == Mode::AgentFailure {
            (StepOutcome::AgentError, Quality::Invalid)
        } else {
            (StepOutcome::Completed, Quality::Complete)
        };
        Ok(ProbeObservation {
            episode_id: format!("episode-{number:016}")
                .parse::<EpisodeId>()
                .unwrap(),
            step_id: "step-0000000000000001".parse::<StepId>().unwrap(),
            outcome,
            stdout,
            stderr: Vec::new(),
            covered_blocks: BTreeSet::new(),
            quality,
        })
    }
}

fn scenario() -> TestCase {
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
        actions: vec![Action::SpawnProcess {
            action_id: "spawn".into(),
            process_ref: "main".into(),
            argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
            cwd: "/tmp/vf-work".into(),
        }],
    };
    scenario.refresh_scenario_id().unwrap();
    scenario
}

#[test]
fn sensitive_interfaces_are_repeated_and_unsupported_sources_are_explicit() {
    let mut executor = FakeExecutor::new(Mode::Sensitive);
    let result =
        discover_interfaces(&scenario(), &mut executor, &DiscoveryConfig::default()).unwrap();
    assert_eq!(result.probes_executed, 31);
    for kind in [
        InterfaceKind::Stdin,
        InterfaceKind::File,
        InterfaceKind::Env,
        InterfaceKind::Cwd,
        InterfaceKind::Clock,
    ] {
        assert!(
            result
                .hints
                .iter()
                .any(|hint| hint.kind == kind && hint.confidence == HintConfidence::Confirmed),
            "missing {kind:?}"
        );
    }
    assert_eq!(
        result
            .hints
            .iter()
            .filter(|hint| hint.confidence == HintConfidence::Confirmed)
            .count(),
        7
    );
    for kind in [InterfaceKind::Network, InterfaceKind::Ipc] {
        let hint = result.hints.iter().find(|hint| hint.kind == kind).unwrap();
        assert_eq!(hint.confidence, HintConfidence::Unsupported);
        assert!(hint.actions.is_empty());
        assert!(hint.observation.contains("no access attempt is asserted"));
    }
    for arguments in [b"--help".as_slice(), b"--version".as_slice()] {
        assert!(result.scenarios.iter().any(|scenario| scenario.actions.iter().any(|action| {
            matches!(action, Action::SpawnProcess { argv_hex, .. } if argv_hex.last().is_some_and(|arg| arg.as_bytes() == arguments))
        })));
    }
    let report = DiscoveryReport::new(result);
    let encoded = report.to_json().unwrap();
    assert_eq!(DiscoveryReport::from_json(&encoded).unwrap(), report);
}

#[test]
fn benign_target_gets_no_false_input_hints() {
    let mut executor = FakeExecutor::new(Mode::Benign);
    let result =
        discover_interfaces(&scenario(), &mut executor, &DiscoveryConfig::default()).unwrap();
    assert_eq!(result.hints.len(), 2);
    assert!(
        result
            .hints
            .iter()
            .all(|hint| hint.confidence == HintConfidence::Unsupported)
    );
    assert_eq!(result.probes_executed, 17);
}

#[test]
fn unstable_difference_remains_a_hint_and_probe_budget_is_enforced() {
    let mut unstable = FakeExecutor::new(Mode::Unstable);
    let result =
        discover_interfaces(&scenario(), &mut unstable, &DiscoveryConfig::default()).unwrap();
    let hint = result
        .hints
        .iter()
        .find(|hint| hint.kind == InterfaceKind::Stdin)
        .unwrap();
    assert_eq!(hint.confidence, HintConfidence::Hint);
    assert!(hint.observation.contains("did not reproduce"));

    let mut limited = FakeExecutor::new(Mode::Sensitive);
    let result = discover_interfaces(
        &scenario(),
        &mut limited,
        &DiscoveryConfig {
            max_probes: 3,
            confirm_hints: true,
        },
    )
    .unwrap();
    assert_eq!(result.probes_executed, 3);
    assert!(
        result
            .hints
            .iter()
            .all(|hint| hint.confidence != HintConfidence::Confirmed)
    );
    assert!(!result.errors.is_empty());
}

#[test]
fn infrastructure_failures_do_not_become_confirmed_interface_hints() {
    let mut executor = FakeExecutor::new(Mode::AgentFailure);
    let result =
        discover_interfaces(&scenario(), &mut executor, &DiscoveryConfig::default()).unwrap();
    assert!(!result.errors.is_empty());
    assert!(
        result
            .errors
            .iter()
            .any(|error| error.contains("not target behavior"))
    );
    assert!(
        result
            .hints
            .iter()
            .all(|hint| hint.confidence == HintConfidence::Unsupported)
    );
}

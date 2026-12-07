use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{
        ActionOutput, AgentClient, CapturedOutput, ProcessObservation, ProcessStatus, ProcessWait,
        QemuAgent, QemuAgentConfig,
    },
    backend::qemu_system::QemuSystemBackend,
    episode::{EpisodeBackend, EpisodeConfig, EpisodeError, EpisodeErrorKind},
    model::{
        Action, Backend, ContractArtifact, EffectKind, EpisodeId, HexBytes, HexU64,
        ProcessIdentity, Sha256 as DigestId, StepId, StepOutcome, Target, TestCase, VmConfig,
    },
    runner::run_episode,
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct FakeBackend {
    backend: Backend,
    status: ProcessStatus,
    timed_out: bool,
    stdout: Vec<u8>,
    fail_execute: BTreeMap<usize, EpisodeErrorKind>,
    fail_wait: Option<EpisodeErrorKind>,
    fail_terminate: Option<EpisodeErrorKind>,
    mismatch_output: bool,
    terminate_returns_running: bool,
    cancel_on_execute: Option<(usize, Arc<AtomicBool>)>,
    executed: Vec<usize>,
    waited: Vec<String>,
    terminated: Vec<String>,
    wait_timeouts: Vec<Duration>,
}

impl FakeBackend {
    fn new() -> Self {
        Self {
            backend: Backend::QemuSystem,
            status: ProcessStatus::Exited { code: 0 },
            timed_out: false,
            stdout: Vec::new(),
            fail_execute: BTreeMap::new(),
            fail_wait: None,
            fail_terminate: None,
            mismatch_output: false,
            terminate_returns_running: false,
            cancel_on_execute: None,
            executed: Vec::new(),
            waited: Vec::new(),
            terminated: Vec::new(),
            wait_timeouts: Vec::new(),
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
        self.backend
    }

    fn execute(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        action_index: usize,
        action: &Action,
    ) -> Result<ActionOutput, EpisodeError> {
        self.executed.push(action_index);
        if let Some((cancel_index, cancelled)) = &self.cancel_on_execute {
            if *cancel_index == action_index {
                cancelled.store(true, Ordering::Relaxed);
            }
        }
        if let Some(kind) = self.fail_execute.get(&action_index) {
            return Err(EpisodeError::new(*kind, "injected execute failure"));
        }
        let wrong_id = self.mismatch_output;
        let output = match action {
            Action::WriteFile {
                action_id,
                data_hex,
                ..
            } => ActionOutput::WriteFile {
                action_id: if wrong_id { "wrong" } else { action_id }.to_owned(),
                bytes_written: data_hex.len(),
                digest: digest(data_hex.as_bytes()),
            },
            Action::SetEnv { action_id, .. } => ActionOutput::SetEnv {
                action_id: if wrong_id { "wrong" } else { action_id }.to_owned(),
            },
            Action::SpawnProcess {
                action_id,
                process_ref,
                ..
            } => ActionOutput::SpawnProcess {
                action_id: if wrong_id { "wrong" } else { action_id }.to_owned(),
                process: Box::new(self.observation(process_ref, ProcessStatus::Running)),
            },
            Action::WriteStdin {
                action_id,
                process_ref,
                data_hex,
                close_after,
            } => ActionOutput::WriteStdin {
                action_id: if wrong_id { "wrong" } else { action_id }.to_owned(),
                process_ref: process_ref.clone(),
                bytes_written: data_hex.len(),
                closed: *close_after,
            },
            Action::Checkpoint { action_id, label } => ActionOutput::Checkpoint {
                action_id: if wrong_id { "wrong" } else { action_id }.to_owned(),
                label: label.clone(),
                snapshot_id: Some(digest(label.as_bytes()).as_str().parse().unwrap()),
            },
            Action::AdvanceClock { .. } => {
                return Err(EpisodeError::new(
                    EpisodeErrorKind::Unsupported,
                    "advance_clock is not implemented by this backend",
                ));
            }
        };
        Ok(output)
    }

    fn wait_process(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        process_ref: &str,
        timeout: Duration,
    ) -> Result<ProcessWait, EpisodeError> {
        self.waited.push(process_ref.to_owned());
        self.wait_timeouts.push(timeout);
        if let Some(kind) = self.fail_wait {
            return Err(EpisodeError::new(kind, "injected wait failure"));
        }
        Ok(ProcessWait {
            process: self.observation(process_ref, self.status),
            timed_out: self.timed_out,
        })
    }

    fn terminate_process(
        &mut self,
        _episode_id: &EpisodeId,
        _step_id: &StepId,
        _action_index: usize,
        process_ref: &str,
    ) -> Result<ProcessObservation, EpisodeError> {
        self.terminated.push(process_ref.to_owned());
        if let Some(kind) = self.fail_terminate {
            return Err(EpisodeError::new(kind, "injected cleanup failure"));
        }
        let status = if self.terminate_returns_running {
            ProcessStatus::Running
        } else {
            ProcessStatus::Signaled { signal: 9 }
        };
        Ok(self.observation(process_ref, status))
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
            initial_clock_ns: HexU64(0),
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

fn write_action() -> Action {
    Action::WriteFile {
        action_id: "write".to_owned(),
        path: "/tmp/vf-work/input".to_owned(),
        data_hex: HexBytes::from(vec![0, 0xff, b'A']),
        mode: 0o600,
    }
}

fn spawn_action() -> Action {
    Action::SpawnProcess {
        action_id: "spawn".to_owned(),
        process_ref: "main".to_owned(),
        argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
        cwd: "/tmp/vf-work".to_owned(),
    }
}

fn stdin_action() -> Action {
    Action::WriteStdin {
        action_id: "stdin".to_owned(),
        process_ref: "main".to_owned(),
        data_hex: HexBytes::from(b"input".to_vec()),
        close_after: true,
    }
}

fn checkpoint_action() -> Action {
    Action::Checkpoint {
        action_id: "checkpoint".to_owned(),
        label: "after-input".to_owned(),
    }
}

fn config(cancelled: Arc<AtomicBool>) -> EpisodeConfig {
    EpisodeConfig {
        episode_id: "episode-0000000000000001".parse().unwrap(),
        qemu_sha256: digest(b"qemu"),
        agent_sha256: digest(b"agent"),
        wall_timeout: Duration::from_secs(5),
        process_timeout: Duration::from_secs(2),
        cancelled,
    }
}

fn run(backend: &mut FakeBackend, scenario: &TestCase) -> vulnFuzz::episode::EpisodeRun {
    run_episode(backend, scenario, &config(Arc::new(AtomicBool::new(false)))).unwrap()
}

#[test]
fn completed_episode_records_actions_effects_and_separate_budget_counts() {
    let scenario = scenario(vec![
        write_action(),
        spawn_action(),
        stdin_action(),
        checkpoint_action(),
    ]);
    let mut backend = FakeBackend::new();
    backend.stdout = b"output".to_vec();

    let run = run(&mut backend, &scenario);

    assert_eq!(run.vm_episodes, 1);
    assert_eq!(run.target_executions, 1);
    assert_eq!(run.result.outcome, StepOutcome::Completed);
    assert_eq!(run.result.steps.len(), 4);
    assert_eq!(run.result.steps[1].outcome, StepOutcome::Exited(0));
    assert_eq!(run.result.steps[1].process_created, Some(true));
    assert_eq!(run.result.steps[0].effects[0].kind, EffectKind::FileWrite);
    let stdout = run.result.steps[1]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stdout)
        .unwrap();
    assert_eq!(stdout.data_hex.as_ref().unwrap().as_bytes(), b"output");
    assert!(
        run.result.steps[1]
            .effects
            .iter()
            .any(|effect| effect.kind == EffectKind::Process)
    );
    assert!(
        run.result.steps[1]
            .effects
            .iter()
            .any(|effect| effect.kind == EffectKind::Exit)
    );
    assert_eq!(backend.executed, [0, 1, 2, 3]);
    assert_eq!(backend.waited, ["main"]);
    assert!(backend.terminated.is_empty());
    run.result
        .validate_against(&scenario, &empty_analysis())
        .unwrap();
}

#[test]
fn target_exit_and_signal_remain_target_outcomes() {
    for (status, expected) in [
        (ProcessStatus::Exited { code: 7 }, StepOutcome::Exited(7)),
        (
            ProcessStatus::Signaled { signal: 11 },
            StepOutcome::Signaled(11),
        ),
    ] {
        let scenario = scenario(vec![spawn_action()]);
        let mut backend = FakeBackend::new();
        backend.status = status;
        let run = run(&mut backend, &scenario);
        assert_eq!(run.result.outcome, expected);
        assert_eq!(run.result.steps[0].outcome, expected);
        assert!(run.result.errors.is_empty());
        assert!(backend.terminated.is_empty());
    }
}

#[test]
fn large_output_is_normalized_to_a_full_digest_in_episode_effects() {
    let scenario = scenario(vec![spawn_action()]);
    let mut backend = FakeBackend::new();
    backend.stdout = vec![b'A'; 65 * 1024];
    let run = run(&mut backend, &scenario);
    let stdout = run.result.steps[0]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stdout)
        .unwrap();
    assert!(stdout.truncated);
    assert!(stdout.data_hex.is_none());
    assert_eq!(stdout.digest, Some(digest(&backend.stdout)));
}

#[test]
fn target_timeout_is_not_a_backend_failure() {
    let scenario = scenario(vec![spawn_action()]);
    let mut backend = FakeBackend::new();
    backend.status = ProcessStatus::Signaled { signal: 9 };
    backend.timed_out = true;

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::TimedOut);
    assert_eq!(run.result.steps[0].outcome, StepOutcome::TimedOut);
    assert_eq!(run.result.errors[0].kind, "target_timeout");
    assert!(backend.terminated.is_empty());
    assert_eq!(backend.wait_timeouts, [Duration::from_secs(2)]);
}

#[test]
fn cancellation_before_start_does_not_execute_target() {
    let scenario = scenario(vec![write_action(), spawn_action()]);
    let cancelled = Arc::new(AtomicBool::new(true));
    let mut backend = FakeBackend::new();

    let run = run_episode(&mut backend, &scenario, &config(cancelled)).unwrap();

    assert_eq!(run.vm_episodes, 1);
    assert_eq!(run.target_executions, 0);
    assert_eq!(run.result.outcome, StepOutcome::Cancelled);
    assert_eq!(run.result.steps[0].outcome, StepOutcome::Cancelled);
    assert!(
        run.result.steps[1..]
            .iter()
            .all(|step| step.outcome == StepOutcome::NotStarted)
    );
    assert!(backend.executed.is_empty());
    assert!(backend.waited.is_empty());
}

#[test]
fn cancellation_after_spawn_terminates_and_reaps_target() {
    let scenario = scenario(vec![spawn_action()]);
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut backend = FakeBackend::new();
    backend.cancel_on_execute = Some((0, cancelled.clone()));

    let run = run_episode(&mut backend, &scenario, &config(cancelled)).unwrap();

    assert_eq!(run.result.outcome, StepOutcome::Cancelled);
    assert_eq!(run.result.steps[0].outcome, StepOutcome::Cancelled);
    assert_eq!(backend.terminated, ["main"]);
    assert!(backend.waited.is_empty());
}

#[test]
fn agent_action_failure_stops_prefix_and_cleans_up_spawned_processes() {
    let scenario = scenario(vec![spawn_action(), stdin_action(), write_action()]);
    let mut backend = FakeBackend::new();
    backend.fail_execute.insert(1, EpisodeErrorKind::Agent);

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::AgentError);
    assert_eq!(run.result.steps[1].outcome, StepOutcome::AgentError);
    assert_eq!(run.result.steps[2].outcome, StepOutcome::NotStarted);
    assert_eq!(backend.executed, [0, 1]);
    assert_eq!(backend.terminated, ["main"]);
    assert!(backend.waited.is_empty());
}

#[test]
fn spawn_failure_does_not_count_as_target_execution() {
    let scenario = scenario(vec![spawn_action(), checkpoint_action()]);
    let mut backend = FakeBackend::new();
    backend.fail_execute.insert(0, EpisodeErrorKind::Spawn);

    let run = run(&mut backend, &scenario);

    assert_eq!(run.target_executions, 0);
    assert_eq!(run.result.outcome, StepOutcome::SpawnError);
    assert_eq!(run.result.steps[0].process_created, Some(false));
    assert_eq!(run.result.steps[1].outcome, StepOutcome::NotStarted);
    assert!(backend.waited.is_empty());
    assert!(backend.terminated.is_empty());
}

#[test]
fn wait_failure_is_an_agent_error_and_still_cleans_up() {
    let scenario = scenario(vec![spawn_action()]);
    let mut backend = FakeBackend::new();
    backend.fail_wait = Some(EpisodeErrorKind::Agent);

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::AgentError);
    assert_eq!(backend.waited, ["main"]);
    assert_eq!(backend.terminated, ["main"]);
    assert_eq!(run.result.steps[0].errors[0].kind, "agent_error");
}

#[test]
fn running_process_returned_by_wait_is_rejected_and_cleaned_up() {
    let scenario = scenario(vec![spawn_action()]);
    let mut backend = FakeBackend::new();
    backend.status = ProcessStatus::Running;

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::BackendError);
    assert_eq!(run.result.steps[0].outcome, StepOutcome::BackendError);
    assert_eq!(backend.terminated, ["main"]);
    assert!(
        run.result.errors[0]
            .actual
            .as_deref()
            .unwrap()
            .contains("running process")
    );
}

#[test]
fn cleanup_cannot_succeed_while_process_is_still_running() {
    let scenario = scenario(vec![spawn_action()]);
    let cancelled = Arc::new(AtomicBool::new(false));
    let mut backend = FakeBackend::new();
    backend.cancel_on_execute = Some((0, cancelled.clone()));
    backend.terminate_returns_running = true;

    let run = run_episode(&mut backend, &scenario, &config(cancelled)).unwrap();

    assert_eq!(run.result.outcome, StepOutcome::BackendError);
    assert!(
        run.result
            .errors
            .iter()
            .any(|error| error.kind == "backend_error")
    );
}

#[test]
fn mismatched_backend_output_is_a_backend_error() {
    let scenario = scenario(vec![write_action(), spawn_action()]);
    let mut backend = FakeBackend::new();
    backend.mismatch_output = true;

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::BackendError);
    assert_eq!(run.result.steps[0].outcome, StepOutcome::BackendError);
    assert_eq!(run.result.steps[1].outcome, StepOutcome::NotStarted);
    assert_eq!(run.target_executions, 0);
}

#[test]
fn zero_wall_budget_does_not_execute_actions() {
    let scenario = scenario(vec![spawn_action()]);
    let mut backend = FakeBackend::new();
    let mut config = config(Arc::new(AtomicBool::new(false)));
    config.wall_timeout = Duration::ZERO;

    let run = run_episode(&mut backend, &scenario, &config).unwrap();

    assert_eq!(run.result.outcome, StepOutcome::BackendError);
    assert_eq!(run.target_executions, 0);
    assert_eq!(run.result.errors[0].kind, "vm_timeout");
    assert!(backend.executed.is_empty());
}

#[test]
fn unsupported_advance_clock_is_not_a_target_outcome() {
    let scenario = scenario(vec![Action::AdvanceClock {
        action_id: "clock".to_owned(),
        delta_ns: HexU64(1),
    }]);
    let mut backend = FakeBackend::new();

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::UnsupportedRuntime);
    assert_eq!(run.target_executions, 0);
}

#[test]
fn incompatible_backend_is_rejected_before_any_action() {
    let scenario = scenario(vec![checkpoint_action()]);
    let mut backend = FakeBackend::new();
    backend.backend = Backend::QemuUser;

    let error = run_episode(
        &mut backend,
        &scenario,
        &config(Arc::new(AtomicBool::new(false))),
    )
    .unwrap_err();

    assert_eq!(error.kind, EpisodeErrorKind::Unsupported);
    assert!(backend.executed.is_empty());
}

#[test]
fn invalid_scenario_is_a_contract_error() {
    let mut scenario = scenario(Vec::new());
    scenario.scenario_id = digest(b"wrong").as_str().parse().unwrap();
    let mut backend = FakeBackend::new();

    let error = run_episode(
        &mut backend,
        &scenario,
        &config(Arc::new(AtomicBool::new(false))),
    )
    .unwrap_err();

    assert_eq!(error.kind, EpisodeErrorKind::Contract);
    assert!(backend.executed.is_empty());
}

#[test]
fn empty_scenario_completes_without_target_execution() {
    let scenario = scenario(Vec::new());
    let mut backend = FakeBackend::new();

    let run = run(&mut backend, &scenario);

    assert_eq!(run.result.outcome, StepOutcome::Completed);
    assert_eq!(run.vm_episodes, 1);
    assert_eq!(run.target_executions, 0);
    assert!(run.result.steps.is_empty());
}

fn empty_analysis() -> vulnFuzz::model::AnalysisModel {
    use vulnFuzz::model::{AnalyzerIdentity, AnalyzerParameters};

    let mut analysis = vulnFuzz::model::AnalysisModel {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: vulnFuzz::model::AnalysisModel::ARTIFACT.to_owned(),
        binary_id: digest(b"target").as_str().parse().unwrap(),
        analysis_revision: digest(b"analysis").as_str().parse().unwrap(),
        analyzer: AnalyzerIdentity {
            name: "test".to_owned(),
            version: "1".to_owned(),
        },
        parameters: AnalyzerParameters {
            isa: "x86_64".to_owned(),
            static_recursive_descent: false,
            dynamic_block_validation: true,
        },
        executable_ranges: Vec::new(),
        blocks: Vec::new(),
        edges: Vec::new(),
        unknown_regions: Vec::new(),
    };
    analysis.refresh_analysis_revision().unwrap();
    analysis
}

struct RunningAgent {
    directory: PathBuf,
    socket: PathBuf,
    child: Child,
}

impl RunningAgent {
    fn start() -> Self {
        let directory = std::env::temp_dir().join(format!(
            "vuln-fuzz-episode-test-{}-{}",
            std::process::id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        let workspace = directory.join("work");
        fs::create_dir_all(&workspace).unwrap();
        let socket = directory.join("control.sock");
        let child = Command::new(env!("CARGO_BIN_EXE_vuln-fuzz-agent"))
            .arg("--workspace")
            .arg(&workspace)
            .arg("--socket")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Self {
            directory,
            socket,
            child,
        }
    }

    fn workspace(&self) -> PathBuf {
        self.directory.join("work")
    }

    fn connect(&self) -> AgentClient<UnixStream> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match AgentClient::connect(&self.socket, Duration::from_secs(5)) {
                Ok(client) => return client,
                Err(error) if Instant::now() < deadline => {
                    drop(error);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("cannot connect to test agent: {error}"),
            }
        }
    }
}

impl Drop for RunningAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.directory);
    }
}

fn mock_qmp_handshake() -> (UnixStream, thread::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().unwrap();
    let handle = thread::spawn(move || {
        let mut writer = server.try_clone().unwrap();
        write_json(&mut writer, &serde_json::json!({"QMP": {"version": {}}}));
        let mut reader = BufReader::new(server);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["execute"], "qmp_capabilities");
        write_json(
            &mut writer,
            &serde_json::json!({"id": request["id"], "return": {}}),
        );
    });
    (client, handle)
}

fn mock_qmp_advance() -> (UnixStream, thread::JoinHandle<()>) {
    let (client, server) = UnixStream::pair().unwrap();
    let handle = thread::spawn(move || {
        let mut writer = server.try_clone().unwrap();
        write_json(&mut writer, &serde_json::json!({"QMP": {"version": {}}}));
        let mut reader = BufReader::new(server);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(request["execute"], "qmp_capabilities");
        write_json(
            &mut writer,
            &serde_json::json!({"id": request["id"], "return": {}}),
        );
        for (delta, time) in [(0, 0), (1, 1)] {
            line.clear();
            reader.read_line(&mut line).unwrap();
            let advance: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(advance["execute"], "x-vuln-fuzz-advance-clock");
            assert_eq!(advance["arguments"]["delta-ns"], delta);
            write_json(
                &mut writer,
                &serde_json::json!({"id": advance["id"], "return": {"time-ns": time}}),
            );
        }
    });
    (client, handle)
}

fn write_json(writer: &mut UnixStream, value: &serde_json::Value) {
    writer
        .write_all(&serde_json::to_vec(value).unwrap())
        .unwrap();
    writer.write_all(b"\n").unwrap();
    writer.flush().unwrap();
}

fn qemu_backend(agent: &RunningAgent) -> QemuSystemBackend {
    let client = agent.connect();
    let (qmp, handshake) = mock_qmp_handshake();
    let qemu = QemuAgent::from_client(
        client,
        qmp,
        QemuAgentConfig {
            vmstate_device: "disk0".to_owned(),
            writable_devices: vec!["disk0".to_owned()],
            snapshot_timeout: Duration::from_secs(1),
        },
        Duration::from_secs(5),
    )
    .unwrap();
    handshake.join().unwrap();
    QemuSystemBackend::new(qemu)
}

#[test]
fn qemu_backend_runs_real_agent_process_with_binary_stdin_and_output() {
    let agent = RunningAgent::start();
    let mut backend = qemu_backend(&agent);
    let input = [0, 0xff, b'V', b'F', 0, 0x80];
    let spawn = Action::SpawnProcess {
        action_id: "spawn".to_owned(),
        process_ref: "cat".to_owned(),
        argv_hex: vec![HexBytes::from(b"/usr/bin/cat".to_vec())],
        cwd: path_string(&agent.workspace()),
    };
    let stdin = Action::WriteStdin {
        action_id: "stdin".to_owned(),
        process_ref: "cat".to_owned(),
        data_hex: HexBytes::from(input.to_vec()),
        close_after: true,
    };
    let scenario = scenario(vec![spawn, stdin]);

    let run = run_episode(
        &mut backend,
        &scenario,
        &config(Arc::new(AtomicBool::new(false))),
    )
    .unwrap();

    assert_eq!(run.result.outcome, StepOutcome::Completed);
    assert_eq!(run.result.steps[0].outcome, StepOutcome::Exited(0));
    let stdout = run.result.steps[0]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stdout)
        .unwrap();
    assert_eq!(stdout.data_hex.as_ref().unwrap().as_bytes(), input);
    backend
        .agent_mut()
        .shutdown(
            &"episode-0000000000000001".parse().unwrap(),
            &"step-0000000000000003".parse().unwrap(),
            2,
        )
        .unwrap();
}

#[test]
fn qemu_backend_executes_advance_clock_through_qmp() {
    let agent = RunningAgent::start();
    let client = agent.connect();
    let (qmp, handshake) = mock_qmp_advance();
    let qemu = QemuAgent::from_client(
        client,
        qmp,
        QemuAgentConfig {
            vmstate_device: "disk0".to_owned(),
            writable_devices: vec!["disk0".to_owned()],
            snapshot_timeout: Duration::from_secs(1),
        },
        Duration::from_secs(5),
    )
    .unwrap();
    let mut backend = QemuSystemBackend::new(qemu);
    let scenario = scenario(vec![Action::AdvanceClock {
        action_id: "clock".to_owned(),
        delta_ns: HexU64(1),
    }]);

    let run = run_episode(
        &mut backend,
        &scenario,
        &config(Arc::new(AtomicBool::new(false))),
    )
    .unwrap();

    assert_eq!(run.result.outcome, StepOutcome::Completed);
    assert_eq!(run.result.steps[0].effects[0].kind, EffectKind::Clock);
    assert_eq!(
        run.result.steps[0].effects[0]
            .data_hex
            .as_ref()
            .unwrap()
            .as_bytes(),
        1u64.to_le_bytes()
    );
    handshake.join().unwrap();
    backend
        .agent_mut()
        .shutdown(
            &"episode-0000000000000001".parse().unwrap(),
            &"step-0000000000000002".parse().unwrap(),
            1,
        )
        .unwrap();
}

fn path_string(path: &Path) -> String {
    path.to_str().unwrap().to_owned()
}

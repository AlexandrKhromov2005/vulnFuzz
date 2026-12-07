#![cfg(target_os = "linux")]

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{
        ActionOutput, AgentClient, AgentClientError, AgentErrorCode, ProcessObservation,
        ProcessStatus, QemuAgent, QemuAgentConfig, QemuAgentError, WireAction,
    },
    backend::qemu_system::{QemuSystemVm, QemuSystemVmConfig, QemuSystemVmError},
    coverage::{
        CoverageRequest, bind_mapping_to_execution, normalize_coverage, parse_coverage_stream,
    },
    episode::EpisodeConfig,
    loader::vF_load,
    mapping::{MappingSpec, MappingTracker},
    model::{
        Action, AddressSpaceIdentity, AnalysisModel, AnalyzerIdentity, AnalyzerParameters, Block,
        BlockId, BlockSource, Confidence, ContractArtifact, EpisodeId, ExecutableRange, HexBytes,
        HexU64, Quality, StepId, StepOutcome, Target, TestCase, VmConfig,
    },
    runner::run_episode,
};

const READY_MARKER: &str = "vf-agent-ready";

struct TestVm {
    child: Child,
    directory: PathBuf,
    agent_socket: PathBuf,
    qmp_socket: PathBuf,
    console_log: PathBuf,
}

impl TestVm {
    fn start() -> Self {
        Self::start_with_fixtures(None)
    }

    fn start_with_fixtures(fixtures: Option<&Path>) -> Self {
        let kernel = std::env::var_os("VF_TEST_KERNEL").expect("VF_TEST_KERNEL is required");
        let qemu = std::env::var_os("VF_TEST_QEMU")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-system-x86_64"));
        let busybox = std::env::var_os("VF_TEST_BUSYBOX")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/busybox"));
        let qemu_img = std::env::var_os("VF_TEST_QEMU_IMG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-img"));
        let profile = if fixtures.is_some() { "vf04" } else { "vf03" };
        let directory =
            PathBuf::from("target").join(format!("{profile}-qemu-{}", std::process::id()));
        assert!(!directory.exists(), "test directory already exists");
        fs::create_dir_all(&directory).unwrap();
        let initramfs = directory.join("agent.cpio");
        let agent = cargo_binary("vuln-fuzz-agent");
        let mut build = Command::new("scripts/build-agent-initramfs.sh");
        build.arg(agent).arg(busybox).arg(&initramfs);
        if let Some(fixtures) = fixtures {
            build.arg(fixtures);
        }
        let status = build.status().unwrap();
        assert!(status.success(), "cannot build agent initramfs");
        let base_image = directory.join("base.qcow2");
        let overlay = directory.join("overlay.qcow2");
        let status = Command::new(&qemu_img)
            .args(["create", "-f", "qcow2"])
            .arg(&base_image)
            .arg("1M")
            .status()
            .unwrap();
        assert!(status.success(), "cannot create base image");
        let status = Command::new(&qemu_img)
            .args(["create", "-f", "qcow2", "-F", "qcow2", "-b"])
            .arg(base_image.canonicalize().unwrap())
            .arg(&overlay)
            .status()
            .unwrap();
        assert!(status.success(), "cannot create CoW overlay");

        let agent_socket = directory.join("agent.sock");
        let qmp_socket = directory.join("qmp.sock");
        let console_log = directory.join("console.log");
        let qemu_stderr = File::create(directory.join("qemu.stderr")).unwrap();
        let mut arguments = vec![
            "-no-user-config".into(),
            "-nodefaults".into(),
            "-machine".into(),
            "pc-i440fx-9.2,accel=tcg".into(),
            "-cpu".into(),
            "qemu64".into(),
            "-smp".into(),
            "1".into(),
            "-m".into(),
            "512M".into(),
            "-kernel".into(),
            PathBuf::from(kernel).into_os_string(),
            "-initrd".into(),
            initramfs.clone().into_os_string(),
            "-append".into(),
            "console=ttyS0 rdinit=/init panic=-1 loglevel=3".into(),
            "-display".into(),
            "none".into(),
            "-monitor".into(),
            "none".into(),
            "-serial".into(),
            format!("file:{}", console_log.display()).into(),
            "-parallel".into(),
            "none".into(),
            "-nic".into(),
            "none".into(),
            "-no-reboot".into(),
            "-chardev".into(),
            format!(
                "socket,id=agent,path={},server=on,wait=off",
                agent_socket.display()
            )
            .into(),
            "-device".into(),
            "virtio-serial-pci".into(),
            "-device".into(),
            "virtconsole,chardev=agent".into(),
            "-qmp".into(),
            format!("unix:{},server=on,wait=off", qmp_socket.display()).into(),
            "-blockdev".into(),
            format!(
                "driver=file,filename={},node-name=disk-file",
                overlay.display()
            )
            .into(),
            "-blockdev".into(),
            "driver=qcow2,file=disk-file,node-name=disk0".into(),
            "-device".into(),
            "virtio-blk-pci,drive=disk0".into(),
        ];
        if fixtures.is_some() {
            arguments.extend(["-rtc".into(), "base=2033-05-18T03:33:20,clock=vm".into()]);
        }
        let child = Command::new(qemu)
            .args(arguments)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(qemu_stderr))
            .spawn()
            .unwrap();
        Self {
            child,
            directory,
            agent_socket,
            qmp_socket,
            console_log,
        }
    }

    fn connect_agent(&mut self) -> AgentClient<UnixStream> {
        let deadline = Instant::now() + Duration::from_secs(40);
        loop {
            if self.console_log.exists()
                && fs::read_to_string(&self.console_log).is_ok_and(|log| log.contains(READY_MARKER))
            {
                if let Ok(client) =
                    AgentClient::connect(&self.agent_socket, Duration::from_secs(30))
                {
                    return client;
                }
            }
            if let Some(status) = self.child.try_wait().unwrap() {
                panic!("QEMU exited before agent readiness: {status}");
            }
            if Instant::now() >= deadline {
                panic!("guest agent did not become ready");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn finish(mut self) {
        if self.child.try_wait().unwrap().is_none() {
            qmp_quit(&self.qmp_socket);
        }
        self.reap();
        self.remove_artifacts();
    }

    fn reap(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }

    fn remove_artifacts(&self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

impl Drop for TestVm {
    fn drop(&mut self) {
        self.reap();
        if thread::panicking() {
            for name in ["console.log", "qemu.stderr"] {
                let path = self.directory.join(name);
                if let Ok(contents) = fs::read_to_string(path) {
                    eprintln!("{name}:\n{contents}");
                }
            }
        }
        self.remove_artifacts();
    }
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

fn qmp_quit(path: &Path) {
    let deadline = Instant::now() + Duration::from_secs(5);
    let stream = loop {
        match UnixStream::connect(path) {
            Ok(stream) => break stream,
            Err(_) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            Err(error) => panic!("cannot connect to QMP: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = stream.try_clone().unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("QMP"), "invalid QMP greeting: {line}");
    writer
        .write_all(b"{\"execute\":\"qmp_capabilities\"}\n")
        .unwrap();
    writer.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("return"), "QMP negotiation failed: {line}");
    writer.write_all(b"{\"execute\":\"quit\"}\n").unwrap();
    writer.flush().unwrap();
}

fn episode() -> EpisodeId {
    "episode-0000000000000042".parse().unwrap()
}

fn step(number: u64) -> StepId {
    format!("step-{number:016}").parse().unwrap()
}

fn spawn(process_ref: &str, arguments: &[&[u8]]) -> WireAction {
    WireAction::SpawnProcess {
        action_id: format!("spawn-{process_ref}"),
        process_ref: process_ref.to_owned(),
        argv_hex: arguments
            .iter()
            .map(|value| value.to_vec().into())
            .collect(),
        cwd_hex: b"/tmp/vf-work".to_vec().into(),
    }
}

fn wait(
    client: &mut AgentClient<UnixStream>,
    number: u64,
    process_ref: &str,
) -> vulnFuzz::agent::ProcessWait {
    client
        .wait_process(
            &episode(),
            &step(number),
            number as usize - 1,
            process_ref,
            Duration::from_secs(5),
            true,
        )
        .unwrap()
}

fn run_fixture(
    client: &mut AgentClient<UnixStream>,
    next_step: &mut u64,
    process_ref: &str,
    executable: &[u8],
    arguments: &[&[u8]],
    input: &[u8],
) -> vulnFuzz::agent::ProcessWait {
    let number = *next_step;
    let mut argv = vec![executable];
    argv.extend_from_slice(arguments);
    client
        .execute_wire(
            &episode(),
            &step(number),
            number as usize - 1,
            &spawn(process_ref, &argv),
        )
        .unwrap();
    client
        .execute_wire(
            &episode(),
            &step(number + 1),
            number as usize,
            &WireAction::WriteStdin {
                action_id: format!("stdin-{process_ref}"),
                process_ref: process_ref.to_owned(),
                data_hex: input.to_vec().into(),
                close_after: true,
            },
        )
        .unwrap();
    let result = wait(client, number + 2, process_ref);
    *next_step += 3;
    result
}

fn observe_until_output(
    client: &mut AgentClient<UnixStream>,
    next_step: &mut u64,
    process_ref: &str,
    marker: &[u8],
) -> ProcessObservation {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let number = *next_step;
        *next_step += 1;
        let observation = client
            .observe_process(&episode(), &step(number), number as usize - 1, process_ref)
            .unwrap();
        if observation
            .stdout
            .data_hex
            .as_bytes()
            .windows(marker.len())
            .any(|window| window == marker)
        {
            return observation;
        }
        assert_eq!(observation.status, ProcessStatus::Running);
        assert!(
            Instant::now() < deadline,
            "process output did not reach marker"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn read_qmp(reader: &mut BufReader<UnixStream>) -> serde_json::Value {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(!line.is_empty(), "QMP client closed unexpectedly");
    serde_json::from_str(&line).unwrap()
}

fn write_qmp(writer: &mut UnixStream, value: serde_json::Value) {
    writer
        .write_all(&serde_json::to_vec(&value).unwrap())
        .unwrap();
    writer.write_all(b"\n").unwrap();
    writer.flush().unwrap();
}

#[test]
fn native_qmp_checkpoint_save_and_restore_wait_for_job_completion() {
    let directory = PathBuf::from("target").join(format!("vf03-qmp-{}", std::process::id()));
    assert!(!directory.exists());
    fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("qmp.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        write_qmp(&mut writer, serde_json::json!({"QMP": {"version": {}}}));
        let mut reader = BufReader::new(stream);
        let capabilities = read_qmp(&mut reader);
        write_qmp(
            &mut writer,
            serde_json::json!({"id": capabilities["id"], "return": {}}),
        );
        let save = read_qmp(&mut reader);
        assert_eq!(save["execute"], "snapshot-save");
        assert_eq!(save["arguments"]["tag"], "checkpoint-A");
        assert_eq!(save["arguments"]["vmstate"], "disk0");
        write_qmp(
            &mut writer,
            serde_json::json!({"event": "JOB_STATUS_CHANGE", "data": {"status": "running"}}),
        );
        write_qmp(
            &mut writer,
            serde_json::json!({"id": save["id"], "return": {}}),
        );
        let running = read_qmp(&mut reader);
        assert_eq!(running["execute"], "query-jobs");
        write_qmp(
            &mut writer,
            serde_json::json!({"id": running["id"], "return": [
                {"id": "vf-checkpoint-1", "status": "running"}
            ]}),
        );
        let concluded = read_qmp(&mut reader);
        write_qmp(
            &mut writer,
            serde_json::json!({"id": concluded["id"], "return": [
                {"id": "vf-checkpoint-1", "status": "concluded"}
            ]}),
        );
        let dismiss = read_qmp(&mut reader);
        assert_eq!(dismiss["execute"], "job-dismiss");
        write_qmp(
            &mut writer,
            serde_json::json!({"id": dismiss["id"], "return": {}}),
        );
        let load = read_qmp(&mut reader);
        assert_eq!(load["execute"], "snapshot-load");
        assert_eq!(load["arguments"]["tag"], "checkpoint-A");
        assert_eq!(load["arguments"]["job-id"], "vf-checkpoint-2");
        write_qmp(
            &mut writer,
            serde_json::json!({"id": load["id"], "return": {}}),
        );
        let loading = read_qmp(&mut reader);
        assert_eq!(loading["execute"], "query-jobs");
        write_qmp(
            &mut writer,
            serde_json::json!({"id": loading["id"], "return": [
                {"id": "vf-checkpoint-2", "status": "concluded"}
            ]}),
        );
        let dismiss = read_qmp(&mut reader);
        assert_eq!(dismiss["execute"], "job-dismiss");
        write_qmp(
            &mut writer,
            serde_json::json!({"id": dismiss["id"], "return": {}}),
        );
    });
    let (agent, _agent_peer) = UnixStream::pair().unwrap();
    let qmp = UnixStream::connect(&socket).unwrap();
    let config = QemuAgentConfig {
        vmstate_device: "disk0".to_owned(),
        writable_devices: vec!["disk0".to_owned()],
        snapshot_timeout: Duration::from_secs(1),
    };
    let mut client =
        QemuAgent::from_client(AgentClient::new(agent), qmp, config, Duration::from_secs(1))
            .unwrap();
    let checkpoint = WireAction::Checkpoint {
        action_id: "checkpoint".to_owned(),
        label: "checkpoint-A".to_owned(),
    };
    assert!(matches!(
        client.execute_wire(&episode(), &step(1), 0, &checkpoint),
        Ok(ActionOutput::Checkpoint { label, .. }) if label == "checkpoint-A"
    ));
    client.restore_checkpoint("checkpoint-A").unwrap();
    server.join().unwrap();
    drop(client);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn qemu_restore_rejects_missing_snapshot_and_invalid_labels() {
    let directory = PathBuf::from("target").join(format!("vf05-qmp-load-{}", std::process::id()));
    assert!(!directory.exists());
    fs::create_dir_all(&directory).unwrap();
    let socket = directory.join("qmp.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        write_qmp(&mut writer, serde_json::json!({"QMP": {"version": {}}}));
        let mut reader = BufReader::new(stream);
        let capabilities = read_qmp(&mut reader);
        write_qmp(
            &mut writer,
            serde_json::json!({"id": capabilities["id"], "return": {}}),
        );
        let load = read_qmp(&mut reader);
        assert_eq!(load["execute"], "snapshot-load");
        assert_eq!(load["arguments"]["tag"], "missing");
        write_qmp(
            &mut writer,
            serde_json::json!({"id": load["id"], "error": {
                "class": "GenericError", "desc": "snapshot not found"
            }}),
        );
    });
    let (agent, _agent_peer) = UnixStream::pair().unwrap();
    let qmp = UnixStream::connect(&socket).unwrap();
    let config = QemuAgentConfig {
        vmstate_device: "disk0".to_owned(),
        writable_devices: vec!["disk0".to_owned()],
        snapshot_timeout: Duration::from_secs(1),
    };
    let mut client =
        QemuAgent::from_client(AgentClient::new(agent), qmp, config, Duration::from_secs(1))
            .unwrap();

    assert!(matches!(
        client.restore_checkpoint("missing"),
        Err(QemuAgentError::Qmp { command, message })
            if command == "snapshot-load" && message.contains("snapshot not found")
    ));
    assert!(matches!(
        client.restore_checkpoint(""),
        Err(QemuAgentError::InvalidConfiguration(_))
    ));
    server.join().unwrap();
    drop(client);
    fs::remove_dir_all(directory).unwrap();
}

#[test]
fn qemu_checkpoint_rejects_ambiguous_device_configuration() {
    let (agent, _agent_peer) = UnixStream::pair().unwrap();
    let (qmp, _qmp_peer) = UnixStream::pair().unwrap();
    let config = QemuAgentConfig {
        vmstate_device: "vmstate".to_owned(),
        writable_devices: vec!["other-disk".to_owned()],
        snapshot_timeout: Duration::from_secs(1),
    };
    assert!(matches!(
        QemuAgent::from_client(AgentClient::new(agent), qmp, config, Duration::from_secs(1),),
        Err(QemuAgentError::InvalidConfiguration(_))
    ));
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-03/VF-05 VM acceptance"]
fn qemu_guest_agent_executes_binary_scenario_in_isolated_initramfs() {
    let mut vm = TestVm::start();
    let initramfs = vm.directory.join("agent.cpio");
    let base_image = vm.directory.join("base.qcow2");
    let image_digest_before = Sha256::digest(fs::read(&initramfs).unwrap());
    let base_digest_before = Sha256::digest(fs::read(&base_image).unwrap());
    let agent_client = vm.connect_agent();
    let qmp = UnixStream::connect(&vm.qmp_socket).unwrap();
    let config = QemuAgentConfig {
        vmstate_device: "disk0".to_owned(),
        writable_devices: vec!["disk0".to_owned()],
        snapshot_timeout: Duration::from_secs(30),
    };
    let mut client =
        QemuAgent::from_client(agent_client, qmp, config, Duration::from_secs(30)).unwrap();

    let input = [0, 0xff, b'V', b'M', 0, 0x80];
    let write = WireAction::WriteFile {
        action_id: "write".to_owned(),
        path_hex: b"/tmp/vf-work/input-\xff".to_vec().into(),
        data_hex: input.to_vec().into(),
        mode: 0o644,
    };
    client
        .execute_wire(&episode(), &step(1), 0, &write)
        .unwrap();
    let output = client
        .execute_wire(
            &episode(),
            &step(2),
            1,
            &spawn("cat", &[b"/busybox", b"cat", b"/tmp/vf-work/input-\xff"]),
        )
        .unwrap();
    let ActionOutput::SpawnProcess { process, .. } = output else {
        panic!("unexpected spawn result");
    };
    assert!(process.identity.start_generation > 0);
    let result = wait(&mut client, 3, "cat");
    assert_eq!(result.process.status, ProcessStatus::Exited { code: 0 });
    assert_eq!(result.process.stdout.data_hex.as_bytes(), &input);
    assert!(result.process.stdout.complete);

    let output = client
        .execute_wire(
            &episode(),
            &step(4),
            3,
            &spawn("stream", &[b"/busybox", b"cat"]),
        )
        .unwrap();
    let ActionOutput::SpawnProcess { process, .. } = output else {
        panic!("unexpected spawn result");
    };
    assert!(!process.mappings.is_empty());
    let stdin = WireAction::WriteStdin {
        action_id: "stdin".to_owned(),
        process_ref: "stream".to_owned(),
        data_hex: input.to_vec().into(),
        close_after: true,
    };
    client
        .execute_wire(&episode(), &step(5), 4, &stdin)
        .unwrap();
    let stream = wait(&mut client, 6, "stream");
    assert_eq!(stream.process.stdout.data_hex.as_bytes(), &input);

    client
        .execute_wire(
            &episode(),
            &step(7),
            6,
            &spawn("identity", &[b"/busybox", b"id"]),
        )
        .unwrap();
    let identity = wait(&mut client, 8, "identity");
    let identity_output = identity.process.stdout.data_hex.as_bytes();
    assert!(identity_output.starts_with(b"uid=65534"));
    assert!(
        identity_output
            .windows(9)
            .any(|window| window == b"gid=65534")
    );
    assert!(
        !identity_output
            .windows(8)
            .any(|window| window == b"groups=0")
    );

    client
        .execute_wire(
            &episode(),
            &step(9),
            8,
            &spawn("control", &[b"/busybox", b"cat", b"/dev/hvc0"]),
        )
        .unwrap();
    let control = wait(&mut client, 10, "control");
    assert!(!control.timed_out);
    assert_ne!(control.process.status, ProcessStatus::Exited { code: 0 });
    assert!(control.process.stdout.data_hex.is_empty());

    let traversal = WireAction::WriteFile {
        action_id: "traversal".to_owned(),
        path_hex: b"/tmp/vf-work/../escape".to_vec().into(),
        data_hex: b"denied".to_vec().into(),
        mode: 0o600,
    };
    assert!(matches!(
        client.execute_wire(&episode(), &step(11), 10, &traversal),
        Err(QemuAgentError::Client(AgentClientError::Agent(ref error)))
            if error.code == AgentErrorCode::ContractViolation
    ));

    let restore_file = |action_id: &str, contents: &[u8]| WireAction::WriteFile {
        action_id: action_id.to_owned(),
        path_hex: b"/tmp/vf-work/restore-check".to_vec().into(),
        data_hex: contents.to_vec().into(),
        mode: 0o644,
    };
    client
        .execute_wire(
            &episode(),
            &step(12),
            11,
            &restore_file("before-checkpoint", b"before"),
        )
        .unwrap();
    let checkpoint = WireAction::Checkpoint {
        action_id: "checkpoint".to_owned(),
        label: "after-binary-scenario".to_owned(),
    };
    let checkpoint_result = client.execute_wire(&episode(), &step(13), 12, &checkpoint);
    assert!(
        matches!(checkpoint_result, Ok(ActionOutput::Checkpoint { .. })),
        "real QEMU checkpoint failed: {checkpoint_result:?}"
    );
    let duplicate_result = client.execute_wire(&episode(), &step(14), 13, &checkpoint);
    assert!(
        matches!(
            duplicate_result,
            Err(QemuAgentError::Qmp { .. } | QemuAgentError::JobFailed { .. })
        ),
        "duplicate checkpoint unexpectedly succeeded: {duplicate_result:?}"
    );
    client
        .execute_wire(
            &episode(),
            &step(15),
            14,
            &restore_file("after-checkpoint", b"after"),
        )
        .unwrap();
    client.restore_checkpoint("after-binary-scenario").unwrap();
    client
        .execute_wire(
            &episode(),
            &step(16),
            15,
            &spawn(
                "restored",
                &[b"/busybox", b"cat", b"/tmp/vf-work/restore-check"],
            ),
        )
        .unwrap();
    let restored = wait(&mut client, 17, "restored");
    assert_eq!(restored.process.status, ProcessStatus::Exited { code: 0 });
    assert_eq!(restored.process.stdout.data_hex.as_bytes(), b"before");

    client.shutdown(&episode(), &step(18), 17).unwrap();
    let image_digest_after = Sha256::digest(fs::read(&initramfs).unwrap());
    let base_digest_after = Sha256::digest(fs::read(&base_image).unwrap());
    assert_eq!(image_digest_before, image_digest_after);
    assert_eq!(base_digest_before, base_digest_after);
    drop(client);
    vm.finish();
}

fn production_vm_config(
    root: &Path,
    source_image: PathBuf,
    work_directory: PathBuf,
    restore_snapshot: Option<&str>,
) -> QemuSystemVmConfig {
    QemuSystemVmConfig {
        qemu: std::env::var_os("VF_TEST_QEMU")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-system-x86_64")),
        qemu_img: std::env::var_os("VF_TEST_QEMU_IMG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-img")),
        kernel: std::env::var_os("VF_TEST_KERNEL")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("unused-kernel")),
        initramfs: root.join("agent.cpio"),
        source_image,
        work_directory,
        restore_snapshot: restore_snapshot.map(str::to_owned),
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
        startup_timeout: Duration::from_secs(40),
        io_timeout: Duration::from_secs(120),
        shutdown_timeout: Duration::from_secs(5),
    }
}

#[test]
fn qemu_vm_rejects_an_existing_work_directory_without_removing_it() {
    let root = PathBuf::from("target").join(format!("vf05-config-{}", std::process::id()));
    let work = root.join("run");
    fs::create_dir_all(&work).unwrap();
    let config = production_vm_config(&root, root.join("base.qcow2"), work.clone(), None);

    assert!(matches!(
        QemuSystemVm::start(config),
        Err(QemuSystemVmError::InvalidConfiguration(_))
    ));
    assert!(work.exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-05 VM lifecycle acceptance"]
fn qemu_vm_restores_an_exported_snapshot_in_a_new_process_and_cleans_up() {
    struct TestOutput(PathBuf);
    impl Drop for TestOutput {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let output =
        TestOutput(PathBuf::from("target").join(format!("vf05-lifecycle-{}", std::process::id())));
    fs::create_dir_all(&output.0).unwrap();
    let initramfs = output.0.join("agent.cpio");
    let status = Command::new("scripts/build-agent-initramfs.sh")
        .arg(cargo_binary("vuln-fuzz-agent"))
        .arg(
            std::env::var_os("VF_TEST_BUSYBOX")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/usr/bin/busybox")),
        )
        .arg(&initramfs)
        .status()
        .unwrap();
    assert!(status.success(), "cannot build agent initramfs");
    let base = output.0.join("base.qcow2");
    let status = Command::new(
        std::env::var_os("VF_TEST_QEMU_IMG")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-img")),
    )
    .args(["create", "-f", "qcow2"])
    .arg(&base)
    .arg("1M")
    .status()
    .unwrap();
    assert!(status.success(), "cannot create base image");
    let base_digest = Sha256::digest(fs::read(&base).unwrap());
    let first_directory = output.0.join("first");
    let mut first = QemuSystemVm::start(production_vm_config(
        &output.0,
        base.clone(),
        first_directory.clone(),
        None,
    ))
    .unwrap();
    let client = first.backend_mut().agent_mut();
    client
        .execute_wire(
            &episode(),
            &step(1),
            0,
            &WireAction::WriteFile {
                action_id: "external-state".to_owned(),
                path_hex: b"/tmp/vf-work/external-state".to_vec().into(),
                data_hex: b"before".to_vec().into(),
                mode: 0o644,
            },
        )
        .unwrap();
    client
        .execute_wire(
            &episode(),
            &step(2),
            1,
            &WireAction::Checkpoint {
                action_id: "external-checkpoint".to_owned(),
                label: "external-state".to_owned(),
            },
        )
        .unwrap();
    let snapshot = output.0.join("snapshot.qcow2");
    first.export_disk_image(&snapshot).unwrap();
    first.finish().unwrap();
    assert!(!first_directory.exists());
    let snapshot_digest = Sha256::digest(fs::read(&snapshot).unwrap());
    let cycles = std::env::var("VF_TEST_VM_CYCLES")
        .ok()
        .map(|value| value.parse::<usize>().unwrap())
        .unwrap_or(1);
    assert!((1..=1000).contains(&cycles));

    for cycle in 0..cycles {
        if cycle % 10 == 0 {
            eprintln!("VF-05 restore/teardown cycle {cycle}/{cycles}");
        }
        let second_directory = output.0.join(format!("second-{cycle}"));
        let mut second = QemuSystemVm::start(production_vm_config(
            &output.0,
            snapshot.clone(),
            second_directory.clone(),
            Some("external-state"),
        ))
        .unwrap();
        let mut scenario = TestCase {
            schema_version: "vulnFuzz/v2".to_owned(),
            artifact: "test_case".to_owned(),
            scenario_id: format!("sha256:{}", "0".repeat(64)).parse().unwrap(),
            vm: VmConfig {
                image_id: format!("sha256:{}", "1".repeat(64)).parse().unwrap(),
                initial_snapshot_id: format!("sha256:{}", "2".repeat(64)).parse().unwrap(),
                profile: "vf05-lifecycle-test".to_owned(),
                machine: "pc-i440fx-9.2".to_owned(),
                cpu: "qemu64".to_owned(),
                memory_bytes: 512 * 1024 * 1024,
                initial_clock_ns: HexU64(0),
                devices: vec!["virtio-blk-pci".to_owned(), "virtconsole".to_owned()],
            },
            target: Target {
                path: "/busybox".to_owned(),
                binary_id: None,
            },
            actions: vec![Action::SpawnProcess {
                action_id: "external-restored".to_owned(),
                process_ref: "external-restored".to_owned(),
                argv_hex: vec![
                    HexBytes::from(b"/busybox".to_vec()),
                    HexBytes::from(b"cat".to_vec()),
                    HexBytes::from(b"/tmp/vf-work/external-state".to_vec()),
                ],
                cwd: "/tmp/vf-work".to_owned(),
            }],
        };
        scenario.refresh_scenario_id().unwrap();
        let restored = run_episode(
            second.backend_mut(),
            &scenario,
            &EpisodeConfig {
                episode_id: format!("episode-{:016}", 43 + cycle).parse().unwrap(),
                qemu_sha256: format!("sha256:{}", "4".repeat(64)).parse().unwrap(),
                agent_sha256: format!("sha256:{}", "5".repeat(64)).parse().unwrap(),
                wall_timeout: Duration::from_secs(30),
                process_timeout: Duration::from_secs(5),
                cancelled: Arc::new(AtomicBool::new(false)),
            },
        )
        .unwrap();
        assert_eq!(restored.vm_episodes, 1);
        assert_eq!(restored.target_executions, 1);
        assert_eq!(restored.result.outcome, StepOutcome::Completed);
        assert_eq!(restored.result.steps[0].outcome, StepOutcome::Exited(0));
        assert_eq!(
            restored.result.steps[0]
                .effects
                .iter()
                .find(|effect| effect.kind == vulnFuzz::model::EffectKind::Stdout)
                .unwrap()
                .data_hex
                .as_ref()
                .unwrap()
                .as_bytes(),
            b"before"
        );
        second.finish().unwrap();
        assert!(!second_directory.exists());
    }
    assert_eq!(base_digest, Sha256::digest(fs::read(&base).unwrap()));
    assert_eq!(
        snapshot_digest,
        Sha256::digest(fs::read(&snapshot).unwrap())
    );
}

struct CoverageFixture {
    directory: PathBuf,
}

impl CoverageFixture {
    fn new(profile: &str) -> Self {
        Self::with_pid_max(profile, None)
    }

    fn with_pid_max(profile: &str, pid_max: Option<u32>) -> Self {
        let directory =
            PathBuf::from("target").join(format!("vf06-{profile}-{}", std::process::id()));
        assert!(!directory.exists());
        let busybox = std::env::var_os("VF_TEST_BUSYBOX")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/usr/bin/busybox"));
        let mut build = Command::new("scripts/build-fixtures.sh");
        build
            .arg(&directory)
            .arg("--agent")
            .arg(cargo_binary("vuln-fuzz-agent"))
            .arg("--busybox")
            .arg(&busybox);
        if let Some(pid_max) = pid_max {
            build.env("VF_TEST_PID_MAX", pid_max.to_string());
        }
        let build = build.output().unwrap();
        assert!(
            build.status.success(),
            "cannot build coverage fixtures: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        let build = Command::new("scripts/build-coverage-plugin.sh")
            .arg(directory.join("coverage.so"))
            .output()
            .unwrap();
        assert!(
            build.status.success(),
            "cannot build coverage plugin: {}",
            String::from_utf8_lossy(&build.stderr)
        );
        let status = Command::new(
            std::env::var_os("VF_TEST_QEMU_IMG")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("build/qemu/qemu-img")),
        )
        .args(["create", "-f", "qcow2"])
        .arg(directory.join("base.qcow2"))
        .arg("1M")
        .status()
        .unwrap();
        assert!(status.success());
        Self { directory }
    }

    fn config(&self, run_directory: PathBuf, coverage: bool) -> QemuSystemVmConfig {
        let mut config = production_vm_config(
            &self.directory,
            self.directory.join("base.qcow2"),
            run_directory,
            None,
        );
        config.initramfs = self.directory.join("vm/fixtures.cpio");
        config.startup_timeout = Duration::from_secs(120);
        if coverage {
            config.coverage_plugin = Some(self.directory.join("coverage.so"));
            config.coverage_output = Some(self.directory.join("coverage.bin"));
        }
        config
    }

    fn fixture(&self, name: &str) -> PathBuf {
        self.directory.join("bin/pie").join(name)
    }
}

impl Drop for CoverageFixture {
    fn drop(&mut self) {
        if thread::panicking() {
            for name in ["run/console.log", "run/qemu.stderr"] {
                let path = self.directory.join(name);
                if let Ok(contents) = fs::read_to_string(path) {
                    eprintln!("{name}:\n{contents}");
                }
            }
        }
        let _ = fs::remove_dir_all(&self.directory);
    }
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-06 coverage acceptance"]
fn qemu_execution_plugin_records_two_target_paths_with_cr3_and_elf_coverage() {
    let output = CoverageFixture::new("coverage-vm");
    let baseline_started = Instant::now();
    let baseline_directory = output.directory.join("baseline");
    let mut baseline =
        QemuSystemVm::start(output.config(baseline_directory.clone(), false)).unwrap();
    let mut next_step = 1;
    for (index, input) in [(0, &b"A"[..]), (1, &b"B"[..])] {
        let result = run_fixture(
            baseline.backend_mut().agent_mut(),
            &mut next_step,
            &format!("baseline-{index}"),
            b"/fixtures/branches",
            &[],
            input,
        );
        assert_eq!(result.process.status, ProcessStatus::Exited { code: 0 });
    }
    baseline.finish().unwrap();
    assert!(!baseline_directory.exists());
    let baseline_elapsed = baseline_started.elapsed();

    let instrumented_started = Instant::now();
    let run_directory = output.directory.join("run");
    let coverage_path = output.directory.join("coverage.bin");
    let mut vm = QemuSystemVm::start(output.config(run_directory.clone(), true)).unwrap();
    let image = vF_load(output.fixture("branches")).unwrap();
    let mut tracker = MappingTracker::new();
    let mut mappings = Vec::new();

    for (index, input, expected) in [
        (0, &b"A"[..], &b"branch-a\n"[..]),
        (1, &b"B"[..], &b"branch-b\n"[..]),
    ] {
        let process_ref = format!("branches-{index}");
        let number = 1 + index * 3;
        let output = vm
            .backend_mut()
            .agent_mut()
            .execute_wire(
                &episode(),
                &step(number),
                number as usize - 1,
                &spawn(&process_ref, &[b"/fixtures/branches"]),
            )
            .unwrap();
        let ActionOutput::SpawnProcess { process, .. } = output else {
            panic!("unexpected spawn result");
        };
        let mapping = tracker
            .observe(
                MappingSpec {
                    image: &image,
                    binary_id: process.executable_sha256.as_str().parse().unwrap(),
                    target_path: b"/fixtures/branches".to_vec(),
                    address_space: AddressSpaceIdentity {
                        cr3: HexU64(0),
                        generation: index + 1,
                        asid: None,
                    },
                },
                step(number),
                &process,
            )
            .unwrap();
        mappings.push(mapping);
        vm.backend_mut()
            .agent_mut()
            .execute_wire(
                &episode(),
                &step(number + 1),
                number as usize,
                &WireAction::WriteStdin {
                    action_id: format!("stdin-{process_ref}"),
                    process_ref: process_ref.clone(),
                    data_hex: input.to_vec().into(),
                    close_after: true,
                },
            )
            .unwrap();
        let result = wait(vm.backend_mut().agent_mut(), number + 2, &process_ref);
        assert_eq!(result.process.stdout.data_hex.as_bytes(), expected);
    }
    vm.finish().unwrap();
    assert!(!run_directory.exists());
    eprintln!(
        "VF-06 two-path wall time: uninstrumented={baseline_elapsed:?}, instrumented={:?}",
        instrumented_started.elapsed()
    );
    let parsed = parse_coverage_stream(&fs::read(&coverage_path).unwrap());
    assert!(
        parsed.quality == Quality::Complete
            || (parsed.quality == Quality::Partial
                && parsed
                    .errors
                    .iter()
                    .any(|error| error.kind == "coverage_io")),
        "{:?}",
        parsed.errors
    );
    assert!(!parsed.observations.is_empty());

    for mapping in &mut mappings {
        bind_mapping_to_execution(mapping, &image, &parsed).unwrap();
        assert_ne!(mapping.address_space.cr3, HexU64(0));
    }
    let mut block_vas = BTreeSet::new();
    for mapping in &mappings {
        for pc in parsed.pcs_for_cr3(mapping.address_space.cr3) {
            if mapping
                .executable_ranges
                .iter()
                .any(|range| pc >= range.guest_start && pc < range.guest_end)
            {
                block_vas.insert(HexU64(pc.0 - mapping.load_bias.0));
            }
        }
    }
    let mut model = AnalysisModel {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: AnalysisModel::ARTIFACT.to_owned(),
        binary_id: mappings[0].binary_id.clone(),
        analysis_revision: format!("sha256:{}", "0".repeat(64)).parse().unwrap(),
        analyzer: AnalyzerIdentity {
            name: "test".to_owned(),
            version: "1".to_owned(),
        },
        parameters: AnalyzerParameters {
            isa: "x86_64".to_owned(),
            static_recursive_descent: false,
            dynamic_block_validation: true,
        },
        executable_ranges: image
            .executable_ranges()
            .iter()
            .filter(|section| !section.bytes.is_empty())
            .map(|section| ExecutableRange {
                start_elf_va: HexU64(section.address),
                end_elf_va: HexU64(section.address + section.bytes.len() as u64),
                file_offset: HexU64(section.file_offset),
                file_size: HexU64(section.bytes.len() as u64),
                memory_size: HexU64(section.memory_size),
            })
            .collect(),
        blocks: block_vas
            .into_iter()
            .map(|address| Block {
                id: BlockId {
                    binary_id: mappings[0].binary_id.clone(),
                    start_elf_va: address,
                },
                end_elf_va: HexU64(address.0 + 1),
                instruction_start_elf_vas: vec![address],
                confidence: Confidence::Validated,
                source: BlockSource::Dynamic,
            })
            .collect(),
        edges: Vec::new(),
        unknown_regions: Vec::new(),
    };
    model.refresh_analysis_revision().unwrap();
    model.validate().unwrap();
    for (index, mapping) in mappings.iter().enumerate() {
        let pcs = parsed.pcs_for_cr3(mapping.address_space.cr3);
        let coverage = normalize_coverage(CoverageRequest {
            episode_id: episode(),
            step_id: step(u64::try_from(1 + index * 3).unwrap()),
            model: &model,
            mapping,
            executed_pcs: &pcs,
            quality: parsed.quality,
            errors: parsed.errors.clone(),
            unknown_overflow: parsed.unknown_overflow,
        });
        coverage
            .validate_against(
                &episode(),
                &step(u64::try_from(1 + index * 3).unwrap()),
                mapping,
                &model,
            )
            .unwrap();
        assert!(!coverage.covered_blocks.is_empty());
    }
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-06 mapping acceptance"]
fn qemu_coverage_separates_exec_generations_and_excludes_an_unloaded_library() {
    let output = CoverageFixture::new("mapping-vm");
    let run_directory = output.directory.join("run");
    let coverage_path = output.directory.join("coverage.bin");
    let mut vm = QemuSystemVm::start(output.config(run_directory.clone(), true)).unwrap();
    let image = vF_load(output.fixture("mapping")).unwrap();
    let binary_id = Sha256::digest(fs::read(output.fixture("mapping")).unwrap());
    let binary_id = format!(
        "sha256:{}",
        binary_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let mut tracker = MappingTracker::new();

    let spawned = vm
        .backend_mut()
        .agent_mut()
        .execute_wire(
            &episode(),
            &step(1),
            0,
            &spawn(
                "mapping-unload",
                &[b"/fixtures/mapping", b"--hold-after-unload"],
            ),
        )
        .unwrap();
    let ActionOutput::SpawnProcess { process, .. } = spawned else {
        panic!("unexpected spawn result");
    };
    let mut next_step = 2;
    let unloaded = observe_until_output(
        vm.backend_mut().agent_mut(),
        &mut next_step,
        "mapping-unload",
        b"mapping-unloaded\n",
    );
    assert_eq!(unloaded.identity, process.identity);
    assert!(
        unloaded.mappings.iter().all(|mapping| {
            mapping
                .path_hex
                .as_ref()
                .is_none_or(|path| path.as_bytes() != b"/fixtures/mapping_plugin.so")
        }),
        "unloaded library is still present in /proc mappings"
    );
    let mapping = tracker
        .observe(
            MappingSpec {
                image: &image,
                binary_id: binary_id.parse().unwrap(),
                target_path: b"/fixtures/mapping".to_vec(),
                address_space: AddressSpaceIdentity {
                    cr3: HexU64(0),
                    generation: 1,
                    asid: None,
                },
            },
            step(1),
            &unloaded,
        )
        .unwrap();
    let stdout = String::from_utf8(unloaded.stdout.data_hex.as_bytes().to_vec()).unwrap();
    let address = stdout
        .lines()
        .find_map(|line| line.strip_prefix("mapping-address=0x"))
        .map(|address| u64::from_str_radix(address, 16).unwrap())
        .map(HexU64)
        .unwrap();
    vm.backend_mut()
        .agent_mut()
        .terminate_process(&episode(), &step(20), 19, "mapping-unload")
        .unwrap();
    let terminated = wait(vm.backend_mut().agent_mut(), 21, "mapping-unload");
    assert_eq!(
        terminated.process.status,
        ProcessStatus::Signaled { signal: 9 }
    );
    tracker.unload(mapping.process.pid, step(21)).unwrap();

    let spawned = vm
        .backend_mut()
        .agent_mut()
        .execute_wire(
            &episode(),
            &step(30),
            29,
            &spawn("mapping-exec", &[b"/fixtures/mapping", b"--exec-hold"]),
        )
        .unwrap();
    let ActionOutput::SpawnProcess { process, .. } = spawned else {
        panic!("unexpected spawn result");
    };
    let before_exec = tracker
        .observe(
            MappingSpec {
                image: &image,
                binary_id: binary_id.parse().unwrap(),
                target_path: b"/fixtures/mapping".to_vec(),
                address_space: AddressSpaceIdentity {
                    cr3: HexU64(0),
                    generation: 2,
                    asid: None,
                },
            },
            step(30),
            &process,
        )
        .unwrap();
    vm.backend_mut()
        .agent_mut()
        .execute_wire(
            &episode(),
            &step(31),
            30,
            &WireAction::WriteStdin {
                action_id: "exec-trigger".to_owned(),
                process_ref: "mapping-exec".to_owned(),
                data_hex: b"x".to_vec().into(),
                close_after: true,
            },
        )
        .unwrap();
    let mut next_step = 32;
    let after_exec = observe_until_output(
        vm.backend_mut().agent_mut(),
        &mut next_step,
        "mapping-exec",
        b"mapping-exec-child\n",
    );
    assert_eq!(after_exec.identity, before_exec.process);
    let after_exec = tracker
        .observe(
            MappingSpec {
                image: &image,
                binary_id: binary_id.parse().unwrap(),
                target_path: b"/fixtures/mapping".to_vec(),
                address_space: AddressSpaceIdentity {
                    cr3: HexU64(0),
                    generation: before_exec.address_space.generation + 1,
                    asid: None,
                },
            },
            step(32),
            &after_exec,
        )
        .unwrap();
    assert_ne!(before_exec.mapping_id, after_exec.mapping_id);
    assert_eq!(tracker.history().len(), 2);
    vm.backend_mut()
        .agent_mut()
        .terminate_process(&episode(), &step(50), 49, "mapping-exec")
        .unwrap();
    let terminated = wait(vm.backend_mut().agent_mut(), 51, "mapping-exec");
    assert_eq!(
        terminated.process.status,
        ProcessStatus::Signaled { signal: 9 }
    );
    tracker.unload(after_exec.process.pid, step(51)).unwrap();
    vm.finish().unwrap();
    assert!(!run_directory.exists());

    let parsed = parse_coverage_stream(&fs::read(&coverage_path).unwrap());
    assert!(
        parsed.quality == Quality::Complete
            || (parsed.quality == Quality::Partial
                && parsed
                    .errors
                    .iter()
                    .any(|error| error.kind == "coverage_io")),
        "{:?}",
        parsed.errors
    );
    let mut before_exec = before_exec;
    let mut after_exec = after_exec;
    let mut mapping = mapping;
    bind_mapping_to_execution(&mut before_exec, &image, &parsed).unwrap();
    bind_mapping_to_execution(&mut after_exec, &image, &parsed).unwrap();
    bind_mapping_to_execution(&mut mapping, &image, &parsed).unwrap();
    assert_ne!(before_exec.address_space.cr3, after_exec.address_space.cr3);
    for bound in [&before_exec, &after_exec, &mapping] {
        assert!(
            parsed
                .pcs_for_cr3(bound.address_space.cr3)
                .iter()
                .any(|pc| bound
                    .executable_ranges
                    .iter()
                    .any(|range| { *pc >= range.guest_start && *pc < range.guest_end }))
        );
    }
    assert!(
        parsed.observations.iter().any(|observation| {
            observation.pc == address && observation.cr3 == mapping.address_space.cr3
        }),
        "the library executed before dlclose but is absent from execution observations"
    );
    assert!(
        after_exec
            .executable_ranges
            .iter()
            .all(|range| address < range.guest_start || address >= range.guest_end),
        "library PC was attributed to the main executable"
    );
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-06 abrupt teardown acceptance"]
fn qemu_kill_preserves_positive_coverage_as_partial_without_a_footer() {
    let output = CoverageFixture::new("kill-vm");
    let run_directory = output.directory.join("run");
    let coverage_path = output.directory.join("coverage.bin");
    let mut vm = QemuSystemVm::start(output.config(run_directory.clone(), true)).unwrap();
    let mut next_step = 1;
    let branch = run_fixture(
        vm.backend_mut().agent_mut(),
        &mut next_step,
        "branch-before-kill",
        b"/fixtures/branches",
        &[],
        b"A",
    );
    assert_eq!(branch.process.stdout.data_hex.as_bytes(), b"branch-a\n");
    let hang = run_fixture(
        vm.backend_mut().agent_mut(),
        &mut next_step,
        "hang-before-kill",
        b"/fixtures/crash_hang",
        &[b"hang"],
        b"",
    );
    assert!(hang.timed_out);
    assert_eq!(hang.process.status, ProcessStatus::Signaled { signal: 9 });
    vm.kill().unwrap();
    assert!(!run_directory.exists());

    let parsed = parse_coverage_stream(&fs::read(&coverage_path).unwrap());
    assert_eq!(parsed.quality, Quality::Partial);
    assert!(
        parsed
            .errors
            .iter()
            .any(|error| error.kind == "missing_footer"),
        "{:?}",
        parsed.errors
    );
    assert!(!parsed.observations.is_empty());
    assert!(
        parsed
            .observations
            .iter()
            .all(|observation| (1..=16).contains(&observation.instruction_len))
    );
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-06 PID reuse acceptance"]
fn qemu_reused_pid_gets_a_new_mapping_generation_without_mixing_coverage() {
    let output = CoverageFixture::with_pid_max("pid-reuse-vm", Some(476));
    let run_directory = output.directory.join("run");
    let coverage_path = output.directory.join("coverage.bin");
    let mut vm = QemuSystemVm::start(output.config(run_directory.clone(), true)).unwrap();
    let image = vF_load(output.fixture("branches")).unwrap();
    let binary_id = Sha256::digest(fs::read(output.fixture("branches")).unwrap());
    let binary_id = format!(
        "sha256:{}",
        binary_id
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let mut tracker = MappingTracker::new();
    let mut original_pid = None;
    let mut first = None;
    let mut reused = None;
    let mut next_step = 1;
    let mut previous_pid = None;

    for iteration in 0..32_u64 {
        let process_ref = format!("pid-reuse-{iteration}");
        eprintln!("VF-06 PID-reuse iteration {iteration}");
        let spawned = vm
            .backend_mut()
            .agent_mut()
            .execute_wire(
                &episode(),
                &step(next_step),
                next_step as usize - 1,
                &spawn(&process_ref, &[b"/fixtures/branches", b"--churn-40"]),
            )
            .unwrap();
        let ActionOutput::SpawnProcess { process, .. } = spawned else {
            panic!("unexpected spawn result");
        };
        eprintln!("VF-06 target PID {}", process.identity.pid);
        let is_first = original_pid.is_none()
            && previous_pid.is_some_and(|previous| process.identity.pid < previous);
        if is_first {
            original_pid = Some(process.identity.pid);
        }
        let is_reused = original_pid.is_some_and(|pid| !is_first && process.identity.pid == pid);
        let observed = (is_first || is_reused).then(|| {
            tracker
                .observe(
                    MappingSpec {
                        image: &image,
                        binary_id: binary_id.parse().unwrap(),
                        target_path: b"/fixtures/branches".to_vec(),
                        address_space: AddressSpaceIdentity {
                            cr3: HexU64(0),
                            generation: if is_first { 1 } else { 2 },
                            asid: None,
                        },
                    },
                    step(next_step),
                    &process,
                )
                .unwrap()
        });
        vm.backend_mut()
            .agent_mut()
            .execute_wire(
                &episode(),
                &step(next_step + 1),
                next_step as usize,
                &WireAction::WriteStdin {
                    action_id: format!("stdin-{process_ref}"),
                    process_ref: process_ref.clone(),
                    data_hex: b"A".to_vec().into(),
                    close_after: true,
                },
            )
            .unwrap();
        let result = wait(vm.backend_mut().agent_mut(), next_step + 2, &process_ref);
        assert_eq!(result.process.status, ProcessStatus::Exited { code: 0 });
        assert_eq!(result.process.stdout.data_hex.as_bytes(), b"branch-a\n");
        if let Some(observed) = observed {
            tracker.unload(observed.process.pid, step(next_step + 2));
            if is_first {
                first = Some(observed);
            } else {
                reused = Some(observed);
            }
        }
        next_step += 3;
        previous_pid = Some(process.identity.pid);
        if is_reused {
            eprintln!(
                "VF-06 PID {} reused after {iteration} subsequent targets",
                process.identity.pid
            );
            break;
        }
        assert!(
            iteration < 31,
            "guest kernel did not reuse the original PID"
        );
    }
    let qemu_stderr = fs::read_to_string(run_directory.join("qemu.stderr")).unwrap();
    vm.finish().unwrap();
    eprintln!("VF-06 plugin diagnostics:\n{qemu_stderr}");
    assert!(!run_directory.exists());

    let mut first = first.expect("first target mapping");
    let mut reused = reused.expect("reused PID mapping");
    assert_eq!(first.process.pid, reused.process.pid);
    assert_ne!(
        first.process.start_generation,
        reused.process.start_generation
    );
    assert_ne!(first.mapping_id, reused.mapping_id);
    assert_ne!(
        first.address_space.generation,
        reused.address_space.generation
    );
    assert_eq!(tracker.history().len(), 2);
    let parsed = parse_coverage_stream(&fs::read(&coverage_path).unwrap());
    assert!(
        parsed.quality == Quality::Complete
            || (parsed.quality == Quality::Partial
                && parsed
                    .errors
                    .iter()
                    .any(|error| error.kind == "coverage_io")),
        "{:?}",
        parsed.errors
    );
    eprintln!(
        "VF-06 PID-reuse stream: quality={:?}, overflow={}, observations={}, errors={:?}",
        parsed.quality,
        parsed.unknown_overflow,
        parsed.observations.len(),
        parsed.errors
    );
    for mapping in [&first, &reused] {
        let candidates = parsed
            .observations
            .iter()
            .filter(|observation| {
                mapping.executable_ranges.iter().any(|range| {
                    observation.pc >= range.guest_start && observation.pc < range.guest_end
                })
            })
            .count();
        eprintln!(
            "VF-06 mapping {:?}: bias={:#x}, in-range observations={candidates}",
            mapping.mapping_id, mapping.load_bias.0
        );
    }
    let mut bound = Vec::new();
    for mapping in [&mut first, &mut reused] {
        match bind_mapping_to_execution(mapping, &image, &parsed) {
            Ok(()) => bound.push(mapping),
            Err(error) => {
                assert!(
                    parsed
                        .errors
                        .iter()
                        .any(|error| error.kind == "coverage_io"),
                    "mapping binding failed without an I/O partial reason: {error}"
                );
                eprintln!(
                    "VF-06 {:?} has no unique execution-byte binding: {error}",
                    mapping.mapping_id
                );
            }
        }
    }
    if bound.len() == 2 {
        assert_ne!(bound[0].address_space.cr3, bound[1].address_space.cr3);
    }
    for mapping in bound {
        assert!(
            parsed
                .pcs_for_cr3(mapping.address_space.cr3)
                .iter()
                .any(|pc| mapping
                    .executable_ranges
                    .iter()
                    .any(|range| { *pc >= range.guest_start && *pc < range.guest_end }))
        );
    }
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; run explicitly for VF-04 VM acceptance"]
fn qemu_control_fixtures_match_the_independent_behavioral_oracle() {
    struct FixtureOutput(PathBuf);
    impl Drop for FixtureOutput {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let fixture_output = FixtureOutput(
        PathBuf::from("target").join(format!("vf04-fixtures-{}", std::process::id())),
    );
    assert!(!fixture_output.0.exists());
    let busybox = std::env::var_os("VF_TEST_BUSYBOX")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/usr/bin/busybox"));
    let build = Command::new("scripts/build-fixtures.sh")
        .arg(&fixture_output.0)
        .arg("--agent")
        .arg(cargo_binary("vuln-fuzz-agent"))
        .arg("--busybox")
        .arg(busybox)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "cannot build VM fixtures: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let mut vm = TestVm::start_with_fixtures(Some(&fixture_output.0.join("bin/pie")));
    let initramfs = vm.directory.join("agent.cpio");
    let base_image = vm.directory.join("base.qcow2");
    let image_digest_before = Sha256::digest(fs::read(&initramfs).unwrap());
    let base_digest_before = Sha256::digest(fs::read(&base_image).unwrap());
    let mut client = vm.connect_agent();
    let mut next_step = 1;

    let branches = run_fixture(
        &mut client,
        &mut next_step,
        "branches",
        b"/fixtures/branches",
        &[],
        b"A",
    );
    assert_eq!(branches.process.status, ProcessStatus::Exited { code: 0 });
    assert_eq!(branches.process.stdout.data_hex.as_bytes(), b"branch-a\n");

    let trigger = run_fixture(
        &mut client,
        &mut next_step,
        "trigger",
        b"/fixtures/trigger",
        &[],
        b"VF\0DSE\x7f\xff",
    );
    assert_eq!(
        trigger.process.stdout.data_hex.as_bytes(),
        b"trigger-reached\n"
    );
    let effect = run_fixture(
        &mut client,
        &mut next_step,
        "trigger-effect",
        b"/busybox",
        &[b"cat", b"/tmp/vf-work/trigger.reached"],
        b"",
    );
    assert_eq!(effect.process.stdout.data_hex.as_bytes(), b"reached\n");

    let time_bomb = run_fixture(
        &mut client,
        &mut next_step,
        "time",
        b"/fixtures/time_bomb",
        &[],
        b"",
    );
    assert_eq!(
        time_bomb.process.stdout.data_hex.as_bytes(),
        b"time-trigger-reached\n"
    );

    client
        .execute_wire(
            &episode(),
            &step(next_step),
            next_step as usize - 1,
            &WireAction::WriteFile {
                action_id: "env-input".to_owned(),
                path_hex: b"/tmp/vf-work/env_file.input".to_vec().into(),
                data_hex: b"file".to_vec().into(),
                mode: 0o644,
            },
        )
        .unwrap();
    next_step += 1;
    client
        .execute_wire(
            &episode(),
            &step(next_step),
            next_step as usize - 1,
            &WireAction::SetEnv {
                action_id: "env-mode".to_owned(),
                name: "VF_ENV".to_owned(),
                value_hex: b"fixture-mode".to_vec().into(),
            },
        )
        .unwrap();
    next_step += 1;
    let env_file = run_fixture(
        &mut client,
        &mut next_step,
        "env-file",
        b"/fixtures/env_file",
        &[],
        b"in\0\xff",
    );
    assert_eq!(
        env_file.process.stdout.data_hex.as_bytes(),
        b"env-file-trigger-reached\n"
    );

    for (process_ref, input, expected) in [
        ("state-arm", &b"next"[..], &b"stateful-armed\n"[..]),
        ("state-wait", &b"nope"[..], &b"stateful-waiting\n"[..]),
        (
            "state-trigger",
            &b"next"[..],
            &b"stateful-trigger-reached\n"[..],
        ),
    ] {
        let result = run_fixture(
            &mut client,
            &mut next_step,
            process_ref,
            b"/fixtures/stateful",
            &[],
            input,
        );
        assert_eq!(result.process.stdout.data_hex.as_bytes(), expected);
    }

    let benign = run_fixture(
        &mut client,
        &mut next_step,
        "benign",
        b"/fixtures/benign_uncovered",
        &[b"--help"],
        b"",
    );
    assert_eq!(
        benign.process.stdout.data_hex.as_bytes(),
        b"usage: benign_uncovered [--help]\n"
    );

    let crash = run_fixture(
        &mut client,
        &mut next_step,
        "crash",
        b"/fixtures/crash_hang",
        &[b"crash"],
        b"",
    );
    assert_eq!(crash.process.status, ProcessStatus::Signaled { signal: 11 });
    let hang = run_fixture(
        &mut client,
        &mut next_step,
        "hang",
        b"/fixtures/crash_hang",
        &[b"hang"],
        b"",
    );
    assert!(hang.timed_out);
    assert_eq!(hang.process.status, ProcessStatus::Signaled { signal: 9 });

    for (process_ref, arguments, prefix) in [
        ("mapping", &[][..], &b""[..]),
        (
            "mapping-exec",
            &[&b"--exec"[..]][..],
            &b"mapping-exec-child\n"[..],
        ),
    ] {
        let result = run_fixture(
            &mut client,
            &mut next_step,
            process_ref,
            b"/fixtures/mapping",
            arguments,
            b"",
        );
        assert_eq!(result.process.status, ProcessStatus::Exited { code: 0 });
        let output = result.process.stdout.data_hex.as_bytes();
        assert!(
            output.starts_with(prefix),
            "{}",
            String::from_utf8_lossy(output)
        );
        assert!(output.ends_with(b"\nmapping-plugin=42\nmapping-unloaded\n"));
    }

    client
        .shutdown(&episode(), &step(next_step), next_step as usize - 1)
        .unwrap();
    assert_eq!(
        image_digest_before,
        Sha256::digest(fs::read(&initramfs).unwrap())
    );
    assert_eq!(
        base_digest_before,
        Sha256::digest(fs::read(&base_image).unwrap())
    );
    drop(client);
    vm.finish();
}

#[test]
#[ignore = "requires pinned QEMU; run explicitly for VF-08 normalized snapshot acceptance"]
fn qemu_snapshot_identity_survives_later_checkpoints_and_replay_tags() {
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    let root =
        PathBuf::from("target").join(format!("vf08-normalized-snapshot-{}", std::process::id()));
    assert!(!root.exists());
    let cleanup = Cleanup(root.clone());
    let output = Command::new("python3")
        .arg("experiments/determinism/snapshot_identity.py")
        .arg("--qemu")
        .arg("build/qemu/qemu-system-x86_64")
        .arg("--qemu-img")
        .arg("build/qemu/qemu-img")
        .arg("--work-dir")
        .arg(&root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["stable_after_later_checkpoint"], true);
    assert_eq!(report["replay_checkpoint_with_new_tag"], true);
    drop(cleanup);
}

#[test]
#[ignore = "requires VF_TEST_KERNEL and QEMU; checks large virtual clock advances"]
fn qemu_large_advance_clock_allows_a_following_spawn() {
    let output = CoverageFixture::new("large-clock");
    let run_directory = output.directory.join("run");
    let mut config = output.config(run_directory.clone(), false);
    config.rtc_base = "2033-05-17T03:33:20".to_owned();
    config.io_timeout = Duration::from_secs(10);
    let mut vm = QemuSystemVm::start(config).unwrap();
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: TestCase::ARTIFACT.to_owned(),
        scenario_id: format!("sha256:{}", "0".repeat(64)).parse().unwrap(),
        vm: VmConfig {
            image_id: format!("sha256:{}", "1".repeat(64)).parse().unwrap(),
            initial_snapshot_id: format!("sha256:{}", "2".repeat(64)).parse().unwrap(),
            profile: "large-clock-test".to_owned(),
            machine: "pc-i440fx-9.2".to_owned(),
            cpu: "qemu64".to_owned(),
            memory_bytes: 512 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: vec!["virtio-blk-pci".to_owned(), "virtconsole".to_owned()],
        },
        target: Target {
            path: "/fixtures/time_bomb".to_owned(),
            binary_id: None,
        },
        actions: vec![
            Action::AdvanceClock {
                action_id: "large-advance".to_owned(),
                delta_ns: HexU64(24 * 60 * 60 * 1_000_000_000),
            },
            Action::SpawnProcess {
                action_id: "spawn-after-advance".to_owned(),
                process_ref: "main".to_owned(),
                argv_hex: vec![HexBytes::from(b"/fixtures/time_bomb".to_vec())],
                cwd: "/tmp/vf-work".to_owned(),
            },
        ],
    };
    scenario.refresh_scenario_id().unwrap();
    let run = run_episode(
        vm.backend_mut(),
        &scenario,
        &EpisodeConfig {
            episode_id: episode(),
            qemu_sha256: format!("sha256:{}", "4".repeat(64)).parse().unwrap(),
            agent_sha256: format!("sha256:{}", "5".repeat(64)).parse().unwrap(),
            wall_timeout: Duration::from_secs(120),
            process_timeout: Duration::from_secs(30),
            cancelled: Arc::new(AtomicBool::new(false)),
        },
    )
    .unwrap();
    assert_eq!(
        run.result.outcome,
        StepOutcome::Completed,
        "{:?}",
        run.result
    );
    assert_eq!(run.result.steps[1].outcome, StepOutcome::Exited(0));
    assert_eq!(
        run.result.steps[1]
            .effects
            .iter()
            .find(|effect| effect.kind == vulnFuzz::model::EffectKind::Stdout)
            .unwrap()
            .data_hex
            .as_ref()
            .unwrap()
            .as_bytes(),
        b"time-trigger-reached\n"
    );
    vm.finish().unwrap();
    assert!(!run_directory.exists());

    let excessive_output = CoverageFixture::new("excessive-clock");
    let excessive_directory = excessive_output.directory.join("run");
    let mut config = excessive_output.config(excessive_directory.clone(), false);
    config.rtc_base = "2033-05-17T03:33:20".to_owned();
    config.io_timeout = Duration::from_secs(10);
    let mut vm = QemuSystemVm::start(config).unwrap();
    let Action::AdvanceClock { delta_ns, .. } = &mut scenario.actions[0] else {
        unreachable!()
    };
    *delta_ns = HexU64(14 * 365 * 24 * 60 * 60 * 1_000_000_000);
    scenario.refresh_scenario_id().unwrap();
    let excessive = run_episode(
        vm.backend_mut(),
        &scenario,
        &EpisodeConfig {
            episode_id: episode(),
            qemu_sha256: format!("sha256:{}", "4".repeat(64)).parse().unwrap(),
            agent_sha256: format!("sha256:{}", "5".repeat(64)).parse().unwrap(),
            wall_timeout: Duration::from_secs(120),
            process_timeout: Duration::from_secs(30),
            cancelled: Arc::new(AtomicBool::new(false)),
        },
    )
    .unwrap();
    assert_eq!(excessive.result.outcome, StepOutcome::BackendError);
    assert_eq!(excessive.result.steps[1].outcome, StepOutcome::NotStarted);
    assert!(
        excessive.result.errors[0]
            .actual
            .as_deref()
            .unwrap()
            .contains("365-day safety limit")
    );
    vm.finish().unwrap();
    assert!(!excessive_directory.exists());
}

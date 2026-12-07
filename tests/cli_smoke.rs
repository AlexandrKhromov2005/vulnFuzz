use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::QemuAgentConfig,
    backend::qemu_system::{QemuSystemVm, QemuSystemVmConfig},
    discovery::DiscoveryReport,
    dynamic_cfg::DynamicCfg,
    episode::EpisodeConfig,
    loader::vF_load,
    model::{
        Action, AnalysisModel, Backend, CampaignManifest, ContractArtifact, EpisodeResult, Finding,
        HexBytes, HexU64, HintConfidence, InterfaceKind, Target, TestCase, VmConfig,
    },
    report::RunReport,
    scenario::execute_scenario,
    store::RunStore,
};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        if std::env::var_os("VF_TEST_KEEP").is_some() {
            eprintln!("preserving CLI test artifacts at {}", self.0.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn temp() -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "vulnFuzz-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    if path.exists() {
        fs::remove_dir_all(&path).unwrap();
    }
    fs::create_dir(&path).unwrap();
    TempDir(path)
}

fn manifest() -> CampaignManifest {
    CampaignManifest::from_json(include_str!(
        "../docs/contracts/examples/campaign-manifest.json"
    ))
    .unwrap()
}

fn scenario() -> TestCase {
    TestCase::from_json(include_str!("../docs/contracts/examples/scenario.json")).unwrap()
}

fn analysis() -> AnalysisModel {
    AnalysisModel::from_json(include_str!(
        "../docs/contracts/examples/analysis-model.json"
    ))
    .unwrap()
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_vulnFuzz")
}

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn run_args(root: &Path, scenario: &Path, analysis: &Path, manifest: &Path) -> Vec<String> {
    vec![
        "run".into(),
        "--scenario".into(),
        scenario.display().to_string(),
        "--analysis".into(),
        analysis.display().to_string(),
        "--manifest".into(),
        manifest.display().to_string(),
        "--episode-id".into(),
        "episode-0000000000000001".into(),
        "--run-dir".into(),
        root.display().to_string(),
        "--qemu".into(),
        "/bin/false".into(),
        "--qemu-img".into(),
        "/bin/false".into(),
        "--kernel".into(),
        "/missing/kernel".into(),
        "--initramfs".into(),
        "/missing/initramfs".into(),
        "--image".into(),
        "/missing/image".into(),
        "--rtc-base".into(),
        "2033-05-18T03:33:20".into(),
    ]
}

#[test]
fn discover_requires_real_probe_configuration_from_another_cwd() {
    let directory = temp();
    let root = directory.0.join("run");
    RunStore::create(&root, &manifest()).unwrap();
    let output = Command::new(binary())
        .current_dir("/")
        .args(["discover", "--run-dir"])
        .arg(&root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("missing --scenario"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn scenario_and_model_are_saved_before_vm_start_and_manifest_is_not_replaced() {
    let directory = temp();
    let scenario_path = directory.0.join("scenario.json");
    let analysis_path = directory.0.join("analysis.json");
    let manifest_path = directory.0.join("manifest.json");
    fs::write(&scenario_path, scenario().to_json().unwrap()).unwrap();
    fs::write(&analysis_path, analysis().to_json().unwrap()).unwrap();
    fs::write(&manifest_path, manifest().to_json().unwrap()).unwrap();
    let root = directory.0.join("run");
    let args = run_args(&root, &scenario_path, &analysis_path, &manifest_path);

    let output = Command::new(binary())
        .current_dir("/")
        .args(&args)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
    let original_manifest = fs::read(root.join("manifest.json")).unwrap();
    assert!(
        root.join(format!("scenarios/{}.json", scenario().scenario_id))
            .exists()
    );
    assert!(
        root.join(format!("analysis/{}.json", analysis().analysis_revision))
            .exists()
    );
    assert!(
        !root
            .join("episodes/episode-0000000000000001/result.json")
            .exists()
    );

    let second = Command::new(binary())
        .current_dir("/")
        .args(&args)
        .output()
        .unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("refusing to overwrite"));
    assert_eq!(
        original_manifest,
        fs::read(root.join("manifest.json")).unwrap()
    );
}

#[test]
fn replay_resolves_store_paths_from_another_cwd_and_rejects_bad_input_without_panic() {
    let directory = temp();
    let root = directory.0.join("run");
    let store = RunStore::create(&root, &manifest()).unwrap();
    let episode = EpisodeResult::from_json(include_str!(
        "../docs/contracts/examples/episode-result.json"
    ))
    .unwrap();
    store
        .save_episode(&scenario(), &analysis(), &episode)
        .unwrap();
    let output = Command::new(binary())
        .current_dir("/")
        .args(["replay", "--run-dir"])
        .arg(&root)
        .args(["--episode-id", "episode-0000000000009999"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("No such file"));
    assert!(!stderr.contains("panicked"));

    let unknown = Command::new(binary())
        .args(["run", "--scenaro", "missing.json"])
        .output()
        .unwrap();
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown option"));
}

#[test]
fn replay_finding_rejects_conflicting_selectors_without_panic() {
    let directory = temp();
    let root = directory.0.join("run");
    let store = RunStore::create(&root, &manifest()).unwrap();
    let finding =
        Finding::from_json(include_str!("../docs/contracts/examples/finding.json")).unwrap();
    store.save_finding(&finding).unwrap();
    let output = Command::new(binary())
        .current_dir("/")
        .args(["replay", "--run-dir"])
        .arg(&root)
        .arg("--finding")
        .arg(finding.finding_id.as_str())
        .args(["--episode-id", "episode-0000000000000001"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("mutually exclusive"));
    assert!(!stderr.contains("panicked"));
}

#[test]
fn qemu_user_run_discover_and_replay_cli_execute_real_target_and_persist_artifacts() {
    let directory = temp();
    let target = Path::new("/bin/cat");
    let binary_id = digest(&fs::read(target).unwrap()).parse().unwrap();
    let image = vF_load(target).unwrap();
    let cfg = DynamicCfg::new(&image, binary_id).unwrap();
    let input = [0, 0xff, b'C', b'L', b'I'];
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"cli-user-placeholder").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"user-image").parse().unwrap(),
            initial_snapshot_id: digest(b"fresh-process").parse().unwrap(),
            profile: "qemu-user-fresh-process".into(),
            machine: "none".into(),
            cpu: "qemu64".into(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: Vec::new(),
        },
        target: Target {
            path: "/bin/cat".into(),
            binary_id: Some(cfg.model().binary_id.clone()),
        },
        actions: vec![
            Action::SpawnProcess {
                action_id: "spawn".into(),
                process_ref: "main".into(),
                argv_hex: vec![HexBytes::from(b"/bin/cat".to_vec())],
                cwd: "/tmp/vf-work".into(),
            },
            Action::WriteStdin {
                action_id: "stdin".into(),
                process_ref: "main".into(),
                data_hex: HexBytes::from(input.to_vec()),
                close_after: true,
            },
        ],
    };
    scenario.refresh_scenario_id().unwrap();
    let mut manifest = manifest();
    manifest.vm_image_id = scenario.vm.image_id.clone();
    manifest.initial_snapshot_id = scenario.vm.initial_snapshot_id.clone();
    manifest.target_binary_id = cfg.model().binary_id.clone();
    manifest.initial_scenario_id = scenario.scenario_id.clone();
    manifest.analysis_revisions = vec![cfg.model().analysis_revision.clone()];
    manifest.config.vm_profile = scenario.vm.profile.clone();
    let scenario_path = directory.0.join("user-scenario.json");
    let analysis_path = directory.0.join("user-analysis.json");
    let manifest_path = directory.0.join("user-manifest.json");
    fs::write(&scenario_path, scenario.to_json().unwrap()).unwrap();
    fs::write(&analysis_path, cfg.model().to_json().unwrap()).unwrap();
    fs::write(&manifest_path, manifest.to_json().unwrap()).unwrap();
    let qemu = fs::canonicalize("build/qemu/qemu-x86_64").unwrap();
    let trace_plugin = directory.0.join("user-trace.so");
    let built = Command::new("scripts/build-trace-plugin.sh")
        .arg(&trace_plugin)
        .output()
        .unwrap();
    assert!(built.status.success());
    let root = directory.0.join("user-run");
    let output = Command::new(binary())
        .current_dir("/")
        .args(["run", "--backend", "qemu-user", "--scenario"])
        .arg(&scenario_path)
        .args(["--analysis"])
        .arg(&analysis_path)
        .args(["--manifest"])
        .arg(&manifest_path)
        .args(["--episode-id", "episode-0000000000000001", "--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--target-elf", "/bin/cat", "--timeout-ms", "2000"])
        .args(["--trace-plugin"])
        .arg(&trace_plugin)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: RunReport = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report.backend, Backend::QemuUser);
    assert!(!report.covered_blocks.is_empty());
    let store = RunStore::open(&root).unwrap();
    let episode = store
        .load_episode(&"episode-0000000000000001".parse().unwrap())
        .unwrap();
    episode.validate_against(&scenario, cfg.model()).unwrap();
    assert!(episode.steps[0].coverage.is_some());
    assert!(root.join("report.md").exists());
    assert!(
        root.join("user-workspaces/episode-0000000000000001/trace-1.bin")
            .exists()
    );
    let stdout = episode.steps[0]
        .effects
        .iter()
        .find(|effect| effect.kind == vulnFuzz::model::EffectKind::Stdout)
        .unwrap();
    assert_eq!(stdout.data_hex.as_ref().unwrap().as_bytes(), input);

    let rejected_root = directory.0.join("rejected-user-run");
    let rejected = Command::new(binary())
        .args(["run", "--backend", "qemu-user", "--scenario"])
        .arg(&scenario_path)
        .args(["--analysis"])
        .arg(&analysis_path)
        .args(["--manifest"])
        .arg(&manifest_path)
        .args(["--episode-id", "episode-0000000000000001", "--run-dir"])
        .arg(&rejected_root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--target-elf", "/bin/cat", "--kernel", "/missing/kernel"])
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("requires --backend qemu-system"));

    let discovery = Command::new(binary())
        .current_dir("/")
        .args(["discover", "--backend", "qemu-user", "--scenario"])
        .arg(&scenario_path)
        .args(["--analysis"])
        .arg(&analysis_path)
        .args([
            "--episode-id",
            "episode-0000000000000100",
            "--max-probes",
            "1",
        ])
        .args(["--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--target-elf", "/bin/cat", "--timeout-ms", "2000"])
        .args(["--trace-plugin"])
        .arg(&trace_plugin)
        .output()
        .unwrap();
    assert!(
        discovery.status.success(),
        "{}",
        String::from_utf8_lossy(&discovery.stderr)
    );
    let report: DiscoveryReport = serde_json::from_slice(&discovery.stdout).unwrap();
    assert_eq!(report.probes_executed, 1);
    assert_eq!(report.observations.len(), 1);
    assert!(!report.observations[0].covered_blocks.is_empty());
    assert!(root.join("discovery.json").exists());
    assert!(
        root.join("user-discovery-workspaces/episode-0000000000000100/trace-1.bin")
            .exists()
    );
    store
        .load_episode(&"episode-0000000000000100".parse().unwrap())
        .unwrap();

    let replay = Command::new(binary())
        .current_dir("/")
        .args(["replay", "--backend", "qemu-user", "--episode-id"])
        .args(["episode-0000000000000001", "--replay-episode-id"])
        .args(["episode-0000000000000200", "--analysis"])
        .arg(&analysis_path)
        .args(["--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--target-elf", "/bin/cat", "--timeout-ms", "2000"])
        .args(["--trace-plugin"])
        .arg(&trace_plugin)
        .output()
        .unwrap();
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replay_report: RunReport = serde_json::from_slice(&replay.stdout).unwrap();
    assert_eq!(replay_report.backend, Backend::QemuUser);
    let replayed = store
        .load_episode(&"episode-0000000000000200".parse().unwrap())
        .unwrap();
    replayed.validate_against(&scenario, cfg.model()).unwrap();
    assert!(replayed.steps[0].coverage.is_some());
    assert!(
        root.join("user-replay-workspaces/episode-0000000000000200/trace-1.bin")
            .exists()
    );

    let prefix = Command::new(binary())
        .args(["replay", "--backend", "qemu-user", "--episode-id"])
        .args(["episode-0000000000000001", "--replay-episode-id"])
        .args([
            "episode-0000000000000201",
            "--end-action",
            "1",
            "--analysis",
        ])
        .arg(&analysis_path)
        .args(["--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--target-elf", "/bin/cat"])
        .output()
        .unwrap();
    assert!(!prefix.status.success());
    assert!(String::from_utf8_lossy(&prefix.stderr).contains("only full replay"));
}

#[test]
#[ignore = "requires VF_TEST_KERNEL, pinned QEMU and BusyBox; Linux-VM production CLI acceptance"]
fn linux_vm_production_run_discover_and_replay_cli() {
    let Some(kernel) = std::env::var_os("VF_TEST_KERNEL") else {
        eprintln!("VF_TEST_KERNEL is not set");
        return;
    };
    let directory = temp();
    let fixtures = directory.0.join("fixtures");
    let built = Command::new("scripts/build-fixtures.sh")
        .arg(&fixtures)
        .args(["--agent", env!("CARGO_BIN_EXE_vuln-fuzz-agent")])
        .args(["--busybox", "/usr/bin/busybox"])
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let fixture = std::env::var("VF_TEST_FIXTURE").unwrap_or_else(|_| "branches".to_owned());
    assert!(
        [
            "branches",
            "trigger",
            "time_bomb",
            "env_file",
            "stateful",
            "benign_uncovered",
            "crash_hang",
            "mapping"
        ]
        .contains(&fixture.as_str())
    );
    let guest_target = format!("/fixtures/{fixture}");
    let rtc_base = if fixture == "time_bomb" {
        "2033-05-17T03:33:20"
    } else {
        "2033-05-18T03:33:20"
    };
    let timeout_ms = std::env::var("VF_TEST_TIMEOUT_MS").unwrap_or_else(|_| "120000".to_owned());
    let target = fixtures.join("bin/pie").join(&fixture);
    let binary_id = digest(&fs::read(&target).unwrap()).parse().unwrap();
    let image = vF_load(&target).unwrap();
    let cfg = DynamicCfg::new(&image, binary_id).unwrap();
    let qemu = fs::canonicalize("build/qemu/qemu-system-x86_64").unwrap();
    let qemu_img = fs::canonicalize("build/qemu/qemu-img").unwrap();
    let kernel = PathBuf::from(kernel);
    let initramfs = fixtures.join("vm/fixtures.cpio");
    let base = directory.0.join("base.qcow2");
    assert!(
        Command::new(&qemu_img)
            .args(["create", "-f", "qcow2"])
            .arg(&base)
            .arg("1M")
            .status()
            .unwrap()
            .success()
    );
    let vm_config = |source_image: PathBuf, work: PathBuf, restore| QemuSystemVmConfig {
        qemu: qemu.clone(),
        qemu_img: qemu_img.clone(),
        kernel: kernel.clone(),
        initramfs: initramfs.clone(),
        source_image,
        work_directory: work,
        restore_snapshot: restore,
        coverage_plugin: None,
        coverage_output: None,
        trace: None,
        diagnostics_output: None,
        machine: "pc-i440fx-9.2".into(),
        cpu: "qemu64".into(),
        memory_mb: 512,
        rtc_base: rtc_base.into(),
        agent: QemuAgentConfig {
            vmstate_device: "disk0".into(),
            writable_devices: vec!["disk0".into()],
            snapshot_timeout: Duration::from_secs(30),
        },
        startup_timeout: Duration::from_secs(60),
        io_timeout: Duration::from_secs(120),
        shutdown_timeout: Duration::from_secs(10),
    };
    let mut bootstrap_scenario = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"vm-bootstrap-placeholder").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"vm-image").parse().unwrap(),
            initial_snapshot_id: digest(b"bootstrap-initial").parse().unwrap(),
            profile: "linux-x86_64-deterministic-v1".into(),
            machine: "pc-i440fx-9.2".into(),
            cpu: "qemu64".into(),
            memory_bytes: 512 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: vec!["virtio-blk-pci".into(), "virtconsole".into()],
        },
        target: Target {
            path: guest_target.clone(),
            binary_id: Some(cfg.model().binary_id.clone()),
        },
        actions: vec![Action::Checkpoint {
            action_id: "initial".into(),
            label: "initial".into(),
        }],
    };
    bootstrap_scenario.refresh_scenario_id().unwrap();
    let mut bootstrap =
        QemuSystemVm::start(vm_config(base, directory.0.join("bootstrap-work"), None)).unwrap();
    let bootstrap_run = execute_scenario(
        bootstrap.backend_mut(),
        &bootstrap_scenario,
        cfg.model(),
        &EpisodeConfig {
            episode_id: "episode-0000000000000001".parse().unwrap(),
            qemu_sha256: digest(&fs::read(&qemu).unwrap()).parse().unwrap(),
            agent_sha256: digest(&fs::read(env!("CARGO_BIN_EXE_vuln-fuzz-agent")).unwrap())
                .parse()
                .unwrap(),
            wall_timeout: Duration::from_secs(30),
            process_timeout: Duration::from_secs(5),
            cancelled: Arc::new(AtomicBool::new(false)),
        },
    )
    .unwrap();
    let initial_snapshot_id = bootstrap_run.result.state_nodes[0].snapshot_id.clone();
    let initial_tag = "vf-episode-0000000000000001-step-0000000000000001";
    let snapshot_image = directory.0.join("snapshot.qcow2");
    bootstrap.export_disk_image(&snapshot_image).unwrap();
    bootstrap.finish().unwrap();

    let mut scenario = bootstrap_scenario.clone();
    scenario.vm.initial_snapshot_id = initial_snapshot_id;
    scenario.actions = vec![Action::SpawnProcess {
        action_id: "spawn".into(),
        process_ref: "main".into(),
        argv_hex: vec![HexBytes::from(guest_target.as_bytes().to_vec())],
        cwd: "/tmp/vf-work".into(),
    }];
    if !matches!(fixture.as_str(), "time_bomb" | "benign_uncovered") {
        scenario.actions.push(Action::WriteStdin {
            action_id: "stdin".into(),
            process_ref: "main".into(),
            data_hex: HexBytes::from(vec![0]),
            close_after: true,
        });
    }
    scenario.actions.extend([
        Action::Checkpoint {
            action_id: "mid".into(),
            label: "mid".into(),
        },
        Action::WriteFile {
            action_id: "suffix".into(),
            path: "/tmp/vf-work/suffix".into(),
            data_hex: HexBytes::from(b"restored-suffix".to_vec()),
            mode: 0o600,
        },
    ]);
    scenario.refresh_scenario_id().unwrap();
    let mut manifest = manifest();
    manifest.vm_image_id = scenario.vm.image_id.clone();
    manifest.initial_snapshot_id = scenario.vm.initial_snapshot_id.clone();
    manifest.target_binary_id = cfg.model().binary_id.clone();
    manifest.initial_scenario_id = scenario.scenario_id.clone();
    manifest.analysis_revisions = vec![cfg.model().analysis_revision.clone()];
    manifest.config.vm_profile = scenario.vm.profile.clone();
    manifest.qemu_sha256 = digest(&fs::read(&qemu).unwrap()).parse().unwrap();
    manifest.agent_sha256 = digest(&fs::read(env!("CARGO_BIN_EXE_vuln-fuzz-agent")).unwrap())
        .parse()
        .unwrap();
    let scenario_path = directory.0.join("vm-scenario.json");
    let analysis_path = directory.0.join("vm-analysis.json");
    let manifest_path = directory.0.join("vm-manifest.json");
    fs::write(&scenario_path, scenario.to_json().unwrap()).unwrap();
    fs::write(&analysis_path, cfg.model().to_json().unwrap()).unwrap();
    fs::write(&manifest_path, manifest.to_json().unwrap()).unwrap();
    let coverage = directory.0.join("coverage.so");
    let built = Command::new("scripts/build-coverage-plugin.sh")
        .arg(&coverage)
        .output()
        .unwrap();
    assert!(built.status.success());
    let root = directory.0.join("vm-run");
    let output = Command::new(binary())
        .current_dir("/")
        .args(["run", "--scenario"])
        .arg(&scenario_path)
        .args(["--analysis"])
        .arg(&analysis_path)
        .args(["--manifest"])
        .arg(&manifest_path)
        .args(["--episode-id", "episode-0000000000000010", "--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--qemu-img"])
        .arg(&qemu_img)
        .args(["--kernel"])
        .arg(&kernel)
        .args(["--initramfs"])
        .arg(&initramfs)
        .args(["--image"])
        .arg(&snapshot_image)
        .args(["--restore-snapshot", initial_tag, "--coverage-plugin"])
        .arg(&coverage)
        .args(["--target-elf"])
        .arg(&target)
        .args(["--rtc-base", rtc_base, "--timeout-ms", timeout_ms.as_str()])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let store = RunStore::open(&root).unwrap();
    let original = store
        .load_episode(&"episode-0000000000000010".parse().unwrap())
        .unwrap();
    assert!(original.steps[0].coverage.is_some());
    if !root
        .join("episodes/episode-0000000000000010/checkpoints.qcow2")
        .is_file()
    {
        eprintln!(
            "production run outcome={:?}; errors={:?}; state_nodes={:?}",
            original.outcome, original.errors, original.state_nodes
        );
    }
    assert!(
        root.join("episodes/episode-0000000000000010/checkpoints.qcow2")
            .is_file()
    );

    let max_probes = std::env::var("VF_TEST_DISCOVERY_PROBES")
        .ok()
        .map(|value| value.parse::<usize>().unwrap())
        .unwrap_or(1);
    assert!((1..=64).contains(&max_probes));
    let max_probes_text = max_probes.to_string();
    let discovery = Command::new(binary())
        .current_dir("/")
        .args(["discover", "--scenario"])
        .arg(&scenario_path)
        .args(["--analysis"])
        .arg(&analysis_path)
        .args([
            "--episode-id",
            "episode-0000000000000100",
            "--max-probes",
            max_probes_text.as_str(),
        ])
        .args(["--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--qemu-img"])
        .arg(&qemu_img)
        .args(["--kernel"])
        .arg(&kernel)
        .args(["--initramfs"])
        .arg(&initramfs)
        .args(["--image"])
        .arg(&snapshot_image)
        .args(["--restore-snapshot", initial_tag, "--coverage-plugin"])
        .arg(&coverage)
        .args(["--target-elf"])
        .arg(&target)
        .args(["--rtc-base", rtc_base, "--timeout-ms", timeout_ms.as_str()])
        .output()
        .unwrap();
    assert!(
        discovery.status.success(),
        "{}",
        String::from_utf8_lossy(&discovery.stderr)
    );
    let discovery_report: DiscoveryReport = serde_json::from_slice(&discovery.stdout).unwrap();
    if let Some(path) = std::env::var_os("VF_TEST_DISCOVERY_REPORT") {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .unwrap()
            .write_all(&serde_json::to_vec_pretty(&discovery_report).unwrap())
            .unwrap();
    }
    assert!((1..=max_probes).contains(&discovery_report.probes_executed));
    for error in &discovery_report.errors {
        assert!(
            max_probes < 31 && error.ends_with("probe budget exhausted"),
            "unexpected discovery error: {error}"
        );
    }
    if fixture == "time_bomb" && max_probes >= 29 {
        assert!(
            discovery_report.hints.iter().any(|hint| {
                hint.kind == InterfaceKind::Clock
                    && hint.confidence == HintConfidence::Confirmed
                    && hint.actions.iter().any(|action| {
                        matches!(action, Action::AdvanceClock { delta_ns, .. } if *delta_ns == HexU64(24 * 60 * 60 * 1_000_000_000))
                    })
            }),
            "{:?}",
            discovery_report.hints
        );
    }
    assert!(!discovery_report.observations[0].covered_blocks.is_empty());
    store
        .load_episode(&"episode-0000000000000100".parse().unwrap())
        .unwrap();
    assert!(root.join("discovery.json").exists());

    let replay = Command::new(binary())
        .current_dir("/")
        .args(["replay", "--episode-id", "episode-0000000000000010"])
        .args([
            "--replay-episode-id",
            "episode-0000000000000011",
            "--analysis",
        ])
        .arg(&analysis_path)
        .args(["--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--qemu-img"])
        .arg(&qemu_img)
        .args(["--kernel"])
        .arg(&kernel)
        .args(["--initramfs"])
        .arg(&initramfs)
        .args(["--image"])
        .arg(&snapshot_image)
        .args(["--restore-snapshot", initial_tag, "--coverage-plugin"])
        .arg(&coverage)
        .args(["--target-elf"])
        .arg(&target)
        .args(["--rtc-base", rtc_base, "--timeout-ms", timeout_ms.as_str()])
        .output()
        .unwrap();
    if !replay.status.success() {
        eprintln!(
            "replay stderr:\n{}",
            String::from_utf8_lossy(&replay.stderr)
        );
        for id in ["episode-0000000000000010", "episode-0000000000000011"] {
            let Ok(episode) = store.load_episode(&id.parse().unwrap()) else {
                eprintln!("{id} was not persisted");
                continue;
            };
            for step in &episode.steps {
                eprintln!(
                    "{id} action {} outcome={:?} mapping={:?} coverage={:?} errors={:?}",
                    step.action_index, step.outcome, step.mapping, step.coverage, step.errors
                );
                for effect in &step.effects {
                    eprintln!(
                        "{id} effect kind={:?} attribution={:?} data={:?} digest={:?}",
                        effect.kind, effect.attribution, effect.data_hex, effect.digest
                    );
                }
            }
        }
    }
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    let replayed = store
        .load_episode(&"episode-0000000000000011".parse().unwrap())
        .unwrap();
    replayed.validate_against(&scenario, cfg.model()).unwrap();
    assert!(replayed.steps[0].coverage.is_some());

    let end_action_text = scenario.actions.len().to_string();
    let accelerated = Command::new(binary())
        .current_dir("/")
        .args(["replay", "--episode-id", "episode-0000000000000010"])
        .args([
            "--replay-episode-id",
            "episode-0000000000000012",
            "--analysis",
        ])
        .arg(&analysis_path)
        .args(["--state"])
        .arg(original.state_nodes[0].state_id.as_str())
        .args(["--end-action", end_action_text.as_str(), "--run-dir"])
        .arg(&root)
        .args(["--qemu"])
        .arg(&qemu)
        .args(["--qemu-img"])
        .arg(&qemu_img)
        .args(["--kernel"])
        .arg(&kernel)
        .args(["--initramfs"])
        .arg(&initramfs)
        .args(["--image"])
        .arg(&snapshot_image)
        .args(["--restore-snapshot", initial_tag, "--coverage-plugin"])
        .arg(&coverage)
        .args(["--target-elf"])
        .arg(&target)
        .args(["--rtc-base", rtc_base, "--timeout-ms", timeout_ms.as_str()])
        .output()
        .unwrap();
    assert!(
        accelerated.status.success(),
        "{}",
        String::from_utf8_lossy(&accelerated.stderr)
    );
    let accelerated = store
        .load_episode(&"episode-0000000000000012".parse().unwrap())
        .unwrap();
    accelerated
        .validate_against(&scenario, cfg.model())
        .unwrap();
    assert_eq!(accelerated.steps.len(), 1);
    assert_eq!(
        accelerated.steps[0].action_index,
        scenario.actions.len() - 1
    );
    assert_eq!(accelerated.steps[0].action_id, "suffix");
}

#[test]
fn replay_state_rejects_missing_checkpoint_artifact_before_vm_start() {
    let directory = temp();
    let root = directory.0.join("run");
    let store = RunStore::create(&root, &manifest()).unwrap();
    let episode = EpisodeResult::from_json(include_str!(
        "../docs/contracts/examples/episode-result.json"
    ))
    .unwrap();
    store
        .save_episode(&scenario(), &analysis(), &episode)
        .unwrap();
    let analysis_path = directory.0.join("analysis.json");
    fs::write(&analysis_path, analysis().to_json().unwrap()).unwrap();
    let output = Command::new(binary())
        .args(["replay", "--episode-id", "episode-0000000000000001"])
        .args([
            "--replay-episode-id",
            "episode-0000000000000002",
            "--analysis",
        ])
        .arg(&analysis_path)
        .args([
            "--state",
            episode.state_nodes[0].state_id.as_str(),
            "--end-action",
            "6",
        ])
        .args(["--run-dir"])
        .arg(&root)
        .args(["--qemu", "/bin/false", "--qemu-img", "/bin/false"])
        .args([
            "--kernel",
            "/missing/kernel",
            "--initramfs",
            "/missing/initramfs",
        ])
        .args([
            "--image",
            "/missing/image",
            "--rtc-base",
            "2033-05-18T03:33:20",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("checkpoint artifact is missing"));
    assert!(!stderr.contains("panicked"));
}

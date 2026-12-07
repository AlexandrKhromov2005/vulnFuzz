use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    backend::qemu_user::QemuUserBackend,
    dynamic_cfg::DynamicCfg,
    episode::EpisodeConfig,
    loader::vF_load,
    model::{
        Action, ContractArtifact, EffectKind, EmbeddedCoverageSnapshot, HexBytes, HexU64,
        StepOutcome, Target, TestCase, VmConfig,
    },
    runner::run_episode,
    symbolic::stdin_guest_sources,
    trace::TraceRecord,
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
        "vulnFuzz-user-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&path).unwrap();
    TempDir(path)
}
fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}
fn make_scenario(target: &str, actions: Vec<Action>) -> TestCase {
    let mut scenario = TestCase {
        schema_version: "vulnFuzz/v2".into(),
        artifact: TestCase::ARTIFACT.into(),
        scenario_id: digest(b"placeholder").parse().unwrap(),
        vm: VmConfig {
            image_id: digest(b"image").parse().unwrap(),
            initial_snapshot_id: digest(b"initial").parse().unwrap(),
            profile: "user".into(),
            machine: "none".into(),
            cpu: "qemu64".into(),
            memory_bytes: 128 * 1024 * 1024,
            initial_clock_ns: HexU64(0),
            devices: Vec::new(),
        },
        target: Target {
            path: target.into(),
            binary_id: None,
        },
        actions,
    };
    scenario.refresh_scenario_id().unwrap();
    scenario
}
fn spawn() -> Action {
    Action::SpawnProcess {
        action_id: "spawn".into(),
        process_ref: "main".into(),
        argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
        cwd: "/tmp/vf-work".into(),
    }
}
fn config() -> EpisodeConfig {
    EpisodeConfig {
        episode_id: "episode-0000000000000001".parse().unwrap(),
        qemu_sha256: digest(b"qemu").parse().unwrap(),
        agent_sha256: digest(b"agent").parse().unwrap(),
        wall_timeout: Duration::from_secs(5),
        process_timeout: Duration::from_secs(2),
        cancelled: Arc::new(AtomicBool::new(false)),
    }
}
fn backend(workspace: &PathBuf, target: &str) -> QemuUserBackend {
    QemuUserBackend::new("build/qemu/qemu-x86_64", target, workspace).unwrap()
}

#[test]
fn qemu_user_executes_binary_stdin_and_environment_with_common_episode_contract() {
    let directory = temp();
    let input = [0, 0xff, b'V', b'F'];
    let scenario = make_scenario(
        "/bin/cat",
        vec![
            spawn(),
            Action::WriteStdin {
                action_id: "stdin".into(),
                process_ref: "main".into(),
                data_hex: HexBytes::from(input.to_vec()),
                close_after: true,
            },
        ],
    );
    let run = run_episode(
        &mut backend(&directory.0.join("cat"), "/bin/cat"),
        &scenario,
        &config(),
    )
    .unwrap();
    assert_eq!(run.result.outcome, StepOutcome::Completed);
    let stdout = run.result.steps[0]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stdout)
        .unwrap();
    assert_eq!(stdout.data_hex.as_ref().unwrap().as_bytes(), input);

    let env_scenario = make_scenario(
        "/usr/bin/env",
        vec![
            Action::SetEnv {
                action_id: "env".into(),
                name: "VF_BINARY_ENV".into(),
                value_hex: HexBytes::from(b"value".to_vec()),
            },
            spawn(),
        ],
    );
    let run = run_episode(
        &mut backend(&directory.0.join("env"), "/usr/bin/env"),
        &env_scenario,
        &config(),
    )
    .unwrap();
    let stdout = run.result.steps[1]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stdout)
        .unwrap();
    assert!(
        stdout
            .data_hex
            .as_ref()
            .unwrap()
            .as_bytes()
            .windows(b"VF_BINARY_ENV=value".len())
            .any(|window| window == b"VF_BINARY_ENV=value")
    );

    let file_input = [0, 0xff, b'F', b'I', b'L', b'E'];
    let file_scenario = make_scenario(
        "/bin/cat",
        vec![
            Action::WriteFile {
                action_id: "file".into(),
                path: "/tmp/vf-work/input".into(),
                data_hex: HexBytes::from(file_input.to_vec()),
                mode: 0o600,
            },
            Action::SpawnProcess {
                action_id: "spawn-file".into(),
                process_ref: "main".into(),
                argv_hex: vec![
                    HexBytes::from(b"/bin/cat".to_vec()),
                    HexBytes::from(b"/tmp/vf-work/input".to_vec()),
                ],
                cwd: "/tmp/vf-work/nested".into(),
            },
        ],
    );
    let run = run_episode(
        &mut backend(&directory.0.join("file"), "/bin/cat"),
        &file_scenario,
        &config(),
    )
    .unwrap();
    assert_eq!(run.result.outcome, StepOutcome::Completed);
    let stdout = run.result.steps[1]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stdout)
        .unwrap();
    assert_eq!(stdout.data_hex.as_ref().unwrap().as_bytes(), file_input);

    let missing_scenario = make_scenario(
        "/bin/cat",
        vec![Action::SpawnProcess {
            action_id: "spawn-missing".into(),
            process_ref: "main".into(),
            argv_hex: vec![
                HexBytes::from(b"/bin/cat".to_vec()),
                HexBytes::from(b"/tmp/vf-work/missing".to_vec()),
            ],
            cwd: "/tmp/vf-work".into(),
        }],
    );
    let missing_workspace = directory.0.join("missing");
    let run = run_episode(
        &mut backend(&missing_workspace, "/bin/cat"),
        &missing_scenario,
        &config(),
    )
    .unwrap();
    let stderr = run.result.steps[0]
        .effects
        .iter()
        .find(|effect| effect.kind == EffectKind::Stderr)
        .unwrap()
        .data_hex
        .as_ref()
        .unwrap()
        .as_bytes();
    assert!(
        stderr
            .windows(b"/tmp/vf-work/missing".len())
            .any(|window| { window == b"/tmp/vf-work/missing" })
    );
    assert!(
        !stderr
            .windows(missing_workspace.as_os_str().as_encoded_bytes().len())
            .any(|window| window == missing_workspace.as_os_str().as_encoded_bytes())
    );
}

#[test]
fn qemu_user_rejects_system_actions_and_workspace_escapes() {
    let directory = temp();
    let scenario = make_scenario(
        "/bin/cat",
        vec![Action::AdvanceClock {
            action_id: "clock".into(),
            delta_ns: HexU64(1),
        }],
    );
    assert!(
        run_episode(
            &mut backend(&directory.0.join("clock"), "/bin/cat"),
            &scenario,
            &config()
        )
        .is_err()
    );
    let traversal = make_scenario(
        "/bin/cat",
        vec![Action::WriteFile {
            action_id: "file".into(),
            path: "/tmp/vf-work/../escape".into(),
            data_hex: vec![1].into(),
            mode: 0o600,
        }],
    );
    assert!(traversal.validate().is_err());
    let link_scenario = make_scenario(
        "/bin/cat",
        vec![Action::WriteFile {
            action_id: "file".into(),
            path: "/tmp/vf-work/link".into(),
            data_hex: vec![1].into(),
            mode: 0o600,
        }],
    );
    let workspace = directory.0.join("links");
    fs::create_dir(&workspace).unwrap();
    std::os::unix::fs::symlink("/tmp/vuln-fuzz-user-escape", workspace.join("link")).unwrap();
    let run = run_episode(
        &mut backend(&workspace, "/bin/cat"),
        &link_scenario,
        &config(),
    )
    .unwrap();
    assert_ne!(run.result.outcome, StepOutcome::Completed);
}

#[test]
fn qemu_user_timeout_kills_and_reaps_the_target() {
    let directory = temp();
    let scenario = make_scenario("/bin/cat", vec![spawn()]);
    let mut config = config();
    config.process_timeout = Duration::from_millis(20);
    let run = run_episode(
        &mut backend(&directory.0.join("timeout"), "/bin/cat"),
        &scenario,
        &config,
    )
    .unwrap();
    assert_eq!(run.result.outcome, StepOutcome::TimedOut);
    assert!(
        run.result.steps[0]
            .effects
            .iter()
            .any(|effect| effect.kind == EffectKind::Signal)
    );
}

#[test]
fn user_execution_log_and_proc_maps_normalize_pie_and_non_pie_coverage() {
    let directory = temp();
    let plugin = PathBuf::from("target").join(format!("vf18-user-trace-{}.so", std::process::id()));
    assert!(!plugin.exists());
    let built = std::process::Command::new("scripts/build-trace-plugin.sh")
        .arg(&plugin)
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    for (pie, stripped) in [(false, false), (false, true), (true, false), (true, true)] {
        let target = directory.0.join(format!(
            "{}-{}",
            if pie { "pie" } else { "exec" },
            if stripped { "stripped" } else { "debug" }
        ));
        let source = directory.0.join("reader.c");
        fs::write(
            &source,
            "#include <unistd.h>\nint main(void){char b[8];return read(0,b,8)<0;}\n",
        )
        .unwrap();
        let mut compiler = std::process::Command::new("cc");
        compiler
            .args(if pie {
                ["-fPIE", "-pie"]
            } else {
                ["-fno-pie", "-no-pie"]
            })
            .arg(&source)
            .arg("-o")
            .arg(&target);
        if stripped {
            compiler.arg("-s");
        }
        let output = compiler.output().unwrap();
        assert!(output.status.success());
        let image = vF_load(&target).unwrap();
        let binary_id = digest(&fs::read(&target).unwrap()).parse().unwrap();
        let cfg = DynamicCfg::new(&image, binary_id).unwrap();
        let mut scenario = make_scenario(
            target.to_str().unwrap(),
            vec![
                spawn(),
                Action::WriteStdin {
                    action_id: "stdin".into(),
                    process_ref: "main".into(),
                    data_hex: vec![1, 2, 3].into(),
                    close_after: true,
                },
            ],
        );
        scenario.target.binary_id = Some(cfg.model().binary_id.clone());
        scenario.refresh_scenario_id().unwrap();
        let mut backend = backend(
            &directory.0.join(format!("coverage-{pie}-{stripped}")),
            target.to_str().unwrap(),
        );
        backend.enable_execution_logging();
        backend.enable_execution_trace(&plugin).unwrap();
        let mut run = run_episode(&mut backend, &scenario, &config()).unwrap();
        let (mapping, snapshot) = backend
            .normalized_coverage(
                "main",
                cfg.model(),
                &run.result.episode_id,
                &"step-0000000000000001".parse().unwrap(),
            )
            .unwrap_or_else(|error| {
                panic!(
                    "coverage normalization failed for pie={pie}, stripped={stripped}: {error}; outcome={:?}; episode_errors={:?}",
                    run.result.outcome, run.result.errors
                )
            });
        assert_ne!(snapshot.quality, vulnFuzz::model::Quality::Invalid);
        assert!(!snapshot.covered_blocks.is_empty());
        if pie {
            assert_ne!(mapping.load_bias.0, 0);
        } else {
            assert_eq!(mapping.load_bias.0, 0);
        }
        let (trace_mapping, trace) = backend
            .execution_trace(
                "main",
                cfg.model(),
                &run.result.episode_id,
                &"step-0000000000000001".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(trace_mapping, mapping);
        assert_eq!(trace.quality, vulnFuzz::model::Quality::Complete);
        assert!(
            trace
                .records
                .iter()
                .any(|record| matches!(record, TraceRecord::Instruction { .. }))
        );
        assert!(
            trace
                .records
                .iter()
                .any(|record| matches!(record, TraceRecord::Memory { .. }))
        );
        assert!(
            trace
                .records
                .iter()
                .any(|record| matches!(record, TraceRecord::Input { .. }))
        );
        let sources = stdin_guest_sources(&scenario, &trace_mapping, &trace).unwrap();
        assert_eq!(sources.len(), 1);
        assert_eq!(sources[0].source_id.offset, 0);
        assert_eq!(sources[0].source_id.length, 3);
        run.result.steps[0].mapping = Some(mapping);
        run.result.steps[0].coverage = Some(EmbeddedCoverageSnapshot {
            episode_id: snapshot.episode_id.clone(),
            step_id: snapshot.step_id.clone(),
            binary_id: snapshot.binary_id.clone(),
            mapping_id: snapshot.mapping_id.clone(),
            analysis_revision: snapshot.analysis_revision.clone(),
            covered_blocks: snapshot.covered_blocks.clone(),
            unmapped_guest_vas: snapshot.unmapped_guest_vas.clone(),
            unknown_overflow: snapshot.unknown_overflow,
            quality: snapshot.quality,
            errors: snapshot.errors.clone(),
        });
        run.result.validate_against(&scenario, cfg.model()).unwrap();

        let log = directory
            .0
            .join(format!("coverage-{pie}-{stripped}"))
            .join("exec-1.log");
        fs::write(&log, "not a trace record\n").unwrap();
        let (_, invalid) = backend
            .normalized_coverage(
                "main",
                cfg.model(),
                &run.result.episode_id,
                &"step-0000000000000001".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(invalid.quality, vulnFuzz::model::Quality::Invalid);
        let log = fs::OpenOptions::new().write(true).open(&log).unwrap();
        log.set_len(64 * 1024 * 1024 + 1).unwrap();
        let (_, overflow) = backend
            .normalized_coverage(
                "main",
                cfg.model(),
                &run.result.episode_id,
                &"step-0000000000000001".parse().unwrap(),
            )
            .unwrap();
        assert_eq!(overflow.quality, vulnFuzz::model::Quality::Partial);
        assert!(overflow.unknown_overflow);
    }
    fs::remove_file(plugin).unwrap();
}

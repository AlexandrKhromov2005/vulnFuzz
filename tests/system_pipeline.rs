use std::{collections::BTreeMap, fs, path::Path, time::Duration};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{CapturedOutput, ProcessMapping, ProcessObservation, ProcessStatus, QemuAgentConfig},
    backend::qemu_system::QemuSystemVmConfig,
    coverage::{ExecutionObservation, ParsedCoverageStream},
    loader::{CodeImage, vF_load},
    model::{
        Action, AnalysisModel, AnalyzerIdentity, AnalyzerParameters, Backend, BinaryId, Block,
        BlockId, BlockSource, Confidence, ContractArtifact, EpisodeResult, ExecutableRange,
        HexBytes, HexU64, ProcessIdentity, Quality, SCHEMA_VERSION, Sha256 as DigestId,
        StepOutcome, StepResult, Target, TestCase, VmConfig,
    },
    system_pipeline::{QemuSystemExecutor, SpawnCoverage, attach_system_coverage},
};

fn digest(bytes: &[u8]) -> String {
    let encoded = Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn model(image: &CodeImage, binary_id: BinaryId) -> AnalysisModel {
    let mut model = AnalysisModel {
        schema_version: SCHEMA_VERSION.to_owned(),
        artifact: AnalysisModel::ARTIFACT.to_owned(),
        binary_id: binary_id.clone(),
        analysis_revision: digest(b"placeholder").parse().unwrap(),
        analyzer: AnalyzerIdentity {
            name: "test".into(),
            version: "1".into(),
        },
        parameters: AnalyzerParameters {
            isa: "x86_64".into(),
            static_recursive_descent: true,
            dynamic_block_validation: true,
        },
        executable_ranges: image
            .executable_ranges()
            .iter()
            .filter(|range| !range.bytes.is_empty())
            .map(|range| ExecutableRange {
                start_elf_va: HexU64(range.address),
                end_elf_va: HexU64(range.address + range.bytes.len() as u64),
                file_offset: HexU64(range.file_offset),
                file_size: HexU64(range.bytes.len() as u64),
                memory_size: HexU64(range.memory_size),
            })
            .collect(),
        blocks: vec![Block {
            id: BlockId {
                binary_id,
                start_elf_va: HexU64(image.entry()),
            },
            end_elf_va: HexU64(image.entry() + 1),
            instruction_start_elf_vas: vec![HexU64(image.entry())],
            confidence: Confidence::Validated,
            source: BlockSource::Dynamic,
        }],
        edges: Vec::new(),
        unknown_regions: Vec::new(),
    };
    model.refresh_analysis_revision().unwrap();
    model
}

fn captured() -> CapturedOutput {
    CapturedOutput {
        data_hex: Vec::new().into(),
        digest: digest(b"").parse::<DigestId>().unwrap(),
        total_bytes: 0,
        truncated: false,
        complete: true,
        error: None,
    }
}

fn process(image: &CodeImage, binary_id: &BinaryId, bias: u64) -> ProcessObservation {
    let mut mappings = BTreeMap::new();
    for range in image
        .executable_ranges()
        .iter()
        .filter(|range| !range.bytes.is_empty())
    {
        let start = (bias + range.address) & !0xfff;
        let end = (bias + range.address + range.memory_size + 0xfff) & !0xfff;
        mappings.entry((start, end)).or_insert(ProcessMapping {
            guest_start: HexU64(start),
            guest_end: HexU64(end),
            permissions: "r-xp".into(),
            offset: HexU64(range.file_offset & !0xfff),
            device: "00:01".into(),
            inode: 42,
            path_hex: Some(HexBytes::from(b"/opt/target".to_vec())),
        });
    }
    ProcessObservation {
        process_ref: "main".into(),
        identity: ProcessIdentity {
            pid: 42,
            start_generation: 1,
            tgid: Some(42),
        },
        status: ProcessStatus::Exited { code: 0 },
        executable_sha256: binary_id.as_str().parse().unwrap(),
        mappings: mappings.into_values().collect(),
        stdout: captured(),
        stderr: captured(),
    }
}

#[test]
fn pipeline_attaches_normalized_coverage_to_the_spawn_step() {
    let path = Path::new("/bin/true");
    let image = vF_load(path).unwrap();
    let binary_id: BinaryId = digest(&fs::read(path).unwrap()).parse().unwrap();
    let model = model(&image, binary_id.clone());
    let mut scenario = TestCase {
        schema_version: SCHEMA_VERSION.into(),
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
            binary_id: Some(binary_id),
        },
        actions: vec![Action::SpawnProcess {
            action_id: "spawn".into(),
            process_ref: "main".into(),
            argv_hex: vec![HexBytes::from(b"/opt/target".to_vec())],
            cwd: "/tmp/vf-work".into(),
        }],
    };
    scenario.refresh_scenario_id().unwrap();
    let mut episode = EpisodeResult {
        schema_version: SCHEMA_VERSION.into(),
        artifact: EpisodeResult::ARTIFACT.into(),
        episode_id: "episode-0000000000000001".parse().unwrap(),
        scenario_id: scenario.scenario_id.clone(),
        backend: Backend::QemuSystem,
        qemu_sha256: digest(b"qemu").parse().unwrap(),
        agent_sha256: digest(b"agent").parse().unwrap(),
        outcome: StepOutcome::Exited(0),
        steps: vec![StepResult {
            step_id: "step-0000000000000001".parse().unwrap(),
            action_index: 0,
            action_id: "spawn".into(),
            duration_ms: 0,
            process_created: Some(true),
            outcome: StepOutcome::Exited(0),
            coverage: None,
            mapping: None,
            effects: Vec::new(),
            errors: Vec::new(),
        }],
        state_nodes: Vec::new(),
        errors: Vec::new(),
    };
    let bias = 0x5555_4000;
    let process = process(&image, &model.binary_id, bias);
    let mut bytes = [0; 16];
    let expected = image.read_va(image.entry(), 1).unwrap();
    bytes[0] = expected[0];
    let stream = ParsedCoverageStream {
        observations: vec![ExecutionObservation {
            pc: HexU64(bias + image.entry()),
            cr3: HexU64(0x1000),
            instruction_len: 1,
            instruction_bytes: bytes,
        }],
        unknown_overflow: false,
        quality: Quality::Complete,
        errors: Vec::new(),
    };
    let count = attach_system_coverage(
        &image,
        &scenario,
        &model,
        &mut episode,
        &stream,
        &[SpawnCoverage {
            action_index: 0,
            step_id: "step-0000000000000001".parse().unwrap(),
            process,
        }],
    )
    .unwrap();
    assert_eq!(count, 1);
    let step = &episode.steps[0];
    assert_eq!(
        step.coverage.as_ref().unwrap().covered_blocks,
        [model.blocks[0].id.clone()]
    );
    assert_eq!(
        step.mapping.as_ref().unwrap().address_space.cr3,
        HexU64(0x1000)
    );
    episode.validate_against(&scenario, &model).unwrap();
}

#[test]
fn system_executor_rejects_a_zero_timeout_before_starting_a_vm() {
    let config = QemuSystemVmConfig {
        qemu: "unused-qemu".into(),
        qemu_img: "unused-qemu-img".into(),
        kernel: "unused-kernel".into(),
        initramfs: "unused-initramfs".into(),
        source_image: "unused-image".into(),
        work_directory: "unused-work".into(),
        restore_snapshot: None,
        coverage_plugin: None,
        coverage_output: None,
        trace: None,
        diagnostics_output: None,
        machine: "pc".into(),
        cpu: "qemu64".into(),
        memory_mb: 128,
        rtc_base: "2000-01-01T00:00:00".into(),
        agent: QemuAgentConfig {
            vmstate_device: "disk0".into(),
            writable_devices: vec!["disk0".into()],
            snapshot_timeout: Duration::from_secs(1),
        },
        startup_timeout: Duration::from_secs(1),
        io_timeout: Duration::from_secs(1),
        shutdown_timeout: Duration::from_secs(1),
    };
    let error = QemuSystemExecutor::new(
        config,
        "/bin/true",
        "unused-coverage",
        None,
        Duration::ZERO,
        digest(b"qemu").parse().unwrap(),
        digest(b"agent").parse().unwrap(),
    )
    .unwrap_err();
    assert!(error.to_string().contains("timeout must be positive"));
}

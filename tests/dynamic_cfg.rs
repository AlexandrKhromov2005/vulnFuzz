use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    coverage::{CoverageRequest, ExecutionObservation, ParsedCoverageStream, normalize_coverage},
    disasm::vF_disasm_raw_bytes,
    dynamic_cfg::{CoverageComparison, DynamicCfg, DynamicCfgError, compare_coverage},
    loader::{CodeImage, vF_load},
    model::{
        AddressSpaceIdentity, AnalysisModel, BinaryId, BlockId, BlockSource, Confidence,
        ContractArtifact, CoverageSnapshot, EdgeKind, EpisodeId, GuestRange, HexU64, MappingRecord,
        ProcessIdentity, Quality, SCHEMA_VERSION, StepId, UnknownReason,
    },
};

const BASE: u64 = 0x401000;
const BIAS: u64 = 0x5555_4000;
const CR3: u64 = 0x1a2b_3000;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "vulnFuzz-dynamic-cfg-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn put16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn fixture(code: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x100);
    let mut bytes = vec![0; 0x300];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put16(&mut bytes, 16, 2);
    put16(&mut bytes, 18, 62);
    put32(&mut bytes, 20, 1);
    put64(&mut bytes, 24, BASE);
    put64(&mut bytes, 32, 64);
    put16(&mut bytes, 52, 64);
    put16(&mut bytes, 54, 56);
    put16(&mut bytes, 56, 1);
    put32(&mut bytes, 64, 1);
    put32(&mut bytes, 68, 5);
    put64(&mut bytes, 72, 0x200);
    put64(&mut bytes, 80, BASE);
    put64(&mut bytes, 96, code.len() as u64);
    put64(&mut bytes, 104, code.len() as u64);
    put64(&mut bytes, 112, 0x100);
    bytes[0x200..0x200 + code.len()].copy_from_slice(code);
    bytes
}

fn load(code: &[u8]) -> (TempDir, PathBuf, CodeImage, BinaryId) {
    let directory = TempDir::new();
    let path = directory.0.join("fixture.elf");
    let bytes = fixture(code);
    fs::write(&path, &bytes).unwrap();
    let image = vF_load(&path).unwrap();
    let binary_id = digest(&bytes);
    (directory, path, image, binary_id)
}

fn digest(bytes: &[u8]) -> BinaryId {
    let digest = Sha256::digest(bytes);
    let encoded = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}").parse().unwrap()
}

fn mapping(image: &CodeImage, binary_id: &BinaryId, bias: u64) -> MappingRecord {
    let executable_ranges = image
        .executable_ranges()
        .iter()
        .filter(|section| !section.bytes.is_empty())
        .map(|section| GuestRange {
            guest_start: HexU64(bias + section.address),
            guest_end: HexU64(bias + section.address + section.bytes.len() as u64),
        })
        .collect::<Vec<_>>();
    MappingRecord {
        mapping_id: "map-0000000000000001".parse().unwrap(),
        binary_id: binary_id.clone(),
        load_bias: HexU64(bias),
        address_space: AddressSpaceIdentity {
            cr3: HexU64(CR3),
            generation: 1,
            asid: None,
        },
        process: ProcessIdentity {
            pid: 42,
            start_generation: 1,
            tgid: Some(42),
        },
        guest_start: executable_ranges.first().unwrap().guest_start,
        guest_end: executable_ranges.last().unwrap().guest_end,
        executable_ranges,
        first_seen_step: "step-0000000000000001".parse().unwrap(),
        last_seen_step: None,
        source: "test execution mapping".to_owned(),
        verification: vec!["execution_bytes".to_owned()],
    }
}

fn execution(image: &CodeImage, bias: u64, elf_va: u64, cr3: u64) -> ExecutionObservation {
    let available = image
        .executable_ranges()
        .iter()
        .find(|section| {
            elf_va >= section.address && elf_va < section.address + section.bytes.len() as u64
        })
        .map(|section| (section.address + section.bytes.len() as u64 - elf_va).min(15) as usize)
        .unwrap();
    let decoded = vF_disasm_raw_bytes(image.read_va(elf_va, available).unwrap(), elf_va).unwrap();
    let instruction = decoded.instructions.first().unwrap();
    let mut instruction_bytes = [0; 16];
    instruction_bytes[..instruction.bytes.len()].copy_from_slice(&instruction.bytes);
    ExecutionObservation {
        pc: HexU64(bias + elf_va),
        cr3: HexU64(cr3),
        instruction_len: instruction.size,
        instruction_bytes,
    }
}

fn stream(observations: Vec<ExecutionObservation>, quality: Quality) -> ParsedCoverageStream {
    ParsedCoverageStream {
        observations,
        unknown_overflow: quality == Quality::Partial,
        quality,
        errors: Vec::new(),
    }
}

fn block(_model: &AnalysisModel, binary_id: &BinaryId, start: u64) -> BlockId {
    BlockId {
        binary_id: binary_id.clone(),
        start_elf_va: HexU64(start),
    }
}

fn snapshot(model: &AnalysisModel, covered_blocks: Vec<BlockId>) -> CoverageSnapshot {
    CoverageSnapshot {
        schema_version: SCHEMA_VERSION.to_owned(),
        artifact: CoverageSnapshot::ARTIFACT.to_owned(),
        episode_id: "episode-0000000000000001".parse().unwrap(),
        step_id: "step-0000000000000001".parse().unwrap(),
        binary_id: model.binary_id.clone(),
        mapping_id: "map-0000000000000001".parse().unwrap(),
        analysis_revision: model.analysis_revision.clone(),
        covered_blocks,
        unmapped_guest_vas: Vec::new(),
        unknown_overflow: false,
        quality: Quality::Complete,
        errors: Vec::new(),
    }
}

#[test]
fn recursive_static_cfg_does_not_require_symbols_or_decode_unreachable_data() {
    let (_directory, _path, image, binary_id) = load(&[
        0xeb, 0x02, // jmp BASE + 4
        0x0f, 0x0b, // unreachable ud2 must remain unexplored
        0x75, 0x01, // jne BASE + 7
        0x90, // nop
        0xe8, 0x01, 0, 0, 0,    // call BASE + 13
        0xc3, // continuation
        0xc3, // call target
    ]);
    let cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    let model = cfg.model();
    model.validate().unwrap();

    for address in [BASE, BASE + 4, BASE + 6, BASE + 7, BASE + 12, BASE + 13] {
        let id = block(model, &binary_id, address);
        let block = model.block(&id).unwrap_or_else(|| panic!("missing {id:?}"));
        assert_eq!(block.confidence, Confidence::Speculative);
        assert_ne!(block.source, BlockSource::Dynamic);
    }
    assert!(model.block(&block(model, &binary_id, BASE + 2)).is_none());
    assert!(model.unknown_regions.iter().any(|unknown| {
        unknown.start_elf_va == HexU64(BASE + 2)
            && unknown.end_elf_va == HexU64(BASE + 4)
            && unknown.reason == UnknownReason::Unexplored
    }));
    assert!(model.edges.iter().any(|edge| {
        edge.from == block(model, &binary_id, BASE + 4) && edge.kind == EdgeKind::Taken
    }));
    assert!(model.edges.iter().any(|edge| {
        edge.from == block(model, &binary_id, BASE + 7) && edge.kind == EdgeKind::Call
    }));
    assert!(model.edges.iter().any(|edge| {
        edge.from == block(model, &binary_id, BASE + 7) && edge.kind == EdgeKind::Continuation
    }));
}

#[test]
fn execution_observations_validate_blocks_through_pie_mapping_and_cr3() {
    let (_directory, _path, image, binary_id) = load(&[0x90, 0xc3]);
    let mapping = mapping(&image, &binary_id, BIAS);
    let mut cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    let initial_revision = cfg.model().analysis_revision.clone();
    let observations = vec![
        execution(&image, BIAS, BASE, CR3 + 0x1000),
        execution(&image, BIAS, BASE, CR3),
        execution(&image, BIAS, BASE + 1, CR3),
        ExecutionObservation {
            pc: HexU64(u64::MAX),
            cr3: HexU64(CR3),
            instruction_len: 1,
            instruction_bytes: [0; 16],
        },
    ];
    let update = cfg
        .observe(&mapping, &stream(observations, Quality::Partial))
        .unwrap();

    assert_eq!(update.previous_revision, initial_revision);
    assert_ne!(update.analysis_revision, initial_revision);
    assert_eq!(
        update.accepted_blocks,
        [
            block(cfg.model(), &binary_id, BASE),
            block(cfg.model(), &binary_id, BASE + 1),
        ]
    );
    assert!(update.rejected_pcs.is_empty());
    let validated = cfg
        .model()
        .block(&block(cfg.model(), &binary_id, BASE))
        .unwrap();
    assert_eq!(validated.confidence, Confidence::Validated);
    assert_eq!(validated.source, BlockSource::Dynamic);

    let normalized = normalize_coverage(CoverageRequest {
        episode_id: "episode-0000000000000001".parse::<EpisodeId>().unwrap(),
        step_id: "step-0000000000000001".parse::<StepId>().unwrap(),
        model: cfg.model(),
        mapping: &mapping,
        executed_pcs: &[HexU64(BIAS + BASE), HexU64(BIAS + BASE + 1)],
        quality: Quality::Complete,
        errors: Vec::new(),
        unknown_overflow: false,
    });
    assert_eq!(normalized.quality, Quality::Complete);
    assert_eq!(normalized.covered_blocks.len(), 2);
}

#[test]
fn dynamic_roots_split_static_blocks_and_order_does_not_change_the_revision() {
    let (_directory, _path, image, binary_id) = load(&[
        0xff, 0xe0, // jmp rax: indirect and unresolved statically
        0x90, // dynamically discovered nop
        0xc3, // dynamically discovered return
    ]);
    let mapping = mapping(&image, &binary_id, 0);
    let mut together = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    assert!(together.model().edges.iter().any(|edge| {
        edge.kind == EdgeKind::Unresolved
            && edge.unresolved_reason.as_deref() == Some("indirect_target_unresolved")
    }));
    let mut observations = vec![
        execution(&image, 0, BASE + 2, CR3),
        execution(&image, 0, BASE + 3, CR3),
    ];
    together
        .observe(&mapping, &stream(observations.clone(), Quality::Complete))
        .unwrap();

    let mut sequential = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    observations.reverse();
    for observation in observations {
        sequential
            .observe(&mapping, &stream(vec![observation], Quality::Complete))
            .unwrap();
    }
    assert_eq!(together.model(), sequential.model());
    assert_eq!(
        together.model().analysis_revision,
        sequential.model().analysis_revision
    );
    for address in [BASE, BASE + 2, BASE + 3] {
        assert!(
            together
                .model()
                .block(&block(together.model(), &binary_id, address))
                .is_some()
        );
    }
}

#[test]
fn conflicting_dynamic_boundaries_become_unknown_instead_of_a_fabricated_block() {
    let (_directory, _path, image, binary_id) = load(&[
        0x48, 0x90, // two-byte xchg when decoded at entry
        0xc3,
    ]);
    let mapping = mapping(&image, &binary_id, 0);
    let mut cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    assert!(
        cfg.model()
            .block(&block(cfg.model(), &binary_id, BASE))
            .is_some()
    );

    let update = cfg
        .observe(
            &mapping,
            &stream(vec![execution(&image, 0, BASE + 1, CR3)], Quality::Complete),
        )
        .unwrap();

    assert_eq!(
        update.accepted_blocks,
        [block(cfg.model(), &binary_id, BASE + 1)]
    );
    assert!(
        cfg.model()
            .block(&block(cfg.model(), &binary_id, BASE))
            .is_none()
    );
    assert!(cfg.model().unknown_regions.iter().any(|unknown| {
        unknown.reason == UnknownReason::ConflictingBoundaries
            && unknown.start_elf_va == HexU64(BASE)
            && unknown.end_elf_va == HexU64(BASE + 2)
    }));
    cfg.model().validate().unwrap();
}

#[test]
fn invalid_suffix_is_preserved_without_an_instruction_or_block() {
    let (_directory, _path, image, binary_id) = load(&[0x90, 0x0f]);
    let cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    let model = cfg.model();
    let entry = model.block(&block(model, &binary_id, BASE)).unwrap();
    assert_eq!(entry.instruction_start_elf_vas, [HexU64(BASE)]);
    assert!(model.block(&block(model, &binary_id, BASE + 1)).is_none());
    assert!(model.unknown_regions.iter().any(|unknown| {
        unknown.start_elf_va == HexU64(BASE + 1)
            && unknown.end_elf_va == HexU64(BASE + 2)
            && unknown.reason == UnknownReason::TruncatedInstruction
    }));
    assert!(model.edges.iter().any(|edge| {
        edge.kind == EdgeKind::Unresolved
            && edge.unresolved_reason.as_deref() == Some("truncated_instruction")
    }));
}

#[test]
fn invalid_foreign_and_byte_mismatched_observations_are_rejected_atomically() {
    let (_directory, _path, image, binary_id) = load(&[0x90, 0xc3]);
    let mapping = mapping(&image, &binary_id, 0);
    let mut cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    let original = cfg.model().clone();
    assert!(matches!(
        cfg.observe(&mapping, &stream(Vec::new(), Quality::Invalid)),
        Err(DynamicCfgError::InvalidCoverage)
    ));

    let mut foreign_mapping = mapping.clone();
    foreign_mapping.binary_id = digest(b"foreign");
    assert!(matches!(
        cfg.observe(
            &foreign_mapping,
            &stream(vec![execution(&image, 0, BASE, CR3)], Quality::Complete),
        ),
        Err(DynamicCfgError::IdentityMismatch)
    ));

    let mut mismatched = execution(&image, 0, BASE, CR3);
    mismatched.instruction_bytes[0] ^= 1;
    assert!(matches!(
        cfg.observe(&mapping, &stream(vec![mismatched], Quality::Complete),),
        Err(DynamicCfgError::InvalidObservation(_))
    ));
    assert_eq!(cfg.model(), &original);
}

#[test]
fn coverage_comparison_uses_current_blocks_as_an_explicit_common_denominator() {
    let (_directory, _path, image, binary_id) = load(&[0xff, 0xe0, 0x90, 0xc3]);
    let mapping = mapping(&image, &binary_id, 0);
    let mut cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
    let baseline_model = cfg.model().clone();
    let baseline = snapshot(
        &baseline_model,
        vec![block(&baseline_model, &binary_id, BASE)],
    );
    cfg.observe(
        &mapping,
        &stream(
            vec![
                execution(&image, 0, BASE, CR3),
                execution(&image, 0, BASE + 2, CR3),
            ],
            Quality::Complete,
        ),
    )
    .unwrap();
    let current = snapshot(
        cfg.model(),
        vec![
            block(cfg.model(), &binary_id, BASE),
            block(cfg.model(), &binary_id, BASE + 2),
        ],
    );

    let CoverageComparison {
        denominator,
        baseline_covered,
        current_covered,
        newly_covered,
    } = compare_coverage(&baseline_model, &baseline, cfg.model(), &current).unwrap();
    assert_eq!(denominator.len(), cfg.model().blocks.len());
    assert_eq!(baseline_covered, [block(cfg.model(), &binary_id, BASE)]);
    assert_eq!(current_covered.len(), 2);
    assert_eq!(newly_covered, [block(cfg.model(), &binary_id, BASE + 2)]);

    let mut invalid = current.clone();
    invalid.quality = Quality::Invalid;
    invalid.covered_blocks.clear();
    invalid.errors.push(vulnFuzz::model::ErrorRecord {
        kind: "test".to_owned(),
        field: None,
        expected: None,
        actual: None,
    });
    assert!(matches!(
        compare_coverage(&baseline_model, &baseline, cfg.model(), &invalid),
        Err(DynamicCfgError::InvalidCoverage)
    ));
    let mut wrong_revision = current;
    wrong_revision.analysis_revision = baseline_model.analysis_revision.clone();
    assert!(compare_coverage(&baseline_model, &baseline, cfg.model(), &wrong_revision).is_err());
}

#[test]
fn stripped_sectionless_pie_and_non_pie_real_elves_accept_entry_execution() {
    let directory = TempDir::new();
    for pie in [false, true] {
        let path = directory.0.join(if pie { "pie" } else { "exec" });
        let output = std::process::Command::new("cc")
            .args(if pie {
                ["-fPIE", "-pie"]
            } else {
                ["-fno-pie", "-no-pie"]
            })
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/main.c"
            ))
            .arg("-o")
            .arg(&path)
            .output()
            .unwrap();
        assert!(output.status.success());
        let mut bytes = fs::read(&path).unwrap();
        put64(&mut bytes, 40, 0);
        put16(&mut bytes, 60, 0);
        put16(&mut bytes, 62, 0);
        fs::write(&path, &bytes).unwrap();
        let image = vF_load(&path).unwrap();
        assert_eq!(image.is_pie(), pie);
        let binary_id = digest(&bytes);
        let bias = if pie { BIAS } else { 0 };
        let mapping = mapping(&image, &binary_id, bias);
        let mut cfg = DynamicCfg::new(&image, binary_id.clone()).unwrap();
        let update = cfg
            .observe(
                &mapping,
                &stream(
                    vec![execution(&image, bias, image.entry(), CR3)],
                    Quality::Complete,
                ),
            )
            .unwrap();
        assert_eq!(
            update.accepted_blocks,
            [block(cfg.model(), &binary_id, image.entry())]
        );
        cfg.model().validate().unwrap();
    }
}

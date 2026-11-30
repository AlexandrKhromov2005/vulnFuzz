use std::{
    collections::BTreeMap,
    fs,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::Command,
};

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::{CapturedOutput, ProcessMapping, ProcessObservation, ProcessStatus},
    coverage::{
        COVERAGE_FOOTER_LEN, COVERAGE_HEADER_LEN, COVERAGE_RECORD_LEN, CoverageRequest,
        normalize_coverage, parse_coverage_stream,
    },
    loader::{CodeImage, vF_load},
    mapping::{MappingError, MappingSpec, MappingTracker},
    model::{
        AnalysisModel, AnalyzerIdentity, AnalyzerParameters, BinaryId, Block, BlockId, BlockSource,
        Confidence, ContractArtifact, CoverageSnapshot, EpisodeId, ErrorRecord, ExecutableRange,
        GuestRange, HexBytes, HexU64, MappingRecord, ProcessIdentity, Quality, Sha256 as DigestId,
        StepId,
    },
};

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let encoded = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256:{encoded}")
}

fn episode() -> EpisodeId {
    "episode-0000000000000001".parse().unwrap()
}

fn step(number: u64) -> StepId {
    format!("step-{number:016}").parse().unwrap()
}

fn path_bytes(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

fn raw_mappings(image: &CodeImage, bias: u64, path: &Path) -> Vec<ProcessMapping> {
    let mut mappings = BTreeMap::new();
    for section in image
        .executable_ranges()
        .iter()
        .filter(|section| !section.bytes.is_empty())
    {
        let start = (bias + section.address) & !0xfff;
        let end = (bias + section.address + section.memory_size + 0xfff) & !0xfff;
        let offset = section.file_offset & !0xfff;
        mappings
            .entry((start, end, offset))
            .or_insert(ProcessMapping {
                guest_start: HexU64(start),
                guest_end: HexU64(end),
                permissions: "r-xp".to_owned(),
                offset: HexU64(offset),
                device: "00:01".to_owned(),
                inode: 42,
                path_hex: Some(HexBytes::from(path_bytes(path))),
            });
    }
    mappings.into_values().collect()
}

fn observation(image_path: &Path, mappings: Vec<ProcessMapping>) -> ProcessObservation {
    ProcessObservation {
        process_ref: "main".to_owned(),
        identity: ProcessIdentity {
            pid: 4242,
            start_generation: 1,
            tgid: Some(4242),
        },
        status: ProcessStatus::Running,
        executable_sha256: digest(&fs::read(image_path).unwrap()).parse().unwrap(),
        mappings,
        stdout: captured(&[]),
        stderr: captured(&[]),
    }
}

fn captured(bytes: &[u8]) -> CapturedOutput {
    CapturedOutput {
        data_hex: bytes.to_vec().into(),
        digest: digest(bytes).parse::<DigestId>().unwrap(),
        total_bytes: bytes.len() as u64,
        truncated: false,
        complete: true,
        error: None,
    }
}

fn stream_header(max_records: u64) -> Vec<u8> {
    let mut bytes = vec![0; COVERAGE_HEADER_LEN];
    bytes[..5].copy_from_slice(b"VFCOV");
    bytes[5] = 1;
    bytes[8..10].copy_from_slice(&(COVERAGE_HEADER_LEN as u16).to_le_bytes());
    bytes[12..16].copy_from_slice(&(COVERAGE_RECORD_LEN as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&max_records.to_le_bytes());
    bytes
}

fn push_record(stream: &mut Vec<u8>, kind: u8, pc: u64, cr3: u64) {
    let start = stream.len();
    stream.resize(start + COVERAGE_RECORD_LEN, 0);
    stream[start] = kind;
    stream[start + 1] = u8::from(kind == 1);
    stream[start + 8..start + 16].copy_from_slice(&pc.to_le_bytes());
    stream[start + 16..start + 24].copy_from_slice(&cr3.to_le_bytes());
}

fn push_footer(stream: &mut Vec<u8>, count: u64, flags: u8) {
    let start = stream.len();
    stream.resize(start + COVERAGE_FOOTER_LEN, 0);
    stream[start..start + 5].copy_from_slice(b"VFEND");
    stream[start + 5] = 1;
    stream[start + 7] = flags;
    stream[start + 8..start + 10].copy_from_slice(&(COVERAGE_FOOTER_LEN as u16).to_le_bytes());
    stream[start + 16..start + 24].copy_from_slice(&count.to_le_bytes());
}

fn spec<'a>(image: &'a CodeImage, image_path: &Path, generation: u64) -> MappingSpec<'a> {
    MappingSpec {
        image,
        binary_id: digest(&fs::read(image_path).unwrap()).parse().unwrap(),
        target_path: path_bytes(image_path),
        address_space: vulnFuzz::model::AddressSpaceIdentity {
            cr3: HexU64(0x1a2b3000),
            generation,
            asid: None,
        },
    }
}

fn analysis(image: &CodeImage, binary_id: BinaryId) -> AnalysisModel {
    let mut model = AnalysisModel {
        schema_version: "vulnFuzz/v2".to_owned(),
        artifact: AnalysisModel::ARTIFACT.to_owned(),
        binary_id: binary_id.clone(),
        analysis_revision: digest(b"analysis").parse().unwrap(),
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
        blocks: image
            .executable_ranges()
            .iter()
            .filter(|section| !section.bytes.is_empty())
            .map(|section| Block {
                id: BlockId {
                    binary_id: binary_id.clone(),
                    start_elf_va: HexU64(section.address),
                },
                end_elf_va: HexU64(section.address + 1),
                instruction_start_elf_vas: vec![HexU64(section.address)],
                confidence: Confidence::Validated,
                source: BlockSource::Dynamic,
            })
            .collect(),
        edges: Vec::new(),
        unknown_regions: Vec::new(),
    };
    model.refresh_analysis_revision().unwrap();
    model.validate().unwrap();
    model
}

fn coverage<'a>(
    model: &'a AnalysisModel,
    mapping: &'a MappingRecord,
    pcs: Vec<u64>,
    quality: Quality,
    unknown_overflow: bool,
) -> CoverageSnapshot {
    normalize_coverage(CoverageRequest {
        episode_id: episode(),
        step_id: step(1),
        model,
        mapping,
        executed_pcs: &pcs.into_iter().map(HexU64).collect::<Vec<_>>(),
        quality,
        errors: Vec::new(),
        unknown_overflow,
    })
}

#[test]
fn pie_aslr_mappings_normalize_to_the_same_elf_blocks() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    assert!(image.is_pie());
    let binary_id = digest(&fs::read(&path).unwrap()).parse().unwrap();
    let model = analysis(&image, binary_id);
    let mut tracker = MappingTracker::new();
    let first_bias = 0x5555_5555_4000;
    let second_bias = 0x5555_5755_4000;
    let first = tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, first_bias, &path)),
        )
        .unwrap();
    assert_eq!(first.load_bias, HexU64(first_bias));
    assert_eq!(first.process.pid, 4242);
    let pcs = model
        .blocks
        .iter()
        .map(|block| block.id.start_elf_va.0 + first_bias)
        .collect::<Vec<_>>();
    let first_coverage = coverage(&model, &first, pcs.clone(), Quality::Complete, false);
    first_coverage
        .validate_against(&episode(), &step(1), &first, &model)
        .unwrap();
    assert_eq!(first_coverage.covered_blocks.len(), model.blocks.len());

    let repeated = tracker
        .observe(
            spec(&image, &path, 1),
            step(2),
            &observation(&path, raw_mappings(&image, first_bias, &path)),
        )
        .unwrap();
    assert_eq!(repeated.mapping_id, first.mapping_id);
    assert!(tracker.history().is_empty());

    let second = tracker
        .observe(
            spec(&image, &path, 1),
            step(3),
            &observation(&path, raw_mappings(&image, second_bias, &path)),
        )
        .unwrap();
    assert_ne!(second.mapping_id, first.mapping_id);
    assert_eq!(tracker.history().len(), 1);
    assert_eq!(tracker.history()[0].last_seen_step, Some(step(3)));
    let second_pcs = model
        .blocks
        .iter()
        .map(|block| block.id.start_elf_va.0 + second_bias)
        .collect::<Vec<_>>();
    let second_coverage = coverage(&model, &second, second_pcs, Quality::Complete, false);
    assert_eq!(
        first_coverage.covered_blocks,
        second_coverage.covered_blocks
    );
}

#[test]
fn non_pie_requires_zero_bias_and_rejects_missing_or_foreign_evidence() {
    let directory = TempDir(
        std::env::temp_dir().join(format!("vuln-fuzz-system-coverage-{}", std::process::id())),
    );
    assert!(!directory.0.exists());
    fs::create_dir(&directory.0).unwrap();
    let path = directory.0.join("non-pie");
    let output = Command::new("cc")
        .args(["-fno-pie", "-no-pie"])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/main.c"
        ))
        .arg("-o")
        .arg(&path)
        .output()
        .unwrap();
    assert!(output.status.success());
    let image = vF_load(&path).unwrap();
    assert!(!image.is_pie());
    let mut tracker = MappingTracker::new();
    tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, 0, &path)),
        )
        .unwrap();
    assert!(matches!(
        tracker.observe(
            spec(&image, &path, 1),
            step(2),
            &observation(&path, raw_mappings(&image, 0x400000, &path)),
        ),
        Err(MappingError::InconsistentMapping(_))
    ));

    let mut wrong = observation(&path, raw_mappings(&image, 0, &path));
    wrong.executable_sha256 = digest(b"other").parse().unwrap();
    assert_eq!(
        tracker.observe(spec(&image, &path, 1), step(3), &wrong),
        Err(MappingError::IdentityMismatch)
    );
    let mut missing = raw_mappings(&image, 0, &path);
    missing.pop();
    assert!(matches!(
        tracker.observe(
            spec(&image, &path, 1),
            step(4),
            &observation(&path, missing),
        ),
        Err(MappingError::MissingExecutableMapping | MappingError::InconsistentMapping(_))
    ));
}

#[test]
fn pid_reuse_exec_and_unload_never_share_mapping_identity() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    let mut tracker = MappingTracker::new();
    let first = tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, 0x5555_5000, &path)),
        )
        .unwrap();
    let mut reused = observation(&path, raw_mappings(&image, 0x5555_5000, &path));
    reused.identity.start_generation = 2;
    let second = tracker
        .observe(spec(&image, &path, 1), step(2), &reused)
        .unwrap();
    assert_ne!(first.mapping_id, second.mapping_id);
    let third = tracker
        .observe(spec(&image, &path, 2), step(3), &reused)
        .unwrap();
    assert_ne!(second.mapping_id, third.mapping_id);
    assert_eq!(tracker.active(4242), Some(&third));
    let unloaded = tracker.unload(4242, step(4)).unwrap();
    assert_eq!(unloaded.mapping_id, third.mapping_id);
    assert_eq!(unloaded.last_seen_step, Some(step(4)));
    assert!(tracker.active(4242).is_none());
    assert_eq!(tracker.history().len(), 3);
}

#[test]
fn malformed_and_ambiguous_mappings_are_rejected() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    let mut tracker = MappingTracker::new();
    let mut malformed = raw_mappings(&image, 0x5555_5000, &path);
    malformed[0].permissions = "r-x".to_owned();
    assert!(matches!(
        tracker.observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, malformed),
        ),
        Err(MappingError::InconsistentMapping(_))
    ));

    let mut ambiguous = raw_mappings(&image, 0x5555_5000, &path);
    ambiguous.extend(raw_mappings(&image, 0x7777_7000, &path));
    assert_eq!(
        tracker.observe(
            spec(&image, &path, 1),
            step(2),
            &observation(&path, ambiguous),
        ),
        Err(MappingError::AmbiguousLoadBias)
    );

    let mut with_library = raw_mappings(&image, 0x5555_5000, &path);
    with_library.push(ProcessMapping {
        guest_start: HexU64(0x7f00_0000),
        guest_end: HexU64(0x7f00_1000),
        permissions: "r-xp".to_owned(),
        offset: HexU64(0),
        device: "00:01".to_owned(),
        inode: 99,
        path_hex: Some(HexBytes::from(b"/lib/libc.so.6".to_vec())),
    });
    tracker
        .observe(
            spec(&image, &path, 1),
            step(3),
            &observation(&path, with_library),
        )
        .unwrap();
}

#[test]
fn coverage_rejects_holes_unknown_blocks_overflow_and_invalid_mappings() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    let binary_id = digest(&fs::read(&path).unwrap()).parse().unwrap();
    let model = analysis(&image, binary_id);
    let mut tracker = MappingTracker::new();
    let bias = 0x5555_5000;
    let mapping = tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, bias, &path)),
        )
        .unwrap();
    let valid = model.blocks[0].id.start_elf_va.0 + bias;
    let unknown = valid + 1;
    let snapshot = coverage(
        &model,
        &mapping,
        vec![valid, valid, unknown, u64::MAX],
        Quality::Complete,
        false,
    );
    snapshot
        .validate_against(&episode(), &step(1), &mapping, &model)
        .unwrap();
    assert_eq!(snapshot.quality, Quality::Partial);
    assert_eq!(snapshot.covered_blocks, [model.blocks[0].id.clone()]);
    assert_eq!(snapshot.unmapped_guest_vas, [HexU64(u64::MAX)]);
    assert!(
        snapshot
            .errors
            .iter()
            .any(|error| error.kind == "unknown_block")
    );

    let overflow = coverage(&model, &mapping, vec![valid], Quality::Complete, true);
    overflow.validate().unwrap();
    assert_eq!(overflow.quality, Quality::Partial);
    assert!(
        overflow
            .errors
            .iter()
            .any(|error| error.kind == "coverage_overflow")
    );

    let invalid = coverage(&model, &mapping, vec![valid], Quality::Invalid, false);
    invalid.validate().unwrap();
    assert!(invalid.covered_blocks.is_empty());
    assert!(invalid.novelty_blocks().is_none());

    let mut malformed = mapping.clone();
    malformed.guest_end = malformed.guest_start;
    let invalid = coverage(&model, &malformed, vec![valid], Quality::Complete, false);
    invalid.validate().unwrap();
    assert_eq!(invalid.quality, Quality::Invalid);
    assert!(invalid.covered_blocks.is_empty());
    assert!(
        invalid
            .errors
            .iter()
            .any(|error| error.kind == "invalid_mapping")
    );
}

#[test]
fn coverage_rejects_a_foreign_analysis_model() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    let binary_id = digest(&fs::read(&path).unwrap()).parse().unwrap();
    let mut model = analysis(&image, binary_id);
    let mut tracker = MappingTracker::new();
    let mapping = tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, 0x5555_5000, &path)),
        )
        .unwrap();
    let foreign: BinaryId = digest(b"foreign").parse().unwrap();
    model.binary_id = foreign.clone();
    for block in &mut model.blocks {
        block.id.binary_id = foreign.clone();
    }
    model.refresh_analysis_revision().unwrap();
    let snapshot = normalize_coverage(CoverageRequest {
        episode_id: episode(),
        step_id: step(1),
        model: &model,
        mapping: &mapping,
        executed_pcs: &[],
        quality: Quality::Complete,
        errors: vec![ErrorRecord {
            kind: "existing".to_owned(),
            field: None,
            expected: None,
            actual: None,
        }],
        unknown_overflow: false,
    });
    assert_eq!(snapshot.quality, Quality::Invalid);
    assert!(snapshot.covered_blocks.is_empty());
    assert!(
        snapshot
            .errors
            .iter()
            .any(|error| error.kind == "identity_mismatch")
    );
}

#[test]
fn guest_ranges_stay_inside_the_mapping() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    let mut tracker = MappingTracker::new();
    let mapping = tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, 0x5555_5000, &path)),
        )
        .unwrap();
    assert!(!mapping.executable_ranges.is_empty());
    assert!(mapping.executable_ranges.iter().all(|range| {
        range.guest_start >= mapping.guest_start && range.guest_end <= mapping.guest_end
    }));
    assert!(
        mapping
            .executable_ranges
            .windows(2)
            .all(|pair| { pair[0].guest_end <= pair[1].guest_start })
    );
    assert!(mapping.executable_ranges.iter().all(|range| {
        let GuestRange {
            guest_start,
            guest_end,
        } = range;
        guest_start.0.checked_sub(mapping.load_bias.0).is_some() && guest_end.0 > guest_start.0
    }));
}

#[test]
fn coverage_stream_round_trips_execution_cr3_and_unique_entry_identity() {
    let mut bytes = stream_header(16);
    push_record(&mut bytes, 1, 0x401000, 0x1000);
    push_record(&mut bytes, 1, 0x401010, 0x1000);
    push_record(&mut bytes, 1, 0x401000, 0x2000);
    push_footer(&mut bytes, 3, 0);

    let parsed = parse_coverage_stream(&bytes);

    assert_eq!(parsed.quality, Quality::Complete);
    assert!(parsed.errors.is_empty());
    assert_eq!(parsed.observations.len(), 3);
    assert_eq!(
        parsed.pcs_for_cr3(HexU64(0x1000)),
        [HexU64(0x401000), HexU64(0x401010)]
    );
    assert_eq!(
        parsed.unique_cr3_for_pc(HexU64(0x401010)),
        Some(HexU64(0x1000))
    );
    assert_eq!(parsed.unique_cr3_for_pc(HexU64(0x401000)), None);
}

#[test]
fn missing_footer_and_truncated_record_are_partial_with_only_complete_observations() {
    let mut bytes = stream_header(16);
    push_record(&mut bytes, 1, 0x401000, 0x1000);
    let parsed = parse_coverage_stream(&bytes);
    assert_eq!(parsed.quality, Quality::Partial);
    assert_eq!(parsed.observations.len(), 1);
    assert_eq!(parsed.errors[0].kind, "missing_footer");

    bytes.extend_from_slice(&[1, 0, 0]);
    let parsed = parse_coverage_stream(&bytes);
    assert_eq!(parsed.quality, Quality::Partial);
    assert_eq!(parsed.observations.len(), 1);
    assert!(
        parsed.errors[0]
            .actual
            .as_deref()
            .unwrap()
            .contains("partial record")
    );
}

#[test]
fn malformed_headers_records_and_footers_are_invalid() {
    for mutation in 0..6 {
        let mut bytes = stream_header(16);
        push_record(&mut bytes, 1, 0x401000, 0x1000);
        push_footer(&mut bytes, 1, 0);
        match mutation {
            0 => bytes[0] = 0,
            1 => bytes[5] = 2,
            2 => bytes[8] = 0,
            3 => bytes[12] = 0,
            4 => bytes[10] = 1,
            5 => bytes[24] = 1,
            _ => unreachable!(),
        }
        let parsed = parse_coverage_stream(&bytes);
        assert_eq!(parsed.quality, Quality::Invalid);
        assert!(parsed.observations.is_empty());
    }

    let mut unknown_record = stream_header(16);
    push_record(&mut unknown_record, 9, 0x401000, 0x1000);
    push_footer(&mut unknown_record, 0, 0);
    assert_eq!(
        parse_coverage_stream(&unknown_record).quality,
        Quality::Invalid
    );

    let mut bad_count = stream_header(16);
    push_record(&mut bad_count, 1, 0x401000, 0x1000);
    push_footer(&mut bad_count, 2, 0);
    assert_eq!(parse_coverage_stream(&bad_count).quality, Quality::Invalid);

    let mut bad_reserved = stream_header(16);
    push_record(&mut bad_reserved, 1, 0x401000, 0x1000);
    bad_reserved[COVERAGE_HEADER_LEN + 7] = 1;
    push_footer(&mut bad_reserved, 1, 0);
    assert_eq!(
        parse_coverage_stream(&bad_reserved).quality,
        Quality::Invalid
    );
}

#[test]
fn overflow_and_io_flags_are_partial_and_cross_checked() {
    let mut overflow = stream_header(1);
    push_record(&mut overflow, 1, 0x401000, 0x1000);
    push_record(&mut overflow, 2, 0, 0);
    push_footer(&mut overflow, 1, 1);
    let parsed = parse_coverage_stream(&overflow);
    assert_eq!(parsed.quality, Quality::Partial);
    assert!(parsed.unknown_overflow);
    assert_eq!(parsed.observations.len(), 1);

    let mut inconsistent = overflow.clone();
    let flags_index = inconsistent.len() - 17;
    inconsistent[flags_index] = 0;
    assert_eq!(
        parse_coverage_stream(&inconsistent).quality,
        Quality::Invalid
    );

    let mut io_error = stream_header(1);
    push_record(&mut io_error, 1, 0x401000, 0x1000);
    push_footer(&mut io_error, 1, 2);
    let parsed = parse_coverage_stream(&io_error);
    assert_eq!(parsed.quality, Quality::Partial);
    assert!(
        parsed
            .errors
            .iter()
            .any(|error| error.kind == "coverage_io")
    );
}

#[test]
fn coverage_plugin_builds_and_refuses_to_overwrite_output() {
    let output = PathBuf::from("target").join(format!("vf06-coverage-{}.so", std::process::id()));
    assert!(!output.exists());
    let build = Command::new("scripts/build-coverage-plugin.sh")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "{}",
        String::from_utf8_lossy(&build.stderr)
    );
    assert_eq!(&fs::read(&output).unwrap()[..4], b"\x7fELF");
    let second = Command::new("scripts/build-coverage-plugin.sh")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!second.status.success());
    fs::remove_file(output).unwrap();
}

#[test]
fn mapping_binding_requires_entry_pc_and_execution_time_instruction_bytes() {
    let path = PathBuf::from("/bin/true");
    let image = vF_load(&path).unwrap();
    let mut tracker = MappingTracker::new();
    let bias = 0x5555_5000;
    let mut mapping = tracker
        .observe(
            spec(&image, &path, 1),
            step(1),
            &observation(&path, raw_mappings(&image, bias, &path)),
        )
        .unwrap();
    let entry = image.entry();
    let expected = image.read_va(entry, 4).unwrap().to_vec();
    let mut bytes = stream_header(4);
    push_record(&mut bytes, 1, entry + bias, 0x1000);
    let first = COVERAGE_HEADER_LEN;
    bytes[first + 1] = 4;
    bytes[first + 24..first + 28].copy_from_slice(&expected);
    push_record(&mut bytes, 1, entry + bias, 0x2000);
    let second = COVERAGE_HEADER_LEN + COVERAGE_RECORD_LEN;
    bytes[second + 1] = 4;
    bytes[second + 24..second + 28].copy_from_slice(&expected);
    bytes[second + 24] ^= 1;
    push_footer(&mut bytes, 2, 0);
    let parsed = parse_coverage_stream(&bytes);

    vulnFuzz::coverage::bind_mapping_to_execution(&mut mapping, &image, &parsed).unwrap();

    assert_eq!(mapping.address_space.cr3, HexU64(0x1000));
    assert!(mapping.verification.contains(&"entry_pc".to_owned()));

    bytes[second + 24] ^= 1;
    let parsed = parse_coverage_stream(&bytes);
    assert!(
        vulnFuzz::coverage::bind_mapping_to_execution(&mut mapping, &image, &parsed).is_err(),
        "identical binaries at the same VA must remain ambiguous"
    );
}

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    loader::CodeImage,
    mapping::MappingError,
    model::{
        AnalysisModel, BlockId, ContractArtifact, CoverageSnapshot, EpisodeId, ErrorRecord, HexU64,
        MappingRecord, Quality, SCHEMA_VERSION, StepId,
    },
};

#[derive(Debug)]
pub struct CoverageRequest<'a> {
    pub episode_id: EpisodeId,
    pub step_id: StepId,
    pub model: &'a AnalysisModel,
    pub mapping: &'a MappingRecord,
    pub executed_pcs: &'a [HexU64],
    pub quality: Quality,
    pub errors: Vec<ErrorRecord>,
    pub unknown_overflow: bool,
}

pub fn normalize_coverage(request: CoverageRequest<'_>) -> CoverageSnapshot {
    let mut errors = request.errors.clone();
    if let Err(error) = request.mapping.validate_contents() {
        errors.push(error_record("invalid_mapping", error.to_string()));
        return invalid_snapshot(&request, errors);
    }
    if request.mapping.binary_id != request.model.binary_id {
        errors.push(error_record(
            "identity_mismatch",
            "MappingRecord and AnalysisModel BinaryIds differ",
        ));
        return invalid_snapshot(&request, errors);
    }

    let mut covered = BTreeSet::new();
    let mut unmapped = BTreeSet::new();
    let mut unknown_blocks = BTreeSet::new();
    for pc in request
        .executed_pcs
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
    {
        if !request
            .mapping
            .executable_ranges
            .iter()
            .any(|range| pc >= range.guest_start && pc < range.guest_end)
        {
            unmapped.insert(pc);
            continue;
        }
        let Some(elf_va) = pc.0.checked_sub(request.mapping.load_bias.0) else {
            errors.push(error_record(
                "invalid_mapping",
                "guest PC underflows load bias",
            ));
            return invalid_snapshot(&request, errors);
        };
        let in_file_range = request.model.executable_ranges.iter().any(|range| {
            elf_va >= range.start_elf_va.0
                && elf_va < range.end_elf_va.0
                && elf_va - range.start_elf_va.0 < range.file_size.0
        });
        if !in_file_range {
            errors.push(error_record(
                "mapping_model_mismatch",
                format!(
                    "mapped PC {:#x} is absent from AnalysisModel file ranges",
                    pc.0
                ),
            ));
            return invalid_snapshot(&request, errors);
        }
        let block_id = BlockId {
            binary_id: request.model.binary_id.clone(),
            start_elf_va: HexU64(elf_va),
        };
        if request.model.block(&block_id).is_some() {
            covered.insert(block_id);
        } else {
            unknown_blocks.insert(pc);
        }
    }
    if !unknown_blocks.is_empty() {
        errors.push(error_record(
            "unknown_block",
            format!(
                "{} executed PCs do not start a block in this AnalysisModel",
                unknown_blocks.len()
            ),
        ));
    }
    if request.unknown_overflow && !errors.iter().any(|error| error.kind == "coverage_overflow") {
        errors.push(error_record(
            "coverage_overflow",
            "the backend reported loss of coverage observations",
        ));
    }
    if request.quality == Quality::Partial && errors.is_empty() {
        errors.push(error_record(
            "partial_coverage",
            "partial coverage requested without a specific reason",
        ));
    }
    if request.quality == Quality::Invalid && errors.is_empty() {
        errors.push(error_record(
            "invalid_coverage",
            "invalid coverage requested without a specific reason",
        ));
    }
    let quality = if request.quality != Quality::Invalid && !errors.is_empty() {
        Quality::Partial
    } else {
        request.quality
    };
    let covered_blocks = if quality == Quality::Invalid {
        Vec::new()
    } else {
        covered.into_iter().collect()
    };
    CoverageSnapshot {
        schema_version: SCHEMA_VERSION.to_owned(),
        artifact: CoverageSnapshot::ARTIFACT.to_owned(),
        episode_id: request.episode_id,
        step_id: request.step_id,
        binary_id: request.model.binary_id.clone(),
        mapping_id: request.mapping.mapping_id.clone(),
        analysis_revision: request.model.analysis_revision.clone(),
        covered_blocks,
        unmapped_guest_vas: unmapped.into_iter().collect(),
        unknown_overflow: request.unknown_overflow,
        quality,
        errors,
    }
}

fn invalid_snapshot(request: &CoverageRequest<'_>, errors: Vec<ErrorRecord>) -> CoverageSnapshot {
    CoverageSnapshot {
        schema_version: SCHEMA_VERSION.to_owned(),
        artifact: CoverageSnapshot::ARTIFACT.to_owned(),
        episode_id: request.episode_id.clone(),
        step_id: request.step_id.clone(),
        binary_id: request.model.binary_id.clone(),
        mapping_id: request.mapping.mapping_id.clone(),
        analysis_revision: request.model.analysis_revision.clone(),
        covered_blocks: Vec::new(),
        unmapped_guest_vas: Vec::new(),
        unknown_overflow: request.unknown_overflow,
        quality: Quality::Invalid,
        errors,
    }
}

fn error_record(kind: &str, actual: impl Into<String>) -> ErrorRecord {
    ErrorRecord {
        kind: kind.to_owned(),
        field: None,
        expected: None,
        actual: Some(actual.into()),
    }
}

pub const COVERAGE_HEADER_LEN: usize = 32;
pub const COVERAGE_RECORD_LEN: usize = 40;
pub const COVERAGE_FOOTER_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExecutionObservation {
    pub pc: HexU64,
    pub cr3: HexU64,
    pub instruction_len: u8,
    pub instruction_bytes: [u8; 16],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCoverageStream {
    pub observations: Vec<ExecutionObservation>,
    pub unknown_overflow: bool,
    pub quality: Quality,
    pub errors: Vec<ErrorRecord>,
}

impl ParsedCoverageStream {
    pub fn pcs_for_cr3(&self, cr3: HexU64) -> Vec<HexU64> {
        self.observations
            .iter()
            .filter(|observation| observation.cr3 == cr3)
            .map(|observation| observation.pc)
            .collect()
    }

    pub fn cr3s_for_pc(&self, pc: HexU64) -> Vec<HexU64> {
        self.observations
            .iter()
            .filter(|observation| observation.pc == pc)
            .map(|observation| observation.cr3)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn unique_cr3_for_pc(&self, pc: HexU64) -> Option<HexU64> {
        let mut matches = self.cr3s_for_pc(pc);
        if matches.len() != 1 {
            return None;
        }
        matches.pop()
    }
}

pub fn bind_mapping_to_execution(
    mapping: &mut MappingRecord,
    image: &CodeImage,
    stream: &ParsedCoverageStream,
) -> Result<(), MappingError> {
    let mut by_address_space = BTreeMap::<HexU64, BTreeSet<HexU64>>::new();
    for observation in &stream.observations {
        if mapping
            .executable_ranges
            .iter()
            .any(|range| observation.pc >= range.guest_start && observation.pc < range.guest_end)
            && instruction_matches_image(observation, image, mapping.load_bias.0)
        {
            by_address_space
                .entry(observation.cr3)
                .or_default()
                .insert(observation.pc);
        }
    }
    if by_address_space.len() != 1 {
        return Err(MappingError::InconsistentMapping(format!(
            "ELF execution bytes match {} address spaces",
            by_address_space.len()
        )));
    }
    let (cr3, pcs) = by_address_space
        .pop_first()
        .expect("one address space was checked");
    mapping.address_space.cr3 = cr3;
    mapping.verification.push("execution_bytes".to_owned());
    let entry = image
        .entry()
        .checked_add(mapping.load_bias.0)
        .ok_or_else(|| MappingError::InconsistentMapping("entry PC overflow".to_owned()))?;
    if pcs.contains(&HexU64(entry)) {
        mapping.verification.push("entry_pc".to_owned());
    }
    Ok(())
}

fn instruction_matches_image(
    observation: &ExecutionObservation,
    image: &CodeImage,
    load_bias: u64,
) -> bool {
    let Some(elf_va) = observation.pc.0.checked_sub(load_bias) else {
        return false;
    };
    let Some(available) = image
        .executable_ranges()
        .iter()
        .find(|section| {
            elf_va >= section.address && elf_va < section.address + section.bytes.len() as u64
        })
        .map(|section| (section.address + section.bytes.len() as u64 - elf_va).min(16) as usize)
    else {
        return false;
    };
    let expected_len = observation.instruction_len as usize;
    if expected_len == 0 || expected_len > available {
        return false;
    }
    let Some(expected) = image.read_va(elf_va, expected_len) else {
        return false;
    };
    observation.instruction_bytes[..expected_len] == *expected
}

pub fn parse_coverage_stream(bytes: &[u8]) -> ParsedCoverageStream {
    if bytes.len() < COVERAGE_HEADER_LEN {
        return invalid_stream("truncated_header", "coverage header is incomplete");
    }
    if &bytes[..5] != b"VFCOV"
        || bytes[5] != 1
        || bytes[6] != 0
        || bytes[7] != 0
        || read_u16(bytes, 8) != COVERAGE_HEADER_LEN as u16
        || read_u32(bytes, 12) != COVERAGE_RECORD_LEN as u32
        || bytes[10..12].iter().any(|byte| *byte != 0)
        || bytes[24..32].iter().any(|byte| *byte != 0)
    {
        return invalid_stream(
            "invalid_header",
            "coverage header is malformed or unsupported",
        );
    }
    let max_records = read_u64(bytes, 16);
    let mut observations = Vec::new();
    let mut overflow = false;
    let mut offset = COVERAGE_HEADER_LEN;
    loop {
        let remaining = &bytes[offset..];
        if remaining.len() >= 5 && &remaining[..5] == b"VFEND" {
            if remaining.len() != COVERAGE_FOOTER_LEN
                || remaining[5] != 1
                || remaining[6] != 0
                || read_u16(remaining, 8) != COVERAGE_FOOTER_LEN as u16
                || remaining[10..16].iter().any(|byte| *byte != 0)
                || remaining[7] & !0x03 != 0
            {
                return invalid_stream("invalid_footer", "coverage footer is malformed");
            }
            if read_u64(remaining, 16) != observations.len() as u64
                || observations.len() as u64 > max_records
            {
                return invalid_stream(
                    "invalid_footer",
                    "coverage footer record count is inconsistent",
                );
            }
            let footer_overflow = remaining[7] & 0x01 != 0;
            if overflow && !footer_overflow {
                return invalid_stream(
                    "invalid_footer",
                    "overflow record is not acknowledged by the footer",
                );
            }
            overflow |= footer_overflow;
            let io_error = remaining[7] & 0x02 != 0;
            let mut errors = Vec::new();
            if overflow {
                errors.push(error_record(
                    "coverage_overflow",
                    "coverage observation limit was exceeded",
                ));
            }
            if io_error {
                errors.push(error_record(
                    "coverage_io",
                    "plugin reported a register or output I/O error",
                ));
            }
            return ParsedCoverageStream {
                observations,
                unknown_overflow: overflow,
                quality: if errors.is_empty() {
                    Quality::Complete
                } else {
                    Quality::Partial
                },
                errors,
            };
        }
        if remaining.len() < COVERAGE_RECORD_LEN {
            return ParsedCoverageStream {
                observations,
                unknown_overflow: overflow,
                quality: Quality::Partial,
                errors: vec![error_record(
                    "missing_footer",
                    if remaining.is_empty() {
                        "coverage stream has no completion footer".to_owned()
                    } else {
                        "coverage stream ends with a partial record".to_owned()
                    },
                )],
            };
        }
        if remaining[2..8].iter().any(|byte| *byte != 0) {
            return invalid_stream(
                "invalid_record",
                "coverage record has nonzero reserved bytes",
            );
        }
        let pc = HexU64(read_u64(remaining, 8));
        let cr3 = HexU64(read_u64(remaining, 16));
        match remaining[0] {
            1 if (1..=16).contains(&remaining[1]) => observations.push(ExecutionObservation {
                pc,
                cr3,
                instruction_len: remaining[1],
                instruction_bytes: remaining[24..40]
                    .try_into()
                    .expect("fixed instruction field"),
            }),
            1 => return invalid_stream("invalid_record", "invalid instruction length"),
            2 if pc.0 == 0
                && cr3.0 == 0
                && remaining[1] == 0
                && remaining[24..40].iter().all(|byte| *byte == 0)
                && !overflow =>
            {
                overflow = true;
            }
            2 => return invalid_stream("invalid_record", "invalid duplicate overflow record"),
            _ => return invalid_stream("invalid_record", "unknown coverage record kind"),
        }
        offset += COVERAGE_RECORD_LEN;
    }
}

fn invalid_stream(kind: &str, message: &str) -> ParsedCoverageStream {
    ParsedCoverageStream {
        observations: Vec::new(),
        unknown_overflow: false,
        quality: Quality::Invalid,
        errors: vec![error_record(kind, message)],
    }
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("fixed u16 field"),
    )
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("fixed u32 field"),
    )
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(
        bytes[offset..offset + 8]
            .try_into()
            .expect("fixed u64 field"),
    )
}

use std::{
    error::Error,
    fmt::{self, Display, Formatter},
};

use crate::{
    disasm::vF_disasm_raw_bytes,
    model::{
        Action, ContractArtifact, HexU64, MappingId, MappingRecord, Quality, SourceId, TestCase,
    },
    trace::{MemoryAccess, ParsedTrace, TraceRecord},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintError(pub String);
impl Display for TaintError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for TaintError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestSourceRange {
    pub mapping_id: MappingId,
    pub guest_start: HexU64,
    pub source_id: SourceId,
}

impl GuestSourceRange {
    pub fn validate(&self, scenario: &TestCase) -> Result<(), TaintError> {
        self.source_id
            .validate_against(scenario)
            .map_err(|error| TaintError(error.to_string()))?;
        self.guest_start
            .0
            .checked_add(self.source_id.length)
            .ok_or_else(|| TaintError("guest source range overflows u64".to_owned()))?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintedRead {
    pub pc: HexU64,
    pub address: HexU64,
    pub size: u64,
    pub sources: Vec<SourceId>,
}

#[derive(Debug, Default)]
pub struct TaintAnalysis {
    pub reads: Vec<TaintedRead>,
    pub taint_losses: Vec<String>,
    pub out_of_scope_records: usize,
    pub complete: bool,
}

pub fn analyze_taint(
    scenario: &TestCase,
    mapping: &MappingRecord,
    sources: &[GuestSourceRange],
    trace: &ParsedTrace,
) -> Result<TaintAnalysis, TaintError> {
    scenario
        .validate()
        .map_err(|error| TaintError(error.to_string()))?;
    mapping
        .validate_contents()
        .map_err(|error| TaintError(error.to_string()))?;
    if mapping.binary_id.as_str()
        != scenario
            .target
            .binary_id
            .as_ref()
            .map(|id| id.as_str())
            .unwrap_or("")
    {
        return Err(TaintError("mapping and target BinaryIds differ".to_owned()));
    }
    if trace.quality == Quality::Invalid {
        return Err(TaintError(
            "invalid trace cannot contribute taint".to_owned(),
        ));
    }
    for source in sources {
        source.validate(scenario)?;
    }
    let mut analysis = TaintAnalysis {
        complete: trace.quality == Quality::Complete,
        ..TaintAnalysis::default()
    };
    for record in &trace.records {
        if matches!(record, TraceRecord::Input { .. }) {
            continue;
        }
        if record.cr3() != mapping.address_space.cr3
            || !mapping
                .executable_ranges
                .iter()
                .any(|range| record.pc() >= range.guest_start && record.pc() < range.guest_end)
        {
            analysis.out_of_scope_records += 1;
            continue;
        }
        let instruction = match record {
            TraceRecord::Instruction { bytes, .. } => Some(bytes),
            TraceRecord::Memory { instruction, .. } => Some(instruction),
            TraceRecord::Unsupported { .. } | TraceRecord::Input { .. } => None,
        };
        if let Some(instruction) = instruction
            && let Some(operation) = unsupported_operation(record.pc().0, instruction)
        {
            let loss = format!("{}: {operation}", record.pc());
            if !analysis.taint_losses.contains(&loss) {
                analysis.taint_losses.push(loss);
            }
        }
        match record {
            TraceRecord::Memory {
                pc,
                address,
                access: MemoryAccess::Read,
                size,
                ..
            } => {
                let mut tainted = TaintedRead {
                    pc: *pc,
                    address: *address,
                    size: *size,
                    sources: Vec::new(),
                };
                for source in sources
                    .iter()
                    .filter(|source| source.mapping_id == mapping.mapping_id)
                {
                    if let Some(source_id) = overlap_source(address, *size, source)?
                        && !tainted.sources.contains(&source_id)
                    {
                        tainted.sources.push(source_id);
                    }
                }
                if !tainted.sources.is_empty() {
                    analysis.reads.push(tainted);
                }
            }
            TraceRecord::Memory { .. } => {}
            TraceRecord::Unsupported { pc, operation, .. } => {
                analysis.taint_losses.push(format!("{pc}: {operation}"))
            }
            TraceRecord::Instruction { .. } | TraceRecord::Input { .. } => {}
        }
    }
    Ok(analysis)
}

pub fn stdin_guest_sources(
    scenario: &TestCase,
    mapping: &MappingRecord,
    trace: &ParsedTrace,
) -> Result<Vec<GuestSourceRange>, TaintError> {
    stdin_guest_sources_impl(scenario, mapping, trace, None)
}

pub fn stdin_guest_sources_for_process(
    scenario: &TestCase,
    mapping: &MappingRecord,
    trace: &ParsedTrace,
    process_ref: &str,
) -> Result<Vec<GuestSourceRange>, TaintError> {
    stdin_guest_sources_impl(scenario, mapping, trace, Some(process_ref))
}

fn stdin_guest_sources_impl(
    scenario: &TestCase,
    mapping: &MappingRecord,
    trace: &ParsedTrace,
    process_ref: Option<&str>,
) -> Result<Vec<GuestSourceRange>, TaintError> {
    let stdin = scenario
        .actions
        .iter()
        .enumerate()
        .filter_map(|(action_index, action)| match action {
            Action::WriteStdin {
                process_ref: current,
                data_hex,
                ..
            } if process_ref.is_none_or(|expected| expected == current) => {
                Some((action_index, data_hex.as_bytes()))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [(action_index, data)] = stdin.as_slice() else {
        return Err(TaintError(
            "user stdin source recovery requires exactly one matching write_stdin action"
                .to_owned(),
        ));
    };
    if trace.quality == Quality::Invalid {
        return Err(TaintError(
            "invalid trace cannot contribute input sources".to_owned(),
        ));
    }
    let mut offset = 0u64;
    let mut sources = Vec::new();
    for record in &trace.records {
        let TraceRecord::Input { cr3, address, size } = record else {
            continue;
        };
        if *cr3 != mapping.address_space.cr3 {
            continue;
        }
        let end = offset
            .checked_add(*size)
            .ok_or_else(|| TaintError("stdin source offset overflow".to_owned()))?;
        if end > data.len() as u64 {
            return Err(TaintError(
                "trace read more stdin bytes than the scenario supplied".to_owned(),
            ));
        }
        sources.push(GuestSourceRange {
            mapping_id: mapping.mapping_id.clone(),
            guest_start: *address,
            source_id: SourceId {
                action_index: *action_index,
                field: "stdin".to_owned(),
                offset,
                length: *size,
            },
        });
        offset = end;
    }
    Ok(sources)
}

pub(crate) fn unsupported_operation(pc: u64, bytes: &[u8]) -> Option<String> {
    let Ok(decoded) = vF_disasm_raw_bytes(bytes, pc) else {
        return Some("undecodable_instruction".to_owned());
    };
    if !decoded.is_complete() || decoded.instructions.len() != 1 {
        return Some("undecodable_instruction".to_owned());
    }
    let mnemonic = decoded.instructions[0].mnemonic.as_str();
    const SUPPORTED: &[&str] = &[
        "mov", "movabs", "movzx", "movsx", "lea", "cmp", "test", "add", "sub", "and", "or", "xor",
        "shl", "shr", "sar", "push", "pop", "call", "ret", "nop", "endbr64", "jmp", "sete", "setz",
        "setne", "setnz", "setb", "setnae", "setc", "setbe", "setna", "seta", "setnbe", "setae",
        "setnb", "setnc", "setl", "setnge", "setle", "setng", "setg", "setnle", "setge", "setnl",
    ];
    if mnemonic.starts_with('j') || SUPPORTED.contains(&mnemonic) {
        None
    } else if mnemonic.is_empty() {
        Some("undecodable_instruction".to_owned())
    } else {
        Some(format!("unsupported_instruction_{mnemonic}"))
    }
}

fn overlap_source(
    address: &HexU64,
    size: u64,
    source: &GuestSourceRange,
) -> Result<Option<SourceId>, TaintError> {
    let read_start = address.0 as u128;
    let read_end = read_start
        .checked_add(size as u128)
        .ok_or_else(|| TaintError("memory read range overflow".to_owned()))?;
    let source_start = source.guest_start.0 as u128;
    let source_end = source_start + source.source_id.length as u128;
    let start = read_start.max(source_start);
    let end = read_end.min(source_end);
    if start >= end {
        return Ok(None);
    }
    let mut source_id = source.source_id.clone();
    source_id.offset = source_id
        .offset
        .checked_add((start - source_start) as u64)
        .ok_or_else(|| TaintError("SourceId offset overflow".to_owned()))?;
    source_id.length = (end - start) as u64;
    Ok(Some(source_id))
}

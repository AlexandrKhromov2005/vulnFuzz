use crate::model::{ErrorRecord, HexU64, Quality};

pub const TRACE_HEADER_LEN: usize = 32;
pub const TRACE_RECORD_LEN: usize = 80;
pub const TRACE_FOOTER_LEN: usize = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryAccess {
    Read,
    Write,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceRecord {
    Instruction {
        pc: HexU64,
        cr3: HexU64,
        bytes: Vec<u8>,
    },
    Memory {
        pc: HexU64,
        cr3: HexU64,
        address: HexU64,
        access: MemoryAccess,
        size: u64,
        value: [u8; 16],
        instruction: Vec<u8>,
    },
    Input {
        cr3: HexU64,
        address: HexU64,
        size: u64,
    },
    Unsupported {
        pc: HexU64,
        cr3: HexU64,
        operation: String,
    },
}

impl TraceRecord {
    pub fn pc(&self) -> HexU64 {
        match self {
            Self::Instruction { pc, .. }
            | Self::Memory { pc, .. }
            | Self::Unsupported { pc, .. } => *pc,
            Self::Input { .. } => HexU64(0),
        }
    }
    pub fn cr3(&self) -> HexU64 {
        match self {
            Self::Instruction { cr3, .. }
            | Self::Memory { cr3, .. }
            | Self::Unsupported { cr3, .. }
            | Self::Input { cr3, .. } => *cr3,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTrace {
    pub records: Vec<TraceRecord>,
    pub quality: Quality,
    pub unknown_overflow: bool,
    pub errors: Vec<ErrorRecord>,
}

pub fn parse_trace_stream(bytes: &[u8]) -> ParsedTrace {
    if bytes.len() < TRACE_HEADER_LEN {
        return invalid("truncated_header", "trace header is incomplete");
    }
    if &bytes[..5] != b"VFTRC"
        || bytes[5] != 1
        || bytes[6] > 1
        || bytes[7] != 0
        || u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize != TRACE_HEADER_LEN
        || u32::from_le_bytes(bytes[12..16].try_into().unwrap()) as usize != TRACE_RECORD_LEN
        || bytes[10..12].iter().any(|byte| *byte != 0)
        || bytes[24..32].iter().any(|byte| *byte != 0)
    {
        return invalid("invalid_header", "trace header is malformed or unsupported");
    }
    let max_records = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let user_profile = bytes[6] == 1;
    let mut records = Vec::new();
    let mut overflow = false;
    let mut offset = TRACE_HEADER_LEN;
    loop {
        let remaining = &bytes[offset..];
        if remaining.len() >= 5 && &remaining[..5] == b"VFTEN" {
            if remaining.len() != TRACE_FOOTER_LEN
                || remaining[5] != 1
                || remaining[6] != 0
                || u16::from_le_bytes(remaining[8..10].try_into().unwrap()) as usize
                    != TRACE_FOOTER_LEN
                || remaining[7] & !3 != 0
                || remaining[10..16].iter().any(|byte| *byte != 0)
                || u64::from_le_bytes(remaining[16..24].try_into().unwrap()) != records.len() as u64
                || records.len() as u64 > max_records
            {
                return invalid(
                    "invalid_footer",
                    "trace footer is malformed or inconsistent",
                );
            }
            if overflow && remaining[7] & 1 == 0 {
                return invalid("invalid_footer", "overflow is not acknowledged");
            }
            overflow |= remaining[7] & 1 != 0;
            let io_error = remaining[7] & 2 != 0;
            let mut errors = Vec::new();
            if overflow {
                errors.push(error("trace_overflow", "trace record limit was exceeded"));
            }
            if io_error {
                errors.push(error("trace_io", "plugin reported a trace I/O error"));
            }
            return ParsedTrace {
                records,
                quality: if errors.is_empty() {
                    Quality::Complete
                } else {
                    Quality::Partial
                },
                unknown_overflow: overflow,
                errors,
            };
        }
        if remaining.len() < TRACE_RECORD_LEN {
            return ParsedTrace {
                records,
                quality: Quality::Partial,
                unknown_overflow: overflow,
                errors: vec![error(
                    "missing_footer",
                    "trace stream has no complete footer",
                )],
            };
        }
        if remaining[3..8].iter().any(|byte| *byte != 0)
            || remaining[72..80].iter().any(|byte| *byte != 0)
        {
            return invalid("invalid_record", "trace record has nonzero reserved bytes");
        }
        let pc = HexU64(u64::from_le_bytes(remaining[8..16].try_into().unwrap()));
        let cr3 = HexU64(u64::from_le_bytes(remaining[16..24].try_into().unwrap()));
        let address = HexU64(u64::from_le_bytes(remaining[24..32].try_into().unwrap()));
        let size = u64::from_le_bytes(remaining[32..40].try_into().unwrap());
        let value = remaining[40..56].try_into().expect("fixed value field");
        let instruction_len = remaining[2] as usize;
        if instruction_len > 16
            || remaining[56 + instruction_len..72]
                .iter()
                .any(|byte| *byte != 0)
        {
            return invalid(
                "invalid_record",
                "invalid instruction length or nonzero padding",
            );
        }
        let instruction = remaining[56..56 + instruction_len].to_vec();
        match remaining[0] {
            1 if remaining[1] == 0
                && instruction_len != 0
                && address.0 == 0
                && size == 0
                && remaining[40..56].iter().all(|byte| *byte == 0) =>
            {
                records.push(TraceRecord::Instruction {
                    pc,
                    cr3,
                    bytes: instruction,
                });
            }
            2 if matches!(remaining[1], 1 | 2)
                && (1..=16).contains(&size)
                && instruction_len != 0 =>
            {
                if remaining[40 + size as usize..56]
                    .iter()
                    .any(|byte| *byte != 0)
                {
                    return invalid("invalid_record", "memory value has nonzero padding");
                }
                records.push(TraceRecord::Memory {
                    pc,
                    cr3,
                    address,
                    size,
                    access: if remaining[1] == 1 {
                        MemoryAccess::Read
                    } else {
                        MemoryAccess::Write
                    },
                    value,
                    instruction,
                });
            }
            3 if remaining[1] == 0 && address.0 != 0 && size == 0 => {
                records.push(TraceRecord::Unsupported {
                    pc,
                    cr3,
                    operation: format!("unsupported_opcode_{:x}", address.0),
                });
            }
            4 if !overflow
                && pc.0 == 0
                && cr3.0 == 0
                && address.0 == 0
                && size == 0
                && remaining[1] == 0
                && remaining[40..56].iter().all(|byte| *byte == 0)
                && instruction_len == 0 =>
            {
                overflow = true
            }
            5 if (user_profile && cr3.0 == 0 || !user_profile && cr3.0 != 0)
                && remaining[1] == 0
                && pc.0 == 0
                && address.0 != 0
                && size != 0
                && instruction_len == 0
                && remaining[40..56].iter().all(|byte| *byte == 0) =>
            {
                records.push(TraceRecord::Input { cr3, address, size });
            }
            _ => return invalid("invalid_record", "unknown or malformed trace record"),
        }
        if records.len() as u64 > max_records {
            return invalid("invalid_record", "trace exceeds its declared record limit");
        }
        offset += TRACE_RECORD_LEN;
    }
}

fn invalid(kind: &str, message: &str) -> ParsedTrace {
    ParsedTrace {
        records: Vec::new(),
        quality: Quality::Invalid,
        unknown_overflow: false,
        errors: vec![error(kind, message)],
    }
}
fn error(kind: &str, actual: &str) -> ErrorRecord {
    ErrorRecord {
        kind: kind.to_owned(),
        field: None,
        expected: None,
        actual: Some(actual.to_owned()),
    }
}

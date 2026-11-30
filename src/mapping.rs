use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt::{self, Display, Formatter},
};

use crate::{
    agent::{ProcessMapping, ProcessObservation},
    loader::CodeImage,
    model::{AddressSpaceIdentity, BinaryId, GuestRange, HexU64, MappingId, MappingRecord, StepId},
};

const PAGE_SIZE: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingError {
    IdentityMismatch,
    InvalidProcess,
    MissingExecutableMapping,
    AmbiguousLoadBias,
    InconsistentMapping(String),
    IdExhausted,
}

impl Display for MappingError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::IdentityMismatch => {
                formatter.write_str("agent executable SHA-256 differs from BinaryId")
            }
            Self::InvalidProcess => formatter.write_str("invalid PID or process start generation"),
            Self::MissingExecutableMapping => {
                formatter.write_str("no unambiguous executable mapping for the target ELF")
            }
            Self::AmbiguousLoadBias => {
                formatter.write_str("multiple load biases match the target ELF")
            }
            Self::InconsistentMapping(message) => formatter.write_str(message),
            Self::IdExhausted => formatter.write_str("MappingId space exhausted"),
        }
    }
}

impl Error for MappingError {}

#[derive(Debug, Clone)]
pub struct MappingSpec<'a> {
    pub image: &'a CodeImage,
    pub binary_id: BinaryId,
    pub target_path: Vec<u8>,
    pub address_space: AddressSpaceIdentity,
}

#[derive(Debug)]
pub struct MappingTracker {
    next_id: u64,
    active: BTreeMap<u32, MappingRecord>,
    history: Vec<MappingRecord>,
}

impl Default for MappingTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl MappingTracker {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            active: BTreeMap::new(),
            history: Vec::new(),
        }
    }

    pub fn observe(
        &mut self,
        spec: MappingSpec<'_>,
        first_seen_step: StepId,
        observation: &ProcessObservation,
    ) -> Result<MappingRecord, MappingError> {
        let mapping_id = MappingId::new(self.next_id)?;
        let candidate =
            build_mapping_record(&spec, mapping_id, first_seen_step.clone(), observation)?;
        if let Some(active) = self.active.get(&observation.identity.pid) {
            if same_runtime_mapping(active, &candidate) {
                return Ok(active.clone());
            }
        }
        if let Some(mut previous) = self.active.remove(&observation.identity.pid) {
            previous.last_seen_step = Some(first_seen_step.clone());
            self.history.push(previous);
        }
        self.next_id = self
            .next_id
            .checked_add(1)
            .ok_or(MappingError::IdExhausted)?;
        self.active
            .insert(observation.identity.pid, candidate.clone());
        Ok(candidate)
    }

    pub fn unload(&mut self, pid: u32, last_seen_step: StepId) -> Option<MappingRecord> {
        let mut previous = self.active.remove(&pid)?;
        previous.last_seen_step = Some(last_seen_step);
        self.history.push(previous.clone());
        Some(previous)
    }

    pub fn active(&self, pid: u32) -> Option<&MappingRecord> {
        self.active.get(&pid)
    }

    pub fn history(&self) -> &[MappingRecord] {
        &self.history
    }
}

impl MappingId {
    fn new(number: u64) -> Result<Self, MappingError> {
        format!("map-{number:016}")
            .parse()
            .map_err(|_| MappingError::IdExhausted)
    }
}

fn build_mapping_record(
    spec: &MappingSpec<'_>,
    mapping_id: MappingId,
    first_seen_step: StepId,
    observation: &ProcessObservation,
) -> Result<MappingRecord, MappingError> {
    if observation.executable_sha256.as_str() != spec.binary_id.as_str() {
        return Err(MappingError::IdentityMismatch);
    }
    if observation.identity.pid == 0 || observation.identity.start_generation == 0 {
        return Err(MappingError::InvalidProcess);
    }
    let sections = spec
        .image
        .executable_ranges()
        .iter()
        .filter(|section| !section.bytes.is_empty())
        .collect::<Vec<_>>();
    if sections.is_empty() {
        return Err(MappingError::MissingExecutableMapping);
    }
    let mut candidates = BTreeSet::new();
    for mapping in observation.mappings.iter().filter(|mapping| {
        mapping
            .path_hex
            .as_ref()
            .is_some_and(|path| path.as_bytes() == spec.target_path)
    }) {
        validate_raw_mapping(mapping)?;
        if !is_executable(mapping) {
            continue;
        }
        for section in &sections {
            if mapping.offset.0 != align_down(section.file_offset) {
                continue;
            }
            let aligned_va = align_down(section.address);
            let Some(bias) = mapping.guest_start.0.checked_sub(aligned_va) else {
                continue;
            };
            if bias % PAGE_SIZE == 0 {
                candidates.insert(bias);
            }
        }
    }
    let Some(bias) = candidates.first().copied() else {
        return Err(MappingError::MissingExecutableMapping);
    };
    if candidates.len() != 1 {
        return Err(MappingError::AmbiguousLoadBias);
    }
    if !spec.image.is_pie() && bias != 0 {
        return Err(MappingError::InconsistentMapping(
            "non-PIE executable has a nonzero load bias".to_owned(),
        ));
    }

    let mut executable_ranges = Vec::with_capacity(sections.len());
    for section in sections {
        let expected_offset = align_down(section.file_offset);
        let start = bias
            .checked_add(section.address)
            .ok_or_else(|| MappingError::InconsistentMapping("guest VA overflow".to_owned()))?;
        let end = start
            .checked_add(section.bytes.len() as u64)
            .ok_or_else(|| MappingError::InconsistentMapping("guest VA overflow".to_owned()))?;
        let expected_start = align_down(start);
        let raw = observation
            .mappings
            .iter()
            .filter(|mapping| {
                mapping
                    .path_hex
                    .as_ref()
                    .is_some_and(|path| path.as_bytes() == spec.target_path)
            })
            .find(|mapping| {
                is_executable(mapping)
                    && mapping.offset.0 == expected_offset
                    && mapping.guest_start.0 == expected_start
                    && mapping.guest_end.0 >= end
            })
            .ok_or_else(|| {
                MappingError::InconsistentMapping(format!(
                    "missing executable mapping for ELF VA {:#x}",
                    section.address
                ))
            })?;
        let aligned_memory_end = bias
            .checked_add(section.address)
            .and_then(|address| address.checked_add(section.memory_size))
            .ok_or_else(|| MappingError::InconsistentMapping("guest VA overflow".to_owned()))?;
        if raw.guest_end.0 > align_up(aligned_memory_end)? {
            return Err(MappingError::InconsistentMapping(
                "raw executable mapping exceeds its ELF segment".to_owned(),
            ));
        }
        executable_ranges.push(GuestRange {
            guest_start: HexU64(start),
            guest_end: HexU64(end),
        });
    }
    executable_ranges.sort_by(|left, right| {
        left.guest_start
            .cmp(&right.guest_start)
            .then_with(|| left.guest_end.cmp(&right.guest_end))
    });
    let guest_start = executable_ranges
        .first()
        .expect("nonempty executable ranges")
        .guest_start;
    let guest_end = executable_ranges
        .last()
        .expect("nonempty executable ranges")
        .guest_end;
    Ok(MappingRecord {
        mapping_id,
        binary_id: spec.binary_id.clone(),
        load_bias: HexU64(bias),
        address_space: spec.address_space.clone(),
        process: observation.identity.clone(),
        guest_start,
        guest_end,
        executable_ranges,
        first_seen_step,
        last_seen_step: None,
        source: "agent_proc_maps_and_system_plugin".to_owned(),
        verification: vec![
            "elf_sha256".to_owned(),
            "proc_maps".to_owned(),
            "executable_ranges".to_owned(),
        ],
    })
}

fn same_runtime_mapping(left: &MappingRecord, right: &MappingRecord) -> bool {
    left.binary_id == right.binary_id
        && left.load_bias == right.load_bias
        && left.address_space == right.address_space
        && left.process == right.process
        && left.guest_start == right.guest_start
        && left.guest_end == right.guest_end
        && left.executable_ranges == right.executable_ranges
}

fn validate_raw_mapping(mapping: &ProcessMapping) -> Result<(), MappingError> {
    if mapping.guest_start >= mapping.guest_end || mapping.permissions.len() != 4 {
        return Err(MappingError::InconsistentMapping(
            "malformed target /proc mapping".to_owned(),
        ));
    }
    Ok(())
}

fn is_executable(mapping: &ProcessMapping) -> bool {
    mapping.permissions.as_bytes().get(2) == Some(&b'x')
}

fn align_down(value: u64) -> u64 {
    value / PAGE_SIZE * PAGE_SIZE
}

fn align_up(value: u64) -> Result<u64, MappingError> {
    value
        .checked_add(PAGE_SIZE - 1)
        .map(|value| value / PAGE_SIZE * PAGE_SIZE)
        .ok_or_else(|| MappingError::InconsistentMapping("page alignment overflow".to_owned()))
}

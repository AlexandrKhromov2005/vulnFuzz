use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt::{self, Display, Formatter},
};

use crate::{
    coverage::{ExecutionObservation, ParsedCoverageStream},
    disasm::{FlowKind, Instruction, vF_disasm_raw_bytes},
    loader::{CodeImage, vF_find_main},
    model::{
        AnalysisModel, AnalysisRevision, AnalyzerIdentity, AnalyzerParameters, BinaryId, Block,
        BlockId, BlockSource, Confidence, ContractArtifact, ContractError, CoverageSnapshot, Edge,
        EdgeKind, ExecutableRange, HexU64, MappingRecord, Quality, SCHEMA_VERSION, UnknownReason,
        UnknownRegion,
    },
};

const MAX_X86_INSTRUCTION_LEN: usize = 15;

#[derive(Debug)]
pub enum DynamicCfgError {
    Contract(ContractError),
    IdentityMismatch,
    InvalidCoverage,
    InvalidObservation(String),
    Disassembly(String),
    IncompatibleRevisions(String),
}

impl Display for DynamicCfgError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(error) => Display::fmt(error, formatter),
            Self::IdentityMismatch => formatter.write_str("mapping and analysis BinaryIds differ"),
            Self::InvalidCoverage => {
                formatter.write_str("invalid coverage cannot contribute dynamic CFG evidence")
            }
            Self::InvalidObservation(message) => formatter.write_str(message),
            Self::Disassembly(message) => formatter.write_str(message),
            Self::IncompatibleRevisions(message) => formatter.write_str(message),
        }
    }
}

impl Error for DynamicCfgError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Contract(error) => Some(error),
            _ => None,
        }
    }
}

impl From<ContractError> for DynamicCfgError {
    fn from(error: ContractError) -> Self {
        Self::Contract(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationUpdate {
    pub previous_revision: AnalysisRevision,
    pub analysis_revision: AnalysisRevision,
    pub accepted_blocks: Vec<BlockId>,
    pub rejected_pcs: Vec<HexU64>,
    pub new_blocks: Vec<BlockId>,
}

#[derive(Debug)]
pub struct DynamicCfg {
    image: CodeImage,
    binary_id: BinaryId,
    dynamic_pcs: BTreeSet<u64>,
    model: AnalysisModel,
}

impl DynamicCfg {
    pub fn new(image: &CodeImage, binary_id: BinaryId) -> Result<Self, DynamicCfgError> {
        let mut cfg = Self {
            image: image.clone(),
            binary_id: binary_id.clone(),
            dynamic_pcs: BTreeSet::new(),
            model: empty_model(binary_id),
        };
        cfg.rebuild()?;
        Ok(cfg)
    }

    pub fn model(&self) -> &AnalysisModel {
        &self.model
    }

    pub fn observe(
        &mut self,
        mapping: &MappingRecord,
        stream: &ParsedCoverageStream,
    ) -> Result<ObservationUpdate, DynamicCfgError> {
        if mapping.binary_id != self.binary_id {
            return Err(DynamicCfgError::IdentityMismatch);
        }
        mapping.validate_contents()?;
        if stream.quality == Quality::Invalid {
            return Err(DynamicCfgError::InvalidCoverage);
        }

        let mut observed = BTreeSet::new();
        for observation in &stream.observations {
            if observation.cr3 != mapping.address_space.cr3
                || !mapping.executable_ranges.iter().any(|range| {
                    observation.pc >= range.guest_start && observation.pc < range.guest_end
                })
            {
                continue;
            }
            observed.insert(validate_observation(
                observation,
                &self.image,
                mapping.load_bias.0,
            )?);
        }

        let previous_revision = self.model.analysis_revision.clone();
        let previous_blocks = self
            .model
            .blocks
            .iter()
            .map(|block| block.id.clone())
            .collect::<BTreeSet<_>>();
        let previous_dynamic_pcs = self.dynamic_pcs.clone();
        self.dynamic_pcs.extend(observed.iter().copied());
        if let Err(error) = self.rebuild() {
            self.dynamic_pcs = previous_dynamic_pcs;
            return Err(error);
        }

        let current_blocks = self
            .model
            .blocks
            .iter()
            .map(|block| block.id.clone())
            .collect::<BTreeSet<_>>();
        let accepted = observed
            .iter()
            .filter_map(|pc| {
                let id = BlockId {
                    binary_id: self.binary_id.clone(),
                    start_elf_va: HexU64(*pc),
                };
                current_blocks.contains(&id).then_some(id)
            })
            .collect::<Vec<_>>();
        let rejected_pcs = observed
            .iter()
            .filter(|pc| {
                !current_blocks.contains(&BlockId {
                    binary_id: self.binary_id.clone(),
                    start_elf_va: HexU64(**pc),
                })
            })
            .map(|pc| HexU64(*pc))
            .collect();
        Ok(ObservationUpdate {
            previous_revision,
            analysis_revision: self.model.analysis_revision.clone(),
            accepted_blocks: accepted,
            rejected_pcs,
            new_blocks: current_blocks
                .difference(&previous_blocks)
                .cloned()
                .collect(),
        })
    }

    fn rebuild(&mut self) -> Result<(), DynamicCfgError> {
        self.model = ModelBuilder::new(&self.image, &self.binary_id, &self.dynamic_pcs).build()?;
        Ok(())
    }
}

fn empty_model(binary_id: BinaryId) -> AnalysisModel {
    AnalysisModel {
        schema_version: SCHEMA_VERSION.to_owned(),
        artifact: AnalysisModel::ARTIFACT.to_owned(),
        binary_id,
        analysis_revision:
            "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("fixed SHA-256 placeholder"),
        analyzer: AnalyzerIdentity {
            name: "vulnFuzz-dynamic-cfg".to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        },
        parameters: AnalyzerParameters {
            isa: "x86_64".to_owned(),
            static_recursive_descent: true,
            dynamic_block_validation: true,
        },
        executable_ranges: Vec::new(),
        blocks: Vec::new(),
        edges: Vec::new(),
        unknown_regions: Vec::new(),
    }
}

fn validate_observation(
    observation: &ExecutionObservation,
    image: &CodeImage,
    load_bias: u64,
) -> Result<u64, DynamicCfgError> {
    let elf_va = observation.pc.0.checked_sub(load_bias).ok_or_else(|| {
        DynamicCfgError::InvalidObservation(format!(
            "executed PC {:#x} underflows the mapping load bias",
            observation.pc.0
        ))
    })?;
    let len = usize::from(observation.instruction_len);
    if len == 0 || len > MAX_X86_INSTRUCTION_LEN {
        return Err(DynamicCfgError::InvalidObservation(format!(
            "invalid instruction length {len} at {:#x}",
            observation.pc.0
        )));
    }
    let expected = image.read_va(elf_va, len).ok_or_else(|| {
        DynamicCfgError::InvalidObservation(format!(
            "executed PC {:#x} is outside file-backed executable ranges",
            observation.pc.0
        ))
    })?;
    if observation.instruction_bytes[..len] != *expected {
        return Err(DynamicCfgError::InvalidObservation(format!(
            "execution-time instruction bytes differ from the ELF at {:#x}",
            observation.pc.0
        )));
    }
    Ok(elf_va)
}

struct ModelBuilder<'a> {
    image: &'a CodeImage,
    binary_id: &'a BinaryId,
    dynamic_pcs: &'a BTreeSet<u64>,
    main_hint: Option<u64>,
    leaders: BTreeSet<u64>,
    pending: BTreeSet<(u8, u64)>,
    instructions: BTreeMap<u64, Instruction>,
    unknown: BTreeSet<UnknownRegion>,
}

impl<'a> ModelBuilder<'a> {
    fn new(image: &'a CodeImage, binary_id: &'a BinaryId, dynamic_pcs: &'a BTreeSet<u64>) -> Self {
        let main_hint = vF_find_main(image);
        let mut leaders = dynamic_pcs.clone();
        let mut pending = dynamic_pcs
            .iter()
            .map(|pc| (0, *pc))
            .collect::<BTreeSet<_>>();
        leaders.insert(image.entry());
        pending.insert((1, image.entry()));
        if let Some(main) = main_hint {
            leaders.insert(main);
            pending.insert((2, main));
        }
        Self {
            image,
            binary_id,
            dynamic_pcs,
            main_hint,
            leaders,
            pending,
            instructions: BTreeMap::new(),
            unknown: BTreeSet::new(),
        }
    }

    fn build(mut self) -> Result<AnalysisModel, DynamicCfgError> {
        while let Some((_, pc)) = self.pending.pop_first() {
            self.explore(pc)?;
        }
        let blocks = self.make_blocks();
        let block_ids = blocks
            .iter()
            .map(|block| block.id.clone())
            .collect::<BTreeSet<_>>();
        let edges = self.make_edges(&blocks, &block_ids);
        self.add_unexplored_regions();

        let mut model = empty_model(self.binary_id.clone());
        model.executable_ranges = self
            .image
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
            .collect();
        model.blocks = blocks;
        model.edges = edges.into_iter().collect();
        model.unknown_regions = self.unknown.into_iter().collect();
        model.refresh_analysis_revision()?;
        model.validate()?;
        Ok(model)
    }

    fn explore(&mut self, start: u64) -> Result<(), DynamicCfgError> {
        if !self.contains_va(start) {
            self.add_unmapped(start);
            return Ok(());
        }
        let mut pc = start;
        loop {
            if self.instructions.contains_key(&pc) {
                if pc != start {
                    self.leaders.insert(pc);
                }
                return Ok(());
            }
            if let Some((_, instruction)) = self
                .instructions
                .range(..=pc)
                .next_back()
                .filter(|(_, instruction)| instruction_end(instruction) > pc)
            {
                let end = instruction_end(instruction);
                self.unknown.insert(UnknownRegion {
                    start_elf_va: HexU64(pc),
                    end_elf_va: HexU64(end),
                    reason: UnknownReason::ConflictingBoundaries,
                });
                return Ok(());
            }

            let instruction = match self.decode(pc)? {
                Some(instruction) => instruction,
                None => return Ok(()),
            };
            let next = instruction_end(&instruction);
            let overlaps = self
                .instructions
                .range(..next)
                .filter(|(address, existing)| **address < next && instruction_end(existing) > pc)
                .map(|(address, existing)| (*address, instruction_end(existing)))
                .collect::<Vec<_>>();
            if !overlaps.is_empty() {
                let conflict_start = overlaps
                    .iter()
                    .map(|(address, _)| *address)
                    .min()
                    .unwrap_or(pc)
                    .min(pc);
                let conflict_end = overlaps
                    .iter()
                    .map(|(_, end)| *end)
                    .max()
                    .unwrap_or(next)
                    .max(next);
                self.unknown.insert(UnknownRegion {
                    start_elf_va: HexU64(conflict_start),
                    end_elf_va: HexU64(conflict_end),
                    reason: UnknownReason::ConflictingBoundaries,
                });
                return Ok(());
            }

            let flow = instruction.flow;
            let target = instruction.target;
            self.instructions.insert(pc, instruction);
            match flow {
                FlowKind::Sequential if is_terminal(self.instructions[&pc].mnemonic.as_str()) => {
                    return Ok(());
                }
                FlowKind::Sequential => {
                    if !self.contains_va(next) {
                        self.add_unmapped(next);
                        return Ok(());
                    }
                    pc = next;
                }
                FlowKind::CondJump => {
                    self.enqueue_direct_target(target);
                    self.enqueue_continuation(next);
                    return Ok(());
                }
                FlowKind::Jump => {
                    self.enqueue_direct_target(target);
                    return Ok(());
                }
                FlowKind::Call => {
                    self.enqueue_direct_target(target);
                    self.enqueue_continuation(next);
                    return Ok(());
                }
                FlowKind::Return => return Ok(()),
            }
        }
    }

    fn decode(&mut self, pc: u64) -> Result<Option<Instruction>, DynamicCfgError> {
        let Some(section) = self.image.executable_ranges().iter().find(|section| {
            pc >= section.address && pc < section.address + section.bytes.len() as u64
        }) else {
            self.add_unmapped(pc);
            return Ok(None);
        };
        let section_end = section.address + section.bytes.len() as u64;
        let available = usize::try_from(section_end - pc)
            .expect("executable range length must fit host memory")
            .min(MAX_X86_INSTRUCTION_LEN);
        let bytes = self
            .image
            .read_va(pc, available)
            .expect("range was checked against the same image");
        let decoded = vF_disasm_raw_bytes(bytes, pc)
            .map_err(|error| DynamicCfgError::Disassembly(error.to_string()))?;
        if let Some(instruction) = decoded.instructions.into_iter().next() {
            return Ok(Some(instruction));
        }
        let (end, reason) = if available < MAX_X86_INSTRUCTION_LEN {
            (section_end, UnknownReason::TruncatedInstruction)
        } else {
            (pc + 1, UnknownReason::Undecodable)
        };
        self.unknown.insert(UnknownRegion {
            start_elf_va: HexU64(pc),
            end_elf_va: HexU64(end),
            reason,
        });
        Ok(None)
    }

    fn contains_va(&self, pc: u64) -> bool {
        self.image.read_va(pc, 1).is_some()
    }

    fn enqueue_direct_target(&mut self, target: Option<u64>) {
        let Some(target) = target else {
            return;
        };
        if !self.contains_va(target) {
            self.add_unmapped(target);
            return;
        }
        self.leaders.insert(target);
        self.pending.insert((2, target));
    }

    fn enqueue_continuation(&mut self, next: u64) {
        if !self.contains_va(next) {
            self.add_unmapped(next);
            return;
        }
        self.leaders.insert(next);
        self.pending.insert((2, next));
    }

    fn add_unmapped(&mut self, pc: u64) {
        if let Some(end) = pc.checked_add(1) {
            self.unknown.insert(UnknownRegion {
                start_elf_va: HexU64(pc),
                end_elf_va: HexU64(end),
                reason: UnknownReason::UnmappedStatic,
            });
        }
    }

    fn make_blocks(&self) -> Vec<Block> {
        let mut blocks = Vec::new();
        for start in &self.leaders {
            if !self.instructions.contains_key(start) {
                continue;
            }
            let mut pc = *start;
            let mut starts = Vec::new();
            let end;
            loop {
                let instruction = &self.instructions[&pc];
                starts.push(HexU64(pc));
                let next = instruction_end(instruction);
                if instruction.flow != FlowKind::Sequential
                    || is_terminal(&instruction.mnemonic)
                    || self.leaders.contains(&next)
                    || !self.instructions.contains_key(&next)
                {
                    end = next;
                    break;
                }
                pc = next;
            }
            let dynamic = self.dynamic_pcs.contains(start);
            blocks.push(Block {
                id: BlockId {
                    binary_id: self.binary_id.clone(),
                    start_elf_va: HexU64(*start),
                },
                end_elf_va: HexU64(end),
                instruction_start_elf_vas: starts,
                confidence: if dynamic {
                    Confidence::Validated
                } else {
                    Confidence::Speculative
                },
                source: if dynamic {
                    BlockSource::Dynamic
                } else if self.main_hint == Some(*start) && *start != self.image.entry() {
                    BlockSource::Hint
                } else {
                    BlockSource::Static
                },
            });
        }
        blocks
    }

    fn make_edges(&self, blocks: &[Block], block_ids: &BTreeSet<BlockId>) -> BTreeSet<Edge> {
        let mut edges = BTreeSet::new();
        for block in blocks {
            let site = block
                .instruction_start_elf_vas
                .last()
                .expect("validated blocks contain instructions")
                .0;
            let instruction = &self.instructions[&site];
            let next = instruction_end(instruction);
            match instruction.flow {
                FlowKind::Sequential if !is_terminal(&instruction.mnemonic) => {
                    self.insert_edge(
                        &mut edges,
                        block_ids,
                        &block.id,
                        site,
                        EdgeKind::Fallthrough,
                        Some(next),
                    );
                }
                FlowKind::CondJump => {
                    self.insert_edge(
                        &mut edges,
                        block_ids,
                        &block.id,
                        site,
                        EdgeKind::Taken,
                        instruction.target,
                    );
                    self.insert_edge(
                        &mut edges,
                        block_ids,
                        &block.id,
                        site,
                        EdgeKind::Fallthrough,
                        Some(next),
                    );
                }
                FlowKind::Jump => {
                    self.insert_edge(
                        &mut edges,
                        block_ids,
                        &block.id,
                        site,
                        EdgeKind::Jump,
                        instruction.target,
                    );
                }
                FlowKind::Call => {
                    self.insert_edge(
                        &mut edges,
                        block_ids,
                        &block.id,
                        site,
                        EdgeKind::Call,
                        instruction.target,
                    );
                    self.insert_edge(
                        &mut edges,
                        block_ids,
                        &block.id,
                        site,
                        EdgeKind::Continuation,
                        Some(next),
                    );
                }
                FlowKind::Return => {
                    edges.insert(Edge {
                        from: block.id.clone(),
                        kind: EdgeKind::Return,
                        site_elf_va: HexU64(site),
                        to: None,
                        unresolved_reason: None,
                    });
                }
                FlowKind::Sequential => {}
            }
        }
        edges
    }

    fn insert_edge(
        &self,
        edges: &mut BTreeSet<Edge>,
        block_ids: &BTreeSet<BlockId>,
        from: &BlockId,
        site: u64,
        kind: EdgeKind,
        target: Option<u64>,
    ) {
        let target_id = target.map(|target| BlockId {
            binary_id: self.binary_id.clone(),
            start_elf_va: HexU64(target),
        });
        if let Some(target_id) = target_id.as_ref()
            && block_ids.contains(target_id)
        {
            edges.insert(Edge {
                from: from.clone(),
                kind,
                site_elf_va: HexU64(site),
                to: Some(target_id.clone()),
                unresolved_reason: None,
            });
            return;
        }
        let reason = match target {
            None => "indirect_target_unresolved".to_owned(),
            Some(target) if !self.contains_va(target) => "unmapped_static".to_owned(),
            Some(target) => self
                .unknown
                .iter()
                .find(|unknown| target >= unknown.start_elf_va.0 && target < unknown.end_elf_va.0)
                .map(|unknown| match unknown.reason {
                    UnknownReason::Undecodable => "undecodable",
                    UnknownReason::TruncatedInstruction => "truncated_instruction",
                    UnknownReason::ConflictingBoundaries => "conflicting_boundaries",
                    UnknownReason::Unexplored => "unexplored",
                    UnknownReason::UnmappedStatic => "unmapped_static",
                })
                .unwrap_or("target_not_decoded")
                .to_owned(),
        };
        edges.insert(Edge {
            from: from.clone(),
            kind: EdgeKind::Unresolved,
            site_elf_va: HexU64(site),
            to: None,
            unresolved_reason: Some(reason),
        });
    }

    fn add_unexplored_regions(&mut self) {
        for section in self
            .image
            .executable_ranges()
            .iter()
            .filter(|section| !section.bytes.is_empty())
        {
            let start = section.address;
            let end = section.address + section.bytes.len() as u64;
            let mut covered = self
                .instructions
                .range(start..end)
                .map(|(address, instruction)| (*address, instruction_end(instruction)))
                .chain(self.unknown.iter().filter_map(|unknown| {
                    let unknown_start = unknown.start_elf_va.0.max(start);
                    let unknown_end = unknown.end_elf_va.0.min(end);
                    (unknown_start < unknown_end).then_some((unknown_start, unknown_end))
                }))
                .collect::<Vec<_>>();
            covered.sort_unstable();
            let mut cursor = start;
            for (known_start, known_end) in covered {
                if cursor < known_start {
                    self.unknown.insert(UnknownRegion {
                        start_elf_va: HexU64(cursor),
                        end_elf_va: HexU64(known_start.min(end)),
                        reason: UnknownReason::Unexplored,
                    });
                }
                cursor = cursor.max(known_end);
            }
            if cursor < end {
                self.unknown.insert(UnknownRegion {
                    start_elf_va: HexU64(cursor),
                    end_elf_va: HexU64(end),
                    reason: UnknownReason::Unexplored,
                });
            }
        }
    }
}

fn instruction_end(instruction: &Instruction) -> u64 {
    instruction.address + u64::from(instruction.size)
}

fn is_terminal(mnemonic: &str) -> bool {
    matches!(mnemonic, "hlt" | "ud2")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageComparison {
    pub denominator: Vec<BlockId>,
    pub baseline_covered: Vec<BlockId>,
    pub current_covered: Vec<BlockId>,
    pub newly_covered: Vec<BlockId>,
}

pub fn compare_coverage(
    baseline_model: &AnalysisModel,
    baseline: &CoverageSnapshot,
    current_model: &AnalysisModel,
    current: &CoverageSnapshot,
) -> Result<CoverageComparison, DynamicCfgError> {
    baseline_model.validate()?;
    current_model.validate()?;
    baseline.validate()?;
    current.validate()?;
    if baseline.quality == Quality::Invalid || current.quality == Quality::Invalid {
        return Err(DynamicCfgError::InvalidCoverage);
    }
    if baseline_model.binary_id != current_model.binary_id
        || baseline.binary_id != baseline_model.binary_id
        || current.binary_id != current_model.binary_id
        || baseline.analysis_revision != baseline_model.analysis_revision
        || current.analysis_revision != current_model.analysis_revision
    {
        return Err(DynamicCfgError::IncompatibleRevisions(
            "coverage identity does not match its AnalysisModel".to_owned(),
        ));
    }
    let current_ids = current_model
        .blocks
        .iter()
        .map(|block| block.id.clone())
        .collect::<BTreeSet<_>>();
    if let Some(missing) = baseline_model
        .blocks
        .iter()
        .map(|block| &block.id)
        .find(|id| !current_ids.contains(*id))
    {
        return Err(DynamicCfgError::IncompatibleRevisions(format!(
            "baseline block {}/{} is absent from the current model",
            missing.binary_id, missing.start_elf_va
        )));
    }
    validate_coverage_blocks(baseline, baseline_model)?;
    validate_coverage_blocks(current, current_model)?;

    let baseline_covered = baseline
        .covered_blocks
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    let current_covered = current
        .covered_blocks
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    Ok(CoverageComparison {
        denominator: current_ids.into_iter().collect(),
        newly_covered: current_covered
            .difference(&baseline_covered)
            .cloned()
            .collect(),
        baseline_covered: baseline_covered.into_iter().collect(),
        current_covered: current_covered.into_iter().collect(),
    })
}

fn validate_coverage_blocks(
    coverage: &CoverageSnapshot,
    model: &AnalysisModel,
) -> Result<(), DynamicCfgError> {
    if coverage
        .covered_blocks
        .iter()
        .any(|block| model.block(block).is_none())
    {
        return Err(DynamicCfgError::IncompatibleRevisions(
            "coverage references a block outside its AnalysisModel".to_owned(),
        ));
    }
    Ok(())
}

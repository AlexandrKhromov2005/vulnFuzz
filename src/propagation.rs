use std::collections::{BTreeMap, BTreeSet};

use crate::{
    disasm::{Instruction, Operand, vF_disasm_raw_bytes},
    model::{AnalysisModel, BlockId, EdgeKind, HexU64, MappingRecord, SourceId, TestCase},
    path_predicate::{BitVector, Comparison, PathCondition, variable},
    symbolic::{GuestSourceRange, TaintAnalysis, TaintError, analyze_taint},
    trace::{MemoryAccess, ParsedTrace, TraceRecord},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropagatedCondition {
    pub branch_pc: HexU64,
    pub condition: PathCondition,
}

#[derive(Debug)]
pub struct PropagationAnalysis {
    pub base: TaintAnalysis,
    pub conditions: Vec<PropagatedCondition>,
    pub propagation_losses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedCondition {
    pub site_elf_va: HexU64,
    pub target: BlockId,
    pub condition: PathCondition,
}

pub fn propagate_taint(
    scenario: &TestCase,
    mapping: &MappingRecord,
    sources: &[GuestSourceRange],
    trace: &ParsedTrace,
) -> Result<PropagationAnalysis, TaintError> {
    let base = analyze_taint(scenario, mapping, sources, trace)?;
    let mut engine = Engine {
        mapping,
        sources,
        registers: BTreeMap::new(),
        memory: BTreeMap::new(),
        stack: BTreeMap::new(),
        pending: None,
        boolean_conditions: BTreeMap::new(),
        conditions: Vec::new(),
        losses: Vec::new(),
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
            engine.pending = None;
            continue;
        }
        let (bytes, memory) = match record {
            TraceRecord::Instruction { bytes, .. } => (bytes, None),
            TraceRecord::Memory {
                address,
                access,
                size,
                value,
                instruction,
                ..
            } => (
                instruction,
                Some(MemoryEvent {
                    address: address.0,
                    size: *size as usize,
                    access: *access,
                    value: *value,
                }),
            ),
            TraceRecord::Unsupported { pc, operation, .. } => {
                engine.clear_all(*pc, operation);
                continue;
            }
            TraceRecord::Input { .. } => unreachable!(),
        };
        let decoded = match vF_disasm_raw_bytes(bytes, record.pc().0) {
            Ok(decoded) => decoded,
            Err(_) => {
                engine.clear_all(record.pc(), "undecodable_instruction");
                continue;
            }
        };
        if !decoded.is_complete() || decoded.instructions.len() != 1 {
            engine.clear_all(record.pc(), "undecodable_instruction");
            continue;
        }
        let instruction = &decoded.instructions[0];
        if memory.is_none()
            && instruction.mnemonic != "lea"
            && instruction
                .operands_detail
                .iter()
                .any(|operand| matches!(operand, Operand::Mem { .. }))
        {
            continue;
        }
        if let Some(operation) = crate::symbolic::unsupported_operation(record.pc().0, bytes) {
            engine.clear_all(record.pc(), &operation);
            continue;
        }
        engine.process(instruction, memory);
    }
    Ok(PropagationAnalysis {
        base,
        conditions: engine.conditions,
        propagation_losses: engine.losses,
    })
}

pub fn select_condition_for_target(
    model: &AnalysisModel,
    mapping: &MappingRecord,
    analysis: &PropagationAnalysis,
    target: &BlockId,
) -> Result<SelectedCondition, TaintError> {
    if target.binary_id != model.binary_id
        || mapping.binary_id != model.binary_id
        || model.block(target).is_none()
    {
        return Err(TaintError(
            "target block is outside the analysis model".to_owned(),
        ));
    }
    for propagated in &analysis.conditions {
        let site = propagated
            .branch_pc
            .0
            .checked_sub(mapping.load_bias.0)
            .ok_or_else(|| TaintError("branch PC is below the mapping load bias".to_owned()))?;
        let edges = model
            .edges
            .iter()
            .filter(|edge| edge.site_elf_va.0 == site)
            .collect::<Vec<_>>();
        for edge in &edges {
            if edge.to.as_ref() == Some(target) && edge.kind == EdgeKind::Taken {
                return Ok(SelectedCondition {
                    site_elf_va: HexU64(site),
                    target: target.clone(),
                    condition: propagated.condition.clone(),
                });
            }
        }
        for edge in &edges {
            if edge.to.as_ref() == Some(target) && edge.kind == EdgeKind::Fallthrough {
                return Ok(SelectedCondition {
                    site_elf_va: HexU64(site),
                    target: target.clone(),
                    condition: propagated.condition.invert(),
                });
            }
        }
    }
    Err(TaintError(
        "no propagated condition reaches the requested target block".to_owned(),
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ByteOrigin {
    Source(SourceId),
    Concrete(u8),
    Zero,
    Unknown,
}

impl ByteOrigin {
    fn has_source(&self) -> bool {
        matches!(self, Self::Source(_))
    }
}

#[derive(Debug, Clone, Copy)]
struct MemoryEvent {
    address: u64,
    size: usize,
    access: MemoryAccess,
    value: [u8; 16],
}

#[derive(Debug)]
struct PendingComparison {
    left: BitVector,
    right: BitVector,
}

#[derive(Debug)]
enum PendingCondition {
    Comparison(PendingComparison),
    Boolean(PathCondition),
}

#[derive(Debug, Clone)]
struct RegisterCondition {
    offset: usize,
    condition: PathCondition,
}

#[derive(Debug, Clone)]
struct StackValue {
    bytes: Vec<ByteOrigin>,
    condition: Option<RegisterCondition>,
}

struct Engine<'a> {
    mapping: &'a MappingRecord,
    sources: &'a [GuestSourceRange],
    registers: BTreeMap<&'static str, Vec<ByteOrigin>>,
    memory: BTreeMap<u64, ByteOrigin>,
    stack: BTreeMap<u64, StackValue>,
    pending: Option<PendingCondition>,
    boolean_conditions: BTreeMap<&'static str, RegisterCondition>,
    conditions: Vec<PropagatedCondition>,
    losses: Vec<String>,
}

impl Engine<'_> {
    fn process(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>) {
        let pc = HexU64(instruction.address);
        let mnemonic = instruction.mnemonic.as_str();
        if mnemonic.starts_with('j') && mnemonic != "jmp" {
            self.branch(pc, mnemonic);
            return;
        }
        if mnemonic.starts_with("set") {
            self.setcc(instruction, pc);
            return;
        }
        self.pending = None;
        match mnemonic {
            "mov" | "movabs" => self.mov(instruction, memory, pc),
            "movzx" => self.movzx(instruction, memory, pc),
            "cmp" => self.compare(instruction, memory, pc),
            "test" => self.test(instruction, pc),
            "nop" | "endbr64" | "jmp" | "ret" => {}
            "push" => self.push(instruction, memory, pc),
            "pop" => self.pop(instruction, memory, pc),
            "call" => self.call(pc),
            "xor" => self.xor(instruction, memory, pc),
            "movsx" | "lea" | "add" | "sub" | "and" | "or" | "shl" | "shr" | "sar" => {
                self.unsupported_transform(instruction, memory, pc)
            }
            _ => self.clear_all(pc, "unsupported_propagation"),
        }
    }

    fn mov(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>, pc: HexU64) {
        let operands = &instruction.operands_detail;
        match (operands.first(), operands.get(1), memory) {
            (Some(Operand::Reg(destination)), Some(source), _) => {
                let value = match source {
                    Operand::Imm(immediate) => {
                        let width = register_alias(destination)
                            .map(|alias| alias.width)
                            .unwrap_or(8);
                        immediate.to_le_bytes()[..width]
                            .iter()
                            .map(|byte| ByteOrigin::Concrete(*byte))
                            .collect()
                    }
                    _ => match self.read_operand(source, memory, pc) {
                        Some(value) => value,
                        None => return,
                    },
                };
                self.write_register(destination, value, pc);
            }
            (Some(Operand::Mem { .. }), Some(source), Some(event))
                if event.access == MemoryAccess::Write =>
            {
                let value = match self.read_operand(source, memory, pc) {
                    Some(value) => value,
                    None => return,
                };
                self.write_memory(event, value, pc);
            }
            _ => self.loss(pc, "unsupported_mov_operands"),
        }
    }

    fn movzx(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>, pc: HexU64) {
        let operands = &instruction.operands_detail;
        let (Some(Operand::Reg(destination)), Some(source)) = (operands.first(), operands.get(1))
        else {
            self.loss(pc, "unsupported_movzx_operands");
            return;
        };
        let Some(mut source) = self.read_operand(source, memory, pc) else {
            return;
        };
        let Some(alias) = register_alias(destination) else {
            self.loss(pc, "unsupported_destination_register");
            return;
        };
        source.truncate(alias.width);
        source.resize(alias.width, ByteOrigin::Zero);
        self.write_register(destination, source, pc);
    }

    fn compare(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>, pc: HexU64) {
        let operands = &instruction.operands_detail;
        let (Some(left), Some(right)) = (operands.first(), operands.get(1)) else {
            return;
        };
        let symbolic = self.operand_tainted(left)
            || self.operand_tainted(right)
            || memory
                .filter(|event| event.access == MemoryAccess::Read)
                .is_some_and(|event| self.read_memory(event).iter().any(ByteOrigin::has_source));
        let width = operand_width(left, memory).or_else(|| operand_width(right, memory));
        let Some(width) = width else {
            if symbolic {
                self.loss(pc, "unknown_comparison_width");
            }
            return;
        };
        if width == 0 || width > 8 {
            if symbolic {
                self.loss(pc, "comparison_has_unknown_or_overwide_operand");
            }
            return;
        }
        let left = self.comparison_value(left, memory, width, pc);
        let right = self.comparison_value(right, memory, width, pc);
        match (left, right) {
            (Some(left), Some(right)) => {
                if left.sources.is_empty() && right.sources.is_empty() {
                    return;
                }
                match left.compare(&right, Comparison::Eq) {
                    Ok(_) => {
                        self.pending = Some(PendingCondition::Comparison(PendingComparison {
                            left,
                            right,
                        }));
                    }
                    Err(error) => self.loss(pc, &error),
                }
            }
            _ if symbolic => self.loss(pc, "comparison_has_unknown_or_overwide_operand"),
            _ => {}
        }
    }

    fn test(&mut self, instruction: &Instruction, pc: HexU64) {
        let operands = &instruction.operands_detail;
        let (Some(Operand::Reg(left)), Some(Operand::Reg(right))) =
            (operands.first(), operands.get(1))
        else {
            if operands.iter().any(|operand| self.operand_tainted(operand)) {
                self.loss(pc, "unsupported_test_operands");
            }
            return;
        };
        if register_alias(left).map(|alias| alias.name)
            != register_alias(right).map(|alias| alias.name)
            || register_alias(left).map(|alias| alias.offset)
                != register_alias(right).map(|alias| alias.offset)
            || register_alias(left).map(|alias| alias.width)
                != register_alias(right).map(|alias| alias.width)
        {
            if self.register_tainted(left) || self.register_tainted(right) {
                self.loss(pc, "test_of_distinct_registers");
            }
            return;
        }
        let Some(alias) = register_alias(left) else {
            self.loss(pc, "unsupported_source_register");
            return;
        };
        let Some(value) = self.read_operand(&Operand::Reg(left.clone()), None, pc) else {
            return;
        };
        if let Some(stored) = self.boolean_conditions.get(alias.name).cloned()
            && stored.offset >= alias.offset
            && stored.offset < alias.offset + alias.width
        {
            if value.iter().enumerate().all(|(index, byte)| {
                alias.offset + index == stored.offset || matches!(byte, ByteOrigin::Zero)
            }) {
                self.pending = Some(PendingCondition::Boolean(stored.condition));
            } else {
                self.loss(pc, "boolean_register_has_unknown_bytes");
            }
            return;
        }
        if !value.iter().any(ByteOrigin::has_source) {
            return;
        }
        match bitvector(&value) {
            Ok(left) => {
                let right = BitVector {
                    width: left.width,
                    expression: zero(left.width),
                    sources: BTreeSet::new(),
                };
                self.pending = Some(PendingCondition::Comparison(PendingComparison {
                    left,
                    right,
                }));
            }
            Err(error) => self.loss(pc, &error),
        }
    }

    fn setcc(&mut self, instruction: &Instruction, pc: HexU64) {
        let pending = self.pending.take();
        let Some(Operand::Reg(destination)) = instruction.operands_detail.first() else {
            self.loss(pc, "unsupported_setcc_destination");
            return;
        };
        let Some(alias) = register_alias(destination).filter(|alias| alias.width == 1) else {
            self.loss(pc, "unsupported_setcc_destination");
            return;
        };
        self.write_register(destination, vec![ByteOrigin::Unknown], pc);
        let Some(PendingCondition::Comparison(pending)) = pending else {
            if matches!(pending, Some(PendingCondition::Boolean(_))) {
                self.loss(pc, "unsupported_setcc_after_boolean_test");
            }
            return;
        };
        let Some(comparison) = comparison_for_setcc(instruction.mnemonic.as_str()) else {
            self.loss(pc, "unsupported_setcc");
            return;
        };
        match pending.left.compare(&pending.right, comparison) {
            Ok(condition) => {
                self.boolean_conditions.insert(
                    alias.name,
                    RegisterCondition {
                        offset: alias.offset,
                        condition,
                    },
                );
            }
            Err(error) => self.loss(pc, &error),
        }
    }

    fn xor(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>, pc: HexU64) {
        let operands = &instruction.operands_detail;
        if memory.is_none()
            && let (Some(Operand::Reg(left)), Some(Operand::Reg(right))) =
                (operands.first(), operands.get(1))
            && let (Some(left), Some(right)) = (register_alias(left), register_alias(right))
            && left.name == right.name
            && left.offset == right.offset
            && left.width == right.width
            && let Some(Operand::Reg(destination)) = operands.first()
        {
            self.write_register(destination, vec![ByteOrigin::Zero; left.width], pc);
            return;
        }
        self.unsupported_transform(instruction, memory, pc);
    }

    fn branch(&mut self, pc: HexU64, mnemonic: &str) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let condition = match pending {
            PendingCondition::Comparison(pending) => {
                let Some(comparison) = comparison_for_jump(mnemonic) else {
                    self.loss(pc, "unsupported_conditional_jump");
                    return;
                };
                pending.left.compare(&pending.right, comparison)
            }
            PendingCondition::Boolean(condition) => match mnemonic {
                "jne" | "jnz" => Ok(condition),
                "je" | "jz" => Ok(condition.invert()),
                _ => {
                    self.loss(pc, "unsupported_boolean_conditional_jump");
                    return;
                }
            },
        };
        match condition {
            Ok(condition) => self.conditions.push(PropagatedCondition {
                branch_pc: pc,
                condition,
            }),
            Err(error) => self.loss(pc, &error),
        }
    }

    fn comparison_value(
        &mut self,
        operand: &Operand,
        memory: Option<MemoryEvent>,
        width: usize,
        pc: HexU64,
    ) -> Option<BitVector> {
        match operand {
            Operand::Imm(value) => {
                let bytes = value.to_le_bytes();
                BitVector::constant_le(&bytes[..width])
                    .map_err(|error| self.loss(pc, &error))
                    .ok()
            }
            _ => {
                let value = self.read_operand(operand, memory, pc)?;
                if value.len() != width {
                    self.loss(pc, "comparison_operand_width_mismatch");
                    return None;
                }
                if !value.iter().any(ByteOrigin::has_source)
                    && value.iter().any(|byte| matches!(byte, ByteOrigin::Unknown))
                {
                    return None;
                }
                bitvector(&value)
                    .map_err(|error| self.loss(pc, &error))
                    .ok()
            }
        }
    }

    fn read_operand(
        &mut self,
        operand: &Operand,
        memory: Option<MemoryEvent>,
        pc: HexU64,
    ) -> Option<Vec<ByteOrigin>> {
        match operand {
            Operand::Reg(name) => self.read_register(name, pc),
            Operand::Mem { .. } => {
                let Some(event) = memory.filter(|event| event.access == MemoryAccess::Read) else {
                    self.loss(pc, "missing_memory_read_value");
                    return None;
                };
                Some(self.read_memory(event))
            }
            Operand::Imm(value) => {
                let width = memory.map(|event| event.size).unwrap_or(8).min(8);
                Some(
                    value.to_le_bytes()[..width]
                        .iter()
                        .map(|byte| ByteOrigin::Concrete(*byte))
                        .collect(),
                )
            }
            Operand::Other => {
                self.loss(pc, "unsupported_operand");
                None
            }
        }
    }

    fn read_memory(&self, event: MemoryEvent) -> Vec<ByteOrigin> {
        (0..event.size)
            .map(|index| {
                let address = event.address + index as u64;
                for source in self.sources {
                    if source.mapping_id != self.mapping.mapping_id {
                        continue;
                    }
                    let start = source.guest_start.0;
                    let end = start + source.source_id.length;
                    if address >= start && address < end {
                        let mut source_id = source.source_id.clone();
                        source_id.offset += address - start;
                        source_id.length = 1;
                        return ByteOrigin::Source(source_id);
                    }
                }
                match self.memory.get(&address) {
                    Some(ByteOrigin::Unknown) | None => ByteOrigin::Concrete(event.value[index]),
                    Some(origin) => origin.clone(),
                }
            })
            .collect()
    }

    fn write_memory(&mut self, event: MemoryEvent, value: Vec<ByteOrigin>, pc: HexU64) {
        if event.size != value.len() || event.size > 16 {
            self.loss(pc, "memory_write_width_mismatch");
            return;
        }
        let write_start = event.address as u128;
        let write_end = write_start + event.size as u128;
        self.stack.retain(|address, saved| {
            let saved_start = *address as u128;
            let saved_end = saved_start + saved.bytes.len() as u128;
            saved_end <= write_start || saved_start >= write_end
        });
        for (index, byte) in value.into_iter().enumerate() {
            self.memory.insert(event.address + index as u64, byte);
        }
    }

    fn read_register(&mut self, name: &str, pc: HexU64) -> Option<Vec<ByteOrigin>> {
        let Some(alias) = register_alias(name) else {
            self.loss(pc, "unsupported_source_register");
            return None;
        };
        let register = self
            .registers
            .entry(alias.name)
            .or_insert_with(|| vec![ByteOrigin::Unknown; 8]);
        let value = register[alias.offset..alias.offset + alias.width].to_vec();
        if value.iter().any(ByteOrigin::has_source) && alias.name == "rsp" {
            self.loss(pc, "tainted_stack_pointer");
        }
        Some(value)
    }

    fn write_register(&mut self, name: &str, mut value: Vec<ByteOrigin>, pc: HexU64) {
        let Some(alias) = register_alias(name) else {
            self.loss(pc, "unsupported_destination_register");
            return;
        };
        if value.len() > alias.width {
            self.loss(pc, "register_write_width_mismatch");
            return;
        }
        self.boolean_conditions.remove(alias.name);
        value.resize(alias.width, ByteOrigin::Unknown);
        let register = self
            .registers
            .entry(alias.name)
            .or_insert_with(|| vec![ByteOrigin::Unknown; 8]);
        register[alias.offset..alias.offset + alias.width].clone_from_slice(&value);
        if alias.zero_extend {
            register[4..8].fill(ByteOrigin::Zero);
        }
    }

    fn write_unknown_register(&mut self, name: &str, pc: HexU64) {
        if self.register_tainted(name) {
            self.loss(pc, "taint_overwritten_by_untracked_operation");
        }
        if let Some(alias) = register_alias(name) {
            self.boolean_conditions.remove(alias.name);
            let register = self
                .registers
                .entry(alias.name)
                .or_insert_with(|| vec![ByteOrigin::Unknown; 8]);
            register[alias.offset..alias.offset + alias.width].fill(ByteOrigin::Unknown);
            if alias.zero_extend {
                register[4..8].fill(ByteOrigin::Zero);
            }
        }
    }

    fn push(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>, pc: HexU64) {
        let Some(event) = memory else {
            return;
        };
        let Some(Operand::Reg(source)) = instruction.operands_detail.first() else {
            return;
        };
        if event.access != MemoryAccess::Write {
            self.loss(pc, "push_without_memory_write");
            return;
        }
        let Some(alias) = register_alias(source) else {
            self.loss(pc, "unsupported_source_register");
            return;
        };
        if event.size != alias.width {
            self.loss(pc, "stack_write_width_mismatch");
            return;
        }
        let Some(bytes) = self.read_register(source, pc) else {
            return;
        };
        let condition = self
            .boolean_conditions
            .get(alias.name)
            .filter(|stored| {
                stored.offset >= alias.offset && stored.offset < alias.offset + alias.width
            })
            .cloned();
        self.stack
            .insert(event.address, StackValue { bytes, condition });
    }

    fn pop(&mut self, instruction: &Instruction, memory: Option<MemoryEvent>, pc: HexU64) {
        let Some(event) = memory else {
            return;
        };
        let Some(Operand::Reg(destination)) = instruction.operands_detail.first() else {
            self.loss(pc, "unsupported_pop_operand");
            return;
        };
        if event.access != MemoryAccess::Read {
            self.loss(pc, "pop_without_memory_read");
            return;
        }
        let Some(saved) = self.stack.remove(&event.address) else {
            self.write_unknown_register(destination, pc);
            return;
        };
        let Some(alias) = register_alias(destination) else {
            self.loss(pc, "unsupported_destination_register");
            return;
        };
        if saved.bytes.len() != alias.width || event.size != alias.width {
            self.loss(pc, "stack_read_width_mismatch");
            self.write_unknown_register(destination, pc);
            return;
        }
        self.write_register(destination, saved.bytes, pc);
        if let Some(condition) = saved.condition {
            self.boolean_conditions.insert(alias.name, condition);
        }
    }

    fn unsupported_transform(
        &mut self,
        instruction: &Instruction,
        memory: Option<MemoryEvent>,
        pc: HexU64,
    ) {
        let mut tainted = instruction
            .operands_detail
            .iter()
            .any(|operand| self.operand_tainted(operand));
        if let Some(event) = memory.filter(|event| event.access == MemoryAccess::Read)
            && self.read_memory(event).iter().any(ByteOrigin::has_source)
        {
            tainted = true;
        }
        if tainted {
            self.loss(pc, "unsupported_tainted_transform");
        }
        match instruction.operands_detail.first() {
            Some(Operand::Reg(name)) => self.write_unknown_register(name, pc),
            Some(Operand::Mem { .. }) => {
                if let Some(event) = memory.filter(|event| event.access == MemoryAccess::Write) {
                    self.write_memory(event, vec![ByteOrigin::Unknown; event.size], pc);
                }
            }
            _ if tainted => self.loss(pc, "unknown_transform_destination"),
            _ => {}
        }
    }

    fn call(&mut self, pc: HexU64) {
        for name in ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"] {
            self.write_unknown_register(name, pc);
        }
        if self.memory.values().any(ByteOrigin::has_source) {
            self.loss(pc, "call_may_clobber_tracked_memory");
        }
        self.memory.clear();
    }

    fn clear_all(&mut self, pc: HexU64, operation: &str) {
        let had_taint = self
            .registers
            .values()
            .flatten()
            .chain(self.memory.values())
            .any(ByteOrigin::has_source)
            || self
                .boolean_conditions
                .values()
                .any(|stored| !stored.condition.sources.is_empty())
            || self.stack.values().any(|saved| {
                saved.bytes.iter().any(ByteOrigin::has_source)
                    || saved
                        .condition
                        .as_ref()
                        .is_some_and(|stored| !stored.condition.sources.is_empty())
            });
        self.registers.clear();
        self.memory.clear();
        self.stack.clear();
        self.pending = None;
        self.boolean_conditions.clear();
        if had_taint {
            self.loss(pc, operation);
        }
    }

    fn operand_tainted(&self, operand: &Operand) -> bool {
        match operand {
            Operand::Reg(name) => self.register_tainted(name),
            Operand::Mem { .. } => false,
            _ => false,
        }
    }

    fn register_tainted(&self, name: &str) -> bool {
        let Some(alias) = register_alias(name) else {
            return false;
        };
        let has_boolean = self
            .boolean_conditions
            .get(alias.name)
            .is_some_and(|stored| {
                stored.offset >= alias.offset
                    && stored.offset < alias.offset + alias.width
                    && !stored.condition.sources.is_empty()
            });
        has_boolean
            || self.registers.get(alias.name).is_some_and(|register| {
                register[alias.offset..alias.offset + alias.width]
                    .iter()
                    .any(ByteOrigin::has_source)
            })
    }

    fn loss(&mut self, pc: HexU64, operation: &str) {
        let message = format!("{pc}: propagation_{operation}");
        if !self.losses.contains(&message) {
            self.losses.push(message);
        }
    }
}

fn bitvector(bytes: &[ByteOrigin]) -> Result<BitVector, String> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err("symbolic values must contain 1..=8 bytes".to_owned());
    }
    let mut sources = BTreeSet::new();
    let mut terms = Vec::new();
    for byte in bytes {
        let term = match byte {
            ByteOrigin::Source(source) => {
                if source.length != 1 {
                    return Err("propagated SourceId is not byte-granular".to_owned());
                }
                sources.insert(source.clone());
                variable(source)
            }
            ByteOrigin::Concrete(value) => format!("#x{value:02x}"),
            ByteOrigin::Zero => "#x00".to_owned(),
            ByteOrigin::Unknown => return Err("value contains unknown concrete bytes".to_owned()),
        };
        terms.push(term);
    }
    let expression = if terms.len() == 1 {
        terms.pop().expect("one term")
    } else {
        format!(
            "(concat {})",
            terms.iter().rev().cloned().collect::<Vec<_>>().join(" ")
        )
    };
    Ok(BitVector {
        width: (bytes.len() * 8) as u16,
        expression,
        sources,
    })
}

fn zero(width: u16) -> String {
    let digits = usize::from(width / 8) * 2;
    format!("#x{}", "0".repeat(digits))
}

fn operand_width(operand: &Operand, memory: Option<MemoryEvent>) -> Option<usize> {
    match operand {
        Operand::Reg(name) => register_alias(name).map(|alias| alias.width),
        Operand::Mem { .. } => memory.map(|event| event.size),
        _ => None,
    }
}

fn comparison_for_jump(mnemonic: &str) -> Option<Comparison> {
    match mnemonic {
        "je" | "jz" => Some(Comparison::Eq),
        "jne" | "jnz" => Some(Comparison::Ne),
        "jb" | "jnae" | "jc" => Some(Comparison::Ult),
        "jbe" | "jna" => Some(Comparison::Ule),
        "ja" | "jnbe" => Some(Comparison::Ugt),
        "jae" | "jnb" | "jnc" => Some(Comparison::Uge),
        "jl" | "jnge" => Some(Comparison::Slt),
        "jle" | "jng" => Some(Comparison::Sle),
        "jg" | "jnle" => Some(Comparison::Sgt),
        "jge" | "jnl" => Some(Comparison::Sge),
        _ => None,
    }
}

fn comparison_for_setcc(mnemonic: &str) -> Option<Comparison> {
    match mnemonic {
        "sete" | "setz" => Some(Comparison::Eq),
        "setne" | "setnz" => Some(Comparison::Ne),
        "setb" | "setnae" | "setc" => Some(Comparison::Ult),
        "setbe" | "setna" => Some(Comparison::Ule),
        "seta" | "setnbe" => Some(Comparison::Ugt),
        "setae" | "setnb" | "setnc" => Some(Comparison::Uge),
        "setl" | "setnge" => Some(Comparison::Slt),
        "setle" | "setng" => Some(Comparison::Sle),
        "setg" | "setnle" => Some(Comparison::Sgt),
        "setge" | "setnl" => Some(Comparison::Sge),
        _ => None,
    }
}

#[derive(Debug, Clone, Copy)]
struct RegisterAlias {
    name: &'static str,
    offset: usize,
    width: usize,
    zero_extend: bool,
}

fn register_alias(name: &str) -> Option<RegisterAlias> {
    let standard = [
        ("rax", "eax", "ax", "al", "ah"),
        ("rbx", "ebx", "bx", "bl", "bh"),
        ("rcx", "ecx", "cx", "cl", "ch"),
        ("rdx", "edx", "dx", "dl", "dh"),
        ("rsi", "esi", "si", "sil", ""),
        ("rdi", "edi", "di", "dil", ""),
        ("rbp", "ebp", "bp", "bpl", ""),
        ("rsp", "esp", "sp", "spl", ""),
    ];
    for (full, low32, low16, low8, high8) in standard {
        let alias = |offset, width, zero_extend| {
            Some(RegisterAlias {
                name: full,
                offset,
                width,
                zero_extend,
            })
        };
        match name {
            value if value == full => return alias(0, 8, false),
            value if value == low32 => return alias(0, 4, true),
            value if value == low16 => return alias(0, 2, false),
            value if value == low8 => return alias(0, 1, false),
            value if !high8.is_empty() && value == high8 => return alias(1, 1, false),
            _ => {}
        }
    }
    let extended = [
        ("r8", "r8d", "r8w", "r8b"),
        ("r9", "r9d", "r9w", "r9b"),
        ("r10", "r10d", "r10w", "r10b"),
        ("r11", "r11d", "r11w", "r11b"),
        ("r12", "r12d", "r12w", "r12b"),
        ("r13", "r13d", "r13w", "r13b"),
        ("r14", "r14d", "r14w", "r14b"),
        ("r15", "r15d", "r15w", "r15b"),
    ];
    for (full, low32, low16, low8) in extended {
        let alias = |width, zero_extend| {
            Some(RegisterAlias {
                name: full,
                offset: 0,
                width,
                zero_extend,
            })
        };
        match name {
            value if value == full => return alias(8, false),
            value if value == low32 => return alias(4, true),
            value if value == low16 => return alias(2, false),
            value if value == low8 => return alias(1, false),
            _ => {}
        }
    }
    None
}

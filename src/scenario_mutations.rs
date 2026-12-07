use std::{
    error::Error,
    fmt::{self, Display, Formatter},
};

use serde::{Deserialize, Serialize};

use crate::{
    model::{Action, ContractArtifact, HexBytes, HexU64, ScenarioId, StateId, TestCase},
    state_graph::StateGraph,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationError(pub String);

impl Display for MutationError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for MutationError {}

#[derive(Debug, Clone)]
pub struct MutationLimits {
    pub max_actions: usize,
    pub max_input_bytes: usize,
    pub max_clock_delta: u64,
}

impl Default for MutationLimits {
    fn default() -> Self {
        Self {
            max_actions: 32,
            max_input_bytes: 4096,
            max_clock_delta: 60_000_000_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutationKind {
    FlipByte,
    InsertByte,
    DeleteByte,
    ReplaceBytes,
    ArithmeticByte,
    SpliceBytes,
    MutateArgv,
    MutateCwd,
    MutateClock,
    InsertAction,
    DeleteAction,
    ReorderActions,
    DuplicateAction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MutationRecord {
    pub kind: MutationKind,
    pub rng_state: u64,
    pub base_scenario_id: ScenarioId,
    pub result_scenario_id: ScenarioId,
    pub parent_state_id: Option<StateId>,
    pub start_action: usize,
}

#[derive(Debug, Clone)]
pub struct MutatedScenario {
    pub scenario: TestCase,
    pub record: MutationRecord,
}

#[derive(Debug, Clone)]
pub struct ScenarioMutator {
    state: u64,
}

impl ScenarioMutator {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn mutate(
        &mut self,
        base: &TestCase,
        limits: &MutationLimits,
    ) -> Result<MutatedScenario, MutationError> {
        let kind = match self.next() % 13 {
            0 => MutationKind::FlipByte,
            1 => MutationKind::InsertByte,
            2 => MutationKind::DeleteByte,
            3 => MutationKind::ReplaceBytes,
            4 => MutationKind::ArithmeticByte,
            5 => MutationKind::SpliceBytes,
            6 => MutationKind::MutateArgv,
            7 => MutationKind::MutateCwd,
            8 => MutationKind::MutateClock,
            9 => MutationKind::InsertAction,
            10 => MutationKind::DeleteAction,
            11 => MutationKind::ReorderActions,
            _ => MutationKind::DuplicateAction,
        };
        self.mutate_with_kind(base, limits, kind)
    }

    pub fn mutate_with_kind(
        &mut self,
        base: &TestCase,
        limits: &MutationLimits,
        kind: MutationKind,
    ) -> Result<MutatedScenario, MutationError> {
        base.validate()
            .map_err(|error| MutationError(error.to_string()))?;
        if base.actions.is_empty() || limits.max_actions == 0 || limits.max_input_bytes == 0 {
            return Err(MutationError(
                "empty scenario or zero mutation budget".to_owned(),
            ));
        }
        if base.actions.len() > limits.max_actions {
            return Err(MutationError(
                "base scenario exceeds the action budget".to_owned(),
            ));
        }
        let rng_state = self.state;
        let mut scenario = base.clone();
        match kind {
            MutationKind::FlipByte => self.flip(&mut scenario, limits)?,
            MutationKind::InsertByte => self.insert_byte(&mut scenario, limits)?,
            MutationKind::DeleteByte => self.delete_byte(&mut scenario)?,
            MutationKind::ReplaceBytes => self.replace(&mut scenario, limits)?,
            MutationKind::ArithmeticByte => self.arithmetic(&mut scenario)?,
            MutationKind::SpliceBytes => self.splice(&mut scenario, limits)?,
            MutationKind::MutateArgv => self.argv(&mut scenario)?,
            MutationKind::MutateCwd => self.cwd(&mut scenario)?,
            MutationKind::MutateClock => self.clock(&mut scenario, limits)?,
            MutationKind::InsertAction => self.insert_action(&mut scenario, limits)?,
            MutationKind::DeleteAction => self.delete_action(&mut scenario)?,
            MutationKind::ReorderActions => self.reorder(&mut scenario)?,
            MutationKind::DuplicateAction => self.duplicate_action(&mut scenario, limits)?,
        }
        scenario
            .refresh_scenario_id()
            .map_err(|error| MutationError(error.to_string()))?;
        if scenario.scenario_id == base.scenario_id {
            return Err(MutationError(
                "mutation produced no semantic change".to_owned(),
            ));
        }
        scenario
            .validate()
            .map_err(|error| MutationError(error.to_string()))?;
        let record = MutationRecord {
            kind,
            rng_state,
            base_scenario_id: base.scenario_id.clone(),
            result_scenario_id: scenario.scenario_id.clone(),
            parent_state_id: None,
            start_action: 0,
        };
        Ok(MutatedScenario { scenario, record })
    }

    pub fn branch_from_checkpoint(
        &mut self,
        base: &TestCase,
        graph: &StateGraph,
        state_id: &StateId,
        limits: &MutationLimits,
        kind: MutationKind,
    ) -> Result<MutatedScenario, MutationError> {
        let node = graph
            .get(state_id)
            .ok_or_else(|| MutationError("unknown or damaged snapshot in StateGraph".to_owned()))?;
        if node.scenario_id != base.scenario_id || node.action_index >= base.actions.len() {
            return Err(MutationError(
                "checkpoint does not belong to this scenario".to_owned(),
            ));
        }
        let start_action = node.action_index + 1;
        let mut last_error = None;
        for _ in 0..16 {
            match self.mutate_with_kind(base, limits, kind) {
                Ok(mut mutated)
                    if mutated.scenario.actions.get(..start_action)
                        == base.actions.get(..start_action) =>
                {
                    mutated.record.parent_state_id = Some(state_id.clone());
                    mutated.record.start_action = start_action;
                    return Ok(mutated);
                }
                Ok(_) => {
                    last_error = Some(MutationError(
                        "mutation would change the frozen checkpoint prefix".to_owned(),
                    ))
                }
                Err(error) => last_error = Some(error),
            }
        }
        Err(last_error
            .unwrap_or_else(|| MutationError("no suffix mutation is available".to_owned())))
    }

    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e3779b97f4a7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d049bb133111eb);
        value ^ (value >> 31)
    }

    fn index(&mut self, length: usize) -> Result<usize, MutationError> {
        if length == 0 {
            Err(MutationError("no mutable actions or fields".to_owned()))
        } else {
            Ok((self.next() % length as u64) as usize)
        }
    }

    fn byte_fields(scenario: &TestCase) -> Vec<usize> {
        scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                matches!(
                    action,
                    Action::WriteFile { .. } | Action::SetEnv { .. } | Action::WriteStdin { .. }
                )
                .then_some(index)
            })
            .collect()
    }

    fn bytes_mut(scenario: &mut TestCase, index: usize) -> Result<&mut HexBytes, MutationError> {
        match &mut scenario.actions[index] {
            Action::WriteFile { data_hex, .. }
            | Action::SetEnv {
                value_hex: data_hex,
                ..
            }
            | Action::WriteStdin { data_hex, .. } => Ok(data_hex),
            _ => Err(MutationError(
                "selected action has no byte field".to_owned(),
            )),
        }
    }

    fn field_with_byte(&mut self, scenario: &TestCase) -> Result<(usize, usize), MutationError> {
        let fields = Self::byte_fields(scenario)
            .into_iter()
            .filter(|index| !match &scenario.actions[*index] {
                Action::WriteFile { data_hex, .. }
                | Action::SetEnv {
                    value_hex: data_hex,
                    ..
                }
                | Action::WriteStdin { data_hex, .. } => data_hex.is_empty(),
                _ => true,
            })
            .collect::<Vec<_>>();
        let field = fields[self.index(fields.len())?];
        let length = match &scenario.actions[field] {
            Action::WriteFile { data_hex, .. }
            | Action::SetEnv {
                value_hex: data_hex,
                ..
            }
            | Action::WriteStdin { data_hex, .. } => data_hex.len(),
            _ => 0,
        };
        let offset = self.index(length)?;
        Ok((field, offset))
    }

    fn flip(
        &mut self,
        scenario: &mut TestCase,
        _limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        let (field, offset) = self.field_with_byte(scenario)?;
        let bit = 1u8 << (self.next() % 8);
        Self::bytes_mut(scenario, field)?.as_mut_bytes()[offset] ^= bit;
        Ok(())
    }

    fn insert_byte(
        &mut self,
        scenario: &mut TestCase,
        limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        let fields = Self::byte_fields(scenario);
        let field = fields[self.index(fields.len())?];
        let value = self.next() as u8;
        let bytes = Self::bytes_mut(scenario, field)?.as_mut_bytes();
        if bytes.len() >= limits.max_input_bytes {
            return Err(MutationError("input byte budget exceeded".to_owned()));
        }
        let offset = (self.next() % (bytes.len() as u64 + 1)) as usize;
        bytes.insert(offset, value);
        Ok(())
    }

    fn delete_byte(&mut self, scenario: &mut TestCase) -> Result<(), MutationError> {
        let (field, offset) = self.field_with_byte(scenario)?;
        Self::bytes_mut(scenario, field)?
            .as_mut_bytes()
            .remove(offset);
        Ok(())
    }

    fn replace(
        &mut self,
        scenario: &mut TestCase,
        _limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        let (field, offset) = self.field_with_byte(scenario)?;
        let value = self.next() as u8;
        Self::bytes_mut(scenario, field)?.as_mut_bytes()[offset] = value;
        Ok(())
    }

    fn arithmetic(&mut self, scenario: &mut TestCase) -> Result<(), MutationError> {
        let (field, offset) = self.field_with_byte(scenario)?;
        let delta = (self.next() % 35 + 1) as u8;
        let bytes = Self::bytes_mut(scenario, field)?.as_mut_bytes();
        bytes[offset] = bytes[offset].wrapping_add(delta);
        Ok(())
    }

    fn splice(
        &mut self,
        scenario: &mut TestCase,
        limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        let fields = Self::byte_fields(scenario);
        let target = fields[self.index(fields.len())?];
        let source = fields[self.index(fields.len())?];
        let source_bytes = match &scenario.actions[source] {
            Action::WriteFile { data_hex, .. }
            | Action::SetEnv {
                value_hex: data_hex,
                ..
            }
            | Action::WriteStdin { data_hex, .. } => data_hex.as_bytes().to_vec(),
            _ => Vec::new(),
        };
        if source_bytes.is_empty() {
            return Err(MutationError("splice source is empty".to_owned()));
        }
        let start = self.index(source_bytes.len())?;
        let length = self.index(source_bytes.len() - start)? + 1;
        let fragment = &source_bytes[start..start + length];
        let bytes = Self::bytes_mut(scenario, target)?.as_mut_bytes();
        if bytes.len() + fragment.len() > limits.max_input_bytes {
            return Err(MutationError("splice exceeds input budget".to_owned()));
        }
        let offset = (self.next() % (bytes.len() as u64 + 1)) as usize;
        bytes.splice(offset..offset, fragment.iter().copied());
        Ok(())
    }

    fn argv(&mut self, scenario: &mut TestCase) -> Result<(), MutationError> {
        let spawns = scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                matches!(action, Action::SpawnProcess { .. }).then_some(index)
            })
            .collect::<Vec<_>>();
        let spawn = spawns[self.index(spawns.len())?];
        let Action::SpawnProcess { argv_hex, .. } = &mut scenario.actions[spawn] else {
            unreachable!()
        };
        match self.next() % 3 {
            0 if argv_hex.len() > 1 => {
                argv_hex.remove(self.index(argv_hex.len() - 1)? + 1);
            }
            1 if argv_hex.len() > 1 => {
                let index = self.index(argv_hex.len() - 1)? + 1;
                argv_hex[index] = HexBytes::from(if self.next() & 1 == 0 {
                    b"--help".to_vec()
                } else {
                    b"A".to_vec()
                });
            }
            _ => argv_hex.push(HexBytes::from(b"--version".to_vec())),
        }
        Ok(())
    }

    fn cwd(&mut self, scenario: &mut TestCase) -> Result<(), MutationError> {
        let spawns = scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                matches!(action, Action::SpawnProcess { .. }).then_some(index)
            })
            .collect::<Vec<_>>();
        let spawn = spawns[self.index(spawns.len())?];
        let Action::SpawnProcess { cwd, .. } = &mut scenario.actions[spawn] else {
            unreachable!()
        };
        *cwd = if cwd == "/tmp" {
            "/tmp/vf-work"
        } else {
            "/tmp"
        }
        .to_owned();
        Ok(())
    }

    fn clock(
        &mut self,
        scenario: &mut TestCase,
        limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        let clocks = scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                matches!(action, Action::AdvanceClock { .. }).then_some(index)
            })
            .collect::<Vec<_>>();
        let clock = clocks[self.index(clocks.len())?];
        let Action::AdvanceClock { delta_ns, .. } = &mut scenario.actions[clock] else {
            unreachable!()
        };
        delta_ns.0 = if limits.max_clock_delta == 0 {
            0
        } else {
            self.next() % (limits.max_clock_delta + 1)
        };
        Ok(())
    }

    fn insert_action(
        &mut self,
        scenario: &mut TestCase,
        limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        if scenario.actions.len() >= limits.max_actions {
            return Err(MutationError("action budget exceeded".to_owned()));
        }
        let id = format!("mut-{:016x}", self.next());
        let actions = match self.next() % 6 {
            0 => vec![Action::WriteFile {
                action_id: id,
                path: "/tmp/vf-work/mutated".to_owned(),
                data_hex: HexBytes::from(vec![self.next() as u8]),
                mode: 0o600,
            }],
            1 => vec![Action::SetEnv {
                action_id: id,
                name: "VF_MUTATION".to_owned(),
                value_hex: HexBytes::from(vec![self.next() as u8]),
            }],
            2 => vec![Action::AdvanceClock {
                action_id: id,
                delta_ns: HexU64(if limits.max_clock_delta == 0 {
                    0
                } else {
                    self.next() % (limits.max_clock_delta + 1)
                }),
            }],
            3 => vec![Action::Checkpoint {
                action_id: id,
                label: format!("mut-{:016x}", self.next()),
            }],
            4 => {
                if scenario.actions.len() + 1 >= limits.max_actions {
                    return Err(MutationError("spawn pair exceeds action budget".to_owned()));
                }
                let spawns = scenario
                    .actions
                    .iter()
                    .filter_map(|action| match action {
                        Action::SpawnProcess { argv_hex, cwd, .. } => Some((argv_hex, cwd)),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let (argv, cwd) = spawns[self.index(spawns.len())?];
                let process_ref = format!("mut-{:016x}", self.next());
                vec![
                    Action::SpawnProcess {
                        action_id: id.clone(),
                        process_ref: process_ref.clone(),
                        argv_hex: argv.clone(),
                        cwd: cwd.clone(),
                    },
                    Action::WriteStdin {
                        action_id: format!("{id}-stdin"),
                        process_ref,
                        data_hex: HexBytes::from(
                            (0..4).map(|_| self.next() as u8).collect::<Vec<_>>(),
                        ),
                        close_after: true,
                    },
                ]
            }
            _ => {
                let processes = scenario
                    .actions
                    .iter()
                    .filter_map(|action| match action {
                        Action::SpawnProcess { process_ref, .. } => Some(process_ref),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                let process_ref = processes[self.index(processes.len())?].clone();
                vec![Action::WriteStdin {
                    action_id: id,
                    process_ref,
                    data_hex: HexBytes::from(vec![self.next() as u8]),
                    close_after: true,
                }]
            }
        };
        let index = (self.next() % (scenario.actions.len() as u64 + 1)) as usize;
        for (offset, action) in actions.into_iter().enumerate() {
            scenario.actions.insert(index + offset, action);
        }
        Ok(())
    }

    fn delete_action(&mut self, scenario: &mut TestCase) -> Result<(), MutationError> {
        let candidates = scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                (!matches!(action, Action::SpawnProcess { .. })).then_some(index)
            })
            .collect::<Vec<_>>();
        let index = candidates[self.index(candidates.len())?];
        scenario.actions.remove(index);
        Ok(())
    }

    fn reorder(&mut self, scenario: &mut TestCase) -> Result<(), MutationError> {
        let candidates = scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                (!matches!(
                    action,
                    Action::SpawnProcess { .. } | Action::WriteStdin { .. }
                ))
                .then_some(index)
            })
            .collect::<Vec<_>>();
        if candidates.len() < 2 {
            return Err(MutationError("not enough reorderable actions".to_owned()));
        }
        let left = candidates[self.index(candidates.len())?];
        let right = candidates[self.index(candidates.len())?];
        scenario.actions.swap(left, right);
        Ok(())
    }

    fn duplicate_action(
        &mut self,
        scenario: &mut TestCase,
        limits: &MutationLimits,
    ) -> Result<(), MutationError> {
        if scenario.actions.len() >= limits.max_actions {
            return Err(MutationError("action budget exceeded".to_owned()));
        }
        let candidates = scenario
            .actions
            .iter()
            .enumerate()
            .filter_map(|(index, action)| {
                (!matches!(action, Action::SpawnProcess { .. })).then_some(index)
            })
            .collect::<Vec<_>>();
        let source = candidates[self.index(candidates.len())?];
        let mut action = scenario.actions[source].clone();
        let new_id = format!("mut-{:016x}", self.next());
        match &mut action {
            Action::WriteFile { action_id, .. }
            | Action::SetEnv { action_id, .. }
            | Action::SpawnProcess { action_id, .. }
            | Action::WriteStdin { action_id, .. }
            | Action::AdvanceClock { action_id, .. }
            | Action::Checkpoint { action_id, .. } => *action_id = new_id,
        }
        scenario.actions.insert(source + 1, action);
        Ok(())
    }
}

pub fn minimize_actions<F>(base: &TestCase, mut reached: F) -> Result<TestCase, MutationError>
where
    F: FnMut(&TestCase) -> bool,
{
    if !reached(base) {
        return Err(MutationError(
            "base scenario does not reach the requested observation".to_owned(),
        ));
    }
    let mut current = base.clone();
    let mut index = 0;
    while index < current.actions.len() {
        if matches!(current.actions[index], Action::SpawnProcess { .. }) {
            index += 1;
            continue;
        }
        let mut candidate = current.clone();
        candidate.actions.remove(index);
        if candidate.actions.is_empty() {
            index += 1;
            continue;
        }
        candidate
            .refresh_scenario_id()
            .map_err(|error| MutationError(error.to_string()))?;
        if candidate.validate().is_ok() && reached(&candidate) {
            current = candidate;
        } else {
            index += 1;
        }
    }
    Ok(current)
}

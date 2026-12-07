use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Display, Formatter},
};

use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    agent::ActionOutput,
    model::{
        AnalysisModel, AnalysisRevision, ContractArtifact, EpisodeId, EpisodeResult, Quality,
        ScenarioId, Sha256 as DigestId, StateId, StateNode, StepResult, TestCase,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateGraphError(pub String);

impl Display for StateGraphError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for StateGraphError {}

#[derive(Debug, Default)]
pub struct StateGraph {
    nodes: BTreeMap<StateId, StateNode>,
}

impl StateGraph {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn nodes(&self) -> impl Iterator<Item = &StateNode> {
        self.nodes.values()
    }

    pub fn get(&self, state_id: &StateId) -> Option<&StateNode> {
        self.nodes.get(state_id)
    }

    pub fn import_episode(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode: &EpisodeResult,
    ) -> Result<(), StateGraphError> {
        episode
            .validate_against(scenario, model)
            .map_err(|error| StateGraphError(error.to_string()))?;
        model
            .validate()
            .map_err(|error| StateGraphError(error.to_string()))?;
        let mut staged = Vec::new();
        for node in &episode.state_nodes {
            if self.nodes.contains_key(&node.state_id)
                || staged
                    .iter()
                    .any(|known: &StateNode| known.state_id == node.state_id)
            {
                return Err(StateGraphError(format!(
                    "duplicate SnapshotId {}",
                    node.state_id
                )));
            }
            let action = scenario.actions.get(node.action_index).ok_or_else(|| {
                StateGraphError("StateNode action index is outside TestCase".to_owned())
            })?;
            if !matches!(action, crate::model::Action::Checkpoint { action_id, .. } if action_id == &node.action_id)
            {
                return Err(StateGraphError(
                    "StateNode does not reference its checkpoint action".to_owned(),
                ));
            }
            if let Some(parent) = &node.parent_state_id {
                let known_parent = parent == &scenario.vm.initial_snapshot_id
                    || self.nodes.contains_key(parent)
                    || staged.iter().any(|known| known.state_id == *parent);
                if !known_parent {
                    return Err(StateGraphError(format!(
                        "foreign or unknown parent SnapshotId {parent}"
                    )));
                }
            }
            staged.push(node.clone());
        }
        self.nodes
            .extend(staged.into_iter().map(|node| (node.state_id.clone(), node)));
        Ok(())
    }

    pub fn checkpoint_before(
        &self,
        scenario_id: &ScenarioId,
        end_action: usize,
    ) -> Option<&StateNode> {
        self.nodes
            .values()
            .filter(|node| {
                &node.scenario_id == scenario_id
                    && node.action_index < end_action
                    && node.quality != Quality::Invalid
            })
            .max_by(|left, right| {
                left.action_index
                    .cmp(&right.action_index)
                    .then_with(|| left.state_id.cmp(&right.state_id))
            })
    }

    pub fn children(&self, state_id: &StateId) -> Vec<&StateNode> {
        self.nodes
            .values()
            .filter(|node| node.parent_state_id.as_ref() == Some(state_id))
            .collect()
    }

    pub fn lineage(&self, state_id: &StateId) -> Result<Vec<&StateNode>, StateGraphError> {
        let mut lineage = Vec::new();
        let mut current = Some(state_id);
        while let Some(state_id) = current {
            if lineage.len() > self.nodes.len() {
                return Err(StateGraphError("cycle in snapshot lineage".to_owned()));
            }
            let Some(node) = self.nodes.get(state_id) else {
                if lineage.is_empty() {
                    return Err(StateGraphError(format!("unknown SnapshotId {state_id}")));
                }
                break;
            };
            lineage.push(node);
            current = node.parent_state_id.as_ref();
        }
        lineage.reverse();
        Ok(lineage)
    }
}

pub(crate) fn checkpoint_node(
    scenario: &TestCase,
    episode_id: &EpisodeId,
    analysis_revision: &AnalysisRevision,
    parent_state: &StateId,
    steps: &[StepResult],
    output: &ActionOutput,
) -> Result<StateNode, StateGraphError> {
    let ActionOutput::Checkpoint { snapshot_id, .. } = output else {
        return Err(StateGraphError(
            "checkpoint output was expected from the backend".to_owned(),
        ));
    };
    let snapshot_id = snapshot_id.clone().ok_or_else(|| {
        StateGraphError("backend checkpoint lacks a verified SnapshotId".to_owned())
    })?;
    let step = steps
        .last()
        .ok_or_else(|| StateGraphError("checkpoint has no corresponding StepResult".to_owned()))?;
    if !matches!(
        scenario.actions.get(step.action_index),
        Some(crate::model::Action::Checkpoint { .. })
    ) {
        return Err(StateGraphError(
            "checkpoint output does not match the current action".to_owned(),
        ));
    }
    let effects = steps
        .iter()
        .map(|step| {
            let effects = step
                .effects
                .iter()
                .cloned()
                .map(|mut effect| {
                    effect.episode_id = None;
                    effect.step_id = None;
                    effect.mapping_id = None;
                    effect
                })
                .collect::<Vec<_>>();
            json!({ "action_index": step.action_index, "effects": effects })
        })
        .collect::<Vec<_>>();
    let canonical =
        serde_json::to_vec(&effects).map_err(|error| StateGraphError(error.to_string()))?;
    let digest = Sha256::digest(canonical);
    let mut encoded = String::from("sha256:");
    for byte in digest {
        use fmt::Write;
        write!(encoded, "{byte:02x}").expect("writing to String cannot fail");
    }
    let quality = if steps.iter().any(|step| {
        !step.errors.is_empty()
            || step
                .coverage
                .as_ref()
                .is_some_and(|coverage| coverage.quality != Quality::Complete)
    }) {
        Quality::Partial
    } else {
        Quality::Complete
    };
    Ok(StateNode {
        state_id: snapshot_id.clone(),
        snapshot_id,
        scenario_id: scenario.scenario_id.clone(),
        parent_state_id: Some(parent_state.clone()),
        action_index: step.action_index,
        action_id: step.action_id.clone(),
        episode_id: episode_id.clone(),
        step_id: step.step_id.clone(),
        analysis_revision: analysis_revision.clone(),
        effects_digest: encoded
            .parse::<DigestId>()
            .map_err(|error| StateGraphError(format!("invalid effects digest: {error}")))?,
        quality,
    })
}

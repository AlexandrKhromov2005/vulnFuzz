use crate::{
    analysis::EvidenceError,
    model::{Action, ContractArtifact, SourceId, TestCase},
};

#[derive(Debug, Clone)]
pub struct MinimizedPair {
    pub baseline: TestCase,
    pub trigger: TestCase,
    pub changed_source: SourceId,
}

pub fn minimize_pair_with_oracle<F>(
    baseline: &TestCase,
    trigger: &TestCase,
    changed_source: &SourceId,
    mut oracle: F,
) -> Result<MinimizedPair, EvidenceError>
where
    F: FnMut(&TestCase, &TestCase, &SourceId) -> bool,
{
    if !oracle(baseline, trigger, changed_source) {
        return Err(EvidenceError(
            "minimal pair oracle does not reproduce the original effect".to_owned(),
        ));
    }
    let source_action_id = baseline
        .actions
        .get(changed_source.action_index)
        .ok_or_else(|| EvidenceError("SourceId action is outside baseline".to_owned()))?
        .action_id()
        .to_owned();
    let mut current = MinimizedPair {
        baseline: baseline.clone(),
        trigger: trigger.clone(),
        changed_source: changed_source.clone(),
    };
    let mut index = 0;
    while index < current.baseline.actions.len() {
        if current.baseline.actions.len() != current.trigger.actions.len()
            || current.baseline.actions[index].action_id()
                != current.trigger.actions[index].action_id()
        {
            return Err(EvidenceError(
                "minimal pair actions no longer share ActionIds".to_owned(),
            ));
        }
        if current.baseline.actions[index].action_id() == source_action_id
            || matches!(current.baseline.actions[index], Action::SpawnProcess { .. })
        {
            index += 1;
            continue;
        }
        let mut candidate = current.clone();
        candidate.baseline.actions.remove(index);
        candidate.trigger.actions.remove(index);
        let source_index = candidate
            .baseline
            .actions
            .iter()
            .position(|action| action.action_id() == source_action_id)
            .ok_or_else(|| {
                EvidenceError("source action disappeared during minimization".to_owned())
            })?;
        candidate.changed_source.action_index = source_index;
        candidate
            .baseline
            .refresh_scenario_id()
            .map_err(|error| EvidenceError(error.to_string()))?;
        candidate
            .trigger
            .refresh_scenario_id()
            .map_err(|error| EvidenceError(error.to_string()))?;
        if candidate.baseline.validate().is_ok()
            && candidate.trigger.validate().is_ok()
            && candidate
                .changed_source
                .validate_against(&candidate.baseline)
                .is_ok()
            && candidate
                .changed_source
                .validate_against(&candidate.trigger)
                .is_ok()
            && oracle(
                &candidate.baseline,
                &candidate.trigger,
                &candidate.changed_source,
            )
        {
            current = candidate;
        } else {
            index += 1;
        }
    }
    Ok(current)
}

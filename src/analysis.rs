use std::{
    error::Error,
    fmt::{self, Display, Formatter},
};

use crate::model::{
    AnalysisModel, AnomalyScore, Attribution, BlockId, CandidateVerdict, ContractArtifact,
    DseAttempt, EffectEvent, EpisodeResult, Finding, FindingId, FindingLevel, HexBytes,
    MinimalPair, PatchOperation, Quality, SourceId, StepOutcome, TestCase,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceError(pub String);
impl Display for EvidenceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for EvidenceError {}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Signature {
    outcomes: Vec<(usize, StepOutcome)>,
    effects: Vec<(usize, EffectEvent)>,
    coverage: Vec<(usize, Quality, Vec<BlockId>)>,
}

pub struct ControlledFindingRequest<'a> {
    pub finding_id: FindingId,
    pub title: String,
    pub baseline: &'a TestCase,
    pub trigger: &'a TestCase,
    pub model: &'a AnalysisModel,
    pub changed_source: SourceId,
    pub block_id: BlockId,
    pub baseline_episodes: &'a [EpisodeResult],
    pub trigger_episodes: &'a [EpisodeResult],
    pub level: FindingLevel,
    pub dse_attempt: Option<&'a DseAttempt>,
}

pub fn build_controlled_finding(
    request: ControlledFindingRequest<'_>,
) -> Result<Finding, EvidenceError> {
    let ControlledFindingRequest {
        finding_id,
        title,
        baseline,
        trigger,
        model,
        changed_source,
        block_id,
        baseline_episodes,
        trigger_episodes,
        level,
        dse_attempt,
    } = request;
    if !matches!(
        level,
        FindingLevel::ControlledTrigger | FindingLevel::DseValidatedTrigger
    ) {
        return Err(EvidenceError(
            "controlled evidence builder requires controlled or DSE level".to_owned(),
        ));
    }
    let pair = validate_pair(
        baseline,
        trigger,
        model,
        &changed_source,
        baseline_episodes,
        trigger_episodes,
    )?;
    let baseline_signatures = baseline_episodes
        .iter()
        .map(|episode| signature(baseline, model, episode))
        .collect::<Result<Vec<_>, _>>()?;
    let trigger_signatures = trigger_episodes
        .iter()
        .map(|episode| signature(trigger, model, episode))
        .collect::<Result<Vec<_>, _>>()?;
    if baseline_signatures
        .windows(2)
        .any(|pair| pair[0] != pair[1])
        || trigger_signatures.windows(2).any(|pair| pair[0] != pair[1])
    {
        return Err(EvidenceError(
            "independent episodes are not stable".to_owned(),
        ));
    }
    if baseline_signatures[0] == trigger_signatures[0] {
        return Err(EvidenceError(
            "minimal pair does not change normalized behavior".to_owned(),
        ));
    }
    let target_step = trigger_episodes
        .iter()
        .flat_map(|episode| &episode.steps)
        .find(|step| {
            step.coverage
                .as_ref()
                .is_some_and(|coverage| coverage.as_standalone().reached(&block_id))
        })
        .ok_or_else(|| {
            EvidenceError(
                "controlled target BlockId was not observed in trigger episodes".to_owned(),
            )
        })?;
    if baseline_episodes
        .iter()
        .flat_map(|episode| &episode.steps)
        .any(|step| {
            step.coverage
                .as_ref()
                .is_some_and(|coverage| coverage.as_standalone().reached(&block_id))
        })
    {
        return Err(EvidenceError(
            "controlled target BlockId is also present in baseline".to_owned(),
        ));
    }
    let mapping_id = target_step
        .mapping
        .as_ref()
        .map(|mapping| mapping.mapping_id.clone())
        .ok_or_else(|| EvidenceError("controlled target lacks its MappingRecord".to_owned()))?;
    let effects = target_step
        .effects
        .iter()
        .filter(|effect| effect.attribution == Attribution::Confirmed)
        .cloned()
        .collect::<Vec<_>>();
    let mut factors = vec![
        "minimal single-source pair".to_owned(),
        "independent stable repeats".to_owned(),
        "target block toggles off in baseline".to_owned(),
    ];
    if !effects.is_empty() {
        factors.push(format!(
            "{} confirmed effects at target step",
            effects.len()
        ));
    }
    let mut score = 60u8.saturating_add((effects.len() as u8).min(10));
    if level == FindingLevel::DseValidatedTrigger {
        let attempt = dse_attempt
            .ok_or_else(|| EvidenceError("DSE finding lacks its DseAttempt".to_owned()))?;
        if !attempt.reached
            || attempt.target.block_id != block_id
            || attempt.validation_episode_id.as_ref().is_none_or(|id| {
                !trigger_episodes
                    .iter()
                    .any(|episode| &episode.episode_id == id)
            })
        {
            return Err(EvidenceError(
                "DSE level lacks matching reached concrete validation".to_owned(),
            ));
        }
        factors.push("solver model concretely validated".to_owned());
        score = score.saturating_add(20);
    }
    let finding = Finding {
        schema_version: crate::model::SCHEMA_VERSION.to_owned(),
        artifact: Finding::ARTIFACT.to_owned(),
        finding_id,
        level,
        title,
        scenario_id: trigger.scenario_id.clone(),
        action_index: changed_source.action_index,
        block_id,
        mapping_id,
        dse_attempt_id: dse_attempt.map(|attempt| attempt.dse_attempt_id.clone()),
        minimal_pair: Some(pair),
        observed_episodes: trigger_episodes
            .first()
            .map(|episode| vec![episode.episode_id.clone()])
            .unwrap_or_default(),
        repeated_episodes: trigger_episodes
            .iter()
            .skip(1)
            .map(|episode| episode.episode_id.clone())
            .collect(),
        effects,
        anomaly_score: AnomalyScore {
            value: score.min(100),
            factors,
        },
        candidate_verdict: CandidateVerdict::PotentialUndeclaredBehavior,
        limitations: vec![
            "Anomaly relative to this corpus is not proof of malicious or unintended behavior"
                .to_owned(),
            "External specification review is still required".to_owned(),
        ],
    };
    finding
        .validate()
        .map_err(|error| EvidenceError(error.to_string()))?;
    if let Some(attempt) = dse_attempt {
        finding
            .validate_against_dse(attempt)
            .map_err(|error| EvidenceError(error.to_string()))?;
    }
    Ok(finding)
}

fn validate_pair(
    baseline: &TestCase,
    trigger: &TestCase,
    model: &AnalysisModel,
    source: &SourceId,
    baseline_episodes: &[EpisodeResult],
    trigger_episodes: &[EpisodeResult],
) -> Result<MinimalPair, EvidenceError> {
    model
        .validate()
        .map_err(|error| EvidenceError(error.to_string()))?;
    source
        .validate_against(baseline)
        .map_err(|error| EvidenceError(error.to_string()))?;
    source
        .validate_against(trigger)
        .map_err(|error| EvidenceError(error.to_string()))?;
    if baseline_episodes.len() < 2
        || trigger_episodes.len() < 2
        || baseline.vm != trigger.vm
        || baseline.target != trigger.target
    {
        return Err(EvidenceError(
            "minimal pair needs two repeats per side and identical VM/target".to_owned(),
        ));
    }
    let value = read_source(trigger, source)?;
    let reconstructed = baseline
        .apply_context_patch(&[PatchOperation {
            source_id: source.clone(),
            value_hex: value,
        }])
        .map_err(|error| EvidenceError(error.to_string()))?;
    if reconstructed != *trigger {
        return Err(EvidenceError(
            "trigger differs from baseline by more than one SourceId".to_owned(),
        ));
    }
    for (scenario, episodes) in [(baseline, baseline_episodes), (trigger, trigger_episodes)] {
        for episode in episodes {
            if episode.scenario_id != scenario.scenario_id {
                return Err(EvidenceError(
                    "episode belongs to another scenario".to_owned(),
                ));
            }
            if episode.steps.iter().any(|step| {
                matches!(
                    step.outcome,
                    StepOutcome::BackendError
                        | StepOutcome::AgentError
                        | StepOutcome::SpawnError
                        | StepOutcome::UnsupportedRuntime
                        | StepOutcome::NotStarted
                        | StepOutcome::Cancelled
                )
            }) {
                return Err(EvidenceError(
                    "backend or cancelled episode cannot be controlled evidence".to_owned(),
                ));
            }
        }
    }
    Ok(MinimalPair {
        baseline_scenario_id: baseline.scenario_id.clone(),
        trigger_scenario_id: trigger.scenario_id.clone(),
        changed_source: source.clone(),
        baseline_episodes: baseline_episodes
            .iter()
            .map(|episode| episode.episode_id.clone())
            .collect(),
        trigger_episodes: trigger_episodes
            .iter()
            .map(|episode| episode.episode_id.clone())
            .collect(),
    })
}

fn read_source(scenario: &TestCase, source: &SourceId) -> Result<HexBytes, EvidenceError> {
    let action = scenario
        .actions
        .get(source.action_index)
        .ok_or_else(|| EvidenceError("SourceId action is out of range".to_owned()))?;
    let bytes = match action {
        crate::model::Action::WriteStdin { data_hex, .. } if source.field == "stdin" => {
            data_hex.as_bytes()
        }
        crate::model::Action::WriteFile { path, data_hex, .. }
            if source.field == format!("file:{path}") =>
        {
            data_hex.as_bytes()
        }
        crate::model::Action::SetEnv {
            name, value_hex, ..
        } if source.field == format!("env:{name}") => value_hex.as_bytes(),
        crate::model::Action::AdvanceClock { delta_ns, .. } if source.field == "clock_delta" => {
            return Ok(HexBytes::from(delta_ns.0.to_le_bytes().to_vec()));
        }
        _ => {
            return Err(EvidenceError(
                "SourceId does not address its action".to_owned(),
            ));
        }
    };
    let start = source.offset as usize;
    let end = start
        .checked_add(source.length as usize)
        .ok_or_else(|| EvidenceError("SourceId range overflow".to_owned()))?;
    Ok(HexBytes::from(
        bytes
            .get(start..end)
            .ok_or_else(|| EvidenceError("SourceId exceeds its field".to_owned()))?
            .to_vec(),
    ))
}

fn signature(
    scenario: &TestCase,
    model: &AnalysisModel,
    episode: &EpisodeResult,
) -> Result<Signature, EvidenceError> {
    episode
        .validate_against(scenario, model)
        .map_err(|error| EvidenceError(error.to_string()))?;
    Ok(Signature {
        outcomes: episode
            .steps
            .iter()
            .map(|step| (step.action_index, step.outcome))
            .collect(),
        effects: episode
            .steps
            .iter()
            .flat_map(|step| {
                step.effects.iter().cloned().map(|mut effect| {
                    effect.episode_id = None;
                    effect.step_id = None;
                    effect.mapping_id = None;
                    if effect.kind == crate::model::EffectKind::Process {
                        effect.data_hex = None;
                        effect.digest = None;
                    }
                    (step.action_index, effect)
                })
            })
            .collect(),
        coverage: episode
            .steps
            .iter()
            .filter_map(|step| {
                step.coverage.as_ref().map(|coverage| {
                    (
                        step.action_index,
                        coverage.quality,
                        coverage.covered_blocks.clone(),
                    )
                })
            })
            .collect(),
    })
}

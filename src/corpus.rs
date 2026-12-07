use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt::{self, Display, Formatter},
};

use sha2::{Digest, Sha256};

use crate::{
    episode::EpisodeRun,
    model::{
        AnalysisModel, Attribution, BlockId, ContractArtifact, DseAttemptId, EffectEvent, Quality,
        ScenarioId, StepOutcome, TestCase,
    },
    scenario_mutations::MutationRecord,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusError(pub String);

impl Display for CorpusError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for CorpusError {}

#[derive(Debug, Clone)]
pub struct CorpusEntry {
    pub scenario: TestCase,
    pub insertion_sequence: u64,
    pub score: u64,
    pub origin: Option<MutationRecord>,
    pub scheduled: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Novelty {
    pub accepted: bool,
    pub duplicate: bool,
    pub new_blocks: Vec<BlockId>,
    pub new_effects: Vec<String>,
    pub crash: bool,
    pub timeout: bool,
}

#[derive(Debug, Default)]
pub struct Corpus {
    entries: BTreeMap<ScenarioId, CorpusEntry>,
    validated_blocks: BTreeSet<BlockId>,
    effects: BTreeSet<String>,
    crashes: BTreeSet<ScenarioId>,
    timeouts: BTreeSet<ScenarioId>,
    dse_origins: BTreeMap<ScenarioId, DseAttemptId>,
    next_sequence: u64,
}

impl Corpus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_seed(&mut self, scenario: &TestCase) -> Result<bool, CorpusError> {
        scenario
            .validate()
            .map_err(|error| CorpusError(error.to_string()))?;
        if self.entries.contains_key(&scenario.scenario_id) {
            return Ok(false);
        }
        self.insert(scenario.clone(), 0, None)?;
        Ok(true)
    }

    pub fn observe(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        run: &EpisodeRun,
        origin: Option<MutationRecord>,
    ) -> Result<Novelty, CorpusError> {
        run.result
            .validate_against(scenario, model)
            .map_err(|error| CorpusError(error.to_string()))?;
        if self.entries.contains_key(&scenario.scenario_id) {
            return Ok(Novelty {
                duplicate: true,
                ..Novelty::default()
            });
        }
        let mut novelty = Novelty::default();
        let mut new_blocks = BTreeSet::new();
        let mut new_effects = BTreeSet::new();
        for step in &run.result.steps {
            if let Some(coverage) = &step.coverage
                && coverage.quality != Quality::Invalid
            {
                for block in &coverage.covered_blocks {
                    if !self.validated_blocks.contains(block) {
                        new_blocks.insert(block.clone());
                    }
                }
            }
            for effect in &step.effects {
                if effect.attribution == Attribution::Confirmed {
                    let fingerprint = effect_fingerprint(effect);
                    if !self.effects.contains(&fingerprint) {
                        new_effects.insert(fingerprint);
                    }
                }
            }
        }
        novelty.crash = run
            .result
            .steps
            .iter()
            .any(|step| matches!(step.outcome, StepOutcome::Signaled(_)));
        novelty.timeout = run
            .result
            .steps
            .iter()
            .any(|step| step.outcome == StepOutcome::TimedOut);
        novelty.new_blocks = new_blocks.iter().cloned().collect();
        novelty.new_effects = new_effects.iter().cloned().collect();
        let backend_failure = matches!(
            run.result.outcome,
            StepOutcome::BackendError
                | StepOutcome::AgentError
                | StepOutcome::SpawnError
                | StepOutcome::UnsupportedRuntime
                | StepOutcome::NotStarted
        );
        novelty.accepted =
            !new_blocks.is_empty() || !new_effects.is_empty() || novelty.crash || novelty.timeout;
        if novelty.accepted {
            self.validated_blocks.extend(new_blocks);
            self.effects.extend(new_effects);
            if novelty.crash {
                self.crashes.insert(scenario.scenario_id.clone());
            }
            if novelty.timeout {
                self.timeouts.insert(scenario.scenario_id.clone());
            }
            let score = novelty.new_blocks.len() as u64 * 100
                + novelty.new_effects.len() as u64 * 10
                + if novelty.crash { 50 } else { 0 }
                + if novelty.timeout { 25 } else { 0 };
            self.insert(scenario.clone(), score, origin)?;
        } else if backend_failure {
            return Ok(novelty);
        }
        Ok(novelty)
    }

    pub fn observe_dse(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        run: &EpisodeRun,
        attempt_id: &DseAttemptId,
    ) -> Result<Novelty, CorpusError> {
        let novelty = self.observe(scenario, model, run, None)?;
        if novelty.accepted {
            self.dse_origins
                .insert(scenario.scenario_id.clone(), attempt_id.clone());
        }
        Ok(novelty)
    }

    fn insert(
        &mut self,
        scenario: TestCase,
        score: u64,
        origin: Option<MutationRecord>,
    ) -> Result<(), CorpusError> {
        let sequence = self.next_sequence;
        self.next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or_else(|| CorpusError("corpus sequence exhausted".to_owned()))?;
        self.entries.insert(
            scenario.scenario_id.clone(),
            CorpusEntry {
                scenario,
                insertion_sequence: sequence,
                score,
                origin,
                scheduled: false,
            },
        );
        Ok(())
    }

    pub fn pop_next(&mut self) -> Option<CorpusEntry> {
        let id = self
            .entries
            .iter()
            .filter(|(_, entry)| !entry.scheduled)
            .max_by(|(left_id, left), (right_id, right)| {
                left.score
                    .cmp(&right.score)
                    .then_with(|| right.insertion_sequence.cmp(&left.insertion_sequence))
                    .then_with(|| right_id.cmp(left_id))
            })
            .map(|(id, _)| id.clone())?;
        let entry = self.entries.get_mut(&id).expect("selected entry exists");
        entry.scheduled = true;
        Some(entry.clone())
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn validated_blocks(&self) -> &BTreeSet<BlockId> {
        &self.validated_blocks
    }
    pub fn crashes(&self) -> &BTreeSet<ScenarioId> {
        &self.crashes
    }
    pub fn timeouts(&self) -> &BTreeSet<ScenarioId> {
        &self.timeouts
    }
    pub fn dse_origin(&self, scenario: &ScenarioId) -> Option<&DseAttemptId> {
        self.dse_origins.get(scenario)
    }
    pub fn entries(&self) -> impl Iterator<Item = &CorpusEntry> {
        self.entries.values()
    }
}

fn effect_fingerprint(effect: &EffectEvent) -> String {
    let payload = match (&effect.digest, &effect.data_hex) {
        (Some(digest), None) => digest.to_string(),
        (None, Some(data)) => {
            let digest = Sha256::digest(data.as_bytes());
            let mut encoded = String::from("sha256:");
            for byte in digest {
                use fmt::Write;
                write!(encoded, "{byte:02x}").expect("String write");
            }
            encoded
        }
        _ => "none".to_owned(),
    };
    format!("{:?}:{}:{}", effect.kind, payload, effect.truncated)
}

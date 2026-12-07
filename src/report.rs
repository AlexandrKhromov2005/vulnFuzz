use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::{
    AnalysisModel, Backend, BlockId, ContractArtifact, ContractResult, EpisodeId, EpisodeResult,
    ErrorRecord, Quality, SCHEMA_VERSION, ScenarioId, StepOutcome, TestCase,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunReport {
    pub schema_version: String,
    pub artifact: String,
    pub backend: Backend,
    pub scenario_id: ScenarioId,
    pub episode_id: EpisodeId,
    pub outcome: StepOutcome,
    pub steps: usize,
    pub target_executions: u64,
    pub state_nodes: usize,
    pub effects: usize,
    pub confirmed_effects: usize,
    pub unknown_effects: usize,
    pub truncated_effects: usize,
    pub denominator_blocks: usize,
    pub covered_blocks: Vec<BlockId>,
    pub partial_coverage: usize,
    pub invalid_coverage: usize,
    pub overflowed_coverage: usize,
    pub errors: Vec<ErrorRecord>,
    pub findings: Vec<crate::model::FindingId>,
    pub limitations: Vec<String>,
}

impl RunReport {
    pub fn build(
        scenario: &TestCase,
        model: &AnalysisModel,
        episode: &EpisodeResult,
        target_executions: u64,
    ) -> ContractResult<Self> {
        episode.validate_against(scenario, model)?;
        let covered_blocks = episode
            .steps
            .iter()
            .filter_map(|step| step.coverage.as_ref())
            .filter(|coverage| coverage.quality != Quality::Invalid)
            .flat_map(|coverage| coverage.covered_blocks.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>();
        let partial_coverage = episode
            .steps
            .iter()
            .filter_map(|step| step.coverage.as_ref())
            .filter(|coverage| coverage.quality == Quality::Partial)
            .count();
        let invalid_coverage = episode
            .steps
            .iter()
            .filter_map(|step| step.coverage.as_ref())
            .filter(|coverage| coverage.quality == Quality::Invalid)
            .count();
        let overflowed_coverage = episode
            .steps
            .iter()
            .filter_map(|step| step.coverage.as_ref())
            .filter(|coverage| coverage.unknown_overflow)
            .count();
        let effects = episode.steps.iter().flat_map(|step| &step.effects).count();
        let confirmed_effects = episode
            .steps
            .iter()
            .flat_map(|step| &step.effects)
            .filter(|effect| effect.attribution == crate::model::Attribution::Confirmed)
            .count();
        let unknown_effects = episode
            .steps
            .iter()
            .flat_map(|step| &step.effects)
            .filter(|effect| effect.attribution == crate::model::Attribution::Unknown)
            .count();
        let truncated_effects = episode
            .steps
            .iter()
            .flat_map(|step| &step.effects)
            .filter(|effect| effect.truncated)
            .count();
        let mut limitations = Vec::new();
        if episode.steps.iter().all(|step| step.coverage.is_none()) {
            limitations.push("No coverage snapshot was attached to this episode".to_owned());
        }
        if partial_coverage != 0 {
            limitations.push(format!(
                "{partial_coverage} partial coverage snapshots support positive observations only"
            ));
        }
        if invalid_coverage != 0 {
            limitations.push(format!(
                "{invalid_coverage} invalid coverage snapshots were excluded from coverage totals"
            ));
        }
        if overflowed_coverage != 0 {
            limitations.push(format!(
                "{overflowed_coverage} coverage snapshots report unknown overflow"
            ));
        }
        if model.blocks.is_empty() {
            limitations.push("The referenced AnalysisModel has no known blocks".to_owned());
        }
        Ok(Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            artifact: Self::ARTIFACT.to_owned(),
            backend: episode.backend,
            scenario_id: scenario.scenario_id.clone(),
            episode_id: episode.episode_id.clone(),
            outcome: episode.outcome,
            steps: episode.steps.len(),
            target_executions,
            state_nodes: episode.state_nodes.len(),
            effects,
            confirmed_effects,
            unknown_effects,
            truncated_effects,
            denominator_blocks: model.blocks.len(),
            covered_blocks,
            partial_coverage,
            invalid_coverage,
            overflowed_coverage,
            errors: episode.errors.clone(),
            findings: Vec::new(),
            limitations,
        })
    }

    pub fn markdown(&self) -> ContractResult<String> {
        self.validate()?;
        let mut output = String::new();
        output.push_str("# vulnFuzz run report\n\n");
        output.push_str(&format!("- Backend: `{:?}`\n", self.backend));
        output.push_str(&format!("- Scenario: `{}`\n", self.scenario_id));
        output.push_str(&format!("- Episode: `{}`\n", self.episode_id));
        output.push_str(&format!("- Outcome: `{:?}`\n", self.outcome));
        output.push_str(&format!(
            "- Steps: {}; target executions: {}; state nodes: {}\n",
            self.steps, self.target_executions, self.state_nodes
        ));
        output.push_str(&format!(
            "- Effects: {}; confirmed: {}; unknown attribution: {}; truncated: {}\n",
            self.effects, self.confirmed_effects, self.unknown_effects, self.truncated_effects
        ));
        output.push_str(&format!(
            "- Covered blocks: {} / {} known blocks\n",
            self.covered_blocks.len(),
            self.denominator_blocks
        ));
        output.push_str(&format!(
            "- Coverage quality: {} partial, {} invalid, {} overflowed\n",
            self.partial_coverage, self.invalid_coverage, self.overflowed_coverage
        ));
        output.push_str(&format!("- Episode errors: {}\n", self.errors.len()));
        if !self.findings.is_empty() {
            output.push_str("\n## Findings\n\n");
            for finding in &self.findings {
                output.push_str(&format!("- `{finding}`\n"));
            }
        }
        if !self.limitations.is_empty() {
            output.push_str("\n## Limitations\n\n");
            for limitation in &self.limitations {
                output.push_str(&format!("- {limitation}\n"));
            }
        }
        if !self.covered_blocks.is_empty() {
            output.push_str("\n## Covered blocks\n\n");
            for block in &self.covered_blocks {
                output.push_str(&format!("- `{}`\n", block.start_elf_va));
            }
        }
        Ok(output)
    }
}

impl ContractArtifact for RunReport {
    const ARTIFACT: &'static str = "run_report";

    fn schema_version(&self) -> &str {
        &self.schema_version
    }

    fn artifact(&self) -> &str {
        &self.artifact
    }

    fn validate_contents(&self) -> ContractResult<()> {
        if self.covered_blocks.len() > self.denominator_blocks {
            return Err(crate::model::ContractError::new(
                "covered blocks exceed the report denominator",
            ));
        }
        let unique = self.covered_blocks.iter().collect::<BTreeSet<_>>();
        if unique.len() != self.covered_blocks.len() {
            return Err(crate::model::ContractError::new(
                "duplicate block in run report",
            ));
        }
        if self.confirmed_effects + self.unknown_effects > self.effects
            || self.truncated_effects > self.effects
        {
            return Err(crate::model::ContractError::new(
                "invalid effect counters in run report",
            ));
        }
        if self.findings.iter().collect::<BTreeSet<_>>().len() != self.findings.len() {
            return Err(crate::model::ContractError::new(
                "duplicate FindingId in run report",
            ));
        }
        Ok(())
    }
}

use std::{
    error::Error,
    fmt::{self, Display, Formatter},
    time::{Duration, Instant},
};

use crate::{
    corpus::Corpus,
    episode::EpisodeRun,
    model::{AnalysisModel, CampaignConfig, CampaignCounters, CampaignStatus, TestCase},
    scenario_mutations::{MutationLimits, ScenarioMutator},
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CampaignError(pub String);
impl Display for CampaignError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for CampaignError {}

pub trait CampaignExecutor {
    fn execute(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
    ) -> Result<EpisodeRun, CampaignError>;
}

#[derive(Debug)]
pub struct CampaignProgress {
    pub config: CampaignConfig,
    pub counters: CampaignCounters,
    pub virtual_time_ns: u64,
    pub solver_time_ms: u64,
    pub status: CampaignStatus,
    pub stop_reason: String,
    pub failures: u64,
    started: Instant,
}

impl CampaignProgress {
    pub fn new(config: CampaignConfig) -> Self {
        Self {
            config,
            counters: CampaignCounters {
                episodes: 0,
                target_execs: 0,
                solver_calls: 0,
                solver_sat: 0,
                solver_unsat: 0,
                solver_timeouts: 0,
                findings: 0,
                replay_failures: 0,
            },
            virtual_time_ns: 0,
            solver_time_ms: 0,
            status: CampaignStatus::Running,
            stop_reason: "running".to_owned(),
            failures: 0,
            started: Instant::now(),
        }
    }

    pub fn can_start(&self, scenario: &TestCase) -> Result<(), CampaignError> {
        if self.status != CampaignStatus::Running {
            return Err(CampaignError(self.stop_reason.clone()));
        }
        if self.counters.episodes >= self.config.max_episodes {
            return Err(CampaignError("episode budget exhausted".to_owned()));
        }
        let required_spawns = scenario
            .actions
            .iter()
            .filter(|action| matches!(action, crate::model::Action::SpawnProcess { .. }))
            .count() as u64;
        if self.counters.target_execs.saturating_add(required_spawns) > self.config.max_target_execs
        {
            return Err(CampaignError(
                "target execution budget exhausted".to_owned(),
            ));
        }
        if self.started.elapsed() >= Duration::from_millis(self.config.max_wall_time_ms) {
            return Err(CampaignError("wall time budget exhausted".to_owned()));
        }
        let virtual_delta = scenario_virtual_time(scenario)?;
        if self.virtual_time_ns.saturating_add(virtual_delta) > self.config.max_virtual_time_ns.0 {
            return Err(CampaignError("virtual time budget exhausted".to_owned()));
        }
        Ok(())
    }

    pub fn record_run(
        &mut self,
        scenario: &TestCase,
        run: &EpisodeRun,
    ) -> Result<(), CampaignError> {
        self.counters.episodes = self
            .counters
            .episodes
            .checked_add(run.vm_episodes)
            .ok_or_else(|| CampaignError("episode counter overflow".to_owned()))?;
        self.counters.target_execs = self
            .counters
            .target_execs
            .checked_add(run.target_executions)
            .ok_or_else(|| CampaignError("target counter overflow".to_owned()))?;
        self.virtual_time_ns = self
            .virtual_time_ns
            .checked_add(scenario_virtual_time(scenario)?)
            .ok_or_else(|| CampaignError("virtual time counter overflow".to_owned()))?;
        if self.counters.episodes > self.config.max_episodes
            || self.counters.target_execs > self.config.max_target_execs
            || self.virtual_time_ns > self.config.max_virtual_time_ns.0
        {
            return Err(CampaignError(
                "executor exceeded a declared campaign budget".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    pub fn can_call_solver(&self) -> Result<(), CampaignError> {
        if self.status != CampaignStatus::Running {
            return Err(CampaignError(self.stop_reason.clone()));
        }
        if self.counters.solver_calls >= self.config.max_solver_calls
            || self.solver_time_ms >= self.config.max_solver_time_ms
        {
            return Err(CampaignError("solver budget exhausted".to_owned()));
        }
        Ok(())
    }

    pub fn record_solver(
        &mut self,
        result: crate::model::SolverResult,
        duration_ms: u64,
    ) -> Result<(), CampaignError> {
        self.counters.solver_calls = self
            .counters
            .solver_calls
            .checked_add(1)
            .ok_or_else(|| CampaignError("solver call counter overflow".to_owned()))?;
        self.solver_time_ms = self
            .solver_time_ms
            .checked_add(duration_ms)
            .ok_or_else(|| CampaignError("solver time counter overflow".to_owned()))?;
        match result {
            crate::model::SolverResult::Sat => self.counters.solver_sat += 1,
            crate::model::SolverResult::Unsat => self.counters.solver_unsat += 1,
            crate::model::SolverResult::Timeout => self.counters.solver_timeouts += 1,
            _ => {}
        }
        if self.counters.solver_calls > self.config.max_solver_calls
            || self.solver_time_ms > self.config.max_solver_time_ms
        {
            return Err(CampaignError(
                "solver exceeded its declared budget".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn cancel(&mut self, reason: impl Into<String>) {
        self.status = CampaignStatus::Cancelled;
        self.stop_reason = reason.into();
    }

    pub fn finish(&mut self, reason: impl Into<String>) {
        if self.status == CampaignStatus::Running {
            self.status = CampaignStatus::Completed;
            self.stop_reason = reason.into();
        }
    }
}

pub struct CampaignSummary {
    pub corpus: Corpus,
    pub progress: CampaignProgress,
    pub attempts: u64,
}

pub fn run_campaign(
    seeds: &[TestCase],
    model: &AnalysisModel,
    executor: &mut dyn CampaignExecutor,
    config: CampaignConfig,
    mutation_limits: MutationLimits,
    max_attempts: u64,
) -> Result<CampaignSummary, CampaignError> {
    if seeds.is_empty() || max_attempts == 0 {
        return Err(CampaignError(
            "campaign needs a seed and a positive attempt budget".to_owned(),
        ));
    }
    let mut corpus = Corpus::new();
    for seed in seeds {
        corpus
            .insert_seed(seed)
            .map_err(|error| CampaignError(error.to_string()))?;
    }
    let mut progress = CampaignProgress::new(config.clone());
    let mut mutator = ScenarioMutator::new(config.rng_seed);
    let mut attempts = 0;
    while attempts < max_attempts && progress.status == CampaignStatus::Running {
        let (scenario, origin) = match corpus.pop_next() {
            Some(entry) => (entry.scenario, entry.origin),
            None => {
                let parent = corpus
                    .entries()
                    .min_by_key(|entry| entry.insertion_sequence)
                    .map(|entry| entry.scenario.clone())
                    .ok_or_else(|| CampaignError("corpus is empty".to_owned()))?;
                match mutator.mutate(&parent, &mutation_limits) {
                    Ok(mutated) => (mutated.scenario, Some(mutated.record)),
                    Err(_) => {
                        attempts += 1;
                        continue;
                    }
                }
            }
        };
        attempts += 1;
        if let Err(error) = progress.can_start(&scenario) {
            progress.finish(error.to_string());
            break;
        }
        match executor.execute(&scenario, model) {
            Ok(run) => {
                progress.record_run(&scenario, &run)?;
                corpus
                    .observe(&scenario, model, &run, origin)
                    .map_err(|error| CampaignError(error.to_string()))?;
            }
            Err(error) => {
                progress.record_failure();
                if error.0 == "cancelled" {
                    progress.cancel("cancelled by executor");
                }
            }
        }
    }
    if progress.status == CampaignStatus::Running {
        progress.finish("attempt budget exhausted");
    }
    Ok(CampaignSummary {
        corpus,
        progress,
        attempts,
    })
}

fn scenario_virtual_time(scenario: &TestCase) -> Result<u64, CampaignError> {
    scenario
        .actions
        .iter()
        .try_fold(0u64, |total, action| match action {
            crate::model::Action::AdvanceClock { delta_ns, .. } => total
                .checked_add(delta_ns.0)
                .ok_or_else(|| CampaignError("scenario virtual time overflows u64".to_owned())),
            _ => Ok(total),
        })
}

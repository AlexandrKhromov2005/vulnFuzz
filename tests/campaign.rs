use vulnFuzz::{
    campaign::{CampaignError, CampaignExecutor, CampaignProgress, run_campaign},
    corpus::Corpus,
    episode::EpisodeRun,
    fuzz::{FuzzPhase, PhaseScheduler},
    model::{
        AnalysisModel, Backend, CampaignConfig, ContractArtifact, EpisodeResult, ErrorRecord,
        HexU64, Quality, StepOutcome, TestCase,
    },
};

fn scenario() -> TestCase {
    TestCase::from_json(include_str!("../docs/contracts/examples/scenario.json")).unwrap()
}
fn model() -> AnalysisModel {
    AnalysisModel::from_json(include_str!(
        "../docs/contracts/examples/analysis-model.json"
    ))
    .unwrap()
}
fn episode() -> EpisodeResult {
    EpisodeResult::from_json(include_str!(
        "../docs/contracts/examples/episode-result.json"
    ))
    .unwrap()
}
fn run(result: EpisodeResult) -> EpisodeRun {
    EpisodeRun {
        result,
        vm_episodes: 1,
        target_executions: 1,
    }
}

#[test]
fn corpus_rejects_duplicates_invalid_novelty_and_preserves_crashes_and_timeouts() {
    let mut corpus = Corpus::new();
    let first = corpus
        .observe(&scenario(), &model(), &run(episode()), None)
        .unwrap();
    assert!(first.accepted);
    assert!(!first.new_blocks.is_empty());
    assert!(
        corpus
            .observe(&scenario(), &model(), &run(episode()), None)
            .unwrap()
            .duplicate
    );
    assert_eq!(corpus.len(), 1);

    let mut partial = episode();
    let partial_coverage = partial.steps[4].coverage.as_mut().unwrap();
    partial_coverage.quality = Quality::Partial;
    partial_coverage.errors.push(ErrorRecord {
        kind: "missing_footer".into(),
        field: None,
        expected: None,
        actual: None,
    });
    let mut partial_corpus = Corpus::new();
    let positive = partial_corpus
        .observe(&scenario(), &model(), &run(partial), None)
        .unwrap();
    assert!(positive.accepted);
    assert!(!positive.new_blocks.is_empty());

    let mut invalid = episode();
    invalid
        .steps
        .iter_mut()
        .for_each(|step| step.effects.clear());
    let coverage = invalid.steps[4].coverage.as_mut().unwrap();
    coverage.quality = Quality::Invalid;
    coverage.covered_blocks.clear();
    coverage.errors.push(ErrorRecord {
        kind: "invalid".into(),
        field: None,
        expected: None,
        actual: None,
    });
    let mut invalid_corpus = Corpus::new();
    let novelty = invalid_corpus
        .observe(&scenario(), &model(), &run(invalid), None)
        .unwrap();
    assert!(!novelty.accepted);
    assert!(invalid_corpus.is_empty());
}

#[test]
fn crash_and_timeout_are_preserved_without_coverage_or_effects() {
    for (outcome, is_crash) in [
        (StepOutcome::Signaled(11), true),
        (StepOutcome::TimedOut, false),
    ] {
        let scenario = scenario();
        let mut result = episode();
        result.steps.iter_mut().for_each(|step| {
            step.effects.clear();
            step.coverage = None;
            step.mapping = None;
        });
        result.steps[4].outcome = outcome;
        result.outcome = outcome;
        let mut corpus = Corpus::new();
        let novelty = corpus
            .observe(&scenario, &model(), &run(result), None)
            .unwrap();
        assert!(novelty.accepted);
        assert_eq!(novelty.crash, is_crash);
        assert_eq!(novelty.timeout, !is_crash);
        assert_eq!(corpus.crashes().len(), usize::from(is_crash));
        assert_eq!(corpus.timeouts().len(), usize::from(!is_crash));
    }
}

#[test]
fn corpus_queue_is_canonical() {
    let first = scenario();
    let mut second = first.clone();
    second.actions[0] = match second.actions[0].clone() {
        vulnFuzz::model::Action::WriteFile {
            action_id,
            path,
            mode,
            ..
        } => vulnFuzz::model::Action::WriteFile {
            action_id,
            path,
            data_hex: b"changed".to_vec().into(),
            mode,
        },
        other => other,
    };
    second.refresh_scenario_id().unwrap();
    let mut corpus = Corpus::new();
    corpus.insert_seed(&first).unwrap();
    corpus.insert_seed(&second).unwrap();
    assert_eq!(
        corpus.pop_next().unwrap().scenario.scenario_id,
        first.scenario_id
    );
    assert_eq!(
        corpus.pop_next().unwrap().scenario.scenario_id,
        second.scenario_id
    );
    assert!(corpus.pop_next().is_none());
}

fn empty_scenario() -> TestCase {
    let mut scenario = scenario();
    scenario.actions.clear();
    scenario.refresh_scenario_id().unwrap();
    scenario
}

fn config() -> CampaignConfig {
    CampaignConfig {
        vm_profile: "test".into(),
        rng_seed: 7,
        max_episodes: 1,
        max_target_execs: 10,
        max_wall_time_ms: 10_000,
        max_virtual_time_ns: HexU64(1_000_000_000),
        max_solver_calls: 0,
        max_solver_time_ms: 0,
        max_actions_per_scenario: 32,
        max_input_bytes_per_field: 4096,
    }
}

#[derive(Default)]
struct Executor {
    calls: usize,
    fail: bool,
    cancel: bool,
}

impl CampaignExecutor for Executor {
    fn execute(
        &mut self,
        scenario: &TestCase,
        _model: &AnalysisModel,
    ) -> Result<EpisodeRun, CampaignError> {
        self.calls += 1;
        if self.cancel {
            return Err(CampaignError("cancelled".into()));
        }
        if self.fail {
            return Err(CampaignError("spawn failure".into()));
        }
        let result = EpisodeResult {
            schema_version: "vulnFuzz/v2".into(),
            artifact: EpisodeResult::ARTIFACT.into(),
            episode_id: format!("episode-{:016}", self.calls).parse().unwrap(),
            scenario_id: scenario.scenario_id.clone(),
            backend: Backend::QemuSystem,
            qemu_sha256: episode().qemu_sha256,
            agent_sha256: episode().agent_sha256,
            outcome: StepOutcome::Completed,
            steps: Vec::new(),
            state_nodes: Vec::new(),
            errors: Vec::new(),
        };
        Ok(EpisodeRun {
            result,
            vm_episodes: 1,
            target_executions: 0,
        })
    }
}

#[test]
fn campaign_enforces_zero_one_failure_and_cancel_budgets() {
    let mut zero = config();
    zero.max_episodes = 0;
    let mut executor = Executor::default();
    let summary = run_campaign(
        &[empty_scenario()],
        &model(),
        &mut executor,
        zero,
        Default::default(),
        2,
    )
    .unwrap();
    assert_eq!(summary.progress.counters.episodes, 0);
    assert_eq!(executor.calls, 0);

    let mut executor = Executor::default();
    let summary = run_campaign(
        &[empty_scenario()],
        &model(),
        &mut executor,
        config(),
        Default::default(),
        4,
    )
    .unwrap();
    assert_eq!(summary.progress.counters.episodes, 1);
    assert_eq!(executor.calls, 1);

    let mut executor = Executor {
        fail: true,
        ..Default::default()
    };
    let summary = run_campaign(
        &[empty_scenario()],
        &model(),
        &mut executor,
        config(),
        Default::default(),
        1,
    )
    .unwrap();
    assert_eq!(summary.progress.failures, 1);
    assert_eq!(summary.progress.counters.episodes, 0);

    let mut executor = Executor {
        cancel: true,
        ..Default::default()
    };
    let summary = run_campaign(
        &[empty_scenario()],
        &model(),
        &mut executor,
        config(),
        Default::default(),
        1,
    )
    .unwrap();
    assert_eq!(
        summary.progress.status,
        vulnFuzz::model::CampaignStatus::Cancelled
    );
}

#[test]
fn wall_target_and_virtual_limits_stop_before_execution() {
    let mut wall = config();
    wall.max_wall_time_ms = 0;
    assert!(
        CampaignProgress::new(wall)
            .can_start(&empty_scenario())
            .is_err()
    );
    let mut target = config();
    target.max_target_execs = 0;
    assert!(
        CampaignProgress::new(target)
            .can_start(&scenario())
            .is_err()
    );
    let mut virtual_time = config();
    virtual_time.max_virtual_time_ns = HexU64(0);
    assert!(
        CampaignProgress::new(virtual_time)
            .can_start(&scenario())
            .is_err()
    );
}

#[test]
fn solver_calls_results_and_time_have_an_independent_budget() {
    let mut config = config();
    config.max_solver_calls = 1;
    config.max_solver_time_ms = 10;
    let mut progress = CampaignProgress::new(config);
    assert!(progress.can_call_solver().is_ok());
    progress
        .record_solver(vulnFuzz::model::SolverResult::Sat, 5)
        .unwrap();
    assert_eq!(progress.counters.solver_calls, 1);
    assert_eq!(progress.counters.solver_sat, 1);
    assert_eq!(progress.solver_time_ms, 5);
    assert!(progress.can_call_solver().is_err());
}

#[test]
fn scheduler_does_not_spend_dse_budget_before_normal_work() {
    let mut scheduler = PhaseScheduler::new(1);
    assert_eq!(scheduler.next(true, true), FuzzPhase::Mutations);
    for _ in 0..4 {
        scheduler.next(false, true);
    }
    assert_eq!(scheduler.next(true, true), FuzzPhase::Dse);
    assert_eq!(scheduler.next(true, false), FuzzPhase::Mutations);
}

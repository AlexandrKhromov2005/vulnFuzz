use std::{
    cell::RefCell,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    rc::Rc,
    sync::atomic::{AtomicUsize, Ordering},
};

use vulnFuzz::{
    corpus::Corpus,
    dse::{
        ConcreteValidator, DseError, DseRecordPhase, DseRecorder, DseRequest, StoreDseRecorder,
        integrate_dse_outcome, run_dse_attempt, run_dse_attempt_with_recorder,
    },
    episode::EpisodeRun,
    model::{
        AnalysisModel, CampaignManifest, ContractArtifact, DseAttempt, DseAttemptId, DseTarget,
        EpisodeId, EpisodeResult, SolverResult, TestCase,
    },
    path_predicate::{BitVector, Comparison, variable},
    solver::Z3Solver,
    store::RunStore,
};

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> TempDir {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "vulnFuzz-dse-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir(&path).unwrap();
    TempDir(path)
}
fn scenario() -> TestCase {
    TestCase::from_json(include_str!("../docs/contracts/examples/scenario.json")).unwrap()
}
fn model() -> AnalysisModel {
    AnalysisModel::from_json(include_str!(
        "../docs/contracts/examples/analysis-model.json"
    ))
    .unwrap()
}
fn example() -> DseAttempt {
    DseAttempt::from_json(include_str!("../docs/contracts/examples/dse-attempt.json")).unwrap()
}

struct Validator {
    result: EpisodeResult,
    calls: usize,
}
impl ConcreteValidator for Validator {
    fn validate(
        &mut self,
        scenario: &TestCase,
        _model: &AnalysisModel,
        episode_id: &EpisodeId,
    ) -> Result<EpisodeRun, DseError> {
        self.calls += 1;
        let mut result = self.result.clone();
        result.episode_id = episode_id.clone();
        result.scenario_id = scenario.scenario_id.clone();
        for step in &mut result.steps {
            if let Some(coverage) = &mut step.coverage {
                coverage.episode_id = episode_id.clone();
            }
            for effect in &mut step.effects {
                effect.episode_id = Some(episode_id.clone());
            }
        }
        for state in &mut result.state_nodes {
            state.episode_id = episode_id.clone();
            state.scenario_id = scenario.scenario_id.clone();
        }
        Ok(EpisodeRun {
            result,
            vm_episodes: 1,
            target_executions: 1,
        })
    }
}

fn solver(dir: &TempDir, body: &str) -> Z3Solver {
    let path = dir.0.join("solver");
    fs::write(&path, format!("#!/bin/sh\ncat >/dev/null\n{body}\n")).unwrap();
    let mut permissions = fs::metadata(&path).unwrap().permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(&path, permissions).unwrap();
    Z3Solver::new(path)
}

fn request<'a>(
    scenario: &'a TestCase,
    model: &'a AnalysisModel,
    target: DseTarget,
) -> DseRequest<'a> {
    let example = example();
    let source = example.sources[0].clone();
    let condition = BitVector::source(source)
        .unwrap()
        .compare(
            &BitVector::constant_le(&[0x42, 0x41]).unwrap(),
            Comparison::Eq,
        )
        .unwrap();
    DseRequest {
        scenario,
        model,
        target,
        source: example.source,
        condition,
        limits: example.limits,
        unsupported_operations: Vec::new(),
        solver_name: "mock-z3".into(),
        solver_version: "1".into(),
        validation_episode_id: "episode-0000000000000002".parse().unwrap(),
    }
}

#[test]
fn sat_patch_is_concretely_validated_and_reaches_the_observed_block() {
    let directory = temp();
    let source = example().sources[0].clone();
    let solver = solver(
        &directory,
        &format!(
            "printf 'sat\\n(\\n (define-fun {} () (_ BitVec 16) #x4142)\\n)\\n'",
            variable(&source)
        ),
    );
    let mut validator = Validator {
        result: EpisodeResult::from_json(include_str!(
            "../docs/contracts/examples/episode-result.json"
        ))
        .unwrap(),
        calls: 0,
    };
    let scenario = scenario();
    let model = model();
    let target = DseTarget {
        block_id: model.blocks[0].id.clone(),
        ..example().target
    };
    let outcome = run_dse_attempt(
        &solver,
        &mut validator,
        request(&scenario, &model, target),
        "dse-attempt-1".parse::<DseAttemptId>().unwrap(),
    )
    .unwrap();
    assert!(outcome.attempt.reached);
    assert_eq!(validator.calls, 1);
    assert_eq!(outcome.attempt.solver.result, SolverResult::Sat);
    assert_eq!(
        outcome.validation.unwrap().result.episode_id,
        "episode-0000000000000002".parse::<EpisodeId>().unwrap()
    );
}

#[test]
fn sat_without_observed_target_is_not_success_and_unsat_skips_validation() {
    let directory = temp();
    let source = example().sources[0].clone();
    let sat = solver(
        &directory,
        &format!(
            "printf 'sat\\n(\\n (define-fun {} () (_ BitVec 16) #x4142)\\n)\\n'",
            variable(&source)
        ),
    );
    let mut validator = Validator {
        result: EpisodeResult::from_json(include_str!(
            "../docs/contracts/examples/episode-result.json"
        ))
        .unwrap(),
        calls: 0,
    };
    let scenario = scenario();
    let model = model();
    let target = DseTarget {
        block_id: model.blocks.last().unwrap().id.clone(),
        ..example().target
    };
    let outcome = run_dse_attempt(
        &sat,
        &mut validator,
        request(&scenario, &model, target),
        "dse-attempt-2".parse().unwrap(),
    )
    .unwrap();
    assert!(!outcome.attempt.reached);
    assert!(outcome.attempt.stop_reason.contains("not_reached"));

    let unsat_dir = TempDir(directory.0.join("unsat"));
    fs::create_dir(&unsat_dir.0).unwrap();
    let unsat = solver(&unsat_dir, "printf 'unsat\\n'");
    let mut validator = Validator {
        result: EpisodeResult::from_json(include_str!(
            "../docs/contracts/examples/episode-result.json"
        ))
        .unwrap(),
        calls: 0,
    };
    let outcome = run_dse_attempt(
        &unsat,
        &mut validator,
        request(&scenario, &model, example().target),
        "dse-attempt-3".parse().unwrap(),
    )
    .unwrap();
    assert_eq!(outcome.attempt.solver.result, SolverResult::Unsat);
    assert_eq!(validator.calls, 0);
    assert!(outcome.validation.is_none() && outcome.patched_scenario.is_none());
    outcome.attempt.validate_against(&scenario, &model).unwrap();
}

#[test]
fn coverage_from_another_step_cannot_validate_a_dse_target() {
    let directory = temp();
    let source = example().sources[0].clone();
    let sat = solver(
        &directory,
        &format!(
            "printf 'sat\\n(\\n (define-fun {} () (_ BitVec 16) #x4142)\\n)\\n'",
            variable(&source)
        ),
    );
    let mut validator = Validator {
        result: EpisodeResult::from_json(include_str!(
            "../docs/contracts/examples/episode-result.json"
        ))
        .unwrap(),
        calls: 0,
    };
    let scenario = scenario();
    let model = model();
    let target = DseTarget {
        block_id: model.blocks[0].id.clone(),
        ..example().target
    };
    let mut request = request(&scenario, &model, target);
    request.source.step_id = "step-0000000000000004".parse().unwrap();
    let outcome = run_dse_attempt(
        &sat,
        &mut validator,
        request,
        "dse-attempt-7".parse().unwrap(),
    )
    .unwrap();
    assert!(!outcome.attempt.reached);
    assert_eq!(
        outcome.attempt.stop_reason,
        "sat_but_concrete_target_not_reached"
    );
}

#[test]
fn concrete_independent_condition_is_not_a_symbolic_target() {
    let directory = temp();
    let solver = solver(&directory, "printf 'unsat\\n'");
    let mut validator = Validator {
        result: EpisodeResult::from_json(include_str!(
            "../docs/contracts/examples/episode-result.json"
        ))
        .unwrap(),
        calls: 0,
    };
    let scenario = scenario();
    let model = model();
    let mut request = request(&scenario, &model, example().target);
    request.condition = BitVector::constant_le(&[1])
        .unwrap()
        .compare(&BitVector::constant_le(&[1]).unwrap(), Comparison::Eq)
        .unwrap();
    assert!(
        run_dse_attempt(
            &solver,
            &mut validator,
            request,
            "dse-attempt-4".parse().unwrap()
        )
        .is_err()
    );
    assert_eq!(validator.calls, 0);
}

struct OrderedValidator {
    inner: Validator,
    log: Rc<RefCell<Vec<String>>>,
}
impl ConcreteValidator for OrderedValidator {
    fn validate(
        &mut self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode_id: &EpisodeId,
    ) -> Result<EpisodeRun, DseError> {
        self.log.borrow_mut().push("validation".to_owned());
        self.inner.validate(scenario, model, episode_id)
    }
}
struct OrderedRecorder {
    log: Rc<RefCell<Vec<String>>>,
}
impl DseRecorder for OrderedRecorder {
    fn record(
        &mut self,
        _attempt: &DseAttempt,
        phase: DseRecordPhase,
        _patched: Option<&TestCase>,
    ) -> Result<(), DseError> {
        self.log.borrow_mut().push(
            match phase {
                DseRecordPhase::Candidate => "candidate",
                DseRecordPhase::Completed => "completed",
            }
            .to_owned(),
        );
        Ok(())
    }
}

#[test]
fn candidate_precedes_validation_and_success_enters_corpus_with_dse_provenance() {
    let directory = temp();
    let source = example().sources[0].clone();
    let solver = solver(
        &directory,
        &format!(
            "printf 'sat\\n(\\n (define-fun {} () (_ BitVec 16) #x4142)\\n)\\n'",
            variable(&source)
        ),
    );
    let log = Rc::new(RefCell::new(Vec::new()));
    let mut validator = OrderedValidator {
        inner: Validator {
            result: EpisodeResult::from_json(include_str!(
                "../docs/contracts/examples/episode-result.json"
            ))
            .unwrap(),
            calls: 0,
        },
        log: log.clone(),
    };
    let mut recorder = OrderedRecorder { log: log.clone() };
    let scenario = scenario();
    let model = model();
    let target = DseTarget {
        block_id: model.blocks[0].id.clone(),
        ..example().target
    };
    let outcome = run_dse_attempt_with_recorder(
        &solver,
        &mut validator,
        request(&scenario, &model, target),
        "dse-attempt-00000004".parse().unwrap(),
        &mut recorder,
    )
    .unwrap();
    assert_eq!(&*log.borrow(), &["candidate", "validation", "completed"]);
    let mut corpus = Corpus::new();
    assert!(
        integrate_dse_outcome(&mut corpus, &model, &outcome)
            .unwrap()
            .unwrap()
            .accepted
    );
    assert_eq!(
        corpus.dse_origin(&outcome.patched_scenario.as_ref().unwrap().scenario_id),
        Some(&outcome.attempt.dse_attempt_id)
    );
}

#[test]
fn store_recorder_persists_candidate_and_completed_attempt() {
    let directory = temp();
    let source = example().sources[0].clone();
    let solver = solver(
        &directory,
        &format!(
            "printf 'sat\\n(\\n (define-fun {} () (_ BitVec 16) #x4142)\\n)\\n'",
            variable(&source)
        ),
    );
    let scenario = scenario();
    let model = model();
    let manifest = CampaignManifest::from_json(include_str!(
        "../docs/contracts/examples/campaign-manifest.json"
    ))
    .unwrap();
    let store = RunStore::create(directory.0.join("run"), &manifest).unwrap();
    let mut recorder = StoreDseRecorder {
        store: &store,
        original: &scenario,
        model: &model,
    };
    let mut validator = Validator {
        result: EpisodeResult::from_json(include_str!(
            "../docs/contracts/examples/episode-result.json"
        ))
        .unwrap(),
        calls: 0,
    };
    let target = DseTarget {
        block_id: model.blocks[0].id.clone(),
        ..example().target
    };
    let outcome = run_dse_attempt_with_recorder(
        &solver,
        &mut validator,
        request(&scenario, &model, target),
        "dse-attempt-00000005".parse().unwrap(),
        &mut recorder,
    )
    .unwrap();
    let prefix = store
        .root()
        .join("dse")
        .join(outcome.attempt.dse_attempt_id.as_str());
    assert!(PathBuf::from(format!("{}-candidate.json", prefix.display())).exists());
    assert!(PathBuf::from(format!("{}.json", prefix.display())).exists());
}

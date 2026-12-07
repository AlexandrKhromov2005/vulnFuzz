use vulnFuzz::{
    analysis::ControlledFindingRequest,
    model::{
        AnalysisModel, BlockId, ContractArtifact, DseAttempt, EpisodeId, EpisodeResult, FindingId,
        FindingLevel, TestCase,
    },
};

macro_rules! controlled_request {
    ($id:expr, $title:expr, $baseline:expr, $trigger:expr, $model:expr, $source:expr,
     $block:expr, $baseline_episodes:expr, $trigger_episodes:expr, $level:expr, $dse:expr $(,)?) => {
        vulnFuzz::analysis::build_controlled_finding(ControlledFindingRequest {
            finding_id: $id,
            title: $title,
            baseline: $baseline,
            trigger: $trigger,
            model: $model,
            changed_source: $source,
            block_id: $block,
            baseline_episodes: $baseline_episodes,
            trigger_episodes: $trigger_episodes,
            level: $level,
            dse_attempt: $dse,
        })
    };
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
fn attempt() -> DseAttempt {
    DseAttempt::from_json(include_str!("../docs/contracts/examples/dse-attempt.json")).unwrap()
}
fn base_episode() -> EpisodeResult {
    EpisodeResult::from_json(include_str!(
        "../docs/contracts/examples/episode-result.json"
    ))
    .unwrap()
}

fn evidence_episode(
    scenario: &TestCase,
    id: u64,
    target: &BlockId,
    reached: bool,
) -> EpisodeResult {
    let mut episode = base_episode();
    let episode_id = format!("episode-{id:016}").parse::<EpisodeId>().unwrap();
    episode.episode_id = episode_id.clone();
    episode.scenario_id = scenario.scenario_id.clone();
    for step in &mut episode.steps {
        if let Some(coverage) = &mut step.coverage {
            coverage.episode_id = episode_id.clone();
            if reached && !coverage.covered_blocks.contains(target) {
                coverage.covered_blocks.push(target.clone());
                coverage.covered_blocks.sort();
            }
        }
        for effect in &mut step.effects {
            effect.episode_id = Some(episode_id.clone());
        }
    }
    for state in &mut episode.state_nodes {
        state.episode_id = episode_id.clone();
        state.scenario_id = scenario.scenario_id.clone();
    }
    episode
}

fn pair() -> (TestCase, TestCase, Vec<EpisodeResult>, Vec<EpisodeResult>) {
    let baseline = scenario();
    let trigger = baseline
        .apply_context_patch(&attempt().context_patch)
        .unwrap();
    let target = attempt().target.block_id;
    let baseline_episodes = vec![
        evidence_episode(&baseline, 1, &target, false),
        evidence_episode(&baseline, 3, &target, false),
    ];
    let trigger_episodes = vec![
        evidence_episode(&trigger, 2, &target, true),
        evidence_episode(&trigger, 4, &target, true),
    ];
    (baseline, trigger, baseline_episodes, trigger_episodes)
}

#[test]
fn controlled_pair_requires_single_source_repeats_and_toggled_block() {
    let (baseline, trigger, baseline_episodes, trigger_episodes) = pair();
    let finding = controlled_request!(
        "finding-1".parse::<FindingId>().unwrap(),
        "controlled test".into(),
        &baseline,
        &trigger,
        &model(),
        attempt().sources[0].clone(),
        attempt().target.block_id,
        &baseline_episodes,
        &trigger_episodes,
        FindingLevel::ControlledTrigger,
        None,
    )
    .unwrap();
    assert_eq!(finding.level, FindingLevel::ControlledTrigger);
    assert_eq!(finding.minimal_pair.unwrap().baseline_episodes.len(), 2);
    assert!(
        finding
            .anomaly_score
            .factors
            .iter()
            .any(|factor| factor.contains("single-source"))
    );
}

#[test]
fn dse_level_requires_matching_reached_validation_episode() {
    let (baseline, trigger, baseline_episodes, trigger_episodes) = pair();
    let finding = controlled_request!(
        "finding-2".parse().unwrap(),
        "dse test".into(),
        &baseline,
        &trigger,
        &model(),
        attempt().sources[0].clone(),
        attempt().target.block_id,
        &baseline_episodes,
        &trigger_episodes,
        FindingLevel::DseValidatedTrigger,
        Some(&attempt()),
    )
    .unwrap();
    finding.validate_against_dse(&attempt()).unwrap();
    let mut wrong = attempt();
    wrong.validation_episode_id = Some("episode-0000000000009999".parse().unwrap());
    assert!(
        controlled_request!(
            "finding-3".parse().unwrap(),
            "wrong dse".into(),
            &baseline,
            &trigger,
            &model(),
            attempt().sources[0].clone(),
            attempt().target.block_id,
            &baseline_episodes,
            &trigger_episodes,
            FindingLevel::DseValidatedTrigger,
            Some(&wrong),
        )
        .is_err()
    );
}

#[test]
fn unstable_benign_and_extra_changed_sources_cannot_become_controlled_findings() {
    let (baseline, trigger, baseline_episodes, mut trigger_episodes) = pair();
    trigger_episodes[1].steps[4]
        .coverage
        .as_mut()
        .unwrap()
        .covered_blocks
        .pop();
    assert!(
        controlled_request!(
            "finding-4".parse().unwrap(),
            "unstable".into(),
            &baseline,
            &trigger,
            &model(),
            attempt().sources[0].clone(),
            attempt().target.block_id,
            &baseline_episodes,
            &trigger_episodes,
            FindingLevel::ControlledTrigger,
            None,
        )
        .is_err()
    );

    let (_, _, baseline_episodes, trigger_episodes) = pair();
    let benign_trigger = trigger.clone();
    let benign_episodes = vec![
        evidence_episode(&benign_trigger, 2, &attempt().target.block_id, false),
        evidence_episode(&benign_trigger, 4, &attempt().target.block_id, false),
    ];
    assert!(
        controlled_request!(
            "finding-5".parse().unwrap(),
            "benign".into(),
            &baseline,
            &benign_trigger,
            &model(),
            attempt().sources[0].clone(),
            attempt().target.block_id,
            &baseline_episodes,
            &benign_episodes,
            FindingLevel::ControlledTrigger,
            None,
        )
        .is_err()
    );

    let mut extra = trigger.clone();
    extra.actions[0] = match extra.actions[0].clone() {
        vulnFuzz::model::Action::WriteFile {
            action_id,
            path,
            mode,
            ..
        } => vulnFuzz::model::Action::WriteFile {
            action_id,
            path,
            data_hex: b"extra".to_vec().into(),
            mode,
        },
        other => other,
    };
    extra.refresh_scenario_id().unwrap();
    assert!(
        controlled_request!(
            "finding-6".parse().unwrap(),
            "extra".into(),
            &baseline,
            &extra,
            &model(),
            attempt().sources[0].clone(),
            attempt().target.block_id,
            &baseline_episodes,
            &trigger_episodes,
            FindingLevel::ControlledTrigger,
            None,
        )
        .is_err()
    );
}

#[test]
fn controlled_finding_rejects_missing_repeats() {
    let (baseline, trigger, baseline_episodes, trigger_episodes) = pair();
    assert!(
        controlled_request!(
            "finding-7".parse().unwrap(),
            "insufficient".into(),
            &baseline,
            &trigger,
            &model(),
            attempt().sources[0].clone(),
            attempt().target.block_id,
            &baseline_episodes[..1],
            &trigger_episodes,
            FindingLevel::ControlledTrigger,
            None,
        )
        .is_err()
    );
}

#[test]
fn pair_minimization_reindexes_source_and_requires_the_external_oracle() {
    let (baseline, trigger, _, _) = pair();
    let minimized = vulnFuzz::minimize::minimize_pair_with_oracle(
        &baseline,
        &trigger,
        &attempt().sources[0],
        |baseline, trigger, source| match (
            &baseline.actions[source.action_index],
            &trigger.actions[source.action_index],
        ) {
            (
                vulnFuzz::model::Action::WriteStdin { data_hex: left, .. },
                vulnFuzz::model::Action::WriteStdin {
                    data_hex: right, ..
                },
            ) => left != right,
            _ => false,
        },
    )
    .unwrap();
    assert_eq!(minimized.baseline.actions.len(), 2);
    assert_eq!(minimized.trigger.actions.len(), 2);
    assert_eq!(minimized.changed_source.action_index, 1);
    assert!(
        vulnFuzz::minimize::minimize_pair_with_oracle(
            &baseline,
            &trigger,
            &attempt().sources[0],
            |_, _, _| false,
        )
        .is_err()
    );
}

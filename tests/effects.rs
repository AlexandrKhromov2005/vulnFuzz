use std::io::Cursor;

use sha2::{Digest, Sha256};
use vulnFuzz::{
    agent::capture_bounded,
    effects::{EffectCapture, EffectLimits, EffectOrigin, RawEffectObservation, normalize_effects},
    model::{Attribution, EffectKind, EpisodeId, MappingId, ProcessIdentity, StepId},
};

fn ids() -> (EpisodeId, StepId) {
    (
        "episode-0000000000000001".parse().unwrap(),
        "step-0000000000000001".parse().unwrap(),
    )
}
fn process() -> ProcessIdentity {
    ProcessIdentity {
        pid: 42,
        start_generation: 7,
        tgid: Some(42),
    }
}
fn raw(kind: EffectKind, origin: EffectOrigin, data: Vec<u8>) -> RawEffectObservation {
    let (episode_id, step_id) = ids();
    RawEffectObservation {
        episode_id,
        step_id,
        kind,
        origin,
        capture: EffectCapture::complete(data),
        unsupported_reason: None,
    }
}

#[test]
fn hidden_file_process_and_clock_effects_are_not_lost_behind_stdout() {
    let (episode, step) = ids();
    let observations = vec![
        raw(
            EffectKind::Stdout,
            EffectOrigin::TargetProcess(process()),
            b"same".to_vec(),
        ),
        raw(
            EffectKind::FileWrite,
            EffectOrigin::TargetProcess(process()),
            b"hidden".to_vec(),
        ),
        raw(
            EffectKind::Process,
            EffectOrigin::TargetProcess(process()),
            b"child".to_vec(),
        ),
        raw(
            EffectKind::Clock,
            EffectOrigin::ScenarioAction,
            10u64.to_le_bytes().to_vec(),
        ),
    ];
    let normalized = normalize_effects(
        &observations,
        &episode,
        &step,
        Some(&process()),
        Some("map-0000000000000001".parse::<MappingId>().unwrap()),
        &EffectLimits::default(),
    )
    .unwrap();
    assert_eq!(normalized.events.len(), 4);
    assert!(
        normalized
            .events
            .iter()
            .all(|event| event.attribution == Attribution::Confirmed)
    );
    assert!(
        normalized
            .events
            .iter()
            .any(|event| event.kind == EffectKind::FileWrite)
    );
    assert!(
        normalized
            .events
            .iter()
            .any(|event| event.kind == EffectKind::Process)
    );
}

#[test]
fn background_and_wrong_process_identity_never_become_confirmed_target_effects() {
    let (episode, step) = ids();
    let mut wrong = process();
    wrong.start_generation += 1;
    let observations = vec![
        raw(
            EffectKind::FileWrite,
            EffectOrigin::TargetProcess(wrong),
            b"wrong".to_vec(),
        ),
        raw(
            EffectKind::Network,
            EffectOrigin::VmBackground,
            b"noise".to_vec(),
        ),
    ];
    let normalized = normalize_effects(
        &observations,
        &episode,
        &step,
        Some(&process()),
        None,
        &EffectLimits::default(),
    )
    .unwrap();
    assert!(
        normalized
            .events
            .iter()
            .all(|event| event.attribution == Attribution::Unknown)
    );
    assert!(
        normalized
            .events
            .iter()
            .all(|event| event.mapping_id.is_none())
    );
    assert_eq!(normalized.warnings.len(), 2);
}

#[test]
fn truncation_uses_full_digest_or_bounded_prefix_without_mixing_fields() {
    let (episode, step) = ids();
    let large = normalize_effects(
        &[raw(
            EffectKind::Stdout,
            EffectOrigin::TargetProcess(process()),
            vec![b'A'; 32],
        )],
        &episode,
        &step,
        Some(&process()),
        None,
        &EffectLimits {
            max_data_bytes: 4,
            max_events: 4,
        },
    )
    .unwrap();
    let event = &large.events[0];
    assert!(event.truncated && event.data_hex.is_none() && event.digest.is_some());

    let mut incomplete = raw(
        EffectKind::Stderr,
        EffectOrigin::TargetProcess(process()),
        b"prefix".to_vec(),
    );
    incomplete.capture.total_bytes = 100;
    incomplete.capture.complete = false;
    let normalized = normalize_effects(
        &[incomplete],
        &episode,
        &step,
        Some(&process()),
        None,
        &EffectLimits {
            max_data_bytes: 4,
            max_events: 4,
        },
    )
    .unwrap();
    let event = &normalized.events[0];
    assert!(event.truncated && event.digest.is_none());
    assert_eq!(event.data_hex.as_ref().unwrap().as_bytes(), b"pref");
}

#[test]
fn unsupported_effects_event_limits_and_foreign_ids_are_visible() {
    let (episode, step) = ids();
    let mut network = raw(EffectKind::Network, EffectOrigin::Unknown, Vec::new());
    network.unsupported_reason = Some("network tracing is not available".into());
    let normalized = normalize_effects(
        &[
            network,
            raw(EffectKind::Clock, EffectOrigin::ScenarioAction, Vec::new()),
        ],
        &episode,
        &step,
        None,
        None,
        &EffectLimits {
            max_data_bytes: 8,
            max_events: 1,
        },
    )
    .unwrap();
    assert_eq!(normalized.events.len(), 1);
    assert_eq!(normalized.unsupported.len(), 1);
    assert!(!normalized.warnings.is_empty());
    assert!(
        normalize_effects(
            &[raw(EffectKind::Stdout, EffectOrigin::Unknown, Vec::new())],
            &"episode-0000000000000002".parse().unwrap(),
            &step,
            None,
            None,
            &EffectLimits::default()
        )
        .is_err()
    );
}

#[test]
fn agent_capture_drains_and_hashes_beyond_its_prefix_limit() {
    let input = b"0123456789";
    let captured = capture_bounded(&mut Cursor::new(input), 4).unwrap();
    assert_eq!(captured.data_hex.as_bytes(), b"0123");
    assert_eq!(captured.total_bytes, 10);
    assert!(captured.truncated && captured.complete);
    let expected = Sha256::digest(input)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(captured.digest.as_str(), format!("sha256:{expected}"));
    assert!(capture_bounded(&mut Cursor::new(input), 0).is_err());
}

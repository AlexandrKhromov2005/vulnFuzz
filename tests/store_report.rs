use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

use vulnFuzz::{
    model::{
        AnalysisModel, CampaignManifest, ContractArtifact, EpisodeResult, ErrorRecord, Finding,
        Quality, TestCase,
    },
    report::RunReport,
    store::{RunEvent, RunStore, StoreError},
};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "vulnFuzz-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn manifest() -> CampaignManifest {
    CampaignManifest::from_json(include_str!(
        "../docs/contracts/examples/campaign-manifest.json"
    ))
    .unwrap()
}

fn scenario() -> TestCase {
    TestCase::from_json(include_str!("../docs/contracts/examples/scenario.json")).unwrap()
}

fn analysis() -> AnalysisModel {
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

#[test]
fn store_persists_contracts_coverage_events_and_report_without_overwrite() {
    let directory = TempDir::new();
    let root = directory.0.join("run");
    let store = RunStore::create(&root, &manifest()).unwrap();
    let original_manifest = fs::read(root.join("manifest.json")).unwrap();
    assert!(matches!(
        RunStore::create(&root, &manifest()),
        Err(StoreError::AlreadyExists(_))
    ));
    assert_eq!(
        original_manifest,
        fs::read(root.join("manifest.json")).unwrap()
    );

    store.save_scenario(&scenario()).unwrap();
    store.save_scenario(&scenario()).unwrap();
    store
        .save_episode(&scenario(), &analysis(), &episode())
        .unwrap();
    store
        .save_episode(&scenario(), &analysis(), &episode())
        .unwrap();

    let reopened = RunStore::open(&root).unwrap();
    assert_eq!(reopened.manifest().unwrap(), manifest());
    assert_eq!(
        reopened.load_scenario(&scenario().scenario_id).unwrap(),
        scenario()
    );
    assert_eq!(
        reopened
            .load_analysis(&analysis().analysis_revision)
            .unwrap(),
        analysis()
    );
    assert_eq!(
        reopened.load_episode(&episode().episode_id).unwrap(),
        episode()
    );
    assert!(
        root.join("episodes/episode-0000000000000001/coverage-step-0000000000000005.json")
            .exists()
    );
    assert_eq!(reopened.events().unwrap().len(), 3);

    let report = RunReport::build(&scenario(), &analysis(), &episode(), 1).unwrap();
    reopened
        .save_report(report.to_json().unwrap(), &report.markdown().unwrap())
        .unwrap();
    let loaded: RunReport =
        RunReport::from_json(&fs::read_to_string(root.join("report.json")).unwrap()).unwrap();
    assert_eq!(loaded.covered_blocks.len(), 2);
    assert_eq!(loaded.denominator_blocks, analysis().blocks.len());
    assert_eq!(loaded.target_executions, 1);
    assert!(
        fs::read_to_string(root.join("report.md"))
            .unwrap()
            .contains("2 / 3 known blocks")
    );
    let finding =
        Finding::from_json(include_str!("../docs/contracts/examples/finding.json")).unwrap();
    reopened.save_finding(&finding).unwrap();
    assert_eq!(reopened.load_finding(&finding.finding_id).unwrap(), finding);
    assert!(
        root.join(format!("findings/{}.json", finding.finding_id))
            .exists()
    );
    assert!(fs::read_dir(&root).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".tmp-")
    }));
}

#[test]
fn foreign_episode_is_rejected_before_creating_its_artifact() {
    let directory = TempDir::new();
    let store = RunStore::create(directory.0.join("run"), &manifest()).unwrap();
    let mut foreign = episode();
    foreign.scenario_id = format!("sha256:{}", "e".repeat(64)).parse().unwrap();
    assert!(
        store
            .save_episode(&scenario(), &analysis(), &foreign)
            .is_err()
    );
    assert!(
        !store
            .root()
            .join("episodes/episode-0000000000000001/result.json")
            .exists()
    );
}

#[test]
fn incomplete_jsonl_tail_is_not_returned_as_an_event() {
    let directory = TempDir::new();
    let root = directory.0.join("run");
    let store = RunStore::create(&root, &manifest()).unwrap();
    store.append_event(&RunEvent::new("checkpoint")).unwrap();
    use std::io::Write;
    let mut events = fs::OpenOptions::new()
        .append(true)
        .open(root.join("events.jsonl"))
        .unwrap();
    events.write_all(b"{\"incomplete\":").unwrap();
    assert!(matches!(store.events(), Err(StoreError::InvalidEventTail)));
}

#[test]
fn report_excludes_invalid_coverage_and_states_the_limitation() {
    let mut invalid = episode();
    let coverage = invalid.steps[4].coverage.as_mut().unwrap();
    coverage.quality = Quality::Invalid;
    coverage.covered_blocks.clear();
    coverage.errors.push(ErrorRecord {
        kind: "invalid_mapping".to_owned(),
        field: None,
        expected: None,
        actual: Some("test invalid coverage".to_owned()),
    });
    let report = RunReport::build(&scenario(), &analysis(), &invalid, 0).unwrap();
    assert_eq!(report.invalid_coverage, 1);
    assert!(report.covered_blocks.is_empty());
    assert!(
        report
            .markdown()
            .unwrap()
            .contains("invalid coverage snapshots")
    );
}

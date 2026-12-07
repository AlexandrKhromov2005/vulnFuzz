use std::{
    error::Error,
    ffi::CString,
    fmt::{self, Display, Formatter},
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde::{Deserialize, Serialize};

use crate::{
    discovery::DiscoveryReport,
    model::{
        AnalysisModel, AnalysisRevision, CampaignManifest, ContractArtifact, DseAttempt, EpisodeId,
        EpisodeResult, Finding, ScenarioId, TestCase,
    },
};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(1);
const RENAME_NOREPLACE: u32 = 1;

unsafe extern "C" {
    fn renameat2(
        old_dirfd: i32,
        old_path: *const i8,
        new_dirfd: i32,
        new_path: *const i8,
        flags: u32,
    ) -> i32;
}

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Contract(String),
    AlreadyExists(PathBuf),
    InvalidEventTail,
}

impl Display for StoreError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => Display::fmt(error, formatter),
            Self::Contract(error) => formatter.write_str(error),
            Self::AlreadyExists(path) => {
                write!(formatter, "refusing to overwrite {}", path.display())
            }
            Self::InvalidEventTail => {
                formatter.write_str("events.jsonl has an incomplete final event")
            }
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

#[derive(Debug, Clone)]
pub struct RunStore {
    root: PathBuf,
}

impl RunStore {
    pub fn create(root: impl Into<PathBuf>, manifest: &CampaignManifest) -> StoreResult<Self> {
        let store = Self { root: root.into() };
        fs::create_dir_all(&store.root)?;
        store.write_new(
            &store.root.join("manifest.json"),
            manifest.to_json().map_err(contract)?,
        )?;
        store.append_event(&RunEvent::new("campaign_created"))?;
        Ok(store)
    }

    pub fn open(root: impl Into<PathBuf>) -> StoreResult<Self> {
        let store = Self { root: root.into() };
        store.manifest()?;
        Ok(store)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn manifest(&self) -> StoreResult<CampaignManifest> {
        read_json(self.root.join("manifest.json"))
    }

    pub fn save_analysis(&self, model: &AnalysisModel) -> StoreResult<PathBuf> {
        model.validate().map_err(contract)?;
        let path = self
            .root
            .join("analysis")
            .join(format!("{}.json", model.analysis_revision.as_str()));
        self.write_idempotent(&path, model.to_json().map_err(contract)?)?;
        Ok(path)
    }

    pub fn load_analysis(&self, revision: &AnalysisRevision) -> StoreResult<AnalysisModel> {
        read_json(self.root.join("analysis").join(format!("{revision}.json")))
    }

    pub fn save_scenario(&self, scenario: &TestCase) -> StoreResult<PathBuf> {
        scenario.validate().map_err(contract)?;
        let path = self
            .root
            .join("scenarios")
            .join(format!("{}.json", scenario.scenario_id.as_str()));
        self.write_idempotent(&path, scenario.to_json().map_err(contract)?)?;
        Ok(path)
    }

    pub fn load_scenario(&self, id: &ScenarioId) -> StoreResult<TestCase> {
        read_json(self.root.join("scenarios").join(format!("{id}.json")))
    }

    pub fn save_episode(
        &self,
        scenario: &TestCase,
        model: &AnalysisModel,
        episode: &EpisodeResult,
    ) -> StoreResult<PathBuf> {
        episode
            .validate_against(scenario, model)
            .map_err(contract)?;
        self.save_scenario(scenario)?;
        self.save_analysis(model)?;
        let directory = self.root.join("episodes").join(episode.episode_id.as_str());
        fs::create_dir_all(&directory)?;
        for step in &episode.steps {
            if let Some(coverage) = &step.coverage {
                let coverage = coverage.as_standalone();
                coverage.validate().map_err(contract)?;
                self.write_idempotent(
                    &directory.join(format!("coverage-{}.json", step.step_id.as_str())),
                    coverage.to_json().map_err(contract)?,
                )?;
            }
        }
        let path = directory.join("result.json");
        self.write_idempotent(&path, episode.to_json().map_err(contract)?)?;
        self.append_event(&RunEvent::new("episode_saved").episode(&episode.episode_id))?;
        Ok(path)
    }

    pub fn load_episode(&self, id: &EpisodeId) -> StoreResult<EpisodeResult> {
        read_json(
            self.root
                .join("episodes")
                .join(id.as_str())
                .join("result.json"),
        )
    }

    pub fn save_report(&self, json: String, markdown: &str) -> StoreResult<()> {
        write_replace(&self.root.join("report.json"), &json)?;
        write_replace(&self.root.join("report.md"), markdown.as_bytes())?;
        self.append_event(&RunEvent::new("report_saved"))
    }

    pub fn save_finding(&self, finding: &Finding) -> StoreResult<PathBuf> {
        finding.validate().map_err(contract)?;
        let path = self
            .root
            .join("findings")
            .join(format!("{}.json", finding.finding_id.as_str()));
        self.write_idempotent(&path, finding.to_json().map_err(contract)?)?;
        self.append_event(&RunEvent::new("finding_saved"))?;
        Ok(path)
    }

    pub fn load_finding(&self, id: &crate::model::FindingId) -> StoreResult<Finding> {
        read_json(self.root.join("findings").join(format!("{id}.json")))
    }

    pub fn load_dse_attempt(&self, id: &crate::model::DseAttemptId) -> StoreResult<DseAttempt> {
        read_json(self.root.join("dse").join(format!("{id}.json")))
    }

    pub fn save_dse_candidate(
        &self,
        original: &TestCase,
        model: &AnalysisModel,
        attempt: &DseAttempt,
        patched: &TestCase,
    ) -> StoreResult<PathBuf> {
        let validated = attempt
            .validate_against(original, model)
            .map_err(contract)?;
        if validated.scenario_id != patched.scenario_id {
            return Err(StoreError::Contract(
                "DSE candidate patched ScenarioId differs".to_owned(),
            ));
        }
        self.save_scenario(patched)?;
        let path = self.root.join("dse").join(format!(
            "{}-candidate.json",
            attempt.dse_attempt_id.as_str()
        ));
        self.write_idempotent(&path, attempt.to_json().map_err(contract)?)?;
        self.append_event(
            &RunEvent::new("dse_candidate_saved").episode(&attempt.source.episode_id),
        )?;
        Ok(path)
    }

    pub fn save_dse_attempt(
        &self,
        original: &TestCase,
        model: &AnalysisModel,
        attempt: &DseAttempt,
    ) -> StoreResult<PathBuf> {
        attempt
            .validate_against(original, model)
            .map_err(contract)?;
        let path = self
            .root
            .join("dse")
            .join(format!("{}.json", attempt.dse_attempt_id.as_str()));
        self.write_idempotent(&path, attempt.to_json().map_err(contract)?)?;
        self.append_event(&RunEvent::new("dse_attempt_saved").episode(&attempt.source.episode_id))?;
        Ok(path)
    }

    pub fn save_discovery(&self, report: &DiscoveryReport) -> StoreResult<()> {
        report.validate().map_err(contract)?;
        write_replace(
            &self.root.join("discovery.json"),
            report.to_json().map_err(contract)?,
        )?;
        self.append_event(&RunEvent::new("discovery_saved"))
    }

    pub fn append_event(&self, event: &RunEvent) -> StoreResult<()> {
        event.validate().map_err(contract)?;
        let mut encoded =
            serde_json::to_vec(event).map_err(|error| StoreError::Contract(error.to_string()))?;
        encoded.push(b'\n');
        let path = self.root.join("events.jsonl");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        Ok(())
    }

    pub fn events(&self) -> StoreResult<Vec<RunEvent>> {
        let path = self.root.join("events.jsonl");
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.into()),
        };
        if !bytes.is_empty() && !bytes.ends_with(b"\n") {
            return Err(StoreError::InvalidEventTail);
        }
        bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                let text = std::str::from_utf8(line)
                    .map_err(|error| StoreError::Contract(error.to_string()))?;
                RunEvent::from_json(text).map_err(contract)
            })
            .collect()
    }

    fn write_idempotent(&self, path: &Path, json: String) -> StoreResult<()> {
        match fs::read(path) {
            Ok(existing) if existing == json.as_bytes() => return Ok(()),
            Ok(_) => return Err(StoreError::AlreadyExists(path.to_owned())),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        self.write_new(path, json)
    }

    fn write_new(&self, path: &Path, json: String) -> StoreResult<()> {
        if path.exists() {
            return Err(StoreError::AlreadyExists(path.to_owned()));
        }
        write_atomic(path, json.as_bytes(), true)
    }
}

fn contract(error: impl Display) -> StoreError {
    StoreError::Contract(error.to_string())
}

fn read_json<T: ContractArtifact>(path: impl AsRef<Path>) -> StoreResult<T> {
    let text = fs::read_to_string(path)?;
    T::from_json(&text).map_err(contract)
}

fn write_replace(path: &Path, bytes: impl AsRef<[u8]>) -> StoreResult<()> {
    write_atomic(path, bytes.as_ref(), false)
}

fn write_atomic(path: &Path, bytes: &[u8], no_replace: bool) -> StoreResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| StoreError::Contract("artifact path has no parent directory".to_owned()))?;
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| StoreError::Contract("artifact path has no file name".to_owned()))?;
    let temp = parent.join(format!(
        ".{}.tmp-{}-{}",
        name.to_string_lossy(),
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if no_replace {
            rename_noreplace(&temp, path)?;
        } else {
            fs::rename(&temp, path)?;
        }
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn rename_noreplace(source: &Path, destination: &Path) -> StoreResult<()> {
    let source = CString::new(source.as_os_str().as_bytes())
        .map_err(|_| StoreError::Contract("artifact path contains NUL".to_owned()))?;
    let destination_c = CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| StoreError::Contract("artifact path contains NUL".to_owned()))?;
    let result = unsafe {
        renameat2(
            -100,
            source.as_ptr(),
            -100,
            destination_c.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::AlreadyExists {
        Err(StoreError::AlreadyExists(destination.to_owned()))
    } else {
        Err(StoreError::Io(error))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunEvent {
    pub schema_version: String,
    pub artifact: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub episode_id: Option<EpisodeId>,
}

impl RunEvent {
    pub fn new(kind: impl Into<String>) -> Self {
        Self {
            schema_version: crate::model::SCHEMA_VERSION.to_owned(),
            artifact: Self::ARTIFACT.to_owned(),
            kind: kind.into(),
            episode_id: None,
        }
    }

    pub fn episode(mut self, id: &EpisodeId) -> Self {
        self.episode_id = Some(id.clone());
        self
    }
}

impl ContractArtifact for RunEvent {
    const ARTIFACT: &'static str = "run_event";

    fn schema_version(&self) -> &str {
        &self.schema_version
    }

    fn artifact(&self) -> &str {
        &self.artifact
    }

    fn validate_contents(&self) -> crate::model::ContractResult<()> {
        if self.kind.is_empty() {
            return Err(crate::model::ContractError::new(
                "event kind must not be empty",
            ));
        }
        Ok(())
    }
}

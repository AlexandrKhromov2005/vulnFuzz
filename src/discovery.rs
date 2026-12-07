use std::{
    collections::BTreeMap,
    error::Error,
    fmt::{self, Display, Formatter},
};

use serde::{Deserialize, Serialize};

use crate::{
    model::{
        Action, ContractArtifact, ContractResult, HexBytes, HexU64, HintConfidence, InterfaceHint,
        InterfaceKind, SCHEMA_VERSION, ScenarioId, TestCase,
    },
    probes::ProbeObservation,
};

const CLOCK_PROBE_DELTA_NS: u64 = 24 * 60 * 60 * 1_000_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryError(pub String);

impl Display for DiscoveryError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for DiscoveryError {}

pub trait ProbeExecutor {
    fn execute(&mut self, scenario: &TestCase) -> Result<ProbeObservation, DiscoveryError>;
}

#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    pub max_probes: usize,
    pub confirm_hints: bool,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            max_probes: 48,
            confirm_hints: true,
        }
    }
}

#[derive(Debug)]
pub struct DiscoveryResult {
    pub initial: TestCase,
    pub scenarios: Vec<TestCase>,
    pub hints: Vec<InterfaceHint>,
    pub observations: Vec<ProbeObservation>,
    pub errors: Vec<String>,
    pub probes_executed: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiscoveryReport {
    pub schema_version: String,
    pub artifact: String,
    pub initial_scenario_id: ScenarioId,
    pub scenario_ids: Vec<ScenarioId>,
    pub hints: Vec<InterfaceHint>,
    pub observations: Vec<ProbeObservation>,
    pub errors: Vec<String>,
    pub probes_executed: usize,
}

impl DiscoveryReport {
    pub fn new(result: DiscoveryResult) -> Self {
        Self {
            schema_version: SCHEMA_VERSION.to_owned(),
            artifact: Self::ARTIFACT.to_owned(),
            initial_scenario_id: result.initial.scenario_id,
            scenario_ids: result
                .scenarios
                .into_iter()
                .map(|scenario| scenario.scenario_id)
                .collect(),
            hints: result.hints,
            observations: result.observations,
            errors: result.errors,
            probes_executed: result.probes_executed,
        }
    }
}

impl ContractArtifact for DiscoveryReport {
    const ARTIFACT: &'static str = "discovery_report";

    fn schema_version(&self) -> &str {
        &self.schema_version
    }
    fn artifact(&self) -> &str {
        &self.artifact
    }
    fn validate_contents(&self) -> ContractResult<()> {
        if self.probes_executed == 0 || self.probes_executed > 64 || self.scenario_ids.is_empty() {
            return Err(crate::model::ContractError::new(
                "invalid discovery report limits",
            ));
        }
        for hint in &self.hints {
            hint.validate_contents()?;
        }
        Ok(())
    }
}

pub fn discover_interfaces(
    base: &TestCase,
    executor: &mut dyn ProbeExecutor,
    config: &DiscoveryConfig,
) -> Result<DiscoveryResult, DiscoveryError> {
    base.validate()
        .map_err(|error| DiscoveryError(error.to_string()))?;
    if config.max_probes == 0 || config.max_probes > 64 {
        return Err(DiscoveryError(
            "discovery probe budget must be in 1..=64".to_owned(),
        ));
    }
    let spawn_count = base
        .actions
        .iter()
        .filter(|action| matches!(action, Action::SpawnProcess { .. }))
        .count();
    if spawn_count != 1 {
        return Err(DiscoveryError(
            "discovery MVP requires exactly one spawn_process action".to_owned(),
        ));
    }
    let mut engine = Engine {
        executor,
        config,
        used: 0,
        observations: Vec::new(),
        errors: Vec::new(),
        scenarios: BTreeMap::new(),
    };
    let initial_observation = engine.execute(base)?;
    engine
        .scenarios
        .insert(base.scenario_id.clone(), base.clone());
    let mut hints = Vec::new();
    for kind in [InterfaceKind::Network, InterfaceKind::Ipc] {
        hints.push(InterfaceHint {
            kind,
            episode_id: initial_observation.episode_id.clone(),
            step_id: initial_observation.step_id.clone(),
            observation: "network/IPC mutation and attribution are unsupported by this discovery profile; no access attempt is asserted".to_owned(),
            confidence: HintConfidence::Unsupported,
            actions: Vec::new(),
        });
    }

    let stdin_absent = with_stdin(base, None)?;
    let stdin_empty = with_stdin(base, Some(&[]))?;
    let stdin_short = with_stdin(base, Some(b"A"))?;
    let stdin_corrupt = with_stdin(base, Some(&[0, 0xff, 0x80]))?;
    for (name, left, right) in [
        ("stdin-absence", stdin_absent, stdin_empty.clone()),
        ("stdin-short", stdin_empty.clone(), stdin_short),
        ("stdin-corrupt", stdin_empty, stdin_corrupt),
    ] {
        engine.probe(&left, &right, InterfaceKind::Stdin, name, &mut hints);
    }

    let file_variant = with_file(base, b"vulnFuzz-discovery-file")?;
    engine.probe(
        base,
        &file_variant,
        InterfaceKind::File,
        "controlled-file",
        &mut hints,
    );
    let env_zero = with_env(base, b"0")?;
    let env_one = with_env(base, b"1")?;
    engine.probe(
        &env_zero,
        &env_one,
        InterfaceKind::Env,
        "controlled-env",
        &mut hints,
    );
    let cwd_variant = with_cwd(base, "/tmp/vf-work/cwd")?;
    engine.probe(
        base,
        &cwd_variant,
        InterfaceKind::Cwd,
        "cwd-variation",
        &mut hints,
    );
    let clock_variant = with_clock(base, CLOCK_PROBE_DELTA_NS)?;
    engine.probe(
        base,
        &clock_variant,
        InterfaceKind::Clock,
        "clock-variation",
        &mut hints,
    );

    for arguments in ["--help", "--version"] {
        let scenario = with_argument(base, arguments)?;
        engine
            .scenarios
            .insert(scenario.scenario_id.clone(), scenario.clone());
        if engine.used < config.max_probes {
            let _ = engine.execute(&scenario)?;
        }
    }
    hints.iter().try_for_each(|hint| {
        hint.validate_contents()
            .map_err(|error| DiscoveryError(error.to_string()))
    })?;
    Ok(DiscoveryResult {
        initial: base.clone(),
        scenarios: engine.scenarios.into_values().collect(),
        hints,
        observations: engine.observations,
        errors: engine.errors,
        probes_executed: engine.used,
    })
}

struct Engine<'a> {
    executor: &'a mut dyn ProbeExecutor,
    config: &'a DiscoveryConfig,
    used: usize,
    observations: Vec<ProbeObservation>,
    errors: Vec<String>,
    scenarios: BTreeMap<crate::model::ScenarioId, TestCase>,
}

impl Engine<'_> {
    fn execute(&mut self, scenario: &TestCase) -> Result<ProbeObservation, DiscoveryError> {
        if self.used >= self.config.max_probes {
            return Err(DiscoveryError(
                "discovery probe budget exhausted".to_owned(),
            ));
        }
        self.used += 1;
        let observation = self.executor.execute(scenario)?;
        self.observations.push(observation.clone());
        Ok(observation)
    }

    fn probe(
        &mut self,
        baseline: &TestCase,
        variant: &TestCase,
        kind: InterfaceKind,
        name: &str,
        hints: &mut Vec<InterfaceHint>,
    ) {
        if self.used >= self.config.max_probes {
            self.errors.push(format!("{name}: probe budget exhausted"));
            return;
        }
        self.scenarios
            .insert(variant.scenario_id.clone(), variant.clone());
        let first: Result<(ProbeObservation, ProbeObservation), DiscoveryError> = (|| {
            let baseline_observation = self.execute(baseline)?;
            let variant_observation = self.execute(variant)?;
            Ok((baseline_observation, variant_observation))
        })();
        let (baseline_observation, variant_observation) = match first {
            Ok(observations) => observations,
            Err(error) => {
                self.errors.push(format!("{name}: {error}"));
                return;
            }
        };
        for (role, observation) in [
            ("baseline", &baseline_observation),
            ("variant", &variant_observation),
        ] {
            if let Some(problem) = observation_problem(role, observation) {
                self.errors.push(format!("{name}: {problem}"));
                return;
            }
        }
        let differences = variant_observation.behavior_diff(&baseline_observation);
        if differences.is_empty() {
            return;
        }
        let mut confidence = HintConfidence::Hint;
        let mut observation = format!(
            "{name}: {}; variant {}",
            differences.join("; "),
            variant_observation.summary()
        );
        if self.config.confirm_hints && self.used + 2 <= self.config.max_probes {
            match (self.execute(baseline), self.execute(variant)) {
                (Ok(repeated_baseline), Ok(repeated_variant)) => {
                    for (role, observation) in [
                        ("repeated baseline", &repeated_baseline),
                        ("repeated variant", &repeated_variant),
                    ] {
                        if let Some(problem) = observation_problem(role, observation) {
                            self.errors.push(format!("{name}: {problem}"));
                            return;
                        }
                    }
                    if repeated_variant
                        .behavior_diff(&repeated_baseline)
                        .is_empty()
                    {
                        observation
                            .push_str("; independent repetition did not reproduce the difference");
                    } else {
                        confidence = HintConfidence::Confirmed;
                        observation.push_str("; independently repeated");
                    }
                }
                _ => self
                    .errors
                    .push(format!("{name}: confirmation probe failed")),
            }
        }
        hints.push(InterfaceHint {
            kind,
            episode_id: variant_observation.episode_id,
            step_id: variant_observation.step_id,
            observation,
            confidence,
            actions: variant.actions.clone(),
        });
    }
}

fn observation_problem(role: &str, observation: &ProbeObservation) -> Option<String> {
    if !observation.outcome.is_target_behavior() {
        return Some(format!(
            "{role} observation is not target behavior: {:?}",
            observation.outcome
        ));
    }
    if observation.quality == crate::model::Quality::Invalid {
        return Some(format!("{role} observation has invalid coverage"));
    }
    None
}

fn refreshed(mut scenario: TestCase) -> Result<TestCase, DiscoveryError> {
    scenario
        .refresh_scenario_id()
        .map_err(|error| DiscoveryError(error.to_string()))?;
    scenario
        .validate()
        .map_err(|error| DiscoveryError(error.to_string()))?;
    Ok(scenario)
}

fn spawn_index(scenario: &TestCase) -> usize {
    scenario
        .actions
        .iter()
        .position(|action| matches!(action, Action::SpawnProcess { .. }))
        .expect("one spawn was validated")
}

fn with_stdin(base: &TestCase, data: Option<&[u8]>) -> Result<TestCase, DiscoveryError> {
    let mut scenario = base.clone();
    let spawn = spawn_index(&scenario);
    scenario
        .actions
        .retain(|action| !matches!(action, Action::WriteStdin { .. }));
    if let Some(data) = data {
        let process_ref = match &scenario.actions[spawn] {
            Action::SpawnProcess { process_ref, .. } => process_ref.clone(),
            _ => unreachable!(),
        };
        scenario.actions.insert(
            spawn + 1,
            Action::WriteStdin {
                action_id: "vf-discovery-stdin".to_owned(),
                process_ref,
                data_hex: HexBytes::from(data.to_vec()),
                close_after: true,
            },
        );
    }
    refreshed(scenario)
}

fn with_file(base: &TestCase, data: &[u8]) -> Result<TestCase, DiscoveryError> {
    let mut scenario = base.clone();
    let spawn = spawn_index(&scenario);
    scenario.actions.insert(
        spawn,
        Action::WriteFile {
            action_id: "vf-discovery-file".to_owned(),
            path: "/tmp/vf-work/vf-probe-input".to_owned(),
            data_hex: HexBytes::from(data.to_vec()),
            mode: 0o600,
        },
    );
    refreshed(scenario)
}

fn with_env(base: &TestCase, value: &[u8]) -> Result<TestCase, DiscoveryError> {
    let mut scenario = base.clone();
    let spawn = spawn_index(&scenario);
    scenario.actions.insert(
        spawn,
        Action::SetEnv {
            action_id: "vf-discovery-env".to_owned(),
            name: "VF_PROBE_ENV".to_owned(),
            value_hex: HexBytes::from(value.to_vec()),
        },
    );
    refreshed(scenario)
}

fn with_cwd(base: &TestCase, cwd: &str) -> Result<TestCase, DiscoveryError> {
    let mut scenario = base.clone();
    let spawn = spawn_index(&scenario);
    match &mut scenario.actions[spawn] {
        Action::SpawnProcess { cwd: current, .. } => *current = cwd.to_owned(),
        _ => unreachable!(),
    }
    refreshed(scenario)
}

fn with_clock(base: &TestCase, delta: u64) -> Result<TestCase, DiscoveryError> {
    let mut scenario = base.clone();
    let spawn = spawn_index(&scenario);
    scenario.actions.insert(
        spawn,
        Action::AdvanceClock {
            action_id: "vf-discovery-clock".to_owned(),
            delta_ns: HexU64(delta),
        },
    );
    refreshed(scenario)
}

fn with_argument(base: &TestCase, argument: &str) -> Result<TestCase, DiscoveryError> {
    let mut scenario = base.clone();
    let spawn = spawn_index(&scenario);
    match &mut scenario.actions[spawn] {
        Action::SpawnProcess { argv_hex, .. } => {
            argv_hex.truncate(1);
            argv_hex.push(HexBytes::from(argument.as_bytes().to_vec()));
        }
        _ => unreachable!(),
    }
    refreshed(scenario)
}

use std::{
    error::Error,
    fmt::{self, Display, Formatter},
};

use sha2::{Digest, Sha256};

use crate::model::{
    Attribution, EffectEvent, EffectKind, EpisodeId, HexBytes, MappingId, ProcessIdentity,
    Sha256 as DigestId, StepId,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectsError(pub String);
impl Display for EffectsError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
impl Error for EffectsError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectOrigin {
    TargetProcess(ProcessIdentity),
    ScenarioAction,
    VmBackground,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct EffectCapture {
    pub data: Vec<u8>,
    pub total_bytes: u64,
    pub complete: bool,
    pub full_digest: Option<DigestId>,
}

impl EffectCapture {
    pub fn complete(data: Vec<u8>) -> Self {
        let total_bytes = data.len() as u64;
        Self {
            data,
            total_bytes,
            complete: true,
            full_digest: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RawEffectObservation {
    pub episode_id: EpisodeId,
    pub step_id: StepId,
    pub kind: EffectKind,
    pub origin: EffectOrigin,
    pub capture: EffectCapture,
    pub unsupported_reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EffectLimits {
    pub max_data_bytes: usize,
    pub max_events: usize,
}
impl Default for EffectLimits {
    fn default() -> Self {
        Self {
            max_data_bytes: 64 * 1024,
            max_events: 1024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedEffect {
    pub kind: EffectKind,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct NormalizedEffects {
    pub events: Vec<EffectEvent>,
    pub unsupported: Vec<UnsupportedEffect>,
    pub warnings: Vec<String>,
}

pub fn normalize_effects(
    observations: &[RawEffectObservation],
    expected_episode: &EpisodeId,
    expected_step: &StepId,
    expected_process: Option<&ProcessIdentity>,
    mapping_id: Option<MappingId>,
    limits: &EffectLimits,
) -> Result<NormalizedEffects, EffectsError> {
    if limits.max_events == 0 || limits.max_data_bytes == 0 {
        return Err(EffectsError("effect limits must be positive".to_owned()));
    }
    let mut normalized = NormalizedEffects::default();
    for observation in observations {
        if &observation.episode_id != expected_episode || &observation.step_id != expected_step {
            return Err(EffectsError(
                "foreign EpisodeId or StepId in raw effect".to_owned(),
            ));
        }
        if normalized.events.len() >= limits.max_events {
            normalized.warnings.push(
                "effect event limit exceeded; remaining observations were dropped".to_owned(),
            );
            break;
        }
        let attribution = match &observation.origin {
            EffectOrigin::TargetProcess(identity)
                if expected_process == Some(identity)
                    && identity.pid != 0
                    && identity.start_generation != 0 =>
            {
                Attribution::Confirmed
            }
            EffectOrigin::TargetProcess(identity) => {
                normalized.warnings.push(format!(
                    "process attribution rejected for pid {} generation {}",
                    identity.pid, identity.start_generation
                ));
                Attribution::Unknown
            }
            EffectOrigin::ScenarioAction => Attribution::Confirmed,
            EffectOrigin::VmBackground => {
                normalized.warnings.push(format!(
                    "{:?} VM background effect is not attributed to the target",
                    observation.kind
                ));
                Attribution::Unknown
            }
            EffectOrigin::Unknown => Attribution::Unknown,
        };
        let unsupported = observation.unsupported_reason.is_some();
        let (data_hex, digest, truncated) = if unsupported {
            (None, None, false)
        } else {
            normalize_capture(&observation.capture, limits.max_data_bytes)?
        };
        if let Some(reason) = &observation.unsupported_reason {
            normalized.unsupported.push(UnsupportedEffect {
                kind: observation.kind,
                reason: reason.clone(),
            });
        }
        normalized.events.push(EffectEvent {
            kind: observation.kind,
            attribution,
            episode_id: Some(expected_episode.clone()),
            step_id: Some(expected_step.clone()),
            mapping_id: if attribution == Attribution::Confirmed {
                mapping_id.clone()
            } else {
                None
            },
            data_hex,
            digest,
            truncated,
        });
    }
    Ok(normalized)
}

fn normalize_capture(
    capture: &EffectCapture,
    limit: usize,
) -> Result<(Option<HexBytes>, Option<DigestId>, bool), EffectsError> {
    if capture.total_bytes < capture.data.len() as u64
        || (capture.complete && capture.total_bytes != capture.data.len() as u64)
    {
        return Err(EffectsError(
            "inconsistent effect capture lengths".to_owned(),
        ));
    }
    let truncated = capture.data.len() > limit
        || !capture.complete
        || capture.total_bytes > capture.data.len() as u64;
    if !truncated {
        return Ok((Some(capture.data.clone().into()), None, false));
    }
    let digest = match &capture.full_digest {
        Some(digest) => Some(digest.clone()),
        None if capture.complete => Some(digest_bytes(&capture.data)),
        None => None,
    };
    if let Some(digest) = digest {
        return Ok((None, Some(digest), true));
    }
    let prefix_len = capture.data.len().min(limit);
    Ok((Some(capture.data[..prefix_len].to_vec().into()), None, true))
}

fn digest_bytes(data: &[u8]) -> DigestId {
    let digest = Sha256::digest(data);
    let mut encoded = String::from("sha256:");
    for byte in digest {
        use fmt::Write;
        write!(encoded, "{byte:02x}").expect("String write");
    }
    encoded.parse().expect("SHA-256 has a valid fixed encoding")
}

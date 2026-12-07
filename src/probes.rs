use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::model::{BlockId, EpisodeId, Quality, StepId, StepOutcome};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeObservation {
    pub episode_id: EpisodeId,
    pub step_id: StepId,
    pub outcome: StepOutcome,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub covered_blocks: BTreeSet<BlockId>,
    pub quality: Quality,
}

impl ProbeObservation {
    pub fn behavior_diff(&self, baseline: &Self) -> Vec<String> {
        let mut differences = Vec::new();
        if self.outcome != baseline.outcome {
            differences.push(format!(
                "outcome {:?} versus {:?}",
                self.outcome, baseline.outcome
            ));
        }
        if self.stdout != baseline.stdout {
            differences.push("stdout differs".to_owned());
        }
        if self.stderr != baseline.stderr {
            differences.push("stderr differs".to_owned());
        }
        if self.covered_blocks != baseline.covered_blocks {
            differences.push(format!(
                "coverage differs by {} added and {} removed blocks",
                self.covered_blocks
                    .difference(&baseline.covered_blocks)
                    .count(),
                baseline
                    .covered_blocks
                    .difference(&self.covered_blocks)
                    .count()
            ));
        }
        if self.quality != baseline.quality {
            differences.push(format!(
                "coverage quality {:?} versus {:?}",
                self.quality, baseline.quality
            ));
        }
        differences
    }

    pub fn summary(&self) -> String {
        format!(
            "episode={}, step={}, outcome={:?}, stdout={} bytes, stderr={} bytes, blocks={}, quality={:?}",
            self.episode_id,
            self.step_id,
            self.outcome,
            self.stdout.len(),
            self.stderr.len(),
            self.covered_blocks.len(),
            self.quality
        )
    }
}

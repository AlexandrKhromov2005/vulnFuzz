use std::collections::{BTreeMap, BTreeSet};

use crate::model::{HexBytes, PatchOperation, SourceId, TestCase};

pub fn context_patch_from_model(
    scenario: &TestCase,
    declared_sources: &BTreeSet<SourceId>,
    model: &BTreeMap<SourceId, HexBytes>,
) -> Result<(TestCase, Vec<PatchOperation>), String> {
    let mut patch = Vec::new();
    for (source, value) in model {
        if !declared_sources.contains(source) {
            return Err("solver model contains an undeclared SourceId".to_owned());
        }
        source
            .validate_against(scenario)
            .map_err(|error| error.to_string())?;
        if value.len() != source.length as usize {
            return Err("solver value length differs from SourceId".to_owned());
        }
        patch.push(PatchOperation {
            source_id: source.clone(),
            value_hex: value.clone(),
        });
    }
    let patched = scenario
        .apply_context_patch(&patch)
        .map_err(|error| error.to_string())?;
    Ok((patched, patch))
}

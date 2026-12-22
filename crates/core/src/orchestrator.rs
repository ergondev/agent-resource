use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Per-layer memory/CPU policy for an orchestrator slice.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LayerPolicy {
    #[serde(
        rename = "memoryHigh",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub memory_high: String,
    #[serde(
        rename = "memoryMax",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub memory_max: String,
    #[serde(
        rename = "memorySwapMax",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub memory_swap_max: String,
    #[serde(rename = "cpuQuota", default, skip_serializing_if = "String::is_empty")]
    pub cpu_quota: String,
    #[serde(
        rename = "cpuWeight",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub cpu_weight: String,
}

/// Top-level orchestrator resource policy configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub root: LayerPolicy,
    #[serde(default)]
    pub session: LayerPolicy,
    #[serde(default)]
    pub build: LayerPolicy,
}

/// Configured agent orchestrator (e.g. `t3`, `claude`, `codex`, `herdr`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Orchestrator {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub slice: String,
    #[serde(default)]
    pub policy: PolicyConfig,
}

/// Detected drift between configured policy and live cgroup state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Drift {
    pub unit: String,
    pub property: String,
    pub want: String,
    pub have: String,
}

/// Loads orchestrator definitions from a JSON file; returns empty vec when path is empty/missing.
pub fn load_orchestrators(path: &Path) -> Result<Vec<Orchestrator>, String> {
    if path.as_os_str().is_empty() || !path.exists() {
        return Ok(Vec::new());
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read orchestrators {path:?}: {e}"))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('[') {
        serde_json::from_str(trimmed).map_err(|e| format!("parse orchestrators: {e}"))
    } else {
        #[derive(Deserialize)]
        struct Wrapper {
            #[serde(default)]
            orchestrators: Vec<Orchestrator>,
        }
        let w: Wrapper =
            serde_json::from_str(trimmed).map_err(|e| format!("parse orchestrators: {e}"))?;
        Ok(w.orchestrators)
    }
}

/// Returns the root slice names across all orchestrators.
pub fn roots(orchestrators: &[Orchestrator]) -> Vec<String> {
    orchestrators
        .iter()
        .filter(|o| !o.slice.is_empty())
        .map(|o| o.slice.clone())
        .collect()
}

/// Returns a map from orchestrator name to its configured root slice.
pub fn by_name(orchestrators: &[Orchestrator]) -> HashMap<String, Orchestrator> {
    orchestrators
        .iter()
        .cloned()
        .map(|o| (o.name.clone(), o))
        .collect()
}

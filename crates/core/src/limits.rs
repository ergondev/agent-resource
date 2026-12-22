use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::cpulimits::{
    CPU_QUOTA_MAX_PCT, CPU_QUOTA_MIN_PCT, CPU_WEIGHT_MAX, CPU_WEIGHT_MIN, format_cpu_quota,
    parse_cpu_quota_pct, parse_cpu_weight,
};
use crate::units::{format_size, parse_size};

static UNIT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9@_.:\\-]+\.(slice|scope|service)$").expect("regex"));

/// Incoming request to change systemd memory/CPU limits on a unit.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LimitRequest {
    pub unit: String,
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
    #[serde(default)]
    pub persist: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub caller: String,
}

/// Audit record of a limit, SSH, exec, or gate change.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Change {
    pub time: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub caller: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    #[serde(
        rename = "displayName",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub display_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub orchestrator: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub method: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub old: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub new: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub persist: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Guardrails for systemd limit changes.
#[derive(Debug, Clone)]
pub struct Policy {
    pub min_memory_bytes: u64,
    pub max_memory_bytes: u64,
    pub max_swap_bytes: u64,
    pub allowed_prefixes: Vec<String>,
    pub total_ram_bytes: u64,
    pub host_reserve_bytes: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min_memory_bytes: 256 << 20,
            max_memory_bytes: 0,
            max_swap_bytes: 8 << 30,
            allowed_prefixes: vec!["agents".to_string()],
            total_ram_bytes: 0,
            host_reserve_bytes: 4 << 30,
        }
    }
}

impl Policy {
    /// Validates `req` and returns the normalized systemd property map (`MemoryHigh`, `MemoryMax`,
    /// `MemorySwapMax`, `CPUQuota`, `CPUWeight`).
    pub fn validate(&self, req: &LimitRequest) -> Result<HashMap<String, String>, String> {
        let unit = req.unit.trim();
        if unit.is_empty() || !UNIT_RE.is_match(unit) {
            return Err(format!("invalid unit name {unit:?}"));
        }
        if !self.allowed_prefixes.is_empty()
            && !self
                .allowed_prefixes
                .iter()
                .any(|p| unit.starts_with(p.as_str()))
        {
            return Err(format!("unit {unit:?} is outside the allowed scope"));
        }

        let mut props = HashMap::new();
        let cap = if self.max_memory_bytes > 0 {
            self.max_memory_bytes
        } else if self.total_ram_bytes > self.host_reserve_bytes {
            self.total_ram_bytes - self.host_reserve_bytes
        } else {
            u64::MAX
        };

        let mut high_val: Option<u64> = None;
        let mut max_val: Option<u64> = None;

        if !req.memory_high.trim().is_empty() {
            let v = parse_mem_value(&req.memory_high)?;
            if v != u64::MAX {
                if v < self.min_memory_bytes {
                    return Err(format!(
                        "MemoryHigh {} is below minimum {}",
                        format_size(v),
                        format_size(self.min_memory_bytes)
                    ));
                }
                if v > cap {
                    return Err(format!(
                        "MemoryHigh {} exceeds host cap {}",
                        format_size(v),
                        format_size(cap)
                    ));
                }
            }
            high_val = Some(v);
            props.insert(
                "MemoryHigh".to_string(),
                if v == u64::MAX {
                    "infinity".to_string()
                } else {
                    v.to_string()
                },
            );
        }

        if !req.memory_max.trim().is_empty() {
            let v = parse_mem_value(&req.memory_max)?;
            if v != u64::MAX {
                if v < self.min_memory_bytes {
                    return Err(format!(
                        "MemoryMax {} is below minimum {}",
                        format_size(v),
                        format_size(self.min_memory_bytes)
                    ));
                }
                if v > cap {
                    return Err(format!(
                        "MemoryMax {} exceeds host cap {}",
                        format_size(v),
                        format_size(cap)
                    ));
                }
            }
            max_val = Some(v);
            props.insert(
                "MemoryMax".to_string(),
                if v == u64::MAX {
                    "infinity".to_string()
                } else {
                    v.to_string()
                },
            );
        }

        if let (Some(h), Some(m)) = (high_val, max_val)
            && h != u64::MAX
            && m != u64::MAX
            && h > m
        {
            return Err("MemoryHigh must not exceed MemoryMax".to_string());
        }

        if !req.memory_swap_max.trim().is_empty() {
            let v = parse_mem_value(&req.memory_swap_max)?;
            if v != u64::MAX && self.max_swap_bytes > 0 && v > self.max_swap_bytes {
                return Err(format!(
                    "MemorySwapMax {} exceeds cap {}",
                    format_size(v),
                    format_size(self.max_swap_bytes)
                ));
            }
            props.insert(
                "MemorySwapMax".to_string(),
                if v == u64::MAX {
                    "infinity".to_string()
                } else {
                    v.to_string()
                },
            );
        }

        if !req.cpu_quota.trim().is_empty() {
            let pct = parse_cpu_quota_pct(&req.cpu_quota)?;
            if pct != 0 && !(CPU_QUOTA_MIN_PCT..=CPU_QUOTA_MAX_PCT).contains(&pct) {
                return Err(format!(
                    "CPUQuota {pct}% must be between {CPU_QUOTA_MIN_PCT}% and {CPU_QUOTA_MAX_PCT}%"
                ));
            }
            props.insert("CPUQuota".to_string(), format_cpu_quota(pct));
        }

        if !req.cpu_weight.trim().is_empty() {
            let w = parse_cpu_weight(&req.cpu_weight)?;
            if w != 0 && !(CPU_WEIGHT_MIN..=CPU_WEIGHT_MAX).contains(&w) {
                return Err(format!(
                    "CPUWeight {w} must be between {CPU_WEIGHT_MIN} and {CPU_WEIGHT_MAX}"
                ));
            }
            props.insert(
                "CPUWeight".to_string(),
                if w == 0 { String::new() } else { w.to_string() },
            );
        }

        if props.is_empty() {
            return Err("no limit properties specified".to_string());
        }
        Ok(props)
    }
}

fn parse_mem_value(raw: &str) -> Result<u64, String> {
    let t = raw.trim();
    if t.eq_ignore_ascii_case("infinity") || t.eq_ignore_ascii_case("max") {
        return Ok(u64::MAX);
    }
    parse_size(t)
        .map(|b| b.raw())
        .map_err(|e| format!("invalid memory value {raw:?}: {e}"))
}

/// Human-readable one-line description of a property map.
pub fn describe(props: &HashMap<String, String>) -> String {
    let mut keys: Vec<&String> = props.keys().collect();
    keys.sort();
    keys.into_iter()
        .map(|k| format!("{k}={}", props[k]))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Abstract limit applier (D-Bus, cgroupfs, or drop-in fallback).
pub trait Applier: Send + Sync {
    fn apply(
        &self,
        unit: &str,
        props: &HashMap<String, String>,
        persist: bool,
    ) -> Result<String, String>;
    fn method(&self) -> &str;
}

/// Tries a sequence of appliers until one succeeds.
pub struct FallbackApplier {
    pub appliers: Vec<Box<dyn Applier>>,
}

impl Applier for FallbackApplier {
    fn apply(
        &self,
        unit: &str,
        props: &HashMap<String, String>,
        persist: bool,
    ) -> Result<String, String> {
        let mut last_err = "no applier configured".to_string();
        for applier in &self.appliers {
            match applier.apply(unit, props, persist) {
                Ok(method) => return Ok(method),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn method(&self) -> &str {
        "fallback"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_validates_memory_and_cpu() {
        let p = Policy {
            total_ram_bytes: 64 << 30,
            ..Default::default()
        };
        let req = LimitRequest {
            unit: "agents-build.slice".into(),
            memory_high: "8G".into(),
            memory_max: "12G".into(),
            cpu_quota: "400%".into(),
            ..Default::default()
        };
        let props = p.validate(&req).unwrap();
        assert_eq!(props["MemoryHigh"], (8u64 << 30).to_string());
        assert_eq!(props["MemoryMax"], (12u64 << 30).to_string());
        assert_eq!(props["CPUQuota"], "400%");
    }

    #[test]
    fn policy_rejects_high_above_max() {
        let p = Policy::default();
        let req = LimitRequest {
            unit: "agents.slice".into(),
            memory_high: "12G".into(),
            memory_max: "8G".into(),
            ..Default::default()
        };
        assert!(p.validate(&req).is_err());
    }

    #[test]
    fn policy_rejects_disallowed_unit() {
        let p = Policy::default();
        let req = LimitRequest {
            unit: "sshd.service".into(),
            memory_high: "2G".into(),
            ..Default::default()
        };
        assert!(p.validate(&req).is_err());
    }
}

use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cgroup::Pressure;
use crate::memory_policy::{
    DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG10, DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG60,
    DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG10, DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG60,
    DEFAULT_AUTO_RAISE_MAX_STEP_BYTES, DEFAULT_AUTO_RAISE_MAX_STEP_RATIO,
    DEFAULT_AUTO_RAISE_MAX_SWAP_USED_RATIO, DEFAULT_AUTO_RAISE_MIN_FREE_RATIO, HostMemorySnapshot,
};

/// Maximum length of any single scope identifier component (`project_id`, `thread_id`, `task_id`).
pub const MAX_SCOPE_IDENT_LEN: usize = 128;

/// Default minimum free storage bytes ratio (15%) preserved before and after an extension.
pub const DEFAULT_MIN_FREE_STORAGE_RATIO: f64 = 0.15;
/// Default minimum free storage inodes ratio (10%) preserved before and after an extension.
pub const DEFAULT_MIN_FREE_INODES_RATIO: f64 = 0.10;
/// Default minimum free CPU ratio (15%) preserved before and after an extension.
pub const DEFAULT_MIN_FREE_CPU_RATIO: f64 = 0.15;
/// Default maximum single automatic storage step increase (20 GiB).
pub const DEFAULT_AUTO_RAISE_MAX_STORAGE_STEP_BYTES: u64 = 20 << 30;
/// Default maximum single automatic inode step increase.
pub const DEFAULT_AUTO_RAISE_MAX_INODES_STEP: u64 = 100_000;
/// Default maximum single automatic CPU step increase (4000 millicores = 4 cores).
pub const DEFAULT_AUTO_RAISE_MAX_CPU_STEP_MILLI: u64 = 4_000;
/// Default maximum single automatic swap step increase (4 GiB).
pub const DEFAULT_AUTO_RAISE_MAX_SWAP_STEP_BYTES: u64 = 4 << 30;
/// Default maximum single automatic I/O read/write bandwidth step increase (100 MiB/s).
pub const DEFAULT_AUTO_RAISE_MAX_IO_BPS_STEP: u64 = 100 << 20;
/// Default maximum single automatic I/O read/write IOPS step increase.
pub const DEFAULT_AUTO_RAISE_MAX_IO_IOPS_STEP: u64 = 2_000;
/// Minimum permitted `cpu_milli` value (10m = 1000us quota per 100ms period in cgroup v2).
pub const MIN_CPU_MILLI: u64 = 10;
/// Maximum length for seal/extension reason strings.
pub const MAX_SCOPE_REASON_LEN: usize = 512;
/// Maximum length for `sealed_by` actor strings.
pub const MAX_SCOPE_ACTOR_LEN: usize = 256;

/// Hierarchical execution scope for multi-dimensional resource budgeting and sealing.
///
/// Canonical scope paths:
/// - `Project` -> `project/{project_id}`
/// - `Thread` -> `project/{project_id}/thread/{thread_id}`
/// - `MicroTask` -> `project/{project_id}/thread/{thread_id}/task/{task_id}`
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ResourceScope {
    Project {
        project_id: String,
    },
    Thread {
        project_id: String,
        thread_id: String,
    },
    MicroTask {
        project_id: String,
        thread_id: String,
        task_id: String,
    },
}

/// Errors produced while validating scopes, budgets, seals, or hierarchical bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResourceSealError {
    #[error("invalid scope identifier for {field}: {detail}")]
    InvalidScope { field: String, detail: String },
    #[error("invalid scope path {path:?}: {detail}")]
    InvalidScopePath { path: String, detail: String },
    #[error("invalid resource budget field {field}: {detail}")]
    InvalidBudget { field: String, detail: String },
    #[error("scope {child} is not a descendant of {parent}")]
    NotDescendant { child: String, parent: String },
    #[error("dimension {dimension} ({requested}) exceeds sealed ceiling ({ceiling}) on {scope}")]
    CeilingExceeded {
        scope: String,
        dimension: String,
        requested: String,
        ceiling: String,
    },
}

fn validate_scope_ident(field: &str, value: &str) -> Result<(), ResourceSealError> {
    if value.is_empty() {
        return Err(ResourceSealError::InvalidScope {
            field: field.to_string(),
            detail: "must not be empty".to_string(),
        });
    }
    if value.len() > MAX_SCOPE_IDENT_LEN {
        return Err(ResourceSealError::InvalidScope {
            field: field.to_string(),
            detail: format!("exceeds maximum length of {MAX_SCOPE_IDENT_LEN}"),
        });
    }
    if value == "." || value == ".." {
        return Err(ResourceSealError::InvalidScope {
            field: field.to_string(),
            detail: "path traversal segments '.' and '..' are forbidden".to_string(),
        });
    }
    let bytes = value.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(ResourceSealError::InvalidScope {
            field: field.to_string(),
            detail: "must start with an ASCII alphanumeric character [A-Za-z0-9]".to_string(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'%'))
    {
        return Err(ResourceSealError::InvalidScope {
            field: field.to_string(),
            detail: "must contain only ASCII [A-Za-z0-9._-:%] characters".to_string(),
        });
    }
    Ok(())
}

/// Validates a free-text scope reason or actor string (non-empty, length-capped, no control chars).
pub fn validate_scope_text(
    field: &str,
    value: &str,
    max_len: usize,
) -> Result<String, ResourceSealError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(ResourceSealError::InvalidBudget {
            field: field.to_string(),
            detail: "must not be empty".to_string(),
        });
    }
    if trimmed.len() > max_len {
        return Err(ResourceSealError::InvalidBudget {
            field: field.to_string(),
            detail: format!("exceeds maximum length of {max_len}"),
        });
    }
    if trimmed.chars().any(char::is_control) {
        return Err(ResourceSealError::InvalidBudget {
            field: field.to_string(),
            detail: "must not contain control characters".to_string(),
        });
    }
    Ok(trimmed.to_string())
}

impl ResourceScope {
    pub fn project(project_id: impl Into<String>) -> Self {
        Self::Project {
            project_id: project_id.into(),
        }
    }

    pub fn thread(project_id: impl Into<String>, thread_id: impl Into<String>) -> Self {
        Self::Thread {
            project_id: project_id.into(),
            thread_id: thread_id.into(),
        }
    }

    pub fn micro_task(
        project_id: impl Into<String>,
        thread_id: impl Into<String>,
        task_id: impl Into<String>,
    ) -> Self {
        Self::MicroTask {
            project_id: project_id.into(),
            thread_id: thread_id.into(),
            task_id: task_id.into(),
        }
    }

    /// Validates all scope identifier components.
    pub fn validate(&self) -> Result<(), ResourceSealError> {
        match self {
            Self::Project { project_id } => validate_scope_ident("project_id", project_id),
            Self::Thread {
                project_id,
                thread_id,
            } => {
                validate_scope_ident("project_id", project_id)?;
                validate_scope_ident("thread_id", thread_id)
            }
            Self::MicroTask {
                project_id,
                thread_id,
                task_id,
            } => {
                validate_scope_ident("project_id", project_id)?;
                validate_scope_ident("thread_id", thread_id)?;
                validate_scope_ident("task_id", task_id)
            }
        }
    }

    /// Canonical ACL-compatible scope path.
    pub fn path(&self) -> String {
        match self {
            Self::Project { project_id } => format!("project/{project_id}"),
            Self::Thread {
                project_id,
                thread_id,
            } => format!("project/{project_id}/thread/{thread_id}"),
            Self::MicroTask {
                project_id,
                thread_id,
                task_id,
            } => format!("project/{project_id}/thread/{thread_id}/task/{task_id}"),
        }
    }

    /// Parses a canonical scope path (`project/{p}`, `project/{p}/thread/{t}`,
    /// `project/{p}/thread/{t}/task/{k}`).
    pub fn parse_path(raw: &str) -> Result<Self, ResourceSealError> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.split('/').collect();
        let scope = match parts.as_slice() {
            ["project", p] => Self::Project {
                project_id: (*p).to_string(),
            },
            ["project", p, "thread", t] => Self::Thread {
                project_id: (*p).to_string(),
                thread_id: (*t).to_string(),
            },
            ["project", p, "thread", t, "task", k] => Self::MicroTask {
                project_id: (*p).to_string(),
                thread_id: (*t).to_string(),
                task_id: (*k).to_string(),
            },
            _ => {
                return Err(ResourceSealError::InvalidScopePath {
                    path: raw.to_string(),
                    detail: "expected project/{p}, project/{p}/thread/{t}, or project/{p}/thread/{t}/task/{k}"
                        .to_string(),
                });
            }
        };
        scope.validate()?;
        Ok(scope)
    }

    /// Returns the immediate parent scope, or `None` for top-level `Project` scopes.
    pub fn parent(&self) -> Option<Self> {
        match self {
            Self::Project { .. } => None,
            Self::Thread { project_id, .. } => Some(Self::Project {
                project_id: project_id.clone(),
            }),
            Self::MicroTask {
                project_id,
                thread_id,
                ..
            } => Some(Self::Thread {
                project_id: project_id.clone(),
                thread_id: thread_id.clone(),
            }),
        }
    }

    /// Returns all ancestor scopes from immediate parent up to root `Project`.
    pub fn ancestors(&self) -> Vec<Self> {
        let mut out = Vec::new();
        let mut cur = self.parent();
        while let Some(p) = cur {
            cur = p.parent();
            out.push(p);
        }
        out
    }

    /// Returns `true` if `self` is a strict descendant of `ancestor`.
    pub fn is_descendant_of(&self, ancestor: &Self) -> bool {
        match (self, ancestor) {
            (Self::Thread { project_id: cp, .. }, Self::Project { project_id: ap }) => cp == ap,
            (Self::MicroTask { project_id: cp, .. }, Self::Project { project_id: ap }) => cp == ap,
            (
                Self::MicroTask {
                    project_id: cp,
                    thread_id: ct,
                    ..
                },
                Self::Thread {
                    project_id: ap,
                    thread_id: at,
                },
            ) => cp == ap && ct == at,
            _ => false,
        }
    }

    pub fn project_id(&self) -> &str {
        match self {
            Self::Project { project_id }
            | Self::Thread { project_id, .. }
            | Self::MicroTask { project_id, .. } => project_id,
        }
    }

    pub fn thread_id(&self) -> Option<&str> {
        match self {
            Self::Project { .. } => None,
            Self::Thread { thread_id, .. } | Self::MicroTask { thread_id, .. } => Some(thread_id),
        }
    }

    pub fn task_id(&self) -> Option<&str> {
        match self {
            Self::MicroTask { task_id, .. } => Some(task_id),
            _ => None,
        }
    }
}

impl fmt::Display for ResourceScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.path())
    }
}

/// PSI pressure caps for a single resource dimension (CPU, memory, or I/O).
///
/// Each value is a percentage in `[0.0, 100.0]`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PressureCap {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub some_avg10: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub some_avg60: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub some_avg300: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_avg10: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_avg60: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_avg300: Option<f64>,
}

impl PressureCap {
    pub fn is_empty(&self) -> bool {
        self.some_avg10.is_none()
            && self.some_avg60.is_none()
            && self.some_avg300.is_none()
            && self.full_avg10.is_none()
            && self.full_avg60.is_none()
            && self.full_avg300.is_none()
    }

    pub fn merged_with(&self, requested: &Self) -> Self {
        Self {
            some_avg10: requested.some_avg10.or(self.some_avg10),
            some_avg60: requested.some_avg60.or(self.some_avg60),
            some_avg300: requested.some_avg300.or(self.some_avg300),
            full_avg10: requested.full_avg10.or(self.full_avg10),
            full_avg60: requested.full_avg60.or(self.full_avg60),
            full_avg300: requested.full_avg300.or(self.full_avg300),
        }
    }

    pub fn inherit_missing_from(&self, fallback: &Self) -> Self {
        Self {
            some_avg10: self.some_avg10.or(fallback.some_avg10),
            some_avg60: self.some_avg60.or(fallback.some_avg60),
            some_avg300: self.some_avg300.or(fallback.some_avg300),
            full_avg10: self.full_avg10.or(fallback.full_avg10),
            full_avg60: self.full_avg60.or(fallback.full_avg60),
            full_avg300: self.full_avg300.or(fallback.full_avg300),
        }
    }

    pub fn tighter_of(&self, other: &Self) -> Self {
        let min_opt = |a: Option<f64>, b: Option<f64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            some_avg10: min_opt(self.some_avg10, other.some_avg10),
            some_avg60: min_opt(self.some_avg60, other.some_avg60),
            some_avg300: min_opt(self.some_avg300, other.some_avg300),
            full_avg10: min_opt(self.full_avg10, other.full_avg10),
            full_avg60: min_opt(self.full_avg60, other.full_avg60),
            full_avg300: min_opt(self.full_avg300, other.full_avg300),
        }
    }

    pub fn max_per_dimension(&self, other: &Self) -> Self {
        let max_opt = |a: Option<f64>, b: Option<f64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            some_avg10: max_opt(self.some_avg10, other.some_avg10),
            some_avg60: max_opt(self.some_avg60, other.some_avg60),
            some_avg300: max_opt(self.some_avg300, other.some_avg300),
            full_avg10: max_opt(self.full_avg10, other.full_avg10),
            full_avg60: max_opt(self.full_avg60, other.full_avg60),
            full_avg300: max_opt(self.full_avg300, other.full_avg300),
        }
    }

    pub fn relaxed_or_removed_vs(&self, previous: &Self, prefix: &str) -> Option<String> {
        for (name, prev, cur) in [
            ("some_avg10", previous.some_avg10, self.some_avg10),
            ("some_avg60", previous.some_avg60, self.some_avg60),
            ("some_avg300", previous.some_avg300, self.some_avg300),
            ("full_avg10", previous.full_avg10, self.full_avg10),
            ("full_avg60", previous.full_avg60, self.full_avg60),
            ("full_avg300", previous.full_avg300, self.full_avg300),
        ] {
            if let Some(p) = prev {
                match cur {
                    None => return Some(format!("{prefix}.{name} removed (was {p:.2}%)")),
                    Some(c) if c > p => {
                        return Some(format!("{prefix}.{name} relaxed from {p:.2}% to {c:.2}%"));
                    }
                    _ => {}
                }
            }
        }
        None
    }

    pub fn validate(&self, prefix: &str) -> Result<(), ResourceSealError> {
        for (name, val) in [
            ("some_avg10", self.some_avg10),
            ("some_avg60", self.some_avg60),
            ("some_avg300", self.some_avg300),
            ("full_avg10", self.full_avg10),
            ("full_avg60", self.full_avg60),
            ("full_avg300", self.full_avg300),
        ] {
            if let Some(v) = val
                && (!v.is_finite() || !(0.0..=100.0).contains(&v))
            {
                return Err(ResourceSealError::InvalidBudget {
                    field: format!("{prefix}.{name}"),
                    detail: format!("must be finite within [0.0, 100.0], got {v}"),
                });
            }
        }
        Ok(())
    }

    /// Returns a violation description if live PSI exceeds any configured cap.
    pub fn check_pressure(&self, some: &Pressure, full: &Pressure) -> Option<String> {
        if let Some(cap) = self.some_avg10
            && some.avg10 > cap
        {
            return Some(format!("some.avg10 {:.2}% > cap {:.2}%", some.avg10, cap));
        }
        if let Some(cap) = self.some_avg60
            && some.avg60 > cap
        {
            return Some(format!("some.avg60 {:.2}% > cap {:.2}%", some.avg60, cap));
        }
        if let Some(cap) = self.some_avg300
            && some.avg300 > cap
        {
            return Some(format!("some.avg300 {:.2}% > cap {:.2}%", some.avg300, cap));
        }
        if let Some(cap) = self.full_avg10
            && full.avg10 > cap
        {
            return Some(format!("full.avg10 {:.2}% > cap {:.2}%", full.avg10, cap));
        }
        if let Some(cap) = self.full_avg60
            && full.avg60 > cap
        {
            return Some(format!("full.avg60 {:.2}% > cap {:.2}%", full.avg60, cap));
        }
        if let Some(cap) = self.full_avg300
            && full.avg300 > cap
        {
            return Some(format!("full.avg300 {:.2}% > cap {:.2}%", full.avg300, cap));
        }
        None
    }

    /// Ensures every specified cap in `self` is at least as strict (`<=`) as `parent`.
    pub fn validate_within_parent(
        &self,
        parent: &Self,
        scope_path: &str,
        prefix: &str,
    ) -> Result<(), ResourceSealError> {
        for (name, child_v, parent_v) in [
            ("some_avg10", self.some_avg10, parent.some_avg10),
            ("some_avg60", self.some_avg60, parent.some_avg60),
            ("some_avg300", self.some_avg300, parent.some_avg300),
            ("full_avg10", self.full_avg10, parent.full_avg10),
            ("full_avg60", self.full_avg60, parent.full_avg60),
            ("full_avg300", self.full_avg300, parent.full_avg300),
        ] {
            if let (Some(c), Some(p)) = (child_v, parent_v)
                && c > p
            {
                return Err(ResourceSealError::CeilingExceeded {
                    scope: scope_path.to_string(),
                    dimension: format!("{prefix}.{name}"),
                    requested: format!("{c:.2}%"),
                    ceiling: format!("{p:.2}%"),
                });
            }
        }
        Ok(())
    }
}

/// Multi-dimensional PSI pressure thresholds covering CPU, memory, and I/O.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PressureThresholds {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu: Option<PressureCap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<PressureCap>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io: Option<PressureCap>,
}

impl PressureThresholds {
    pub fn conservative_default() -> Self {
        Self {
            cpu: Some(PressureCap {
                some_avg10: Some(25.0),
                some_avg60: Some(20.0),
                some_avg300: Some(15.0),
                full_avg10: Some(10.0),
                full_avg60: Some(5.0),
                full_avg300: Some(5.0),
            }),
            memory: Some(PressureCap {
                some_avg10: Some(DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG10),
                some_avg60: Some(DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG60),
                some_avg300: Some(5.0),
                full_avg10: Some(DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG10),
                full_avg60: Some(DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG60),
                full_avg300: Some(1.0),
            }),
            io: Some(PressureCap {
                some_avg10: Some(20.0),
                some_avg60: Some(15.0),
                some_avg300: Some(10.0),
                full_avg10: Some(10.0),
                full_avg60: Some(5.0),
                full_avg300: Some(5.0),
            }),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.cpu.as_ref().is_none_or(PressureCap::is_empty)
            && self.memory.as_ref().is_none_or(PressureCap::is_empty)
            && self.io.as_ref().is_none_or(PressureCap::is_empty)
    }

    pub fn merged_with(&self, requested: &Self) -> Self {
        let merge_opt = |a: Option<PressureCap>, b: Option<PressureCap>| match (a, b) {
            (Some(x), Some(y)) => Some(x.merged_with(&y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            cpu: merge_opt(self.cpu, requested.cpu),
            memory: merge_opt(self.memory, requested.memory),
            io: merge_opt(self.io, requested.io),
        }
    }

    pub fn inherit_missing_from(&self, fallback: &Self) -> Self {
        let inherit_opt = |a: Option<PressureCap>, b: Option<PressureCap>| match (a, b) {
            (Some(x), Some(y)) => Some(x.inherit_missing_from(&y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            cpu: inherit_opt(self.cpu, fallback.cpu),
            memory: inherit_opt(self.memory, fallback.memory),
            io: inherit_opt(self.io, fallback.io),
        }
    }

    pub fn tighter_of(&self, other: &Self) -> Self {
        let tight_opt = |a: Option<PressureCap>, b: Option<PressureCap>| match (a, b) {
            (Some(x), Some(y)) => Some(x.tighter_of(&y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            cpu: tight_opt(self.cpu, other.cpu),
            memory: tight_opt(self.memory, other.memory),
            io: tight_opt(self.io, other.io),
        }
    }

    pub fn max_per_dimension(&self, other: &Self) -> Self {
        let max_opt = |a: Option<PressureCap>, b: Option<PressureCap>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max_per_dimension(&y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        Self {
            cpu: max_opt(self.cpu, other.cpu),
            memory: max_opt(self.memory, other.memory),
            io: max_opt(self.io, other.io),
        }
    }

    pub fn relaxed_or_removed_vs(&self, previous: &Self) -> Option<String> {
        for (name, prev, cur) in [
            ("pressure.cpu", previous.cpu, self.cpu),
            ("pressure.memory", previous.memory, self.memory),
            ("pressure.io", previous.io, self.io),
        ] {
            if let Some(p) = prev {
                if p.is_empty() {
                    continue;
                }
                match cur {
                    None => return Some(format!("{name} removed")),
                    Some(c) => {
                        if let Some(detail) = c.relaxed_or_removed_vs(&p, name) {
                            return Some(detail);
                        }
                    }
                }
            }
        }
        None
    }

    pub fn validate(&self) -> Result<(), ResourceSealError> {
        if let Some(ref cpu) = self.cpu {
            cpu.validate("pressure.cpu")?;
        }
        if let Some(ref mem) = self.memory {
            mem.validate("pressure.memory")?;
        }
        if let Some(ref io) = self.io {
            io.validate("pressure.io")?;
        }
        Ok(())
    }

    pub fn validate_within_parent(
        &self,
        parent: &Self,
        scope_path: &str,
    ) -> Result<(), ResourceSealError> {
        if let (Some(c), Some(p)) = (&self.cpu, &parent.cpu) {
            c.validate_within_parent(p, scope_path, "pressure.cpu")?;
        }
        if let (Some(c), Some(p)) = (&self.memory, &parent.memory) {
            c.validate_within_parent(p, scope_path, "pressure.memory")?;
        }
        if let (Some(c), Some(p)) = (&self.io, &parent.io) {
            c.validate_within_parent(p, scope_path, "pressure.io")?;
        }
        Ok(())
    }
}

/// Multi-dimensional resource budget across CPU, memory, disk/SSD/storage, I/O, and PSI.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudget {
    /// CPU quota ceiling in millicores (1000 = 1 full core).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_milli: Option<u64>,
    /// Optional cgroup v2 `cpu.weight` in `[1, 10000]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_weight: Option<u64>,
    /// Soft memory throttling boundary (`memory.high`) in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_high_bytes: Option<u64>,
    /// Hard memory ceiling (`memory.max`) in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    /// Optional swap ceiling (`memory.swap.max`) in bytes (`Some(0)` disables swap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap_max_bytes: Option<u64>,
    /// Disk / SSD space quota in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_bytes: Option<u64>,
    /// Disk / SSD inode quota.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_inodes: Option<u64>,
    /// Block I/O read bandwidth cap in bytes per second (`io.max` `rbps`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_read_bps: Option<u64>,
    /// Block I/O write bandwidth cap in bytes per second (`io.max` `wbps`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_write_bps: Option<u64>,
    /// Block I/O read operations per second cap (`io.max` `riops`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_read_iops: Option<u64>,
    /// Block I/O write operations per second cap (`io.max` `wiops`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_write_iops: Option<u64>,
    /// Optional PSI pressure caps for CPU, memory, and I/O.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pressure: Option<PressureThresholds>,
}

impl ResourceBudget {
    /// Returns `true` if no dimension is configured.
    pub fn is_empty(&self) -> bool {
        self.cpu_milli.is_none()
            && self.cpu_weight.is_none()
            && self.memory_high_bytes.is_none()
            && self.memory_max_bytes.is_none()
            && self.swap_max_bytes.is_none()
            && self.storage_bytes.is_none()
            && self.storage_inodes.is_none()
            && self.io_read_bps.is_none()
            && self.io_write_bps.is_none()
            && self.io_read_iops.is_none()
            && self.io_write_iops.is_none()
            && self
                .pressure
                .as_ref()
                .is_none_or(PressureThresholds::is_empty)
    }

    /// Validates internal invariants across all configured dimensions.
    pub fn validate(&self) -> Result<(), ResourceSealError> {
        if let Some(milli) = self.cpu_milli
            && milli < MIN_CPU_MILLI
        {
            return Err(ResourceSealError::InvalidBudget {
                field: "cpu_milli".to_string(),
                detail: format!("must be at least {MIN_CPU_MILLI} millicores, got {milli}"),
            });
        }
        if let Some(w) = self.cpu_weight
            && !(1..=10_000).contains(&w)
        {
            return Err(ResourceSealError::InvalidBudget {
                field: "cpu_weight".to_string(),
                detail: format!("must be within [1, 10000], got {w}"),
            });
        }
        if let Some(0) = self.memory_high_bytes {
            return Err(ResourceSealError::InvalidBudget {
                field: "memory_high_bytes".to_string(),
                detail: "must be greater than zero".to_string(),
            });
        }
        if let Some(0) = self.memory_max_bytes {
            return Err(ResourceSealError::InvalidBudget {
                field: "memory_max_bytes".to_string(),
                detail: "must be greater than zero".to_string(),
            });
        }
        if let (Some(high), Some(max)) = (self.memory_high_bytes, self.memory_max_bytes)
            && high > max
        {
            return Err(ResourceSealError::InvalidBudget {
                field: "memory_high_bytes".to_string(),
                detail: format!("memory_high_bytes ({high}) must be <= memory_max_bytes ({max})"),
            });
        }
        for (name, val) in [
            ("storage_bytes", self.storage_bytes),
            ("storage_inodes", self.storage_inodes),
            ("io_read_bps", self.io_read_bps),
            ("io_write_bps", self.io_write_bps),
            ("io_read_iops", self.io_read_iops),
            ("io_write_iops", self.io_write_iops),
        ] {
            if let Some(0) = val {
                return Err(ResourceSealError::InvalidBudget {
                    field: name.to_string(),
                    detail: "must be greater than zero".to_string(),
                });
            }
        }
        if let Some(ref pressure) = self.pressure {
            pressure.validate()?;
        }
        Ok(())
    }

    /// Merges a partial requested budget onto `self`, keeping existing values for `None` fields.
    ///
    /// `pressure` is merged field-by-field so supplying a partial or empty `PressureThresholds`
    /// never strips existing pressure caps.
    pub fn merged_with(&self, requested: &Self) -> Self {
        let pressure = match (&self.pressure, &requested.pressure) {
            (Some(base), Some(req)) => Some(base.merged_with(req)),
            (Some(base), None) => Some(*base),
            (None, Some(req)) => Some(*req),
            (None, None) => None,
        };
        Self {
            cpu_milli: requested.cpu_milli.or(self.cpu_milli),
            cpu_weight: requested.cpu_weight.or(self.cpu_weight),
            memory_high_bytes: requested.memory_high_bytes.or(self.memory_high_bytes),
            memory_max_bytes: requested.memory_max_bytes.or(self.memory_max_bytes),
            swap_max_bytes: requested.swap_max_bytes.or(self.swap_max_bytes),
            storage_bytes: requested.storage_bytes.or(self.storage_bytes),
            storage_inodes: requested.storage_inodes.or(self.storage_inodes),
            io_read_bps: requested.io_read_bps.or(self.io_read_bps),
            io_write_bps: requested.io_write_bps.or(self.io_write_bps),
            io_read_iops: requested.io_read_iops.or(self.io_read_iops),
            io_write_iops: requested.io_write_iops.or(self.io_write_iops),
            pressure,
        }
    }

    /// Combines two budgets by taking the per-dimension maximum (`max`).
    pub fn max_per_dimension(&self, other: &Self) -> Self {
        let max_u64 = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.max(y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        let pressure = match (&self.pressure, &other.pressure) {
            (Some(a), Some(b)) => Some(a.max_per_dimension(b)),
            (Some(a), None) => Some(*a),
            (None, Some(b)) => Some(*b),
            (None, None) => None,
        };
        Self {
            cpu_milli: max_u64(self.cpu_milli, other.cpu_milli),
            cpu_weight: max_u64(self.cpu_weight, other.cpu_weight),
            memory_high_bytes: max_u64(self.memory_high_bytes, other.memory_high_bytes),
            memory_max_bytes: max_u64(self.memory_max_bytes, other.memory_max_bytes),
            swap_max_bytes: max_u64(self.swap_max_bytes, other.swap_max_bytes),
            storage_bytes: max_u64(self.storage_bytes, other.storage_bytes),
            storage_inodes: max_u64(self.storage_inodes, other.storage_inodes),
            io_read_bps: max_u64(self.io_read_bps, other.io_read_bps),
            io_write_bps: max_u64(self.io_write_bps, other.io_write_bps),
            io_read_iops: max_u64(self.io_read_iops, other.io_read_iops),
            io_write_iops: max_u64(self.io_write_iops, other.io_write_iops),
            pressure,
        }
    }

    /// Returns `true` if `self` increases, adds, or removes any resource dimension
    /// (or relaxes/removes a pressure cap) compared to `previous`.
    pub fn increases_over(&self, previous: &Self) -> bool {
        for (cur, prev) in [
            (self.cpu_milli, previous.cpu_milli),
            (self.cpu_weight, previous.cpu_weight),
            (self.memory_high_bytes, previous.memory_high_bytes),
            (self.memory_max_bytes, previous.memory_max_bytes),
            (self.swap_max_bytes, previous.swap_max_bytes),
            (self.storage_bytes, previous.storage_bytes),
            (self.storage_inodes, previous.storage_inodes),
            (self.io_read_bps, previous.io_read_bps),
            (self.io_write_bps, previous.io_write_bps),
            (self.io_read_iops, previous.io_read_iops),
            (self.io_write_iops, previous.io_write_iops),
        ] {
            match (cur, prev) {
                (Some(c), Some(p)) if c > p => return true,
                (Some(_), None) => return true,
                (None, Some(_)) => return true,
                _ => {}
            }
        }
        match (&previous.pressure, &self.pressure) {
            (Some(prev_p), Some(cur_p)) if !prev_p.is_empty() => {
                if cur_p.relaxed_or_removed_vs(prev_p).is_some() {
                    return true;
                }
            }
            (Some(prev_p), None) if !prev_p.is_empty() => return true,
            _ => {}
        }
        false
    }

    /// Combines two ceilings by taking the tightest (`min`) limit on every dimension.
    pub fn tighter_of(&self, other: &Self) -> Self {
        let min_u64 = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (Some(x), None) => Some(x),
            (None, Some(y)) => Some(y),
            (None, None) => None,
        };
        let pressure = match (&self.pressure, &other.pressure) {
            (Some(a), Some(b)) => Some(a.tighter_of(b)),
            (Some(a), None) => Some(*a),
            (None, Some(b)) => Some(*b),
            (None, None) => None,
        };
        let mut out = Self {
            cpu_milli: min_u64(self.cpu_milli, other.cpu_milli),
            cpu_weight: min_u64(self.cpu_weight, other.cpu_weight),
            memory_high_bytes: min_u64(self.memory_high_bytes, other.memory_high_bytes),
            memory_max_bytes: min_u64(self.memory_max_bytes, other.memory_max_bytes),
            swap_max_bytes: min_u64(self.swap_max_bytes, other.swap_max_bytes),
            storage_bytes: min_u64(self.storage_bytes, other.storage_bytes),
            storage_inodes: min_u64(self.storage_inodes, other.storage_inodes),
            io_read_bps: min_u64(self.io_read_bps, other.io_read_bps),
            io_write_bps: min_u64(self.io_write_bps, other.io_write_bps),
            io_read_iops: min_u64(self.io_read_iops, other.io_read_iops),
            io_write_iops: min_u64(self.io_write_iops, other.io_write_iops),
            pressure,
        };
        if let (Some(high), Some(max)) = (out.memory_high_bytes, out.memory_max_bytes)
            && high > max
        {
            out.memory_high_bytes = Some(max);
        }
        out
    }

    /// Resolves an effective budget by inheriting the tightest value from `ceilings`
    /// for every omitted (`None`) dimension (including field-by-field `pressure` caps).
    pub fn resolve_effective(&self, ceilings: &[&Self]) -> Self {
        let mut tight = Self::default();
        for c in ceilings {
            tight = tight.tighter_of(c);
        }
        let pressure = match (&self.pressure, &tight.pressure) {
            (Some(s), Some(t)) => Some(s.inherit_missing_from(t)),
            (Some(s), None) => Some(*s),
            (None, Some(t)) => Some(*t),
            (None, None) => None,
        };
        let mut out = Self {
            cpu_milli: self.cpu_milli.or(tight.cpu_milli),
            cpu_weight: self.cpu_weight.or(tight.cpu_weight),
            memory_high_bytes: self.memory_high_bytes.or(tight.memory_high_bytes),
            memory_max_bytes: self.memory_max_bytes.or(tight.memory_max_bytes),
            swap_max_bytes: self.swap_max_bytes.or(tight.swap_max_bytes),
            storage_bytes: self.storage_bytes.or(tight.storage_bytes),
            storage_inodes: self.storage_inodes.or(tight.storage_inodes),
            io_read_bps: self.io_read_bps.or(tight.io_read_bps),
            io_write_bps: self.io_write_bps.or(tight.io_write_bps),
            io_read_iops: self.io_read_iops.or(tight.io_read_iops),
            io_write_iops: self.io_write_iops.or(tight.io_write_iops),
            pressure,
        };
        if let (Some(high), Some(max)) = (out.memory_high_bytes, out.memory_max_bytes)
            && high > max
        {
            out.memory_high_bytes = Some(max);
        }
        out
    }

    /// Clamps every configured dimension of `self` to stay within `ceiling` and inherits
    /// any dimension present in `ceiling` that is omitted in `self`.
    pub fn clamp_to_ceiling(&self, ceiling: &Self) -> Self {
        self.tighter_of(ceiling)
    }

    /// Clamps only dimensions already configured on `self` to stay within `ceiling`,
    /// leaving omitted (`None`) dimensions as `None` so installing a seal ceiling does
    /// not auto-grant live budget dimensions.
    pub fn clamp_existing_to_ceiling(&self, ceiling: &Self) -> Self {
        let clamp_u64 = |cur: Option<u64>, cap: Option<u64>| match (cur, cap) {
            (Some(x), Some(c)) => Some(x.min(c)),
            (Some(x), None) => Some(x),
            (None, _) => None,
        };
        let pressure = match (&self.pressure, &ceiling.pressure) {
            (Some(cur), Some(cap)) => Some(cur.tighter_of(cap)),
            (Some(cur), None) => Some(*cur),
            (None, _) => None,
        };
        let mut out = Self {
            cpu_milli: clamp_u64(self.cpu_milli, ceiling.cpu_milli),
            cpu_weight: clamp_u64(self.cpu_weight, ceiling.cpu_weight),
            memory_high_bytes: clamp_u64(self.memory_high_bytes, ceiling.memory_high_bytes),
            memory_max_bytes: clamp_u64(self.memory_max_bytes, ceiling.memory_max_bytes),
            swap_max_bytes: clamp_u64(self.swap_max_bytes, ceiling.swap_max_bytes),
            storage_bytes: clamp_u64(self.storage_bytes, ceiling.storage_bytes),
            storage_inodes: clamp_u64(self.storage_inodes, ceiling.storage_inodes),
            io_read_bps: clamp_u64(self.io_read_bps, ceiling.io_read_bps),
            io_write_bps: clamp_u64(self.io_write_bps, ceiling.io_write_bps),
            io_read_iops: clamp_u64(self.io_read_iops, ceiling.io_read_iops),
            io_write_iops: clamp_u64(self.io_write_iops, ceiling.io_write_iops),
            pressure,
        };
        if let (Some(high), Some(max)) = (out.memory_high_bytes, out.memory_max_bytes)
            && high > max
        {
            out.memory_high_bytes = Some(max);
        }
        out
    }

    /// Returns a description if `self` omits (`Some -> None`) any dimension that was set
    /// in `previous` (including omitted pressure caps).
    pub fn omitted_cap_vs(&self, previous: &Self) -> Option<String> {
        for (name, prev, cur) in [
            ("cpu_milli", previous.cpu_milli, self.cpu_milli),
            ("cpu_weight", previous.cpu_weight, self.cpu_weight),
            (
                "memory_high_bytes",
                previous.memory_high_bytes,
                self.memory_high_bytes,
            ),
            (
                "memory_max_bytes",
                previous.memory_max_bytes,
                self.memory_max_bytes,
            ),
            (
                "swap_max_bytes",
                previous.swap_max_bytes,
                self.swap_max_bytes,
            ),
            ("storage_bytes", previous.storage_bytes, self.storage_bytes),
            (
                "storage_inodes",
                previous.storage_inodes,
                self.storage_inodes,
            ),
            ("io_read_bps", previous.io_read_bps, self.io_read_bps),
            ("io_write_bps", previous.io_write_bps, self.io_write_bps),
            ("io_read_iops", previous.io_read_iops, self.io_read_iops),
            ("io_write_iops", previous.io_write_iops, self.io_write_iops),
        ] {
            if let Some(p) = prev
                && cur.is_none()
            {
                return Some(format!("{name} removed (was {p})"));
            }
        }
        if let Some(ref prev_p) = previous.pressure
            && !prev_p.is_empty()
        {
            match &self.pressure {
                None => return Some("pressure removed".to_string()),
                Some(cur_p) => {
                    if let Some(detail) = cur_p.relaxed_or_removed_vs(prev_p)
                        && detail.contains("removed")
                    {
                        return Some(detail);
                    }
                }
            }
        }
        None
    }

    /// Returns a description if `self` relaxes or removes any dimension that was set in `previous`.
    pub fn relaxed_or_removed_vs(&self, previous: &Self) -> Option<String> {
        for (name, prev, cur) in [
            ("cpu_milli", previous.cpu_milli, self.cpu_milli),
            ("cpu_weight", previous.cpu_weight, self.cpu_weight),
            (
                "memory_high_bytes",
                previous.memory_high_bytes,
                self.memory_high_bytes,
            ),
            (
                "memory_max_bytes",
                previous.memory_max_bytes,
                self.memory_max_bytes,
            ),
            (
                "swap_max_bytes",
                previous.swap_max_bytes,
                self.swap_max_bytes,
            ),
            ("storage_bytes", previous.storage_bytes, self.storage_bytes),
            (
                "storage_inodes",
                previous.storage_inodes,
                self.storage_inodes,
            ),
            ("io_read_bps", previous.io_read_bps, self.io_read_bps),
            ("io_write_bps", previous.io_write_bps, self.io_write_bps),
            ("io_read_iops", previous.io_read_iops, self.io_read_iops),
            ("io_write_iops", previous.io_write_iops, self.io_write_iops),
        ] {
            if let Some(p) = prev {
                match cur {
                    None => return Some(format!("{name} removed (was {p})")),
                    Some(c) if c > p => {
                        return Some(format!("{name} raised from {p} to {c}"));
                    }
                    _ => {}
                }
            }
        }
        if let Some(ref prev_p) = previous.pressure
            && !prev_p.is_empty()
        {
            match &self.pressure {
                None => return Some("pressure removed".to_string()),
                Some(cur_p) => {
                    if let Some(detail) = cur_p.relaxed_or_removed_vs(prev_p) {
                        return Some(detail);
                    }
                }
            }
        }
        None
    }

    /// Lists all dimension names currently configured in this budget.
    pub fn configured_dimensions(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.cpu_milli.is_some() {
            out.push("cpu_milli");
        }
        if self.cpu_weight.is_some() {
            out.push("cpu_weight");
        }
        if self.memory_high_bytes.is_some() {
            out.push("memory_high_bytes");
        }
        if self.memory_max_bytes.is_some() {
            out.push("memory_max_bytes");
        }
        if self.swap_max_bytes.is_some() {
            out.push("swap_max_bytes");
        }
        if self.storage_bytes.is_some() {
            out.push("storage_bytes");
        }
        if self.storage_inodes.is_some() {
            out.push("storage_inodes");
        }
        if self.io_read_bps.is_some() {
            out.push("io_read_bps");
        }
        if self.io_write_bps.is_some() {
            out.push("io_write_bps");
        }
        if self.io_read_iops.is_some() {
            out.push("io_read_iops");
        }
        if self.io_write_iops.is_some() {
            out.push("io_write_iops");
        }
        if self.pressure.as_ref().is_some_and(|p| !p.is_empty()) {
            out.push("pressure");
        }
        out
    }
}

/// Seal state for a resource scope.
///
/// When `sealed` is `true`, no child scope or extension may exceed `ceiling` across
/// any configured dimension.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSeal {
    pub sealed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sealed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_reason: Option<String>,
    pub ceiling: ResourceBudget,
}

impl ResourceSeal {
    pub fn sealed(
        ceiling: ResourceBudget,
        sealed_by: impl Into<String>,
        seal_reason: impl Into<String>,
        now: DateTime<Utc>,
    ) -> Self {
        Self {
            sealed: true,
            sealed_at: Some(now),
            sealed_by: Some(sealed_by.into()),
            seal_reason: Some(seal_reason.into()),
            ceiling,
        }
    }

    pub fn unsealed(ceiling: ResourceBudget) -> Self {
        Self {
            sealed: false,
            sealed_at: None,
            sealed_by: None,
            seal_reason: None,
            ceiling,
        }
    }

    /// Validates the seal's ceiling and metadata. Rejects empty sealed ceilings (`sealed: true`
    /// with no dimensions configured).
    pub fn validate(&self) -> Result<(), ResourceSealError> {
        self.ceiling.validate()?;
        if self.sealed && self.ceiling.is_empty() {
            return Err(ResourceSealError::InvalidBudget {
                field: "ceiling".to_string(),
                detail: "sealed ceiling must specify at least one resource dimension".to_string(),
            });
        }
        if let Some(ref reason) = self.seal_reason {
            validate_scope_text("seal_reason", reason, MAX_SCOPE_REASON_LEN)?;
        }
        if let Some(ref actor) = self.sealed_by {
            validate_scope_text("sealed_by", actor, MAX_SCOPE_ACTOR_LEN)?;
        }
        Ok(())
    }

    /// Returns a human-readable reason if replacing `existing` with `next` requires
    /// explicit owner approval (unsealing, raising any ceiling dimension, or removing
    /// any dimension from a sealed scope).
    ///
    /// Sealing an unsealed scope or tightening an existing seal returns `None`.
    pub fn relaxation_reason(existing: &Self, next: &Self) -> Option<String> {
        if !existing.sealed {
            return None;
        }
        if !next.sealed {
            return Some("unsealing a sealed scope requires owner approval".to_string());
        }
        next.ceiling
            .relaxed_or_removed_vs(&existing.ceiling)
            .map(|detail| format!("relaxing sealed ceiling ({detail}) requires owner approval"))
    }
}

/// Live host resource snapshot extending memory/PSI with CPU, disk/SSD storage,
/// inodes, and CPU/I/O PSI pressure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct HostResourceSnapshot {
    pub memory: HostMemorySnapshot,
    #[serde(default)]
    pub cpu_total_milli: u64,
    #[serde(default)]
    pub cpu_available_milli: u64,
    #[serde(default)]
    pub cpu_psi_some: Pressure,
    #[serde(default)]
    pub cpu_psi_full: Pressure,
    #[serde(default)]
    pub cpu_psi_available: bool,
    #[serde(default)]
    pub storage_total_bytes: u64,
    #[serde(default)]
    pub storage_available_bytes: u64,
    #[serde(default)]
    pub storage_total_inodes: u64,
    #[serde(default)]
    pub storage_available_inodes: u64,
    #[serde(default)]
    pub io_psi_some: Pressure,
    #[serde(default)]
    pub io_psi_full: Pressure,
    #[serde(default)]
    pub io_psi_available: bool,
}

impl HostResourceSnapshot {
    /// Returns an explicitly unavailable snapshot (all capacities zero, all PSI flags false)
    /// so headroom evaluation fails closed whenever telemetry is absent.
    pub fn unavailable() -> Self {
        Self::default()
    }

    pub fn from_memory(memory: HostMemorySnapshot) -> Self {
        Self {
            memory,
            ..Self::default()
        }
    }

    pub fn storage_available_ratio(&self) -> f64 {
        if self.storage_total_bytes == 0 {
            return 0.0;
        }
        (self.storage_available_bytes as f64 / self.storage_total_bytes as f64).clamp(0.0, 1.0)
    }

    pub fn storage_available_ratio_after(&self, delta_bytes: u64) -> f64 {
        if self.storage_total_bytes == 0 {
            return 0.0;
        }
        let projected = self.storage_available_bytes.saturating_sub(delta_bytes);
        (projected as f64 / self.storage_total_bytes as f64).clamp(0.0, 1.0)
    }

    pub fn inodes_available_ratio(&self) -> f64 {
        if self.storage_total_inodes == 0 {
            return 0.0;
        }
        (self.storage_available_inodes as f64 / self.storage_total_inodes as f64).clamp(0.0, 1.0)
    }

    pub fn inodes_available_ratio_after(&self, delta_inodes: u64) -> f64 {
        if self.storage_total_inodes == 0 {
            return 0.0;
        }
        let projected = self.storage_available_inodes.saturating_sub(delta_inodes);
        (projected as f64 / self.storage_total_inodes as f64).clamp(0.0, 1.0)
    }

    pub fn cpu_available_ratio(&self) -> f64 {
        if self.cpu_total_milli == 0 {
            return 0.0;
        }
        (self.cpu_available_milli as f64 / self.cpu_total_milli as f64).clamp(0.0, 1.0)
    }

    pub fn cpu_available_ratio_after(&self, delta_milli: u64) -> f64 {
        if self.cpu_total_milli == 0 {
            return 0.0;
        }
        let projected = self.cpu_available_milli.saturating_sub(delta_milli);
        (projected as f64 / self.cpu_total_milli as f64).clamp(0.0, 1.0)
    }

    /// Reads local host memory, CPU/memory/I/O PSI, and `statvfs` storage metrics for `storage_path`.
    pub fn read_local_for_path(storage_path: &Path) -> Result<Self, String> {
        let memory = HostMemorySnapshot::read_local()?;
        let mut snap = Self::from_memory(memory);

        if let Some((some, full)) = parse_psi_file(Path::new("/proc/pressure/cpu"), false) {
            snap.cpu_psi_some = some;
            snap.cpu_psi_full = full;
            snap.cpu_psi_available = true;
        }
        if let Some((some, full)) = parse_psi_file(Path::new("/proc/pressure/io"), true) {
            snap.io_psi_some = some;
            snap.io_psi_full = full;
            snap.io_psi_available = true;
        }

        #[cfg(unix)]
        if let Ok((total_b, avail_b, total_i, avail_i)) = read_statvfs(storage_path) {
            snap.storage_total_bytes = total_b;
            snap.storage_available_bytes = avail_b;
            snap.storage_total_inodes = total_i;
            snap.storage_available_inodes = avail_i;
        }

        // Only populate CPU headroom when real load telemetry from `/proc/loadavg` is available;
        // otherwise leave `cpu_total_milli = 0` so extension checks fail closed.
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u64)
            .unwrap_or(0);
        if cores > 0
            && let Some(load1) = read_loadavg_1m(Path::new("/proc/loadavg"))
        {
            let total_milli = cores.saturating_mul(1_000);
            let used_milli = (load1 * 1_000.0).ceil().max(0.0) as u64;
            snap.cpu_total_milli = total_milli;
            snap.cpu_available_milli = total_milli.saturating_sub(used_milli);
        }

        Ok(snap)
    }
}

fn read_loadavg_1m(path: &Path) -> Option<f64> {
    let raw = std::fs::read_to_string(path).ok()?;
    let first = raw.split_whitespace().next()?;
    let val: f64 = first.parse().ok()?;
    if val.is_finite() && val >= 0.0 {
        Some(val)
    } else {
        None
    }
}

fn parse_psi_file(path: &Path, require_full: bool) -> Option<(Pressure, Pressure)> {
    let f = File::open(path).ok()?;
    parse_psi_reader(BufReader::new(f), require_full)
}

pub fn parse_psi_reader<R: BufRead>(reader: R, require_full: bool) -> Option<(Pressure, Pressure)> {
    let mut some: Option<Pressure> = None;
    let mut full: Option<Pressure> = None;
    for line_res in reader.lines() {
        let line = line_res.ok()?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 {
            continue;
        }
        let mut p = Pressure::default();
        let mut saw_10 = false;
        let mut saw_60 = false;
        for kv in &parts[1..] {
            let (k, v) = kv.split_once('=')?;
            match k {
                "avg10" => {
                    let val: f64 = v.parse().ok()?;
                    if !val.is_finite() || val < 0.0 {
                        return None;
                    }
                    p.avg10 = val;
                    saw_10 = true;
                }
                "avg60" => {
                    let val: f64 = v.parse().ok()?;
                    if !val.is_finite() || val < 0.0 {
                        return None;
                    }
                    p.avg60 = val;
                    saw_60 = true;
                }
                "avg300" => {
                    let val: f64 = v.parse().ok()?;
                    if !val.is_finite() || val < 0.0 {
                        return None;
                    }
                    p.avg300 = val;
                }
                "total" => {
                    p.total = v.parse().ok()?;
                }
                _ => return None,
            }
        }
        if !saw_10 || !saw_60 {
            return None;
        }
        match parts[0] {
            "some" => some = Some(p),
            "full" => full = Some(p),
            _ => return None,
        }
    }
    let s = some?;
    let f = if require_full {
        full?
    } else {
        full.unwrap_or_default()
    };
    Some((s, f))
}

#[cfg(unix)]
fn read_statvfs(path: &Path) -> Result<(u64, u64, u64, u64), String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| format!("path contains interior NUL: {}", path.display()))?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(format!(
            "statvfs({}): {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    let frsize = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    let total_bytes = stat.f_blocks.saturating_mul(frsize);
    let avail_bytes = stat.f_bavail.saturating_mul(frsize);
    let total_inodes = stat.f_files;
    let avail_inodes = stat.f_favail;
    Ok((total_bytes, avail_bytes, total_inodes, avail_inodes))
}

/// Policy controlling automatic vs owner-approved multi-dimensional resource extensions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtensionHeadroomPolicy {
    pub min_free_memory_ratio: f64,
    pub max_swap_used_ratio: f64,
    pub min_free_storage_ratio: f64,
    pub min_free_inodes_ratio: f64,
    pub min_free_cpu_ratio: f64,
    pub pressure_thresholds: PressureThresholds,
    pub require_memory_psi: bool,
    pub require_io_psi: bool,
    pub require_cpu_psi: bool,
    pub auto_raise_max_step_ratio: f64,
    pub auto_raise_max_memory_step_bytes: u64,
    pub auto_raise_max_memory_high_step_bytes: u64,
    pub auto_raise_max_swap_step_bytes: u64,
    pub auto_raise_max_storage_step_bytes: u64,
    pub auto_raise_max_inodes_step: u64,
    pub auto_raise_max_cpu_step_milli: u64,
    pub auto_raise_max_cpu_weight_step: u64,
    pub auto_raise_max_io_bps_step: u64,
    pub auto_raise_max_io_iops_step: u64,
}

impl Default for ExtensionHeadroomPolicy {
    fn default() -> Self {
        Self {
            min_free_memory_ratio: DEFAULT_AUTO_RAISE_MIN_FREE_RATIO,
            max_swap_used_ratio: DEFAULT_AUTO_RAISE_MAX_SWAP_USED_RATIO,
            min_free_storage_ratio: DEFAULT_MIN_FREE_STORAGE_RATIO,
            min_free_inodes_ratio: DEFAULT_MIN_FREE_INODES_RATIO,
            min_free_cpu_ratio: DEFAULT_MIN_FREE_CPU_RATIO,
            pressure_thresholds: PressureThresholds::conservative_default(),
            require_memory_psi: true,
            require_io_psi: true,
            require_cpu_psi: true,
            auto_raise_max_step_ratio: DEFAULT_AUTO_RAISE_MAX_STEP_RATIO,
            auto_raise_max_memory_step_bytes: DEFAULT_AUTO_RAISE_MAX_STEP_BYTES,
            auto_raise_max_memory_high_step_bytes: DEFAULT_AUTO_RAISE_MAX_STEP_BYTES,
            auto_raise_max_swap_step_bytes: DEFAULT_AUTO_RAISE_MAX_SWAP_STEP_BYTES,
            auto_raise_max_storage_step_bytes: DEFAULT_AUTO_RAISE_MAX_STORAGE_STEP_BYTES,
            auto_raise_max_inodes_step: DEFAULT_AUTO_RAISE_MAX_INODES_STEP,
            auto_raise_max_cpu_step_milli: DEFAULT_AUTO_RAISE_MAX_CPU_STEP_MILLI,
            auto_raise_max_cpu_weight_step: 500,
            auto_raise_max_io_bps_step: DEFAULT_AUTO_RAISE_MAX_IO_BPS_STEP,
            auto_raise_max_io_iops_step: DEFAULT_AUTO_RAISE_MAX_IO_IOPS_STEP,
        }
    }
}

/// Deterministic outcome of evaluating a multi-dimensional resource extension request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum ExtensionEvaluation {
    AutoGranted {
        new_budget: ResourceBudget,
        reason: String,
    },
    RequiresOwnerApproval {
        code: String,
        reason: String,
        target_budget: ResourceBudget,
    },
    Denied {
        code: String,
        reason: String,
    },
}

/// Checks that `budget` does not exceed `ceiling` across any configured dimension.
pub fn validate_budget_within_ceiling(
    scope_path: &str,
    budget: &ResourceBudget,
    ceiling: &ResourceBudget,
) -> Result<(), ResourceSealError> {
    budget.validate()?;
    ceiling.validate()?;

    let check_u64 =
        |dim: &str, req: Option<u64>, cap: Option<u64>| -> Result<(), ResourceSealError> {
            if let (Some(r), Some(c)) = (req, cap)
                && r > c
            {
                return Err(ResourceSealError::CeilingExceeded {
                    scope: scope_path.to_string(),
                    dimension: dim.to_string(),
                    requested: r.to_string(),
                    ceiling: c.to_string(),
                });
            }
            Ok(())
        };

    check_u64("cpu_milli", budget.cpu_milli, ceiling.cpu_milli)?;
    check_u64("cpu_weight", budget.cpu_weight, ceiling.cpu_weight)?;
    check_u64(
        "memory_high_bytes",
        budget.memory_high_bytes,
        ceiling.memory_high_bytes,
    )?;
    check_u64(
        "memory_max_bytes",
        budget.memory_max_bytes,
        ceiling.memory_max_bytes,
    )?;
    // Also ensure child's memory_high_bytes never exceeds parent's memory_max_bytes.
    check_u64(
        "memory_high_bytes",
        budget.memory_high_bytes,
        ceiling.memory_max_bytes,
    )?;
    check_u64(
        "swap_max_bytes",
        budget.swap_max_bytes,
        ceiling.swap_max_bytes,
    )?;
    check_u64("storage_bytes", budget.storage_bytes, ceiling.storage_bytes)?;
    check_u64(
        "storage_inodes",
        budget.storage_inodes,
        ceiling.storage_inodes,
    )?;
    check_u64("io_read_bps", budget.io_read_bps, ceiling.io_read_bps)?;
    check_u64("io_write_bps", budget.io_write_bps, ceiling.io_write_bps)?;
    check_u64("io_read_iops", budget.io_read_iops, ceiling.io_read_iops)?;
    check_u64("io_write_iops", budget.io_write_iops, ceiling.io_write_iops)?;

    if let (Some(child_p), Some(parent_p)) = (&budget.pressure, &ceiling.pressure) {
        child_p.validate_within_parent(parent_p, scope_path)?;
    }

    Ok(())
}

/// Validates that a child scope's budget stays within its ancestor's sealed ceiling
/// across all dimensions (CPU, memory, storage bytes/inodes, I/O bandwidth/IOPS, PSI).
pub fn validate_child_within_parent(
    child_scope: &ResourceScope,
    child_budget: &ResourceBudget,
    parent_scope: &ResourceScope,
    parent_seal: &ResourceSeal,
) -> Result<(), ResourceSealError> {
    child_scope.validate()?;
    parent_scope.validate()?;
    child_budget.validate()?;
    parent_seal.ceiling.validate()?;

    if !child_scope.is_descendant_of(parent_scope) {
        return Err(ResourceSealError::NotDescendant {
            child: child_scope.path(),
            parent: parent_scope.path(),
        });
    }

    if !parent_seal.sealed {
        return Ok(());
    }

    validate_budget_within_ceiling(&parent_scope.path(), child_budget, &parent_seal.ceiling)
}

fn exceeds_step_ratio(current: Option<u64>, requested: u64, ratio: f64) -> bool {
    match current {
        Some(cur) if cur > 0 => {
            let max_next = ((cur as f64) * ratio).floor() as u64;
            requested > max_next
        }
        _ => false,
    }
}

/// Evaluates a multi-dimensional extension request against:
/// 1. Parent/ancestor sealed ceilings (hard fail-closed; never overridable on child).
/// 2. Live host headroom and CPU/memory/I/O PSI pressure.
/// 3. The scope's own seal and automatic step limits (requiring owner approval when exceeded).
#[allow(clippy::too_many_arguments)]
pub fn validate_extension_against_seal_and_headroom(
    scope: &ResourceScope,
    current_budget: &ResourceBudget,
    requested_budget: &ResourceBudget,
    self_seal: Option<&ResourceSeal>,
    ancestor_seals: &[(ResourceScope, ResourceSeal)],
    host: &HostResourceSnapshot,
    policy: &ExtensionHeadroomPolicy,
    owner_approved: bool,
) -> ExtensionEvaluation {
    if let Err(e) = scope.validate() {
        return ExtensionEvaluation::Denied {
            code: "invalid_scope".to_string(),
            reason: e.to_string(),
        };
    }

    let merged = current_budget.merged_with(requested_budget);
    if let Err(e) = merged.validate() {
        return ExtensionEvaluation::Denied {
            code: "invalid_budget".to_string(),
            reason: e.to_string(),
        };
    }
    if let Some(seal) = self_seal
        && seal.sealed
        && validate_budget_within_ceiling(&scope.path(), &merged, &seal.ceiling).is_err()
        && let Err(e) = seal.ceiling.max_per_dimension(&merged).validate()
    {
        return ExtensionEvaluation::Denied {
            code: "invalid_budget".to_string(),
            reason: format!("resulting sealed ceiling would be invalid: {e}"),
        };
    }

    // 1. Ancestor sealed ceilings are absolute and fail closed.
    for (ancestor_scope, ancestor_seal) in ancestor_seals {
        if let Err(e) = validate_child_within_parent(scope, &merged, ancestor_scope, ancestor_seal)
        {
            return ExtensionEvaluation::Denied {
                code: "parent_seal_exceeded".to_string(),
                reason: e.to_string(),
            };
        }
    }

    // Compute positive deltas across ALL dimensions using `merged` (never inheriting unset
    // sealed ceilings into the granted budget or approval card).
    let delta_mem = merged
        .memory_max_bytes
        .unwrap_or(0)
        .saturating_sub(current_budget.memory_max_bytes.unwrap_or(0));
    let delta_mem_high = merged
        .memory_high_bytes
        .unwrap_or(0)
        .saturating_sub(current_budget.memory_high_bytes.unwrap_or(0));
    let delta_swap = merged
        .swap_max_bytes
        .unwrap_or(0)
        .saturating_sub(current_budget.swap_max_bytes.unwrap_or(0));
    let delta_storage = merged
        .storage_bytes
        .unwrap_or(0)
        .saturating_sub(current_budget.storage_bytes.unwrap_or(0));
    let delta_inodes = merged
        .storage_inodes
        .unwrap_or(0)
        .saturating_sub(current_budget.storage_inodes.unwrap_or(0));
    let delta_cpu = merged
        .cpu_milli
        .unwrap_or(0)
        .saturating_sub(current_budget.cpu_milli.unwrap_or(0));
    let delta_cpu_weight = merged
        .cpu_weight
        .unwrap_or(0)
        .saturating_sub(current_budget.cpu_weight.unwrap_or(0));
    let delta_io_read_bps = merged
        .io_read_bps
        .unwrap_or(0)
        .saturating_sub(current_budget.io_read_bps.unwrap_or(0));
    let delta_io_write_bps = merged
        .io_write_bps
        .unwrap_or(0)
        .saturating_sub(current_budget.io_write_bps.unwrap_or(0));
    let delta_io_read_iops = merged
        .io_read_iops
        .unwrap_or(0)
        .saturating_sub(current_budget.io_read_iops.unwrap_or(0));
    let delta_io_write_iops = merged
        .io_write_iops
        .unwrap_or(0)
        .saturating_sub(current_budget.io_write_iops.unwrap_or(0));
    let io_increasing = delta_io_read_bps > 0
        || delta_io_write_bps > 0
        || delta_io_read_iops > 0
        || delta_io_write_iops > 0;
    let pressure_relaxed = match (&current_budget.pressure, &merged.pressure) {
        (Some(cur), Some(eff)) => eff.relaxed_or_removed_vs(cur),
        (Some(cur), None) if !cur.is_empty() => Some("pressure caps removed".to_string()),
        _ => None,
    };

    // 2. Live host headroom & PSI checks (strictly fail-closed when telemetry is missing).
    if delta_mem > 0 || delta_mem_high > 0 || delta_swap > 0 {
        if host.memory.total_bytes == 0 {
            return ExtensionEvaluation::Denied {
                code: "host_memory_unknown".to_string(),
                reason: "host memory telemetry unavailable; failing closed".to_string(),
            };
        }
        if policy.require_memory_psi && !host.memory.psi_available {
            return ExtensionEvaluation::Denied {
                code: "host_memory_psi_unavailable".to_string(),
                reason: "host memory PSI telemetry unavailable; failing closed".to_string(),
            };
        }
        let avail = host.memory.available_ratio();
        if avail < policy.min_free_memory_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_memory_pressure".to_string(),
                reason: format!(
                    "host available RAM {:.1}% is below {:.1}% safety floor",
                    avail * 100.0,
                    policy.min_free_memory_ratio * 100.0
                ),
            };
        }
        let mem_delta_for_projection = delta_mem.max(delta_mem_high);
        if mem_delta_for_projection > 0 {
            let projected = host.memory.available_ratio_after(mem_delta_for_projection);
            if projected < policy.min_free_memory_ratio {
                return ExtensionEvaluation::Denied {
                    code: "host_memory_headroom_insufficient".to_string(),
                    reason: format!(
                        "granting +{mem_delta_for_projection} B would drop host available RAM from {:.1}% to {:.1}% (below {:.1}% floor)",
                        avail * 100.0,
                        projected * 100.0,
                        policy.min_free_memory_ratio * 100.0
                    ),
                };
            }
        }
        if delta_swap > 0 && host.memory.swap_total_bytes == 0 {
            return ExtensionEvaluation::Denied {
                code: "host_swap_unknown".to_string(),
                reason: "host swap telemetry unavailable; failing closed".to_string(),
            };
        }
        let swap_used = host.memory.swap_used_ratio();
        if host.memory.swap_total_bytes > 0 && swap_used > policy.max_swap_used_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_swap_pressure".to_string(),
                reason: format!(
                    "host swap usage {:.1}% exceeds {:.1}% threshold",
                    swap_used * 100.0,
                    policy.max_swap_used_ratio * 100.0
                ),
            };
        }
        if host.memory.psi_available
            && let Some(ref cap) = policy.pressure_thresholds.memory
            && let Some(detail) = cap.check_pressure(&host.memory.psi_some, &host.memory.psi_full)
        {
            return ExtensionEvaluation::Denied {
                code: "host_memory_psi_pressure".to_string(),
                reason: format!("host memory PSI elevated ({detail})"),
            };
        }
    }

    if delta_storage > 0 {
        if host.storage_total_bytes == 0 {
            return ExtensionEvaluation::Denied {
                code: "host_storage_unknown".to_string(),
                reason: "host storage telemetry unavailable; failing closed".to_string(),
            };
        }
        let avail = host.storage_available_ratio();
        if avail < policy.min_free_storage_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_storage_pressure".to_string(),
                reason: format!(
                    "host available storage {:.1}% is below {:.1}% safety floor",
                    avail * 100.0,
                    policy.min_free_storage_ratio * 100.0
                ),
            };
        }
        let projected = host.storage_available_ratio_after(delta_storage);
        if projected < policy.min_free_storage_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_storage_headroom_insufficient".to_string(),
                reason: format!(
                    "granting +{delta_storage} B storage would drop free space from {:.1}% to {:.1}% (below {:.1}% floor)",
                    avail * 100.0,
                    projected * 100.0,
                    policy.min_free_storage_ratio * 100.0
                ),
            };
        }
    }

    if delta_inodes > 0 {
        if host.storage_total_inodes == 0 {
            return ExtensionEvaluation::Denied {
                code: "host_inodes_unknown".to_string(),
                reason: "host inode telemetry unavailable; failing closed".to_string(),
            };
        }
        let avail = host.inodes_available_ratio();
        if avail < policy.min_free_inodes_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_inodes_pressure".to_string(),
                reason: format!(
                    "host available inodes {:.1}% is below {:.1}% safety floor",
                    avail * 100.0,
                    policy.min_free_inodes_ratio * 100.0
                ),
            };
        }
        let projected = host.inodes_available_ratio_after(delta_inodes);
        if projected < policy.min_free_inodes_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_inodes_headroom_insufficient".to_string(),
                reason: format!(
                    "granting +{delta_inodes} inodes would drop free inodes from {:.1}% to {:.1}% (below {:.1}% floor)",
                    avail * 100.0,
                    projected * 100.0,
                    policy.min_free_inodes_ratio * 100.0
                ),
            };
        }
    }

    if delta_storage > 0 || delta_inodes > 0 || io_increasing {
        if policy.require_io_psi && !host.io_psi_available {
            return ExtensionEvaluation::Denied {
                code: "host_io_psi_unavailable".to_string(),
                reason: "host I/O PSI telemetry unavailable; failing closed".to_string(),
            };
        }
        if host.io_psi_available
            && let Some(ref cap) = policy.pressure_thresholds.io
            && let Some(detail) = cap.check_pressure(&host.io_psi_some, &host.io_psi_full)
        {
            return ExtensionEvaluation::Denied {
                code: "host_io_psi_pressure".to_string(),
                reason: format!("host I/O PSI elevated ({detail})"),
            };
        }
    }

    if delta_cpu > 0 || delta_cpu_weight > 0 {
        if host.cpu_total_milli == 0 {
            return ExtensionEvaluation::Denied {
                code: "host_cpu_unknown".to_string(),
                reason: "host CPU telemetry unavailable; failing closed".to_string(),
            };
        }
        let avail = host.cpu_available_ratio();
        if avail < policy.min_free_cpu_ratio {
            return ExtensionEvaluation::Denied {
                code: "host_cpu_pressure".to_string(),
                reason: format!(
                    "host available CPU {:.1}% is below {:.1}% safety floor",
                    avail * 100.0,
                    policy.min_free_cpu_ratio * 100.0
                ),
            };
        }
        if delta_cpu > 0 {
            let projected = host.cpu_available_ratio_after(delta_cpu);
            if projected < policy.min_free_cpu_ratio {
                return ExtensionEvaluation::Denied {
                    code: "host_cpu_headroom_insufficient".to_string(),
                    reason: format!(
                        "granting +{delta_cpu}m CPU would drop free CPU from {:.1}% to {:.1}% (below {:.1}% floor)",
                        avail * 100.0,
                        projected * 100.0,
                        policy.min_free_cpu_ratio * 100.0
                    ),
                };
            }
        }
        if policy.require_cpu_psi && !host.cpu_psi_available {
            return ExtensionEvaluation::Denied {
                code: "host_cpu_psi_unavailable".to_string(),
                reason: "host CPU PSI telemetry unavailable; failing closed".to_string(),
            };
        }
        if host.cpu_psi_available
            && let Some(ref cap) = policy.pressure_thresholds.cpu
            && let Some(detail) = cap.check_pressure(&host.cpu_psi_some, &host.cpu_psi_full)
        {
            return ExtensionEvaluation::Denied {
                code: "host_cpu_psi_pressure".to_string(),
                reason: format!("host CPU PSI elevated ({detail})"),
            };
        }
    }

    // 3. Check scope's own seal: exceeding a sealed ceiling requires explicit owner approval.
    if let Some(seal) = self_seal
        && seal.sealed
        && let Err(e) = validate_budget_within_ceiling(&scope.path(), &merged, &seal.ceiling)
        && !owner_approved
    {
        return ExtensionEvaluation::RequiresOwnerApproval {
            code: "scope_sealed".to_string(),
            reason: format!(
                "requested extension exceeds sealed ceiling on {}: {e}",
                scope.path()
            ),
            target_budget: merged,
        };
    }

    // 4. Check automatic step limits across ALL dimensions (require owner approval if exceeded).
    if !owner_approved {
        if delta_mem > policy.auto_raise_max_memory_step_bytes
            || merged.memory_max_bytes.is_some_and(|m| {
                exceeds_step_ratio(
                    current_budget.memory_max_bytes,
                    m,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "memory_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested memory increase (+{delta_mem} B) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_mem_high > policy.auto_raise_max_memory_high_step_bytes
            || merged.memory_high_bytes.is_some_and(|m| {
                exceeds_step_ratio(
                    current_budget.memory_high_bytes,
                    m,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "memory_high_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested memory_high increase (+{delta_mem_high} B) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_swap > policy.auto_raise_max_swap_step_bytes
            || merged.swap_max_bytes.is_some_and(|s| {
                exceeds_step_ratio(
                    current_budget.swap_max_bytes,
                    s,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "swap_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested swap increase (+{delta_swap} B) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_storage > policy.auto_raise_max_storage_step_bytes
            || merged.storage_bytes.is_some_and(|s| {
                exceeds_step_ratio(
                    current_budget.storage_bytes,
                    s,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "storage_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested storage increase (+{delta_storage} B) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_inodes > policy.auto_raise_max_inodes_step
            || merged.storage_inodes.is_some_and(|i| {
                exceeds_step_ratio(
                    current_budget.storage_inodes,
                    i,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "inodes_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested storage_inodes increase (+{delta_inodes}) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_cpu > policy.auto_raise_max_cpu_step_milli
            || merged.cpu_milli.is_some_and(|c| {
                exceeds_step_ratio(
                    current_budget.cpu_milli,
                    c,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "cpu_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested CPU increase (+{delta_cpu}m) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_cpu_weight > policy.auto_raise_max_cpu_weight_step
            || merged.cpu_weight.is_some_and(|w| {
                exceeds_step_ratio(
                    current_budget.cpu_weight,
                    w,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "cpu_weight_step_exceeds_auto_limit".to_string(),
                reason: format!(
                    "requested cpu_weight increase (+{delta_cpu_weight}) exceeds automatic step policy"
                ),
                target_budget: merged,
            };
        }
        if delta_io_read_bps > policy.auto_raise_max_io_bps_step
            || delta_io_write_bps > policy.auto_raise_max_io_bps_step
            || merged.io_read_bps.is_some_and(|v| {
                exceeds_step_ratio(
                    current_budget.io_read_bps,
                    v,
                    policy.auto_raise_max_step_ratio,
                )
            })
            || merged.io_write_bps.is_some_and(|v| {
                exceeds_step_ratio(
                    current_budget.io_write_bps,
                    v,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "io_bps_step_exceeds_auto_limit".to_string(),
                reason: "requested I/O bandwidth increase exceeds automatic step policy"
                    .to_string(),
                target_budget: merged,
            };
        }
        if delta_io_read_iops > policy.auto_raise_max_io_iops_step
            || delta_io_write_iops > policy.auto_raise_max_io_iops_step
            || merged.io_read_iops.is_some_and(|v| {
                exceeds_step_ratio(
                    current_budget.io_read_iops,
                    v,
                    policy.auto_raise_max_step_ratio,
                )
            })
            || merged.io_write_iops.is_some_and(|v| {
                exceeds_step_ratio(
                    current_budget.io_write_iops,
                    v,
                    policy.auto_raise_max_step_ratio,
                )
            })
        {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "io_iops_step_exceeds_auto_limit".to_string(),
                reason: "requested I/O IOPS increase exceeds automatic step policy".to_string(),
                target_budget: merged,
            };
        }
        if let Some(detail) = pressure_relaxed {
            return ExtensionEvaluation::RequiresOwnerApproval {
                code: "pressure_relaxation_requires_approval".to_string(),
                reason: format!(
                    "relaxing PSI pressure thresholds ({detail}) requires owner approval"
                ),
                target_budget: merged,
            };
        }
    }

    ExtensionEvaluation::AutoGranted {
        new_budget: merged,
        reason: if owner_approved {
            "owner-approved extension within parent ceilings and host headroom".to_string()
        } else {
            "automatic extension within sealed ceilings and host headroom".to_string()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;

    fn calm_host() -> HostResourceSnapshot {
        HostResourceSnapshot {
            memory: HostMemorySnapshot {
                total_bytes: 128 * GIB,
                available_bytes: 80 * GIB,
                swap_total_bytes: 16 * GIB,
                swap_free_bytes: 15 * GIB,
                psi_some: Pressure {
                    avg10: 0.2,
                    avg60: 0.1,
                    avg300: 0.05,
                    total: 100,
                },
                psi_full: Pressure::default(),
                psi_available: true,
            },
            cpu_total_milli: 32_000,
            cpu_available_milli: 24_000,
            cpu_psi_some: Pressure {
                avg10: 1.0,
                avg60: 0.5,
                avg300: 0.2,
                total: 50,
            },
            cpu_psi_full: Pressure::default(),
            cpu_psi_available: true,
            storage_total_bytes: 1000 * GIB,
            storage_available_bytes: 600 * GIB,
            storage_total_inodes: 10_000_000,
            storage_available_inodes: 8_000_000,
            io_psi_some: Pressure {
                avg10: 0.5,
                avg60: 0.3,
                avg300: 0.1,
                total: 20,
            },
            io_psi_full: Pressure::default(),
            io_psi_available: true,
        }
    }

    #[test]
    fn scope_paths_parse_and_hierarchy_works() {
        let proj = ResourceScope::project("alpha");
        let thread = ResourceScope::thread("alpha", "t-1");
        let task = ResourceScope::micro_task("alpha", "t-1", "k-9");

        assert_eq!(proj.path(), "project/alpha");
        assert_eq!(thread.path(), "project/alpha/thread/t-1");
        assert_eq!(task.path(), "project/alpha/thread/t-1/task/k-9");

        assert_eq!(ResourceScope::parse_path(&proj.path()).unwrap(), proj);
        assert_eq!(ResourceScope::parse_path(&thread.path()).unwrap(), thread);
        assert_eq!(ResourceScope::parse_path(&task.path()).unwrap(), task);

        assert_eq!(task.parent(), Some(thread.clone()));
        assert_eq!(thread.parent(), Some(proj.clone()));
        assert_eq!(proj.parent(), None);
        assert_eq!(task.ancestors(), vec![thread.clone(), proj.clone()]);

        assert!(thread.is_descendant_of(&proj));
        assert!(task.is_descendant_of(&thread));
        assert!(task.is_descendant_of(&proj));
        assert!(!proj.is_descendant_of(&thread));
        assert!(!task.is_descendant_of(&ResourceScope::project("beta")));

        assert!(ResourceScope::parse_path("project/a/bad/b").is_err());
        assert!(ResourceScope::parse_path("project/a*").is_err());
        assert!(ResourceScope::parse_path("project/").is_err());
    }

    #[test]
    fn child_within_parent_enforces_all_dimensions() {
        let proj = ResourceScope::project("p1");
        let thread = ResourceScope::thread("p1", "t1");
        let task = ResourceScope::micro_task("p1", "t1", "k1");

        let ceiling = ResourceBudget {
            cpu_milli: Some(8_000),
            cpu_weight: Some(500),
            memory_high_bytes: Some(12 * GIB),
            memory_max_bytes: Some(16 * GIB),
            swap_max_bytes: Some(GIB),
            storage_bytes: Some(50 * GIB),
            storage_inodes: Some(500_000),
            io_read_bps: Some(500 << 20),
            io_write_bps: Some(250 << 20),
            io_read_iops: Some(10_000),
            io_write_iops: Some(5_000),
            pressure: Some(PressureThresholds::conservative_default()),
        };
        let seal = ResourceSeal::sealed(ceiling.clone(), "owner-1", "project cap", Utc::now());

        let valid_child = ResourceBudget {
            cpu_milli: Some(4_000),
            memory_high_bytes: Some(6 * GIB),
            memory_max_bytes: Some(8 * GIB),
            storage_bytes: Some(20 * GIB),
            storage_inodes: Some(100_000),
            io_write_bps: Some(100 << 20),
            io_write_iops: Some(2_000),
            ..Default::default()
        };
        assert!(validate_child_within_parent(&thread, &valid_child, &proj, &seal).is_ok());
        assert!(validate_child_within_parent(&task, &valid_child, &proj, &seal).is_ok());

        // Exceeding storage_bytes fails closed.
        let mut over_storage = valid_child.clone();
        over_storage.storage_bytes = Some(60 * GIB);
        assert!(matches!(
            validate_child_within_parent(&thread, &over_storage, &proj, &seal),
            Err(ResourceSealError::CeilingExceeded { dimension, .. }) if dimension == "storage_bytes"
        ));

        // Exceeding io_write_iops fails closed.
        let mut over_iops = valid_child.clone();
        over_iops.io_write_iops = Some(6_000);
        assert!(matches!(
            validate_child_within_parent(&task, &over_iops, &proj, &seal),
            Err(ResourceSealError::CeilingExceeded { dimension, .. }) if dimension == "io_write_iops"
        ));

        // Exceeding CPU fails closed.
        let mut over_cpu = valid_child.clone();
        over_cpu.cpu_milli = Some(12_000);
        assert!(matches!(
            validate_child_within_parent(&thread, &over_cpu, &proj, &seal),
            Err(ResourceSealError::CeilingExceeded { dimension, .. }) if dimension == "cpu_milli"
        ));
    }

    #[test]
    fn extension_evaluation_checks_parent_seal_headroom_psi_and_owner_approval() {
        let proj = ResourceScope::project("p1");
        let thread = ResourceScope::thread("p1", "t1");
        let policy = ExtensionHeadroomPolicy::default();
        let host = calm_host();

        let parent_seal = ResourceSeal::sealed(
            ResourceBudget {
                cpu_milli: Some(8_000),
                memory_max_bytes: Some(16 * GIB),
                storage_bytes: Some(40 * GIB),
                ..Default::default()
            },
            "owner",
            "project seal",
            Utc::now(),
        );
        let current = ResourceBudget {
            cpu_milli: Some(2_000),
            memory_max_bytes: Some(4 * GIB),
            storage_bytes: Some(10 * GIB),
            ..Default::default()
        };
        let self_seal = ResourceSeal::sealed(
            ResourceBudget {
                cpu_milli: Some(4_000),
                memory_max_bytes: Some(8 * GIB),
                storage_bytes: Some(20 * GIB),
                ..Default::default()
            },
            "owner",
            "thread seal",
            Utc::now(),
        );

        // Within self seal + auto step + headroom -> AutoGranted.
        let ok_req = ResourceBudget {
            memory_max_bytes: Some(8 * GIB),
            storage_bytes: Some(20 * GIB),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &ok_req,
            Some(&self_seal),
            &[(proj.clone(), parent_seal.clone())],
            &host,
            &policy,
            false,
        );
        assert!(matches!(dec, ExtensionEvaluation::AutoGranted { .. }));

        // Exceeds self seal but within parent seal -> RequiresOwnerApproval when unapproved.
        let above_self = ResourceBudget {
            memory_max_bytes: Some(12 * GIB),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &above_self,
            Some(&self_seal),
            &[(proj.clone(), parent_seal.clone())],
            &host,
            &policy,
            false,
        );
        assert!(
            matches!(dec, ExtensionEvaluation::RequiresOwnerApproval { ref code, .. } if code == "scope_sealed")
        );

        // Same request with owner approval -> AutoGranted (within parent seal).
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &above_self,
            Some(&self_seal),
            &[(proj.clone(), parent_seal.clone())],
            &host,
            &policy,
            true,
        );
        assert!(matches!(dec, ExtensionEvaluation::AutoGranted { .. }));

        // Exceeds parent seal -> ALWAYS Denied even with owner_approved = true.
        let above_parent = ResourceBudget {
            memory_max_bytes: Some(20 * GIB),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &above_parent,
            Some(&self_seal),
            &[(proj.clone(), parent_seal.clone())],
            &host,
            &policy,
            true,
        );
        assert!(
            matches!(dec, ExtensionEvaluation::Denied { ref code, .. } if code == "parent_seal_exceeded")
        );

        // Elevated I/O PSI blocks storage extension.
        let mut stressed = host;
        stressed.io_psi_full.avg60 = 12.0;
        let storage_req = ResourceBudget {
            storage_bytes: Some(15 * GIB),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &storage_req,
            Some(&self_seal),
            &[(proj, parent_seal)],
            &stressed,
            &policy,
            false,
        );
        assert!(
            matches!(dec, ExtensionEvaluation::Denied { ref code, .. } if code == "host_io_psi_pressure")
        );
    }

    #[test]
    fn r7_within_ceiling_extension_does_not_reject_disjoint_seal_dimensions() {
        let now = Utc::now();
        let thread = ResourceScope::thread("proj-r7", "t-1");
        let current = ResourceBudget {
            memory_max_bytes: Some(2 * GIB),
            cpu_milli: Some(1_000),
            ..Default::default()
        };
        let self_seal = ResourceSeal::sealed(
            ResourceBudget {
                memory_high_bytes: Some(8 * GIB),
                ..Default::default()
            },
            "owner",
            "seal memory_high only",
            now,
        );
        let host = calm_host();
        let policy = ExtensionHeadroomPolicy::default();

        // Request stays inside the sealed ceiling (ceiling sets only memory_high_bytes).
        let cpu_bump = ResourceBudget {
            cpu_milli: Some(1_100),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &cpu_bump,
            Some(&self_seal),
            &[],
            &host,
            &policy,
            false,
        );
        assert!(matches!(dec, ExtensionEvaluation::AutoGranted { .. }));

        // Same request with owner_approved = true also succeeds.
        let cpu_bump_approved = ResourceBudget {
            cpu_milli: Some(1_200),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &cpu_bump_approved,
            Some(&self_seal),
            &[],
            &host,
            &policy,
            true,
        );
        assert!(matches!(dec, ExtensionEvaluation::AutoGranted { .. }));

        // Raising memory_high above the sealed memory_max (exceeding the ceiling) still fails.
        let seal_with_max = ResourceSeal::sealed(
            ResourceBudget {
                memory_max_bytes: Some(2 * GIB),
                ..Default::default()
            },
            "owner",
            "seal memory_max only",
            now,
        );
        let invalid_extend = ResourceBudget {
            memory_high_bytes: Some(8 * GIB),
            ..Default::default()
        };
        let dec = validate_extension_against_seal_and_headroom(
            &thread,
            &current,
            &invalid_extend,
            Some(&seal_with_max),
            &[],
            &host,
            &policy,
            true,
        );
        assert!(
            matches!(dec, ExtensionEvaluation::Denied { ref code, .. } if code == "invalid_budget")
        );
    }
}

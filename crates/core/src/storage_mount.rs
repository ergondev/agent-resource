use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

/// Current wire schema version for storage mount manifests, snapshot manifests, and repair events.
pub const STORAGE_MOUNT_CONTRACT_VERSION: u32 = 1;

/// Canonical Draft 2020-12 JSON Schema describing the Storage Mount Contract V1 wire types.
pub const STORAGE_MOUNT_V1_SCHEMA_JSON: &str =
    include_str!("../schemas/storage-mount-v1.schema.json");

/// Returns the canonical Draft 2020-12 JSON Schema for Storage Mount Contract V1.
pub fn storage_mount_v1_schema_json() -> &'static str {
    STORAGE_MOUNT_V1_SCHEMA_JSON
}

/// Canonical container mount point for persistent workspaces.
pub const CANONICAL_WORKSPACE_MOUNT: &str = "/workspace";
/// Canonical container mount point for ephemeral scratch storage.
pub const CANONICAL_SCRATCH_MOUNT: &str = "/scratch";
/// Canonical container mount point for shared rebuildable caches.
pub const CANONICAL_CACHE_MOUNT: &str = "/cache";
/// Canonical container mount point for published artefacts.
pub const CANONICAL_ARTEFACTS_MOUNT: &str = "/artefacts";

/// Default host directory root for managed XFS mount points.
pub const DEFAULT_HOST_MOUNT_ROOT: &str = "/var/lib/agent-resource/mounts";
/// Default host directory root for managed XFS snapshots.
pub const DEFAULT_HOST_SNAPSHOT_ROOT: &str = "/var/lib/agent-resource/snapshots";
/// Default marker filename written into ephemeral scratch roots.
pub const DEFAULT_SCRATCH_MARKER_FILENAME: &str = ".ephemeral-scratch.json";

/// Default host mount roots permitted by [`HostMountPolicy::default`].
pub const DEFAULT_ALLOWED_HOST_ROOTS: &[&str] = &["/mnt/agent-resource", "/var/lib/agent-resource"];

/// Maximum permitted length for identifier fields (`id`, `snapshot_id`, `volume_id`, `event_id`).
pub const MAX_STORAGE_ID_LEN: usize = 128;

/// Logical storage mount class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMountClass {
    Workspace,
    ScratchEphemeral,
    SharedCache,
    Artefacts,
    RelaySocket,
}

/// Requested read/write access mode for a mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountAccessMode {
    ReadWrite,
    ReadOnly,
}

/// Filesystem type for a mount specification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountFilesystem {
    Xfs,
    Tmpfs,
    Bind,
}

/// Underlying snapshot backend for an XFS volume snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XfsSnapshotBackend {
    XfsReflink,
    LvmThin,
}

/// Outcome recorded for an XFS repair evaluation or run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XfsRepairOutcome {
    SkippedSafetyGate,
    Repaired,
    Failed,
    DryRun,
}

/// Host-side policy bounding allowed mount roots and validation rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HostMountPolicy {
    pub allowed_host_roots: Vec<String>,
}

impl Default for HostMountPolicy {
    fn default() -> Self {
        Self {
            allowed_host_roots: DEFAULT_ALLOWED_HOST_ROOTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

impl HostMountPolicy {
    /// Creates a policy with the specified allowed host root directories.
    pub fn with_allowed_host_roots<I, S>(roots: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_host_roots: roots.into_iter().map(Into::into).collect(),
        }
    }
}

/// Specification for a single host-managed mount exposed into a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct HostXfsMountSpec {
    pub id: String,
    pub device_path: String,
    pub host_mount_path: String,
    pub container_mount_path: String,
    pub class: StorageMountClass,
    pub access: MountAccessMode,
    pub filesystem: MountFilesystem,
    pub mount_options: Vec<String>,
    pub ephemeral: bool,
    pub allow_live_snapshot: bool,
    pub allow_auto_repair: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_quota_id: Option<u32>,
}

/// Contract describing ephemeral scratch volatility, quotas, reclaim thresholds, and alternatives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EphemeralScratchContract {
    pub mount_path: String,
    pub env_vars: BTreeMap<String, String>,
    pub marker_filename: String,
    pub may_disappear_at_any_time: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reclaim_threshold_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soft_quota_pct: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    pub durable_targets: Vec<String>,
    pub volatile_notice: String,
}

impl Default for EphemeralScratchContract {
    fn default() -> Self {
        let mut env_vars = BTreeMap::new();
        env_vars.insert(
            "AGENT_SCRATCH_DIR".to_string(),
            CANONICAL_SCRATCH_MOUNT.to_string(),
        );
        env_vars.insert("AGENT_SCRATCH_EPHEMERAL".to_string(), "1".to_string());
        Self {
            mount_path: CANONICAL_SCRATCH_MOUNT.to_string(),
            env_vars,
            marker_filename: DEFAULT_SCRATCH_MARKER_FILENAME.to_string(),
            may_disappear_at_any_time: true,
            quota_bytes: None,
            reclaim_threshold_pct: Some(75),
            soft_quota_pct: Some(80),
            ttl_seconds: None,
            durable_targets: vec![
                CANONICAL_WORKSPACE_MOUNT.to_string(),
                CANONICAL_ARTEFACTS_MOUNT.to_string(),
            ],
            volatile_notice:
                "Ephemeral scratch storage may be reclaimed or wiped at any time. Store durable outputs under workspace or artefacts."
                    .to_string(),
        }
    }
}

/// Canonical V1 manifest of host-managed storage mounts and ephemeral scratch policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StorageMountManifestV1 {
    pub schema_version: u32,
    pub mounts: Vec<HostXfsMountSpec>,
    pub scratch: EphemeralScratchContract,
    pub snapshot_root: String,
}

/// Manifest describing a point-in-time XFS snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct XfsSnapshotManifestV1 {
    pub schema_version: u32,
    pub snapshot_id: String,
    pub volume_id: String,
    pub source_mount_path: String,
    pub snapshot_path: String,
    pub backend: XfsSnapshotBackend,
    pub created_at_rfc3339: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_manifest: Option<String>,
    pub size_bytes: u64,
    pub clean_freeze: bool,
}

/// Audit event emitted for an XFS repair evaluation or attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct XfsRepairEventV1 {
    pub schema_version: u32,
    pub event_id: String,
    pub volume_id: String,
    pub device_path: String,
    pub mount_path: String,
    pub detected_reason: String,
    pub outcome: XfsRepairOutcome,
    pub started_at_rfc3339: String,
    pub finished_at_rfc3339: String,
    pub duration_ms: u64,
    pub details: String,
}

/// Validation errors returned by `storage_mount` validators.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageMountValidationError {
    #[error("unsupported storage mount schema_version {got} (expected {expected})")]
    UnsupportedSchemaVersion { expected: u32, got: u32 },
    #[error("invalid identifier for {field}: {value:?}")]
    InvalidIdentifier { field: &'static str, value: String },
    #[error("invalid path for {field}: {detail}")]
    InvalidPath { field: &'static str, detail: String },
    #[error("protected mount target for {field}: {path:?}")]
    ProtectedMountTarget { field: &'static str, path: String },
    #[error("host path {path:?} for {field} is outside allowed_host_roots")]
    HostPathOutsideAllowedRoots { field: &'static str, path: String },
    #[error("duplicate mount id {id:?}")]
    DuplicateMountId { id: String },
    #[error("colliding {field} {path:?}")]
    CollidingMountPath { field: &'static str, path: String },
    #[error("invalid mount option {option:?} for filesystem {filesystem:?}: {detail}")]
    InvalidMountOption {
        option: String,
        filesystem: MountFilesystem,
        detail: String,
    },
    #[error("ephemeral scratch contract violation: {detail}")]
    ScratchContractViolation { detail: String },
    #[error("invalid field {field}: {detail}")]
    InvalidField { field: &'static str, detail: String },
}

/// Returns `true` iff `id` matches `^[A-Za-z0-9._-]{1,128}$`.
pub fn is_valid_storage_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_STORAGE_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Returns `true` iff `name` is a single safe filename with no separators, traversal, or control chars.
pub fn is_valid_marker_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
}

/// Validates that `raw` is a clean absolute POSIX path without `..`, NUL, or control characters.
pub fn validate_safe_absolute_path(
    field: &'static str,
    raw: &str,
) -> Result<String, StorageMountValidationError> {
    if raw.is_empty() {
        return Err(StorageMountValidationError::InvalidPath {
            field,
            detail: "path must not be empty".to_string(),
        });
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(StorageMountValidationError::InvalidPath {
            field,
            detail: "path contains control character or newline".to_string(),
        });
    }
    if !raw.starts_with('/') {
        return Err(StorageMountValidationError::InvalidPath {
            field,
            detail: format!("path must be absolute: {raw:?}"),
        });
    }
    let path = Path::new(raw);
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(StorageMountValidationError::InvalidPath {
                field,
                detail: format!("path must not contain '..' traversal: {raw:?}"),
            });
        }
    }
    Ok(normalize_absolute_path(raw))
}

/// Normalizes redundant slashes and trailing slashes (preserving root `/`) without resolving symlinks.
pub fn normalize_absolute_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn is_equal_or_under(path: &str, root: &str) -> bool {
    let norm_path = normalize_absolute_path(path);
    let norm_root = normalize_absolute_path(root);
    if norm_root == "/" {
        return true;
    }
    norm_path == norm_root
        || norm_path
            .strip_prefix(&norm_root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_strictly_under(path: &str, root: &str) -> bool {
    let norm_path = normalize_absolute_path(path);
    let norm_root = normalize_absolute_path(root);
    norm_path
        .strip_prefix(&norm_root)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Ensures `path` is not a protected system mount target for `class`.
pub fn validate_mount_target_not_protected(
    field: &'static str,
    raw_path: &str,
    class: StorageMountClass,
) -> Result<String, StorageMountValidationError> {
    let path = validate_safe_absolute_path(field, raw_path)?;

    if path == "/" || path == "/run" || path == "/var/run" {
        return Err(StorageMountValidationError::ProtectedMountTarget { field, path });
    }
    for always_blocked in ["/proc", "/sys", "/dev", "/etc"] {
        if is_equal_or_under(&path, always_blocked) {
            return Err(StorageMountValidationError::ProtectedMountTarget { field, path });
        }
    }
    if is_strictly_under(&path, "/run") && class != StorageMountClass::RelaySocket {
        return Err(StorageMountValidationError::ProtectedMountTarget { field, path });
    }
    if is_strictly_under(&path, "/var/run") && class != StorageMountClass::RelaySocket {
        return Err(StorageMountValidationError::ProtectedMountTarget { field, path });
    }

    Ok(path)
}

/// Ensures `path` is under at least one root in `policy.allowed_host_roots`.
pub fn validate_host_path_allowed(
    field: &'static str,
    raw_path: &str,
    policy: &HostMountPolicy,
) -> Result<String, StorageMountValidationError> {
    let path = validate_safe_absolute_path(field, raw_path)?;
    if policy.allowed_host_roots.is_empty() {
        return Err(StorageMountValidationError::HostPathOutsideAllowedRoots { field, path });
    }
    let allowed = policy.allowed_host_roots.iter().any(|root| {
        if let Ok(norm_root) = validate_safe_absolute_path("allowed_host_roots", root) {
            is_equal_or_under(&path, &norm_root)
        } else {
            false
        }
    });
    if !allowed {
        return Err(StorageMountValidationError::HostPathOutsideAllowedRoots { field, path });
    }
    Ok(path)
}

fn is_valid_size_value(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    let digits = val
        .strip_suffix(['k', 'K', 'm', 'M', 'g', 'G', 't', 'T'])
        .unwrap_or(val);
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_valid_octal_mode(val: &str) -> bool {
    (3..=4).contains(&val.len()) && val.bytes().all(|b| (b'0'..=b'7').contains(&b))
}

/// Validates a single mount option against the explicit safe allowlist for `filesystem`.
pub fn validate_mount_option(
    option: &str,
    filesystem: MountFilesystem,
) -> Result<(), StorageMountValidationError> {
    if option.is_empty() {
        return Err(StorageMountValidationError::InvalidMountOption {
            option: option.to_string(),
            filesystem,
            detail: "mount option must not be empty".to_string(),
        });
    }
    if option
        .chars()
        .any(|c| c.is_whitespace() || c == ',' || c.is_control())
        || !option
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'=')
    {
        return Err(StorageMountValidationError::InvalidMountOption {
            option: option.to_string(),
            filesystem,
            detail: "contains forbidden characters".to_string(),
        });
    }

    let simple_allowed = matches!(
        option,
        "noatime"
            | "nodiratime"
            | "nodev"
            | "nosuid"
            | "noexec"
            | "ro"
            | "rw"
            | "pquota"
            | "prjquota"
            | "uquota"
            | "gquota"
            | "discard"
    );
    if simple_allowed {
        return Ok(());
    }

    if let Some((key, val)) = option.split_once('=') {
        match key {
            "logbufs" => {
                if let Ok(n) = val.parse::<u8>()
                    && (2..=8).contains(&n)
                {
                    return Ok(());
                }
                return Err(StorageMountValidationError::InvalidMountOption {
                    option: option.to_string(),
                    filesystem,
                    detail: "logbufs must be an integer between 2 and 8".to_string(),
                });
            }
            "logbsize" => {
                if matches!(val, "32k" | "64k" | "128k" | "256k") {
                    return Ok(());
                }
                return Err(StorageMountValidationError::InvalidMountOption {
                    option: option.to_string(),
                    filesystem,
                    detail: "logbsize must be one of 32k, 64k, 128k, 256k".to_string(),
                });
            }
            "allocsize" => {
                if is_valid_size_value(val) {
                    return Ok(());
                }
                return Err(StorageMountValidationError::InvalidMountOption {
                    option: option.to_string(),
                    filesystem,
                    detail: "allocsize must be a valid size (e.g. 64m)".to_string(),
                });
            }
            "size" => {
                if filesystem != MountFilesystem::Tmpfs {
                    return Err(StorageMountValidationError::InvalidMountOption {
                        option: option.to_string(),
                        filesystem,
                        detail: "size option is only allowed for tmpfs".to_string(),
                    });
                }
                if is_valid_size_value(val) {
                    return Ok(());
                }
                return Err(StorageMountValidationError::InvalidMountOption {
                    option: option.to_string(),
                    filesystem,
                    detail: "size must be a valid tmpfs size (e.g. 512m, 2g)".to_string(),
                });
            }
            "mode" => {
                if filesystem != MountFilesystem::Tmpfs {
                    return Err(StorageMountValidationError::InvalidMountOption {
                        option: option.to_string(),
                        filesystem,
                        detail: "mode option is only allowed for tmpfs".to_string(),
                    });
                }
                if is_valid_octal_mode(val) {
                    return Ok(());
                }
                return Err(StorageMountValidationError::InvalidMountOption {
                    option: option.to_string(),
                    filesystem,
                    detail: "mode must be a 3 or 4 digit octal string (e.g. 0755)".to_string(),
                });
            }
            _ => {}
        }
    }

    Err(StorageMountValidationError::InvalidMountOption {
        option: option.to_string(),
        filesystem,
        detail: "option is not in the allowlist".to_string(),
    })
}

impl HostXfsMountSpec {
    /// Validates this mount specification against `policy`.
    pub fn validate(&self, policy: &HostMountPolicy) -> Result<(), StorageMountValidationError> {
        if !is_valid_storage_id(&self.id) {
            return Err(StorageMountValidationError::InvalidIdentifier {
                field: "id",
                value: self.id.clone(),
            });
        }
        validate_safe_absolute_path("device_path", &self.device_path)?;
        let host_path =
            validate_host_path_allowed("host_mount_path", &self.host_mount_path, policy)?;
        validate_mount_target_not_protected("host_mount_path", &host_path, self.class)?;
        validate_mount_target_not_protected(
            "container_mount_path",
            &self.container_mount_path,
            self.class,
        )?;
        for opt in &self.mount_options {
            validate_mount_option(opt, self.filesystem)?;
        }
        if self.class == StorageMountClass::ScratchEphemeral {
            if !self.ephemeral {
                return Err(StorageMountValidationError::ScratchContractViolation {
                    detail: format!(
                        "scratch_ephemeral mount {:?} must set ephemeral=true",
                        self.id
                    ),
                });
            }
            if self.allow_live_snapshot {
                return Err(StorageMountValidationError::ScratchContractViolation {
                    detail: format!(
                        "scratch_ephemeral mount {:?} must set allow_live_snapshot=false",
                        self.id
                    ),
                });
            }
        }
        Ok(())
    }
}

impl EphemeralScratchContract {
    /// Validates the ephemeral scratch contract invariants.
    pub fn validate(&self) -> Result<(), StorageMountValidationError> {
        validate_mount_target_not_protected(
            "scratch.mount_path",
            &self.mount_path,
            StorageMountClass::ScratchEphemeral,
        )?;
        if !is_valid_marker_filename(&self.marker_filename) {
            return Err(StorageMountValidationError::InvalidField {
                field: "scratch.marker_filename",
                detail: format!("invalid marker filename {:?}", self.marker_filename),
            });
        }
        if !self.may_disappear_at_any_time {
            return Err(StorageMountValidationError::ScratchContractViolation {
                detail: "may_disappear_at_any_time must be true".to_string(),
            });
        }
        if let Some(pct) = self.reclaim_threshold_pct
            && !(1..=100).contains(&pct)
        {
            return Err(StorageMountValidationError::ScratchContractViolation {
                detail: format!("reclaim_threshold_pct {pct} must be in 1..=100"),
            });
        }
        if let Some(pct) = self.soft_quota_pct
            && !(1..=100).contains(&pct)
        {
            return Err(StorageMountValidationError::ScratchContractViolation {
                detail: format!("soft_quota_pct {pct} must be in 1..=100"),
            });
        }
        if let (Some(reclaim), Some(soft)) = (self.reclaim_threshold_pct, self.soft_quota_pct)
            && reclaim > soft
        {
            return Err(StorageMountValidationError::ScratchContractViolation {
                detail: format!(
                    "reclaim_threshold_pct ({reclaim}) must be <= soft_quota_pct ({soft})"
                ),
            });
        }
        if self.volatile_notice.trim().is_empty() {
            return Err(StorageMountValidationError::ScratchContractViolation {
                detail: "volatile_notice must not be empty".to_string(),
            });
        }
        for (k, v) in &self.env_vars {
            if k.is_empty() || k.chars().any(|c| c.is_control() || c == '=') {
                return Err(StorageMountValidationError::InvalidField {
                    field: "scratch.env_vars",
                    detail: format!("invalid env var name {k:?}"),
                });
            }
            if v.chars().any(|c| c.is_control()) {
                return Err(StorageMountValidationError::InvalidField {
                    field: "scratch.env_vars",
                    detail: format!("env var {k:?} value contains control character"),
                });
            }
        }
        for target in &self.durable_targets {
            validate_safe_absolute_path("scratch.durable_targets", target)?;
        }
        Ok(())
    }
}

impl StorageMountManifestV1 {
    /// Validates the entire storage mount manifest against `policy`.
    pub fn validate(&self, policy: &HostMountPolicy) -> Result<(), StorageMountValidationError> {
        if self.schema_version != STORAGE_MOUNT_CONTRACT_VERSION {
            return Err(StorageMountValidationError::UnsupportedSchemaVersion {
                expected: STORAGE_MOUNT_CONTRACT_VERSION,
                got: self.schema_version,
            });
        }
        validate_host_path_allowed("snapshot_root", &self.snapshot_root, policy)?;
        self.scratch.validate()?;

        let mut seen_ids = BTreeSet::new();
        let mut seen_host_paths = BTreeSet::new();
        let mut seen_container_paths = BTreeSet::new();

        for mount in &self.mounts {
            mount.validate(policy)?;
            if !seen_ids.insert(mount.id.clone()) {
                return Err(StorageMountValidationError::DuplicateMountId {
                    id: mount.id.clone(),
                });
            }
            let norm_host = normalize_absolute_path(&mount.host_mount_path);
            if !seen_host_paths.insert(norm_host.clone()) {
                return Err(StorageMountValidationError::CollidingMountPath {
                    field: "host_mount_path",
                    path: norm_host,
                });
            }
            let norm_container = normalize_absolute_path(&mount.container_mount_path);
            if !seen_container_paths.insert(norm_container.clone()) {
                return Err(StorageMountValidationError::CollidingMountPath {
                    field: "container_mount_path",
                    path: norm_container,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_manifest() -> StorageMountManifestV1 {
        StorageMountManifestV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            mounts: vec![
                HostXfsMountSpec {
                    id: "workspace-main".to_string(),
                    device_path: "/dev/disk/by-id/nvme-workspace".to_string(),
                    host_mount_path: "/var/lib/agent-resource/mounts/workspace".to_string(),
                    container_mount_path: CANONICAL_WORKSPACE_MOUNT.to_string(),
                    class: StorageMountClass::Workspace,
                    access: MountAccessMode::ReadWrite,
                    filesystem: MountFilesystem::Xfs,
                    mount_options: vec![
                        "noatime".to_string(),
                        "nodev".to_string(),
                        "nosuid".to_string(),
                        "pquota".to_string(),
                        "logbufs=8".to_string(),
                        "logbsize=256k".to_string(),
                        "allocsize=64m".to_string(),
                    ],
                    ephemeral: false,
                    allow_live_snapshot: true,
                    allow_auto_repair: false,
                    project_quota_id: Some(100),
                },
                HostXfsMountSpec {
                    id: "scratch-fast".to_string(),
                    device_path: "/dev/disk/by-id/nvme-scratch".to_string(),
                    host_mount_path: "/var/lib/agent-resource/mounts/scratch".to_string(),
                    container_mount_path: CANONICAL_SCRATCH_MOUNT.to_string(),
                    class: StorageMountClass::ScratchEphemeral,
                    access: MountAccessMode::ReadWrite,
                    filesystem: MountFilesystem::Tmpfs,
                    mount_options: vec![
                        "noatime".to_string(),
                        "size=4g".to_string(),
                        "mode=0755".to_string(),
                    ],
                    ephemeral: true,
                    allow_live_snapshot: false,
                    allow_auto_repair: false,
                    project_quota_id: None,
                },
            ],
            scratch: EphemeralScratchContract {
                quota_bytes: Some(4 * 1024 * 1024 * 1024),
                ttl_seconds: Some(3600),
                ..EphemeralScratchContract::default()
            },
            snapshot_root: DEFAULT_HOST_SNAPSHOT_ROOT.to_string(),
        }
    }

    fn sample_snapshot() -> XfsSnapshotManifestV1 {
        XfsSnapshotManifestV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            snapshot_id: "snap-001".to_string(),
            volume_id: "workspace-main".to_string(),
            source_mount_path: "/var/lib/agent-resource/mounts/workspace".to_string(),
            snapshot_path: "/var/lib/agent-resource/snapshots/snap-001".to_string(),
            backend: XfsSnapshotBackend::XfsReflink,
            created_at_rfc3339: "2026-12-27T12:00:00Z".to_string(),
            parent_snapshot_id: Some("snap-000".to_string()),
            sha256_manifest: Some("a".repeat(64)),
            size_bytes: 1024 * 1024,
            clean_freeze: true,
        }
    }

    fn sample_repair_event() -> XfsRepairEventV1 {
        XfsRepairEventV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            event_id: "repair-001".to_string(),
            volume_id: "workspace-main".to_string(),
            device_path: "/dev/disk/by-id/nvme-workspace".to_string(),
            mount_path: "/var/lib/agent-resource/mounts/workspace".to_string(),
            detected_reason: "dirty_log".to_string(),
            outcome: XfsRepairOutcome::DryRun,
            started_at_rfc3339: "2026-12-27T12:00:00Z".to_string(),
            finished_at_rfc3339: "2026-12-27T12:00:05Z".to_string(),
            duration_ms: 5000,
            details: "dry run check completed".to_string(),
        }
    }

    #[test]
    fn storage_mount_v1_schema_root_copy_matches_crate_embedded_schema() {
        let root_schema = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../schemas/storage-mount-v1.schema.json"),
        )
        .expect("root schemas/storage-mount-v1.schema.json must exist");
        assert_eq!(
            root_schema, STORAGE_MOUNT_V1_SCHEMA_JSON,
            "root schemas/storage-mount-v1.schema.json drifted from crates/core/schemas/storage-mount-v1.schema.json"
        );
    }

    #[test]
    fn storage_mount_v1_schema_validates_all_contract_types() {
        let schema: serde_json::Value =
            serde_json::from_str(storage_mount_v1_schema_json()).expect("schema JSON must parse");
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile as Draft 2020-12");

        for val in [
            serde_json::to_value(sample_manifest()).unwrap(),
            serde_json::to_value(sample_snapshot()).unwrap(),
            serde_json::to_value(sample_repair_event()).unwrap(),
        ] {
            assert!(
                validator.is_valid(&val),
                "valid document rejected: {:?}",
                validator.iter_errors(&val).collect::<Vec<_>>()
            );
        }

        // Reject traversal, relative paths, and trailing newlines in schema.
        let mut bad_path = serde_json::to_value(sample_manifest()).unwrap();
        bad_path["snapshot_root"] = json!("/var/lib/agent-resource/../etc");
        assert!(!validator.is_valid(&bad_path));

        bad_path["snapshot_root"] = json!("relative/path");
        assert!(!validator.is_valid(&bad_path));

        bad_path["snapshot_root"] = json!("/var/lib/agent-resource/snapshots\n");
        assert!(!validator.is_valid(&bad_path));

        // Reject may_disappear_at_any_time = false.
        let mut bad_scratch = serde_json::to_value(sample_manifest()).unwrap();
        bad_scratch["scratch"]["may_disappear_at_any_time"] = json!(false);
        assert!(!validator.is_valid(&bad_scratch));

        // Reject unknown properties.
        let mut unknown = serde_json::to_value(sample_snapshot()).unwrap();
        unknown["extra_field"] = json!(true);
        assert!(!validator.is_valid(&unknown));

        // Reject invalid date-time.
        let mut bad_time = serde_json::to_value(sample_repair_event()).unwrap();
        bad_time["started_at_rfc3339"] = json!("not-a-timestamp");
        assert!(!validator.is_valid(&bad_time));
    }

    #[test]
    fn manifest_validation_enforces_security_and_policy_invariants() {
        let policy = HostMountPolicy::default();
        let valid = sample_manifest();
        assert!(valid.validate(&policy).is_ok());

        // Wrong schema version.
        let mut m = valid.clone();
        m.schema_version = 2;
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::UnsupportedSchemaVersion {
                expected: 1,
                got: 2
            })
        ));

        // Host path outside allowed roots.
        let mut m = valid.clone();
        m.mounts[0].host_mount_path = "/opt/other/workspace".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::HostPathOutsideAllowedRoots { .. })
        ));

        // Protected container target.
        for bad_target in ["/", "/proc/1", "/sys/fs", "/dev/shm", "/etc/foo", "/run"] {
            let mut m = valid.clone();
            m.mounts[0].container_mount_path = bad_target.to_string();
            assert!(
                matches!(
                    m.validate(&policy),
                    Err(StorageMountValidationError::ProtectedMountTarget { .. })
                ),
                "expected protected target rejection for {bad_target}"
            );
        }

        // /run/<subdir> allowed only for RelaySocket.
        let mut m = valid.clone();
        m.mounts[0].container_mount_path = "/run/relay".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ProtectedMountTarget { .. })
        ));
        m.mounts[0].class = StorageMountClass::RelaySocket;
        assert!(m.validate(&policy).is_ok());

        // Duplicate IDs and colliding paths.
        let mut m = valid.clone();
        m.mounts[1].id = m.mounts[0].id.clone();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::DuplicateMountId { .. })
        ));

        let mut m = valid.clone();
        m.mounts[1].host_mount_path = m.mounts[0].host_mount_path.clone();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "host_mount_path",
                ..
            })
        ));

        let mut m = valid.clone();
        m.mounts[1].container_mount_path = format!("{}/", m.mounts[0].container_mount_path);
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "container_mount_path",
                ..
            })
        ));

        // Scratch ephemeral invariants.
        let mut m = valid.clone();
        m.mounts[1].ephemeral = false;
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ScratchContractViolation { .. })
        ));

        let mut m = valid.clone();
        m.mounts[1].allow_live_snapshot = true;
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ScratchContractViolation { .. })
        ));

        let mut m = valid.clone();
        m.scratch.may_disappear_at_any_time = false;
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ScratchContractViolation { .. })
        ));

        let mut m = valid.clone();
        m.scratch.reclaim_threshold_pct = Some(90);
        m.scratch.soft_quota_pct = Some(80);
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ScratchContractViolation { .. })
        ));

        // Unsafe mount options rejected.
        for bad_opt in [
            "rw,exec",
            "noatime;id",
            "unknown_opt",
            "logbufs=99",
            "logbsize=12k",
            "size=1g", // disallowed on xfs
            "mode=0755",
        ] {
            let mut m = valid.clone();
            m.mounts[0].mount_options.push(bad_opt.to_string());
            assert!(
                matches!(
                    m.validate(&policy),
                    Err(StorageMountValidationError::InvalidMountOption { .. })
                ),
                "expected invalid mount option rejection for {bad_opt}"
            );
        }
    }
}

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
/// Canonical container mount prefix for external mounts (`/external/{mount_id}`).
pub const CANONICAL_EXTERNAL_MOUNT_PREFIX: &str = "/external";

/// Reserved environment variable prefixes for external mounts.
pub const EXTERNAL_MOUNT_RESERVED_ENV_PREFIXES: &[&str] = &["FILEDECK_", "AGENT_DEPOT_EXTERNAL_"];

/// Default host directory root for managed XFS mount points.
pub const DEFAULT_HOST_MOUNT_ROOT: &str = "/var/lib/agent-resource/mounts";
/// Default host directory root for managed XFS snapshots.
pub const DEFAULT_HOST_SNAPSHOT_ROOT: &str = "/var/lib/agent-resource/snapshots";
/// Default marker filename written into ephemeral scratch roots.
pub const DEFAULT_SCRATCH_MARKER_FILENAME: &str = ".ephemeral-scratch.json";

/// Default host mount roots permitted by [`HostMountPolicy::default`].
pub const DEFAULT_ALLOWED_HOST_ROOTS: &[&str] = &["/mnt/agent-resource", "/var/lib/agent-resource"];

/// Default device path prefixes permitted by [`HostMountPolicy::default`].
pub const DEFAULT_ALLOWED_DEVICE_PREFIXES: &[&str] = &["/dev/"];

/// Pseudo-filesystem subtrees under `/dev/` that must never be used as block device paths.
pub const BLOCKED_DEVICE_SUBTREES: &[&str] = &[
    "/dev/shm",
    "/dev/pts",
    "/dev/fd",
    "/dev/mqueue",
    "/dev/hugepages",
];

/// System directories that must never be mounted over or unmounted.
pub const PROTECTED_SYSTEM_PATHS: &[&str] = &[
    "/proc", "/sys", "/dev", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/root",
];

/// Maximum permitted length for identifier fields (`id`, `snapshot_id`, `volume_id`, `event_id`).
pub const MAX_STORAGE_ID_LEN: usize = 128;

/// Maximum permitted length for external mount IDs (`/external/{mount_id}`), aligned with `agent-depot`'s `external-mounts-v1`.
pub const MAX_EXTERNAL_MOUNT_ID_LEN: usize = 64;

/// Maximum permitted length for `marker_filename` (leaves headroom for `.tmp.<nonce>` < 255).
pub const MAX_MARKER_FILENAME_LEN: usize = 128;

/// Maximum permitted length for a single mount option token.
pub const MAX_MOUNT_OPTION_LEN: usize = 64;

/// Maximum permitted numeric byte size for `size=` and `allocsize=` mount options (16 TiB).
pub const MAX_MOUNT_SIZE_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;

/// Dangerous loader/runtime environment variable names rejected in scratch contracts.
pub const FORBIDDEN_SCRATCH_ENV_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG",
    "GLIBC_TUNABLES",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "NODE_OPTIONS",
    "GIT_SSH_COMMAND",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTC_WRAPPER",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PROMPT_COMMAND",
    "CDPATH",
    "PATH",
    "GCONV_PATH",
    "LOCPATH",
    "HOSTALIASES",
];

fn default_allowed_device_prefixes() -> Vec<String> {
    DEFAULT_ALLOWED_DEVICE_PREFIXES
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Logical storage mount class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageMountClass {
    Workspace,
    ScratchEphemeral,
    SharedCache,
    Artefacts,
    RelaySocket,
    External,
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct HostMountPolicy {
    pub allowed_host_roots: Vec<String>,
    #[serde(default = "default_allowed_device_prefixes")]
    pub allowed_device_prefixes: Vec<String>,
}

impl Default for HostMountPolicy {
    fn default() -> Self {
        Self {
            allowed_host_roots: DEFAULT_ALLOWED_HOST_ROOTS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            allowed_device_prefixes: default_allowed_device_prefixes(),
        }
    }
}

impl HostMountPolicy {
    /// Creates a policy with the specified allowed host root directories and default device prefixes.
    pub fn with_allowed_host_roots<I, S>(roots: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allowed_host_roots: roots.into_iter().map(Into::into).collect(),
            allowed_device_prefixes: default_allowed_device_prefixes(),
        }
    }

    /// Overrides the allowed device path prefixes for this policy.
    pub fn with_allowed_device_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.allowed_device_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }
}

/// Specification for a single host-managed mount exposed into a workload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct StorageMountManifestV1 {
    pub schema_version: u32,
    pub mounts: Vec<HostXfsMountSpec>,
    pub scratch: EphemeralScratchContract,
    pub snapshot_root: String,
}

/// Manifest describing a point-in-time XFS snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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

/// Returns `true` iff `id` matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`.
pub fn is_valid_storage_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_STORAGE_ID_LEN
        && bytes[0].is_ascii_alphanumeric()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
}

/// Returns `true` iff `id` matches `^[a-z0-9][a-z0-9._-]{0,63}$` (aligned with `agent-depot`'s `external-mounts-v1`).
pub fn is_valid_external_mount_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_EXTERNAL_MOUNT_ID_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes[1..].iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-' || *b == b'.'
        })
}

/// Returns `true` iff `name` matches ASCII-only `^[A-Za-z0-9._-]{1,128}$` (excluding `.` and `..`).
pub fn is_valid_marker_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MARKER_FILENAME_LEN
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

/// Returns `true` iff `name` matches strict POSIX env var syntax `^[A-Z_][A-Z0-9_]{0,63}$`.
pub fn is_valid_env_var_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_uppercase() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
}

/// Returns `true` iff `name` is a forbidden loader/runtime environment variable.
pub fn is_forbidden_scratch_env_var(name: &str) -> bool {
    FORBIDDEN_SCRATCH_ENV_VARS.contains(&name)
        || name.starts_with("LD_")
        || name.starts_with("DYLD_")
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

pub(crate) fn is_equal_or_under(path: &str, root: &str) -> bool {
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
    if norm_root == "/" {
        return norm_path != "/";
    }
    norm_path
        .strip_prefix(&norm_root)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Validates that `path` is a canonical external mount path `/external/{mount_id}`.
///
/// Requires `mount_id` to be 1..=64 ASCII characters matching `^[a-z0-9][a-z0-9._-]*$`
/// (aligned with `agent-depot`'s `external-mounts-v1`), with no trailing slash, extra path
/// segments, or control characters.
pub fn validate_external_mount_path(path: &str) -> Result<String, StorageMountValidationError> {
    if path.is_empty() {
        return Err(StorageMountValidationError::InvalidPath {
            field: "container_mount_path",
            detail: "external mount path must not be empty".to_string(),
        });
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(StorageMountValidationError::InvalidPath {
            field: "container_mount_path",
            detail: "external mount path contains control character or newline".to_string(),
        });
    }
    let Some(rest) = path.strip_prefix("/external/") else {
        return Err(StorageMountValidationError::InvalidPath {
            field: "container_mount_path",
            detail: format!(
                "external mount path must start with '{CANONICAL_EXTERNAL_MOUNT_PREFIX}/': {path:?}"
            ),
        });
    };
    if rest.is_empty() {
        return Err(StorageMountValidationError::InvalidPath {
            field: "container_mount_path",
            detail: format!("external mount path is missing mount_id: {path:?}"),
        });
    }
    if rest.contains('/') {
        return Err(StorageMountValidationError::InvalidPath {
            field: "container_mount_path",
            detail: format!(
                "external mount path must not contain trailing slash or extra segments: {path:?}"
            ),
        });
    }
    if !is_valid_external_mount_id(rest) {
        return Err(StorageMountValidationError::InvalidPath {
            field: "container_mount_path",
            detail: format!(
                "external mount_id must be 1..={MAX_EXTERNAL_MOUNT_ID_LEN} ASCII chars matching ^[a-z0-9][a-z0-9._-]*$: {rest:?}"
            ),
        });
    }
    Ok(format!("{CANONICAL_EXTERNAL_MOUNT_PREFIX}/{rest}"))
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
    for always_blocked in PROTECTED_SYSTEM_PATHS {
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

/// Ensures `raw_path` is strictly beneath at least one root in `policy.allowed_host_roots`.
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
            is_strictly_under(&path, &norm_root)
        } else {
            false
        }
    });
    if !allowed {
        return Err(StorageMountValidationError::HostPathOutsideAllowedRoots { field, path });
    }
    Ok(path)
}

/// Ensures `raw_path` is strictly beneath an allowed device prefix and not in a pseudo-fs subtree.
pub fn validate_device_path_allowed(
    field: &'static str,
    raw_path: &str,
    policy: &HostMountPolicy,
) -> Result<String, StorageMountValidationError> {
    let path = validate_safe_absolute_path(field, raw_path)?;
    if path == "/dev" {
        return Err(StorageMountValidationError::ProtectedMountTarget { field, path });
    }
    for blocked in BLOCKED_DEVICE_SUBTREES {
        if is_equal_or_under(&path, blocked) {
            return Err(StorageMountValidationError::ProtectedMountTarget { field, path });
        }
    }
    if policy.allowed_device_prefixes.is_empty() {
        return Err(StorageMountValidationError::InvalidPath {
            field,
            detail: format!("device path {path:?} is not allowed (empty allowed_device_prefixes)"),
        });
    }
    let allowed = policy.allowed_device_prefixes.iter().any(|prefix| {
        if let Ok(norm_prefix) = validate_safe_absolute_path("allowed_device_prefixes", prefix) {
            is_strictly_under(&path, &norm_prefix)
        } else {
            false
        }
    });
    if !allowed {
        return Err(StorageMountValidationError::InvalidPath {
            field,
            detail: format!("device path {path:?} is outside allowed_device_prefixes"),
        });
    }
    Ok(path)
}

fn is_valid_size_value(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    let (digits, mult): (&str, u64) = match val.as_bytes().last().copied() {
        Some(b'k' | b'K') => (&val[..val.len() - 1], 1024),
        Some(b'm' | b'M') => (&val[..val.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&val[..val.len() - 1], 1024 * 1024 * 1024),
        Some(b't' | b'T') => (&val[..val.len() - 1], 1024 * 1024 * 1024 * 1024),
        _ => (val, 1),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(num) = digits.parse::<u64>() else {
        return false;
    };
    let Some(bytes) = num.checked_mul(mult) else {
        return false;
    };
    bytes > 0 && bytes <= MAX_MOUNT_SIZE_BYTES
}

fn is_valid_octal_mode(val: &str) -> bool {
    if !((3..=4).contains(&val.len()) && val.bytes().all(|b| (b'0'..=b'7').contains(&b))) {
        return false;
    }
    // Reject setuid, setgid, and sticky bits (4-digit modes must start with '0').
    if val.len() == 4 && !val.starts_with('0') {
        return false;
    }
    true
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
    if option.len() > MAX_MOUNT_OPTION_LEN {
        return Err(StorageMountValidationError::InvalidMountOption {
            option: option.to_string(),
            filesystem,
            detail: format!("mount option exceeds maximum length of {MAX_MOUNT_OPTION_LEN} bytes"),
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
        validate_device_path_allowed("device_path", &self.device_path, policy)?;
        let host_path =
            validate_host_path_allowed("host_mount_path", &self.host_mount_path, policy)?;
        validate_mount_target_not_protected("host_mount_path", &host_path, self.class)?;
        if self.class == StorageMountClass::External {
            validate_external_mount_path(&self.container_mount_path)?;
        } else {
            let norm_container = normalize_absolute_path(&self.container_mount_path);
            if is_equal_or_under(&norm_container, CANONICAL_EXTERNAL_MOUNT_PREFIX) {
                return Err(StorageMountValidationError::InvalidField {
                    field: "container_mount_path",
                    detail: format!(
                        "{:?} is reserved exclusively for StorageMountClass::External",
                        self.container_mount_path
                    ),
                });
            }
        }
        validate_mount_target_not_protected(
            "container_mount_path",
            &self.container_mount_path,
            self.class,
        )?;
        let mut saw_ro = false;
        let mut saw_rw = false;
        for opt in &self.mount_options {
            validate_mount_option(opt, self.filesystem)?;
            if opt == "ro" {
                saw_ro = true;
            } else if opt == "rw" {
                saw_rw = true;
            }
        }
        if saw_ro && saw_rw {
            return Err(StorageMountValidationError::InvalidMountOption {
                option: "ro/rw".to_string(),
                filesystem: self.filesystem,
                detail: "conflicting 'ro' and 'rw' options".to_string(),
            });
        }
        if saw_ro && self.access == MountAccessMode::ReadWrite {
            return Err(StorageMountValidationError::InvalidMountOption {
                option: "ro".to_string(),
                filesystem: self.filesystem,
                detail: "mount option 'ro' conflicts with access=read_write".to_string(),
            });
        }
        if saw_rw && self.access == MountAccessMode::ReadOnly {
            return Err(StorageMountValidationError::InvalidMountOption {
                option: "rw".to_string(),
                filesystem: self.filesystem,
                detail: "mount option 'rw' conflicts with access=read_only".to_string(),
            });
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
        let norm_mount = validate_mount_target_not_protected(
            "scratch.mount_path",
            &self.mount_path,
            StorageMountClass::ScratchEphemeral,
        )?;
        if is_equal_or_under(&norm_mount, CANONICAL_EXTERNAL_MOUNT_PREFIX) {
            return Err(StorageMountValidationError::InvalidField {
                field: "scratch.mount_path",
                detail: format!(
                    "{:?} is reserved exclusively for StorageMountClass::External",
                    self.mount_path
                ),
            });
        }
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
            if !is_valid_env_var_name(k) {
                return Err(StorageMountValidationError::InvalidField {
                    field: "scratch.env_vars",
                    detail: format!("invalid env var name {k:?}"),
                });
            }
            if is_forbidden_scratch_env_var(k) {
                return Err(StorageMountValidationError::InvalidField {
                    field: "scratch.env_vars",
                    detail: format!("forbidden env var name {k:?}"),
                });
            }
            if EXTERNAL_MOUNT_RESERVED_ENV_PREFIXES
                .iter()
                .any(|prefix| k.starts_with(prefix))
            {
                return Err(StorageMountValidationError::InvalidField {
                    field: "scratch.env_vars",
                    detail: format!(
                        "env var {k:?} uses a reserved external-mount prefix ({EXTERNAL_MOUNT_RESERVED_ENV_PREFIXES:?})"
                    ),
                });
            }
            if v.chars().any(|c| c.is_control()) {
                return Err(StorageMountValidationError::InvalidField {
                    field: "scratch.env_vars",
                    detail: format!("env var {k:?} value contains control character"),
                });
            }
        }
        let norm_mount = normalize_absolute_path(&self.mount_path);
        for target in &self.durable_targets {
            let norm_target = validate_safe_absolute_path("scratch.durable_targets", target)?;
            if is_equal_or_under(&norm_target, &norm_mount) {
                return Err(StorageMountValidationError::ScratchContractViolation {
                    detail: format!(
                        "durable_targets entry {norm_target:?} must not be at or under scratch.mount_path {norm_mount:?}"
                    ),
                });
            }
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
        let norm_snapshot_root =
            validate_host_path_allowed("snapshot_root", &self.snapshot_root, policy)?;
        self.scratch.validate()?;
        let norm_scratch_container = normalize_absolute_path(&self.scratch.mount_path);

        let mut seen_ids = BTreeSet::new();
        let mut seen_host_paths: Vec<String> = Vec::new();
        let mut seen_container_paths: Vec<String> = Vec::new();

        for mount in &self.mounts {
            mount.validate(policy)?;
            if !seen_ids.insert(mount.id.clone()) {
                return Err(StorageMountValidationError::DuplicateMountId {
                    id: mount.id.clone(),
                });
            }
            let norm_host = normalize_absolute_path(&mount.host_mount_path);
            if is_equal_or_under(&norm_snapshot_root, &norm_host)
                || is_equal_or_under(&norm_host, &norm_snapshot_root)
            {
                return Err(StorageMountValidationError::CollidingMountPath {
                    field: "snapshot_root",
                    path: norm_snapshot_root,
                });
            }
            if seen_host_paths.iter().any(|existing| {
                is_equal_or_under(&norm_host, existing) || is_equal_or_under(existing, &norm_host)
            }) {
                return Err(StorageMountValidationError::CollidingMountPath {
                    field: "host_mount_path",
                    path: norm_host,
                });
            }
            seen_host_paths.push(norm_host);
            let norm_container = normalize_absolute_path(&mount.container_mount_path);
            if seen_container_paths.iter().any(|existing| {
                is_equal_or_under(&norm_container, existing)
                    || is_equal_or_under(existing, &norm_container)
            }) {
                return Err(StorageMountValidationError::CollidingMountPath {
                    field: "container_mount_path",
                    path: norm_container,
                });
            }
            if mount.class == StorageMountClass::ScratchEphemeral {
                for target in &self.scratch.durable_targets {
                    let norm_target = normalize_absolute_path(target);
                    if is_equal_or_under(&norm_target, &norm_container) {
                        return Err(StorageMountValidationError::ScratchContractViolation {
                            detail: format!(
                                "durable_targets entry {norm_target:?} must not be at or under scratch_ephemeral mount {:?} ({norm_container:?})",
                                mount.id
                            ),
                        });
                    }
                }
            } else if is_equal_or_under(&norm_container, &norm_scratch_container)
                || is_equal_or_under(&norm_scratch_container, &norm_container)
            {
                return Err(StorageMountValidationError::ScratchContractViolation {
                    detail: format!(
                        "non-ephemeral mount {:?} container_mount_path {:?} overlaps scratch mount_path {:?}",
                        mount.id, norm_container, norm_scratch_container
                    ),
                });
            }
            seen_container_paths.push(norm_container);
        }
        Ok(())
    }
}

fn validate_rfc3339_timestamp(
    field: &'static str,
    raw: &str,
) -> Result<(), StorageMountValidationError> {
    chrono::DateTime::parse_from_rfc3339(raw).map_err(|e| {
        StorageMountValidationError::InvalidField {
            field,
            detail: format!("invalid RFC 3339 timestamp {raw:?}: {e}"),
        }
    })?;
    Ok(())
}

impl XfsSnapshotManifestV1 {
    /// Validates the snapshot manifest against `policy`.
    pub fn validate(&self, policy: &HostMountPolicy) -> Result<(), StorageMountValidationError> {
        if self.schema_version != STORAGE_MOUNT_CONTRACT_VERSION {
            return Err(StorageMountValidationError::UnsupportedSchemaVersion {
                expected: STORAGE_MOUNT_CONTRACT_VERSION,
                got: self.schema_version,
            });
        }
        if !is_valid_storage_id(&self.snapshot_id) {
            return Err(StorageMountValidationError::InvalidIdentifier {
                field: "snapshot_id",
                value: self.snapshot_id.clone(),
            });
        }
        if !is_valid_storage_id(&self.volume_id) {
            return Err(StorageMountValidationError::InvalidIdentifier {
                field: "volume_id",
                value: self.volume_id.clone(),
            });
        }
        if let Some(ref parent) = self.parent_snapshot_id
            && !is_valid_storage_id(parent)
        {
            return Err(StorageMountValidationError::InvalidIdentifier {
                field: "parent_snapshot_id",
                value: parent.clone(),
            });
        }
        let src = validate_host_path_allowed("source_mount_path", &self.source_mount_path, policy)?;
        validate_mount_target_not_protected(
            "source_mount_path",
            &src,
            StorageMountClass::Workspace,
        )?;
        if self.backend == XfsSnapshotBackend::LvmThin && self.snapshot_path.starts_with("/dev/") {
            validate_device_path_allowed("snapshot_path", &self.snapshot_path, policy)?;
        } else {
            let snap = validate_host_path_allowed("snapshot_path", &self.snapshot_path, policy)?;
            validate_mount_target_not_protected(
                "snapshot_path",
                &snap,
                StorageMountClass::Workspace,
            )?;
        }
        validate_rfc3339_timestamp("created_at_rfc3339", &self.created_at_rfc3339)?;
        if let Some(ref sha) = self.sha256_manifest
            && (sha.len() != 64
                || !sha
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            return Err(StorageMountValidationError::InvalidField {
                field: "sha256_manifest",
                detail: "must be 64 lowercase hex characters".to_string(),
            });
        }
        Ok(())
    }
}

impl XfsRepairEventV1 {
    /// Validates the repair event against `policy`.
    pub fn validate(&self, policy: &HostMountPolicy) -> Result<(), StorageMountValidationError> {
        if self.schema_version != STORAGE_MOUNT_CONTRACT_VERSION {
            return Err(StorageMountValidationError::UnsupportedSchemaVersion {
                expected: STORAGE_MOUNT_CONTRACT_VERSION,
                got: self.schema_version,
            });
        }
        if !is_valid_storage_id(&self.event_id) {
            return Err(StorageMountValidationError::InvalidIdentifier {
                field: "event_id",
                value: self.event_id.clone(),
            });
        }
        if !is_valid_storage_id(&self.volume_id) {
            return Err(StorageMountValidationError::InvalidIdentifier {
                field: "volume_id",
                value: self.volume_id.clone(),
            });
        }
        validate_device_path_allowed("device_path", &self.device_path, policy)?;
        let mp = validate_host_path_allowed("mount_path", &self.mount_path, policy)?;
        validate_mount_target_not_protected("mount_path", &mp, StorageMountClass::Workspace)?;
        if self.detected_reason.trim().is_empty()
            || self.detected_reason.chars().any(|c| c.is_control())
        {
            return Err(StorageMountValidationError::InvalidField {
                field: "detected_reason",
                detail: "must be non-empty and contain no control characters".to_string(),
            });
        }
        validate_rfc3339_timestamp("started_at_rfc3339", &self.started_at_rfc3339)?;
        validate_rfc3339_timestamp("finished_at_rfc3339", &self.finished_at_rfc3339)?;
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

    #[test]
    fn security_regressions_m5_m6_l1_l2_l4_l5_l7() {
        let policy = HostMountPolicy::default();
        let valid = sample_manifest();

        // M5: Allowed root itself rejected.
        let mut m = valid.clone();
        m.mounts[0].host_mount_path = "/var/lib/agent-resource".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::HostPathOutsideAllowedRoots { .. })
        ));

        // H2: Pseudo-fs device paths and non-/dev paths rejected.
        for bad_dev in [
            "/dev",
            "/dev/shm/foo",
            "/dev/pts/0",
            "/tmp/fake-block",
            "/device/sda",
        ] {
            let mut m = valid.clone();
            m.mounts[0].device_path = bad_dev.to_string();
            assert!(
                m.validate(&policy).is_err(),
                "expected device rejection for {bad_dev}"
            );
        }

        // L2: Extended protected system paths rejected.
        for bad_target in [
            "/usr",
            "/usr/local",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/boot",
            "/root/.ssh",
        ] {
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

        // L1: Conflicting ro/rw, zero/oversized sizes, setuid/setgid/sticky mode, and long options rejected.
        let mut m = valid.clone();
        m.mounts[0].mount_options.push("ro".to_string());
        assert!(m.validate(&policy).is_err());

        let mut m = valid.clone();
        m.mounts[0].mount_options.push("rw".to_string());
        m.mounts[0].mount_options.push("ro".to_string());
        assert!(m.validate(&policy).is_err());

        for bad_opt in [
            "size=0",
            "size=99999t",
            "mode=4777",
            "mode=2755",
            "mode=1777",
        ] {
            let mut m = valid.clone();
            m.mounts[1].mount_options.push(bad_opt.to_string());
            assert!(
                m.validate(&policy).is_err(),
                "expected option rejection for {bad_opt}"
            );
        }
        let mut m = valid.clone();
        m.mounts[0].mount_options.push("allocsize=0".to_string());
        assert!(m.validate(&policy).is_err());
        let mut m = valid.clone();
        m.mounts[0].mount_options.push("a".repeat(65));
        assert!(m.validate(&policy).is_err());

        // M6: Unknown JSON fields rejected by serde(deny_unknown_fields).
        let mut bad_json = serde_json::to_value(sample_snapshot()).unwrap();
        bad_json["unexpected"] = json!(1);
        assert!(serde_json::from_value::<XfsSnapshotManifestV1>(bad_json).is_err());

        let mut bad_event_json = serde_json::to_value(sample_repair_event()).unwrap();
        bad_event_json["unexpected"] = json!(1);
        assert!(serde_json::from_value::<XfsRepairEventV1>(bad_event_json).is_err());

        // M6: Snapshot & repair event validate() reject bad version and traversal.
        let mut snap = sample_snapshot();
        assert!(snap.validate(&policy).is_ok());
        snap.schema_version = 99;
        assert!(matches!(
            snap.validate(&policy),
            Err(StorageMountValidationError::UnsupportedSchemaVersion {
                expected: 1,
                got: 99
            })
        ));
        let mut snap = sample_snapshot();
        snap.snapshot_path = "/var/lib/agent-resource/../etc/passwd".to_string();
        assert!(snap.validate(&policy).is_err());

        let mut ev = sample_repair_event();
        assert!(ev.validate(&policy).is_ok());
        ev.schema_version = 2;
        assert!(matches!(
            ev.validate(&policy),
            Err(StorageMountValidationError::UnsupportedSchemaVersion {
                expected: 1,
                got: 2
            })
        ));
        let mut ev = sample_repair_event();
        ev.mount_path = "/var/lib/agent-resource/../tmp".to_string();
        assert!(ev.validate(&policy).is_err());

        // L4 & L5: Dangerous and invalid POSIX env vars rejected.
        for bad_var in [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "lower_case",
            "1BAD",
        ] {
            let mut m = valid.clone();
            m.scratch
                .env_vars
                .insert(bad_var.to_string(), "evil".to_string());
            assert!(
                m.validate(&policy).is_err(),
                "expected env var rejection for {bad_var}"
            );
        }

        // L4: C1 control chars rejected.
        let mut m = valid.clone();
        m.scratch
            .env_vars
            .insert("AGENT_OK".to_string(), "bad\u{0085}val".to_string());
        assert!(m.validate(&policy).is_err());

        // L7: Overlapping/nested mount paths rejected.
        let mut m = valid.clone();
        m.mounts[1].container_mount_path = "/workspace/nested".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "container_mount_path",
                ..
            })
        ));
        let mut m = valid.clone();
        m.mounts[1].host_mount_path = format!("{}/nested", m.mounts[0].host_mount_path);
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "host_mount_path",
                ..
            })
        ));

        // L7: Marker filename > 128 bytes rejected.
        let mut m = valid.clone();
        m.scratch.marker_filename = "a".repeat(129);
        assert!(m.validate(&policy).is_err());
    }

    #[test]
    fn r2_policy_deny_unknown_fields_env_vars_marker_and_overlaps() {
        let policy = HostMountPolicy::default();
        let valid = sample_manifest();

        // L2: Unknown field (e.g. misspelt allowed_device_prefix) rejected.
        let bad_policy = json!({
            "allowed_host_roots": ["/var/lib/agent-resource"],
            "allowed_device_prefix": ["/dev/"]
        });
        assert!(serde_json::from_value::<HostMountPolicy>(bad_policy).is_err());

        // L4/L5: Expanded forbidden env vars and LD_ prefix rejected.
        for bad_var in [
            "LD_SOMETHING_CUSTOM",
            "GLIBC_TUNABLES",
            "JAVA_TOOL_OPTIONS",
            "_JAVA_OPTIONS",
            "PERL5OPT",
            "PERL5LIB",
            "RUBYOPT",
            "RUBYLIB",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "GIT_SSH_COMMAND",
            "RUSTC_WORKSPACE_WRAPPER",
            "RUSTC_WRAPPER",
            "BASH_ENV",
            "ENV",
            "IFS",
            "PROMPT_COMMAND",
            "CDPATH",
            "DYLD_LIBRARY_PATH",
        ] {
            let mut m = valid.clone();
            m.scratch
                .env_vars
                .insert(bad_var.to_string(), "evil".to_string());
            assert!(
                m.validate(&policy).is_err(),
                "expected forbidden env var rejection for {bad_var}"
            );
        }

        // L4/L5: Non-ASCII marker filename rejected.
        for bad_marker in [".", "..", "marker café.json", "bad/name.json", ""] {
            let mut m = valid.clone();
            m.scratch.marker_filename = bad_marker.to_string();
            assert!(
                m.validate(&policy).is_err(),
                "expected marker rejection for {bad_marker:?}"
            );
        }

        // L4/L5: JSON schema also rejects forbidden env vars and non-ASCII marker filenames.
        let schema: serde_json::Value =
            serde_json::from_str(storage_mount_v1_schema_json()).expect("schema JSON must parse");
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile as Draft 2020-12");

        let mut bad_env_doc = serde_json::to_value(sample_manifest()).unwrap();
        bad_env_doc["scratch"]["env_vars"]["LD_CUSTOM"] = json!("evil");
        assert!(!validator.is_valid(&bad_env_doc));

        let mut bad_env_doc2 = serde_json::to_value(sample_manifest()).unwrap();
        bad_env_doc2["scratch"]["env_vars"]["GLIBC_TUNABLES"] = json!("glibc.malloc.check=1");
        assert!(!validator.is_valid(&bad_env_doc2));

        let mut bad_marker_doc = serde_json::to_value(sample_manifest()).unwrap();
        bad_marker_doc["scratch"]["marker_filename"] = json!("bad marker!.json");
        assert!(!validator.is_valid(&bad_marker_doc));

        // L6: Durable mount overlapping ephemeral scratch container path rejected.
        let mut m = valid.clone();
        m.mounts[0].container_mount_path = "/scratch".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ScratchContractViolation { .. })
        ));

        let mut m = valid.clone();
        m.mounts[0].container_mount_path = "/scratch/sub".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::ScratchContractViolation { .. })
        ));

        // L6: snapshot_root overlapping a managed mount host_mount_path rejected (both directions).
        let mut m = valid.clone();
        m.snapshot_root = m.mounts[0].host_mount_path.clone();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "snapshot_root",
                ..
            })
        ));

        let mut m = valid.clone();
        m.snapshot_root = format!("{}/snaps", m.mounts[0].host_mount_path);
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "snapshot_root",
                ..
            })
        ));

        let mut m = valid.clone();
        m.snapshot_root = "/var/lib/agent-resource/mounts".to_string();
        assert!(matches!(
            m.validate(&policy),
            Err(StorageMountValidationError::CollidingMountPath {
                field: "snapshot_root",
                ..
            })
        ));
    }

    #[test]
    fn l_r3_6_rejects_durable_targets_at_or_under_scratch_mount_path() {
        let policy = HostMountPolicy::default();
        let valid = sample_manifest();

        for bad_target in ["/scratch", "/scratch/", "/scratch/outputs"] {
            let mut m = valid.clone();
            m.scratch.durable_targets = vec![bad_target.to_string()];
            assert!(
                matches!(
                    m.validate(&policy),
                    Err(StorageMountValidationError::ScratchContractViolation { .. })
                ),
                "expected rejection for durable_targets entry {bad_target:?}"
            );
        }

        // L3: Also reject durable_targets at or under any additional ScratchEphemeral mount.
        let mut m = valid.clone();
        m.mounts.push(HostXfsMountSpec {
            id: "scratch-fast-nvme".to_string(),
            device_path: "/dev/disk/by-id/nvme-fast-scratch".to_string(),
            host_mount_path: "/var/lib/agent-resource/mounts/fast".to_string(),
            container_mount_path: "/fast".to_string(),
            class: StorageMountClass::ScratchEphemeral,
            access: MountAccessMode::ReadWrite,
            filesystem: MountFilesystem::Tmpfs,
            mount_options: vec!["noatime".to_string(), "size=2g".to_string()],
            ephemeral: true,
            allow_live_snapshot: false,
            allow_auto_repair: false,
            project_quota_id: None,
        });
        for bad_target in ["/fast", "/fast/out"] {
            m.scratch.durable_targets = vec![bad_target.to_string()];
            assert!(
                matches!(
                    m.validate(&policy),
                    Err(StorageMountValidationError::ScratchContractViolation { .. })
                ),
                "expected rejection for durable_targets entry {bad_target:?} under /fast ScratchEphemeral mount"
            );
        }
    }

    #[test]
    fn m5_rejects_leading_dot_and_leading_punctuation_identifiers() {
        for bad_id in [".", "..", ".hidden", "-leading", "_leading", ""] {
            assert!(
                !is_valid_storage_id(bad_id),
                "expected is_valid_storage_id to reject {bad_id:?}"
            );
        }
        for good_id in ["a", "0", "ws-main", "vol_1.2", "Snap01.v2"] {
            assert!(
                is_valid_storage_id(good_id),
                "expected is_valid_storage_id to accept {good_id:?}"
            );
        }

        let policy = HostMountPolicy::default();
        for bad_vol in [".", "..", ".hidden"] {
            let mut snap = sample_snapshot();
            snap.volume_id = bad_vol.to_string();
            assert!(matches!(
                snap.validate(&policy),
                Err(StorageMountValidationError::InvalidIdentifier {
                    field: "volume_id",
                    ..
                })
            ));
        }

        let schema: serde_json::Value =
            serde_json::from_str(storage_mount_v1_schema_json()).expect("schema JSON must parse");
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile as Draft 2020-12");

        for bad_id in [".", "..", ".hidden", "-dash"] {
            let mut doc = serde_json::to_value(sample_snapshot()).unwrap();
            doc["volume_id"] = json!(bad_id);
            assert!(
                !validator.is_valid(&doc),
                "expected schema to reject volume_id {bad_id:?}"
            );
        }
    }

    #[test]
    fn external_mount_path_and_class_validation() {
        assert_eq!(CANONICAL_EXTERNAL_MOUNT_PREFIX, "/external");
        assert_eq!(
            EXTERNAL_MOUNT_RESERVED_ENV_PREFIXES,
            &["FILEDECK_", "AGENT_DEPOT_EXTERNAL_"]
        );

        // Serde round-trip for StorageMountClass::External.
        let encoded = serde_json::to_string(&StorageMountClass::External).unwrap();
        assert_eq!(encoded, "\"external\"");
        let decoded: StorageMountClass = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, StorageMountClass::External);

        // Valid /external/{mount_id} paths (1..=64 lowercase alphanumeric + ._-).
        for ok in [
            "/external/a",
            "/external/0",
            "/external/my-data_01.v2",
            &format!("/external/{}", "a".repeat(MAX_EXTERNAL_MOUNT_ID_LEN)),
        ] {
            assert_eq!(
                validate_external_mount_path(ok).as_deref(),
                Ok(ok),
                "expected valid external path: {ok}"
            );
        }

        // Invalid external mount paths.
        let too_long = format!("/external/{}", "a".repeat(MAX_EXTERNAL_MOUNT_ID_LEN + 1));
        for bad in [
            "",
            "/external",
            "/external/",
            "/external/.",
            "/external/..",
            "/external/...",
            "/external/.hidden",
            "/external/-rf",
            "/external/_leading",
            "/external/UPPER",
            "/external/MyData",
            "/external/a/",
            "/external/a/b",
            "/external/../etc",
            "/external//a",
            "//external/a",
            "/other/a",
            "/external/has space",
            "/external/café",
            "/external/bad\nname",
            "/external/bad\0name",
            too_long.as_str(),
        ] {
            assert!(
                validate_external_mount_path(bad).is_err(),
                "expected external path rejection for {bad:?}"
            );
        }

        let policy = HostMountPolicy::default();

        // Read-only external mount succeeds.
        let mut m = sample_manifest();
        m.mounts.push(HostXfsMountSpec {
            id: "ext-ro".to_string(),
            device_path: "/dev/disk/by-id/nvme-ext".to_string(),
            host_mount_path: "/var/lib/agent-resource/mounts/ext-ro".to_string(),
            container_mount_path: "/external/datasets_2026".to_string(),
            class: StorageMountClass::External,
            access: MountAccessMode::ReadOnly,
            filesystem: MountFilesystem::Bind,
            mount_options: vec!["noatime".to_string(), "ro".to_string()],
            ephemeral: false,
            allow_live_snapshot: false,
            allow_auto_repair: false,
            project_quota_id: None,
        });
        assert!(m.validate(&policy).is_ok());

        // Read-write external mount succeeds.
        m.mounts[2].access = MountAccessMode::ReadWrite;
        m.mounts[2].mount_options = vec!["noatime".to_string(), "rw".to_string()];
        assert!(m.validate(&policy).is_ok());

        // External mount with invalid container path fails closed.
        for bad_container in [
            "/external",
            "/external/",
            "/external/..",
            "/external/a/b",
            "/etc/passwd",
        ] {
            let mut bad = m.clone();
            bad.mounts[2].container_mount_path = bad_container.to_string();
            assert!(
                bad.validate(&policy).is_err(),
                "expected manifest rejection for external container path {bad_container:?}"
            );
        }

        // External mount with protected / outside-policy host path fails closed.
        for bad_host in ["/etc/secret", "/proc/1", "/opt/other/ext"] {
            let mut bad = m.clone();
            bad.mounts[2].host_mount_path = bad_host.to_string();
            assert!(
                bad.validate(&policy).is_err(),
                "expected manifest rejection for external host path {bad_host:?}"
            );
        }

        // Schema validates manifests containing class = "external" and enforces external-mounts-v1 mount_id rules.
        let schema: serde_json::Value =
            serde_json::from_str(storage_mount_v1_schema_json()).expect("schema JSON must parse");
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile as Draft 2020-12");
        let val = serde_json::to_value(&m).unwrap();
        assert!(
            validator.is_valid(&val),
            "valid external mount manifest rejected by schema: {:?}",
            validator.iter_errors(&val).collect::<Vec<_>>()
        );
        for bad_ext_path in [
            "/external/UPPER",
            "/external/.hidden",
            "/external/-rf",
            "/external/...",
            &format!("/external/{}", "a".repeat(MAX_EXTERNAL_MOUNT_ID_LEN + 1)),
        ] {
            let mut bad_doc = val.clone();
            bad_doc["mounts"][2]["container_mount_path"] = json!(bad_ext_path);
            assert!(
                !validator.is_valid(&bad_doc),
                "schema must reject invalid external container_mount_path {bad_ext_path:?}"
            );
        }

        // L1: Non-external classes must not mount at /external or /external/...
        for bad_path in ["/external", "/external/media", "/external/a/b"] {
            let mut bad = sample_manifest();
            bad.mounts[0].container_mount_path = bad_path.to_string();
            assert!(
                bad.validate(&policy).is_err(),
                "non-external mount must not target {bad_path:?}"
            );
        }

        // N1: EphemeralScratchContract must reject /external and /external/... (including normalized forms) while allowing /externalx.
        for bad_scratch in [
            "/external",
            "/external/",
            "/external/scratch",
            "//external",
            "/./external/x",
            "/x/../external",
        ] {
            let contract = EphemeralScratchContract {
                mount_path: bad_scratch.to_string(),
                ..Default::default()
            };
            assert!(
                contract.validate().is_err(),
                "scratch.mount_path must reject {bad_scratch:?}"
            );
        }
        let ok_scratch = EphemeralScratchContract {
            mount_path: "/externalx".to_string(),
            ..Default::default()
        };
        assert!(
            ok_scratch.validate().is_ok(),
            "scratch.mount_path must allow /externalx"
        );

        // L2: Scratch env_vars must reject reserved external-mount prefixes.
        for bad_env in [
            "FILEDECK_URL",
            "FILEDECK_TOKEN",
            "AGENT_DEPOT_EXTERNAL_MOUNTS",
        ] {
            let mut bad = sample_manifest();
            bad.scratch
                .env_vars
                .insert(bad_env.to_string(), "value".to_string());
            assert!(
                bad.validate(&policy).is_err(),
                "scratch env_vars must reject reserved prefix key {bad_env:?}"
            );
        }
    }

    #[test]
    fn compatibility_json_conforms_to_v1_and_matches_workspace() {
        let root_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let compat_path = root_dir.join("compatibility.json");
        let raw = std::fs::read_to_string(&compat_path).expect("compatibility.json must exist");
        let doc: serde_json::Value =
            serde_json::from_str(&raw).expect("compatibility.json must be valid JSON");

        let obj = doc
            .as_object()
            .expect("compatibility.json root must be an object");
        let allowed_top_keys: BTreeSet<&str> = [
            "schemaVersion",
            "repository",
            "version",
            "nextVersion",
            "contracts",
            "peers",
        ]
        .into_iter()
        .collect();
        for key in obj.keys() {
            assert!(
                allowed_top_keys.contains(key.as_str()),
                "unexpected top-level key in compatibility.json: {key:?}"
            );
        }

        let semver_re = regex::Regex::new(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$",
        )
        .expect("valid semver regex");
        let repo_re = regex::Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").unwrap();

        assert_eq!(doc["schemaVersion"], "agent-foundry.compatibility.v1");
        assert_eq!(doc["repository"], "ergondev/agent-resource");
        let version = doc["version"].as_str().expect("version must be a string");
        assert!(
            semver_re.is_match(version),
            "version must be valid SemVer: {version:?}"
        );
        assert_eq!(version, env!("CARGO_PKG_VERSION"));
        let next_version = doc["nextVersion"]
            .as_str()
            .expect("nextVersion must be a string");
        assert!(
            semver_re.is_match(next_version),
            "nextVersion must be valid SemVer: {next_version:?}"
        );

        let allowed_contract_keys: BTreeSet<&str> =
            ["schemaVersion", "version", "schemaPath", "specPath"]
                .into_iter()
                .collect();
        let contracts = doc["contracts"]
            .as_object()
            .expect("contracts must be an object");
        assert!(!contracts.is_empty());
        for (name, entry) in contracts {
            assert!(!name.trim().is_empty(), "contract name must be non-empty");
            let entry_obj = entry
                .as_object()
                .unwrap_or_else(|| panic!("contract {name} must be an object"));
            for key in entry_obj.keys() {
                assert!(
                    allowed_contract_keys.contains(key.as_str()),
                    "unexpected key {key:?} in contract {name:?}"
                );
            }
            assert!(
                entry["schemaVersion"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()),
                "contract {name} missing schemaVersion"
            );
            let contract_version = entry["version"]
                .as_str()
                .unwrap_or_else(|| panic!("contract {name} missing version string"));
            assert!(
                semver_re.is_match(contract_version),
                "contract {name} version must be valid SemVer: {contract_version:?}"
            );
            let schema_path = entry["schemaPath"]
                .as_str()
                .unwrap_or_else(|| panic!("contract {name} missing schemaPath string"));
            assert!(
                !schema_path.starts_with('/') && !schema_path.contains(".."),
                "contract {name} schemaPath {schema_path:?} must be a safe repo-relative path"
            );
            assert!(
                root_dir.join(schema_path).is_file(),
                "contract {name} schemaPath {schema_path:?} does not exist in repo"
            );
            match entry.get("specPath") {
                Some(serde_json::Value::Null) => {}
                Some(serde_json::Value::String(spec_path)) => {
                    assert!(
                        !spec_path.starts_with('/') && !spec_path.contains(".."),
                        "contract {name} specPath {spec_path:?} must be a safe repo-relative path"
                    );
                    assert!(
                        root_dir.join(spec_path).is_file(),
                        "contract {name} specPath {spec_path:?} does not exist in repo"
                    );
                }
                _ => {
                    panic!("contract {name} specPath must be null or an existing file path string")
                }
            }
        }

        let allowed_peer_keys: BTreeSet<&str> = ["repository", "versionRange", "contracts"]
            .into_iter()
            .collect();
        let peers = doc["peers"].as_object().expect("peers must be an object");
        assert!(peers.contains_key("agent-foundry"));
        assert!(peers.contains_key("agent-depot"));
        assert!(peers.contains_key("agent-toolset"));
        for (peer_name, peer) in peers {
            let peer_obj = peer
                .as_object()
                .unwrap_or_else(|| panic!("peer {peer_name} must be an object"));
            for key in peer_obj.keys() {
                assert!(
                    allowed_peer_keys.contains(key.as_str()),
                    "unexpected key {key:?} in peer {peer_name:?}"
                );
            }
            let repo = peer["repository"]
                .as_str()
                .unwrap_or_else(|| panic!("peer {peer_name} missing repository string"));
            assert!(
                repo_re.is_match(repo),
                "peer {peer_name} repository must match owner/repo: {repo:?}"
            );
            assert!(
                peer["versionRange"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()),
                "peer {peer_name} missing versionRange"
            );
            let peer_contracts = peer["contracts"]
                .as_array()
                .unwrap_or_else(|| panic!("peer {peer_name} missing contracts array"));
            assert!(
                !peer_contracts.is_empty(),
                "peer {peer_name} must declare at least one contract"
            );
            let mut seen_peer_contracts = BTreeSet::new();
            for item in peer_contracts {
                let cname = item
                    .as_str()
                    .unwrap_or_else(|| panic!("peer {peer_name} contract entry must be a string"));
                assert!(
                    !cname.trim().is_empty(),
                    "peer {peer_name} contains empty contract name"
                );
                assert!(
                    seen_peer_contracts.insert(cname),
                    "peer {peer_name} contains duplicate contract {cname:?}"
                );
            }
        }
    }
}

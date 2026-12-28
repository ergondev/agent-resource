use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use agent_resource_core::storage_mount::{
    MAX_STORAGE_ID_LEN, MountFilesystem, XfsRepairOutcome, XfsSnapshotBackend, is_valid_storage_id,
};

use crate::common::ApiError;

/// Maximum length of a snapshot label.
pub const MAX_SNAPSHOT_LABEL_LEN: usize = 128;
/// Maximum length of an optional operator/agent reason string.
pub const MAX_STORAGE_REASON_LEN: usize = 512;
/// Maximum number of explicit snapshot IDs accepted in a single prune call.
pub const MAX_PRUNE_SNAPSHOT_IDS: usize = 64;
/// Maximum accepted `max_age_secs` value for snapshot pruning (1 year).
pub const MAX_PRUNE_MAX_AGE_SECS: u64 = 365 * 86_400;
/// Default sliding window for per-caller/per-volume snapshot creation rate limiting.
pub const SNAPSHOT_CREATE_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Default maximum snapshot creations per caller/volume per rate window.
pub const SNAPSHOT_CREATE_RATE_LIMIT: usize = 5;

/// Verified caller identity propagated into every [`StorageLifecycleBackend`] call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageCallerIdentity {
    pub pod_uid: String,
    pub pod_name: String,
    pub namespace: String,
    pub project_id: String,
    pub principal: String,
}

/// Errors returned by [`StorageLifecycleBackend`] operations and request validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageLifecycleError {
    #[error("storage lifecycle backend is disabled: {0}")]
    Disabled(String),
    #[error("invalid storage input: {0}")]
    InvalidInput(String),
    #[error("storage volume forbidden: {0}")]
    Forbidden(String),
    #[error("storage resource not found: {0}")]
    NotFound(String),
    #[error("storage conflict: {0}")]
    Conflict(String),
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("storage lifecycle backend error: {0}")]
    Backend(String),
}

impl StorageLifecycleError {
    /// Returns the HTTP status code mapped to this error.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Disabled(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::InvalidInput(_) => StatusCode::BAD_REQUEST,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::ApprovalRequired(_) => StatusCode::FORBIDDEN,
            Self::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Backend(_) => StatusCode::BAD_GATEWAY,
        }
    }

    /// Returns the stable machine-readable error code mapped to this error.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Disabled(_) => "storage_lifecycle_disabled",
            Self::InvalidInput(_) => "invalid_storage_input",
            Self::Forbidden(_) => "storage_volume_forbidden",
            Self::NotFound(_) => "storage_volume_not_found",
            Self::Conflict(_) => "storage_conflict",
            Self::ApprovalRequired(_) => "approval_required",
            Self::RateLimited(_) => "rate_limit_exceeded",
            Self::Backend(_) => "storage_lifecycle_error",
        }
    }

    /// Converts this error into an [`ApiError`], sanitizing internal backend details.
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::Backend(detail) => {
                eprintln!("storage lifecycle backend error: {detail}");
                ApiError::new(
                    self.status_code(),
                    self.error_code(),
                    "storage lifecycle backend error",
                )
            }
            _ => ApiError::new(self.status_code(), self.error_code(), self.to_string()),
        }
    }
}

/// Validates whether `volume_id` is scoped to `project_id` with an explicit delimiter boundary.
///
/// Accepts `<project_id>`, `<project_id>(-|_|.)<suffix>`, `vol-<project_id>`,
/// `vol-<project_id>(-|_|.)<suffix>`, `vol_<project_id>`, or `vol_<project_id>(-|_|.)<suffix>`.
/// Rejects prefix collisions such as project `"alpha"` accessing `"vol-alphabet"`.
pub fn is_volume_scoped_to_project(project_id: &str, volume_id: &str) -> bool {
    let project_id = project_id.trim();
    if project_id.is_empty() || !is_valid_storage_id(volume_id) {
        return false;
    }
    let has_delim_suffix = |rest: &str| {
        rest.is_empty() || rest.starts_with('-') || rest.starts_with('_') || rest.starts_with('.')
    };
    if let Some(rest) = volume_id.strip_prefix(project_id)
        && has_delim_suffix(rest)
    {
        return true;
    }
    for prefix in ["vol-", "vol_"] {
        if let Some(after_prefix) = volume_id.strip_prefix(prefix)
            && let Some(rest) = after_prefix.strip_prefix(project_id)
            && has_delim_suffix(rest)
        {
            return true;
        }
    }
    false
}

/// Fixed-window per-caller/per-volume rate limiter for snapshot creation.
#[derive(Debug)]
pub struct SnapshotRateLimiter {
    window_start: Instant,
    counts: HashMap<String, usize>,
    window: Duration,
    limit: usize,
}

impl Default for SnapshotRateLimiter {
    fn default() -> Self {
        Self::new(SNAPSHOT_CREATE_RATE_WINDOW, SNAPSHOT_CREATE_RATE_LIMIT)
    }
}

impl SnapshotRateLimiter {
    pub fn new(window: Duration, limit: usize) -> Self {
        Self {
            window_start: Instant::now(),
            counts: HashMap::new(),
            window,
            limit,
        }
    }

    pub fn allow(&mut self, caller: &StorageCallerIdentity, volume_id: &str, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= self.window {
            self.window_start = now;
            self.counts.clear();
        }
        let key = format!("{}\0{}\0{}", caller.project_id, caller.pod_uid, volume_id);
        let count = self.counts.entry(key).or_insert(0);
        if *count >= self.limit {
            return false;
        }
        *count += 1;
        true
    }
}

/// Validates a volume identifier at the broker boundary.
pub fn validate_volume_id(volume_id: &str) -> Result<(), StorageLifecycleError> {
    if !is_valid_storage_id(volume_id) {
        return Err(StorageLifecycleError::InvalidInput(format!(
            "volume_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,{}}}$",
            MAX_STORAGE_ID_LEN - 1
        )));
    }
    Ok(())
}

/// Validates a snapshot identifier at the broker boundary.
pub fn validate_snapshot_id(snapshot_id: &str) -> Result<(), StorageLifecycleError> {
    if !is_valid_storage_id(snapshot_id) {
        return Err(StorageLifecycleError::InvalidInput(format!(
            "snapshot_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{{0,{}}}$",
            MAX_STORAGE_ID_LEN - 1
        )));
    }
    Ok(())
}

/// Validates an optional snapshot label (bounded length, no control chars, no path separators or traversal).
pub fn validate_optional_label(label: Option<&str>) -> Result<(), StorageLifecycleError> {
    let Some(raw) = label else {
        return Ok(());
    };
    if raw.is_empty() || raw.len() > MAX_SNAPSHOT_LABEL_LEN {
        return Err(StorageLifecycleError::InvalidInput(format!(
            "label must be between 1 and {MAX_SNAPSHOT_LABEL_LEN} bytes"
        )));
    }
    if raw.trim() != raw {
        return Err(StorageLifecycleError::InvalidInput(
            "label must not have leading or trailing whitespace".to_string(),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(StorageLifecycleError::InvalidInput(
            "label must not contain control characters".to_string(),
        ));
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains("..") {
        return Err(StorageLifecycleError::InvalidInput(
            "label must not contain path separators or traversal sequences".to_string(),
        ));
    }
    Ok(())
}

/// Validates an optional reason string (bounded length, no control chars).
pub fn validate_optional_reason(reason: Option<&str>) -> Result<(), StorageLifecycleError> {
    let Some(raw) = reason else {
        return Ok(());
    };
    if raw.trim().is_empty() || raw.len() > MAX_STORAGE_REASON_LEN {
        return Err(StorageLifecycleError::InvalidInput(format!(
            "reason must be non-empty and at most {MAX_STORAGE_REASON_LEN} bytes"
        )));
    }
    if raw.chars().any(char::is_control) {
        return Err(StorageLifecycleError::InvalidInput(
            "reason must not contain control characters".to_string(),
        ));
    }
    Ok(())
}

/// Metadata describing a single volume snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<XfsSnapshotBackend>,
    pub created_at_rfc3339: String,
    pub snapshot_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mount_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_manifest: Option<String>,
    pub size_bytes: u64,
    pub clean_freeze: bool,
}

/// Request to create a snapshot for a volume.
///
/// The source mount path is always resolved server-side from `volume_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotRequest {
    pub volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<XfsSnapshotBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<String>,
}

impl CreateSnapshotRequest {
    /// Strictly validates all request fields before calling a backend.
    pub fn validate(&self) -> Result<(), StorageLifecycleError> {
        validate_volume_id(&self.volume_id)?;
        validate_optional_label(self.label.as_deref())?;
        if let Some(ref parent) = self.parent_snapshot_id {
            validate_snapshot_id(parent)?;
        }
        Ok(())
    }
}

/// Request to prune snapshots for a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PruneSnapshotsRequest {
    pub volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age_secs: Option<u64>,
    #[serde(default)]
    pub snapshot_ids: Vec<String>,
    #[serde(default)]
    pub allow_delete_all: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl PruneSnapshotsRequest {
    /// Strictly validates all request fields before calling a backend.
    pub fn validate(&self) -> Result<(), StorageLifecycleError> {
        validate_volume_id(&self.volume_id)?;
        let has_retention = self.keep_count.is_some() || self.max_age_secs.is_some();
        let has_ids = !self.snapshot_ids.is_empty();
        if !has_retention && !has_ids {
            return Err(StorageLifecycleError::InvalidInput(
                "at least one prune selector is required (keep_count, max_age_secs, or non-empty snapshot_ids)"
                    .to_string(),
            ));
        }
        if has_ids && has_retention {
            return Err(StorageLifecycleError::InvalidInput(
                "snapshot_ids cannot be combined with keep_count or max_age_secs".to_string(),
            ));
        }
        if let Some(age) = self.max_age_secs
            && (age == 0 || age > MAX_PRUNE_MAX_AGE_SECS)
        {
            return Err(StorageLifecycleError::InvalidInput(format!(
                "max_age_secs must be between 1 and {MAX_PRUNE_MAX_AGE_SECS}"
            )));
        }
        if self.keep_count == Some(0) && !self.allow_delete_all {
            return Err(StorageLifecycleError::InvalidInput(
                "keep_count=0 requires allow_delete_all=true".to_string(),
            ));
        }
        if self.snapshot_ids.len() > MAX_PRUNE_SNAPSHOT_IDS {
            return Err(StorageLifecycleError::InvalidInput(format!(
                "snapshot_ids must contain at most {MAX_PRUNE_SNAPSHOT_IDS} entries"
            )));
        }
        let mut seen = BTreeSet::new();
        for sid in &self.snapshot_ids {
            validate_snapshot_id(sid)?;
            if !seen.insert(sid.as_str()) {
                return Err(StorageLifecycleError::InvalidInput(format!(
                    "duplicate snapshot_id {sid:?}"
                )));
            }
        }
        validate_optional_reason(self.reason.as_deref())?;
        Ok(())
    }
}

/// Outcome returned by a snapshot prune operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruneSnapshotsResult {
    pub volume_id: String,
    pub dry_run: bool,
    pub removed_snapshot_ids: Vec<String>,
    pub retained_count: u64,
    pub reclaimed_bytes: u64,
}

/// High-level health status for a managed volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolumeHealthStatus {
    Healthy,
    Degraded,
    Corrupted,
    Unknown,
}

/// Health report returned for a managed volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolumeHealthReport {
    pub volume_id: String,
    pub status: VolumeHealthStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<MountFilesystem>,
    pub mounted: bool,
    pub read_only: bool,
    pub corruption_detected: bool,
    pub details: String,
    pub checked_at_rfc3339: String,
}

/// Request to run an offline repair on a volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepairVolumeRequest {
    pub volume_id: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allow_zero_log: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl RepairVolumeRequest {
    /// Strictly validates all request fields before calling a backend.
    pub fn validate(&self) -> Result<(), StorageLifecycleError> {
        validate_volume_id(&self.volume_id)?;
        validate_optional_reason(self.reason.as_deref())?;
        Ok(())
    }
}

/// Outcome returned by a volume repair operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairVolumeResult {
    pub volume_id: String,
    pub outcome: XfsRepairOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    pub dry_run: bool,
    pub allow_zero_log: bool,
    pub duration_ms: u64,
    pub details: String,
}

/// Pluggable broker boundary for host-managed storage and XFS lifecycle operations.
///
/// Deployments without a wired host daemon use [`DisabledStorageLifecycleBackend`],
/// which fails closed with [`StorageLifecycleError::Disabled`].
#[async_trait]
pub trait StorageLifecycleBackend: Send + Sync + 'static {
    /// Returns `true` if this backend is configured and able to serve host storage calls.
    fn is_enabled(&self) -> bool {
        true
    }

    /// Authorizes a verified caller to access `volume_id`.
    ///
    /// Defaults to fail-closed project-boundary scoping via [`is_volume_scoped_to_project`].
    async fn authorize_volume(
        &self,
        caller: &StorageCallerIdentity,
        volume_id: &str,
        _mutating: bool,
    ) -> Result<(), StorageLifecycleError> {
        if is_volume_scoped_to_project(&caller.project_id, volume_id) {
            Ok(())
        } else {
            Err(StorageLifecycleError::Forbidden(format!(
                "caller '{}' (project '{}') is not authorized for volume '{volume_id}'",
                caller.principal, caller.project_id
            )))
        }
    }

    async fn list_snapshots(
        &self,
        caller: &StorageCallerIdentity,
        volume_id: &str,
    ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError>;
    async fn create_snapshot(
        &self,
        caller: &StorageCallerIdentity,
        req: CreateSnapshotRequest,
    ) -> Result<SnapshotRecord, StorageLifecycleError>;
    async fn prune_snapshots(
        &self,
        caller: &StorageCallerIdentity,
        req: PruneSnapshotsRequest,
    ) -> Result<PruneSnapshotsResult, StorageLifecycleError>;
    async fn check_volume_health(
        &self,
        caller: &StorageCallerIdentity,
        volume_id: &str,
    ) -> Result<VolumeHealthReport, StorageLifecycleError>;
    async fn repair_volume(
        &self,
        caller: &StorageCallerIdentity,
        req: RepairVolumeRequest,
    ) -> Result<RepairVolumeResult, StorageLifecycleError>;
}

/// Fail-closed default [`StorageLifecycleBackend`] used when no host storage backend is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledStorageLifecycleBackend;

impl DisabledStorageLifecycleBackend {
    fn disabled() -> StorageLifecycleError {
        StorageLifecycleError::Disabled(
            "no storage lifecycle backend is configured on this broker".to_string(),
        )
    }
}

#[async_trait]
impl StorageLifecycleBackend for DisabledStorageLifecycleBackend {
    fn is_enabled(&self) -> bool {
        false
    }

    async fn list_snapshots(
        &self,
        _caller: &StorageCallerIdentity,
        _volume_id: &str,
    ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn create_snapshot(
        &self,
        _caller: &StorageCallerIdentity,
        _req: CreateSnapshotRequest,
    ) -> Result<SnapshotRecord, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn prune_snapshots(
        &self,
        _caller: &StorageCallerIdentity,
        _req: PruneSnapshotsRequest,
    ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn check_volume_health(
        &self,
        _caller: &StorageCallerIdentity,
        _volume_id: &str,
    ) -> Result<VolumeHealthReport, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn repair_volume(
        &self,
        _caller: &StorageCallerIdentity,
        _req: RepairVolumeRequest,
    ) -> Result<RepairVolumeResult, StorageLifecycleError> {
        Err(Self::disabled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_caller() -> StorageCallerIdentity {
        StorageCallerIdentity {
            pod_uid: "uid-test".to_string(),
            pod_name: "worker-1".to_string(),
            namespace: "agents".to_string(),
            project_id: "alpha".to_string(),
            principal: "pod/worker-1".to_string(),
        }
    }

    #[tokio::test]
    async fn disabled_backend_fails_closed_for_all_operations() {
        let backend = DisabledStorageLifecycleBackend;
        let caller = test_caller();
        assert!(!backend.is_enabled());

        let err = backend
            .list_snapshots(&caller, "vol-alpha")
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .create_snapshot(
                &caller,
                CreateSnapshotRequest {
                    volume_id: "vol-alpha".to_string(),
                    label: Some("pre-upgrade".to_string()),
                    backend: None,
                    parent_snapshot_id: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .prune_snapshots(
                &caller,
                PruneSnapshotsRequest {
                    volume_id: "vol-alpha".to_string(),
                    keep_count: Some(3),
                    max_age_secs: None,
                    snapshot_ids: Vec::new(),
                    allow_delete_all: false,
                    dry_run: true,
                    reason: Some("retention".to_string()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .check_volume_health(&caller, "vol-alpha")
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .repair_volume(
                &caller,
                RepairVolumeRequest {
                    volume_id: "vol-alpha".to_string(),
                    dry_run: true,
                    allow_zero_log: false,
                    reason: Some("check".to_string()),
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");
    }

    #[test]
    fn validation_rejects_traversal_control_chars_and_unbounded_inputs() {
        assert!(validate_volume_id("vol_alpha-01.data").is_ok());
        assert!(validate_volume_id("").is_err());
        assert!(validate_volume_id("../escape").is_err());
        assert!(validate_volume_id("vol/sub").is_err());
        assert!(validate_volume_id("vol\nname").is_err());
        assert!(validate_volume_id(&"a".repeat(MAX_STORAGE_ID_LEN + 1)).is_err());

        assert!(validate_optional_label(Some("daily-backup_1")).is_ok());
        assert!(validate_optional_label(Some(" ../bad")).is_err());
        assert!(validate_optional_label(Some("bad/label")).is_err());
        assert!(validate_optional_label(Some("bad\0label")).is_err());
        assert!(validate_optional_label(Some(&"l".repeat(MAX_SNAPSHOT_LABEL_LEN + 1))).is_err());

        assert!(validate_optional_reason(Some("scheduled cleanup")).is_ok());
        assert!(validate_optional_reason(Some("   ")).is_err());
        assert!(validate_optional_reason(Some("bad\treason")).is_err());
        assert!(validate_optional_reason(Some(&"r".repeat(MAX_STORAGE_REASON_LEN + 1))).is_err());

        let dup_prune = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: None,
            max_age_secs: None,
            snapshot_ids: vec!["snap-1".to_string(), "snap-1".to_string()],
            allow_delete_all: false,
            dry_run: false,
            reason: None,
        };
        assert!(dup_prune.validate().is_err());

        let too_many_prune = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: None,
            max_age_secs: None,
            snapshot_ids: (0..=MAX_PRUNE_SNAPSHOT_IDS)
                .map(|i| format!("snap-{i}"))
                .collect(),
            allow_delete_all: false,
            dry_run: false,
            reason: None,
        };
        assert!(too_many_prune.validate().is_err());

        // M3: empty selectors rejected
        let empty_prune = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: None,
            max_age_secs: None,
            snapshot_ids: Vec::new(),
            allow_delete_all: false,
            dry_run: false,
            reason: None,
        };
        assert!(empty_prune.validate().is_err());

        // M3: keep_count=0 requires allow_delete_all=true
        let delete_all_denied = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: Some(0),
            max_age_secs: None,
            snapshot_ids: Vec::new(),
            allow_delete_all: false,
            dry_run: false,
            reason: None,
        };
        assert!(delete_all_denied.validate().is_err());
        let delete_all_ok = PruneSnapshotsRequest {
            allow_delete_all: true,
            ..delete_all_denied
        };
        assert!(delete_all_ok.validate().is_ok());

        // M3: snapshot_ids cannot mix with retention selectors
        let mixed = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: Some(1),
            max_age_secs: None,
            snapshot_ids: vec!["snap-1".to_string()],
            allow_delete_all: false,
            dry_run: false,
            reason: None,
        };
        assert!(mixed.validate().is_err());

        // M3: max_age_secs bounds
        let zero_age = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: None,
            max_age_secs: Some(0),
            snapshot_ids: Vec::new(),
            allow_delete_all: false,
            dry_run: false,
            reason: None,
        };
        assert!(zero_age.validate().is_err());
        let max_age = PruneSnapshotsRequest {
            max_age_secs: Some(u64::MAX),
            ..zero_age.clone()
        };
        assert!(max_age.validate().is_err());
        let valid_age = PruneSnapshotsRequest {
            max_age_secs: Some(MAX_PRUNE_MAX_AGE_SECS),
            ..zero_age
        };
        assert!(valid_age.validate().is_ok());
    }

    #[test]
    fn volume_scoping_enforces_exact_project_boundary() {
        assert!(is_volume_scoped_to_project("alpha", "alpha"));
        assert!(is_volume_scoped_to_project("alpha", "alpha-data"));
        assert!(is_volume_scoped_to_project("alpha", "vol-alpha"));
        assert!(is_volume_scoped_to_project("alpha", "vol-alpha-01"));
        assert!(is_volume_scoped_to_project("alpha", "vol_alpha.db"));
        assert!(!is_volume_scoped_to_project("alpha", "vol-alphabet"));
        assert!(!is_volume_scoped_to_project("alpha", "alphabet"));
        assert!(!is_volume_scoped_to_project("alpha", "vol-beta"));
        assert!(!is_volume_scoped_to_project("", "vol-alpha"));
    }

    #[test]
    fn backend_error_is_sanitized_in_api_error() {
        let err = StorageLifecycleError::Backend("/dev/mapper/secret-vg exit 1".to_string());
        let api = err.to_api_error();
        assert_eq!(api.status, StatusCode::BAD_GATEWAY);
        assert_eq!(api.code, "storage_lifecycle_error");
        assert!(!api.message.contains("/dev/mapper"));
        assert!(!api.message.contains("secret-vg"));
    }

    #[test]
    fn create_snapshot_request_rejects_source_mount_path() {
        let raw = serde_json::json!({
            "volume_id": "vol-alpha",
            "source_mount_path": "/etc/passwd"
        });
        assert!(serde_json::from_value::<CreateSnapshotRequest>(raw).is_err());
    }

    #[test]
    fn snapshot_rate_limiter_enforces_limit_per_caller_and_volume() {
        let mut lim = SnapshotRateLimiter::new(Duration::from_secs(60), 2);
        let caller = test_caller();
        let now = Instant::now();
        assert!(lim.allow(&caller, "vol-alpha", now));
        assert!(lim.allow(&caller, "vol-alpha", now));
        assert!(!lim.allow(&caller, "vol-alpha", now));
        // Distinct volume has its own bucket.
        assert!(lim.allow(&caller, "vol-alpha-2", now));
        // Window rollover resets counts.
        assert!(lim.allow(&caller, "vol-alpha", now + Duration::from_secs(61)));
    }
}

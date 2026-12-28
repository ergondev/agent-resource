use std::collections::BTreeSet;

use async_trait::async_trait;
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use agent_resource_core::storage_mount::{
    MAX_STORAGE_ID_LEN, MountFilesystem, XfsRepairOutcome, XfsSnapshotBackend, is_valid_storage_id,
    validate_safe_absolute_path,
};

use crate::common::ApiError;

/// Maximum length of a snapshot label.
pub const MAX_SNAPSHOT_LABEL_LEN: usize = 128;
/// Maximum length of an optional operator/agent reason string.
pub const MAX_STORAGE_REASON_LEN: usize = 512;
/// Maximum number of explicit snapshot IDs accepted in a single prune call.
pub const MAX_PRUNE_SNAPSHOT_IDS: usize = MAX_STORAGE_ID_LEN;

/// Errors returned by [`StorageLifecycleBackend`] operations and request validation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageLifecycleError {
    #[error("storage lifecycle backend is disabled: {0}")]
    Disabled(String),
    #[error("invalid storage input: {0}")]
    InvalidInput(String),
    #[error("storage resource not found: {0}")]
    NotFound(String),
    #[error("storage conflict: {0}")]
    Conflict(String),
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    #[error("storage lifecycle backend error: {0}")]
    Backend(String),
}

impl StorageLifecycleError {
    /// Returns the HTTP status code mapped to this error.
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::Disabled(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::InvalidInput(_) => StatusCode::BAD_REQUEST,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::ApprovalRequired(_) => StatusCode::FORBIDDEN,
            Self::Backend(_) => StatusCode::BAD_GATEWAY,
        }
    }

    /// Returns the stable machine-readable error code mapped to this error.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Disabled(_) => "storage_lifecycle_disabled",
            Self::InvalidInput(_) => "invalid_storage_input",
            Self::NotFound(_) => "storage_volume_not_found",
            Self::Conflict(_) => "storage_conflict",
            Self::ApprovalRequired(_) => "approval_required",
            Self::Backend(_) => "storage_lifecycle_error",
        }
    }

    /// Converts this error into an [`ApiError`].
    pub fn to_api_error(&self) -> ApiError {
        ApiError::new(self.status_code(), self.error_code(), self.to_string())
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

/// Validates an optional source mount path as a safe absolute path.
pub fn validate_optional_source_path(path: Option<&str>) -> Result<(), StorageLifecycleError> {
    let Some(raw) = path else {
        return Ok(());
    };
    validate_safe_absolute_path("source_mount_path", raw)
        .map(|_| ())
        .map_err(|e| StorageLifecycleError::InvalidInput(e.to_string()))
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateSnapshotRequest {
    pub volume_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<XfsSnapshotBackend>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_mount_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<String>,
}

impl CreateSnapshotRequest {
    /// Strictly validates all request fields before calling a backend.
    pub fn validate(&self) -> Result<(), StorageLifecycleError> {
        validate_volume_id(&self.volume_id)?;
        validate_optional_label(self.label.as_deref())?;
        validate_optional_source_path(self.source_mount_path.as_deref())?;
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
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl PruneSnapshotsRequest {
    /// Strictly validates all request fields before calling a backend.
    pub fn validate(&self) -> Result<(), StorageLifecycleError> {
        validate_volume_id(&self.volume_id)?;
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
    async fn list_snapshots(
        &self,
        volume_id: &str,
    ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError>;
    async fn create_snapshot(
        &self,
        req: CreateSnapshotRequest,
    ) -> Result<SnapshotRecord, StorageLifecycleError>;
    async fn prune_snapshots(
        &self,
        req: PruneSnapshotsRequest,
    ) -> Result<PruneSnapshotsResult, StorageLifecycleError>;
    async fn check_volume_health(
        &self,
        volume_id: &str,
    ) -> Result<VolumeHealthReport, StorageLifecycleError>;
    async fn repair_volume(
        &self,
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
    async fn list_snapshots(
        &self,
        _volume_id: &str,
    ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn create_snapshot(
        &self,
        _req: CreateSnapshotRequest,
    ) -> Result<SnapshotRecord, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn prune_snapshots(
        &self,
        _req: PruneSnapshotsRequest,
    ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn check_volume_health(
        &self,
        _volume_id: &str,
    ) -> Result<VolumeHealthReport, StorageLifecycleError> {
        Err(Self::disabled())
    }

    async fn repair_volume(
        &self,
        _req: RepairVolumeRequest,
    ) -> Result<RepairVolumeResult, StorageLifecycleError> {
        Err(Self::disabled())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_backend_fails_closed_for_all_operations() {
        let backend = DisabledStorageLifecycleBackend;

        let err = backend.list_snapshots("vol-alpha").await.unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .create_snapshot(CreateSnapshotRequest {
                volume_id: "vol-alpha".to_string(),
                label: Some("pre-upgrade".to_string()),
                backend: None,
                source_mount_path: None,
                parent_snapshot_id: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .prune_snapshots(PruneSnapshotsRequest {
                volume_id: "vol-alpha".to_string(),
                keep_count: Some(3),
                max_age_secs: None,
                snapshot_ids: Vec::new(),
                dry_run: true,
                reason: Some("retention".to_string()),
            })
            .await
            .unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend.check_volume_health("vol-alpha").await.unwrap_err();
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.error_code(), "storage_lifecycle_disabled");

        let err = backend
            .repair_volume(RepairVolumeRequest {
                volume_id: "vol-alpha".to_string(),
                dry_run: true,
                allow_zero_log: false,
                reason: Some("check".to_string()),
            })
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

        assert!(
            validate_optional_source_path(Some("/var/lib/agent-resource/mounts/vol-1")).is_ok()
        );
        assert!(validate_optional_source_path(Some("relative/path")).is_err());
        assert!(validate_optional_source_path(Some("/var/lib/../etc/passwd")).is_err());

        let dup_prune = PruneSnapshotsRequest {
            volume_id: "vol-1".to_string(),
            keep_count: None,
            max_age_secs: None,
            snapshot_ids: vec!["snap-1".to_string(), "snap-1".to_string()],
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
            dry_run: false,
            reason: None,
        };
        assert!(too_many_prune.validate().is_err());
    }
}

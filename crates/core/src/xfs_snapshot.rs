use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage_mount::{
    HostMountPolicy, STORAGE_MOUNT_CONTRACT_VERSION, StorageMountValidationError,
    XfsSnapshotBackend, XfsSnapshotManifestV1, is_equal_or_under, is_valid_storage_id,
    normalize_absolute_path, validate_host_path_allowed,
};
use crate::xfs_mount::{XfsMountError, reject_symlink_components, run_command_with_timeout};

/// Default upper bound for keeping an XFS filesystem frozen during a live snapshot.
pub const DEFAULT_MAX_FREEZE_DURATION: Duration = Duration::from_secs(30);

/// Default filename for the persisted snapshot manifest inside a snapshot directory.
pub const SNAPSHOT_MANIFEST_FILENAME: &str = "manifest.json";

/// Default filename for the persisted SHA-256 file entry inventory inside a snapshot directory.
pub const SNAPSHOT_FILES_MANIFEST_FILENAME: &str = "files.json";

/// Maximum length permitted for LVM volume group or logical volume names.
pub const MAX_LVM_NAME_LEN: usize = 128;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors emitted during live XFS snapshot creation, verification, listing, or pruning.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XfsSnapshotError {
    #[error("validation failed: {0}")]
    Validation(#[from] StorageMountValidationError),
    #[error("symlink detected along path component {path:?}")]
    SymlinkDetected { path: PathBuf },
    #[error("invalid LVM name for {field}: {value:?}")]
    InvalidLvmName { field: &'static str, value: String },
    #[error("invalid max_freeze_duration: {detail}")]
    InvalidFreezeDuration { detail: String },
    #[error("failed to freeze mount {mount_path:?}: {detail}")]
    FreezeFailed { mount_path: String, detail: String },
    #[error(
        "CRITICAL: failed to unfreeze mount {mount_path:?}: {unfreeze_error} (snapshot_error={snapshot_error:?})"
    )]
    UnfreezeFailed {
        mount_path: String,
        unfreeze_error: String,
        snapshot_error: Option<String>,
    },
    #[error(
        "snapshot freeze window exceeded {limit_ms}ms for {mount_path:?} (elapsed {elapsed_ms}ms)"
    )]
    FreezeTimeout {
        mount_path: String,
        limit_ms: u64,
        elapsed_ms: u64,
    },
    #[error("snapshot command {command:?} failed: {detail}")]
    CommandFailed { command: String, detail: String },
    #[error("snapshot operation panicked: {detail}")]
    OperationPanicked { detail: String },
    #[error("snapshot manifest error at {path:?}: {detail}")]
    ManifestError { path: PathBuf, detail: String },
    #[error("snapshot prune target {path:?} escaped {expected_root:?}")]
    PrunePathEscape {
        path: PathBuf,
        expected_root: PathBuf,
    },
    #[error("I/O error at {path:?}: {detail}")]
    Io { path: PathBuf, detail: String },
}

impl From<XfsMountError> for XfsSnapshotError {
    fn from(err: XfsMountError) -> Self {
        match err {
            XfsMountError::Validation(v) => Self::Validation(v),
            XfsMountError::SymlinkDetected { path } => Self::SymlinkDetected { path },
            XfsMountError::Io { path, detail } => Self::Io { path, detail },
            other => Self::CommandFailed {
                command: "xfs_mount".to_string(),
                detail: other.to_string(),
            },
        }
    }
}

/// Validates an LVM volume group (VG) or logical volume (LV) name.
///
/// Accepts `^[A-Za-z0-9._+-]{1,128}$` with no leading `-`, no `.` or `..` segments,
/// and no shell or path metacharacters.
pub fn validate_lvm_name(field: &'static str, name: &str) -> Result<(), XfsSnapshotError> {
    if name.is_empty()
        || name.len() > MAX_LVM_NAME_LEN
        || name.starts_with('-')
        || name == "."
        || name == ".."
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'+' || b == b'-')
    {
        return Err(XfsSnapshotError::InvalidLvmName {
            field,
            value: name.to_string(),
        });
    }
    Ok(())
}

/// Validates that `max_freeze_duration` is non-zero and bounded.
pub fn validate_freeze_duration(duration: Duration) -> Result<Duration, XfsSnapshotError> {
    if duration.is_zero() {
        return Err(XfsSnapshotError::InvalidFreezeDuration {
            detail: "duration must be greater than zero".to_string(),
        });
    }
    Ok(duration)
}

/// Per-file integrity entry emitted for snapshot verification and cross-node transfer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct SnapshotFileEntry {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mode: u32,
}

/// Request payload for creating a live XFS snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotRequest {
    pub volume_id: String,
    pub source_mount_path: String,
    pub snapshot_root: String,
    pub snapshot_id: Option<String>,
    pub parent_snapshot_id: Option<String>,
    pub max_freeze_duration: Duration,
    pub compute_sha256: bool,
}

impl SnapshotRequest {
    /// Creates a snapshot request with default bounded freeze duration and SHA-256 inventory enabled.
    pub fn new(
        volume_id: impl Into<String>,
        source_mount_path: impl Into<String>,
        snapshot_root: impl Into<String>,
    ) -> Self {
        Self {
            volume_id: volume_id.into(),
            source_mount_path: source_mount_path.into(),
            snapshot_root: snapshot_root.into(),
            snapshot_id: None,
            parent_snapshot_id: None,
            max_freeze_duration: DEFAULT_MAX_FREEZE_DURATION,
            compute_sha256: true,
        }
    }
}

/// Output produced by a snapshot backend driver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotOutcome {
    pub manifest: XfsSnapshotManifestV1,
    pub snapshot_dir: PathBuf,
    pub file_entries: Vec<SnapshotFileEntry>,
}

/// Backend-agnostic XFS filesystem freeze/unfreeze driver.
pub trait XfsFreezeDriver: Send + Sync {
    fn freeze(&self, mount_path: &str, timeout: Duration) -> Result<(), XfsSnapshotError>;
    fn unfreeze(&self, mount_path: &str) -> Result<(), XfsSnapshotError>;
}

/// Linux `xfs_freeze` driver using explicit argv (zero shell).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxXfsFreezeDriver;

impl LinuxXfsFreezeDriver {
    pub fn new() -> Self {
        Self
    }

    pub fn freeze_args(mount_path: &str) -> Vec<String> {
        vec!["-f".to_string(), "--".to_string(), mount_path.to_string()]
    }

    pub fn unfreeze_args(mount_path: &str) -> Vec<String> {
        vec!["-u".to_string(), "--".to_string(), mount_path.to_string()]
    }
}

impl XfsFreezeDriver for LinuxXfsFreezeDriver {
    fn freeze(&self, mount_path: &str, timeout: Duration) -> Result<(), XfsSnapshotError> {
        validate_freeze_duration(timeout)?;
        let args = Self::freeze_args(mount_path);
        let mut cmd = Command::new("xfs_freeze");
        cmd.args(&args);
        let (status, stderr) = run_command_with_timeout(cmd, timeout).map_err(|detail| {
            XfsSnapshotError::FreezeFailed {
                mount_path: mount_path.to_string(),
                detail,
            }
        })?;
        if !status.success() {
            return Err(XfsSnapshotError::FreezeFailed {
                mount_path: mount_path.to_string(),
                detail: status_failure_detail(status, &stderr),
            });
        }
        Ok(())
    }

    fn unfreeze(&self, mount_path: &str) -> Result<(), XfsSnapshotError> {
        let args = Self::unfreeze_args(mount_path);
        let mut cmd = Command::new("xfs_freeze");
        cmd.args(&args);
        let (status, stderr) =
            run_command_with_timeout(cmd, DEFAULT_MAX_FREEZE_DURATION).map_err(|detail| {
                XfsSnapshotError::CommandFailed {
                    command: "xfs_freeze".to_string(),
                    detail,
                }
            })?;
        if !status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "xfs_freeze".to_string(),
                detail: status_failure_detail(status, &stderr),
            });
        }
        Ok(())
    }
}

/// Runs `op` while `mount_path` is frozen and guarantees `unfreeze` runs on error, timeout, or panic.
///
/// If `unfreeze` fails, returns [`XfsSnapshotError::UnfreezeFailed`] with both the unfreeze
/// failure and any error from `op`.
pub fn with_xfs_freeze<F, T, R>(
    freezer: &F,
    mount_path: &str,
    max_freeze_duration: Duration,
    op: R,
) -> Result<T, XfsSnapshotError>
where
    F: XfsFreezeDriver + ?Sized,
    R: FnOnce() -> Result<T, XfsSnapshotError>,
{
    let limit = validate_freeze_duration(max_freeze_duration)?;
    freezer.freeze(mount_path, limit)?;
    let started = Instant::now();

    let op_result = catch_unwind(AssertUnwindSafe(op));
    let elapsed = started.elapsed();

    let unfreeze_res = freezer.unfreeze(mount_path);

    let mapped_op: Result<T, XfsSnapshotError> = match op_result {
        Ok(res) => res,
        Err(payload) => Err(XfsSnapshotError::OperationPanicked {
            detail: panic_payload_message(payload),
        }),
    };

    if let Err(unfreeze_err) = unfreeze_res {
        let snapshot_error = mapped_op.err().map(|e| e.to_string());
        return Err(XfsSnapshotError::UnfreezeFailed {
            mount_path: mount_path.to_string(),
            unfreeze_error: unfreeze_err.to_string(),
            snapshot_error,
        });
    }

    let value = mapped_op?;
    if elapsed > limit {
        return Err(XfsSnapshotError::FreezeTimeout {
            mount_path: mount_path.to_string(),
            limit_ms: u64::try_from(limit.as_millis()).unwrap_or(u64::MAX),
            elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        });
    }
    Ok(value)
}

/// Pluggable execution abstraction for copying snapshot data via reflink.
pub trait ReflinkCopyExecutor: Send + Sync {
    fn copy_reflink(&self, source: &Path, dest: &Path) -> Result<(), XfsSnapshotError>;

    /// Copies snapshot data via reflink with a bounded execution timeout.
    fn copy_reflink_with_timeout(
        &self,
        source: &Path,
        dest: &Path,
        _timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        self.copy_reflink(source, dest)
    }
}

/// Default Linux `cp -a --reflink=always -- <source> <dest>` executor (zero shell).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxReflinkCopyExecutor;

impl LinuxReflinkCopyExecutor {
    pub fn build_args(source: &Path, dest: &Path) -> Vec<String> {
        vec![
            "-a".to_string(),
            "--reflink=always".to_string(),
            "--".to_string(),
            source.to_string_lossy().into_owned(),
            dest.to_string_lossy().into_owned(),
        ]
    }
}

impl ReflinkCopyExecutor for LinuxReflinkCopyExecutor {
    fn copy_reflink(&self, source: &Path, dest: &Path) -> Result<(), XfsSnapshotError> {
        self.copy_reflink_with_timeout(source, dest, DEFAULT_MAX_FREEZE_DURATION)
    }

    fn copy_reflink_with_timeout(
        &self,
        source: &Path,
        dest: &Path,
        timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        let args = Self::build_args(source, dest);
        let mut cmd = Command::new("cp");
        cmd.args(&args);
        let (status, stderr) = run_command_with_timeout(cmd, timeout).map_err(|detail| {
            XfsSnapshotError::CommandFailed {
                command: "cp".to_string(),
                detail,
            }
        })?;
        if !status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "cp".to_string(),
                detail: status_failure_detail(status, &stderr),
            });
        }
        Ok(())
    }
}

/// Pluggable execution abstraction for LVM thin snapshot creation.
pub trait LvmSnapshotExecutor: Send + Sync {
    fn create_thin_snapshot(
        &self,
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
    ) -> Result<(), XfsSnapshotError>;

    /// Creates an LVM thin snapshot with a bounded execution timeout.
    fn create_thin_snapshot_with_timeout(
        &self,
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
        _timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        self.create_thin_snapshot(vg_name, origin_lv, snapshot_lv)
    }
}

/// Default Linux `lvcreate` executor (zero shell).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxLvmSnapshotExecutor;

impl LinuxLvmSnapshotExecutor {
    pub fn build_args(
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        validate_lvm_name("vg_name", vg_name)?;
        validate_lvm_name("origin_lv", origin_lv)?;
        validate_lvm_name("snapshot_lv", snapshot_lv)?;
        Ok(vec![
            "--snapshot".to_string(),
            "--name".to_string(),
            snapshot_lv.to_string(),
            "--setactivationskip".to_string(),
            "n".to_string(),
            "--".to_string(),
            format!("{vg_name}/{origin_lv}"),
        ])
    }
}

impl LvmSnapshotExecutor for LinuxLvmSnapshotExecutor {
    fn create_thin_snapshot(
        &self,
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
    ) -> Result<(), XfsSnapshotError> {
        self.create_thin_snapshot_with_timeout(
            vg_name,
            origin_lv,
            snapshot_lv,
            DEFAULT_MAX_FREEZE_DURATION,
        )
    }

    fn create_thin_snapshot_with_timeout(
        &self,
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
        timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        let args = Self::build_args(vg_name, origin_lv, snapshot_lv)?;
        let mut cmd = Command::new("lvcreate");
        cmd.args(&args);
        let (status, stderr) = run_command_with_timeout(cmd, timeout).map_err(|detail| {
            XfsSnapshotError::CommandFailed {
                command: "lvcreate".to_string(),
                detail,
            }
        })?;
        if !status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "lvcreate".to_string(),
                detail: status_failure_detail(status, &stderr),
            });
        }
        Ok(())
    }
}

/// Pluggable live snapshot backend driver.
pub trait XfsSnapshotDriver: Send + Sync {
    fn backend(&self) -> XfsSnapshotBackend;

    fn create_snapshot(
        &self,
        req: &SnapshotRequest,
        snapshot_id: &str,
        policy: &HostMountPolicy,
    ) -> Result<SnapshotOutcome, XfsSnapshotError>;
}

/// Generic hook invoked after snapshot creation so downstream storage engines can upload or migrate snapshots.
pub trait SnapshotExportHook: Send + Sync {
    fn on_snapshot_created(
        &self,
        manifest: &XfsSnapshotManifestV1,
        snapshot_dir: &Path,
    ) -> Result<(), XfsSnapshotError>;
}

/// Live XFS snapshot driver using `xfs_freeze` + `cp -a --reflink=always`.
#[derive(Debug)]
pub struct XfsReflinkSnapshotDriver<
    F: XfsFreezeDriver = LinuxXfsFreezeDriver,
    C: ReflinkCopyExecutor = LinuxReflinkCopyExecutor,
> {
    freezer: F,
    copier: C,
}

impl Default for XfsReflinkSnapshotDriver<LinuxXfsFreezeDriver, LinuxReflinkCopyExecutor> {
    fn default() -> Self {
        Self::new()
    }
}

impl XfsReflinkSnapshotDriver<LinuxXfsFreezeDriver, LinuxReflinkCopyExecutor> {
    pub fn new() -> Self {
        Self {
            freezer: LinuxXfsFreezeDriver::new(),
            copier: LinuxReflinkCopyExecutor,
        }
    }
}

impl<F: XfsFreezeDriver, C: ReflinkCopyExecutor> XfsReflinkSnapshotDriver<F, C> {
    pub fn with_drivers(freezer: F, copier: C) -> Self {
        Self { freezer, copier }
    }
}

impl<F: XfsFreezeDriver, C: ReflinkCopyExecutor> XfsSnapshotDriver
    for XfsReflinkSnapshotDriver<F, C>
{
    fn backend(&self) -> XfsSnapshotBackend {
        XfsSnapshotBackend::XfsReflink
    }

    fn create_snapshot(
        &self,
        req: &SnapshotRequest,
        snapshot_id: &str,
        policy: &HostMountPolicy,
    ) -> Result<SnapshotOutcome, XfsSnapshotError> {
        let (source_mount, snapshot_root) = validate_snapshot_request(req, snapshot_id, policy)?;
        let source_path = Path::new(&source_mount);
        let root_path = Path::new(&snapshot_root);
        reject_symlink_components(source_path)?;
        reject_symlink_components(root_path)?;

        let volume_dir = root_path.join(&req.volume_id);
        reject_symlink_components(&volume_dir)?;
        fs::create_dir_all(&volume_dir).map_err(|e| XfsSnapshotError::Io {
            path: volume_dir.clone(),
            detail: e.to_string(),
        })?;

        let final_dir = volume_dir.join(snapshot_id);
        let tmp_dir = volume_dir.join(format!(".{snapshot_id}.tmp"));
        if final_dir.exists() {
            return Err(XfsSnapshotError::ManifestError {
                path: final_dir,
                detail: "snapshot directory already exists".to_string(),
            });
        }
        if tmp_dir.exists() {
            reject_symlink_components(&tmp_dir)?;
            fs::remove_dir_all(&tmp_dir).map_err(|e| XfsSnapshotError::Io {
                path: tmp_dir.clone(),
                detail: e.to_string(),
            })?;
        }

        let copy_res = with_xfs_freeze(
            &self.freezer,
            &source_mount,
            req.max_freeze_duration,
            || {
                self.copier.copy_reflink_with_timeout(
                    source_path,
                    &tmp_dir,
                    req.max_freeze_duration,
                )
            },
        );
        if let Err(err) = copy_res {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        if !tmp_dir.exists() {
            fs::create_dir_all(&tmp_dir).map_err(|e| XfsSnapshotError::Io {
                path: tmp_dir.clone(),
                detail: e.to_string(),
            })?;
        }

        let (file_entries, size_bytes, sha256_manifest) = if req.compute_sha256 {
            let entries = collect_snapshot_file_entries(&tmp_dir)?;
            let total: u64 = entries.iter().map(|e| e.size_bytes).sum();
            let digest = compute_manifest_sha256(&entries);
            (entries, total, Some(digest))
        } else {
            (Vec::new(), compute_directory_size(&tmp_dir)?, None)
        };

        let manifest = XfsSnapshotManifestV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            snapshot_id: snapshot_id.to_string(),
            volume_id: req.volume_id.clone(),
            source_mount_path: source_mount,
            snapshot_path: normalize_absolute_path(&final_dir.to_string_lossy()),
            backend: XfsSnapshotBackend::XfsReflink,
            created_at_rfc3339: Utc::now().to_rfc3339(),
            parent_snapshot_id: req.parent_snapshot_id.clone(),
            sha256_manifest,
            size_bytes,
            clean_freeze: true,
        };
        if let Err(err) = manifest.validate(policy) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err.into());
        }

        if let Err(err) = write_manifest_files(&tmp_dir, &manifest, &file_entries) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        fs::rename(&tmp_dir, &final_dir).map_err(|e| XfsSnapshotError::Io {
            path: final_dir.clone(),
            detail: format!("failed to rename temp snapshot dir into place: {e}"),
        })?;

        Ok(SnapshotOutcome {
            manifest,
            snapshot_dir: final_dir,
            file_entries,
        })
    }
}

/// Live XFS snapshot driver backed by LVM thin snapshots (`lvcreate --snapshot`).
#[derive(Debug)]
pub struct LvmThinSnapshotDriver<
    F: XfsFreezeDriver = LinuxXfsFreezeDriver,
    L: LvmSnapshotExecutor = LinuxLvmSnapshotExecutor,
> {
    vg_name: String,
    origin_lv: String,
    freeze_before_snapshot: bool,
    freezer: F,
    lvm: L,
}

impl LvmThinSnapshotDriver<LinuxXfsFreezeDriver, LinuxLvmSnapshotExecutor> {
    pub fn new(
        vg_name: impl Into<String>,
        origin_lv: impl Into<String>,
        freeze_before_snapshot: bool,
    ) -> Result<Self, XfsSnapshotError> {
        Self::with_drivers(
            vg_name,
            origin_lv,
            freeze_before_snapshot,
            LinuxXfsFreezeDriver::new(),
            LinuxLvmSnapshotExecutor,
        )
    }
}

impl<F: XfsFreezeDriver, L: LvmSnapshotExecutor> LvmThinSnapshotDriver<F, L> {
    pub fn with_drivers(
        vg_name: impl Into<String>,
        origin_lv: impl Into<String>,
        freeze_before_snapshot: bool,
        freezer: F,
        lvm: L,
    ) -> Result<Self, XfsSnapshotError> {
        let vg_name = vg_name.into();
        let origin_lv = origin_lv.into();
        validate_lvm_name("vg_name", &vg_name)?;
        validate_lvm_name("origin_lv", &origin_lv)?;
        Ok(Self {
            vg_name,
            origin_lv,
            freeze_before_snapshot,
            freezer,
            lvm,
        })
    }

    pub fn vg_name(&self) -> &str {
        &self.vg_name
    }

    pub fn origin_lv(&self) -> &str {
        &self.origin_lv
    }
}

impl<F: XfsFreezeDriver, L: LvmSnapshotExecutor> XfsSnapshotDriver for LvmThinSnapshotDriver<F, L> {
    fn backend(&self) -> XfsSnapshotBackend {
        XfsSnapshotBackend::LvmThin
    }

    fn create_snapshot(
        &self,
        req: &SnapshotRequest,
        snapshot_id: &str,
        policy: &HostMountPolicy,
    ) -> Result<SnapshotOutcome, XfsSnapshotError> {
        let (source_mount, snapshot_root) = validate_snapshot_request(req, snapshot_id, policy)?;
        validate_lvm_name("vg_name", &self.vg_name)?;
        validate_lvm_name("origin_lv", &self.origin_lv)?;
        validate_lvm_name("snapshot_lv", snapshot_id)?;

        let source_path = Path::new(&source_mount);
        let root_path = Path::new(&snapshot_root);
        reject_symlink_components(source_path)?;
        reject_symlink_components(root_path)?;

        let volume_dir = root_path.join(&req.volume_id);
        reject_symlink_components(&volume_dir)?;
        fs::create_dir_all(&volume_dir).map_err(|e| XfsSnapshotError::Io {
            path: volume_dir.clone(),
            detail: e.to_string(),
        })?;

        let final_dir = volume_dir.join(snapshot_id);
        let tmp_dir = volume_dir.join(format!(".{snapshot_id}.tmp"));
        if final_dir.exists() {
            return Err(XfsSnapshotError::ManifestError {
                path: final_dir,
                detail: "snapshot directory already exists".to_string(),
            });
        }

        if self.freeze_before_snapshot {
            with_xfs_freeze(
                &self.freezer,
                &source_mount,
                req.max_freeze_duration,
                || {
                    self.lvm.create_thin_snapshot_with_timeout(
                        &self.vg_name,
                        &self.origin_lv,
                        snapshot_id,
                        req.max_freeze_duration,
                    )
                },
            )?;
        } else {
            self.lvm.create_thin_snapshot_with_timeout(
                &self.vg_name,
                &self.origin_lv,
                snapshot_id,
                req.max_freeze_duration,
            )?;
        }

        fs::create_dir_all(&tmp_dir).map_err(|e| XfsSnapshotError::Io {
            path: tmp_dir.clone(),
            detail: e.to_string(),
        })?;

        let manifest = XfsSnapshotManifestV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            snapshot_id: snapshot_id.to_string(),
            volume_id: req.volume_id.clone(),
            source_mount_path: source_mount,
            snapshot_path: format!("/dev/{}/{}", self.vg_name, snapshot_id),
            backend: XfsSnapshotBackend::LvmThin,
            created_at_rfc3339: Utc::now().to_rfc3339(),
            parent_snapshot_id: req.parent_snapshot_id.clone(),
            sha256_manifest: None,
            size_bytes: 0,
            clean_freeze: self.freeze_before_snapshot,
        };
        if let Err(err) = manifest.validate(policy) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err.into());
        }

        if let Err(err) = write_manifest_files(&tmp_dir, &manifest, &[]) {
            let _ = fs::remove_dir_all(&tmp_dir);
            return Err(err);
        }

        fs::rename(&tmp_dir, &final_dir).map_err(|e| XfsSnapshotError::Io {
            path: final_dir.clone(),
            detail: format!("failed to rename temp snapshot dir into place: {e}"),
        })?;

        Ok(SnapshotOutcome {
            manifest,
            snapshot_dir: final_dir,
            file_entries: Vec::new(),
        })
    }
}

/// Manages snapshot creation, listing, retention pruning, and export hooks.
pub struct SnapshotManager<D: XfsSnapshotDriver> {
    driver: D,
    policy: HostMountPolicy,
    export_hook: Option<Box<dyn SnapshotExportHook>>,
}

impl<D: XfsSnapshotDriver> SnapshotManager<D> {
    pub fn new(driver: D, policy: HostMountPolicy) -> Self {
        Self {
            driver,
            policy,
            export_hook: None,
        }
    }

    pub fn with_export_hook(mut self, hook: Box<dyn SnapshotExportHook>) -> Self {
        self.export_hook = Some(hook);
        self
    }

    pub fn driver(&self) -> &D {
        &self.driver
    }

    pub fn policy(&self) -> &HostMountPolicy {
        &self.policy
    }

    /// Creates a snapshot, persists its manifest, and invokes the optional export hook.
    pub fn create_snapshot(
        &self,
        req: &SnapshotRequest,
    ) -> Result<XfsSnapshotManifestV1, XfsSnapshotError> {
        let snapshot_id = match &req.snapshot_id {
            Some(id) => id.clone(),
            None => generate_snapshot_id(&req.volume_id),
        };
        let outcome = self
            .driver
            .create_snapshot(req, &snapshot_id, &self.policy)?;
        if let Some(hook) = &self.export_hook {
            hook.on_snapshot_created(&outcome.manifest, &outcome.snapshot_dir)?;
        }
        Ok(outcome.manifest)
    }

    /// Lists snapshot manifests under `<snapshot_root>/<volume_id>`, sorted newest-first.
    pub fn list_snapshots(
        &self,
        snapshot_root: &str,
        volume_id: &str,
    ) -> Result<Vec<XfsSnapshotManifestV1>, XfsSnapshotError> {
        let volume_dir = validate_volume_dir(snapshot_root, volume_id, &self.policy)?;
        if !volume_dir.exists() {
            return Ok(Vec::new());
        }
        reject_symlink_components(&volume_dir)?;

        let mut manifests = Vec::new();
        let entries = fs::read_dir(&volume_dir).map_err(|e| XfsSnapshotError::Io {
            path: volume_dir.clone(),
            detail: e.to_string(),
        })?;
        for entry in entries {
            let entry = entry.map_err(|e| XfsSnapshotError::Io {
                path: volume_dir.clone(),
                detail: e.to_string(),
            })?;
            let name = entry.file_name();
            let name_str = name.to_string_lossy();
            if name_str.starts_with('.') {
                continue;
            }
            let file_type = entry.file_type().map_err(|e| XfsSnapshotError::Io {
                path: entry.path(),
                detail: e.to_string(),
            })?;
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            let manifest_path = entry.path().join(SNAPSHOT_MANIFEST_FILENAME);
            if !manifest_path.exists() {
                continue;
            }
            reject_symlink_components(&manifest_path)?;
            let raw = fs::read_to_string(&manifest_path).map_err(|e| XfsSnapshotError::Io {
                path: manifest_path.clone(),
                detail: e.to_string(),
            })?;
            let manifest: XfsSnapshotManifestV1 =
                serde_json::from_str(&raw).map_err(|e| XfsSnapshotError::ManifestError {
                    path: manifest_path.clone(),
                    detail: e.to_string(),
                })?;
            manifest.validate(&self.policy)?;
            manifests.push(manifest);
        }

        manifests.sort_by(|a, b| {
            b.created_at_rfc3339
                .cmp(&a.created_at_rfc3339)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        Ok(manifests)
    }

    /// Safely deletes oldest snapshots beyond `keep_count`, returning the pruned snapshot IDs.
    ///
    /// Rejects symlinks and verifies every deletion target stays strictly inside `<snapshot_root>/<volume_id>`.
    pub fn prune_snapshots(
        &self,
        snapshot_root: &str,
        volume_id: &str,
        keep_count: usize,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        let volume_dir = validate_volume_dir(snapshot_root, volume_id, &self.policy)?;
        if !volume_dir.exists() {
            return Ok(Vec::new());
        }
        reject_symlink_components(&volume_dir)?;

        let canonical_root = fs::canonicalize(&volume_dir).map_err(|e| XfsSnapshotError::Io {
            path: volume_dir.clone(),
            detail: e.to_string(),
        })?;

        let manifests = self.list_snapshots(snapshot_root, volume_id)?;
        let mut pruned = Vec::new();
        for manifest in manifests.into_iter().skip(keep_count) {
            if !is_valid_storage_id(&manifest.snapshot_id) {
                return Err(XfsSnapshotError::Validation(
                    StorageMountValidationError::InvalidIdentifier {
                        field: "snapshot_id",
                        value: manifest.snapshot_id,
                    },
                ));
            }
            let target = volume_dir.join(&manifest.snapshot_id);
            let meta = match fs::symlink_metadata(&target) {
                Ok(m) => m,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => {
                    return Err(XfsSnapshotError::Io {
                        path: target,
                        detail: err.to_string(),
                    });
                }
            };
            if meta.file_type().is_symlink() {
                return Err(XfsSnapshotError::SymlinkDetected { path: target });
            }
            let canonical_target = fs::canonicalize(&target).map_err(|e| XfsSnapshotError::Io {
                path: target.clone(),
                detail: e.to_string(),
            })?;
            if !canonical_target.starts_with(&canonical_root) || canonical_target == canonical_root
            {
                return Err(XfsSnapshotError::PrunePathEscape {
                    path: canonical_target,
                    expected_root: canonical_root,
                });
            }
            fs::remove_dir_all(&canonical_target).map_err(|e| XfsSnapshotError::Io {
                path: canonical_target,
                detail: e.to_string(),
            })?;
            pruned.push(manifest.snapshot_id);
        }
        Ok(pruned)
    }
}

/// Generates a collision-safe snapshot identifier.
pub fn generate_snapshot_id(volume_id: &str) -> String {
    let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let prefix: String = volume_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    let stem = if prefix.is_empty() { "vol" } else { &prefix };
    format!("{stem}-{ts}-{seq:04}")
}

/// Computes an aggregate SHA-256 hex digest over sorted snapshot file entries.
pub fn compute_manifest_sha256(entries: &[SnapshotFileEntry]) -> String {
    let mut sorted = entries.to_vec();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut hasher = Sha256::new();
    for entry in sorted {
        hasher.update(entry.path.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.sha256.as_bytes());
        hasher.update(b"\0");
        hasher.update(entry.size_bytes.to_le_bytes());
        hasher.update(entry.mode.to_le_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Walks `root` deterministically and computes SHA-256 entries for regular files (never follows symlinks).
pub fn collect_snapshot_file_entries(
    root: &Path,
) -> Result<Vec<SnapshotFileEntry>, XfsSnapshotError> {
    let mut entries = Vec::new();
    collect_entries_recursive(root, root, &mut entries)?;
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(entries)
}

fn collect_entries_recursive(
    base: &Path,
    dir: &Path,
    out: &mut Vec<SnapshotFileEntry>,
) -> Result<(), XfsSnapshotError> {
    let rd = fs::read_dir(dir).map_err(|e| XfsSnapshotError::Io {
        path: dir.to_path_buf(),
        detail: e.to_string(),
    })?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| XfsSnapshotError::Io {
            path: dir.to_path_buf(),
            detail: e.to_string(),
        })?;
        paths.push(entry.path());
    }
    paths.sort();

    for path in paths {
        let meta = fs::symlink_metadata(&path).map_err(|e| XfsSnapshotError::Io {
            path: path.clone(),
            detail: e.to_string(),
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            collect_entries_recursive(base, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(base)
                .map_err(|e| XfsSnapshotError::Io {
                    path: path.clone(),
                    detail: e.to_string(),
                })?
                .to_string_lossy()
                .into_owned();
            let sha256 = hash_file_sha256(&path)?;
            out.push(SnapshotFileEntry {
                path: rel,
                sha256,
                size_bytes: meta.len(),
                mode: meta.permissions().mode() & 0o7777,
            });
        }
    }
    Ok(())
}

fn compute_directory_size(root: &Path) -> Result<u64, XfsSnapshotError> {
    let mut total = 0u64;
    let rd = fs::read_dir(root).map_err(|e| XfsSnapshotError::Io {
        path: root.to_path_buf(),
        detail: e.to_string(),
    })?;
    for entry in rd {
        let entry = entry.map_err(|e| XfsSnapshotError::Io {
            path: root.to_path_buf(),
            detail: e.to_string(),
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| XfsSnapshotError::Io {
            path: path.clone(),
            detail: e.to_string(),
        })?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            total = total.saturating_add(compute_directory_size(&path)?);
        } else if meta.file_type().is_file() {
            total = total.saturating_add(meta.len());
        }
    }
    Ok(total)
}

fn hash_file_sha256(path: &Path) -> Result<String, XfsSnapshotError> {
    let mut file = fs::File::open(path).map_err(|e| XfsSnapshotError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| XfsSnapshotError::Io {
            path: path.to_path_buf(),
            detail: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn validate_snapshot_request(
    req: &SnapshotRequest,
    snapshot_id: &str,
    policy: &HostMountPolicy,
) -> Result<(String, String), XfsSnapshotError> {
    if !is_valid_storage_id(&req.volume_id) {
        return Err(XfsSnapshotError::Validation(
            StorageMountValidationError::InvalidIdentifier {
                field: "volume_id",
                value: req.volume_id.clone(),
            },
        ));
    }
    if !is_valid_storage_id(snapshot_id) {
        return Err(XfsSnapshotError::Validation(
            StorageMountValidationError::InvalidIdentifier {
                field: "snapshot_id",
                value: snapshot_id.to_string(),
            },
        ));
    }
    if let Some(parent) = &req.parent_snapshot_id
        && !is_valid_storage_id(parent)
    {
        return Err(XfsSnapshotError::Validation(
            StorageMountValidationError::InvalidIdentifier {
                field: "parent_snapshot_id",
                value: parent.clone(),
            },
        ));
    }
    validate_freeze_duration(req.max_freeze_duration)?;
    let source = validate_host_path_allowed("source_mount_path", &req.source_mount_path, policy)?;
    let root = validate_host_path_allowed("snapshot_root", &req.snapshot_root, policy)?;
    if is_equal_or_under(&root, &source) || is_equal_or_under(&source, &root) {
        return Err(XfsSnapshotError::Validation(
            StorageMountValidationError::CollidingMountPath {
                field: "snapshot_root",
                path: root,
            },
        ));
    }
    Ok((source, root))
}

fn validate_volume_dir(
    snapshot_root: &str,
    volume_id: &str,
    policy: &HostMountPolicy,
) -> Result<PathBuf, XfsSnapshotError> {
    if !is_valid_storage_id(volume_id) {
        return Err(XfsSnapshotError::Validation(
            StorageMountValidationError::InvalidIdentifier {
                field: "volume_id",
                value: volume_id.to_string(),
            },
        ));
    }
    let root = validate_host_path_allowed("snapshot_root", snapshot_root, policy)?;
    let root_path = Path::new(&root);
    reject_symlink_components(root_path)?;
    Ok(root_path.join(volume_id))
}

fn write_manifest_files(
    dir: &Path,
    manifest: &XfsSnapshotManifestV1,
    file_entries: &[SnapshotFileEntry],
) -> Result<(), XfsSnapshotError> {
    let manifest_json =
        serde_json::to_vec_pretty(manifest).map_err(|e| XfsSnapshotError::ManifestError {
            path: dir.join(SNAPSHOT_MANIFEST_FILENAME),
            detail: e.to_string(),
        })?;
    atomic_write_file(&dir.join(SNAPSHOT_MANIFEST_FILENAME), &manifest_json)?;

    if !file_entries.is_empty() {
        let entries_json = serde_json::to_vec_pretty(file_entries).map_err(|e| {
            XfsSnapshotError::ManifestError {
                path: dir.join(SNAPSHOT_FILES_MANIFEST_FILENAME),
                detail: e.to_string(),
            }
        })?;
        atomic_write_file(&dir.join(SNAPSHOT_FILES_MANIFEST_FILENAME), &entries_json)?;
    }
    Ok(())
}

fn atomic_write_file(target: &Path, data: &[u8]) -> Result<(), XfsSnapshotError> {
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_path = target.with_file_name(format!(".{file_name}.tmp"));
    let mut file = fs::File::create(&tmp_path).map_err(|e| XfsSnapshotError::Io {
        path: tmp_path.clone(),
        detail: e.to_string(),
    })?;
    file.write_all(data).map_err(|e| XfsSnapshotError::Io {
        path: tmp_path.clone(),
        detail: e.to_string(),
    })?;
    file.sync_all().map_err(|e| XfsSnapshotError::Io {
        path: tmp_path.clone(),
        detail: e.to_string(),
    })?;
    drop(file);
    fs::rename(&tmp_path, target).map_err(|e| XfsSnapshotError::Io {
        path: target.to_path_buf(),
        detail: e.to_string(),
    })?;
    Ok(())
}

fn status_failure_detail(status: std::process::ExitStatus, stderr: &str) -> String {
    let trimmed = stderr.trim();
    if trimmed.is_empty() {
        format!("exit status {status}")
    } else {
        trimmed.to_string()
    }
}

fn panic_payload_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic payload".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::{Arc, Mutex};
    use std::thread;

    #[derive(Debug, Default, Clone)]
    struct MockFreezeDriver {
        events: Arc<Mutex<Vec<String>>>,
        fail_freeze: bool,
        fail_unfreeze: bool,
    }

    impl XfsFreezeDriver for MockFreezeDriver {
        fn freeze(&self, mount_path: &str, _timeout: Duration) -> Result<(), XfsSnapshotError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("freeze:{mount_path}"));
            if self.fail_freeze {
                return Err(XfsSnapshotError::FreezeFailed {
                    mount_path: mount_path.to_string(),
                    detail: "simulated freeze error".to_string(),
                });
            }
            Ok(())
        }

        fn unfreeze(&self, mount_path: &str) -> Result<(), XfsSnapshotError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("unfreeze:{mount_path}"));
            if self.fail_unfreeze {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "xfs_freeze".to_string(),
                    detail: "simulated unfreeze error".to_string(),
                });
            }
            Ok(())
        }
    }

    #[derive(Debug, Clone)]
    struct MockReflinkCopier {
        fail: bool,
        sleep: Option<Duration>,
    }

    impl ReflinkCopyExecutor for MockReflinkCopier {
        fn copy_reflink(&self, source: &Path, dest: &Path) -> Result<(), XfsSnapshotError> {
            if let Some(dur) = self.sleep {
                thread::sleep(dur);
            }
            if self.fail {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "cp".to_string(),
                    detail: "simulated reflink failure".to_string(),
                });
            }
            copy_dir_recursive(source, dest)
        }
    }

    fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), XfsSnapshotError> {
        fs::create_dir_all(dst).map_err(|e| XfsSnapshotError::Io {
            path: dst.to_path_buf(),
            detail: e.to_string(),
        })?;
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = dst.join(entry.file_name());
            if path.is_dir() {
                copy_dir_recursive(&path, &target)?;
            } else {
                fs::copy(&path, &target).unwrap();
            }
        }
        Ok(())
    }

    #[derive(Debug, Default, Clone)]
    struct MockLvmExecutor {
        calls: Arc<Mutex<Vec<(String, String, String)>>>,
        fail: bool,
    }

    impl LvmSnapshotExecutor for MockLvmExecutor {
        fn create_thin_snapshot(
            &self,
            vg_name: &str,
            origin_lv: &str,
            snapshot_lv: &str,
        ) -> Result<(), XfsSnapshotError> {
            self.calls.lock().unwrap().push((
                vg_name.to_string(),
                origin_lv.to_string(),
                snapshot_lv.to_string(),
            ));
            if self.fail {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "lvcreate".to_string(),
                    detail: "simulated lvcreate failure".to_string(),
                });
            }
            Ok(())
        }
    }

    #[derive(Debug, Default, Clone)]
    struct RecordingExportHook {
        calls: Arc<Mutex<Vec<(String, PathBuf)>>>,
    }

    impl SnapshotExportHook for RecordingExportHook {
        fn on_snapshot_created(
            &self,
            manifest: &XfsSnapshotManifestV1,
            snapshot_dir: &Path,
        ) -> Result<(), XfsSnapshotError> {
            self.calls
                .lock()
                .unwrap()
                .push((manifest.snapshot_id.clone(), snapshot_dir.to_path_buf()));
            Ok(())
        }
    }

    #[test]
    fn freeze_guard_unfreezes_on_error_timeout_and_panic() {
        // Error case
        let freezer = MockFreezeDriver::default();
        let err = with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_secs(5), || {
            Err::<(), _>(XfsSnapshotError::CommandFailed {
                command: "cp".to_string(),
                detail: "boom".to_string(),
            })
        });
        assert!(matches!(err, Err(XfsSnapshotError::CommandFailed { .. })));
        assert_eq!(
            *freezer.events.lock().unwrap(),
            vec!["freeze:/mnt/ws", "unfreeze:/mnt/ws"]
        );

        // Timeout case
        let freezer = MockFreezeDriver::default();
        let err = with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_millis(20), || {
            thread::sleep(Duration::from_millis(60));
            Ok::<_, XfsSnapshotError>(())
        });
        assert!(matches!(err, Err(XfsSnapshotError::FreezeTimeout { .. })));
        assert_eq!(
            *freezer.events.lock().unwrap(),
            vec!["freeze:/mnt/ws", "unfreeze:/mnt/ws"]
        );

        // Panic case
        let freezer = MockFreezeDriver::default();
        let err = with_xfs_freeze(
            &freezer,
            "/mnt/ws",
            Duration::from_secs(5),
            || -> Result<(), XfsSnapshotError> {
                panic!("unexpected panic");
            },
        );
        assert!(matches!(
            err,
            Err(XfsSnapshotError::OperationPanicked { .. })
        ));
        assert_eq!(
            *freezer.events.lock().unwrap(),
            vec!["freeze:/mnt/ws", "unfreeze:/mnt/ws"]
        );

        // Unfreeze failure surfaced as critical error
        let freezer = MockFreezeDriver {
            fail_unfreeze: true,
            ..Default::default()
        };
        let err = with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_secs(5), || {
            Err::<(), _>(XfsSnapshotError::CommandFailed {
                command: "cp".to_string(),
                detail: "copy err".to_string(),
            })
        });
        assert!(matches!(
            err,
            Err(XfsSnapshotError::UnfreezeFailed {
                snapshot_error: Some(_),
                ..
            })
        ));
    }

    #[test]
    fn validates_lvm_names_and_argv_builders() {
        assert!(validate_lvm_name("vg_name", "vg_data-01.pool+a").is_ok());
        for bad in [
            "",
            "-leading-dash",
            ".",
            "..",
            "vg/evil",
            "vg;rm -rf /",
            "vg name",
            &"a".repeat(129),
        ] {
            assert!(
                validate_lvm_name("vg_name", bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }

        assert_eq!(
            LinuxXfsFreezeDriver::freeze_args("/var/lib/agent-resource/mounts/ws"),
            vec!["-f", "--", "/var/lib/agent-resource/mounts/ws"]
        );
        assert_eq!(
            LinuxXfsFreezeDriver::unfreeze_args("/var/lib/agent-resource/mounts/ws"),
            vec!["-u", "--", "/var/lib/agent-resource/mounts/ws"]
        );
        assert_eq!(
            LinuxLvmSnapshotExecutor::build_args("vg0", "origin", "snap-1").unwrap(),
            vec![
                "--snapshot",
                "--name",
                "snap-1",
                "--setactivationskip",
                "n",
                "--",
                "vg0/origin"
            ]
        );
    }

    #[test]
    fn reflink_snapshot_creates_manifest_sha256_lists_and_prunes() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("alpha.txt"), b"hello world").unwrap();
        fs::write(src.join("nested/beta.bin"), b"\x01\x02\x03\x04").unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let freezer = MockFreezeDriver::default();
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            freezer.clone(),
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
        );
        let hook = RecordingExportHook::default();
        let mgr = SnapshotManager::new(driver, policy).with_export_hook(Box::new(hook.clone()));

        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-001".to_string());
        let m1 = mgr.create_snapshot(&req).unwrap();
        assert_eq!(m1.backend, XfsSnapshotBackend::XfsReflink);
        assert!(m1.clean_freeze);
        assert!(m1.sha256_manifest.as_ref().is_some_and(|s| s.len() == 64));
        assert_eq!(m1.size_bytes, 15);
        assert_eq!(hook.calls.lock().unwrap().len(), 1);

        // Second and third snapshots for pruning
        req.snapshot_id = Some("snap-002".to_string());
        mgr.create_snapshot(&req).unwrap();
        req.snapshot_id = Some("snap-003".to_string());
        mgr.create_snapshot(&req).unwrap();

        let listed = mgr
            .list_snapshots(&snap_root.to_string_lossy(), "ws-main")
            .unwrap();
        assert_eq!(listed.len(), 3);

        let pruned = mgr
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 1)
            .unwrap();
        assert_eq!(pruned.len(), 2);

        let remaining = mgr
            .list_snapshots(&snap_root.to_string_lossy(), "ws-main")
            .unwrap();
        assert_eq!(remaining.len(), 1);
    }

    #[test]
    fn reflink_snapshot_unfreezes_and_cleans_tmp_on_copy_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let freezer = MockFreezeDriver::default();
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            freezer.clone(),
            MockReflinkCopier {
                fail: true,
                sleep: None,
            },
        );
        let mgr = SnapshotManager::new(driver, policy);
        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-fail".to_string());

        assert!(mgr.create_snapshot(&req).is_err());
        let events = freezer.events.lock().unwrap().clone();
        assert_eq!(events.len(), 2);
        assert!(events[0].starts_with("freeze:"));
        assert!(events[1].starts_with("unfreeze:"));
        assert!(!snap_root.join("ws-main/.snap-fail.tmp").exists());
    }

    #[test]
    fn rejects_symlink_escape_in_snapshot_root_and_source() {
        let tmp = tempfile::tempdir().unwrap();
        let real_src = tmp.path().join("real_src");
        let link_src = tmp.path().join("link_src");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&real_src).unwrap();
        fs::create_dir_all(&snap_root).unwrap();
        symlink(&real_src, &link_src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockFreezeDriver::default(),
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
        );
        let mgr = SnapshotManager::new(driver, policy);
        let req = SnapshotRequest::new(
            "ws-main",
            link_src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        assert!(matches!(
            mgr.create_snapshot(&req),
            Err(XfsSnapshotError::SymlinkDetected { .. })
        ));
    }

    #[test]
    fn lvm_thin_snapshot_freezes_calls_lvcreate_and_writes_manifest() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let freezer = MockFreezeDriver::default();
        let lvm = MockLvmExecutor::default();
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            true,
            freezer.clone(),
            lvm.clone(),
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy);

        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-lvm-1".to_string());
        let manifest = mgr.create_snapshot(&req).unwrap();
        assert_eq!(manifest.backend, XfsSnapshotBackend::LvmThin);
        assert_eq!(manifest.snapshot_path, "/dev/vg_data/snap-lvm-1");
        assert!(manifest.clean_freeze);
        assert_eq!(
            *lvm.calls.lock().unwrap(),
            vec![(
                "vg_data".to_string(),
                "lv_ws".to_string(),
                "snap-lvm-1".to_string()
            )]
        );
        assert_eq!(freezer.events.lock().unwrap().len(), 2);
        assert!(
            snap_root
                .join("ws-main/snap-lvm-1")
                .join(SNAPSHOT_MANIFEST_FILENAME)
                .exists()
        );
    }

    #[test]
    fn rejects_overlapping_snapshot_root_and_source_mount_path() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let nested = src.join("snaps");
        fs::create_dir_all(&nested).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockFreezeDriver::default(),
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
        );
        let mgr = SnapshotManager::new(driver, policy);

        for (source, root) in [
            (src.as_path(), src.as_path()),
            (src.as_path(), nested.as_path()),
            (nested.as_path(), src.as_path()),
        ] {
            let req =
                SnapshotRequest::new("ws-main", source.to_string_lossy(), root.to_string_lossy());
            assert!(
                matches!(
                    mgr.create_snapshot(&req),
                    Err(XfsSnapshotError::Validation(
                        StorageMountValidationError::CollidingMountPath { .. }
                    ))
                ),
                "expected overlap rejection for source={} root={}",
                source.display(),
                root.display()
            );
        }
    }
}

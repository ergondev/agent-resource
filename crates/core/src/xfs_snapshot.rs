use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::storage_mount::{
    HostMountPolicy, HostXfsMountSpec, STORAGE_MOUNT_CONTRACT_VERSION, StorageMountClass,
    StorageMountValidationError, XfsSnapshotBackend, XfsSnapshotManifestV1, is_equal_or_under,
    is_valid_storage_id, normalize_absolute_path, validate_host_path_allowed,
    validate_mount_target_not_protected,
};
use crate::xfs_mount::{
    CommandRunError, DeviceInspector, LinuxDeviceInspector, MountInfoEntry, MountTableInspector,
    ProcMountInfoInspector, XfsMountError, open_dir_nofollow, random_hex_nonce,
    reject_symlink_components, resolve_command_binary, run_command_with_timeout,
    run_command_with_timeout_captured,
};

/// Minimum allowed `max_freeze_duration` (prevents callers from triggering premature kills).
pub const MIN_ALLOWED_FREEZE_DURATION: Duration = Duration::from_secs(1);

/// Minimum allowed timeout for LVM commands (`lvcreate`, `lvremove`, `lvs`, `dmsetup`).
pub const MIN_LVM_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);

/// Default upper bound for keeping an XFS filesystem frozen during a live snapshot.
pub const DEFAULT_MAX_FREEZE_DURATION: Duration = Duration::from_secs(30);

/// Hard upper bound permitted for `max_freeze_duration` (5 minutes).
pub const MAX_ALLOWED_FREEZE_DURATION: Duration = Duration::from_secs(300);

/// Prefix for per-invocation LVM tags attached to newly created thin snapshots so timeout
/// recovery only ever removes an orphan LV created by this exact invocation.
pub const LVM_NONCE_TAG_PREFIX: &str = "agent-resource-nonce-";

/// Subdirectory inside `<snapshot_root>/<volume_id>/<snapshot_id>/` holding copied workspace data.
///
/// Isolating workspace files under `data/` guarantees that attacker-controlled files named
/// `manifest.json`, `files.json`, or `.manifest.json.tmp*` can never collide with or redirect
/// daemon-written snapshot metadata.
pub const SNAPSHOT_DATA_DIRNAME: &str = "data";

/// Default filename for the persisted snapshot manifest inside a snapshot directory.
pub const SNAPSHOT_MANIFEST_FILENAME: &str = "manifest.json";

/// Default filename for the persisted SHA-256 file entry inventory inside a snapshot directory.
pub const SNAPSHOT_FILES_MANIFEST_FILENAME: &str = "files.json";

/// Maximum length permitted for LVM volume group or logical volume names.
pub const MAX_LVM_NAME_LEN: usize = 128;

/// Default absolute candidate paths for `xfs_freeze` (no `PATH` lookup).
pub const DEFAULT_XFS_FREEZE_BINARIES: &[&str] = &[
    "/usr/sbin/xfs_freeze",
    "/sbin/xfs_freeze",
    "/usr/bin/xfs_freeze",
    "/bin/xfs_freeze",
];

/// Default absolute candidate paths for `cp` (no `PATH` lookup).
pub const DEFAULT_CP_BINARIES: &[&str] = &["/usr/bin/cp", "/bin/cp"];

/// Default absolute candidate paths for `lvcreate` (no `PATH` lookup).
pub const DEFAULT_LVCREATE_BINARIES: &[&str] = &[
    "/usr/sbin/lvcreate",
    "/sbin/lvcreate",
    "/usr/bin/lvcreate",
    "/bin/lvcreate",
];

/// Default absolute candidate paths for `lvremove` (no `PATH` lookup).
pub const DEFAULT_LVREMOVE_BINARIES: &[&str] = &[
    "/usr/sbin/lvremove",
    "/sbin/lvremove",
    "/usr/bin/lvremove",
    "/bin/lvremove",
];

/// Default absolute candidate paths for `lvs` (no `PATH` lookup).
pub const DEFAULT_LVS_BINARIES: &[&str] =
    &["/usr/sbin/lvs", "/sbin/lvs", "/usr/bin/lvs", "/bin/lvs"];

/// Default absolute candidate paths for `dmsetup` (no `PATH` lookup).
pub const DEFAULT_DMSETUP_BINARIES: &[&str] = &[
    "/usr/sbin/dmsetup",
    "/sbin/dmsetup",
    "/usr/bin/dmsetup",
    "/bin/dmsetup",
];

/// Number of bounded thaw attempts made by [`with_xfs_freeze`] when unfreezing a mount.
const UNFREEZE_RETRY_ATTEMPTS: usize = 2;

static SNAPSHOT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors emitted during live XFS snapshot creation, verification, listing, or pruning.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XfsSnapshotError {
    #[error("validation failed: {0}")]
    Validation(#[from] StorageMountValidationError),
    #[error("live snapshot is disallowed by mount policy for volume {volume_id:?}")]
    LiveSnapshotDisallowed { volume_id: String },
    #[error("source path {mount_path:?} is not a valid active XFS mount: {detail}")]
    SourceNotXfsMount { mount_path: String, detail: String },
    #[error(
        "LVM origin device {origin_device:?} (major:minor {origin_major_minor:?}) does not match mounted source {mount_path:?} ({mount_major_minor:?})"
    )]
    OriginDeviceMismatch {
        origin_device: String,
        origin_major_minor: (u32, u32),
        mount_path: String,
        mount_major_minor: (u32, u32),
    },
    #[error("snapshot destination {snapshot_root:?} has unsafe backing mount: {detail}")]
    DestinationMountUnsafe {
        snapshot_root: String,
        detail: String,
    },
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
    #[error("snapshot command {command:?} timed out after {timeout_ms}ms")]
    CommandTimedOut { command: String, timeout_ms: u64 },
    #[error(
        "CRITICAL: failed to resume suspended LVM origin {origin_device:?}: {resume_error} (snapshot_error={snapshot_error})"
    )]
    OriginResumeFailed {
        origin_device: String,
        resume_error: String,
        snapshot_error: String,
    },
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

/// Validates that `max_freeze_duration` is within `[MIN_ALLOWED_FREEZE_DURATION, MAX_ALLOWED_FREEZE_DURATION]`.
pub fn validate_freeze_duration(duration: Duration) -> Result<Duration, XfsSnapshotError> {
    if duration < MIN_ALLOWED_FREEZE_DURATION {
        return Err(XfsSnapshotError::InvalidFreezeDuration {
            detail: format!(
                "duration {}ms is below minimum allowed {}s",
                duration.as_millis(),
                MIN_ALLOWED_FREEZE_DURATION.as_secs()
            ),
        });
    }
    if duration > MAX_ALLOWED_FREEZE_DURATION {
        return Err(XfsSnapshotError::InvalidFreezeDuration {
            detail: format!(
                "duration {}s exceeds maximum allowed {}s",
                duration.as_secs(),
                MAX_ALLOWED_FREEZE_DURATION.as_secs()
            ),
        });
    }
    Ok(duration)
}

/// Validates that an LVM command timeout is within `[MIN_LVM_COMMAND_TIMEOUT, MAX_ALLOWED_FREEZE_DURATION]`.
pub fn validate_lvm_timeout(duration: Duration) -> Result<Duration, XfsSnapshotError> {
    if duration < MIN_LVM_COMMAND_TIMEOUT {
        return Err(XfsSnapshotError::InvalidFreezeDuration {
            detail: format!(
                "LVM command timeout {}ms is below minimum allowed {}s",
                duration.as_millis(),
                MIN_LVM_COMMAND_TIMEOUT.as_secs()
            ),
        });
    }
    if duration > MAX_ALLOWED_FREEZE_DURATION {
        return Err(XfsSnapshotError::InvalidFreezeDuration {
            detail: format!(
                "LVM command timeout {}s exceeds maximum allowed {}s",
                duration.as_secs(),
                MAX_ALLOWED_FREEZE_DURATION.as_secs()
            ),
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

/// Record of a malformed, tampered, or identity-mismatched snapshot directory quarantined during listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedSnapshotEntry {
    pub dir_name: String,
    pub path: PathBuf,
    pub reason: String,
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
    pub allow_live_snapshot: bool,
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
            allow_live_snapshot: true,
        }
    }

    /// Builds a snapshot request derived from a [`HostXfsMountSpec`], carrying over its
    /// `allow_live_snapshot` policy flag.
    pub fn from_mount_spec(spec: &HostXfsMountSpec, snapshot_root: impl Into<String>) -> Self {
        Self {
            volume_id: spec.id.clone(),
            source_mount_path: spec.host_mount_path.clone(),
            snapshot_root: snapshot_root.into(),
            snapshot_id: None,
            parent_snapshot_id: None,
            max_freeze_duration: DEFAULT_MAX_FREEZE_DURATION,
            compute_sha256: true,
            allow_live_snapshot: spec.allow_live_snapshot,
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

/// Linux `xfs_freeze` driver using explicit fixed absolute paths and cleared child env (zero shell).
#[derive(Debug, Default, Clone)]
pub struct LinuxXfsFreezeDriver {
    binary: Option<PathBuf>,
}

impl LinuxXfsFreezeDriver {
    pub fn new() -> Self {
        Self { binary: None }
    }

    /// Overrides the absolute path to the `xfs_freeze` binary (for testing or custom toolchains).
    pub fn with_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.binary = Some(path.into());
        self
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
        let bin = resolve_command_binary(self.binary.as_deref(), DEFAULT_XFS_FREEZE_BINARIES)
            .map_err(|detail| XfsSnapshotError::FreezeFailed {
                mount_path: mount_path.to_string(),
                detail,
            })?;
        let args = Self::freeze_args(mount_path);
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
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
        let bin = resolve_command_binary(self.binary.as_deref(), DEFAULT_XFS_FREEZE_BINARIES)
            .map_err(|detail| XfsSnapshotError::CommandFailed {
                command: "xfs_freeze".to_string(),
                detail,
            })?;
        let args = Self::unfreeze_args(mount_path);
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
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

fn unfreeze_with_retries<F: XfsFreezeDriver + ?Sized>(
    freezer: &F,
    mount_path: &str,
) -> Result<(), XfsSnapshotError> {
    let mut last_err = None;
    for _ in 0..UNFREEZE_RETRY_ATTEMPTS {
        match freezer.unfreeze(mount_path) {
            Ok(()) => return Ok(()),
            Err(err) => last_err = Some(err),
        }
    }
    Err(last_err.expect("UNFREEZE_RETRY_ATTEMPTS must be >= 1"))
}

/// Runs `op` while `mount_path` is frozen and guarantees `unfreeze` runs on freeze error/timeout,
/// operation error, timeout, or panic.
///
/// The unfreeze guard is armed BEFORE calling `freezer.freeze(...)` so that if `xfs_freeze -f`
/// times out after the kernel has already frozen the superblock, a bounded retry thaw is still
/// attempted. If `unfreeze` fails, returns [`XfsSnapshotError::UnfreezeFailed`] with both the
/// unfreeze failure and any error from `freeze` or `op`.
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
    let started = Instant::now();

    let freeze_res = catch_unwind(AssertUnwindSafe(|| freezer.freeze(mount_path, limit)));
    let mapped_op: Result<T, XfsSnapshotError> = match freeze_res {
        Ok(Ok(())) => match catch_unwind(AssertUnwindSafe(op)) {
            Ok(res) => res,
            Err(payload) => Err(XfsSnapshotError::OperationPanicked {
                detail: panic_payload_message(payload),
            }),
        },
        Ok(Err(freeze_err)) => Err(freeze_err),
        Err(payload) => Err(XfsSnapshotError::OperationPanicked {
            detail: panic_payload_message(payload),
        }),
    };
    let elapsed = started.elapsed();

    let unfreeze_res = unfreeze_with_retries(freezer, mount_path);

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

/// Best-effort filesystem syncer invoked before reflink copies (avoids freezing the superblock).
pub trait FilesystemSyncer: Send + Sync {
    fn sync_mount(&self, mount_path: &Path) -> Result<(), XfsSnapshotError>;
}

/// Linux `syncfs(2)` implementation opening the mount directory with `O_DIRECTORY | O_NOFOLLOW`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxFilesystemSyncer;

impl FilesystemSyncer for LinuxFilesystemSyncer {
    fn sync_mount(&self, mount_path: &Path) -> Result<(), XfsSnapshotError> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let dir_file = open_dir_nofollow(mount_path)?;
            // Safety: dir_file holds a valid open directory fd for the duration of the call.
            let _ = unsafe { libc::syncfs(dir_file.as_raw_fd()) };
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            reject_symlink_components(mount_path)?;
            Ok(())
        }
    }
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

/// Default Linux `cp -a --reflink=always -- <source> <dest>` executor using fixed absolute paths
/// and cleared child env (zero shell).
#[derive(Debug, Default, Clone)]
pub struct LinuxReflinkCopyExecutor {
    binary: Option<PathBuf>,
}

impl LinuxReflinkCopyExecutor {
    pub fn new() -> Self {
        Self { binary: None }
    }

    /// Overrides the absolute path to the `cp` binary (for testing or custom toolchains).
    pub fn with_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.binary = Some(path.into());
        self
    }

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
        let bin = resolve_command_binary(self.binary.as_deref(), DEFAULT_CP_BINARIES).map_err(
            |detail| XfsSnapshotError::CommandFailed {
                command: "cp".to_string(),
                detail,
            },
        )?;
        let args = Self::build_args(source, dest);
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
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

/// Outcome of removing an LVM thin snapshot logical volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LvmRemoveOutcome {
    /// The logical volume existed and was removed.
    Removed,
    /// LVM confirmed the logical volume was already absent.
    AlreadyMissing,
}

/// Pluggable execution abstraction for LVM thin snapshot creation, inspection, origin recovery, and removal.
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

    /// Creates an LVM thin snapshot tagged with `nonce_tag` (`--addtag <nonce_tag>`) and a bounded timeout.
    fn create_thin_snapshot_with_tag(
        &self,
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
        _nonce_tag: &str,
        timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        self.create_thin_snapshot_with_timeout(vg_name, origin_lv, snapshot_lv, timeout)
    }

    /// Removes an LVM thin snapshot logical volume (`lvremove -f -- <vg>/<snapshot_lv>`).
    fn remove_thin_snapshot(
        &self,
        vg_name: &str,
        snapshot_lv: &str,
    ) -> Result<LvmRemoveOutcome, XfsSnapshotError>;

    /// Removes an LVM thin snapshot logical volume with a bounded execution timeout.
    fn remove_thin_snapshot_with_timeout(
        &self,
        vg_name: &str,
        snapshot_lv: &str,
        _timeout: Duration,
    ) -> Result<LvmRemoveOutcome, XfsSnapshotError> {
        self.remove_thin_snapshot(vg_name, snapshot_lv)
    }

    /// Checks whether the origin logical volume's device-mapper node is currently suspended.
    fn check_origin_suspended(
        &self,
        _vg_name: &str,
        _origin_lv: &str,
        _timeout: Duration,
    ) -> Result<bool, XfsSnapshotError> {
        Ok(false)
    }

    /// Resumes a suspended origin logical volume via device-mapper (`dmsetup resume`).
    fn resume_origin(
        &self,
        _vg_name: &str,
        _origin_lv: &str,
        _timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        Ok(())
    }

    /// Reads LVM tags on `<vg_name>/<lv_name>`. Returns `Ok(None)` if the LV does not exist.
    fn read_lv_tags(
        &self,
        _vg_name: &str,
        _lv_name: &str,
        _timeout: Duration,
    ) -> Result<Option<Vec<String>>, XfsSnapshotError> {
        Ok(None)
    }
}

/// Default Linux `lvcreate`/`lvremove`/`lvs`/`dmsetup` executor using fixed absolute paths and cleared child env (zero shell).
#[derive(Debug, Default, Clone)]
pub struct LinuxLvmSnapshotExecutor {
    lvcreate_binary: Option<PathBuf>,
    lvremove_binary: Option<PathBuf>,
    lvs_binary: Option<PathBuf>,
    dmsetup_binary: Option<PathBuf>,
}

impl LinuxLvmSnapshotExecutor {
    pub fn new() -> Self {
        Self {
            lvcreate_binary: None,
            lvremove_binary: None,
            lvs_binary: None,
            dmsetup_binary: None,
        }
    }

    /// Overrides the absolute path to `lvcreate` (for testing or custom toolchains).
    pub fn with_lvcreate_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.lvcreate_binary = Some(path.into());
        self
    }

    /// Overrides the absolute path to `lvremove` (for testing or custom toolchains).
    pub fn with_lvremove_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.lvremove_binary = Some(path.into());
        self
    }

    /// Overrides the absolute path to `lvs` (for testing or custom toolchains).
    pub fn with_lvs_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.lvs_binary = Some(path.into());
        self
    }

    /// Overrides the absolute path to `dmsetup` (for testing or custom toolchains).
    pub fn with_dmsetup_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.dmsetup_binary = Some(path.into());
        self
    }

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

    pub fn build_args_with_tag(
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
        nonce_tag: &str,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        validate_lvm_name("vg_name", vg_name)?;
        validate_lvm_name("origin_lv", origin_lv)?;
        validate_lvm_name("snapshot_lv", snapshot_lv)?;
        validate_lvm_name("lv_tag", nonce_tag)?;
        Ok(vec![
            "--snapshot".to_string(),
            "--name".to_string(),
            snapshot_lv.to_string(),
            "--setactivationskip".to_string(),
            "n".to_string(),
            "--addtag".to_string(),
            nonce_tag.to_string(),
            "--".to_string(),
            format!("{vg_name}/{origin_lv}"),
        ])
    }

    pub fn build_remove_args(
        vg_name: &str,
        snapshot_lv: &str,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        validate_lvm_name("vg_name", vg_name)?;
        validate_lvm_name("snapshot_lv", snapshot_lv)?;
        Ok(vec![
            "-f".to_string(),
            "--".to_string(),
            format!("{vg_name}/{snapshot_lv}"),
        ])
    }

    pub fn build_lvs_tags_args(
        vg_name: &str,
        lv_name: &str,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        validate_lvm_name("vg_name", vg_name)?;
        validate_lvm_name("lv_name", lv_name)?;
        Ok(vec![
            "--noheadings".to_string(),
            "--nosuffix".to_string(),
            "-o".to_string(),
            "lv_tags".to_string(),
            "--".to_string(),
            format!("{vg_name}/{lv_name}"),
        ])
    }

    pub fn build_dmsetup_info_args(
        vg_name: &str,
        origin_lv: &str,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        validate_lvm_name("vg_name", vg_name)?;
        validate_lvm_name("origin_lv", origin_lv)?;
        Ok(vec![
            "info".to_string(),
            "--columns".to_string(),
            "--noheadings".to_string(),
            "-o".to_string(),
            "suspended".to_string(),
            "--".to_string(),
            format!("/dev/{vg_name}/{origin_lv}"),
        ])
    }

    pub fn build_dmsetup_resume_args(
        vg_name: &str,
        origin_lv: &str,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        validate_lvm_name("vg_name", vg_name)?;
        validate_lvm_name("origin_lv", origin_lv)?;
        Ok(vec![
            "resume".to_string(),
            "--".to_string(),
            format!("/dev/{vg_name}/{origin_lv}"),
        ])
    }
}

/// Returns `true` iff a single stderr line is LVM2's exact confirmation that the requested
/// `<vg_name>/<lv_name>` logical volume does not exist.
pub(crate) fn is_lvm_not_found_stderr(stderr: &str, vg_name: &str, lv_name: &str) -> bool {
    let expected = format!("Failed to find logical volume \"{vg_name}/{lv_name}\"");
    stderr
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(&expected))
}

fn map_command_run_error(command: &str, err: CommandRunError) -> XfsSnapshotError {
    match err {
        CommandRunError::TimedOut(timeout) => XfsSnapshotError::CommandTimedOut {
            command: command.to_string(),
            timeout_ms: u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX),
        },
        CommandRunError::Failed(detail) => XfsSnapshotError::CommandFailed {
            command: command.to_string(),
            detail,
        },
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
        let timeout = validate_lvm_timeout(timeout)?;
        let bin =
            resolve_command_binary(self.lvcreate_binary.as_deref(), DEFAULT_LVCREATE_BINARIES)
                .map_err(|detail| XfsSnapshotError::CommandFailed {
                    command: "lvcreate".to_string(),
                    detail,
                })?;
        let args = Self::build_args(vg_name, origin_lv, snapshot_lv)?;
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
        let out = run_command_with_timeout_captured(cmd, timeout)
            .map_err(|err| map_command_run_error("lvcreate", err))?;
        if !out.status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "lvcreate".to_string(),
                detail: status_failure_detail(out.status, &out.stderr),
            });
        }
        Ok(())
    }

    fn create_thin_snapshot_with_tag(
        &self,
        vg_name: &str,
        origin_lv: &str,
        snapshot_lv: &str,
        nonce_tag: &str,
        timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        let timeout = validate_lvm_timeout(timeout)?;
        let bin =
            resolve_command_binary(self.lvcreate_binary.as_deref(), DEFAULT_LVCREATE_BINARIES)
                .map_err(|detail| XfsSnapshotError::CommandFailed {
                    command: "lvcreate".to_string(),
                    detail,
                })?;
        let args = Self::build_args_with_tag(vg_name, origin_lv, snapshot_lv, nonce_tag)?;
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
        let out = run_command_with_timeout_captured(cmd, timeout)
            .map_err(|err| map_command_run_error("lvcreate", err))?;
        if !out.status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "lvcreate".to_string(),
                detail: status_failure_detail(out.status, &out.stderr),
            });
        }
        Ok(())
    }

    fn remove_thin_snapshot(
        &self,
        vg_name: &str,
        snapshot_lv: &str,
    ) -> Result<LvmRemoveOutcome, XfsSnapshotError> {
        self.remove_thin_snapshot_with_timeout(vg_name, snapshot_lv, DEFAULT_MAX_FREEZE_DURATION)
    }

    fn remove_thin_snapshot_with_timeout(
        &self,
        vg_name: &str,
        snapshot_lv: &str,
        timeout: Duration,
    ) -> Result<LvmRemoveOutcome, XfsSnapshotError> {
        let timeout = validate_lvm_timeout(timeout)?;
        let bin =
            resolve_command_binary(self.lvremove_binary.as_deref(), DEFAULT_LVREMOVE_BINARIES)
                .map_err(|detail| XfsSnapshotError::CommandFailed {
                    command: "lvremove".to_string(),
                    detail,
                })?;
        let args = Self::build_remove_args(vg_name, snapshot_lv)?;
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
        let out = run_command_with_timeout_captured(cmd, timeout)
            .map_err(|err| map_command_run_error("lvremove", err))?;
        if !out.status.success() {
            if is_lvm_not_found_stderr(&out.stderr, vg_name, snapshot_lv) {
                return Ok(LvmRemoveOutcome::AlreadyMissing);
            }
            return Err(XfsSnapshotError::CommandFailed {
                command: "lvremove".to_string(),
                detail: status_failure_detail(out.status, &out.stderr),
            });
        }
        Ok(LvmRemoveOutcome::Removed)
    }

    fn check_origin_suspended(
        &self,
        vg_name: &str,
        origin_lv: &str,
        timeout: Duration,
    ) -> Result<bool, XfsSnapshotError> {
        let timeout = validate_lvm_timeout(timeout)?;
        let bin = resolve_command_binary(self.dmsetup_binary.as_deref(), DEFAULT_DMSETUP_BINARIES)
            .map_err(|detail| XfsSnapshotError::CommandFailed {
                command: "dmsetup".to_string(),
                detail,
            })?;
        let args = Self::build_dmsetup_info_args(vg_name, origin_lv)?;
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
        let out = run_command_with_timeout_captured(cmd, timeout)
            .map_err(|err| map_command_run_error("dmsetup", err))?;
        if !out.status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "dmsetup".to_string(),
                detail: status_failure_detail(out.status, &out.stderr),
            });
        }
        let state = out.stdout.trim();
        if state.eq_ignore_ascii_case("suspended") {
            Ok(true)
        } else if state.eq_ignore_ascii_case("active") {
            Ok(false)
        } else {
            Err(XfsSnapshotError::CommandFailed {
                command: "dmsetup".to_string(),
                detail: format!("unexpected dmsetup suspended state output: {state:?}"),
            })
        }
    }

    fn resume_origin(
        &self,
        vg_name: &str,
        origin_lv: &str,
        timeout: Duration,
    ) -> Result<(), XfsSnapshotError> {
        let timeout = validate_lvm_timeout(timeout)?;
        let bin = resolve_command_binary(self.dmsetup_binary.as_deref(), DEFAULT_DMSETUP_BINARIES)
            .map_err(|detail| XfsSnapshotError::CommandFailed {
                command: "dmsetup".to_string(),
                detail,
            })?;
        let args = Self::build_dmsetup_resume_args(vg_name, origin_lv)?;
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
        let out = run_command_with_timeout_captured(cmd, timeout)
            .map_err(|err| map_command_run_error("dmsetup", err))?;
        if !out.status.success() {
            return Err(XfsSnapshotError::CommandFailed {
                command: "dmsetup".to_string(),
                detail: status_failure_detail(out.status, &out.stderr),
            });
        }
        Ok(())
    }

    fn read_lv_tags(
        &self,
        vg_name: &str,
        lv_name: &str,
        timeout: Duration,
    ) -> Result<Option<Vec<String>>, XfsSnapshotError> {
        let timeout = validate_lvm_timeout(timeout)?;
        let bin = resolve_command_binary(self.lvs_binary.as_deref(), DEFAULT_LVS_BINARIES)
            .map_err(|detail| XfsSnapshotError::CommandFailed {
                command: "lvs".to_string(),
                detail,
            })?;
        let args = Self::build_lvs_tags_args(vg_name, lv_name)?;
        let mut cmd = Command::new(bin);
        cmd.env_clear().args(&args);
        let out = run_command_with_timeout_captured(cmd, timeout)
            .map_err(|err| map_command_run_error("lvs", err))?;
        if !out.status.success() {
            if is_lvm_not_found_stderr(&out.stderr, vg_name, lv_name) {
                return Ok(None);
            }
            return Err(XfsSnapshotError::CommandFailed {
                command: "lvs".to_string(),
                detail: status_failure_detail(out.status, &out.stderr),
            });
        }
        let tags: Vec<String> = out
            .stdout
            .trim()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        Ok(Some(tags))
    }
}

/// Pluggable live snapshot backend driver.
pub trait XfsSnapshotDriver: Send + Sync {
    fn backend(&self) -> XfsSnapshotBackend;

    /// Verifies that `manifest` is owned by this driver (matching backend, volume group if
    /// applicable, and exact expected `snapshot_path`).
    fn verify_manifest_ownership(
        &self,
        manifest: &XfsSnapshotManifestV1,
        snapshot_dir: &Path,
    ) -> Result<(), String>;

    fn create_snapshot(
        &self,
        req: &SnapshotRequest,
        snapshot_id: &str,
        policy: &HostMountPolicy,
    ) -> Result<SnapshotOutcome, XfsSnapshotError>;

    /// Releases backend-managed resources (such as an LVM thin snapshot LV) before removing
    /// the snapshot metadata directory during pruning. Implementations must fail closed if
    /// `manifest` is not owned by this driver.
    fn delete_snapshot_backend_resources(
        &self,
        manifest: &XfsSnapshotManifestV1,
    ) -> Result<(), XfsSnapshotError> {
        if manifest.backend != self.backend() {
            return Err(XfsSnapshotError::ManifestError {
                path: PathBuf::from(&manifest.snapshot_path),
                detail: format!(
                    "manifest backend {:?} does not match active driver {:?}",
                    manifest.backend,
                    self.backend()
                ),
            });
        }
        Ok(())
    }
}

/// Generic hook invoked after snapshot creation so downstream storage engines can upload or migrate snapshots.
pub trait SnapshotExportHook: Send + Sync {
    fn on_snapshot_created(
        &self,
        manifest: &XfsSnapshotManifestV1,
        snapshot_dir: &Path,
    ) -> Result<(), XfsSnapshotError>;
}

/// Live XFS snapshot driver using best-effort `syncfs(2)` + `cp -a --reflink=always`.
///
/// Reflink copies require source and destination to reside on the same XFS superblock; freezing
/// that superblock with `xfs_freeze` would deadlock `cp` in `TASK_UNINTERRUPTIBLE`. Reflink
/// snapshots therefore record `clean_freeze: false`; atomic freeze snapshots are provided by
/// [`LvmThinSnapshotDriver`].
#[derive(Debug)]
pub struct XfsReflinkSnapshotDriver<
    C: ReflinkCopyExecutor = LinuxReflinkCopyExecutor,
    I: MountTableInspector = ProcMountInfoInspector,
    S: FilesystemSyncer = LinuxFilesystemSyncer,
> {
    copier: C,
    mount_inspector: I,
    syncer: S,
}

impl Default
    for XfsReflinkSnapshotDriver<
        LinuxReflinkCopyExecutor,
        ProcMountInfoInspector,
        LinuxFilesystemSyncer,
    >
{
    fn default() -> Self {
        Self::new()
    }
}

impl
    XfsReflinkSnapshotDriver<
        LinuxReflinkCopyExecutor,
        ProcMountInfoInspector,
        LinuxFilesystemSyncer,
    >
{
    pub fn new() -> Self {
        Self {
            copier: LinuxReflinkCopyExecutor::new(),
            mount_inspector: ProcMountInfoInspector::default(),
            syncer: LinuxFilesystemSyncer,
        }
    }
}

impl<C: ReflinkCopyExecutor, I: MountTableInspector, S: FilesystemSyncer>
    XfsReflinkSnapshotDriver<C, I, S>
{
    pub fn with_drivers(copier: C, mount_inspector: I, syncer: S) -> Self {
        Self {
            copier,
            mount_inspector,
            syncer,
        }
    }
}

impl<C: ReflinkCopyExecutor, I: MountTableInspector, S: FilesystemSyncer> XfsSnapshotDriver
    for XfsReflinkSnapshotDriver<C, I, S>
{
    fn backend(&self) -> XfsSnapshotBackend {
        XfsSnapshotBackend::XfsReflink
    }

    fn verify_manifest_ownership(
        &self,
        manifest: &XfsSnapshotManifestV1,
        snapshot_dir: &Path,
    ) -> Result<(), String> {
        if manifest.backend != XfsSnapshotBackend::XfsReflink {
            return Err(format!(
                "backend mismatch: active driver is xfs_reflink, manifest has {:?}",
                manifest.backend
            ));
        }
        let expected =
            normalize_absolute_path(&snapshot_dir.join(SNAPSHOT_DATA_DIRNAME).to_string_lossy());
        if manifest.snapshot_path != expected {
            return Err(format!(
                "reflink snapshot_path mismatch: expected {expected:?}, found {:?}",
                manifest.snapshot_path
            ));
        }
        Ok(())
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

        // H-R2-2 & M7: Verify source and snapshot_root reside on the SAME XFS filesystem
        // (matching major:minor, non-overlapping underlying filesystem paths even across bind
        // mounts) and that the backing mount enforces nosuid and nodev.
        verify_reflink_xfs_topology(&self.mount_inspector, &source_mount, &snapshot_root)?;

        ensure_dir_0700(root_path)?;
        let volume_dir = root_path.join(&req.volume_id);
        reject_symlink_components(&volume_dir)?;
        ensure_dir_0700(&volume_dir)?;

        let final_dir = volume_dir.join(snapshot_id);
        if final_dir.exists() {
            return Err(XfsSnapshotError::ManifestError {
                path: final_dir,
                detail: "snapshot directory already exists".to_string(),
            });
        }

        // L2 & L4: Exclusive staging directory with random nonce + RAII cleanup on all error paths.
        let mut tmp_guard = TempDirGuard::new(create_exclusive_temp_dir(&volume_dir, snapshot_id)?);
        let tmp_dir = tmp_guard.path().to_path_buf();
        let data_dir = tmp_dir.join(SNAPSHOT_DATA_DIRNAME);

        // C1: Best-effort syncfs before reflink copy (never xfs_freeze on the same superblock).
        if let Err(err @ XfsSnapshotError::SymlinkDetected { .. }) =
            self.syncer.sync_mount(source_path)
        {
            return Err(err);
        }

        self.copier
            .copy_reflink_with_timeout(source_path, &data_dir, req.max_freeze_duration)?;

        if !data_dir.exists() {
            ensure_dir_0700(&data_dir)?;
        }
        // Re-assert mode 0o700 on the daemon-owned outer staging directory (M4/M7).
        set_mode_0700(&tmp_dir)?;

        let (file_entries, size_bytes, sha256_manifest) = if req.compute_sha256 {
            let entries = collect_snapshot_file_entries(&data_dir)?;
            let total: u64 = entries.iter().map(|e| e.size_bytes).sum();
            let digest = compute_manifest_sha256(&entries);
            (entries, total, Some(digest))
        } else {
            (Vec::new(), compute_directory_size(&data_dir)?, None)
        };

        let manifest = XfsSnapshotManifestV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            snapshot_id: snapshot_id.to_string(),
            volume_id: req.volume_id.clone(),
            source_mount_path: source_mount,
            snapshot_path: normalize_absolute_path(
                &final_dir.join(SNAPSHOT_DATA_DIRNAME).to_string_lossy(),
            ),
            backend: XfsSnapshotBackend::XfsReflink,
            created_at_rfc3339: Utc::now().to_rfc3339(),
            parent_snapshot_id: req.parent_snapshot_id.clone(),
            sha256_manifest,
            size_bytes,
            clean_freeze: false,
        };
        manifest.validate(policy)?;

        write_manifest_files(&tmp_dir, &manifest, &file_entries)?;

        fs::rename(&tmp_dir, &final_dir).map_err(|e| XfsSnapshotError::Io {
            path: final_dir.clone(),
            detail: format!("failed to rename temp snapshot dir into place: {e}"),
        })?;
        tmp_guard.disarm();

        Ok(SnapshotOutcome {
            manifest,
            snapshot_dir: final_dir,
            file_entries,
        })
    }
}

/// Live XFS snapshot driver backed by LVM thin snapshots (`lvcreate --snapshot`).
///
/// `lvcreate --snapshot` atomically suspends and freezes the origin filesystem via device-mapper
/// (`dm-thin`). An outer `xfs_freeze` is intentionally NOT invoked because freezing the filesystem
/// before `lvcreate` can deadlock if LVM metadata or archive files reside on the same filesystem.
/// Resulting manifests record `clean_freeze: true` to reflect DM-atomic consistency.
#[derive(Debug)]
pub struct LvmThinSnapshotDriver<
    L: LvmSnapshotExecutor = LinuxLvmSnapshotExecutor,
    I: MountTableInspector = ProcMountInfoInspector,
    D: DeviceInspector = LinuxDeviceInspector,
> {
    vg_name: String,
    origin_lv: String,
    lvm: L,
    mount_inspector: I,
    device_inspector: D,
}

impl LvmThinSnapshotDriver<LinuxLvmSnapshotExecutor, ProcMountInfoInspector, LinuxDeviceInspector> {
    pub fn new(
        vg_name: impl Into<String>,
        origin_lv: impl Into<String>,
    ) -> Result<Self, XfsSnapshotError> {
        Self::with_drivers(
            vg_name,
            origin_lv,
            LinuxLvmSnapshotExecutor::new(),
            ProcMountInfoInspector::default(),
            LinuxDeviceInspector,
        )
    }
}

impl<L: LvmSnapshotExecutor, I: MountTableInspector, D: DeviceInspector>
    LvmThinSnapshotDriver<L, I, D>
{
    pub fn with_drivers(
        vg_name: impl Into<String>,
        origin_lv: impl Into<String>,
        lvm: L,
        mount_inspector: I,
        device_inspector: D,
    ) -> Result<Self, XfsSnapshotError> {
        let vg_name = vg_name.into();
        let origin_lv = origin_lv.into();
        validate_lvm_name("vg_name", &vg_name)?;
        validate_lvm_name("origin_lv", &origin_lv)?;
        Ok(Self {
            vg_name,
            origin_lv,
            lvm,
            mount_inspector,
            device_inspector,
        })
    }

    pub fn vg_name(&self) -> &str {
        &self.vg_name
    }

    pub fn origin_lv(&self) -> &str {
        &self.origin_lv
    }
}

impl<L: LvmSnapshotExecutor, I: MountTableInspector, D: DeviceInspector> XfsSnapshotDriver
    for LvmThinSnapshotDriver<L, I, D>
{
    fn backend(&self) -> XfsSnapshotBackend {
        XfsSnapshotBackend::LvmThin
    }

    fn verify_manifest_ownership(
        &self,
        manifest: &XfsSnapshotManifestV1,
        _snapshot_dir: &Path,
    ) -> Result<(), String> {
        if manifest.backend != XfsSnapshotBackend::LvmThin {
            return Err(format!(
                "backend mismatch: active driver is lvm_thin, manifest has {:?}",
                manifest.backend
            ));
        }
        let expected = format!("/dev/{}/{}", self.vg_name, manifest.snapshot_id);
        if manifest.snapshot_path != expected {
            return Err(format!(
                "LVM snapshot ownership/path mismatch: expected {expected:?}, found {:?}",
                manifest.snapshot_path
            ));
        }
        Ok(())
    }

    fn create_snapshot(
        &self,
        req: &SnapshotRequest,
        snapshot_id: &str,
        policy: &HostMountPolicy,
    ) -> Result<SnapshotOutcome, XfsSnapshotError> {
        let (source_mount, snapshot_root) = validate_snapshot_request(req, snapshot_id, policy)?;
        let lvm_timeout = validate_lvm_timeout(req.max_freeze_duration)?;
        validate_lvm_name("vg_name", &self.vg_name)?;
        validate_lvm_name("origin_lv", &self.origin_lv)?;
        validate_lvm_name("snapshot_lv", snapshot_id)?;

        let source_path = Path::new(&source_mount);
        let root_path = Path::new(&snapshot_root);
        reject_symlink_components(source_path)?;
        reject_symlink_components(root_path)?;

        // H3: Verify source_mount_path is an active XFS mountpoint and origin LV major:minor matches.
        let source_entry = verify_source_xfs_mount(&self.mount_inspector, &source_mount)?;
        let origin_dev_path = format!("/dev/{}/{}", self.vg_name, self.origin_lv);
        let (_, origin_mm) = self
            .device_inspector
            .inspect_block_device(&origin_dev_path, policy)?;
        if origin_mm != source_entry.major_minor {
            return Err(XfsSnapshotError::OriginDeviceMismatch {
                origin_device: origin_dev_path,
                origin_major_minor: origin_mm,
                mount_path: source_mount,
                mount_major_minor: source_entry.major_minor,
            });
        }

        // M7: Verify backing mount for snapshot_root enforces nosuid and nodev.
        verify_snapshot_root_mount_safe(&self.mount_inspector, &snapshot_root)?;

        ensure_dir_0700(root_path)?;
        let volume_dir = root_path.join(&req.volume_id);
        reject_symlink_components(&volume_dir)?;
        ensure_dir_0700(&volume_dir)?;

        let final_dir = volume_dir.join(snapshot_id);
        if final_dir.exists() {
            return Err(XfsSnapshotError::ManifestError {
                path: final_dir,
                detail: "snapshot directory already exists".to_string(),
            });
        }

        // M2: Construct and validate manifest BEFORE calling lvcreate.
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
            clean_freeze: true,
        };
        manifest.validate(policy)?;

        // L2 & L4: Exclusive staging directory with RAII cleanup.
        let mut tmp_guard = TempDirGuard::new(create_exclusive_temp_dir(&volume_dir, snapshot_id)?);
        let tmp_dir = tmp_guard.path().to_path_buf();

        // H-R2-1: Tag the new LV with a unique random nonce so timeout/ambiguous-failure recovery
        // can prove ownership before removing any orphaned LV.
        let nonce_tag = format!("{LVM_NONCE_TAG_PREFIX}{}", random_hex_nonce()?);

        // M3: Invoke lvcreate directly without outer xfs_freeze (DM suspends/freezes atomically).
        if let Err(create_err) = self.lvm.create_thin_snapshot_with_tag(
            &self.vg_name,
            &self.origin_lv,
            snapshot_id,
            &nonce_tag,
            lvm_timeout,
        ) {
            let recovery_timeout = lvm_timeout.max(DEFAULT_MAX_FREEZE_DURATION);
            let is_timeout = matches!(create_err, XfsSnapshotError::CommandTimedOut { .. });

            // H-R2-1: Check whether the origin DM device was left suspended and resume it if so.
            let need_resume = match self.lvm.check_origin_suspended(
                &self.vg_name,
                &self.origin_lv,
                recovery_timeout,
            ) {
                Ok(suspended) => suspended,
                Err(_) if is_timeout => true,
                Err(_) => false,
            };
            if need_resume
                && let Err(resume_err) =
                    self.lvm
                        .resume_origin(&self.vg_name, &self.origin_lv, recovery_timeout)
            {
                return Err(XfsSnapshotError::OriginResumeFailed {
                    origin_device: origin_dev_path,
                    resume_error: resume_err.to_string(),
                    snapshot_error: create_err.to_string(),
                });
            }

            // H-R2-1: Query candidate LV tags and ONLY remove it if it carries our exact nonce tag.
            if let Ok(Some(tags)) =
                self.lvm
                    .read_lv_tags(&self.vg_name, snapshot_id, recovery_timeout)
                && tags.iter().any(|t| t == &nonce_tag)
            {
                let _ = self.lvm.remove_thin_snapshot_with_timeout(
                    &self.vg_name,
                    snapshot_id,
                    recovery_timeout,
                );
            }

            return Err(create_err);
        }

        // M2: Any post-lvcreate failure rolls back the created thin LV.
        let persist_res = (|| -> Result<(), XfsSnapshotError> {
            write_manifest_files(&tmp_dir, &manifest, &[])?;
            fs::rename(&tmp_dir, &final_dir).map_err(|e| XfsSnapshotError::Io {
                path: final_dir.clone(),
                detail: format!("failed to rename temp snapshot dir into place: {e}"),
            })?;
            Ok(())
        })();

        if let Err(err) = persist_res {
            let rollback_res =
                self.lvm
                    .remove_thin_snapshot_with_timeout(&self.vg_name, snapshot_id, lvm_timeout);
            if let Err(rb_err) = rollback_res {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "lvremove".to_string(),
                    detail: format!(
                        "post-lvcreate persistence failed ({err}); rollback lvremove also failed: {rb_err}"
                    ),
                });
            }
            return Err(err);
        }
        tmp_guard.disarm();

        Ok(SnapshotOutcome {
            manifest,
            snapshot_dir: final_dir,
            file_entries: Vec::new(),
        })
    }

    fn delete_snapshot_backend_resources(
        &self,
        manifest: &XfsSnapshotManifestV1,
    ) -> Result<(), XfsSnapshotError> {
        // M-R2-2: Fail closed if backend or VG/path ownership does not match this driver.
        if manifest.backend != XfsSnapshotBackend::LvmThin {
            return Err(XfsSnapshotError::ManifestError {
                path: PathBuf::from(&manifest.snapshot_path),
                detail: format!(
                    "manifest backend {:?} does not match active driver lvm_thin",
                    manifest.backend
                ),
            });
        }
        validate_lvm_name("snapshot_lv", &manifest.snapshot_id)?;
        let expected_path = format!("/dev/{}/{}", self.vg_name, manifest.snapshot_id);
        if manifest.snapshot_path != expected_path {
            return Err(XfsSnapshotError::ManifestError {
                path: PathBuf::from(&manifest.snapshot_path),
                detail: format!(
                    "refusing lvremove: manifest snapshot_path {:?} does not match expected {expected_path:?}",
                    manifest.snapshot_path
                ),
            });
        }
        // M-R2-1: Both Removed and AlreadyMissing succeed so prune is not permanently blocked by
        // an LV that was already removed out-of-band; all other errors still fail closed.
        let _outcome = self
            .lvm
            .remove_thin_snapshot(&self.vg_name, &manifest.snapshot_id)?;
        Ok(())
    }
}

/// Manages snapshot creation, listing, retention pruning, and export hooks with per-volume locking.
pub struct SnapshotManager<D: XfsSnapshotDriver> {
    driver: D,
    policy: HostMountPolicy,
    export_hook: Option<Box<dyn SnapshotExportHook>>,
    volume_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl<D: XfsSnapshotDriver> SnapshotManager<D> {
    pub fn new(driver: D, policy: HostMountPolicy) -> Self {
        Self {
            driver,
            policy,
            export_hook: None,
            volume_locks: Mutex::new(HashMap::new()),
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

    fn lock_volume(&self, volume_id: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .volume_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        map.entry(volume_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Creates a snapshot, persists its manifest, and invokes the optional export hook.
    pub fn create_snapshot(
        &self,
        req: &SnapshotRequest,
    ) -> Result<XfsSnapshotManifestV1, XfsSnapshotError> {
        let vol_lock = self.lock_volume(&req.volume_id);
        let _guard = vol_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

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

    /// Lists valid snapshot manifests under `<snapshot_root>/<volume_id>`, sorted newest-first,
    /// along with any quarantined (malformed, tampered, or identity-mismatched) entries.
    pub fn list_snapshots_with_quarantine(
        &self,
        snapshot_root: &str,
        volume_id: &str,
    ) -> Result<(Vec<XfsSnapshotManifestV1>, Vec<QuarantinedSnapshotEntry>), XfsSnapshotError> {
        let volume_dir = validate_volume_dir(snapshot_root, volume_id, &self.policy)?;
        if !volume_dir.exists() {
            return Ok((Vec::new(), Vec::new()));
        }
        reject_symlink_components(&volume_dir)?;

        let mut manifests = Vec::new();
        let mut quarantined = Vec::new();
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
            let dir_name = name.to_string_lossy().into_owned();
            if dir_name.starts_with('.') {
                continue;
            }
            let entry_path = entry.path();
            let file_type = entry.file_type().map_err(|e| XfsSnapshotError::Io {
                path: entry_path.clone(),
                detail: e.to_string(),
            })?;
            if file_type.is_symlink() || !file_type.is_dir() {
                continue;
            }
            if !is_valid_storage_id(&dir_name) {
                quarantined.push(QuarantinedSnapshotEntry {
                    dir_name,
                    path: entry_path,
                    reason: "snapshot directory name is not a valid storage identifier".to_string(),
                });
                continue;
            }
            let manifest_path = entry_path.join(SNAPSHOT_MANIFEST_FILENAME);
            if !manifest_path.exists() {
                quarantined.push(QuarantinedSnapshotEntry {
                    dir_name,
                    path: entry_path,
                    reason: "missing manifest.json".to_string(),
                });
                continue;
            }
            if let Err(err) = reject_symlink_components(&manifest_path) {
                quarantined.push(QuarantinedSnapshotEntry {
                    dir_name,
                    path: manifest_path,
                    reason: err.to_string(),
                });
                continue;
            }
            let raw = match fs::read_to_string(&manifest_path) {
                Ok(r) => r,
                Err(e) => {
                    quarantined.push(QuarantinedSnapshotEntry {
                        dir_name,
                        path: manifest_path,
                        reason: format!("failed to read manifest: {e}"),
                    });
                    continue;
                }
            };
            let manifest: XfsSnapshotManifestV1 = match serde_json::from_str(&raw) {
                Ok(m) => m,
                Err(e) => {
                    quarantined.push(QuarantinedSnapshotEntry {
                        dir_name,
                        path: manifest_path,
                        reason: format!("malformed manifest JSON: {e}"),
                    });
                    continue;
                }
            };
            if let Err(e) = manifest.validate(&self.policy) {
                quarantined.push(QuarantinedSnapshotEntry {
                    dir_name,
                    path: manifest_path,
                    reason: format!("manifest validation failed: {e}"),
                });
                continue;
            }
            // M4: Enforce strict directory <-> manifest identity binding.
            if manifest.snapshot_id != dir_name || manifest.volume_id != volume_id {
                quarantined.push(QuarantinedSnapshotEntry {
                    dir_name: dir_name.clone(),
                    path: manifest_path,
                    reason: format!(
                        "manifest identity mismatch (dir={dir_name:?}, manifest.snapshot_id={:?}, expected volume_id={volume_id:?}, manifest.volume_id={:?})",
                        manifest.snapshot_id, manifest.volume_id
                    ),
                });
                continue;
            }
            // M-R2-2: Verify backend, volume group ownership, and exact snapshot_path.
            if let Err(reason) = self
                .driver
                .verify_manifest_ownership(&manifest, &entry_path)
            {
                quarantined.push(QuarantinedSnapshotEntry {
                    dir_name,
                    path: manifest_path,
                    reason,
                });
                continue;
            }
            manifests.push(manifest);
        }

        manifests.sort_by(|a, b| {
            b.created_at_rfc3339
                .cmp(&a.created_at_rfc3339)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        quarantined.sort_by(|a, b| a.dir_name.cmp(&b.dir_name));
        Ok((manifests, quarantined))
    }

    /// Lists valid snapshot manifests under `<snapshot_root>/<volume_id>`, sorted newest-first.
    pub fn list_snapshots(
        &self,
        snapshot_root: &str,
        volume_id: &str,
    ) -> Result<Vec<XfsSnapshotManifestV1>, XfsSnapshotError> {
        let (manifests, _) = self.list_snapshots_with_quarantine(snapshot_root, volume_id)?;
        Ok(manifests)
    }

    /// Safely deletes oldest snapshots beyond `keep_count`, returning the pruned snapshot IDs.
    ///
    /// Acquires the per-volume lock, quarantines tampered/mismatched manifests so one entry can
    /// never spoof another snapshot's ID, releases backend resources (e.g. LVM thin LVs) fail-closed
    /// before removing metadata directories, and verifies every deletion target stays strictly inside
    /// `<snapshot_root>/<volume_id>`.
    pub fn prune_snapshots(
        &self,
        snapshot_root: &str,
        volume_id: &str,
        keep_count: usize,
    ) -> Result<Vec<String>, XfsSnapshotError> {
        let vol_lock = self.lock_volume(volume_id);
        let _guard = vol_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let volume_dir = validate_volume_dir(snapshot_root, volume_id, &self.policy)?;
        if !volume_dir.exists() {
            return Ok(Vec::new());
        }
        reject_symlink_components(&volume_dir)?;

        let canonical_root = fs::canonicalize(&volume_dir).map_err(|e| XfsSnapshotError::Io {
            path: volume_dir.clone(),
            detail: e.to_string(),
        })?;

        let (manifests, _) = self.list_snapshots_with_quarantine(snapshot_root, volume_id)?;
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
            if manifest.volume_id != volume_id {
                continue;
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

            // M-R2-2: Re-verify driver ownership before releasing backend resources or deleting metadata.
            if let Err(reason) = self.driver.verify_manifest_ownership(&manifest, &target) {
                return Err(XfsSnapshotError::ManifestError {
                    path: target,
                    detail: reason,
                });
            }

            // M2: Release backend resources (e.g. lvremove) BEFORE removing metadata dir (fail closed).
            self.driver.delete_snapshot_backend_resources(&manifest)?;

            fs::remove_dir_all(&canonical_target).map_err(|e| XfsSnapshotError::Io {
                path: canonical_target,
                detail: e.to_string(),
            })?;
            pruned.push(manifest.snapshot_id);
        }
        Ok(pruned)
    }
}

/// Generates a collision-safe snapshot identifier starting with an ASCII alphanumeric character.
pub fn generate_snapshot_id(volume_id: &str) -> String {
    let ts = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let seq = SNAPSHOT_SEQ.fetch_add(1, Ordering::Relaxed);
    let prefix: String = volume_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .skip_while(|c| !c.is_ascii_alphanumeric())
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
            #[cfg(unix)]
            let mode = meta.permissions().mode() & 0o7777;
            #[cfg(not(unix))]
            let mode = 0o644;
            out.push(SnapshotFileEntry {
                path: rel,
                sha256,
                size_bytes: meta.len(),
                mode,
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

struct TempDirGuard {
    path: Option<PathBuf>,
}

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("TempDirGuard not disarmed")
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_dir_all(p);
        }
    }
}

fn set_mode_0700(path: &Path) -> Result<(), XfsSnapshotError> {
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| {
            XfsSnapshotError::Io {
                path: path.to_path_buf(),
                detail: format!("failed to chmod 0700: {e}"),
            }
        })?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn ensure_dir_0700(path: &Path) -> Result<(), XfsSnapshotError> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(path).map_err(|e| XfsSnapshotError::Io {
        path: path.to_path_buf(),
        detail: e.to_string(),
    })?;
    set_mode_0700(path)?;
    Ok(())
}

fn create_exclusive_temp_dir(
    volume_dir: &Path,
    snapshot_id: &str,
) -> Result<PathBuf, XfsSnapshotError> {
    let nonce = random_hex_nonce()?;
    let tmp_dir = volume_dir.join(format!(".{snapshot_id}.tmp.{nonce}"));
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    builder.mode(0o700);
    builder.create(&tmp_dir).map_err(|e| XfsSnapshotError::Io {
        path: tmp_dir.clone(),
        detail: format!("failed to create exclusive temp snapshot dir: {e}"),
    })?;
    set_mode_0700(&tmp_dir)?;
    Ok(tmp_dir)
}

fn find_backing_mount<I: MountTableInspector + ?Sized>(
    inspector: &I,
    path: &str,
) -> Result<Option<MountInfoEntry>, XfsSnapshotError> {
    let norm = normalize_absolute_path(path);
    let mounts = inspector.read_mounts()?;
    let mut best: Option<(usize, MountInfoEntry)> = None;
    for entry in mounts {
        let mp = normalize_absolute_path(&entry.mount_point);
        if is_equal_or_under(&norm, &mp) {
            let depth = mp.len();
            if best.as_ref().is_none_or(|(best_len, _)| depth >= *best_len) {
                best = Some((depth, entry));
            }
        }
    }
    Ok(best.map(|(_, entry)| entry))
}

/// Resolves the path of `host_path` inside the underlying filesystem superblock of `mount`,
/// combining `mount.root` with the relative path beneath `mount.mount_point`.
fn resolve_underlying_fs_path(host_path: &str, mount: &MountInfoEntry) -> String {
    let norm_path = normalize_absolute_path(host_path);
    let norm_mp = normalize_absolute_path(&mount.mount_point);
    let norm_root = normalize_absolute_path(&mount.root);

    let rel = if norm_path == norm_mp {
        ""
    } else if norm_mp == "/" {
        norm_path.trim_start_matches('/')
    } else {
        norm_path
            .strip_prefix(&norm_mp)
            .unwrap_or("")
            .trim_start_matches('/')
    };

    if rel.is_empty() {
        norm_root
    } else if norm_root == "/" {
        format!("/{rel}")
    } else {
        format!("{norm_root}/{rel}")
    }
}

fn verify_source_xfs_mount<I: MountTableInspector + ?Sized>(
    inspector: &I,
    source_mount: &str,
) -> Result<MountInfoEntry, XfsSnapshotError> {
    let Some(entry) = inspector.find_mount(source_mount)? else {
        return Err(XfsSnapshotError::SourceNotXfsMount {
            mount_path: source_mount.to_string(),
            detail: "path is not an active mount point in mount table".to_string(),
        });
    };
    if entry.fs_type != "xfs" {
        return Err(XfsSnapshotError::SourceNotXfsMount {
            mount_path: source_mount.to_string(),
            detail: format!("expected fs_type 'xfs', found {:?}", entry.fs_type),
        });
    }
    if entry.root != "/" {
        return Err(XfsSnapshotError::SourceNotXfsMount {
            mount_path: source_mount.to_string(),
            detail: format!(
                "expected mount root '/', found {:?} (bind mount of subdirectory rejected)",
                entry.root
            ),
        });
    }
    Ok(entry)
}

fn verify_snapshot_root_mount_safe<I: MountTableInspector + ?Sized>(
    inspector: &I,
    snapshot_root: &str,
) -> Result<MountInfoEntry, XfsSnapshotError> {
    let Some(entry) = find_backing_mount(inspector, snapshot_root)? else {
        return Err(XfsSnapshotError::DestinationMountUnsafe {
            snapshot_root: snapshot_root.to_string(),
            detail: "no backing mount found in mount table for snapshot_root".to_string(),
        });
    };
    if !entry.has_mount_option("nosuid") || !entry.has_mount_option("nodev") {
        return Err(XfsSnapshotError::DestinationMountUnsafe {
            snapshot_root: snapshot_root.to_string(),
            detail: format!(
                "backing mount {:?} must be mounted with both 'nosuid' and 'nodev' options",
                entry.mount_point
            ),
        });
    }
    Ok(entry)
}

/// Verifies H-R2-2 & M7 topology invariants for XFS reflink snapshots:
/// - `source_path` resides on an active XFS backing mount (subdirectory or bind mount allowed).
/// - `snapshot_root` resides on a backing mount with `nosuid` and `nodev`.
/// - Both backing mounts share the exact same XFS superblock (`major_minor` equal).
/// - Their resolved underlying filesystem paths (`mount.root` + relative path) do not overlap
///   or contain each other, preventing recursive copy loops even across bind mounts.
fn verify_reflink_xfs_topology<I: MountTableInspector + ?Sized>(
    inspector: &I,
    source_path: &str,
    snapshot_root: &str,
) -> Result<(MountInfoEntry, MountInfoEntry), XfsSnapshotError> {
    let Some(source_mount) = find_backing_mount(inspector, source_path)? else {
        return Err(XfsSnapshotError::SourceNotXfsMount {
            mount_path: source_path.to_string(),
            detail: "no active backing mount found in mount table for source path".to_string(),
        });
    };
    if source_mount.fs_type != "xfs" {
        return Err(XfsSnapshotError::SourceNotXfsMount {
            mount_path: source_path.to_string(),
            detail: format!("expected fs_type 'xfs', found {:?}", source_mount.fs_type),
        });
    }

    let snapshot_mount = verify_snapshot_root_mount_safe(inspector, snapshot_root)?;
    if snapshot_mount.fs_type != "xfs" {
        return Err(XfsSnapshotError::DestinationMountUnsafe {
            snapshot_root: snapshot_root.to_string(),
            detail: format!(
                "reflink destination backing mount {:?} must be xfs, found {:?}",
                snapshot_mount.mount_point, snapshot_mount.fs_type
            ),
        });
    }
    if source_mount.major_minor != snapshot_mount.major_minor {
        return Err(XfsSnapshotError::DestinationMountUnsafe {
            snapshot_root: snapshot_root.to_string(),
            detail: format!(
                "reflink requires source and snapshot_root on the same XFS filesystem (source major:minor {}:{}, snapshot_root major:minor {}:{})",
                source_mount.major_minor.0,
                source_mount.major_minor.1,
                snapshot_mount.major_minor.0,
                snapshot_mount.major_minor.1
            ),
        });
    }

    let source_underlying = resolve_underlying_fs_path(source_path, &source_mount);
    let snapshot_underlying = resolve_underlying_fs_path(snapshot_root, &snapshot_mount);
    if is_equal_or_under(&snapshot_underlying, &source_underlying)
        || is_equal_or_under(&source_underlying, &snapshot_underlying)
    {
        return Err(XfsSnapshotError::Validation(
            StorageMountValidationError::CollidingMountPath {
                field: "snapshot_root",
                path: snapshot_root.to_string(),
            },
        ));
    }

    Ok((source_mount, snapshot_mount))
}

fn validate_snapshot_request(
    req: &SnapshotRequest,
    snapshot_id: &str,
    policy: &HostMountPolicy,
) -> Result<(String, String), XfsSnapshotError> {
    if !req.allow_live_snapshot {
        return Err(XfsSnapshotError::LiveSnapshotDisallowed {
            volume_id: req.volume_id.clone(),
        });
    }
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
    validate_mount_target_not_protected(
        "source_mount_path",
        &source,
        StorageMountClass::Workspace,
    )?;
    let root = validate_host_path_allowed("snapshot_root", &req.snapshot_root, policy)?;
    validate_mount_target_not_protected("snapshot_root", &root, StorageMountClass::Workspace)?;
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
    validate_mount_target_not_protected("snapshot_root", &root, StorageMountClass::Workspace)?;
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
    atomic_write_file_in_dir(dir, SNAPSHOT_MANIFEST_FILENAME, &manifest_json)?;

    if !file_entries.is_empty() {
        let entries_json = serde_json::to_vec_pretty(file_entries).map_err(|e| {
            XfsSnapshotError::ManifestError {
                path: dir.join(SNAPSHOT_FILES_MANIFEST_FILENAME),
                detail: e.to_string(),
            }
        })?;
        atomic_write_file_in_dir(dir, SNAPSHOT_FILES_MANIFEST_FILENAME, &entries_json)?;
    }
    Ok(())
}

/// Atomically writes `filename` inside `dir` using a directory fd (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`),
/// a random `/dev/urandom` temp filename opened with `O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC`
/// (mode `0o600`), `sync_all`, `renameat`, and directory `fsync`.
fn atomic_write_file_in_dir(
    dir: &Path,
    filename: &str,
    data: &[u8],
) -> Result<(), XfsSnapshotError> {
    let target_path = dir.join(filename);
    let nonce = random_hex_nonce()?;
    let tmp_name = format!(".{filename}.tmp.{nonce}");
    let tmp_path = dir.join(&tmp_name);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_file = open_dir_nofollow(dir)?;
        let dir_fd = dir_file.as_raw_fd();

        let target_c = CString::new(filename.as_bytes()).map_err(|_| XfsSnapshotError::Io {
            path: target_path.clone(),
            detail: "target filename contains NUL".to_string(),
        })?;
        let tmp_c = CString::new(tmp_name.as_bytes()).map_err(|_| XfsSnapshotError::Io {
            path: tmp_path.clone(),
            detail: "temp filename contains NUL".to_string(),
        })?;

        // Reject any pre-existing symlink or non-regular file at the target path.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd,
                target_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            let mode = st.st_mode & libc::S_IFMT;
            if mode == libc::S_IFLNK {
                return Err(XfsSnapshotError::SymlinkDetected { path: target_path });
            }
            if mode != libc::S_IFREG {
                return Err(XfsSnapshotError::Io {
                    path: target_path,
                    detail: "existing metadata path is not a regular file".to_string(),
                });
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(XfsSnapshotError::Io {
                    path: target_path,
                    detail: err.to_string(),
                });
            }
        }

        let tmp_flags =
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // Safety: dir_fd is an open directory fd and tmp_c is NUL-terminated.
        let tmp_fd = unsafe { libc::openat(dir_fd, tmp_c.as_ptr(), tmp_flags, 0o600) };
        if tmp_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(XfsSnapshotError::Io {
                path: tmp_path,
                detail: err.to_string(),
            });
        }

        let write_res = (|| -> Result<(), std::io::Error> {
            // Safety: tmp_fd is a freshly opened owned file descriptor.
            let mut f = unsafe { fs::File::from_raw_fd(tmp_fd) };
            f.write_all(data)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            unsafe {
                libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
            }
            return Err(XfsSnapshotError::Io {
                path: tmp_path,
                detail: err.to_string(),
            });
        }

        // Safety: dir_fd is valid; tmp_c and target_c are valid NUL-terminated names.
        let rename_rc =
            unsafe { libc::renameat(dir_fd, tmp_c.as_ptr(), dir_fd, target_c.as_ptr()) };
        if rename_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
            }
            return Err(XfsSnapshotError::Io {
                path: target_path,
                detail: err.to_string(),
            });
        }

        let fsync_rc = unsafe { libc::fsync(dir_fd) };
        if fsync_rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(XfsSnapshotError::Io {
                path: dir.to_path_buf(),
                detail: format!("directory fsync failed: {err}"),
            });
        }

        Ok(())
    }

    #[cfg(not(unix))]
    {
        reject_symlink_components(dir)?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| XfsSnapshotError::Io {
                path: tmp_path.clone(),
                detail: e.to_string(),
            })?;
        f.write_all(data).map_err(|e| XfsSnapshotError::Io {
            path: tmp_path.clone(),
            detail: e.to_string(),
        })?;
        f.sync_all().map_err(|e| XfsSnapshotError::Io {
            path: tmp_path.clone(),
            detail: e.to_string(),
        })?;
        drop(f);
        fs::rename(&tmp_path, &target_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            XfsSnapshotError::Io {
                path: target_path,
                detail: e.to_string(),
            }
        })?;
        Ok(())
    }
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
    use crate::storage_mount::validate_device_path_allowed;
    use std::os::unix::fs::symlink;
    use std::thread;

    #[derive(Debug, Default, Clone)]
    struct MockFreezeDriver {
        events: Arc<Mutex<Vec<String>>>,
        fail_freeze: bool,
        fail_unfreeze: bool,
        fail_unfreeze_first_only: bool,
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
                    detail: "simulated freeze error / timeout".to_string(),
                });
            }
            Ok(())
        }

        fn unfreeze(&self, mount_path: &str) -> Result<(), XfsSnapshotError> {
            let mut events = self.events.lock().unwrap();
            let prior_unfreezes = events.iter().filter(|e| e.starts_with("unfreeze:")).count();
            events.push(format!("unfreeze:{mount_path}"));
            drop(events);

            if self.fail_unfreeze || (self.fail_unfreeze_first_only && prior_unfreezes == 0) {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "xfs_freeze".to_string(),
                    detail: "simulated unfreeze error".to_string(),
                });
            }
            Ok(())
        }
    }

    #[derive(Debug, Default, Clone)]
    struct MockSyncer {
        synced: Arc<Mutex<Vec<PathBuf>>>,
    }

    impl FilesystemSyncer for MockSyncer {
        fn sync_mount(&self, mount_path: &Path) -> Result<(), XfsSnapshotError> {
            self.synced.lock().unwrap().push(mount_path.to_path_buf());
            Ok(())
        }
    }

    #[derive(Debug, Clone)]
    struct MockMountInspector {
        entries: Vec<MountInfoEntry>,
    }

    impl MockMountInspector {
        /// Shared-XFS fixture for reflink tests: a single XFS superblock mounted at `xfs_root`
        /// with `nosuid,nodev` so sibling subdirectories (`workspaces/vol-1`, `snapshots`) share
        /// the same `major:minor` without overlapping.
        fn for_reflink_test(xfs_root: &Path, mm: (u32, u32)) -> Self {
            Self {
                entries: vec![MountInfoEntry {
                    mount_id: 10,
                    parent_id: 1,
                    major_minor: mm,
                    root: "/".to_string(),
                    mount_point: xfs_root.to_string_lossy().into_owned(),
                    mount_options: vec![
                        "rw".to_string(),
                        "nosuid".to_string(),
                        "nodev".to_string(),
                    ],
                    fs_type: "xfs".to_string(),
                    mount_source: "/dev/nvme0n1p1".to_string(),
                    super_options: vec!["rw".to_string()],
                }],
            }
        }

        /// Dedicated-block-device fixture for LVM thin snapshot tests: `source_mount` is an
        /// independent XFS mountpoint (`root == "/"`) backed by an LVM LV, while `snap_root`
        /// lives on a separate safe host mount (`nosuid,nodev`).
        fn for_test(source_mount: &Path, snap_root: &Path, source_mm: (u32, u32)) -> Self {
            Self {
                entries: vec![
                    MountInfoEntry {
                        mount_id: 10,
                        parent_id: 1,
                        major_minor: (259, 0),
                        root: "/".to_string(),
                        mount_point: snap_root
                            .parent()
                            .unwrap_or(snap_root)
                            .to_string_lossy()
                            .into_owned(),
                        mount_options: vec![
                            "rw".to_string(),
                            "nosuid".to_string(),
                            "nodev".to_string(),
                        ],
                        fs_type: "xfs".to_string(),
                        mount_source: "/dev/nvme0n1p1".to_string(),
                        super_options: vec!["rw".to_string()],
                    },
                    MountInfoEntry {
                        mount_id: 11,
                        parent_id: 10,
                        major_minor: source_mm,
                        root: "/".to_string(),
                        mount_point: source_mount.to_string_lossy().into_owned(),
                        mount_options: vec![
                            "rw".to_string(),
                            "nosuid".to_string(),
                            "nodev".to_string(),
                        ],
                        fs_type: "xfs".to_string(),
                        mount_source: "/dev/vg_data/lv_ws".to_string(),
                        super_options: vec!["rw".to_string()],
                    },
                ],
            }
        }
    }

    impl MountTableInspector for MockMountInspector {
        fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError> {
            Ok(self.entries.clone())
        }
    }

    #[derive(Debug, Clone)]
    struct MockDeviceInspector {
        major_minor: (u32, u32),
    }

    impl DeviceInspector for MockDeviceInspector {
        fn inspect_block_device(
            &self,
            device_path: &str,
            policy: &HostMountPolicy,
        ) -> Result<(PathBuf, (u32, u32)), XfsMountError> {
            validate_device_path_allowed("device_path", device_path, policy)?;
            Ok((PathBuf::from(device_path), self.major_minor))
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
            copy_dir_recursive_preserve_symlinks(source, dest)
        }
    }

    fn copy_dir_recursive_preserve_symlinks(
        src: &Path,
        dst: &Path,
    ) -> Result<(), XfsSnapshotError> {
        fs::create_dir_all(dst).map_err(|e| XfsSnapshotError::Io {
            path: dst.to_path_buf(),
            detail: e.to_string(),
        })?;
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let target = dst.join(entry.file_name());
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_symlink() {
                let link_target = fs::read_link(&path).unwrap();
                symlink(&link_target, &target).unwrap();
            } else if meta.file_type().is_dir() {
                copy_dir_recursive_preserve_symlinks(&path, &target)?;
            } else {
                fs::copy(&path, &target).unwrap();
            }
        }
        Ok(())
    }

    #[derive(Debug, Default, Clone)]
    struct MockLvmExecutor {
        create_calls: Arc<Mutex<Vec<(String, String, String)>>>,
        create_tags: Arc<Mutex<Vec<String>>>,
        remove_calls: Arc<Mutex<Vec<(String, String)>>>,
        resume_calls: Arc<Mutex<Vec<(String, String)>>>,
        fail_create: bool,
        timeout_create: bool,
        fail_remove: bool,
        missing_lvs: Arc<Mutex<Vec<String>>>,
        origin_suspended: bool,
        fail_resume: bool,
        /// When set, `read_lv_tags` returns these exact tags; when `None` and `orphan_has_created_tag`
        /// is true, returns the last nonce tag passed to `create_thin_snapshot_with_tag`.
        existing_lv_tags: Option<Vec<String>>,
        orphan_has_created_tag: bool,
    }

    impl LvmSnapshotExecutor for MockLvmExecutor {
        fn create_thin_snapshot(
            &self,
            vg_name: &str,
            origin_lv: &str,
            snapshot_lv: &str,
        ) -> Result<(), XfsSnapshotError> {
            self.create_calls.lock().unwrap().push((
                vg_name.to_string(),
                origin_lv.to_string(),
                snapshot_lv.to_string(),
            ));
            if self.timeout_create {
                return Err(XfsSnapshotError::CommandTimedOut {
                    command: "lvcreate".to_string(),
                    timeout_ms: 5_000,
                });
            }
            if self.fail_create {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "lvcreate".to_string(),
                    detail: "simulated lvcreate failure".to_string(),
                });
            }
            Ok(())
        }

        fn create_thin_snapshot_with_tag(
            &self,
            vg_name: &str,
            origin_lv: &str,
            snapshot_lv: &str,
            nonce_tag: &str,
            timeout: Duration,
        ) -> Result<(), XfsSnapshotError> {
            self.create_tags.lock().unwrap().push(nonce_tag.to_string());
            self.create_thin_snapshot_with_timeout(vg_name, origin_lv, snapshot_lv, timeout)
        }

        fn remove_thin_snapshot(
            &self,
            vg_name: &str,
            snapshot_lv: &str,
        ) -> Result<LvmRemoveOutcome, XfsSnapshotError> {
            self.remove_calls
                .lock()
                .unwrap()
                .push((vg_name.to_string(), snapshot_lv.to_string()));
            if self
                .missing_lvs
                .lock()
                .unwrap()
                .iter()
                .any(|lv| lv == snapshot_lv)
            {
                return Ok(LvmRemoveOutcome::AlreadyMissing);
            }
            if self.fail_remove {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "lvremove".to_string(),
                    detail: "simulated lvremove failure".to_string(),
                });
            }
            Ok(LvmRemoveOutcome::Removed)
        }

        fn check_origin_suspended(
            &self,
            _vg_name: &str,
            _origin_lv: &str,
            _timeout: Duration,
        ) -> Result<bool, XfsSnapshotError> {
            Ok(self.origin_suspended)
        }

        fn resume_origin(
            &self,
            vg_name: &str,
            origin_lv: &str,
            _timeout: Duration,
        ) -> Result<(), XfsSnapshotError> {
            self.resume_calls
                .lock()
                .unwrap()
                .push((vg_name.to_string(), origin_lv.to_string()));
            if self.fail_resume {
                return Err(XfsSnapshotError::CommandFailed {
                    command: "dmsetup".to_string(),
                    detail: "simulated dmsetup resume failure".to_string(),
                });
            }
            Ok(())
        }

        fn read_lv_tags(
            &self,
            _vg_name: &str,
            _lv_name: &str,
            _timeout: Duration,
        ) -> Result<Option<Vec<String>>, XfsSnapshotError> {
            if let Some(ref tags) = self.existing_lv_tags {
                return Ok(Some(tags.clone()));
            }
            if self.orphan_has_created_tag {
                let last = self.create_tags.lock().unwrap().last().cloned();
                return Ok(last.map(|t| vec![t]));
            }
            Ok(None)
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
    fn freeze_guard_unfreezes_on_freeze_error_op_error_timeout_panic_and_retries() {
        // H1: Unfreeze MUST still be called when freeze itself fails/times out.
        let freezer = MockFreezeDriver {
            fail_freeze: true,
            ..Default::default()
        };
        let err = with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_secs(5), || {
            Ok::<_, XfsSnapshotError>(())
        });
        assert!(matches!(err, Err(XfsSnapshotError::FreezeFailed { .. })));
        assert_eq!(
            *freezer.events.lock().unwrap(),
            vec!["freeze:/mnt/ws", "unfreeze:/mnt/ws"]
        );

        // H1: If freeze fails AND unfreeze fails (after bounded retries), surface UnfreezeFailed.
        let freezer = MockFreezeDriver {
            fail_freeze: true,
            fail_unfreeze: true,
            ..Default::default()
        };
        let err = with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_secs(5), || {
            Ok::<_, XfsSnapshotError>(())
        });
        assert!(matches!(
            err,
            Err(XfsSnapshotError::UnfreezeFailed {
                snapshot_error: Some(_),
                ..
            })
        ));
        assert_eq!(
            *freezer.events.lock().unwrap(),
            vec!["freeze:/mnt/ws", "unfreeze:/mnt/ws", "unfreeze:/mnt/ws"]
        );

        // H1: Bounded retry succeeds on second thaw attempt.
        let freezer = MockFreezeDriver {
            fail_unfreeze_first_only: true,
            ..Default::default()
        };
        assert!(
            with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_secs(5), || {
                Ok::<_, XfsSnapshotError>(42)
            })
            .unwrap()
                == 42
        );
        assert_eq!(
            *freezer.events.lock().unwrap(),
            vec!["freeze:/mnt/ws", "unfreeze:/mnt/ws", "unfreeze:/mnt/ws"]
        );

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

        // Timeout case (uses MIN_ALLOWED_FREEZE_DURATION = 1s)
        let freezer = MockFreezeDriver::default();
        let err = with_xfs_freeze(&freezer, "/mnt/ws", Duration::from_secs(1), || {
            thread::sleep(Duration::from_millis(1050));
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
    }

    #[test]
    fn l1_enforces_hard_bounds_on_max_freeze_duration_and_lvm_timeout() {
        assert!(validate_freeze_duration(Duration::ZERO).is_err());
        assert!(validate_freeze_duration(Duration::from_millis(500)).is_err());
        assert!(validate_freeze_duration(MIN_ALLOWED_FREEZE_DURATION).is_ok());
        assert!(validate_freeze_duration(Duration::from_secs(30)).is_ok());
        assert!(validate_freeze_duration(MAX_ALLOWED_FREEZE_DURATION).is_ok());
        assert!(validate_freeze_duration(Duration::from_secs(301)).is_err());
        assert!(validate_freeze_duration(Duration::MAX).is_err());

        assert!(validate_lvm_timeout(Duration::from_secs(1)).is_err());
        assert!(validate_lvm_timeout(Duration::from_secs(4)).is_err());
        assert!(validate_lvm_timeout(MIN_LVM_COMMAND_TIMEOUT).is_ok());
        assert!(validate_lvm_timeout(MAX_ALLOWED_FREEZE_DURATION).is_ok());
        assert!(validate_lvm_timeout(Duration::from_secs(301)).is_err());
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
        assert_eq!(
            LinuxLvmSnapshotExecutor::build_args_with_tag(
                "vg0",
                "origin",
                "snap-1",
                "agent-resource-nonce-deadbeef"
            )
            .unwrap(),
            vec![
                "--snapshot",
                "--name",
                "snap-1",
                "--setactivationskip",
                "n",
                "--addtag",
                "agent-resource-nonce-deadbeef",
                "--",
                "vg0/origin"
            ]
        );
        assert_eq!(
            LinuxLvmSnapshotExecutor::build_remove_args("vg0", "snap-1").unwrap(),
            vec!["-f", "--", "vg0/snap-1"]
        );
        assert_eq!(
            LinuxLvmSnapshotExecutor::build_lvs_tags_args("vg0", "snap-1").unwrap(),
            vec![
                "--noheadings",
                "--nosuffix",
                "-o",
                "lv_tags",
                "--",
                "vg0/snap-1"
            ]
        );
        assert_eq!(
            LinuxLvmSnapshotExecutor::build_dmsetup_info_args("vg0", "origin").unwrap(),
            vec![
                "info",
                "--columns",
                "--noheadings",
                "-o",
                "suspended",
                "--",
                "/dev/vg0/origin"
            ]
        );
        assert_eq!(
            LinuxLvmSnapshotExecutor::build_dmsetup_resume_args("vg0", "origin").unwrap(),
            vec!["resume", "--", "/dev/vg0/origin"]
        );
    }

    #[test]
    fn reflink_snapshot_uses_syncfs_isolates_data_dir_sets_0700_and_prunes() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("workspaces/vol-1");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(src.join("nested")).unwrap();
        fs::write(src.join("alpha.txt"), b"hello world").unwrap();
        fs::write(src.join("nested/beta.bin"), b"\x01\x02\x03\x04").unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let syncer = MockSyncer::default();
        let inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            inspector,
            syncer.clone(),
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
        // C1: Reflink snapshots do not freeze the superblock, so clean_freeze is false.
        assert!(!m1.clean_freeze);
        assert!(m1.sha256_manifest.as_ref().is_some_and(|s| s.len() == 64));
        assert_eq!(m1.size_bytes, 15);
        assert_eq!(
            m1.snapshot_path,
            normalize_absolute_path(
                &snap_root
                    .join("ws-main/snap-001")
                    .join(SNAPSHOT_DATA_DIRNAME)
                    .to_string_lossy()
            )
        );
        assert_eq!(hook.calls.lock().unwrap().len(), 1);
        assert_eq!(syncer.synced.lock().unwrap().len(), 1);

        // H2 & M7: Verify <id>/data/ layout and 0o700 permissions on root, volume, and snapshot dirs.
        let snap_dir = snap_root.join("ws-main/snap-001");
        assert!(snap_dir.join(SNAPSHOT_MANIFEST_FILENAME).exists());
        assert!(snap_dir.join(SNAPSHOT_FILES_MANIFEST_FILENAME).exists());
        assert_eq!(
            fs::read(snap_dir.join(SNAPSHOT_DATA_DIRNAME).join("alpha.txt")).unwrap(),
            b"hello world"
        );
        assert_eq!(
            fs::metadata(&snap_root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(snap_root.join("ws-main"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&snap_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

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
    fn h2_m6_poc_workspace_symlinks_and_manifest_names_cannot_clobber_metadata_or_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        let outside_victim = tmp.path().join("outside-secret.txt");
        fs::create_dir_all(&src).unwrap();
        fs::write(&outside_victim, b"ORIGINAL_SECRET").unwrap();

        // Attacker places symlink .manifest.json.tmp -> outside file AND workspace manifest.json / files.json.
        symlink(&outside_victim, src.join(".manifest.json.tmp")).unwrap();
        fs::write(src.join("manifest.json"), b"{\"workspace\":\"data\"}").unwrap();
        fs::write(src.join("files.json"), b"[{\"workspace\":\"files\"}]").unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy);

        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-poc".to_string());
        let manifest = mgr.create_snapshot(&req).unwrap();
        assert_eq!(manifest.snapshot_id, "snap-poc");

        // (a) External victim file was NEVER touched.
        assert_eq!(fs::read(&outside_victim).unwrap(), b"ORIGINAL_SECRET");

        // (b) Workspace manifest.json and files.json are preserved intact under <id>/data/
        // without clobbering the daemon's own <id>/manifest.json and <id>/files.json.
        let snap_dir = snap_root.join("ws-main/snap-poc");
        assert_eq!(
            fs::read(snap_dir.join(SNAPSHOT_DATA_DIRNAME).join("manifest.json")).unwrap(),
            b"{\"workspace\":\"data\"}"
        );
        assert_eq!(
            fs::read(snap_dir.join(SNAPSHOT_DATA_DIRNAME).join("files.json")).unwrap(),
            b"[{\"workspace\":\"files\"}]"
        );

        let persisted: XfsSnapshotManifestV1 = serde_json::from_str(
            &fs::read_to_string(snap_dir.join(SNAPSHOT_MANIFEST_FILENAME)).unwrap(),
        )
        .unwrap();
        assert_eq!(persisted.snapshot_id, "snap-poc");
        assert_eq!(persisted.volume_id, "ws-main");
    }

    #[test]
    fn h3_and_m7_reject_plain_dir_non_xfs_disallowed_policy_unsafe_dest_and_mismatched_origin() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();
        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);

        // 1. Plain directory (not in mount table) rejected.
        let empty_inspector = MockMountInspector { entries: vec![] };
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            empty_inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy.clone());
        let req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        assert!(matches!(
            mgr.create_snapshot(&req),
            Err(XfsSnapshotError::SourceNotXfsMount { .. })
        ));

        // 2. Non-XFS mount (ext4) rejected.
        let mut ext4_inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        ext4_inspector.entries[0].fs_type = "ext4".to_string();
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            ext4_inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy.clone());
        assert!(matches!(
            mgr.create_snapshot(&req),
            Err(XfsSnapshotError::SourceNotXfsMount { .. })
        ));

        // 3. allow_live_snapshot: false rejected.
        let reflink_inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            reflink_inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy.clone());
        let mut disallowed_req = req.clone();
        disallowed_req.allow_live_snapshot = false;
        assert!(matches!(
            mgr.create_snapshot(&disallowed_req),
            Err(XfsSnapshotError::LiveSnapshotDisallowed { .. })
        ));

        // 4. M7: Destination mount missing nosuid/nodev rejected.
        let mut unsafe_dest_inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        unsafe_dest_inspector.entries[0].mount_options = vec!["rw".to_string()];
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            unsafe_dest_inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy.clone());
        assert!(matches!(
            mgr.create_snapshot(&req),
            Err(XfsSnapshotError::DestinationMountUnsafe { .. })
        ));

        // 5. H3: LVM origin major:minor mismatch rejected before lvcreate.
        let inspector = MockMountInspector::for_test(&src, &snap_root, (253, 1));
        let lvm = MockLvmExecutor::default();
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm.clone(),
            inspector,
            MockDeviceInspector {
                major_minor: (253, 99), // mismatches mounted (253, 1)
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy);
        assert!(matches!(
            mgr.create_snapshot(&req),
            Err(XfsSnapshotError::OriginDeviceMismatch { .. })
        ));
        assert!(lvm.create_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn l4_reflink_cleans_exclusive_temp_dir_on_copy_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: true,
                sleep: None,
            },
            inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy);
        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-fail".to_string());

        assert!(mgr.create_snapshot(&req).is_err());
        let vol_dir = snap_root.join("ws-main");
        let leftover: Vec<_> = fs::read_dir(&vol_dir).unwrap().collect();
        assert!(
            leftover.is_empty(),
            "expected no leftover temp dirs after copy failure"
        );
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
        let inspector = MockMountInspector::for_test(&link_src, &snap_root, (253, 1));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            inspector,
            MockSyncer::default(),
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
    fn m2_m3_lvm_thin_creates_without_outer_freeze_and_prunes_via_lvremove_fail_closed() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_test(&src, &snap_root, (253, 7));
        let lvm = MockLvmExecutor::default();
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm.clone(),
            inspector.clone(),
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy.clone());

        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-lvm-1".to_string());
        let m1 = mgr.create_snapshot(&req).unwrap();
        assert_eq!(m1.backend, XfsSnapshotBackend::LvmThin);
        assert_eq!(m1.snapshot_path, "/dev/vg_data/snap-lvm-1");
        assert!(m1.clean_freeze);
        assert_eq!(
            *lvm.create_calls.lock().unwrap(),
            vec![(
                "vg_data".to_string(),
                "lv_ws".to_string(),
                "snap-lvm-1".to_string()
            )]
        );
        assert!(
            snap_root
                .join("ws-main/snap-lvm-1")
                .join(SNAPSHOT_MANIFEST_FILENAME)
                .exists()
        );

        // Create second snapshot so pruning deletes snap-lvm-1.
        req.snapshot_id = Some("snap-lvm-2".to_string());
        mgr.create_snapshot(&req).unwrap();

        // Fail-closed check: if lvremove fails, prune errors AND metadata dir is preserved.
        let failing_lvm = MockLvmExecutor {
            fail_remove: true,
            ..Default::default()
        };
        let failing_driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            failing_lvm.clone(),
            inspector.clone(),
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let failing_mgr = SnapshotManager::new(failing_driver, policy.clone());
        assert!(
            failing_mgr
                .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 1)
                .is_err()
        );
        assert!(snap_root.join("ws-main/snap-lvm-1").exists());
        assert_eq!(
            *failing_lvm.remove_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "snap-lvm-1".to_string())]
        );

        // Normal prune calls lvremove and deletes metadata dir.
        let pruned = mgr
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 1)
            .unwrap();
        assert_eq!(pruned, vec!["snap-lvm-1"]);
        assert!(!snap_root.join("ws-main/snap-lvm-1").exists());
        assert_eq!(
            *lvm.remove_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "snap-lvm-1".to_string())]
        );
    }

    #[test]
    fn m2_lvm_rolls_back_lv_on_post_create_failure_and_m1_rejects_relative_override_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        // M1: Relative binary override paths are rejected (no PATH hijack).
        let freeze_drv = LinuxXfsFreezeDriver::new().with_binary("xfs_freeze");
        assert!(
            freeze_drv
                .freeze("/mnt/ws", Duration::from_secs(5))
                .is_err()
        );
        let cp_exec = LinuxReflinkCopyExecutor::new().with_binary("cp");
        assert!(cp_exec.copy_reflink(&src, &snap_root).is_err());
        let lvm_exec = LinuxLvmSnapshotExecutor::new().with_lvcreate_binary("lvcreate");
        assert!(lvm_exec.create_thin_snapshot("vg0", "lv0", "s1").is_err());
        let lvm_rm_exec = LinuxLvmSnapshotExecutor::new().with_lvremove_binary("lvremove");
        assert!(lvm_rm_exec.remove_thin_snapshot("vg0", "s1").is_err());
        let lvm_lvs_exec = LinuxLvmSnapshotExecutor::new().with_lvs_binary("lvs");
        assert!(
            lvm_lvs_exec
                .read_lv_tags("vg0", "s1", Duration::from_secs(5))
                .is_err()
        );
        let lvm_dm_exec = LinuxLvmSnapshotExecutor::new().with_dmsetup_binary("dmsetup");
        assert!(
            lvm_dm_exec
                .check_origin_suspended("vg0", "lv0", Duration::from_secs(5))
                .is_err()
        );
        assert!(
            lvm_dm_exec
                .resume_origin("vg0", "lv0", Duration::from_secs(5))
                .is_err()
        );

        // M2: Rollback lvremove is invoked if post-lvcreate rename fails.
        struct RacingLvmExecutor {
            collision_dir: PathBuf,
            remove_calls: Arc<Mutex<Vec<(String, String)>>>,
        }
        impl LvmSnapshotExecutor for RacingLvmExecutor {
            fn create_thin_snapshot(
                &self,
                _vg_name: &str,
                _origin_lv: &str,
                _snapshot_lv: &str,
            ) -> Result<(), XfsSnapshotError> {
                // Simulate a non-empty directory appearing at final_dir so fs::rename fails.
                fs::create_dir_all(self.collision_dir.join("blocker")).unwrap();
                Ok(())
            }
            fn remove_thin_snapshot(
                &self,
                vg_name: &str,
                snapshot_lv: &str,
            ) -> Result<LvmRemoveOutcome, XfsSnapshotError> {
                self.remove_calls
                    .lock()
                    .unwrap()
                    .push((vg_name.to_string(), snapshot_lv.to_string()));
                Ok(LvmRemoveOutcome::Removed)
            }
        }

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_test(&src, &snap_root, (253, 7));
        let remove_calls = Arc::new(Mutex::new(Vec::new()));
        let racing_lvm = RacingLvmExecutor {
            collision_dir: snap_root.join("ws-main/snap-rb"),
            remove_calls: remove_calls.clone(),
        };
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            racing_lvm,
            inspector,
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy);
        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-rb".to_string());
        assert!(mgr.create_snapshot(&req).is_err());
        assert_eq!(
            *remove_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "snap-rb".to_string())]
        );
    }

    #[test]
    fn m4_poc_tampered_manifest_claiming_another_snapshot_id_is_quarantined_and_cannot_delete_target()
     {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("file.txt"), b"important").unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_reflink_test(tmp.path(), (259, 0));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            inspector,
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy);

        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        for id in ["s1", "s2", "s3"] {
            req.snapshot_id = Some(id.to_string());
            mgr.create_snapshot(&req).unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        // Tamper s1/manifest.json so it claims snapshot_id = "s3" with an ancient timestamp.
        let s1_manifest_path = snap_root
            .join("ws-main/s1")
            .join(SNAPSHOT_MANIFEST_FILENAME);
        let mut s1_manifest: XfsSnapshotManifestV1 =
            serde_json::from_str(&fs::read_to_string(&s1_manifest_path).unwrap()).unwrap();
        s1_manifest.snapshot_id = "s3".to_string();
        s1_manifest.created_at_rfc3339 = "2020-01-01T00:00:00Z".to_string();
        fs::write(
            &s1_manifest_path,
            serde_json::to_vec_pretty(&s1_manifest).unwrap(),
        )
        .unwrap();

        let (valid, quarantined) = mgr
            .list_snapshots_with_quarantine(&snap_root.to_string_lossy(), "ws-main")
            .unwrap();
        assert_eq!(valid.len(), 2);
        assert_eq!(valid[0].snapshot_id, "s3");
        assert_eq!(valid[1].snapshot_id, "s2");
        assert_eq!(quarantined.len(), 1);
        assert_eq!(quarantined[0].dir_name, "s1");

        // Prune keeping 1: must prune s2, NEVER delete s3!
        let pruned = mgr
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 1)
            .unwrap();
        assert_eq!(pruned, vec!["s2"]);
        assert!(snap_root.join("ws-main/s3").exists());
        assert!(!snap_root.join("ws-main/s2").exists());
    }

    #[test]
    fn rejects_overlapping_snapshot_root_and_source_mount_path() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let nested = src.join("snaps");
        fs::create_dir_all(&nested).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_test(&src, &nested, (253, 1));
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            inspector,
            MockSyncer::default(),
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

    #[test]
    fn h_r2_1_lvcreate_timeout_resumes_suspended_origin_and_removes_only_nonce_tagged_orphan() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_test(&src, &snap_root, (253, 7));

        // Case 1: lvcreate times out with suspended origin + orphan carrying our exact nonce tag.
        let lvm = MockLvmExecutor {
            timeout_create: true,
            origin_suspended: true,
            orphan_has_created_tag: true,
            ..Default::default()
        };
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm.clone(),
            inspector.clone(),
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy.clone());
        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-timeout-1".to_string());
        let err = mgr.create_snapshot(&req).unwrap_err();
        assert!(matches!(
            err,
            XfsSnapshotError::CommandTimedOut { ref command, .. } if command == "lvcreate"
        ));
        assert_eq!(
            *lvm.resume_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "lv_ws".to_string())]
        );
        assert_eq!(
            *lvm.remove_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "snap-timeout-1".to_string())]
        );
        let tags = lvm.create_tags.lock().unwrap();
        assert_eq!(tags.len(), 1);
        assert!(tags[0].starts_with(LVM_NONCE_TAG_PREFIX));

        // Case 2: lvcreate times out AND origin resume fails -> returns critical OriginResumeFailed.
        let lvm_fail_resume = MockLvmExecutor {
            timeout_create: true,
            origin_suspended: true,
            fail_resume: true,
            ..Default::default()
        };
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm_fail_resume.clone(),
            inspector.clone(),
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy.clone());
        req.snapshot_id = Some("snap-timeout-2".to_string());
        let err = mgr.create_snapshot(&req).unwrap_err();
        assert!(matches!(
            err,
            XfsSnapshotError::OriginResumeFailed { ref origin_device, .. }
                if origin_device == "/dev/vg_data/lv_ws"
        ));
        assert_eq!(
            *lvm_fail_resume.resume_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "lv_ws".to_string())]
        );
        assert!(lvm_fail_resume.remove_calls.lock().unwrap().is_empty());

        // Case 3: lvcreate times out when a pre-existing LV with the same name carries a DIFFERENT tag ->
        // origin is resumed, but the unrelated LV is NEVER removed!
        let lvm_other_tag = MockLvmExecutor {
            timeout_create: true,
            origin_suspended: true,
            existing_lv_tags: Some(vec!["agent-resource-nonce-different0000".to_string()]),
            ..Default::default()
        };
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm_other_tag.clone(),
            inspector,
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy);
        req.snapshot_id = Some("snap-preexisting".to_string());
        let err = mgr.create_snapshot(&req).unwrap_err();
        assert!(matches!(err, XfsSnapshotError::CommandTimedOut { .. }));
        assert_eq!(
            *lvm_other_tag.resume_calls.lock().unwrap(),
            vec![("vg_data".to_string(), "lv_ws".to_string())]
        );
        assert!(
            lvm_other_tag.remove_calls.lock().unwrap().is_empty(),
            "must never remove an LV carrying a different nonce tag"
        );
    }

    #[test]
    fn h_r2_2_reflink_topology_supports_bind_mounts_and_rejects_cross_fs_or_underlying_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        let bind_src = tmp.path().join("bind-ws");
        let xfs_base = tmp.path().join("xfs");
        let snap_root_ok = xfs_base.join("snapshots");
        let snap_root_overlapping = xfs_base.join("workspaces/vol-1/nested-snaps");
        fs::create_dir_all(&bind_src).unwrap();
        fs::write(bind_src.join("data.txt"), b"bind-mounted workspace").unwrap();
        fs::create_dir_all(&snap_root_ok).unwrap();
        fs::create_dir_all(&snap_root_overlapping).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);

        // 1. Bind mount of /workspaces/vol-1 (root != "/") + sibling /snapshots on SAME major:minor -> OK!
        let bind_inspector = MockMountInspector {
            entries: vec![
                MountInfoEntry {
                    mount_id: 20,
                    parent_id: 1,
                    major_minor: (259, 4),
                    root: "/".to_string(),
                    mount_point: xfs_base.to_string_lossy().into_owned(),
                    mount_options: vec![
                        "rw".to_string(),
                        "nosuid".to_string(),
                        "nodev".to_string(),
                    ],
                    fs_type: "xfs".to_string(),
                    mount_source: "/dev/nvme0n1p4".to_string(),
                    super_options: vec!["rw".to_string()],
                },
                MountInfoEntry {
                    mount_id: 21,
                    parent_id: 1,
                    major_minor: (259, 4),
                    root: "/workspaces/vol-1".to_string(),
                    mount_point: bind_src.to_string_lossy().into_owned(),
                    mount_options: vec![
                        "rw".to_string(),
                        "nosuid".to_string(),
                        "nodev".to_string(),
                    ],
                    fs_type: "xfs".to_string(),
                    mount_source: "/dev/nvme0n1p4".to_string(),
                    super_options: vec!["rw".to_string()],
                },
            ],
        };
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            bind_inspector.clone(),
            MockSyncer::default(),
        );
        let mgr = SnapshotManager::new(driver, policy.clone());
        let mut req = SnapshotRequest::new(
            "vol-1",
            bind_src.to_string_lossy(),
            snap_root_ok.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-bind-ok".to_string());
        let m = mgr.create_snapshot(&req).unwrap();
        assert_eq!(m.backend, XfsSnapshotBackend::XfsReflink);

        // 2. Host paths look disjoint (/.../bind-ws vs /.../xfs/workspaces/vol-1/nested-snaps),
        //    but underlying FS paths overlap (/workspaces/vol-1 contains /workspaces/vol-1/nested-snaps) -> REJECTED!
        let req_overlap = SnapshotRequest::new(
            "vol-1",
            bind_src.to_string_lossy(),
            snap_root_overlapping.to_string_lossy(),
        );
        assert!(matches!(
            mgr.create_snapshot(&req_overlap),
            Err(XfsSnapshotError::Validation(
                StorageMountValidationError::CollidingMountPath { .. }
            ))
        ));

        // 3. Different major:minor (different XFS filesystems) -> REJECTED before cp --reflink!
        let diff_fs_inspector = MockMountInspector::for_test(&bind_src, &snap_root_ok, (253, 9));
        let driver_diff = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            diff_fs_inspector,
            MockSyncer::default(),
        );
        let mgr_diff = SnapshotManager::new(driver_diff, policy);
        assert!(matches!(
            mgr_diff.create_snapshot(&req),
            Err(XfsSnapshotError::DestinationMountUnsafe { .. })
        ));
    }

    #[test]
    fn h_r2_2_real_xfs_reflink_integration_test() {
        // Locate a writable directory on an XFS filesystem if available (env override,
        // CARGO_TARGET_DIR, or system temp dir) without hardcoding any host-specific paths.
        let base_dir = std::env::var_os("AGENT_RESOURCE_XFS_REFLINK_TEST_DIR")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from))
            .unwrap_or_else(std::env::temp_dir);
        if !base_dir.is_dir() {
            return;
        }
        let nonce = random_hex_nonce().unwrap();
        let test_root = base_dir.join(format!(
            "tmp-reflink-test-{}-{}",
            std::process::id(),
            &nonce[..8]
        ));
        fs::create_dir_all(&test_root).unwrap();
        let _cleanup = TempDirGuard::new(test_root.clone());

        // Probe whether this filesystem supports real `cp -a --reflink=always`.
        let probe_src = test_root.join("probe-src");
        let probe_dst = test_root.join("probe-dst");
        fs::write(&probe_src, b"reflink-probe-payload").unwrap();
        let real_copier = LinuxReflinkCopyExecutor::new();
        if real_copier.copy_reflink(&probe_src, &probe_dst).is_err() {
            // Host/CI runner filesystem does not support XFS reflink; skip cleanly.
            return;
        }
        let _ = fs::remove_file(&probe_src);
        let _ = fs::remove_file(&probe_dst);

        // Read real /proc/self/mountinfo and verify our backing mount is XFS.
        let real_mounts = ProcMountInfoInspector::default().read_mounts().unwrap();
        let norm_root = normalize_absolute_path(&test_root.to_string_lossy());
        let Some(mut backing) = real_mounts
            .into_iter()
            .filter(|e| is_equal_or_under(&norm_root, &normalize_absolute_path(&e.mount_point)))
            .max_by_key(|e| normalize_absolute_path(&e.mount_point).len())
        else {
            return;
        };
        if backing.fs_type != "xfs" {
            return;
        }
        // Preserve real major:minor, root, mount_point, and fs_type from /proc/self/mountinfo;
        // ensure nosuid/nodev are present on the test mount entry if the dev filesystem omits them.
        if !backing.has_mount_option("nosuid") {
            backing.mount_options.push("nosuid".to_string());
        }
        if !backing.has_mount_option("nodev") {
            backing.mount_options.push("nodev".to_string());
        }

        let ws_dir = test_root.join("workspaces/vol-real");
        let snap_root = test_root.join("snapshots");
        fs::create_dir_all(ws_dir.join("sub")).unwrap();
        fs::write(ws_dir.join("file.txt"), b"real xfs reflink snapshot data").unwrap();
        fs::write(ws_dir.join("sub/nested.bin"), b"\xde\xad\xbe\xef").unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([test_root.to_string_lossy().to_string()]);
        let driver = XfsReflinkSnapshotDriver::with_drivers(
            LinuxReflinkCopyExecutor::new(),
            MockMountInspector {
                entries: vec![backing],
            },
            LinuxFilesystemSyncer,
        );
        let mgr = SnapshotManager::new(driver, policy);
        let mut req = SnapshotRequest::new(
            "vol-real",
            ws_dir.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        req.snapshot_id = Some("snap-real-001".to_string());
        let manifest = mgr.create_snapshot(&req).unwrap();
        assert_eq!(manifest.backend, XfsSnapshotBackend::XfsReflink);
        assert_eq!(manifest.size_bytes, 34);
        assert!(manifest.sha256_manifest.is_some());
        let data_dir = PathBuf::from(&manifest.snapshot_path);
        assert_eq!(
            fs::read(data_dir.join("file.txt")).unwrap(),
            b"real xfs reflink snapshot data"
        );
        assert_eq!(
            fs::read(data_dir.join("sub/nested.bin")).unwrap(),
            b"\xde\xad\xbe\xef"
        );
    }

    #[test]
    fn m_r2_1_prune_proceeds_when_lv_already_missing_and_fails_closed_on_other_errors() {
        assert!(is_lvm_not_found_stderr(
            "  Failed to find logical volume \"vg_data/snap-001\"\n",
            "vg_data",
            "snap-001",
        ));
        assert!(!is_lvm_not_found_stderr(
            "  Failed to find logical volume \"vg_data/other-snap\"\n",
            "vg_data",
            "snap-001",
        ));
        assert!(!is_lvm_not_found_stderr(
            "Logical volume vg_data/snap-001 not found.",
            "vg_data",
            "snap-001",
        ));
        assert!(!is_lvm_not_found_stderr(
            "  WARNING: Device for PV abc123 not found or rejected by a filter.\n  Logical volume vg_data/snap-001 in use.\n",
            "vg_data",
            "snap-001",
        ));
        assert!(!is_lvm_not_found_stderr(
            "Logical volume vg_data/snap-001 in use.",
            "vg_data",
            "snap-001",
        ));
        assert!(!is_lvm_not_found_stderr(
            "Permission denied",
            "vg_data",
            "snap-001",
        ));
        assert!(!is_lvm_not_found_stderr(
            "Volume group \"vg_data\" not found",
            "vg_data",
            "snap-001",
        ));

        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("mount");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let inspector = MockMountInspector::for_test(&src, &snap_root, (253, 7));
        let lvm = MockLvmExecutor::default();
        let driver = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm.clone(),
            inspector,
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr = SnapshotManager::new(driver, policy);

        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        for id in ["snap-1", "snap-2", "snap-3"] {
            req.snapshot_id = Some(id.to_string());
            mgr.create_snapshot(&req).unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        // Mark snap-2's LV as already removed out-of-band; pruning to keep_count=1 must
        // cleanly prune BOTH snap-2 (AlreadyMissing) AND older snap-1 (Removed).
        lvm.missing_lvs.lock().unwrap().push("snap-2".to_string());
        let pruned = mgr
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 1)
            .unwrap();
        assert_eq!(pruned, vec!["snap-2", "snap-1"]);
        assert!(!snap_root.join("ws-main/snap-2").exists());
        assert!(!snap_root.join("ws-main/snap-1").exists());
        assert!(snap_root.join("ws-main/snap-3").exists());
    }

    #[test]
    fn m_r2_2_list_and_prune_enforce_backend_vg_and_snapshot_path_ownership() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("workspaces/vol-1");
        let snap_root = tmp.path().join("snapshots");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("a.txt"), b"hello").unwrap();

        let policy =
            HostMountPolicy::with_allowed_host_roots([tmp.path().to_string_lossy().to_string()]);
        let lvm_inspector = MockMountInspector::for_test(&src, &snap_root, (253, 7));

        // Create two valid LVM snapshots under vg_data.
        let lvm_vg_data = MockLvmExecutor::default();
        let driver_vg_data = LvmThinSnapshotDriver::with_drivers(
            "vg_data",
            "lv_ws",
            lvm_vg_data.clone(),
            lvm_inspector.clone(),
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr_vg_data = SnapshotManager::new(driver_vg_data, policy.clone());
        let mut req = SnapshotRequest::new(
            "ws-main",
            src.to_string_lossy(),
            snap_root.to_string_lossy(),
        );
        for id in ["lvm-1", "lvm-2"] {
            req.snapshot_id = Some(id.to_string());
            mgr_vg_data.create_snapshot(&req).unwrap();
            thread::sleep(Duration::from_millis(5));
        }

        // 1. Wrong-VG LVM driver (vg_other) MUST quarantine vg_data manifests and NEVER call lvremove.
        let lvm_vg_other = MockLvmExecutor::default();
        let driver_vg_other = LvmThinSnapshotDriver::with_drivers(
            "vg_other",
            "lv_ws",
            lvm_vg_other.clone(),
            lvm_inspector.clone(),
            MockDeviceInspector {
                major_minor: (253, 7),
            },
        )
        .unwrap();
        let mgr_vg_other = SnapshotManager::new(driver_vg_other, policy.clone());
        let (valid, quarantined) = mgr_vg_other
            .list_snapshots_with_quarantine(&snap_root.to_string_lossy(), "ws-main")
            .unwrap();
        assert!(valid.is_empty());
        assert_eq!(quarantined.len(), 2);
        let pruned = mgr_vg_other
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 0)
            .unwrap();
        assert!(pruned.is_empty());
        assert!(
            lvm_vg_other.remove_calls.lock().unwrap().is_empty(),
            "wrong-VG driver must never invoke lvremove"
        );
        assert!(snap_root.join("ws-main/lvm-1").exists());
        assert!(snap_root.join("ws-main/lvm-2").exists());

        // Direct call to delete_snapshot_backend_resources on wrong-VG manifest also fails closed.
        let lvm1_manifest: XfsSnapshotManifestV1 = serde_json::from_str(
            &fs::read_to_string(
                snap_root
                    .join("ws-main/lvm-1")
                    .join(SNAPSHOT_MANIFEST_FILENAME),
            )
            .unwrap(),
        )
        .unwrap();
        assert!(
            mgr_vg_other
                .driver()
                .delete_snapshot_backend_resources(&lvm1_manifest)
                .is_err()
        );
        assert!(lvm_vg_other.remove_calls.lock().unwrap().is_empty());

        // 2. Reflink driver MUST quarantine LVM manifests and MUST NOT delete them without LVM driver.
        let reflink_driver = XfsReflinkSnapshotDriver::with_drivers(
            MockReflinkCopier {
                fail: false,
                sleep: None,
            },
            MockMountInspector::for_reflink_test(tmp.path(), (259, 0)),
            MockSyncer::default(),
        );
        let reflink_mgr = SnapshotManager::new(reflink_driver, policy.clone());
        let (valid_reflink, q_reflink) = reflink_mgr
            .list_snapshots_with_quarantine(&snap_root.to_string_lossy(), "ws-main")
            .unwrap();
        assert!(valid_reflink.is_empty());
        assert_eq!(q_reflink.len(), 2);
        let pruned_reflink = reflink_mgr
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 0)
            .unwrap();
        assert!(pruned_reflink.is_empty());
        assert!(snap_root.join("ws-main/lvm-1").exists());
        assert!(
            reflink_mgr
                .driver()
                .delete_snapshot_backend_resources(&lvm1_manifest)
                .is_err()
        );

        // 3. Tampered snapshot_path in LVM manifest is quarantined in list & never pruned.
        let lvm1_path = snap_root
            .join("ws-main/lvm-1")
            .join(SNAPSHOT_MANIFEST_FILENAME);
        let mut tampered_lvm = lvm1_manifest.clone();
        tampered_lvm.snapshot_path = "/dev/vg_data/other-lv".to_string();
        fs::write(
            &lvm1_path,
            serde_json::to_vec_pretty(&tampered_lvm).unwrap(),
        )
        .unwrap();
        let (valid_after, q_after) = mgr_vg_data
            .list_snapshots_with_quarantine(&snap_root.to_string_lossy(), "ws-main")
            .unwrap();
        assert_eq!(valid_after.len(), 1);
        assert_eq!(valid_after[0].snapshot_id, "lvm-2");
        assert_eq!(q_after.len(), 1);
        assert_eq!(q_after[0].dir_name, "lvm-1");
        let pruned_after = mgr_vg_data
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-main", 1)
            .unwrap();
        assert!(pruned_after.is_empty());
        assert!(lvm_vg_data.remove_calls.lock().unwrap().is_empty());

        // 4. Tampered snapshot_path in Reflink manifest is quarantined in list & never pruned.
        let mut ref_req =
            SnapshotRequest::new("ws-ref", src.to_string_lossy(), snap_root.to_string_lossy());
        ref_req.snapshot_id = Some("ref-1".to_string());
        reflink_mgr.create_snapshot(&ref_req).unwrap();
        let ref1_manifest_path = snap_root
            .join("ws-ref/ref-1")
            .join(SNAPSHOT_MANIFEST_FILENAME);
        let mut ref1_manifest: XfsSnapshotManifestV1 =
            serde_json::from_str(&fs::read_to_string(&ref1_manifest_path).unwrap()).unwrap();
        ref1_manifest.snapshot_path = snap_root
            .join("ws-ref/ref-1/wrong-subdir")
            .to_string_lossy()
            .into_owned();
        fs::write(
            &ref1_manifest_path,
            serde_json::to_vec_pretty(&ref1_manifest).unwrap(),
        )
        .unwrap();
        let (valid_ref, q_ref) = reflink_mgr
            .list_snapshots_with_quarantine(&snap_root.to_string_lossy(), "ws-ref")
            .unwrap();
        assert!(valid_ref.is_empty());
        assert_eq!(q_ref.len(), 1);
        assert_eq!(q_ref[0].dir_name, "ref-1");
        let pruned_ref = reflink_mgr
            .prune_snapshots(&snap_root.to_string_lossy(), "ws-ref", 0)
            .unwrap();
        assert!(pruned_ref.is_empty());
        assert!(snap_root.join("ws-ref/ref-1").exists());
    }
}

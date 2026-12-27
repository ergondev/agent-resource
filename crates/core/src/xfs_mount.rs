use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::storage_mount::{
    EphemeralScratchContract, HostMountPolicy, HostXfsMountSpec, MountFilesystem,
    StorageMountValidationError, is_valid_marker_filename, normalize_absolute_path,
    validate_host_path_allowed,
};

/// Default Linux mountinfo path.
pub const PROC_SELF_MOUNTINFO: &str = "/proc/self/mountinfo";

/// A parsed entry from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfoEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub mount_point: String,
    pub mount_options: Vec<String>,
    pub fs_type: String,
    pub mount_source: String,
    pub super_options: Vec<String>,
}

impl MountInfoEntry {
    /// Returns `true` if either per-mount or superblock options contain `ro`.
    pub fn is_read_only(&self) -> bool {
        self.mount_options.iter().any(|o| o == "ro") || self.super_options.iter().any(|o| o == "ro")
    }
}

/// Options controlling unmount behavior.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UnmountOptions {
    pub lazy: bool,
    pub force: bool,
}

/// Outcome of a mount operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MountResult {
    Mounted(MountInfoEntry),
    AlreadyMounted(MountInfoEntry),
}

/// Errors produced during host XFS mount/unmount or scratch marker operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XfsMountError {
    #[error("validation failed: {0}")]
    Validation(#[from] StorageMountValidationError),
    #[error("filesystem type {got:?} is not supported by XFS mount driver (expected xfs)")]
    UnsupportedFilesystem { got: MountFilesystem },
    #[error("symlink detected along path component {path:?}")]
    SymlinkDetected { path: PathBuf },
    #[error(
        "mount point {mount_point:?} is already mounted from {existing_source:?} ({existing_fs:?}), expected {expected_source:?} (xfs)"
    )]
    MountConflict {
        mount_point: String,
        existing_source: String,
        existing_fs: String,
        expected_source: String,
    },
    #[error("mount command failed for {target:?}: {detail}")]
    MountCommandFailed { target: String, detail: String },
    #[error("umount command failed for {target:?}: {detail}")]
    UnmountCommandFailed { target: String, detail: String },
    #[error("post-mount verification failed for {target:?}: {detail}")]
    VerificationFailed { target: String, detail: String },
    #[error("I/O error at {path:?}: {detail}")]
    Io { path: PathBuf, detail: String },
}

/// Read-only view of the host mount table.
pub trait MountTableInspector: Send + Sync {
    fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError>;

    fn find_mount(&self, mount_point: &str) -> Result<Option<MountInfoEntry>, XfsMountError> {
        let target = normalize_absolute_path(mount_point);
        let mounts = self.read_mounts()?;
        Ok(mounts
            .into_iter()
            .rev()
            .find(|m| normalize_absolute_path(&m.mount_point) == target))
    }
}

/// Backend-agnostic XFS mount/unmount driver trait.
pub trait XfsMountDriver: Send + Sync {
    fn mount_xfs(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
    ) -> Result<MountResult, XfsMountError>;

    fn unmount_xfs(
        &self,
        mount_path: &str,
        policy: &HostMountPolicy,
        options: UnmountOptions,
    ) -> Result<(), XfsMountError>;
}

/// Linux `/proc/self/mountinfo` inspector.
#[derive(Debug, Clone)]
pub struct ProcMountInfoInspector {
    path: PathBuf,
}

impl Default for ProcMountInfoInspector {
    fn default() -> Self {
        Self {
            path: PathBuf::from(PROC_SELF_MOUNTINFO),
        }
    }
}

impl ProcMountInfoInspector {
    /// Creates an inspector reading from a custom mountinfo file path.
    pub fn with_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Parses `/proc/self/mountinfo` content into structured entries.
    pub fn parse_mountinfo(content: &str) -> Result<Vec<MountInfoEntry>, XfsMountError> {
        let mut entries = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((left, right)) = trimmed.split_once(" - ") else {
                return Err(XfsMountError::VerificationFailed {
                    target: PROC_SELF_MOUNTINFO.to_string(),
                    detail: format!("line {}: missing ' - ' separator", idx + 1),
                });
            };
            let lfields: Vec<&str> = left.split_whitespace().collect();
            let rfields: Vec<&str> = right.split_whitespace().collect();
            if lfields.len() < 6 || rfields.len() < 3 {
                return Err(XfsMountError::VerificationFailed {
                    target: PROC_SELF_MOUNTINFO.to_string(),
                    detail: format!("line {}: insufficient fields", idx + 1),
                });
            }
            let mount_id =
                lfields[0]
                    .parse::<u64>()
                    .map_err(|e| XfsMountError::VerificationFailed {
                        target: PROC_SELF_MOUNTINFO.to_string(),
                        detail: format!("line {}: invalid mount_id: {e}", idx + 1),
                    })?;
            let parent_id =
                lfields[1]
                    .parse::<u64>()
                    .map_err(|e| XfsMountError::VerificationFailed {
                        target: PROC_SELF_MOUNTINFO.to_string(),
                        detail: format!("line {}: invalid parent_id: {e}", idx + 1),
                    })?;
            let mount_point = unescape_mountinfo_field(lfields[4]);
            let mount_options = split_csv_options(lfields[5]);
            let fs_type = unescape_mountinfo_field(rfields[0]);
            let mount_source = unescape_mountinfo_field(rfields[1]);
            let super_options = split_csv_options(rfields[2]);

            entries.push(MountInfoEntry {
                mount_id,
                parent_id,
                mount_point,
                mount_options,
                fs_type,
                mount_source,
                super_options,
            });
        }
        Ok(entries)
    }
}

impl MountTableInspector for ProcMountInfoInspector {
    fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError> {
        let content = fs::read_to_string(&self.path).map_err(|e| XfsMountError::Io {
            path: self.path.clone(),
            detail: e.to_string(),
        })?;
        Self::parse_mountinfo(&content)
    }
}

fn split_csv_options(raw: &str) -> Vec<String> {
    raw.split(',')
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Decodes octal escapes (e.g. `\040`, `\011`, `\012`, `\134`) in mountinfo fields.
pub fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Rejects any symlink along every existing component of `path`.
pub fn reject_symlink_components(path: &Path) -> Result<(), XfsMountError> {
    let mut current = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => current.push("/"),
            Component::Normal(part) => {
                current.push(part);
                match fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(XfsMountError::SymlinkDetected { path: current });
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(err) => {
                        return Err(XfsMountError::Io {
                            path: current,
                            detail: err.to_string(),
                        });
                    }
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(XfsMountError::Validation(
                    StorageMountValidationError::InvalidPath {
                        field: "path",
                        detail: format!("path contains '..': {}", path.display()),
                    },
                ));
            }
            Component::Prefix(_) => {}
        }
    }
    Ok(())
}

/// Linux XFS mount driver invoking `mount`/`umount` with explicit argv (zero shell).
#[derive(Debug, Default)]
pub struct LinuxXfsMountDriver<I: MountTableInspector = ProcMountInfoInspector> {
    inspector: I,
}

impl LinuxXfsMountDriver<ProcMountInfoInspector> {
    pub fn new() -> Self {
        Self {
            inspector: ProcMountInfoInspector::default(),
        }
    }
}

impl<I: MountTableInspector> LinuxXfsMountDriver<I> {
    pub fn with_inspector(inspector: I) -> Self {
        Self { inspector }
    }

    pub fn inspector(&self) -> &I {
        &self.inspector
    }
}

impl<I: MountTableInspector> XfsMountDriver for LinuxXfsMountDriver<I> {
    fn mount_xfs(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
    ) -> Result<MountResult, XfsMountError> {
        spec.validate(policy)?;
        if spec.filesystem != MountFilesystem::Xfs {
            return Err(XfsMountError::UnsupportedFilesystem {
                got: spec.filesystem,
            });
        }

        let target = normalize_absolute_path(&spec.host_mount_path);
        let target_path = Path::new(&target);
        reject_symlink_components(target_path)?;

        if let Some(existing) = self.inspector.find_mount(&target)? {
            if existing.fs_type == "xfs" && existing.mount_source == spec.device_path {
                return Ok(MountResult::AlreadyMounted(existing));
            }
            return Err(XfsMountError::MountConflict {
                mount_point: target,
                existing_source: existing.mount_source,
                existing_fs: existing.fs_type,
                expected_source: spec.device_path.clone(),
            });
        }

        let mut cmd = Command::new("mount");
        cmd.arg("-t").arg("xfs");
        if !spec.mount_options.is_empty() {
            cmd.arg("-o").arg(spec.mount_options.join(","));
        }
        cmd.arg("--").arg(&spec.device_path).arg(&target);

        let output = cmd
            .output()
            .map_err(|e| XfsMountError::MountCommandFailed {
                target: target.clone(),
                detail: e.to_string(),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(XfsMountError::MountCommandFailed {
                target,
                detail: if stderr.is_empty() {
                    format!("exit status {}", output.status)
                } else {
                    stderr
                },
            });
        }

        match self.inspector.find_mount(&target)? {
            Some(entry) if entry.fs_type == "xfs" && entry.mount_source == spec.device_path => {
                Ok(MountResult::Mounted(entry))
            }
            Some(entry) => Err(XfsMountError::VerificationFailed {
                target,
                detail: format!(
                    "mounted unexpected fs={:?} source={:?}",
                    entry.fs_type, entry.mount_source
                ),
            }),
            None => Err(XfsMountError::VerificationFailed {
                target,
                detail: "mount point not found in mountinfo after mount".to_string(),
            }),
        }
    }

    fn unmount_xfs(
        &self,
        mount_path: &str,
        policy: &HostMountPolicy,
        options: UnmountOptions,
    ) -> Result<(), XfsMountError> {
        let target = validate_host_path_allowed("mount_path", mount_path, policy)?;
        reject_symlink_components(Path::new(&target))?;

        let mut cmd = Command::new("umount");
        if options.lazy {
            cmd.arg("-l");
        }
        if options.force {
            cmd.arg("-f");
        }
        cmd.arg("--").arg(&target);

        let output = cmd
            .output()
            .map_err(|e| XfsMountError::UnmountCommandFailed {
                target: target.clone(),
                detail: e.to_string(),
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(XfsMountError::UnmountCommandFailed {
                target,
                detail: if stderr.is_empty() {
                    format!("exit status {}", output.status)
                } else {
                    stderr
                },
            });
        }

        if let Some(still_mounted) = self.inspector.find_mount(&target)? {
            return Err(XfsMountError::VerificationFailed {
                target,
                detail: format!(
                    "mount point still present in mountinfo (source={:?})",
                    still_mounted.mount_source
                ),
            });
        }
        Ok(())
    }
}

/// JSON payload written to the ephemeral scratch marker file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct EphemeralScratchMarker {
    pub may_disappear_at_any_time: bool,
    pub mount_path: String,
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

/// Writes the ephemeral scratch marker file atomically into `scratch_root`.
///
/// Rejects symlinks along every existing component of `scratch_root` and rejects
/// an existing marker path that is a symlink.
pub fn write_ephemeral_scratch_marker(
    scratch_root: &Path,
    contract: &EphemeralScratchContract,
) -> Result<PathBuf, XfsMountError> {
    contract.validate()?;
    if !is_valid_marker_filename(&contract.marker_filename) {
        return Err(XfsMountError::Validation(
            StorageMountValidationError::InvalidField {
                field: "scratch.marker_filename",
                detail: format!("invalid marker filename {:?}", contract.marker_filename),
            },
        ));
    }

    reject_symlink_components(scratch_root)?;

    let marker_path = scratch_root.join(&contract.marker_filename);
    if let Ok(meta) = fs::symlink_metadata(&marker_path)
        && meta.file_type().is_symlink()
    {
        return Err(XfsMountError::SymlinkDetected { path: marker_path });
    }

    let marker = EphemeralScratchMarker {
        may_disappear_at_any_time: true,
        mount_path: contract.mount_path.clone(),
        quota_bytes: contract.quota_bytes,
        reclaim_threshold_pct: contract.reclaim_threshold_pct,
        soft_quota_pct: contract.soft_quota_pct,
        ttl_seconds: contract.ttl_seconds,
        durable_targets: contract.durable_targets.clone(),
        volatile_notice: contract.volatile_notice.clone(),
    };
    let mut payload = serde_json::to_vec_pretty(&marker).map_err(|e| XfsMountError::Io {
        path: marker_path.clone(),
        detail: e.to_string(),
    })?;
    payload.push(b'\n');

    let tmp_name = format!(".{}.tmp.{}", contract.marker_filename, std::process::id());
    let tmp_path = scratch_root.join(tmp_name);
    {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(|e| XfsMountError::Io {
                path: tmp_path.clone(),
                detail: e.to_string(),
            })?;
        f.write_all(&payload).map_err(|e| XfsMountError::Io {
            path: tmp_path.clone(),
            detail: e.to_string(),
        })?;
        f.sync_all().map_err(|e| XfsMountError::Io {
            path: tmp_path.clone(),
            detail: e.to_string(),
        })?;
    }

    fs::rename(&tmp_path, &marker_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        XfsMountError::Io {
            path: marker_path.clone(),
            detail: e.to_string(),
        }
    })?;

    Ok(marker_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_mount::{MountAccessMode, StorageMountClass};

    struct StaticInspector {
        entries: Vec<MountInfoEntry>,
    }

    impl MountTableInspector for StaticInspector {
        fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError> {
            Ok(self.entries.clone())
        }
    }

    #[test]
    fn parse_mountinfo_handles_octal_escapes_and_ro_detection() {
        let sample = "\
36 35 98:0 / /mnt/agent-resource/my\\040vol rw,noatime shared:1 - xfs /dev/nvme0n1p1 rw,attr2,inode64,prjquota
37 35 98:1 / /var/lib/agent-resource/mounts/ro\\011vol ro,nodev shared:2 - xfs /dev/nvme0n1p2 rw,inode64
";
        let entries = ProcMountInfoInspector::parse_mountinfo(sample).expect("parse mountinfo");
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].mount_id, 36);
        assert_eq!(entries[0].mount_point, "/mnt/agent-resource/my vol");
        assert_eq!(entries[0].fs_type, "xfs");
        assert_eq!(entries[0].mount_source, "/dev/nvme0n1p1");
        assert!(!entries[0].is_read_only());

        assert_eq!(
            entries[1].mount_point,
            "/var/lib/agent-resource/mounts/ro\tvol"
        );
        assert!(entries[1].is_read_only());
    }

    #[test]
    fn reject_symlink_components_catches_symlinks() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();

        #[cfg(unix)]
        {
            let err = reject_symlink_components(&link.join("nested")).unwrap_err();
            assert!(matches!(err, XfsMountError::SymlinkDetected { .. }));
        }
        assert!(reject_symlink_components(&real.join("nested")).is_ok());
    }

    #[test]
    fn mount_xfs_is_idempotent_and_rejects_conflicts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_string_lossy().to_string();
        let mount_path = dir.path().join("workspace").to_string_lossy().to_string();
        let policy = HostMountPolicy::with_allowed_host_roots([root]);

        let spec = HostXfsMountSpec {
            id: "ws-1".to_string(),
            device_path: "/dev/nvme0n1p1".to_string(),
            host_mount_path: mount_path.clone(),
            container_mount_path: "/workspace".to_string(),
            class: StorageMountClass::Workspace,
            access: MountAccessMode::ReadWrite,
            filesystem: MountFilesystem::Xfs,
            mount_options: vec!["noatime".to_string()],
            ephemeral: false,
            allow_live_snapshot: true,
            allow_auto_repair: false,
            project_quota_id: None,
        };

        let matching = MountInfoEntry {
            mount_id: 1,
            parent_id: 0,
            mount_point: mount_path.clone(),
            mount_options: vec!["rw".to_string(), "noatime".to_string()],
            fs_type: "xfs".to_string(),
            mount_source: "/dev/nvme0n1p1".to_string(),
            super_options: vec!["rw".to_string()],
        };
        let driver = LinuxXfsMountDriver::with_inspector(StaticInspector {
            entries: vec![matching.clone()],
        });
        assert_eq!(
            driver.mount_xfs(&spec, &policy).unwrap(),
            MountResult::AlreadyMounted(matching)
        );

        let conflict = MountInfoEntry {
            mount_id: 2,
            parent_id: 0,
            mount_point: mount_path,
            mount_options: vec!["rw".to_string()],
            fs_type: "ext4".to_string(),
            mount_source: "/dev/sdb1".to_string(),
            super_options: vec!["rw".to_string()],
        };
        let conflict_driver = LinuxXfsMountDriver::with_inspector(StaticInspector {
            entries: vec![conflict],
        });
        assert!(matches!(
            conflict_driver.mount_xfs(&spec, &policy),
            Err(XfsMountError::MountConflict { .. })
        ));
    }

    #[test]
    fn write_ephemeral_scratch_marker_writes_valid_json_atomically() {
        let dir = tempfile::tempdir().expect("tempdir");
        let contract = EphemeralScratchContract {
            quota_bytes: Some(1024 * 1024 * 1024),
            ttl_seconds: Some(7200),
            ..EphemeralScratchContract::default()
        };

        let marker_path =
            write_ephemeral_scratch_marker(dir.path(), &contract).expect("write marker");
        assert!(marker_path.exists());

        let raw = fs::read_to_string(&marker_path).unwrap();
        let parsed: EphemeralScratchMarker = serde_json::from_str(&raw).unwrap();
        assert!(parsed.may_disappear_at_any_time);
        assert_eq!(parsed.mount_path, "/scratch");
        assert_eq!(parsed.quota_bytes, Some(1024 * 1024 * 1024));
        assert_eq!(parsed.reclaim_threshold_pct, Some(75));
        assert_eq!(parsed.soft_quota_pct, Some(80));
        assert_eq!(parsed.ttl_seconds, Some(7200));
        assert_eq!(parsed.durable_targets, vec!["/workspace", "/artefacts"]);
        assert!(!parsed.volatile_notice.is_empty());
    }
}

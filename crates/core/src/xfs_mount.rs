use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::storage_mount::{
    EphemeralScratchContract, HostMountPolicy, HostXfsMountSpec, MountAccessMode, MountFilesystem,
    StorageMountClass, StorageMountValidationError, is_valid_marker_filename,
    normalize_absolute_path, validate_device_path_allowed, validate_host_path_allowed,
    validate_mount_target_not_protected,
};

/// Default Linux mountinfo path.
pub const PROC_SELF_MOUNTINFO: &str = "/proc/self/mountinfo";

/// Default bounded execution timeout for `mount`/`umount` commands.
pub const DEFAULT_MOUNT_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Default absolute candidate paths for the `mount` binary.
pub const DEFAULT_MOUNT_BINARIES: &[&str] = &["/usr/bin/mount", "/bin/mount"];

/// Default absolute candidate paths for the `umount` binary.
pub const DEFAULT_UMOUNT_BINARIES: &[&str] = &["/usr/bin/umount", "/bin/umount"];

/// A parsed entry from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfoEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub major_minor: (u32, u32),
    pub root: String,
    pub mount_point: String,
    pub mount_options: Vec<String>,
    pub fs_type: String,
    pub mount_source: String,
    pub super_options: Vec<String>,
}

impl MountInfoEntry {
    /// Returns `true` if either per-mount or superblock options contain `ro`.
    pub fn is_read_only(&self) -> bool {
        self.has_mount_option("ro")
    }

    /// Returns `true` if either per-mount or superblock options contain `option`.
    pub fn has_mount_option(&self, option: &str) -> bool {
        self.mount_options.iter().any(|o| o == option)
            || self.super_options.iter().any(|o| o == option)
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
    #[error("invalid block device {path:?}: {detail}")]
    InvalidDevice { path: PathBuf, detail: String },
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

/// Inspector verifying that a device path resolves to a real block device under allowed prefixes.
pub trait DeviceInspector: Send + Sync {
    /// Resolves `device_path`, validates it is a block device strictly under an allowed prefix,
    /// and returns `(canonical_path, (major, minor))` derived from `st_rdev`.
    fn inspect_block_device(
        &self,
        device_path: &str,
        policy: &HostMountPolicy,
    ) -> Result<(PathBuf, (u32, u32)), XfsMountError>;
}

/// Default Linux device inspector using `canonicalize` + `stat` (`S_IFBLK` and `st_rdev`).
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxDeviceInspector;

impl DeviceInspector for LinuxDeviceInspector {
    fn inspect_block_device(
        &self,
        device_path: &str,
        policy: &HostMountPolicy,
    ) -> Result<(PathBuf, (u32, u32)), XfsMountError> {
        let canonical =
            fs::canonicalize(device_path).map_err(|e| XfsMountError::InvalidDevice {
                path: PathBuf::from(device_path),
                detail: format!("failed to canonicalize device path: {e}"),
            })?;
        let canon_str = canonical
            .to_str()
            .ok_or_else(|| XfsMountError::InvalidDevice {
                path: canonical.clone(),
                detail: "canonical device path is not valid UTF-8".to_string(),
            })?;
        validate_device_path_allowed("device_path", canon_str, policy)?;

        let meta = fs::metadata(&canonical).map_err(|e| XfsMountError::InvalidDevice {
            path: canonical.clone(),
            detail: format!("failed to stat device: {e}"),
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if !meta.file_type().is_block_device() {
                return Err(XfsMountError::InvalidDevice {
                    path: canonical,
                    detail: "path is not a block device (S_IFBLK required)".to_string(),
                });
            }
            let rdev = meta.rdev();
            let major = libc::major(rdev) as u32;
            let minor = libc::minor(rdev) as u32;
            Ok((canonical, (major, minor)))
        }

        #[cfg(not(unix))]
        {
            let _ = meta;
            Err(XfsMountError::InvalidDevice {
                path: canonical,
                detail: "block device inspection requires unix".to_string(),
            })
        }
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

    /// Parses `/proc/self/mountinfo` UTF-8 text into structured entries.
    pub fn parse_mountinfo(content: &str) -> Result<Vec<MountInfoEntry>, XfsMountError> {
        Self::parse_mountinfo_bytes(content.as_bytes())
    }

    /// Parses raw `/proc/self/mountinfo` bytes into structured entries.
    ///
    /// Splits fields strictly on ASCII space `0x20` (never Unicode whitespace) and skips
    /// individual malformed or non-UTF-8 unrelated entries rather than failing the whole table.
    pub fn parse_mountinfo_bytes(content: &[u8]) -> Result<Vec<MountInfoEntry>, XfsMountError> {
        let mut entries = Vec::new();
        for raw_line in content.split(|&b| b == b'\n') {
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line.iter().all(|&b| b == b' ') {
                continue;
            }
            if let Some(entry) = parse_mountinfo_line(line) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }
}

fn split_ascii_spaces(bytes: &[u8]) -> Vec<&[u8]> {
    bytes
        .split(|&b| b == b' ')
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_major_minor(raw: &[u8]) -> Option<(u32, u32)> {
    let s = std::str::from_utf8(raw).ok()?;
    let (maj, min) = s.split_once(':')?;
    Some((maj.parse::<u32>().ok()?, min.parse::<u32>().ok()?))
}

fn parse_mountinfo_line(line: &[u8]) -> Option<MountInfoEntry> {
    let fields = split_ascii_spaces(line);
    let sep_idx = fields.iter().position(|f| *f == b"-")?;
    let lfields = &fields[..sep_idx];
    let rfields = &fields[sep_idx + 1..];
    if lfields.len() < 6 || rfields.len() < 3 {
        return None;
    }
    let mount_id = std::str::from_utf8(lfields[0]).ok()?.parse::<u64>().ok()?;
    let parent_id = std::str::from_utf8(lfields[1]).ok()?.parse::<u64>().ok()?;
    let major_minor = parse_major_minor(lfields[2])?;
    let root = unescape_mountinfo_field_bytes_strict(lfields[3])?;
    let mount_point = unescape_mountinfo_field_bytes_strict(lfields[4])?;
    let mount_options_str = std::str::from_utf8(lfields[5]).ok()?;
    let mount_options = split_csv_options(mount_options_str);
    let fs_type = unescape_mountinfo_field_bytes_strict(rfields[0])?;
    let mount_source = unescape_mountinfo_field_bytes_strict(rfields[1])?;
    let super_options_str = std::str::from_utf8(rfields[2]).ok()?;
    let super_options = split_csv_options(super_options_str);

    Some(MountInfoEntry {
        mount_id,
        parent_id,
        major_minor,
        root,
        mount_point,
        mount_options,
        fs_type,
        mount_source,
        super_options,
    })
}

impl MountTableInspector for ProcMountInfoInspector {
    fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError> {
        let content = fs::read(&self.path).map_err(|e| XfsMountError::Io {
            path: self.path.clone(),
            detail: e.to_string(),
        })?;
        Self::parse_mountinfo_bytes(&content)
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
    let bytes = decode_mountinfo_escapes(raw.as_bytes());
    String::from_utf8_lossy(&bytes).into_owned()
}

fn unescape_mountinfo_field_bytes_strict(bytes: &[u8]) -> Option<String> {
    let decoded = decode_mountinfo_escapes(bytes);
    String::from_utf8(decoded).ok()
}

fn decode_mountinfo_escapes(bytes: &[u8]) -> Vec<u8> {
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
    out
}

fn validate_lexical_absolute_path(path: &Path) -> Result<(), XfsMountError> {
    if path.as_os_str().is_empty() {
        return Err(XfsMountError::Validation(
            StorageMountValidationError::InvalidPath {
                field: "path",
                detail: "path must not be empty".to_string(),
            },
        ));
    }
    if !path.is_absolute() {
        return Err(XfsMountError::Validation(
            StorageMountValidationError::InvalidPath {
                field: "path",
                detail: format!("path must be absolute: {}", path.display()),
            },
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(XfsMountError::Validation(
                StorageMountValidationError::InvalidPath {
                    field: "path",
                    detail: format!("path contains '..': {}", path.display()),
                },
            ));
        }
    }
    Ok(())
}

/// Rejects empty, relative, and `..` paths lexically, then rejects any symlink along every
/// existing component of `path`.
pub fn reject_symlink_components(path: &Path) -> Result<(), XfsMountError> {
    validate_lexical_absolute_path(path)?;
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

/// Opens `path` as a directory by walking each component from `/` with
/// `O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`.
#[cfg(unix)]
fn open_dir_nofollow(path: &Path) -> Result<fs::File, XfsMountError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};

    validate_lexical_absolute_path(path)?;

    let root_c = CString::new("/").expect("static root path");
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // Safety: root_c is a valid NUL-terminated C string.
    let root_fd = unsafe { libc::open(root_c.as_ptr(), flags) };
    if root_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(XfsMountError::Io {
            path: PathBuf::from("/"),
            detail: err.to_string(),
        });
    }
    // Safety: root_fd is an owned open file descriptor.
    let mut current_file = unsafe { fs::File::from_raw_fd(root_fd) };
    let mut current_path = PathBuf::from("/");

    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                return Err(XfsMountError::Validation(
                    StorageMountValidationError::InvalidPath {
                        field: "path",
                        detail: format!("path contains '..': {}", path.display()),
                    },
                ));
            }
            Component::Normal(part) => {
                current_path.push(part);
                let name_c = CString::new(part.as_bytes()).map_err(|_| {
                    XfsMountError::Validation(StorageMountValidationError::InvalidPath {
                        field: "path",
                        detail: format!("path component contains NUL: {}", current_path.display()),
                    })
                })?;
                // Safety: current_file holds a valid dir fd and name_c is NUL-terminated.
                let next_fd =
                    unsafe { libc::openat(current_file.as_raw_fd(), name_c.as_ptr(), flags) };
                if next_fd < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        return Err(XfsMountError::SymlinkDetected { path: current_path });
                    }
                    return Err(XfsMountError::Io {
                        path: current_path,
                        detail: err.to_string(),
                    });
                }
                // Safety: next_fd is a freshly opened owned file descriptor.
                current_file = unsafe { fs::File::from_raw_fd(next_fd) };
            }
            Component::Prefix(_) => {}
        }
    }

    Ok(current_file)
}

/// Computes the effective XFS mount options enforced for `spec`.
///
/// Always includes the derived `ro`/`rw` mode from `spec.access` plus `nosuid` and `nodev`.
pub fn build_effective_xfs_options(spec: &HostXfsMountSpec) -> Result<Vec<String>, XfsMountError> {
    let mut opts = Vec::with_capacity(spec.mount_options.len() + 3);
    let mut has_ro = false;
    let mut has_rw = false;
    let mut has_nosuid = false;
    let mut has_nodev = false;

    for opt in &spec.mount_options {
        match opt.as_str() {
            "ro" => has_ro = true,
            "rw" => has_rw = true,
            "nosuid" => has_nosuid = true,
            "nodev" => has_nodev = true,
            _ => {}
        }
        if !opts.iter().any(|existing: &String| existing == opt) {
            opts.push(opt.clone());
        }
    }

    if has_ro && has_rw {
        return Err(XfsMountError::Validation(
            StorageMountValidationError::InvalidMountOption {
                option: "ro/rw".to_string(),
                filesystem: spec.filesystem,
                detail: "conflicting 'ro' and 'rw' options".to_string(),
            },
        ));
    }

    match spec.access {
        MountAccessMode::ReadOnly => {
            if has_rw {
                return Err(XfsMountError::Validation(
                    StorageMountValidationError::InvalidMountOption {
                        option: "rw".to_string(),
                        filesystem: spec.filesystem,
                        detail: "mount option 'rw' conflicts with access=read_only".to_string(),
                    },
                ));
            }
            if !has_ro {
                opts.push("ro".to_string());
            }
        }
        MountAccessMode::ReadWrite => {
            if has_ro {
                return Err(XfsMountError::Validation(
                    StorageMountValidationError::InvalidMountOption {
                        option: "ro".to_string(),
                        filesystem: spec.filesystem,
                        detail: "mount option 'ro' conflicts with access=read_write".to_string(),
                    },
                ));
            }
            if !has_rw {
                opts.push("rw".to_string());
            }
        }
    }

    if !has_nosuid {
        opts.push("nosuid".to_string());
    }
    if !has_nodev {
        opts.push("nodev".to_string());
    }

    Ok(opts)
}

fn verify_xfs_mount_entry(
    entry: &MountInfoEntry,
    expected_mm: (u32, u32),
    spec: &HostXfsMountSpec,
) -> Result<(), String> {
    if entry.fs_type != "xfs" {
        return Err(format!("unexpected fs_type {:?}", entry.fs_type));
    }
    if entry.major_minor != expected_mm {
        return Err(format!(
            "device major:minor mismatch (got {}:{}, expected {}:{})",
            entry.major_minor.0, entry.major_minor.1, expected_mm.0, expected_mm.1
        ));
    }
    if entry.root != "/" {
        return Err(format!(
            "mount root {:?} is not '/' (bind mount of subdirectory rejected)",
            entry.root
        ));
    }
    match spec.access {
        MountAccessMode::ReadOnly if !entry.is_read_only() => {
            return Err(
                "expected read-only ('ro') mount but existing mount is read-write".to_string(),
            );
        }
        MountAccessMode::ReadWrite if entry.is_read_only() => {
            return Err(
                "expected read-write ('rw') mount but existing mount is read-only".to_string(),
            );
        }
        _ => {}
    }
    if !entry.has_mount_option("nosuid") {
        return Err("missing required 'nosuid' mount option".to_string());
    }
    if !entry.has_mount_option("nodev") {
        return Err("missing required 'nodev' mount option".to_string());
    }
    Ok(())
}

fn resolve_command_binary(
    override_path: Option<&Path>,
    candidates: &[&str],
) -> Result<PathBuf, String> {
    if let Some(p) = override_path {
        if !p.is_absolute() {
            return Err(format!(
                "configured binary path {} must be absolute",
                p.display()
            ));
        }
        return Ok(p.to_path_buf());
    }
    for cand in candidates {
        let p = Path::new(cand);
        if p.exists() {
            return Ok(p.to_path_buf());
        }
    }
    Err(format!(
        "no executable found at any of {}",
        candidates.join(", ")
    ))
}

fn run_command_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<(std::process::ExitStatus, String), String> {
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let stdout_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.read_to_end(&mut buf);
        }
        buf
    });

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_thread.join();
                    let _ = stderr_thread.join();
                    return Err(format!("command timed out after {}s", timeout.as_secs()));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                return Err(e.to_string());
            }
        }
    };

    let _ = stdout_thread.join();
    let stderr_bytes = stderr_thread.join().unwrap_or_default();
    let stderr = String::from_utf8_lossy(&stderr_bytes).trim().to_string();
    Ok((status, stderr))
}

/// Linux XFS mount driver invoking explicit absolute `mount`/`umount` binaries (zero shell).
#[derive(Debug)]
pub struct LinuxXfsMountDriver<
    I: MountTableInspector = ProcMountInfoInspector,
    D: DeviceInspector = LinuxDeviceInspector,
> {
    inspector: I,
    device_inspector: D,
    mount_binary: Option<PathBuf>,
    umount_binary: Option<PathBuf>,
    command_timeout: Duration,
}

impl Default for LinuxXfsMountDriver<ProcMountInfoInspector, LinuxDeviceInspector> {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxXfsMountDriver<ProcMountInfoInspector, LinuxDeviceInspector> {
    pub fn new() -> Self {
        Self {
            inspector: ProcMountInfoInspector::default(),
            device_inspector: LinuxDeviceInspector,
            mount_binary: None,
            umount_binary: None,
            command_timeout: DEFAULT_MOUNT_COMMAND_TIMEOUT,
        }
    }
}

impl<I: MountTableInspector> LinuxXfsMountDriver<I, LinuxDeviceInspector> {
    pub fn with_inspector(inspector: I) -> Self {
        Self {
            inspector,
            device_inspector: LinuxDeviceInspector,
            mount_binary: None,
            umount_binary: None,
            command_timeout: DEFAULT_MOUNT_COMMAND_TIMEOUT,
        }
    }
}

impl<I: MountTableInspector, D: DeviceInspector> LinuxXfsMountDriver<I, D> {
    pub fn with_inspectors(inspector: I, device_inspector: D) -> Self {
        Self {
            inspector,
            device_inspector,
            mount_binary: None,
            umount_binary: None,
            command_timeout: DEFAULT_MOUNT_COMMAND_TIMEOUT,
        }
    }

    pub fn with_mount_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.mount_binary = Some(path.into());
        self
    }

    pub fn with_umount_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.umount_binary = Some(path.into());
        self
    }

    pub fn with_command_timeout(mut self, timeout: Duration) -> Self {
        self.command_timeout = timeout;
        self
    }

    pub fn inspector(&self) -> &I {
        &self.inspector
    }

    pub fn device_inspector(&self) -> &D {
        &self.device_inspector
    }
}

impl<I: MountTableInspector, D: DeviceInspector> XfsMountDriver for LinuxXfsMountDriver<I, D> {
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

        let (canonical_device, expected_mm) = self
            .device_inspector
            .inspect_block_device(&spec.device_path, policy)?;
        let effective_opts = build_effective_xfs_options(spec)?;

        let target = normalize_absolute_path(&spec.host_mount_path);
        let target_path = Path::new(&target);
        reject_symlink_components(target_path)?;

        // Hold an O_DIRECTORY | O_NOFOLLOW fd open across the mount operation to reduce TOCTOU.
        #[cfg(unix)]
        let _dir_guard = open_dir_nofollow(target_path)?;

        if let Some(existing) = self.inspector.find_mount(&target)? {
            if verify_xfs_mount_entry(&existing, expected_mm, spec).is_ok() {
                return Ok(MountResult::AlreadyMounted(existing));
            }
            return Err(XfsMountError::MountConflict {
                mount_point: target,
                existing_source: existing.mount_source,
                existing_fs: existing.fs_type,
                expected_source: spec.device_path.clone(),
            });
        }

        let mount_bin =
            resolve_command_binary(self.mount_binary.as_deref(), DEFAULT_MOUNT_BINARIES).map_err(
                |detail| XfsMountError::MountCommandFailed {
                    target: target.clone(),
                    detail,
                },
            )?;

        let mut cmd = Command::new(mount_bin);
        cmd.arg("-t")
            .arg("xfs")
            .arg("-o")
            .arg(effective_opts.join(","))
            .arg("--")
            .arg(&canonical_device)
            .arg(&target);

        let (status, stderr) =
            run_command_with_timeout(cmd, self.command_timeout).map_err(|e| {
                XfsMountError::MountCommandFailed {
                    target: target.clone(),
                    detail: e,
                }
            })?;
        if !status.success() {
            return Err(XfsMountError::MountCommandFailed {
                target,
                detail: if stderr.is_empty() {
                    format!("exit status {status}")
                } else {
                    stderr
                },
            });
        }

        // Re-walk target path without following symlinks after mount.
        reject_symlink_components(target_path)?;

        match self.inspector.find_mount(&target)? {
            Some(entry) => match verify_xfs_mount_entry(&entry, expected_mm, spec) {
                Ok(()) => Ok(MountResult::Mounted(entry)),
                Err(reason) => Err(XfsMountError::VerificationFailed {
                    target,
                    detail: reason,
                }),
            },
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
        validate_mount_target_not_protected(
            "mount_path",
            mount_path,
            StorageMountClass::Workspace,
        )?;
        let target = validate_host_path_allowed("mount_path", mount_path, policy)?;
        let target_path = Path::new(&target);
        reject_symlink_components(target_path)?;

        #[cfg(unix)]
        let _dir_guard = open_dir_nofollow(target_path)?;

        match self.inspector.find_mount(&target)? {
            Some(entry) if entry.fs_type == "xfs" => {}
            Some(entry) => {
                return Err(XfsMountError::MountConflict {
                    mount_point: target,
                    existing_source: entry.mount_source,
                    existing_fs: entry.fs_type,
                    expected_source: "xfs".to_string(),
                });
            }
            None => {
                return Err(XfsMountError::VerificationFailed {
                    target,
                    detail: "mount point is not currently mounted".to_string(),
                });
            }
        }

        let umount_bin =
            resolve_command_binary(self.umount_binary.as_deref(), DEFAULT_UMOUNT_BINARIES)
                .map_err(|detail| XfsMountError::UnmountCommandFailed {
                    target: target.clone(),
                    detail,
                })?;

        let mut cmd = Command::new(umount_bin);
        if options.lazy {
            cmd.arg("-l");
        }
        if options.force {
            cmd.arg("-f");
        }
        cmd.arg("--").arg(&target);

        let (status, stderr) =
            run_command_with_timeout(cmd, self.command_timeout).map_err(|e| {
                XfsMountError::UnmountCommandFailed {
                    target: target.clone(),
                    detail: e,
                }
            })?;
        if !status.success() {
            return Err(XfsMountError::UnmountCommandFailed {
                target,
                detail: if stderr.is_empty() {
                    format!("exit status {status}")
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
#[serde(rename_all = "snake_case", deny_unknown_fields)]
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

fn random_hex_nonce() -> Result<String, XfsMountError> {
    let mut bytes = [0u8; 16];
    let mut f = fs::File::open("/dev/urandom").map_err(|e| XfsMountError::Io {
        path: PathBuf::from("/dev/urandom"),
        detail: e.to_string(),
    })?;
    f.read_exact(&mut bytes).map_err(|e| XfsMountError::Io {
        path: PathBuf::from("/dev/urandom"),
        detail: e.to_string(),
    })?;
    Ok(hex::encode(bytes))
}

/// Writes the ephemeral scratch marker file atomically into `scratch_root`.
///
/// Opens `scratch_root` component-by-component with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`,
/// rejects any existing symlink or non-regular file at the marker path, creates a unique
/// temp file via `openat(O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0o644)`,
/// writes and syncs it, atomically `renameat`s it into place, and `fsync`s the directory fd.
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

    let marker_path = scratch_root.join(&contract.marker_filename);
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

    let nonce = random_hex_nonce()?;
    let tmp_name = format!(".{}.tmp.{nonce}", contract.marker_filename);

    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::io::{AsRawFd, FromRawFd};

        let dir_file = open_dir_nofollow(scratch_root)?;
        let dir_fd = dir_file.as_raw_fd();

        let marker_c = CString::new(contract.marker_filename.as_bytes()).map_err(|_| {
            XfsMountError::Validation(StorageMountValidationError::InvalidField {
                field: "scratch.marker_filename",
                detail: "marker filename contains NUL".to_string(),
            })
        })?;
        let tmp_c = CString::new(tmp_name.as_bytes()).map_err(|_| XfsMountError::Io {
            path: scratch_root.join(&tmp_name),
            detail: "temp marker filename contains NUL".to_string(),
        })?;

        // Check existing marker entry without following symlinks.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let rc = unsafe {
            libc::fstatat(
                dir_fd,
                marker_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc == 0 {
            let mode = st.st_mode & libc::S_IFMT;
            if mode == libc::S_IFLNK {
                return Err(XfsMountError::SymlinkDetected { path: marker_path });
            }
            if mode != libc::S_IFREG {
                return Err(XfsMountError::Io {
                    path: marker_path,
                    detail: "existing marker path is not a regular file".to_string(),
                });
            }
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ENOENT) {
                return Err(XfsMountError::Io {
                    path: marker_path,
                    detail: err.to_string(),
                });
            }
        }

        let tmp_path = scratch_root.join(&tmp_name);
        let tmp_flags =
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // Safety: dir_fd is an open directory fd and tmp_c is NUL-terminated.
        let tmp_fd = unsafe { libc::openat(dir_fd, tmp_c.as_ptr(), tmp_flags, 0o644) };
        if tmp_fd < 0 {
            let err = std::io::Error::last_os_error();
            return Err(XfsMountError::Io {
                path: tmp_path,
                detail: err.to_string(),
            });
        }

        let write_res = (|| -> Result<(), std::io::Error> {
            // Safety: tmp_fd is a freshly opened owned file descriptor.
            let mut f = unsafe { fs::File::from_raw_fd(tmp_fd) };
            f.write_all(&payload)?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(err) = write_res {
            unsafe {
                libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
            }
            return Err(XfsMountError::Io {
                path: tmp_path,
                detail: err.to_string(),
            });
        }

        // Safety: dir_fd is valid; tmp_c and marker_c are valid NUL-terminated names.
        let rename_rc =
            unsafe { libc::renameat(dir_fd, tmp_c.as_ptr(), dir_fd, marker_c.as_ptr()) };
        if rename_rc != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::unlinkat(dir_fd, tmp_c.as_ptr(), 0);
            }
            return Err(XfsMountError::Io {
                path: marker_path,
                detail: err.to_string(),
            });
        }

        // Best-effort directory fsync to persist the rename.
        let fsync_rc = unsafe { libc::fsync(dir_fd) };
        if fsync_rc != 0 {
            let err = std::io::Error::last_os_error();
            return Err(XfsMountError::Io {
                path: scratch_root.to_path_buf(),
                detail: format!("directory fsync failed: {err}"),
            });
        }

        Ok(marker_path)
    }

    #[cfg(not(unix))]
    {
        reject_symlink_components(scratch_root)?;
        let tmp_path = scratch_root.join(&tmp_name);
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_mount::MountAccessMode;

    struct StaticInspector {
        entries: Vec<MountInfoEntry>,
    }

    impl MountTableInspector for StaticInspector {
        fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError> {
            Ok(self.entries.clone())
        }
    }

    struct MockDeviceInspector {
        canonical: PathBuf,
        major_minor: (u32, u32),
    }

    impl DeviceInspector for MockDeviceInspector {
        fn inspect_block_device(
            &self,
            device_path: &str,
            policy: &HostMountPolicy,
        ) -> Result<(PathBuf, (u32, u32)), XfsMountError> {
            validate_device_path_allowed("device_path", device_path, policy)?;
            Ok((self.canonical.clone(), self.major_minor))
        }
    }

    fn base_spec(mount_path: String, access: MountAccessMode) -> HostXfsMountSpec {
        HostXfsMountSpec {
            id: "ws-1".to_string(),
            device_path: "/dev/disk/by-id/nvme-workspace".to_string(),
            host_mount_path: mount_path,
            container_mount_path: "/workspace".to_string(),
            class: StorageMountClass::Workspace,
            access,
            filesystem: MountFilesystem::Xfs,
            mount_options: vec!["noatime".to_string()],
            ephemeral: false,
            allow_live_snapshot: true,
            allow_auto_repair: false,
            project_quota_id: None,
        }
    }

    #[test]
    fn parse_mountinfo_handles_octal_escapes_major_minor_root_and_ro_detection() {
        let sample = "\
36 35 259:1 / /mnt/agent-resource/my\\040vol rw,noatime,nosuid,nodev shared:1 - xfs /dev/nvme0n1p1 rw,attr2,inode64,prjquota
37 35 259:2 /subdir /var/lib/agent-resource/mounts/ro\\011vol ro,nodev,nosuid shared:2 - xfs /dev/nvme0n1p2 rw,inode64
";
        let entries = ProcMountInfoInspector::parse_mountinfo(sample).expect("parse mountinfo");
        assert_eq!(entries.len(), 2);

        assert_eq!(entries[0].mount_id, 36);
        assert_eq!(entries[0].major_minor, (259, 1));
        assert_eq!(entries[0].root, "/");
        assert_eq!(entries[0].mount_point, "/mnt/agent-resource/my vol");
        assert_eq!(entries[0].fs_type, "xfs");
        assert_eq!(entries[0].mount_source, "/dev/nvme0n1p1");
        assert!(!entries[0].is_read_only());

        assert_eq!(entries[1].major_minor, (259, 2));
        assert_eq!(entries[1].root, "/subdir");
        assert_eq!(
            entries[1].mount_point,
            "/var/lib/agent-resource/mounts/ro\tvol"
        );
        assert!(entries[1].is_read_only());
    }

    #[test]
    fn parse_mountinfo_bytes_skips_non_utf8_and_ignores_unicode_spaces() {
        // Contains a non-UTF-8 unrelated line, a malformed line, and a valid line with U+2003 EM SPACE inside mount_point.
        let mut raw = Vec::new();
        raw.extend_from_slice(b"10 1 8:1 / /bad\xffline rw shared:1 - ext4 /dev/sda1 rw\n");
        raw.extend_from_slice(b"malformed line without separator\n");
        raw.extend_from_slice(
            "36 35 259:1 / /mnt/agent-resource/em\u{2003}space rw,nosuid,nodev shared:1 - xfs /dev/nvme0n1p1 rw\n"
                .as_bytes(),
        );

        let entries = ProcMountInfoInspector::parse_mountinfo_bytes(&raw).expect("parse bytes");
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].mount_point,
            "/mnt/agent-resource/em\u{2003}space"
        );
        assert_eq!(entries[0].major_minor, (259, 1));
    }

    #[test]
    fn reject_symlink_components_validates_lexically_and_catches_symlinks() {
        assert!(reject_symlink_components(Path::new("")).is_err());
        assert!(reject_symlink_components(Path::new("relative/path")).is_err());
        assert!(reject_symlink_components(Path::new("/tmp/../etc")).is_err());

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
    fn device_inspector_rejects_arbitrary_regular_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let fake_dev = dir.path().join("not-a-block-device");
        fs::write(&fake_dev, b"fake").unwrap();

        let policy = HostMountPolicy::default()
            .with_allowed_device_prefixes([dir.path().to_string_lossy().to_string()]);
        let inspector = LinuxDeviceInspector;
        let err = inspector
            .inspect_block_device(fake_dev.to_str().unwrap(), &policy)
            .unwrap_err();
        assert!(matches!(err, XfsMountError::InvalidDevice { .. }));
    }

    #[test]
    fn mount_xfs_matches_by_id_via_major_minor_and_enforces_root_ro_nosuid_nodev() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_string_lossy().to_string();
        let ws_dir = dir.path().join("workspace");
        fs::create_dir(&ws_dir).unwrap();
        let mount_path = ws_dir.to_string_lossy().to_string();
        let policy = HostMountPolicy::with_allowed_host_roots([root]);

        let spec_rw = base_spec(mount_path.clone(), MountAccessMode::ReadWrite);
        let dev_mock = || MockDeviceInspector {
            canonical: PathBuf::from("/dev/nvme0n1p1"),
            major_minor: (259, 1),
        };

        // M1: by-id spec matches /dev/nvme0n1p1 via major:minor (259:1).
        let matching = MountInfoEntry {
            mount_id: 1,
            parent_id: 0,
            major_minor: (259, 1),
            root: "/".to_string(),
            mount_point: mount_path.clone(),
            mount_options: vec![
                "rw".to_string(),
                "noatime".to_string(),
                "nosuid".to_string(),
                "nodev".to_string(),
            ],
            fs_type: "xfs".to_string(),
            mount_source: "/dev/nvme0n1p1".to_string(),
            super_options: vec!["rw".to_string()],
        };
        let driver = LinuxXfsMountDriver::with_inspectors(
            StaticInspector {
                entries: vec![matching.clone()],
            },
            dev_mock(),
        );
        assert_eq!(
            driver.mount_xfs(&spec_rw, &policy).unwrap(),
            MountResult::AlreadyMounted(matching.clone())
        );

        // H3: ReadOnly request rejects existing rw mount as MountConflict.
        let spec_ro = base_spec(mount_path.clone(), MountAccessMode::ReadOnly);
        assert!(matches!(
            driver.mount_xfs(&spec_ro, &policy),
            Err(XfsMountError::MountConflict { .. })
        ));

        // H2: Missing nosuid/nodev rejected as MountConflict.
        let mut missing_nosuid = matching.clone();
        missing_nosuid.mount_options = vec!["rw".to_string(), "nodev".to_string()];
        let nosuid_driver = LinuxXfsMountDriver::with_inspectors(
            StaticInspector {
                entries: vec![missing_nosuid],
            },
            dev_mock(),
        );
        assert!(matches!(
            nosuid_driver.mount_xfs(&spec_rw, &policy),
            Err(XfsMountError::MountConflict { .. })
        ));

        // M2: Bind mount of subdirectory (root != "/") rejected as MountConflict.
        let mut bind_sub = matching.clone();
        bind_sub.root = "/subdir".to_string();
        let bind_driver = LinuxXfsMountDriver::with_inspectors(
            StaticInspector {
                entries: vec![bind_sub],
            },
            dev_mock(),
        );
        assert!(matches!(
            bind_driver.mount_xfs(&spec_rw, &policy),
            Err(XfsMountError::MountConflict { .. })
        ));

        // Different fs_type rejected.
        let conflict = MountInfoEntry {
            mount_id: 2,
            parent_id: 0,
            major_minor: (8, 17),
            root: "/".to_string(),
            mount_point: mount_path,
            mount_options: vec!["rw".to_string(), "nosuid".to_string(), "nodev".to_string()],
            fs_type: "ext4".to_string(),
            mount_source: "/dev/sdb1".to_string(),
            super_options: vec!["rw".to_string()],
        };
        let conflict_driver = LinuxXfsMountDriver::with_inspectors(
            StaticInspector {
                entries: vec![conflict],
            },
            dev_mock(),
        );
        assert!(matches!(
            conflict_driver.mount_xfs(&spec_rw, &policy),
            Err(XfsMountError::MountConflict { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn mount_xfs_passes_ro_nosuid_nodev_argv_to_mount_binary() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_string_lossy().to_string();
        let ws_dir = dir.path().join("workspace");
        fs::create_dir(&ws_dir).unwrap();
        let mount_path = ws_dir.to_string_lossy().to_string();
        let args_log = dir.path().join("mount.args");
        let fake_mount = dir.path().join("fake-mount");
        let mountinfo_file = dir.path().join("mountinfo");
        fs::write(&mountinfo_file, "").unwrap();

        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nprintf '99 1 259:1 / {} ro,nosuid,nodev shared:1 - xfs /dev/nvme0n1p1 ro\\n' > \"{}\"\n",
            args_log.display(),
            mount_path,
            mountinfo_file.display()
        );
        fs::write(&fake_mount, script).unwrap();
        fs::set_permissions(&fake_mount, fs::Permissions::from_mode(0o755)).unwrap();

        let policy = HostMountPolicy::with_allowed_host_roots([root]);
        let spec = base_spec(mount_path, MountAccessMode::ReadOnly);
        let driver = LinuxXfsMountDriver::with_inspectors(
            ProcMountInfoInspector::with_path(&mountinfo_file),
            MockDeviceInspector {
                canonical: PathBuf::from("/dev/nvme0n1p1"),
                major_minor: (259, 1),
            },
        )
        .with_mount_binary(&fake_mount);

        let res = driver
            .mount_xfs(&spec, &policy)
            .expect("mount should succeed");
        assert!(matches!(res, MountResult::Mounted(_)));

        let logged = fs::read_to_string(&args_log).unwrap();
        let args: Vec<&str> = logged.lines().collect();
        let opt_idx = args.iter().position(|&a| a == "-o").expect("-o flag");
        let opts: Vec<&str> = args[opt_idx + 1].split(',').collect();
        assert!(opts.contains(&"ro"), "missing ro in {opts:?}");
        assert!(opts.contains(&"nosuid"), "missing nosuid in {opts:?}");
        assert!(opts.contains(&"nodev"), "missing nodev in {opts:?}");
    }

    #[test]
    fn unmount_xfs_refuses_protected_paths_allowed_root_and_non_xfs_mounts() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().to_string_lossy().to_string();
        let ws_dir = dir.path().join("workspace");
        fs::create_dir(&ws_dir).unwrap();
        let mount_path = ws_dir.to_string_lossy().to_string();
        let policy = HostMountPolicy::with_allowed_host_roots([root.clone()]);

        let non_xfs_driver = LinuxXfsMountDriver::with_inspectors(
            StaticInspector {
                entries: vec![MountInfoEntry {
                    mount_id: 1,
                    parent_id: 0,
                    major_minor: (8, 1),
                    root: "/".to_string(),
                    mount_point: mount_path.clone(),
                    mount_options: vec!["rw".to_string()],
                    fs_type: "ext4".to_string(),
                    mount_source: "/dev/sda1".to_string(),
                    super_options: vec!["rw".to_string()],
                }],
            },
            MockDeviceInspector {
                canonical: PathBuf::from("/dev/nvme0n1p1"),
                major_minor: (259, 1),
            },
        );

        // Allowed root itself rejected.
        assert!(matches!(
            non_xfs_driver.unmount_xfs(&root, &policy, UnmountOptions::default()),
            Err(XfsMountError::Validation(
                StorageMountValidationError::HostPathOutsideAllowedRoots { .. }
            ))
        ));

        // Protected path rejected.
        let broad_policy = HostMountPolicy::with_allowed_host_roots(["/"]);
        assert!(matches!(
            non_xfs_driver.unmount_xfs("/usr/local", &broad_policy, UnmountOptions::default()),
            Err(XfsMountError::Validation(
                StorageMountValidationError::ProtectedMountTarget { .. }
            ))
        ));

        // Non-XFS mount rejected.
        assert!(matches!(
            non_xfs_driver.unmount_xfs(&mount_path, &policy, UnmountOptions::default()),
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

    #[cfg(unix)]
    #[test]
    fn write_ephemeral_scratch_marker_rejects_planted_symlink_and_preserves_victim() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"do-not-overwrite").unwrap();

        let contract = EphemeralScratchContract::default();
        let marker_path = dir.path().join(&contract.marker_filename);
        std::os::unix::fs::symlink(&victim, &marker_path).unwrap();

        let err = write_ephemeral_scratch_marker(dir.path(), &contract).unwrap_err();
        assert!(matches!(err, XfsMountError::SymlinkDetected { .. }));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-overwrite");
    }

    #[cfg(unix)]
    #[test]
    fn write_ephemeral_scratch_marker_replaces_hardlink_safely_without_touching_victim() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"original-victim").unwrap();

        let contract = EphemeralScratchContract::default();
        let marker_path = dir.path().join(&contract.marker_filename);
        fs::hard_link(&victim, &marker_path).unwrap();

        // Atomic renameat replaces the directory entry with a brand-new inode; victim is untouched.
        write_ephemeral_scratch_marker(dir.path(), &contract).expect("marker write succeeds");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "original-victim");
        let marker_raw = fs::read_to_string(&marker_path).unwrap();
        let parsed: EphemeralScratchMarker = serde_json::from_str(&marker_raw).unwrap();
        assert!(parsed.may_disappear_at_any_time);
    }
}

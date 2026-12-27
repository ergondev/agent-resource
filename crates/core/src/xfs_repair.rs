use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use regex::Regex;

use crate::storage_mount::{
    HostMountPolicy, HostXfsMountSpec, MountAccessMode, MountFilesystem,
    STORAGE_MOUNT_CONTRACT_VERSION, StorageMountValidationError, XfsRepairEventV1,
    XfsRepairOutcome,
};
use crate::xfs_mount::{
    DeviceInspector, MountInfoEntry, MountResult, MountTableInspector, UnmountOptions,
    XfsMountDriver, XfsMountError,
};

/// Default cooldown window between automated repair attempts on the same volume.
pub const DEFAULT_MIN_REPAIR_INTERVAL: Duration = Duration::from_secs(600);

/// Default timeout for draining node-local workloads prior to unmount.
pub const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(60);

/// Default execution timeout for `xfs_repair`.
pub const DEFAULT_REPAIR_TIMEOUT: Duration = Duration::from_secs(600);

/// Maximum character length kept for a sanitised kernel corruption line snippet.
pub const MAX_CORRUPTION_SNIPPET_LEN: usize = 512;

/// Maximum bytes captured from each `xfs_repair` stdout/stderr pipe.
pub const MAX_REPAIR_OUTPUT_BYTES: u64 = 1024 * 1024;

/// Bounded grace window for reaping a child process after `SIGKILL`.
const KILL_REAP_GRACE_WINDOW: Duration = Duration::from_millis(500);

/// Default absolute candidate paths for the `xfs_repair` binary.
pub const DEFAULT_XFS_REPAIR_BINARIES: &[&str] = &[
    "/usr/sbin/xfs_repair",
    "/sbin/xfs_repair",
    "/usr/bin/xfs_repair",
];

/// Classification of a detected kernel XFS corruption or forced-shutdown message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XfsCorruptionSignature {
    MetadataCorruption,
    DinodeVerify,
    ForcedShutdown,
    LogError,
}

/// Structured result extracted from a matching kernel XFS corruption log line.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct XfsCorruptionDetection {
    pub device: String,
    pub signature: XfsCorruptionSignature,
    pub snippet: String,
}

/// Errors produced by XFS corruption detection, safety gates, or repair orchestration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XfsRepairError {
    #[error("validation failed: {0}")]
    Validation(#[from] StorageMountValidationError),
    #[error("mount lifecycle error: {0}")]
    Mount(#[from] XfsMountError),
    #[error("unsupported filesystem {got:?} for XFS repair (expected xfs)")]
    UnsupportedFilesystem { got: MountFilesystem },
    #[error("unsupported access mode {got:?} for XFS repair (expected read_write)")]
    ReadOnlySpecUnsupported { got: MountAccessMode },
    #[error("device verification failed for {mount_path:?} ({device_path:?}): {detail}")]
    DeviceMismatch {
        mount_path: String,
        device_path: String,
        detail: String,
    },
    #[error(
        "device {device_path:?} ({major}:{minor}) still has {remaining_mounts} mount(s) active after unmount: {detail}"
    )]
    DeviceStillMounted {
        device_path: String,
        major: u32,
        minor: u32,
        remaining_mounts: usize,
        detail: String,
    },
    #[error("safety gate failed: {detail}")]
    SafetyGate { detail: String },
    #[error("workload drain failed for {mount_path:?}: {detail}")]
    DrainFailed { mount_path: String, detail: String },
    #[error(
        "workloads still hold {mount_path:?} after drain ({remaining_holders} remaining): {detail}"
    )]
    WorkloadsStillActive {
        mount_path: String,
        remaining_holders: usize,
        detail: String,
    },
    #[error("failed to spawn xfs_repair for {device_path:?}: {detail}")]
    RepairSpawnFailed { device_path: String, detail: String },
    #[error("xfs_repair failed for {device_path:?} (exit={exit_code:?}): {detail}")]
    RepairCommandFailed {
        device_path: String,
        exit_code: Option<i32>,
        detail: String,
    },
    #[error("xfs_repair terminated by signal for {device_path:?}: {detail}")]
    RepairInterrupted { device_path: String, detail: String },
    #[error("xfs_repair timed out for {device_path:?} after {timeout_ms}ms")]
    RepairTimedOut {
        device_path: String,
        timeout_ms: u64,
    },
    #[error(
        "xfs_repair reported a dirty log on {device_path:?} and allow_zero_log is false: {detail}"
    )]
    DirtyLogDisallowed { device_path: String, detail: String },
    #[error("remounted XFS volume {mount_path:?} ({device_path:?}) is read-only")]
    RemountReadOnly {
        mount_path: String,
        device_path: String,
    },
    #[error("recovery failed after {primary}: {mount_detail}")]
    RecoveryMountFailed {
        primary: String,
        mount_detail: String,
    },
    #[error("failed to resume workloads for {mount_path:?}: {detail}")]
    ResumeFailed { mount_path: String, detail: String },
}

/// Result of a backend-agnostic quorum and primary-placement safety check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuorumSafetyStatus {
    pub quorum_healthy: bool,
    pub primary_off_node: bool,
    pub detail: String,
}

/// Result of draining node-local workloads holding a mount point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrainReport {
    pub drained_count: usize,
    pub remaining_holders: usize,
    pub detail: String,
}

/// Execution mode for `xfs_repair`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfsRepairMode {
    /// Read-only check (`xfs_repair -n -- <device>`).
    DryRun,
    /// Standard repair (`xfs_repair -- <device>`).
    Repair,
    /// Log-zeroing repair (`xfs_repair -L -- <device>`). Only permitted when explicitly allowed.
    ZeroLog,
}

/// Outcome returned by an [`XfsRepairExecutor`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsRepairCommandResult {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub dirty_log_detected: bool,
}

impl XfsRepairCommandResult {
    /// Returns `true` iff `xfs_repair` exited with status code `0`.
    pub fn is_success(&self) -> bool {
        self.exit_code == Some(0)
    }

    /// Returns `true` iff the process terminated by signal (no numeric exit code).
    pub fn was_signaled(&self) -> bool {
        self.exit_code.is_none()
    }

    /// Returns `true` iff `xfs_repair` exited with status code `2` (dirty log).
    pub fn is_dirty_log(&self) -> bool {
        self.exit_code == Some(2)
    }
}

/// Policy knobs controlling automated offline XFS repair behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfsRepairPolicy {
    pub dry_run: bool,
    pub allow_zero_log: bool,
    pub drain_timeout: Duration,
    pub repair_timeout: Duration,
    pub min_repair_interval: Duration,
}

impl Default for XfsRepairPolicy {
    fn default() -> Self {
        Self {
            dry_run: false,
            allow_zero_log: false,
            drain_timeout: DEFAULT_DRAIN_TIMEOUT,
            repair_timeout: DEFAULT_REPAIR_TIMEOUT,
            min_repair_interval: DEFAULT_MIN_REPAIR_INTERVAL,
        }
    }
}

/// Snapshot of Prometheus-ready atomic repair counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub struct XfsRepairMetricsSnapshot {
    pub corruption_detected_total: u64,
    pub repairs_succeeded_total: u64,
    pub repairs_failed_total: u64,
    pub repairs_skipped_safety_gate_total: u64,
}

/// Atomic counters tracking XFS corruption detection and repair outcomes.
#[derive(Debug, Default)]
pub struct XfsRepairMetrics {
    pub corruption_detected_total: AtomicU64,
    pub repairs_succeeded_total: AtomicU64,
    pub repairs_failed_total: AtomicU64,
    pub repairs_skipped_safety_gate_total: AtomicU64,
}

impl XfsRepairMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> XfsRepairMetricsSnapshot {
        XfsRepairMetricsSnapshot {
            corruption_detected_total: self.corruption_detected_total.load(Ordering::Relaxed),
            repairs_succeeded_total: self.repairs_succeeded_total.load(Ordering::Relaxed),
            repairs_failed_total: self.repairs_failed_total.load(Ordering::Relaxed),
            repairs_skipped_safety_gate_total: self
                .repairs_skipped_safety_gate_total
                .load(Ordering::Relaxed),
        }
    }
}

/// Pluggable fail-closed gate verifying cluster quorum and primary placement before offline repair.
pub trait QuorumSafetyGate: Send + Sync {
    fn check_safe_for_offline_repair(
        &self,
        volume_id: &str,
        device_path: &str,
        mount_path: &str,
    ) -> Result<QuorumSafetyStatus, XfsRepairError>;
}

/// Pluggable hook for draining and resuming node-local workloads holding a mount point.
pub trait WorkloadDrainer: Send + Sync {
    fn drain_workloads(
        &self,
        mount_path: &str,
        timeout: Duration,
    ) -> Result<DrainReport, XfsRepairError>;

    fn resume_workloads(&self, mount_path: &str) -> Result<(), XfsRepairError>;
}

/// Pluggable executor for running `xfs_repair` against an unmounted block device.
pub trait XfsRepairExecutor: Send + Sync {
    fn run_repair(
        &self,
        device_path: &str,
        mode: XfsRepairMode,
        timeout: Duration,
    ) -> Result<XfsRepairCommandResult, XfsRepairError>;
}

/// Pluggable observer notified whenever an [`XfsRepairEventV1`] is emitted.
pub trait RepairEventObserver: Send + Sync {
    fn on_repair_event(&self, event: &XfsRepairEventV1);
}

/// Default no-op observer.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopRepairEventObserver;

impl RepairEventObserver for NoopRepairEventObserver {
    fn on_repair_event(&self, _event: &XfsRepairEventV1) {}
}

/// Returns the explicit argv passed to `xfs_repair` for `mode` and `device_path`.
pub fn xfs_repair_args(device_path: &str, mode: XfsRepairMode) -> Vec<String> {
    let mut args = Vec::with_capacity(3);
    match mode {
        XfsRepairMode::DryRun => args.push("-n".to_string()),
        XfsRepairMode::Repair => {}
        XfsRepairMode::ZeroLog => args.push("-L".to_string()),
    }
    args.push("--".to_string());
    args.push(device_path.to_string());
    args
}

/// Returns `true` iff `xfs_repair` exited with status code `2` (dirty log).
///
/// Relies strictly on exit code `2` rather than stdout/stderr substring matching so exit code `1`
/// or signal termination cannot be misclassified as a dirty log.
pub fn is_dirty_log_output(exit_code: Option<i32>, _stdout: &str, _stderr: &str) -> bool {
    exit_code == Some(2)
}

fn resolve_repair_binary(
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

/// Captures up to `cap` bytes from `reader`, then continues draining and discarding until EOF so
/// the child process never receives `SIGPIPE` on verbose output.
fn capture_capped_and_drain<R: Read>(mut reader: R, cap: usize) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut scratch = [0u8; 8192];
    loop {
        match reader.read(&mut scratch) {
            Ok(0) => break,
            Ok(n) => {
                if captured.len() < cap {
                    let take = (cap - captured.len()).min(n);
                    captured.extend_from_slice(&scratch[..take]);
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    captured
}

fn run_repair_command_with_timeout(
    mut cmd: Command,
    device_path: &str,
    timeout: Duration,
) -> Result<XfsRepairCommandResult, XfsRepairError> {
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Safety: setpgid(0, 0) is async-signal-safe and puts the child in its own process group.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn().map_err(|e| XfsRepairError::RepairSpawnFailed {
        device_path: device_path.to_string(),
        detail: e.to_string(),
    })?;
    let pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();
    let cap = MAX_REPAIR_OUTPUT_BYTES as usize;

    thread::spawn(move || {
        let buf = match stdout_pipe {
            Some(out) => capture_capped_and_drain(out, cap),
            None => Vec::new(),
        };
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        let buf = match stderr_pipe {
            Some(err) => capture_capped_and_drain(err, cap),
            None => Vec::new(),
        };
        let _ = err_tx.send(buf);
    });

    let kill_group_bounded = |child: &mut std::process::Child| {
        #[cfg(unix)]
        if pid > 0 && pid <= i32::MAX as u32 {
            // Safety: negative pid targets the child's dedicated process group created above.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let reap_deadline = Instant::now() + KILL_REAP_GRACE_WINDOW;
        loop {
            match child.try_wait() {
                Ok(Some(_)) | Err(_) => break,
                Ok(None) => {
                    if Instant::now() >= reap_deadline {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    };

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_group_bounded(&mut child);
                    let drain_timeout = Duration::from_millis(250);
                    let _ = out_rx.recv_timeout(drain_timeout);
                    let _ = err_rx.recv_timeout(drain_timeout);
                    return Err(XfsRepairError::RepairTimedOut {
                        device_path: device_path.to_string(),
                        timeout_ms: timeout.as_millis() as u64,
                    });
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                kill_group_bounded(&mut child);
                let drain_timeout = Duration::from_millis(250);
                let _ = out_rx.recv_timeout(drain_timeout);
                let _ = err_rx.recv_timeout(drain_timeout);
                return Err(XfsRepairError::RepairInterrupted {
                    device_path: device_path.to_string(),
                    detail: format!("failed waiting for xfs_repair: {e}"),
                });
            }
        }
    };

    let drain_timeout = Duration::from_millis(500);
    let stdout_bytes = out_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stderr_bytes = err_rx.recv_timeout(drain_timeout).unwrap_or_default();
    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    let exit_code = status.code();
    let dirty_log_detected = is_dirty_log_output(exit_code, &stdout, &stderr);

    Ok(XfsRepairCommandResult {
        exit_code,
        stdout,
        stderr,
        dirty_log_detected,
    })
}

/// Linux `xfs_repair` executor invoking an explicit absolute binary and argv (zero shell
/// interpolation) with a dedicated process group and bounded timeout/output reads.
#[derive(Debug, Default, Clone)]
pub struct LinuxXfsRepairExecutor {
    repair_binary: Option<PathBuf>,
}

impl LinuxXfsRepairExecutor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Overrides the `xfs_repair` binary path (must be absolute).
    pub fn with_repair_binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.repair_binary = Some(path.into());
        self
    }
}

impl XfsRepairExecutor for LinuxXfsRepairExecutor {
    fn run_repair(
        &self,
        device_path: &str,
        mode: XfsRepairMode,
        timeout: Duration,
    ) -> Result<XfsRepairCommandResult, XfsRepairError> {
        let binary =
            resolve_repair_binary(self.repair_binary.as_deref(), DEFAULT_XFS_REPAIR_BINARIES)
                .map_err(|detail| XfsRepairError::RepairSpawnFailed {
                    device_path: device_path.to_string(),
                    detail,
                })?;
        let args = xfs_repair_args(device_path, mode);
        let mut cmd = Command::new(binary);
        cmd.args(&args);
        run_repair_command_with_timeout(cmd, device_path, timeout)
    }
}

/// Anchored regex matching only genuine kernel/dmesg/syslog XFS message prefixes.
///
/// Accepts optional `<level>`, optional `[ 123.456789]` dmesg timestamp, optional `kernel:` tag,
/// followed immediately by `XFS (<dev>): ` where `<dev>` is a strict kernel block device name.
/// Rejects arbitrary mid-line occurrences such as spoofed process names.
fn xfs_device_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^(?:<[0-7]>\s*)?(?:\[\s*\d+(?:\.\d+)?\]\s*)?(?:kernel:\s+)?(?:\[\s*\d+(?:\.\d+)?\]\s*)?XFS \(([A-Za-z0-9._-]+)\):\s+(.*)$",
        )
        .expect("anchored XFS device extraction regex must compile")
    })
}

/// Sanitises and bounds a kernel log snippet so it contains no control characters.
fn sanitise_snippet(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if cleaned.chars().count() <= max_chars {
        cleaned
    } else {
        cleaned.chars().take(max_chars).collect()
    }
}

/// Parses a single kernel log line for XFS metadata, dinode, log error, or forced-shutdown signatures.
///
/// Preserves the device name casing exactly as emitted by the kernel (e.g. `XFS (nvme0n1p1): ...`).
pub fn detect_xfs_corruption_line(line: &str) -> Option<XfsCorruptionDetection> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let captures = xfs_device_regex().captures(trimmed)?;
    let device = captures.get(1)?.as_str().to_string();
    let body = captures.get(2)?.as_str();

    let signature = if body.contains("xfs_dinode_verify")
        || body.contains("xfs_imap_to_bp")
        || body.contains("xfs_inode_buf_verify")
    {
        XfsCorruptionSignature::DinodeVerify
    } else if body.contains("Filesystem has been shut down due to log error")
        || body.contains("xfs_force_shutdown")
    {
        XfsCorruptionSignature::ForcedShutdown
    } else if body.contains("Log I/O Error") {
        XfsCorruptionSignature::LogError
    } else if body.contains("Metadata corruption detected")
        || body.contains("Corruption of in-memory data")
        || body.contains("Internal error xfs_")
    {
        XfsCorruptionSignature::MetadataCorruption
    } else {
        return None;
    };

    Some(XfsCorruptionDetection {
        device,
        signature,
        snippet: sanitise_snippet(trimmed, MAX_CORRUPTION_SNIPPET_LEN),
    })
}

#[derive(Debug, Default)]
struct VolumeRepairState {
    in_flight: HashSet<String>,
    last_completed: HashMap<String, Instant>,
}

/// Reason an atomic repair-slot acquisition was denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RepairSlotDenied {
    /// Another repair attempt for the same volume is currently executing.
    InFlight,
    /// The volume is still within its post-completion cooldown window.
    CooldownActive { remaining: Duration },
}

/// RAII guard holding the per-volume in-flight lock for the entire repair lifecycle.
///
/// On drop, clears the in-flight bit and optionally stamps the post-completion cooldown clock.
struct RepairInFlightGuard<'a> {
    detector: &'a KernelCorruptionDetector,
    volume_id: String,
    record_cooldown_on_drop: bool,
}

impl<'a> RepairInFlightGuard<'a> {
    fn mark_record_cooldown(&mut self) {
        self.record_cooldown_on_drop = true;
    }
}

impl Drop for RepairInFlightGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self
            .detector
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.in_flight.remove(&self.volume_id);
        if self.record_cooldown_on_drop {
            guard
                .last_completed
                .insert(self.volume_id.clone(), Instant::now());
        }
    }
}

/// Stateful kernel XFS corruption detector with atomic per-volume in-flight lock and
/// post-completion repair cooldown tracking.
#[derive(Debug)]
pub struct KernelCorruptionDetector {
    min_repair_interval: Duration,
    state: Mutex<VolumeRepairState>,
}

impl Default for KernelCorruptionDetector {
    fn default() -> Self {
        Self::new(DEFAULT_MIN_REPAIR_INTERVAL)
    }
}

impl KernelCorruptionDetector {
    pub fn new(min_repair_interval: Duration) -> Self {
        Self {
            min_repair_interval,
            state: Mutex::new(VolumeRepairState::default()),
        }
    }

    pub fn min_repair_interval(&self) -> Duration {
        self.min_repair_interval
    }

    pub fn detect_line(&self, line: &str) -> Option<XfsCorruptionDetection> {
        detect_xfs_corruption_line(line)
    }

    pub fn detect_lines<'a, I>(&self, lines: I) -> Vec<XfsCorruptionDetection>
    where
        I: IntoIterator<Item = &'a str>,
    {
        lines
            .into_iter()
            .filter_map(detect_xfs_corruption_line)
            .collect()
    }

    /// Returns `true` if `volume_id` is neither in-flight nor inside its cooldown window at `now`.
    pub fn can_attempt_repair(&self, volume_id: &str, now: Instant) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.in_flight.contains(volume_id) {
            return false;
        }
        match guard.last_completed.get(volume_id) {
            Some(prev) => now.saturating_duration_since(*prev) >= self.min_repair_interval,
            None => true,
        }
    }

    /// Records that a repair attempt completed for `volume_id` at `now`.
    pub fn record_attempt(&self, volume_id: &str, now: Instant) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.last_completed.insert(volume_id.to_string(), now);
    }

    /// Checks whether `volume_id` is outside `interval` and returns remaining cooldown if not.
    pub fn check_cooldown(
        &self,
        volume_id: &str,
        now: Instant,
        interval: Duration,
    ) -> Option<Duration> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.last_completed.get(volume_id)?;
        let elapsed = now.saturating_duration_since(*prev);
        if elapsed < interval {
            Some(interval - elapsed)
        } else {
            None
        }
    }

    /// Atomically checks in-flight status and post-completion cooldown for `volume_id`,
    /// acquiring the in-flight RAII guard if neither blocks execution.
    fn try_acquire_slot(
        &self,
        volume_id: &str,
        now: Instant,
        interval: Duration,
    ) -> Result<RepairInFlightGuard<'_>, RepairSlotDenied> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.in_flight.contains(volume_id) {
            return Err(RepairSlotDenied::InFlight);
        }
        if let Some(prev) = guard.last_completed.get(volume_id) {
            let elapsed = now.saturating_duration_since(*prev);
            if elapsed < interval {
                return Err(RepairSlotDenied::CooldownActive {
                    remaining: interval - elapsed,
                });
            }
        }
        guard.in_flight.insert(volume_id.to_string());
        Ok(RepairInFlightGuard {
            detector: self,
            volume_id: volume_id.to_string(),
            record_cooldown_on_drop: false,
        })
    }
}

/// Validates that `detected_reason` is non-empty after sanitisation and within length bounds.
fn validate_detected_reason(detected_reason: &str) -> Result<String, StorageMountValidationError> {
    if detected_reason.chars().count() > MAX_CORRUPTION_SNIPPET_LEN {
        return Err(StorageMountValidationError::InvalidField {
            field: "detected_reason",
            detail: format!("exceeds maximum length of {MAX_CORRUPTION_SNIPPET_LEN} characters"),
        });
    }
    let sanitised = sanitise_snippet(detected_reason, MAX_CORRUPTION_SNIPPET_LEN);
    if sanitised.trim().is_empty() {
        return Err(StorageMountValidationError::InvalidField {
            field: "detected_reason",
            detail: "must be non-empty".to_string(),
        });
    }
    Ok(sanitised)
}

/// Checks whether a kernel-reported device name matches either the spec device path basename
/// or the resolved canonical device path basename (or `/dev/<device>`).
fn kernel_device_matches(
    kernel_device: &str,
    spec_device_path: &str,
    canonical_device_path: &Path,
) -> bool {
    let spec_basename = Path::new(spec_device_path)
        .file_name()
        .and_then(|s| s.to_str());
    let canon_basename = canonical_device_path.file_name().and_then(|s| s.to_str());
    let dev_prefixed = format!("/dev/{kernel_device}");

    spec_basename == Some(kernel_device)
        || canon_basename == Some(kernel_device)
        || spec_device_path == dev_prefixed
        || canonical_device_path == Path::new(&dev_prefixed)
}

/// Outcome of an XFS journal replay attempt (`mount` -> clean `unmount` -> zero-mounts check).
enum LogReplayOutcome {
    /// Mount, clean unmount, and zero-mounts verification all succeeded.
    ReplayedCleanly,
    /// `mount` executed and the kernel rejected the filesystem; `-L` may be attempted.
    KernelRejectedMount,
    /// Replay aborted for a non-kernel-rejection reason (spawn, timeout, I/O, device, verification,
    /// or unmount failure); must stop unmounted and drained without `-L`.
    Aborted(XfsRepairError),
}

/// Fail-closed end-to-end self-healing orchestrator for XFS corruption events.
pub struct XfsSelfHealOrchestrator<Q, D, M, I, V, E, O = NoopRepairEventObserver>
where
    Q: QuorumSafetyGate,
    D: WorkloadDrainer,
    M: XfsMountDriver,
    I: MountTableInspector,
    V: DeviceInspector,
    E: XfsRepairExecutor,
    O: RepairEventObserver,
{
    quorum_gate: Q,
    drainer: D,
    mount_driver: M,
    mount_inspector: I,
    device_inspector: V,
    executor: E,
    observer: O,
    detector: KernelCorruptionDetector,
    metrics: XfsRepairMetrics,
    event_seq: AtomicU64,
}

struct RepairEventContext<'a> {
    spec: &'a HostXfsMountSpec,
    policy: &'a HostMountPolicy,
    detected_reason: &'a str,
    started_at_rfc3339: &'a str,
    started: Instant,
}

enum RecoveryError {
    MountFailed(String),
    ResumeFailed(XfsRepairError),
}

impl<Q, D, M, I, V, E, O> XfsSelfHealOrchestrator<Q, D, M, I, V, E, O>
where
    Q: QuorumSafetyGate,
    D: WorkloadDrainer,
    M: XfsMountDriver,
    I: MountTableInspector,
    V: DeviceInspector,
    E: XfsRepairExecutor,
    O: RepairEventObserver,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        quorum_gate: Q,
        drainer: D,
        mount_driver: M,
        mount_inspector: I,
        device_inspector: V,
        executor: E,
        observer: O,
    ) -> Self {
        Self {
            quorum_gate,
            drainer,
            mount_driver,
            mount_inspector,
            device_inspector,
            executor,
            observer,
            detector: KernelCorruptionDetector::default(),
            metrics: XfsRepairMetrics::new(),
            event_seq: AtomicU64::new(1),
        }
    }

    pub fn detector(&self) -> &KernelCorruptionDetector {
        &self.detector
    }

    pub fn metrics(&self) -> XfsRepairMetricsSnapshot {
        self.metrics.snapshot()
    }

    fn emit_event(
        &self,
        ctx: &RepairEventContext<'_>,
        outcome: XfsRepairOutcome,
        details: String,
    ) -> Result<XfsRepairEventV1, XfsRepairError> {
        let now = Utc::now();
        let seq = self.event_seq.fetch_add(1, Ordering::Relaxed);
        let event = XfsRepairEventV1 {
            schema_version: STORAGE_MOUNT_CONTRACT_VERSION,
            event_id: format!("xfs-repair-{seq}-{}", now.timestamp_millis()),
            volume_id: ctx.spec.id.clone(),
            device_path: ctx.spec.device_path.clone(),
            mount_path: ctx.spec.host_mount_path.clone(),
            detected_reason: sanitise_snippet(ctx.detected_reason, MAX_CORRUPTION_SNIPPET_LEN),
            outcome,
            started_at_rfc3339: ctx.started_at_rfc3339.to_string(),
            finished_at_rfc3339: now.to_rfc3339(),
            duration_ms: ctx.started.elapsed().as_millis() as u64,
            details: sanitise_snippet(&details, MAX_CORRUPTION_SNIPPET_LEN),
        };
        event.validate(ctx.policy)?;
        self.observer.on_repair_event(&event);
        Ok(event)
    }

    /// Verifies that `entry` is a writable XFS root mount backed by `expected_mm`.
    fn verify_writable_mount_entry(
        entry: &MountInfoEntry,
        expected_mm: (u32, u32),
        mount_path: &str,
    ) -> Result<(), String> {
        if entry.fs_type != "xfs" {
            return Err(format!(
                "mount {mount_path:?} has fs_type {:?}, expected \"xfs\"",
                entry.fs_type
            ));
        }
        if entry.root != "/" {
            return Err(format!(
                "mount {mount_path:?} has root {:?}, expected \"/\"",
                entry.root
            ));
        }
        if entry.major_minor != expected_mm {
            return Err(format!(
                "mount {mount_path:?} device major:minor {}:{} does not match expected {}:{}",
                entry.major_minor.0, entry.major_minor.1, expected_mm.0, expected_mm.1
            ));
        }
        if entry.is_read_only() {
            return Err(format!("mount {mount_path:?} is read-only"));
        }
        Ok(())
    }

    /// Single shared recovery helper: ensures the volume is mounted writable on the expected
    /// block device before calling `resume_workloads`.
    ///
    /// If the mount is absent, read-only, mismatched, or fails to mount, workloads remain drained
    /// and `RecoveryError::MountFailed` is returned without ever invoking `resume_workloads`.
    fn recover_mount_and_resume(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
        expected_mm: (u32, u32),
    ) -> Result<(), RecoveryError> {
        let already_valid_rw = match self.mount_inspector.find_mount(&spec.host_mount_path) {
            Ok(Some(entry)) => {
                Self::verify_writable_mount_entry(&entry, expected_mm, &spec.host_mount_path)
                    .is_ok()
            }
            Ok(None) | Err(_) => false,
        };

        if !already_valid_rw {
            let mount_result = self
                .mount_driver
                .mount_xfs(spec, policy)
                .map_err(|e| RecoveryError::MountFailed(e.to_string()))?;
            let entry = match mount_result {
                MountResult::Mounted(e) | MountResult::AlreadyMounted(e) => e,
            };
            Self::verify_writable_mount_entry(&entry, expected_mm, &spec.host_mount_path)
                .map_err(RecoveryError::MountFailed)?;
        }

        self.drainer
            .resume_workloads(&spec.host_mount_path)
            .map_err(RecoveryError::ResumeFailed)
    }

    /// Emits a failure event and returns the appropriate error after attempting
    /// `recover_mount_and_resume`. Never resumes workloads unless a writable mount is verified.
    fn fail_with_recovery(
        &self,
        ctx: &RepairEventContext<'_>,
        expected_mm: (u32, u32),
        primary_label: &str,
        primary_err: XfsRepairError,
    ) -> Result<XfsRepairEventV1, XfsRepairError> {
        self.metrics
            .repairs_failed_total
            .fetch_add(1, Ordering::Relaxed);
        match self.recover_mount_and_resume(ctx.spec, ctx.policy, expected_mm) {
            Ok(()) => {
                let _ = self.emit_event(
                    ctx,
                    XfsRepairOutcome::Failed,
                    format!(
                        "{primary_label} (mount verified rw, workloads resumed): {primary_err}"
                    ),
                );
                Err(primary_err)
            }
            Err(RecoveryError::MountFailed(mount_detail)) => {
                let _ = self.emit_event(
                    ctx,
                    XfsRepairOutcome::Failed,
                    format!(
                        "{primary_label}; recovery mount failed (workloads kept drained): {mount_detail} (primary: {primary_err})"
                    ),
                );
                Err(XfsRepairError::RecoveryMountFailed {
                    primary: primary_err.to_string(),
                    mount_detail,
                })
            }
            Err(RecoveryError::ResumeFailed(resume_err)) => {
                let _ = self.emit_event(
                    ctx,
                    XfsRepairOutcome::Failed,
                    format!(
                        "{primary_label}; mount recovered rw but resume_workloads failed: {resume_err} (primary: {primary_err})"
                    ),
                );
                Err(primary_err)
            }
        }
    }

    /// Executes the fail-closed offline XFS self-healing state machine for a detected corruption.
    pub fn handle_corruption(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
        repair_policy: &XfsRepairPolicy,
        detected_reason: &str,
    ) -> Result<XfsRepairEventV1, XfsRepairError> {
        self.handle_corruption_with_detection(spec, policy, repair_policy, detected_reason, None)
    }

    /// Executes the fail-closed offline XFS self-healing state machine with an optional parsed
    /// [`XfsCorruptionDetection`] whose reported kernel device name is cross-checked against
    /// `spec` and the resolved canonical block device before any side effect.
    pub fn handle_corruption_with_detection(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
        repair_policy: &XfsRepairPolicy,
        detected_reason: &str,
        detection: Option<&XfsCorruptionDetection>,
    ) -> Result<XfsRepairEventV1, XfsRepairError> {
        self.metrics
            .corruption_detected_total
            .fetch_add(1, Ordering::Relaxed);

        let started_at_rfc3339 = Utc::now().to_rfc3339();
        let started = Instant::now();

        // 0. Validate detected_reason, spec, filesystem, and access mode before ANY side effect.
        let sanitised_reason = validate_detected_reason(detected_reason)?;
        spec.validate(policy)?;
        if spec.filesystem != MountFilesystem::Xfs {
            return Err(XfsRepairError::UnsupportedFilesystem {
                got: spec.filesystem,
            });
        }
        if spec.access == MountAccessMode::ReadOnly {
            return Err(XfsRepairError::ReadOnlySpecUnsupported { got: spec.access });
        }

        let ctx = RepairEventContext {
            spec,
            policy,
            detected_reason: &sanitised_reason,
            started_at_rfc3339: &started_at_rfc3339,
            started,
        };

        // 1. Fail-closed if auto-repair is disabled on the volume spec.
        if !spec.allow_auto_repair {
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            return self.emit_event(
                &ctx,
                XfsRepairOutcome::SkippedSafetyGate,
                "auto-repair disabled (allow_auto_repair=false)".to_string(),
            );
        }

        // 2. Atomic per-volume in-flight lock + post-completion cooldown check BEFORE any
        //    quorum, device inspection, drain, or unmount call.
        let mut slot_guard = match self.detector.try_acquire_slot(
            &spec.id,
            started,
            repair_policy.min_repair_interval,
        ) {
            Ok(guard) => guard,
            Err(RepairSlotDenied::InFlight) => {
                self.metrics
                    .repairs_skipped_safety_gate_total
                    .fetch_add(1, Ordering::Relaxed);
                return self.emit_event(
                    &ctx,
                    XfsRepairOutcome::SkippedSafetyGate,
                    format!("repair already in flight for volume {:?}", spec.id),
                );
            }
            Err(RepairSlotDenied::CooldownActive { remaining }) => {
                self.metrics
                    .repairs_skipped_safety_gate_total
                    .fetch_add(1, Ordering::Relaxed);
                return self.emit_event(
                    &ctx,
                    XfsRepairOutcome::SkippedSafetyGate,
                    format!(
                        "cooldown active for volume {:?}; retry after {}ms",
                        spec.id,
                        remaining.as_millis()
                    ),
                );
            }
        };

        // 3. Resolve canonical block device and verify mount table + detection identity BEFORE draining.
        let (canonical_device_path, expected_mm) = self
            .device_inspector
            .inspect_block_device(&spec.device_path, policy)?;
        let canonical_device_str =
            canonical_device_path
                .to_str()
                .ok_or_else(|| XfsRepairError::DeviceMismatch {
                    mount_path: spec.host_mount_path.clone(),
                    device_path: spec.device_path.clone(),
                    detail: "canonical device path is not valid UTF-8".to_string(),
                })?;

        if let Some(det) = detection
            && !kernel_device_matches(&det.device, &spec.device_path, &canonical_device_path)
        {
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            let err = XfsRepairError::DeviceMismatch {
                mount_path: spec.host_mount_path.clone(),
                device_path: canonical_device_str.to_string(),
                detail: format!(
                    "kernel detection device {:?} does not match spec {:?} (canonical {:?})",
                    det.device, spec.device_path, canonical_device_str
                ),
            };
            let _ = self.emit_event(&ctx, XfsRepairOutcome::SkippedSafetyGate, err.to_string());
            return Err(err);
        }

        let current_mount = self
            .mount_inspector
            .find_mount(&spec.host_mount_path)?
            .ok_or_else(|| XfsRepairError::DeviceMismatch {
                mount_path: spec.host_mount_path.clone(),
                device_path: canonical_device_str.to_string(),
                detail: "target mount point is not currently mounted".to_string(),
            })?;

        if current_mount.fs_type != "xfs"
            || current_mount.root != "/"
            || current_mount.major_minor != expected_mm
        {
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            let err = XfsRepairError::DeviceMismatch {
                mount_path: spec.host_mount_path.clone(),
                device_path: canonical_device_str.to_string(),
                detail: format!(
                    "mounted entry (fs_type={:?}, root={:?}, major_minor={}:{}) does not match expected XFS root on {}:{}",
                    current_mount.fs_type,
                    current_mount.root,
                    current_mount.major_minor.0,
                    current_mount.major_minor.1,
                    expected_mm.0,
                    expected_mm.1
                ),
            };
            let _ = self.emit_event(&ctx, XfsRepairOutcome::SkippedSafetyGate, err.to_string());
            return Err(err);
        }

        // 4. Fail-closed quorum and primary-off-node gate (pre-drain).
        let gate_status = match self.quorum_gate.check_safe_for_offline_repair(
            &spec.id,
            canonical_device_str,
            &spec.host_mount_path,
        ) {
            Ok(status) => status,
            Err(err) => {
                self.metrics
                    .repairs_skipped_safety_gate_total
                    .fetch_add(1, Ordering::Relaxed);
                return self.emit_event(
                    &ctx,
                    XfsRepairOutcome::SkippedSafetyGate,
                    format!("quorum safety gate error (fail-closed): {err}"),
                );
            }
        };

        if !gate_status.quorum_healthy || !gate_status.primary_off_node {
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            return self.emit_event(
                &ctx,
                XfsRepairOutcome::SkippedSafetyGate,
                format!(
                    "quorum safety gate denied repair (quorum_healthy={}, primary_off_node={}): {}",
                    gate_status.quorum_healthy, gate_status.primary_off_node, gate_status.detail
                ),
            );
        }

        // Safety gates passed and we are entering side-effectful repair: arm post-completion
        // cooldown stamping so the cooldown clock starts when this attempt finishes.
        slot_guard.mark_record_cooldown();

        // 5. Drain node-local workloads before unmount.
        let drain_report = match self
            .drainer
            .drain_workloads(&spec.host_mount_path, repair_policy.drain_timeout)
        {
            Ok(report) => report,
            Err(err) => {
                return self.fail_with_recovery(&ctx, expected_mm, "workload drain failed", err);
            }
        };

        if drain_report.remaining_holders > 0 {
            let err = XfsRepairError::WorkloadsStillActive {
                mount_path: spec.host_mount_path.clone(),
                remaining_holders: drain_report.remaining_holders,
                detail: drain_report.detail.clone(),
            };
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            match self.recover_mount_and_resume(spec, policy, expected_mm) {
                Ok(()) => {
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::SkippedSafetyGate,
                        format!(
                            "aborting before unmount: {} workload holder(s) remain ({})",
                            drain_report.remaining_holders, drain_report.detail
                        ),
                    );
                    return Err(err);
                }
                Err(RecoveryError::MountFailed(mount_detail)) => {
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::Failed,
                        format!(
                            "aborting before unmount ({} holders remain) and recovery mount failed (workloads kept drained): {mount_detail}",
                            drain_report.remaining_holders
                        ),
                    );
                    return Err(XfsRepairError::RecoveryMountFailed {
                        primary: err.to_string(),
                        mount_detail,
                    });
                }
                Err(RecoveryError::ResumeFailed(resume_err)) => {
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::SkippedSafetyGate,
                        format!(
                            "aborting before unmount ({} holders remain); resume_workloads failed: {resume_err}",
                            drain_report.remaining_holders
                        ),
                    );
                    return Err(err);
                }
            }
        }

        // 5b. Recheck quorum & primary placement right before unmount (mount is still intact).
        let post_drain_gate = match self.quorum_gate.check_safe_for_offline_repair(
            &spec.id,
            canonical_device_str,
            &spec.host_mount_path,
        ) {
            Ok(status) => status,
            Err(err) => {
                self.metrics
                    .repairs_skipped_safety_gate_total
                    .fetch_add(1, Ordering::Relaxed);
                match self.recover_mount_and_resume(spec, policy, expected_mm) {
                    Ok(()) => {
                        return self.emit_event(
                            &ctx,
                            XfsRepairOutcome::SkippedSafetyGate,
                            format!(
                                "post-drain quorum safety gate error (aborted before unmount, workloads resumed): {err}"
                            ),
                        );
                    }
                    Err(RecoveryError::MountFailed(mount_detail)) => {
                        let _ = self.emit_event(
                            &ctx,
                            XfsRepairOutcome::Failed,
                            format!(
                                "post-drain quorum safety gate error ({err}); recovery mount failed (workloads kept drained): {mount_detail}"
                            ),
                        );
                        return Err(XfsRepairError::RecoveryMountFailed {
                            primary: err.to_string(),
                            mount_detail,
                        });
                    }
                    Err(RecoveryError::ResumeFailed(resume_err)) => {
                        let _ = self.emit_event(
                            &ctx,
                            XfsRepairOutcome::Failed,
                            format!(
                                "post-drain quorum safety gate error ({err}); resume_workloads failed: {resume_err}"
                            ),
                        );
                        return Err(XfsRepairError::ResumeFailed {
                            mount_path: spec.host_mount_path.clone(),
                            detail: resume_err.to_string(),
                        });
                    }
                }
            }
        };

        if !post_drain_gate.quorum_healthy || !post_drain_gate.primary_off_node {
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            match self.recover_mount_and_resume(spec, policy, expected_mm) {
                Ok(()) => {
                    return self.emit_event(
                        &ctx,
                        XfsRepairOutcome::SkippedSafetyGate,
                        format!(
                            "post-drain quorum safety gate denied repair before unmount (quorum_healthy={}, primary_off_node={}, workloads resumed): {}",
                            post_drain_gate.quorum_healthy,
                            post_drain_gate.primary_off_node,
                            post_drain_gate.detail
                        ),
                    );
                }
                Err(RecoveryError::MountFailed(mount_detail)) => {
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::Failed,
                        format!(
                            "post-drain quorum safety gate denied repair and recovery mount failed (workloads kept drained): {mount_detail}"
                        ),
                    );
                    return Err(XfsRepairError::RecoveryMountFailed {
                        primary: format!(
                            "post-drain quorum gate denied: {}",
                            post_drain_gate.detail
                        ),
                        mount_detail,
                    });
                }
                Err(RecoveryError::ResumeFailed(resume_err)) => {
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::Failed,
                        format!(
                            "post-drain quorum safety gate denied repair; resume_workloads failed: {resume_err}"
                        ),
                    );
                    return Err(XfsRepairError::ResumeFailed {
                        mount_path: spec.host_mount_path.clone(),
                        detail: resume_err.to_string(),
                    });
                }
            }
        }

        // 6. Clean unmount only (never lazy or force unmount prior to xfs_repair).
        if let Err(err) = self.mount_driver.unmount_xfs(
            &spec.host_mount_path,
            policy,
            UnmountOptions {
                lazy: false,
                force: false,
            },
        ) {
            return self.fail_with_recovery(
                &ctx,
                expected_mm,
                "clean unmount failed",
                XfsRepairError::Mount(err),
            );
        }

        // 6b. Verify ZERO remaining mounts for this block device major:minor anywhere before xfs_repair.
        let remaining_mounts = match self.mount_inspector.read_mounts_for_device(expected_mm) {
            Ok(mounts) => mounts,
            Err(err) => {
                return self.fail_with_recovery(
                    &ctx,
                    expected_mm,
                    "post-unmount mount table inspection failed",
                    XfsRepairError::Mount(err),
                );
            }
        };
        if !remaining_mounts.is_empty() {
            let paths: Vec<&str> = remaining_mounts
                .iter()
                .map(|m| m.mount_point.as_str())
                .collect();
            let err = XfsRepairError::DeviceStillMounted {
                device_path: canonical_device_str.to_string(),
                major: expected_mm.0,
                minor: expected_mm.1,
                remaining_mounts: remaining_mounts.len(),
                detail: format!("still mounted at {}", paths.join(", ")),
            };
            return self.fail_with_recovery(
                &ctx,
                expected_mm,
                "device still mounted elsewhere after unmount",
                err,
            );
        }

        // 7. Execute xfs_repair against the canonical block device path.
        let (outcome, repair_detail) = if repair_policy.dry_run {
            let result = match self.executor.run_repair(
                canonical_device_str,
                XfsRepairMode::DryRun,
                repair_policy.repair_timeout,
            ) {
                Ok(res) => res,
                Err(err @ XfsRepairError::RepairTimedOut { .. }) => {
                    return self.fail_unmounted_and_drained(
                        &ctx,
                        "dry-run xfs_repair timed out (volume kept unmounted and drained)",
                        err,
                    );
                }
                Err(err) => {
                    return self.fail_with_recovery(
                        &ctx,
                        expected_mm,
                        "dry-run xfs_repair failed",
                        err,
                    );
                }
            };
            if result.was_signaled() {
                let detail = format_command_detail(&result);
                return self.fail_unmounted_and_drained(
                    &ctx,
                    "dry-run xfs_repair terminated by signal (volume kept unmounted and drained)",
                    XfsRepairError::RepairInterrupted {
                        device_path: canonical_device_str.to_string(),
                        detail,
                    },
                );
            }
            (
                XfsRepairOutcome::DryRun,
                format!(
                    "dry-run completed (exit={:?}, dirty_log={})",
                    result.exit_code,
                    result.is_dirty_log()
                ),
            )
        } else {
            let first = match self.executor.run_repair(
                canonical_device_str,
                XfsRepairMode::Repair,
                repair_policy.repair_timeout,
            ) {
                Ok(res) => res,
                Err(err @ XfsRepairError::RepairSpawnFailed { .. }) => {
                    return self.fail_with_recovery(
                        &ctx,
                        expected_mm,
                        "xfs_repair failed to spawn before writing",
                        err,
                    );
                }
                Err(err) => {
                    return self.fail_unmounted_and_drained(
                        &ctx,
                        "xfs_repair failed mid-repair (volume kept unmounted and drained)",
                        err,
                    );
                }
            };

            if first.was_signaled() {
                let detail = format_command_detail(&first);
                return self.fail_unmounted_and_drained(
                    &ctx,
                    "xfs_repair terminated by signal mid-repair (volume kept unmounted and drained)",
                    XfsRepairError::RepairInterrupted {
                        device_path: canonical_device_str.to_string(),
                        detail,
                    },
                );
            }

            if first.is_success() {
                (
                    XfsRepairOutcome::Repaired,
                    "xfs_repair completed cleanly (exit=0)".to_string(),
                )
            } else if first.is_dirty_log() && !repair_policy.allow_zero_log {
                let detail = format_command_detail(&first);
                return self.fail_with_recovery(
                    &ctx,
                    expected_mm,
                    "dirty log detected and allow_zero_log=false",
                    XfsRepairError::DirtyLogDisallowed {
                        device_path: canonical_device_str.to_string(),
                        detail,
                    },
                );
            } else if first.is_dirty_log() && repair_policy.allow_zero_log {
                // M2 / R2-M2: First try clean log replay via mount -> clean unmount -> normal
                // xfs_repair. Allow destructive `-L` ONLY when `mount` ran and the kernel rejected
                // the filesystem (or replay succeeded cleanly yet xfs_repair still reports exit 2).
                match self.try_log_replay(spec, policy, expected_mm, canonical_device_str) {
                    LogReplayOutcome::ReplayedCleanly => {
                        let res = match self.executor.run_repair(
                            canonical_device_str,
                            XfsRepairMode::Repair,
                            repair_policy.repair_timeout,
                        ) {
                            Ok(res) => res,
                            Err(err @ XfsRepairError::RepairSpawnFailed { .. }) => {
                                return self.fail_with_recovery(
                                    &ctx,
                                    expected_mm,
                                    "xfs_repair after log replay failed to spawn before writing",
                                    err,
                                );
                            }
                            Err(err) => {
                                return self.fail_unmounted_and_drained(
                                    &ctx,
                                    "xfs_repair failed mid-repair after log replay (volume kept unmounted and drained)",
                                    err,
                                );
                            }
                        };

                        if res.was_signaled() {
                            let detail = format_command_detail(&res);
                            return self.fail_unmounted_and_drained(
                                &ctx,
                                "xfs_repair terminated by signal after log replay (volume kept unmounted and drained)",
                                XfsRepairError::RepairInterrupted {
                                    device_path: canonical_device_str.to_string(),
                                    detail,
                                },
                            );
                        }
                        if res.is_success() {
                            (
                                XfsRepairOutcome::Repaired,
                                "xfs_repair completed cleanly after log replay without -L (exit=0)"
                                    .to_string(),
                            )
                        } else if !res.is_dirty_log() {
                            let detail = format_command_detail(&res);
                            return self.fail_unmounted_and_drained(
                                &ctx,
                                "xfs_repair after log replay exited non-zero (volume kept unmounted and drained)",
                                XfsRepairError::RepairCommandFailed {
                                    device_path: canonical_device_str.to_string(),
                                    exit_code: res.exit_code,
                                    detail,
                                },
                            );
                        } else {
                            // Still dirty after replay -> fall through to ZeroLog.
                            self.run_zero_log_repair(
                                &ctx,
                                canonical_device_str,
                                expected_mm,
                                repair_policy.repair_timeout,
                            )?
                        }
                    }
                    LogReplayOutcome::KernelRejectedMount => {
                        // Kernel rejected replay mount -> verify zero mounts remain before `-L`.
                        let remaining_after_replay = match self
                            .mount_inspector
                            .read_mounts_for_device(expected_mm)
                        {
                            Ok(mounts) => mounts,
                            Err(err) => {
                                return self.fail_unmounted_and_drained(
                                    &ctx,
                                    "mount table inspection failed after log replay mount rejection (volume kept unmounted and drained)",
                                    XfsRepairError::Mount(err),
                                );
                            }
                        };
                        if !remaining_after_replay.is_empty() {
                            let paths: Vec<&str> = remaining_after_replay
                                .iter()
                                .map(|m| m.mount_point.as_str())
                                .collect();
                            return self.fail_unmounted_and_drained(
                                &ctx,
                                "device still mounted after log replay mount rejection (volume kept drained)",
                                XfsRepairError::DeviceStillMounted {
                                    device_path: canonical_device_str.to_string(),
                                    major: expected_mm.0,
                                    minor: expected_mm.1,
                                    remaining_mounts: remaining_after_replay.len(),
                                    detail: format!("still mounted at {}", paths.join(", ")),
                                },
                            );
                        }
                        self.run_zero_log_repair(
                            &ctx,
                            canonical_device_str,
                            expected_mm,
                            repair_policy.repair_timeout,
                        )?
                    }
                    LogReplayOutcome::Aborted(err) => {
                        let reason = if matches!(err, XfsRepairError::DeviceStillMounted { .. }) {
                            "log replay aborted with device still mounted; skipping -L (workloads kept drained)"
                        } else {
                            "log replay aborted without confirmed kernel corruption rejection; skipping -L (volume kept unmounted and drained)"
                        };
                        return self.fail_unmounted_and_drained(&ctx, reason, err);
                    }
                }
            } else {
                let detail = format_command_detail(&first);
                return self.fail_unmounted_and_drained(
                    &ctx,
                    "xfs_repair exited non-zero mid-repair (volume kept unmounted and drained)",
                    XfsRepairError::RepairCommandFailed {
                        device_path: canonical_device_str.to_string(),
                        exit_code: first.exit_code,
                        detail,
                    },
                );
            }
        };

        // 8. Remount and verify writable mount on expected device before resuming workloads.
        match self.recover_mount_and_resume(spec, policy, expected_mm) {
            Ok(()) => {}
            Err(RecoveryError::MountFailed(mount_detail)) => {
                self.metrics
                    .repairs_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.emit_event(
                    &ctx,
                    XfsRepairOutcome::Failed,
                    format!(
                        "post-repair mount verification failed (workloads kept drained): {mount_detail}"
                    ),
                );
                if mount_detail.contains("read-only") {
                    return Err(XfsRepairError::RemountReadOnly {
                        mount_path: spec.host_mount_path.clone(),
                        device_path: canonical_device_str.to_string(),
                    });
                }
                return Err(XfsRepairError::Mount(XfsMountError::VerificationFailed {
                    target: spec.host_mount_path.clone(),
                    detail: mount_detail,
                }));
            }
            Err(RecoveryError::ResumeFailed(err)) => {
                self.metrics
                    .repairs_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.emit_event(
                    &ctx,
                    XfsRepairOutcome::Failed,
                    format!("remount succeeded but resume_workloads failed: {err}"),
                );
                return Err(XfsRepairError::ResumeFailed {
                    mount_path: spec.host_mount_path.clone(),
                    detail: err.to_string(),
                });
            }
        }

        // 9. Update metrics and emit final event.
        if outcome == XfsRepairOutcome::Repaired {
            self.metrics
                .repairs_succeeded_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.emit_event(&ctx, outcome, repair_detail)
    }

    /// Attempts a clean XFS journal replay via `mount_xfs` -> `unmount_xfs(lazy: false, force: false)`.
    /// Distinguishes a genuine kernel corruption rejection (`MountRejectedCorrupt`) from generic
    /// mount errors (`MountCommandFailed`), spawn, timeout, device, verification, I/O, or unmount
    /// errors so destructive `-L` is never triggered by non-filesystem failures.
    fn try_log_replay(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
        expected_mm: (u32, u32),
        canonical_device_str: &str,
    ) -> LogReplayOutcome {
        match self.mount_driver.mount_xfs(spec, policy) {
            Ok(_) => {}
            Err(XfsMountError::MountRejectedCorrupt { .. }) => {
                return LogReplayOutcome::KernelRejectedMount;
            }
            Err(err) => {
                return LogReplayOutcome::Aborted(XfsRepairError::Mount(err));
            }
        }
        if let Err(err) = self.mount_driver.unmount_xfs(
            &spec.host_mount_path,
            policy,
            UnmountOptions {
                lazy: false,
                force: false,
            },
        ) {
            return LogReplayOutcome::Aborted(XfsRepairError::Mount(err));
        }
        match self.mount_inspector.read_mounts_for_device(expected_mm) {
            Ok(mounts) if mounts.is_empty() => LogReplayOutcome::ReplayedCleanly,
            Ok(mounts) => {
                let paths: Vec<&str> = mounts.iter().map(|m| m.mount_point.as_str()).collect();
                LogReplayOutcome::Aborted(XfsRepairError::DeviceStillMounted {
                    device_path: canonical_device_str.to_string(),
                    major: expected_mm.0,
                    minor: expected_mm.1,
                    remaining_mounts: mounts.len(),
                    detail: format!("still mounted at {}", paths.join(", ")),
                })
            }
            Err(err) => LogReplayOutcome::Aborted(XfsRepairError::Mount(err)),
        }
    }

    /// Runs `xfs_repair -L` (`ZeroLog`) and handles spawn/timeout/signal/non-zero outcomes.
    fn run_zero_log_repair(
        &self,
        ctx: &RepairEventContext<'_>,
        canonical_device_str: &str,
        expected_mm: (u32, u32),
        timeout: Duration,
    ) -> Result<(XfsRepairOutcome, String), XfsRepairError> {
        let retry =
            match self
                .executor
                .run_repair(canonical_device_str, XfsRepairMode::ZeroLog, timeout)
            {
                Ok(res) => res,
                Err(err @ XfsRepairError::RepairSpawnFailed { .. }) => {
                    self.fail_with_recovery(
                        ctx,
                        expected_mm,
                        "xfs_repair -L failed to spawn before writing",
                        err,
                    )?;
                    unreachable!()
                }
                Err(err) => {
                    self.fail_unmounted_and_drained(
                        ctx,
                        "xfs_repair -L failed mid-repair (volume kept unmounted and drained)",
                        err,
                    )?;
                    unreachable!()
                }
            };

        if retry.was_signaled() {
            let detail = format_command_detail(&retry);
            self.fail_unmounted_and_drained(
                ctx,
                "xfs_repair -L terminated by signal mid-repair (volume kept unmounted and drained)",
                XfsRepairError::RepairInterrupted {
                    device_path: canonical_device_str.to_string(),
                    detail,
                },
            )?;
            unreachable!()
        }

        if retry.is_success() {
            Ok((
                XfsRepairOutcome::Repaired,
                "xfs_repair -L completed cleanly after dirty log (exit=0)".to_string(),
            ))
        } else {
            let detail = format_command_detail(&retry);
            self.fail_unmounted_and_drained(
                ctx,
                "xfs_repair -L exited non-zero mid-repair (volume kept unmounted and drained)",
                XfsRepairError::RepairCommandFailed {
                    device_path: canonical_device_str.to_string(),
                    exit_code: retry.exit_code,
                    detail,
                },
            )?;
            unreachable!()
        }
    }

    /// Records a fatal repair failure WITHOUT remounting or resuming workloads (used when
    /// `xfs_repair` timed out, was interrupted, exited non-zero mid-repair, or when log replay
    /// aborted without a confirmed kernel corruption rejection).
    fn fail_unmounted_and_drained(
        &self,
        ctx: &RepairEventContext<'_>,
        reason: &str,
        err: XfsRepairError,
    ) -> Result<XfsRepairEventV1, XfsRepairError> {
        self.metrics
            .repairs_failed_total
            .fetch_add(1, Ordering::Relaxed);
        let _ = self.emit_event(ctx, XfsRepairOutcome::Failed, format!("{reason}: {err}"));
        Err(err)
    }
}

fn format_command_detail(res: &XfsRepairCommandResult) -> String {
    let stderr = res.stderr.trim();
    if !stderr.is_empty() {
        return sanitise_snippet(stderr, MAX_CORRUPTION_SNIPPET_LEN);
    }
    let stdout = res.stdout.trim();
    if !stdout.is_empty() {
        return sanitise_snippet(stdout, MAX_CORRUPTION_SNIPPET_LEN);
    }
    format!("exit_code={:?}", res.exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage_mount::{MountAccessMode, StorageMountClass};
    use std::sync::{Arc, Barrier};

    fn sample_policy() -> HostMountPolicy {
        HostMountPolicy::with_allowed_host_roots(["/var/lib/agent-resource"])
    }

    fn sample_spec(allow_auto_repair: bool) -> HostXfsMountSpec {
        HostXfsMountSpec {
            id: "data-vol-1".to_string(),
            device_path: "/dev/nvme0n1p1".to_string(),
            host_mount_path: "/var/lib/agent-resource/mounts/data-vol-1".to_string(),
            container_mount_path: "/workspace".to_string(),
            class: StorageMountClass::Workspace,
            access: MountAccessMode::ReadWrite,
            filesystem: MountFilesystem::Xfs,
            mount_options: vec!["noatime".to_string(), "pquota".to_string()],
            ephemeral: false,
            allow_live_snapshot: true,
            allow_auto_repair,
            project_quota_id: Some(10),
        }
    }

    fn rw_entry(spec: &HostXfsMountSpec) -> MountInfoEntry {
        MountInfoEntry {
            mount_id: 10,
            parent_id: 1,
            major_minor: (259, 1),
            root: "/".to_string(),
            mount_point: spec.host_mount_path.clone(),
            mount_options: vec!["rw".to_string(), "noatime".to_string()],
            fs_type: "xfs".to_string(),
            mount_source: spec.device_path.clone(),
            super_options: vec!["rw".to_string()],
        }
    }

    #[derive(Clone)]
    struct MockQuorumGate {
        results: Arc<Mutex<Vec<Result<QuorumSafetyStatus, XfsRepairError>>>>,
        default_result: Result<QuorumSafetyStatus, XfsRepairError>,
        calls: Arc<Mutex<usize>>,
    }

    impl MockQuorumGate {
        fn always(result: Result<QuorumSafetyStatus, XfsRepairError>) -> Self {
            Self {
                results: Arc::new(Mutex::new(Vec::new())),
                default_result: result,
                calls: Arc::new(Mutex::new(0)),
            }
        }

        fn sequence(results: Vec<Result<QuorumSafetyStatus, XfsRepairError>>) -> Self {
            let default_result = results.last().cloned().unwrap_or_else(|| {
                Ok(QuorumSafetyStatus {
                    quorum_healthy: true,
                    primary_off_node: true,
                    detail: "default".to_string(),
                })
            });
            Self {
                results: Arc::new(Mutex::new(results)),
                default_result,
                calls: Arc::new(Mutex::new(0)),
            }
        }
    }

    impl QuorumSafetyGate for MockQuorumGate {
        fn check_safe_for_offline_repair(
            &self,
            _volume_id: &str,
            _device_path: &str,
            _mount_path: &str,
        ) -> Result<QuorumSafetyStatus, XfsRepairError> {
            *self.calls.lock().unwrap() += 1;
            let mut guard = self.results.lock().unwrap();
            if !guard.is_empty() {
                guard.remove(0)
            } else {
                self.default_result.clone()
            }
        }
    }

    #[derive(Clone, Default)]
    struct MockDrainer {
        drain_result: Option<Result<DrainReport, XfsRepairError>>,
        drained_calls: Arc<Mutex<Vec<String>>>,
        resumed_calls: Arc<Mutex<Vec<String>>>,
    }

    impl MockDrainer {
        fn ok(drained_count: usize, remaining_holders: usize) -> Self {
            Self {
                drain_result: Some(Ok(DrainReport {
                    drained_count,
                    remaining_holders,
                    detail: "mock drain".to_string(),
                })),
                ..Self::default()
            }
        }
    }

    impl WorkloadDrainer for MockDrainer {
        fn drain_workloads(
            &self,
            mount_path: &str,
            _timeout: Duration,
        ) -> Result<DrainReport, XfsRepairError> {
            self.drained_calls
                .lock()
                .unwrap()
                .push(mount_path.to_string());
            self.drain_result.clone().unwrap()
        }

        fn resume_workloads(&self, mount_path: &str) -> Result<(), XfsRepairError> {
            self.resumed_calls
                .lock()
                .unwrap()
                .push(mount_path.to_string());
            Ok(())
        }
    }

    #[derive(Clone)]
    struct MockMountTable {
        entries: Arc<Mutex<Vec<MountInfoEntry>>>,
    }

    impl MockMountTable {
        fn with_entries(entries: Vec<MountInfoEntry>) -> Self {
            Self {
                entries: Arc::new(Mutex::new(entries)),
            }
        }

        fn healthy(spec: &HostXfsMountSpec) -> Self {
            Self::with_entries(vec![rw_entry(spec)])
        }
    }

    impl MountTableInspector for MockMountTable {
        fn read_mounts(&self) -> Result<Vec<MountInfoEntry>, XfsMountError> {
            Ok(self.entries.lock().unwrap().clone())
        }
    }

    #[derive(Clone)]
    struct MockDeviceInspector {
        canonical: PathBuf,
        major_minor: (u32, u32),
    }

    impl MockDeviceInspector {
        fn for_spec(spec: &HostXfsMountSpec) -> Self {
            Self {
                canonical: PathBuf::from(&spec.device_path),
                major_minor: (259, 1),
            }
        }
    }

    impl DeviceInspector for MockDeviceInspector {
        fn inspect_block_device(
            &self,
            _device_path: &str,
            _policy: &HostMountPolicy,
        ) -> Result<(PathBuf, (u32, u32)), XfsMountError> {
            Ok((self.canonical.clone(), self.major_minor))
        }
    }

    #[derive(Clone)]
    struct MockMountDriver {
        mount_table: MockMountTable,
        unmount_err: Option<XfsMountError>,
        unmount_removes_entry_on_err: bool,
        mount_results: Arc<Mutex<Vec<Result<MountResult, XfsMountError>>>>,
        default_mount_entry: MountInfoEntry,
        unmount_calls: Arc<Mutex<Vec<UnmountOptions>>>,
        mount_calls: Arc<Mutex<usize>>,
    }

    impl MockMountDriver {
        fn healthy(spec: &HostXfsMountSpec, mount_table: MockMountTable) -> Self {
            Self {
                mount_table,
                unmount_err: None,
                unmount_removes_entry_on_err: false,
                mount_results: Arc::new(Mutex::new(Vec::new())),
                default_mount_entry: rw_entry(spec),
                unmount_calls: Arc::new(Mutex::new(Vec::new())),
                mount_calls: Arc::new(Mutex::new(0)),
            }
        }

        fn with_mount_results(mut self, results: Vec<Result<MountResult, XfsMountError>>) -> Self {
            self.mount_results = Arc::new(Mutex::new(results));
            self
        }
    }

    impl XfsMountDriver for MockMountDriver {
        fn mount_xfs(
            &self,
            _spec: &HostXfsMountSpec,
            _policy: &HostMountPolicy,
        ) -> Result<MountResult, XfsMountError> {
            *self.mount_calls.lock().unwrap() += 1;
            let res = {
                let mut guard = self.mount_results.lock().unwrap();
                if !guard.is_empty() {
                    guard.remove(0)
                } else {
                    Ok(MountResult::Mounted(self.default_mount_entry.clone()))
                }
            };
            if let Ok(MountResult::Mounted(ref entry) | MountResult::AlreadyMounted(ref entry)) =
                res
            {
                let mut entries = self.mount_table.entries.lock().unwrap();
                entries.retain(|m| m.mount_point != entry.mount_point);
                entries.push(entry.clone());
            }
            res
        }

        fn unmount_xfs(
            &self,
            mount_path: &str,
            _policy: &HostMountPolicy,
            options: UnmountOptions,
        ) -> Result<(), XfsMountError> {
            self.unmount_calls.lock().unwrap().push(options);
            if let Some(err) = &self.unmount_err {
                if self.unmount_removes_entry_on_err {
                    self.mount_table
                        .entries
                        .lock()
                        .unwrap()
                        .retain(|m| m.mount_point != mount_path);
                }
                return Err(err.clone());
            }
            self.mount_table
                .entries
                .lock()
                .unwrap()
                .retain(|m| m.mount_point != mount_path);
            Ok(())
        }
    }

    #[derive(Clone)]
    struct MockExecutor {
        responses: Arc<Mutex<Vec<Result<XfsRepairCommandResult, XfsRepairError>>>>,
        modes_seen: Arc<Mutex<Vec<XfsRepairMode>>>,
        devices_seen: Arc<Mutex<Vec<String>>>,
        delay: Duration,
        on_start: Option<Arc<Barrier>>,
    }

    impl MockExecutor {
        fn with_responses(responses: Vec<Result<XfsRepairCommandResult, XfsRepairError>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses)),
                modes_seen: Arc::new(Mutex::new(Vec::new())),
                devices_seen: Arc::new(Mutex::new(Vec::new())),
                delay: Duration::ZERO,
                on_start: None,
            }
        }
    }

    impl XfsRepairExecutor for MockExecutor {
        fn run_repair(
            &self,
            device_path: &str,
            mode: XfsRepairMode,
            _timeout: Duration,
        ) -> Result<XfsRepairCommandResult, XfsRepairError> {
            self.modes_seen.lock().unwrap().push(mode);
            self.devices_seen
                .lock()
                .unwrap()
                .push(device_path.to_string());
            if let Some(ref barrier) = self.on_start {
                barrier.wait();
            }
            if !self.delay.is_zero() {
                thread::sleep(self.delay);
            }
            let mut guard = self.responses.lock().unwrap();
            if guard.is_empty() {
                panic!("unexpected run_repair call for mode {mode:?}");
            }
            guard.remove(0)
        }
    }

    #[derive(Clone, Default)]
    struct RecordingObserver {
        events: Arc<Mutex<Vec<XfsRepairEventV1>>>,
    }

    impl RepairEventObserver for RecordingObserver {
        fn on_repair_event(&self, event: &XfsRepairEventV1) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    fn healthy_quorum() -> MockQuorumGate {
        MockQuorumGate::always(Ok(QuorumSafetyStatus {
            quorum_healthy: true,
            primary_off_node: true,
            detail: "quorum healthy and primary elsewhere".to_string(),
        }))
    }

    #[test]
    fn detect_xfs_corruption_line_matches_real_kernel_signatures() {
        let meta = detect_xfs_corruption_line(
            "[12345.678901] XFS (nvme0n1p1): Metadata corruption detected at xfs_btree_check_block+0x42/0x90",
        )
        .expect("should match metadata corruption");
        assert_eq!(meta.device, "nvme0n1p1");
        assert_eq!(meta.signature, XfsCorruptionSignature::MetadataCorruption);

        let spaced_ts = detect_xfs_corruption_line(
            "[ 123.456] XFS (nvme0n1p1): Metadata corruption detected at xfs_btree_check_block+0x42/0x90",
        )
        .expect("should match dmesg spaced timestamp");
        assert_eq!(spaced_ts.device, "nvme0n1p1");

        let prio_ts = detect_xfs_corruption_line(
            "<3>[12.34] XFS (dm-0): Metadata corruption detected at xfs_btree_check_block",
        )
        .expect("should match kmsg priority + timestamp");
        assert_eq!(prio_ts.device, "dm-0");

        let dinode = detect_xfs_corruption_line(
            "kernel: XFS (dm-3): Metadata corruption detected at xfs_dinode_verify+0x120/0x200",
        )
        .expect("should match dinode verify");
        assert_eq!(dinode.device, "dm-3");
        assert_eq!(dinode.signature, XfsCorruptionSignature::DinodeVerify);

        let syslog_sdb = detect_xfs_corruption_line(
            "kernel: XFS (sdb1): Log I/O Error (0x1) detected at xlog_ioend_work",
        )
        .expect("should match kernel: prefix");
        assert_eq!(syslog_sdb.device, "sdb1");
        assert_eq!(syslog_sdb.signature, XfsCorruptionSignature::LogError);

        let imap = detect_xfs_corruption_line(
            "XFS (NVMe0n1p2): xfs_imap_to_bp: xfs_trans_read_buf() returned error -117.",
        )
        .expect("should match xfs_imap_to_bp");
        assert_eq!(imap.device, "NVMe0n1p2");
        assert_eq!(imap.signature, XfsCorruptionSignature::DinodeVerify);

        let inode_buf = detect_xfs_corruption_line("XFS (sda1): xfs_inode_buf_verify: bad magic")
            .expect("should match xfs_inode_buf_verify");
        assert_eq!(inode_buf.device, "sda1");
        assert_eq!(inode_buf.signature, XfsCorruptionSignature::DinodeVerify);

        let shutdown = detect_xfs_corruption_line(
            "XFS (nvme1n1p1): Filesystem has been shut down due to log error (0x2)",
        )
        .expect("should match forced shutdown");
        assert_eq!(shutdown.signature, XfsCorruptionSignature::ForcedShutdown);

        let force_shutdown =
            detect_xfs_corruption_line("XFS (dm-7): xfs_force_shutdown(dm-7,0x8) called")
                .expect("should match xfs_force_shutdown");
        assert_eq!(
            force_shutdown.signature,
            XfsCorruptionSignature::ForcedShutdown
        );

        let log_err = detect_xfs_corruption_line(
            "XFS (nvme0n1p1): Log I/O Error (0x1) detected at xlog_ioend_work",
        )
        .expect("should match log error");
        assert_eq!(log_err.signature, XfsCorruptionSignature::LogError);

        let in_mem = detect_xfs_corruption_line(
            "XFS (nvme0n1p1): Corruption of in-memory data (0x8) detected",
        )
        .expect("should match in-memory corruption");
        assert_eq!(in_mem.signature, XfsCorruptionSignature::MetadataCorruption);

        let internal = detect_xfs_corruption_line(
            "XFS (nvme0n1p1): Internal error xfs_trans_cancel at line 1044",
        )
        .expect("should match internal error");
        assert_eq!(
            internal.signature,
            XfsCorruptionSignature::MetadataCorruption
        );
    }

    #[test]
    fn detect_xfs_corruption_line_rejects_spoofed_midline_xfs_messages() {
        assert!(
            detect_xfs_corruption_line(
                "[ 123.456] process 'tmp/XFS (nvme0n1p1): Metadata corruption detected' started"
            )
            .is_none()
        );
        assert!(
            detect_xfs_corruption_line(
                "kernel: audit: comm=\"XFS (nvme0n1p1): xfs_dinode_verify\" pid=999"
            )
            .is_none()
        );
        assert!(
            detect_xfs_corruption_line(
                "systemd[1]: Started XFS (nvme0n1p1): Metadata corruption detected"
            )
            .is_none()
        );
    }

    #[test]
    fn detect_xfs_corruption_line_ignores_benign_and_non_xfs_lines() {
        assert!(detect_xfs_corruption_line("XFS (nvme0n1p1): Ending clean mount").is_none());
        assert!(
            detect_xfs_corruption_line("XFS (nvme0n1p1): Mounting V5 Filesystem 1234-5678")
                .is_none()
        );
        assert!(
            detect_xfs_corruption_line("EXT4-fs (sda1): Metadata corruption detected").is_none()
        );
        assert!(detect_xfs_corruption_line("systemd[1]: Started journal service.").is_none());
    }

    #[test]
    fn detect_xfs_corruption_line_sanitises_and_bounds_snippet() {
        let long_tail = "a".repeat(MAX_CORRUPTION_SNIPPET_LEN + 200);
        let line = format!("XFS (nvme0n1p1): Metadata corruption detected\t{long_tail}");
        let detected = detect_xfs_corruption_line(&line).expect("should match");
        assert!(!detected.snippet.chars().any(|c| c.is_control()));
        assert_eq!(detected.snippet.chars().count(), MAX_CORRUPTION_SNIPPET_LEN);
    }

    #[test]
    fn xfs_repair_args_uses_explicit_argv() {
        assert_eq!(
            xfs_repair_args("/dev/nvme0n1p1", XfsRepairMode::DryRun),
            vec!["-n", "--", "/dev/nvme0n1p1"]
        );
        assert_eq!(
            xfs_repair_args("/dev/nvme0n1p1", XfsRepairMode::Repair),
            vec!["--", "/dev/nvme0n1p1"]
        );
        assert_eq!(
            xfs_repair_args("/dev/nvme0n1p1", XfsRepairMode::ZeroLog),
            vec!["-L", "--", "/dev/nvme0n1p1"]
        );
    }

    #[test]
    fn is_dirty_log_output_relies_strictly_on_exit_code_2() {
        assert!(is_dirty_log_output(Some(2), "", ""));
        assert!(!is_dirty_log_output(
            Some(1),
            "dirty log: valuable metadata changes in a log",
            "use the -L option"
        ));
        assert!(!is_dirty_log_output(None, "dirty log", "dirty log"));
        assert!(!is_dirty_log_output(Some(0), "dirty log", ""));
    }

    #[test]
    fn fails_closed_when_auto_repair_disabled() {
        let spec = sample_spec(false);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(0, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let executor = MockExecutor::with_responses(vec![]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            observer.clone(),
        );
        let event = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "dinode verify")
            .expect("returns skipped event");

        assert_eq!(event.outcome, XfsRepairOutcome::SkippedSafetyGate);
        assert!(drainer.drained_calls.lock().unwrap().is_empty());
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
        let metrics = orch.metrics();
        assert_eq!(metrics.corruption_detected_total, 1);
        assert_eq!(metrics.repairs_skipped_safety_gate_total, 1);
        assert_eq!(observer.events.lock().unwrap().len(), 1);
    }

    #[test]
    fn rejects_readonly_spec_before_any_side_effect() {
        let mut spec = sample_spec(true);
        spec.access = MountAccessMode::ReadOnly;
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(0, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let quorum = healthy_quorum();

        let orch = XfsSelfHealOrchestrator::new(
            quorum.clone(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            MockExecutor::with_responses(vec![]),
            RecordingObserver::default(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(
            err,
            XfsRepairError::ReadOnlySpecUnsupported {
                got: MountAccessMode::ReadOnly
            }
        ));
        assert_eq!(*quorum.calls.lock().unwrap(), 0);
        assert!(drainer.drained_calls.lock().unwrap().is_empty());
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn fails_closed_on_unhealthy_quorum_primary_on_node_and_gate_error() {
        let spec = sample_spec(true);
        let policy = sample_policy();

        for gate in [
            MockQuorumGate::always(Ok(QuorumSafetyStatus {
                quorum_healthy: false,
                primary_off_node: true,
                detail: "quorum degraded".to_string(),
            })),
            MockQuorumGate::always(Ok(QuorumSafetyStatus {
                quorum_healthy: true,
                primary_off_node: false,
                detail: "primary still on this node".to_string(),
            })),
            MockQuorumGate::always(Err(XfsRepairError::SafetyGate {
                detail: "timeout".to_string(),
            })),
        ] {
            let mount_table = MockMountTable::healthy(&spec);
            let drainer = MockDrainer::ok(0, 0);
            let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
            let executor = MockExecutor::with_responses(vec![]);
            let observer = RecordingObserver::default();

            let orch = XfsSelfHealOrchestrator::new(
                gate,
                drainer.clone(),
                mounter.clone(),
                mount_table,
                MockDeviceInspector::for_spec(&spec),
                executor,
                observer.clone(),
            );
            let event = orch
                .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
                .expect("returns skipped event");

            assert_eq!(event.outcome, XfsRepairOutcome::SkippedSafetyGate);
            assert!(drainer.drained_calls.lock().unwrap().is_empty());
            assert!(mounter.unmount_calls.lock().unwrap().is_empty());
            assert_eq!(orch.metrics().repairs_skipped_safety_gate_total, 1);
            assert_eq!(observer.events.lock().unwrap().len(), 1);
        }
    }

    #[test]
    fn rechecks_quorum_after_drain_and_aborts_before_unmount_if_unhealthy() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(2, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let quorum = MockQuorumGate::sequence(vec![
            Ok(QuorumSafetyStatus {
                quorum_healthy: true,
                primary_off_node: true,
                detail: "healthy pre-drain".to_string(),
            }),
            Ok(QuorumSafetyStatus {
                quorum_healthy: true,
                primary_off_node: false,
                detail: "primary moved onto this node during drain".to_string(),
            }),
        ]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            quorum.clone(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            MockExecutor::with_responses(vec![]),
            observer.clone(),
        );
        let event = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .expect("aborts cleanly before unmount");

        assert_eq!(event.outcome, XfsRepairOutcome::SkippedSafetyGate);
        assert!(event.details.contains("post-drain quorum"));
        assert_eq!(*quorum.calls.lock().unwrap(), 2);
        assert_eq!(drainer.drained_calls.lock().unwrap().len(), 1);
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 1);
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn fails_closed_and_resumes_when_holders_remain_after_drain() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(2, 1);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let executor = MockExecutor::with_responses(vec![]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            observer.clone(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "dinode")
            .unwrap_err();

        assert!(matches!(
            err,
            XfsRepairError::WorkloadsStillActive {
                remaining_holders: 1,
                ..
            }
        ));
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 1);
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
        assert_eq!(orch.metrics().repairs_skipped_safety_gate_total, 1);
    }

    #[test]
    fn unmount_failure_resumes_workloads_only_when_mount_verified_writable() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mut mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        mounter.unmount_err = Some(XfsMountError::UnmountCommandFailed {
            target: spec.host_mount_path.clone(),
            detail: "target is busy".to_string(),
        });
        let executor = MockExecutor::with_responses(vec![]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            observer.clone(),
        );
        let err = orch
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy::default(),
                "forced shutdown",
            )
            .unwrap_err();

        assert!(matches!(err, XfsRepairError::Mount(_)));
        assert_eq!(
            *mounter.unmount_calls.lock().unwrap(),
            vec![UnmountOptions {
                lazy: false,
                force: false
            }]
        );
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 1);
        assert_eq!(orch.metrics().repairs_failed_total, 1);
        assert_eq!(
            observer.events.lock().unwrap()[0].outcome,
            XfsRepairOutcome::Failed
        );
    }

    #[test]
    fn unmount_failure_with_mount_gone_and_remount_failure_never_resumes_workloads() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mut mounter = MockMountDriver::healthy(&spec, mount_table.clone()).with_mount_results(
            vec![Err(XfsMountError::MountCommandFailed {
                target: spec.host_mount_path.clone(),
                detail: "I/O error".to_string(),
            })],
        );
        mounter.unmount_err = Some(XfsMountError::UnmountCommandFailed {
            target: spec.host_mount_path.clone(),
            detail: "umount returned error after detaching mount".to_string(),
        });
        mounter.unmount_removes_entry_on_err = true;
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter,
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            MockExecutor::with_responses(vec![]),
            observer.clone(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "log error")
            .unwrap_err();

        assert!(matches!(err, XfsRepairError::RecoveryMountFailed { .. }));
        assert!(drainer.resumed_calls.lock().unwrap().is_empty());
        assert_eq!(
            observer.events.lock().unwrap()[0].outcome,
            XfsRepairOutcome::Failed
        );
        assert!(
            observer.events.lock().unwrap()[0]
                .details
                .contains("recovery mount failed")
        );
    }

    #[test]
    fn dirty_log_abort_with_failed_remount_never_resumes_workloads() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone()).with_mount_results(
            vec![Err(XfsMountError::MountCommandFailed {
                target: spec.host_mount_path.clone(),
                detail: "corrupted log prevents mount".to_string(),
            })],
        );
        let executor = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(2),
            stdout: "dirty log".to_string(),
            stderr: String::new(),
            dirty_log_detected: true,
        })]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter,
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            observer.clone(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "log error")
            .unwrap_err();

        assert!(matches!(err, XfsRepairError::RecoveryMountFailed { .. }));
        assert!(drainer.resumed_calls.lock().unwrap().is_empty());
        assert!(
            observer.events.lock().unwrap()[0]
                .details
                .contains("corrupted log prevents mount")
        );
    }

    #[test]
    fn concurrent_handle_corruption_rejects_second_caller_immediately() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let barrier = Arc::new(Barrier::new(2));
        let mut executor = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(0),
            stdout: "ok".to_string(),
            stderr: String::new(),
            dirty_log_detected: false,
        })]);
        executor.on_start = Some(barrier.clone());
        executor.delay = Duration::from_millis(120);

        let orch = Arc::new(XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter,
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            RecordingObserver::default(),
        ));

        let orch_bg = orch.clone();
        let spec_bg = spec.clone();
        let policy_bg = policy.clone();
        let repair_policy = XfsRepairPolicy {
            min_repair_interval: Duration::from_secs(600),
            ..XfsRepairPolicy::default()
        };
        let rp_bg = repair_policy.clone();

        let handle = thread::spawn(move || {
            orch_bg
                .handle_corruption(&spec_bg, &policy_bg, &rp_bg, "first")
                .unwrap()
        });

        // Wait until the first repair is actively inside run_repair.
        barrier.wait();

        let second = orch
            .handle_corruption(&spec, &policy, &repair_policy, "concurrent")
            .unwrap();
        assert_eq!(second.outcome, XfsRepairOutcome::SkippedSafetyGate);
        assert!(second.details.contains("in flight"));

        let first = handle.join().unwrap();
        assert_eq!(first.outcome, XfsRepairOutcome::Repaired);
        assert_eq!(drainer.drained_calls.lock().unwrap().len(), 1);
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn cooldown_starts_at_completion_not_before_repair() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let mut executor = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(0),
            stdout: "ok".to_string(),
            stderr: String::new(),
            dirty_log_detected: false,
        })]);
        // Repair duration (120ms) is longer than min_repair_interval (80ms).
        executor.delay = Duration::from_millis(120);

        let repair_policy = XfsRepairPolicy {
            min_repair_interval: Duration::from_millis(80),
            ..XfsRepairPolicy::default()
        };
        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer,
            mounter,
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            RecordingObserver::default(),
        );

        let first = orch
            .handle_corruption(&spec, &policy, &repair_policy, "first")
            .unwrap();
        assert_eq!(first.outcome, XfsRepairOutcome::Repaired);

        // Immediately after completion, cooldown must STILL be active even though
        // repair took 120ms > 80ms.
        let second = orch
            .handle_corruption(&spec, &policy, &repair_policy, "second")
            .unwrap();
        assert_eq!(second.outcome, XfsRepairOutcome::SkippedSafetyGate);
        assert!(second.details.contains("cooldown active"));
    }

    #[test]
    fn rejects_mismatched_mounted_device_before_draining() {
        let mut spec = sample_spec(true);
        spec.device_path = "/dev/sda1".to_string();
        let policy = sample_policy();

        // Mount table has sdb1 (8:17) mounted where spec expects sda1 (8:1).
        let mut wrong_entry = rw_entry(&spec);
        wrong_entry.major_minor = (8, 17);
        wrong_entry.mount_source = "/dev/sdb1".to_string();
        let mount_table = MockMountTable::with_entries(vec![wrong_entry]);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let dev_inspector = MockDeviceInspector {
            canonical: PathBuf::from("/dev/sda1"),
            major_minor: (8, 1),
        };

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            dev_inspector,
            MockExecutor::with_responses(vec![]),
            RecordingObserver::default(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(err, XfsRepairError::DeviceMismatch { .. }));
        assert!(drainer.drained_calls.lock().unwrap().is_empty());
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn rejects_when_same_device_remains_mounted_elsewhere_after_unmount() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mut secondary_mount = rw_entry(&spec);
        secondary_mount.mount_id = 11;
        secondary_mount.mount_point = "/var/lib/agent-resource/mounts/other-bind".to_string();

        let mount_table = MockMountTable::with_entries(vec![rw_entry(&spec), secondary_mount]);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let executor = MockExecutor::with_responses(vec![]);

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter,
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor.clone(),
            RecordingObserver::default(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(
            err,
            XfsRepairError::DeviceStillMounted {
                remaining_mounts: 1,
                ..
            }
        ));
        assert!(executor.modes_seen.lock().unwrap().is_empty());
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn rejects_mismatched_kernel_log_device_name() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let det = XfsCorruptionDetection {
            device: "sdb9".to_string(),
            signature: XfsCorruptionSignature::MetadataCorruption,
            snippet: "XFS (sdb9): Metadata corruption detected".to_string(),
        };

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            MockExecutor::with_responses(vec![]),
            RecordingObserver::default(),
        );
        let err = orch
            .handle_corruption_with_detection(
                &spec,
                &policy,
                &XfsRepairPolicy::default(),
                &det.snippet,
                Some(&det),
            )
            .unwrap_err();
        assert!(matches!(err, XfsRepairError::DeviceMismatch { .. }));
        assert!(drainer.drained_calls.lock().unwrap().is_empty());
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn timed_out_or_signaled_repair_never_remounts_or_resumes() {
        let spec = sample_spec(true);
        let policy = sample_policy();

        // Case 1: Timed out
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let executor = MockExecutor::with_responses(vec![Err(XfsRepairError::RepairTimedOut {
            device_path: spec.device_path.clone(),
            timeout_ms: 5000,
        })]);
        let observer = RecordingObserver::default();
        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            observer.clone(),
        );
        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(err, XfsRepairError::RepairTimedOut { .. }));
        assert_eq!(*mounter.mount_calls.lock().unwrap(), 0);
        assert!(drainer.resumed_calls.lock().unwrap().is_empty());
        assert_eq!(
            observer.events.lock().unwrap()[0].outcome,
            XfsRepairOutcome::Failed
        );

        // Case 2: Terminated by signal (exit_code == None)
        let mount_table2 = MockMountTable::healthy(&spec);
        let drainer2 = MockDrainer::ok(1, 0);
        let mounter2 = MockMountDriver::healthy(&spec, mount_table2.clone());
        let executor2 = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: None,
            stdout: String::new(),
            stderr: "killed".to_string(),
            dirty_log_detected: false,
        })]);
        let observer2 = RecordingObserver::default();
        let orch2 = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer2.clone(),
            mounter2.clone(),
            mount_table2,
            MockDeviceInspector::for_spec(&spec),
            executor2,
            observer2.clone(),
        );
        let err2 = orch2
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(err2, XfsRepairError::RepairInterrupted { .. }));
        assert_eq!(*mounter2.mount_calls.lock().unwrap(), 0);
        assert!(drainer2.resumed_calls.lock().unwrap().is_empty());
        assert_eq!(
            observer2.events.lock().unwrap()[0].outcome,
            XfsRepairOutcome::Failed
        );
    }

    #[test]
    fn cooldown_prevents_repeated_repair_loops() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let repair_policy = XfsRepairPolicy {
            min_repair_interval: Duration::from_secs(600),
            ..XfsRepairPolicy::default()
        };
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let executor = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(0),
            stdout: "done".to_string(),
            stderr: String::new(),
            dirty_log_detected: false,
        })]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer,
            mounter,
            mount_table,
            MockDeviceInspector::for_spec(&spec),
            executor,
            observer,
        );

        let first = orch
            .handle_corruption(&spec, &policy, &repair_policy, "first")
            .unwrap();
        assert_eq!(first.outcome, XfsRepairOutcome::Repaired);

        let second = orch
            .handle_corruption(&spec, &policy, &repair_policy, "second")
            .unwrap();
        assert_eq!(second.outcome, XfsRepairOutcome::SkippedSafetyGate);
        assert!(second.details.contains("cooldown active"));

        let metrics = orch.metrics();
        assert_eq!(metrics.corruption_detected_total, 2);
        assert_eq!(metrics.repairs_succeeded_total, 1);
        assert_eq!(metrics.repairs_skipped_safety_gate_total, 1);
    }

    #[test]
    fn happy_path_repairs_canonical_device_remounts_resumes_and_updates_metrics() {
        let mut spec = sample_spec(true);
        spec.device_path = "/dev/disk/by-id/nvme-test-vol".to_string();
        let policy = sample_policy();
        let mount_table = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(3, 0);
        let mounter = MockMountDriver::healthy(&spec, mount_table.clone());
        let dev_inspector = MockDeviceInspector {
            canonical: PathBuf::from("/dev/nvme0n1p1"),
            major_minor: (259, 1),
        };
        let executor = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(0),
            stdout: "Phase 7 - verify and correct link counts...".to_string(),
            stderr: String::new(),
            dirty_log_detected: false,
        })]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mount_table,
            dev_inspector,
            executor.clone(),
            observer.clone(),
        );

        let event = orch
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy::default(),
                "XFS (nvme0n1p1): Metadata corruption detected",
            )
            .expect("happy path succeeds");

        assert_eq!(event.schema_version, STORAGE_MOUNT_CONTRACT_VERSION);
        assert_eq!(event.outcome, XfsRepairOutcome::Repaired);
        assert_eq!(event.volume_id, spec.id);
        assert_eq!(
            *executor.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair]
        );
        assert_eq!(
            *executor.devices_seen.lock().unwrap(),
            vec!["/dev/nvme0n1p1".to_string()]
        );
        assert_eq!(
            *mounter.unmount_calls.lock().unwrap(),
            vec![UnmountOptions {
                lazy: false,
                force: false
            }]
        );
        assert_eq!(*mounter.mount_calls.lock().unwrap(), 1);
        assert_eq!(drainer.drained_calls.lock().unwrap().len(), 1);
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 1);

        let metrics = orch.metrics();
        assert_eq!(metrics.corruption_detected_total, 1);
        assert_eq!(metrics.repairs_succeeded_total, 1);
        assert_eq!(metrics.repairs_failed_total, 0);
        assert_eq!(metrics.repairs_skipped_safety_gate_total, 0);
        assert_eq!(observer.events.lock().unwrap().len(), 1);
    }

    #[test]
    fn dirty_log_tries_replay_before_zero_log_and_respects_policy() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let dirty_result = XfsRepairCommandResult {
            exit_code: Some(2),
            stdout: "The filesystem has valuable metadata changes in a log".to_string(),
            stderr: String::new(),
            dirty_log_detected: true,
        };

        // Case 1: allow_zero_log == false -> refused without -L.
        let mt1 = MockMountTable::healthy(&spec);
        let exec_refused = MockExecutor::with_responses(vec![Ok(dirty_result.clone())]);
        let orch_refused = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            MockDrainer::ok(1, 0),
            MockMountDriver::healthy(&spec, mt1.clone()),
            mt1,
            MockDeviceInspector::for_spec(&spec),
            exec_refused.clone(),
            RecordingObserver::default(),
        );
        let err = orch_refused
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: false,
                    ..XfsRepairPolicy::default()
                },
                "log error",
            )
            .unwrap_err();
        assert!(matches!(err, XfsRepairError::DirtyLogDisallowed { .. }));
        assert_eq!(
            *exec_refused.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair]
        );
        assert_eq!(orch_refused.metrics().repairs_failed_total, 1);

        // Case 2: allow_zero_log == true & log replay mount succeeds -> normal repair succeeds without -L.
        let mt2 = MockMountTable::healthy(&spec);
        let mounter2 = MockMountDriver::healthy(&spec, mt2.clone());
        let exec_replayed = MockExecutor::with_responses(vec![
            Ok(dirty_result.clone()),
            Ok(XfsRepairCommandResult {
                exit_code: Some(0),
                stdout: "repaired cleanly after replay".to_string(),
                stderr: String::new(),
                dirty_log_detected: false,
            }),
        ]);
        let orch_replayed = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            MockDrainer::ok(1, 0),
            mounter2.clone(),
            mt2,
            MockDeviceInspector::for_spec(&spec),
            exec_replayed.clone(),
            RecordingObserver::default(),
        );
        let event = orch_replayed
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: true,
                    ..XfsRepairPolicy::default()
                },
                "log error",
            )
            .expect("log replay succeeds without -L");
        assert_eq!(event.outcome, XfsRepairOutcome::Repaired);
        assert_eq!(
            *exec_replayed.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair, XfsRepairMode::Repair]
        );
        // 1 replay mount + 1 final remount = 2 mounts; 1 initial unmount + 1 replay unmount = 2 unmounts.
        assert_eq!(*mounter2.mount_calls.lock().unwrap(), 2);
        assert_eq!(mounter2.unmount_calls.lock().unwrap().len(), 2);

        // Case 3: allow_zero_log == true & kernel rejects corrupt filesystem on replay mount -> falls back to -L.
        let mt3 = MockMountTable::healthy(&spec);
        let mounter3 = MockMountDriver::healthy(&spec, mt3.clone()).with_mount_results(vec![
            Err(XfsMountError::MountRejectedCorrupt {
                target: spec.host_mount_path.clone(),
                exit_code: 32,
                detail: "mount: /var/lib/agent-resource/mounts/ws-1: can't read superblock: Structure needs cleaning.".to_string(),
            }),
            Ok(MountResult::Mounted(rw_entry(&spec))),
        ]);
        let exec_zero_log = MockExecutor::with_responses(vec![
            Ok(dirty_result),
            Ok(XfsRepairCommandResult {
                exit_code: Some(0),
                stdout: "repaired with -L".to_string(),
                stderr: String::new(),
                dirty_log_detected: false,
            }),
        ]);
        let orch_zero_log = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            MockDrainer::ok(1, 0),
            mounter3,
            mt3,
            MockDeviceInspector::for_spec(&spec),
            exec_zero_log.clone(),
            RecordingObserver::default(),
        );
        let event3 = orch_zero_log
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: true,
                    ..XfsRepairPolicy::default()
                },
                "log error",
            )
            .expect("zero log fallback succeeds");
        assert_eq!(event3.outcome, XfsRepairOutcome::Repaired);
        assert_eq!(
            *exec_zero_log.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair, XfsRepairMode::ZeroLog]
        );
        assert_eq!(orch_zero_log.metrics().repairs_succeeded_total, 1);
    }

    #[test]
    fn exit_code_1_printing_dirty_log_is_not_treated_as_dirty_log() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mt = MockMountTable::healthy(&spec);
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec, mt.clone());
        let exec = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(1),
            stdout: "dirty log: use the -L option".to_string(),
            stderr: String::new(),
            dirty_log_detected: is_dirty_log_output(Some(1), "dirty log: use the -L option", ""),
        })]);
        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
            mt,
            MockDeviceInspector::for_spec(&spec),
            exec.clone(),
            RecordingObserver::default(),
        );
        let err = orch
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: true,
                    ..XfsRepairPolicy::default()
                },
                "metadata",
            )
            .unwrap_err();
        assert!(matches!(
            err,
            XfsRepairError::RepairCommandFailed {
                exit_code: Some(1),
                ..
            }
        ));
        assert_eq!(
            *exec.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair]
        );
        // R2-M1: Exit code 1 mid-repair must NOT remount RW or resume workloads.
        assert_eq!(*mounter.mount_calls.lock().unwrap(), 0);
        assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 0);
    }

    #[test]
    fn r2_m1_exit_code_1_after_replay_and_after_zero_log_never_remounts_or_resumes() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let dirty_result = XfsRepairCommandResult {
            exit_code: Some(2),
            stdout: "ERROR: The filesystem has valuable metadata changes in a log".to_string(),
            stderr: String::new(),
            dirty_log_detected: true,
        };
        let exit1_result = XfsRepairCommandResult {
            exit_code: Some(1),
            stdout: String::new(),
            stderr: "fatal I/O error in phase 5".to_string(),
            dirty_log_detected: false,
        };

        // Case A: Exit code 1 on post-replay repair -> 1 replay mount only, 0 final remount, 0 resume.
        let mt_a = MockMountTable::healthy(&spec);
        let drainer_a = MockDrainer::ok(1, 0);
        let mounter_a = MockMountDriver::healthy(&spec, mt_a.clone());
        let exec_a =
            MockExecutor::with_responses(vec![Ok(dirty_result.clone()), Ok(exit1_result.clone())]);
        let orch_a = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer_a.clone(),
            mounter_a.clone(),
            mt_a,
            MockDeviceInspector::for_spec(&spec),
            exec_a.clone(),
            RecordingObserver::default(),
        );
        let err_a = orch_a
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: true,
                    ..XfsRepairPolicy::default()
                },
                "dirty log",
            )
            .unwrap_err();
        assert!(matches!(
            err_a,
            XfsRepairError::RepairCommandFailed {
                exit_code: Some(1),
                ..
            }
        ));
        assert_eq!(
            *exec_a.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair, XfsRepairMode::Repair]
        );
        // Only the 1 replay mount occurred; no post-failure remount and no workload resume.
        assert_eq!(*mounter_a.mount_calls.lock().unwrap(), 1);
        assert_eq!(drainer_a.resumed_calls.lock().unwrap().len(), 0);

        // Case B: Exit code 1 on ZeroLog (-L) -> 0 final remount, 0 resume.
        let mt_b = MockMountTable::healthy(&spec);
        let drainer_b = MockDrainer::ok(1, 0);
        let mounter_b =
            MockMountDriver::healthy(&spec, mt_b.clone()).with_mount_results(vec![Err(
                XfsMountError::MountRejectedCorrupt {
                    target: spec.host_mount_path.clone(),
                    exit_code: 32,
                    detail: "Structure needs cleaning".to_string(),
                },
            )]);
        let exec_b = MockExecutor::with_responses(vec![Ok(dirty_result), Ok(exit1_result)]);
        let orch_b = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer_b.clone(),
            mounter_b.clone(),
            mt_b,
            MockDeviceInspector::for_spec(&spec),
            exec_b.clone(),
            RecordingObserver::default(),
        );
        let err_b = orch_b
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: true,
                    ..XfsRepairPolicy::default()
                },
                "dirty log",
            )
            .unwrap_err();
        assert!(matches!(
            err_b,
            XfsRepairError::RepairCommandFailed {
                exit_code: Some(1),
                ..
            }
        ));
        assert_eq!(
            *exec_b.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair, XfsRepairMode::ZeroLog]
        );
        // Only the 1 failed replay mount attempt; no post-ZeroLog remount and no workload resume.
        assert_eq!(*mounter_b.mount_calls.lock().unwrap(), 1);
        assert_eq!(drainer_b.resumed_calls.lock().unwrap().len(), 0);

        // Case C: RepairInterrupted (e.g. try_wait error) -> 0 remount, 0 resume.
        let mt_c = MockMountTable::healthy(&spec);
        let drainer_c = MockDrainer::ok(1, 0);
        let mounter_c = MockMountDriver::healthy(&spec, mt_c.clone());
        let exec_c = MockExecutor::with_responses(vec![Err(XfsRepairError::RepairInterrupted {
            device_path: spec.device_path.clone(),
            detail: "failed waiting for xfs_repair: EINVAL".to_string(),
        })]);
        let orch_c = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer_c.clone(),
            mounter_c.clone(),
            mt_c,
            MockDeviceInspector::for_spec(&spec),
            exec_c,
            RecordingObserver::default(),
        );
        let err_c = orch_c
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(err_c, XfsRepairError::RepairInterrupted { .. }));
        assert_eq!(*mounter_c.mount_calls.lock().unwrap(), 0);
        assert_eq!(drainer_c.resumed_calls.lock().unwrap().len(), 0);

        // Case D: RepairSpawnFailed (never started writing) -> safely remounts & resumes.
        let mt_d = MockMountTable::healthy(&spec);
        let drainer_d = MockDrainer::ok(1, 0);
        let mounter_d = MockMountDriver::healthy(&spec, mt_d.clone());
        let exec_d = MockExecutor::with_responses(vec![Err(XfsRepairError::RepairSpawnFailed {
            device_path: spec.device_path.clone(),
            detail: "xfs_repair binary not found".to_string(),
        })]);
        let orch_d = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer_d.clone(),
            mounter_d.clone(),
            mt_d,
            MockDeviceInspector::for_spec(&spec),
            exec_d,
            RecordingObserver::default(),
        );
        let err_d = orch_d
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "metadata")
            .unwrap_err();
        assert!(matches!(err_d, XfsRepairError::RepairSpawnFailed { .. }));
        assert_eq!(*mounter_d.mount_calls.lock().unwrap(), 1);
        assert_eq!(drainer_d.resumed_calls.lock().unwrap().len(), 1);
    }

    #[test]
    fn r2_m2_non_kernel_replay_failures_never_run_zero_log() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let dirty_result = XfsRepairCommandResult {
            exit_code: Some(2),
            stdout: "ERROR: The filesystem has valuable metadata changes in a log".to_string(),
            stderr: String::new(),
            dirty_log_detected: true,
        };

        let non_kernel_errors = vec![
            XfsMountError::InvalidDevice {
                path: PathBuf::from(&spec.device_path),
                detail: "device vanished".to_string(),
            },
            XfsMountError::Io {
                path: PathBuf::from(&spec.host_mount_path),
                detail: "EIO reading mountinfo".to_string(),
            },
            XfsMountError::VerificationFailed {
                target: spec.host_mount_path.clone(),
                detail: "post-mount verification failed; rollback unmount succeeded".to_string(),
            },
            XfsMountError::MountSpawnFailed {
                target: spec.host_mount_path.clone(),
                detail: "EAGAIN spawning mount".to_string(),
            },
            XfsMountError::MountCommandFailed {
                target: spec.host_mount_path.clone(),
                detail: "mount: Cannot allocate memory (ENOMEM)".to_string(),
            },
            XfsMountError::MountCommandFailed {
                target: spec.host_mount_path.clone(),
                detail: "exit status signal: 9 (SIGKILL)".to_string(),
            },
        ];

        for mount_err in non_kernel_errors {
            let mt = MockMountTable::healthy(&spec);
            let drainer = MockDrainer::ok(1, 0);
            let mounter = MockMountDriver::healthy(&spec, mt.clone())
                .with_mount_results(vec![Err(mount_err)]);
            let exec = MockExecutor::with_responses(vec![Ok(dirty_result.clone())]);
            let orch = XfsSelfHealOrchestrator::new(
                healthy_quorum(),
                drainer.clone(),
                mounter.clone(),
                mt,
                MockDeviceInspector::for_spec(&spec),
                exec.clone(),
                RecordingObserver::default(),
            );
            let err = orch
                .handle_corruption(
                    &spec,
                    &policy,
                    &XfsRepairPolicy {
                        allow_zero_log: true,
                        ..XfsRepairPolicy::default()
                    },
                    "dirty log",
                )
                .unwrap_err();
            assert!(matches!(err, XfsRepairError::Mount(_)));
            // Must NEVER fall back to ZeroLog (-L) on non-kernel mount errors.
            assert_eq!(
                *exec.modes_seen.lock().unwrap(),
                vec![XfsRepairMode::Repair]
            );
            assert_eq!(drainer.resumed_calls.lock().unwrap().len(), 0);
        }
    }

    #[test]
    fn serde_structs_deny_unknown_fields() {
        let bad_detection = serde_json::json!({
            "device": "nvme0n1p1",
            "signature": "metadata_corruption",
            "snippet": "corruption",
            "extra": true
        });
        assert!(serde_json::from_value::<XfsCorruptionDetection>(bad_detection).is_err());

        let bad_metrics = serde_json::json!({
            "corruption_detected_total": 1,
            "repairs_succeeded_total": 0,
            "repairs_failed_total": 0,
            "repairs_skipped_safety_gate_total": 0,
            "unknown_field": 42
        });
        assert!(serde_json::from_value::<XfsRepairMetricsSnapshot>(bad_metrics).is_err());
    }

    #[test]
    fn resolve_repair_binary_enforces_absolute_paths() {
        let err = resolve_repair_binary(Some(Path::new("xfs_repair")), DEFAULT_XFS_REPAIR_BINARIES)
            .unwrap_err();
        assert!(err.contains("must be absolute"), "unexpected error: {err}");

        let ok = resolve_repair_binary(
            Some(Path::new("/usr/sbin/xfs_repair")),
            DEFAULT_XFS_REPAIR_BINARIES,
        )
        .expect("absolute override accepted");
        assert_eq!(ok, PathBuf::from("/usr/sbin/xfs_repair"));

        let missing =
            resolve_repair_binary(None, &["/nonexistent/agent-resource-xfs_repair"]).unwrap_err();
        assert!(
            missing.contains("no executable found"),
            "unexpected error: {missing}"
        );
    }

    #[test]
    fn blank_detected_reason_rejected_before_any_side_effect() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let mt = MockMountTable::healthy(&spec);
        let quorum = healthy_quorum();
        let drainer = MockDrainer::ok(0, 0);
        let mounter = MockMountDriver::healthy(&spec, mt.clone());
        let observer = RecordingObserver::default();
        let orch = XfsSelfHealOrchestrator::new(
            quorum.clone(),
            drainer.clone(),
            mounter.clone(),
            mt,
            MockDeviceInspector::for_spec(&spec),
            MockExecutor::with_responses(vec![]),
            observer.clone(),
        );

        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "   \t\n")
            .unwrap_err();
        assert!(matches!(err, XfsRepairError::Validation(_)));
        assert_eq!(*quorum.calls.lock().unwrap(), 0);
        assert!(drainer.drained_calls.lock().unwrap().is_empty());
        assert!(mounter.unmount_calls.lock().unwrap().is_empty());
        assert!(observer.events.lock().unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn run_repair_command_drains_over_2mib_without_sigpipe() {
        // Print > 2 MiB to stdout without failing on SIGPIPE, and exit 0.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("dd if=/dev/zero bs=65536 count=40 2>/dev/null | tr '\\0' 'A'");
        let result =
            run_repair_command_with_timeout(cmd, "/dev/nvme0n1p1", Duration::from_secs(15))
                .expect("verbose child must finish cleanly without SIGPIPE");
        assert_eq!(result.exit_code, Some(0));
        assert_eq!(result.stdout.len(), MAX_REPAIR_OUTPUT_BYTES as usize);
    }

    #[cfg(unix)]
    #[test]
    fn run_repair_command_with_timeout_kills_process_group_without_hanging() {
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c").arg("(sleep 30) & wait");
        let start = Instant::now();
        let err =
            run_repair_command_with_timeout(cmd, "/dev/nvme0n1p1", Duration::from_millis(200))
                .unwrap_err();
        assert!(matches!(err, XfsRepairError::RepairTimedOut { .. }));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "timeout hung for {:?}",
            start.elapsed()
        );
    }
}

use std::collections::HashMap;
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
    HostMountPolicy, HostXfsMountSpec, MountFilesystem, STORAGE_MOUNT_CONTRACT_VERSION,
    StorageMountValidationError, XfsRepairEventV1, XfsRepairOutcome,
};
use crate::xfs_mount::{MountResult, UnmountOptions, XfsMountDriver, XfsMountError};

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
    #[error("xfs_repair failed for {device_path:?} (exit={exit_code:?}): {detail}")]
    RepairCommandFailed {
        device_path: String,
        exit_code: Option<i32>,
        detail: String,
    },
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

/// Returns `true` if `xfs_repair` exit code and output indicate a dirty log blocking repair.
pub fn is_dirty_log_output(exit_code: Option<i32>, stdout: &str, stderr: &str) -> bool {
    if exit_code == Some(0) {
        return false;
    }
    if exit_code == Some(2) {
        return true;
    }
    let combined = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    combined.contains("valuable metadata changes in a log")
        || combined.contains("dirty log")
        || combined.contains("log needs to be replayed")
        || combined.contains("use the -l option")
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

fn run_repair_command_with_timeout(
    mut cmd: Command,
    device_path: &str,
    timeout: Duration,
) -> Result<XfsRepairCommandResult, XfsRepairError> {
    cmd.stdin(Stdio::null())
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
    let mut child = cmd
        .spawn()
        .map_err(|e| XfsRepairError::RepairCommandFailed {
            device_path: device_path.to_string(),
            exit_code: None,
            detail: e.to_string(),
        })?;
    let pid = child.id();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    let (out_tx, out_rx) = mpsc::channel();
    let (err_tx, err_rx) = mpsc::channel();

    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout_pipe {
            let _ = out.take(MAX_REPAIR_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        let _ = out_tx.send(buf);
    });
    thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut err) = stderr_pipe {
            let _ = err.take(MAX_REPAIR_OUTPUT_BYTES).read_to_end(&mut buf);
        }
        let _ = err_tx.send(buf);
    });

    let kill_group = |child: &mut std::process::Child| {
        #[cfg(unix)]
        if pid > 0 && pid <= i32::MAX as u32 {
            // Safety: negative pid targets the child's dedicated process group created above.
            unsafe {
                libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    };

    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    kill_group(&mut child);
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
                kill_group(&mut child);
                let drain_timeout = Duration::from_millis(250);
                let _ = out_rx.recv_timeout(drain_timeout);
                let _ = err_rx.recv_timeout(drain_timeout);
                return Err(XfsRepairError::RepairCommandFailed {
                    device_path: device_path.to_string(),
                    exit_code: None,
                    detail: e.to_string(),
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
                .map_err(|detail| XfsRepairError::RepairCommandFailed {
                    device_path: device_path.to_string(),
                    exit_code: None,
                    detail,
                })?;
        let args = xfs_repair_args(device_path, mode);
        let mut cmd = Command::new(binary);
        cmd.args(&args);
        run_repair_command_with_timeout(cmd, device_path, timeout)
    }
}

fn xfs_device_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"XFS \(([A-Za-z0-9._-]+)\):").expect("XFS device extraction regex must compile")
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
    let captures = xfs_device_regex().captures(line)?;
    let device = captures.get(1)?.as_str().to_string();

    let signature = if line.contains("xfs_dinode_verify")
        || line.contains("xfs_imap_to_bp")
        || line.contains("xfs_inode_buf_verify")
    {
        XfsCorruptionSignature::DinodeVerify
    } else if line.contains("Filesystem has been shut down due to log error")
        || line.contains("xfs_force_shutdown")
    {
        XfsCorruptionSignature::ForcedShutdown
    } else if line.contains("Log I/O Error") {
        XfsCorruptionSignature::LogError
    } else if line.contains("Metadata corruption detected")
        || line.contains("Corruption of in-memory data")
        || line.contains("Internal error xfs_")
    {
        XfsCorruptionSignature::MetadataCorruption
    } else {
        return None;
    };

    Some(XfsCorruptionDetection {
        device,
        signature,
        snippet: sanitise_snippet(line, MAX_CORRUPTION_SNIPPET_LEN),
    })
}

/// Stateful kernel XFS corruption detector with per-volume repair cooldown tracking.
#[derive(Debug)]
pub struct KernelCorruptionDetector {
    min_repair_interval: Duration,
    last_attempt: Mutex<HashMap<String, Instant>>,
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
            last_attempt: Mutex::new(HashMap::new()),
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

    /// Returns `true` if `volume_id` is outside its cooldown window at `now`.
    pub fn can_attempt_repair(&self, volume_id: &str, now: Instant) -> bool {
        let guard = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
        match guard.get(volume_id) {
            Some(prev) => now.saturating_duration_since(*prev) >= self.min_repair_interval,
            None => true,
        }
    }

    /// Records that a repair attempt began for `volume_id` at `now`.
    pub fn record_attempt(&self, volume_id: &str, now: Instant) {
        let mut guard = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(volume_id.to_string(), now);
    }

    /// Checks whether `volume_id` is outside `interval` and returns remaining cooldown if not.
    pub fn check_cooldown(
        &self,
        volume_id: &str,
        now: Instant,
        interval: Duration,
    ) -> Option<Duration> {
        let guard = self.last_attempt.lock().unwrap_or_else(|e| e.into_inner());
        let prev = guard.get(volume_id)?;
        let elapsed = now.saturating_duration_since(*prev);
        if elapsed < interval {
            Some(interval - elapsed)
        } else {
            None
        }
    }
}

/// Fail-closed end-to-end self-healing orchestrator for XFS corruption events.
pub struct XfsSelfHealOrchestrator<Q, D, M, E, O = NoopRepairEventObserver>
where
    Q: QuorumSafetyGate,
    D: WorkloadDrainer,
    M: XfsMountDriver,
    E: XfsRepairExecutor,
    O: RepairEventObserver,
{
    quorum_gate: Q,
    drainer: D,
    mount_driver: M,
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

impl<Q, D, M, E, O> XfsSelfHealOrchestrator<Q, D, M, E, O>
where
    Q: QuorumSafetyGate,
    D: WorkloadDrainer,
    M: XfsMountDriver,
    E: XfsRepairExecutor,
    O: RepairEventObserver,
{
    pub fn new(quorum_gate: Q, drainer: D, mount_driver: M, executor: E, observer: O) -> Self {
        Self {
            quorum_gate,
            drainer,
            mount_driver,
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

    /// Executes the fail-closed offline XFS self-healing state machine for a detected corruption.
    pub fn handle_corruption(
        &self,
        spec: &HostXfsMountSpec,
        policy: &HostMountPolicy,
        repair_policy: &XfsRepairPolicy,
        detected_reason: &str,
    ) -> Result<XfsRepairEventV1, XfsRepairError> {
        self.metrics
            .corruption_detected_total
            .fetch_add(1, Ordering::Relaxed);

        let started_at_rfc3339 = Utc::now().to_rfc3339();
        let started = Instant::now();
        let ctx = RepairEventContext {
            spec,
            policy,
            detected_reason,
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

        // 2. Validate spec against HostMountPolicy and ensure filesystem is XFS.
        spec.validate(policy)?;
        if spec.filesystem != MountFilesystem::Xfs {
            return Err(XfsRepairError::UnsupportedFilesystem {
                got: spec.filesystem,
            });
        }

        // 2b. Cooldown window to prevent repair storms on failing hardware.
        if let Some(remaining) =
            self.detector
                .check_cooldown(&spec.id, started, repair_policy.min_repair_interval)
        {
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

        // 3. Fail-closed quorum and primary-off-node gate.
        let gate_status = match self.quorum_gate.check_safe_for_offline_repair(
            &spec.id,
            &spec.device_path,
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

        // Record cooldown timestamp now that safety gates passed and we begin draining.
        self.detector.record_attempt(&spec.id, started);

        // 4. Drain node-local workloads before unmount.
        let drain_report = match self
            .drainer
            .drain_workloads(&spec.host_mount_path, repair_policy.drain_timeout)
        {
            Ok(report) => report,
            Err(err) => {
                let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                self.metrics
                    .repairs_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.emit_event(
                    &ctx,
                    XfsRepairOutcome::Failed,
                    format!("workload drain failed (best-effort resume invoked): {err}"),
                );
                return Err(err);
            }
        };

        if drain_report.remaining_holders > 0 {
            let _ = self.drainer.resume_workloads(&spec.host_mount_path);
            self.metrics
                .repairs_skipped_safety_gate_total
                .fetch_add(1, Ordering::Relaxed);
            let err = XfsRepairError::WorkloadsStillActive {
                mount_path: spec.host_mount_path.clone(),
                remaining_holders: drain_report.remaining_holders,
                detail: drain_report.detail.clone(),
            };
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

        // 5. Clean unmount only (never lazy or force unmount prior to xfs_repair).
        if let Err(err) = self.mount_driver.unmount_xfs(
            &spec.host_mount_path,
            policy,
            UnmountOptions {
                lazy: false,
                force: false,
            },
        ) {
            let _ = self.drainer.resume_workloads(&spec.host_mount_path);
            self.metrics
                .repairs_failed_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = self.emit_event(
                &ctx,
                XfsRepairOutcome::Failed,
                format!("clean unmount failed (best-effort resume invoked): {err}"),
            );
            return Err(XfsRepairError::Mount(err));
        }

        // 6. Execute xfs_repair (dry-run or standard, optional -L fallback when explicitly allowed).
        let (outcome, repair_detail) = if repair_policy.dry_run {
            let result = match self.executor.run_repair(
                &spec.device_path,
                XfsRepairMode::DryRun,
                repair_policy.repair_timeout,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let _ = self.mount_driver.mount_xfs(spec, policy);
                    let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                    self.metrics
                        .repairs_failed_total
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::Failed,
                        format!("dry-run xfs_repair failed: {err}"),
                    );
                    return Err(err);
                }
            };
            (
                XfsRepairOutcome::DryRun,
                format!(
                    "dry-run completed (exit={:?}, dirty_log={})",
                    result.exit_code, result.dirty_log_detected
                ),
            )
        } else {
            let first = match self.executor.run_repair(
                &spec.device_path,
                XfsRepairMode::Repair,
                repair_policy.repair_timeout,
            ) {
                Ok(res) => res,
                Err(err) => {
                    let _ = self.mount_driver.mount_xfs(spec, policy);
                    let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                    self.metrics
                        .repairs_failed_total
                        .fetch_add(1, Ordering::Relaxed);
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::Failed,
                        format!("xfs_repair failed: {err}"),
                    );
                    return Err(err);
                }
            };

            if first.is_success() {
                (
                    XfsRepairOutcome::Repaired,
                    "xfs_repair completed cleanly (exit=0)".to_string(),
                )
            } else if first.dirty_log_detected && !repair_policy.allow_zero_log {
                let _ = self.mount_driver.mount_xfs(spec, policy);
                let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                self.metrics
                    .repairs_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let detail = format_command_detail(&first);
                let _ = self.emit_event(
                    &ctx,
                    XfsRepairOutcome::Failed,
                    format!("dirty log detected and allow_zero_log=false: {detail}"),
                );
                return Err(XfsRepairError::DirtyLogDisallowed {
                    device_path: spec.device_path.clone(),
                    detail,
                });
            } else if first.dirty_log_detected && repair_policy.allow_zero_log {
                let retry = match self.executor.run_repair(
                    &spec.device_path,
                    XfsRepairMode::ZeroLog,
                    repair_policy.repair_timeout,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        let _ = self.mount_driver.mount_xfs(spec, policy);
                        let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                        self.metrics
                            .repairs_failed_total
                            .fetch_add(1, Ordering::Relaxed);
                        let _ = self.emit_event(
                            &ctx,
                            XfsRepairOutcome::Failed,
                            format!("xfs_repair -L failed: {err}"),
                        );
                        return Err(err);
                    }
                };
                if retry.is_success() {
                    (
                        XfsRepairOutcome::Repaired,
                        "xfs_repair -L completed cleanly after dirty log (exit=0)".to_string(),
                    )
                } else {
                    let _ = self.mount_driver.mount_xfs(spec, policy);
                    let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                    self.metrics
                        .repairs_failed_total
                        .fetch_add(1, Ordering::Relaxed);
                    let detail = format_command_detail(&retry);
                    let _ = self.emit_event(
                        &ctx,
                        XfsRepairOutcome::Failed,
                        format!("xfs_repair -L exited non-zero: {detail}"),
                    );
                    return Err(XfsRepairError::RepairCommandFailed {
                        device_path: spec.device_path.clone(),
                        exit_code: retry.exit_code,
                        detail,
                    });
                }
            } else {
                let _ = self.mount_driver.mount_xfs(spec, policy);
                let _ = self.drainer.resume_workloads(&spec.host_mount_path);
                self.metrics
                    .repairs_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let detail = format_command_detail(&first);
                let _ = self.emit_event(
                    &ctx,
                    XfsRepairOutcome::Failed,
                    format!("xfs_repair exited non-zero: {detail}"),
                );
                return Err(XfsRepairError::RepairCommandFailed {
                    device_path: spec.device_path.clone(),
                    exit_code: first.exit_code,
                    detail,
                });
            }
        };

        // 7. Remount and verify mount is healthy (!read_only).
        let mount_result = match self.mount_driver.mount_xfs(spec, policy) {
            Ok(res) => res,
            Err(err) => {
                self.metrics
                    .repairs_failed_total
                    .fetch_add(1, Ordering::Relaxed);
                let _ = self.emit_event(
                    &ctx,
                    XfsRepairOutcome::Failed,
                    format!("post-repair remount failed: {err}"),
                );
                return Err(XfsRepairError::Mount(err));
            }
        };

        let entry = match mount_result {
            MountResult::Mounted(e) | MountResult::AlreadyMounted(e) => e,
        };
        if entry.is_read_only() {
            self.metrics
                .repairs_failed_total
                .fetch_add(1, Ordering::Relaxed);
            let _ = self.emit_event(
                &ctx,
                XfsRepairOutcome::Failed,
                format!("post-repair mount {} is read-only", spec.host_mount_path),
            );
            return Err(XfsRepairError::RemountReadOnly {
                mount_path: spec.host_mount_path.clone(),
                device_path: spec.device_path.clone(),
            });
        }

        // 8. Resume node-local workloads.
        if let Err(err) = self.drainer.resume_workloads(&spec.host_mount_path) {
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

        // 9. Update metrics and emit final event.
        if outcome == XfsRepairOutcome::Repaired {
            self.metrics
                .repairs_succeeded_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.emit_event(&ctx, outcome, repair_detail)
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
    use crate::xfs_mount::MountInfoEntry;
    use std::sync::Arc;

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
        result: Result<QuorumSafetyStatus, XfsRepairError>,
    }

    impl QuorumSafetyGate for MockQuorumGate {
        fn check_safe_for_offline_repair(
            &self,
            _volume_id: &str,
            _device_path: &str,
            _mount_path: &str,
        ) -> Result<QuorumSafetyStatus, XfsRepairError> {
            self.result.clone()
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
    struct MockMountDriver {
        unmount_err: Option<XfsMountError>,
        mount_entry: MountInfoEntry,
        unmount_calls: Arc<Mutex<Vec<UnmountOptions>>>,
        mount_calls: Arc<Mutex<usize>>,
    }

    impl MockMountDriver {
        fn healthy(spec: &HostXfsMountSpec) -> Self {
            Self {
                unmount_err: None,
                mount_entry: rw_entry(spec),
                unmount_calls: Arc::new(Mutex::new(Vec::new())),
                mount_calls: Arc::new(Mutex::new(0)),
            }
        }
    }

    impl XfsMountDriver for MockMountDriver {
        fn mount_xfs(
            &self,
            _spec: &HostXfsMountSpec,
            _policy: &HostMountPolicy,
        ) -> Result<MountResult, XfsMountError> {
            *self.mount_calls.lock().unwrap() += 1;
            Ok(MountResult::Mounted(self.mount_entry.clone()))
        }

        fn unmount_xfs(
            &self,
            _mount_path: &str,
            _policy: &HostMountPolicy,
            options: UnmountOptions,
        ) -> Result<(), XfsMountError> {
            self.unmount_calls.lock().unwrap().push(options);
            if let Some(err) = &self.unmount_err {
                return Err(err.clone());
            }
            Ok(())
        }
    }

    #[derive(Clone)]
    struct MockExecutor {
        responses: Arc<Mutex<Vec<Result<XfsRepairCommandResult, XfsRepairError>>>>,
        modes_seen: Arc<Mutex<Vec<XfsRepairMode>>>,
    }

    impl MockExecutor {
        fn with_responses(responses: Vec<Result<XfsRepairCommandResult, XfsRepairError>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses)),
                modes_seen: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl XfsRepairExecutor for MockExecutor {
        fn run_repair(
            &self,
            _device_path: &str,
            mode: XfsRepairMode,
            _timeout: Duration,
        ) -> Result<XfsRepairCommandResult, XfsRepairError> {
            self.modes_seen.lock().unwrap().push(mode);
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
        MockQuorumGate {
            result: Ok(QuorumSafetyStatus {
                quorum_healthy: true,
                primary_off_node: true,
                detail: "quorum healthy and primary elsewhere".to_string(),
            }),
        }
    }

    #[test]
    fn detect_xfs_corruption_line_matches_real_kernel_signatures() {
        let meta = detect_xfs_corruption_line(
            "[12345.678901] XFS (nvme0n1p1): Metadata corruption detected at xfs_btree_check_block+0x42/0x90",
        )
        .expect("should match metadata corruption");
        assert_eq!(meta.device, "nvme0n1p1");
        assert_eq!(meta.signature, XfsCorruptionSignature::MetadataCorruption);

        let dinode = detect_xfs_corruption_line(
            "kernel: XFS (dm-3): Metadata corruption detected at xfs_dinode_verify+0x120/0x200",
        )
        .expect("should match dinode verify");
        assert_eq!(dinode.device, "dm-3");
        assert_eq!(dinode.signature, XfsCorruptionSignature::DinodeVerify);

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
        let line = format!("XFS (nvme0n1p1): Metadata corruption detected\t\n{long_tail}");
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
    fn fails_closed_when_auto_repair_disabled() {
        let spec = sample_spec(false);
        let policy = sample_policy();
        let drainer = MockDrainer::ok(0, 0);
        let mounter = MockMountDriver::healthy(&spec);
        let executor = MockExecutor::with_responses(vec![]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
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
    fn fails_closed_on_unhealthy_quorum_primary_on_node_and_gate_error() {
        let spec = sample_spec(true);
        let policy = sample_policy();

        for gate in [
            MockQuorumGate {
                result: Ok(QuorumSafetyStatus {
                    quorum_healthy: false,
                    primary_off_node: true,
                    detail: "quorum degraded".to_string(),
                }),
            },
            MockQuorumGate {
                result: Ok(QuorumSafetyStatus {
                    quorum_healthy: true,
                    primary_off_node: false,
                    detail: "primary still on this node".to_string(),
                }),
            },
            MockQuorumGate {
                result: Err(XfsRepairError::SafetyGate {
                    detail: "timeout".to_string(),
                }),
            },
        ] {
            let drainer = MockDrainer::ok(0, 0);
            let mounter = MockMountDriver::healthy(&spec);
            let executor = MockExecutor::with_responses(vec![]);
            let observer = RecordingObserver::default();

            let orch = XfsSelfHealOrchestrator::new(
                gate,
                drainer.clone(),
                mounter.clone(),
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
    fn fails_closed_and_resumes_when_holders_remain_after_drain() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let drainer = MockDrainer::ok(2, 1);
        let mounter = MockMountDriver::healthy(&spec);
        let executor = MockExecutor::with_responses(vec![]);
        let observer = RecordingObserver::default();

        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            drainer.clone(),
            mounter.clone(),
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
    fn unmount_failure_resumes_workloads_and_records_failure() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let drainer = MockDrainer::ok(1, 0);
        let mut mounter = MockMountDriver::healthy(&spec);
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
    fn cooldown_prevents_repeated_repair_loops() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let repair_policy = XfsRepairPolicy {
            min_repair_interval: Duration::from_secs(600),
            ..XfsRepairPolicy::default()
        };
        let drainer = MockDrainer::ok(1, 0);
        let mounter = MockMountDriver::healthy(&spec);
        let executor = MockExecutor::with_responses(vec![Ok(XfsRepairCommandResult {
            exit_code: Some(0),
            stdout: "done".to_string(),
            stderr: String::new(),
            dirty_log_detected: false,
        })]);
        let observer = RecordingObserver::default();

        let orch =
            XfsSelfHealOrchestrator::new(healthy_quorum(), drainer, mounter, executor, observer);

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
    fn happy_path_repairs_remounts_resumes_and_updates_metrics() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let drainer = MockDrainer::ok(3, 0);
        let mounter = MockMountDriver::healthy(&spec);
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
    fn dirty_log_zero_log_is_strictly_gated_by_policy() {
        let spec = sample_spec(true);
        let policy = sample_policy();
        let dirty_result = XfsRepairCommandResult {
            exit_code: Some(2),
            stdout: "The filesystem has valuable metadata changes in a log".to_string(),
            stderr: String::new(),
            dirty_log_detected: true,
        };

        // Case 1: allow_zero_log == false -> refused.
        let exec_refused = MockExecutor::with_responses(vec![Ok(dirty_result.clone())]);
        let orch_refused = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            MockDrainer::ok(1, 0),
            MockMountDriver::healthy(&spec),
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

        // Case 2: allow_zero_log == true -> retried with -L.
        let exec_allowed = MockExecutor::with_responses(vec![
            Ok(dirty_result),
            Ok(XfsRepairCommandResult {
                exit_code: Some(0),
                stdout: "repaired with -L".to_string(),
                stderr: String::new(),
                dirty_log_detected: false,
            }),
        ]);
        let orch_allowed = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            MockDrainer::ok(1, 0),
            MockMountDriver::healthy(&spec),
            exec_allowed.clone(),
            RecordingObserver::default(),
        );
        let event = orch_allowed
            .handle_corruption(
                &spec,
                &policy,
                &XfsRepairPolicy {
                    allow_zero_log: true,
                    ..XfsRepairPolicy::default()
                },
                "log error",
            )
            .expect("zero log allowed succeeds");
        assert_eq!(event.outcome, XfsRepairOutcome::Repaired);
        assert_eq!(
            *exec_allowed.modes_seen.lock().unwrap(),
            vec![XfsRepairMode::Repair, XfsRepairMode::ZeroLog]
        );
        assert_eq!(orch_allowed.metrics().repairs_succeeded_total, 1);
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
    fn emit_event_validates_against_policy_before_notifying_observer() {
        let spec = sample_spec(false);
        let policy = sample_policy();
        let observer = RecordingObserver::default();
        let orch = XfsSelfHealOrchestrator::new(
            healthy_quorum(),
            MockDrainer::ok(0, 0),
            MockMountDriver::healthy(&spec),
            MockExecutor::with_responses(vec![]),
            observer.clone(),
        );

        let err = orch
            .handle_corruption(&spec, &policy, &XfsRepairPolicy::default(), "   \t\n")
            .unwrap_err();
        assert!(matches!(err, XfsRepairError::Validation(_)));
        assert!(observer.events.lock().unwrap().is_empty());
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

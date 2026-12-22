use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cgroup::{Pressure, read_trim};
use crate::units::{format_size, parse_cgroup_value, parse_size};

pub const PAGE_SIZE_BYTES: u64 = 4096;

/// Default minimum free host RAM ratio (25%) preserved before and after an automatic raise.
pub const DEFAULT_AUTO_RAISE_MIN_FREE_RATIO: f64 = 0.25;
/// Default maximum host swap usage ratio (25%) allowed for automatic raises.
pub const DEFAULT_AUTO_RAISE_MAX_SWAP_USED_RATIO: f64 = 0.25;
/// Default maximum memory PSI `some avg10` (%) allowed for automatic raises.
pub const DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG10: f64 = 5.0;
/// Default maximum memory PSI `some avg60` (%) allowed for automatic raises.
pub const DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG60: f64 = 5.0;
/// Default maximum transient memory PSI `full avg10` (%) allowed for automatic raises.
pub const DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG10: f64 = 5.0;
/// Default maximum sustained memory PSI `full avg60` (%) allowed for automatic raises.
pub const DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG60: f64 = 1.0;
/// Default maximum single automatic step increase (8 GiB).
pub const DEFAULT_AUTO_RAISE_MAX_STEP_BYTES: u64 = 8 << 30;
/// Default maximum step multiplier relative to current limit (2x).
pub const DEFAULT_AUTO_RAISE_MAX_STEP_RATIO: f64 = 2.0;
/// Default maximum total memory reachable via automatic raises (32 GiB).
pub const DEFAULT_AUTO_RAISE_MAX_MEMORY_BYTES: u64 = 32 << 30;

/// Default soft-limit buffer ratio below `memory.max` (20%, so `memory.high` is 80% of `memory.max`).
pub const DEFAULT_SOFT_OVERHEAD_RATIO: f64 = 0.20;
/// Default minimum soft-limit throttle buffer (256 MiB).
pub const DEFAULT_SOFT_OVERHEAD_MIN_BYTES: u64 = 256 << 20;
/// Default maximum soft-limit throttle buffer (4 GiB).
pub const DEFAULT_SOFT_OVERHEAD_MAX_BYTES: u64 = 4 << 30;
/// Default minimum `memory.high` floor (256 MiB).
pub const DEFAULT_SOFT_OVERHEAD_MIN_HIGH_BYTES: u64 = 256 << 20;

/// Point-in-time snapshot of host RAM, swap, and memory PSI pressure.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct HostMemorySnapshot {
    #[serde(rename = "totalBytes")]
    pub total_bytes: u64,
    #[serde(rename = "availableBytes")]
    pub available_bytes: u64,
    #[serde(rename = "swapTotalBytes")]
    pub swap_total_bytes: u64,
    #[serde(rename = "swapFreeBytes")]
    pub swap_free_bytes: u64,
    #[serde(rename = "psiSome")]
    pub psi_some: Pressure,
    #[serde(rename = "psiFull")]
    pub psi_full: Pressure,
    #[serde(rename = "psiAvailable")]
    pub psi_available: bool,
}

impl HostMemorySnapshot {
    /// Reads `/proc/meminfo` and `/proc/pressure/memory` from custom paths (for tests or alternate roots).
    ///
    /// Returns an error if `/proc/meminfo` cannot be opened/read or contains malformed numeric
    /// fields (`MemTotal:`, `MemAvailable:`, `SwapTotal:`, `SwapFree:`).
    ///
    /// PSI is parsed strictly: `psi_available` is set to `true` only when `psi_path` opens and
    /// both `some` and `full` lines parse cleanly with finite `avg10` and `avg60` values.
    pub fn read_from_paths(meminfo_path: &Path, psi_path: &Path) -> Result<Self, String> {
        let mut snap = Self::default();
        let f = File::open(meminfo_path)
            .map_err(|e| format!("open {}: {e}", meminfo_path.display()))?;
        for line_res in BufReader::new(f).lines() {
            let line = line_res.map_err(|e| format!("read {}: {e}", meminfo_path.display()))?;
            let mut parts = line.split_whitespace();
            let Some(k) = parts.next() else {
                continue;
            };
            if matches!(
                k,
                "MemTotal:" | "MemAvailable:" | "SwapTotal:" | "SwapFree:"
            ) {
                let Some(v) = parts.next() else {
                    return Err(format!(
                        "missing value for {k} in {}",
                        meminfo_path.display()
                    ));
                };
                let n = v.parse::<u64>().map_err(|e| {
                    format!("invalid {k} value {v:?} in {}: {e}", meminfo_path.display())
                })?;
                let bytes = n << 10;
                match k {
                    "MemTotal:" => snap.total_bytes = bytes,
                    "MemAvailable:" => snap.available_bytes = bytes,
                    "SwapTotal:" => snap.swap_total_bytes = bytes,
                    "SwapFree:" => snap.swap_free_bytes = bytes,
                    _ => unreachable!(),
                }
            }
        }
        if let Some((some, full)) = parse_psi_strict(psi_path) {
            snap.psi_some = some;
            snap.psi_full = full;
            snap.psi_available = true;
        }
        Ok(snap)
    }

    /// Reads host memory and PSI from the local `/proc` filesystem.
    pub fn read_local() -> Result<Self, String> {
        Self::read_from_paths(
            Path::new("/proc/meminfo"),
            Path::new("/proc/pressure/memory"),
        )
    }

    /// Current ratio of available RAM to total RAM in `[0.0, 1.0]`.
    pub fn available_ratio(&self) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        (self.available_bytes as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
    }

    /// Projected ratio of available RAM after granting an additional `delta_bytes`.
    pub fn available_ratio_after(&self, delta_bytes: u64) -> f64 {
        if self.total_bytes == 0 {
            return 0.0;
        }
        let projected = self.available_bytes.saturating_sub(delta_bytes);
        (projected as f64 / self.total_bytes as f64).clamp(0.0, 1.0)
    }

    /// Current ratio of used swap to total swap in `[0.0, 1.0]`. Returns `0.0` if no swap is configured.
    pub fn swap_used_ratio(&self) -> f64 {
        if self.swap_total_bytes == 0 {
            return 0.0;
        }
        let used = self.swap_total_bytes.saturating_sub(self.swap_free_bytes);
        (used as f64 / self.swap_total_bytes as f64).clamp(0.0, 1.0)
    }
}

fn parse_psi_line_strict(parts: &[&str]) -> Option<Pressure> {
    if parts.len() < 3 {
        return None;
    }
    let mut p = Pressure::default();
    let mut saw_avg10 = false;
    let mut saw_avg60 = false;
    for kv in &parts[1..] {
        let (k, v) = kv.split_once('=')?;
        match k {
            "avg10" => {
                let val: f64 = v.parse().ok()?;
                if !val.is_finite() || val < 0.0 {
                    return None;
                }
                p.avg10 = val;
                saw_avg10 = true;
            }
            "avg60" => {
                let val: f64 = v.parse().ok()?;
                if !val.is_finite() || val < 0.0 {
                    return None;
                }
                p.avg60 = val;
                saw_avg60 = true;
            }
            "avg300" => {
                let val: f64 = v.parse().ok()?;
                if !val.is_finite() || val < 0.0 {
                    return None;
                }
                p.avg300 = val;
            }
            "total" => {
                p.total = v.parse().ok()?;
            }
            _ => return None,
        }
    }
    if saw_avg10 && saw_avg60 {
        Some(p)
    } else {
        None
    }
}

fn parse_psi_strict(path: &Path) -> Option<(Pressure, Pressure)> {
    let f = File::open(path).ok()?;
    let mut some: Option<Pressure> = None;
    let mut full: Option<Pressure> = None;
    for line_res in BufReader::new(f).lines() {
        let line = line_res.ok()?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        match parts[0] {
            "some" => {
                if some.is_some() {
                    return None;
                }
                some = Some(parse_psi_line_strict(&parts)?);
            }
            "full" => {
                if full.is_some() {
                    return None;
                }
                full = Some(parse_psi_line_strict(&parts)?);
            }
            _ => return None,
        }
    }
    Some((some?, full?))
}

/// Configurable policy governing automatic memory increases under low host pressure.
///
/// Every threshold has a documented default and environment variable override:
/// - `AUTO_RAISE_ENABLED` (default `true`)
/// - `AUTO_RAISE_MIN_FREE_RATIO` / `KEEP_FREE_RATIO` (default `0.25`)
/// - `AUTO_RAISE_MAX_SWAP_USED_RATIO` (default `0.25`)
/// - `AUTO_RAISE_MAX_PSI_SOME_AVG10` (default `5.0`)
/// - `AUTO_RAISE_MAX_PSI_SOME_AVG60` (default `5.0`)
/// - `AUTO_RAISE_MAX_PSI_FULL_AVG10` (default `5.0`)
/// - `AUTO_RAISE_MAX_PSI_FULL_AVG60` (default `1.0`)
/// - `AUTO_RAISE_MAX_STEP_BYTES` (default `8G`)
/// - `AUTO_RAISE_MAX_STEP_RATIO` (default `2.0`)
/// - `AUTO_RAISE_MAX_MEMORY_BYTES` (default `32G`)
/// - `AUTO_RAISE_REQUIRE_PSI` (default `true`)
#[derive(Debug, Clone, PartialEq)]
pub struct AutoRaisePolicy {
    pub enabled: bool,
    pub min_free_ratio: f64,
    pub max_swap_used_ratio: f64,
    pub max_psi_some_avg10: f64,
    pub max_psi_some_avg60: f64,
    pub max_psi_full_avg10: f64,
    pub max_psi_full_avg60: f64,
    pub max_step_bytes: u64,
    pub max_step_ratio: f64,
    pub max_auto_memory_bytes: u64,
    pub require_psi: bool,
}

impl Default for AutoRaisePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            min_free_ratio: DEFAULT_AUTO_RAISE_MIN_FREE_RATIO,
            max_swap_used_ratio: DEFAULT_AUTO_RAISE_MAX_SWAP_USED_RATIO,
            max_psi_some_avg10: DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG10,
            max_psi_some_avg60: DEFAULT_AUTO_RAISE_MAX_PSI_SOME_AVG60,
            max_psi_full_avg10: DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG10,
            max_psi_full_avg60: DEFAULT_AUTO_RAISE_MAX_PSI_FULL_AVG60,
            max_step_bytes: DEFAULT_AUTO_RAISE_MAX_STEP_BYTES,
            max_step_ratio: DEFAULT_AUTO_RAISE_MAX_STEP_RATIO,
            max_auto_memory_bytes: DEFAULT_AUTO_RAISE_MAX_MEMORY_BYTES,
            require_psi: true,
        }
    }
}

impl AutoRaisePolicy {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut p = Self::default();
        if let Some(v) = get("AUTO_RAISE_ENABLED").filter(|s| !s.trim().is_empty()) {
            p.enabled = parse_bool(&v, "AUTO_RAISE_ENABLED")?;
        }
        if let Some(v) = get("AUTO_RAISE_MIN_FREE_RATIO")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("KEEP_FREE_RATIO").filter(|s| !s.trim().is_empty()))
        {
            p.min_free_ratio = parse_ratio(&v, "AUTO_RAISE_MIN_FREE_RATIO", 0.05, 0.95)?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_SWAP_USED_RATIO").filter(|s| !s.trim().is_empty()) {
            p.max_swap_used_ratio = parse_ratio(&v, "AUTO_RAISE_MAX_SWAP_USED_RATIO", 0.0, 1.0)?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_PSI_SOME_AVG10").filter(|s| !s.trim().is_empty()) {
            p.max_psi_some_avg10 = parse_nonneg_f64(&v, "AUTO_RAISE_MAX_PSI_SOME_AVG10", 100.0)?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_PSI_SOME_AVG60").filter(|s| !s.trim().is_empty()) {
            p.max_psi_some_avg60 = parse_nonneg_f64(&v, "AUTO_RAISE_MAX_PSI_SOME_AVG60", 100.0)?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_PSI_FULL_AVG10").filter(|s| !s.trim().is_empty()) {
            p.max_psi_full_avg10 = parse_nonneg_f64(&v, "AUTO_RAISE_MAX_PSI_FULL_AVG10", 100.0)?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_PSI_FULL_AVG60").filter(|s| !s.trim().is_empty()) {
            p.max_psi_full_avg60 = parse_nonneg_f64(&v, "AUTO_RAISE_MAX_PSI_FULL_AVG60", 100.0)?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_STEP_BYTES").filter(|s| !s.trim().is_empty()) {
            p.max_step_bytes = parse_finite_bytes(&v, "AUTO_RAISE_MAX_STEP_BYTES")?;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_STEP_RATIO").filter(|s| !s.trim().is_empty()) {
            let r = parse_nonneg_f64(&v, "AUTO_RAISE_MAX_STEP_RATIO", 16.0)?;
            if r < 1.0 {
                return Err(format!("AUTO_RAISE_MAX_STEP_RATIO must be >= 1.0, got {r}"));
            }
            p.max_step_ratio = r;
        }
        if let Some(v) = get("AUTO_RAISE_MAX_MEMORY_BYTES").filter(|s| !s.trim().is_empty()) {
            p.max_auto_memory_bytes = parse_finite_bytes(&v, "AUTO_RAISE_MAX_MEMORY_BYTES")?;
        }
        if let Some(v) = get("AUTO_RAISE_REQUIRE_PSI").filter(|s| !s.trim().is_empty()) {
            p.require_psi = parse_bool(&v, "AUTO_RAISE_REQUIRE_PSI")?;
        }
        Ok(p)
    }

    /// Evaluates whether a memory raise from `current_limit_bytes` to `requested_bytes`
    /// may be granted automatically given the live host memory pressure snapshot.
    pub fn evaluate(
        &self,
        current_limit_bytes: u64,
        requested_bytes: u64,
        host: &HostMemorySnapshot,
    ) -> AutoRaiseDecision {
        if !self.enabled {
            return AutoRaiseDecision::Denied {
                code: "auto_raise_disabled",
                reason: "automatic memory raises are disabled by policy".to_string(),
            };
        }
        if requested_bytes == 0 {
            return AutoRaiseDecision::Denied {
                code: "invalid_request",
                reason: "requested memory must be greater than zero".to_string(),
            };
        }
        if requested_bytes > self.max_auto_memory_bytes {
            return AutoRaiseDecision::Denied {
                code: "above_auto_cap",
                reason: format!(
                    "requested {} exceeds automatic raise cap {}",
                    format_size(requested_bytes),
                    format_size(self.max_auto_memory_bytes)
                ),
            };
        }

        let delta_bytes = requested_bytes.saturating_sub(current_limit_bytes);
        if current_limit_bytes > 0 {
            let ratio_cap = ((current_limit_bytes as f64) * self.max_step_ratio).floor() as u64;
            let step_cap = current_limit_bytes.saturating_add(self.max_step_bytes);
            let max_next = ratio_cap.min(step_cap);
            if requested_bytes > max_next {
                return AutoRaiseDecision::Denied {
                    code: "step_too_large",
                    reason: format!(
                        "requested {} exceeds single automatic step limit {} from current {}",
                        format_size(requested_bytes),
                        format_size(max_next),
                        format_size(current_limit_bytes)
                    ),
                };
            }
        } else if requested_bytes > self.max_step_bytes {
            return AutoRaiseDecision::Denied {
                code: "step_too_large",
                reason: format!(
                    "requested {} exceeds single automatic step limit {}",
                    format_size(requested_bytes),
                    format_size(self.max_step_bytes)
                ),
            };
        }

        if host.total_bytes == 0 {
            return AutoRaiseDecision::Denied {
                code: "host_memory_unknown",
                reason: "host memory telemetry unavailable; failing closed to manual approval"
                    .to_string(),
            };
        }
        if self.require_psi && !host.psi_available {
            return AutoRaiseDecision::Denied {
                code: "host_psi_unavailable",
                reason: "host memory PSI telemetry unavailable; failing closed to manual approval"
                    .to_string(),
            };
        }

        let avail_ratio = host.available_ratio();
        if avail_ratio < self.min_free_ratio {
            return AutoRaiseDecision::Denied {
                code: "host_memory_pressure",
                reason: format!(
                    "host available RAM {:.1}% is below {:.1}% safety floor ({} / {})",
                    avail_ratio * 100.0,
                    self.min_free_ratio * 100.0,
                    format_size(host.available_bytes),
                    format_size(host.total_bytes)
                ),
            };
        }

        let projected_ratio = host.available_ratio_after(delta_bytes);
        if projected_ratio < self.min_free_ratio {
            return AutoRaiseDecision::Denied {
                code: "host_headroom_insufficient",
                reason: format!(
                    "granting +{} would drop host available RAM from {:.1}% to {:.1}% (below {:.1}% floor)",
                    format_size(delta_bytes),
                    avail_ratio * 100.0,
                    projected_ratio * 100.0,
                    self.min_free_ratio * 100.0
                ),
            };
        }

        let swap_used_ratio = host.swap_used_ratio();
        if host.swap_total_bytes > 0 && swap_used_ratio > self.max_swap_used_ratio {
            return AutoRaiseDecision::Denied {
                code: "host_swap_pressure",
                reason: format!(
                    "host swap usage {:.1}% exceeds {:.1}% auto-raise threshold",
                    swap_used_ratio * 100.0,
                    self.max_swap_used_ratio * 100.0
                ),
            };
        }

        // Guard against real host memory pressure without letting a brief 10s
        // reclaim blip (e.g. a single cgroup OOM/reclaim spike on an otherwise idle host)
        // spuriously block auto-raise: sustained `full avg60` stays strict (default 1.0%),
        // while transient `full avg10` uses a burst ceiling (default 5.0%).
        if host.psi_available
            && (host.psi_some.avg10 > self.max_psi_some_avg10
                || host.psi_some.avg60 > self.max_psi_some_avg60
                || host.psi_full.avg10 > self.max_psi_full_avg10
                || host.psi_full.avg60 > self.max_psi_full_avg60)
        {
            return AutoRaiseDecision::Denied {
                code: "host_psi_pressure",
                reason: format!(
                    "host memory PSI elevated (some10={:.2}%, some60={:.2}%, full10={:.2}%, full60={:.2}%)",
                    host.psi_some.avg10,
                    host.psi_some.avg60,
                    host.psi_full.avg10,
                    host.psi_full.avg60
                ),
            };
        }

        AutoRaiseDecision::Granted {
            delta_bytes,
            reason: format!(
                "low host memory pressure (avail {:.1}%, projected {:.1}%, swap {:.1}%, psi some10={:.2}% some60={:.2}% full10={:.2}% full60={:.2}%)",
                avail_ratio * 100.0,
                projected_ratio * 100.0,
                swap_used_ratio * 100.0,
                host.psi_some.avg10,
                host.psi_some.avg60,
                host.psi_full.avg10,
                host.psi_full.avg60
            ),
        }
    }
}

/// Outcome of evaluating an automatic memory raise request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoRaiseDecision {
    Granted { delta_bytes: u64, reason: String },
    Denied { code: &'static str, reason: String },
}

impl AutoRaiseDecision {
    pub fn is_granted(&self) -> bool {
        matches!(self, Self::Granted { .. })
    }
}

/// Computed pair of cgroup soft (`memory.high`) and hard (`memory.max`) limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftOverheadLimits {
    #[serde(rename = "memoryHighBytes")]
    pub memory_high: u64,
    #[serde(rename = "memoryMaxBytes")]
    pub memory_max: u64,
    #[serde(rename = "softOverheadBytes")]
    pub overhead_bytes: u64,
}

/// Configurable policy for maintaining a soft-limit throttling buffer (`memory.high < memory.max`).
///
/// Keeping `memory.high` below `memory.max` forces Linux cgroup v2 to reclaim and aggressively
/// throttle allocations before hitting the hard OOM boundary, giving the workload time to request
/// and receive a memory raise.
///
/// Environment variables:
/// - `SOFT_OVERHEAD_RATIO` (default `0.20`)
/// - `SOFT_OVERHEAD_MIN_BYTES` (default `256M`)
/// - `SOFT_OVERHEAD_MAX_BYTES` (default `4G`)
/// - `SOFT_OVERHEAD_MIN_HIGH_BYTES` (default `256M`)
#[derive(Debug, Clone, PartialEq)]
pub struct SoftOverheadPolicy {
    pub overhead_ratio: f64,
    pub min_overhead_bytes: u64,
    pub max_overhead_bytes: u64,
    pub min_high_bytes: u64,
}

impl Default for SoftOverheadPolicy {
    fn default() -> Self {
        Self {
            overhead_ratio: DEFAULT_SOFT_OVERHEAD_RATIO,
            min_overhead_bytes: DEFAULT_SOFT_OVERHEAD_MIN_BYTES,
            max_overhead_bytes: DEFAULT_SOFT_OVERHEAD_MAX_BYTES,
            min_high_bytes: DEFAULT_SOFT_OVERHEAD_MIN_HIGH_BYTES,
        }
    }
}

impl SoftOverheadPolicy {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut p = Self::default();
        if let Some(v) = get("SOFT_OVERHEAD_RATIO").filter(|s| !s.trim().is_empty()) {
            p.overhead_ratio = parse_ratio(&v, "SOFT_OVERHEAD_RATIO", 0.01, 0.50)?;
        }
        if let Some(v) = get("SOFT_OVERHEAD_MIN_BYTES").filter(|s| !s.trim().is_empty()) {
            p.min_overhead_bytes = parse_finite_bytes(&v, "SOFT_OVERHEAD_MIN_BYTES")?;
        }
        if let Some(v) = get("SOFT_OVERHEAD_MAX_BYTES").filter(|s| !s.trim().is_empty()) {
            p.max_overhead_bytes = parse_finite_bytes(&v, "SOFT_OVERHEAD_MAX_BYTES")?;
        }
        if let Some(v) = get("SOFT_OVERHEAD_MIN_HIGH_BYTES").filter(|s| !s.trim().is_empty()) {
            p.min_high_bytes = parse_finite_bytes(&v, "SOFT_OVERHEAD_MIN_HIGH_BYTES")?;
        }
        if p.max_overhead_bytes < p.min_overhead_bytes {
            return Err("SOFT_OVERHEAD_MAX_BYTES must be >= SOFT_OVERHEAD_MIN_BYTES".to_string());
        }
        Ok(p)
    }

    /// Computes `(memory.high, memory.max)` given a hard `memory.max` limit.
    pub fn for_max(&self, memory_max: u64) -> SoftOverheadLimits {
        if memory_max <= PAGE_SIZE_BYTES {
            return SoftOverheadLimits {
                memory_high: memory_max,
                memory_max,
                overhead_bytes: 0,
            };
        }
        let raw_buf = ((memory_max as f64) * self.overhead_ratio).round() as u64;
        let clamped_buf = raw_buf.clamp(self.min_overhead_bytes, self.max_overhead_bytes);
        let mut high = memory_max.saturating_sub(clamped_buf);
        if memory_max > self.min_high_bytes && high < self.min_high_bytes {
            high = self.min_high_bytes;
        }
        high = align_down_page(high);
        if high >= memory_max {
            high = align_down_page(memory_max.saturating_sub(PAGE_SIZE_BYTES));
        }
        if high == 0 {
            high = PAGE_SIZE_BYTES.min(memory_max.saturating_sub(PAGE_SIZE_BYTES));
        }
        SoftOverheadLimits {
            memory_high: high,
            memory_max,
            overhead_bytes: memory_max.saturating_sub(high),
        }
    }

    /// Computes `(memory.high, memory.max)` given a desired soft `memory.high` limit and a hard cap.
    pub fn for_high(&self, memory_high: u64, max_cap: u64) -> SoftOverheadLimits {
        let cap = if max_cap == 0 { u64::MAX } else { max_cap };
        let denom = (1.0 - self.overhead_ratio).max(0.05);
        let raw_buf = ((memory_high as f64) * self.overhead_ratio / denom).round() as u64;
        let buf = raw_buf.clamp(self.min_overhead_bytes, self.max_overhead_bytes);
        let target_max = memory_high.saturating_add(buf).min(cap);
        let aligned_high = align_down_page(memory_high);
        if target_max <= aligned_high || target_max.saturating_sub(aligned_high) < PAGE_SIZE_BYTES {
            return self.for_max(target_max);
        }
        SoftOverheadLimits {
            memory_high: aligned_high,
            memory_max: target_max,
            overhead_bytes: target_max.saturating_sub(aligned_high),
        }
    }

    /// Enforces a soft-overhead throttle buffer for any combination of optional `(memory_high, memory_max)`.
    ///
    /// - If only `memory_max` is provided, derives `memory_high < memory_max`.
    /// - If only `memory_high` is provided, derives `memory_max > memory_high` (clamped by `max_cap`).
    /// - If both are provided and `memory_high >= memory_max` (no throttle buffer), tightens `memory_high`
    ///   below `memory_max` using `for_max`.
    pub fn enforce_pair(
        &self,
        memory_high: Option<u64>,
        memory_max: Option<u64>,
        max_cap: u64,
    ) -> Option<SoftOverheadLimits> {
        let cap = if max_cap == 0 { u64::MAX } else { max_cap };
        match (memory_high, memory_max) {
            (None, None) => None,
            (None, Some(max)) => Some(self.for_max(max.min(cap))),
            (Some(high), None) => Some(self.for_high(high, cap)),
            (Some(high), Some(max)) => {
                let bounded_max = max.min(cap);
                let aligned_high = align_down_page(high);
                if aligned_high >= bounded_max
                    || bounded_max.saturating_sub(aligned_high) < PAGE_SIZE_BYTES
                {
                    Some(self.for_max(bounded_max))
                } else {
                    Some(SoftOverheadLimits {
                        memory_high: aligned_high,
                        memory_max: bounded_max,
                        overhead_bytes: bounded_max.saturating_sub(aligned_high),
                    })
                }
            }
        }
    }
}

/// Ensures a single cgroup directory with a finite `memory.max` has a meaningful `memory.high`
/// throttle buffer below `memory.max`.
///
/// Writes `<cgroup_dir>/memory.high` only when the current `memory.high` is unlimited (`max`)
/// or higher than the policy's target soft limit. Returns `Ok(Some(limits))` if updated.
pub fn enforce_cgroup_soft_limit(
    cgroup_dir: &Path,
    policy: &SoftOverheadPolicy,
) -> Result<Option<SoftOverheadLimits>, String> {
    let max_raw = match read_trim(&cgroup_dir.join("memory.max")) {
        Ok(s) => s,
        Err(_) => return Ok(None),
    };
    let max_bytes = match parse_cgroup_value(&max_raw) {
        Ok(b) if !b.inf && b.v > PAGE_SIZE_BYTES => b.v,
        _ => return Ok(None),
    };

    let target = policy.for_max(max_bytes);
    if target.overhead_bytes == 0 {
        return Ok(None);
    }

    let needs_write = !matches!(
        read_trim(&cgroup_dir.join("memory.high"))
            .ok()
            .and_then(|s| parse_cgroup_value(&s).ok()),
        Some(cur) if !cur.inf && cur.v <= target.memory_high && cur.v < max_bytes
    );

    if !needs_write {
        return Ok(None);
    }

    let high_path = cgroup_dir.join("memory.high");
    fs::write(&high_path, format!("{}\n", target.memory_high))
        .map_err(|e| format!("write {}: {e}", high_path.display()))?;
    Ok(Some(target))
}

/// Walks pod cgroups under `<cgroup_root>/<pods_slice>` (e.g. `kubepods.slice`) and enforces
/// `memory.high < memory.max` on every pod/container cgroup with a finite `memory.max`.
pub fn enforce_pod_cgroups_soft_limits(
    cgroup_root: &Path,
    pods_slice: &str,
    policy: &SoftOverheadPolicy,
) -> Vec<(PathBuf, SoftOverheadLimits)> {
    if pods_slice.trim().is_empty() {
        return Vec::new();
    }
    let top = cgroup_root.join(pods_slice);
    if !top.is_dir() {
        return Vec::new();
    }
    let mut updated = Vec::new();
    walk_pod_cgroups(&top, 0, 4, policy, &mut updated);
    updated
}

fn walk_pod_cgroups(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    policy: &SoftOverheadPolicy,
    updated: &mut Vec<(PathBuf, SoftOverheadLimits)>,
) {
    if depth > max_depth {
        return;
    }
    // Skip the top-level kubepods.slice and QoS class slices themselves; enforce on pod/container cgroups.
    if depth >= 1 {
        let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_qos_slice =
            name == "kubepods-burstable.slice" || name == "kubepods-besteffort.slice";
        if !is_qos_slice && let Ok(Some(lim)) = enforce_cgroup_soft_limit(dir, policy) {
            updated.push((dir.to_path_buf(), lim));
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        if entry.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
            walk_pod_cgroups(&entry.path(), depth + 1, max_depth, policy, updated);
        }
    }
}

fn align_down_page(bytes: u64) -> u64 {
    bytes & !(PAGE_SIZE_BYTES - 1)
}

fn parse_bool(raw: &str, name: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean {name}={raw:?}")),
    }
}

fn parse_ratio(raw: &str, name: &str, min: f64, max: f64) -> Result<f64, String> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid float {name}={raw:?}"))?;
    if !v.is_finite() || v < min || v > max {
        return Err(format!("{name} must be within [{min}, {max}], got {v}"));
    }
    Ok(v)
}

fn parse_nonneg_f64(raw: &str, name: &str, max: f64) -> Result<f64, String> {
    let v: f64 = raw
        .trim()
        .parse()
        .map_err(|_| format!("invalid float {name}={raw:?}"))?;
    if !v.is_finite() || v < 0.0 || v > max {
        return Err(format!("{name} must be within [0, {max}], got {v}"));
    }
    Ok(v)
}

fn parse_finite_bytes(raw: &str, name: &str) -> Result<u64, String> {
    let b = parse_size(raw).map_err(|e| format!("invalid {name} {raw:?}: {e}"))?;
    if b.inf {
        return Err(format!("{name} must be finite"));
    }
    Ok(b.v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    fn calm_host(total_gib: u64, avail_gib: u64) -> HostMemorySnapshot {
        HostMemorySnapshot {
            total_bytes: total_gib * GIB,
            available_bytes: avail_gib * GIB,
            swap_total_bytes: 16 * GIB,
            swap_free_bytes: 15 * GIB,
            psi_some: Pressure {
                avg10: 0.10,
                avg60: 0.05,
                avg300: 0.02,
                total: 1000,
            },
            psi_full: Pressure {
                avg10: 0.0,
                avg60: 0.0,
                avg300: 0.0,
                total: 0,
            },
            psi_available: true,
        }
    }

    #[test]
    fn auto_raise_grants_reasonable_step_under_low_host_pressure() {
        let policy = AutoRaisePolicy::default();
        let host = calm_host(256, 160); // 62.5% free

        // 4G -> 8G (2x, +4G <= 8G step, <= 32G cap, projected avail > 60%)
        let dec = policy.evaluate(4 * GIB, 8 * GIB, &host);
        assert!(dec.is_granted(), "expected granted, got {dec:?}");

        // 8G -> 16G (+8G step)
        let dec = policy.evaluate(8 * GIB, 16 * GIB, &host);
        assert!(dec.is_granted(), "expected granted, got {dec:?}");

        // 16G -> 24G (+8G step)
        let dec = policy.evaluate(16 * GIB, 24 * GIB, &host);
        assert!(dec.is_granted(), "expected granted, got {dec:?}");

        // 24G -> 32G (+8G step, right at auto cap)
        let dec = policy.evaluate(24 * GIB, 32 * GIB, &host);
        assert!(dec.is_granted(), "expected granted, got {dec:?}");
    }

    #[test]
    fn auto_raise_denies_when_host_mem_available_below_floor() {
        let policy = AutoRaisePolicy::default();
        // 20% available < 25% floor
        let host = calm_host(100, 20);
        let dec = policy.evaluate(4 * GIB, 8 * GIB, &host);
        assert!(matches!(
            dec,
            AutoRaiseDecision::Denied {
                code: "host_memory_pressure",
                ..
            }
        ));
    }

    #[test]
    fn auto_raise_denies_when_projected_headroom_crosses_25pct_floor() {
        let policy = AutoRaisePolicy::default();
        // 28% available on 100 GiB host = 28 GiB free; requesting +4 GiB leaves 24% < 25% floor.
        let host = calm_host(100, 28);
        let dec = policy.evaluate(4 * GIB, 8 * GIB, &host);
        assert!(matches!(
            dec,
            AutoRaiseDecision::Denied {
                code: "host_headroom_insufficient",
                ..
            }
        ));
    }

    #[test]
    fn auto_raise_denies_when_swap_or_psi_elevated() {
        let policy = AutoRaisePolicy::default();

        // High swap usage (50% used > 25% max)
        let mut swap_host = calm_host(256, 160);
        swap_host.swap_free_bytes = 8 * GIB;
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &swap_host),
            AutoRaiseDecision::Denied {
                code: "host_swap_pressure",
                ..
            }
        ));

        // High PSI some avg10
        let mut psi_some_host = calm_host(256, 160);
        psi_some_host.psi_some.avg10 = 12.5;
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &psi_some_host),
            AutoRaiseDecision::Denied {
                code: "host_psi_pressure",
                ..
            }
        ));

        // Sustained high PSI full avg60
        let mut psi_full_sustained = calm_host(256, 160);
        psi_full_sustained.psi_full.avg60 = 1.5;
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &psi_full_sustained),
            AutoRaiseDecision::Denied {
                code: "host_psi_pressure",
                ..
            }
        ));

        // Severe acute PSI full avg10 burst (> 5.0%)
        let mut psi_full_burst = calm_host(256, 160);
        psi_full_burst.psi_full.avg10 = 6.0;
        psi_full_burst.psi_full.avg60 = 0.4;
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &psi_full_burst),
            AutoRaiseDecision::Denied {
                code: "host_psi_pressure",
                ..
            }
        ));
    }

    #[test]
    fn auto_raise_allows_brief_psi_full_avg10_spike_on_idle_host() {
        let policy = AutoRaisePolicy::default();
        // Mirrors a 256 GiB host with ~151.5 GiB free, 0.2% swap,
        // brief 10s spike full avg10=2.17 with low sustained avg60=0.36.
        let host = HostMemorySnapshot {
            total_bytes: 256 * GIB,
            available_bytes: 151 * GIB + 512 * MIB,
            swap_total_bytes: 16 * GIB,
            swap_free_bytes: 16 * GIB - 32 * MIB,
            psi_some: Pressure {
                avg10: 2.50,
                avg60: 0.45,
                avg300: 0.15,
                total: 5000,
            },
            psi_full: Pressure {
                avg10: 2.17,
                avg60: 0.36,
                avg300: 0.10,
                total: 2000,
            },
            psi_available: true,
        };

        let dec = policy.evaluate(4 * GIB, 8 * GIB, &host);
        assert!(dec.is_granted(), "expected granted, got {dec:?}");

        // Once sustained full avg60 crosses the 1.0% threshold, it must deny.
        let mut sustained = host;
        sustained.psi_full.avg60 = 1.25;
        let dec = policy.evaluate(4 * GIB, 8 * GIB, &sustained);
        assert!(matches!(
            dec,
            AutoRaiseDecision::Denied {
                code: "host_psi_pressure",
                ..
            }
        ));
    }

    #[test]
    fn auto_raise_fails_closed_when_telemetry_missing_or_step_exceeds_policy() {
        let policy = AutoRaisePolicy::default();
        let host = calm_host(256, 160);

        // Step too large: 4G -> 12G (> 2x ratio)
        assert!(matches!(
            policy.evaluate(4 * GIB, 12 * GIB, &host),
            AutoRaiseDecision::Denied {
                code: "step_too_large",
                ..
            }
        ));

        // Above auto cap: 32G -> 40G (> 32G cap)
        assert!(matches!(
            policy.evaluate(32 * GIB, 40 * GIB, &host),
            AutoRaiseDecision::Denied {
                code: "above_auto_cap",
                ..
            }
        ));

        // Missing host memory
        let empty = HostMemorySnapshot::default();
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &empty),
            AutoRaiseDecision::Denied {
                code: "host_memory_unknown",
                ..
            }
        ));

        // Missing PSI when required
        let mut no_psi = calm_host(256, 160);
        no_psi.psi_available = false;
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &no_psi),
            AutoRaiseDecision::Denied {
                code: "host_psi_unavailable",
                ..
            }
        ));
    }

    #[test]
    fn soft_overhead_computes_buffer_below_memory_max() {
        let policy = SoftOverheadPolicy::default();

        // 8 GiB max -> 20% = 1.6 GiB buffer -> high ~6.4 GiB
        let lim8 = policy.for_max(8 * GIB);
        assert!(lim8.memory_high < lim8.memory_max);
        assert_eq!(lim8.memory_max, 8 * GIB);
        assert!(lim8.overhead_bytes >= 1500 * MIB && lim8.overhead_bytes <= 1700 * MIB);
        assert_eq!(lim8.memory_high % PAGE_SIZE_BYTES, 0);

        // 24 GiB max -> 20% = 4.8 GiB clamped to 4 GiB max buffer -> high = 20 GiB
        let lim24 = policy.for_max(24 * GIB);
        assert_eq!(lim24.memory_max, 24 * GIB);
        assert_eq!(lim24.memory_high, 20 * GIB);
        assert_eq!(lim24.overhead_bytes, 4 * GIB);

        // 1 GiB max -> 20% = 204 MiB clamped up to 256 MiB min buffer -> high = 768 MiB
        let lim1 = policy.for_max(GIB);
        assert_eq!(lim1.memory_max, GIB);
        assert_eq!(lim1.memory_high, 768 * MIB);
        assert_eq!(lim1.overhead_bytes, 256 * MIB);
    }

    #[test]
    fn soft_overhead_for_high_and_enforce_pair() {
        let policy = SoftOverheadPolicy::default();

        // Only memory_high=8G given -> derives memory_max=10G (2G buffer)
        let pair = policy.enforce_pair(Some(8 * GIB), None, 64 * GIB).unwrap();
        assert_eq!(pair.memory_high, 8 * GIB);
        assert_eq!(pair.memory_max, 10 * GIB);
        assert_eq!(pair.overhead_bytes, 2 * GIB);

        // Equal memory_high and memory_max (no buffer) -> tightens memory_high below memory_max
        let tightened = policy
            .enforce_pair(Some(16 * GIB), Some(16 * GIB), 64 * GIB)
            .unwrap();
        assert_eq!(tightened.memory_max, 16 * GIB);
        assert!(tightened.memory_high < tightened.memory_max);
        assert!(tightened.overhead_bytes >= 3 * GIB);
    }

    #[test]
    fn host_snapshot_reads_meminfo_and_psi_files() {
        let dir = tempdir().unwrap();
        let meminfo = dir.path().join("meminfo");
        let psi = dir.path().join("memory");
        fs::write(
            &meminfo,
            "MemTotal:       104857600 kB\nMemAvailable:    62914560 kB\nSwapTotal:       16777216 kB\nSwapFree:        15728640 kB\n",
        )
        .unwrap();
        fs::write(
            &psi,
            "some avg10=0.45 avg60=0.30 avg300=0.15 total=42000\nfull avg10=0.05 avg60=0.02 avg300=0.01 total=1000\n",
        )
        .unwrap();

        let snap = HostMemorySnapshot::read_from_paths(&meminfo, &psi).unwrap();
        assert_eq!(snap.total_bytes, 100 * GIB);
        assert_eq!(snap.available_bytes, 60 * GIB);
        assert_eq!(snap.swap_total_bytes, 16 * GIB);
        assert_eq!(snap.swap_free_bytes, 15 * GIB);
        assert!(snap.psi_available);
        assert!((snap.psi_some.avg10 - 0.45).abs() < 1e-6);
        assert!((snap.psi_full.avg10 - 0.05).abs() < 1e-6);
    }

    #[test]
    fn host_snapshot_psi_fails_closed_when_empty_or_malformed() {
        let dir = tempdir().unwrap();
        let meminfo = dir.path().join("meminfo");
        fs::write(
            &meminfo,
            "MemTotal:       104857600 kB\nMemAvailable:    62914560 kB\nSwapTotal:       16777216 kB\nSwapFree:        15728640 kB\n",
        )
        .unwrap();
        let policy = AutoRaisePolicy::default();

        // Missing PSI file
        let missing_psi = dir.path().join("does-not-exist");
        let snap = HostMemorySnapshot::read_from_paths(&meminfo, &missing_psi).unwrap();
        assert!(!snap.psi_available);
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &snap),
            AutoRaiseDecision::Denied {
                code: "host_psi_unavailable",
                ..
            }
        ));

        // Empty PSI file
        let psi = dir.path().join("memory");
        fs::write(&psi, "").unwrap();
        let snap = HostMemorySnapshot::read_from_paths(&meminfo, &psi).unwrap();
        assert!(!snap.psi_available);
        assert!(matches!(
            policy.evaluate(4 * GIB, 8 * GIB, &snap),
            AutoRaiseDecision::Denied {
                code: "host_psi_unavailable",
                ..
            }
        ));

        // Missing `full` line
        fs::write(&psi, "some avg10=0.45 avg60=0.30 avg300=0.15 total=42000\n").unwrap();
        let snap = HostMemorySnapshot::read_from_paths(&meminfo, &psi).unwrap();
        assert!(!snap.psi_available);

        // Non-finite / unparseable avg10 or avg60
        for bad_psi in [
            "some avg10=NaN avg60=0.30 avg300=0.15 total=42000\nfull avg10=0.05 avg60=0.02 avg300=0.01 total=1000\n",
            "some avg10=0.45 avg60=inf avg300=0.15 total=42000\nfull avg10=0.05 avg60=0.02 avg300=0.01 total=1000\n",
            "some avg10=0.45 avg60=0.30 avg300=0.15 total=42000\nfull avg10=bad avg60=0.02 avg300=0.01 total=1000\n",
            "some avg10=0.45 total=42000\nfull avg10=0.05 avg60=0.02 total=1000\n",
        ] {
            fs::write(&psi, bad_psi).unwrap();
            let snap = HostMemorySnapshot::read_from_paths(&meminfo, &psi).unwrap();
            assert!(
                !snap.psi_available,
                "expected psi_available=false for {bad_psi:?}"
            );
            assert!(matches!(
                policy.evaluate(4 * GIB, 8 * GIB, &snap),
                AutoRaiseDecision::Denied {
                    code: "host_psi_unavailable",
                    ..
                }
            ));
        }
    }

    #[test]
    fn host_snapshot_errors_on_malformed_meminfo_swap() {
        let dir = tempdir().unwrap();
        let meminfo = dir.path().join("meminfo");
        let psi = dir.path().join("memory");
        fs::write(
            &psi,
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();

        fs::write(
            &meminfo,
            "MemTotal:       104857600 kB\nMemAvailable:    62914560 kB\nSwapTotal:       notanumber kB\nSwapFree:        15728640 kB\n",
        )
        .unwrap();
        let err = HostMemorySnapshot::read_from_paths(&meminfo, &psi).unwrap_err();
        assert!(err.contains("SwapTotal:"), "unexpected error: {err}");

        fs::write(
            &meminfo,
            "MemTotal:       104857600 kB\nMemAvailable:    62914560 kB\nSwapTotal:       16777216 kB\nSwapFree:        bad\n",
        )
        .unwrap();
        let err = HostMemorySnapshot::read_from_paths(&meminfo, &psi).unwrap_err();
        assert!(err.contains("SwapFree:"), "unexpected error: {err}");
    }

    #[test]
    fn enforce_pod_cgroups_writes_memory_high_below_memory_max() {
        let dir = tempdir().unwrap();
        let burstable = dir
            .path()
            .join("kubepods.slice")
            .join("kubepods-burstable.slice");
        let pod_dir = burstable.join("kubepods-burstable-pod123.slice");
        let container_dir = pod_dir.join("cri-containerd-abc.scope");
        fs::create_dir_all(&container_dir).unwrap();

        // Pod has finite memory.max = 8 GiB, memory.high = max (no throttle buffer)
        fs::write(pod_dir.join("memory.max"), format!("{}\n", 8 * GIB)).unwrap();
        fs::write(pod_dir.join("memory.high"), "max\n").unwrap();
        // Container has memory.max = 8 GiB, memory.high = 8 GiB (equal, no buffer)
        fs::write(container_dir.join("memory.max"), format!("{}\n", 8 * GIB)).unwrap();
        fs::write(container_dir.join("memory.high"), format!("{}\n", 8 * GIB)).unwrap();

        let policy = SoftOverheadPolicy::default();
        let updated = enforce_pod_cgroups_soft_limits(dir.path(), "kubepods.slice", &policy);
        assert_eq!(updated.len(), 2);

        let expected = policy.for_max(8 * GIB);
        let pod_high: u64 = read_trim(&pod_dir.join("memory.high"))
            .unwrap()
            .parse()
            .unwrap();
        let ctr_high: u64 = read_trim(&container_dir.join("memory.high"))
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(pod_high, expected.memory_high);
        assert_eq!(ctr_high, expected.memory_high);

        // Second pass is a no-op because memory.high is already set below memory.max.
        let updated_again = enforce_pod_cgroups_soft_limits(dir.path(), "kubepods.slice", &policy);
        assert!(updated_again.is_empty());
    }

    #[test]
    fn policies_parse_from_env() {
        let env = |k: &str| -> Option<String> {
            match k {
                "AUTO_RAISE_ENABLED" => Some("true".into()),
                "AUTO_RAISE_MIN_FREE_RATIO" => Some("0.30".into()),
                "AUTO_RAISE_MAX_SWAP_USED_RATIO" => Some("0.15".into()),
                "AUTO_RAISE_MAX_PSI_SOME_AVG10" => Some("3.5".into()),
                "AUTO_RAISE_MAX_PSI_FULL_AVG10" => Some("2.5".into()),
                "AUTO_RAISE_MAX_PSI_FULL_AVG60" => Some("0.75".into()),
                "AUTO_RAISE_MAX_STEP_BYTES" => Some("4G".into()),
                "AUTO_RAISE_MAX_STEP_RATIO" => Some("1.5".into()),
                "AUTO_RAISE_MAX_MEMORY_BYTES" => Some("24G".into()),
                "SOFT_OVERHEAD_RATIO" => Some("0.15".into()),
                "SOFT_OVERHEAD_MIN_BYTES" => Some("512M".into()),
                "SOFT_OVERHEAD_MAX_BYTES" => Some("2G".into()),
                _ => None,
            }
        };
        let auto = AutoRaisePolicy::from_env(env).unwrap();
        assert!(auto.enabled);
        assert!((auto.min_free_ratio - 0.30).abs() < 1e-9);
        assert!((auto.max_swap_used_ratio - 0.15).abs() < 1e-9);
        assert!((auto.max_psi_some_avg10 - 3.5).abs() < 1e-9);
        assert!((auto.max_psi_full_avg10 - 2.5).abs() < 1e-9);
        assert!((auto.max_psi_full_avg60 - 0.75).abs() < 1e-9);
        assert_eq!(auto.max_step_bytes, 4 * GIB);
        assert!((auto.max_step_ratio - 1.5).abs() < 1e-9);
        assert_eq!(auto.max_auto_memory_bytes, 24 * GIB);

        let soft = SoftOverheadPolicy::from_env(env).unwrap();
        assert!((soft.overhead_ratio - 0.15).abs() < 1e-9);
        assert_eq!(soft.min_overhead_bytes, 512 * MIB);
        assert_eq!(soft.max_overhead_bytes, 2 * GIB);
    }
}

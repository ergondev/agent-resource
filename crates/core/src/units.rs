use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Infinity is how systemd and the kernel spell "no limit" (cgroup "max").
pub const INFINITY: u64 = u64::MAX;

pub const USEC_PER_CORE: u64 = 1_000_000;
pub const DEFAULT_CPU_PERIOD: u64 = 100_000;
pub const MIN_CPU_WEIGHT: u64 = 1;
pub const DEFAULT_CPU_WEIGHT: u64 = 100;
pub const MAX_CPU_WEIGHT: u64 = 10_000;
pub const CPU_RESERVE_MIN: usize = 2;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UnitError {
    #[error("empty size")]
    EmptySize,
    #[error("invalid size {0:?}")]
    InvalidSize(String),
    #[error("invalid size unit in {0:?} (use K, M, G or T)")]
    InvalidSizeUnit(String),
    #[error("size {0:?} is too large")]
    SizeTooLarge(String),
    #[error("invalid cgroup value {0:?}")]
    InvalidCgroupValue(String),
    #[error("empty CPU quota")]
    EmptyCpuQuota,
    #[error("invalid CPU quota {0:?} (write it as a percentage, for example 1600% for 16 cores)")]
    InvalidCpuQuotaFormat(String),
    #[error("invalid CPU quota {0:?}")]
    InvalidCpuQuota(String),
    #[error("invalid CPU weight {0:?} (use {MIN_CPU_WEIGHT} to {MAX_CPU_WEIGHT})")]
    InvalidCpuWeight(String),
}

/// Bytes is a cgroup byte quantity where `inf` means "max" (unlimited).
/// It serialises to JSON `null` when unlimited so the UI never sees 2^64-1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bytes {
    pub v: u64,
    pub inf: bool,
}

impl Bytes {
    pub const fn finite(v: u64) -> Self {
        Self { v, inf: false }
    }

    pub const fn unlimited() -> Self {
        Self { v: 0, inf: true }
    }

    pub const fn raw(self) -> u64 {
        if self.inf { INFINITY } else { self.v }
    }
}

impl Serialize for Bytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if self.inf {
            serializer.serialize_none()
        } else {
            serializer.serialize_u64(self.v)
        }
    }
}

impl<'de> Deserialize<'de> for Bytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let opt = Option::<u64>::deserialize(deserializer)?;
        Ok(match opt {
            None => Self::unlimited(),
            Some(v) => Self::finite(v),
        })
    }
}

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.inf {
            f.write_str("infinity")
        } else {
            f.write_str(&format_size(self.v))
        }
    }
}

/// Parses the content of a cgroup memory file ("max" or a number).
pub fn parse_cgroup_value(s: &str) -> Result<Bytes, UnitError> {
    let s = s.trim();
    if s == "max" {
        return Ok(Bytes::unlimited());
    }
    let v: u64 = s
        .parse()
        .map_err(|_| UnitError::InvalidCgroupValue(s.to_string()))?;
    if v == INFINITY {
        return Ok(Bytes::unlimited());
    }
    Ok(Bytes::finite(v))
}

fn size_suffix_mult(suffix: &str) -> Option<u64> {
    match suffix {
        "" | "b" => Some(1),
        "k" | "kb" | "ki" | "kib" => Some(1 << 10),
        "m" | "mb" | "mi" | "mib" => Some(1 << 20),
        "g" | "gb" | "gi" | "gib" => Some(1 << 30),
        "t" | "tb" | "ti" | "tib" => Some(1 << 40),
        _ => None,
    }
}

/// Parses user input such as "16G", "512M", "1.5G", "1073741824", "infinity" or "max".
/// Suffixes are binary (1G = 1024^3), as in systemd.
pub fn parse_size(input: &str) -> Result<Bytes, UnitError> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(UnitError::EmptySize);
    }
    if matches!(s.as_str(), "infinity" | "max" | "unlimited") {
        return Ok(Bytes::unlimited());
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i] == b'.' || bytes[i].is_ascii_digit()) {
        i += 1;
    }
    let num = &s[..i];
    let suffix = s[i..].trim();
    if num.is_empty() {
        return Err(UnitError::InvalidSize(input.to_string()));
    }
    let mult =
        size_suffix_mult(suffix).ok_or_else(|| UnitError::InvalidSizeUnit(input.to_string()))?;
    if mult == 1 && !num.contains('.') {
        let v: u64 = num
            .parse()
            .map_err(|_| UnitError::InvalidSize(input.to_string()))?;
        if v == INFINITY {
            return Err(UnitError::SizeTooLarge(input.to_string()));
        }
        return Ok(Bytes::finite(v));
    }
    let f: f64 = num
        .parse()
        .map_err(|_| UnitError::InvalidSize(input.to_string()))?;
    if !f.is_finite() || f < 0.0 {
        return Err(UnitError::InvalidSize(input.to_string()));
    }
    let total = f * (mult as f64);
    if total >= (INFINITY as f64) {
        return Err(UnitError::SizeTooLarge(input.to_string()));
    }
    Ok(Bytes::finite(total.round() as u64))
}

/// Renders bytes using the largest binary unit that keeps it readable.
pub fn format_size(v: u64) -> String {
    const UNITS: &[(u64, &str)] = &[
        (1 << 40, "T"),
        (1 << 30, "G"),
        (1 << 20, "M"),
        (1 << 10, "K"),
    ];
    for &(n, suffix) in UNITS {
        if v >= n {
            let f = (v as f64) / (n as f64);
            if f == f.trunc() {
                return format!("{}{}", f as u64, suffix);
            }
            return format!("{f:.1}{suffix}");
        }
    }
    format!("{v}B")
}

/// Memory page size the kernel rounds cgroup limits to.
pub fn page_size() -> u64 {
    // SAFETY: sysconf(_SC_PAGESIZE) is thread-safe and has no memory safety preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as u64 } else { 4096 }
}

/// `parse_size` rounded up to the page size.
pub fn parse_limit(input: &str) -> Result<Bytes, UnitError> {
    let b = parse_size(input)?;
    if b.inf {
        return Ok(b);
    }
    Ok(Bytes::finite(align_page(b.v)))
}

pub fn align_page(v: u64) -> u64 {
    let ps = page_size();
    let r = v % ps;
    if r != 0 { v.saturating_add(ps - r) } else { v }
}

/// Compares two limits with page tolerance (both unlimited, or within one page).
pub fn same_limit(a: u64, b: u64) -> bool {
    if a == INFINITY || b == INFINITY {
        return a == b;
    }
    a.abs_diff(b) < page_size()
}

/// Number of cores kept free for the host: at least `min_reserve` and 25% of the cores,
/// capped below `cpus` so small hosts never reserve 100% of CPUs.
pub fn cpu_reserve_with_min(cpus: usize, min_reserve: usize) -> usize {
    if cpus == 0 {
        return 0;
    }
    cpus.div_ceil(4)
        .max(min_reserve)
        .min(cpus.saturating_sub(1))
}

/// Number of cores kept free for the host using [`CPU_RESERVE_MIN`].
pub fn cpu_reserve(cpus: usize) -> usize {
    cpu_reserve_with_min(cpus, CPU_RESERVE_MIN)
}

/// Parses cpu.max: "max 100000" or "1600000 100000".
/// Returns `(quota, period, finite)`.
pub fn parse_cpu_max(s: &str) -> (u64, u64, bool) {
    let mut parts = s.split_whitespace();
    let Some(first) = parts.next() else {
        return (0, DEFAULT_CPU_PERIOD, false);
    };
    let mut period = DEFAULT_CPU_PERIOD;
    if let Some(second) = parts.next()
        && let Ok(p) = second.parse::<u64>()
        && p > 0
    {
        period = p;
    }
    if first == "max" {
        return (0, period, false);
    }
    match first.parse::<u64>() {
        Ok(q) => (q, period, true),
        Err(_) => (0, period, false),
    }
}

pub fn quota_per_sec(quota: u64, period: u64) -> u64 {
    if period == 0 {
        return INFINITY;
    }
    quota.saturating_mul(USEC_PER_CORE) / period
}

pub fn cpu_cores(per_sec: u64) -> f64 {
    (per_sec as f64) / (USEC_PER_CORE as f64)
}

pub fn parse_cpu_quota(input: &str) -> Result<u64, UnitError> {
    let s = input.trim().to_ascii_lowercase();
    match s.as_str() {
        "infinity" | "max" | "none" | "unlimited" => return Ok(INFINITY),
        "" => return Err(UnitError::EmptyCpuQuota),
        _ => {}
    }
    let Some(num) = s.strip_suffix('%') else {
        return Err(UnitError::InvalidCpuQuotaFormat(input.to_string()));
    };
    let f: f64 = num
        .trim()
        .parse()
        .map_err(|_| UnitError::InvalidCpuQuota(input.to_string()))?;
    if !f.is_finite() || f <= 0.0 || f > 1e7 {
        return Err(UnitError::InvalidCpuQuota(input.to_string()));
    }
    Ok((f * 10_000.0).round() as u64)
}

pub fn format_cpu_quota(per_sec: u64) -> String {
    if per_sec == INFINITY {
        return "infinity".to_string();
    }
    if per_sec.is_multiple_of(10_000) {
        return format!("{}%", per_sec / 10_000);
    }
    let formatted = format!("{:.2}", (per_sec as f64) / 10_000.0);
    let trimmed = formatted.trim_end_matches('0').trim_end_matches('.');
    format!("{trimmed}%")
}

pub fn parse_cpu_weight(input: &str) -> Result<u64, UnitError> {
    let v: u64 = input
        .trim()
        .parse()
        .map_err(|_| UnitError::InvalidCpuWeight(input.to_string()))?;
    if !(MIN_CPU_WEIGHT..=MAX_CPU_WEIGHT).contains(&v) {
        return Err(UnitError::InvalidCpuWeight(input.to_string()));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_json_roundtrip() {
        let u = Bytes::unlimited();
        assert_eq!(serde_json::to_string(&u).unwrap(), "null");
        assert_eq!(serde_json::from_str::<Bytes>("null").unwrap(), u);
        assert_eq!(u.to_string(), "infinity");
        assert_eq!(u.raw(), INFINITY);

        let f = Bytes::finite(1 << 30);
        assert_eq!(serde_json::to_string(&f).unwrap(), "1073741824");
        assert_eq!(serde_json::from_str::<Bytes>("1073741824").unwrap(), f);
        assert_eq!(f.to_string(), "1G");
        assert_eq!(f.raw(), 1 << 30);
    }

    #[test]
    fn parse_size_cases() {
        assert_eq!(parse_size("16G").unwrap(), Bytes::finite(16 << 30));
        assert_eq!(parse_size("8Gi").unwrap(), Bytes::finite(8 << 30));
        assert_eq!(parse_size("512Mi").unwrap(), Bytes::finite(512 << 20));
        assert_eq!(parse_size("512MiB").unwrap(), Bytes::finite(512 << 20));
        assert_eq!(parse_size("1.5G").unwrap(), Bytes::finite(1536 * (1 << 20)));
        assert_eq!(parse_size("1024").unwrap(), Bytes::finite(1024));
        assert_eq!(parse_size("max").unwrap(), Bytes::unlimited());
        assert_eq!(parse_size("infinity").unwrap(), Bytes::unlimited());
        assert_eq!(parse_size("unlimited").unwrap(), Bytes::unlimited());
        assert!(parse_size("").is_err());
        assert!(parse_size("16X").is_err());
        assert!(parse_size("-1G").is_err());
    }

    #[test]
    fn format_size_cases() {
        assert_eq!(format_size(512), "512B");
        assert_eq!(format_size(1024), "1K");
        assert_eq!(format_size(1536), "1.5K");
        assert_eq!(format_size(2 << 30), "2G");
        assert_eq!(format_size(1 << 40), "1T");
    }

    #[test]
    fn parse_cgroup_value_cases() {
        assert_eq!(parse_cgroup_value("max\n").unwrap(), Bytes::unlimited());
        assert_eq!(
            parse_cgroup_value(&INFINITY.to_string()).unwrap(),
            Bytes::unlimited()
        );
        assert_eq!(parse_cgroup_value("4096").unwrap(), Bytes::finite(4096));
        assert!(parse_cgroup_value("bad").is_err());
    }

    #[test]
    fn limit_alignment_and_comparison() {
        let ps = page_size();
        assert_eq!(align_page(0), 0);
        assert_eq!(align_page(1), ps);
        assert_eq!(align_page(ps), ps);
        assert_eq!(align_page(ps + 1), ps * 2);
        assert!(same_limit(INFINITY, INFINITY));
        assert!(!same_limit(INFINITY, ps));
        assert!(same_limit(ps, ps + ps - 1));
        assert!(!same_limit(ps, ps * 2));
    }

    #[test]
    fn cpu_helpers() {
        assert_eq!(cpu_reserve(0), 0);
        assert_eq!(cpu_reserve(1), 0);
        assert_eq!(cpu_reserve(4), 2);
        assert_eq!(cpu_reserve(8), 2);
        assert_eq!(cpu_reserve(16), 4);
        assert_eq!(cpu_reserve(64), 16);
        assert_eq!(cpu_reserve(96), 24);
        assert_eq!(cpu_reserve(97), 25);
        assert_eq!(cpu_reserve_with_min(64, 16), 16);
        assert_eq!(cpu_reserve_with_min(8, 16), 7);

        assert_eq!(parse_cpu_max("max 100000"), (0, 100_000, false));
        assert_eq!(parse_cpu_max("1600000 100000"), (1_600_000, 100_000, true));
        assert_eq!(quota_per_sec(1_600_000, 100_000), 16_000_000);
        assert_eq!(cpu_cores(16_000_000), 16.0);

        assert_eq!(parse_cpu_quota("1600%").unwrap(), 16_000_000);
        assert_eq!(parse_cpu_quota("12.5%").unwrap(), 125_000);
        assert_eq!(parse_cpu_quota("infinity").unwrap(), INFINITY);
        assert!(parse_cpu_quota("16").is_err());
        assert_eq!(format_cpu_quota(16_000_000), "1600%");
        assert_eq!(format_cpu_quota(125_000), "12.5%");
        assert_eq!(format_cpu_quota(INFINITY), "infinity");
        assert_eq!(parse_cpu_weight("100").unwrap(), 100);
        assert!(parse_cpu_weight("0").is_err());
        assert!(parse_cpu_weight("10001").is_err());
    }
}

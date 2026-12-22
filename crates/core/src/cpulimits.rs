use std::collections::HashMap;
use std::sync::LazyLock;

use regex::Regex;

pub const CPU_QUOTA_MIN_PCT: i64 = 50;
pub const CPU_QUOTA_MAX_PCT: i64 = 6400;
pub const CPU_WEIGHT_MIN: i64 = 1;
pub const CPU_WEIGHT_MAX: i64 = 10_000;
pub const CPU_WEIGHT_DEFAULT: i64 = 100;
pub const CPU_QUOTA_STEP: i64 = 100;

static PCT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d+(?:\.\d+)?)%$").expect("valid pct regex"));
static CORES_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d+(?:\.\d+)?)\s*(?:cores?|c)$").expect("valid cores regex"));

/// Number of CPU cores reserved for the host OS (at least `min_reserve` and 25% of total,
/// capped below `total_cores`).
pub fn cpu_reserve_with_min(total_cores: i64, min_reserve: i64) -> i64 {
    if total_cores <= 0 {
        return 0;
    }
    crate::units::cpu_reserve_with_min(total_cores as usize, min_reserve.max(0) as usize) as i64
}

/// Number of CPU cores reserved for the host OS using [`crate::units::CPU_RESERVE_MIN`].
pub fn cpu_reserve(total_cores: i64) -> i64 {
    if total_cores <= 0 {
        return 0;
    }
    crate::units::cpu_reserve(total_cores as usize) as i64
}

/// CPU cores available for agent slices on a host with `total_cores`.
pub fn agents_cpu_cores(total_cores: i64) -> i64 {
    if total_cores <= 0 {
        return 0;
    }
    (total_cores - cpu_reserve(total_cores)).max(1)
}

/// Parses a systemd `CPUQuota` string (`"200%"`, `"2 cores"`, `"infinity"`, `""`) into percent (0 = infinity).
pub fn parse_cpu_quota_pct(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("infinity") || s.eq_ignore_ascii_case("none") {
        return Ok(0);
    }
    if let Some(caps) = PCT_RE.captures(s) {
        let val: f64 = caps[1]
            .parse()
            .map_err(|_| format!("invalid CPUQuota {raw:?}"))?;
        let pct = val.round() as i64;
        if pct <= 0 {
            return Err(format!("CPUQuota must be positive: {raw:?}"));
        }
        return Ok(pct);
    }
    if let Some(caps) = CORES_RE.captures(&s.to_ascii_lowercase()) {
        let val: f64 = caps[1]
            .parse()
            .map_err(|_| format!("invalid CPUQuota {raw:?}"))?;
        let pct = (val * 100.0).round() as i64;
        if pct <= 0 {
            return Err(format!("CPUQuota must be positive: {raw:?}"));
        }
        return Ok(pct);
    }
    if let Ok(n) = s.parse::<i64>() {
        if n <= 0 {
            return Err(format!("CPUQuota must be positive: {raw:?}"));
        }
        return Ok(n);
    }
    Err(format!("cannot parse CPUQuota {raw:?}"))
}

/// Parses a systemd `CPUWeight` string (`"100"`, `""`, `"default"`) into `[1, 10000]` (0 = default/unset).
pub fn parse_cpu_weight(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("default") || s.eq_ignore_ascii_case("none") {
        return Ok(0);
    }
    let n: i64 = s
        .parse()
        .map_err(|_| format!("cannot parse CPUWeight {raw:?}"))?;
    if !(CPU_WEIGHT_MIN..=CPU_WEIGHT_MAX).contains(&n) {
        return Err(format!(
            "CPUWeight {n} must be between {CPU_WEIGHT_MIN} and {CPU_WEIGHT_MAX}"
        ));
    }
    Ok(n)
}

/// Formats a CPUQuota percentage (`0` => `"infinity"`, `200` => `"200%"`).
pub fn format_cpu_quota(pct: i64) -> String {
    if pct <= 0 {
        "infinity".to_string()
    } else {
        format!("{pct}%")
    }
}

/// Converts a CPUQuota percentage to systemd's `CPUQuotaPerSecUSec` microseconds (u64::MAX = infinity).
pub fn format_cpu_quota_usec(pct: i64) -> u64 {
    if pct <= 0 {
        u64::MAX
    } else {
        (pct as u64).saturating_mul(10_000)
    }
}

/// Escapes a string for use in a systemd unit/slice name (matches `systemd-escape`).
pub fn systemd_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, b) in raw.bytes().enumerate() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.');
        if safe && !(i == 0 && b == b'.') {
            out.push(b as char);
        } else if b == b'/' {
            out.push('-');
        } else {
            out.push_str(&format!("\\x{b:02x}"));
        }
    }
    out
}

/// Builds a child slice name under `parent` (e.g. `agents-build.slice`).
pub fn build_slice_name(parent: &str, child: &str) -> String {
    let base = parent.strip_suffix(".slice").unwrap_or(parent);
    format!("{base}-{}.slice", systemd_escape(child))
}

/// Compares two systemd property values for semantic equality (handles memory sizes, CPUQuota, CPUWeight).
pub fn same_prop(prop: &str, a: &str, b: &str) -> bool {
    if a.trim() == b.trim() {
        return true;
    }
    match prop {
        "CPUQuota" => match (parse_cpu_quota_pct(a), parse_cpu_quota_pct(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        },
        "CPUWeight" => match (parse_cpu_weight(a), parse_cpu_weight(b)) {
            (Ok(x), Ok(y)) => x == y,
            _ => false,
        },
        "MemoryHigh" | "MemoryMax" | "MemorySwapMax" => {
            let norm = |s: &str| -> Option<u64> {
                let t = s.trim();
                if t.is_empty() || t.eq_ignore_ascii_case("infinity") {
                    return Some(u64::MAX);
                }
                crate::units::parse_size(t).ok().map(|b| b.raw())
            };
            match (norm(a), norm(b)) {
                (Some(x), Some(y)) => x == y,
                _ => false,
            }
        }
        _ => false,
    }
}

/// Returns true when every property in `want` matches `have`.
pub fn props_match(have: &HashMap<String, String>, want: &HashMap<String, String>) -> bool {
    want.iter()
        .all(|(k, v)| same_prop(k, have.get(k).map(String::as_str).unwrap_or(""), v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_quota_parsing_and_formatting() {
        assert_eq!(parse_cpu_quota_pct("200%").unwrap(), 200);
        assert_eq!(parse_cpu_quota_pct("2 cores").unwrap(), 200);
        assert_eq!(parse_cpu_quota_pct("infinity").unwrap(), 0);
        assert_eq!(parse_cpu_quota_pct("").unwrap(), 0);
        assert_eq!(format_cpu_quota(0), "infinity");
        assert_eq!(format_cpu_quota(400), "400%");
        assert_eq!(format_cpu_quota_usec(0), u64::MAX);
        assert_eq!(format_cpu_quota_usec(200), 2_000_000);
    }

    #[test]
    fn cpu_weight_parsing() {
        assert_eq!(parse_cpu_weight("100").unwrap(), 100);
        assert_eq!(parse_cpu_weight("default").unwrap(), 0);
        assert!(parse_cpu_weight("0").is_err());
        assert!(parse_cpu_weight("10001").is_err());
    }

    #[test]
    fn agents_cpu_cores_reserves_host_headroom() {
        assert_eq!(cpu_reserve(16), 4);
        assert_eq!(agents_cpu_cores(16), 12);
        assert_eq!(cpu_reserve(4), 2);
        assert_eq!(agents_cpu_cores(4), 2);
    }

    #[test]
    fn same_prop_handles_units() {
        assert!(same_prop("CPUQuota", "200%", "2 cores"));
        assert!(same_prop("CPUQuota", "", "infinity"));
        assert!(same_prop("MemoryHigh", "8G", "8589934592"));
    }
}

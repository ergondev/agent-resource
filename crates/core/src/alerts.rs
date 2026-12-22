use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cgroup::Unit;
use crate::units::format_size;

/// Host memory snapshot used by alert and warning evaluators.
#[derive(Debug, Clone, Copy, Default)]
pub struct HostMem {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub swap_total_bytes: u64,
    pub swap_free_bytes: u64,
}

/// Active resource pressure alert on a host or unit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub severity: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    pub message: String,
    pub since: DateTime<Utc>,
}

/// Thresholds for alert evaluation.
#[derive(Debug, Clone)]
pub struct AlertConfig {
    pub host_ram_warn_pct: f64,
    pub host_ram_crit_pct: f64,
    pub swap_warn_pct: f64,
    pub unit_high_warn_pct: f64,
    pub psi_some_warn: f64,
    pub psi_full_crit: f64,
    pub sustain: Duration,
}

impl Default for AlertConfig {
    fn default() -> Self {
        Self {
            host_ram_warn_pct: 80.0,
            host_ram_crit_pct: 90.0,
            swap_warn_pct: 50.0,
            unit_high_warn_pct: 85.0,
            psi_some_warn: 10.0,
            psi_full_crit: 5.0,
            sustain: Duration::from_secs(30),
        }
    }
}

/// Stateful alert evaluator that tracks when each condition first fired.
pub struct Evaluator {
    pub cfg: AlertConfig,
    first_seen: HashMap<String, DateTime<Utc>>,
}

impl Evaluator {
    pub fn new(cfg: AlertConfig) -> Self {
        Self {
            cfg,
            first_seen: HashMap::new(),
        }
    }

    /// Evaluates host memory and cgroup units and returns the active alerts.
    pub fn evaluate(&mut self, now: DateTime<Utc>, host: &HostMem, units: &[Unit]) -> Vec<Alert> {
        let mut active: Vec<(String, String, String, String)> = Vec::new();

        if host.total_bytes > 0 {
            let used = host.total_bytes.saturating_sub(host.available_bytes);
            let pct = (used as f64 / host.total_bytes as f64) * 100.0;
            if pct >= self.cfg.host_ram_crit_pct {
                active.push((
                    "host-ram-crit".to_string(),
                    "critical".to_string(),
                    String::new(),
                    format!(
                        "Host RAM at {pct:.0}% ({} available)",
                        format_size(host.available_bytes)
                    ),
                ));
            } else if pct >= self.cfg.host_ram_warn_pct {
                active.push((
                    "host-ram-warn".to_string(),
                    "warning".to_string(),
                    String::new(),
                    format!(
                        "Host RAM at {pct:.0}% ({} available)",
                        format_size(host.available_bytes)
                    ),
                ));
            }
        }

        if host.swap_total_bytes > 0 {
            let swap_used = host.swap_total_bytes.saturating_sub(host.swap_free_bytes);
            let pct = (swap_used as f64 / host.swap_total_bytes as f64) * 100.0;
            if pct >= self.cfg.swap_warn_pct {
                active.push((
                    "host-swap-warn".to_string(),
                    "warning".to_string(),
                    String::new(),
                    format!("Host swap at {pct:.0}% ({})", format_size(swap_used)),
                ));
            }
        }

        for u in units {
            let oom_kill = u.events.get("oom_kill").copied().unwrap_or(0);
            if let Some(msg) = limit_hit_text(u) {
                active.push((
                    format!("unit-hit:{}", u.name),
                    if oom_kill > 0 {
                        "critical".to_string()
                    } else {
                        "warning".to_string()
                    },
                    u.name.clone(),
                    msg,
                ));
            } else if !u.high.inf && u.high.v > 0 {
                let pct = (u.current as f64 / u.high.v as f64) * 100.0;
                if pct >= self.cfg.unit_high_warn_pct {
                    active.push((
                        format!("unit-high:{}", u.name),
                        "warning".to_string(),
                        u.name.clone(),
                        format!(
                            "{} at {pct:.0}% of MemoryHigh ({} / {})",
                            u.name,
                            format_size(u.current),
                            format_size(u.high.v)
                        ),
                    ));
                }
            }
            if u.pressure_full.avg10 >= self.cfg.psi_full_crit {
                active.push((
                    format!("unit-psi-full:{}", u.name),
                    "critical".to_string(),
                    u.name.clone(),
                    format!(
                        "{} memory PSI full avg10={:.1}%",
                        u.name, u.pressure_full.avg10
                    ),
                ));
            } else if u.pressure_some.avg10 >= self.cfg.psi_some_warn {
                active.push((
                    format!("unit-psi-some:{}", u.name),
                    "warning".to_string(),
                    u.name.clone(),
                    format!(
                        "{} memory PSI some avg10={:.1}%",
                        u.name, u.pressure_some.avg10
                    ),
                ));
            }
        }

        let active_ids: std::collections::HashSet<&str> =
            active.iter().map(|(id, _, _, _)| id.as_str()).collect();
        self.first_seen
            .retain(|k, _| active_ids.contains(k.as_str()));

        let mut out = Vec::new();
        for (id, severity, unit, message) in active {
            let since = *self.first_seen.entry(id.clone()).or_insert(now);
            out.push(Alert {
                id,
                severity,
                unit,
                message,
                since,
            });
        }
        out
    }
}

/// Returns a human-readable description when a unit has OOM kills or active memory throttling.
pub fn limit_hit_text(u: &Unit) -> Option<String> {
    let oom_kill = u.events.get("oom_kill").copied().unwrap_or(0);
    if oom_kill > 0 {
        return Some(format!("{} had {} OOM kill(s)", u.name, oom_kill));
    }
    if !u.max.inf && u.max.v > 0 && u.current >= u.max.v {
        return Some(format!(
            "{} hit MemoryMax ({})",
            u.name,
            format_size(u.max.v)
        ));
    }
    None
}

/// Returns a short pressure summary for a unit (`"oom"`, `"throttled"`, `"pressure"`, or `""`).
pub fn program_pressure(u: &Unit) -> &'static str {
    let oom_kill = u.events.get("oom_kill").copied().unwrap_or(0);
    let high_events = u.events.get("high").copied().unwrap_or(0);
    if oom_kill > 0 {
        "oom"
    } else if u.pressure_full.avg10 >= 5.0 || high_events > 0 {
        "throttled"
    } else if u.pressure_some.avg10 >= 10.0 {
        "pressure"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluator_detects_host_ram_pressure() {
        let mut ev = Evaluator::new(AlertConfig::default());
        let host = HostMem {
            total_bytes: 100 << 30,
            available_bytes: 5 << 30,
            ..Default::default()
        };
        let alerts = ev.evaluate(Utc::now(), &host, &[]);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].id, "host-ram-crit");
        assert_eq!(alerts[0].severity, "critical");
    }
}

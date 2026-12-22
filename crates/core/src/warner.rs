use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::alerts::HostMem;
use crate::cgroup::Unit;
use crate::units::format_size;

/// Configuration for the proactive agent resource warner.
#[derive(Debug, Clone)]
pub struct WarnConfig {
    pub unit_high_pct: f64,
    pub host_ram_pct: f64,
    pub cooldown: Duration,
    pub max_history: usize,
}

impl Default for WarnConfig {
    fn default() -> Self {
        Self {
            unit_high_pct: 80.0,
            host_ram_pct: 85.0,
            cooldown: Duration::from_secs(300),
            max_history: 200,
        }
    }
}

/// Emitted warning record (served on `/api/warnings` and delivered to panes/sessions).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Warning {
    pub time: DateTime<Utc>,
    pub unit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    pub trigger: String,
    pub message: String,
    #[serde(default)]
    pub delivered: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Evaluates cgroup pressure and rate-limits warning delivery per `(unit, trigger)`.
pub struct Warner {
    pub cfg: WarnConfig,
    last_sent: HashMap<String, DateTime<Utc>>,
    history: VecDeque<Warning>,
}

impl Warner {
    pub fn new(cfg: WarnConfig) -> Self {
        Self {
            cfg,
            last_sent: HashMap::new(),
            history: VecDeque::new(),
        }
    }

    pub fn evaluate(&mut self, now: DateTime<Utc>, host: &HostMem, units: &[Unit]) -> Vec<Warning> {
        let mut emitted = Vec::new();
        let host_pct = if host.total_bytes > 0 {
            let used = host.total_bytes.saturating_sub(host.available_bytes);
            (used as f64 / host.total_bytes as f64) * 100.0
        } else {
            0.0
        };

        for u in units {
            let oom_kill = u.events.get("oom_kill").copied().unwrap_or(0);
            if oom_kill > 0 {
                let msg = format!(
                    "[agent-resource] OOM kill detected in {} ({} kill(s)). Reduce memory usage before retrying.",
                    u.name, oom_kill
                );
                if let Some(w) = self.maybe_emit(now, &u.name, "oom_kill", msg) {
                    emitted.push(w);
                }
            } else if !u.high.inf && u.high.v > 0 {
                let pct = (u.current as f64 / u.high.v as f64) * 100.0;
                if pct >= self.cfg.unit_high_pct {
                    let msg = format!(
                        "[agent-resource] {} is at {pct:.0}% of MemoryHigh ({} / {}).",
                        u.name,
                        format_size(u.current),
                        format_size(u.high.v)
                    );
                    if let Some(w) = self.maybe_emit(now, &u.name, "memory_high", msg) {
                        emitted.push(w);
                    }
                }
            } else if host_pct >= self.cfg.host_ram_pct {
                let msg = format!(
                    "[agent-resource] Host RAM at {host_pct:.0}% ({} available).",
                    format_size(host.available_bytes)
                );
                if let Some(w) = self.maybe_emit(now, &u.name, "host_ram", msg) {
                    emitted.push(w);
                }
            }
        }
        emitted
    }

    fn maybe_emit(
        &mut self,
        now: DateTime<Utc>,
        unit: &str,
        trigger: &str,
        message: String,
    ) -> Option<Warning> {
        let key = format!("{unit}:{trigger}");
        if let Some(prev) = self.last_sent.get(&key)
            && (now - *prev).num_seconds() < self.cfg.cooldown.as_secs() as i64
        {
            return None;
        }
        self.last_sent.insert(key, now);
        let w = Warning {
            time: now,
            unit: unit.to_string(),
            display_name: String::new(),
            trigger: trigger.to_string(),
            message,
            delivered: true,
            error: String::new(),
        };
        self.record(w.clone());
        Some(w)
    }

    pub fn record(&mut self, w: Warning) {
        self.history.push_front(w);
        while self.history.len() > self.cfg.max_history {
            self.history.pop_back();
        }
    }

    pub fn recent(&self) -> Vec<Warning> {
        self.history.iter().cloned().collect()
    }
}

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const WINDOW_EVENTS: &[&str] = &["low", "high", "max", "oom", "oom_kill"];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventsWindow {
    #[serde(rename = "windowSeconds")]
    pub window_seconds: f64,
    pub partial: bool,
    pub reset: bool,
    pub events: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PressureWindow {
    #[serde(rename = "windowSeconds")]
    pub window_seconds: f64,
    pub partial: bool,
    pub reset: bool,
    #[serde(rename = "someUs")]
    pub some_us: u64,
    #[serde(rename = "fullUs")]
    pub full_us: u64,
}

#[derive(Debug, Clone)]
struct WindowSample {
    at: DateTime<Utc>,
    events: [u64; 5],
    some: u64,
    full: u64,
}

#[derive(Debug, Default)]
struct UnitWindow {
    samples: Vec<WindowSample>,
    reset: bool,
}

/// Input counters for a unit passed to `Windower::record`.
pub struct WindowInput<'a> {
    pub name: &'a str,
    pub events_local: &'a HashMap<String, u64>,
    pub pressure_some_total: u64,
    pub pressure_full_total: u64,
}

/// Keeps a ring of recent samples per unit and derives windowed deltas from it.
pub struct Windower {
    window: Duration,
    units: HashMap<String, UnitWindow>,
}

impl Windower {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            units: HashMap::new(),
        }
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    /// Adds one sample per unit and returns `(EventsWindow, PressureWindow)` for each.
    /// Units absent from `inputs` are forgotten.
    pub fn record(
        &mut self,
        now: DateTime<Utc>,
        inputs: &[WindowInput<'_>],
    ) -> Vec<(EventsWindow, PressureWindow)> {
        let mut seen = HashSet::with_capacity(inputs.len());
        let mut out = Vec::with_capacity(inputs.len());
        let window_chrono = chrono::Duration::from_std(self.window).unwrap_or_default();

        for inp in inputs {
            seen.insert(inp.name.to_string());
            let uw = self.units.entry(inp.name.to_string()).or_default();
            let mut events = [0u64; 5];
            for (idx, key) in WINDOW_EVENTS.iter().enumerate() {
                events[idx] = inp.events_local.get(*key).copied().unwrap_or(0);
            }
            let sample = WindowSample {
                at: now,
                events,
                some: inp.pressure_some_total,
                full: inp.pressure_full_total,
            };
            if let Some(last) = uw.samples.last()
                && (sample.some < last.some
                    || sample.full < last.full
                    || sample
                        .events
                        .iter()
                        .zip(last.events.iter())
                        .any(|(a, b)| a < b))
            {
                uw.samples.clear();
                uw.reset = true;
            }
            uw.samples.push(sample);

            let mut cut = 0;
            while cut + 1 < uw.samples.len() && (now - uw.samples[cut + 1].at) >= window_chrono {
                cut += 1;
            }
            if cut > 0 {
                uw.samples.drain(..cut);
            }
            if uw.reset && (now - uw.samples[0].at) >= window_chrono {
                uw.reset = false;
            }
            let base = &uw.samples[0];
            let cur = uw.samples.last().unwrap();
            let span = now - base.at;
            let partial = span < window_chrono;
            let secs = (span.num_nanoseconds().unwrap_or(0) as f64) / 1e9;
            let mut ev_map = BTreeMap::new();
            for (idx, key) in WINDOW_EVENTS.iter().enumerate() {
                ev_map.insert((*key).to_string(), cur.events[idx] - base.events[idx]);
            }
            let ew = EventsWindow {
                window_seconds: secs,
                partial,
                reset: uw.reset,
                events: ev_map,
            };
            let pw = PressureWindow {
                window_seconds: secs,
                partial,
                reset: uw.reset,
                some_us: cur.some - base.some,
                full_us: cur.full - base.full,
            };
            out.push((ew, pw));
        }

        self.units.retain(|k, _| seen.contains(k));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn window_deltas_and_reset() {
        let mut w = Windower::new(Duration::from_secs(60));
        let t0 = DateTime::parse_from_rfc3339("2026-12-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ev0 = HashMap::from([("high".into(), 10u64), ("oom".into(), 1)]);
        let res = w.record(
            t0,
            &[WindowInput {
                name: "a.scope",
                events_local: &ev0,
                pressure_some_total: 1000,
                pressure_full_total: 200,
            }],
        );
        assert!(res[0].0.partial);
        assert!(!res[0].0.reset);
        assert_eq!(res[0].0.events["high"], 0);
        assert_eq!(res[0].1.some_us, 0);

        let ev1 = HashMap::from([("high".into(), 15u64), ("oom".into(), 1)]);
        let res = w.record(
            t0 + chrono::Duration::seconds(60),
            &[WindowInput {
                name: "a.scope",
                events_local: &ev1,
                pressure_some_total: 3500,
                pressure_full_total: 500,
            }],
        );
        assert!(!res[0].0.partial);
        assert_eq!(res[0].0.events["high"], 5);
        assert_eq!(res[0].1.some_us, 2500);
        assert_eq!(res[0].1.full_us, 300);

        // Counter goes backwards -> reset
        let ev2 = HashMap::from([("high".into(), 2u64), ("oom".into(), 0)]);
        let res = w.record(
            t0 + chrono::Duration::seconds(70),
            &[WindowInput {
                name: "a.scope",
                events_local: &ev2,
                pressure_some_total: 100,
                pressure_full_total: 0,
            }],
        );
        assert!(res[0].0.reset);
        assert!(res[0].0.partial);
        assert_eq!(res[0].0.events["high"], 0);
    }
}

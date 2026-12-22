use std::collections::HashMap;
use std::time::SystemTime;

use crate::cgroup::Unit;
use crate::proctree::ProcNode;

/// Kernel `USER_HZ` that `/proc` stat times are counted in.
pub const CLK_TCK: u64 = 100;

#[derive(Debug, Clone, Copy)]
struct ProcPoint {
    start: u64,
    ticks: u64,
    at: SystemTime,
}

#[derive(Debug, Clone, Copy)]
struct CpuPoint {
    usec: u64,
    throttled: u64,
    at: SystemTime,
}

/// Derives CPU cores in use per unit from `cpu.stat` `usage_usec` between two samples.
#[derive(Debug, Default)]
pub struct CpuMeter {
    prev: HashMap<String, CpuPoint>,
    procs: HashMap<i32, ProcPoint>,
}

impl CpuMeter {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fills `cpu_cores` and `cpu_throttled_ratio` in place.
    pub fn units(&mut self, now: SystemTime, units: &mut [Unit]) {
        let mut next = HashMap::with_capacity(units.len());
        for u in units.iter_mut() {
            next.insert(
                u.name.clone(),
                CpuPoint {
                    usec: u.cpu_usage_usec,
                    throttled: u.cpu_throttled_usec,
                    at: now,
                },
            );
            let Some(p) = self.prev.get(&u.name) else {
                continue;
            };
            let Ok(dur) = now.duration_since(p.at) else {
                continue;
            };
            let dt = dur.as_secs_f64();
            if dt <= 0.0 {
                continue;
            }
            let cores = if u.cpu_usage_usec >= p.usec {
                (u.cpu_usage_usec - p.usec) as f64 / 1e6 / dt
            } else {
                0.0
            };
            u.cpu_cores = Some(cores);
            let ratio = if u.cpu_throttled_usec >= p.throttled {
                (u.cpu_throttled_usec - p.throttled) as f64 / 1e6 / dt
            } else {
                0.0
            };
            u.cpu_throttled_ratio = Some(ratio);
        }
        self.prev = next;
    }

    /// Fills `cpu_cores` and `subtree_cpu_cores` on every process in the units' trees.
    pub fn trees(&mut self, now: SystemTime, units: &mut [Unit]) {
        let mut next = HashMap::new();
        for u in units.iter_mut() {
            if let Some(ref mut tree) = u.tree {
                for r in &mut tree.roots {
                    walk_proc(now, r, &self.procs, &mut next);
                }
            }
        }
        self.procs = next;
    }

    /// Variant for node tree process trees where trees are held outside `Unit`.
    pub fn tree_roots(&mut self, now: SystemTime, roots: &mut [&mut [ProcNode]]) {
        let mut next = HashMap::new();
        for slice in roots.iter_mut() {
            for r in slice.iter_mut() {
                walk_proc(now, r, &self.procs, &mut next);
            }
        }
        self.procs = next;
    }
}

fn walk_proc(
    now: SystemTime,
    n: &mut ProcNode,
    prev: &HashMap<i32, ProcPoint>,
    next: &mut HashMap<i32, ProcPoint>,
) {
    next.insert(
        n.pid,
        ProcPoint {
            start: n.start_time,
            ticks: n.cpu_ticks,
            at: now,
        },
    );
    n.cpu_cores = 0.0;
    if let Some(p) = prev.get(&n.pid)
        && p.start == n.start_time
        && n.cpu_ticks >= p.ticks
        && let Ok(dur) = now.duration_since(p.at)
    {
        let dt = dur.as_secs_f64();
        if dt > 0.0 {
            n.cpu_cores = (n.cpu_ticks - p.ticks) as f64 / CLK_TCK as f64 / dt;
        }
    }
    n.subtree_cpu_cores = n.cpu_cores;
    for c in &mut n.children {
        walk_proc(now, c, prev, next);
        n.subtree_cpu_cores += c.subtree_cpu_cores;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn cpu_meter_units_rate() {
        let mut meter = CpuMeter::new();
        let t0 = UNIX_EPOCH + Duration::from_secs(100);
        let t1 = t0 + Duration::from_secs(2);

        let mut units = vec![Unit {
            name: "a.scope".into(),
            cpu_usage_usec: 1_000_000,
            cpu_throttled_usec: 500_000,
            ..Unit::default()
        }];
        meter.units(t0, &mut units);
        assert!(units[0].cpu_cores.is_none());

        units[0].cpu_usage_usec = 5_000_000;
        units[0].cpu_throttled_usec = 1_500_000;
        meter.units(t1, &mut units);
        assert!((units[0].cpu_cores.unwrap() - 2.0).abs() < 1e-9);
        assert!((units[0].cpu_throttled_ratio.unwrap() - 0.5).abs() < 1e-9);
    }
}

use std::collections::{HashMap, HashSet};
use std::time::SystemTime;

use crate::cpu::CLK_TCK;
use crate::nodetree::NodeCgroup;
use crate::proctree::{ProcNode, ProcTree};

pub const MAX_AGENT_UNITS: usize = 200;
pub const MAX_AGENT_GROUPS: usize = 250;
pub const MIN_UNIT_BYTES: u64 = 8 << 20;
pub const MAX_METRIC_UNITS: usize = 100;
pub const MIN_GROUP_RSS: u64 = 16 << 20;
pub const MIN_GROUP_CPU_CORES: f64 = 0.01;
pub const HOT_GROUP_CPU_CORES: f64 = 0.05;
pub const MAX_METRIC_GROUPS: usize = 250;

/// Sum of the processes of one program (`comm`) inside one cgroup.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcGroup {
    pub unit: String,
    pub agent_unit: String,
    pub program: String,
    pub rss: u64,
    pub cpu_sec: f64,
    pub cores: f64,
    pub procs: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProcId {
    pid: i32,
    start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct GroupKey {
    unit: String,
    program: String,
}

/// Keeps a monotonic CPU counter per process group.
#[derive(Debug, Default)]
pub struct ProcAccounting {
    seen: HashMap<ProcId, u64>,
    cum: HashMap<GroupKey, f64>,
    last: Option<SystemTime>,
    primed: bool,
}

impl ProcAccounting {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn update(
        &mut self,
        now: SystemTime,
        trees: &HashMap<String, ProcTree>,
        agent_of: &HashMap<String, String>,
    ) -> Vec<ProcGroup> {
        let dt = self
            .last
            .and_then(|l| now.duration_since(l).ok())
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        let mut next_seen: HashMap<ProcId, u64> = HashMap::new();
        let mut cur: HashMap<GroupKey, ProcGroup> = HashMap::new();
        let mut delta: HashMap<GroupKey, f64> = HashMap::new();

        for (unit, tree) in trees {
            for r in &tree.roots {
                walk_group(
                    unit,
                    r,
                    agent_of,
                    self.primed,
                    &self.seen,
                    &mut next_seen,
                    &mut cur,
                    &mut delta,
                );
            }
        }

        let mut next_cum = HashMap::with_capacity(cur.len());
        let mut out = Vec::with_capacity(cur.len());
        for (k, mut g) in cur {
            let d = delta.get(&k).copied().unwrap_or(0.0);
            let total_ticks = self.cum.get(&k).copied().unwrap_or(0.0) + d;
            next_cum.insert(k, total_ticks);
            g.cpu_sec = total_ticks / CLK_TCK as f64;
            if dt > 0.0 {
                g.cores = d / CLK_TCK as f64 / dt;
            }
            out.push(g);
        }

        self.seen = next_seen;
        self.cum = next_cum;
        self.last = Some(now);
        self.primed = true;

        out.sort_by(|a, b| a.unit.cmp(&b.unit).then_with(|| a.program.cmp(&b.program)));
        out
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_group(
    unit: &str,
    n: &ProcNode,
    agent_of: &HashMap<String, String>,
    primed: bool,
    prev_seen: &HashMap<ProcId, u64>,
    next_seen: &mut HashMap<ProcId, u64>,
    cur: &mut HashMap<GroupKey, ProcGroup>,
    delta: &mut HashMap<GroupKey, f64>,
) {
    let prog = if n.comm.is_empty() {
        n.command.clone()
    } else {
        n.comm.clone()
    };
    let key = GroupKey {
        unit: unit.to_string(),
        program: prog.clone(),
    };
    let g = cur.entry(key.clone()).or_insert_with(|| ProcGroup {
        unit: unit.to_string(),
        agent_unit: agent_of.get(unit).cloned().unwrap_or_default(),
        program: prog,
        rss: 0,
        cpu_sec: 0.0,
        cores: 0.0,
        procs: 0,
    });
    g.rss += n.rss;
    g.procs += 1;

    let id = ProcId {
        pid: n.pid,
        start: n.start_time,
    };
    next_seen.insert(id, n.cpu_ticks);
    if primed
        && let Some(&prev_ticks) = prev_seen.get(&id)
        && n.cpu_ticks >= prev_ticks
    {
        *delta.entry(key).or_insert(0.0) += (n.cpu_ticks - prev_ticks) as f64;
    }

    for c in &n.children {
        walk_group(unit, c, agent_of, primed, prev_seen, next_seen, cur, delta);
    }
}

/// Selects process groups worth a Prometheus series.
pub fn select_groups(groups: &[ProcGroup], agent: bool) -> Vec<ProcGroup> {
    let limit = if agent {
        MAX_AGENT_GROUPS
    } else {
        MAX_METRIC_GROUPS
    };
    let mut keep: Vec<ProcGroup> = groups
        .iter()
        .filter(|g| (!g.agent_unit.is_empty()) == agent)
        .filter(|g| g.rss >= MIN_GROUP_RSS || g.cores >= MIN_GROUP_CPU_CORES)
        .cloned()
        .collect();
    if keep.len() > limit {
        keep.sort_by(|a, b| {
            let hi = a.cores >= HOT_GROUP_CPU_CORES;
            let hj = b.cores >= HOT_GROUP_CPU_CORES;
            hj.cmp(&hi).then_with(|| b.rss.cmp(&a.rss))
        });
        keep.truncate(limit);
        keep.sort_by(|a, b| a.unit.cmp(&b.unit).then_with(|| a.program.cmp(&b.program)));
    }
    keep
}

/// Keeps every top-level cgroup and the largest others (>= `MIN_UNIT_BYTES`), capped at `MAX_METRIC_UNITS`.
pub fn select_units<'a>(flat: &[&'a NodeCgroup]) -> Vec<&'a NodeCgroup> {
    let mut top = Vec::new();
    let mut rest = Vec::new();
    for &c in flat {
        if !c.agent_unit.is_empty() {
            continue;
        }
        if c.depth == 0 {
            top.push(c);
        } else if c.memory >= MIN_UNIT_BYTES {
            rest.push(c);
        }
    }
    top.sort_by_key(|a| std::cmp::Reverse(a.memory));
    if top.len() > MAX_METRIC_UNITS {
        top.truncate(MAX_METRIC_UNITS);
    }
    rest.sort_by_key(|a| std::cmp::Reverse(a.memory));
    let room = MAX_METRIC_UNITS.saturating_sub(top.len());
    if rest.len() > room {
        rest.truncate(room);
    }
    top.extend(rest);
    top.sort_by(|a, b| a.path.cmp(&b.path));
    top
}

/// Returns cgroups that get an `agent_resource_cgroup_info` series.
pub fn info_cgroups<'a>(
    flat: &[&'a NodeCgroup],
    exported: &[&'a NodeCgroup],
) -> Vec<&'a NodeCgroup> {
    let by_path: HashMap<&str, &'a NodeCgroup> =
        flat.iter().map(|&c| (c.path.as_str(), c)).collect();
    let mut want: HashSet<String> = HashSet::new();
    for c in exported {
        let mut p = c.path.as_str();
        while !p.is_empty() && !want.contains(p) {
            want.insert(p.to_string());
            p = parent_path(p);
        }
    }
    for &c in flat {
        if !c.agent_unit.is_empty() {
            let parent_is_agent = by_path
                .get(parent_path(&c.path))
                .map(|p| !p.agent_unit.is_empty())
                .unwrap_or(false);
            if c.depth == 0 || !parent_is_agent {
                want.insert(c.path.clone());
            }
        }
    }
    let mut out: Vec<&'a NodeCgroup> = flat
        .iter()
        .copied()
        .filter(|c| want.contains(&c.path))
        .collect();
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

pub fn parent_path(p: &str) -> &str {
    match p.rfind('/') {
        Some(i) => &p[..i],
        None => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn proc_accounting_monotonic_and_selection() {
        let mut acc = ProcAccounting::new();
        let t0 = UNIX_EPOCH + Duration::from_secs(10);
        let t1 = t0 + Duration::from_secs(2);

        let mut trees = HashMap::new();
        trees.insert(
            "system.slice/foo.service".to_string(),
            ProcTree {
                roots: vec![ProcNode {
                    pid: 100,
                    comm: "worker".into(),
                    rss: 32 << 20,
                    cpu_ticks: 100,
                    start_time: 1,
                    ..ProcNode::default()
                }],
                total: 1,
                shown: 1,
            },
        );
        let g0 = acc.update(t0, &trees, &HashMap::new());
        assert_eq!(g0.len(), 1);
        assert_eq!(g0[0].cpu_sec, 0.0);

        trees.get_mut("system.slice/foo.service").unwrap().roots[0].cpu_ticks = 300;
        let g1 = acc.update(t1, &trees, &HashMap::new());
        assert!((g1[0].cpu_sec - 2.0).abs() < 1e-9);
        assert!((g1[0].cores - 1.0).abs() < 1e-9);

        let kept = select_groups(&g1, false);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].program, "worker");
    }

    #[test]
    fn parent_path_splits_correctly() {
        assert_eq!(parent_path("system.slice/foo.service"), "system.slice");
        assert_eq!(parent_path("system.slice"), "");
    }
}

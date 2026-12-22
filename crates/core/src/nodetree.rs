use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::cgroup::{Reader, Unit, kind_of, read_kv, read_pids};
use crate::cpu::{CLK_TCK, CpuMeter};
use crate::proctree::ProcTree;

pub const NODE_MAX_DEPTH: usize = 6;
pub const NODE_MAX_CGROUPS: usize = 400;
pub const NODE_PROCS_PER_GROUP: usize = 200;
pub const NODE_PROCS_TOTAL: usize = 2500;

const KUBEPODS_UNIT: &str = "\x00kubepods";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeCgroup {
    pub name: String,
    pub path: String,
    pub depth: usize,
    pub memory: u64,
    pub anon: u64,
    pub shmem: u64,
    pub kernel: u64,
    pub file: u64,
    #[serde(rename = "cpuUsageUsec")]
    pub cpu_usage_usec: u64,
    #[serde(rename = "cpuCores", default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<f64>,
    pub procs: usize,
    #[serde(
        rename = "agentUnit",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub agent_unit: String,
    #[serde(rename = "processes", default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<ProcTree>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<NodeCgroup>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeKubepods {
    pub path: String,
    pub memory: u64,
    pub file: u64,
    #[serde(rename = "cpuCores", default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<f64>,
    #[serde(skip)]
    pub cpu_usage_usec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeRemainder {
    pub memory: u64,
    #[serde(rename = "cpuCores", default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NodeTree {
    pub node: String,
    #[serde(rename = "cpuCapacity")]
    pub cpu_capacity: f64,
    #[serde(rename = "memCapacity")]
    pub mem_capacity: u64,
    #[serde(rename = "cpuUsed", default, skip_serializing_if = "Option::is_none")]
    pub cpu_used: Option<f64>,
    #[serde(rename = "memUsed")]
    pub mem_used: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kubepods: Option<NodeKubepods>,
    pub cgroups: Vec<NodeCgroup>,
    pub remainder: NodeRemainder,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    pub sampled: i64,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Walks the whole cgroup v2 hierarchy of the host.
#[derive(Debug, Clone)]
pub struct NodeReader {
    pub root: PathBuf,
    pub proc_root: PathBuf,
    pub reader: Reader,
}

fn read_mem(dir: &Path) -> (u64, u64, u64, u64) {
    let st = read_kv(&dir.join("memory.stat"));
    let anon = st.get("anon").copied().unwrap_or(0);
    let file = st.get("file").copied().unwrap_or(0);
    let shmem = st.get("shmem").copied().unwrap_or(0);
    let kernel = st.get("kernel").copied().unwrap_or_else(|| {
        st.get("slab").copied().unwrap_or(0)
            + st.get("kernel_stack").copied().unwrap_or(0)
            + st.get("pagetables").copied().unwrap_or(0)
    });
    (anon, file, shmem, kernel)
}

fn is_cgroup_dir(dir: &Path) -> bool {
    dir.join("cgroup.procs").is_file()
}

fn subdirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    out.sort();
    out
}

fn is_kubepods(name: &str) -> bool {
    name.starts_with("kubepods")
}

fn under_agent_root(path: &str, roots: &[String]) -> bool {
    roots
        .iter()
        .any(|r| !r.is_empty() && (path == r || path.starts_with(&format!("{r}/"))))
}

impl NodeReader {
    pub fn walk(
        &self,
        with_procs: bool,
        agent_roots: &[String],
        prev: &HashMap<String, ProcTree>,
    ) -> NodeTree {
        let mut nt = NodeTree::default();
        let mut budget = NODE_PROCS_TOTAL;
        let mut count = 0usize;

        for name in subdirs(&self.root) {
            let dir = self.root.join(&name);
            if !is_cgroup_dir(&dir) {
                continue;
            }
            if is_kubepods(&name) {
                let (a, f, sh, k) = read_mem(&dir);
                let cpu = read_kv(&dir.join("cpu.stat"))
                    .get("usage_usec")
                    .copied()
                    .unwrap_or(0);
                if let Some(ref mut kp) = nt.kubepods {
                    kp.memory += a + sh + k;
                    kp.file += f;
                    kp.cpu_usage_usec += cpu;
                } else {
                    nt.kubepods = Some(NodeKubepods {
                        path: name,
                        memory: a + sh + k,
                        file: f,
                        cpu_cores: None,
                        cpu_usage_usec: cpu,
                    });
                }
                continue;
            }
            if count >= NODE_MAX_CGROUPS {
                nt.truncated = true;
                break;
            }
            let cg = self.walk_dir(
                &dir,
                &name,
                "",
                0,
                with_procs,
                agent_roots,
                prev,
                &mut budget,
                &mut count,
                &mut nt.truncated,
            );
            nt.cgroups.push(cg);
        }
        nt
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_dir(
        &self,
        dir: &Path,
        path: &str,
        parent_agent_unit: &str,
        depth: usize,
        with_procs: bool,
        agent_roots: &[String],
        prev: &HashMap<String, ProcTree>,
        budget: &mut usize,
        count: &mut usize,
        truncated: &mut bool,
    ) -> NodeCgroup {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let (anon, file, shmem, kernel) = read_mem(dir);
        let cpu_usage_usec = read_kv(&dir.join("cpu.stat"))
            .get("usage_usec")
            .copied()
            .unwrap_or(0);
        let pids = read_pids(&dir.join("cgroup.procs"));
        let agent_unit = if under_agent_root(path, agent_roots) {
            if !kind_of(&name).is_empty() || parent_agent_unit.is_empty() {
                name.clone()
            } else {
                parent_agent_unit.to_string()
            }
        } else {
            String::new()
        };

        let tree = if with_procs && !pids.is_empty() && agent_unit.is_empty() {
            Some(
                self.reader
                    .build_tree(&pids, NODE_PROCS_PER_GROUP, Some(budget)),
            )
        } else {
            prev.get(path).cloned()
        };

        *count += 1;
        let mut children = Vec::new();
        if depth + 1 < NODE_MAX_DEPTH {
            for k in subdirs(dir) {
                let kd = dir.join(&k);
                if !is_cgroup_dir(&kd) {
                    continue;
                }
                if *count >= NODE_MAX_CGROUPS {
                    *truncated = true;
                    break;
                }
                let child_path = format!("{path}/{k}");
                children.push(self.walk_dir(
                    &kd,
                    &child_path,
                    &agent_unit,
                    depth + 1,
                    with_procs,
                    agent_roots,
                    prev,
                    budget,
                    count,
                    truncated,
                ));
            }
        }

        NodeCgroup {
            name,
            path: path.to_string(),
            depth,
            memory: anon + shmem + kernel,
            anon,
            shmem,
            kernel,
            file,
            cpu_usage_usec,
            cpu_cores: None,
            procs: pids.len(),
            agent_unit,
            tree,
            children,
        }
    }
}

impl NodeTree {
    /// Returns references to every cgroup in pre-order traversal.
    pub fn flat(&self) -> Vec<&NodeCgroup> {
        let mut out = Vec::new();
        fn collect<'a>(nodes: &'a [NodeCgroup], out: &mut Vec<&'a NodeCgroup>) {
            for c in nodes {
                out.push(c);
                collect(&c.children, out);
            }
        }
        collect(&self.cgroups, &mut out);
        out
    }

    pub fn agent_units(&self) -> HashMap<String, String> {
        let mut out = HashMap::new();
        for c in self.flat() {
            if !c.agent_unit.is_empty() {
                out.insert(c.path.clone(), c.agent_unit.clone());
            }
        }
        out
    }

    pub fn trees_by_path(&self) -> HashMap<String, ProcTree> {
        let mut out = HashMap::new();
        for c in self.flat() {
            if let Some(ref t) = c.tree {
                out.insert(c.path.clone(), t.clone());
            }
        }
        out
    }

    /// Fills `cpu_cores` on every cgroup and kubepods, plus CPU rates in process trees.
    pub fn apply_cpu(&mut self, meter: &mut CpuMeter, now: SystemTime, with_procs: bool) {
        let mut units = Vec::new();
        fn gather_units(nodes: &[NodeCgroup], units: &mut Vec<Unit>) {
            for c in nodes {
                units.push(Unit {
                    name: c.path.clone(),
                    cpu_usage_usec: c.cpu_usage_usec,
                    ..Unit::default()
                });
                gather_units(&c.children, units);
            }
        }
        gather_units(&self.cgroups, &mut units);
        if let Some(ref kp) = self.kubepods {
            units.push(Unit {
                name: KUBEPODS_UNIT.to_string(),
                cpu_usage_usec: kp.cpu_usage_usec,
                ..Unit::default()
            });
        }
        meter.units(now, &mut units);

        let mut idx = 0usize;
        fn assign_units(nodes: &mut [NodeCgroup], units: &[Unit], idx: &mut usize) {
            for c in nodes {
                c.cpu_cores = units[*idx].cpu_cores;
                *idx += 1;
                assign_units(&mut c.children, units, idx);
            }
        }
        assign_units(&mut self.cgroups, &units, &mut idx);
        if let Some(ref mut kp) = self.kubepods {
            kp.cpu_cores = units[idx].cpu_cores;
        }

        if with_procs {
            fn collect_roots<'a>(
                nodes: &'a mut [NodeCgroup],
                out: &mut Vec<&'a mut [crate::proctree::ProcNode]>,
            ) {
                for c in nodes {
                    if let Some(ref mut t) = c.tree {
                        out.push(&mut t.roots);
                    }
                    collect_roots(&mut c.children, out);
                }
            }
            let mut roots = Vec::new();
            collect_roots(&mut self.cgroups, &mut roots);
            meter.tree_roots(now, &mut roots);
        }
    }

    /// Fills capacities, node totals, and remainder.
    pub fn finish(
        &mut self,
        node: &str,
        cpus: usize,
        mem_total: u64,
        mem_avail: u64,
        cpu_used: Option<f64>,
        now: SystemTime,
    ) {
        self.node = node.to_string();
        self.cpu_capacity = cpus as f64;
        self.mem_capacity = mem_total;
        self.cpu_used = cpu_used;
        self.sampled = now
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.mem_used = mem_total.saturating_sub(mem_avail);

        let mut sum_mem = 0u64;
        let mut sum_cpu = 0.0f64;
        let mut cpu_known = true;

        for c in &self.cgroups {
            sum_mem += c.memory;
            match c.cpu_cores {
                Some(v) => sum_cpu += v,
                None => cpu_known = false,
            }
        }
        if let Some(ref kp) = self.kubepods {
            sum_mem += kp.memory;
            match kp.cpu_cores {
                Some(v) => sum_cpu += v,
                None => cpu_known = false,
            }
        }

        self.remainder.memory = self.mem_used.saturating_sub(sum_mem);
        if let Some(used) = cpu_used
            && cpu_known
        {
            self.remainder.cpu_cores = Some((used - sum_cpu).max(0.0));
        }
    }
}

/// Reads `(busy_jiffies, total_jiffies, cpu_count)` from `/proc/stat`.
pub fn cpu_stat(path: &Path) -> (u64, u64, usize) {
    let Ok(f) = File::open(path) else {
        return (0, 0, 0);
    };
    let (mut busy, mut total, mut cpus) = (0u64, 0u64, 0usize);
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let fs: Vec<&str> = line.split_whitespace().collect();
        if fs.is_empty() || !fs[0].starts_with("cpu") {
            continue;
        }
        if fs[0] != "cpu" {
            cpus += 1;
            continue;
        }
        let mut v = [0u64; 8];
        for (i, slot) in v.iter_mut().enumerate() {
            if let Some(tok) = fs.get(i + 1) {
                *slot = tok.parse().unwrap_or(0);
            }
        }
        total = v.iter().sum();
        busy = total.saturating_sub(v[3] + v[4]);
    }
    (busy, total, cpus)
}

/// Turns `/proc/stat` busy jiffy counters into cores in use.
#[derive(Debug, Default)]
pub struct NodeCpuMeter {
    busy: u64,
    at: Option<SystemTime>,
}

impl NodeCpuMeter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cores(&mut self, now: SystemTime, busy: u64) -> Option<f64> {
        let prev_at = self.at.replace(now);
        let prev_busy = self.busy;
        self.busy = busy;
        let prev_at = prev_at?;
        let dt = now.duration_since(prev_at).ok()?.as_secs_f64();
        if dt <= 0.0 {
            return None;
        }
        let c = if busy >= prev_busy {
            (busy - prev_busy) as f64 / CLK_TCK as f64 / dt
        } else {
            0.0
        };
        Some(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tempfile::tempdir;

    #[test]
    fn cpu_stat_and_meter() {
        let dir = tempdir().unwrap();
        let stat_path = dir.path().join("stat");
        fs::write(
            &stat_path,
            "cpu  100 10 40 500 50 5 5 0\ncpu0 50 5 20 250 25 2 3 0\ncpu1 50 5 20 250 25 3 2 0\n",
        )
        .unwrap();
        let (busy, total, cpus) = cpu_stat(&stat_path);
        assert_eq!(cpus, 2);
        assert_eq!(total, 710);
        assert_eq!(busy, 160);

        let mut meter = NodeCpuMeter::new();
        let t0 = UNIX_EPOCH + Duration::from_secs(10);
        assert!(meter.cores(t0, 160).is_none());
        let c = meter.cores(t0 + Duration::from_secs(2), 360).unwrap();
        assert!((c - 1.0).abs() < 1e-9);
    }

    #[test]
    fn walk_kubepods_and_remainder() {
        let dir = tempdir().unwrap();
        let sys = dir.path().join("system.slice");
        let kp = dir.path().join("kubepods.slice");
        fs::create_dir_all(&sys).unwrap();
        fs::create_dir_all(&kp).unwrap();
        fs::write(sys.join("cgroup.procs"), "").unwrap();
        fs::write(
            sys.join("memory.stat"),
            "anon 100\nfile 50\nshmem 20\nkernel 30\n",
        )
        .unwrap();
        fs::write(sys.join("cpu.stat"), "usage_usec 1000000\n").unwrap();
        fs::write(kp.join("cgroup.procs"), "").unwrap();
        fs::write(
            kp.join("memory.stat"),
            "anon 200\nfile 10\nshmem 0\nkernel 50\n",
        )
        .unwrap();
        fs::write(kp.join("cpu.stat"), "usage_usec 2000000\n").unwrap();

        let nr = NodeReader {
            root: dir.path().to_path_buf(),
            proc_root: PathBuf::new(),
            reader: Reader::default(),
        };
        let mut nt = nr.walk(false, &[], &HashMap::new());
        assert_eq!(nt.cgroups.len(), 1);
        assert_eq!(nt.cgroups[0].memory, 150);
        assert_eq!(nt.kubepods.as_ref().unwrap().memory, 250);

        nt.finish(
            "node-1",
            16,
            1000,
            400,
            None,
            UNIX_EPOCH + Duration::from_secs(50),
        );
        assert_eq!(nt.mem_used, 600);
        assert_eq!(nt.remainder.memory, 200);
    }
}

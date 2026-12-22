use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::proctree::{MAX_TREE_PROCS, MAX_TREE_TOTAL, ProcTree};
use crate::text::shorten;
use crate::units::{Bytes, INFINITY, cpu_cores, parse_cgroup_value, parse_cpu_max, quota_per_sec};
use crate::window::{EventsWindow, PressureWindow};

pub const MAX_INSPECTED: usize = 256;

/// One PSI line (`some` or `full`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Pressure {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    #[serde(rename = "totalUs")]
    pub total: u64,
}

/// Optional agent identity metadata attached to an agent scope.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentNames {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub workspace: String,
    #[serde(
        rename = "projectId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub project_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub provider: String,
    #[serde(
        rename = "sessionId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub session_id: String,
    #[serde(rename = "threadId", default, skip_serializing_if = "String::is_empty")]
    pub thread_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub names: Option<AgentNames>,
}

/// Memory and CPU view of one systemd slice, scope, or service cgroup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Unit {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub path: String,
    pub kind: String,
    pub parent: String,
    pub depth: usize,
    pub current: u64,
    pub high: Bytes,
    pub max: Bytes,
    pub min: Bytes,
    pub low: Bytes,
    #[serde(rename = "swapCurrent")]
    pub swap_current: u64,
    #[serde(rename = "swapMax")]
    pub swap_max: Bytes,
    pub events: HashMap<String, u64>,
    #[serde(rename = "eventsLocal")]
    pub events_local: HashMap<String, u64>,
    #[serde(rename = "pressureSome")]
    pub pressure_some: Pressure,
    #[serde(rename = "pressureFull")]
    pub pressure_full: Pressure,
    pub anon: u64,
    pub file: u64,
    pub shmem: u64,
    pub kernel: u64,
    #[serde(rename = "cpuUsageUsec")]
    pub cpu_usage_usec: u64,
    #[serde(rename = "cpuCores", default, skip_serializing_if = "Option::is_none")]
    pub cpu_cores: Option<f64>,
    #[serde(
        rename = "cpuQuotaCores",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu_quota_cores: Option<f64>,
    #[serde(rename = "cpuWeight")]
    pub cpu_weight: u64,
    #[serde(rename = "cpuNrPeriods")]
    pub cpu_nr_periods: u64,
    #[serde(rename = "cpuNrThrottled")]
    pub cpu_nr_throttled: u64,
    #[serde(rename = "cpuThrottledUsec")]
    pub cpu_throttled_usec: u64,
    #[serde(
        rename = "cpuThrottledRatio",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu_throttled_ratio: Option<f64>,
    #[serde(rename = "cpuPressureSome")]
    pub cpu_pressure_some: Pressure,
    #[serde(rename = "cpuPressureFull")]
    pub cpu_pressure_full: Pressure,
    #[serde(skip)]
    pub cpu_per_sec: u64,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub peak: u64,
    #[serde(
        rename = "eventsWindow",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub events_window: Option<EventsWindow>,
    #[serde(
        rename = "pressureWindow",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub pressure_window: Option<PressureWindow>,
    pub procs: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(
        rename = "topProcess",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub top_process: String,
    #[serde(rename = "topRss", default, skip_serializing_if = "is_zero_u64")]
    pub top_rss: u64,
    #[serde(rename = "processes", default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<ProcTree>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub orchestrator: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentInfo>,
    #[serde(rename = "displayName")]
    pub display_name: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// One cgroup subtree walked by `Reader`.
#[derive(Debug, Clone, Default)]
pub struct Root {
    pub path: String,
    pub orchestrator: String,
    pub role: String,
}

/// Walks delegated cgroup subtrees.
#[derive(Debug, Clone)]
pub struct Reader {
    pub root: PathBuf,
    pub base: String,
    pub proc_root: PathBuf,
    pub no_cmdline: bool,
    pub max_depth: usize,
    pub roots: Vec<Root>,
    pub optional: bool,
}

impl Default for Reader {
    fn default() -> Self {
        Self {
            root: PathBuf::from("/sys/fs/cgroup"),
            base: String::new(),
            proc_root: PathBuf::from("/proc"),
            no_cmdline: false,
            max_depth: 8,
            roots: Vec::new(),
            optional: false,
        }
    }
}

pub fn read_trim(path: &Path) -> std::io::Result<String> {
    let s = fs::read_to_string(path)?;
    Ok(s.trim().to_string())
}

pub fn kind_of(name: &str) -> &'static str {
    if name.ends_with(".slice") {
        "slice"
    } else if name.ends_with(".scope") {
        "scope"
    } else if name.ends_with(".service") {
        "service"
    } else {
        ""
    }
}

pub fn read_kv(path: &Path) -> HashMap<String, u64> {
    let mut out = HashMap::new();
    let Ok(f) = File::open(path) else {
        return out;
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v), None) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if let Ok(n) = v.parse::<u64>() {
            out.insert(k.to_string(), n);
        }
    }
    out
}

pub fn read_pressure(path: &Path) -> (Pressure, Pressure) {
    let mut some = Pressure::default();
    let mut full = Pressure::default();
    let Ok(f) = File::open(path) else {
        return (some, full);
    };
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 2 {
            continue;
        }
        let mut p = Pressure::default();
        for kv in &parts[1..] {
            let Some((k, v)) = kv.split_once('=') else {
                continue;
            };
            match k {
                "avg10" => p.avg10 = v.parse().unwrap_or(0.0),
                "avg60" => p.avg60 = v.parse().unwrap_or(0.0),
                "avg300" => p.avg300 = v.parse().unwrap_or(0.0),
                "total" => p.total = v.parse().unwrap_or(0),
                _ => {}
            }
        }
        if parts[0] == "some" {
            some = p;
        } else if parts[0] == "full" {
            full = p;
        }
    }
    (some, full)
}

pub fn read_pids(path: &Path) -> Vec<i32> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        if let Ok(pid) = line.trim().parse::<i32>() {
            pids.push(pid);
        }
    }
    pids
}

pub use crate::units::page_size;

/// Reads `MemTotal`, `MemAvailable`, and `SwapTotal` (in bytes) from `/proc/meminfo`.
pub fn host_memory(path: &Path) -> (u64, u64, u64) {
    let Ok(f) = File::open(path) else {
        return (0, 0, 0);
    };
    let (mut total, mut available, mut swap_total) = (0u64, 0u64, 0u64);
    for line in BufReader::new(f).lines().map_while(Result::ok) {
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else {
            continue;
        };
        let n = v.parse::<u64>().unwrap_or(0);
        match k {
            "MemTotal:" => total = n << 10,
            "MemAvailable:" => available = n << 10,
            "SwapTotal:" => swap_total = n << 10,
            _ => {}
        }
    }
    (total, available, swap_total)
}

impl Reader {
    pub fn search_bases(&self) -> Vec<String> {
        if self.roots.is_empty() {
            vec![self.base.clone()]
        } else {
            self.roots.iter().map(|r| r.path.clone()).collect()
        }
    }

    pub fn collect(&self, with_procs: bool) -> std::io::Result<Vec<Unit>> {
        let roots: Vec<Root> = if self.roots.is_empty() {
            vec![Root {
                path: self.base.clone(),
                orchestrator: String::new(),
                role: String::new(),
            }]
        } else {
            self.roots.clone()
        };

        let mut out = Vec::new();
        let mut budget = MAX_TREE_TOTAL;
        let mut first_err: Option<std::io::Error> = None;
        let mut found = 0usize;

        for root in &roots {
            let base = self.root.join(&root.path);
            if let Err(e) = fs::metadata(&base) {
                if first_err.is_none() {
                    first_err = Some(e);
                }
                continue;
            }
            found += 1;
            self.walk(&base, "", 0, with_procs, &mut budget, root, &mut out);
        }

        if found == 0 {
            if self.optional {
                return Ok(Vec::new());
            }
            return Err(first_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotFound, "no cgroup root found")
            }));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        dir: &Path,
        parent: &str,
        depth: usize,
        with_procs: bool,
        budget: &mut usize,
        root: &Root,
        out: &mut Vec<Unit>,
    ) {
        let name = dir
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_string();
        let u = self.read_unit(dir, &name, parent, depth, with_procs, budget, root);
        out.push(u);
        if depth >= self.max_depth {
            return;
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut kids: Vec<String> = entries
            .filter_map(Result::ok)
            .filter(|e| e.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !kind_of(n).is_empty())
            .collect();
        kids.sort();
        for k in kids {
            self.walk(
                &dir.join(&k),
                &name,
                depth + 1,
                with_procs,
                budget,
                root,
                out,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn read_unit(
        &self,
        dir: &Path,
        name: &str,
        parent: &str,
        depth: usize,
        with_procs: bool,
        budget: &mut usize,
        root: &Root,
    ) -> Unit {
        let kind = kind_of(name).to_string();
        let rel_path = dir
            .strip_prefix(&self.root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();

        let num = |file: &str| -> u64 {
            read_trim(&dir.join(file))
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
        };
        let lim = |file: &str, def: Bytes| -> Bytes {
            read_trim(&dir.join(file))
                .ok()
                .and_then(|s| parse_cgroup_value(&s).ok())
                .unwrap_or(def)
        };

        let events = read_kv(&dir.join("memory.events"));
        let mut events_local = read_kv(&dir.join("memory.events.local"));
        if events_local.is_empty() {
            events_local = events.clone();
        }
        let st = read_kv(&dir.join("memory.stat"));
        let anon = st.get("anon").copied().unwrap_or(0);
        let file = st.get("file").copied().unwrap_or(0);
        let shmem = st.get("shmem").copied().unwrap_or(0);
        let kernel = st.get("kernel").copied().unwrap_or_else(|| {
            st.get("slab").copied().unwrap_or(0)
                + st.get("kernel_stack").copied().unwrap_or(0)
                + st.get("pagetables").copied().unwrap_or(0)
        });

        let cst = read_kv(&dir.join("cpu.stat"));
        let cpu_usage_usec = cst.get("usage_usec").copied().unwrap_or(0);
        let cpu_nr_periods = cst.get("nr_periods").copied().unwrap_or(0);
        let cpu_nr_throttled = cst.get("nr_throttled").copied().unwrap_or(0);
        let cpu_throttled_usec = cst.get("throttled_usec").copied().unwrap_or(0);
        let cpu_weight = num("cpu.weight");

        let mut cpu_per_sec = INFINITY;
        let mut cpu_quota_cores = None;
        if let Ok(s) = read_trim(&dir.join("cpu.max")) {
            let (q, per, ok) = parse_cpu_max(&s);
            if ok {
                cpu_per_sec = quota_per_sec(q, per);
                cpu_quota_cores = Some(cpu_cores(cpu_per_sec));
            }
        }

        let (cpu_pressure_some, cpu_pressure_full) = read_pressure(&dir.join("cpu.pressure"));
        let (pressure_some, pressure_full) = read_pressure(&dir.join("memory.pressure"));
        let pids = read_pids(&dir.join("cgroup.procs"));

        let mut u = Unit {
            name: name.to_string(),
            path: rel_path,
            kind: kind.clone(),
            parent: parent.to_string(),
            depth,
            current: num("memory.current"),
            peak: num("memory.peak"),
            swap_current: num("memory.swap.current"),
            high: lim("memory.high", Bytes::unlimited()),
            max: lim("memory.max", Bytes::unlimited()),
            swap_max: lim("memory.swap.max", Bytes::unlimited()),
            min: lim("memory.min", Bytes::finite(0)),
            low: lim("memory.low", Bytes::finite(0)),
            events,
            events_local,
            pressure_some,
            pressure_full,
            anon,
            file,
            shmem,
            kernel,
            cpu_usage_usec,
            cpu_quota_cores,
            cpu_weight,
            cpu_nr_periods,
            cpu_nr_throttled,
            cpu_throttled_usec,
            cpu_pressure_some,
            cpu_pressure_full,
            cpu_per_sec,
            procs: pids.len(),
            orchestrator: root.orchestrator.clone(),
            role: if !root.orchestrator.is_empty() && depth == 0 {
                root.role.clone()
            } else {
                String::new()
            },
            display_name: name.to_string(),
            ..Unit::default()
        };

        if with_procs && kind != "slice" {
            let (command, top_process, top_rss) = self.inspect(&pids);
            u.command = command;
            u.top_process = top_process;
            u.top_rss = top_rss;
            if kind == "scope" {
                u.tree = Some(self.build_tree(&pids, MAX_TREE_PROCS, Some(budget)));
            }
        }
        u
    }

    fn inspect(&self, pids: &[i32]) -> (String, String, u64) {
        if self.proc_root.as_os_str().is_empty() {
            return (String::new(), String::new(), 0);
        }
        let slice = &pids[..pids.len().min(MAX_INSPECTED)];
        let ps = page_size();
        let mut command = String::new();
        let mut top = String::new();
        let mut top_rss = 0u64;

        for (i, pid) in slice.iter().enumerate() {
            let p = self.proc_root.join(pid.to_string());
            if i == 0 {
                if !self.no_cmdline
                    && let Ok(raw) = fs::read(p.join("cmdline"))
                    && !raw.is_empty()
                {
                    let s = String::from_utf8_lossy(&raw).replace('\0', " ");
                    command = shorten(s.trim(), 120);
                } else if let Ok(c) = read_trim(&p.join("comm")) {
                    command = c;
                }
            }
            if let Ok(s) = read_trim(&p.join("statm")) {
                let mut fields = s.split_whitespace();
                let _ = fields.next();
                if let Some(rss_pages) = fields.next() {
                    let pages = rss_pages.parse::<u64>().unwrap_or(0);
                    let rss = pages * ps;
                    if rss > top_rss
                        && let Ok(c) = read_trim(&p.join("comm"))
                    {
                        top = c;
                        top_rss = rss;
                    }
                }
            }
        }
        (command, top, top_rss)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn read_kv_pressure_pids_and_meminfo() {
        let dir = tempdir().unwrap();

        let kv_path = dir.path().join("memory.stat");
        fs::write(&kv_path, "anon 100\nfile 200\nshmem 50\nkernel 25\n").unwrap();
        let kv = read_kv(&kv_path);
        assert_eq!(kv.get("anon"), Some(&100));
        assert_eq!(kv.get("kernel"), Some(&25));

        let psi_path = dir.path().join("memory.pressure");
        fs::write(
            &psi_path,
            "some avg10=1.25 avg60=0.50 avg300=0.10 total=123456\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=789\n",
        )
        .unwrap();
        let (some, full) = read_pressure(&psi_path);
        assert!((some.avg10 - 1.25).abs() < 1e-9);
        assert_eq!(some.total, 123456);
        assert_eq!(full.total, 789);

        let pids_path = dir.path().join("cgroup.procs");
        fs::write(&pids_path, "101\n202\n").unwrap();
        assert_eq!(read_pids(&pids_path), vec![101, 202]);

        let mem_path = dir.path().join("meminfo");
        fs::write(
            &mem_path,
            "MemTotal:       1048576 kB\nMemAvailable:    524288 kB\nSwapTotal:       262144 kB\n",
        )
        .unwrap();
        assert_eq!(
            host_memory(&mem_path),
            (1048576 << 10, 524288 << 10, 262144 << 10)
        );
    }

    #[test]
    fn collect_cgroup_tree() {
        let dir = tempdir().unwrap();
        let slice = dir.path().join("agents.slice");
        let scope = slice.join("a.scope");
        fs::create_dir_all(&scope).unwrap();
        fs::write(slice.join("memory.current"), "1024\n").unwrap();
        fs::write(slice.join("memory.high"), "max\n").unwrap();
        fs::write(scope.join("memory.current"), "512\n").unwrap();
        fs::write(scope.join("memory.max"), "2048\n").unwrap();
        fs::write(scope.join("cpu.max"), "200000 100000\n").unwrap();

        let reader = Reader {
            root: dir.path().to_path_buf(),
            base: "agents.slice".into(),
            proc_root: PathBuf::new(),
            no_cmdline: true,
            max_depth: 4,
            roots: Vec::new(),
            optional: false,
        };
        let units = reader.collect(false).unwrap();
        assert_eq!(units.len(), 2);
        assert_eq!(units[0].name, "agents.slice");
        assert_eq!(units[0].kind, "slice");
        assert!(units[0].high.inf);
        assert_eq!(units[1].name, "a.scope");
        assert_eq!(units[1].parent, "agents.slice");
        assert_eq!(units[1].max, Bytes::finite(2048));
        assert_eq!(units[1].cpu_quota_cores, Some(2.0));
    }
}

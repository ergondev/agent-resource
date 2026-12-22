use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::cgroup::{Reader, page_size, read_pids, read_trim};
use crate::text::clip_n;

pub const MAX_TREE_PROCS: usize = 200;
pub const MAX_TREE_TOTAL: usize = 2000;
pub const MAX_TREE_DETAIL: usize = 2000;
pub const MAX_TREE_READ: usize = 4000;
pub const TREE_COMMAND_MAX: usize = 160;

/// One process in a cgroup's process tree.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcNode {
    pub pid: i32,
    pub ppid: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    #[serde(rename = "program", default, skip_serializing_if = "String::is_empty")]
    pub comm: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub state: String,
    pub rss: u64,
    #[serde(rename = "subtreeRss")]
    pub subtree_rss: u64,
    #[serde(skip)]
    pub cpu_ticks: u64,
    #[serde(skip)]
    pub start_time: u64,
    #[serde(rename = "cpuCores")]
    pub cpu_cores: f64,
    #[serde(rename = "subtreeCpuCores")]
    pub subtree_cpu_cores: f64,
    #[serde(rename = "subtreeProcs")]
    pub procs: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub reparented: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<ProcNode>,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// Process tree of one cgroup.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProcTree {
    pub roots: Vec<ProcNode>,
    pub total: usize,
    pub shown: usize,
}

/// Extracts `(state, ppid, utime+stime, starttime)` from `/proc/<pid>/stat`.
pub fn parse_stat(s: &str) -> Option<(String, i32, u64, u64)> {
    let i = s.rfind(')')?;
    let fields: Vec<&str> = s[i + 1..].split_whitespace().collect();
    if fields.len() < 2 {
        return None;
    }
    let ppid = fields[1].parse::<i32>().ok()?;
    let (mut utime_stime, mut start_time) = (0u64, 0u64);
    if fields.len() > 19 {
        let ut = fields[11].parse::<u64>().unwrap_or(0);
        let st = fields[12].parse::<u64>().unwrap_or(0);
        start_time = fields[19].parse::<u64>().unwrap_or(0);
        utime_stime = ut.saturating_add(st);
    }
    Some((fields[0].to_string(), ppid, utime_stime, start_time))
}

impl Reader {
    fn proc_node(&self, pid: i32, ps: u64) -> Option<ProcNode> {
        let p = self.proc_root.join(pid.to_string());
        let raw_stat = fs::read_to_string(p.join("stat")).ok()?;
        let (state, ppid, ticks, start) = parse_stat(&raw_stat)?;
        let mut node = ProcNode {
            pid,
            ppid,
            state,
            cpu_ticks: ticks,
            start_time: start,
            ..ProcNode::default()
        };
        if !self.no_cmdline
            && let Ok(raw) = fs::read(p.join("cmdline"))
            && !raw.is_empty()
        {
            let s = String::from_utf8_lossy(&raw).replace('\0', " ");
            node.command = clip_n(&s, TREE_COMMAND_MAX);
        }
        if let Ok(c) = read_trim(&p.join("comm")) {
            node.comm = c.clone();
            if node.command.is_empty() {
                node.command = clip_n(&c, TREE_COMMAND_MAX);
            }
        }
        if let Ok(s) = read_trim(&p.join("statm")) {
            let mut fields = s.split_whitespace();
            let _ = fields.next();
            if let Some(rss_pages) = fields.next() {
                let pages = rss_pages.parse::<u64>().unwrap_or(0);
                node.rss = pages * ps;
            }
        }
        Some(node)
    }

    fn reparented_parent(&self, ppid: i32) -> bool {
        if ppid <= 1 {
            return true;
        }
        let comm_path = self.proc_root.join(ppid.to_string()).join("comm");
        read_trim(&comm_path)
            .map(|c| c == "systemd")
            .unwrap_or(false)
    }

    /// Reads the processes of a cgroup into a tree.
    pub fn build_tree(
        &self,
        pids: &[i32],
        mut limit: usize,
        budget: Option<&mut usize>,
    ) -> ProcTree {
        let mut tree = ProcTree {
            roots: Vec::new(),
            total: pids.len(),
            shown: 0,
        };
        if self.proc_root.as_os_str().is_empty() {
            return tree;
        }
        let pids = &pids[..pids.len().min(MAX_TREE_READ)];
        if let Some(ref b) = budget
            && **b < limit
        {
            limit = **b;
        }
        let ps = page_size();
        let in_scope: HashSet<i32> = pids.iter().copied().collect();
        let mut nodes: HashMap<i32, ProcNode> = HashMap::with_capacity(pids.len().min(limit));
        let mut order: Vec<i32> = Vec::with_capacity(pids.len().min(limit));

        for &pid in pids {
            if order.len() >= limit {
                break;
            }
            if let Some(node) = self.proc_node(pid, ps) {
                nodes.insert(pid, node);
                order.push(pid);
            }
        }

        tree.shown = order.len();
        if let Some(b) = budget {
            *b = b.saturating_sub(order.len());
        }

        // Determine parent-child links while avoiding cycles.
        let mut children_map: HashMap<i32, Vec<i32>> = HashMap::new();
        let mut root_pids: Vec<i32> = Vec::new();
        let ppids: HashMap<i32, i32> = nodes.iter().map(|(&pid, n)| (pid, n.ppid)).collect();

        for &pid in &order {
            let ppid = ppids[&pid];
            if ppid != pid && nodes.contains_key(&ppid) && !is_ancestor(&ppids, pid, ppid) {
                children_map.entry(ppid).or_default().push(pid);
            } else {
                if !in_scope.contains(&ppid)
                    && let Some(n) = nodes.get_mut(&pid)
                {
                    n.reparented = self.reparented_parent(ppid);
                }
                root_pids.push(pid);
            }
        }

        for rpid in root_pids {
            if let Some(mut root) = build_subtree(rpid, &mut nodes, &children_map) {
                rollup(&mut root);
                tree.roots.push(root);
            }
        }
        sort_nodes(&mut tree.roots);
        tree
    }

    pub fn process_tree(&self, unit: &str) -> Result<ProcTree, String> {
        let dir = find_unit_dir(&self.root, &self.search_bases(), unit)?;
        let pids = read_pids(&dir.join("cgroup.procs"));
        Ok(self.build_tree(&pids, MAX_TREE_DETAIL, None))
    }
}

fn is_ancestor(ppids: &HashMap<i32, i32>, pid: i32, mut cur: i32) -> bool {
    for _ in 0..ppids.len() {
        if cur == pid {
            return true;
        }
        let Some(&next) = ppids.get(&cur) else {
            return false;
        };
        cur = next;
    }
    false
}

fn build_subtree(
    pid: i32,
    nodes: &mut HashMap<i32, ProcNode>,
    children_map: &HashMap<i32, Vec<i32>>,
) -> Option<ProcNode> {
    let mut node = nodes.remove(&pid)?;
    if let Some(kids) = children_map.get(&pid) {
        for &kpid in kids {
            if let Some(child) = build_subtree(kpid, nodes, children_map) {
                node.children.push(child);
            }
        }
    }
    Some(node)
}

pub fn rollup(n: &mut ProcNode) {
    n.subtree_rss = n.rss;
    n.procs = 1;
    n.subtree_cpu_cores = n.cpu_cores;
    for c in &mut n.children {
        rollup(c);
        n.subtree_rss += c.subtree_rss;
        n.procs += c.procs;
        n.subtree_cpu_cores += c.subtree_cpu_cores;
    }
    sort_nodes(&mut n.children);
}

pub fn sort_nodes(ns: &mut [ProcNode]) {
    ns.sort_by(|a, b| {
        b.subtree_rss
            .cmp(&a.subtree_rss)
            .then_with(|| a.pid.cmp(&b.pid))
    });
}

fn find_unit_dir(root: &Path, bases: &[String], unit: &str) -> Result<std::path::PathBuf, String> {
    for b in bases {
        let start = root.join(b);
        if let Some(found) = walk_find_dir(&start, unit) {
            return Ok(found);
        }
    }
    Err(format!("cgroup for {unit} not found"))
}

fn walk_find_dir(dir: &Path, target: &str) -> Option<std::path::PathBuf> {
    if dir.file_name().and_then(|s| s.to_str()) == Some(target) && dir.is_dir() {
        return Some(dir.to_path_buf());
    }
    let entries = fs::read_dir(dir).ok()?;
    for e in entries.filter_map(Result::ok) {
        if e.file_type().map(|ft| ft.is_dir()).unwrap_or(false)
            && let Some(found) = walk_find_dir(&e.path(), target)
        {
            return Some(found);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn parse_stat_with_parens_and_spaces() {
        let line =
            "42 (my (weird) proc) S 10 42 42 0 -1 4194304 0 0 0 0 120 30 0 0 20 0 1 0 99999 0 0";
        let (state, ppid, ticks, start) = parse_stat(line).unwrap();
        assert_eq!(state, "S");
        assert_eq!(ppid, 10);
        assert_eq!(ticks, 150);
        assert_eq!(start, 99999);
    }

    #[test]
    fn build_tree_rolls_up_and_sorts() {
        let dir = tempdir().unwrap();
        let make_proc = |pid: i32, ppid: i32, comm: &str, rss_pages: u64| {
            let p = dir.path().join(pid.to_string());
            fs::create_dir_all(&p).unwrap();
            fs::write(
                p.join("stat"),
                format!("{pid} ({comm}) S {ppid} 1 1 0 0 0 0 0 0 0 10 5 0 0 0 0 1 0 100 0 0"),
            )
            .unwrap();
            fs::write(p.join("comm"), format!("{comm}\n")).unwrap();
            fs::write(p.join("statm"), format!("100 {rss_pages} 0 0 0 0 0\n")).unwrap();
        };
        make_proc(10, 1, "parent", 10);
        make_proc(20, 10, "child-small", 5);
        make_proc(30, 10, "child-big", 50);

        let reader = Reader {
            root: dir.path().to_path_buf(),
            base: String::new(),
            proc_root: dir.path().to_path_buf(),
            no_cmdline: true,
            max_depth: 4,
            roots: Vec::new(),
            optional: false,
        };
        let tree = reader.build_tree(&[10, 20, 30], 200, None);
        assert_eq!(tree.total, 3);
        assert_eq!(tree.shown, 3);
        assert_eq!(tree.roots.len(), 1);
        let root = &tree.roots[0];
        assert_eq!(root.pid, 10);
        assert!(root.reparented);
        assert_eq!(root.procs, 3);
        assert_eq!(root.children.len(), 2);
        assert_eq!(root.children[0].pid, 30);
        assert_eq!(root.children[1].pid, 20);
    }
}

use std::fmt::Write as _;

use crate::cgroup::Unit;
use crate::nodetree::NodeTree;
use crate::pods::PodMemory;
#[cfg(feature = "kube")]
use crate::podstorage::PodStorageSample;
use crate::procgroups::{
    MAX_AGENT_UNITS, ProcGroup, info_cgroups, parent_path, select_groups, select_units,
};
use crate::units::{Bytes, cpu_reserve};
use crate::window::WINDOW_EVENTS;

pub fn esc_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Active alert condition (subset needed for metrics).
#[derive(Debug, Clone, Default)]
pub struct Alert {
    pub unit: String,
    pub severity: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default)]
pub struct PolicyDrift {
    pub layer: String,
}

#[derive(Debug, Clone, Default)]
pub struct OrchestratorStatus {
    pub name: String,
    pub kind: String,
    pub agents: usize,
    pub running: bool,
    pub control_unit: String,
    pub control_up: bool,
    pub agent_drift: usize,
    pub drift: Vec<PolicyDrift>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct PodRaiseStats {
    pub raised: u64,
    pub refused: u64,
}

/// One consistent sample served by `/metrics` and `/api/state`.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub units: Vec<Unit>,
    pub alerts: Vec<Alert>,
    pub host_total: u64,
    pub host_available: u64,
    pub host_swap_total: u64,
    pub host_cpus: usize,
    pub sampled: i64,
    pub orchestrators: Vec<OrchestratorStatus>,
    pub pods: Option<PodMemory>,
    pub node: Option<NodeTree>,
    pub default_failures: u64,
    pub pod_raise: Option<PodRaiseStats>,
    pub groups: Vec<ProcGroup>,
    pub node_name: String,
    #[cfg(feature = "kube")]
    pub pod_storage_samples: Vec<PodStorageSample>,
    pub tier: String,
    pub err: String,
}

fn head(out: &mut String, name: &str, typ: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {typ}");
}

fn unit_label(u: &Unit) -> String {
    format!(
        "unit=\"{}\",kind=\"{}\",parent=\"{}\",orchestrator=\"{}\",role=\"{}\"",
        esc_label(&u.name),
        u.kind,
        esc_label(&u.parent),
        esc_label(&u.orchestrator),
        u.role
    )
}

fn fmt_f64(v: f64) -> String {
    if v == 0.0 {
        return "0".to_string();
    }
    let s = format!("{v}");
    s
}

/// Renders the Prometheus text exposition format (`agent_resource_*`).
pub fn write_metrics(s: &Snapshot, changes: u64, writable: bool) -> String {
    let mut out = String::with_capacity(4096);
    write_memory_metrics(&mut out, s, changes, writable);
    write_cpu_metrics(&mut out, s);
    #[cfg(feature = "kube")]
    write_pod_storage_metrics(&mut out, s);
    out
}

#[cfg(feature = "kube")]
pub fn write_pod_storage_metrics(out: &mut String, s: &Snapshot) {
    let name = "agent_resource_pod_ephemeral_storage_used_bytes";
    head(
        out,
        name,
        "gauge",
        "Kubelet ephemeral-storage.usedBytes for an agent pod.",
    );
    for sample in &s.pod_storage_samples {
        let _ = writeln!(
            out,
            "{name}{{node=\"{}\",namespace=\"{}\",pod=\"{}\",pod_uid=\"{}\"}} {} {}",
            esc_label(&sample.node),
            esc_label(&sample.namespace),
            esc_label(&sample.pod),
            esc_label(&sample.pod_uid),
            sample.used_bytes,
            sample.timestamp.timestamp_millis()
        );
    }
}

fn write_memory_metrics(out: &mut String, s: &Snapshot, changes: u64, writable: bool) {
    let gauge = |out: &mut String, name: &str, help: &str, val: fn(&Unit) -> Option<f64>| {
        head(out, name, "gauge", help);
        for u in &s.units {
            if let Some(v) = val(u) {
                let _ = writeln!(out, "{name}{{{}}} {}", unit_label(u), fmt_f64(v));
            }
        }
    };
    fn limit(b: Bytes) -> Option<f64> {
        if b.inf { None } else { Some(b.v as f64) }
    }

    gauge(
        out,
        "agent_resource_current_bytes",
        "memory.current of the cgroup.",
        |u| Some(u.current as f64),
    );
    gauge(
        out,
        "agent_resource_high_bytes",
        "memory.high (soft limit); absent when unlimited.",
        |u| limit(u.high),
    );
    gauge(
        out,
        "agent_resource_max_bytes",
        "memory.max (hard limit); absent when unlimited.",
        |u| limit(u.max),
    );
    gauge(
        out,
        "agent_resource_min_bytes",
        "memory.min protection floor.",
        |u| limit(u.min),
    );
    gauge(
        out,
        "agent_resource_low_bytes",
        "memory.low protection floor.",
        |u| limit(u.low),
    );
    gauge(
        out,
        "agent_resource_swap_current_bytes",
        "memory.swap.current of the cgroup.",
        |u| Some(u.swap_current as f64),
    );
    gauge(
        out,
        "agent_resource_swap_max_bytes",
        "memory.swap.max; absent when unlimited.",
        |u| limit(u.swap_max),
    );
    gauge(
        out,
        "agent_resource_high_ratio",
        "memory.current divided by memory.high; absent when unlimited.",
        |u| {
            if u.high.inf || u.high.v == 0 {
                None
            } else {
                Some(u.current as f64 / u.high.v as f64)
            }
        },
    );
    gauge(
        out,
        "agent_resource_max_ratio",
        "memory.current divided by memory.max; absent when unlimited.",
        |u| {
            if u.max.inf || u.max.v == 0 {
                None
            } else {
                Some(u.current as f64 / u.max.v as f64)
            }
        },
    );
    gauge(
        out,
        "agent_resource_swap_ratio",
        "memory.swap.current divided by memory.swap.max; absent when unlimited.",
        |u| {
            if u.swap_max.inf || u.swap_max.v == 0 {
                None
            } else {
                Some(u.swap_current as f64 / u.swap_max.v as f64)
            }
        },
    );
    gauge(
        out,
        "agent_resource_processes",
        "Processes in the cgroup.",
        |u| Some(u.procs as f64),
    );

    head(
        out,
        "agent_resource_events_total",
        "counter",
        "memory.events.local counters (high, max, oom, oom_kill).",
    );
    for u in &s.units {
        let mut names: Vec<&str> = u.events_local.keys().map(String::as_str).collect();
        names.sort();
        for k in names {
            if matches!(k, "low" | "high" | "max" | "oom" | "oom_kill") {
                let _ = writeln!(
                    out,
                    "agent_resource_events_total{{{},event=\"{k}\"}} {}",
                    unit_label(u),
                    u.events_local[k]
                );
            }
        }
    }

    head(
        out,
        "agent_resource_cpu_usage_seconds_total",
        "counter",
        "cpu.stat usage_usec of the cgroup, in seconds.",
    );
    for u in &s.units {
        let _ = writeln!(
            out,
            "agent_resource_cpu_usage_seconds_total{{{}}} {}",
            unit_label(u),
            fmt_f64(u.cpu_usage_usec as f64 / 1e6)
        );
    }

    head(
        out,
        "agent_resource_events_window",
        "gauge",
        "memory.events.local events inside the recent window (EVENT_WINDOW).",
    );
    for u in &s.units {
        if let Some(ref ew) = u.events_window {
            for k in WINDOW_EVENTS {
                let v = ew.events.get(*k).copied().unwrap_or(0);
                let _ = writeln!(
                    out,
                    "agent_resource_events_window{{{},event=\"{k}\"}} {v}",
                    unit_label(u)
                );
            }
        }
    }

    head(
        out,
        "agent_resource_pressure_window_seconds",
        "gauge",
        "memory PSI stall seconds inside the recent window (EVENT_WINDOW).",
    );
    for u in &s.units {
        if let Some(ref pw) = u.pressure_window {
            let _ = writeln!(
                out,
                "agent_resource_pressure_window_seconds{{{},type=\"some\"}} {}",
                unit_label(u),
                fmt_f64(pw.some_us as f64 / 1e6)
            );
            let _ = writeln!(
                out,
                "agent_resource_pressure_window_seconds{{{},type=\"full\"}} {}",
                unit_label(u),
                fmt_f64(pw.full_us as f64 / 1e6)
            );
        }
    }

    head(
        out,
        "agent_resource_pressure_avg10",
        "gauge",
        "memory PSI avg10 percentage.",
    );
    for u in &s.units {
        let _ = writeln!(
            out,
            "agent_resource_pressure_avg10{{{},type=\"some\"}} {}",
            unit_label(u),
            fmt_f64(u.pressure_some.avg10)
        );
        let _ = writeln!(
            out,
            "agent_resource_pressure_avg10{{{},type=\"full\"}} {}",
            unit_label(u),
            fmt_f64(u.pressure_full.avg10)
        );
    }

    head(
        out,
        "agent_resource_pressure_seconds_total",
        "counter",
        "memory PSI stall time.",
    );
    for u in &s.units {
        let _ = writeln!(
            out,
            "agent_resource_pressure_seconds_total{{{},type=\"some\"}} {}",
            unit_label(u),
            fmt_f64(u.pressure_some.total as f64 / 1e6)
        );
        let _ = writeln!(
            out,
            "agent_resource_pressure_seconds_total{{{},type=\"full\"}} {}",
            unit_label(u),
            fmt_f64(u.pressure_full.total as f64 / 1e6)
        );
    }

    head(
        out,
        "agent_resource_unit_info",
        "gauge",
        "Agent of an agent scope: orchestrator, provider, session, thread and cwd (always 1).",
    );
    for u in &s.units {
        if let Some(ref a) = u.agent {
            let _ = writeln!(
                out,
                "agent_resource_unit_info{{unit=\"{}\",orchestrator=\"{}\",provider=\"{}\",session=\"{}\",thread=\"{}\",cwd=\"{}\"}} 1",
                esc_label(&u.name),
                esc_label(&u.orchestrator),
                esc_label(&a.provider),
                esc_label(&a.session_id),
                esc_label(&a.thread_id),
                esc_label(&a.cwd)
            );
        }
    }

    head(
        out,
        "agent_resource_agents",
        "gauge",
        "Agent scopes found in the last sample, by orchestrator.",
    );
    for o in &s.orchestrators {
        let _ = writeln!(
            out,
            "agent_resource_agents{{orchestrator=\"{}\",kind=\"{}\"}} {}",
            esc_label(&o.name),
            esc_label(&o.kind),
            o.agents
        );
    }

    head(
        out,
        "agent_resource_orchestrator_running",
        "gauge",
        "1 when the orchestrator's agents slice exists.",
    );
    for o in &s.orchestrators {
        let _ = writeln!(
            out,
            "agent_resource_orchestrator_running{{orchestrator=\"{}\",kind=\"{}\"}} {}",
            esc_label(&o.name),
            esc_label(&o.kind),
            i32::from(o.running)
        );
    }

    head(
        out,
        "agent_resource_orchestrator_control_up",
        "gauge",
        "1 when the orchestrator's control layer has processes.",
    );
    for o in &s.orchestrators {
        let _ = writeln!(
            out,
            "agent_resource_orchestrator_control_up{{orchestrator=\"{}\",unit=\"{}\"}} {}",
            esc_label(&o.name),
            esc_label(&o.control_unit),
            i32::from(o.control_up)
        );
    }

    head(
        out,
        "agent_resource_policy_drift",
        "gauge",
        "Live limits differing from the orchestrator's policy, by layer (agent: scopes without an individual limit).",
    );
    for o in &s.orchestrators {
        let mut control = 0usize;
        let mut agents = 0usize;
        for d in &o.drift {
            match d.layer.as_str() {
                "control" => control += 1,
                "agents" => agents += 1,
                _ => {}
            }
        }
        let _ = writeln!(
            out,
            "agent_resource_policy_drift{{orchestrator=\"{}\",layer=\"control\"}} {control}",
            esc_label(&o.name)
        );
        let _ = writeln!(
            out,
            "agent_resource_policy_drift{{orchestrator=\"{}\",layer=\"agents\"}} {agents}",
            esc_label(&o.name)
        );
        let _ = writeln!(
            out,
            "agent_resource_policy_drift{{orchestrator=\"{}\",layer=\"agent\"}} {}",
            esc_label(&o.name),
            o.agent_drift
        );
    }

    if let Some(ref pods) = s.pods
        && pods.error.is_empty()
    {
        head(
            out,
            "agent_resource_pod_qos_bytes",
            "gauge",
            "memory.current of the node's pods by QoS class.",
        );
        for c in &pods.classes {
            let _ = writeln!(
                out,
                "agent_resource_pod_qos_bytes{{class=\"{}\"}} {}",
                c.class, c.current
            );
        }
        head(
            out,
            "agent_resource_pod_qos_pods",
            "gauge",
            "Pods on the node by QoS class.",
        );
        for c in &pods.classes {
            let _ = writeln!(
                out,
                "agent_resource_pod_qos_pods{{class=\"{}\"}} {}",
                c.class, c.pods
            );
        }
    }

    if let Some(ref nt) = s.node {
        write_node_metrics(out, nt);
    }
    write_group_metrics(out, &s.node_name, &s.groups, &s.tier);
    write_agent_metrics(out, &esc_label(&s.node_name), &s.units);

    head(
        out,
        "agent_resource_alert_active",
        "gauge",
        "1 for every condition currently active.",
    );
    for a in &s.alerts {
        let _ = writeln!(
            out,
            "agent_resource_alert_active{{unit=\"{}\",severity=\"{}\",reason=\"{}\"}} 1",
            esc_label(&a.unit),
            a.severity,
            a.reason
        );
    }

    let has_agents = s.units.iter().any(|u| !u.orchestrator.is_empty());
    if has_agents || (s.orchestrators.is_empty() && !s.units.is_empty()) {
        head(
            out,
            "agent_resource_host_total_bytes",
            "gauge",
            "Host MemTotal.",
        );
        let _ = writeln!(out, "agent_resource_host_total_bytes {}", s.host_total);
        head(
            out,
            "agent_resource_host_available_bytes",
            "gauge",
            "Host MemAvailable.",
        );
        let _ = writeln!(
            out,
            "agent_resource_host_available_bytes {}",
            s.host_available
        );
        head(
            out,
            "agent_resource_host_available_ratio",
            "gauge",
            "Host MemAvailable divided by MemTotal.",
        );
        if s.host_total > 0 {
            let _ = writeln!(
                out,
                "agent_resource_host_available_ratio {}",
                fmt_f64(s.host_available as f64 / s.host_total as f64)
            );
        }
    }

    head(
        out,
        "agent_resource_default_apply_failures_total",
        "counter",
        "Failed attempts to set the backend per-agent default on an agent scope (the user bus or the unit was not reachable).",
    );
    let _ = writeln!(
        out,
        "agent_resource_default_apply_failures_total {}",
        s.default_failures
    );

    head(
        out,
        "agent_resource_limit_changes_total",
        "counter",
        "Limit changes applied through the write API since start.",
    );
    let _ = writeln!(out, "agent_resource_limit_changes_total {changes}");

    if let Some(pr) = s.pod_raise {
        head(
            out,
            "agent_resource_pod_raise_requests_total",
            "counter",
            "Raise requests of agent-runtime pods since start, by result (raised by pod resize, or refused).",
        );
        let _ = writeln!(
            out,
            "agent_resource_pod_raise_requests_total{{result=\"raised\"}} {}",
            pr.raised
        );
        let _ = writeln!(
            out,
            "agent_resource_pod_raise_requests_total{{result=\"refused\"}} {}",
            pr.refused
        );
    }

    head(
        out,
        "agent_resource_writes_enabled",
        "gauge",
        "1 when the write API is enabled.",
    );
    let _ = writeln!(out, "agent_resource_writes_enabled {}", i32::from(writable));

    write_health_metrics(out, s);
}

pub fn write_health_metrics(out: &mut String, s: &Snapshot) {
    head(
        out,
        "agent_resource_scrape_success",
        "gauge",
        "1 when the last cgroup sample succeeded.",
    );
    let _ = writeln!(
        out,
        "agent_resource_scrape_success {}",
        i32::from(s.err.is_empty())
    );
    head(
        out,
        "agent_resource_last_sample_timestamp_seconds",
        "gauge",
        "Unix time of the last sample.",
    );
    let _ = writeln!(
        out,
        "agent_resource_last_sample_timestamp_seconds {}",
        s.sampled
    );
}

pub fn write_node_metrics(out: &mut String, nt: &NodeTree) {
    let node = esc_label(&nt.node);
    head(
        out,
        "agent_resource_node_memory_used_bytes",
        "gauge",
        "Node MemTotal - MemAvailable.",
    );
    let _ = writeln!(
        out,
        "agent_resource_node_memory_used_bytes{{node=\"{node}\"}} {}",
        nt.mem_used
    );
    if let Some(cpu) = nt.cpu_used {
        head(
            out,
            "agent_resource_node_cpu_used_cores",
            "gauge",
            "Node CPU cores busy (/proc/stat, idle and iowait excluded).",
        );
        let _ = writeln!(
            out,
            "agent_resource_node_cpu_used_cores{{node=\"{node}\"}} {}",
            fmt_f64(cpu)
        );
    }
    head(
        out,
        "agent_resource_node_remainder_memory_bytes",
        "gauge",
        "Node memory used that no top-level cgroup accounts for (kernel outside cgroups, root cgroup), clamped at 0.",
    );
    let _ = writeln!(
        out,
        "agent_resource_node_remainder_memory_bytes{{node=\"{node}\"}} {}",
        nt.remainder.memory
    );
    if let Some(cpu) = nt.remainder.cpu_cores {
        head(
            out,
            "agent_resource_node_remainder_cpu_cores",
            "gauge",
            "Node CPU cores busy that no top-level cgroup accounts for, clamped at 0.",
        );
        let _ = writeln!(
            out,
            "agent_resource_node_remainder_cpu_cores{{node=\"{node}\"}} {}",
            fmt_f64(cpu)
        );
    }
    if let Some(ref kp) = nt.kubepods {
        head(
            out,
            "agent_resource_node_kubepods_memory_bytes",
            "gauge",
            "kubepods cgroup anon+shmem+kernel (pods are not listed per cgroup).",
        );
        let _ = writeln!(
            out,
            "agent_resource_node_kubepods_memory_bytes{{node=\"{node}\"}} {}",
            kp.memory
        );
    }

    let flat = nt.flat();
    let cgroups = select_units(&flat);
    head(
        out,
        "agent_resource_cgroup_cpu_seconds_total",
        "counter",
        "cpu.stat usage_usec of a node cgroup (hierarchical), in seconds. unit is the path below the cgroup root.",
    );
    for c in &cgroups {
        let _ = writeln!(
            out,
            "agent_resource_cgroup_cpu_seconds_total{{node=\"{node}\",unit=\"{}\"}} {}",
            esc_label(&c.path),
            fmt_f64(c.cpu_usage_usec as f64 / 1e6)
        );
    }
    head(
        out,
        "agent_resource_cgroup_memory_bytes",
        "gauge",
        "memory.stat of a node cgroup (hierarchical): anon, file (page cache, includes shmem), kernel, shmem.",
    );
    for c in &cgroups {
        for (name, v) in [
            ("anon", c.anon),
            ("file", c.file),
            ("kernel", c.kernel),
            ("shmem", c.shmem),
        ] {
            let _ = writeln!(
                out,
                "agent_resource_cgroup_memory_bytes{{node=\"{node}\",unit=\"{}\",type=\"{name}\"}} {v}",
                esc_label(&c.path)
            );
        }
    }
    head(
        out,
        "agent_resource_cgroup_info",
        "gauge",
        "Parent link of a node cgroup, to rebuild the tree from series (always 1). parent is empty at the top; agent_unit names the orchestrator agent unit the cgroup is or sits below.",
    );
    for c in info_cgroups(&flat, &cgroups) {
        let _ = writeln!(
            out,
            "agent_resource_cgroup_info{{node=\"{node}\",unit=\"{}\",parent=\"{}\",agent_unit=\"{}\"}} 1",
            esc_label(&c.path),
            esc_label(parent_path(&c.path)),
            esc_label(&c.agent_unit)
        );
    }
}

pub fn write_group_metrics(out: &mut String, node_name: &str, all: &[ProcGroup], tier: &str) {
    let node = esc_label(node_name);
    let mut groups = Vec::new();
    if tier != "agent" {
        groups.extend(select_groups(all, false));
    }
    if tier != "collector" {
        groups.extend(select_groups(all, true));
    }
    head(
        out,
        "agent_resource_process_cpu_seconds_total",
        "counter",
        "CPU seconds of the processes of one program in one cgroup (unit is the cgroup path, or the agent unit name below an agent root), from the process ticks (monotonic).",
    );
    for g in &groups {
        let _ = writeln!(
            out,
            "agent_resource_process_cpu_seconds_total{{node=\"{node}\",unit=\"{}\",program=\"{}\"}} {}",
            esc_label(&g.unit),
            esc_label(&g.program),
            fmt_f64(g.cpu_sec)
        );
    }
    head(
        out,
        "agent_resource_process_rss_bytes",
        "gauge",
        "Sum of the resident sets of the processes of one program in one cgroup.",
    );
    for g in &groups {
        let _ = writeln!(
            out,
            "agent_resource_process_rss_bytes{{node=\"{node}\",unit=\"{}\",program=\"{}\"}} {}",
            esc_label(&g.unit),
            esc_label(&g.program),
            g.rss
        );
    }
}

fn write_agent_metrics(out: &mut String, node: &str, units: &[Unit]) {
    let mut agents: Vec<&Unit> = units
        .iter()
        .filter(|u| !u.orchestrator.is_empty())
        .collect();
    agents.sort_by_key(|a| std::cmp::Reverse(a.anon + a.shmem + a.kernel));
    if agents.len() > MAX_AGENT_UNITS {
        agents.truncate(MAX_AGENT_UNITS);
    }
    agents.sort_by(|a, b| a.name.cmp(&b.name));

    let lbl = |u: &Unit| -> String {
        let mut project = "";
        let mut project_id = "";
        let mut thread = "";
        if let Some(ref a) = u.agent {
            thread = &a.thread_id;
            if let Some(ref names) = a.names {
                project = &names.workspace;
                project_id = &names.project_id;
            }
        }
        format!(
            "node=\"{node}\",orchestrator=\"{}\",role=\"{}\",project=\"{}\",project_id=\"{}\",thread=\"{}\",unit=\"{}\"",
            esc_label(&u.orchestrator),
            u.role,
            esc_label(project),
            esc_label(project_id),
            esc_label(thread),
            esc_label(&u.name)
        )
    };

    head(
        out,
        "agent_resource_agent_unit_memory_bytes",
        "gauge",
        "anon+shmem+kernel of an agent unit (hierarchical; role=agent for the sessions).",
    );
    for u in &agents {
        let _ = writeln!(
            out,
            "agent_resource_agent_unit_memory_bytes{{{}}} {}",
            lbl(u),
            u.anon + u.shmem + u.kernel
        );
    }
    head(
        out,
        "agent_resource_agent_unit_info",
        "gauge",
        "Cgroup path of an agent unit, to join it with the node collector's agent_resource_cgroup_* and agent_resource_process_* series (always 1).",
    );
    for u in &agents {
        let _ = writeln!(
            out,
            "agent_resource_agent_unit_info{{node=\"{node}\",unit=\"{}\",path=\"{}\"}} 1",
            esc_label(&u.name),
            esc_label(&u.path)
        );
    }
    head(
        out,
        "agent_resource_agent_unit_cpu_seconds_total",
        "counter",
        "cpu.stat usage_usec of an agent unit, in seconds (hierarchical).",
    );
    for u in &agents {
        let _ = writeln!(
            out,
            "agent_resource_agent_unit_cpu_seconds_total{{{}}} {}",
            lbl(u),
            fmt_f64(u.cpu_usage_usec as f64 / 1e6)
        );
    }
}

fn write_cpu_metrics(out: &mut String, s: &Snapshot) {
    let each =
        |out: &mut String, name: &str, typ: &str, help: &str, val: fn(&Unit) -> Option<f64>| {
            head(out, name, typ, help);
            for u in &s.units {
                if let Some(v) = val(u) {
                    let _ = writeln!(out, "{name}{{{}}} {}", unit_label(u), fmt_f64(v));
                }
            }
        };

    each(
        out,
        "agent_resource_cpu_quota_cores",
        "gauge",
        "cpu.max quota in cores; absent when the unit has no quota.",
        |u| u.cpu_quota_cores,
    );
    each(
        out,
        "agent_resource_cpu_weight",
        "gauge",
        "cpu.weight of the cgroup.",
        |u| (u.cpu_weight > 0).then_some(u.cpu_weight as f64),
    );
    each(
        out,
        "agent_resource_cpu_throttled_seconds_total",
        "counter",
        "cpu.stat throttled_usec: time the cgroup's threads were held back by the CPU quota, in seconds.",
        |u| Some(u.cpu_throttled_usec as f64 / 1e6),
    );
    each(
        out,
        "agent_resource_cpu_periods_total",
        "counter",
        "cpu.stat nr_periods: scheduling periods of the cgroup.",
        |u| Some(u.cpu_nr_periods as f64),
    );
    each(
        out,
        "agent_resource_cpu_throttled_periods_total",
        "counter",
        "cpu.stat nr_throttled: periods in which the cgroup was throttled.",
        |u| Some(u.cpu_nr_throttled as f64),
    );
    each(
        out,
        "agent_resource_cpu_pressure_some_seconds_total",
        "counter",
        "cpu.pressure some: time some thread of the cgroup waited for CPU, in seconds.",
        |u| Some(u.cpu_pressure_some.total as f64 / 1e6),
    );
    each(
        out,
        "agent_resource_cpu_throttled_ratio",
        "gauge",
        "Share of wall time throttled over the last sample interval, in cores (CPUMeter); absent on the first sample.",
        |u| u.cpu_throttled_ratio,
    );

    if s.host_cpus > 0 && !s.units.is_empty() {
        head(
            out,
            "agent_resource_host_cpus",
            "gauge",
            "Cores of the agent host.",
        );
        let _ = writeln!(out, "agent_resource_host_cpus {}", s.host_cpus);
        head(
            out,
            "agent_resource_host_cpu_reserve",
            "gauge",
            "Cores kept free for the host: the larger of the minimum reserve (default 2) and 25% of the cores, capped below total cores.",
        );
        let _ = writeln!(
            out,
            "agent_resource_host_cpu_reserve {}",
            cpu_reserve(s.host_cpus)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nodetree::NodeCgroup;

    #[test]
    fn metrics_render_collector_snapshot() {
        let snap = Snapshot {
            node_name: "node-1".into(),
            tier: "collector".into(),
            sampled: 1_700_000_000,
            node: Some(NodeTree {
                node: "node-1".into(),
                mem_used: 500,
                cgroups: vec![NodeCgroup {
                    name: "system.slice".into(),
                    path: "system.slice".into(),
                    depth: 0,
                    memory: 300,
                    anon: 200,
                    file: 50,
                    kernel: 100,
                    shmem: 0,
                    cpu_usage_usec: 2_500_000,
                    ..NodeCgroup::default()
                }],
                ..NodeTree::default()
            }),
            ..Snapshot::default()
        };
        let text = write_metrics(&snap, 0, false);
        assert!(text.contains("agent_resource_node_memory_used_bytes{node=\"node-1\"} 500\n"));
        assert!(text.contains(
            "agent_resource_cgroup_cpu_seconds_total{node=\"node-1\",unit=\"system.slice\"} 2.5\n"
        ));
        assert!(text.contains("agent_resource_scrape_success 1\n"));
        assert!(text.contains("agent_resource_last_sample_timestamp_seconds 1700000000\n"));
    }

    #[test]
    fn label_escaping() {
        assert_eq!(esc_label("a\"b\\c\nd"), r#"a\"b\\c\nd"#);
    }
}

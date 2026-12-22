use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

use agent_resource_core::cgroup::{Reader, host_memory};
use agent_resource_core::cpu::CpuMeter;
use agent_resource_core::memory_policy::{SoftOverheadPolicy, enforce_pod_cgroups_soft_limits};
use agent_resource_core::metrics::{Snapshot, write_metrics};
use agent_resource_core::nodetree::{NodeCpuMeter, NodeReader, NodeTree, cpu_stat};
use agent_resource_core::parse_listen_addr;
use agent_resource_core::pods::PodMemory;
use agent_resource_core::podstorage::{PodStorageCollector, service_account_ca};
use agent_resource_core::procgroups::ProcAccounting;
use agent_resource_core::proctree::ProcTree;

use crate::approval_reader::shutdown_signal;

const PROC_TICK_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct CollectorState {
    pub snapshot: Arc<RwLock<Snapshot>>,
    pub draining: Arc<AtomicBool>,
}

#[derive(Serialize)]
struct CollectorApiState<'a> {
    #[serde(rename = "nodeName")]
    node_name: &'a str,
    tier: &'a str,
    sampled: i64,
    #[serde(rename = "hostTotal")]
    host_total: u64,
    #[serde(rename = "hostAvailable")]
    host_available: u64,
    #[serde(rename = "hostSwapTotal")]
    host_swap_total: u64,
    #[serde(rename = "hostCpus")]
    host_cpus: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pods: Option<&'a PodMemory>,
    #[serde(rename = "nodeTree", skip_serializing_if = "Option::is_none")]
    node_tree: Option<&'a NodeTree>,
    #[serde(skip_serializing_if = "str::is_empty")]
    error: &'a str,
}

pub fn collector_router(state: CollectorState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/metrics", get(handle_metrics))
        .route("/api/state", get(handle_api_state))
        .with_state(state)
}

async fn handle_healthz(State(state): State<CollectorState>) -> Response {
    if state.draining.load(Ordering::Relaxed) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n").into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_metrics(State(state): State<CollectorState>) -> Response {
    let snap = state.snapshot.read().await;
    let body = write_metrics(&snap, 0, false);
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

async fn handle_api_state(State(state): State<CollectorState>) -> Response {
    let snap = state.snapshot.read().await;
    let payload = CollectorApiState {
        node_name: &snap.node_name,
        tier: &snap.tier,
        sampled: snap.sampled,
        host_total: snap.host_total,
        host_available: snap.host_available,
        host_swap_total: snap.host_swap_total,
        host_cpus: snap.host_cpus,
        pods: snap.pods.as_ref(),
        node_tree: snap.node.as_ref(),
        error: &snap.err,
    };
    axum::Json(payload).into_response()
}

pub struct CollectorSampler {
    pub node: String,
    pub node_reader: NodeReader,
    pub cgroup_reader: Reader,
    pub meminfo: PathBuf,
    pub stat_file: PathBuf,
    pub pods_slice: String,
    pub agent_roots: Vec<String>,
    pub pod_storage: Option<Arc<PodStorageCollector>>,
    pub enforce_pod_memory_high: bool,
    pub soft_overhead: SoftOverheadPolicy,
    cpu_meter: CpuMeter,
    node_cpu_meter: NodeCpuMeter,
    proc_accounting: ProcAccounting,
    prev_trees: HashMap<String, ProcTree>,
    last_proc_tick: Option<SystemTime>,
}

impl CollectorSampler {
    pub fn new(
        node: String,
        cgroup_root: PathBuf,
        proc_root: PathBuf,
        meminfo: PathBuf,
        pods_slice: String,
        agent_roots: Vec<String>,
        pod_storage: Option<Arc<PodStorageCollector>>,
    ) -> Self {
        let reader = Reader {
            root: cgroup_root.clone(),
            base: String::new(),
            proc_root: proc_root.clone(),
            no_cmdline: true,
            max_depth: 4,
            roots: Vec::new(),
            optional: true,
        };
        let node_reader = NodeReader {
            root: cgroup_root,
            proc_root: proc_root.clone(),
            reader: reader.clone(),
        };
        Self {
            node,
            node_reader,
            cgroup_reader: reader,
            meminfo,
            stat_file: proc_root.join("stat"),
            pods_slice,
            agent_roots,
            pod_storage,
            enforce_pod_memory_high: false,
            soft_overhead: SoftOverheadPolicy::default(),
            cpu_meter: CpuMeter::new(),
            node_cpu_meter: NodeCpuMeter::new(),
            proc_accounting: ProcAccounting::new(),
            prev_trees: HashMap::new(),
            last_proc_tick: None,
        }
    }

    pub async fn sample(&mut self, now: SystemTime) -> Snapshot {
        let with_procs = self
            .last_proc_tick
            .and_then(|t| now.duration_since(t).ok())
            .map(|d| d >= PROC_TICK_INTERVAL)
            .unwrap_or(true);
        if with_procs {
            self.last_proc_tick = Some(now);
        }

        let (host_total, host_available, host_swap_total) = host_memory(&self.meminfo);
        let (busy, _total, cpus) = cpu_stat(&self.stat_file);
        let cpu_used = self.node_cpu_meter.cores(now, busy);

        let mut nt = self
            .node_reader
            .walk(with_procs, &self.agent_roots, &self.prev_trees);
        nt.apply_cpu(&mut self.cpu_meter, now, with_procs);
        nt.finish(&self.node, cpus, host_total, host_available, cpu_used, now);

        let trees = nt.trees_by_path();
        let groups = if with_procs {
            let agent_of = nt.agent_units();
            self.prev_trees = trees.clone();
            self.proc_accounting.update(now, &trees, &agent_of)
        } else {
            Vec::new()
        };

        if self.enforce_pod_memory_high {
            let _ = enforce_pod_cgroups_soft_limits(
                &self.cgroup_reader.root,
                &self.pods_slice,
                &self.soft_overhead,
            );
        }

        let pods = self.cgroup_reader.pod_memory(&self.pods_slice);
        let pod_storage_samples = match &self.pod_storage {
            Some(c) => c.collect().await,
            None => Vec::new(),
        };

        Snapshot {
            host_total,
            host_available,
            host_swap_total,
            host_cpus: cpus,
            sampled: now
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            pods,
            node: Some(nt),
            groups,
            node_name: self.node.clone(),
            pod_storage_samples,
            tier: "collector".to_string(),
            ..Snapshot::default()
        }
    }
}

fn parse_duration_secs(raw: &str, default_secs: u64) -> Duration {
    let s = raw.trim();
    if let Some(v) = s.strip_suffix('s')
        && let Ok(n) = v.parse::<u64>()
    {
        return Duration::from_secs(n.max(1));
    }
    if let Some(v) = s.strip_suffix('m')
        && let Ok(n) = v.parse::<u64>()
    {
        return Duration::from_secs((n * 60).max(1));
    }
    if let Ok(n) = s.parse::<u64>() {
        return Duration::from_secs(n.max(1));
    }
    Duration::from_secs(default_secs)
}

/// Entrypoint for `AGENT_TIER=collector`.
pub async fn run_collector() -> Result<(), String> {
    let cgroup_root = PathBuf::from(
        std::env::var("CGROUP_ROOT").unwrap_or_else(|_| "/sys/fs/cgroup".to_string()),
    );
    let proc_root =
        PathBuf::from(std::env::var("PROC_ROOT").unwrap_or_else(|_| "/proc".to_string()));
    let meminfo = std::env::var("MEMINFO")
        .map(PathBuf::from)
        .unwrap_or_else(|_| proc_root.join("meminfo"));
    let node = std::env::var("NODE_NAME").unwrap_or_else(|_| "unknown".to_string());
    let pods_slice = std::env::var("PODS_CGROUP").unwrap_or_default();
    let interval = parse_duration_secs(
        &std::env::var("SAMPLE_INTERVAL").unwrap_or_else(|_| "10s".to_string()),
        10,
    );

    let pod_storage = match std::env::var("NODE_HOST_IP") {
        Ok(host_ip) if !host_ip.is_empty() => {
            let token_file = PathBuf::from(
                std::env::var("KUBERNETES_SERVICE_ACCOUNT_TOKEN").unwrap_or_else(|_| {
                    "/var/run/secrets/kubernetes.io/serviceaccount/token".into()
                }),
            );
            let ca_file = std::env::var("KUBERNETES_SERVICE_ACCOUNT_CA")
                .map(PathBuf::from)
                .unwrap_or_else(|_| service_account_ca(&token_file));
            let port = std::env::var("KUBELET_STATS_PORT").unwrap_or_else(|_| "10250".into());
            let max_age = parse_duration_secs(
                &std::env::var("KUBELET_STATS_MAX_AGE").unwrap_or_else(|_| "2m".into()),
                120,
            );
            let timeout = parse_duration_secs(
                &std::env::var("KUBELET_STATS_TIMEOUT").unwrap_or_else(|_| "8s".into()),
                8,
            );
            PodStorageCollector::new(
                &node, &host_ip, &port, token_file, &ca_file, max_age, timeout,
            )
            .ok()
            .map(Arc::new)
        }
        _ => None,
    };

    let enforce_pod_memory_high = std::env::var("ENFORCE_POD_MEMORY_HIGH")
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    let soft_overhead = SoftOverheadPolicy::from_env(|k| std::env::var(k).ok())?;

    let mut sampler = CollectorSampler::new(
        node,
        cgroup_root,
        proc_root,
        meminfo,
        pods_slice,
        Vec::new(),
        pod_storage,
    );
    sampler.enforce_pod_memory_high = enforce_pod_memory_high;
    sampler.soft_overhead = soft_overhead;

    let initial = sampler.sample(SystemTime::now()).await;
    let snapshot = Arc::new(RwLock::new(initial));
    let draining = Arc::new(AtomicBool::new(false));

    let snap_bg = snapshot.clone();
    let drain_bg = draining.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.tick().await;
        while !drain_bg.load(Ordering::Relaxed) {
            ticker.tick().await;
            let next = sampler.sample(SystemTime::now()).await;
            *snap_bg.write().await = next;
        }
    });

    let listen_raw = std::env::var("LISTEN").unwrap_or_else(|_| ":8080".into());
    let listen_addr: SocketAddr =
        parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN address: {e}"))?;
    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| e.to_string())?;
    let app = collector_router(CollectorState {
        snapshot,
        draining: draining.clone(),
    });
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            draining.store(true, Ordering::Relaxed);
        })
        .await
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn collector_samples_and_serves_metrics_and_state() {
        let dir = tempdir().unwrap();
        let cg = dir.path().join("cgroup");
        let proc_dir = dir.path().join("proc");
        let sys = cg.join("system.slice");
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::create_dir_all(&proc_dir).unwrap();

        std::fs::write(sys.join("cgroup.procs"), "").unwrap();
        std::fs::write(
            sys.join("memory.stat"),
            "anon 1000\nfile 200\nshmem 0\nkernel 500\n",
        )
        .unwrap();
        std::fs::write(sys.join("cpu.stat"), "usage_usec 3000000\n").unwrap();
        std::fs::write(
            proc_dir.join("meminfo"),
            "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 0 kB\n",
        )
        .unwrap();
        std::fs::write(
            proc_dir.join("stat"),
            "cpu  100 0 50 500 0 0 0 0\ncpu0 100 0 50 500 0 0 0 0\n",
        )
        .unwrap();

        let mut sampler = CollectorSampler::new(
            "node-a".into(),
            cg,
            proc_dir.clone(),
            proc_dir.join("meminfo"),
            String::new(),
            Vec::new(),
            None,
        );
        let snap = sampler.sample(SystemTime::now()).await;
        let state = CollectorState {
            snapshot: Arc::new(RwLock::new(snap)),
            draining: Arc::new(AtomicBool::new(false)),
        };

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, collector_router(state)).await;
        });

        let client = reqwest::Client::new();
        let health = client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), 204);

        let metrics = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(metrics.contains(r#"agent_resource_node_memory_used_bytes{node="node-a"}"#));
        assert!(metrics.contains(
            r#"agent_resource_cgroup_cpu_seconds_total{node="node-a",unit="system.slice"} 3"#
        ));

        let api_state: serde_json::Value = client
            .get(format!("http://{addr}/api/state"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(api_state["nodeName"], "node-a");
        assert_eq!(api_state["tier"], "collector");
    }

    #[tokio::test]
    async fn collector_enforces_pod_memory_high_when_enabled() {
        let dir = tempdir().unwrap();
        let cg = dir.path().join("cgroup");
        let proc_dir = dir.path().join("proc");
        let pod_dir = cg
            .join("kubepods.slice")
            .join("kubepods-burstable.slice")
            .join("kubepods-burstable-pod123.slice")
            .join("cri-containerd-abc.scope");
        std::fs::create_dir_all(&pod_dir).unwrap();
        std::fs::create_dir_all(&proc_dir).unwrap();

        let gib = 1024u64 * 1024 * 1024;
        std::fs::write(pod_dir.join("memory.max"), format!("{}\n", 10 * gib)).unwrap();
        std::fs::write(pod_dir.join("memory.high"), "max\n").unwrap();
        std::fs::write(
            proc_dir.join("meminfo"),
            "MemTotal: 65536000 kB\nMemAvailable: 40000000 kB\nSwapTotal: 0 kB\n",
        )
        .unwrap();
        std::fs::write(
            proc_dir.join("stat"),
            "cpu  100 0 50 500 0 0 0 0\ncpu0 100 0 50 500 0 0 0 0\n",
        )
        .unwrap();

        let mut sampler = CollectorSampler::new(
            "node-a".into(),
            cg,
            proc_dir.clone(),
            proc_dir.join("meminfo"),
            "kubepods.slice".into(),
            Vec::new(),
            None,
        );
        sampler.enforce_pod_memory_high = true;
        let _ = sampler.sample(SystemTime::now()).await;

        let written_high: u64 = std::fs::read_to_string(pod_dir.join("memory.high"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(written_high, 8 * gib);
    }
}

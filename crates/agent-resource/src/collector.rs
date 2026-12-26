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
use crate::{
    DEFAULT_GRACEFUL_DRAIN_TIMEOUT, parse_env_bool, parse_env_duration, serve_with_graceful_drain,
    wait_for_shutdown,
};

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
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .route("/api/state", get(handle_api_state))
        .with_state(state)
}

async fn handle_healthz() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_readyz(State(state): State<CollectorState>) -> Response {
    if state.draining.load(Ordering::SeqCst) {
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

#[derive(Debug, Clone, PartialEq)]
pub struct CollectorConfig {
    pub cgroup_root: PathBuf,
    pub proc_root: PathBuf,
    pub meminfo: PathBuf,
    pub node: String,
    pub pods_slice: String,
    pub interval: Duration,
    pub listen_addr: SocketAddr,
    pub drain_timeout: Duration,
    pub enforce_pod_memory_high: bool,
    pub soft_overhead: SoftOverheadPolicy,
    pub node_host_ip: Option<String>,
    pub token_file: PathBuf,
    pub ca_file: PathBuf,
    pub kubelet_stats_port: u16,
    pub kubelet_stats_max_age: Duration,
    pub kubelet_stats_timeout: Duration,
}

impl CollectorConfig {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let cgroup_root = PathBuf::from(
            get("CGROUP_ROOT")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/sys/fs/cgroup".to_string()),
        );
        let proc_root = PathBuf::from(
            get("PROC_ROOT")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/proc".to_string()),
        );
        let meminfo = get("MEMINFO")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| proc_root.join("meminfo"));
        let node = get("NODE_NAME")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "unknown".to_string());
        let pods_slice = get("PODS_CGROUP").unwrap_or_default();
        let interval = match get("SAMPLE_INTERVAL") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "SAMPLE_INTERVAL")?,
            _ => Duration::from_secs(10),
        };
        let listen_raw = get("LISTEN")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ":8080".into());
        let listen_addr: SocketAddr =
            parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN address: {e}"))?;
        let drain_timeout = match get("DRAIN_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_TIMEOUT")?,
            _ => DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        };
        let enforce_pod_memory_high = match get("ENFORCE_POD_MEMORY_HIGH") {
            Some(raw) if !raw.trim().is_empty() => parse_env_bool(&raw, "ENFORCE_POD_MEMORY_HIGH")?,
            _ => false,
        };
        let soft_overhead = SoftOverheadPolicy::from_env(&get)?;
        let node_host_ip = get("NODE_HOST_IP")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let token_file = PathBuf::from(
            get("KUBERNETES_SERVICE_ACCOUNT_TOKEN")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "/var/run/secrets/kubernetes.io/serviceaccount/token".into()),
        );
        let ca_file = get("KUBERNETES_SERVICE_ACCOUNT_CA")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| service_account_ca(&token_file));
        let kubelet_stats_port = match get("KUBELET_STATS_PORT") {
            Some(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u16>()
                .map_err(|e| format!("invalid KUBELET_STATS_PORT {raw:?}: {e}"))?,
            _ => 10250,
        };
        if kubelet_stats_port == 0 {
            return Err("invalid KUBELET_STATS_PORT: must be > 0".to_string());
        }
        let kubelet_stats_max_age = match get("KUBELET_STATS_MAX_AGE") {
            Some(raw) if !raw.trim().is_empty() => {
                parse_env_duration(&raw, "KUBELET_STATS_MAX_AGE")?
            }
            _ => Duration::from_secs(120),
        };
        let kubelet_stats_timeout = match get("KUBELET_STATS_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => {
                parse_env_duration(&raw, "KUBELET_STATS_TIMEOUT")?
            }
            _ => Duration::from_secs(8),
        };
        Ok(Self {
            cgroup_root,
            proc_root,
            meminfo,
            node,
            pods_slice,
            interval,
            listen_addr,
            drain_timeout,
            enforce_pod_memory_high,
            soft_overhead,
            node_host_ip,
            token_file,
            ca_file,
            kubelet_stats_port,
            kubelet_stats_max_age,
            kubelet_stats_timeout,
        })
    }
}

/// Entrypoint for `AGENT_TIER=collector`.
pub async fn run_collector() -> Result<(), String> {
    let cfg = CollectorConfig::from_env(|k| std::env::var(k).ok())?;
    let port_str = cfg.kubelet_stats_port.to_string();
    let pod_storage = match cfg.node_host_ip.as_deref() {
        Some(host_ip) => Some(Arc::new(
            PodStorageCollector::new(
                &cfg.node,
                host_ip,
                &port_str,
                cfg.token_file,
                &cfg.ca_file,
                cfg.kubelet_stats_max_age,
                cfg.kubelet_stats_timeout,
            )
            .map_err(|e| format!("pod storage collector: {e}"))?,
        )),
        None => None,
    };

    let mut sampler = CollectorSampler::new(
        cfg.node,
        cfg.cgroup_root,
        cfg.proc_root,
        cfg.meminfo,
        cfg.pods_slice,
        Vec::new(),
        pod_storage,
    );
    sampler.enforce_pod_memory_high = cfg.enforce_pod_memory_high;
    sampler.soft_overhead = cfg.soft_overhead;

    let initial = sampler.sample(SystemTime::now()).await;
    let snapshot = Arc::new(RwLock::new(initial));
    let draining = Arc::new(AtomicBool::new(false));
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let snap_bg = snapshot.clone();
    let mut bg_shutdown_rx = shutdown_rx.clone();
    let sampler_handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cfg.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            tokio::select! {
                _ = wait_for_shutdown(&mut bg_shutdown_rx) => break,
                _ = ticker.tick() => {
                    let next = sampler.sample(SystemTime::now()).await;
                    *snap_bg.write().await = next;
                }
            }
        }
    });

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|e| e.to_string())?;
    let app = collector_router(CollectorState {
        snapshot,
        draining: draining.clone(),
    });
    let drain_flag = draining.clone();
    let tx_signal = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        drain_flag.store(true, Ordering::SeqCst);
        let _ = tx_signal.send(true);
    });
    let res = serve_with_graceful_drain(listener, app, draining, shutdown_rx, cfg.drain_timeout)
        .await
        .map_err(|e| format!("serve collector: {e}"));
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(cfg.drain_timeout, sampler_handle).await;
    res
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

    #[test]
    fn collector_config_fails_fast_on_malformed_env() {
        let env_of = |pairs: &[(&str, &str)]| {
            let map: HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |k: &str| map.get(k).cloned()
        };

        assert!(CollectorConfig::from_env(env_of(&[])).is_ok());
        assert!(CollectorConfig::from_env(env_of(&[("SAMPLE_INTERVAL", "bad")])).is_err());
        assert!(CollectorConfig::from_env(env_of(&[("SAMPLE_INTERVAL", "0s")])).is_err());
        assert!(
            CollectorConfig::from_env(env_of(&[("ENFORCE_POD_MEMORY_HIGH", "maybe")])).is_err()
        );
        assert!(CollectorConfig::from_env(env_of(&[("KUBELET_STATS_PORT", "0")])).is_err());
        assert!(CollectorConfig::from_env(env_of(&[("DRAIN_TIMEOUT", "0s")])).is_err());
    }

    #[tokio::test]
    async fn collector_readyz_flips_503_on_drain_while_healthz_stays_204() {
        let draining = Arc::new(AtomicBool::new(false));
        let state = CollectorState {
            snapshot: Arc::new(RwLock::new(Snapshot::default())),
            draining: draining.clone(),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, collector_router(state)).await;
        });
        let client = reqwest::Client::new();
        assert_eq!(
            client
                .get(format!("http://{addr}/readyz"))
                .send()
                .await
                .unwrap()
                .status(),
            204
        );
        draining.store(true, Ordering::SeqCst);
        assert_eq!(
            client
                .get(format!("http://{addr}/readyz"))
                .send()
                .await
                .unwrap()
                .status(),
            503
        );
        assert_eq!(
            client
                .get(format!("http://{addr}/healthz"))
                .send()
                .await
                .unwrap()
                .status(),
            204
        );
    }
}

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::net::TcpListener;

use agent_resource_core::cgroup::host_memory;
use agent_resource_core::memory_policy::HostMemorySnapshot;
use agent_resource_core::parse_listen_addr;

use crate::approval_reader::shutdown_signal;
use crate::peers::PeerPool;
use crate::raise::{HostRaiseRequest, apply_host_raise};

const HOST_AGENT_MAX_BODY: usize = 64 << 10;

#[derive(Clone)]
pub struct HostServerState {
    pub node_name: String,
    pub peers: PeerPool,
    pub draining: Arc<AtomicBool>,
}

pub fn host_agent_router(state: HostServerState) -> Router {
    Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .route("/status", get(handle_status))
        .route("/peers", get(handle_peers))
        .route("/raise", post(handle_raise))
        .layer(DefaultBodyLimit::max(HOST_AGENT_MAX_BODY))
        .with_state(state)
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn handle_readyz(State(st): State<HostServerState>) -> impl IntoResponse {
    if st.draining.load(Ordering::Relaxed) {
        (StatusCode::SERVICE_UNAVAILABLE, "draining\n")
    } else {
        (StatusCode::OK, "ok\n")
    }
}

async fn handle_metrics(State(st): State<HostServerState>) -> impl IntoResponse {
    let mut out = String::new();
    let up = i32::from(!st.draining.load(Ordering::Relaxed));
    out.push_str("# HELP agent_resource_up 1 while host agent is serving.\n");
    out.push_str("# TYPE agent_resource_up gauge\n");
    out.push_str(&format!(
        "agent_resource_up{{node=\"{}\"}} {up}\n",
        st.node_name
    ));
    let (total, avail, _swap) = host_memory(Path::new("/proc/meminfo"));
    if total > 0 {
        out.push_str("# HELP agent_resource_host_memory_total_bytes Host RAM total.\n");
        out.push_str("# TYPE agent_resource_host_memory_total_bytes gauge\n");
        out.push_str(&format!(
            "agent_resource_host_memory_total_bytes{{node=\"{}\"}} {total}\n",
            st.node_name
        ));
        out.push_str("# HELP agent_resource_host_memory_available_bytes Host RAM available.\n");
        out.push_str("# TYPE agent_resource_host_memory_available_bytes gauge\n");
        out.push_str(&format!(
            "agent_resource_host_memory_available_bytes{{node=\"{}\"}} {avail}\n",
            st.node_name
        ));
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out)
}

async fn handle_status(State(st): State<HostServerState>) -> impl IntoResponse {
    let (total, avail, swap) = host_memory(Path::new("/proc/meminfo"));
    Json(serde_json::json!({
        "node": st.node_name,
        "ready": !st.draining.load(Ordering::Relaxed),
        "memoryTotalBytes": total,
        "memoryAvailableBytes": avail,
        "swapTotalBytes": swap,
    }))
}

async fn handle_peers(State(st): State<HostServerState>) -> impl IntoResponse {
    let list = st.peers.probe_all().await;
    Json(list)
}

async fn handle_raise(Json(req): Json<HostRaiseRequest>) -> impl IntoResponse {
    let host = HostMemorySnapshot::read_local().unwrap_or_default();
    match tokio::task::spawn_blocking(move || apply_host_raise(&req, &host)).await {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Runs the host-level `agent-resource` daemon (`AGENT_TIER=agent` or unset).
pub async fn run_host_agent() -> Result<(), String> {
    let listen_raw = std::env::var("LISTEN").unwrap_or_else(|_| ":8080".to_string());
    let listen_addr: SocketAddr =
        parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN: {e}"))?;
    let node_name = std::env::var("NODE_NAME").unwrap_or_else(|_| {
        std::fs::read_to_string("/etc/hostname")
            .unwrap_or_else(|_| "unknown".into())
            .trim()
            .to_string()
    });
    let peers_spec = std::env::var("PEERS").unwrap_or_default();

    let draining = Arc::new(AtomicBool::new(false));
    let state = HostServerState {
        node_name,
        peers: PeerPool::from_spec(&peers_spec),
        draining: draining.clone(),
    };

    let listener = TcpListener::bind(listen_addr)
        .await
        .map_err(|e| format!("bind {listen_addr}: {e}"))?;
    let app = host_agent_router(state);
    let drain_flag = draining.clone();
    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            shutdown_signal().await;
            drain_flag.store(true, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(200)).await;
        })
        .await
        .map_err(|e| format!("serve host agent: {e}"))
}

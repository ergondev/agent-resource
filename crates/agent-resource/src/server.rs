use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use tokio::net::TcpListener;

use agent_resource_broker::common::ApiError;
use agent_resource_core::cgroup::host_memory;
use agent_resource_core::kube::extract_bearer;
use agent_resource_core::memory_policy::HostMemorySnapshot;
use agent_resource_core::parse_listen_addr;

use crate::approval_reader::shutdown_signal;
use crate::peers::PeerPool;
use crate::raise::{HostRaiseRequest, apply_host_raise};

const HOST_AGENT_MAX_BODY: usize = 64 << 10;
pub const DEFAULT_HOST_AGENT_LISTEN: &str = "127.0.0.1:8080";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAgentConfig {
    pub listen_addr: SocketAddr,
    pub node_name: String,
    pub peers_spec: String,
    pub auth_token: Option<String>,
}

impl HostAgentConfig {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let listen_raw = get("LISTEN")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_HOST_AGENT_LISTEN.to_string());
        let listen_addr: SocketAddr =
            parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN: {e}"))?;
        let node_name = get("NODE_NAME")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                std::fs::read_to_string("/etc/hostname")
                    .unwrap_or_else(|_| "unknown".into())
                    .trim()
                    .to_string()
            });
        let peers_spec = get("PEERS").unwrap_or_default();
        let auth_token = get("AGENT_RESOURCE_HOST_TOKEN")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let cfg = Self {
            listen_addr,
            node_name,
            peers_spec,
            auth_token,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !self.listen_addr.ip().is_loopback() && self.auth_token.is_none() {
            return Err(format!(
                "refusing to bind host agent to non-loopback address {} without AGENT_RESOURCE_HOST_TOKEN configured",
                self.listen_addr
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct HostServerState {
    pub node_name: String,
    pub peers: PeerPool,
    pub draining: Arc<AtomicBool>,
    pub auth_token: Option<String>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

async fn handle_raise(
    State(st): State<HostServerState>,
    headers: HeaderMap,
    Json(req): Json<HostRaiseRequest>,
) -> impl IntoResponse {
    let token_verified = match st.auth_token.as_deref() {
        Some(expected) => {
            let raw = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            let Some(provided) = extract_bearer(raw) else {
                return ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "Authorization: Bearer token is required",
                )
                .into_response();
            };
            if !constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
                return ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "invalid Authorization: Bearer token",
                )
                .into_response();
            }
            true
        }
        None => false,
    };
    if !req.auto && !token_verified {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "owner_auth_required",
            "manual owner raises require a verified AGENT_RESOURCE_HOST_TOKEN",
        )
        .into_response();
    }
    let host = HostMemorySnapshot::read_local().unwrap_or_default();
    match tokio::task::spawn_blocking(move || apply_host_raise(&req, &host)).await {
        Ok(Ok(resp)) => (StatusCode::OK, Json(resp)).into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

/// Runs the host-level `agent-resource` daemon (`AGENT_TIER=agent` or unset).
pub async fn run_host_agent() -> Result<(), String> {
    let cfg = HostAgentConfig::from_env(|k| std::env::var(k).ok())?;
    run_host_agent_with_config(cfg).await
}

pub async fn run_host_agent_with_config(cfg: HostAgentConfig) -> Result<(), String> {
    cfg.validate()?;
    let draining = Arc::new(AtomicBool::new(false));
    let state = HostServerState {
        node_name: cfg.node_name,
        peers: PeerPool::from_spec(&cfg.peers_spec),
        draining: draining.clone(),
        auth_token: cfg.auth_token,
    };

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.listen_addr))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn host_agent_defaults_to_loopback_and_rejects_non_loopback_without_token() {
        let default_cfg = HostAgentConfig::from_env(env_map(&[])).expect("default loopback config");
        assert_eq!(default_cfg.listen_addr, "127.0.0.1:8080".parse().unwrap());
        assert!(default_cfg.auth_token.is_none());

        let err = HostAgentConfig::from_env(env_map(&[("LISTEN", "0.0.0.0:8080")])).unwrap_err();
        assert!(
            err.contains("AGENT_RESOURCE_HOST_TOKEN"),
            "unexpected error: {err}"
        );

        let colon_err = HostAgentConfig::from_env(env_map(&[("LISTEN", ":8080")])).unwrap_err();
        assert!(
            colon_err.contains("AGENT_RESOURCE_HOST_TOKEN"),
            "unexpected error: {colon_err}"
        );

        let ok_cfg = HostAgentConfig::from_env(env_map(&[
            ("LISTEN", "0.0.0.0:8080"),
            ("AGENT_RESOURCE_HOST_TOKEN", "secret-host-token"),
        ]))
        .expect("non-loopback with token");
        assert_eq!(ok_cfg.listen_addr, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(ok_cfg.auth_token.as_deref(), Some("secret-host-token"));
    }

    #[tokio::test]
    async fn host_agent_raise_enforces_bearer_token_and_rejects_unauthenticated_owner_raise() {
        // 1. With auth_token configured, missing or wrong bearer token fails with 401.
        let state = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: Some("top-secret-token".into()),
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, host_agent_router(state)).await;
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        let no_auth = http
            .post(format!("{base}/raise"))
            .json(&json!({"unit": "test.scope", "memory_max": "8G", "auto": true}))
            .send()
            .await
            .unwrap();
        assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

        let wrong_auth = http
            .post(format!("{base}/raise"))
            .bearer_auth("wrong-token")
            .json(&json!({"unit": "test.scope", "memory_max": "8G", "auto": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_auth.status(), StatusCode::UNAUTHORIZED);

        // 2. Without auth_token configured (loopback), auto: false ("owner") raise fails closed with 403.
        let loopback_state = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
        };
        let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = ln2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln2, host_agent_router(loopback_state)).await;
        });
        let base2 = format!("http://{addr2}");

        let owner_no_token = http
            .post(format!("{base2}/raise"))
            .json(&json!({"unit": "test.scope", "memory_max": "8G", "auto": false}))
            .send()
            .await
            .unwrap();
        assert_eq!(owner_no_token.status(), StatusCode::FORBIDDEN);
    }
}

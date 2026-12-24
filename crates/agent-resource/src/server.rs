use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use tokio::net::TcpListener;

use agent_resource_broker::approval_backend::{ApprovalBackend, HttpApprovalBackend};
use agent_resource_broker::common::ApiError;
use agent_resource_broker::ledger::{Ledger, LedgerError, MemLedger, SpentApproval};
use agent_resource_broker::structured_approvals::{
    approval_required_response, build_host_raise_request, clamp_memory_to_live_headroom,
    verify_decision,
};
use agent_resource_core::cgroup::host_memory;
use agent_resource_core::cpulimits::parse_cpu_quota_pct;
use agent_resource_core::kube::extract_bearer;
use agent_resource_core::memory_policy::{AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy};
use agent_resource_core::parse_listen_addr;
use agent_resource_core::units::{format_size, parse_size};

use crate::approval_reader::shutdown_signal;
use crate::broker_server::DEFAULT_APPROVAL_WINDOW;
use crate::peers::PeerPool;
use crate::raise::{HostRaiseRequest, apply_host_raise, plan_host_raise};

const HOST_AGENT_MAX_BODY: usize = 64 << 10;
pub const DEFAULT_HOST_AGENT_LISTEN: &str = "127.0.0.1:8080";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAgentConfig {
    pub listen_addr: SocketAddr,
    pub node_name: String,
    pub peers_spec: String,
    pub auth_token: Option<String>,
    pub approval_backend_url: Option<String>,
    pub approval_backend_token_file: Option<PathBuf>,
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
        let approval_backend_url = get("APPROVAL_BACKEND_URL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let approval_backend_token_file = get("APPROVAL_BACKEND_TOKEN_FILE")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let cfg = Self {
            listen_addr,
            node_name,
            peers_spec,
            auth_token,
            approval_backend_url,
            approval_backend_token_file,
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
    pub approval_backend: Option<Arc<dyn ApprovalBackend>>,
    pub ledger: Arc<dyn Ledger>,
    pub approval_window: Duration,
    /// Optional host snapshot override (used by tests to avoid reading `/proc`).
    pub host_snapshot_override: Option<HostMemorySnapshot>,
    /// When true, skip the D-Bus `SetUnitProperties` call and return the planned response (for tests).
    pub dry_run_apply: bool,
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
    let host = st
        .host_snapshot_override
        .unwrap_or_else(|| HostMemorySnapshot::read_local().unwrap_or_default());

    let mut effective_req = req;
    let mut granted_bytes_meta: Option<u64> = None;
    let mut applied_bytes_meta: Option<u64> = None;
    let mut clamped_meta = false;
    let mut claimed_ledger_id: Option<String> = None;

    if !effective_req.auto {
        if let Some(ref backend) = st.approval_backend {
            let auto_policy =
                AutoRaisePolicy::from_env(|k| std::env::var(k).ok()).unwrap_or_default();
            let current_mem = if !effective_req.current_memory_max.trim().is_empty() {
                parse_size(&effective_req.current_memory_max)
                    .ok()
                    .filter(|b| !b.inf)
                    .map(|b| b.v)
                    .unwrap_or(0)
            } else {
                0
            };
            let requested_mem = if !effective_req.memory_max.trim().is_empty() {
                match parse_size(&effective_req.memory_max) {
                    Ok(p) if !p.inf => Some(p.v),
                    Ok(_) => {
                        return ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "bad_size",
                            "memory_max must be finite",
                        )
                        .into_response();
                    }
                    Err(e) => {
                        return ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "bad_size",
                            format!("invalid memory_max: {e}"),
                        )
                        .into_response();
                    }
                }
            } else if !effective_req.memory_high.trim().is_empty() {
                match parse_size(&effective_req.memory_high) {
                    Ok(p) if !p.inf => Some(p.v),
                    Ok(_) => {
                        return ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "bad_size",
                            "memory_high must be finite",
                        )
                        .into_response();
                    }
                    Err(e) => {
                        return ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "bad_size",
                            format!("invalid memory_high: {e}"),
                        )
                        .into_response();
                    }
                }
            } else {
                None
            };
            let requested_cpu_milli = if !effective_req.cpu_quota.trim().is_empty() {
                match parse_cpu_quota_pct(&effective_req.cpu_quota) {
                    Ok(pct) => Some(pct.saturating_mul(10)),
                    Err(e) => {
                        return ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "bad_cpu",
                            format!("invalid cpu_quota: {e}"),
                        )
                        .into_response();
                    }
                }
            } else {
                None
            };
            if requested_mem.is_none() && requested_cpu_milli.is_none() {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "empty_raise",
                    "specify at least one of memory_high, memory_max, or cpu_quota",
                )
                .into_response();
            }

            let now = Utc::now();
            let explicit_id = (!effective_req.approval_id.trim().is_empty())
                .then_some(effective_req.approval_id.as_str());
            let approval_req = build_host_raise_request(
                &st.node_name,
                effective_req.unit.trim(),
                current_mem,
                requested_mem,
                requested_cpu_milli.map(|c| c.max(0) as u64),
                &host,
                auto_policy.min_free_ratio,
                &effective_req.reason,
                explicit_id,
                now,
                st.approval_window,
            );

            let decision = match backend.get_decision(&approval_req.approval_id).await {
                Ok(Some(d)) => Some(d),
                Ok(None) if explicit_id.is_some() => backend
                    .get_decision_by_id(&approval_req.approval_id)
                    .await
                    .ok()
                    .flatten(),
                Ok(None) => None,
                Err(e) => {
                    return ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "approval_backend_error",
                        format!("cannot read structured approval: {e}"),
                    )
                    .into_response();
                }
            };

            let Some(decision) = decision else {
                let receipt = match backend.submit(&approval_req).await {
                    Ok(r) => Some(r),
                    Err(e) => {
                        return ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            "approval_backend_error",
                            format!("cannot submit structured approval: {e}"),
                        )
                        .into_response();
                    }
                };
                return approval_required_response(&approval_req, receipt.as_ref());
            };

            let grant = match verify_decision(&approval_req, &decision, now, st.approval_window) {
                Ok(g) => g,
                Err(e) => return e.into_response(),
            };

            if let Some(granted_mem) = grant.granted.memory_bytes {
                let min_bytes = current_mem.max(256 << 20);
                let live_host = st
                    .host_snapshot_override
                    .unwrap_or_else(|| HostMemorySnapshot::read_local().unwrap_or_default());
                let clamped = match clamp_memory_to_live_headroom(
                    granted_mem,
                    current_mem,
                    min_bytes,
                    Some(&live_host),
                    auto_policy.min_free_ratio,
                ) {
                    Ok(c) => c,
                    Err(e) => return e.into_response(),
                };
                granted_bytes_meta = Some(clamped.granted_bytes);
                applied_bytes_meta = Some(clamped.applied_bytes);
                clamped_meta = clamped.clamped;
                effective_req.memory_max = format_size(clamped.applied_bytes);
                effective_req.memory_high.clear();
            }
            if let Some(granted_cpu) = grant.granted.cpu_millis {
                let pct = (granted_cpu / 10).max(50);
                effective_req.cpu_quota = format!("{pct}%");
            }

            let claim_id = format!("host-raise:{}", grant.approval_id);
            let spent = SpentApproval {
                id: claim_id.clone(),
                use_kind: "host-raise".to_string(),
                pod_uid: String::new(),
                pod: effective_req.unit.trim().to_string(),
                session: String::new(),
                thread: String::new(),
                request_id: String::new(),
                at: now,
                keep_until: None,
                review_node: st.node_name.clone(),
                result: None,
            };
            if let Err(e) = st.ledger.claim(spent).await {
                if matches!(e, LedgerError::ApprovalSpent) {
                    return ApiError::new(
                        StatusCode::CONFLICT,
                        "approval_spent",
                        "approval already spent",
                    )
                    .into_response();
                }
                return ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "ledger_unavailable",
                    format!("cannot claim host-raise approval: {e}"),
                )
                .into_response();
            }
            claimed_ledger_id = Some(claim_id);
        } else if !token_verified {
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "owner_auth_required",
                "manual owner raises require a verified AGENT_RESOURCE_HOST_TOKEN",
            )
            .into_response();
        }
    }

    let apply_result = if st.dry_run_apply {
        plan_host_raise(
            &effective_req,
            &host,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
        )
        .map(|(_, r)| r)
    } else {
        match tokio::task::spawn_blocking(move || apply_host_raise(&effective_req, &host)).await {
            Ok(res) => res,
            Err(e) => {
                if let Some(ref cid) = claimed_ledger_id {
                    let _ = st.ledger.release(cid).await;
                }
                return (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response();
            }
        }
    };

    match apply_result {
        Ok(mut resp) => {
            resp.granted_bytes = granted_bytes_meta;
            resp.applied_bytes = applied_bytes_meta;
            resp.clamped = clamped_meta;
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => {
            if let Some(ref cid) = claimed_ledger_id {
                let _ = st.ledger.release(cid).await;
            }
            e.into_response()
        }
    }
}

/// Runs the host-level `agent-resource` daemon (`AGENT_TIER=agent` or unset).
pub async fn run_host_agent() -> Result<(), String> {
    let cfg = HostAgentConfig::from_env(|k| std::env::var(k).ok())?;
    run_host_agent_with_config(cfg).await
}

pub async fn run_host_agent_with_config(cfg: HostAgentConfig) -> Result<(), String> {
    cfg.validate()?;
    let approval_backend = match cfg.approval_backend_url {
        Some(url) => Some(Arc::new(
            HttpApprovalBackend::new(url, cfg.approval_backend_token_file.clone())
                .map_err(|e| format!("approval backend: {e}"))?,
        ) as Arc<dyn ApprovalBackend>),
        None => None,
    };
    let draining = Arc::new(AtomicBool::new(false));
    let state = HostServerState {
        node_name: cfg.node_name,
        peers: PeerPool::from_spec(&cfg.peers_spec),
        draining: draining.clone(),
        auth_token: cfg.auth_token,
        approval_backend,
        ledger: Arc::new(MemLedger::default()),
        approval_window: DEFAULT_APPROVAL_WINDOW,
        host_snapshot_override: None,
        dry_run_apply: false,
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
            approval_backend: None,
            ledger: Arc::new(MemLedger::default()),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            host_snapshot_override: None,
            dry_run_apply: false,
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
            approval_backend: None,
            ledger: Arc::new(MemLedger::default()),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            host_snapshot_override: None,
            dry_run_apply: false,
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

    #[tokio::test]
    async fn host_agent_structured_approval_applies_owner_values_clamps_and_blocks_replay() {
        use agent_resource_broker::approval_backend::InMemoryApprovalBackend;
        use agent_resource_core::approval_contract::{
            APPROVAL_CONTRACT_VERSION, ApprovedParameters, DecisionActorKind, DecisionStatus,
            StructuredApprovalDecision,
        };
        use agent_resource_core::cgroup::Pressure;
        use agent_resource_core::memory_policy::HostMemorySnapshot;

        let gib = 1024u64 * 1024 * 1024;
        let backend = Arc::new(InMemoryApprovalBackend::new());
        let state = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
            approval_backend: Some(backend.clone()),
            ledger: Arc::new(MemLedger::default()),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            // 64 GiB total, 26 GiB available, 25% reserve = 16 GiB -> 10 GiB live headroom cap.
            host_snapshot_override: Some(HostMemorySnapshot {
                total_bytes: 64 * gib,
                available_bytes: 26 * gib,
                swap_total_bytes: 8 * gib,
                swap_free_bytes: 8 * gib,
                psi_some: Pressure::default(),
                psi_full: Pressure::default(),
                psi_available: true,
            }),
            dry_run_apply: true,
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, host_agent_router(state)).await;
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. Initial owner raise returns 403 approval_required with card_url & approval_request.
        let r1 = http
            .post(format!("{base}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "20G",
                "cpu_quota": "800%",
                "auto": false,
                "reason": "large rust build"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::FORBIDDEN);
        let b1: serde_json::Value = r1.json().await.unwrap();
        assert_eq!(b1["code"], "approval_required");
        let approval_id = b1["approval_id"].as_str().unwrap().to_string();
        let request_hash = b1["approval_request"]["request_hash"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Owner grants 16 GiB memory and 6000m CPU; live headroom is 10 GiB so it clamps.
        backend
            .record_decision(StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: approval_id.clone(),
                request_hash,
                decision: DecisionStatus::Approved,
                decided_by: "owner@example".into(),
                actor_kind: DecisionActorKind::Owner,
                decided_at: Utc::now(),
                settled: true,
                granted: ApprovedParameters {
                    memory_bytes: Some(16 * gib),
                    cpu_millis: Some(6000),
                    ..Default::default()
                },
                reason: None,
            })
            .await;

        let r2 = http
            .post(format!("{base}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "20G",
                "cpu_quota": "800%",
                "auto": false,
                "reason": "large rust build",
                "approvalId": approval_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::OK);
        let b2: serde_json::Value = r2.json().await.unwrap();
        assert_eq!(b2["unit"], "agents-build.slice");
        assert_eq!(b2["approvedBy"], "owner");
        assert_eq!(b2["grantedBytes"], 16 * gib);
        assert_eq!(b2["appliedBytes"], 10 * gib);
        assert_eq!(b2["clamped"], true);

        // 3. Replaying the same one-shot approval_id fails with 409 approval_spent.
        let r3 = http
            .post(format!("{base}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "20G",
                "cpu_quota": "800%",
                "auto": false,
                "reason": "large rust build",
                "approvalId": approval_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::CONFLICT);
        let b3: serde_json::Value = r3.json().await.unwrap();
        assert_eq!(b3["code"], "approval_spent");
    }
}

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

use agent_resource_broker::approval_backend::{
    ApprovalBackend, HttpApprovalBackend, SubmittedRequestStore,
};
use agent_resource_broker::common::ApiError;
use agent_resource_broker::ledger::{
    FileLedger, LEDGER_SWEEP_PERIOD, Ledger, LedgerError, SpentApproval, sweep_cutoff,
};
use agent_resource_broker::structured_approvals::{
    approval_required_response, build_host_raise_request, clamp_memory_to_live_headroom,
    verify_decision,
};
use agent_resource_core::approval_contract::is_valid_approval_id;
use agent_resource_core::cgroup::host_memory;
use agent_resource_core::cpulimits::parse_cpu_quota_pct;
use agent_resource_core::dbus::SystemdUserApplier;
use agent_resource_core::kube::extract_bearer;
use agent_resource_core::memory_policy::{AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy};
use agent_resource_core::parse_listen_addr;
use agent_resource_core::units::parse_size;

use crate::approval_reader::shutdown_signal;
use crate::broker_server::DEFAULT_APPROVAL_WINDOW;
use crate::peers::PeerPool;
use crate::raise::{
    HOST_MAX_CPU_QUOTA_PCT, HostRaiseRequest, apply_host_raise, plan_host_raise_with_current,
};
use crate::{
    DEFAULT_DRAIN_GRACE_PERIOD, DEFAULT_GRACEFUL_DRAIN_TIMEOUT, parse_env_bool, parse_env_duration,
    serve_with_graceful_drain_and_grace, validate_http_url_with_loopback, wait_for_shutdown,
};

const HOST_AGENT_MAX_BODY: usize = 64 << 10;
pub const DEFAULT_HOST_AGENT_LISTEN: &str = "127.0.0.1:8080";

/// Injectable reader returning a systemd unit's live `MemoryMax` in bytes (`Ok(None)` = infinity).
pub type UnitMemoryReaderFn = Arc<dyn Fn(&str) -> Result<Option<u64>, String> + Send + Sync>;

fn find_cgroup_memory_max(unit: &str) -> Result<Option<u64>, String> {
    fn walk(dir: &Path, target: &str, depth: usize) -> Option<PathBuf> {
        if depth > 6 {
            return None;
        }
        let rd = std::fs::read_dir(dir).ok()?;
        for entry in rd.flatten() {
            let path = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) if ft.is_dir() => ft,
                _ => continue,
            };
            let _ = ft;
            if entry.file_name().to_str() == Some(target) {
                let mem_max = path.join("memory.max");
                if mem_max.is_file() {
                    return Some(mem_max);
                }
            }
            if let Some(found) = walk(&path, target, depth + 1) {
                return Some(found);
            }
        }
        None
    }

    let root = Path::new("/sys/fs/cgroup");
    let mem_max_path = walk(root, unit, 0)
        .ok_or_else(|| format!("unit {unit:?} not found under /sys/fs/cgroup"))?;
    let raw = std::fs::read_to_string(&mem_max_path)
        .map_err(|e| format!("read {}: {e}", mem_max_path.display()))?;
    let trimmed = raw.trim();
    if trimmed == "max" {
        return Ok(None);
    }
    trimmed
        .parse::<u64>()
        .map(Some)
        .map_err(|e| format!("parse {} ({trimmed:?}): {e}", mem_max_path.display()))
}

/// Default live `MemoryMax` reader: queries the systemd user D-Bus manager first, then
/// falls back to reading `/sys/fs/cgroup/.../<unit>/memory.max`. Fails closed if neither succeeds.
pub fn default_unit_memory_reader() -> UnitMemoryReaderFn {
    Arc::new(|unit: &str| {
        if let Some(applier) = SystemdUserApplier::from_env()
            && let Ok(val) = applier.unit_memory_max(unit)
        {
            return Ok(val);
        }
        find_cgroup_memory_max(unit)
    })
}

fn log_host_backend_error(op: &str, err: &str) {
    eprintln!(
        "{}",
        serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "event": "host_approval_backend_error",
            "op": op,
            "error": err,
        })
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAgentConfig {
    pub listen_addr: SocketAddr,
    pub node_name: String,
    pub peers_spec: String,
    pub auth_token: Option<String>,
    pub approval_backend_url: Option<String>,
    pub approval_backend_token_file: Option<PathBuf>,
    pub approval_backend_allow_insecure_http: bool,
    pub approval_self_test_required: bool,
    pub ledger_path: PathBuf,
    pub drain_timeout: Duration,
    pub drain_grace_period: Duration,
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
        let approval_backend_allow_insecure_http = match get("APPROVAL_BACKEND_ALLOW_INSECURE_HTTP")
        {
            Some(v) if !v.trim().is_empty() => {
                parse_env_bool(&v, "APPROVAL_BACKEND_ALLOW_INSECURE_HTTP")?
            }
            _ => false,
        };
        let approval_backend_url = match get("APPROVAL_BACKEND_URL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(validate_http_url_with_loopback(
                &raw,
                "APPROVAL_BACKEND_URL",
                approval_backend_allow_insecure_http,
                true,
            )?),
            None => None,
        };
        let approval_backend_token_file = get("APPROVAL_BACKEND_TOKEN_FILE")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let approval_self_test_required = match get("APPROVAL_SELF_TEST_REQUIRED") {
            Some(v) if !v.trim().is_empty() => parse_env_bool(&v, "APPROVAL_SELF_TEST_REQUIRED")?,
            _ => true,
        };
        let drain_timeout = match get("DRAIN_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_TIMEOUT")?,
            _ => DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        };
        let drain_grace_period = match get("DRAIN_GRACE_PERIOD") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_GRACE_PERIOD")?,
            _ => DEFAULT_DRAIN_GRACE_PERIOD,
        };
        let ledger_path = get("AGENT_RESOURCE_HOST_LEDGER_PATH")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if let Some(state_home) = get("XDG_STATE_HOME").filter(|s| !s.trim().is_empty()) {
                    PathBuf::from(state_home.trim())
                        .join("agent-resource")
                        .join("host-ledger.json")
                } else if let Some(home) = get("HOME").filter(|s| !s.trim().is_empty()) {
                    PathBuf::from(home.trim())
                        .join(".local")
                        .join("state")
                        .join("agent-resource")
                        .join("host-ledger.json")
                } else {
                    PathBuf::from("/var/lib/agent-resource/host-ledger.json")
                }
            });
        let cfg = Self {
            listen_addr,
            node_name,
            peers_spec,
            auth_token,
            approval_backend_url,
            approval_backend_token_file,
            approval_backend_allow_insecure_http,
            approval_self_test_required,
            ledger_path,
            drain_timeout,
            drain_grace_period,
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
    pub submitted_requests: SubmittedRequestStore,
    pub approval_window: Duration,
    /// Injectable unit `MemoryMax` reader (defaults to systemd D-Bus + cgroup read).
    pub unit_memory_reader: UnitMemoryReaderFn,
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
    let mut resolved_current_mem: u64 = 0;

    let requests_memory =
        !effective_req.memory_max.trim().is_empty() || !effective_req.memory_high.trim().is_empty();
    let needs_unit_memory =
        effective_req.auto || (requests_memory && st.approval_backend.is_some());
    if needs_unit_memory {
        let unit = effective_req.unit.trim();
        if unit.is_empty()
            || (!unit.ends_with(".scope")
                && !unit.ends_with(".service")
                && !unit.ends_with(".slice"))
        {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_unit",
                "unit must be a valid systemd .scope, .service, or .slice name",
            )
            .into_response();
        }
        match (st.unit_memory_reader)(unit) {
            Ok(Some(bytes)) => resolved_current_mem = bytes,
            Ok(None) => resolved_current_mem = 0,
            Err(e) => {
                log_host_backend_error("unit_memory_reader", &e);
                return ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unit_memory_unavailable",
                    "cannot read current systemd/cgroup MemoryMax for unit",
                )
                .into_response();
            }
        }
    }

    if !effective_req.auto {
        if let Some(ref backend) = st.approval_backend {
            let auto_policy =
                AutoRaisePolicy::from_env(|k| std::env::var(k).ok()).unwrap_or_default();
            let current_mem = resolved_current_mem;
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
                .then_some(effective_req.approval_id.trim());
            let candidate_req = match build_host_raise_request(
                &st.node_name,
                effective_req.unit.trim(),
                current_mem,
                requested_mem,
                requested_cpu_milli.map(|c| c.max(0) as u64),
                &host,
                auto_policy.min_free_ratio,
                &effective_req.reason,
                None,
                now,
                st.approval_window,
            ) {
                Ok(r) => r,
                Err(e) => return e.into_response(),
            };

            let grant = match explicit_id {
                None => {
                    if let Some(existing) = st
                        .submitted_requests
                        .find_active_by_hash(
                            &candidate_req.action,
                            &candidate_req.request_hash,
                            now,
                        )
                        .await
                    {
                        match backend.get_decision(&existing.approval_id).await {
                            Ok(Some(_)) => {
                                st.submitted_requests
                                    .mark_settled(&existing.approval_id)
                                    .await;
                            }
                            Ok(None) => {
                                return approval_required_response(&existing.request, None);
                            }
                            Err(e) => {
                                log_host_backend_error("get_decision", &e.to_string());
                                return ApiError::new(
                                    StatusCode::BAD_GATEWAY,
                                    "approval_backend_error",
                                    "approval backend request failed",
                                )
                                .into_response();
                            }
                        }
                    }
                    let receipt = match backend.submit(&candidate_req).await {
                        Ok(r) => {
                            if r.approval_id != candidate_req.approval_id {
                                log_host_backend_error(
                                    "submit",
                                    &format!(
                                        "receipt approval_id {:?} != request approval_id {:?}",
                                        r.approval_id, candidate_req.approval_id
                                    ),
                                );
                                return ApiError::new(
                                    StatusCode::BAD_GATEWAY,
                                    "approval_backend_error",
                                    "approval backend returned mismatched receipt",
                                )
                                .into_response();
                            }
                            r
                        }
                        Err(e) => {
                            log_host_backend_error("submit", &e.to_string());
                            return ApiError::new(
                                StatusCode::BAD_GATEWAY,
                                "approval_backend_error",
                                "approval backend request failed",
                            )
                            .into_response();
                        }
                    };
                    st.submitted_requests
                        .record(candidate_req.clone(), now)
                        .await;
                    return approval_required_response(&candidate_req, Some(&receipt));
                }
                Some(raw_id) => {
                    if !is_valid_approval_id(raw_id) {
                        return ApiError::new(
                            StatusCode::BAD_REQUEST,
                            "invalid_approval_id",
                            "approval_id must match ^[A-Za-z0-9_-]{1,128}$",
                        )
                        .into_response();
                    }
                    let Some(stored) = st.submitted_requests.get(raw_id).await else {
                        return ApiError::new(
                            StatusCode::FORBIDDEN,
                            "approval_unknown",
                            "approval_id does not match a submitted approval request",
                        )
                        .into_response();
                    };
                    if stored.action != candidate_req.action
                        || stored.request_hash != candidate_req.request_hash
                    {
                        return ApiError::new(
                            StatusCode::FORBIDDEN,
                            "approval_mismatch",
                            "approval_id does not match the submitted request parameters",
                        )
                        .into_response();
                    }
                    let decision = match backend.get_decision(raw_id).await {
                        Ok(Some(d)) => Some(d),
                        Ok(None) => match backend.get_decision_by_id(raw_id).await {
                            Ok(d) => d,
                            Err(e) => {
                                log_host_backend_error("get_decision_by_id", &e.to_string());
                                return ApiError::new(
                                    StatusCode::BAD_GATEWAY,
                                    "approval_backend_error",
                                    "approval backend request failed",
                                )
                                .into_response();
                            }
                        },
                        Err(e) => {
                            log_host_backend_error("get_decision", &e.to_string());
                            return ApiError::new(
                                StatusCode::BAD_GATEWAY,
                                "approval_backend_error",
                                "approval backend request failed",
                            )
                            .into_response();
                        }
                    };
                    let Some(decision) = decision else {
                        if now > stored.expires_at {
                            return ApiError::new(
                                StatusCode::FORBIDDEN,
                                "approval_expired",
                                "approval request has expired",
                            )
                            .into_response();
                        }
                        return ApiError::new(
                            StatusCode::FORBIDDEN,
                            "approval_pending",
                            "approval decision is still pending",
                        )
                        .into_response();
                    };
                    if decision.settled {
                        st.submitted_requests.mark_settled(raw_id).await;
                    }
                    match verify_decision(&stored.request, &decision, now, st.approval_window) {
                        Ok(g) => g,
                        Err(e) => return e.into_response(),
                    }
                }
            };

            if let Some(granted_mem) = grant.granted.memory_bytes {
                let live_host = st
                    .host_snapshot_override
                    .unwrap_or_else(|| HostMemorySnapshot::read_local().unwrap_or_default());
                if live_host.total_bytes == 0 {
                    return ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "host_telemetry_unavailable",
                        "live host memory telemetry is unavailable; refusing memory raise",
                    )
                    .into_response();
                }
                let max_allowed = live_host.total_bytes.saturating_mul(3) / 4;
                let capped_mem = granted_mem.min(max_allowed);
                let min_bytes = current_mem.max(256 << 20).min(max_allowed);
                let clamped = match clamp_memory_to_live_headroom(
                    capped_mem,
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
                // Pass exact byte count so lossy human formatting cannot round limits up.
                effective_req.memory_max = clamped.applied_bytes.to_string();
                effective_req.memory_high.clear();
            }
            if let Some(granted_cpu) = grant.granted.cpu_millis {
                let pct = ((granted_cpu / 10) as i64).clamp(50, HOST_MAX_CPU_QUOTA_PCT);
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
                log_host_backend_error("ledger_claim", &e.to_string());
                return ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "ledger_unavailable",
                    "cannot claim host-raise approval",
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
        plan_host_raise_with_current(
            &effective_req,
            &host,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
            resolved_current_mem,
        )
        .map(|(_, r)| r)
    } else {
        match tokio::task::spawn_blocking(move || {
            apply_host_raise(&effective_req, &host, resolved_current_mem)
        })
        .await
        {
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
            HttpApprovalBackend::new_with_options(
                url,
                cfg.approval_backend_token_file.clone(),
                cfg.approval_backend_allow_insecure_http,
            )
            .map_err(|e| format!("approval backend: {e}"))?,
        ) as Arc<dyn ApprovalBackend>),
        None => None,
    };
    let ledger: Arc<dyn Ledger> = Arc::new(
        FileLedger::open(&cfg.ledger_path)
            .map_err(|e| format!("open host ledger {}: {e}", cfg.ledger_path.display()))?,
    );
    let sweep_ledger = ledger.clone();
    if cfg.approval_self_test_required
        && let Some(ref backend) = approval_backend
    {
        backend
            .self_test()
            .await
            .map_err(|e| format!("approval backend self-test failed: {e}"))?;
    }

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let mut sweep_shutdown_rx = shutdown_rx.clone();
    let sweep_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(LEDGER_SWEEP_PERIOD);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = wait_for_shutdown(&mut sweep_shutdown_rx) => break,
                _ = tick.tick() => {
                    let _ = sweep_ledger.sweep(sweep_cutoff(Utc::now())).await;
                }
            }
        }
    });

    let draining = Arc::new(AtomicBool::new(false));
    let state = HostServerState {
        node_name: cfg.node_name,
        peers: PeerPool::from_spec(&cfg.peers_spec),
        draining: draining.clone(),
        auth_token: cfg.auth_token,
        approval_backend,
        ledger,
        submitted_requests: SubmittedRequestStore::default(),
        approval_window: DEFAULT_APPROVAL_WINDOW,
        unit_memory_reader: default_unit_memory_reader(),
        host_snapshot_override: None,
        dry_run_apply: false,
    };

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.listen_addr))?;
    let app = host_agent_router(state);
    let drain_flag = draining.clone();
    let tx_signal = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        drain_flag.store(true, Ordering::SeqCst);
        let _ = tx_signal.send(true);
    });
    let res = serve_with_graceful_drain_and_grace(
        listener,
        app,
        draining,
        shutdown_rx,
        cfg.drain_grace_period,
        cfg.drain_timeout,
    )
    .await
    .map_err(|e| format!("serve host agent: {e}"));
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(cfg.drain_timeout, sweep_handle).await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_resource_broker::ledger::MemLedger;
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
            submitted_requests: SubmittedRequestStore::default(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Ok(Some(8 * 1024 * 1024 * 1024))),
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
            submitted_requests: SubmittedRequestStore::default(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Ok(Some(8 * 1024 * 1024 * 1024))),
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
            submitted_requests: SubmittedRequestStore::default(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Ok(None)),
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
                action: None,
                thread_id: None,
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

    #[tokio::test]
    async fn m1_host_raise_ignores_spoofed_current_memory_and_fails_closed_if_unreadable() {
        use agent_resource_core::cgroup::Pressure;
        use agent_resource_core::memory_policy::HostMemorySnapshot;

        let gib = 1024u64 * 1024 * 1024;
        let healthy_snap = HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure::default(),
            psi_full: Pressure::default(),
            psi_available: true,
        };

        // 1. Unit's real MemoryMax is 2 GiB, caller spoofs current_memory_max: "12G" and asks for "10G".
        // Auto-raise step max is 4 GiB, so delta (8 GiB) MUST be rejected with 403.
        let state_real = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
            approval_backend: None,
            ledger: Arc::new(MemLedger::default()),
            submitted_requests: SubmittedRequestStore::default(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(move |_| Ok(Some(2 * gib))),
            host_snapshot_override: Some(healthy_snap),
            dry_run_apply: true,
        };
        let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ln1.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln1, host_agent_router(state_real)).await;
        });
        let http = reqwest::Client::new();
        let spoof_res = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "10G",
                "current_memory_max": "12G",
                "auto": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(spoof_res.status(), StatusCode::FORBIDDEN);
        let spoof_body: serde_json::Value = spoof_res.json().await.unwrap();
        assert_eq!(spoof_body["code"], "auto_raise_denied");
        assert!(
            spoof_body["error"]
                .as_str()
                .unwrap_or("")
                .contains("step_too_large")
                || spoof_body["error"].as_str().unwrap_or("").contains("step")
                || spoof_body["error"].as_str().unwrap_or("").contains("4 GiB")
                || spoof_body["error"].as_str().unwrap_or("").contains("4GiB"),
            "unexpected auto_raise_denied body: {spoof_body}"
        );

        // 2. When unit_memory_reader fails, fail closed with 503 unit_memory_unavailable.
        let state_err = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
            approval_backend: None,
            ledger: Arc::new(MemLedger::default()),
            submitted_requests: SubmittedRequestStore::default(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Err("systemd unavailable".into())),
            host_snapshot_override: Some(healthy_snap),
            dry_run_apply: true,
        };
        let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = ln2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln2, host_agent_router(state_err)).await;
        });
        let unreadable_res = http
            .post(format!("http://{addr2}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "4G",
                "auto": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unreadable_res.status(), StatusCode::SERVICE_UNAVAILABLE);
        let unreadable_body: serde_json::Value = unreadable_res.json().await.unwrap();
        assert_eq!(unreadable_body["code"], "unit_memory_unavailable");
    }

    #[tokio::test]
    async fn h3_host_raise_fails_closed_on_missing_host_telemetry() {
        use agent_resource_broker::approval_backend::InMemoryApprovalBackend;
        use agent_resource_core::memory_policy::HostMemorySnapshot;

        let backend = Arc::new(InMemoryApprovalBackend::new());
        let state = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
            approval_backend: Some(backend),
            ledger: Arc::new(MemLedger::default()),
            submitted_requests: SubmittedRequestStore::default(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Ok(Some(2 * 1024 * 1024 * 1024))),
            host_snapshot_override: Some(HostMemorySnapshot::default()),
            dry_run_apply: true,
        };
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, host_agent_router(state)).await;
        });
        let http = reqwest::Client::new();

        // Both auto: true and auto: false must fail closed with 503 host_telemetry_unavailable.
        for auto in [true, false] {
            let res = http
                .post(format!("http://{addr}/raise"))
                .json(&json!({
                    "unit": "agents-build.slice",
                    "memory_max": "4G",
                    "auto": auto
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body: serde_json::Value = res.json().await.unwrap();
            assert_eq!(body["code"], "host_telemetry_unavailable");
        }
    }

    #[tokio::test]
    async fn m6_m7_l3_host_agent_file_ledger_persists_claims_and_validates_approval_ids() {
        use agent_resource_broker::approval_backend::InMemoryApprovalBackend;
        use agent_resource_core::approval_contract::{
            APPROVAL_CONTRACT_VERSION, ApprovedParameters, DecisionActorKind, DecisionStatus,
            StructuredApprovalDecision,
        };
        use agent_resource_core::cgroup::Pressure;
        use agent_resource_core::memory_policy::HostMemorySnapshot;

        let dir = tempfile::tempdir().unwrap();
        let ledger_path = dir.path().join("host-ledger.json");

        // Verify HostAgentConfig::from_env parses AGENT_RESOURCE_HOST_LEDGER_PATH and ALLOW_INSECURE_HTTP.
        let cfg = HostAgentConfig::from_env(env_map(&[
            (
                "AGENT_RESOURCE_HOST_LEDGER_PATH",
                ledger_path.to_str().unwrap(),
            ),
            ("APPROVAL_BACKEND_ALLOW_INSECURE_HTTP", "true"),
        ]))
        .unwrap();
        assert_eq!(cfg.ledger_path, ledger_path);
        assert!(cfg.approval_backend_allow_insecure_http);

        let gib = 1024u64 * 1024 * 1024;
        let snap = HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure::default(),
            psi_full: Pressure::default(),
            psi_available: true,
        };
        let backend = Arc::new(InMemoryApprovalBackend::new());
        let submitted = SubmittedRequestStore::default();
        let ledger1 = Arc::new(FileLedger::open(&ledger_path).unwrap());

        let state1 = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
            approval_backend: Some(backend.clone()),
            ledger: ledger1,
            submitted_requests: submitted.clone(),
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Ok(None)),
            host_snapshot_override: Some(snap),
            dry_run_apply: true,
        };
        let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ln1.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln1, host_agent_router(state1)).await;
        });
        let http = reqwest::Client::new();

        // Invalid approvalId -> 400 invalid_approval_id.
        let bad = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "12G",
                "auto": false,
                "approvalId": "bad id!"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            bad.json::<serde_json::Value>().await.unwrap()["code"],
            "invalid_approval_id"
        );

        // Unknown approvalId -> 403 approval_unknown.
        let unk = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "12G",
                "auto": false,
                "approvalId": "appr-unknown-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(unk.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            unk.json::<serde_json::Value>().await.unwrap()["code"],
            "approval_unknown"
        );

        // Identical pending retries reuse the same random approval_id (prevents card flood).
        let req_a: serde_json::Value = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({"unit": "agents-build.slice", "memory_max": "12G", "auto": false}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let req_b: serde_json::Value = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({"unit": "agents-build.slice", "memory_max": "12G", "auto": false}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id_a = req_a["approval_id"].as_str().unwrap().to_string();
        let id_b = req_b["approval_id"].as_str().unwrap().to_string();
        assert_eq!(id_a, id_b);
        assert!(id_a.starts_with("appr-"));

        let hash_a = req_a["approval_request"]["request_hash"]
            .as_str()
            .unwrap()
            .to_string();
        backend
            .record_decision(StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: id_a.clone(),
                request_hash: hash_a,
                decision: DecisionStatus::Approved,
                decided_by: "owner@example".into(),
                actor_kind: DecisionActorKind::Owner,
                decided_at: Utc::now(),
                settled: true,
                granted: ApprovedParameters {
                    memory_bytes: Some(12 * gib),
                    ..Default::default()
                },
                action: None,
                thread_id: None,
                reason: None,
            })
            .await;

        // Once settled, a subsequent identical request gets a fresh random approval_id (M7).
        let req_c: serde_json::Value = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({"unit": "agents-build.slice", "memory_max": "12G", "auto": false}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let id_c = req_c["approval_id"].as_str().unwrap().to_string();
        assert_ne!(id_a, id_c);
        assert!(id_c.starts_with("appr-"));

        let ok = http
            .post(format!("http://{addr1}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "12G",
                "auto": false,
                "approvalId": id_a
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        // Simulate daemon restart opening the same persisted FileLedger -> replay must fail with 409 approval_spent!
        let ledger2 = Arc::new(FileLedger::open(&ledger_path).unwrap());
        let state2 = HostServerState {
            node_name: "node-a".into(),
            peers: PeerPool::from_spec(""),
            draining: Arc::new(AtomicBool::new(false)),
            auth_token: None,
            approval_backend: Some(backend),
            ledger: ledger2,
            submitted_requests: submitted,
            approval_window: DEFAULT_APPROVAL_WINDOW,
            unit_memory_reader: Arc::new(|_| Ok(None)),
            host_snapshot_override: Some(snap),
            dry_run_apply: true,
        };
        let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = ln2.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln2, host_agent_router(state2)).await;
        });

        let replay = http
            .post(format!("http://{addr2}/raise"))
            .json(&json!({
                "unit": "agents-build.slice",
                "memory_max": "12G",
                "auto": false,
                "approvalId": id_a
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status(), StatusCode::CONFLICT);
        assert_eq!(
            replay.json::<serde_json::Value>().await.unwrap()["code"],
            "approval_spent"
        );
    }

    #[test]
    fn host_agent_config_accepts_loopback_http_and_rejects_non_loopback() {
        let env_map = |pairs: &[(&str, &str)]| {
            let pairs: Vec<(String, String)> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(key, _)| key == k)
                    .map(|(_, v)| v.clone())
            }
        };
        for url in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            let cfg = HostAgentConfig::from_env(env_map(&[("APPROVAL_BACKEND_URL", url)]))
                .unwrap_or_else(|e| panic!("loopback URL {url} must succeed: {e}"));
            assert_eq!(cfg.approval_backend_url.as_deref(), Some(url));
        }
        let err = HostAgentConfig::from_env(env_map(&[(
            "APPROVAL_BACKEND_URL",
            "http://svc:hunter2@approvals.example.com:8080",
        )]))
        .expect_err("non-loopback HTTP without opt-in must fail");
        assert!(
            !err.contains("hunter2") && !err.contains("svc"),
            "error message must redact embedded credentials: {err}"
        );
    }
}

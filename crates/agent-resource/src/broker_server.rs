use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path as AxumPath, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use agent_resource_broker::access::{
    ACCESS_GRANTS_ANNOTATION, AccessBroker, AccessEntry, AccessKind, AccessRequest,
    access_allow_answers, active_entries, entries_of_key, parse_access_metrics,
    parse_access_metrics_strict,
};
use agent_resource_broker::approval_backend::{
    ApprovalBackend, ApprovalBackendError, CallbackCacheError, CallbackDecisionCache,
    CallbackReplayCache, DEFAULT_CALLBACK_MAX_SKEW, DEFAULT_OWNER_DENY_TTL, HttpApprovalBackend,
    SubmissionReceipt, SubmittedRequestStore, callback_replay_key, verify_callback_signature,
};
use agent_resource_broker::approval_failover::{
    ApprovalFailover, ApprovalMirror, NoopApprovalMirror,
};
use agent_resource_broker::approval_parent::{
    collect_ancestor_threads_with_token, read_lineage_approvals_with_sources, read_parent_approvals,
};
use agent_resource_broker::common::{ApiError, PodCaller, approval_digest};
use agent_resource_broker::delegation::{DelegationAdmitRequest, DelegationBroker};
use agent_resource_broker::delegation_ledger::{DelegationLedgerError, KubeDelegationLedger};
use agent_resource_broker::exec::{ExecBroker, ExecRunRequest};
use agent_resource_broker::lan_egress::{
    LAN_EGRESS_DEFAULT_MINUTES, LAN_EGRESS_MAX_MINUTES, LAN_EGRESS_MAX_PORTS, LanEgressBroker,
    LanEgressConfig, LanEgressGrantRequest, LanEgressRevokeRequest, SESSION_LABEL,
    lan_egress_approved, lan_egress_option, parse_cidr_list,
};
use agent_resource_broker::ledger::{
    KubeLedger, LEDGER_SWEEP_PERIOD, Ledger, LedgerError, SpentApproval, sweep_cutoff,
};
use agent_resource_broker::mcp_acl::{McpPrincipal, TrustZone};
use agent_resource_broker::mcp_server::{
    AccessGrantArgs, AccessRevokeArgs, AccessStatusArgs, EgressGrantArgs, EgressRevokeArgs,
    EgressStatusArgs, McpCallContext, McpServerState, McpToolCall, McpToolExecutionOutput,
    McpToolExecutor, ResourceProjectAccessEvaluateArgs, ResourceRaiseArgs, ResourceRaiseRevokeArgs,
    ResourceSelfArgs, ResourceStorageMountValidateArgs, ResourceStorageSnapshotCreateArgs,
    ResourceStorageSnapshotsListArgs, ResourceStorageSnapshotsPruneArgs,
    ResourceStorageVolumeHealthArgs, ResourceStorageVolumeRepairArgs, ScopeExtendArgs,
    ScopeSealArgs, ScopeStatusArgs, SshLeaseArgs, SshRevokeArgs, SshStatusArgs, mcp_router,
};
use agent_resource_broker::podraise::{
    IdentifiedPod, PodRaiseRequest, PodRaiser, PodSelfResponse, newer_owner_deny, parse_milli_cpu,
    verify_pod_raise_approval_with_lineage,
};
use agent_resource_broker::project_access::ProjectAccessEngine;
use agent_resource_broker::resource_seal::{
    DEFAULT_SCOPE_LIST_LIMIT, MAX_SCOPE_LIST_LIMIT, ResourceSealBroker, ScopeExtendRequest,
    ScopeStoreError,
};
use agent_resource_broker::secret_gate::SecretGateClient;
use agent_resource_broker::signer::{
    ExternalNodePolicy, SSH_EXTEND_CAP_MINUTES, SocketSigner, StaticExternalNodePolicy,
};
use agent_resource_broker::ssh::{
    SSH_DEFAULT_MINUTES, SSH_MAX_MINUTES, SshBroker, SshGrant, SshLeaseRequest, allow_answers,
    extend_answers, ssh_uid_for, ssh_user_for, validate_ssh_nodes,
};
use agent_resource_broker::ssh_tee::ShadowTee;
use agent_resource_broker::storage_lifecycle::{
    CreateSnapshotRequest, DisabledStorageLifecycleBackend, PruneSnapshotsRequest,
    RepairVolumeRequest, SnapshotRateLimitConfig, SnapshotRateLimiter, StorageCallerIdentity,
    StorageLifecycleBackend, StorageLifecycleError, validate_volume_id,
};
use agent_resource_broker::structured_approvals::{
    approval_required_response, build_access_grant_request, build_lan_egress_request,
    build_pod_exec_request, build_pod_raise_request, build_scope_extend_request,
    build_scope_seal_request, build_ssh_extend_request, build_ssh_lease_request,
    build_storage_snapshots_prune_request, build_storage_volume_repair_request,
    clamp_memory_to_live_headroom, duration_secs_to_minutes_floor, verify_decision,
};
use agent_resource_broker::telemetry::{PodTelemetry, TelemetrySink};
use agent_resource_broker::thread_grants::{
    GrantScope, KubeThreadGrantStore, ThreadGrant, ThreadGrantPayload, ThreadGrantStore,
    active_grants_for_lineage, effective_raise_for_grants, grants_cover_raise,
};
use agent_resource_broker::thread_root::{ThreadRootRateLimiter, fetch_thread_root_with_token};
use agent_resource_core::approval::{
    Answer, Policy as ApprovalPolicy, THREAD_GRANT_WINDOW, newest,
};
use agent_resource_core::approval_contract::{
    APPROVAL_CONTRACT_VERSION, ApprovalActionKind, ApprovalSubject, DecisionActorKind,
    DecisionStatus, MAX_DECISION_FUTURE_SKEW_SECS, StructuredApprovalDecision,
    StructuredApprovalRequest, ValidatedGrant, is_valid_approval_id,
};
use agent_resource_core::kube::{KubeApi, extract_bearer};
use agent_resource_core::memory_policy::{
    AutoRaiseDecision, AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy,
};
use agent_resource_core::parse_listen_addr;
use agent_resource_core::project_access::{
    PROJECT_ACCESS_SCHEMA_VERSION, ProjectAccessRequestV1, VerifiedCallerIdentity,
};
use agent_resource_core::resource_seal::{
    ExtensionEvaluation, HostResourceSnapshot, MAX_SCOPE_REASON_LEN, ResourceBudget, ResourceScope,
    ResourceSeal, validate_scope_text,
};
use agent_resource_core::storage_mount::{HostMountPolicy, HostXfsMountSpec, XfsSnapshotBackend};
use agent_resource_core::t3state::parse_approval_readers;
use agent_resource_core::units::parse_size;

use crate::approval_reader::shutdown_signal;
use crate::{
    DEFAULT_DRAIN_GRACE_PERIOD, DEFAULT_EXPIRY_REAP_INTERVAL, DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
    MAX_EXPIRY_REAP_INTERVAL, parse_env_bool, parse_env_duration,
    serve_with_graceful_drain_and_grace, validate_http_url, validate_http_url_with_loopback,
    wait_for_shutdown,
};

pub const DEFAULT_APPROVAL_WINDOW: Duration = Duration::from_secs(10 * 60);
pub const DEFAULT_ACCESS_LABEL: &str = "agents.ergon.dev/access";
pub const DEFAULT_ACCESS_ANNOTATION: &str = "agents.ergon.dev/access-grants";
const BROKER_MAX_BODY_BYTES: usize = 256 << 10;
const MAX_SECRET_BODY_BYTES: usize = 2 << 20;

pub type HostPressureFn = Arc<dyn Fn(&str) -> Option<HostMemorySnapshot> + Send + Sync>;
pub type HostResourceFn = Arc<dyn Fn(&str) -> Option<HostResourceSnapshot> + Send + Sync>;
pub type ExtraMetricsFn = Arc<dyn Fn() -> String + Send + Sync>;
pub type McpServerBuilderFn = Box<dyn FnOnce(Arc<BrokerState>) -> McpServerState + Send>;

/// Pluggable host memory telemetry source for multi-node broker deployments.
///
/// Implementations return `None` when live host memory telemetry is unavailable for
/// `node`; the broker always fails closed on missing or zero-total snapshots.
pub trait HostMemoryProvider: Send + Sync {
    fn host_memory_snapshot(&self, node: &str) -> Option<HostMemorySnapshot>;
}

/// Pluggable multi-dimensional host resource telemetry source (CPU, memory, storage, PSI).
pub trait HostResourceProvider: Send + Sync {
    fn host_resource_snapshot(&self, node: &str) -> Option<HostResourceSnapshot>;
}

/// Returns a multi-dimensional host resource provider wrapping `host_pressure`.
pub fn default_host_resource_provider(host_pressure: HostPressureFn) -> HostResourceFn {
    Arc::new(move |node: &str| host_pressure(node).map(HostResourceSnapshot::from_memory))
}

/// Returns a host-pressure provider that reads local `/proc/meminfo` and
/// `/proc/pressure/memory` only when both `local_node` and `node` are non-empty
/// and match. Missing node identity or cross-node requests fail closed (`None`).
pub fn default_host_pressure_provider(local_node: String) -> HostPressureFn {
    Arc::new(move |node: &str| {
        if !local_node.is_empty() && node == local_node {
            HostMemorySnapshot::read_local().ok()
        } else {
            None
        }
    })
}

/// Optional downstream extension points for `run_broker_with_extensions`.
#[derive(Default)]
pub struct BrokerExtensions {
    pub approval_mirror: Option<Arc<dyn ApprovalMirror>>,
    pub approval_backend: Option<Arc<dyn ApprovalBackend>>,
    pub approval_callback_hmac_secret_file: Option<PathBuf>,
    pub host_memory_provider: Option<Arc<dyn HostMemoryProvider>>,
    pub host_resource_provider: Option<Arc<dyn HostResourceProvider>>,
    pub resource_seals: Option<Arc<ResourceSealBroker>>,
    pub project_access: Option<Arc<ProjectAccessEngine>>,
    pub storage_lifecycle: Option<Arc<dyn StorageLifecycleBackend>>,
    pub snapshot_rate_limit: Option<SnapshotRateLimitConfig>,
    pub external_nodes: Option<Arc<dyn ExternalNodePolicy>>,
    pub secret_gate: Option<Arc<dyn SecretGateClient>>,
    pub telemetry: Option<Arc<dyn TelemetrySink>>,
    pub extra_access_kinds: Vec<AccessKind>,
    pub extra_routes: Option<Router>,
    pub extra_metrics: Option<ExtraMetricsFn>,
    pub mcp: Option<McpServerBuilderFn>,
}

/// Atomic metrics for the periodic broker expiry-reap loop.
#[derive(Debug, Default)]
pub struct ExpiryReaperMetrics {
    pub runs_total: AtomicU64,
    pub thread_grants_reaped_total: AtomicU64,
    pub ssh_reaped_total: AtomicU64,
    pub lan_egress_reaped_total: AtomicU64,
    pub errors_total: AtomicU64,
}

impl ExpiryReaperMetrics {
    pub fn render_prometheus(&self) -> String {
        let mut out = String::new();
        out.push_str("# HELP agent_resource_expiry_reaper_runs_total Total periodic expiry-reap passes executed.\n");
        out.push_str("# TYPE agent_resource_expiry_reaper_runs_total counter\n");
        out.push_str(&format!(
            "agent_resource_expiry_reaper_runs_total {}\n",
            self.runs_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP agent_resource_expiry_reaper_reaped_total Total expired grants reaped, by store.\n");
        out.push_str("# TYPE agent_resource_expiry_reaper_reaped_total counter\n");
        out.push_str(&format!(
            "agent_resource_expiry_reaper_reaped_total{{store=\"thread_grants\"}} {}\n",
            self.thread_grants_reaped_total.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "agent_resource_expiry_reaper_reaped_total{{store=\"ssh\"}} {}\n",
            self.ssh_reaped_total.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "agent_resource_expiry_reaper_reaped_total{{store=\"lan_egress\"}} {}\n",
            self.lan_egress_reaped_total.load(Ordering::Relaxed)
        ));
        out.push_str("# HELP agent_resource_expiry_reaper_errors_total Total errors during periodic expiry reaping.\n");
        out.push_str("# TYPE agent_resource_expiry_reaper_errors_total counter\n");
        out.push_str(&format!(
            "agent_resource_expiry_reaper_errors_total {}\n",
            self.errors_total.load(Ordering::Relaxed)
        ));
        out
    }
}

/// Summary of a single periodic expiry-reap pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ExpiryReapReport {
    pub thread_grants_reaped: usize,
    pub ssh_reaped: usize,
    pub lan_egress_reaped: usize,
    pub errors: usize,
}

/// Runs a single expiry-reap pass across durable thread grants (pod-raise, access, etc.),
/// SSH leases, and LAN egress grants, updating `metrics` and emitting structured JSON logs.
pub async fn run_expiry_reap_once(
    thread_grants: &dyn ThreadGrantStore,
    ssh: Option<&SshBroker>,
    lan_egress: Option<&LanEgressBroker>,
    metrics: &ExpiryReaperMetrics,
    now: DateTime<Utc>,
) -> ExpiryReapReport {
    metrics.runs_total.fetch_add(1, Ordering::Relaxed);
    let mut report = ExpiryReapReport::default();

    if let Some(egress_broker) = lan_egress {
        match egress_broker.sweep_report(now).await {
            Ok((n, errs)) => {
                report.lan_egress_reaped = n;
                if n > 0 {
                    metrics
                        .lan_egress_reaped_total
                        .fetch_add(n as u64, Ordering::Relaxed);
                }
                if errs > 0 {
                    report.errors += errs;
                    metrics
                        .errors_total
                        .fetch_add(errs as u64, Ordering::Relaxed);
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "ts": now.to_rfc3339(),
                            "event": "expiry_reap_error",
                            "store": "lan_egress",
                            "failed_operations": errs,
                        })
                    );
                }
            }
            Err(e) => {
                report.errors += 1;
                metrics.errors_total.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ts": now.to_rfc3339(),
                        "event": "expiry_reap_error",
                        "store": "lan_egress",
                        "error": e,
                    })
                );
            }
        }
    }

    match thread_grants.sweep(now).await {
        Ok(n) => {
            report.thread_grants_reaped = n;
            if n > 0 {
                metrics
                    .thread_grants_reaped_total
                    .fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        Err(e) => {
            report.errors += 1;
            metrics.errors_total.fetch_add(1, Ordering::Relaxed);
            eprintln!(
                "{}",
                serde_json::json!({
                    "ts": now.to_rfc3339(),
                    "event": "expiry_reap_error",
                    "store": "thread_grants",
                    "error": e.to_string(),
                })
            );
        }
    }

    if let Some(ssh_broker) = ssh {
        let n = ssh_broker.sweep_expired(now);
        report.ssh_reaped = n;
        if n > 0 {
            metrics
                .ssh_reaped_total
                .fetch_add(n as u64, Ordering::Relaxed);
        }
    }

    if report.thread_grants_reaped > 0 || report.ssh_reaped > 0 || report.lan_egress_reaped > 0 {
        eprintln!(
            "{}",
            serde_json::json!({
                "ts": now.to_rfc3339(),
                "event": "expiry_reap",
                "thread_grants_reaped": report.thread_grants_reaped,
                "ssh_reaped": report.ssh_reaped,
                "lan_egress_reaped": report.lan_egress_reaped,
            })
        );
    }

    report
}

/// Spawns the periodic expiry-reap background loop (default 15s) that finishes its current tick
/// and exits cleanly when `shutdown_rx` becomes `true`.
pub fn spawn_expiry_reaper(
    interval: Duration,
    thread_grants: Arc<dyn ThreadGrantStore>,
    ssh: Option<Arc<SshBroker>>,
    lan_egress: Option<Arc<LanEgressBroker>>,
    metrics: Arc<ExpiryReaperMetrics>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let clamped_interval = interval.clamp(Duration::from_millis(1), MAX_EXPIRY_REAP_INTERVAL);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(clamped_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Consume the immediate first tick so reaping starts after the first interval.
        tick.tick().await;
        loop {
            tokio::select! {
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    break;
                }
                _ = tick.tick() => {
                    run_expiry_reap_once(
                        thread_grants.as_ref(),
                        ssh.as_deref(),
                        lan_egress.as_deref(),
                        metrics.as_ref(),
                        Utc::now(),
                    )
                    .await;
                }
            }
        }
    })
}

/// Runs startup self-tests against all configured approval readers, structured approval backends,
/// and callback HMAC secret files so local misconfigurations fail fast before binding the server.
///
/// Transient network reachability failures on an individual reader or backend are logged and
/// tolerated when another healthy approval source is available.
pub async fn run_approval_self_test(
    approvals: Option<&ApprovalFailover>,
    backend: Option<&dyn ApprovalBackend>,
    callback_hmac_secret_file: Option<&Path>,
) -> Result<(), String> {
    if let Some(secret_path) = callback_hmac_secret_file {
        let raw = std::fs::read_to_string(secret_path).map_err(|e| {
            format!(
                "approval callback HMAC secret self-test failed (read {}): {e}",
                secret_path.display()
            )
        })?;
        if raw.trim().is_empty() {
            return Err(format!(
                "approval callback HMAC secret self-test failed ({} is empty)",
                secret_path.display()
            ));
        }
    }
    let mut failover_report = None;
    if let Some(failover) = approvals {
        let report = failover
            .self_test()
            .await
            .map_err(|e| format!("approval reader self-test failed: {e}"))?;
        failover_report = Some(report);
    }
    let failover_healthy = failover_report
        .as_ref()
        .is_some_and(|r| r.has_healthy_source());
    let mut backend_healthy = false;
    if let Some(b) = backend {
        match b.self_test().await {
            Ok(()) => backend_healthy = true,
            Err(err) => {
                if matches!(err, ApprovalBackendError::Unconfigured(_)) || !failover_healthy {
                    return Err(format!("approval backend self-test failed: {err}"));
                }
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "level": "warn",
                        "event": "approval_backend_self_test_degraded",
                        "error": err.to_string(),
                    })
                );
            }
        }
    }
    if let Some(report) = failover_report
        && !report.errors.is_empty()
        && !report.has_healthy_source()
        && !backend_healthy
    {
        return Err(format!(
            "approval reader self-test failed: {}",
            report.errors.join("; ")
        ));
    }
    Ok(())
}

/// Default timeout for the single synchronous startup expiry-reap sweep executed
/// before approval self-tests.
pub const DEFAULT_STARTUP_REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// Runs one bounded expiry-reap pass before executing [`run_approval_self_test`] so
/// expired grants (including LAN egress NetworkPolicies) are swept at least once
/// even when startup self-tests fail immediately during crash-loops.
#[allow(clippy::too_many_arguments)]
pub async fn run_startup_self_test_with_reap(
    approvals: Option<&ApprovalFailover>,
    backend: Option<&dyn ApprovalBackend>,
    callback_hmac_secret_file: Option<&Path>,
    thread_grants: &dyn ThreadGrantStore,
    ssh: Option<&SshBroker>,
    lan_egress: Option<&LanEgressBroker>,
    metrics: &ExpiryReaperMetrics,
    reap_timeout: Duration,
) -> Result<(), String> {
    if tokio::time::timeout(
        reap_timeout,
        run_expiry_reap_once(thread_grants, ssh, lan_egress, metrics, Utc::now()),
    )
    .await
    .is_err()
    {
        metrics.errors_total.fetch_add(1, Ordering::Relaxed);
        eprintln!(
            "{}",
            serde_json::json!({
                "level": "warn",
                "event": "startup_expiry_reap_timeout",
                "timeout_ms": reap_timeout.as_millis() as u64,
            })
        );
    }
    run_approval_self_test(approvals, backend, callback_hmac_secret_file).await
}

#[derive(Clone)]
pub struct BrokerState {
    pub pods: Arc<PodRaiser>,
    pub ledger: Arc<dyn Ledger>,
    pub thread_grants: Arc<dyn ThreadGrantStore>,
    pub approval_window: Duration,
    pub approvals: Option<Arc<ApprovalFailover>>,
    pub approval_backend: Option<Arc<dyn ApprovalBackend>>,
    pub approval_callback_hmac_secret_file: Option<PathBuf>,
    pub approval_callback_cache: CallbackDecisionCache,
    pub approval_callback_replay: CallbackReplayCache,
    pub submitted_requests: SubmittedRequestStore,
    pub secret_gate: Option<Arc<dyn SecretGateClient>>,
    pub access: Option<Arc<AccessBroker>>,
    pub access_label: String,
    pub access_annotation: String,
    pub lan_egress: Option<Arc<LanEgressBroker>>,
    pub delegation: Option<Arc<DelegationBroker>>,
    pub ssh: Option<Arc<SshBroker>>,
    pub exec: Option<Arc<ExecBroker>>,
    pub telemetry: Arc<dyn TelemetrySink>,
    pub thread_root_limiter: Arc<Mutex<ThreadRootRateLimiter>>,
    pub draining: Arc<AtomicBool>,
    pub auto_raise: AutoRaisePolicy,
    pub soft_overhead: SoftOverheadPolicy,
    pub host_pressure: HostPressureFn,
    pub host_resource: HostResourceFn,
    pub resource_seals: Arc<ResourceSealBroker>,
    pub project_access: Arc<ProjectAccessEngine>,
    pub storage_lifecycle: Arc<dyn StorageLifecycleBackend>,
    pub snapshot_rate_limiter: Arc<Mutex<SnapshotRateLimiter>>,
    pub extra_metrics: Option<ExtraMetricsFn>,
    pub mcp: Option<McpServerState>,
    pub expiry_reaper_metrics: Arc<ExpiryReaperMetrics>,
}

/// Builds the generic broker Axum router.
pub fn broker_router(state: BrokerState) -> Router {
    broker_router_with_extensions(state, None)
}

/// Builds the generic broker Axum router and optionally merges downstream extension routes.
///
/// When `state.secret_gate` is `Some(_)`, `/secrets/request` is mounted automatically behind
/// pod bearer-token identification and a bounded 2 MiB body limit. When `state.secret_gate`
/// is `None`, `/secrets/request` is omitted so downstream callers may mount their own handler
/// via `extra_routes` without route collisions.
pub fn broker_router_with_extensions(state: BrokerState, extra_routes: Option<Router>) -> Router {
    let mount_secret_gate = state.secret_gate.is_some();
    let mount_approval_callback = state.approval_callback_hmac_secret_file.is_some();
    let mut router = Router::new()
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .route("/metrics", get(handle_metrics))
        .route("/self", get(handle_pod_self))
        .route("/raise", post(handle_pod_raise))
        .route("/raise/revoke", post(handle_pod_raise_revoke))
        .route("/pod/self", get(handle_pod_self))
        .route("/pod/raise", post(handle_pod_raise))
        .route("/pod/raise/revoke", post(handle_pod_raise_revoke))
        .route("/thread", get(handle_thread_root))
        .route(
            "/v1/delegate-admissions/reserve",
            post(handle_delegation_reserve),
        )
        .route(
            "/v1/delegate-admissions/consume",
            post(handle_delegation_consume),
        )
        .route("/ssh", get(handle_ssh_status).post(handle_ssh_lease))
        .route("/ssh/lease", post(handle_ssh_lease))
        .route("/ssh/extend", post(handle_ssh_renew))
        .route("/ssh/renew", post(handle_ssh_renew))
        .route("/ssh/revoke", post(handle_ssh_cancel))
        .route("/ssh/cancel", post(handle_ssh_cancel))
        .route("/ssh/status", get(handle_ssh_status))
        .route("/access/grant", post(handle_access_grant))
        .route("/access/revoke", post(handle_access_revoke))
        .route("/access/status", get(handle_access_status))
        .route("/exec/t3-owner", get(handle_exec_t3_owner))
        .route("/exec/run", post(handle_exec_run))
        .route("/egress/grant", post(handle_lan_egress_grant))
        .route("/egress/status", get(handle_lan_egress_status))
        .route("/egress/revoke", post(handle_lan_egress_revoke))
        .route("/access/egress/grant", post(handle_lan_egress_grant))
        .route("/access/egress/status", get(handle_lan_egress_status))
        .route("/access/egress/revoke", post(handle_lan_egress_revoke))
        .route("/choice-hook/event", post(handle_telemetry_choice))
        .route("/compaction/event", post(handle_telemetry_compaction))
        .route("/telemetry/choice", post(handle_telemetry_choice))
        .route("/telemetry/compaction", post(handle_telemetry_compaction))
        .route("/scopes", get(handle_scopes_list))
        .route("/scopes/budget", post(handle_scopes_budget))
        .route("/scopes/seal", post(handle_scopes_seal))
        .route("/scopes/extend", post(handle_scopes_extend))
        .route("/scopes/{*id}", get(handle_scopes_get))
        .route(
            "/project-access/evaluate",
            post(handle_project_access_evaluate),
        )
        .route(
            "/v1/storage/mounts/validate",
            post(handle_storage_mount_validate),
        )
        .route(
            "/v1/storage/volumes/{volume_id}/snapshots",
            get(handle_storage_snapshots_list).post(handle_storage_snapshot_create),
        )
        .route(
            "/v1/storage/volumes/{volume_id}/snapshots/prune",
            post(handle_storage_snapshots_prune),
        )
        .route(
            "/v1/storage/volumes/{volume_id}/health",
            get(handle_storage_volume_health),
        )
        .route(
            "/v1/storage/volumes/{volume_id}/repair",
            post(handle_storage_volume_repair),
        )
        .layer(DefaultBodyLimit::max(BROKER_MAX_BODY_BYTES));

    if mount_secret_gate {
        router = router.route(
            "/secrets/request",
            post(handle_secret_request).layer(DefaultBodyLimit::max(MAX_SECRET_BODY_BYTES)),
        );
    }
    if mount_approval_callback {
        router = router.route(
            "/v1/approvals/callback",
            post(handle_approval_callback).layer(DefaultBodyLimit::max(BROKER_MAX_BODY_BYTES)),
        );
    }

    let mount_mcp = state.mcp.clone();
    let router = router.with_state(state);
    let router = match mount_mcp {
        Some(mcp_state) => router.merge(mcp_router(mcp_state)),
        None => router,
    };
    match extra_routes {
        Some(extra) => router.merge(extra),
        None => router,
    }
}

fn api_error_to_mcp(err: ApiError) -> McpToolExecutionOutput {
    if err.status.is_server_error()
        || matches!(
            err.code.as_str(),
            "signer_unreachable"
                | "signer_error"
                | "signer_decode"
                | "signer_rejected"
                | "approval_backend_error"
                | "ledger_unavailable"
                | "patch_failed"
                | "grant_store_error"
                | "grant_revoke_failed"
                | "storage_lifecycle_error"
                | "storage_lifecycle_disabled"
                | "approval_unsupported"
        )
    {
        eprintln!("mcp backend error [{}]: {}", err.code, err.message);
        return McpToolExecutionOutput::err(&err.code, "backend service error");
    }
    McpToolExecutionOutput::err(&err.code, err.message)
}

fn non_pod_caller_for_principal(principal: &McpPrincipal) -> PodCaller {
    // Include a 16-hex SHA-256 prefix of (trust_zone, org, workspace, token_id, agent)
    // followed by token_id before org/workspace so distinct orgs/workspaces/tokens never
    // collide and OpenSSH certificate key_id (`t=`, capped at 64 chars) remains distinct
    // and readable even with long org/workspace names.
    let scope_key = format!(
        "{}\0{}\0{}\0{}\0{}",
        principal.trust_zone,
        principal.org,
        principal.workspace,
        principal.token_id,
        principal.agent
    );
    let hash16 = agent_resource_broker::thread_grants::thread_hash(&scope_key);
    PodCaller {
        pod: String::new(),
        uid: format!(
            "mcp:{}:{}:{}:{}",
            principal.trust_zone, principal.org, principal.workspace, principal.token_id
        ),
        session: format!(
            "mcp:{}:{}:{}",
            principal.trust_zone, principal.org, principal.workspace
        ),
        node: String::new(),
        thread: format!(
            "mcp:{hash16}:{}:{}:{}:{}",
            principal.token_id, principal.org, principal.workspace, principal.agent
        ),
        machine: principal.org.clone(),
    }
}

fn annotate_non_pod_reason(principal: &McpPrincipal, reason: &str) -> String {
    format!(
        "{reason} [mcp trust_zone={} token_id={} org={} workspace={} agent={}]",
        principal.trust_zone,
        principal.token_id,
        principal.org,
        principal.workspace,
        principal.agent
    )
}

fn parse_single_ipv4_target(raw: &str) -> Result<std::net::Ipv4Addr, Box<McpToolExecutionOutput>> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let prefix: u8 = prefix_part.parse().map_err(|_| {
            Box::new(McpToolExecutionOutput::err(
                "invalid_ip",
                format!("invalid CIDR prefix in {trimmed:?}"),
            ))
        })?;
        if prefix != 32 {
            return Err(Box::new(McpToolExecutionOutput::err(
                "invalid_ip",
                format!("LAN egress target must be a single IPv4 /32 address, got {trimmed:?}"),
            )));
        }
        ip_part.parse::<std::net::Ipv4Addr>().map_err(|_| {
            Box::new(McpToolExecutionOutput::err(
                "invalid_ip",
                format!("ip must be a single valid IPv4 address, got {trimmed:?}"),
            ))
        })
    } else {
        trimmed.parse::<std::net::Ipv4Addr>().map_err(|_| {
            Box::new(McpToolExecutionOutput::err(
                "invalid_ip",
                format!("ip must be a single valid IPv4 address, got {trimmed:?}"),
            ))
        })
    }
}

/// `McpToolExecutor` implementation backed by the live [`BrokerState`].
///
/// Reuses the broker's real identity verification, lineage resolution,
/// validators, ADR 0031 structured approval pipeline, spent-approval ledger,
/// and grant stores with zero native prompt fallback.
#[derive(Clone)]
pub struct BrokerMcpExecutor {
    state: Arc<BrokerState>,
}

impl BrokerMcpExecutor {
    pub fn new(state: Arc<BrokerState>) -> Self {
        Self { state }
    }

    /// Verifies caller pod identity via `PodRaiser::identify` for `InClusterPod`
    /// and fails closed for non-pod trust zones or unverified pods.
    async fn require_verified_pod(
        &self,
        ctx: &McpCallContext,
        requested_target: Option<&str>,
    ) -> Result<IdentifiedPod, Box<McpToolExecutionOutput>> {
        if ctx.principal.trust_zone != TrustZone::InClusterPod {
            return Err(Box::new(McpToolExecutionOutput::err(
                "pod_identity_required",
                format!(
                    "tool requires trust_zone 'in_cluster_pod' (got '{}')",
                    ctx.principal.trust_zone
                ),
            )));
        }
        let Some(token) = ctx.bearer_token() else {
            return Err(Box::new(McpToolExecutionOutput::err(
                "pod_identity_unavailable",
                "in-cluster pod bearer token is unavailable for verification",
            )));
        };
        let identified = self
            .state
            .pods
            .identify(token)
            .await
            .map_err(|e| Box::new(api_error_to_mcp(e)))?;
        let Some(ref claimed_pod) = ctx.principal.pod else {
            return Err(Box::new(McpToolExecutionOutput::err(
                "pod_identity_mismatch",
                "authenticated in_cluster_pod principal is missing required pod identity",
            )));
        };
        if claimed_pod != &identified.caller.pod {
            return Err(Box::new(McpToolExecutionOutput::err(
                "pod_identity_mismatch",
                "authenticated principal pod does not match verified Kubernetes pod",
            )));
        }
        if let Some(target) = requested_target
            && target != identified.caller.pod
        {
            return Err(Box::new(McpToolExecutionOutput::err(
                "target_mismatch",
                "requested target pod does not match caller pod",
            )));
        }
        Ok(identified)
    }

    /// Resolves caller identity + lineage for tools that also support
    /// `InternalService` / `ExternalAgent` (currently SSH tools).
    async fn resolve_ssh_caller(
        &self,
        ctx: &McpCallContext,
    ) -> Result<(PodCaller, Vec<String>), Box<McpToolExecutionOutput>> {
        match ctx.principal.trust_zone {
            TrustZone::InClusterPod => {
                let id = self.require_verified_pod(ctx, None).await?;
                let lineage = resolve_caller_lineage(&self.state, &id.caller)
                    .await
                    .map_err(|e| Box::new(api_error_to_mcp(e)))?;
                Ok((id.caller, lineage))
            }
            TrustZone::InternalService | TrustZone::ExternalAgent => {
                let caller = non_pod_caller_for_principal(&ctx.principal);
                let lineage = vec![caller.thread.clone()];
                Ok((caller, lineage))
            }
        }
    }

    /// Runs the shared ADR 0031 structured approval pipeline (zero native fallback).
    ///
    /// - When `explicit_id` is supplied, validates it via `lookup_structured_grant`
    ///   (binding `request_hash`, `thread_id`, `action`, `approval_callback_cache`,
    ///   expiry, and owner actor). Never allows caller-minted approval IDs.
    /// - When `explicit_id` is absent, submits (or deduplicates via
    ///   `find_active_by_hash`) through `submit_structured_approval_request`.
    /// - Fails closed with `approval_backend_error` on backend or receipt errors.
    async fn enforce_structured_approval(
        &self,
        approval_req: &StructuredApprovalRequest,
        explicit_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<ValidatedGrant, Box<McpToolExecutionOutput>> {
        if self.state.approval_backend.is_none()
            && self.state.approval_callback_hmac_secret_file.is_none()
        {
            return Err(Box::new(McpToolExecutionOutput::err(
                "approval_unsupported",
                "no structured approval backend is configured",
            )));
        }

        if let Some(raw_id) = explicit_id.map(str::trim).filter(|s| !s.is_empty()) {
            match lookup_structured_grant(&self.state, approval_req, Some(raw_id), now).await {
                Ok(Some(grant)) => return Ok(grant),
                Ok(None) => {
                    return Err(Box::new(McpToolExecutionOutput::approval_denied(
                        Some(raw_id.to_string()),
                        "approval_unknown",
                        "approval_id does not match a submitted approval request",
                    )));
                }
                Err(api_err) => {
                    if api_err.code == "approval_backend_error" {
                        return Err(Box::new(McpToolExecutionOutput::err(
                            "approval_backend_error",
                            api_err.message,
                        )));
                    }
                    return Err(Box::new(McpToolExecutionOutput::approval_denied(
                        Some(raw_id.to_string()),
                        &api_err.code,
                        api_err.message,
                    )));
                }
            }
        }

        match submit_structured_approval_request(&self.state, approval_req, now).await {
            Ok((req, receipt)) => {
                let approval_id = req.approval_id.clone();
                let mut payload = serde_json::json!({
                    "ok": false,
                    "code": "approval_required",
                    "schema_version": APPROVAL_CONTRACT_VERSION,
                    "native_prompt_fallback": false,
                    "approval_id": approval_id,
                    "approval_request": req,
                });
                if let Some(url) = receipt.and_then(|r| r.card_url) {
                    payload["card_url"] = serde_json::json!(url);
                }
                Err(Box::new(McpToolExecutionOutput::approval_required(
                    Some(approval_id),
                    payload,
                )))
            }
            Err(api_err) => Err(Box::new(McpToolExecutionOutput::err(
                &api_err.code,
                api_err.message,
            ))),
        }
    }

    async fn exec_resource_self(
        &self,
        ctx: &McpCallContext,
        args: ResourceSelfArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, args.target.as_deref()).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let now = Utc::now();
        let mut reapplied = Vec::new();
        let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
            Ok(l) => l,
            Err(e) => return api_error_to_mcp(e),
        };
        let (mem_limit_bytes, cpu_limit_milli, raise_reapplied) =
            maybe_reapply_pod_raise(&self.state, &id, &lineage, now).await;
        if raise_reapplied {
            reapplied.push("pod-raise".to_string());
        }
        let (_entries, access_reapplied) =
            reattach_pod_access_grants(&self.state, &id, &lineage, now).await;
        reapplied.extend(access_reapplied);

        let (memory_high_bytes, soft_overhead_bytes) = if id.is_guaranteed_qos() {
            (mem_limit_bytes, 0)
        } else if raise_reapplied && mem_limit_bytes > id.mem_limit_bytes {
            let soft = self.state.soft_overhead.for_max(mem_limit_bytes);
            (soft.memory_high, soft.overhead_bytes)
        } else if id.mem_request_bytes > 0 && id.mem_request_bytes < mem_limit_bytes {
            (id.mem_request_bytes, mem_limit_bytes - id.mem_request_bytes)
        } else {
            let soft = self.state.soft_overhead.for_max(mem_limit_bytes);
            (soft.memory_high, soft.overhead_bytes)
        };

        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "pod": id.caller.pod,
            "uid": id.caller.uid,
            "session": id.caller.session,
            "node": id.caller.node,
            "thread": id.caller.thread,
            "memoryLimitBytes": mem_limit_bytes,
            "memoryHighBytes": memory_high_bytes,
            "softOverheadBytes": soft_overhead_bytes,
            "cpuLimitMilli": cpu_limit_milli,
            "maxMemoryBytes": self.state.pods.max_memory_bytes,
            "maxCpuMilli": self.state.pods.max_cpu_milli,
            "autoRaiseEnabled": self.state.auto_raise.enabled,
            "autoRaiseMaxMemoryBytes": self.state.auto_raise.max_auto_memory_bytes,
            "reappliedGrants": reapplied,
        }))
    }

    async fn exec_resource_raise(
        &self,
        ctx: &McpCallContext,
        args: ResourceRaiseArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, args.target.as_deref()).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let mem_bytes = if let Some(ref mem_str) = args.memory {
            let parsed = parse_size(mem_str)
                .ok()
                .filter(|b| !b.inf)
                .map(|b| b.v)
                .ok_or_else(|| format!("invalid memory size {mem_str:?}"))
                .or_else(|_| agent_resource_broker::podraise::parse_quantity(mem_str));
            match parsed {
                Ok(b) => Some(b),
                Err(e) => return McpToolExecutionOutput::err("bad_memory", e),
            }
        } else {
            None
        };
        let cpu_milli = if let Some(ref cpu_str) = args.cpu {
            match parse_milli_cpu(cpu_str) {
                Ok(c) => Some(c),
                Err(e) => return McpToolExecutionOutput::err("bad_cpu", e),
            }
        } else {
            None
        };
        if mem_bytes.is_none() && cpu_milli.is_none() {
            return McpToolExecutionOutput::err(
                "invalid_value",
                "specify 'memory', 'cpu', or both",
            );
        }
        if let Some(m) = mem_bytes
            && m > self.state.pods.max_memory_bytes
        {
            return McpToolExecutionOutput::err(
                "above_ceiling",
                format!(
                    "requested memory exceeds maximum pod ceiling ({})",
                    self.state.pods.max_memory_bytes
                ),
            );
        }
        if let Some(c) = cpu_milli
            && c > self.state.pods.max_cpu_milli
        {
            return McpToolExecutionOutput::err(
                "above_ceiling",
                format!(
                    "requested CPU exceeds maximum pod ceiling ({}m)",
                    self.state.pods.max_cpu_milli
                ),
            );
        }

        let now = Utc::now();
        let owner_thread = id.caller.thread.trim().to_string();
        let host_snap = (self.state.host_pressure)(&id.caller.node);
        let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
            Ok(l) => l,
            Err(e) => return api_error_to_mcp(e),
        };

        // Never let caller choose approval_id when building the request.
        let approval_req = build_pod_raise_request(
            &id.caller,
            &self.state.pods.namespace,
            lineage.clone(),
            id.mem_limit_bytes,
            mem_bytes,
            self.state.pods.max_memory_bytes,
            id.cpu_limit_milli,
            cpu_milli,
            self.state.pods.max_cpu_milli,
            host_snap.as_ref(),
            self.state.auto_raise.min_free_ratio,
            &args.reason,
            None,
            now,
            self.state.approval_window,
        );

        let grant = match self
            .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
            .await
        {
            Ok(g) => g,
            Err(out) => {
                if out.reason.as_deref() == Some("owner_declined") && !owner_thread.is_empty() {
                    let key_payload = ThreadGrantPayload::PodRaise {
                        memory_bytes: None,
                        cpu_milli: None,
                    };
                    let gid = ThreadGrant::deterministic_id(
                        &self.state.pods.namespace,
                        &owner_thread,
                        &key_payload,
                    );
                    let _ = self.state.thread_grants.revoke(&gid).await;
                }
                return *out;
            }
        };

        match check_structured_pod_raise_declined(
            &self.state,
            &lineage,
            grant.decided_at,
            &owner_thread,
        )
        .await
        {
            Ok(false) => {}
            Ok(true) => {
                return McpToolExecutionOutput::approval_denied(
                    Some(grant.approval_id),
                    "owner_declined",
                    "a newer owner decline supersedes this pod raise approval",
                );
            }
            Err(e) => return api_error_to_mcp(e),
        }

        let granted_mem = grant
            .granted
            .memory_bytes
            .map(|m| m.min(self.state.pods.max_memory_bytes));
        let granted_cpu = grant
            .granted
            .cpu_millis
            .map(|c| c.min(self.state.pods.max_cpu_milli));

        let mut effective_mem = granted_mem.or(mem_bytes);
        let mut effective_cpu = granted_cpu.or(cpu_milli);
        let mut granted_bytes_meta: Option<u64> = None;
        let mut applied_bytes_meta: Option<u64> = None;
        let mut clamped_meta = false;

        if let Some(gm) = effective_mem
            && gm > id.mem_limit_bytes
        {
            let live_snap = (self.state.host_pressure)(&id.caller.node);
            let min_bytes = id
                .mem_limit_bytes
                .max(256 << 20)
                .min(self.state.pods.max_memory_bytes);
            match clamp_memory_to_live_headroom(
                gm,
                id.mem_limit_bytes,
                min_bytes,
                live_snap.as_ref(),
                self.state.auto_raise.min_free_ratio,
            ) {
                Ok(clamped) => {
                    granted_bytes_meta = Some(clamped.granted_bytes);
                    applied_bytes_meta = Some(clamped.applied_bytes);
                    clamped_meta = clamped.clamped;
                    effective_mem = Some(clamped.applied_bytes);
                }
                Err(e) => return api_error_to_mcp(e),
            }
        }
        effective_mem = effective_mem.map(|m| m.min(self.state.pods.max_memory_bytes));
        effective_cpu = effective_cpu.map(|c| c.min(self.state.pods.max_cpu_milli));

        let claim_id = format!("pod-raise:{}", grant.approval_id);
        let spent = SpentApproval {
            id: claim_id.clone(),
            use_kind: "pod-raise".to_string(),
            pod_uid: id.caller.uid.clone(),
            pod: id.caller.pod.clone(),
            session: id.caller.session.clone(),
            thread: id.caller.thread.clone(),
            request_id: args.request_id.clone().unwrap_or_default(),
            at: now,
            keep_until: Some(now + TimeDelta::seconds(THREAD_GRANT_WINDOW.as_secs() as i64)),
            review_node: id.caller.node.clone(),
            result: None,
        };
        if let Err(e) = self.state.ledger.claim(spent).await {
            if matches!(e, LedgerError::ApprovalSpent) {
                return McpToolExecutionOutput::approval_denied(
                    Some(grant.approval_id),
                    "approval_spent",
                    "approval already spent",
                );
            }
            log_approval_backend_error("mcp_pod_raise_ledger_claim", &e.to_string());
            return McpToolExecutionOutput::err(
                "ledger_unavailable",
                "cannot record the spent approval",
            );
        }

        match self
            .state
            .pods
            .resize_patch_with_overhead(
                &id.caller.pod,
                effective_mem,
                effective_cpu,
                id.is_guaranteed_qos(),
                &self.state.soft_overhead,
            )
            .await
        {
            Ok(applied_soft) => {
                let root_thread = lineage
                    .last()
                    .cloned()
                    .unwrap_or_else(|| owner_thread.clone());
                persist_pod_raise_grant(
                    &self.state,
                    &id.caller.node,
                    Some(&lineage),
                    &owner_thread,
                    &root_thread,
                    granted_mem,
                    granted_cpu,
                    &grant.approval_id,
                    "owner",
                    grant.decided_at,
                )
                .await;

                let mut resp = serde_json::json!({
                    "ok": true,
                    "pod": id.caller.pod,
                    "memoryBytes": effective_mem,
                    "cpuMilli": effective_cpu,
                    "approvedBy": "owner",
                    "ownerThread": owner_thread,
                    "approval_id": grant.approval_id,
                });
                if let Some(gb) = granted_bytes_meta {
                    resp["grantedBytes"] = serde_json::json!(gb);
                }
                if let Some(ab) = applied_bytes_meta {
                    resp["appliedBytes"] = serde_json::json!(ab);
                    resp["clamped"] = serde_json::json!(clamped_meta);
                }
                if let Some(soft) = applied_soft {
                    resp["memoryHighBytes"] = serde_json::json!(soft.memory_high);
                    resp["softOverheadBytes"] = serde_json::json!(soft.overhead_bytes);
                }
                let mut out = McpToolExecutionOutput::ok(resp);
                out.approval_id = Some(grant.approval_id);
                out.decision = Some("allow_approved".to_string());
                out
            }
            Err(e) => {
                let _ = self.state.ledger.release(&claim_id).await;
                api_error_to_mcp(e)
            }
        }
    }

    async fn exec_resource_raise_revoke(
        &self,
        ctx: &McpCallContext,
        args: ResourceRaiseRevokeArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, args.target.as_deref()).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let thread = id.caller.thread.trim();
        if thread.is_empty() {
            return McpToolExecutionOutput::ok(serde_json::json!({
                "ok": true,
                "revoked": false,
            }));
        }
        let key_payload = ThreadGrantPayload::PodRaise {
            memory_bytes: None,
            cpu_milli: None,
        };
        let gid = ThreadGrant::deterministic_id(&self.state.pods.namespace, thread, &key_payload);
        match self.state.thread_grants.revoke(&gid).await {
            Ok(revoked) => McpToolExecutionOutput::ok(serde_json::json!({
                "ok": true,
                "revoked": revoked,
            })),
            Err(e) => {
                eprintln!("mcp resource_raise_revoke grant_store_error: {e}");
                McpToolExecutionOutput::err("grant_store_error", "cannot revoke thread raise grant")
            }
        }
    }

    async fn exec_ssh_status(
        &self,
        ctx: &McpCallContext,
        args: SshStatusArgs,
    ) -> McpToolExecutionOutput {
        let Some(ref ssh) = self.state.ssh else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "pod ssh access is not set up on this backend",
            );
        };
        let (caller, lineage) = match self.resolve_ssh_caller(ctx).await {
            Ok(v) => v,
            Err(out) => return *out,
        };
        let now = Utc::now();
        let mut grants: Vec<SshGrant> = ssh
            .active_grants(now)
            .into_iter()
            .filter(|g| g.pod_uid == caller.uid)
            .collect();
        if grants.is_empty()
            && !caller.thread.trim().is_empty()
            && let Ok(durable) = active_grants_for_lineage(
                self.state.thread_grants.as_ref(),
                &self.state.pods.namespace,
                &lineage,
                now,
            )
            .await
        {
            for g in durable {
                if let ThreadGrantPayload::Ssh {
                    nodes,
                    total_minutes,
                } = g.payload
                {
                    grants.push(SshGrant {
                        id: g.id,
                        pod_uid: caller.uid.clone(),
                        pod: caller.pod.clone(),
                        thread: caller.thread.clone(),
                        session: caller.session.clone(),
                        user: ssh_user_for(&caller.uid),
                        uid: ssh_uid_for(&caller.uid),
                        nodes,
                        key_id: String::new(),
                        serial: 0,
                        issued_at: g.granted_at,
                        expires_at: g.expires_at,
                        total_minutes,
                        cancelled: false,
                    });
                }
            }
        }
        if let Some(ref target) = args.target {
            grants.retain(|g| g.nodes.iter().any(|n| n == target));
        }
        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "grants": grants,
        }))
    }

    async fn exec_ssh_lease(
        &self,
        ctx: &McpCallContext,
        args: SshLeaseArgs,
    ) -> McpToolExecutionOutput {
        let Some(ref ssh) = self.state.ssh else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "pod ssh access is not set up on this backend",
            );
        };
        let (caller, lineage) = match self.resolve_ssh_caller(ctx).await {
            Ok(v) => v,
            Err(out) => return *out,
        };
        let public_key = match args.public_key.as_deref() {
            Some(pk) if !pk.trim().is_empty() => pk.trim().to_string(),
            _ => {
                ssh.inc("bad_request");
                return McpToolExecutionOutput::err("bad_request", "public_key is required");
            }
        };
        let (nodes, mins) = match validate_ssh_nodes(
            ssh.external_nodes.as_ref(),
            &args.nodes,
            args.minutes.unwrap_or(0),
        ) {
            Ok(v) => v,
            Err(e) => {
                ssh.inc("bad_request");
                return api_error_to_mcp(e);
            }
        };
        let now = Utc::now();
        let max_mins = nodes
            .iter()
            .filter_map(|n| ssh.external_nodes.get(n))
            .map(|ext| (ext.max_minutes.max(1) as u64).min(SSH_MAX_MINUTES))
            .min()
            .unwrap_or(SSH_MAX_MINUTES);
        let card_reason = if ctx.principal.trust_zone == TrustZone::InClusterPod {
            args.reason.clone()
        } else {
            annotate_non_pod_reason(&ctx.principal, &args.reason)
        };
        let approval_req = build_ssh_lease_request(
            &caller,
            &self.state.pods.namespace,
            lineage.clone(),
            &nodes,
            mins,
            max_mins,
            &card_reason,
            None,
            now,
            self.state.approval_window,
        );

        let grant = match self
            .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
            .await
        {
            Ok(g) => g,
            Err(out) => {
                ssh.inc("not_approved");
                return *out;
            }
        };

        let granted_secs = grant.granted.duration_seconds.unwrap_or(mins * 60);
        let effective_mins = duration_secs_to_minutes_floor(granted_secs).min(max_mins);
        let verified_req = SshLeaseRequest {
            public_key,
            nodes,
            minutes: effective_mins,
            reason: card_reason,
            request_id: args.request_id.unwrap_or_default(),
            approval_id: grant.approval_id.clone(),
        };
        match ssh.lease(&caller, &verified_req, now).await {
            Ok(resp) => {
                if !caller.thread.trim().is_empty() {
                    let root_thread = lineage
                        .last()
                        .cloned()
                        .unwrap_or_else(|| caller.thread.clone());
                    let payload = ThreadGrantPayload::Ssh {
                        nodes: resp.grant.nodes.clone(),
                        total_minutes: resp.grant.total_minutes,
                    };
                    let tg = ThreadGrant {
                        id: ThreadGrant::deterministic_id(
                            &self.state.pods.namespace,
                            caller.thread.trim(),
                            &payload,
                        ),
                        namespace: self.state.pods.namespace.clone(),
                        owner_thread: caller.thread.trim().to_string(),
                        root_thread,
                        scope: GrantScope::SameThread,
                        payload,
                        approval_id: grant.approval_id.clone(),
                        approved_by: "owner".to_string(),
                        granted_at: resp.grant.issued_at,
                        expires_at: resp.grant.expires_at,
                        revoked: false,
                        revoked_at: None,
                    };
                    let _ = self.state.thread_grants.upsert(tg).await;
                }
                let mut payload = serde_json::to_value(&resp)
                    .unwrap_or_else(|_| serde_json::json!({ "ok": true }));
                if let Some(obj) = payload.as_object_mut() {
                    obj.insert("ok".to_string(), serde_json::json!(true));
                    obj.insert(
                        "approval_id".to_string(),
                        serde_json::json!(grant.approval_id),
                    );
                }
                let mut out = McpToolExecutionOutput::ok(payload);
                out.approval_id = Some(grant.approval_id);
                out.decision = Some("allow_approved".to_string());
                out
            }
            Err(e) => api_error_to_mcp(e),
        }
    }

    async fn exec_ssh_revoke(
        &self,
        ctx: &McpCallContext,
        args: SshRevokeArgs,
    ) -> McpToolExecutionOutput {
        let Some(ref ssh) = self.state.ssh else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "pod ssh access is not set up on this backend",
            );
        };
        let (caller, _) = match self.resolve_ssh_caller(ctx).await {
            Ok(v) => v,
            Err(out) => return *out,
        };
        let (cancelled_pod, cancelled_thread) = match args.target.as_deref() {
            Some(target_node) => (
                ssh.cancel_node(&caller.uid, target_node),
                ssh.cancel_node_for_thread(&caller.thread, target_node),
            ),
            None => (
                ssh.cancel(&caller.uid),
                ssh.cancel_for_thread(&caller.thread),
            ),
        };
        let mut cancelled_durable = false;
        if !caller.thread.trim().is_empty() {
            let key_payload = ThreadGrantPayload::Ssh {
                nodes: Vec::new(),
                total_minutes: 0,
            };
            let gid = ThreadGrant::deterministic_id(
                &self.state.pods.namespace,
                caller.thread.trim(),
                &key_payload,
            );
            match args.target.as_deref() {
                None => match self.state.thread_grants.revoke(&gid).await {
                    Ok(revoked) => {
                        cancelled_durable = revoked;
                    }
                    Err(e) => {
                        eprintln!("mcp ssh_revoke durable revoke error: {e}");
                        return McpToolExecutionOutput::err(
                            "grant_revoke_failed",
                            "cannot revoke durable ssh grant",
                        );
                    }
                },
                Some(target_node) => match self
                    .state
                    .thread_grants
                    .remove_ssh_node(&gid, target_node)
                    .await
                {
                    Ok(removed) => cancelled_durable = removed,
                    Err(e) => {
                        eprintln!("mcp ssh_revoke durable update error: {e}");
                        return McpToolExecutionOutput::err(
                            "grant_revoke_failed",
                            "cannot update durable ssh grant",
                        );
                    }
                },
            }
        }
        let cancelled = cancelled_pod || cancelled_thread || cancelled_durable;
        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "cancelled": cancelled,
        }))
    }

    async fn exec_access_status(
        &self,
        ctx: &McpCallContext,
        args: AccessStatusArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let Some(ref access) = self.state.access else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "access grants are not set up on this backend",
            );
        };
        let now = Utc::now();
        let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
            Ok(l) => l,
            Err(e) => return api_error_to_mcp(e),
        };
        let mut grants = reattach_pod_access_grants(&self.state, &id, &lineage, now)
            .await
            .0;
        if let Some(ref kind) = args.kind {
            grants.retain(|g| &g.kind == kind);
        }
        if let Some(ref target) = args.target {
            grants.retain(|g| {
                &g.target == target
                    || &g.kind == target
                    || format!("{}/{}", g.kind, g.target) == *target
            });
        }
        let mut kinds = serde_json::Map::new();
        for name in access.kind_names() {
            if let Some(ref kind_filter) = args.kind
                && &name != kind_filter
            {
                continue;
            }
            if let Some(k) = access.kinds.get(&name) {
                let filtered_targets: Vec<String> = if let Some(ref target_filter) = args.target {
                    if let Some((tf_kind, tf_target)) = target_filter.split_once('/') {
                        if tf_kind != name {
                            continue;
                        }
                        if tf_target == "*" {
                            k.targets.clone()
                        } else {
                            let matched: Vec<String> = k
                                .targets
                                .iter()
                                .filter(|t| t.as_str() == tf_target)
                                .cloned()
                                .collect();
                            if matched.is_empty() {
                                continue;
                            }
                            matched
                        }
                    } else if target_filter == &name {
                        k.targets.clone()
                    } else {
                        let matched: Vec<String> = k
                            .targets
                            .iter()
                            .filter(|t| *t == target_filter)
                            .cloned()
                            .collect();
                        if matched.is_empty() {
                            continue;
                        }
                        matched
                    }
                } else {
                    k.targets.clone()
                };
                kinds.insert(
                    name,
                    serde_json::json!({
                        "defaultMinutes": k.default_minutes,
                        "maxMinutes": k.max_minutes,
                        "targets": filtered_targets,
                    }),
                );
            }
        }
        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "grants": grants,
            "kinds": kinds,
        }))
    }

    async fn exec_access_grant(
        &self,
        ctx: &McpCallContext,
        args: AccessGrantArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let Some(ref access) = self.state.access else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "access grants are not set up on this backend",
            );
        };
        let mut effective_req = AccessRequest {
            kind: args.kind.clone(),
            target: args.target.clone(),
            minutes: args.minutes.unwrap_or(0),
            reason: args.reason.clone(),
            request_id: args.request_id.clone().unwrap_or_default(),
            approval_id: args.approval_id.clone().unwrap_or_default(),
        };
        let kind = match effective_req.validate(&access.kinds) {
            Ok(k) => k.clone(),
            Err(e) => {
                access.record_request(&effective_req.kind, "rejected").await;
                return api_error_to_mcp(e);
            }
        };
        if kind.targets.is_empty()
            || !kind
                .targets
                .iter()
                .any(|t| t == effective_req.target.trim())
        {
            access
                .record_request(&effective_req.kind, "not_allowed")
                .await;
            return McpToolExecutionOutput::err(
                "target_not_allowed",
                format!(
                    "target {:?} is not allowed for access kind {:?}",
                    effective_req.target, effective_req.kind
                ),
            );
        }

        let now = Utc::now();
        let mins = effective_req.effective_minutes(&kind);
        let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
            Ok(l) => l,
            Err(e) => {
                access.record_request(&effective_req.kind, "error").await;
                return api_error_to_mcp(e);
            }
        };

        let (approval_value, approved_by, claimed_approval_id, raw_approval_id) = if kind
            .require_owner_approval
        {
            let approval_req = build_access_grant_request(
                &id.caller,
                &self.state.pods.namespace,
                lineage.clone(),
                &kind,
                &effective_req.target,
                mins,
                &effective_req.reason,
                None,
                now,
                self.state.approval_window,
            );
            let grant = match self
                .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
                .await
            {
                Ok(g) => g,
                Err(out) => {
                    access.record_request(&effective_req.kind, "denied").await;
                    return *out;
                }
            };
            let granted_secs = grant
                .granted
                .duration_seconds
                .unwrap_or((mins.max(1) as u64) * 60);
            let effective_mins = duration_secs_to_minutes_floor(granted_secs)
                .min(kind.max_minutes.max(1) as u64) as i64;
            effective_req.minutes = effective_mins;

            let claim_id = format!("access:{}:{}", kind.name, grant.approval_id);
            let expires_at = now + TimeDelta::minutes(effective_mins);
            let spent = SpentApproval {
                id: claim_id.clone(),
                use_kind: format!("access:{}", kind.name),
                pod_uid: id.caller.uid.clone(),
                pod: id.caller.pod.clone(),
                session: id.caller.session.clone(),
                thread: id.caller.thread.clone(),
                request_id: effective_req.request_id.clone(),
                at: now,
                keep_until: Some(expires_at),
                review_node: id.caller.node.clone(),
                result: None,
            };
            if let Err(e) = self.state.ledger.claim(spent).await {
                if matches!(e, LedgerError::ApprovalSpent) {
                    access.record_request(&effective_req.kind, "denied").await;
                    return McpToolExecutionOutput::approval_denied(
                        Some(grant.approval_id),
                        "approval_spent",
                        "approval already spent",
                    );
                }
                access.record_request(&effective_req.kind, "error").await;
                eprintln!("mcp access_grant ledger claim error: {e}");
                return McpToolExecutionOutput::err(
                    "ledger_unavailable",
                    "cannot record the spent approval",
                );
            }
            (
                approval_digest(&grant.approval_id),
                "owner",
                Some(claim_id),
                Some(grant.approval_id),
            )
        } else {
            ("auto".to_string(), "auto", None, None)
        };

        let entry = match access.build_entry(&effective_req, &approval_value, now) {
            Ok(e) => e,
            Err(e) => {
                if let Some(ref aid) = claimed_approval_id {
                    let _ = self.state.ledger.release(aid).await;
                }
                access.record_request(&effective_req.kind, "rejected").await;
                return api_error_to_mcp(e);
            }
        };
        let mut entries = active_entries(
            &entries_of_key(&id.annotations, &self.state.access_annotation),
            now,
        );
        entries.retain(|e| !(e.kind == entry.kind && e.target == entry.target));
        entries.push(entry.clone());

        let patch = access_patch_body(
            &entries,
            &access.kinds,
            &self.state.access_label,
            &self.state.access_annotation,
            now,
        );
        let pod_path = format!(
            "/api/v1/namespaces/{}/pods/{}",
            urlencoding(&self.state.pods.namespace),
            urlencoding(&id.caller.pod)
        );
        if let Err(e) = self
            .state
            .pods
            .api
            .do_empty(
                reqwest::Method::PATCH,
                &pod_path,
                Some("application/merge-patch+json"),
                Some(&patch),
                Some(Duration::from_secs(10)),
            )
            .await
        {
            if let Some(ref aid) = claimed_approval_id {
                let _ = self.state.ledger.release(aid).await;
            }
            access.record_request(&effective_req.kind, "error").await;
            eprintln!("mcp access_grant patch_failed: {e}");
            return McpToolExecutionOutput::err("patch_failed", "cannot update pod access labels");
        }
        access.record_request(&effective_req.kind, "issued").await;
        if !id.caller.thread.trim().is_empty() {
            let root_thread = lineage
                .last()
                .cloned()
                .unwrap_or_else(|| id.caller.thread.clone());
            let scope = if entry.kind == "metrics-scrape" {
                GrantScope::ThreadTree
            } else {
                GrantScope::SameThread
            };
            let payload = ThreadGrantPayload::Access {
                access_kind: entry.kind.clone(),
                target: entry.target.clone(),
            };
            let grant = ThreadGrant {
                id: ThreadGrant::deterministic_id(
                    &self.state.pods.namespace,
                    id.caller.thread.trim(),
                    &payload,
                ),
                namespace: self.state.pods.namespace.clone(),
                owner_thread: id.caller.thread.trim().to_string(),
                root_thread,
                scope,
                payload,
                approval_id: entry.approval.clone(),
                approved_by: approved_by.to_string(),
                granted_at: entry.granted_at,
                expires_at: entry.expires_at,
                revoked: false,
                revoked_at: None,
            };
            let _ = self.state.thread_grants.upsert(grant).await;
        }
        let mut out = McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "kind": entry.kind,
            "target": entry.target,
            "approvedBy": approved_by,
            "grantedAt": entry.granted_at,
            "expiresAt": entry.expires_at,
            "grant": entry,
            "approval_id": raw_approval_id,
        }));
        out.approval_id = raw_approval_id;
        out.decision = Some(
            if kind.require_owner_approval {
                "allow_approved"
            } else {
                "allow_auto"
            }
            .to_string(),
        );
        out
    }

    async fn exec_access_revoke(
        &self,
        ctx: &McpCallContext,
        args: AccessRevokeArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let Some(ref access) = self.state.access else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "access grants are not set up on this backend",
            );
        };
        let target_filter = args.target.as_deref().unwrap_or("");
        let now = Utc::now();
        let active = active_entries(
            &entries_of_key(&id.annotations, &self.state.access_annotation),
            now,
        );
        let mut kept = Vec::new();
        let mut revoked = Vec::new();
        for entry in active {
            let kind_matches = args.kind.is_empty() || entry.kind == args.kind;
            let target_matches = target_filter.is_empty() || entry.target == target_filter;
            if kind_matches && target_matches {
                revoked.push(entry);
            } else {
                kept.push(entry);
            }
        }
        let patch = access_patch_body(
            &kept,
            &access.kinds,
            &self.state.access_label,
            &self.state.access_annotation,
            now,
        );
        let pod_path = format!(
            "/api/v1/namespaces/{}/pods/{}",
            urlencoding(&self.state.pods.namespace),
            urlencoding(&id.caller.pod)
        );
        if let Err(e) = self
            .state
            .pods
            .api
            .do_empty(
                reqwest::Method::PATCH,
                &pod_path,
                Some("application/merge-patch+json"),
                Some(&patch),
                Some(Duration::from_secs(10)),
            )
            .await
        {
            eprintln!("mcp access_revoke patch_failed: {e}");
            return McpToolExecutionOutput::err("patch_failed", "cannot revoke pod access labels");
        }
        for e in &revoked {
            access.record_request(&e.kind, "revoked").await;
        }
        if !id.caller.thread.trim().is_empty() {
            let durable = match self
                .state
                .thread_grants
                .list_for_thread(&self.state.pods.namespace, id.caller.thread.trim())
                .await
            {
                Ok(grants) => grants,
                Err(e) => {
                    eprintln!("mcp access_revoke list durable error: {e}");
                    return McpToolExecutionOutput::err(
                        "grant_revoke_failed",
                        "cannot list durable access grants for revocation",
                    );
                }
            };
            for g in durable {
                if let ThreadGrantPayload::Access {
                    ref access_kind,
                    ref target,
                } = g.payload
                {
                    let kind_matches = args.kind.is_empty() || access_kind == &args.kind;
                    let target_matches = target_filter.is_empty() || target == target_filter;
                    if kind_matches && target_matches {
                        if let Err(e) = self.state.thread_grants.revoke(&g.id).await {
                            eprintln!("mcp access_revoke durable revoke error: {e}");
                            return McpToolExecutionOutput::err(
                                "grant_revoke_failed",
                                "cannot revoke durable access grant",
                            );
                        }
                        if !revoked
                            .iter()
                            .any(|r| r.kind == *access_kind && r.target == *target)
                        {
                            revoked.push(AccessEntry {
                                kind: access_kind.clone(),
                                target: target.clone(),
                                granted_at: g.granted_at,
                                expires_at: g.expires_at,
                                approval: g.approval_id,
                            });
                        }
                    }
                }
            }
        }
        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "revoked": revoked,
            "grants": kept,
        }))
    }

    async fn exec_egress_status(
        &self,
        ctx: &McpCallContext,
        args: EgressStatusArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let Some(ref lan_egress) = self.state.lan_egress else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "dynamic LAN egress grants are not enabled on this broker",
            );
        };
        let now = Utc::now();
        let mut grants = match lan_egress
            .list_for_pod(&id.caller.pod, &id.caller.uid, now)
            .await
        {
            Ok(g) => g,
            Err(e) => {
                lan_egress.record_request("error").await;
                return api_error_to_mcp(e);
            }
        };
        if let Some(ref target) = args.target {
            if let Ok(ip) = parse_single_ipv4_target(target) {
                let ip_str = ip.to_string();
                grants.retain(|g| g.ip == ip_str);
            } else {
                grants.retain(|g| &g.ip == target);
            }
        }
        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "pod": id.caller.pod,
            "grants": grants,
            "allowedCidrs": lan_egress.config.allowed_cidr_strings(),
            "deniedCidrs": lan_egress.config.denied_cidr_strings(),
            "defaultMinutes": LAN_EGRESS_DEFAULT_MINUTES,
            "maxMinutes": LAN_EGRESS_MAX_MINUTES,
            "maxPorts": LAN_EGRESS_MAX_PORTS,
        }))
    }

    async fn exec_egress_grant(
        &self,
        ctx: &McpCallContext,
        args: EgressGrantArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let Some(ref lan_egress) = self.state.lan_egress else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "dynamic LAN egress grants are not enabled on this broker",
            );
        };
        let Some(session_label) = id
            .labels
            .get(SESSION_LABEL)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            lan_egress.record_request("rejected").await;
            return McpToolExecutionOutput::err(
                "missing_session_label",
                format!("calling pod lacks required unique {SESSION_LABEL} label"),
            );
        };
        if args.cidrs.len() != 1 {
            lan_egress.record_request("rejected").await;
            return McpToolExecutionOutput::err(
                "invalid_ip",
                "egress_grant requires exactly one single IPv4 /32 target",
            );
        }
        let ip = match parse_single_ipv4_target(&args.cidrs[0]) {
            Ok(ip) => ip,
            Err(out) => {
                lan_egress.record_request("rejected").await;
                return *out;
            }
        };
        let raw_req = LanEgressGrantRequest {
            ip: ip.to_string(),
            ports: args.ports.clone(),
            minutes: args.minutes.unwrap_or(0),
            reason: args.reason.clone(),
            request_id: args.request_id.clone().unwrap_or_default(),
            approval_id: args.approval_id.clone().unwrap_or_default(),
        };
        let validated = match raw_req.validate(&lan_egress.config) {
            Ok(v) => v,
            Err(e) => {
                let metric = if matches!(e.code.as_str(), "ip_denied" | "ip_not_allowed") {
                    "ip_denied"
                } else {
                    "rejected"
                };
                lan_egress.record_request(metric).await;
                return api_error_to_mcp(e);
            }
        };

        if !validated.request_id.is_empty()
            && let Ok(prior) = self.state.ledger.for_pod(&id.caller.uid).await
            && let Some(prev) = prior
                .into_iter()
                .find(|r| r.use_kind == "lan-egress" && r.request_id == validated.request_id)
            && let Some(saved) = prev.result
        {
            lan_egress.record_request("replayed").await;
            return McpToolExecutionOutput::ok(saved);
        }

        let now = Utc::now();
        let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
            Ok(l) => l,
            Err(e) => {
                lan_egress.record_request("error").await;
                return api_error_to_mcp(e);
            }
        };
        let approval_req = build_lan_egress_request(
            &id.caller,
            &self.state.pods.namespace,
            lineage,
            validated.ip,
            &validated.ports,
            validated.minutes,
            &validated.reason,
            None,
            now,
            self.state.approval_window,
        );

        let grant = match self
            .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
            .await
        {
            Ok(g) => g,
            Err(out) => {
                lan_egress.record_request("not_approved").await;
                return *out;
            }
        };

        let granted_secs = grant
            .granted
            .duration_seconds
            .unwrap_or((validated.minutes.max(1) as u64) * 60);
        let effective_mins =
            duration_secs_to_minutes_floor(granted_secs).min(LAN_EGRESS_MAX_MINUTES as u64) as i64;
        let expires_at = now + TimeDelta::minutes(effective_mins);
        let claim_id = format!("lan-egress:{}", grant.approval_id);
        let approval_id_digest = approval_digest(&grant.approval_id);
        let mut spent = SpentApproval {
            id: claim_id.clone(),
            use_kind: "lan-egress".to_string(),
            pod_uid: id.caller.uid.clone(),
            pod: id.caller.pod.clone(),
            session: id.caller.session.clone(),
            thread: id.caller.thread.clone(),
            request_id: validated.request_id.clone(),
            at: now,
            keep_until: Some(expires_at),
            review_node: id.caller.node.clone(),
            result: None,
        };
        if let Err(e) = self.state.ledger.claim(spent.clone()).await {
            if matches!(e, LedgerError::ApprovalSpent) {
                lan_egress.record_request("not_approved").await;
                return McpToolExecutionOutput::approval_denied(
                    Some(grant.approval_id),
                    "approval_spent",
                    "approval already spent",
                );
            }
            lan_egress.record_request("error").await;
            eprintln!("mcp egress_grant ledger claim error: {e}");
            return McpToolExecutionOutput::err(
                "ledger_unavailable",
                "cannot record the spent approval",
            );
        }

        let created = match lan_egress
            .upsert_grant(
                &id.caller.pod,
                &id.caller.uid,
                session_label,
                validated.ip,
                &validated.ports,
                &validated.reason,
                &approval_id_digest,
                now,
                expires_at,
            )
            .await
        {
            Ok(g) => g,
            Err(e) => {
                let _ = self.state.ledger.release(&claim_id).await;
                lan_egress.record_request("error").await;
                return api_error_to_mcp(e);
            }
        };

        let response_body = serde_json::json!({
            "ok": true,
            "name": created.name,
            "ip": created.ip,
            "ports": created.ports,
            "minutes": effective_mins,
            "grantedAt": created.granted_at,
            "expiresAt": created.expires_at,
            "reason": created.reason,
            "pod": id.caller.pod,
            "grant": created,
            "approval_id": grant.approval_id,
        });
        if !validated.request_id.is_empty() {
            spent.result = Some(response_body.clone());
            let _ = self.state.ledger.update(spent).await;
        }
        lan_egress.record_request("granted").await;
        let mut out = McpToolExecutionOutput::ok(response_body);
        out.approval_id = Some(grant.approval_id);
        out.decision = Some("allow_approved".to_string());
        out
    }

    async fn exec_egress_revoke(
        &self,
        ctx: &McpCallContext,
        args: EgressRevokeArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        let Some(ref lan_egress) = self.state.lan_egress else {
            return McpToolExecutionOutput::err(
                "subsystem_unavailable",
                "dynamic LAN egress grants are not enabled on this broker",
            );
        };
        let ip_filter = match args.target.as_deref() {
            None => None,
            Some(raw) => match parse_single_ipv4_target(raw) {
                Ok(ip) => Some(ip),
                Err(out) => {
                    lan_egress.record_request("rejected").await;
                    return *out;
                }
            },
        };
        let now = Utc::now();
        let (revoked, remaining) = match lan_egress
            .revoke_for_pod(&id.caller.pod, &id.caller.uid, ip_filter, now)
            .await
        {
            Ok(res) => res,
            Err(e) => {
                lan_egress.record_request("error").await;
                return api_error_to_mcp(e);
            }
        };
        if !revoked.is_empty() {
            lan_egress.record_request("revoked").await;
        }
        McpToolExecutionOutput::ok(serde_json::json!({
            "ok": true,
            "revoked": revoked,
            "grants": remaining,
        }))
    }

    async fn exec_scope_status(
        &self,
        ctx: &McpCallContext,
        args: ScopeStatusArgs,
    ) -> McpToolExecutionOutput {
        let prefix = match args.scope {
            Some(ref raw) => match ResourceScope::parse_path(raw) {
                Ok(s) => Some(s),
                Err(e) => return McpToolExecutionOutput::err("invalid_scope", e.to_string()),
            },
            None => None,
        };
        let pod_ctx = if ctx.principal.trust_zone == TrustZone::InClusterPod {
            let id = match self.require_verified_pod(ctx, None).await {
                Ok(id) => id,
                Err(out) => return *out,
            };
            let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
                Ok(l) => l,
                Err(e) => return api_error_to_mcp(e),
            };
            if let Some(ref p) = prefix
                && let Err(e) = authorize_pod_for_scope(&id, &lineage, p, false)
            {
                return api_error_to_mcp(e);
            }
            Some((id, lineage))
        } else {
            None
        };
        match self.state.resource_seals.list_scopes(prefix.as_ref()).await {
            Ok(scopes) => {
                let filtered: Vec<_> = scopes
                    .into_iter()
                    .filter(|rec| {
                        let path = rec.scope.path();
                        if let Some(acl) = ctx.acl()
                            && !acl
                                .evaluate(&ctx.principal, "scope_status", Some(&path))
                                .is_allow()
                        {
                            return false;
                        }
                        if let Some((ref id, ref lineage)) = pod_ctx
                            && !pod_can_access_scope(id, lineage, &rec.scope, false)
                        {
                            return false;
                        }
                        true
                    })
                    .collect();
                McpToolExecutionOutput::ok(serde_json::json!({
                    "ok": true,
                    "scopes": filtered,
                }))
            }
            Err(e) => scope_store_err_to_mcp(e),
        }
    }

    async fn exec_scope_seal(
        &self,
        ctx: &McpCallContext,
        args: ScopeSealArgs,
    ) -> McpToolExecutionOutput {
        let scope = match ResourceScope::parse_path(&args.scope) {
            Ok(s) => s,
            Err(e) => return McpToolExecutionOutput::err("invalid_scope", e.to_string()),
        };
        if let Err(e) = validate_scope_text("reason", &args.reason, MAX_SCOPE_REASON_LEN) {
            return McpToolExecutionOutput::err("invalid_request", e.to_string());
        }
        let subject = if ctx.principal.trust_zone == TrustZone::InClusterPod {
            let id = match self.require_verified_pod(ctx, None).await {
                Ok(id) => id,
                Err(out) => return *out,
            };
            let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
                Ok(l) => l,
                Err(e) => return api_error_to_mcp(e),
            };
            if let Err(e) = authorize_pod_for_scope(&id, &lineage, &scope, true) {
                return api_error_to_mcp(e);
            }
            scope_approval_subject_for_pod(&id.caller, &self.state.pods.namespace, lineage)
        } else {
            scope_approval_subject_for_mcp(&ctx.principal, &self.state.pods.namespace)
        };
        let now = Utc::now();
        let actor = format!(
            "mcp:{}:{}:{}",
            ctx.principal.org, ctx.principal.workspace, ctx.principal.agent
        );
        let seal = if args.sealed {
            ResourceSeal::sealed(args.ceiling, actor.clone(), args.reason.clone(), now)
        } else {
            ResourceSeal::unsealed(args.ceiling)
        };
        if let Err(e) = seal.validate() {
            return McpToolExecutionOutput::err("invalid_scope", e.to_string());
        }

        let existing_rec = match self.state.resource_seals.get_scope(&scope).await {
            Ok(rec) => rec,
            Err(e) => return scope_store_err_to_mcp(e),
        };
        let expected_revision = existing_rec.as_ref().map(|r| r.revision).unwrap_or(0);
        let existing_seal = existing_rec.map(|r| r.seal);
        let needs_approval = existing_seal
            .as_ref()
            .and_then(|cur| ResourceSeal::relaxation_reason(cur, &seal))
            .is_some();

        let host_node = if ctx.principal.trust_zone == TrustZone::InClusterPod {
            subject.node.clone()
        } else {
            String::new()
        };
        let host = (self.state.host_resource)(&host_node)
            .unwrap_or_else(HostResourceSnapshot::unavailable);

        let (owner_approved, approved_id, claimed_id) = if needs_approval {
            let cur = existing_seal.unwrap_or_default();
            let approval_req = build_scope_seal_request(
                subject.clone(),
                &actor,
                &scope,
                &cur,
                &seal,
                &args.reason,
                None,
                now,
                self.state.approval_window,
            );
            let grant = match self
                .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
                .await
            {
                Ok(g) => g,
                Err(out) => return *out,
            };
            let claim_id = match claim_scope_approval(
                &self.state,
                "scope-seal",
                &grant.approval_id,
                &subject,
                args.request_id.as_deref().unwrap_or(""),
                now,
            )
            .await
            {
                Ok(cid) => cid,
                Err(e) => return api_error_to_mcp(e),
            };
            (true, Some(grant.approval_id), Some(claim_id))
        } else {
            (false, None, None)
        };

        match self
            .state
            .resource_seals
            .seal_scope_checked(
                scope,
                seal,
                owner_approved,
                approved_id,
                Some(expected_revision),
                &host,
                now,
            )
            .await
        {
            Ok(record) => McpToolExecutionOutput::ok(serde_json::json!({
                "ok": true,
                "record": record,
            })),
            Err(e) => {
                if let Some(ref cid) = claimed_id {
                    let _ = self.state.ledger.release(cid).await;
                }
                scope_store_err_to_mcp(e)
            }
        }
    }

    async fn exec_scope_extend(
        &self,
        ctx: &McpCallContext,
        args: ScopeExtendArgs,
    ) -> McpToolExecutionOutput {
        let scope = match ResourceScope::parse_path(&args.scope) {
            Ok(s) => s,
            Err(e) => return McpToolExecutionOutput::err("invalid_scope", e.to_string()),
        };
        if let Err(e) = validate_scope_text("reason", &args.reason, MAX_SCOPE_REASON_LEN) {
            return McpToolExecutionOutput::err("invalid_request", e.to_string());
        }
        let (node, subject) = match ctx.principal.trust_zone {
            TrustZone::InClusterPod => {
                let id = match self.require_verified_pod(ctx, None).await {
                    Ok(id) => id,
                    Err(out) => return *out,
                };
                let lineage = match resolve_caller_lineage(&self.state, &id.caller).await {
                    Ok(l) => l,
                    Err(e) => return api_error_to_mcp(e),
                };
                if let Err(e) = authorize_pod_for_scope(&id, &lineage, &scope, true) {
                    return api_error_to_mcp(e);
                }
                let subj =
                    scope_approval_subject_for_pod(&id.caller, &self.state.pods.namespace, lineage);
                (id.caller.node, subj)
            }
            TrustZone::InternalService | TrustZone::ExternalAgent => (
                String::new(),
                scope_approval_subject_for_mcp(&ctx.principal, &self.state.pods.namespace),
            ),
        };
        let host =
            (self.state.host_resource)(&node).unwrap_or_else(HostResourceSnapshot::unavailable);
        let now = Utc::now();
        let actor = format!(
            "mcp:{}:{}:{}",
            ctx.principal.org, ctx.principal.workspace, ctx.principal.agent
        );

        let initial = match self
            .state
            .resource_seals
            .extend_scope(
                ScopeExtendRequest {
                    scope: scope.clone(),
                    requested: args.requested.clone(),
                    reason: args.reason.clone(),
                    approval_id: None,
                    owner_approved: false,
                },
                &host,
                now,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(e) => return scope_store_err_to_mcp(e),
        };

        match initial.evaluation {
            ExtensionEvaluation::AutoGranted { .. } => {
                McpToolExecutionOutput::ok(serde_json::json!({
                    "ok": true,
                    "evaluation": initial.evaluation,
                    "record": initial.record,
                    "unenforced_dimensions": initial.unenforced_dimensions,
                }))
            }
            ExtensionEvaluation::Denied { code, reason } => {
                McpToolExecutionOutput::err(&code, reason)
            }
            ExtensionEvaluation::RequiresOwnerApproval { .. } => {
                let current_budget = initial
                    .record
                    .as_ref()
                    .map(|r| r.budget.clone())
                    .unwrap_or_default();
                let target_budget = current_budget.merged_with(&args.requested);
                let approval_req = build_scope_extend_request(
                    subject.clone(),
                    &actor,
                    &scope,
                    &current_budget,
                    &target_budget,
                    &args.reason,
                    None,
                    now,
                    self.state.approval_window,
                );
                let grant = match self
                    .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
                    .await
                {
                    Ok(g) => g,
                    Err(out) => return *out,
                };
                let claim_id = match claim_scope_approval(
                    &self.state,
                    "scope-extend",
                    &grant.approval_id,
                    &subject,
                    args.request_id.as_deref().unwrap_or(""),
                    now,
                )
                .await
                {
                    Ok(cid) => cid,
                    Err(e) => return api_error_to_mcp(e),
                };
                match self
                    .state
                    .resource_seals
                    .extend_scope(
                        ScopeExtendRequest {
                            scope,
                            requested: args.requested,
                            reason: args.reason,
                            approval_id: Some(grant.approval_id),
                            owner_approved: true,
                        },
                        &host,
                        now,
                    )
                    .await
                {
                    Ok(outcome) => match outcome.evaluation {
                        ExtensionEvaluation::AutoGranted { .. } => {
                            McpToolExecutionOutput::ok(serde_json::json!({
                                "ok": true,
                                "evaluation": outcome.evaluation,
                                "record": outcome.record,
                                "unenforced_dimensions": outcome.unenforced_dimensions,
                            }))
                        }
                        ExtensionEvaluation::Denied { code, reason } => {
                            let _ = self.state.ledger.release(&claim_id).await;
                            McpToolExecutionOutput::err(&code, reason)
                        }
                        ExtensionEvaluation::RequiresOwnerApproval { code, reason, .. } => {
                            let _ = self.state.ledger.release(&claim_id).await;
                            McpToolExecutionOutput::err(&code, reason)
                        }
                    },
                    Err(e) => {
                        let _ = self.state.ledger.release(&claim_id).await;
                        scope_store_err_to_mcp(e)
                    }
                }
            }
        }
    }
}

fn scope_store_err_to_mcp(err: ScopeStoreError) -> McpToolExecutionOutput {
    match err {
        ScopeStoreError::Validation(e) => {
            McpToolExecutionOutput::err("invalid_scope", e.to_string())
        }
        ScopeStoreError::NotFound(m) => McpToolExecutionOutput::err("scope_not_found", m),
        ScopeStoreError::ParentSealViolation(m) => {
            McpToolExecutionOutput::err("parent_seal_exceeded", m)
        }
        ScopeStoreError::Sealed(m) => McpToolExecutionOutput::err("scope_sealed", m),
        ScopeStoreError::ApprovalRequired(m) => McpToolExecutionOutput::err("approval_required", m),
        ScopeStoreError::Conflict(m) => McpToolExecutionOutput::err("scope_conflict", m),
        ScopeStoreError::HeadroomDenied { code, reason } => {
            McpToolExecutionOutput::err(&code, reason)
        }
        ScopeStoreError::CapacityExceeded(m) => McpToolExecutionOutput::err("capacity_exceeded", m),
        ScopeStoreError::Enforcer(m) => {
            eprintln!("mcp scope enforcer error: {m}");
            McpToolExecutionOutput::err("enforcer_error", "backend enforcer error")
        }
        ScopeStoreError::Backend(m) => {
            eprintln!("mcp scope store error: {m}");
            McpToolExecutionOutput::err("store_error", "backend store error")
        }
    }
}

impl BrokerMcpExecutor {
    async fn exec_resource_project_access_evaluate(
        &self,
        ctx: &McpCallContext,
        args: ResourceProjectAccessEvaluateArgs,
    ) -> McpToolExecutionOutput {
        let req = ProjectAccessRequestV1 {
            schema_version: args.schema_version.unwrap_or(PROJECT_ACCESS_SCHEMA_VERSION),
            kind: args.kind,
            resource_id: args.resource_id,
            operation: args.operation,
            reason: args.reason,
        };
        let verified_caller = match ctx.principal.trust_zone {
            TrustZone::InClusterPod => {
                let id = match self.require_verified_pod(ctx, None).await {
                    Ok(id) => id,
                    Err(out) => return *out,
                };
                let thread_id = if id.caller.thread.is_empty() {
                    None
                } else {
                    Some(id.caller.thread.clone())
                };
                let principal = format!("pod/{}", id.caller.pod);
                let Some(project_id) = pod_bound_project(&id).map(str::to_string) else {
                    let unbound = VerifiedCallerIdentity {
                        project_id: None,
                        thread_id,
                        principal,
                    };
                    let _ = self.state.project_access.evaluate(&unbound, &req).await;
                    return McpToolExecutionOutput::err(
                        "unbound_caller_project",
                        "caller pod is missing a verified or unambiguous project binding",
                    );
                };
                VerifiedCallerIdentity {
                    project_id: Some(project_id),
                    thread_id,
                    principal,
                }
            }
            _ => {
                let unbound = VerifiedCallerIdentity {
                    project_id: None,
                    thread_id: None,
                    principal: format!("agent/{}", ctx.principal.agent),
                };
                let _ = self.state.project_access.evaluate(&unbound, &req).await;
                return McpToolExecutionOutput::err(
                    "unbound_caller_project",
                    "caller identity is not bound to a verified project pod",
                );
            }
        };
        let decision = self
            .state
            .project_access
            .evaluate(&verified_caller, &req)
            .await;
        let audit_decision = match decision.outcome {
            agent_resource_core::project_access::ProjectAccessOutcome::AutoGranted => {
                "auto_granted"
            }
            agent_resource_core::project_access::ProjectAccessOutcome::RequiresApproval => {
                "requires_approval"
            }
            agent_resource_core::project_access::ProjectAccessOutcome::Denied => "denied",
        };
        match serde_json::to_value(&decision) {
            Ok(val) => McpToolExecutionOutput {
                is_error: false,
                structured_content: val,
                text: None,
                approval_id: None,
                decision: Some(audit_decision.to_string()),
                reason: Some(decision.reason_code),
            },
            Err(e) => McpToolExecutionOutput::err("internal_error", e.to_string()),
        }
    }

    async fn exec_resource_storage_mount_validate(
        &self,
        ctx: &McpCallContext,
        args: ResourceStorageMountValidateArgs,
    ) -> McpToolExecutionOutput {
        if let Err(out) = self.require_verified_pod(ctx, None).await {
            return *out;
        }
        let spec: HostXfsMountSpec = match serde_json::from_value(args.spec) {
            Ok(s) => s,
            Err(e) => {
                return McpToolExecutionOutput::err(
                    "invalid_storage_mount",
                    format!("invalid HostXfsMountSpec: {e}"),
                );
            }
        };
        let policy = HostMountPolicy::default();
        match spec.validate(&policy) {
            Ok(()) => McpToolExecutionOutput::ok(serde_json::json!({
                "valid": true,
                "id": spec.id,
                "container_mount_path": spec.container_mount_path,
            })),
            Err(e) => McpToolExecutionOutput::err("invalid_storage_mount", e.to_string()),
        }
    }

    async fn exec_resource_storage_snapshots_list(
        &self,
        ctx: &McpCallContext,
        args: ResourceStorageSnapshotsListArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        if let Err(err) = ensure_storage_lifecycle_enabled(&self.state) {
            return api_error_to_mcp(err);
        }
        if let Err(e) = validate_volume_id(&args.volume_id) {
            return api_error_to_mcp(e.to_api_error());
        }
        let caller = match authorize_storage_volume(&self.state, &id, &args.volume_id, false).await
        {
            Ok(c) => c,
            Err(e) => return api_error_to_mcp(e),
        };
        match self
            .state
            .storage_lifecycle
            .list_snapshots(&caller, &args.volume_id)
            .await
        {
            Ok(snapshots) => McpToolExecutionOutput::ok(serde_json::json!({
                "volume_id": args.volume_id,
                "snapshots": snapshots,
            })),
            Err(e) => api_error_to_mcp(e.to_api_error()),
        }
    }

    async fn exec_resource_storage_volume_health(
        &self,
        ctx: &McpCallContext,
        args: ResourceStorageVolumeHealthArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        if let Err(err) = ensure_storage_lifecycle_enabled(&self.state) {
            return api_error_to_mcp(err);
        }
        if let Err(e) = validate_volume_id(&args.volume_id) {
            return api_error_to_mcp(e.to_api_error());
        }
        let caller = match authorize_storage_volume(&self.state, &id, &args.volume_id, false).await
        {
            Ok(c) => c,
            Err(e) => return api_error_to_mcp(e),
        };
        match self
            .state
            .storage_lifecycle
            .check_volume_health(&caller, &args.volume_id)
            .await
        {
            Ok(report) => match serde_json::to_value(&report) {
                Ok(val) => McpToolExecutionOutput::ok(val),
                Err(e) => McpToolExecutionOutput::err("internal_error", e.to_string()),
            },
            Err(e) => api_error_to_mcp(e.to_api_error()),
        }
    }

    async fn exec_resource_storage_snapshot_create(
        &self,
        ctx: &McpCallContext,
        args: ResourceStorageSnapshotCreateArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        if let Err(err) = ensure_storage_lifecycle_enabled(&self.state) {
            return api_error_to_mcp(err);
        }
        let req = CreateSnapshotRequest {
            volume_id: args.volume_id,
            label: args.label,
            backend: args.backend,
            parent_snapshot_id: args.parent_snapshot_id,
        };
        if let Err(e) = req.validate() {
            return api_error_to_mcp(e.to_api_error());
        }
        let caller = match authorize_storage_volume(&self.state, &id, &req.volume_id, true).await {
            Ok(c) => c,
            Err(e) => return api_error_to_mcp(e),
        };
        if let Err(e) = check_snapshot_rate_limit(&self.state, &caller, &req.volume_id).await {
            return api_error_to_mcp(e);
        }
        let backend = Arc::clone(&self.state.storage_lifecycle);
        let task = tokio::spawn(async move { backend.create_snapshot(&caller, req).await });
        let result = match task.await {
            Ok(res) => res,
            Err(join_err) => {
                eprintln!("mcp storage create_snapshot task failed: {join_err}");
                Err(StorageLifecycleError::Backend(
                    "snapshot task join error".to_string(),
                ))
            }
        };
        match result {
            Ok(record) => match serde_json::to_value(&record) {
                Ok(val) => McpToolExecutionOutput::ok(val),
                Err(e) => McpToolExecutionOutput::err("internal_error", e.to_string()),
            },
            Err(e) => api_error_to_mcp(e.to_api_error()),
        }
    }

    async fn exec_resource_storage_snapshots_prune(
        &self,
        ctx: &McpCallContext,
        args: ResourceStorageSnapshotsPruneArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        if let Err(err) = ensure_storage_lifecycle_enabled(&self.state) {
            return api_error_to_mcp(err);
        }
        let req = PruneSnapshotsRequest {
            volume_id: args.volume_id,
            keep_count: args.keep_count,
            max_age_secs: args.max_age_secs,
            snapshot_ids: args.snapshot_ids,
            allow_delete_all: args.allow_delete_all,
            dry_run: args.dry_run,
            reason: args.reason,
        };
        if let Err(e) = req.validate() {
            return api_error_to_mcp(e.to_api_error());
        }
        let caller = match authorize_storage_volume(&self.state, &id, &req.volume_id, true).await {
            Ok(c) => c,
            Err(e) => return api_error_to_mcp(e),
        };
        let now = Utc::now();
        let caller_id = caller.principal.clone();
        let lineage = if id.caller.thread.is_empty() {
            Vec::new()
        } else {
            vec![id.caller.thread.clone()]
        };
        let subject =
            scope_approval_subject_for_pod(&id.caller, &self.state.pods.namespace, lineage);
        let reason_text = req.reason.as_deref().unwrap_or("prune volume snapshots");
        let approval_req = build_storage_snapshots_prune_request(
            subject.clone(),
            &caller.project_id,
            &caller_id,
            &req.volume_id,
            req.keep_count,
            req.max_age_secs,
            &req.snapshot_ids,
            req.allow_delete_all,
            req.dry_run,
            reason_text,
            args.approval_id.as_deref(),
            now,
            self.state.approval_window,
        );
        let grant = match self
            .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
            .await
        {
            Ok(g) => g,
            Err(out) => return *out,
        };
        if let Err(api_err) = claim_scope_approval(
            &self.state,
            "storage_snapshots_prune",
            &grant.approval_id,
            &subject,
            &approval_req.request_hash,
            now,
        )
        .await
        {
            return api_error_to_mcp(api_err);
        }
        let backend = Arc::clone(&self.state.storage_lifecycle);
        let task = tokio::spawn(async move { backend.prune_snapshots(&caller, req).await });
        let result = match task.await {
            Ok(res) => res,
            Err(join_err) => {
                eprintln!("mcp storage prune_snapshots task failed: {join_err}");
                Err(StorageLifecycleError::Backend(
                    "prune task join error".to_string(),
                ))
            }
        };
        match result {
            Ok(res) => match serde_json::to_value(&res) {
                Ok(val) => McpToolExecutionOutput::ok(val),
                Err(e) => McpToolExecutionOutput::err("internal_error", e.to_string()),
            },
            Err(e) => api_error_to_mcp(e.to_api_error()),
        }
    }

    async fn exec_resource_storage_volume_repair(
        &self,
        ctx: &McpCallContext,
        args: ResourceStorageVolumeRepairArgs,
    ) -> McpToolExecutionOutput {
        let id = match self.require_verified_pod(ctx, None).await {
            Ok(id) => id,
            Err(out) => return *out,
        };
        if let Err(err) = ensure_storage_lifecycle_enabled(&self.state) {
            return api_error_to_mcp(err);
        }
        let req = RepairVolumeRequest {
            volume_id: args.volume_id,
            dry_run: args.dry_run,
            allow_zero_log: args.allow_zero_log,
            reason: args.reason,
        };
        if let Err(e) = req.validate() {
            return api_error_to_mcp(e.to_api_error());
        }
        let caller = match authorize_storage_volume(&self.state, &id, &req.volume_id, true).await {
            Ok(c) => c,
            Err(e) => return api_error_to_mcp(e),
        };
        let now = Utc::now();
        let caller_id = caller.principal.clone();
        let lineage = if id.caller.thread.is_empty() {
            Vec::new()
        } else {
            vec![id.caller.thread.clone()]
        };
        let subject =
            scope_approval_subject_for_pod(&id.caller, &self.state.pods.namespace, lineage);
        let reason_text = req.reason.as_deref().unwrap_or("offline volume repair");
        let approval_req = build_storage_volume_repair_request(
            subject.clone(),
            &caller.project_id,
            &caller_id,
            &req.volume_id,
            req.dry_run,
            req.allow_zero_log,
            reason_text,
            args.approval_id.as_deref(),
            now,
            self.state.approval_window,
        );
        let grant = match self
            .enforce_structured_approval(&approval_req, args.approval_id.as_deref(), now)
            .await
        {
            Ok(g) => g,
            Err(out) => return *out,
        };
        if let Err(api_err) = claim_scope_approval(
            &self.state,
            "storage_volume_repair",
            &grant.approval_id,
            &subject,
            &approval_req.request_hash,
            now,
        )
        .await
        {
            return api_error_to_mcp(api_err);
        }
        let backend = Arc::clone(&self.state.storage_lifecycle);
        let task = tokio::spawn(async move { backend.repair_volume(&caller, req).await });
        let result = match task.await {
            Ok(res) => res,
            Err(join_err) => {
                eprintln!("mcp storage repair_volume task failed: {join_err}");
                Err(StorageLifecycleError::Backend(
                    "repair task join error".to_string(),
                ))
            }
        };
        match result {
            Ok(res) => match serde_json::to_value(&res) {
                Ok(val) => McpToolExecutionOutput::ok(val),
                Err(e) => McpToolExecutionOutput::err("internal_error", e.to_string()),
            },
            Err(e) => api_error_to_mcp(e.to_api_error()),
        }
    }
}

#[async_trait::async_trait]
impl McpToolExecutor for BrokerMcpExecutor {
    async fn execute(&self, ctx: &McpCallContext, call: McpToolCall) -> McpToolExecutionOutput {
        match call {
            McpToolCall::ResourceSelf(a) => self.exec_resource_self(ctx, a).await,
            McpToolCall::ResourceRaise(a) => self.exec_resource_raise(ctx, a).await,
            McpToolCall::ResourceRaiseRevoke(a) => self.exec_resource_raise_revoke(ctx, a).await,
            McpToolCall::SshStatus(a) => self.exec_ssh_status(ctx, a).await,
            McpToolCall::SshLease(a) => self.exec_ssh_lease(ctx, a).await,
            McpToolCall::SshRevoke(a) => self.exec_ssh_revoke(ctx, a).await,
            McpToolCall::AccessStatus(a) => self.exec_access_status(ctx, a).await,
            McpToolCall::AccessGrant(a) => self.exec_access_grant(ctx, a).await,
            McpToolCall::AccessRevoke(a) => self.exec_access_revoke(ctx, a).await,
            McpToolCall::EgressStatus(a) => self.exec_egress_status(ctx, a).await,
            McpToolCall::EgressGrant(a) => self.exec_egress_grant(ctx, a).await,
            McpToolCall::EgressRevoke(a) => self.exec_egress_revoke(ctx, a).await,
            McpToolCall::ScopeStatus(a) => self.exec_scope_status(ctx, a).await,
            McpToolCall::ScopeSeal(a) => self.exec_scope_seal(ctx, a).await,
            McpToolCall::ScopeExtend(a) => self.exec_scope_extend(ctx, a).await,
            McpToolCall::ResourceProjectAccessEvaluate(a) => {
                self.exec_resource_project_access_evaluate(ctx, a).await
            }
            McpToolCall::ResourceStorageMountValidate(a) => {
                self.exec_resource_storage_mount_validate(ctx, a).await
            }
            McpToolCall::ResourceStorageSnapshotsList(a) => {
                self.exec_resource_storage_snapshots_list(ctx, a).await
            }
            McpToolCall::ResourceStorageVolumeHealth(a) => {
                self.exec_resource_storage_volume_health(ctx, a).await
            }
            McpToolCall::ResourceStorageSnapshotCreate(a) => {
                self.exec_resource_storage_snapshot_create(ctx, a).await
            }
            McpToolCall::ResourceStorageSnapshotsPrune(a) => {
                self.exec_resource_storage_snapshots_prune(ctx, a).await
            }
            McpToolCall::ResourceStorageVolumeRepair(a) => {
                self.exec_resource_storage_volume_repair(ctx, a).await
            }
        }
    }

    fn known_access_kinds(&self) -> Vec<String> {
        self.state
            .access
            .as_ref()
            .map(|a| a.kind_names())
            .unwrap_or_default()
    }
}

async fn handle_healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
}

async fn handle_readyz(State(st): State<BrokerState>) -> impl IntoResponse {
    if st.draining.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n");
    }
    if let Some(ref ssh) = st.ssh
        && ssh.check_signer().await.is_err()
    {
        return (StatusCode::SERVICE_UNAVAILABLE, "signer unavailable\n");
    }
    (StatusCode::OK, "ok\n")
}

async fn handle_metrics(State(st): State<BrokerState>) -> impl IntoResponse {
    let mut out = String::new();
    let up = i32::from(!st.draining.load(Ordering::SeqCst));
    out.push_str("# HELP agent_resource_broker_up 1 while broker is serving.\n");
    out.push_str("# TYPE agent_resource_broker_up gauge\n");
    out.push_str(&format!("agent_resource_broker_up {up}\n"));
    out.push_str(
        "# HELP agent_resource_broker_ready 1 while this broker replica serves agent pods (0 while it drains).\n",
    );
    out.push_str("# TYPE agent_resource_broker_ready gauge\n");
    out.push_str(&format!("agent_resource_broker_ready {up}\n"));
    out.push_str(&st.expiry_reaper_metrics.render_prometheus());
    out.push_str(
        "# HELP agent_approval_deny_evictions_total Owner deny decisions evicted from CallbackDecisionCache due to capacity limits.\n",
    );
    out.push_str("# TYPE agent_approval_deny_evictions_total counter\n");
    out.push_str(&format!(
        "agent_approval_deny_evictions_total {}\n",
        st.approval_callback_cache.deny_evictions_total()
    ));
    out.push_str(&st.telemetry.render_prometheus());
    if let Some(ref ssh) = st.ssh {
        ssh.write_metrics(&mut out);
    }
    if let Some(ref exec) = st.exec {
        exec.write_metrics(&mut out);
    }
    if let Some(ref access) = st.access {
        out.push_str(&access.render_metrics().await);
    }
    if let Some(ref lan_egress) = st.lan_egress {
        out.push_str(&lan_egress.render_metrics().await);
    }
    if let Some(ref delegation) = st.delegation {
        out.push_str(&delegation.render_metrics().await);
    }
    if let Some(ref approvals) = st.approvals {
        out.push_str(&approvals.render_metrics().await);
    }
    if let Some(ref extra) = st.extra_metrics {
        out.push_str(&extra());
    }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out)
}

fn log_approval_backend_error(op: &str, err: &str) {
    eprintln!(
        "{}",
        serde_json::json!({
            "ts": Utc::now().to_rfc3339(),
            "event": "approval_backend_error",
            "op": op,
            "error": err,
        })
    );
}

fn is_legacy_explicit_deny(e: &ApiError) -> bool {
    e.code == "not_approved" && e.message.contains("the user answered")
}

async fn handle_approval_callback(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(ref secret_path) = st.approval_callback_hmac_secret_file else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "callback_unconfigured",
            "approval callback HMAC secret is not configured",
        )
        .into_response();
    };
    let secret = match tokio::fs::read_to_string(secret_path).await {
        Ok(raw) => raw.trim().to_string(),
        Err(e) => {
            log_approval_backend_error("read_callback_hmac_secret", &e.to_string());
            return ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "callback_secret_unreadable",
                "approval callback HMAC secret is unavailable",
            )
            .into_response();
        }
    };
    if secret.is_empty() {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "callback_secret_empty",
            "approval callback HMAC secret is empty",
        )
        .into_response();
    }
    let Some(timestamp) = headers
        .get("x-approval-timestamp")
        .and_then(|v| v.to_str().ok())
    else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_timestamp",
            "X-Approval-Timestamp header is required",
        )
        .into_response();
    };
    let Some(signature) = headers
        .get("x-approval-signature")
        .and_then(|v| v.to_str().ok())
    else {
        return ApiError::new(
            StatusCode::UNAUTHORIZED,
            "missing_signature",
            "X-Approval-Signature header is required",
        )
        .into_response();
    };
    let now = Utc::now();
    if let Err(reason) = verify_callback_signature(
        secret.as_bytes(),
        timestamp,
        signature,
        &body,
        now,
        DEFAULT_CALLBACK_MAX_SKEW,
    ) {
        return ApiError::new(StatusCode::UNAUTHORIZED, "invalid_signature", reason)
            .into_response();
    }
    let replay_key = callback_replay_key(timestamp, signature, &body);
    let replay_ttl = TimeDelta::from_std(DEFAULT_CALLBACK_MAX_SKEW * 2)
        .unwrap_or_else(|_| TimeDelta::minutes(10));
    if !st
        .approval_callback_replay
        .check_and_record(replay_key, now + replay_ttl, now)
        .await
    {
        return ApiError::new(
            StatusCode::CONFLICT,
            "callback_replay",
            "duplicate signed approval callback rejected",
        )
        .into_response();
    }
    let mut decision: StructuredApprovalDecision = match serde_json::from_slice(&body) {
        Ok(d) => d,
        Err(e) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                format!("invalid StructuredApprovalDecision JSON: {e}"),
            )
            .into_response();
        }
    };
    if decision.schema_version != APPROVAL_CONTRACT_VERSION {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_schema_version",
            format!(
                "unsupported approval schema version {} (expected {})",
                decision.schema_version, APPROVAL_CONTRACT_VERSION
            ),
        )
        .into_response();
    }
    if decision.actor_kind != DecisionActorKind::Owner {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "not_owner",
            format!("decision actor {:?} is not an owner", decision.actor_kind),
        )
        .into_response();
    }
    if !decision.settled {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "approval_not_settled",
            "callback decision must be settled",
        )
        .into_response();
    }
    if !is_valid_approval_id(&decision.approval_id) {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_approval_id",
            "approval_id must match ^[A-Za-z0-9_-]{1,128}$",
        )
        .into_response();
    }
    if decision.decided_at > now + TimeDelta::seconds(MAX_DECISION_FUTURE_SKEW_SECS) {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_decision_timestamp",
            "decision timestamp is too far in the future",
        )
        .into_response();
    }
    if (decision.action.is_none() || decision.thread_id.is_none())
        && let Some(stored) = st.submitted_requests.get(&decision.approval_id).await
    {
        if decision.action.is_none() {
            decision.action = Some(stored.action);
        }
        if decision.thread_id.is_none() && !stored.thread_id.is_empty() {
            decision.thread_id = Some(stored.thread_id);
        }
    }
    let id = decision.approval_id.clone();
    if let Err(err) = st.approval_callback_cache.insert_at(decision, now).await {
        let (status, code, msg) = match err {
            CallbackCacheError::InvalidApprovalId => (
                StatusCode::BAD_REQUEST,
                "invalid_approval_id",
                "approval_id must match ^[A-Za-z0-9_-]{1,128}$",
            ),
            CallbackCacheError::StaleDecision => (
                StatusCode::CONFLICT,
                "stale_callback_decision",
                "stale callback decision cannot overwrite a newer decision",
            ),
            CallbackCacheError::DeclineIsFinal => (
                StatusCode::CONFLICT,
                "decline_is_final",
                "a declined approval decision is final and cannot be overwritten",
            ),
        };
        return ApiError::new(status, code, msg).into_response();
    }
    st.submitted_requests.mark_settled(&id).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "approval_id": id })),
    )
        .into_response()
}

/// Looks up a previously submitted structured request by `explicit_id` and validates any
/// decision from the callback cache or configured `ApprovalBackend` against the stored
/// original request (`request_hash`, `expires_at`, `action`, `thread_id`, and controls).
///
/// - `Ok(Some(grant))` => verified owner approval ready to apply.
/// - `Ok(None)` => no structured `explicit_id` supplied (or legacy fallback active when
///   `explicit_id` does not belong to a structured request).
/// - `Err(api_err)` => fail-closed validation, expiry, mismatch, unknown ID, or backend error.
async fn lookup_structured_grant(
    st: &BrokerState,
    candidate_req: &StructuredApprovalRequest,
    explicit_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<ValidatedGrant>, ApiError> {
    if st.approval_backend.is_none() && st.approval_callback_hmac_secret_file.is_none() {
        return Ok(None);
    }
    let Some(raw_id) = explicit_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_valid_approval_id(raw_id) {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_approval_id",
            "approval_id must match ^[A-Za-z0-9_-]{1,128}$",
        ));
    }
    let Some(stored) = st.submitted_requests.get(raw_id).await else {
        if st.approvals.is_some() {
            // Allow legacy v0.2 T3 answer IDs to be verified by the legacy approval reader
            // without querying structured backends for caller-supplied unsubmitted IDs.
            return Ok(None);
        }
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "approval_unknown",
            "approval_id does not match a submitted approval request",
        ));
    };
    if stored.action != candidate_req.action
        || stored.request_hash != candidate_req.request_hash
        || stored.thread_id != candidate_req.subject.thread
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "approval_mismatch",
            "approval_id does not match the submitted request parameters",
        ));
    }

    let mut decision = st.approval_callback_cache.get_at(raw_id, now).await;
    if decision.is_none()
        && let Some(ref backend) = st.approval_backend
    {
        decision = match backend.get_decision(raw_id).await {
            Ok(Some(d)) => Some(d),
            Ok(None) => backend.get_decision_by_id(raw_id).await.map_err(|e| {
                log_approval_backend_error("get_decision_by_id", &e.to_string());
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "approval_backend_error",
                    "approval backend request failed",
                )
            })?,
            Err(e) => {
                log_approval_backend_error("get_decision", &e.to_string());
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "approval_backend_error",
                    "approval backend request failed",
                ));
            }
        };
    }
    match decision {
        Some(dec) => {
            if let Some(ref dec_thread) = dec.thread_id
                && !stored.thread_id.is_empty()
                && dec_thread != &stored.thread_id
            {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "approval_mismatch",
                    "approval decision thread_id does not match the submitted request thread",
                ));
            }
            if dec.settled {
                st.submitted_requests.mark_settled(raw_id).await;
            }
            verify_decision(&stored.request, &dec, now, st.approval_window).map(Some)
        }
        None => {
            if now > stored.expires_at {
                Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "approval_expired",
                    "approval request has expired",
                ))
            } else {
                Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "approval_pending",
                    "approval decision is still pending",
                ))
            }
        }
    }
}

/// Shared submission and deduplication helper for both REST and MCP structured
/// approval requests.
async fn submit_structured_approval_request(
    st: &BrokerState,
    approval_req: &StructuredApprovalRequest,
    now: DateTime<Utc>,
) -> Result<(StructuredApprovalRequest, Option<SubmissionReceipt>), ApiError> {
    let lock = st
        .submitted_requests
        .submission_lock(&approval_req.action, &approval_req.request_hash);
    let _guard = lock.lock().await;
    if let Some(existing) = st
        .submitted_requests
        .find_active_by_hash(&approval_req.action, &approval_req.request_hash, now)
        .await
    {
        let mut already_decided = st
            .approval_callback_cache
            .get_at(&existing.approval_id, now)
            .await
            .is_some();
        if !already_decided && let Some(ref backend) = st.approval_backend {
            match backend.get_decision(&existing.approval_id).await {
                Ok(Some(_)) => already_decided = true,
                Ok(None) => {}
                Err(e) => {
                    log_approval_backend_error("get_decision", &e.to_string());
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "approval_backend_error",
                        "approval backend request failed",
                    ));
                }
            }
        }
        if already_decided {
            st.submitted_requests
                .mark_settled(&existing.approval_id)
                .await;
        } else {
            return Ok((existing.request, None));
        }
    }
    if let Some(ref backend) = st.approval_backend {
        return match backend.submit(approval_req).await {
            Ok(receipt) => {
                if receipt.approval_id != approval_req.approval_id {
                    log_approval_backend_error(
                        "submit",
                        &format!(
                            "receipt approval_id {:?} != request approval_id {:?}",
                            receipt.approval_id, approval_req.approval_id
                        ),
                    );
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "approval_backend_error",
                        "approval backend returned mismatched receipt",
                    ));
                }
                st.submitted_requests
                    .record(approval_req.clone(), now)
                    .await;
                Ok((approval_req.clone(), Some(receipt)))
            }
            Err(e) => {
                log_approval_backend_error("submit", &e.to_string());
                Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "approval_backend_error",
                    "approval backend request failed",
                ))
            }
        };
    }
    if st.approval_callback_hmac_secret_file.is_some() {
        st.submitted_requests
            .record(approval_req.clone(), now)
            .await;
        return Ok((approval_req.clone(), None));
    }
    Err(ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "approval_unsupported",
        "no structured approval backend is configured",
    ))
}

/// Submits `approval_req` to `st.approval_backend` (or records it for callback-only mode),
/// persists it in `st.submitted_requests`, and returns `403 approval_required`.
/// Returns `None` if neither `approval_backend` nor callback HMAC verification is configured.
async fn maybe_submit_approval_required(
    st: &BrokerState,
    approval_req: &StructuredApprovalRequest,
    now: DateTime<Utc>,
) -> Option<Response> {
    if st.approval_backend.is_none() && st.approval_callback_hmac_secret_file.is_none() {
        return None;
    }
    match submit_structured_approval_request(st, approval_req, now).await {
        Ok((req, receipt)) => Some(approval_required_response(&req, receipt.as_ref())),
        Err(api_err) => Some(api_err.into_response()),
    }
}

/// Shared structured lineage-decline check for `PodRaise` grants across `GET /self` and
/// `POST /raise`.
///
/// Scopes declines by `action == PodRaise` and `thread_id` within `lineage`, revokes the
/// durable `ThreadGrant` when a newer owner decline is found, and fails closed on backend error.
async fn check_structured_pod_raise_declined(
    st: &BrokerState,
    lineage: &[String],
    since: DateTime<Utc>,
    owner_thread: &str,
) -> Result<bool, ApiError> {
    if lineage.is_empty() {
        return Ok(false);
    }
    let mut decisions = Vec::new();
    if let Some(ref backend) = st.approval_backend {
        let remote = backend
            .list_lineage_decisions_filtered(lineage, since, true)
            .await
            .map_err(|e| {
                log_approval_backend_error("list_lineage_decisions", &e.to_string());
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "approval_backend_error",
                    "approval backend request failed",
                )
            })?;
        decisions.extend(remote);
    }
    let cached = st
        .approval_callback_cache
        .list_lineage_denies_at(lineage, since, Utc::now())
        .await;
    decisions.extend(cached);
    let mut declined = false;
    for d in &decisions {
        if d.actor_kind != DecisionActorKind::Owner
            || !d.settled
            || d.decision != DecisionStatus::Declined
            || d.decided_at <= since
        {
            continue;
        }
        if let Some(ref tid) = d.thread_id
            && !lineage.iter().any(|t| t == tid)
        {
            continue;
        }
        let action = match d.action {
            Some(ref a) => Some(a.clone()),
            None => st.submitted_requests.action_for(&d.approval_id).await,
        };
        if matches!(action, None | Some(ApprovalActionKind::PodRaise)) {
            declined = true;
            break;
        }
    }
    if declined && !owner_thread.trim().is_empty() {
        let key_payload = ThreadGrantPayload::PodRaise {
            memory_bytes: None,
            cpu_milli: None,
        };
        let gid =
            ThreadGrant::deterministic_id(&st.pods.namespace, owner_thread.trim(), &key_payload);
        let _ = st.thread_grants.revoke(&gid).await;
    }
    Ok(declined)
}

fn bearer_from_headers(headers: &HeaderMap) -> Result<&str, ApiError> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    extract_bearer(raw).ok_or_else(|| {
        ApiError::new(
            StatusCode::UNAUTHORIZED,
            "no_token",
            "send the pod token as Authorization: Bearer",
        )
    })
}

async fn identify_caller(st: &BrokerState, headers: &HeaderMap) -> Result<IdentifiedPod, ApiError> {
    let tok = bearer_from_headers(headers)?;
    st.pods.identify(tok).await
}

async fn spent_answer_ids(
    ledger: &dyn Ledger,
    answers: &[Answer],
) -> Result<HashSet<String>, ApiError> {
    spent_answer_ids_with_prefix(ledger, answers, None).await
}

async fn spent_answer_ids_with_prefix(
    ledger: &dyn Ledger,
    answers: &[Answer],
    key_prefix: Option<&str>,
) -> Result<HashSet<String>, ApiError> {
    let mut used = HashSet::new();
    for a in answers {
        let lookup_key = match key_prefix {
            Some(prefix) => format!("{prefix}{}", a.id),
            None => a.id.clone(),
        };
        match ledger.get(&lookup_key).await {
            Ok(Some(_)) => {
                used.insert(a.id.clone());
                continue;
            }
            Ok(None) => {}
            Err(e) => {
                return Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ledger_unavailable",
                    format!("cannot read spent-approval ledger: {e}"),
                ));
            }
        }
        if key_prefix.is_some() {
            match ledger.get(&a.id).await {
                Ok(Some(_)) => {
                    used.insert(a.id.clone());
                }
                Ok(None) => {}
                Err(e) => {
                    return Err(ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "ledger_unavailable",
                        format!("cannot read spent-approval ledger: {e}"),
                    ));
                }
            }
        }
    }
    Ok(used)
}

fn label_matches_any(label: &str, accepted: &[String]) -> bool {
    let trimmed = label.trim();
    let stripped = trimmed
        .strip_prefix("(Recommended)")
        .or_else(|| trimmed.strip_prefix("(recommended)"))
        .map(str::trim)
        .unwrap_or(trimmed);
    accepted
        .iter()
        .any(|opt| opt.eq_ignore_ascii_case(trimmed) || opt.eq_ignore_ascii_case(stripped))
}

fn newest_owner_deny_at(
    answers: &[Answer],
    now: DateTime<Utc>,
    window: Duration,
) -> Option<DateTime<Utc>> {
    let since = now - TimeDelta::seconds(window.as_secs() as i64);
    answers
        .iter()
        .filter(|a| {
            !a.by_agent
                && a.at >= since
                && a.at <= now
                && agent_resource_core::approval::is_deny(&a.label)
        })
        .map(|a| a.at)
        .max()
}

#[allow(clippy::too_many_arguments)]
async fn verify_owner_approval_answer(
    st: &BrokerState,
    caller: &PodCaller,
    accepted: &[String],
    want: &str,
    ledger_prefix: Option<&str>,
    expected_approval_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Answer, ApiError> {
    let since = now - TimeDelta::seconds(st.approval_window.as_secs() as i64);
    let own_answers = read_thread_answers(st, &caller.node, &caller.thread, since, now).await?;
    let own_used =
        spent_answer_ids_with_prefix(st.ledger.as_ref(), &own_answers, ledger_prefix).await?;
    let allow = |label: &str| label_matches_any(label, accepted);

    let check_answers = |answers: &[Answer], used: &HashSet<String>, session: &str| {
        let filtered: Vec<Answer> = match expected_approval_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(expected) => answers
                .iter()
                .filter(|a| a.id == expected || agent_resource_core::approval::is_deny(&a.label))
                .cloned()
                .collect(),
            None => answers.to_vec(),
        };
        let pol = ApprovalPolicy {
            now: Some(now),
            window: Some(st.approval_window),
            session,
            allow: &allow,
            used,
            cover: None,
            want,
        };
        newest(&filtered, &pol).cloned()
    };

    match check_answers(&own_answers, &own_used, &caller.session) {
        Ok(ans) => Ok(ans),
        Err(own_err) => {
            let child_deny_at = newest_owner_deny_at(&own_answers, now, st.approval_window);
            if let Some(ref approvals) = st.approvals
                && let Ok((Some(_), parent_ans)) = read_parent_approvals(
                    approvals,
                    &caller.node,
                    &caller.thread,
                    st.approval_window,
                    now,
                    |a| !a.is_empty(),
                )
                .await
            {
                // Only accept parent answers strictly newer than the child thread's newest owner
                // Deny, even if a later spent or too-small child Allow masked the Deny error text.
                let eligible_parent: Vec<Answer> = match child_deny_at {
                    Some(deny_at) => parent_ans.into_iter().filter(|a| a.at > deny_at).collect(),
                    None => parent_ans,
                };
                if !eligible_parent.is_empty() {
                    let parent_used = spent_answer_ids_with_prefix(
                        st.ledger.as_ref(),
                        &eligible_parent,
                        ledger_prefix,
                    )
                    .await
                    .unwrap_or_default();
                    if let Ok(ans) = check_answers(&eligible_parent, &parent_used, &caller.thread) {
                        return Ok(ans);
                    }
                }
            }
            Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "not_approved",
                format!(
                    "{own_err}. Ask the user with AskUserQuestion (options {:?} and \"Deny\") first, and name this session ({}) in the question",
                    accepted.first().map(String::as_str).unwrap_or(want),
                    caller.session
                ),
            ))
        }
    }
}

async fn read_thread_answers(
    st: &BrokerState,
    node: &str,
    thread: &str,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Vec<Answer>, ApiError> {
    let Some(ref approvals) = st.approvals else {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "approval_unsupported",
            "no approval source is configured for pods",
        ));
    };
    if thread.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "no_thread",
            format!(
                "the session has no {} in its spec, so its approval cannot be checked",
                st.pods.thread_env
            ),
        ));
    }
    approvals
        .answers_with_failover(node, thread, since, now, |a| !a.is_empty())
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "approval_unreadable",
                format!("cannot read the orchestrator state: {e}"),
            )
        })
}

async fn resolve_caller_lineage(
    st: &BrokerState,
    caller: &PodCaller,
) -> Result<Vec<String>, ApiError> {
    let thread = caller.thread.trim();
    if thread.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(ref approvals) = st.approvals
        && let Some(reader_url) = approvals.readers.get(&caller.node)
    {
        let token = approvals.read_reader_token().await.map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "approval_unreadable",
                format!("cannot read approval reader token: {e}"),
            )
        })?;
        let lineage = collect_ancestor_threads_with_token(
            &approvals.http,
            reader_url,
            thread,
            token.as_deref(),
        )
        .await
        .map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "approval_unreadable",
                format!("cannot resolve parent thread lineage: {e}"),
            )
        })?;
        if !lineage.is_empty() {
            return Ok(lineage);
        }
    }
    Ok(vec![thread.to_string()])
}

#[allow(clippy::too_many_arguments)]
async fn persist_pod_raise_grant(
    st: &BrokerState,
    node: &str,
    lineage: Option<&[String]>,
    owner_thread: &str,
    root_thread: &str,
    mem_bytes: Option<u64>,
    cpu_milli: Option<u64>,
    approval_id: &str,
    approved_by: &str,
    granted_at: DateTime<Utc>,
) {
    if owner_thread.trim().is_empty() {
        return;
    }
    let now = Utc::now();
    let key_payload = ThreadGrantPayload::PodRaise {
        memory_bytes: None,
        cpu_milli: None,
    };
    let grant_id = ThreadGrant::deterministic_id(&st.pods.namespace, owner_thread, &key_payload);
    let mut existing = st
        .thread_grants
        .get(&grant_id)
        .await
        .ok()
        .flatten()
        .filter(|g| g.is_active(now));
    // Never merge a newer grant into an older durable grant that was superseded by an owner Deny
    // (or when lineage approval status cannot be verified — fail closed by replacing instead of
    // keeping the older larger ceiling with the newer `granted_at`).
    if let Some(ref prev) = existing {
        let mut prev_superseded = false;
        if let Some(ref approvals) = st.approvals {
            match read_lineage_approvals_with_sources(
                approvals,
                node,
                owner_thread,
                DateTime::<Utc>::UNIX_EPOCH,
                now,
                |_| false,
            )
            .await
            {
                Ok((_lin, answers, sources)) => {
                    if newer_owner_deny(&answers, &sources, prev.granted_at).is_some() {
                        prev_superseded = true;
                    }
                }
                Err(_) => {
                    prev_superseded = true;
                }
            }
        }
        if !prev_superseded {
            match lineage {
                Some(lin) => {
                    if !matches!(
                        check_structured_pod_raise_declined(
                            st,
                            lin,
                            prev.granted_at,
                            &prev.owner_thread
                        )
                        .await,
                        Ok(false)
                    ) {
                        prev_superseded = true;
                    }
                }
                None => {
                    prev_superseded = true;
                }
            }
        }
        if prev_superseded {
            existing = None;
        }
    }
    let (merged_mem, merged_cpu) = match &existing {
        Some(ThreadGrant {
            payload:
                ThreadGrantPayload::PodRaise {
                    memory_bytes: prev_mem,
                    cpu_milli: prev_cpu,
                },
            ..
        }) => {
            let covered_mem = mem_bytes.is_none_or(|m| prev_mem.is_some_and(|pm| pm >= m));
            let covered_cpu = cpu_milli.is_none_or(|c| prev_cpu.is_some_and(|pc| pc >= c));
            if approved_by == "auto" && covered_mem && covered_cpu {
                return;
            }
            let m = match (*prev_mem, mem_bytes) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            let c = match (*prev_cpu, cpu_milli) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
            (m, c)
        }
        _ => (mem_bytes, cpu_milli),
    };
    let granted_at = match &existing {
        Some(prev) if merged_mem != mem_bytes || merged_cpu != cpu_milli => {
            granted_at.min(prev.granted_at)
        }
        _ => granted_at,
    };
    let expires_at = granted_at + TimeDelta::seconds(THREAD_GRANT_WINDOW.as_secs() as i64);
    let grant = ThreadGrant {
        id: grant_id,
        namespace: st.pods.namespace.clone(),
        owner_thread: owner_thread.to_string(),
        root_thread: root_thread.to_string(),
        scope: GrantScope::ThreadTree,
        payload: ThreadGrantPayload::PodRaise {
            memory_bytes: merged_mem.map(|m| m.min(st.pods.max_memory_bytes)),
            cpu_milli: merged_cpu.map(|c| c.min(st.pods.max_cpu_milli)),
        },
        approval_id: approval_id.to_string(),
        approved_by: approved_by.to_string(),
        granted_at,
        expires_at,
        revoked: false,
        revoked_at: None,
    };
    if let Err(e) = st.thread_grants.upsert(grant).await {
        eprintln!(
            "{}",
            serde_json::json!({
                "ts": Utc::now().to_rfc3339(),
                "event": "pod_raise_grant_persist_error",
                "ownerThread": owner_thread,
                "approvedBy": approved_by,
                "error": e.to_string(),
            })
        );
    }
}

/// Filters `grants` per-grant before aggregation so a newer child grant (e.g. an auto-raise) can
/// never mask an owner Deny that superseded an older parent grant.
///
/// Returns `(surviving_grants, any_declined)` or fails closed with `ApiError` if lineage
/// approvals or the structured approval backend cannot be read.
async fn filter_undeniable_pod_raise_grants(
    st: &BrokerState,
    id: &IdentifiedPod,
    lineage: &[String],
    grants: Vec<ThreadGrant>,
    now: DateTime<Utc>,
) -> Result<(Vec<ThreadGrant>, bool), ApiError> {
    let has_pod_raise = grants
        .iter()
        .any(|g| matches!(g.payload, ThreadGrantPayload::PodRaise { .. }));
    if !has_pod_raise {
        return Ok((grants, false));
    }
    let lineage_answers = if let Some(ref approvals) = st.approvals {
        let (_lin, answers, sources) = read_lineage_approvals_with_sources(
            approvals,
            &id.caller.node,
            &id.caller.thread,
            DateTime::<Utc>::UNIX_EPOCH,
            now,
            |_| false,
        )
        .await
        .map_err(|be| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "approval_unavailable",
                format!("cannot read lineage approvals: {be}"),
            )
        })?;
        Some((answers, sources))
    } else {
        None
    };

    let mut kept = Vec::with_capacity(grants.len());
    let mut any_declined = false;
    for g in grants {
        if !matches!(g.payload, ThreadGrantPayload::PodRaise { .. }) {
            kept.push(g);
            continue;
        }
        if let Some((ref answers, ref sources)) = lineage_answers
            && let Some((_deny, deny_thread)) = newer_owner_deny(answers, sources, g.granted_at)
        {
            any_declined = true;
            if deny_thread == g.owner_thread {
                let _ = st.thread_grants.revoke(&g.id).await;
            }
            continue;
        }
        match check_structured_pod_raise_declined(st, lineage, g.granted_at, &g.owner_thread).await
        {
            Ok(false) => kept.push(g),
            Ok(true) => {
                any_declined = true;
            }
            Err(be) => return Err(be),
        }
    }
    Ok((kept, any_declined))
}

/// Re-applies any active, unexpired thread-tree `PodRaise` grant to `id` if its current container
/// limits are below the granted ceiling and no newer owner `"Deny"` supersedes the grant.
async fn maybe_reapply_pod_raise(
    st: &BrokerState,
    id: &IdentifiedPod,
    lineage: &[String],
    now: DateTime<Utc>,
) -> (u64, u64, bool) {
    let Ok(grants) =
        active_grants_for_lineage(st.thread_grants.as_ref(), &st.pods.namespace, lineage, now)
            .await
    else {
        return (id.mem_limit_bytes, id.cpu_limit_milli, false);
    };
    let Ok((grants, _any_declined)) =
        filter_undeniable_pod_raise_grants(st, id, lineage, grants, now).await
    else {
        return (id.mem_limit_bytes, id.cpu_limit_milli, false);
    };
    let Some(eff) = effective_raise_for_grants(&grants) else {
        return (id.mem_limit_bytes, id.cpu_limit_milli, false);
    };

    let apply_mem = match eff
        .memory_bytes
        .map(|m| m.min(st.pods.max_memory_bytes))
        .filter(|&m| m > id.mem_limit_bytes)
    {
        Some(target_mem) => {
            let live_snap = (st.host_pressure)(&id.caller.node);
            let min_bytes = id
                .mem_limit_bytes
                .max(256 << 20)
                .min(st.pods.max_memory_bytes);
            match clamp_memory_to_live_headroom(
                target_mem,
                id.mem_limit_bytes,
                min_bytes,
                live_snap.as_ref(),
                st.auto_raise.min_free_ratio,
            ) {
                Ok(clamped) => {
                    let capped = clamped.applied_bytes.min(st.pods.max_memory_bytes);
                    (capped > id.mem_limit_bytes).then_some(capped)
                }
                Err(_) => None,
            }
        }
        None => None,
    };
    let apply_cpu = eff
        .cpu_milli
        .map(|c| c.min(st.pods.max_cpu_milli))
        .filter(|&c| c > id.cpu_limit_milli);
    if apply_mem.is_none() && apply_cpu.is_none() {
        return (id.mem_limit_bytes, id.cpu_limit_milli, false);
    }
    if st
        .pods
        .resize_patch_with_overhead(
            &id.caller.pod,
            apply_mem,
            apply_cpu,
            id.is_guaranteed_qos(),
            &st.soft_overhead,
        )
        .await
        .is_ok()
    {
        (
            apply_mem.unwrap_or(id.mem_limit_bytes),
            apply_cpu.unwrap_or(id.cpu_limit_milli),
            true,
        )
    } else {
        (id.mem_limit_bytes, id.cpu_limit_milli, false)
    }
}

/// Re-attaches any active, unexpired durable `Access` grants to a newly created or restarted pod
/// with their original `expiresAt` (never extending expiry).
async fn reattach_pod_access_grants(
    st: &BrokerState,
    id: &IdentifiedPod,
    lineage: &[String],
    now: DateTime<Utc>,
) -> (Vec<AccessEntry>, Vec<String>) {
    let mut entries = active_entries(&entries_of_key(&id.annotations, &st.access_annotation), now);
    let Some(ref access) = st.access else {
        return (entries, Vec::new());
    };
    let Ok(durable) =
        active_grants_for_lineage(st.thread_grants.as_ref(), &st.pods.namespace, lineage, now)
            .await
    else {
        return (entries, Vec::new());
    };
    let mut added = Vec::new();
    for g in durable {
        let ThreadGrantPayload::Access {
            access_kind,
            target,
        } = g.payload
        else {
            continue;
        };
        let Some(kind) = access.kinds.get(&access_kind) else {
            continue;
        };
        if kind.targets.is_empty() || !kind.targets.iter().any(|t| t == target.trim()) {
            continue;
        }
        if entries
            .iter()
            .any(|e| e.kind == access_kind && e.target == target)
        {
            continue;
        }
        entries.push(AccessEntry {
            kind: access_kind.clone(),
            target: target.clone(),
            granted_at: g.granted_at,
            expires_at: g.expires_at,
            approval: g.approval_id,
        });
        let label = if target.is_empty() {
            format!("access:{access_kind}")
        } else {
            format!("access:{access_kind}:{target}")
        };
        added.push(label);
    }
    if !added.is_empty() {
        let patch = access_patch_body(
            &entries,
            &access.kinds,
            &st.access_label,
            &st.access_annotation,
            now,
        );
        let pod_path = format!(
            "/api/v1/namespaces/{}/pods/{}",
            urlencoding(&st.pods.namespace),
            urlencoding(&id.caller.pod)
        );
        if st
            .pods
            .api
            .do_empty(
                reqwest::Method::PATCH,
                &pod_path,
                Some("application/merge-patch+json"),
                Some(&patch),
                Some(Duration::from_secs(10)),
            )
            .await
            .is_err()
        {
            return (
                active_entries(&entries_of_key(&id.annotations, &st.access_annotation), now),
                Vec::new(),
            );
        }
    }
    (entries, added)
}

async fn handle_pod_self(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    match identify_caller(&st, &headers).await {
        Ok(id) => {
            let now = Utc::now();
            let mut reapplied = Vec::new();
            let (mem_limit_bytes, cpu_limit_milli, raise_reapplied) =
                match resolve_caller_lineage(&st, &id.caller).await {
                    Ok(lineage) => {
                        let res = maybe_reapply_pod_raise(&st, &id, &lineage, now).await;
                        if res.2 {
                            reapplied.push("pod-raise".to_string());
                        }
                        let (_entries, access_reapplied) =
                            reattach_pod_access_grants(&st, &id, &lineage, now).await;
                        reapplied.extend(access_reapplied);
                        res
                    }
                    Err(_) => (id.mem_limit_bytes, id.cpu_limit_milli, false),
                };

            let (memory_high_bytes, soft_overhead_bytes) = if id.is_guaranteed_qos() {
                (mem_limit_bytes, 0)
            } else if raise_reapplied && mem_limit_bytes > id.mem_limit_bytes {
                let soft = st.soft_overhead.for_max(mem_limit_bytes);
                (soft.memory_high, soft.overhead_bytes)
            } else if id.mem_request_bytes > 0 && id.mem_request_bytes < mem_limit_bytes {
                (id.mem_request_bytes, mem_limit_bytes - id.mem_request_bytes)
            } else {
                let soft = st.soft_overhead.for_max(mem_limit_bytes);
                (soft.memory_high, soft.overhead_bytes)
            };

            (
                StatusCode::OK,
                Json(PodSelfResponse {
                    ok: true,
                    pod: id.caller.pod,
                    uid: id.caller.uid,
                    session: id.caller.session,
                    node: id.caller.node,
                    thread: id.caller.thread,
                    memory_limit_bytes: mem_limit_bytes,
                    memory_high_bytes,
                    soft_overhead_bytes,
                    cpu_limit_milli,
                    max_memory_bytes: st.pods.max_memory_bytes,
                    max_cpu_milli: st.pods.max_cpu_milli,
                    auto_raise_enabled: st.auto_raise.enabled,
                    auto_raise_max_memory_bytes: st.auto_raise.max_auto_memory_bytes,
                    reapplied_grants: reapplied,
                }),
            )
                .into_response()
        }
        Err(e) => e.into_response(),
    }
}

struct PodRaiseLog<'a> {
    outcome: &'a str,
    status: u16,
    node: &'a str,
    pod: &'a str,
    thread: &'a str,
    owner_thread: &'a str,
    from_bytes: u64,
    to_bytes: Option<u64>,
    from_cpu_milli: u64,
    to_cpu_milli: Option<u64>,
    approved_by: Option<&'a str>,
    inherited: bool,
    deny_code: Option<&'a str>,
    deny_reason: Option<&'a str>,
    auto_deny_code: Option<&'a str>,
    auto_deny_reason: Option<&'a str>,
    host: Option<HostMemorySnapshot>,
}

fn format_pod_raise_log(entry: &PodRaiseLog<'_>) -> String {
    let host_json = entry.host.map(|h| {
        serde_json::json!({
            "totalBytes": h.total_bytes,
            "availableBytes": h.available_bytes,
            "availablePct": (h.available_ratio() * 1000.0).round() / 10.0,
            "swapTotalBytes": h.swap_total_bytes,
            "swapFreeBytes": h.swap_free_bytes,
            "swapUsedPct": (h.swap_used_ratio() * 1000.0).round() / 10.0,
            "psiAvailable": h.psi_available,
            "psiSomeAvg10": h.psi_some.avg10,
            "psiSomeAvg60": h.psi_some.avg60,
            "psiFullAvg10": h.psi_full.avg10,
            "psiFullAvg60": h.psi_full.avg60,
        })
    });
    serde_json::json!({
        "ts": Utc::now().to_rfc3339(),
        "event": "pod_raise",
        "outcome": entry.outcome,
        "status": entry.status,
        "node": entry.node,
        "pod": entry.pod,
        "thread": entry.thread,
        "ownerThread": entry.owner_thread,
        "fromBytes": entry.from_bytes,
        "toBytes": entry.to_bytes,
        "fromCpuMilli": entry.from_cpu_milli,
        "toCpuMilli": entry.to_cpu_milli,
        "approvedBy": entry.approved_by,
        "inherited": entry.inherited,
        "denyCode": entry.deny_code,
        "denyReason": entry.deny_reason,
        "autoDenyCode": entry.auto_deny_code,
        "autoDenyReason": entry.auto_deny_reason,
        "host": host_json,
    })
    .to_string()
}

fn log_pod_raise(entry: &PodRaiseLog<'_>) {
    eprintln!("{}", format_pod_raise_log(entry));
}

async fn handle_pod_raise(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<PodRaiseRequest>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => {
            log_pod_raise(&PodRaiseLog {
                outcome: "denied",
                status: e.status.as_u16(),
                node: "",
                pod: "",
                thread: "",
                owner_thread: "",
                from_bytes: 0,
                to_bytes: None,
                from_cpu_milli: 0,
                to_cpu_milli: None,
                approved_by: None,
                inherited: false,
                deny_code: Some(&e.code),
                deny_reason: Some(&e.message),
                auto_deny_code: None,
                auto_deny_reason: None,
                host: None,
            });
            return e.into_response();
        }
    };
    let mem_bytes = if !req.memory.trim().is_empty() {
        let parsed = parse_size(&req.memory)
            .ok()
            .filter(|b| !b.inf)
            .map(|b| b.v)
            .ok_or_else(|| format!("invalid memory size {:?}", req.memory))
            .or_else(|_| agent_resource_broker::podraise::parse_quantity(&req.memory));
        match parsed {
            Ok(b) => Some(b),
            Err(e) => {
                let err = ApiError::new(StatusCode::BAD_REQUEST, "bad_memory", e);
                log_pod_raise(&PodRaiseLog {
                    outcome: "denied",
                    status: err.status.as_u16(),
                    node: &id.caller.node,
                    pod: &id.caller.pod,
                    thread: &id.caller.thread,
                    owner_thread: "",
                    from_bytes: id.mem_limit_bytes,
                    to_bytes: None,
                    from_cpu_milli: id.cpu_limit_milli,
                    to_cpu_milli: None,
                    approved_by: None,
                    inherited: false,
                    deny_code: Some(&err.code),
                    deny_reason: Some(&err.message),
                    auto_deny_code: None,
                    auto_deny_reason: None,
                    host: None,
                });
                return err.into_response();
            }
        }
    } else {
        None
    };
    let cpu_milli = if !req.cpu.trim().is_empty() {
        match parse_milli_cpu(&req.cpu) {
            Ok(c) => Some(c),
            Err(e) => {
                let err = ApiError::new(StatusCode::BAD_REQUEST, "bad_cpu", e);
                log_pod_raise(&PodRaiseLog {
                    outcome: "denied",
                    status: err.status.as_u16(),
                    node: &id.caller.node,
                    pod: &id.caller.pod,
                    thread: &id.caller.thread,
                    owner_thread: "",
                    from_bytes: id.mem_limit_bytes,
                    to_bytes: mem_bytes,
                    from_cpu_milli: id.cpu_limit_milli,
                    to_cpu_milli: None,
                    approved_by: None,
                    inherited: false,
                    deny_code: Some(&err.code),
                    deny_reason: Some(&err.message),
                    auto_deny_code: None,
                    auto_deny_reason: None,
                    host: None,
                });
                return err.into_response();
            }
        }
    } else {
        None
    };
    if mem_bytes.is_none() && cpu_milli.is_none() {
        let err = ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_value",
            "give --to <size>, --cpu <N> or both",
        );
        log_pod_raise(&PodRaiseLog {
            outcome: "denied",
            status: err.status.as_u16(),
            node: &id.caller.node,
            pod: &id.caller.pod,
            thread: &id.caller.thread,
            owner_thread: "",
            from_bytes: id.mem_limit_bytes,
            to_bytes: None,
            from_cpu_milli: id.cpu_limit_milli,
            to_cpu_milli: None,
            approved_by: None,
            inherited: false,
            deny_code: Some(&err.code),
            deny_reason: Some(&err.message),
            auto_deny_code: None,
            auto_deny_reason: None,
            host: None,
        });
        return err.into_response();
    }
    if let Some(m) = mem_bytes
        && m > st.pods.max_memory_bytes
    {
        let err = ApiError::new(
            StatusCode::FORBIDDEN,
            "above_ceiling",
            format!(
                "requested memory exceeds maximum pod ceiling ({})",
                st.pods.max_memory_bytes
            ),
        );
        log_pod_raise(&PodRaiseLog {
            outcome: "denied",
            status: err.status.as_u16(),
            node: &id.caller.node,
            pod: &id.caller.pod,
            thread: &id.caller.thread,
            owner_thread: "",
            from_bytes: id.mem_limit_bytes,
            to_bytes: mem_bytes,
            from_cpu_milli: id.cpu_limit_milli,
            to_cpu_milli: cpu_milli,
            approved_by: None,
            inherited: false,
            deny_code: Some(&err.code),
            deny_reason: Some(&err.message),
            auto_deny_code: None,
            auto_deny_reason: None,
            host: None,
        });
        return err.into_response();
    }
    if let Some(c) = cpu_milli
        && c > st.pods.max_cpu_milli
    {
        let err = ApiError::new(
            StatusCode::FORBIDDEN,
            "above_ceiling",
            format!(
                "requested CPU exceeds maximum pod ceiling ({}m)",
                st.pods.max_cpu_milli
            ),
        );
        log_pod_raise(&PodRaiseLog {
            outcome: "denied",
            status: err.status.as_u16(),
            node: &id.caller.node,
            pod: &id.caller.pod,
            thread: &id.caller.thread,
            owner_thread: "",
            from_bytes: id.mem_limit_bytes,
            to_bytes: mem_bytes,
            from_cpu_milli: id.cpu_limit_milli,
            to_cpu_milli: cpu_milli,
            approved_by: None,
            inherited: false,
            deny_code: Some(&err.code),
            deny_reason: Some(&err.message),
            auto_deny_code: None,
            auto_deny_reason: None,
            host: None,
        });
        return err.into_response();
    }
    let now = Utc::now();
    let mut owner_thread = id.caller.thread.trim().to_string();
    let mut inherited_from_store = false;
    let mut approved_by = "owner";
    let mut auto_raise_reason: Option<String> = None;
    let mut auto_deny_code: Option<&'static str> = None;
    let mut auto_deny_reason: Option<String> = None;
    let mut auto_deny_note: Option<String> = None;
    let host_snap = (st.host_pressure)(&id.caller.node);

    if let (Some(m), None) = (mem_bytes, cpu_milli) {
        let decision = match host_snap {
            Some(snap) => st.auto_raise.evaluate(id.mem_limit_bytes, m, &snap),
            None => AutoRaiseDecision::Denied {
                code: "host_telemetry_unavailable",
                reason: format!(
                    "host memory telemetry is unavailable for node {:?}",
                    id.caller.node
                ),
            },
        };
        match decision {
            AutoRaiseDecision::Granted { reason, .. } => {
                approved_by = "auto";
                auto_raise_reason = Some(reason);
            }
            AutoRaiseDecision::Denied { code, reason } => {
                auto_deny_note = Some(format!("auto-raise denied [{code}]: {reason}"));
                auto_deny_code = Some(code);
                auto_deny_reason = Some(reason);
            }
        }
    }

    struct PendingPodRaiseGrant {
        owner_thread: String,
        root_thread: String,
        memory_bytes: Option<u64>,
        cpu_milli: Option<u64>,
        approval_id: String,
        approved_by: &'static str,
        granted_at: DateTime<Utc>,
    }

    let mut effective_mem = mem_bytes;
    let mut effective_cpu = cpu_milli;
    let mut granted_bytes_meta: Option<u64> = None;
    let mut applied_bytes_meta: Option<u64> = None;
    let mut clamped_meta = false;
    let mut pending_grant: Option<PendingPodRaiseGrant> = None;

    if approved_by != "auto" {
        let lineage = match resolve_caller_lineage(&st, &id.caller).await {
            Ok(l) => l,
            Err(e) => return e.into_response(),
        };
        let explicit_id = (!req.approval_id.trim().is_empty()).then_some(req.approval_id.as_str());
        let approval_req = build_pod_raise_request(
            &id.caller,
            &st.pods.namespace,
            lineage.clone(),
            id.mem_limit_bytes,
            mem_bytes,
            st.pods.max_memory_bytes,
            id.cpu_limit_milli,
            cpu_milli,
            st.pods.max_cpu_milli,
            host_snap.as_ref(),
            st.auto_raise.min_free_ratio,
            &req.reason,
            None,
            now,
            st.approval_window,
        );

        let mut resolved_via_structured = false;
        match lookup_structured_grant(&st, &approval_req, explicit_id, now).await {
            Ok(Some(grant)) => {
                match check_structured_pod_raise_declined(
                    &st,
                    &lineage,
                    grant.decided_at,
                    &owner_thread,
                )
                .await
                {
                    Ok(false) => {}
                    Ok(true) => {
                        let err = ApiError::new(
                            StatusCode::FORBIDDEN,
                            "owner_declined",
                            "a newer owner decline supersedes this pod raise approval",
                        );
                        log_pod_raise(&PodRaiseLog {
                            outcome: "denied",
                            status: err.status.as_u16(),
                            node: &id.caller.node,
                            pod: &id.caller.pod,
                            thread: &id.caller.thread,
                            owner_thread: &owner_thread,
                            from_bytes: id.mem_limit_bytes,
                            to_bytes: grant.granted.memory_bytes,
                            from_cpu_milli: id.cpu_limit_milli,
                            to_cpu_milli: grant.granted.cpu_millis,
                            approved_by: None,
                            inherited: false,
                            deny_code: Some(&err.code),
                            deny_reason: Some(&err.message),
                            auto_deny_code,
                            auto_deny_reason: auto_deny_reason.as_deref(),
                            host: host_snap,
                        });
                        return err.into_response();
                    }
                    Err(e) => {
                        log_pod_raise(&PodRaiseLog {
                            outcome: "denied",
                            status: e.status.as_u16(),
                            node: &id.caller.node,
                            pod: &id.caller.pod,
                            thread: &id.caller.thread,
                            owner_thread: &owner_thread,
                            from_bytes: id.mem_limit_bytes,
                            to_bytes: grant.granted.memory_bytes,
                            from_cpu_milli: id.cpu_limit_milli,
                            to_cpu_milli: grant.granted.cpu_millis,
                            approved_by: None,
                            inherited: false,
                            deny_code: Some(&e.code),
                            deny_reason: Some(&e.message),
                            auto_deny_code,
                            auto_deny_reason: auto_deny_reason.as_deref(),
                            host: host_snap,
                        });
                        return e.into_response();
                    }
                }
                let granted_mem = grant
                    .granted
                    .memory_bytes
                    .map(|m| m.min(st.pods.max_memory_bytes));
                let granted_cpu = grant
                    .granted
                    .cpu_millis
                    .map(|c| c.min(st.pods.max_cpu_milli));
                if let Some(gm) = granted_mem
                    && gm > id.mem_limit_bytes
                {
                    let live_snap = (st.host_pressure)(&id.caller.node);
                    let min_bytes = id
                        .mem_limit_bytes
                        .max(256 << 20)
                        .min(st.pods.max_memory_bytes);
                    match clamp_memory_to_live_headroom(
                        gm,
                        id.mem_limit_bytes,
                        min_bytes,
                        live_snap.as_ref(),
                        st.auto_raise.min_free_ratio,
                    ) {
                        Ok(clamped) => {
                            granted_bytes_meta = Some(clamped.granted_bytes);
                            applied_bytes_meta = Some(clamped.applied_bytes);
                            clamped_meta = clamped.clamped;
                            effective_mem = Some(clamped.applied_bytes);
                        }
                        Err(e) => {
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: e.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: Some(gm),
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: granted_cpu,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&e.code),
                                deny_reason: Some(&e.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: live_snap,
                            });
                            return e.into_response();
                        }
                    }
                }
                if let Some(gc) = granted_cpu {
                    effective_cpu = Some(gc);
                }
                let claim_id = format!("pod-raise:{}", grant.approval_id);
                let spent = SpentApproval {
                    id: claim_id,
                    use_kind: "pod-raise".to_string(),
                    pod_uid: id.caller.uid.clone(),
                    pod: id.caller.pod.clone(),
                    session: id.caller.session.clone(),
                    thread: id.caller.thread.clone(),
                    request_id: String::new(),
                    at: now,
                    keep_until: Some(
                        now + TimeDelta::seconds(THREAD_GRANT_WINDOW.as_secs() as i64),
                    ),
                    review_node: id.caller.node.clone(),
                    result: None,
                };
                if let Err(e) = st.ledger.claim(spent).await {
                    let err = if matches!(e, LedgerError::ApprovalSpent) {
                        ApiError::new(
                            StatusCode::CONFLICT,
                            "approval_spent",
                            "approval already spent",
                        )
                    } else {
                        log_approval_backend_error("pod_raise_ledger_claim", &e.to_string());
                        ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            "ledger_unavailable",
                            "cannot record the spent approval",
                        )
                    };
                    log_pod_raise(&PodRaiseLog {
                        outcome: "denied",
                        status: err.status.as_u16(),
                        node: &id.caller.node,
                        pod: &id.caller.pod,
                        thread: &id.caller.thread,
                        owner_thread: &owner_thread,
                        from_bytes: id.mem_limit_bytes,
                        to_bytes: effective_mem,
                        from_cpu_milli: id.cpu_limit_milli,
                        to_cpu_milli: effective_cpu,
                        approved_by: None,
                        inherited: false,
                        deny_code: Some(&err.code),
                        deny_reason: Some(&err.message),
                        auto_deny_code,
                        auto_deny_reason: auto_deny_reason.as_deref(),
                        host: host_snap,
                    });
                    return err.into_response();
                }
                let root_thread = lineage
                    .last()
                    .cloned()
                    .unwrap_or_else(|| owner_thread.clone());
                pending_grant = Some(PendingPodRaiseGrant {
                    owner_thread: owner_thread.clone(),
                    root_thread,
                    memory_bytes: granted_mem,
                    cpu_milli: granted_cpu,
                    approval_id: grant.approval_id,
                    approved_by: "owner",
                    granted_at: grant.decided_at,
                });
                resolved_via_structured = true;
            }
            Ok(None) => {}
            Err(e) => {
                if e.code == "owner_declined" && !id.caller.thread.trim().is_empty() {
                    let key_payload = ThreadGrantPayload::PodRaise {
                        memory_bytes: None,
                        cpu_milli: None,
                    };
                    let gid = ThreadGrant::deterministic_id(
                        &st.pods.namespace,
                        id.caller.thread.trim(),
                        &key_payload,
                    );
                    let _ = st.thread_grants.revoke(&gid).await;
                }
                log_pod_raise(&PodRaiseLog {
                    outcome: "denied",
                    status: e.status.as_u16(),
                    node: &id.caller.node,
                    pod: &id.caller.pod,
                    thread: &id.caller.thread,
                    owner_thread: &owner_thread,
                    from_bytes: id.mem_limit_bytes,
                    to_bytes: mem_bytes,
                    from_cpu_milli: id.cpu_limit_milli,
                    to_cpu_milli: cpu_milli,
                    approved_by: None,
                    inherited: false,
                    deny_code: Some(&e.code),
                    deny_reason: Some(&e.message),
                    auto_deny_code,
                    auto_deny_reason: auto_deny_reason.as_deref(),
                    host: host_snap,
                });
                return e.into_response();
            }
        }

        if !resolved_via_structured {
            if let Some(ref approvals) = st.approvals {
                match verify_pod_raise_approval_with_lineage(
                    approvals, &id.caller, mem_bytes, cpu_milli, now,
                )
                .await
                {
                    Ok(verified) => {
                        match check_structured_pod_raise_declined(
                            &st,
                            &verified.lineage,
                            verified.answer.at,
                            &verified.owner_thread,
                        )
                        .await
                        {
                            Ok(true) => {
                                let err = ApiError::new(
                                    StatusCode::FORBIDDEN,
                                    "approval_denied",
                                    "a newer owner decline superseded this approval",
                                );
                                log_pod_raise(&PodRaiseLog {
                                    outcome: "denied",
                                    status: err.status.as_u16(),
                                    node: &id.caller.node,
                                    pod: &id.caller.pod,
                                    thread: &id.caller.thread,
                                    owner_thread: &verified.owner_thread,
                                    from_bytes: id.mem_limit_bytes,
                                    to_bytes: mem_bytes,
                                    from_cpu_milli: id.cpu_limit_milli,
                                    to_cpu_milli: cpu_milli,
                                    approved_by: None,
                                    inherited: false,
                                    deny_code: Some(&err.code),
                                    deny_reason: Some(&err.message),
                                    auto_deny_code,
                                    auto_deny_reason: auto_deny_reason.as_deref(),
                                    host: host_snap,
                                });
                                return err.into_response();
                            }
                            Ok(false) => {}
                            Err(err) => {
                                log_pod_raise(&PodRaiseLog {
                                    outcome: "denied",
                                    status: err.status.as_u16(),
                                    node: &id.caller.node,
                                    pod: &id.caller.pod,
                                    thread: &id.caller.thread,
                                    owner_thread: &verified.owner_thread,
                                    from_bytes: id.mem_limit_bytes,
                                    to_bytes: mem_bytes,
                                    from_cpu_milli: id.cpu_limit_milli,
                                    to_cpu_milli: cpu_milli,
                                    approved_by: None,
                                    inherited: false,
                                    deny_code: Some(&err.code),
                                    deny_reason: Some(&err.message),
                                    auto_deny_code,
                                    auto_deny_reason: auto_deny_reason.as_deref(),
                                    host: host_snap,
                                });
                                return err.into_response();
                            }
                        }
                        let root_thread = verified
                            .lineage
                            .last()
                            .cloned()
                            .unwrap_or_else(|| verified.owner_thread.clone());
                        owner_thread = verified.owner_thread.clone();
                        pending_grant = Some(PendingPodRaiseGrant {
                            owner_thread: verified.owner_thread,
                            root_thread,
                            memory_bytes: verified
                                .approved_memory_bytes
                                .or(mem_bytes)
                                .map(|m| m.min(st.pods.max_memory_bytes)),
                            cpu_milli: verified
                                .approved_cpu_milli
                                .or(cpu_milli)
                                .map(|c| c.min(st.pods.max_cpu_milli)),
                            approval_id: verified.answer.id,
                            approved_by: "owner",
                            granted_at: verified.answer.at,
                        });
                    }
                    Err(mut e) => {
                        if is_legacy_explicit_deny(&e) {
                            if !id.caller.thread.trim().is_empty() {
                                let key_payload = ThreadGrantPayload::PodRaise {
                                    memory_bytes: None,
                                    cpu_milli: None,
                                };
                                let gid = ThreadGrant::deterministic_id(
                                    &st.pods.namespace,
                                    id.caller.thread.trim(),
                                    &key_payload,
                                );
                                let _ = st.thread_grants.revoke(&gid).await;
                            }
                            if let Some(ref note) = auto_deny_note {
                                e.message = format!("{} ({note})", e.message);
                            }
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: e.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: mem_bytes,
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: cpu_milli,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&e.code),
                                deny_reason: Some(&e.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: host_snap,
                            });
                            return e.into_response();
                        }
                        if e.code != "not_approved" {
                            // Fail closed: never fall back to a durable grant when the approval
                            // reader is unavailable or errored, because a newer owner Deny could
                            // be missed.
                            if let Some(ref note) = auto_deny_note {
                                e.message = format!("{} ({note})", e.message);
                            }
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: e.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: mem_bytes,
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: cpu_milli,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&e.code),
                                deny_reason: Some(&e.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: host_snap,
                            });
                            return e.into_response();
                        }
                        let raw_durable = active_grants_for_lineage(
                            st.thread_grants.as_ref(),
                            &st.pods.namespace,
                            &lineage,
                            now,
                        )
                        .await
                        .unwrap_or_default();
                        let (durable, any_declined) = match filter_undeniable_pod_raise_grants(
                            &st,
                            &id,
                            &lineage,
                            raw_durable,
                            now,
                        )
                        .await
                        {
                            Ok(pair) => pair,
                            Err(be) => {
                                log_pod_raise(&PodRaiseLog {
                                    outcome: "denied",
                                    status: be.status.as_u16(),
                                    node: &id.caller.node,
                                    pod: &id.caller.pod,
                                    thread: &id.caller.thread,
                                    owner_thread: &owner_thread,
                                    from_bytes: id.mem_limit_bytes,
                                    to_bytes: mem_bytes,
                                    from_cpu_milli: id.cpu_limit_milli,
                                    to_cpu_milli: cpu_milli,
                                    approved_by: None,
                                    inherited: false,
                                    deny_code: Some(&be.code),
                                    deny_reason: Some(&be.message),
                                    auto_deny_code,
                                    auto_deny_reason: auto_deny_reason.as_deref(),
                                    host: host_snap,
                                });
                                return be.into_response();
                            }
                        };
                        if let Some(eff) = grants_cover_raise(&durable, mem_bytes, cpu_milli) {
                            owner_thread = eff.owner_thread;
                            inherited_from_store = true;
                            if eff.approved_by == "auto" || eff.approval_id == "auto" {
                                approved_by = "auto";
                            }
                        } else if any_declined {
                            let err = ApiError::new(
                                StatusCode::FORBIDDEN,
                                "owner_declined",
                                "durable pod raise grant was revoked by a newer owner Deny",
                            );
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: err.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: mem_bytes,
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: cpu_milli,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&err.code),
                                deny_reason: Some(&err.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: host_snap,
                            });
                            return err.into_response();
                        } else if let Some(resp) =
                            maybe_submit_approval_required(&st, &approval_req, now).await
                        {
                            return resp;
                        } else {
                            if let Some(ref note) = auto_deny_note {
                                e.message = format!("{} ({note})", e.message);
                            }
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: e.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: mem_bytes,
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: cpu_milli,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&e.code),
                                deny_reason: Some(&e.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: host_snap,
                            });
                            return e.into_response();
                        }
                    }
                }
            } else {
                let durable = active_grants_for_lineage(
                    st.thread_grants.as_ref(),
                    &st.pods.namespace,
                    &lineage,
                    now,
                )
                .await
                .unwrap_or_default();
                if let Some(eff) = grants_cover_raise(&durable, mem_bytes, cpu_milli) {
                    match check_structured_pod_raise_declined(
                        &st,
                        &lineage,
                        eff.granted_at,
                        &eff.owner_thread,
                    )
                    .await
                    {
                        Ok(false) => {
                            owner_thread = eff.owner_thread;
                            inherited_from_store = true;
                            if eff.approved_by == "auto" || eff.approval_id == "auto" {
                                approved_by = "auto";
                            }
                        }
                        Ok(true) => {
                            let err = ApiError::new(
                                StatusCode::FORBIDDEN,
                                "owner_declined",
                                "durable pod raise grant was revoked by a newer owner decline",
                            );
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: err.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &eff.owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: mem_bytes,
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: cpu_milli,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&err.code),
                                deny_reason: Some(&err.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: host_snap,
                            });
                            return err.into_response();
                        }
                        Err(be) => {
                            log_pod_raise(&PodRaiseLog {
                                outcome: "denied",
                                status: be.status.as_u16(),
                                node: &id.caller.node,
                                pod: &id.caller.pod,
                                thread: &id.caller.thread,
                                owner_thread: &eff.owner_thread,
                                from_bytes: id.mem_limit_bytes,
                                to_bytes: mem_bytes,
                                from_cpu_milli: id.cpu_limit_milli,
                                to_cpu_milli: cpu_milli,
                                approved_by: None,
                                inherited: false,
                                deny_code: Some(&be.code),
                                deny_reason: Some(&be.message),
                                auto_deny_code,
                                auto_deny_reason: auto_deny_reason.as_deref(),
                                host: host_snap,
                            });
                            return be.into_response();
                        }
                    }
                } else if let Some(resp) =
                    maybe_submit_approval_required(&st, &approval_req, now).await
                {
                    return resp;
                } else {
                    let mut msg = "no approval source is configured for pods".to_string();
                    if let Some(ref note) = auto_deny_note {
                        msg = format!("{msg} ({note})");
                    }
                    let err =
                        ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "approval_unsupported", msg);
                    log_pod_raise(&PodRaiseLog {
                        outcome: "denied",
                        status: err.status.as_u16(),
                        node: &id.caller.node,
                        pod: &id.caller.pod,
                        thread: &id.caller.thread,
                        owner_thread: &owner_thread,
                        from_bytes: id.mem_limit_bytes,
                        to_bytes: mem_bytes,
                        from_cpu_milli: id.cpu_limit_milli,
                        to_cpu_milli: cpu_milli,
                        approved_by: None,
                        inherited: false,
                        deny_code: Some(&err.code),
                        deny_reason: Some(&err.message),
                        auto_deny_code,
                        auto_deny_reason: auto_deny_reason.as_deref(),
                        host: host_snap,
                    });
                    return err.into_response();
                }
            }

            if let Some(target_mem) = effective_mem
                && target_mem > id.mem_limit_bytes
            {
                let capped_mem = target_mem.min(st.pods.max_memory_bytes);
                let live_snap = (st.host_pressure)(&id.caller.node);
                let min_bytes = id
                    .mem_limit_bytes
                    .max(256 << 20)
                    .min(st.pods.max_memory_bytes);
                match clamp_memory_to_live_headroom(
                    capped_mem,
                    id.mem_limit_bytes,
                    min_bytes,
                    live_snap.as_ref(),
                    st.auto_raise.min_free_ratio,
                ) {
                    Ok(clamped) => {
                        if clamped.clamped {
                            granted_bytes_meta = Some(clamped.granted_bytes);
                            applied_bytes_meta = Some(clamped.applied_bytes);
                            clamped_meta = true;
                        }
                        effective_mem = Some(clamped.applied_bytes);
                    }
                    Err(e) => {
                        log_pod_raise(&PodRaiseLog {
                            outcome: "denied",
                            status: e.status.as_u16(),
                            node: &id.caller.node,
                            pod: &id.caller.pod,
                            thread: &id.caller.thread,
                            owner_thread: &owner_thread,
                            from_bytes: id.mem_limit_bytes,
                            to_bytes: Some(capped_mem),
                            from_cpu_milli: id.cpu_limit_milli,
                            to_cpu_milli: effective_cpu,
                            approved_by: None,
                            inherited: inherited_from_store,
                            deny_code: Some(&e.code),
                            deny_reason: Some(&e.message),
                            auto_deny_code,
                            auto_deny_reason: auto_deny_reason.as_deref(),
                            host: live_snap,
                        });
                        return e.into_response();
                    }
                }
            }
        }
    }

    effective_mem = effective_mem.map(|m| m.min(st.pods.max_memory_bytes));
    effective_cpu = effective_cpu.map(|c| c.min(st.pods.max_cpu_milli));

    match st
        .pods
        .resize_patch_with_overhead(
            &id.caller.pod,
            effective_mem,
            effective_cpu,
            id.is_guaranteed_qos(),
            &st.soft_overhead,
        )
        .await
    {
        Ok(applied_soft) => {
            if let Some(pg) = pending_grant {
                let grant_lineage = resolve_caller_lineage(&st, &id.caller).await.ok();
                persist_pod_raise_grant(
                    &st,
                    &id.caller.node,
                    grant_lineage.as_deref(),
                    &pg.owner_thread,
                    &pg.root_thread,
                    pg.memory_bytes,
                    pg.cpu_milli,
                    &pg.approval_id,
                    pg.approved_by,
                    pg.granted_at,
                )
                .await;
            } else if approved_by == "auto"
                && !inherited_from_store
                && !owner_thread.is_empty()
                && let Ok(lineage) = resolve_caller_lineage(&st, &id.caller).await
            {
                let root_thread = lineage
                    .last()
                    .cloned()
                    .unwrap_or_else(|| owner_thread.clone());
                persist_pod_raise_grant(
                    &st,
                    &id.caller.node,
                    Some(&lineage),
                    &owner_thread,
                    &root_thread,
                    effective_mem,
                    effective_cpu,
                    "auto",
                    "auto",
                    now,
                )
                .await;
            }
            log_pod_raise(&PodRaiseLog {
                outcome: "granted",
                status: StatusCode::OK.as_u16(),
                node: &id.caller.node,
                pod: &id.caller.pod,
                thread: &id.caller.thread,
                owner_thread: &owner_thread,
                from_bytes: id.mem_limit_bytes,
                to_bytes: effective_mem,
                from_cpu_milli: id.cpu_limit_milli,
                to_cpu_milli: effective_cpu,
                approved_by: Some(approved_by),
                inherited: inherited_from_store,
                deny_code: None,
                deny_reason: None,
                auto_deny_code,
                auto_deny_reason: auto_deny_reason.as_deref(),
                host: host_snap,
            });
            let mut resp = serde_json::json!({
                "ok": true,
                "pod": id.caller.pod,
                "memoryBytes": effective_mem,
                "cpuMilli": effective_cpu,
                "approvedBy": approved_by,
                "ownerThread": owner_thread,
                "inherited": inherited_from_store,
            });
            if let Some(gb) = granted_bytes_meta {
                resp["grantedBytes"] = serde_json::json!(gb);
            }
            if let Some(ab) = applied_bytes_meta {
                resp["appliedBytes"] = serde_json::json!(ab);
                resp["clamped"] = serde_json::json!(clamped_meta);
            }
            if let Some(soft) = applied_soft {
                resp["memoryHighBytes"] = serde_json::json!(soft.memory_high);
                resp["softOverheadBytes"] = serde_json::json!(soft.overhead_bytes);
            }
            if let Some(reason) = auto_raise_reason {
                resp["autoRaiseReason"] = serde_json::json!(reason);
            }
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => {
            log_pod_raise(&PodRaiseLog {
                outcome: "error",
                status: e.status.as_u16(),
                node: &id.caller.node,
                pod: &id.caller.pod,
                thread: &id.caller.thread,
                owner_thread: &owner_thread,
                from_bytes: id.mem_limit_bytes,
                to_bytes: mem_bytes,
                from_cpu_milli: id.cpu_limit_milli,
                to_cpu_milli: cpu_milli,
                approved_by: Some(approved_by),
                inherited: inherited_from_store,
                deny_code: Some(&e.code),
                deny_reason: Some(&e.message),
                auto_deny_code,
                auto_deny_reason: auto_deny_reason.as_deref(),
                host: host_snap,
            });
            e.into_response()
        }
    }
}

async fn handle_pod_raise_revoke(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let thread = id.caller.thread.trim();
    if thread.is_empty() {
        return (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "revoked": false })),
        )
            .into_response();
    }
    let key_payload = ThreadGrantPayload::PodRaise {
        memory_bytes: None,
        cpu_milli: None,
    };
    let gid = ThreadGrant::deterministic_id(&st.pods.namespace, thread, &key_payload);
    match st.thread_grants.revoke(&gid).await {
        Ok(revoked) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "revoked": revoked })),
        )
            .into_response(),
        Err(e) => ApiError::new(
            StatusCode::BAD_GATEWAY,
            "grant_store_error",
            format!("cannot revoke thread raise grant: {e}"),
        )
        .into_response(),
    }
}

async fn handle_thread_root(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    {
        let mut lim = st.thread_root_limiter.lock().await;
        if !lim.allow(&id.caller.uid, Instant::now()) {
            return ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
                "thread root rate limit exceeded; retry shortly",
            )
            .into_response();
        }
    }
    let thread = id.caller.thread.trim();
    if thread.is_empty() {
        return ApiError::new(
            StatusCode::CONFLICT,
            "no_thread",
            format!("pod has no {} set", st.pods.thread_env),
        )
        .into_response();
    }
    if let Some(ref approvals) = st.approvals
        && let Some(reader_url) = approvals.readers.get(&id.caller.node)
    {
        let token = approvals.read_reader_token().await.ok().flatten();
        if let Ok(resp) =
            fetch_thread_root_with_token(&approvals.http, reader_url, thread, token.as_deref())
                .await
            && resp.found
            && !resp.root.trim().is_empty()
        {
            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "thread": thread,
                    "root": resp.root,
                    "rootTitle": resp.root_title,
                })),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "thread": thread,
            "root": thread,
            "rootTitle": "",
        })),
    )
        .into_response()
}

async fn handle_delegation_common(
    st: BrokerState,
    headers: HeaderMap,
    req: DelegationAdmitRequest,
    consume: bool,
) -> Response {
    let Some(ref delegation) = st.delegation else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "delegation_unavailable",
            "T3 delegation admission is not configured on this broker",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if consume && !req.request_id.trim().is_empty() {
        match delegation
            .ledger
            .release_owned(
                &req.node,
                &req.request_id,
                &id.caller.uid,
                &id.caller.pod,
                Utc::now(),
            )
            .await
        {
            Ok(_) => {}
            Err(DelegationLedgerError::Forbidden { id: slot_id }) => {
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "slot_not_owned",
                    format!("delegation slot {slot_id} is owned by another caller"),
                )
                .into_response();
            }
            Err(e) => {
                return ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ledger_unavailable",
                    format!("delegation ledger error: {e}"),
                )
                .into_response();
            }
        }
    }
    match delegation.admit(&id.caller, &req, Utc::now()).await {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn handle_delegation_reserve(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<DelegationAdmitRequest>,
) -> Response {
    handle_delegation_common(st, headers, req, false).await
}

async fn handle_delegation_consume(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<DelegationAdmitRequest>,
) -> Response {
    handle_delegation_common(st, headers, req, true).await
}

async fn handle_secret_request(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(ref gate) = st.secret_gate else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "secret_gate_disabled",
            "no secret gate backend is configured on this broker",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    gate.relay(&id.caller, body).await
}

async fn handle_ssh_lease(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<SshLeaseRequest>,
) -> Response {
    let Some(ref ssh) = st.ssh else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh_unavailable",
            "pod ssh access is not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if req.public_key.trim().is_empty() {
        ssh.inc("bad_request");
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "publicKey is required",
        )
        .into_response();
    }
    let (nodes, mins) =
        match validate_ssh_nodes(ssh.external_nodes.as_ref(), &req.nodes, req.minutes) {
            Ok(v) => v,
            Err(e) => {
                ssh.inc("bad_request");
                return e.into_response();
            }
        };
    let now = Utc::now();
    let max_mins = nodes
        .iter()
        .filter_map(|n| ssh.external_nodes.get(n))
        .map(|ext| (ext.max_minutes.max(1) as u64).min(SSH_MAX_MINUTES))
        .min()
        .unwrap_or(SSH_MAX_MINUTES);
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => {
            ssh.inc("not_approved");
            return e.into_response();
        }
    };
    let expected_id = (!req.approval_id.trim().is_empty()).then_some(req.approval_id.as_str());
    let approval_req = build_ssh_lease_request(
        &id.caller,
        &st.pods.namespace,
        lineage.clone(),
        &nodes,
        mins,
        max_mins,
        &req.reason,
        None,
        now,
        st.approval_window,
    );

    let (approval_id, effective_mins) =
        match lookup_structured_grant(&st, &approval_req, expected_id, now).await {
            Ok(Some(grant)) => {
                let granted_secs = grant.granted.duration_seconds.unwrap_or(mins * 60);
                let eff = duration_secs_to_minutes_floor(granted_secs).min(max_mins);
                (grant.approval_id, eff)
            }
            Ok(None) => {
                let accepted = allow_answers(&nodes, mins);
                if st.approvals.is_some() {
                    match verify_owner_approval_answer(
                        &st,
                        &id.caller,
                        &accepted,
                        &format!("{:?}", accepted[0]),
                        Some("ssh:"),
                        expected_id,
                        now,
                    )
                    .await
                    {
                        Ok(a) => (a.id, mins),
                        Err(e) => {
                            if is_legacy_explicit_deny(&e) {
                                ssh.inc("not_approved");
                                return e.into_response();
                            }
                            if let Some(resp) =
                                maybe_submit_approval_required(&st, &approval_req, now).await
                            {
                                ssh.inc("not_approved");
                                return resp;
                            }
                            ssh.inc("not_approved");
                            return e.into_response();
                        }
                    }
                } else if let Some(resp) =
                    maybe_submit_approval_required(&st, &approval_req, now).await
                {
                    ssh.inc("not_approved");
                    return resp;
                } else {
                    ssh.inc("not_approved");
                    return ApiError::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "approval_unsupported",
                        "no approval source is configured for pods",
                    )
                    .into_response();
                }
            }
            Err(e) => {
                ssh.inc("not_approved");
                return e.into_response();
            }
        };
    let mut verified_req = req;
    verified_req.minutes = effective_mins;
    verified_req.approval_id = approval_id.clone();
    match ssh.lease(&id.caller, &verified_req, now).await {
        Ok(resp) => {
            if !id.caller.thread.trim().is_empty() {
                let root_thread = lineage
                    .last()
                    .cloned()
                    .unwrap_or_else(|| id.caller.thread.clone());
                let payload = ThreadGrantPayload::Ssh {
                    nodes: resp.grant.nodes.clone(),
                    total_minutes: resp.grant.total_minutes,
                };
                let grant = ThreadGrant {
                    id: ThreadGrant::deterministic_id(
                        &st.pods.namespace,
                        id.caller.thread.trim(),
                        &payload,
                    ),
                    namespace: st.pods.namespace.clone(),
                    owner_thread: id.caller.thread.trim().to_string(),
                    root_thread,
                    scope: GrantScope::SameThread,
                    payload,
                    approval_id,
                    approved_by: "owner".to_string(),
                    granted_at: resp.grant.issued_at,
                    expires_at: resp.grant.expires_at,
                    revoked: false,
                    revoked_at: None,
                };
                let _ = st.thread_grants.upsert(grant).await;
            }
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct SshRenewRequest {
    #[serde(rename = "publicKey")]
    public_key: String,
    #[serde(default)]
    minutes: u64,
    #[serde(rename = "approvalId", alias = "approval_id", default)]
    approval_id: String,
    #[serde(default)]
    reason: String,
}

async fn handle_ssh_renew(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<SshRenewRequest>,
) -> Response {
    let Some(ref ssh) = st.ssh else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh_unavailable",
            "pod ssh access is not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now();
    let expected_id = (!req.approval_id.trim().is_empty()).then_some(req.approval_id.as_str());

    if let Some(prev) = ssh.active_grant_for_pod(&id.caller.uid, now) {
        let remaining_cap = (SSH_EXTEND_CAP_MINUTES as u64).saturating_sub(prev.total_minutes);
        if remaining_cap == 0 {
            ssh.inc("cap_exceeded");
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "extend_cap",
                format!("total SSH duration exceeds {SSH_EXTEND_CAP_MINUTES}m cap"),
            )
            .into_response();
        }
        let add_mins = if req.minutes == 0 {
            SSH_DEFAULT_MINUTES
        } else {
            req.minutes.min(SSH_MAX_MINUTES)
        };
        let lineage = match resolve_caller_lineage(&st, &id.caller).await {
            Ok(l) => l,
            Err(e) => {
                ssh.inc("not_approved");
                return e.into_response();
            }
        };
        let approval_req = build_ssh_extend_request(
            &id.caller,
            &st.pods.namespace,
            lineage.clone(),
            &prev.nodes,
            add_mins,
            remaining_cap,
            &req.reason,
            None,
            now,
            st.approval_window,
        );
        let (approval_id, effective_add_mins) =
            match lookup_structured_grant(&st, &approval_req, expected_id, now).await {
                Ok(Some(grant)) => {
                    let granted_secs = grant.granted.duration_seconds.unwrap_or(add_mins * 60);
                    let eff = duration_secs_to_minutes_floor(granted_secs)
                        .min(remaining_cap)
                        .min(SSH_MAX_MINUTES);
                    (grant.approval_id, eff)
                }
                Ok(None) => {
                    let accepted = extend_answers(&prev.nodes, add_mins);
                    if st.approvals.is_some() {
                        match verify_owner_approval_answer(
                            &st,
                            &id.caller,
                            &accepted,
                            &format!("{:?}", accepted[0]),
                            Some("ssh:"),
                            expected_id,
                            now,
                        )
                        .await
                        {
                            Ok(a) => (a.id, add_mins),
                            Err(e) => {
                                if is_legacy_explicit_deny(&e) {
                                    ssh.inc("not_approved");
                                    return e.into_response();
                                }
                                if let Some(resp) =
                                    maybe_submit_approval_required(&st, &approval_req, now).await
                                {
                                    ssh.inc("not_approved");
                                    return resp;
                                }
                                ssh.inc("not_approved");
                                return e.into_response();
                            }
                        }
                    } else if let Some(resp) =
                        maybe_submit_approval_required(&st, &approval_req, now).await
                    {
                        ssh.inc("not_approved");
                        return resp;
                    } else {
                        ssh.inc("not_approved");
                        return ApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "approval_unsupported",
                            "no approval source is configured for pods",
                        )
                        .into_response();
                    }
                }
                Err(e) => {
                    ssh.inc("not_approved");
                    return e.into_response();
                }
            };
        return match ssh
            .extend(
                &id.caller,
                &req.public_key,
                effective_add_mins,
                &approval_id,
                now,
            )
            .await
        {
            Ok(resp) => {
                if !id.caller.thread.trim().is_empty() {
                    let root_thread = lineage
                        .last()
                        .cloned()
                        .unwrap_or_else(|| id.caller.thread.clone());
                    let payload = ThreadGrantPayload::Ssh {
                        nodes: resp.grant.nodes.clone(),
                        total_minutes: resp.grant.total_minutes,
                    };
                    let grant = ThreadGrant {
                        id: ThreadGrant::deterministic_id(
                            &st.pods.namespace,
                            id.caller.thread.trim(),
                            &payload,
                        ),
                        namespace: st.pods.namespace.clone(),
                        owner_thread: id.caller.thread.trim().to_string(),
                        root_thread,
                        scope: GrantScope::SameThread,
                        payload,
                        approval_id,
                        approved_by: "owner".to_string(),
                        granted_at: resp.grant.issued_at,
                        expires_at: resp.grant.expires_at,
                        revoked: false,
                        revoked_at: None,
                    };
                    let _ = st.thread_grants.upsert(grant).await;
                }
                (StatusCode::OK, Json(resp)).into_response()
            }
            Err(e) => e.into_response(),
        };
    }

    if id.caller.thread.trim().is_empty() {
        ssh.inc("no_grant");
        return ApiError::new(
            StatusCode::NOT_FOUND,
            "no_active_grant",
            "no active SSH grant to renew",
        )
        .into_response();
    }
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => {
            ssh.inc("not_approved");
            return e.into_response();
        }
    };
    let durable =
        active_grants_for_lineage(st.thread_grants.as_ref(), &st.pods.namespace, &lineage, now)
            .await
            .unwrap_or_default();
    let Some(prev) = durable
        .into_iter()
        .find(|g| matches!(g.payload, ThreadGrantPayload::Ssh { .. }))
    else {
        ssh.inc("no_grant");
        return ApiError::new(
            StatusCode::NOT_FOUND,
            "no_active_grant",
            "no active SSH grant to renew",
        )
        .into_response();
    };
    let ThreadGrantPayload::Ssh {
        nodes,
        total_minutes,
    } = prev.payload.clone()
    else {
        ssh.inc("no_grant");
        return ApiError::new(
            StatusCode::NOT_FOUND,
            "no_active_grant",
            "no active SSH grant to renew",
        )
        .into_response();
    };
    let (target_expires, new_total, claimed_id) = if req.minutes == 0 {
        (prev.expires_at, total_minutes, None)
    } else {
        let remaining_cap = (SSH_EXTEND_CAP_MINUTES as u64).saturating_sub(total_minutes);
        let add = req
            .minutes
            .min(SSH_MAX_MINUTES)
            .max(SSH_DEFAULT_MINUTES.min(req.minutes));
        if total_minutes + add > SSH_EXTEND_CAP_MINUTES as u64 || remaining_cap == 0 {
            ssh.inc("cap_exceeded");
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "extend_cap",
                format!("total SSH duration exceeds {SSH_EXTEND_CAP_MINUTES}m cap"),
            )
            .into_response();
        }
        let approval_req = build_ssh_extend_request(
            &id.caller,
            &st.pods.namespace,
            lineage.clone(),
            &nodes,
            add,
            remaining_cap,
            &req.reason,
            None,
            now,
            st.approval_window,
        );
        let (approval_id, effective_add) =
            match lookup_structured_grant(&st, &approval_req, expected_id, now).await {
                Ok(Some(grant)) => {
                    let granted_secs = grant.granted.duration_seconds.unwrap_or(add * 60);
                    let eff = duration_secs_to_minutes_floor(granted_secs)
                        .min(remaining_cap)
                        .min(SSH_MAX_MINUTES);
                    (grant.approval_id, eff)
                }
                Ok(None) => {
                    let accepted = extend_answers(&nodes, add);
                    if st.approvals.is_some() {
                        match verify_owner_approval_answer(
                            &st,
                            &id.caller,
                            &accepted,
                            &format!("{:?}", accepted[0]),
                            Some("ssh:"),
                            expected_id,
                            now,
                        )
                        .await
                        {
                            Ok(a) => (a.id, add),
                            Err(e) => {
                                if is_legacy_explicit_deny(&e) {
                                    ssh.inc("not_approved");
                                    return e.into_response();
                                }
                                if let Some(resp) =
                                    maybe_submit_approval_required(&st, &approval_req, now).await
                                {
                                    ssh.inc("not_approved");
                                    return resp;
                                }
                                ssh.inc("not_approved");
                                return e.into_response();
                            }
                        }
                    } else if let Some(resp) =
                        maybe_submit_approval_required(&st, &approval_req, now).await
                    {
                        ssh.inc("not_approved");
                        return resp;
                    } else {
                        ssh.inc("not_approved");
                        return ApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "approval_unsupported",
                            "no approval source is configured for pods",
                        )
                        .into_response();
                    }
                }
                Err(e) => {
                    ssh.inc("not_approved");
                    return e.into_response();
                }
            };
        let ext = (now + TimeDelta::minutes(effective_add as i64)).max(prev.expires_at);
        let claim_id = format!("ssh:{approval_id}");
        let rec = SpentApproval {
            id: claim_id.clone(),
            use_kind: "ssh".to_string(),
            pod_uid: id.caller.uid.clone(),
            pod: id.caller.pod.clone(),
            session: id.caller.session.clone(),
            thread: id.caller.thread.clone(),
            request_id: String::new(),
            at: now,
            keep_until: Some(ext),
            review_node: nodes.first().cloned().unwrap_or_default(),
            result: None,
        };
        if let Err(e) = st.ledger.claim(rec).await {
            if matches!(e, LedgerError::ApprovalSpent) {
                ssh.inc("spent");
                return ApiError::new(
                    StatusCode::CONFLICT,
                    "approval_spent",
                    "approval already spent",
                )
                .into_response();
            }
            ssh.inc("error");
            return ApiError::new(StatusCode::BAD_GATEWAY, "ledger_error", e.to_string())
                .into_response();
        }
        (
            ext,
            total_minutes + effective_add,
            Some((claim_id, approval_id)),
        )
    };
    let approval_ref = claimed_id
        .as_ref()
        .map(|(_, id)| id.as_str())
        .unwrap_or(prev.approval_id.as_str());
    match ssh
        .reattach(
            &id.caller,
            &req.public_key,
            &nodes,
            target_expires,
            new_total,
            approval_ref,
            now,
        )
        .await
    {
        Ok(resp) => {
            if req.minutes > 0 {
                let mut updated = prev;
                updated.expires_at = resp.grant.expires_at;
                if let Some((_, aid)) = claimed_id {
                    updated.approval_id = aid;
                }
                updated.payload = ThreadGrantPayload::Ssh {
                    nodes: resp.grant.nodes.clone(),
                    total_minutes: resp.grant.total_minutes,
                };
                let _ = st.thread_grants.upsert(updated).await;
            }
            (StatusCode::OK, Json(resp)).into_response()
        }
        Err(re) => {
            if let Some((claim_id, _)) = claimed_id {
                let _ = st.ledger.release(&claim_id).await;
            }
            re.into_response()
        }
    }
}

async fn handle_ssh_cancel(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let Some(ref ssh) = st.ssh else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh_unavailable",
            "pod ssh access is not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let cancelled_pod = ssh.cancel(&id.caller.uid);
    let cancelled_thread = ssh.cancel_for_thread(&id.caller.thread);
    let mut cancelled_durable = false;
    if !id.caller.thread.trim().is_empty() {
        let key_payload = ThreadGrantPayload::Ssh {
            nodes: Vec::new(),
            total_minutes: 0,
        };
        let gid = ThreadGrant::deterministic_id(
            &st.pods.namespace,
            id.caller.thread.trim(),
            &key_payload,
        );
        if let Ok(true) = st.thread_grants.revoke(&gid).await {
            cancelled_durable = true;
        }
    }
    let cancelled = cancelled_pod || cancelled_thread || cancelled_durable;
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "cancelled": cancelled })),
    )
        .into_response()
}

async fn handle_ssh_status(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let Some(ref ssh) = st.ssh else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "ssh_unavailable",
            "pod ssh access is not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now();
    let mut grants: Vec<SshGrant> = ssh
        .active_grants(now)
        .into_iter()
        .filter(|g| g.pod_uid == id.caller.uid)
        .collect();
    if grants.is_empty()
        && !id.caller.thread.trim().is_empty()
        && let Ok(lineage) = resolve_caller_lineage(&st, &id.caller).await
        && let Ok(durable) =
            active_grants_for_lineage(st.thread_grants.as_ref(), &st.pods.namespace, &lineage, now)
                .await
    {
        for g in durable {
            if let ThreadGrantPayload::Ssh {
                nodes,
                total_minutes,
            } = g.payload
            {
                grants.push(SshGrant {
                    id: g.id,
                    pod_uid: id.caller.uid.clone(),
                    pod: id.caller.pod.clone(),
                    thread: id.caller.thread.clone(),
                    session: id.caller.session.clone(),
                    user: ssh_user_for(&id.caller.uid),
                    uid: ssh_uid_for(&id.caller.uid),
                    nodes,
                    key_id: String::new(),
                    serial: 0,
                    issued_at: g.granted_at,
                    expires_at: g.expires_at,
                    total_minutes,
                    cancelled: false,
                });
            }
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "grants": grants })),
    )
        .into_response()
}

fn access_patch_body(
    entries: &[AccessEntry],
    kinds: &HashMap<String, AccessKind>,
    umbrella_label: &str,
    annotation_key: &str,
    now: DateTime<Utc>,
) -> serde_json::Value {
    let active = active_entries(entries, now);
    let mut labels = serde_json::Map::new();
    if active.is_empty() {
        labels.insert(umbrella_label.to_string(), serde_json::Value::Null);
    } else {
        labels.insert(
            umbrella_label.to_string(),
            serde_json::Value::String("granted".to_string()),
        );
    }
    for kind in kinds.values() {
        let has_active = active.iter().any(|e| e.kind == kind.name);
        if has_active {
            labels.insert(
                kind.label_key.clone(),
                serde_json::Value::String(kind.label_value.clone()),
            );
        } else {
            labels.insert(kind.label_key.clone(), serde_json::Value::Null);
        }
    }
    let mut annotations = serde_json::Map::new();
    if active.is_empty() {
        annotations.insert(annotation_key.to_string(), serde_json::Value::Null);
        if annotation_key != ACCESS_GRANTS_ANNOTATION {
            annotations.insert(
                ACCESS_GRANTS_ANNOTATION.to_string(),
                serde_json::Value::Null,
            );
        }
    } else {
        let encoded = serde_json::to_string(&active).unwrap_or_else(|_| "[]".to_string());
        annotations.insert(
            annotation_key.to_string(),
            serde_json::Value::String(encoded),
        );
    }
    serde_json::json!({
        "metadata": {
            "labels": labels,
            "annotations": annotations,
        }
    })
}

async fn handle_access_grant(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<AccessRequest>,
) -> Response {
    let Some(ref access) = st.access else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "access_unavailable",
            "access grants are not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let kind = match req.validate(&access.kinds) {
        Ok(k) => k.clone(),
        Err(e) => {
            access.record_request(&req.kind, "rejected").await;
            return e.into_response();
        }
    };
    if kind.targets.is_empty() || !kind.targets.iter().any(|t| t == req.target.trim()) {
        access.record_request(&req.kind, "not_allowed").await;
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "target_not_allowed",
            format!(
                "target {:?} is not allowed for access kind {:?}",
                req.target, req.kind
            ),
        )
        .into_response();
    }
    let now = Utc::now();
    let mut effective_req = req;
    let mins = effective_req.effective_minutes(&kind);
    let (approval_value, approved_by, claimed_approval_id) = if kind.require_owner_approval {
        let lineage = match resolve_caller_lineage(&st, &id.caller).await {
            Ok(l) => l,
            Err(e) => {
                access.record_request(&effective_req.kind, "error").await;
                return e.into_response();
            }
        };
        let explicit_id = (!effective_req.approval_id.trim().is_empty())
            .then_some(effective_req.approval_id.as_str());
        let approval_req = build_access_grant_request(
            &id.caller,
            &st.pods.namespace,
            lineage,
            &kind,
            &effective_req.target,
            mins,
            &effective_req.reason,
            None,
            now,
            st.approval_window,
        );
        let (raw_approval_id, effective_mins, claim_id, is_structured) =
            match lookup_structured_grant(&st, &approval_req, explicit_id, now).await {
                Ok(Some(grant)) => {
                    let granted_secs = grant
                        .granted
                        .duration_seconds
                        .unwrap_or((mins.max(1) as u64) * 60);
                    let eff = duration_secs_to_minutes_floor(granted_secs)
                        .min(kind.max_minutes.max(1) as u64) as i64;
                    let cid = format!("access:{}:{}", kind.name, grant.approval_id);
                    (grant.approval_id, eff, cid, true)
                }
                Ok(None) => {
                    let accepted = access_allow_answers(&kind.name, &effective_req.target, mins);
                    if st.approvals.is_some() {
                        match verify_owner_approval_answer(
                            &st,
                            &id.caller,
                            &accepted,
                            &format!("{:?}", accepted[0]),
                            None,
                            None,
                            now,
                        )
                        .await
                        {
                            Ok(a) => {
                                let cid = a.id.clone();
                                (a.id, mins, cid, false)
                            }
                            Err(e) => {
                                if is_legacy_explicit_deny(&e) {
                                    access.record_request(&effective_req.kind, "denied").await;
                                    return e.into_response();
                                }
                                if let Some(resp) =
                                    maybe_submit_approval_required(&st, &approval_req, now).await
                                {
                                    access.record_request(&effective_req.kind, "denied").await;
                                    return resp;
                                }
                                let metric = if e.status == StatusCode::FORBIDDEN {
                                    "denied"
                                } else {
                                    "error"
                                };
                                access.record_request(&effective_req.kind, metric).await;
                                return e.into_response();
                            }
                        }
                    } else if let Some(resp) =
                        maybe_submit_approval_required(&st, &approval_req, now).await
                    {
                        access.record_request(&effective_req.kind, "denied").await;
                        return resp;
                    } else {
                        access.record_request(&effective_req.kind, "error").await;
                        return ApiError::new(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "approval_unsupported",
                            "no approval source is configured for pods",
                        )
                        .into_response();
                    }
                }
                Err(e) => {
                    let metric = if e.status == StatusCode::FORBIDDEN {
                        "denied"
                    } else {
                        "error"
                    };
                    access.record_request(&effective_req.kind, metric).await;
                    return e.into_response();
                }
            };
        effective_req.minutes = effective_mins;
        let expires_at = now + TimeDelta::minutes(effective_mins);
        let spent = SpentApproval {
            id: claim_id.clone(),
            use_kind: format!("access:{}", kind.name),
            pod_uid: id.caller.uid.clone(),
            pod: id.caller.pod.clone(),
            session: id.caller.session.clone(),
            thread: id.caller.thread.clone(),
            request_id: effective_req.request_id.clone(),
            at: now,
            keep_until: Some(expires_at),
            review_node: id.caller.node.clone(),
            result: None,
        };
        if let Err(e) = st.ledger.claim(spent).await {
            if matches!(e, LedgerError::ApprovalSpent) {
                access.record_request(&effective_req.kind, "denied").await;
                if is_structured {
                    return ApiError::new(
                        StatusCode::CONFLICT,
                        "approval_spent",
                        "approval already spent",
                    )
                    .into_response();
                }
                let accepted = access_allow_answers(&kind.name, &effective_req.target, mins);
                return ApiError::new(
                    StatusCode::FORBIDDEN,
                    "not_approved",
                    format!(
                        "that approval was already used; ask again with AskUserQuestion (options {:?} and \"Deny\")",
                        accepted[0]
                    ),
                )
                .into_response();
            }
            access.record_request(&effective_req.kind, "error").await;
            return ApiError::new(
                StatusCode::BAD_GATEWAY,
                "ledger_unavailable",
                format!("cannot record the spent approval: {e}"),
            )
            .into_response();
        }
        (approval_digest(&raw_approval_id), "owner", Some(claim_id))
    } else {
        ("auto".to_string(), "auto", None)
    };
    let entry = match access.build_entry(&effective_req, &approval_value, now) {
        Ok(e) => e,
        Err(e) => {
            if let Some(ref aid) = claimed_approval_id {
                let _ = st.ledger.release(aid).await;
            }
            access.record_request(&effective_req.kind, "rejected").await;
            return e.into_response();
        }
    };
    let mut entries = active_entries(&entries_of_key(&id.annotations, &st.access_annotation), now);
    entries.retain(|e| !(e.kind == entry.kind && e.target == entry.target));
    entries.push(entry.clone());

    let patch = access_patch_body(
        &entries,
        &access.kinds,
        &st.access_label,
        &st.access_annotation,
        now,
    );
    let pod_path = format!(
        "/api/v1/namespaces/{}/pods/{}",
        urlencoding(&st.pods.namespace),
        urlencoding(&id.caller.pod)
    );
    if let Err(e) = st
        .pods
        .api
        .do_empty(
            reqwest::Method::PATCH,
            &pod_path,
            Some("application/merge-patch+json"),
            Some(&patch),
            Some(Duration::from_secs(10)),
        )
        .await
    {
        if let Some(ref aid) = claimed_approval_id {
            let _ = st.ledger.release(aid).await;
        }
        access.record_request(&effective_req.kind, "error").await;
        return ApiError::new(
            StatusCode::BAD_GATEWAY,
            "patch_failed",
            format!("cannot update pod access labels: {e}"),
        )
        .into_response();
    }
    access.record_request(&effective_req.kind, "issued").await;
    if !id.caller.thread.trim().is_empty()
        && let Ok(lineage) = resolve_caller_lineage(&st, &id.caller).await
    {
        let root_thread = lineage
            .last()
            .cloned()
            .unwrap_or_else(|| id.caller.thread.clone());
        let scope = if entry.kind == "metrics-scrape" {
            GrantScope::ThreadTree
        } else {
            GrantScope::SameThread
        };
        let payload = ThreadGrantPayload::Access {
            access_kind: entry.kind.clone(),
            target: entry.target.clone(),
        };
        let grant = ThreadGrant {
            id: ThreadGrant::deterministic_id(
                &st.pods.namespace,
                id.caller.thread.trim(),
                &payload,
            ),
            namespace: st.pods.namespace.clone(),
            owner_thread: id.caller.thread.trim().to_string(),
            root_thread,
            scope,
            payload,
            approval_id: entry.approval.clone(),
            approved_by: approved_by.to_string(),
            granted_at: entry.granted_at,
            expires_at: entry.expires_at,
            revoked: false,
            revoked_at: None,
        };
        let _ = st.thread_grants.upsert(grant).await;
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "kind": entry.kind,
            "target": entry.target,
            "approvedBy": approved_by,
            "grantedAt": entry.granted_at,
            "expiresAt": entry.expires_at,
            "grant": entry,
        })),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct AccessRevokeRequest {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    target: String,
}

async fn handle_access_revoke(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(ref access) = st.access else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "access_unavailable",
            "access grants are not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let req: AccessRevokeRequest = if body.is_empty() {
        AccessRevokeRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("invalid JSON: {e}"),
                )
                .into_response();
            }
        }
    };
    let now = Utc::now();
    let active = active_entries(&entries_of_key(&id.annotations, &st.access_annotation), now);
    let mut kept = Vec::new();
    let mut revoked = Vec::new();
    for entry in active {
        let kind_matches = req.kind.is_empty() || entry.kind == req.kind;
        let target_matches = req.target.is_empty() || entry.target == req.target;
        if kind_matches && target_matches {
            revoked.push(entry);
        } else {
            kept.push(entry);
        }
    }
    let patch = access_patch_body(
        &kept,
        &access.kinds,
        &st.access_label,
        &st.access_annotation,
        now,
    );
    let pod_path = format!(
        "/api/v1/namespaces/{}/pods/{}",
        urlencoding(&st.pods.namespace),
        urlencoding(&id.caller.pod)
    );
    if let Err(e) = st
        .pods
        .api
        .do_empty(
            reqwest::Method::PATCH,
            &pod_path,
            Some("application/merge-patch+json"),
            Some(&patch),
            Some(Duration::from_secs(10)),
        )
        .await
    {
        return ApiError::new(
            StatusCode::BAD_GATEWAY,
            "patch_failed",
            format!("cannot revoke pod access labels: {e}"),
        )
        .into_response();
    }
    for e in &revoked {
        access.record_request(&e.kind, "revoked").await;
    }
    if !id.caller.thread.trim().is_empty() {
        let durable = match st
            .thread_grants
            .list_for_thread(&st.pods.namespace, id.caller.thread.trim())
            .await
        {
            Ok(grants) => grants,
            Err(e) => {
                return ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "grant_revoke_failed",
                    format!("cannot list durable access grants for revocation: {e}"),
                )
                .into_response();
            }
        };
        for g in durable {
            if let ThreadGrantPayload::Access {
                ref access_kind,
                ref target,
            } = g.payload
            {
                let kind_matches = req.kind.is_empty() || access_kind == &req.kind;
                let target_matches = req.target.is_empty() || target == &req.target;
                if kind_matches && target_matches {
                    if let Err(e) = st.thread_grants.revoke(&g.id).await {
                        return ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            "grant_revoke_failed",
                            format!("cannot revoke durable access grant: {e}"),
                        )
                        .into_response();
                    }
                    if !revoked
                        .iter()
                        .any(|r| r.kind == *access_kind && r.target == *target)
                    {
                        revoked.push(AccessEntry {
                            kind: access_kind.clone(),
                            target: target.clone(),
                            granted_at: g.granted_at,
                            expires_at: g.expires_at,
                            approval: g.approval_id,
                        });
                    }
                }
            }
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "revoked": revoked,
            "grants": kept,
        })),
    )
        .into_response()
}

async fn handle_access_status(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let Some(ref access) = st.access else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "access_unavailable",
            "access grants are not set up on this backend",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now();
    let grants = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(lineage) => reattach_pod_access_grants(&st, &id, &lineage, now).await.0,
        Err(_) => active_entries(&entries_of_key(&id.annotations, &st.access_annotation), now),
    };
    let mut kinds = serde_json::Map::new();
    for name in access.kind_names() {
        if let Some(k) = access.kinds.get(&name) {
            kinds.insert(
                name,
                serde_json::json!({
                    "defaultMinutes": k.default_minutes,
                    "maxMinutes": k.max_minutes,
                    "targets": k.targets,
                }),
            );
        }
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "grants": grants,
            "kinds": kinds,
        })),
    )
        .into_response()
}

async fn handle_lan_egress_grant(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<LanEgressGrantRequest>,
) -> Response {
    let Some(ref lan_egress) = st.lan_egress else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "lan_egress_disabled",
            "dynamic LAN egress grants are not enabled on this broker",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let session_label = id
        .labels
        .get(SESSION_LABEL)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let Some(session_label) = session_label else {
        lan_egress.record_request("rejected").await;
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "missing_session_label",
            format!("calling pod lacks required unique {SESSION_LABEL} label"),
        )
        .into_response();
    };
    let validated = match req.validate(&lan_egress.config) {
        Ok(v) => v,
        Err(e) => {
            let metric = if matches!(e.code.as_str(), "ip_denied" | "ip_not_allowed") {
                "ip_denied"
            } else {
                "rejected"
            };
            lan_egress.record_request(metric).await;
            return e.into_response();
        }
    };

    if !validated.request_id.is_empty()
        && let Ok(prior) = st.ledger.for_pod(&id.caller.uid).await
        && let Some(prev) = prior
            .into_iter()
            .find(|r| r.use_kind == "lan-egress" && r.request_id == validated.request_id)
        && let Some(saved) = prev.result
    {
        lan_egress.record_request("replayed").await;
        return (StatusCode::OK, Json(saved)).into_response();
    }

    let now = Utc::now();
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => {
            lan_egress.record_request("error").await;
            return e.into_response();
        }
    };
    let explicit_id = (!req.approval_id.trim().is_empty()).then_some(req.approval_id.as_str());
    let approval_req = build_lan_egress_request(
        &id.caller,
        &st.pods.namespace,
        lineage,
        validated.ip,
        &validated.ports,
        validated.minutes,
        &validated.reason,
        None,
        now,
        st.approval_window,
    );

    let (raw_approval_id, effective_mins, claim_id, is_structured) = match lookup_structured_grant(
        &st,
        &approval_req,
        explicit_id,
        now,
    )
    .await
    {
        Ok(Some(grant)) => {
            let granted_secs = grant
                .granted
                .duration_seconds
                .unwrap_or((validated.minutes.max(1) as u64) * 60);
            let eff = duration_secs_to_minutes_floor(granted_secs)
                .min(LAN_EGRESS_MAX_MINUTES as u64) as i64;
            let cid = format!("lan-egress:{}", grant.approval_id);
            (grant.approval_id, eff, cid, true)
        }
        Ok(None) => {
            if st.approvals.is_some() {
                let since = now - TimeDelta::seconds(st.approval_window.as_secs() as i64);
                let own_answers =
                    match read_thread_answers(&st, &id.caller.node, &id.caller.thread, since, now)
                        .await
                    {
                        Ok(a) => a,
                        Err(e) => {
                            lan_egress.record_request("error").await;
                            return e.into_response();
                        }
                    };
                let own_used = match spent_answer_ids(st.ledger.as_ref(), &own_answers).await {
                    Ok(u) => u,
                    Err(e) => {
                        lan_egress.record_request("error").await;
                        return e.into_response();
                    }
                };
                let approved = match lan_egress_approved(
                    &own_answers,
                    validated.ip,
                    &validated.ports,
                    validated.minutes,
                    &id.caller.session,
                    &own_used,
                    now,
                    st.approval_window,
                ) {
                    Ok(a) => Ok(a.clone()),
                    Err(own_err) => {
                        let child_deny_at =
                            newest_owner_deny_at(&own_answers, now, st.approval_window);
                        if let Some(ref approvals) = st.approvals
                            && let Ok((Some(_), parent_ans)) = read_parent_approvals(
                                approvals,
                                &id.caller.node,
                                &id.caller.thread,
                                st.approval_window,
                                now,
                                |a| !a.is_empty(),
                            )
                            .await
                        {
                            let eligible_parent: Vec<Answer> = match child_deny_at {
                                Some(deny_at) => {
                                    parent_ans.into_iter().filter(|a| a.at > deny_at).collect()
                                }
                                None => parent_ans,
                            };
                            if !eligible_parent.is_empty() {
                                let parent_used =
                                    spent_answer_ids(st.ledger.as_ref(), &eligible_parent)
                                        .await
                                        .unwrap_or_default();
                                lan_egress_approved(
                                    &eligible_parent,
                                    validated.ip,
                                    &validated.ports,
                                    validated.minutes,
                                    &id.caller.thread,
                                    &parent_used,
                                    now,
                                    st.approval_window,
                                )
                                .cloned()
                                .map_err(|_| own_err)
                            } else {
                                Err(own_err)
                            }
                        } else {
                            Err(own_err)
                        }
                    }
                };
                match approved {
                    Ok(a) => {
                        let cid = a.id.clone();
                        (a.id, validated.minutes, cid, false)
                    }
                    Err(reason) => {
                        let explicit_deny = reason.starts_with("the user answered");
                        if !explicit_deny
                            && let Some(resp) =
                                maybe_submit_approval_required(&st, &approval_req, now).await
                        {
                            lan_egress.record_request("not_approved").await;
                            return resp;
                        }
                        let metric = if explicit_deny {
                            "denied"
                        } else {
                            "not_approved"
                        };
                        lan_egress.record_request(metric).await;
                        return ApiError::new(
                                StatusCode::FORBIDDEN,
                                "not_approved",
                                format!(
                                    "{reason}. Ask the user with AskUserQuestion (options {:?} and \"Deny\") first, and name this session ({}) in the question",
                                    lan_egress_option(
                                        validated.ip,
                                        &validated.ports,
                                        validated.minutes
                                    ),
                                    id.caller.session
                                ),
                            )
                            .into_response();
                    }
                }
            } else if let Some(resp) = maybe_submit_approval_required(&st, &approval_req, now).await
            {
                lan_egress.record_request("not_approved").await;
                return resp;
            } else {
                lan_egress.record_request("error").await;
                return ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "approval_unsupported",
                    "no approval source is configured for pods",
                )
                .into_response();
            }
        }
        Err(e) => {
            lan_egress.record_request("denied").await;
            return e.into_response();
        }
    };

    let expires_at = now + TimeDelta::minutes(effective_mins);
    let approval_id = approval_digest(&raw_approval_id);
    let mut spent = SpentApproval {
        id: claim_id.clone(),
        use_kind: "lan-egress".to_string(),
        pod_uid: id.caller.uid.clone(),
        pod: id.caller.pod.clone(),
        session: id.caller.session.clone(),
        thread: id.caller.thread.clone(),
        request_id: validated.request_id.clone(),
        at: now,
        keep_until: Some(expires_at),
        review_node: id.caller.node.clone(),
        result: None,
    };
    if let Err(e) = st.ledger.claim(spent.clone()).await {
        if matches!(e, LedgerError::ApprovalSpent) {
            lan_egress.record_request("not_approved").await;
            if is_structured {
                return ApiError::new(
                    StatusCode::CONFLICT,
                    "approval_spent",
                    "approval already spent",
                )
                .into_response();
            }
            return ApiError::new(
                StatusCode::FORBIDDEN,
                "not_approved",
                format!(
                    "that approval was already used; ask again with AskUserQuestion (options {:?} and \"Deny\")",
                    lan_egress_option(validated.ip, &validated.ports, validated.minutes)
                ),
            )
            .into_response();
        }
        lan_egress.record_request("error").await;
        return ApiError::new(
            StatusCode::BAD_GATEWAY,
            "ledger_unavailable",
            format!("cannot record the spent approval: {e}"),
        )
        .into_response();
    }

    let grant = match lan_egress
        .upsert_grant(
            &id.caller.pod,
            &id.caller.uid,
            session_label,
            validated.ip,
            &validated.ports,
            &validated.reason,
            &approval_id,
            now,
            expires_at,
        )
        .await
    {
        Ok(g) => g,
        Err(e) => {
            let _ = st.ledger.release(&claim_id).await;
            lan_egress.record_request("error").await;
            return e.into_response();
        }
    };

    let response_body = serde_json::json!({
        "ok": true,
        "name": grant.name,
        "ip": grant.ip,
        "ports": grant.ports,
        "minutes": effective_mins,
        "grantedAt": grant.granted_at,
        "expiresAt": grant.expires_at,
        "reason": grant.reason,
        "pod": id.caller.pod,
        "grant": grant,
    });
    if !validated.request_id.is_empty() {
        spent.result = Some(response_body.clone());
        let _ = st.ledger.update(spent).await;
    }

    lan_egress.record_request("granted").await;
    (StatusCode::OK, Json(response_body)).into_response()
}

async fn handle_lan_egress_status(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let Some(ref lan_egress) = st.lan_egress else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "lan_egress_disabled",
            "dynamic LAN egress grants are not enabled on this broker",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now();
    let grants = match lan_egress
        .list_for_pod(&id.caller.pod, &id.caller.uid, now)
        .await
    {
        Ok(g) => g,
        Err(e) => {
            lan_egress.record_request("error").await;
            return e.into_response();
        }
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "pod": id.caller.pod,
            "grants": grants,
            "allowedCidrs": lan_egress.config.allowed_cidr_strings(),
            "deniedCidrs": lan_egress.config.denied_cidr_strings(),
            "defaultMinutes": LAN_EGRESS_DEFAULT_MINUTES,
            "maxMinutes": LAN_EGRESS_MAX_MINUTES,
            "maxPorts": LAN_EGRESS_MAX_PORTS,
        })),
    )
        .into_response()
}

async fn handle_lan_egress_revoke(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(ref lan_egress) = st.lan_egress else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "lan_egress_disabled",
            "dynamic LAN egress grants are not enabled on this broker",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let req: LanEgressRevokeRequest = if body.is_empty() {
        LanEgressRevokeRequest::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                lan_egress.record_request("rejected").await;
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("invalid JSON: {e}"),
                )
                .into_response();
            }
        }
    };
    let ip_filter = if req.ip.trim().is_empty() {
        None
    } else {
        match req.ip.trim().parse::<std::net::Ipv4Addr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                lan_egress.record_request("rejected").await;
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_ip",
                    format!("ip must be a valid IPv4 address, got {:?}", req.ip.trim()),
                )
                .into_response();
            }
        }
    };
    let now = Utc::now();
    let (revoked, remaining) = match lan_egress
        .revoke_for_pod(&id.caller.pod, &id.caller.uid, ip_filter, now)
        .await
    {
        Ok(res) => res,
        Err(e) => {
            lan_egress.record_request("error").await;
            return e.into_response();
        }
    };
    if !revoked.is_empty() {
        lan_egress.record_request("revoked").await;
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "revoked": revoked,
            "grants": remaining,
        })),
    )
        .into_response()
}

async fn handle_exec_t3_owner(State(st): State<BrokerState>, headers: HeaderMap) -> Response {
    let Some(ref exec) = st.exec else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "exec_unavailable",
            "exec broker disabled",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    (StatusCode::OK, Json(exec.owner_for(&id.caller))).into_response()
}

async fn handle_exec_run(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<ExecRunRequest>,
) -> Response {
    let Some(ref exec) = st.exec else {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "exec_unavailable",
            "exec broker disabled",
        )
        .into_response();
    };
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if st.approval_backend.is_none() && st.approval_callback_hmac_secret_file.is_none() {
        return ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "approval_unsupported",
            "no structured approval backend or callback is configured for /exec/run",
        )
        .into_response();
    }
    let now = Utc::now();
    let mut effective_req = req;
    if effective_req.namespace.trim().is_empty()
        || effective_req.pod.trim().is_empty()
        || effective_req.command.is_empty()
    {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "namespace, pod, and command are required",
        )
        .into_response();
    }
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let explicit_id = (!effective_req.approval_id.trim().is_empty())
        .then_some(effective_req.approval_id.as_str());
    let approval_req = build_pod_exec_request(
        &id.caller,
        &st.pods.namespace,
        lineage,
        effective_req.namespace.trim(),
        effective_req.pod.trim(),
        effective_req.container.trim(),
        &effective_req.command,
        effective_req.timeout_seconds,
        &effective_req.reason,
        None,
        now,
        st.approval_window,
    );
    let approval_id = match lookup_structured_grant(&st, &approval_req, explicit_id, now).await {
        Ok(Some(grant)) => {
            if let Some(secs) = grant.granted.duration_seconds {
                effective_req.timeout_seconds = secs;
            }
            grant.approval_id
        }
        Ok(None) => {
            if let Some(resp) = maybe_submit_approval_required(&st, &approval_req, now).await {
                return resp;
            }
            return ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "approval_unsupported",
                "no structured approval backend or callback is configured for /exec/run",
            )
            .into_response();
        }
        Err(e) => return e.into_response(),
    };
    match exec
        .run(&id.caller, &effective_req, &approval_id, now)
        .await
    {
        Ok(resp) => (StatusCode::OK, Json(resp)).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn handle_telemetry_choice(State(st): State<BrokerState>, body: Bytes) -> Response {
    st.telemetry.record_choice_hook(&body)
}

async fn handle_telemetry_compaction(State(st): State<BrokerState>, body: Bytes) -> Response {
    st.telemetry.record_compaction(&body)
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopesListQuery {
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeBudgetBody {
    scope: String,
    budget: ResourceBudget,
}

fn default_rest_seal_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeSealBody {
    scope: String,
    #[serde(default = "default_rest_seal_true")]
    sealed: bool,
    ceiling: ResourceBudget,
    reason: String,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeExtendBody {
    scope: String,
    requested: ResourceBudget,
    reason: String,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

/// Returns the pod's verified project binding from labels/annotations.
///
/// Fails closed (returns `None`) if no project binding is set OR if multiple
/// binding keys/sources are present with conflicting values.
///
/// Security requirement: agent service accounts MUST NOT have RBAC permission
/// to patch pod labels or annotations containing `agent-resource/project` or
/// `agent-resource.io/project`.
fn pod_bound_project(id: &IdentifiedPod) -> Option<&str> {
    const PROJECT_KEYS: &[&str] = &["agent-resource/project", "agent-resource.io/project"];
    let mut found: Option<&str> = None;
    for key in PROJECT_KEYS {
        for source in [&id.labels, &id.annotations] {
            if let Some(v) = source.get(*key).map(String::as_str) {
                let trimmed = v.trim();
                if !trimmed.is_empty() {
                    match found {
                        None => found = Some(trimmed),
                        Some(prev) if prev == trimmed => {}
                        Some(_) => return None,
                    }
                }
            }
        }
    }
    found
}

fn pod_can_access_scope(
    id: &IdentifiedPod,
    lineage: &[String],
    scope: &ResourceScope,
    mutating: bool,
) -> bool {
    // H-B: Fail closed when the pod has no project binding label/annotation.
    let Some(bound_project) = pod_bound_project(id) else {
        return false;
    };
    if scope.project_id() != bound_project {
        return false;
    }
    match scope.thread_id() {
        Some(tid) => {
            if mutating {
                // H-C: Normal pod writes are restricted to its own thread scope and its
                // child micro-task scopes (never a parent or ancestor thread scope).
                !id.caller.thread.is_empty() && tid == id.caller.thread
            } else {
                lineage.iter().any(|t| t == tid)
            }
        }
        None => {
            // H-C: Project-level mutations require an operator/privileged principal, not a pod.
            !mutating
        }
    }
}

fn authorize_pod_for_scope(
    id: &IdentifiedPod,
    lineage: &[String],
    scope: &ResourceScope,
    mutating: bool,
) -> Result<(), ApiError> {
    if pod_can_access_scope(id, lineage, scope, mutating) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "scope_forbidden",
            format!(
                "pod '{}' is not authorized to access scope '{}'",
                id.caller.pod,
                scope.path()
            ),
        ))
    }
}

async fn handle_project_access_evaluate(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(req): Json<ProjectAccessRequestV1>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let thread_id = if id.caller.thread.is_empty() {
        None
    } else {
        Some(id.caller.thread.clone())
    };
    let principal = format!("pod/{}", id.caller.pod);
    let Some(project_id) = pod_bound_project(&id).map(str::to_string) else {
        let unbound = VerifiedCallerIdentity {
            project_id: None,
            thread_id,
            principal,
        };
        let _ = st.project_access.evaluate(&unbound, &req).await;
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "unbound_caller_project",
            "caller pod is missing a verified or unambiguous project binding",
        )
        .into_response();
    };
    let caller = VerifiedCallerIdentity {
        project_id: Some(project_id),
        thread_id,
        principal,
    };
    if let Err(msg) = req.validate() {
        let _ = st.project_access.evaluate(&caller, &req).await;
        return ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", msg).into_response();
    }
    let decision = st.project_access.evaluate(&caller, &req).await;
    (StatusCode::OK, Json(decision)).into_response()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidateStorageMountBody {
    spec: HostXfsMountSpec,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateSnapshotBody {
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    backend: Option<XfsSnapshotBackend>,
    #[serde(default)]
    parent_snapshot_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PruneSnapshotsBody {
    #[serde(default)]
    keep_count: Option<u32>,
    #[serde(default)]
    max_age_secs: Option<u64>,
    #[serde(default)]
    snapshot_ids: Vec<String>,
    #[serde(default)]
    allow_delete_all: bool,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepairVolumeBody {
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    allow_zero_log: bool,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    approval_id: Option<String>,
}

fn ensure_storage_lifecycle_enabled(st: &BrokerState) -> Result<(), ApiError> {
    if !st.storage_lifecycle.is_enabled() {
        return Err(StorageLifecycleError::Disabled(
            "no storage lifecycle backend is configured on this broker".to_string(),
        )
        .to_api_error());
    }
    Ok(())
}

async fn authorize_storage_volume(
    st: &BrokerState,
    id: &IdentifiedPod,
    volume_id: &str,
    mutating: bool,
) -> Result<StorageCallerIdentity, ApiError> {
    let Some(project_id) = pod_bound_project(id).map(str::to_string) else {
        return Err(StorageLifecycleError::Forbidden(
            "caller pod is missing a verified or unambiguous project binding".to_string(),
        )
        .to_api_error());
    };
    let caller = StorageCallerIdentity {
        pod_uid: id.caller.uid.clone(),
        pod_name: id.caller.pod.clone(),
        namespace: st.pods.namespace.clone(),
        project_id,
        principal: format!("pod/{}", id.caller.pod),
    };
    st.storage_lifecycle
        .authorize_volume(&caller, volume_id, mutating)
        .await
        .map_err(|e| e.to_api_error())?;
    Ok(caller)
}

async fn check_snapshot_rate_limit(
    st: &BrokerState,
    caller: &StorageCallerIdentity,
    volume_id: &str,
) -> Result<(), ApiError> {
    let mut lim = st.snapshot_rate_limiter.lock().await;
    if !lim.allow(caller, volume_id, std::time::Instant::now()) {
        return Err(StorageLifecycleError::RateLimited(
            "snapshot creation rate limit exceeded".to_string(),
        )
        .to_api_error());
    }
    Ok(())
}

async fn handle_storage_mount_validate(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Json(body): Json<ValidateStorageMountBody>,
) -> Response {
    if let Err(e) = identify_caller(&st, &headers).await {
        return e.into_response();
    }
    let policy = HostMountPolicy::default();
    match body.spec.validate(&policy) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "valid": true,
                "id": body.spec.id,
                "container_mount_path": body.spec.container_mount_path,
            })),
        )
            .into_response(),
        Err(e) => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_storage_mount",
            e.to_string(),
        )
        .into_response(),
    }
}

async fn handle_storage_snapshots_list(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    axum::extract::Path(volume_id): axum::extract::Path<String>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ensure_storage_lifecycle_enabled(&st) {
        return e.into_response();
    }
    if let Err(e) = validate_volume_id(&volume_id) {
        return e.to_api_error().into_response();
    }
    let caller = match authorize_storage_volume(&st, &id, &volume_id, false).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match st
        .storage_lifecycle
        .list_snapshots(&caller, &volume_id)
        .await
    {
        Ok(snapshots) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "volume_id": volume_id,
                "snapshots": snapshots,
            })),
        )
            .into_response(),
        Err(e) => e.to_api_error().into_response(),
    }
}

async fn handle_storage_snapshot_create(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    axum::extract::Path(volume_id): axum::extract::Path<String>,
    Json(body): Json<CreateSnapshotBody>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ensure_storage_lifecycle_enabled(&st) {
        return e.into_response();
    }
    let req = CreateSnapshotRequest {
        volume_id,
        label: body.label,
        backend: body.backend,
        parent_snapshot_id: body.parent_snapshot_id,
    };
    if let Err(e) = req.validate() {
        return e.to_api_error().into_response();
    }
    let caller = match authorize_storage_volume(&st, &id, &req.volume_id, true).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = check_snapshot_rate_limit(&st, &caller, &req.volume_id).await {
        return e.into_response();
    }
    let backend = Arc::clone(&st.storage_lifecycle);
    let task = tokio::spawn(async move { backend.create_snapshot(&caller, req).await });
    let result = match task.await {
        Ok(res) => res,
        Err(join_err) => {
            eprintln!("storage create_snapshot task failed: {join_err}");
            Err(StorageLifecycleError::Backend(
                "snapshot task join error".to_string(),
            ))
        }
    };
    match result {
        Ok(record) => (StatusCode::CREATED, Json(record)).into_response(),
        Err(e) => e.to_api_error().into_response(),
    }
}

async fn handle_storage_snapshots_prune(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    axum::extract::Path(volume_id): axum::extract::Path<String>,
    Json(body): Json<PruneSnapshotsBody>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ensure_storage_lifecycle_enabled(&st) {
        return e.into_response();
    }
    let req = PruneSnapshotsRequest {
        volume_id,
        keep_count: body.keep_count,
        max_age_secs: body.max_age_secs,
        snapshot_ids: body.snapshot_ids,
        allow_delete_all: body.allow_delete_all,
        dry_run: body.dry_run,
        reason: body.reason,
    };
    if let Err(e) = req.validate() {
        return e.to_api_error().into_response();
    }
    let caller = match authorize_storage_volume(&st, &id, &req.volume_id, true).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now();
    let caller_id = caller.principal.clone();
    let lineage = if id.caller.thread.is_empty() {
        Vec::new()
    } else {
        vec![id.caller.thread.clone()]
    };
    let subject = scope_approval_subject_for_pod(&id.caller, &st.pods.namespace, lineage);
    let reason_text = req.reason.as_deref().unwrap_or("prune volume snapshots");
    let approval_req = build_storage_snapshots_prune_request(
        subject.clone(),
        &caller.project_id,
        &caller_id,
        &req.volume_id,
        req.keep_count,
        req.max_age_secs,
        &req.snapshot_ids,
        req.allow_delete_all,
        req.dry_run,
        reason_text,
        body.approval_id.as_deref(),
        now,
        st.approval_window,
    );
    let grant = match enforce_rest_structured_approval(
        &st,
        &approval_req,
        body.approval_id.as_deref(),
        now,
    )
    .await
    {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    if let Err(api_err) = claim_scope_approval(
        &st,
        "storage_snapshots_prune",
        &grant.approval_id,
        &subject,
        &approval_req.request_hash,
        now,
    )
    .await
    {
        return api_err.into_response();
    }
    let backend = Arc::clone(&st.storage_lifecycle);
    let task = tokio::spawn(async move { backend.prune_snapshots(&caller, req).await });
    let result = match task.await {
        Ok(res) => res,
        Err(join_err) => {
            eprintln!("storage prune_snapshots task failed: {join_err}");
            Err(StorageLifecycleError::Backend(
                "prune task join error".to_string(),
            ))
        }
    };
    match result {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => e.to_api_error().into_response(),
    }
}

async fn handle_storage_volume_health(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    axum::extract::Path(volume_id): axum::extract::Path<String>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ensure_storage_lifecycle_enabled(&st) {
        return e.into_response();
    }
    if let Err(e) = validate_volume_id(&volume_id) {
        return e.to_api_error().into_response();
    }
    let caller = match authorize_storage_volume(&st, &id, &volume_id, false).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    match st
        .storage_lifecycle
        .check_volume_health(&caller, &volume_id)
        .await
    {
        Ok(report) => (StatusCode::OK, Json(report)).into_response(),
        Err(e) => e.to_api_error().into_response(),
    }
}

async fn handle_storage_volume_repair(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    axum::extract::Path(volume_id): axum::extract::Path<String>,
    Json(body): Json<RepairVolumeBody>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    if let Err(e) = ensure_storage_lifecycle_enabled(&st) {
        return e.into_response();
    }
    let req = RepairVolumeRequest {
        volume_id,
        dry_run: body.dry_run,
        allow_zero_log: body.allow_zero_log,
        reason: body.reason,
    };
    if let Err(e) = req.validate() {
        return e.to_api_error().into_response();
    }
    let caller = match authorize_storage_volume(&st, &id, &req.volume_id, true).await {
        Ok(c) => c,
        Err(e) => return e.into_response(),
    };
    let now = Utc::now();
    let caller_id = caller.principal.clone();
    let lineage = if id.caller.thread.is_empty() {
        Vec::new()
    } else {
        vec![id.caller.thread.clone()]
    };
    let subject = scope_approval_subject_for_pod(&id.caller, &st.pods.namespace, lineage);
    let reason_text = req.reason.as_deref().unwrap_or("offline volume repair");
    let approval_req = build_storage_volume_repair_request(
        subject.clone(),
        &caller.project_id,
        &caller_id,
        &req.volume_id,
        req.dry_run,
        req.allow_zero_log,
        reason_text,
        body.approval_id.as_deref(),
        now,
        st.approval_window,
    );
    let grant = match enforce_rest_structured_approval(
        &st,
        &approval_req,
        body.approval_id.as_deref(),
        now,
    )
    .await
    {
        Ok(g) => g,
        Err(resp) => return resp,
    };
    if let Err(api_err) = claim_scope_approval(
        &st,
        "storage_volume_repair",
        &grant.approval_id,
        &subject,
        &approval_req.request_hash,
        now,
    )
    .await
    {
        return api_err.into_response();
    }
    let backend = Arc::clone(&st.storage_lifecycle);
    let task = tokio::spawn(async move { backend.repair_volume(&caller, req).await });
    let result = match task.await {
        Ok(res) => res,
        Err(join_err) => {
            eprintln!("storage repair_volume task failed: {join_err}");
            Err(StorageLifecycleError::Backend(
                "repair task join error".to_string(),
            ))
        }
    };
    match result {
        Ok(res) => (StatusCode::OK, Json(res)).into_response(),
        Err(e) => e.to_api_error().into_response(),
    }
}

fn scope_approval_subject_for_pod(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
) -> ApprovalSubject {
    ApprovalSubject {
        node: caller.node.clone(),
        namespace: namespace.to_string(),
        pod: caller.pod.clone(),
        pod_uid: caller.uid.clone(),
        session: caller.session.clone(),
        thread: caller.thread.clone(),
        lineage,
        unit: String::new(),
    }
}

fn scope_approval_subject_for_mcp(principal: &McpPrincipal, namespace: &str) -> ApprovalSubject {
    ApprovalSubject {
        node: String::new(),
        namespace: namespace.to_string(),
        pod: principal.pod.clone().unwrap_or_default(),
        pod_uid: String::new(),
        session: format!("{}:{}", principal.org, principal.workspace),
        thread: principal.agent.clone(),
        lineage: Vec::new(),
        unit: String::new(),
    }
}

async fn enforce_rest_structured_approval(
    st: &BrokerState,
    approval_req: &StructuredApprovalRequest,
    explicit_id: Option<&str>,
    now: DateTime<Utc>,
) -> Result<ValidatedGrant, Response> {
    if st.approval_backend.is_none() && st.approval_callback_hmac_secret_file.is_none() {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "approval_unsupported",
            "no structured approval backend is configured",
        )
        .into_response());
    }
    if let Some(raw_id) = explicit_id.map(str::trim).filter(|s| !s.is_empty()) {
        match lookup_structured_grant(st, approval_req, Some(raw_id), now).await {
            Ok(Some(grant)) => return Ok(grant),
            Ok(None) => {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "approval_unknown",
                    "approval_id does not match a submitted approval request",
                )
                .into_response());
            }
            Err(api_err) => return Err(api_err.into_response()),
        }
    }
    match submit_structured_approval_request(st, approval_req, now).await {
        Ok((req, receipt)) => Err(approval_required_response(&req, receipt.as_ref())),
        Err(api_err) => Err(api_err.into_response()),
    }
}

async fn claim_scope_approval(
    st: &BrokerState,
    use_kind: &str,
    approval_id: &str,
    subject: &ApprovalSubject,
    request_id: &str,
    now: DateTime<Utc>,
) -> Result<String, ApiError> {
    let claim_id = format!("{use_kind}:{approval_id}");
    let spent = SpentApproval {
        id: claim_id.clone(),
        use_kind: use_kind.to_string(),
        pod_uid: subject.pod_uid.clone(),
        pod: subject.pod.clone(),
        session: subject.session.clone(),
        thread: subject.thread.clone(),
        request_id: request_id.to_string(),
        at: now,
        keep_until: Some(now + TimeDelta::seconds(THREAD_GRANT_WINDOW.as_secs() as i64)),
        review_node: subject.node.clone(),
        result: None,
    };
    st.ledger.claim(spent).await.map_err(|e| {
        if matches!(e, LedgerError::ApprovalSpent) {
            ApiError::new(
                StatusCode::CONFLICT,
                "approval_spent",
                "approval already spent",
            )
        } else {
            log_approval_backend_error("scope_approval_ledger_claim", &e.to_string());
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "ledger_unavailable",
                "cannot record the spent approval",
            )
        }
    })?;
    Ok(claim_id)
}

fn scope_extension_denied_status(code: &str) -> StatusCode {
    if code == "parent_seal_exceeded" {
        StatusCode::FORBIDDEN
    } else if code.starts_with("invalid_") {
        StatusCode::BAD_REQUEST
    } else if code == "host_telemetry_unavailable"
        || (code.starts_with("host_")
            && (code.ends_with("_unknown") || code.ends_with("_unavailable")))
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::CONFLICT
    }
}

fn scope_store_err_to_api(err: ScopeStoreError) -> ApiError {
    match err {
        ScopeStoreError::Validation(e) => {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
        }
        ScopeStoreError::NotFound(m) => ApiError::new(StatusCode::NOT_FOUND, "scope_not_found", m),
        ScopeStoreError::ParentSealViolation(m) => {
            ApiError::new(StatusCode::FORBIDDEN, "parent_seal_exceeded", m)
        }
        ScopeStoreError::Sealed(m) => ApiError::new(StatusCode::FORBIDDEN, "scope_sealed", m),
        ScopeStoreError::ApprovalRequired(m) => {
            ApiError::new(StatusCode::FORBIDDEN, "approval_required", m)
        }
        ScopeStoreError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, "scope_conflict", m),
        ScopeStoreError::HeadroomDenied { code, reason } => {
            ApiError::new(scope_extension_denied_status(&code), code, reason)
        }
        ScopeStoreError::CapacityExceeded(m) => {
            ApiError::new(StatusCode::TOO_MANY_REQUESTS, "capacity_exceeded", m)
        }
        ScopeStoreError::Enforcer(m) => {
            eprintln!("scope enforcer error: {m}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "enforcer_error",
                "backend enforcer error",
            )
        }
        ScopeStoreError::Backend(m) => {
            eprintln!("scope store error: {m}");
            ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "store_error",
                "backend store error",
            )
        }
    }
}

async fn handle_scopes_list(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    Query(q): Query<ScopesListQuery>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let prefix = match q.scope {
        Some(ref raw) => match ResourceScope::parse_path(raw) {
            Ok(s) => Some(s),
            Err(e) => {
                return ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
                    .into_response();
            }
        },
        None => None,
    };
    let limit = q
        .limit
        .unwrap_or(DEFAULT_SCOPE_LIST_LIMIT)
        .clamp(1, MAX_SCOPE_LIST_LIMIT);
    let offset = q.offset.unwrap_or(0);
    match st.resource_seals.list_scopes(prefix.as_ref()).await {
        Ok(scopes) => {
            let authorized: Vec<_> = scopes
                .into_iter()
                .filter(|rec| pod_can_access_scope(&id, &lineage, &rec.scope, false))
                .collect();
            let total = authorized.len();
            let page: Vec<_> = authorized.into_iter().skip(offset).take(limit).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "scopes": page,
                    "total": total,
                    "limit": limit,
                    "offset": offset,
                })),
            )
                .into_response()
        }
        Err(e) => scope_store_err_to_api(e).into_response(),
    }
}

async fn handle_scopes_get(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    AxumPath(raw_id): AxumPath<String>,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let scope = match ResourceScope::parse_path(&raw_id) {
        Ok(s) => s,
        Err(e) => {
            return ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
                .into_response();
        }
    };
    if let Err(e) = authorize_pod_for_scope(&id, &lineage, &scope, false) {
        return e.into_response();
    }
    match st.resource_seals.get_scope(&scope).await {
        Ok(Some(record)) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "record": record,
            })),
        )
            .into_response(),
        Ok(None) => ApiError::new(
            StatusCode::NOT_FOUND,
            "scope_not_found",
            format!("scope '{}' not found", scope.path()),
        )
        .into_response(),
        Err(e) => scope_store_err_to_api(e).into_response(),
    }
}

async fn handle_scopes_budget(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let req: ScopeBudgetBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                format!("invalid request body: {e}"),
            )
            .into_response();
        }
    };
    let scope = match ResourceScope::parse_path(&req.scope) {
        Ok(s) => s,
        Err(e) => {
            return ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
                .into_response();
        }
    };
    if let Err(e) = authorize_pod_for_scope(&id, &lineage, &scope, true) {
        return e.into_response();
    }
    let now = Utc::now();
    let host =
        (st.host_resource)(&id.caller.node).unwrap_or_else(HostResourceSnapshot::unavailable);
    let existing_budget = match st.resource_seals.get_scope(&scope).await {
        Ok(Some(rec)) => rec.budget,
        Ok(None) => ResourceBudget::default(),
        Err(e) => return scope_store_err_to_api(e).into_response(),
    };
    // Reject omitting any existing capped dimension on /scopes/budget so a partial
    // request body can never strip a cap or jump to a higher sealed ceiling.
    if let Some(removed) = req.budget.omitted_cap_vs(&existing_budget) {
        return ApiError::new(
            StatusCode::FORBIDDEN,
            "cap_removal_denied",
            format!("budget update cannot omit existing cap: {removed}"),
        )
        .into_response();
    }
    // H-A: Route any budget increase through extend_scope (headroom, PSI, step limits,
    // and approval controls). Tighten-only updates use set_budget_with_host.
    if req.budget.increases_over(&existing_budget) {
        match st
            .resource_seals
            .extend_scope(
                ScopeExtendRequest {
                    scope,
                    requested: req.budget,
                    reason: "budget update via /scopes/budget".to_string(),
                    approval_id: None,
                    owner_approved: false,
                },
                &host,
                now,
            )
            .await
        {
            Ok(outcome) => match outcome.evaluation {
                ExtensionEvaluation::AutoGranted { .. } => (
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "record": outcome.record,
                        "evaluation": outcome.evaluation,
                    })),
                )
                    .into_response(),
                ExtensionEvaluation::Denied { code, reason } => (
                    scope_extension_denied_status(&code),
                    Json(serde_json::json!({
                        "ok": false,
                        "code": code,
                        "error": reason,
                        "record": outcome.record,
                    })),
                )
                    .into_response(),
                ExtensionEvaluation::RequiresOwnerApproval { code, reason, .. } => {
                    ApiError::new(StatusCode::FORBIDDEN, code, reason).into_response()
                }
            },
            Err(e) => scope_store_err_to_api(e).into_response(),
        }
    } else {
        match st
            .resource_seals
            .set_budget_with_host(scope, req.budget, &host, now)
            .await
        {
            Ok(record) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "record": record,
                })),
            )
                .into_response(),
            Err(e) => scope_store_err_to_api(e).into_response(),
        }
    }
}

async fn handle_scopes_seal(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let req: ScopeSealBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                format!("invalid request body: {e}"),
            )
            .into_response();
        }
    };
    let scope = match ResourceScope::parse_path(&req.scope) {
        Ok(s) => s,
        Err(e) => {
            return ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
                .into_response();
        }
    };
    if let Err(e) = authorize_pod_for_scope(&id, &lineage, &scope, true) {
        return e.into_response();
    }
    let reason = req.reason.trim().to_string();
    if let Err(e) = validate_scope_text("reason", &reason, MAX_SCOPE_REASON_LEN) {
        return ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
            .into_response();
    }
    let now = Utc::now();
    let sealed_by = format!("pod:{}:{}", id.caller.pod, id.caller.uid);
    let seal = if req.sealed {
        ResourceSeal::sealed(req.ceiling, sealed_by.clone(), reason.clone(), now)
    } else {
        ResourceSeal::unsealed(req.ceiling)
    };
    if let Err(e) = seal.validate() {
        return ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
            .into_response();
    }

    let existing_rec = match st.resource_seals.get_scope(&scope).await {
        Ok(rec) => rec,
        Err(e) => return scope_store_err_to_api(e).into_response(),
    };
    let expected_revision = existing_rec.as_ref().map(|r| r.revision).unwrap_or(0);
    let existing_seal = existing_rec.map(|r| r.seal);
    let needs_approval = existing_seal
        .as_ref()
        .and_then(|cur| ResourceSeal::relaxation_reason(cur, &seal))
        .is_some();

    let host =
        (st.host_resource)(&id.caller.node).unwrap_or_else(HostResourceSnapshot::unavailable);

    let (owner_approved, approved_id, claimed_id) = if needs_approval {
        let cur = existing_seal.unwrap_or_default();
        let subject = scope_approval_subject_for_pod(&id.caller, &st.pods.namespace, lineage);
        let approval_req = build_scope_seal_request(
            subject.clone(),
            &sealed_by,
            &scope,
            &cur,
            &seal,
            &reason,
            None,
            now,
            st.approval_window,
        );
        let grant = match enforce_rest_structured_approval(
            &st,
            &approval_req,
            req.approval_id.as_deref(),
            now,
        )
        .await
        {
            Ok(g) => g,
            Err(resp) => return resp,
        };
        let claim_id = match claim_scope_approval(
            &st,
            "scope-seal",
            &grant.approval_id,
            &subject,
            req.request_id.as_deref().unwrap_or(""),
            now,
        )
        .await
        {
            Ok(cid) => cid,
            Err(e) => return e.into_response(),
        };
        (true, Some(grant.approval_id), Some(claim_id))
    } else {
        (false, None, None)
    };

    match st
        .resource_seals
        .seal_scope_checked(
            scope,
            seal,
            owner_approved,
            approved_id,
            Some(expected_revision),
            &host,
            now,
        )
        .await
    {
        Ok(record) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "record": record,
            })),
        )
            .into_response(),
        Err(e) => {
            if let Some(ref cid) = claimed_id {
                let _ = st.ledger.release(cid).await;
            }
            scope_store_err_to_api(e).into_response()
        }
    }
}

async fn handle_scopes_extend(
    State(st): State<BrokerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let id = match identify_caller(&st, &headers).await {
        Ok(id) => id,
        Err(e) => return e.into_response(),
    };
    let lineage = match resolve_caller_lineage(&st, &id.caller).await {
        Ok(l) => l,
        Err(e) => return e.into_response(),
    };
    let req: ScopeExtendBody = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(e) => {
            return ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                format!("invalid request body: {e}"),
            )
            .into_response();
        }
    };
    let scope = match ResourceScope::parse_path(&req.scope) {
        Ok(s) => s,
        Err(e) => {
            return ApiError::new(StatusCode::BAD_REQUEST, "invalid_scope", e.to_string())
                .into_response();
        }
    };
    if let Err(e) = authorize_pod_for_scope(&id, &lineage, &scope, true) {
        return e.into_response();
    }
    if req.requested.is_empty() {
        return ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "requested budget must specify at least one dimension",
        )
        .into_response();
    }
    let reason = req.reason.trim().to_string();
    if let Err(e) = validate_scope_text("reason", &reason, MAX_SCOPE_REASON_LEN) {
        return ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", e.to_string())
            .into_response();
    }
    let now = Utc::now();
    let host =
        (st.host_resource)(&id.caller.node).unwrap_or_else(HostResourceSnapshot::unavailable);

    let initial = match st
        .resource_seals
        .extend_scope(
            ScopeExtendRequest {
                scope: scope.clone(),
                requested: req.requested.clone(),
                reason: reason.clone(),
                approval_id: None,
                owner_approved: false,
            },
            &host,
            now,
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(e) => return scope_store_err_to_api(e).into_response(),
    };

    match initial.evaluation {
        ExtensionEvaluation::AutoGranted { .. } => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "evaluation": initial.evaluation,
                "record": initial.record,
                "unenforced_dimensions": initial.unenforced_dimensions,
            })),
        )
            .into_response(),
        ExtensionEvaluation::Denied { code, reason } => {
            let status = scope_extension_denied_status(&code);
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "code": code,
                    "error": reason,
                    "evaluation": ExtensionEvaluation::Denied { code: code.clone(), reason: reason.clone() },
                    "record": initial.record,
                })),
            )
                .into_response()
        }
        ExtensionEvaluation::RequiresOwnerApproval { .. } => {
            let caller_id = format!("pod:{}:{}", id.caller.pod, id.caller.uid);
            let subject = scope_approval_subject_for_pod(&id.caller, &st.pods.namespace, lineage);
            let current_budget = initial
                .record
                .as_ref()
                .map(|r| r.budget.clone())
                .unwrap_or_default();
            let target_budget = current_budget.merged_with(&req.requested);
            let approval_req = build_scope_extend_request(
                subject.clone(),
                &caller_id,
                &scope,
                &current_budget,
                &target_budget,
                &reason,
                None,
                now,
                st.approval_window,
            );
            let grant = match enforce_rest_structured_approval(
                &st,
                &approval_req,
                req.approval_id.as_deref(),
                now,
            )
            .await
            {
                Ok(g) => g,
                Err(resp) => return resp,
            };
            let claim_id = match claim_scope_approval(
                &st,
                "scope-extend",
                &grant.approval_id,
                &subject,
                req.request_id.as_deref().unwrap_or(""),
                now,
            )
            .await
            {
                Ok(cid) => cid,
                Err(e) => return e.into_response(),
            };
            match st
                .resource_seals
                .extend_scope(
                    ScopeExtendRequest {
                        scope,
                        requested: req.requested,
                        reason,
                        approval_id: Some(grant.approval_id),
                        owner_approved: true,
                    },
                    &host,
                    now,
                )
                .await
            {
                Ok(outcome) => match &outcome.evaluation {
                    ExtensionEvaluation::AutoGranted { .. } => (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "ok": true,
                            "evaluation": outcome.evaluation,
                            "record": outcome.record,
                            "unenforced_dimensions": outcome.unenforced_dimensions,
                        })),
                    )
                        .into_response(),
                    ExtensionEvaluation::Denied { code, reason }
                    | ExtensionEvaluation::RequiresOwnerApproval { code, reason, .. } => {
                        let _ = st.ledger.release(&claim_id).await;
                        ApiError::new(StatusCode::FORBIDDEN, code.clone(), reason.clone())
                            .into_response()
                    }
                },
                Err(e) => {
                    let _ = st.ledger.release(&claim_id).await;
                    scope_store_err_to_api(e).into_response()
                }
            }
        }
    }
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn parse_opt_uid(raw: Option<String>, var_name: &str) -> Result<Option<u32>, String> {
    match raw {
        Some(v) if !v.trim().is_empty() => Ok(Some(
            v.trim()
                .parse::<u32>()
                .map_err(|e| format!("invalid {var_name} {v:?}: {e}"))?,
        )),
        _ => Ok(None),
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BrokerConfig {
    pub listen_addr: SocketAddr,
    pub pod_raise_listen_addr: Option<SocketAddr>,
    pub approval_window: Duration,
    pub ledger_namespace: String,
    pub pod_raise_namespace: String,
    pub pod_raise_audience: String,
    pub pod_raise_container: String,
    pub pod_raise_thread_env: String,
    pub pod_raise_max_memory: Option<u64>,
    pub pod_raise_max_cpu_milli: Option<u64>,
    pub local_node: String,
    pub auto_raise: AutoRaisePolicy,
    pub soft_overhead: SoftOverheadPolicy,
    pub access_enabled: bool,
    pub access_label: String,
    pub access_annotation: String,
    pub access_metrics_raw: Option<String>,
    pub delegation_nodes: Vec<String>,
    pub ssh_signer_socket: Option<String>,
    pub ssh_signer_uid: Option<u32>,
    pub ssh_signer_url: Option<String>,
    pub ssh_external_nodes_json: Option<String>,
    pub exec_enabled: bool,
    pub exec_allowed_namespaces: Vec<String>,
    pub lan_egress_enabled: bool,
    pub lan_egress_config: LanEgressConfig,
    pub fallback_readers_raw: Option<String>,
    pub fallback_token_file: Option<PathBuf>,
    pub approval_backend_url: Option<String>,
    pub approval_backend_token_file: Option<PathBuf>,
    pub approval_backend_allow_insecure_http: bool,
    pub approval_callback_hmac_secret_file: Option<PathBuf>,
    pub resource_seal_state_path: Option<PathBuf>,
    pub approval_self_test_required: bool,
    pub owner_deny_retention_ttl: Duration,
    pub expiry_reap_interval: Duration,
    pub drain_grace_period: Duration,
    pub drain_timeout: Duration,
}

impl BrokerConfig {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let listen_raw = get("LISTEN")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| ":8080".to_string());
        let listen_addr =
            parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN: {e}"))?;

        let pod_raise_listen_addr = match get("POD_RAISE_LISTEN") {
            Some(raw) if !raw.trim().is_empty() => Some(
                parse_listen_addr(&raw).map_err(|e| format!("invalid POD_RAISE_LISTEN: {e}"))?,
            ),
            _ => None,
        };

        let approval_window = match get("APPROVAL_WINDOW") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "APPROVAL_WINDOW")?,
            _ => DEFAULT_APPROVAL_WINDOW,
        };
        let expiry_reap_interval = match get("EXPIRY_REAP_INTERVAL") {
            Some(raw) if !raw.trim().is_empty() => {
                let d = parse_env_duration(&raw, "EXPIRY_REAP_INTERVAL")?;
                if d > MAX_EXPIRY_REAP_INTERVAL {
                    return Err(format!(
                        "EXPIRY_REAP_INTERVAL ({d:?}) exceeds maximum allowed ({MAX_EXPIRY_REAP_INTERVAL:?})"
                    ));
                }
                d
            }
            _ => DEFAULT_EXPIRY_REAP_INTERVAL,
        };
        let drain_grace_period = match get("DRAIN_GRACE_PERIOD") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_GRACE_PERIOD")?,
            _ => DEFAULT_DRAIN_GRACE_PERIOD,
        };
        let drain_timeout = match get("DRAIN_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_TIMEOUT")?,
            _ => DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        };
        let owner_deny_retention_ttl = match get("OWNER_DENY_RETENTION_TTL") {
            Some(raw) if !raw.trim().is_empty() => {
                parse_env_duration(&raw, "OWNER_DENY_RETENTION_TTL")?
            }
            _ => DEFAULT_OWNER_DENY_TTL,
        };

        let ledger_namespace = get("POD_NAMESPACE")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "agent-resource".to_string());
        let pod_raise_namespace = get("POD_RAISE_NAMESPACE")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "agents".to_string());
        let pod_raise_audience = get("POD_RAISE_AUDIENCE")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "agent-resource".to_string());
        let pod_raise_container = get("POD_RAISE_CONTAINER")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "agent".to_string());
        let pod_raise_thread_env = get("POD_RAISE_THREAD_ENV")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "T3CODE_THREAD_ID".to_string());

        let pod_raise_max_memory = match get("POD_RAISE_MAX_MEMORY") {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed = parse_size(&raw)
                    .ok()
                    .filter(|b| !b.inf)
                    .map(|b| b.v)
                    .or_else(|| agent_resource_broker::podraise::parse_quantity(&raw).ok())
                    .ok_or_else(|| format!("invalid POD_RAISE_MAX_MEMORY {raw:?}"))?;
                Some(parsed)
            }
            _ => None,
        };
        let pod_raise_max_cpu_milli = match get("POD_RAISE_MAX_CPU") {
            Some(raw) if !raw.trim().is_empty() => {
                Some(parse_milli_cpu(&raw).map_err(|e| format!("invalid POD_RAISE_MAX_CPU: {e}"))?)
            }
            _ => None,
        };
        let local_node = get("NODE_NAME")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let auto_raise = AutoRaisePolicy::from_env(&get)?;
        let soft_overhead = SoftOverheadPolicy::from_env(&get)?;

        let access_metrics_raw = get("POD_ACCESS_METRICS")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("ACCESS_METRICS_TARGETS").filter(|s| !s.trim().is_empty()));
        if let Some(ref raw) = access_metrics_raw {
            parse_access_metrics_strict(raw)
                .map_err(|e| format!("invalid POD_ACCESS_METRICS: {e}"))?;
        }
        let access_enabled = match get("POD_ACCESS_ENABLED") {
            Some(v) if !v.trim().is_empty() => parse_env_bool(&v, "POD_ACCESS_ENABLED")?,
            _ => false,
        } || access_metrics_raw.is_some();
        let access_label = get("POD_ACCESS_LABEL")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_ACCESS_LABEL.to_string());
        let access_annotation = get("POD_ACCESS_ANNOTATION")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_ACCESS_ANNOTATION.to_string());

        let delegation_nodes = get("T3_DELEGATION_NODES")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let ssh_signer_socket = get("POD_SSH_SIGNER_SOCKET").filter(|s| !s.trim().is_empty());
        let ssh_signer_uid = parse_opt_uid(get("POD_SSH_SIGNER_UID"), "POD_SSH_SIGNER_UID")?;
        let ssh_signer_url = match get("SSH_SIGNER_URL").filter(|s| !s.trim().is_empty()) {
            Some(raw) => Some(validate_http_url(&raw, "SSH_SIGNER_URL", true)?),
            None => None,
        };
        let ssh_external_nodes_json =
            get("SSH_EXTERNAL_NODES_JSON").filter(|s| !s.trim().is_empty());
        if let Some(ref raw) = ssh_external_nodes_json {
            StaticExternalNodePolicy::from_json(raw)
                .map_err(|e| format!("invalid SSH_EXTERNAL_NODES_JSON: {e}"))?;
        }

        let exec_enabled = match get("POD_EXEC_ENABLED") {
            Some(v) if !v.trim().is_empty() => parse_env_bool(&v, "POD_EXEC_ENABLED")?,
            _ => true,
        };
        let exec_ns_raw = get("POD_EXEC_ALLOWED_NAMESPACES")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("EXEC_ALLOWED_NAMESPACES"))
            .unwrap_or_default();
        let exec_allowed_namespaces = exec_ns_raw
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();

        let lan_egress_allowed_raw = get("POD_LAN_EGRESS_ALLOWED_CIDRS")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_default();
        let lan_egress_denied_raw = get("POD_LAN_EGRESS_DENIED_IPS")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_default();
        let lan_egress_enabled = match get("POD_LAN_EGRESS_ENABLED") {
            Some(v) if !v.trim().is_empty() => parse_env_bool(&v, "POD_LAN_EGRESS_ENABLED")?,
            _ => !lan_egress_allowed_raw.is_empty(),
        };
        let lan_egress_config = LanEgressConfig {
            allowed_cidrs: parse_cidr_list(&lan_egress_allowed_raw)
                .map_err(|e| format!("invalid POD_LAN_EGRESS_ALLOWED_CIDRS: {e}"))?,
            denied_cidrs: parse_cidr_list(&lan_egress_denied_raw)
                .map_err(|e| format!("invalid POD_LAN_EGRESS_DENIED_IPS: {e}"))?,
        };

        let fallback_readers_raw =
            get("T3_APPROVAL_FALLBACK_READERS").filter(|s| !s.trim().is_empty());
        if let Some(ref raw) = fallback_readers_raw {
            parse_approval_readers(raw)
                .map_err(|e| format!("invalid T3_APPROVAL_FALLBACK_READERS: {e}"))?;
        }
        let fallback_token_file = get("T3_APPROVAL_FALLBACK_TOKEN_FILE")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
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
        let approval_callback_hmac_secret_file = get("APPROVAL_CALLBACK_HMAC_SECRET_FILE")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let resource_seal_state_path = get("RESOURCE_SEAL_STATE_PATH")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let approval_self_test_required = match get("APPROVAL_SELF_TEST_REQUIRED") {
            Some(v) if !v.trim().is_empty() => parse_env_bool(&v, "APPROVAL_SELF_TEST_REQUIRED")?,
            _ => true,
        };

        Ok(Self {
            listen_addr,
            pod_raise_listen_addr,
            approval_window,
            ledger_namespace,
            pod_raise_namespace,
            pod_raise_audience,
            pod_raise_container,
            pod_raise_thread_env,
            pod_raise_max_memory,
            pod_raise_max_cpu_milli,
            local_node,
            auto_raise,
            soft_overhead,
            access_enabled,
            access_label,
            access_annotation,
            access_metrics_raw,
            delegation_nodes,
            ssh_signer_socket,
            ssh_signer_uid,
            ssh_signer_url,
            ssh_external_nodes_json,
            exec_enabled,
            exec_allowed_namespaces,
            lan_egress_enabled,
            lan_egress_config,
            fallback_readers_raw,
            fallback_token_file,
            approval_backend_url,
            approval_backend_token_file,
            approval_backend_allow_insecure_http,
            approval_callback_hmac_secret_file,
            resource_seal_state_path,
            approval_self_test_required,
            owner_deny_retention_ttl,
            expiry_reap_interval,
            drain_grace_period,
            drain_timeout,
        })
    }
}

/// Entrypoint for `AGENT_TIER=broker` with default pluggable trait implementations.
pub async fn run_broker() -> Result<(), String> {
    run_broker_with_extensions(BrokerExtensions::default()).await
}

/// Extensible entrypoint for `AGENT_TIER=broker` allowing downstream deployments to inject
/// custom `ApprovalMirror`, `ExternalNodePolicy`, `SecretGateClient`, `TelemetrySink`,
/// `AccessKind`s, Axum routes, and Prometheus metrics.
pub async fn run_broker_with_extensions(ext: BrokerExtensions) -> Result<(), String> {
    let cfg = BrokerConfig::from_env(|k| std::env::var(k).ok())?;
    let api = Arc::new(KubeApi::in_cluster().map_err(|e| format!("in-cluster kube api: {e}"))?);
    let mut pod_raiser = PodRaiser::new(api.clone(), &cfg.pod_raise_namespace);
    pod_raiser.audience = cfg.pod_raise_audience;
    pod_raiser.container = cfg.pod_raise_container;
    pod_raiser.thread_env = cfg.pod_raise_thread_env;
    if let Some(m) = cfg.pod_raise_max_memory {
        pod_raiser.max_memory_bytes = m;
    }
    if let Some(c) = cfg.pod_raise_max_cpu_milli {
        pod_raiser.max_cpu_milli = c;
    }
    let pods = Arc::new(pod_raiser);
    let ledger: Arc<dyn Ledger> = Arc::new(KubeLedger::new((*api).clone(), &cfg.ledger_namespace));
    let thread_grants: Arc<dyn ThreadGrantStore> = Arc::new(KubeThreadGrantStore::new(
        (*api).clone(),
        &cfg.ledger_namespace,
    ));

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let access = if cfg.access_enabled || !ext.extra_access_kinds.is_empty() {
        let mut kinds = Vec::new();
        if let Some(ref raw) = cfg.access_metrics_raw {
            kinds.push(AccessKind::metrics_scrape(parse_access_metrics(raw)));
        }
        kinds.extend(ext.extra_access_kinds);
        Some(Arc::new(AccessBroker::new(kinds)))
    } else {
        None
    };

    let external_nodes: Arc<dyn ExternalNodePolicy> = match ext.external_nodes {
        Some(policy) => policy,
        None => match cfg.ssh_external_nodes_json.as_deref() {
            Some(raw) => Arc::new(StaticExternalNodePolicy::from_json(raw)?),
            None => Arc::new(StaticExternalNodePolicy::empty()),
        },
    };

    let ssh = if let Some(sock) = cfg.ssh_signer_socket {
        let shadow = ShadowTee::from_env(http.clone());
        let unix_signer = SocketSigner::new(&sock, cfg.ssh_signer_uid, false);
        Some(Arc::new(
            SshBroker::new(
                sock,
                http.clone(),
                ledger.clone(),
                Some(api.clone()),
                shadow,
            )
            .with_unix_signer(unix_signer)
            .with_external_nodes(external_nodes.clone()),
        ))
    } else {
        cfg.ssh_signer_url.map(|url| {
            let shadow = ShadowTee::from_env(http.clone());
            Arc::new(
                SshBroker::new(url, http.clone(), ledger.clone(), Some(api.clone()), shadow)
                    .with_external_nodes(external_nodes.clone()),
            )
        })
    };

    let exec = if cfg.exec_enabled {
        Some(Arc::new(ExecBroker::new(
            api.clone(),
            pods.clone(),
            ledger.clone(),
            cfg.exec_allowed_namespaces,
        )))
    } else {
        None
    };

    let lan_egress = if cfg.lan_egress_enabled {
        Some(Arc::new(LanEgressBroker::new(
            api.clone(),
            &pods.namespace,
            cfg.lan_egress_config,
        )))
    } else {
        None
    };

    let readers_map = match cfg.fallback_readers_raw.as_deref() {
        Some(raw) => parse_approval_readers(raw)
            .map_err(|e| format!("invalid T3_APPROVAL_FALLBACK_READERS: {e}"))?,
        None => HashMap::new(),
    };

    let approvals = if ext.approval_mirror.is_none() && readers_map.is_empty() {
        None
    } else {
        let mirror: Arc<dyn ApprovalMirror> = ext
            .approval_mirror
            .unwrap_or_else(|| Arc::new(NoopApprovalMirror));
        Some(Arc::new(
            ApprovalFailover::new(Some(mirror), readers_map.clone(), http.clone())
                .with_reader_token_file(cfg.fallback_token_file.clone()),
        ))
    };

    let delegation = if !cfg.delegation_nodes.is_empty() {
        let dl = Arc::new(KubeDelegationLedger::new(
            (*api).clone(),
            &cfg.ledger_namespace,
        ));
        Some(Arc::new(DelegationBroker::new(
            dl,
            readers_map,
            http.clone(),
        )))
    } else {
        None
    };

    let approval_backend = match ext.approval_backend {
        Some(backend) => Some(backend),
        None => match cfg.approval_backend_url {
            Some(url) => Some(Arc::new(
                HttpApprovalBackend::new_with_options(
                    url,
                    cfg.approval_backend_token_file.clone(),
                    cfg.approval_backend_allow_insecure_http,
                )
                .map_err(|e| format!("approval backend: {e}"))?,
            ) as Arc<dyn ApprovalBackend>),
            None => None,
        },
    };
    let approval_callback_hmac_secret_file = ext
        .approval_callback_hmac_secret_file
        .or(cfg.approval_callback_hmac_secret_file);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let expiry_reaper_metrics = Arc::new(ExpiryReaperMetrics::default());
    // Start the expiry reaper BEFORE any network self-test so expired grants
    // (including LAN egress NetworkPolicies) are always revoked even if an
    // approval reader or backend probe is slow or degraded.
    let expiry_reaper_handle = spawn_expiry_reaper(
        cfg.expiry_reap_interval,
        thread_grants.clone(),
        ssh.clone(),
        lan_egress.clone(),
        expiry_reaper_metrics.clone(),
        shutdown_rx.clone(),
    );

    if cfg.approval_self_test_required
        && let Err(err) = run_startup_self_test_with_reap(
            approvals.as_deref(),
            approval_backend.as_deref(),
            approval_callback_hmac_secret_file.as_deref(),
            thread_grants.as_ref(),
            ssh.as_deref(),
            lan_egress.as_deref(),
            expiry_reaper_metrics.as_ref(),
            DEFAULT_STARTUP_REAP_TIMEOUT,
        )
        .await
    {
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), expiry_reaper_handle).await;
        return Err(err);
    }

    let host_pressure: HostPressureFn = match ext.host_memory_provider {
        Some(provider) => Arc::new(move |node: &str| provider.host_memory_snapshot(node)),
        None => default_host_pressure_provider(cfg.local_node.clone()),
    };
    let host_resource: HostResourceFn = match ext.host_resource_provider {
        Some(provider) => Arc::new(move |node: &str| provider.host_resource_snapshot(node)),
        None => default_host_resource_provider(host_pressure.clone()),
    };
    let resource_seals = match ext.resource_seals {
        Some(broker) => broker,
        None => match cfg.resource_seal_state_path {
            Some(path) => {
                let store = Arc::new(
                    agent_resource_broker::resource_seal::FileResourceSealStore::open(
                        &path,
                        agent_resource_broker::resource_seal::ResourceSealLimits::default(),
                    )
                    .map_err(|e| format!("open resource seal store {}: {e}", path.display()))?,
                );
                eprintln!(
                    "resource_seal store initialized: backend=file path={}",
                    path.display()
                );
                Arc::new(ResourceSealBroker::new(
                    store,
                    Arc::new(agent_resource_broker::resource_seal::NoopResourceSealEnforcer),
                    agent_resource_core::resource_seal::ExtensionHeadroomPolicy::default(),
                ))
            }
            None => {
                eprintln!(
                    "WARNING: RESOURCE_SEAL_STATE_PATH is unset; resource seals are stored in memory and will NOT persist across restarts"
                );
                Arc::new(ResourceSealBroker::in_memory())
            }
        },
    };

    let telemetry: Arc<dyn TelemetrySink> = ext
        .telemetry
        .unwrap_or_else(|| Arc::new(PodTelemetry::new()));

    let draining = Arc::new(AtomicBool::new(false));
    let mut state = BrokerState {
        pods,
        ledger: ledger.clone(),
        thread_grants: thread_grants.clone(),
        approval_window: cfg.approval_window,
        approvals,
        approval_backend,
        approval_callback_hmac_secret_file,
        approval_callback_cache: CallbackDecisionCache::default()
            .with_deny_ttl(cfg.owner_deny_retention_ttl),
        approval_callback_replay: CallbackReplayCache::default(),
        submitted_requests: SubmittedRequestStore::default(),
        secret_gate: ext.secret_gate,
        access,
        access_label: cfg.access_label,
        access_annotation: cfg.access_annotation,
        lan_egress: lan_egress.clone(),
        delegation,
        ssh: ssh.clone(),
        exec,
        telemetry,
        thread_root_limiter: Arc::new(Mutex::new(ThreadRootRateLimiter::default())),
        draining: draining.clone(),
        auto_raise: cfg.auto_raise,
        soft_overhead: cfg.soft_overhead,
        host_pressure,
        host_resource,
        resource_seals,
        project_access: ext
            .project_access
            .unwrap_or_else(|| Arc::new(ProjectAccessEngine::fail_closed_default())),
        storage_lifecycle: ext
            .storage_lifecycle
            .unwrap_or_else(|| Arc::new(DisabledStorageLifecycleBackend)),
        snapshot_rate_limiter: Arc::new(Mutex::new(
            ext.snapshot_rate_limit
                .map(SnapshotRateLimiter::with_config)
                .unwrap_or_default(),
        )),
        extra_metrics: ext.extra_metrics,
        mcp: None,
        expiry_reaper_metrics: expiry_reaper_metrics.clone(),
    };
    if let Some(build_mcp) = ext.mcp {
        let shared = Arc::new(state.clone());
        state.mcp = Some(build_mcp(shared));
    }

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|e| format!("bind {}: {e}", cfg.listen_addr))?;
    let pod_listener = match cfg.pod_raise_listen_addr {
        Some(addr) if addr != cfg.listen_addr => Some(
            TcpListener::bind(addr)
                .await
                .map_err(|e| format!("bind {addr}: {e}"))?,
        ),
        _ => None,
    };

    let sweep_ledger = ledger.clone();
    let mut ledger_shutdown_rx = shutdown_rx.clone();
    let ledger_sweep_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(LEDGER_SWEEP_PERIOD);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tokio::select! {
                _ = wait_for_shutdown(&mut ledger_shutdown_rx) => {
                    break;
                }
                _ = tick.tick() => {
                    let _ = sweep_ledger.sweep(sweep_cutoff(Utc::now())).await;
                }
            }
        }
    });

    let app = broker_router_with_extensions(state, ext.extra_routes);

    let drain_flag = draining.clone();
    let tx_signal = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        drain_flag.store(true, Ordering::SeqCst);
        let _ = tx_signal.send(true);
    });

    let serve_result = if let Some(pod_ln) = pod_listener {
        let pod_app = app.clone();
        let (r1, r2) = tokio::join!(
            serve_with_graceful_drain_and_grace(
                listener,
                app,
                draining.clone(),
                shutdown_rx.clone(),
                cfg.drain_grace_period,
                cfg.drain_timeout,
            ),
            serve_with_graceful_drain_and_grace(
                pod_ln,
                pod_app,
                draining.clone(),
                shutdown_rx,
                cfg.drain_grace_period,
                cfg.drain_timeout,
            ),
        );
        r1.and(r2)
    } else {
        serve_with_graceful_drain_and_grace(
            listener,
            app,
            draining,
            shutdown_rx,
            cfg.drain_grace_period,
            cfg.drain_timeout,
        )
        .await
    };

    // Ensure background loops terminate cleanly even if server exited early.
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(cfg.drain_timeout, async {
        let _ = expiry_reaper_handle.await;
        let _ = ledger_sweep_handle.await;
    })
    .await;

    serve_result
}

#[cfg(test)]
#[path = "broker_routes_tests.rs"]
mod broker_routes_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn broker_config_parses_fallback_token_file() {
        let cfg = BrokerConfig::from_env(env_map(&[(
            "T3_APPROVAL_FALLBACK_TOKEN_FILE",
            " /var/run/approval-reader/token \n",
        )]))
        .expect("broker config");
        assert_eq!(
            cfg.fallback_token_file,
            Some(PathBuf::from("/var/run/approval-reader/token"))
        );

        let blank = BrokerConfig::from_env(env_map(&[("T3_APPROVAL_FALLBACK_TOKEN_FILE", "   ")]))
            .expect("blank fallback token");
        assert_eq!(blank.fallback_token_file, None);

        let unset = BrokerConfig::from_env(env_map(&[])).expect("unset fallback token");
        assert_eq!(unset.fallback_token_file, None);
    }

    #[test]
    fn broker_config_parses_access_and_delegation_env() {
        let cfg = BrokerConfig::from_env(env_map(&[
            ("APPROVAL_WINDOW", "10m"),
            ("POD_ACCESS_ENABLED", "1"),
            ("POD_ACCESS_LABEL", "agents.ergon.dev/access"),
            ("POD_ACCESS_ANNOTATION", "agents.ergon.dev/access-grants"),
            (
                "POD_ACCESS_METRICS",
                r#"{"metrics-target":[9090],"storage-target":[8081]}"#,
            ),
            ("T3_DELEGATION_NODES", "node-a,node-b"),
        ]))
        .expect("broker config");

        assert_eq!(cfg.approval_window, Duration::from_secs(600));
        assert!(cfg.access_enabled);
        assert_eq!(cfg.access_label, "agents.ergon.dev/access");
        assert_eq!(cfg.access_annotation, "agents.ergon.dev/access-grants");
        assert_eq!(cfg.delegation_nodes, vec!["node-a", "node-b"]);
    }

    #[test]
    fn broker_config_parses_lan_egress_env() {
        let unset = BrokerConfig::from_env(env_map(&[])).expect("unset lan egress");
        assert!(!unset.lan_egress_enabled);
        assert!(unset.lan_egress_config.allowed_cidrs.is_empty());

        let cfg = BrokerConfig::from_env(env_map(&[
            ("POD_LAN_EGRESS_ENABLED", "1"),
            ("POD_LAN_EGRESS_ALLOWED_CIDRS", "192.168.1.0/24"),
            ("POD_LAN_EGRESS_DENIED_IPS", "192.168.1.1,192.168.1.5"),
        ]))
        .expect("lan egress config");
        assert!(cfg.lan_egress_enabled);
        assert_eq!(
            cfg.lan_egress_config.allowed_cidr_strings(),
            vec!["192.168.1.0/24"]
        );
        assert_eq!(
            cfg.lan_egress_config.denied_cidr_strings(),
            vec!["192.168.1.1/32", "192.168.1.5/32"]
        );
    }

    #[test]
    fn broker_config_fail_fast_rejects_malformed_env_values() {
        // Invalid booleans must fail fast instead of falling back to defaults.
        for (k, v) in [
            ("POD_ACCESS_ENABLED", "maybe"),
            ("POD_EXEC_ENABLED", "nope"),
            ("POD_LAN_EGRESS_ENABLED", "2"),
            ("APPROVAL_BACKEND_ALLOW_INSECURE_HTTP", "yep"),
            ("APPROVAL_SELF_TEST_REQUIRED", "invalid"),
        ] {
            let err = BrokerConfig::from_env(env_map(&[(k, v)])).unwrap_err();
            assert!(err.contains(k), "expected {k} in error, got: {err}");
        }

        // Invalid or zero durations must fail fast.
        for (k, v) in [
            ("APPROVAL_WINDOW", "0s"),
            ("APPROVAL_WINDOW", "abc"),
            ("EXPIRY_REAP_INTERVAL", "0s"),
            ("EXPIRY_REAP_INTERVAL", "bad"),
            ("DRAIN_TIMEOUT", "0m"),
            ("DRAIN_TIMEOUT", "-5s"),
        ] {
            let err = BrokerConfig::from_env(env_map(&[(k, v)])).unwrap_err();
            assert!(err.contains(k), "expected {k} in error, got: {err}");
        }

        // Invalid URLs and insecure HTTP without opt-in must fail fast.
        assert!(
            BrokerConfig::from_env(env_map(&[(
                "APPROVAL_BACKEND_URL",
                "http://approvals.example.com:8080"
            )]))
            .is_err()
        );
        assert!(
            BrokerConfig::from_env(env_map(&[
                ("APPROVAL_BACKEND_URL", "http://approvals.example.com:8080"),
                ("APPROVAL_BACKEND_ALLOW_INSECURE_HTTP", "true"),
            ]))
            .is_ok()
        );
        assert!(BrokerConfig::from_env(env_map(&[("SSH_SIGNER_URL", "not-a-url")])).is_err());

        // Malformed JSON for external nodes and access metrics must fail fast.
        assert!(
            BrokerConfig::from_env(env_map(&[("SSH_EXTERNAL_NODES_JSON", "{bad json")])).is_err()
        );
        assert!(BrokerConfig::from_env(env_map(&[("POD_ACCESS_METRICS", "{bad json")])).is_err());

        // Loopback HTTP URLs must succeed without APPROVAL_BACKEND_ALLOW_INSECURE_HTTP.
        for loopback in [
            "http://127.0.0.1:8080",
            "http://localhost:8080",
            "http://[::1]:8080",
        ] {
            let cfg = BrokerConfig::from_env(env_map(&[("APPROVAL_BACKEND_URL", loopback)]))
                .unwrap_or_else(|e| panic!("loopback URL {loopback} must succeed: {e}"));
            assert_eq!(cfg.approval_backend_url.as_deref(), Some(loopback));
        }

        // Non-loopback HTTP URL without opt-in must fail AND redact embedded credentials.
        let url_err = BrokerConfig::from_env(env_map(&[(
            "APPROVAL_BACKEND_URL",
            "http://svc:hunter2@approvals.example.com:8080",
        )]))
        .expect_err("non-loopback HTTP without opt-in must fail");
        assert!(
            !url_err.contains("hunter2") && !url_err.contains("svc"),
            "URL validation error must redact embedded credentials: {url_err}"
        );

        // Unbounded EXPIRY_REAP_INTERVAL (> 1h) must be rejected.
        let reap_err = BrokerConfig::from_env(env_map(&[("EXPIRY_REAP_INTERVAL", "2h")]))
            .expect_err("EXPIRY_REAP_INTERVAL > 1h must fail");
        assert!(reap_err.contains("EXPIRY_REAP_INTERVAL"));

        // Defaults for new knobs.
        let def = BrokerConfig::from_env(env_map(&[])).expect("default config");
        assert_eq!(def.expiry_reap_interval, DEFAULT_EXPIRY_REAP_INTERVAL);
        assert_eq!(def.drain_grace_period, DEFAULT_DRAIN_GRACE_PERIOD);
        assert_eq!(def.drain_timeout, DEFAULT_GRACEFUL_DRAIN_TIMEOUT);
        assert_eq!(def.owner_deny_retention_ttl, DEFAULT_OWNER_DENY_TTL);
        assert!(def.approval_self_test_required);
    }

    #[tokio::test]
    async fn approval_self_test_passes_and_fails_fast() {
        let healthy = Arc::new(AtomicBool::new(true));
        let h = healthy.clone();
        let app = Router::new().route(
            "/healthz",
            get(move || {
                let h = h.clone();
                async move {
                    if h.load(Ordering::SeqCst) {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        );
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("hmac-secret");
        std::fs::write(&secret_file, "super-secret\n").unwrap();

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}/approvals"));
        let failover = ApprovalFailover::new(None, readers, reqwest::Client::new());
        let backend =
            HttpApprovalBackend::new_with_options(format!("http://{addr}"), None, true).unwrap();

        assert!(
            run_approval_self_test(Some(&failover), Some(&backend), Some(&secret_file))
                .await
                .is_ok()
        );

        // Unhealthy reader/backend fails fast.
        healthy.store(false, Ordering::SeqCst);
        assert!(
            run_approval_self_test(Some(&failover), None, None)
                .await
                .is_err()
        );
        assert!(
            run_approval_self_test(None, Some(&backend), None)
                .await
                .is_err()
        );

        // Empty HMAC secret file fails fast.
        healthy.store(true, Ordering::SeqCst);
        std::fs::write(&secret_file, "   \n").unwrap();
        assert!(
            run_approval_self_test(None, None, Some(&secret_file))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn expiry_reaper_sweeps_expired_grants_and_exits_on_shutdown() {
        use agent_resource_broker::thread_grants::MemThreadGrantStore;

        let store = Arc::new(MemThreadGrantStore::default());
        let now = Utc::now();
        let expired = ThreadGrant {
            id: "tg-expired-1".to_string(),
            namespace: "agents".to_string(),
            owner_thread: "thread-1".to_string(),
            root_thread: "thread-1".to_string(),
            scope: GrantScope::ThreadTree,
            payload: ThreadGrantPayload::PodRaise {
                memory_bytes: Some(8 * 1024 * 1024 * 1024),
                cpu_milli: None,
            },
            approval_id: "appr-1".to_string(),
            approved_by: "owner-1".to_string(),
            granted_at: now - TimeDelta::minutes(30),
            expires_at: now - TimeDelta::seconds(5),
            revoked: false,
            revoked_at: None,
        };
        let active = ThreadGrant {
            id: "tg-active-1".to_string(),
            namespace: "agents".to_string(),
            owner_thread: "thread-1".to_string(),
            root_thread: "thread-1".to_string(),
            scope: GrantScope::ThreadTree,
            payload: ThreadGrantPayload::PodRaise {
                memory_bytes: Some(16 * 1024 * 1024 * 1024),
                cpu_milli: None,
            },
            approval_id: "appr-2".to_string(),
            approved_by: "owner-1".to_string(),
            granted_at: now,
            expires_at: now + TimeDelta::minutes(30),
            revoked: false,
            revoked_at: None,
        };
        store.upsert(expired).await.unwrap();
        store.upsert(active).await.unwrap();

        let metrics = Arc::new(ExpiryReaperMetrics::default());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let handle = spawn_expiry_reaper(
            Duration::from_millis(25),
            store.clone(),
            None,
            None,
            metrics.clone(),
            rx,
        );

        // Wait until at least one reap pass runs.
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.runs_total.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reaper should run at least once");

        assert_eq!(
            metrics.thread_grants_reaped_total.load(Ordering::Relaxed),
            1
        );
        let remaining = store.list_for_thread("agents", "thread-1").await.unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, "tg-active-1");

        // Shutdown watch cleanly terminates the reaper task.
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("reaper must exit promptly on shutdown")
            .expect("reaper task join");
    }

    #[tokio::test]
    async fn graceful_drain_flips_readyz_to_503_while_in_flight_request_completes() {
        let draining = Arc::new(AtomicBool::new(false));
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let started_tx = Arc::new(Mutex::new(Some(started_tx)));

        let readyz_draining = draining.clone();
        let app = Router::new()
            .route("/healthz", get(|| async { (StatusCode::OK, "ok\n") }))
            .route(
                "/readyz",
                get(move || {
                    let d = readyz_draining.clone();
                    async move {
                        if d.load(Ordering::SeqCst) {
                            (StatusCode::SERVICE_UNAVAILABLE, "draining\n")
                        } else {
                            (StatusCode::OK, "ok\n")
                        }
                    }
                }),
            )
            .route(
                "/slow",
                get(move || {
                    let started_tx = started_tx.clone();
                    async move {
                        if let Some(tx) = started_tx.lock().await.take() {
                            let _ = tx.send(());
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        (StatusCode::OK, "drained-cleanly\n")
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let srv_draining = draining.clone();
        let srv = tokio::spawn(serve_with_graceful_drain_and_grace(
            listener,
            app,
            srv_draining,
            shutdown_rx,
            Duration::from_millis(300),
            Duration::from_secs(5),
        ));

        let client = reqwest::Client::new();
        // Before shutdown, /readyz and /healthz both return 200.
        assert_eq!(
            client
                .get(format!("http://{addr}/readyz"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::OK
        );

        // Start an in-flight /slow request and wait until the server is handling it.
        let slow_client = client.clone();
        let slow_req = tokio::spawn(async move {
            slow_client
                .get(format!("http://{addr}/slow"))
                .send()
                .await
                .unwrap()
        });
        started_rx.await.unwrap();

        // Trigger graceful shutdown: draining flag flips to true immediately while /slow finishes.
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), async {
            while !draining.load(Ordering::SeqCst) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("draining flag must flip immediately on shutdown");

        // Fresh HTTP probe to /readyz during the drain grace period must actively receive 503.
        let fresh_client = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let readyz_during_drain = fresh_client
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .expect("new /readyz probe during drain grace period must be accepted");
        assert_eq!(
            readyz_during_drain.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "/readyz must return 503 Service Unavailable during drain grace period"
        );

        // In-flight request completes with 200 OK.
        let slow_resp = slow_req.await.unwrap();
        assert_eq!(slow_resp.status(), StatusCode::OK);
        assert_eq!(slow_resp.text().await.unwrap(), "drained-cleanly\n");

        // Server exits cleanly after in-flight request drains.
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .expect("server must exit after draining")
            .expect("join")
            .expect("serve ok");
    }

    #[tokio::test]
    async fn approval_failover_self_test_tolerates_single_degraded_reader_and_records_metric() {
        let app = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let dead_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_ln.local_addr().unwrap();
        drop(dead_ln);

        let mut readers = HashMap::new();
        readers.insert(
            "node-up".to_string(),
            format!("http://{healthy_addr}/approvals"),
        );
        readers.insert(
            "node-down".to_string(),
            format!("http://{dead_addr}/approvals"),
        );
        let failover = ApprovalFailover::new(None, readers, reqwest::Client::new());
        assert!(
            failover.self_test().await.is_ok(),
            "at least one healthy reader must allow startup to continue"
        );
        let metrics = failover.render_metrics().await;
        assert!(
            metrics
                .contains(r#"agent_approval_reader_self_test_failures_total{node="node-down"} 1"#),
            "degraded reader must be recorded in metrics, got:\n{metrics}"
        );
    }

    #[tokio::test]
    async fn expiry_reaper_counts_failed_lan_egress_deletes_in_metrics() {
        use agent_resource_broker::thread_grants::MemThreadGrantStore;

        let now = Utc::now();
        let expired_ts = (now - TimeDelta::minutes(5)).to_rfc3339();
        let np_list = serde_json::json!({
            "items": [{
                "metadata": {
                    "name": "agent-egress-grant-expired-1",
                    "annotations": {
                        "agents.ergon.dev/egress-expires-at": expired_ts,
                        "agents.ergon.dev/egress-pod": "pod-1",
                        "agents.ergon.dev/egress-pod-uid": "uid-1"
                    }
                }
            }]
        });
        let np_list_clone = np_list.clone();
        let fake_k8s = Router::new()
            .route(
                "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies",
                get(move || {
                    let body = np_list_clone.clone();
                    async move { Json(body) }
                }),
            )
            .route(
                "/api/v1/namespaces/{ns}/pods",
                get(|| async { Json(serde_json::json!({ "items": [] })) }),
            )
            .route(
                "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{name}",
                axum::routing::delete(|| async { StatusCode::INTERNAL_SERVER_ERROR }),
            );
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, fake_k8s).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("token");
        std::fs::write(&tok, "fake-k8s-token").unwrap();
        let api = Arc::new(KubeApi::new(
            format!("http://{addr}"),
            tok,
            reqwest::Client::new(),
        ));
        let egress = LanEgressBroker::new(api, "agents", LanEgressConfig::default());
        let store = MemThreadGrantStore::default();
        let metrics = ExpiryReaperMetrics::default();

        let report = run_expiry_reap_once(&store, None, Some(&egress), &metrics, now).await;
        assert_eq!(report.lan_egress_reaped, 0);
        assert!(
            report.errors >= 1,
            "failed NetworkPolicy delete must be counted in report.errors"
        );
        assert!(
            metrics.errors_total.load(Ordering::Relaxed) >= 1,
            "failed NetworkPolicy delete must increment ExpiryReaperMetrics::errors_total"
        );
    }

    #[tokio::test]
    async fn startup_self_test_runs_bounded_reap_even_on_immediate_failure() {
        use agent_resource_broker::thread_grants::MemThreadGrantStore;

        let store = MemThreadGrantStore::default();
        let metrics = ExpiryReaperMetrics::default();
        let dir = tempfile::tempdir().unwrap();
        let missing_secret = dir.path().join("does-not-exist");

        let res = run_startup_self_test_with_reap(
            None,
            None,
            Some(&missing_secret),
            &store,
            None,
            None,
            &metrics,
            Duration::from_secs(5),
        )
        .await;
        assert!(res.is_err(), "missing HMAC secret must fail immediately");
        assert!(
            metrics.runs_total.load(Ordering::Relaxed) >= 1,
            "expiry reaper must run at least once even when startup self-test fails immediately"
        );
    }

    #[tokio::test]
    async fn startup_self_test_rejects_noop_mirror_when_all_sources_unhealthy() {
        let dead_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_ln.local_addr().unwrap();
        drop(dead_ln);

        let auth_app = Router::new().route("/healthz", get(|| async { StatusCode::UNAUTHORIZED }));
        let auth_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth_addr = auth_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(auth_ln, auth_app).await;
        });

        let ok_app = Router::new().route("/healthz", get(|| async { StatusCode::OK }));
        let ok_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ok_addr = ok_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ok_ln, ok_app).await;
        });

        let dead_backend =
            HttpApprovalBackend::new_with_options(format!("http://{dead_addr}"), None, true)
                .unwrap();
        let ok_backend =
            HttpApprovalBackend::new_with_options(format!("http://{ok_addr}"), None, true).unwrap();

        let mut dead_readers = HashMap::new();
        dead_readers.insert("node-a".to_string(), format!("http://{dead_addr}"));
        let failover_dead = ApprovalFailover::new(
            Some(Arc::new(NoopApprovalMirror)),
            dead_readers,
            reqwest::Client::new(),
        );

        let mut unauth_readers = HashMap::new();
        unauth_readers.insert("node-a".to_string(), format!("http://{auth_addr}"));
        let failover_unauth = ApprovalFailover::new(
            Some(Arc::new(NoopApprovalMirror)),
            unauth_readers,
            reqwest::Client::new(),
        );

        // (a) all readers down + NoopApprovalMirror + backend down -> FAIL
        assert!(
            run_approval_self_test(Some(&failover_dead), Some(&dead_backend), None)
                .await
                .is_err(),
            "(a) must fail when all readers and backend are down with NoopApprovalMirror"
        );

        // (b) all readers returning 401/403 + NoopApprovalMirror -> FAIL
        assert!(
            run_approval_self_test(Some(&failover_unauth), None, None)
                .await
                .is_err(),
            "(b) must fail when all readers return 401/403 with NoopApprovalMirror"
        );

        // (c) backend healthy + all readers down -> SUCCEED (degraded)
        assert!(
            run_approval_self_test(Some(&failover_dead), Some(&ok_backend), None)
                .await
                .is_ok(),
            "(c) must succeed in degraded mode when backend is healthy even if all readers are down"
        );
    }

    #[tokio::test]
    async fn metrics_endpoint_exports_deny_evictions_total() {
        use agent_resource_broker::ledger::MemLedger;
        use agent_resource_broker::thread_grants::MemThreadGrantStore;

        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("token");
        std::fs::write(&tok, "fake-k8s-token").unwrap();
        let api = Arc::new(KubeApi::new(
            "http://127.0.0.1:9".to_string(),
            tok,
            reqwest::Client::new(),
        ));
        let pods = Arc::new(PodRaiser::new(api.clone(), "agents"));
        let ledger: Arc<dyn Ledger> = Arc::new(MemLedger::default());
        let state = BrokerState {
            pods,
            ledger,
            thread_grants: Arc::new(MemThreadGrantStore::default()),
            approval_window: Duration::from_secs(60),
            approvals: None,
            approval_backend: None,
            approval_callback_hmac_secret_file: None,
            approval_callback_cache: CallbackDecisionCache::default(),
            approval_callback_replay: CallbackReplayCache::default(),
            submitted_requests: SubmittedRequestStore::default(),
            secret_gate: None,
            access: None,
            access_label: "agents.ergon.dev/access".to_string(),
            access_annotation: "agents.ergon.dev/access".to_string(),
            lan_egress: None,
            delegation: None,
            ssh: None,
            exec: None,
            telemetry: Arc::new(PodTelemetry::new()),
            thread_root_limiter: Arc::new(Mutex::new(ThreadRootRateLimiter::default())),
            draining: Arc::new(AtomicBool::new(false)),
            auto_raise: AutoRaisePolicy::default(),
            soft_overhead: SoftOverheadPolicy::default(),
            host_pressure: Arc::new(|_| None),
            host_resource: Arc::new(|_| None),
            resource_seals: Arc::new(ResourceSealBroker::in_memory()),
            project_access: Arc::new(ProjectAccessEngine::fail_closed_default()),
            storage_lifecycle: Arc::new(DisabledStorageLifecycleBackend),
            snapshot_rate_limiter: Arc::new(Mutex::new(SnapshotRateLimiter::default())),
            extra_metrics: None,
            mcp: None,
            expiry_reaper_metrics: Arc::new(ExpiryReaperMetrics::default()),
        };
        let app = broker_router(state);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let resp = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let text = resp.text().await.unwrap();
        assert!(
            text.contains("agent_approval_deny_evictions_total 0"),
            "/metrics must export agent_approval_deny_evictions_total, got:\n{text}"
        );
    }
}

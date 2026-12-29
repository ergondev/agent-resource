use std::net::Ipv4Addr;
use std::time::Duration;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, TimeDelta, Utc};
use rand::RngCore;
use serde_json::json;

use agent_resource_core::approval_contract::{
    APPROVAL_CONTRACT_VERSION, ApprovalActionKind, ApprovalControl, ApprovalGrantScope,
    ApprovalSubject, ApprovalValidationError, MemoryHeadroomHint, StructuredApprovalDecision,
    StructuredApprovalRequest, ValidatedGrant, validate_structured_decision,
};
use agent_resource_core::memory_policy::HostMemorySnapshot;
use agent_resource_core::resource_seal::{ResourceBudget, ResourceScope, ResourceSeal};

use crate::access::AccessKind;
use crate::approval_backend::SubmissionReceipt;
use crate::common::{ApiError, PodCaller};
use crate::exec::EXEC_MAX_TIMEOUT;
use crate::lan_egress::LAN_EGRESS_MAX_MINUTES;
use crate::ssh::SSH_MAX_MINUTES;

const MIB: u64 = 1024 * 1024;
const DEFAULT_MEM_STEP_BYTES: u64 = 512 * MIB;
const DEFAULT_MIN_MEM_BYTES: u64 = 256 * MIB;
const DEFAULT_CPU_STEP_MILLI: u64 = 500;
const HOST_MIN_CPU_MILLI: u64 = 500;
const HOST_MAX_CPU_MILLI: u64 = 64_000;

/// Result of clamping an owner-granted memory limit to live host headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClampedMemoryGrant {
    pub granted_bytes: u64,
    pub applied_bytes: u64,
    pub clamped: bool,
}

/// Generates a cryptographically random `approval_id` (`appr-<32 hex chars>`).
pub fn generate_approval_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    format!("appr-{}", hex::encode(bytes))
}

/// Computes the live memory limit ceiling for a container or unit given its
/// `current_limit`, live `HostMemorySnapshot`, and `reserve_ratio` (e.g. `0.25`).
///
/// Returns `None` when host telemetry is missing (`total_bytes == 0`).
pub fn live_memory_headroom_cap(
    current_limit: u64,
    host: &HostMemorySnapshot,
    reserve_ratio: f64,
) -> Option<u64> {
    if host.total_bytes == 0 {
        return None;
    }
    let ratio = reserve_ratio.clamp(0.0, 0.95);
    let reserve_bytes = ((host.total_bytes as f64) * ratio).ceil() as u64;
    let available_above_reserve = host.available_bytes.saturating_sub(reserve_bytes);
    Some(current_limit.saturating_add(available_above_reserve))
}

/// Recomputes live host headroom at apply time and clamps `granted_bytes` against it.
/// Fails closed with `503 Service Unavailable` (`host_telemetry_unavailable`) when
/// host telemetry is missing or zero, and with `409 Conflict` (`headroom_exhausted`)
/// if the clamped limit falls below `min_bytes` or is not strictly greater than
/// `current_limit`.
pub fn clamp_memory_to_live_headroom(
    granted_bytes: u64,
    current_limit: u64,
    min_bytes: u64,
    host: Option<&HostMemorySnapshot>,
    reserve_ratio: f64,
) -> Result<ClampedMemoryGrant, ApiError> {
    let live_cap = host
        .and_then(|snap| live_memory_headroom_cap(current_limit, snap, reserve_ratio))
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "host_telemetry_unavailable",
                "live host memory telemetry is unavailable; cannot verify headroom",
            )
        })?;
    let effective = granted_bytes.min(live_cap);
    if effective < min_bytes || effective <= current_limit {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "headroom_exhausted",
            format!(
                "live host memory headroom ({live_cap} B) cannot satisfy raise above current limit ({current_limit} B, min {min_bytes} B)"
            ),
        ));
    }
    Ok(ClampedMemoryGrant {
        granted_bytes,
        applied_bytes: effective,
        clamped: effective < granted_bytes,
    })
}

/// Converts a `HostMemorySnapshot` into a `MemoryHeadroomHint` for UI sliders.
pub fn headroom_hint_from_snapshot(
    snap: &HostMemorySnapshot,
    reserve_ratio: f64,
) -> Option<MemoryHeadroomHint> {
    if snap.total_bytes == 0 {
        return None;
    }
    Some(MemoryHeadroomHint {
        host_total_bytes: snap.total_bytes,
        host_available_bytes: snap.available_bytes,
        host_reserve_ratio: reserve_ratio,
        psi_some_avg60: snap.psi_available.then_some(snap.psi_some.avg60),
        psi_full_avg60: snap.psi_available.then_some(snap.psi_full.avg60),
    })
}

/// Maps `ApprovalValidationError` into the broker's fail-closed HTTP `ApiError`.
pub fn validation_error_to_api(err: &ApprovalValidationError) -> ApiError {
    match err {
        ApprovalValidationError::UnsupportedSchemaVersion { .. } => ApiError::new(
            StatusCode::BAD_REQUEST,
            "unsupported_schema_version",
            err.to_string(),
        ),
        ApprovalValidationError::InvalidApprovalId { .. } => ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid_approval_id",
            err.to_string(),
        ),
        ApprovalValidationError::ApprovalIdMismatch { .. }
        | ApprovalValidationError::ActionMismatch { .. } => {
            ApiError::new(StatusCode::FORBIDDEN, "approval_mismatch", err.to_string())
        }
        ApprovalValidationError::NotOwner { .. } => {
            ApiError::new(StatusCode::FORBIDDEN, "not_owner", err.to_string())
        }
        ApprovalValidationError::NotSettled => ApiError::new(
            StatusCode::FORBIDDEN,
            "approval_not_settled",
            err.to_string(),
        ),
        ApprovalValidationError::RequestHashMismatch { .. } => {
            ApiError::new(StatusCode::FORBIDDEN, "approval_mismatch", err.to_string())
        }
        ApprovalValidationError::FutureDecision { .. } => ApiError::new(
            StatusCode::FORBIDDEN,
            "invalid_decision_timestamp",
            err.to_string(),
        ),
        ApprovalValidationError::Expired { .. } => {
            ApiError::new(StatusCode::FORBIDDEN, "approval_expired", err.to_string())
        }
        ApprovalValidationError::OwnerDeclined { .. } => {
            ApiError::new(StatusCode::FORBIDDEN, "owner_declined", err.to_string())
        }
        ApprovalValidationError::PolicyCeilingExceeded { .. }
        | ApprovalValidationError::UnexpectedParameter { .. } => ApiError::new(
            StatusCode::FORBIDDEN,
            "policy_ceiling_exceeded",
            err.to_string(),
        ),
    }
}

/// Builds the standard `403 Forbidden` `approval_required` response returned when a
/// structured approval request has been submitted to an `ApprovalCardSink`.
pub fn approval_required_response(
    req: &StructuredApprovalRequest,
    receipt: Option<&SubmissionReceipt>,
) -> Response {
    let card_url = receipt.and_then(|r| r.card_url.clone());
    let mut body = json!({
        "ok": false,
        "code": "approval_required",
        "approval_id": req.approval_id,
        "approval_request": req,
    });
    if let Some(url) = card_url {
        body["card_url"] = json!(url);
    }
    (StatusCode::FORBIDDEN, Json(body)).into_response()
}

/// Validates a structured decision and returns `ValidatedGrant` or a mapped `ApiError`.
pub fn verify_decision(
    req: &StructuredApprovalRequest,
    decision: &StructuredApprovalDecision,
    now: DateTime<Utc>,
    approval_window: Duration,
) -> Result<ValidatedGrant, ApiError> {
    validate_structured_decision(req, decision, now, approval_window)
        .map_err(|e| validation_error_to_api(&e))
}

fn subject_for_pod(caller: &PodCaller, namespace: &str, lineage: Vec<String>) -> ApprovalSubject {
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

fn finalize_request(
    mut req: StructuredApprovalRequest,
    explicit_approval_id: Option<&str>,
) -> StructuredApprovalRequest {
    req = req.with_computed_hash();
    let explicit = explicit_approval_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    req.approval_id = match explicit {
        Some(id) => id.to_string(),
        None => generate_approval_id(),
    };
    req
}

fn filter_duration_presets(presets: &[u64], min_secs: u64, max_secs: u64) -> Vec<u64> {
    let mut out: Vec<u64> = presets
        .iter()
        .copied()
        .filter(|&s| s >= min_secs && s <= max_secs)
        .collect();
    if out.is_empty() {
        out.push(max_secs.max(min_secs));
    }
    out
}

/// Builds a `StructuredApprovalRequest` for `POST /ssh/lease`.
#[allow(clippy::too_many_arguments)]
pub fn build_ssh_lease_request(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
    nodes: &[String],
    requested_mins: u64,
    max_mins: u64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> StructuredApprovalRequest {
    let max_secs = max_mins.clamp(1, SSH_MAX_MINUTES) * 60;
    let min_secs = 60;
    let requested_secs = (requested_mins * 60).clamp(min_secs, max_secs);
    let options_secs = filter_duration_presets(&[900, 1800, 3600], min_secs, max_secs);
    let mut sorted_nodes = nodes.to_vec();
    sorted_nodes.sort();
    sorted_nodes.dedup();
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::SshLease,
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Allow SSH lease on {}", sorted_nodes.join(", ")),
        summary: format!(
            "Pod {} requests SSH access to {} for {}m",
            caller.pod,
            sorted_nodes.join(", "),
            requested_mins
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: subject_for_pod(caller, namespace, lineage),
        target: json!({ "nodes": sorted_nodes }),
        controls: vec![ApprovalControl::DurationSelect {
            id: "duration".to_string(),
            label: "SSH lease duration".to_string(),
            options_secs,
            requested_secs,
            min_secs,
            max_secs,
            allow_custom: true,
        }],
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for `POST /ssh/extend` or `/ssh/renew`.
#[allow(clippy::too_many_arguments)]
pub fn build_ssh_extend_request(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
    nodes: &[String],
    requested_add_mins: u64,
    remaining_cap_mins: u64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> StructuredApprovalRequest {
    let max_mins = remaining_cap_mins.clamp(1, SSH_MAX_MINUTES);
    let max_secs = max_mins * 60;
    let min_secs = 60;
    let requested_secs = (requested_add_mins * 60).clamp(min_secs, max_secs);
    let options_secs = filter_duration_presets(&[900, 1800, 3600], min_secs, max_secs);
    let mut sorted_nodes = nodes.to_vec();
    sorted_nodes.sort();
    sorted_nodes.dedup();
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::SshExtend,
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Extend SSH lease on {}", sorted_nodes.join(", ")),
        summary: format!(
            "Pod {} requests +{}m SSH extension on {}",
            caller.pod,
            requested_add_mins,
            sorted_nodes.join(", ")
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: subject_for_pod(caller, namespace, lineage),
        target: json!({ "nodes": sorted_nodes }),
        controls: vec![ApprovalControl::DurationSelect {
            id: "duration".to_string(),
            label: "SSH extension duration".to_string(),
            options_secs,
            requested_secs,
            min_secs,
            max_secs,
            allow_custom: true,
        }],
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for `POST /access/grant`.
#[allow(clippy::too_many_arguments)]
pub fn build_access_grant_request(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
    kind: &AccessKind,
    target: &str,
    requested_mins: i64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> StructuredApprovalRequest {
    let max_secs = (kind.max_minutes.max(1) as u64) * 60;
    let min_secs = 60;
    let requested_secs = ((requested_mins.max(1) as u64) * 60).clamp(min_secs, max_secs);
    let options_secs = filter_duration_presets(&[900, 1800, 3600], min_secs, max_secs);
    let target_trimmed = target.trim();
    let title = if target_trimmed.is_empty() {
        format!("Allow {} access", kind.name)
    } else {
        format!("Allow {} access on {}", kind.name, target_trimmed)
    };
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::AccessGrant,
        grant_scope: ApprovalGrantScope::OneShot,
        title,
        summary: format!(
            "Pod {} requests {} access (target: {:?}) for {}m",
            caller.pod, kind.name, target_trimmed, requested_mins
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: subject_for_pod(caller, namespace, lineage),
        target: json!({
            "kind": kind.name,
            "target": target_trimmed,
        }),
        controls: vec![ApprovalControl::DurationSelect {
            id: "duration".to_string(),
            label: "Access grant duration".to_string(),
            options_secs,
            requested_secs,
            min_secs,
            max_secs,
            allow_custom: true,
        }],
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for `POST /egress/grant`.
#[allow(clippy::too_many_arguments)]
pub fn build_lan_egress_request(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
    ip: Ipv4Addr,
    ports: &[u16],
    requested_mins: i64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> StructuredApprovalRequest {
    let max_secs = (LAN_EGRESS_MAX_MINUTES as u64) * 60;
    let min_secs = 60;
    let requested_secs = ((requested_mins.max(1) as u64) * 60).clamp(min_secs, max_secs);
    let options_secs = filter_duration_presets(&[900, 1800, 3600, 7200], min_secs, max_secs);
    let mut sorted_ports = ports.to_vec();
    sorted_ports.sort_unstable();
    sorted_ports.dedup();
    let ports_str: Vec<String> = sorted_ports.iter().map(|p| p.to_string()).collect();
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::LanEgress,
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Allow LAN egress to {ip}:{}", ports_str.join(",")),
        summary: format!(
            "Pod {} requests LAN egress to {ip}:{} for {}m",
            caller.pod,
            ports_str.join(","),
            requested_mins
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: subject_for_pod(caller, namespace, lineage),
        target: json!({
            "ip": ip.to_string(),
            "ports": sorted_ports,
        }),
        controls: vec![ApprovalControl::DurationSelect {
            id: "duration".to_string(),
            label: "LAN egress duration".to_string(),
            options_secs,
            requested_secs,
            min_secs,
            max_secs,
            allow_custom: true,
        }],
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for `POST /raise` or `POST /pod/raise`.
#[allow(clippy::too_many_arguments)]
pub fn build_pod_raise_request(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
    current_mem: u64,
    requested_mem: Option<u64>,
    max_mem_ceiling: u64,
    current_cpu: u64,
    requested_cpu: Option<u64>,
    max_cpu_ceiling: u64,
    host_snap: Option<&HostMemorySnapshot>,
    reserve_ratio: f64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> StructuredApprovalRequest {
    let mut controls = Vec::new();
    if let Some(req_mem) = requested_mem {
        let headroom = host_snap.and_then(|s| headroom_hint_from_snapshot(s, reserve_ratio));
        let min_bytes = current_mem.max(DEFAULT_MIN_MEM_BYTES).min(max_mem_ceiling);
        let max_bytes = max_mem_ceiling.max(min_bytes);
        controls.push(ApprovalControl::MemorySlider {
            id: "memory".to_string(),
            label: "Pod memory limit".to_string(),
            current_bytes: current_mem,
            requested_bytes: req_mem.clamp(min_bytes, max_bytes),
            min_bytes,
            max_bytes,
            step_bytes: DEFAULT_MEM_STEP_BYTES,
            headroom,
        });
    }
    if let Some(req_cpu) = requested_cpu {
        let min_milli = current_cpu.max(DEFAULT_CPU_STEP_MILLI).min(max_cpu_ceiling);
        let max_milli = max_cpu_ceiling.max(min_milli);
        controls.push(ApprovalControl::CpuSlider {
            id: "cpu".to_string(),
            label: "Pod CPU limit".to_string(),
            current_milli: current_cpu,
            requested_milli: req_cpu.clamp(min_milli, max_milli),
            min_milli,
            max_milli,
            step_milli: DEFAULT_CPU_STEP_MILLI,
        });
    }
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::PodRaise,
        grant_scope: ApprovalGrantScope::ThreadTree,
        title: format!("Raise resources for pod {}", caller.pod),
        summary: format!(
            "Pod {} on {} requests resource raise (memory={:?}, cpu_milli={:?})",
            caller.pod, caller.node, requested_mem, requested_cpu
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: subject_for_pod(caller, namespace, lineage),
        target: json!({
            "namespace": namespace,
            "pod": caller.pod,
            "memory_requested": requested_mem.is_some(),
            "cpu_requested": requested_cpu.is_some(),
        }),
        controls,
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for host agent `POST /raise`.
/// Fails closed with `503 host_telemetry_unavailable` if memory raise is requested
/// without live host memory telemetry (`total_bytes == 0`).
#[allow(clippy::too_many_arguments)]
pub fn build_host_raise_request(
    node: &str,
    unit: &str,
    current_mem: u64,
    requested_mem: Option<u64>,
    requested_cpu_milli: Option<u64>,
    host_snap: &HostMemorySnapshot,
    reserve_ratio: f64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> Result<StructuredApprovalRequest, ApiError> {
    let mut controls = Vec::new();
    if let Some(req_mem) = requested_mem {
        if host_snap.total_bytes == 0 {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "host_telemetry_unavailable",
                "live host memory telemetry is unavailable; cannot build memory raise approval",
            ));
        }
        let max_allowed_mem = host_snap.total_bytes.saturating_mul(3) / 4;
        let min_bytes = current_mem.max(DEFAULT_MIN_MEM_BYTES).min(max_allowed_mem);
        let max_bytes = max_allowed_mem.max(min_bytes);
        controls.push(ApprovalControl::MemorySlider {
            id: "memory".to_string(),
            label: format!("Host unit {unit} memory limit"),
            current_bytes: current_mem,
            requested_bytes: req_mem.clamp(min_bytes, max_bytes),
            min_bytes,
            max_bytes,
            step_bytes: DEFAULT_MEM_STEP_BYTES,
            headroom: headroom_hint_from_snapshot(host_snap, reserve_ratio),
        });
    }
    if let Some(req_cpu) = requested_cpu_milli {
        controls.push(ApprovalControl::CpuSlider {
            id: "cpu".to_string(),
            label: format!("Host unit {unit} CPU quota"),
            current_milli: 0,
            requested_milli: req_cpu.clamp(HOST_MIN_CPU_MILLI, HOST_MAX_CPU_MILLI),
            min_milli: HOST_MIN_CPU_MILLI,
            max_milli: HOST_MAX_CPU_MILLI,
            step_milli: DEFAULT_CPU_STEP_MILLI,
        });
    }
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::HostRaise,
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Raise host unit {unit} on {node}"),
        summary: format!(
            "Host unit {unit} on {node} requests raise (memory={requested_mem:?}, cpu_milli={requested_cpu_milli:?})"
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: ApprovalSubject {
            node: node.to_string(),
            unit: unit.to_string(),
            ..Default::default()
        },
        target: json!({
            "node": node,
            "unit": unit,
            "memory_requested": requested_mem.is_some(),
            "cpu_requested": requested_cpu_milli.is_some(),
        }),
        controls,
    };
    Ok(finalize_request(req, explicit_approval_id))
}

/// Builds a `StructuredApprovalRequest` for `POST /exec/run`.
#[allow(clippy::too_many_arguments)]
pub fn build_pod_exec_request(
    caller: &PodCaller,
    namespace: &str,
    lineage: Vec<String>,
    target_namespace: &str,
    target_pod: &str,
    container: &str,
    command: &[String],
    requested_timeout_secs: u64,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    window: Duration,
) -> StructuredApprovalRequest {
    let max_secs = EXEC_MAX_TIMEOUT.as_secs();
    let min_secs = 1;
    let effective_req = if requested_timeout_secs == 0 {
        60
    } else {
        requested_timeout_secs
    }
    .clamp(min_secs, max_secs);
    let options_secs = filter_duration_presets(&[30, 60, 120, 300], min_secs, max_secs);
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::PodExec,
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Allow pod exec in {target_namespace}/{target_pod}"),
        summary: format!(
            "Pod {} requests exec in {target_namespace}/{target_pod}: {:?}",
            caller.pod, command
        ),
        reason: reason.trim().to_string(),
        expires_at: now + TimeDelta::seconds(window.as_secs() as i64),
        subject: subject_for_pod(caller, namespace, lineage),
        target: json!({
            "namespace": target_namespace,
            "pod": target_pod,
            "container": container,
            "command": command,
        }),
        controls: vec![ApprovalControl::DurationSelect {
            id: "timeout".to_string(),
            label: "Exec timeout".to_string(),
            options_secs,
            requested_secs: effective_req,
            min_secs,
            max_secs,
            allow_custom: true,
        }],
    };
    finalize_request(req, explicit_approval_id)
}

/// Extracts only deterministic seal fields (`sealed`, `ceiling`) for hashing and
/// deduplication so timestamps (`sealed_at`) never break approval redemption.
fn canonical_seal_target(seal: &ResourceSeal) -> serde_json::Value {
    json!({
        "sealed": seal.sealed,
        "ceiling": seal.ceiling,
    })
}

/// Builds a `StructuredApprovalRequest` for unsealing or relaxing a resource scope seal.
///
/// Binds `(scope, caller_id, current_seal, target_seal)` into `request_hash` with
/// `ApprovalGrantScope::OneShot`. Only deterministic seal fields (`sealed`, `ceiling`)
/// are included so `sealed_at` timestamps never cause `approval_mismatch`.
#[allow(clippy::too_many_arguments)]
pub fn build_scope_seal_request(
    subject: ApprovalSubject,
    caller_id: &str,
    scope: &ResourceScope,
    current_seal: &ResourceSeal,
    target_seal: &ResourceSeal,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    approval_window: Duration,
) -> StructuredApprovalRequest {
    let scope_path = scope.path();
    let title = if target_seal.sealed {
        format!("Relax resource seal on {scope_path}")
    } else {
        format!("Unseal resource scope {scope_path}")
    };
    let summary = format!(
        "Caller {caller_id} requested seal change on {scope_path} (sealed: {} -> {})",
        current_seal.sealed, target_seal.sealed
    );
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::ScopeSeal,
        grant_scope: ApprovalGrantScope::OneShot,
        title,
        summary,
        reason: reason.to_string(),
        expires_at: now + TimeDelta::seconds(approval_window.as_secs() as i64),
        subject,
        target: json!({
            "scope": scope_path,
            "caller": caller_id,
            "current_seal": canonical_seal_target(current_seal),
            "target_seal": canonical_seal_target(target_seal),
        }),
        controls: Vec::new(),
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for extending a resource scope beyond
/// automatic headroom or seal limits.
///
/// Binds `(scope, caller_id, current_budget, target_budget)` into `request_hash`
/// with `ApprovalGrantScope::OneShot`.
#[allow(clippy::too_many_arguments)]
pub fn build_scope_extend_request(
    subject: ApprovalSubject,
    caller_id: &str,
    scope: &ResourceScope,
    current_budget: &ResourceBudget,
    target_budget: &ResourceBudget,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    approval_window: Duration,
) -> StructuredApprovalRequest {
    let scope_path = scope.path();
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::ScopeExtend,
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Extend resource budget on {scope_path}"),
        summary: format!("Caller {caller_id} requested resource extension on {scope_path}"),
        reason: reason.to_string(),
        expires_at: now + TimeDelta::seconds(approval_window.as_secs() as i64),
        subject,
        target: json!({
            "scope": scope_path,
            "caller": caller_id,
            "current_budget": current_budget,
            "target_budget": target_budget,
        }),
        controls: Vec::new(),
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for pruning snapshots on a managed volume.
///
/// Binds `(project_id, volume_id, caller_id, keep_count, max_age_secs, snapshot_ids, allow_delete_all, dry_run, reason)`
/// into `request_hash` with `ApprovalGrantScope::OneShot`.
#[allow(clippy::too_many_arguments)]
pub fn build_storage_snapshots_prune_request(
    subject: ApprovalSubject,
    project_id: &str,
    caller_id: &str,
    volume_id: &str,
    keep_count: Option<u32>,
    max_age_secs: Option<u64>,
    snapshot_ids: &[String],
    allow_delete_all: bool,
    dry_run: bool,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    approval_window: Duration,
) -> StructuredApprovalRequest {
    let selectors_summary = {
        let mut parts = Vec::new();
        if let Some(k) = keep_count {
            parts.push(format!("keep_count={k}"));
        }
        if let Some(age) = max_age_secs {
            parts.push(format!("max_age_secs={age}"));
        }
        if !snapshot_ids.is_empty() {
            parts.push(format!(
                "snapshot_ids={} [{}]",
                snapshot_ids.len(),
                snapshot_ids.join(", ")
            ));
        }
        parts.push(format!("allow_delete_all={allow_delete_all}"));
        parts.push(format!("dry_run={dry_run}"));
        parts.join(", ")
    };
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::Custom("storage_snapshots_prune".to_string()),
        grant_scope: ApprovalGrantScope::OneShot,
        title: format!("Prune snapshots on volume {volume_id}"),
        summary: format!(
            "Caller {caller_id} (project {project_id}) requested snapshot prune on volume {volume_id} ({selectors_summary})"
        ),
        reason: reason.to_string(),
        expires_at: now + TimeDelta::seconds(approval_window.as_secs() as i64),
        subject,
        target: json!({
            "project_id": project_id,
            "volume_id": volume_id,
            "caller": caller_id,
            "keep_count": keep_count,
            "max_age_secs": max_age_secs,
            "snapshot_ids": snapshot_ids,
            "allow_delete_all": allow_delete_all,
            "dry_run": dry_run,
            "reason": reason,
        }),
        controls: Vec::new(),
    };
    finalize_request(req, explicit_approval_id)
}

/// Builds a `StructuredApprovalRequest` for running offline repair on a managed volume.
///
/// Binds `(project_id, volume_id, caller_id, dry_run, allow_zero_log, reason)` into `request_hash`
/// with `ApprovalGrantScope::OneShot`.
#[allow(clippy::too_many_arguments)]
pub fn build_storage_volume_repair_request(
    subject: ApprovalSubject,
    project_id: &str,
    caller_id: &str,
    volume_id: &str,
    dry_run: bool,
    allow_zero_log: bool,
    reason: &str,
    explicit_approval_id: Option<&str>,
    now: DateTime<Utc>,
    approval_window: Duration,
) -> StructuredApprovalRequest {
    let title = if allow_zero_log {
        format!("Repair volume {volume_id} (allow_zero_log=true)")
    } else {
        format!("Repair volume {volume_id}")
    };
    let req = StructuredApprovalRequest {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: String::new(),
        request_hash: String::new(),
        action: ApprovalActionKind::Custom("storage_volume_repair".to_string()),
        grant_scope: ApprovalGrantScope::OneShot,
        title,
        summary: format!(
            "Caller {caller_id} (project {project_id}) requested offline repair on volume {volume_id} (dry_run={dry_run}, allow_zero_log={allow_zero_log})"
        ),
        reason: reason.to_string(),
        expires_at: now + TimeDelta::seconds(approval_window.as_secs() as i64),
        subject,
        target: json!({
            "project_id": project_id,
            "volume_id": volume_id,
            "caller": caller_id,
            "dry_run": dry_run,
            "allow_zero_log": allow_zero_log,
            "reason": reason,
        }),
        controls: Vec::new(),
    };
    finalize_request(req, explicit_approval_id)
}

/// Converts granted duration seconds into whole minutes (rounding down; minimum 1 if `secs > 0`).
pub fn duration_secs_to_minutes_floor(secs: u64) -> u64 {
    if secs == 0 { 0 } else { (secs / 60).max(1) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_resource_core::cgroup::Pressure;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn snap(total_gib: u64, avail_gib: u64) -> HostMemorySnapshot {
        HostMemorySnapshot {
            total_bytes: total_gib * GIB,
            available_bytes: avail_gib * GIB,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
            psi_some: Pressure {
                avg10: 0.1,
                avg60: 0.2,
                avg300: 0.1,
                total: 0,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        }
    }

    #[test]
    fn clamp_memory_to_live_headroom_clamps_and_fails_closed() {
        // Host has 64 GiB total, 25% reserve = 16 GiB. Available = 20 GiB -> 4 GiB headroom delta.
        // Current limit = 8 GiB -> live cap = 12 GiB.
        let host = snap(64, 20);
        let res = clamp_memory_to_live_headroom(16 * GIB, 8 * GIB, 8 * GIB, Some(&host), 0.25)
            .expect("clamped grant");
        assert_eq!(res.granted_bytes, 16 * GIB);
        assert_eq!(res.applied_bytes, 12 * GIB);
        assert!(res.clamped);

        // When available RAM is already below 25% reserve, headroom delta is 0 -> 409 headroom_exhausted.
        let low = snap(64, 14);
        let err = clamp_memory_to_live_headroom(16 * GIB, 8 * GIB, 8 * GIB, Some(&low), 0.25)
            .unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "headroom_exhausted");

        // Missing or zero host telemetry fails closed with 503 host_telemetry_unavailable.
        let missing =
            clamp_memory_to_live_headroom(16 * GIB, 8 * GIB, 8 * GIB, None, 0.25).unwrap_err();
        assert_eq!(missing.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(missing.code, "host_telemetry_unavailable");

        let zero = snap(0, 0);
        let zero_err = clamp_memory_to_live_headroom(16 * GIB, 8 * GIB, 8 * GIB, Some(&zero), 0.25)
            .unwrap_err();
        assert_eq!(zero_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(zero_err.code, "host_telemetry_unavailable");
    }

    #[test]
    fn duration_floor_never_rounds_above_granted_minutes() {
        assert_eq!(duration_secs_to_minutes_floor(0), 0);
        assert_eq!(duration_secs_to_minutes_floor(30), 1);
        assert_eq!(duration_secs_to_minutes_floor(60), 1);
        assert_eq!(duration_secs_to_minutes_floor(119), 1);
        assert_eq!(duration_secs_to_minutes_floor(120), 2);
        assert_eq!(duration_secs_to_minutes_floor(959), 15);
    }

    #[test]
    fn builders_produce_deterministic_hashes_and_fresh_random_ids() {
        let caller = PodCaller {
            pod: "agent-1".into(),
            uid: "uid-1".into(),
            session: "sess-1".into(),
            node: "node-a".into(),
            thread: "t-1".into(),
            machine: "node-a".into(),
        };
        let now = Utc::now();
        let win = Duration::from_secs(600);

        let ssh_a = build_ssh_lease_request(
            &caller,
            "agents",
            vec!["t-1".into()],
            &["node-b".into(), "node-a".into()],
            30,
            60,
            "inspect",
            None,
            now,
            win,
        );
        let ssh_b = build_ssh_lease_request(
            &caller,
            "agents",
            vec!["t-1".into()],
            &["node-a".into(), "node-b".into()],
            30,
            60,
            "inspect",
            None,
            now,
            win,
        );
        assert_eq!(ssh_a.request_hash, ssh_b.request_hash);
        assert_ne!(ssh_a.approval_id, ssh_b.approval_id);
        assert!(ssh_a.approval_id.starts_with("appr-"));
        assert_eq!(ssh_a.controls.len(), 1);

        let exec_req = build_pod_exec_request(
            &caller,
            "agents",
            vec!["t-1".into()],
            "workloads",
            "app-0",
            "main",
            &["ls".into(), "-la".into()],
            45,
            "check",
            None,
            now,
            win,
        );
        assert_eq!(exec_req.action, ApprovalActionKind::PodExec);
        assert_eq!(exec_req.grant_scope, ApprovalGrantScope::OneShot);
        assert_eq!(exec_req.controls.len(), 1);
    }
}

use std::collections::HashMap;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};

use agent_resource_broker::common::ApiError;
use agent_resource_core::cpulimits::parse_cpu_quota_pct;
use agent_resource_core::dbus::SystemdUserApplier;
use agent_resource_core::memory_policy::{
    AutoRaiseDecision, AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy,
};
use agent_resource_core::units::{format_size, parse_size};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HostRaiseRequest {
    pub unit: String,
    #[serde(default)]
    pub memory_high: String,
    #[serde(default)]
    pub memory_max: String,
    #[serde(default)]
    pub cpu_quota: String,
    #[serde(default)]
    pub reason: String,
    /// When true, evaluate host memory pressure and grant automatically if the
    /// host is not under pressure; deny with 403 `auto_raise_denied` otherwise.
    #[serde(default)]
    pub auto: bool,
    /// Optional current `MemoryMax` of the unit, used to validate step bounds
    /// when `auto` is true.
    #[serde(default)]
    pub current_memory_max: String,
    /// Optional structured approval ID for retrying after owner approval.
    #[serde(rename = "approvalId", alias = "approval_id", default)]
    pub approval_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostRaiseResponse {
    pub unit: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub memory_high: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub memory_max: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cpu_quota: String,
    #[serde(rename = "softOverheadBytes", default)]
    pub soft_overhead_bytes: u64,
    #[serde(
        rename = "approvedBy",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub approved_by: String,
    #[serde(
        rename = "grantedBytes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub granted_bytes: Option<u64>,
    #[serde(
        rename = "appliedBytes",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    pub applied_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clamped: bool,
}

/// Maximum host CPU quota allowed (64 cores = 6400%).
pub const HOST_MAX_CPU_QUOTA_PCT: i64 = 6400;

/// Validates and plans a host systemd unit raise without invoking D-Bus.
///
/// Enforces a soft-overhead throttle buffer (`MemoryHigh < MemoryMax`) via
/// `soft_policy` and, when `req.auto` is true, gates the raise on real host
/// memory headroom and PSI via `auto_policy`.
///
/// `resolved_current_max` MUST come from the host's live systemd/cgroup state rather
/// than caller-supplied JSON.
pub fn plan_host_raise_with_current(
    req: &HostRaiseRequest,
    host: &HostMemorySnapshot,
    auto_policy: &AutoRaisePolicy,
    soft_policy: &SoftOverheadPolicy,
    resolved_current_max: u64,
) -> Result<(HashMap<String, String>, HostRaiseResponse), ApiError> {
    let unit = req.unit.trim();
    if unit.is_empty()
        || (!unit.ends_with(".scope") && !unit.ends_with(".service") && !unit.ends_with(".slice"))
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_unit",
            "unit must be a valid systemd .scope, .service, or .slice name",
        ));
    }

    let mut props: HashMap<String, String> = HashMap::new();

    let parsed_high = if !req.memory_high.trim().is_empty() {
        let parsed = parse_size(&req.memory_high).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_size",
                format!("invalid memory_high: {e}"),
            )
        })?;
        if parsed.raw() == u64::MAX {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_size",
                "memory_high must be finite",
            ));
        }
        Some(parsed.raw())
    } else {
        None
    };

    let parsed_max = if !req.memory_max.trim().is_empty() {
        let parsed = parse_size(&req.memory_max).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_size",
                format!("invalid memory_max: {e}"),
            )
        })?;
        if parsed.raw() == u64::MAX {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_size",
                "memory_max must be finite",
            ));
        }
        Some(parsed.raw())
    } else {
        None
    };

    let max_allowed = if parsed_high.is_some() || parsed_max.is_some() {
        if host.total_bytes == 0 {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "host_telemetry_unavailable",
                "live host memory telemetry is unavailable; refusing memory raise",
            ));
        }
        host.total_bytes.saturating_mul(3) / 4
    } else {
        0
    };

    if let Some(h) = parsed_high
        && h > max_allowed
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "limit_denied",
            format!("memory_high {} exceeds 75% host cap", format_size(h)),
        ));
    }
    if let Some(m) = parsed_max
        && m > max_allowed
    {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "limit_denied",
            format!("memory_max {} exceeds 75% host cap", format_size(m)),
        ));
    }

    let mut high_fmt = String::new();
    let mut max_fmt = String::new();
    let mut soft_overhead_bytes = 0u64;
    let mut planned_max: Option<u64> = None;

    if let Some(soft) = soft_policy.enforce_pair(parsed_high, parsed_max, max_allowed) {
        if soft.memory_max > max_allowed {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "limit_denied",
                format!(
                    "memory_max {} exceeds 75% host cap",
                    format_size(soft.memory_max)
                ),
            ));
        }
        if soft.memory_high > max_allowed {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "limit_denied",
                format!(
                    "memory_high {} exceeds 75% host cap",
                    format_size(soft.memory_high)
                ),
            ));
        }
        high_fmt = format_size(soft.memory_high);
        max_fmt = format_size(soft.memory_max);
        soft_overhead_bytes = soft.overhead_bytes;
        planned_max = Some(soft.memory_max);
        // Pass exact byte values to systemd so lossy human formatting never rounds limits up.
        props.insert("MemoryHigh".to_string(), soft.memory_high.to_string());
        props.insert("MemoryMax".to_string(), soft.memory_max.to_string());
    }

    let mut effective_cpu_quota = String::new();
    if !req.cpu_quota.trim().is_empty() {
        let pct = parse_cpu_quota_pct(&req.cpu_quota).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_cpu",
                format!("invalid cpu_quota: {e}"),
            )
        })?;
        let clamped_pct = pct.min(HOST_MAX_CPU_QUOTA_PCT);
        effective_cpu_quota = format!("{clamped_pct}%");
        props.insert("CPUQuota".to_string(), effective_cpu_quota.clone());
    }

    if props.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_raise",
            "specify at least one of memory_high, memory_max, or cpu_quota",
        ));
    }

    let approved_by = if req.auto {
        if !req.cpu_quota.trim().is_empty() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "auto_raise_denied",
                "automatic raise only supports memory limits; CPU raises require manual approval",
            ));
        }
        let target_max = planned_max.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "empty_raise",
                "automatic raise requires memory_high or memory_max",
            )
        })?;
        match auto_policy.evaluate(resolved_current_max, target_max, host) {
            AutoRaiseDecision::Granted { .. } => "auto".to_string(),
            AutoRaiseDecision::Denied { code, reason } => {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "auto_raise_denied",
                    format!("auto-raise denied [{code}]: {reason}"),
                ));
            }
        }
    } else {
        "owner".to_string()
    };

    Ok((
        props,
        HostRaiseResponse {
            unit: unit.to_string(),
            memory_high: high_fmt,
            memory_max: max_fmt,
            cpu_quota: effective_cpu_quota,
            soft_overhead_bytes,
            approved_by,
            granted_bytes: None,
            applied_bytes: None,
            clamped: false,
        },
    ))
}

/// Validates and plans a host systemd unit raise without invoking D-Bus, using `0` as the
/// fallback current memory limit when no live unit reader is provided.
pub fn plan_host_raise(
    req: &HostRaiseRequest,
    host: &HostMemorySnapshot,
    auto_policy: &AutoRaisePolicy,
    soft_policy: &SoftOverheadPolicy,
) -> Result<(HashMap<String, String>, HostRaiseResponse), ApiError> {
    plan_host_raise_with_current(req, host, auto_policy, soft_policy, 0)
}

/// Applies a validated memory/CPU raise on a systemd unit via the user D-Bus manager.
pub fn apply_host_raise(
    req: &HostRaiseRequest,
    host: &HostMemorySnapshot,
    resolved_current_max: u64,
) -> Result<HostRaiseResponse, ApiError> {
    let auto_policy = AutoRaisePolicy::from_env(|k| std::env::var(k).ok()).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bad_policy_config",
            format!("invalid auto-raise policy: {e}"),
        )
    })?;
    let soft_policy = SoftOverheadPolicy::from_env(|k| std::env::var(k).ok()).map_err(|e| {
        ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "bad_policy_config",
            format!("invalid soft-overhead policy: {e}"),
        )
    })?;
    let (props, resp) =
        plan_host_raise_with_current(req, host, &auto_policy, &soft_policy, resolved_current_max)?;

    let applier = SystemdUserApplier::from_env().ok_or_else(|| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "dbus_unavailable",
            "DBUS_SESSION_BUS_ADDRESS not configured",
        )
    })?;
    applier
        .set_unit_properties(req.unit.trim(), &props, true)
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "dbus_error", e))?;

    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_resource_core::cgroup::Pressure;

    const GIB: u64 = 1024 * 1024 * 1024;

    fn healthy_host() -> HostMemorySnapshot {
        HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 16 * GIB,
            swap_free_bytes: 15 * GIB,
            psi_some: Pressure {
                avg10: 0.2,
                avg60: 0.1,
                avg300: 0.0,
                total: 0,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        }
    }

    #[test]
    fn plan_host_raise_enforces_soft_overhead_pair() {
        let host = healthy_host();
        let req = HostRaiseRequest {
            unit: "agent-build.scope".into(),
            memory_max: "10G".into(),
            ..Default::default()
        };
        let (props, resp) = plan_host_raise(
            &req,
            &host,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
        )
        .unwrap();
        assert_eq!(props.get("MemoryMax").unwrap(), &(10 * GIB).to_string());
        assert_eq!(props.get("MemoryHigh").unwrap(), &(8 * GIB).to_string());
        assert_eq!(resp.soft_overhead_bytes, 2 * GIB);
        assert_eq!(resp.approved_by, "owner");

        // Tightens MemoryHigh when caller sets MemoryHigh == MemoryMax.
        let equal_req = HostRaiseRequest {
            unit: "agent-build.scope".into(),
            memory_high: "10G".into(),
            memory_max: "10G".into(),
            ..Default::default()
        };
        let (props2, resp2) = plan_host_raise(
            &equal_req,
            &host,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
        )
        .unwrap();
        assert_eq!(props2.get("MemoryHigh").unwrap(), &(8 * GIB).to_string());
        assert_eq!(props2.get("MemoryMax").unwrap(), &(10 * GIB).to_string());
        assert_eq!(resp2.soft_overhead_bytes, 2 * GIB);
    }

    #[test]
    fn plan_host_raise_auto_grants_on_low_pressure_and_denies_on_high_pressure() {
        let healthy = healthy_host();
        let req = HostRaiseRequest {
            unit: "agent-build.scope".into(),
            memory_max: "16G".into(),
            auto: true,
            ..Default::default()
        };
        let (_, resp) = plan_host_raise_with_current(
            &req,
            &healthy,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
            12 * GIB,
        )
        .unwrap();
        assert_eq!(resp.approved_by, "auto");
        assert!(resp.soft_overhead_bytes > 0);

        let pressured = HostMemorySnapshot {
            available_bytes: 12 * GIB, // < 25% of 64 GiB
            ..healthy
        };
        let err = plan_host_raise_with_current(
            &req,
            &pressured,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
            12 * GIB,
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "auto_raise_denied");
    }

    #[test]
    fn plan_host_raise_fails_closed_on_missing_host_telemetry() {
        let empty = HostMemorySnapshot::default();
        let req = HostRaiseRequest {
            unit: "agent-build.scope".into(),
            memory_max: "16G".into(),
            ..Default::default()
        };
        let err = plan_host_raise_with_current(
            &req,
            &empty,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
            8 * GIB,
        )
        .unwrap_err();
        assert_eq!(err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(err.code, "host_telemetry_unavailable");
    }

    #[test]
    fn plan_host_raise_passes_exact_bytes_without_rounding_up() {
        let host = healthy_host();
        // 10 GiB + 512 MiB + 12345 bytes (lossy under format_size).
        let exact = 10 * GIB + 512 * 1024 * 1024 + 12345;
        let req = HostRaiseRequest {
            unit: "agent-build.scope".into(),
            memory_max: exact.to_string(),
            ..Default::default()
        };
        let (props, _) = plan_host_raise_with_current(
            &req,
            &host,
            &AutoRaisePolicy::default(),
            &SoftOverheadPolicy::default(),
            8 * GIB,
        )
        .unwrap();
        assert_eq!(props.get("MemoryMax").unwrap(), &exact.to_string());
    }
}

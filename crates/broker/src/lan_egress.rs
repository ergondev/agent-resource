use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use regex::Regex;
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use agent_resource_core::approval::{Answer, Policy, newest};
use agent_resource_core::kube::KubeApi;

use crate::common::{ApiError, MAX_REASON, is_valid_request_id};
use crate::ledger::label_value;

pub const LAN_EGRESS_DEFAULT_MINUTES: i64 = 30;
pub const LAN_EGRESS_MAX_MINUTES: i64 = 120;
pub const LAN_EGRESS_MAX_PORTS: usize = 8;
pub const LAN_EGRESS_SWEEP_PERIOD: Duration = Duration::from_secs(30);

pub const DEFAULT_RESOURCE_PREFIX: &str = "agent-resource.ergon.dev/";
pub const DEFAULT_AGENTS_PREFIX: &str = "agents.ergon.dev/";

pub const MANAGED_BY_LABEL: &str = "app.kubernetes.io/managed-by";
pub const MANAGED_BY_VALUE: &str = "agent-resource";
pub const GRANT_KIND_LABEL: &str = "agent-resource.ergon.dev/grant-kind";
pub const GRANT_KIND_VALUE: &str = "lan-egress";
pub const POD_LABEL: &str = "agent-resource.ergon.dev/pod";
pub const POD_UID_LABEL: &str = "agent-resource.ergon.dev/pod-uid";
pub const SESSION_LABEL: &str = "agents.ergon.dev/session";
pub const APP_NAME_LABEL: &str = "app.kubernetes.io/name";

pub const ANN_EXPIRES_AT: &str = "agent-resource.ergon.dev/expires-at";
pub const ANN_GRANTED_AT: &str = "agent-resource.ergon.dev/granted-at";
pub const ANN_TARGET_IP: &str = "agent-resource.ergon.dev/target-ip";
pub const ANN_PORTS: &str = "agent-resource.ergon.dev/ports";
pub const ANN_POD_NAME: &str = "agent-resource.ergon.dev/pod-name";
pub const ANN_POD_UID: &str = "agent-resource.ergon.dev/pod-uid";
pub const ANN_SESSION: &str = "agent-resource.ergon.dev/session";
pub const ANN_REASON: &str = "agent-resource.ergon.dev/reason";
pub const ANN_APPROVAL_ID: &str = "agent-resource.ergon.dev/approval-id";

/// Configurable Kubernetes label and annotation keys used for LAN egress NetworkPolicies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanEgressLabels {
    pub grant_kind_label: String,
    pub pod_label: String,
    pub pod_uid_label: String,
    pub session_label: String,
    pub ann_expires_at: String,
    pub ann_granted_at: String,
    pub ann_target_ip: String,
    pub ann_ports: String,
    pub ann_pod_name: String,
    pub ann_pod_uid: String,
    pub ann_session: String,
    pub ann_reason: String,
    pub ann_approval_id: String,
}

impl Default for LanEgressLabels {
    fn default() -> Self {
        Self::from_prefixes(DEFAULT_RESOURCE_PREFIX, DEFAULT_AGENTS_PREFIX)
    }
}

impl LanEgressLabels {
    pub fn from_prefixes(resource_prefix: &str, agents_prefix: &str) -> Self {
        let rp = normalize_prefix(resource_prefix, DEFAULT_RESOURCE_PREFIX);
        let ap = normalize_prefix(agents_prefix, DEFAULT_AGENTS_PREFIX);
        Self {
            grant_kind_label: format!("{rp}grant-kind"),
            pod_label: format!("{rp}pod"),
            pod_uid_label: format!("{rp}pod-uid"),
            session_label: format!("{ap}session"),
            ann_expires_at: format!("{rp}expires-at"),
            ann_granted_at: format!("{rp}granted-at"),
            ann_target_ip: format!("{rp}target-ip"),
            ann_ports: format!("{rp}ports"),
            ann_pod_name: format!("{rp}pod-name"),
            ann_pod_uid: format!("{rp}pod-uid"),
            ann_session: format!("{rp}session"),
            ann_reason: format!("{rp}reason"),
            ann_approval_id: format!("{rp}approval-id"),
        }
    }
}

fn normalize_prefix(raw: &str, default: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        default.to_string()
    } else if trimmed.ends_with('/') {
        trimmed.to_string()
    } else {
        format!("{trimmed}/")
    }
}

static LAN_EGRESS_ALLOW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*allow\s+(?:lan\s+)?egress\s+(?:to\s+)?(\d{1,3}(?:\.\d{1,3}){3}):(\d+(?:,\d+)*)\s*(?:\(\s*(\d+)\s*(?:m|min|mins|minutes?)\s*\)|for\s+(\d+)\s*(?:m|min|mins|minutes?))\s*$",
    )
    .expect("valid lan egress allow regex")
});

/// IPv4 CIDR block (`a.b.c.d/prefix`), stored with canonical masked network bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Cidr {
    network: u32,
    prefix: u8,
}

impl Ipv4Cidr {
    pub const fn new(ip: Ipv4Addr, prefix: u8) -> Self {
        let mask = prefix_mask(prefix);
        Self {
            network: u32::from_be_bytes(ip.octets()) & mask,
            prefix,
        }
    }

    /// Parses either `a.b.c.d/prefix` or bare `a.b.c.d` (treated as `/32`).
    pub fn parse_ip_or_cidr(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("empty IP/CIDR entry".into());
        }
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let ip: Ipv4Addr = ip_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid IPv4 address in CIDR {s:?}"))?;
            let prefix: u8 = prefix_part
                .trim()
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in {s:?}"))?;
            if prefix > 32 {
                return Err(format!("CIDR prefix out of range (0..=32) in {s:?}"));
            }
            Ok(Self::new(ip, prefix))
        } else {
            let ip: Ipv4Addr = s
                .parse()
                .map_err(|_| format!("invalid IPv4 address {s:?}"))?;
            Ok(Self::new(ip, 32))
        }
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = prefix_mask(self.prefix);
        (u32::from_be_bytes(ip.octets()) & mask) == self.network
    }

    pub fn is_network_or_broadcast(&self, ip: Ipv4Addr) -> bool {
        if self.prefix >= 31 {
            return false;
        }
        let bits = u32::from_be_bytes(ip.octets());
        let host_mask = !prefix_mask(self.prefix);
        bits == self.network || bits == (self.network | host_mask)
    }

    pub fn canonical_string(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
}

const fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    }
}

/// Hardcoded always-denied IPv4 ranges that must never be reachable via LAN egress grants,
/// regardless of chart configuration.
fn always_denied_reason(ip: Ipv4Addr) -> Option<&'static str> {
    const CHECKS: &[(Ipv4Cidr, &str)] = &[
        (Ipv4Cidr::new(Ipv4Addr::new(0, 0, 0, 0), 8), "unspecified"),
        (Ipv4Cidr::new(Ipv4Addr::new(127, 0, 0, 0), 8), "loopback"),
        (
            Ipv4Cidr::new(Ipv4Addr::new(169, 254, 0, 0), 16),
            "link-local",
        ),
        (
            Ipv4Cidr::new(Ipv4Addr::new(10, 42, 0, 0), 16),
            "cluster pod CIDR",
        ),
        (
            Ipv4Cidr::new(Ipv4Addr::new(10, 43, 0, 0), 16),
            "cluster service CIDR",
        ),
        (
            Ipv4Cidr::new(Ipv4Addr::new(100, 64, 0, 0), 10),
            "CGNAT / shared address space (RFC 6598)",
        ),
        (Ipv4Cidr::new(Ipv4Addr::new(224, 0, 0, 0), 4), "multicast"),
        (
            Ipv4Cidr::new(Ipv4Addr::new(240, 0, 0, 0), 4),
            "reserved / broadcast",
        ),
    ];
    for (cidr, why) in CHECKS {
        if cidr.contains(ip) {
            return Some(why);
        }
    }
    if !is_rfc1918(ip) {
        return Some("public or non-RFC1918 address");
    }
    None
}

fn is_rfc1918(ip: Ipv4Addr) -> bool {
    const RFC1918: &[Ipv4Cidr] = &[
        Ipv4Cidr::new(Ipv4Addr::new(10, 0, 0, 0), 8),
        Ipv4Cidr::new(Ipv4Addr::new(172, 16, 0, 0), 12),
        Ipv4Cidr::new(Ipv4Addr::new(192, 168, 0, 0), 16),
    ];
    RFC1918.iter().any(|c| c.contains(ip))
}

/// Parses a comma-separated list of IPv4 addresses or CIDRs.
pub fn parse_cidr_list(raw: &str) -> Result<Vec<Ipv4Cidr>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        out.push(Ipv4Cidr::parse_ip_or_cidr(trimmed)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanEgressConfig {
    pub allowed_cidrs: Vec<Ipv4Cidr>,
    pub denied_cidrs: Vec<Ipv4Cidr>,
}

impl LanEgressConfig {
    /// Checks whether `ip` is permitted as a dynamic LAN egress target.
    pub fn check_ip(&self, ip: Ipv4Addr) -> Result<(), ApiError> {
        if let Some(why) = always_denied_reason(ip) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "ip_denied",
                format!("LAN egress to {ip} is denied ({why})"),
            ));
        }
        for denied in &self.denied_cidrs {
            if denied.contains(ip) {
                return Err(ApiError::new(
                    StatusCode::FORBIDDEN,
                    "ip_denied",
                    format!(
                        "LAN egress to {ip} is denied by policy ({})",
                        denied.canonical_string()
                    ),
                ));
            }
        }
        if self.allowed_cidrs.is_empty() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "ip_not_allowed",
                "no allowed LAN CIDRs are configured on this broker",
            ));
        }
        let Some(matched) = self.allowed_cidrs.iter().find(|c| c.contains(ip)) else {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "ip_not_allowed",
                format!(
                    "IP {ip} is outside allowed LAN CIDRs ({})",
                    self.allowed_cidr_strings().join(", ")
                ),
            ));
        };
        if matched.is_network_or_broadcast(ip) {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "ip_denied",
                format!(
                    "LAN egress to subnet network/broadcast address {ip} ({}) is denied",
                    matched.canonical_string()
                ),
            ));
        }
        Ok(())
    }

    pub fn allowed_cidr_strings(&self) -> Vec<String> {
        self.allowed_cidrs
            .iter()
            .map(Ipv4Cidr::canonical_string)
            .collect()
    }

    pub fn denied_cidr_strings(&self) -> Vec<String> {
        self.denied_cidrs
            .iter()
            .map(Ipv4Cidr::canonical_string)
            .collect()
    }
}

/// Request payload for `POST /egress/grant`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LanEgressGrantRequest {
    pub ip: String,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub minutes: i64,
    #[serde(default)]
    pub reason: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "approvalId", alias = "approval_id", default)]
    pub approval_id: String,
}

/// Validated, canonicalized LAN egress grant parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedLanEgressRequest {
    pub ip: Ipv4Addr,
    pub ports: Vec<u16>,
    pub minutes: i64,
    pub reason: String,
    pub request_id: String,
}

impl LanEgressGrantRequest {
    pub fn validate(&self, cfg: &LanEgressConfig) -> Result<ValidatedLanEgressRequest, ApiError> {
        let ip_str = self.ip.trim();
        let ip: Ipv4Addr = ip_str.parse().map_err(|_| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_ip",
                format!("ip must be a single valid IPv4 address, got {ip_str:?}"),
            )
        })?;
        cfg.check_ip(ip)?;

        if self.ports.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_ports",
                "ports must contain between 1 and 8 TCP ports in 1..=65535",
            ));
        }
        let mut unique = BTreeSet::new();
        for &p in &self.ports {
            if p == 0 {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_ports",
                    "TCP port 0 is not allowed; ports must be in 1..=65535",
                ));
            }
            unique.insert(p);
        }
        if unique.len() > LAN_EGRESS_MAX_PORTS {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_ports",
                format!("at most {LAN_EGRESS_MAX_PORTS} distinct TCP ports per grant"),
            ));
        }
        let ports: Vec<u16> = unique.into_iter().collect();

        let minutes = if self.minutes == 0 {
            LAN_EGRESS_DEFAULT_MINUTES
        } else if self.minutes < 0 || self.minutes > LAN_EGRESS_MAX_MINUTES {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_minutes",
                format!("minutes must be between 1 and {LAN_EGRESS_MAX_MINUTES}"),
            ));
        } else {
            self.minutes
        };

        let reason = self.reason.trim().to_string();
        if reason.is_empty() || reason.len() > MAX_REASON {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_reason",
                format!("reason is required and must be at most {MAX_REASON} bytes"),
            ));
        }

        if !self.request_id.is_empty() && !is_valid_request_id(&self.request_id) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request_id",
                "requestId must be 8-64 characters of [A-Za-z0-9._-]",
            ));
        }

        Ok(ValidatedLanEgressRequest {
            ip,
            ports,
            minutes,
            reason,
            request_id: self.request_id.clone(),
        })
    }
}

/// Request payload for `POST /egress/revoke`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LanEgressRevokeRequest {
    #[serde(default)]
    pub ip: String,
}

/// Formats sorted TCP ports as a comma-separated list (e.g. `5555,8008`).
pub fn format_ports(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Canonical owner approval option text: `Allow egress <ip>:<ports> (<minutes>m)`.
pub fn lan_egress_option(ip: Ipv4Addr, ports: &[u16], minutes: i64) -> String {
    format!("Allow egress {ip}:{} ({minutes}m)", format_ports(ports))
}

fn parse_allow_label(label: &str) -> Option<(Ipv4Addr, BTreeSet<u16>, i64)> {
    let caps = LAN_EGRESS_ALLOW_RE.captures(label)?;
    let ip: Ipv4Addr = caps[1].parse().ok()?;
    let mut ports = BTreeSet::new();
    for part in caps[2].split(',') {
        let p: u16 = part.parse().ok()?;
        if p == 0 {
            return None;
        }
        ports.insert(p);
    }
    if ports.is_empty() || ports.len() > LAN_EGRESS_MAX_PORTS {
        return None;
    }
    let mins_str = caps.get(3).or_else(|| caps.get(4)).map(|m| m.as_str())?;
    let mins: i64 = mins_str.parse().ok()?;
    if mins <= 0 || mins > LAN_EGRESS_MAX_MINUTES {
        return None;
    }
    Some((ip, ports, mins))
}

/// Checks whether `answers` contains a fresh, unused owner approval covering `(ip, ports, minutes)`
/// for `session`.
#[allow(clippy::too_many_arguments)]
pub fn lan_egress_approved<'a>(
    answers: &'a [Answer],
    ip: Ipv4Addr,
    ports: &[u16],
    minutes: i64,
    session: &str,
    used: &'a HashSet<String>,
    now: DateTime<Utc>,
    window: Duration,
) -> Result<&'a Answer, String> {
    let want = lan_egress_option(ip, ports, minutes);
    let allow = |label: &str| parse_allow_label(label).is_some();
    let cover = |label: &str| -> Result<(), String> {
        let Some((approved_ip, approved_ports, approved_mins)) = parse_allow_label(label) else {
            return Err(format!("the answer {label:?} allows no LAN egress grant"));
        };
        if approved_ip != ip {
            return Err(format!(
                "the user allowed {label:?}, which is for {approved_ip} not {ip}"
            ));
        }
        let missing: Vec<String> = ports
            .iter()
            .filter(|p| !approved_ports.contains(p))
            .map(u16::to_string)
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "the user allowed {label:?}, which does not cover port(s) {}",
                missing.join(",")
            ));
        }
        if approved_mins < minutes {
            return Err(format!(
                "the user allowed {label:?} ({approved_mins}m), which is shorter than requested {minutes}m"
            ));
        }
        Ok(())
    };
    let policy = Policy {
        now: Some(now),
        window: Some(window),
        session,
        allow: &allow,
        used,
        cover: Some(&cover),
        want: &want,
    };
    newest(answers, &policy)
}

/// Deterministic DNS-1123 NetworkPolicy name (`agent-egress-grant-<short-pod>-<hash>`, max 63 chars).
pub fn grant_policy_name(pod: &str, pod_uid: &str, ip: Ipv4Addr) -> String {
    let mut short: String = pod
        .chars()
        .map(|c| {
            let lower = c.to_ascii_lowercase();
            if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' {
                lower
            } else {
                '-'
            }
        })
        .collect();
    while short.contains("--") {
        short = short.replace("--", "-");
    }
    let short = short.trim_matches('-');
    let short = if short.len() > 32 {
        short[..32].trim_end_matches('-')
    } else {
        short
    };
    let short = if short.is_empty() { "pod" } else { short };

    let mut hasher = Sha256::new();
    hasher.update(pod.as_bytes());
    hasher.update(b"\0");
    hasher.update(pod_uid.as_bytes());
    hasher.update(b"\0");
    hasher.update(ip.to_string().as_bytes());
    let hash = &hex::encode(hasher.finalize())[..10];
    format!("agent-egress-grant-{short}-{hash}")
}

/// Summary of an active LAN egress grant returned by `/egress/grant`, `/egress/status`, `/egress/revoke`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanEgressGrant {
    pub name: String,
    pub ip: String,
    pub ports: Vec<u16>,
    #[serde(rename = "grantedAt")]
    pub granted_at: DateTime<Utc>,
    #[serde(rename = "expiresAt")]
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval: String,
}

/// Builds the Kubernetes `NetworkPolicy` JSON document selecting ONLY the requesting pod's unique
/// session label and allowing TCP egress ONLY to `<ip>/32` on the approved ports.
#[allow(clippy::too_many_arguments)]
pub fn build_egress_network_policy(
    namespace: &str,
    pod: &str,
    pod_uid: &str,
    session_label: &str,
    ip: Ipv4Addr,
    ports: &[u16],
    reason: &str,
    approval_id: &str,
    granted_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
) -> serde_json::Value {
    build_egress_network_policy_with_labels(
        namespace,
        pod,
        pod_uid,
        session_label,
        ip,
        ports,
        reason,
        approval_id,
        granted_at,
        expires_at,
        &LanEgressLabels::default(),
    )
}

/// Builds the Kubernetes `NetworkPolicy` JSON document using custom label and annotation keys.
#[allow(clippy::too_many_arguments)]
pub fn build_egress_network_policy_with_labels(
    namespace: &str,
    pod: &str,
    pod_uid: &str,
    session_label: &str,
    ip: Ipv4Addr,
    ports: &[u16],
    reason: &str,
    approval_id: &str,
    granted_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    labels: &LanEgressLabels,
) -> serde_json::Value {
    let name = grant_policy_name(pod, pod_uid, ip);
    let port_rules: Vec<serde_json::Value> = ports
        .iter()
        .map(|&p| serde_json::json!({ "protocol": "TCP", "port": p }))
        .collect();
    let mut meta_labels = serde_json::Map::new();
    meta_labels.insert(MANAGED_BY_LABEL.into(), MANAGED_BY_VALUE.into());
    meta_labels.insert(labels.grant_kind_label.clone(), GRANT_KIND_VALUE.into());
    meta_labels.insert(labels.pod_label.clone(), label_value(pod).into());
    meta_labels.insert(labels.pod_uid_label.clone(), label_value(pod_uid).into());

    let mut meta_annotations = serde_json::Map::new();
    meta_annotations.insert(
        labels.ann_expires_at.clone(),
        expires_at.to_rfc3339().into(),
    );
    meta_annotations.insert(
        labels.ann_granted_at.clone(),
        granted_at.to_rfc3339().into(),
    );
    meta_annotations.insert(labels.ann_target_ip.clone(), ip.to_string().into());
    meta_annotations.insert(labels.ann_ports.clone(), format_ports(ports).into());
    meta_annotations.insert(labels.ann_pod_name.clone(), pod.into());
    meta_annotations.insert(labels.ann_pod_uid.clone(), pod_uid.into());
    meta_annotations.insert(labels.ann_session.clone(), session_label.into());
    meta_annotations.insert(labels.ann_reason.clone(), reason.into());
    meta_annotations.insert(labels.ann_approval_id.clone(), approval_id.into());

    let mut match_labels = serde_json::Map::new();
    match_labels.insert(APP_NAME_LABEL.into(), "agent".into());
    match_labels.insert(labels.session_label.clone(), session_label.into());

    serde_json::json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": meta_labels,
            "annotations": meta_annotations,
        },
        "spec": {
            "podSelector": {
                "matchLabels": match_labels,
            },
            "policyTypes": ["Egress"],
            "egress": [
                {
                    "to": [
                        { "ipBlock": { "cidr": format!("{ip}/32") } }
                    ],
                    "ports": port_rules
                }
            ]
        }
    })
}

#[derive(Debug, Deserialize)]
struct NetworkPolicyListWire {
    #[serde(default)]
    items: Vec<NetworkPolicyItemWire>,
}

#[derive(Debug, Deserialize)]
struct NetworkPolicyItemWire {
    metadata: NetworkPolicyMetaWire,
}

#[derive(Debug, Default, Deserialize)]
struct NetworkPolicyMetaWire {
    #[serde(default)]
    name: String,
    #[serde(default)]
    annotations: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct PodListWire {
    #[serde(default)]
    items: Vec<PodItemWire>,
}

#[derive(Debug, Deserialize)]
struct PodItemWire {
    metadata: PodMetaWire,
    #[serde(default)]
    status: PodStatusWire,
}

#[derive(Debug, Default, Deserialize)]
struct PodMetaWire {
    #[serde(default)]
    name: String,
    #[serde(default)]
    uid: String,
}

#[derive(Debug, Default, Deserialize)]
struct PodStatusWire {
    #[serde(default)]
    phase: String,
}

fn parse_grant_from_meta(
    meta: &NetworkPolicyMetaWire,
    labels: &LanEgressLabels,
) -> Option<LanEgressGrant> {
    let ip = meta
        .annotations
        .get(&labels.ann_target_ip)?
        .trim()
        .to_string();
    if ip.parse::<Ipv4Addr>().is_err() {
        return None;
    }
    let ports: Vec<u16> = meta
        .annotations
        .get(&labels.ann_ports)
        .map(|raw| {
            raw.split(',')
                .filter_map(|p| p.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
                .collect()
        })
        .unwrap_or_default();
    let expires_at = meta
        .annotations
        .get(&labels.ann_expires_at)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))?;
    let granted_at = meta
        .annotations
        .get(&labels.ann_granted_at)
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(expires_at);
    Some(LanEgressGrant {
        name: meta.name.clone(),
        ip,
        ports,
        granted_at,
        expires_at,
        reason: meta
            .annotations
            .get(&labels.ann_reason)
            .cloned()
            .unwrap_or_default(),
        approval: meta
            .annotations
            .get(&labels.ann_approval_id)
            .cloned()
            .unwrap_or_default(),
    })
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Default)]
struct LanEgressMetrics {
    requests: HashMap<String, u64>,
    swept: HashMap<String, u64>,
    sweep_errors: u64,
    active_grants: usize,
}

/// Manages per-pod temporary LAN egress NetworkPolicies, metrics, and expiry/orphan cleanup.
pub struct LanEgressBroker {
    pub api: Arc<KubeApi>,
    pub namespace: String,
    pub config: LanEgressConfig,
    pub labels: LanEgressLabels,
    metrics: Mutex<LanEgressMetrics>,
}

impl LanEgressBroker {
    pub fn new(api: Arc<KubeApi>, namespace: impl Into<String>, config: LanEgressConfig) -> Self {
        Self {
            api,
            namespace: namespace.into(),
            config,
            labels: LanEgressLabels::default(),
            metrics: Mutex::new(LanEgressMetrics::default()),
        }
    }

    pub fn with_labels(mut self, labels: LanEgressLabels) -> Self {
        self.labels = labels;
        self
    }

    pub async fn record_request(&self, result: &str) {
        let mut m = self.metrics.lock().await;
        *m.requests.entry(result.to_string()).or_insert(0) += 1;
    }

    fn collection_path(&self) -> String {
        format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies",
            url_encode_component(&self.namespace)
        )
    }

    fn item_path(&self, name: &str) -> String {
        format!(
            "/apis/networking.k8s.io/v1/namespaces/{}/networkpolicies/{}",
            url_encode_component(&self.namespace),
            url_encode_component(name)
        )
    }

    fn managed_selector(&self) -> String {
        format!(
            "{MANAGED_BY_LABEL}={MANAGED_BY_VALUE},{}={GRANT_KIND_VALUE}",
            self.labels.grant_kind_label
        )
    }

    /// Creates or updates the NetworkPolicy for a pod's LAN egress grant.
    #[allow(clippy::too_many_arguments)]
    pub async fn upsert_grant(
        &self,
        pod: &str,
        pod_uid: &str,
        session_label: &str,
        ip: Ipv4Addr,
        ports: &[u16],
        reason: &str,
        approval_id: &str,
        granted_at: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<LanEgressGrant, ApiError> {
        let policy = build_egress_network_policy_with_labels(
            &self.namespace,
            pod,
            pod_uid,
            session_label,
            ip,
            ports,
            reason,
            approval_id,
            granted_at,
            expires_at,
            &self.labels,
        );
        let name = grant_policy_name(pod, pod_uid, ip);
        match self
            .api
            .do_empty(
                Method::POST,
                &self.collection_path(),
                Some("application/json"),
                Some(&policy),
                Some(Duration::from_secs(10)),
            )
            .await
        {
            Ok(()) => {}
            Err(e) if e.is_status(409) => {
                // Re-granting the same IP on the same pod: merge-patch labels, annotations, and spec.
                self.api
                    .do_empty(
                        Method::PATCH,
                        &self.item_path(&name),
                        Some("application/merge-patch+json"),
                        Some(&policy),
                        Some(Duration::from_secs(10)),
                    )
                    .await
                    .map_err(|pe| {
                        ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            "k8s_error",
                            format!("cannot update LAN egress NetworkPolicy {name}: {pe}"),
                        )
                    })?;
            }
            Err(e) => {
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "k8s_error",
                    format!("cannot create LAN egress NetworkPolicy {name}: {e}"),
                ));
            }
        }
        Ok(LanEgressGrant {
            name,
            ip: ip.to_string(),
            ports: ports.to_vec(),
            granted_at,
            expires_at,
            reason: reason.to_string(),
            approval: approval_id.to_string(),
        })
    }

    async fn list_managed(
        &self,
        extra_selector: Option<&str>,
    ) -> Result<Vec<NetworkPolicyItemWire>, ApiError> {
        let selector = match extra_selector {
            Some(extra) if !extra.is_empty() => format!("{},{extra}", self.managed_selector()),
            _ => self.managed_selector(),
        };
        let path = format!(
            "{}?labelSelector={}",
            self.collection_path(),
            url_encode_component(&selector)
        );
        let list: NetworkPolicyListWire = self
            .api
            .do_json::<(), NetworkPolicyListWire>(
                Method::GET,
                &path,
                None,
                None,
                Some(Duration::from_secs(10)),
            )
            .await
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "k8s_error",
                    format!("cannot list LAN egress NetworkPolicies: {e}"),
                )
            })?;
        Ok(list.items)
    }

    /// Lists active (non-expired) grants belonging to the calling pod.
    pub async fn list_for_pod(
        &self,
        pod: &str,
        pod_uid: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<LanEgressGrant>, ApiError> {
        let extra = format!("{}={}", self.labels.pod_label, label_value(pod));
        let items = self.list_managed(Some(&extra)).await?;
        let mut grants = Vec::new();
        for item in items {
            let meta_pod = item
                .metadata
                .annotations
                .get(&self.labels.ann_pod_name)
                .map(String::as_str);
            let meta_uid = item
                .metadata
                .annotations
                .get(&self.labels.ann_pod_uid)
                .map(String::as_str);
            if meta_pod != Some(pod) || meta_uid != Some(pod_uid) {
                continue;
            }
            if let Some(g) = parse_grant_from_meta(&item.metadata, &self.labels)
                && g.expires_at > now
            {
                grants.push(g);
            }
        }
        grants.sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.name.cmp(&b.name)));
        Ok(grants)
    }

    /// Deletes matching grants belonging to the calling pod (`ip = None` revokes all).
    /// Returns `(revoked, remaining)`.
    pub async fn revoke_for_pod(
        &self,
        pod: &str,
        pod_uid: &str,
        ip_filter: Option<Ipv4Addr>,
        now: DateTime<Utc>,
    ) -> Result<(Vec<LanEgressGrant>, Vec<LanEgressGrant>), ApiError> {
        let extra = format!("{}={}", self.labels.pod_label, label_value(pod));
        let items = self.list_managed(Some(&extra)).await?;
        let mut revoked = Vec::new();
        let mut remaining = Vec::new();
        for item in items {
            let meta_pod = item
                .metadata
                .annotations
                .get(&self.labels.ann_pod_name)
                .map(String::as_str);
            let meta_uid = item
                .metadata
                .annotations
                .get(&self.labels.ann_pod_uid)
                .map(String::as_str);
            if meta_pod != Some(pod) || meta_uid != Some(pod_uid) {
                continue;
            }
            let grant = parse_grant_from_meta(&item.metadata, &self.labels);
            let matches_ip = match (ip_filter, grant.as_ref()) {
                (None, _) => true,
                (Some(want), Some(g)) => g.ip == want.to_string(),
                (Some(_), None) => false,
            };
            if matches_ip {
                match self
                    .api
                    .do_empty::<()>(
                        Method::DELETE,
                        &self.item_path(&item.metadata.name),
                        None,
                        None,
                        Some(Duration::from_secs(10)),
                    )
                    .await
                {
                    Ok(()) => {}
                    Err(e) if e.is_status(404) => {}
                    Err(e) => {
                        return Err(ApiError::new(
                            StatusCode::BAD_GATEWAY,
                            "k8s_error",
                            format!(
                                "cannot delete LAN egress NetworkPolicy {}: {e}",
                                item.metadata.name
                            ),
                        ));
                    }
                }
                if let Some(g) = grant {
                    revoked.push(g);
                }
            } else if let Some(g) = grant
                && g.expires_at > now
            {
                remaining.push(g);
            }
        }
        revoked.sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.name.cmp(&b.name)));
        remaining.sort_by(|a, b| a.ip.cmp(&b.ip).then_with(|| a.name.cmp(&b.name)));
        Ok((revoked, remaining))
    }

    /// Sweeps expired `agent-egress-grant-*` NetworkPolicies and grants whose owning pod no longer
    /// exists (or has terminated). Updates active grant gauge and sweep counters.
    ///
    /// Returns `(deleted, errors)` so callers (such as the periodic expiry reaper) can count
    /// failed NetworkPolicy deletions and pod-list failures in their own error metrics.
    pub async fn sweep_report(&self, now: DateTime<Utc>) -> Result<(usize, usize), String> {
        let items = match self.list_managed(None).await {
            Ok(items) => items,
            Err(e) => {
                let mut m = self.metrics.lock().await;
                m.sweep_errors += 1;
                return Err(format!("list managed networkpolicies: {e}"));
            }
        };

        let mut errors = 0usize;
        let mut deleted = 0usize;
        let mut non_expired = Vec::new();

        // Phase 1: Delete expired NetworkPolicies immediately before listing pods so a slow
        // pod-list call can never delay or defeat revoking expired LAN egress grants.
        for item in items {
            let expired = item
                .metadata
                .annotations
                .get(&self.labels.ann_expires_at)
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|dt| dt.with_timezone(&Utc) <= now)
                .unwrap_or(true);
            if expired {
                match self
                    .api
                    .do_empty::<()>(
                        Method::DELETE,
                        &self.item_path(&item.metadata.name),
                        None,
                        None,
                        Some(Duration::from_secs(10)),
                    )
                    .await
                {
                    Ok(()) => {
                        deleted += 1;
                        let mut m = self.metrics.lock().await;
                        *m.swept.entry("expired".to_string()).or_insert(0) += 1;
                    }
                    Err(e) if e.is_status(404) => {}
                    Err(_) => {
                        errors += 1;
                        let mut m = self.metrics.lock().await;
                        m.sweep_errors += 1;
                    }
                }
            } else {
                non_expired.push(item);
            }
        }

        // Phase 2: List live non-terminal pods in the configured namespace to detect orphaned
        // non-expired grants. Skip the pod list when there are no remaining non-expired grants.
        let mut active = 0usize;
        if !non_expired.is_empty() {
            let pods_path = format!(
                "/api/v1/namespaces/{}/pods",
                url_encode_component(&self.namespace)
            );
            let live_pods: Option<HashMap<String, String>> = match self
                .api
                .do_json::<(), PodListWire>(
                    Method::GET,
                    &pods_path,
                    None,
                    None,
                    Some(Duration::from_secs(10)),
                )
                .await
            {
                Ok(list) => Some(
                    list.items
                        .into_iter()
                        .filter(|p| p.status.phase != "Succeeded" && p.status.phase != "Failed")
                        .map(|p| (p.metadata.name, p.metadata.uid))
                        .collect(),
                ),
                Err(_) => {
                    errors += 1;
                    let mut m = self.metrics.lock().await;
                    m.sweep_errors += 1;
                    None
                }
            };

            for item in non_expired {
                let orphaned = if let Some(ref live) = live_pods {
                    let pod_name = item.metadata.annotations.get(&self.labels.ann_pod_name);
                    let pod_uid = item.metadata.annotations.get(&self.labels.ann_pod_uid);
                    match (pod_name, pod_uid) {
                        (Some(name), Some(uid)) => live.get(name) != Some(uid),
                        (Some(name), None) => !live.contains_key(name),
                        _ => true,
                    }
                } else {
                    false
                };

                if orphaned {
                    match self
                        .api
                        .do_empty::<()>(
                            Method::DELETE,
                            &self.item_path(&item.metadata.name),
                            None,
                            None,
                            Some(Duration::from_secs(10)),
                        )
                        .await
                    {
                        Ok(()) => {
                            deleted += 1;
                            let mut m = self.metrics.lock().await;
                            *m.swept.entry("orphaned".to_string()).or_insert(0) += 1;
                        }
                        Err(e) if e.is_status(404) => {}
                        Err(_) => {
                            errors += 1;
                            let mut m = self.metrics.lock().await;
                            m.sweep_errors += 1;
                        }
                    }
                } else {
                    active += 1;
                }
            }
        }

        {
            let mut m = self.metrics.lock().await;
            m.active_grants = active;
        }
        Ok((deleted, errors))
    }

    /// Sweeps expired `agent-egress-grant-*` NetworkPolicies and grants whose owning pod no longer
    /// exists (or has terminated), returning the count of deleted NetworkPolicies.
    pub async fn sweep(&self, now: DateTime<Utc>) -> Result<usize, String> {
        self.sweep_report(now).await.map(|(deleted, _)| deleted)
    }

    pub async fn render_metrics(&self) -> String {
        let m = self.metrics.lock().await;
        let mut out = String::new();
        out.push_str("# HELP agent_lan_egress_requests_total Owner-approved LAN egress requests since start, by result.\n");
        out.push_str("# TYPE agent_lan_egress_requests_total counter\n");
        for res in [
            "granted",
            "replayed",
            "revoked",
            "not_approved",
            "denied",
            "ip_denied",
            "rejected",
            "error",
        ] {
            let n = m.requests.get(res).copied().unwrap_or(0);
            out.push_str(&format!(
                "agent_lan_egress_requests_total{{result={res:?}}} {n}\n"
            ));
        }
        out.push_str("# HELP agent_lan_egress_grants_active Active managed LAN egress NetworkPolicies observed on the last sweep.\n");
        out.push_str("# TYPE agent_lan_egress_grants_active gauge\n");
        out.push_str(&format!(
            "agent_lan_egress_grants_active {}\n",
            m.active_grants
        ));
        out.push_str("# HELP agent_lan_egress_swept_total Managed LAN egress NetworkPolicies deleted by the broker sweep, by reason.\n");
        out.push_str("# TYPE agent_lan_egress_swept_total counter\n");
        for reason in ["expired", "orphaned"] {
            let n = m.swept.get(reason).copied().unwrap_or(0);
            out.push_str(&format!(
                "agent_lan_egress_swept_total{{reason={reason:?}}} {n}\n"
            ));
        }
        out.push_str("# HELP agent_lan_egress_sweep_errors_total Errors encountered while sweeping managed LAN egress NetworkPolicies.\n");
        out.push_str("# TYPE agent_lan_egress_sweep_errors_total counter\n");
        out.push_str(&format!(
            "agent_lan_egress_sweep_errors_total {}\n",
            m.sweep_errors
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn sample_config() -> LanEgressConfig {
        LanEgressConfig {
            allowed_cidrs: parse_cidr_list("192.168.1.0/24").unwrap(),
            denied_cidrs: parse_cidr_list("192.168.1.1,192.168.1.2,192.168.1.10").unwrap(),
        }
    }

    #[test]
    fn ip_validation_allows_lan_device_and_blocks_protected_ranges() {
        let cfg = sample_config();

        // Allowed LAN host inside 192.168.1.0/24.
        assert!(cfg.check_ip(Ipv4Addr::new(192, 168, 1, 50)).is_ok());

        // Configured denied IPs (gateway, VIP, cluster nodes).
        for denied in [
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(192, 168, 1, 10),
        ] {
            let err = cfg.check_ip(denied).unwrap_err();
            assert_eq!(err.code, "ip_denied", "expected ip_denied for {denied}");
        }

        // Network and broadcast addresses of 192.168.1.0/24.
        assert_eq!(
            cfg.check_ip(Ipv4Addr::new(192, 168, 1, 0))
                .unwrap_err()
                .code,
            "ip_denied"
        );
        assert_eq!(
            cfg.check_ip(Ipv4Addr::new(192, 168, 1, 255))
                .unwrap_err()
                .code,
            "ip_denied"
        );

        // Hardcoded always-denied ranges (loopback, link-local, pod/svc CIDRs, CGNAT, public).
        for bad in [
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(10, 42, 0, 10),
            Ipv4Addr::new(10, 43, 0, 1),
            Ipv4Addr::new(100, 64, 0, 42),
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(255, 255, 255, 255),
        ] {
            let err = cfg.check_ip(bad).unwrap_err();
            assert_eq!(err.code, "ip_denied", "expected always-denied for {bad}");
        }

        // Another private RFC1918 subnet outside allowedCidrs.
        assert_eq!(
            cfg.check_ip(Ipv4Addr::new(192, 168, 2, 50))
                .unwrap_err()
                .code,
            "ip_not_allowed"
        );

        // Even if someone misconfigures allowed_cidrs to 0.0.0.0/0, public/pod/CGNAT IPs stay blocked.
        let wide = LanEgressConfig {
            allowed_cidrs: parse_cidr_list("0.0.0.0/0").unwrap(),
            denied_cidrs: vec![],
        };
        assert_eq!(
            wide.check_ip(Ipv4Addr::new(1, 1, 1, 1)).unwrap_err().code,
            "ip_denied"
        );
        assert_eq!(
            wide.check_ip(Ipv4Addr::new(10, 42, 5, 10))
                .unwrap_err()
                .code,
            "ip_denied"
        );
        assert_eq!(
            wide.check_ip(Ipv4Addr::new(100, 64, 0, 1))
                .unwrap_err()
                .code,
            "ip_denied"
        );
    }

    #[test]
    fn request_validation_enforces_ports_minutes_reason_and_dedupes() {
        let cfg = sample_config();
        let ok = LanEgressGrantRequest {
            ip: "192.168.1.50".into(),
            ports: vec![8008, 5555, 5555],
            minutes: 0,
            reason: "ADB debug on Android TV".into(),
            request_id: "req-12345678".into(),
            approval_id: String::new(),
        }
        .validate(&cfg)
        .unwrap();
        assert_eq!(ok.ports, vec![5555, 8008]);
        assert_eq!(ok.minutes, LAN_EGRESS_DEFAULT_MINUTES);

        // Port 0 rejected.
        let err = LanEgressGrantRequest {
            ip: "192.168.1.50".into(),
            ports: vec![0],
            minutes: 30,
            reason: "test".into(),
            request_id: String::new(),
            approval_id: String::new(),
        }
        .validate(&cfg)
        .unwrap_err();
        assert_eq!(err.code, "invalid_ports");

        // > 8 distinct ports rejected.
        let err = LanEgressGrantRequest {
            ip: "192.168.1.50".into(),
            ports: vec![1, 2, 3, 4, 5, 6, 7, 8, 9],
            minutes: 30,
            reason: "test".into(),
            request_id: String::new(),
            approval_id: String::new(),
        }
        .validate(&cfg)
        .unwrap_err();
        assert_eq!(err.code, "invalid_ports");

        // > 120 minutes rejected.
        let err = LanEgressGrantRequest {
            ip: "192.168.1.50".into(),
            ports: vec![5555],
            minutes: 121,
            reason: "test".into(),
            request_id: String::new(),
            approval_id: String::new(),
        }
        .validate(&cfg)
        .unwrap_err();
        assert_eq!(err.code, "invalid_minutes");

        // Empty reason rejected.
        let err = LanEgressGrantRequest {
            ip: "192.168.1.50".into(),
            ports: vec![5555],
            minutes: 30,
            reason: "   ".into(),
            request_id: String::new(),
            approval_id: String::new(),
        }
        .validate(&cfg)
        .unwrap_err();
        assert_eq!(err.code, "invalid_reason");

        // IPv6 / CIDR rejected as invalid_ip.
        let err = LanEgressGrantRequest {
            ip: "192.168.1.0/24".into(),
            ports: vec![5555],
            minutes: 30,
            reason: "test".into(),
            request_id: String::new(),
            approval_id: String::new(),
        }
        .validate(&cfg)
        .unwrap_err();
        assert_eq!(err.code, "invalid_ip");
    }

    #[test]
    fn approval_matching_checks_ip_ports_minutes_and_session() {
        let now = Utc::now();
        let used = HashSet::new();
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let answers = vec![Answer {
            id: "ans-1".into(),
            question: "Session sess-1 requests LAN egress to 192.168.1.50:5555,8008 for 60m".into(),
            label: lan_egress_option(ip, &[5555, 8008], 60),
            at: now - TimeDelta::seconds(20),
            by_agent: false,
        }];
        assert_eq!(
            lan_egress_option(ip, &[5555, 8008], 60),
            "Allow egress 192.168.1.50:5555,8008 (60m)"
        );

        // Exact match and subset of ports / shorter duration succeed.
        assert_eq!(
            lan_egress_approved(
                &answers,
                ip,
                &[5555, 8008],
                60,
                "sess-1",
                &used,
                now,
                Duration::from_secs(600),
            )
            .unwrap()
            .id,
            "ans-1"
        );
        assert_eq!(
            lan_egress_approved(
                &answers,
                ip,
                &[5555],
                30,
                "sess-1",
                &used,
                now,
                Duration::from_secs(600),
            )
            .unwrap()
            .id,
            "ans-1"
        );

        // Extra port refused.
        assert!(
            lan_egress_approved(
                &answers,
                ip,
                &[5555, 9999],
                30,
                "sess-1",
                &used,
                now,
                Duration::from_secs(600),
            )
            .is_err()
        );
        // Longer duration refused.
        assert!(
            lan_egress_approved(
                &answers,
                ip,
                &[5555],
                90,
                "sess-1",
                &used,
                now,
                Duration::from_secs(600),
            )
            .is_err()
        );
        // Different IP refused.
        assert!(
            lan_egress_approved(
                &answers,
                Ipv4Addr::new(192, 168, 1, 51),
                &[5555],
                30,
                "sess-1",
                &used,
                now,
                Duration::from_secs(600),
            )
            .is_err()
        );
    }

    #[test]
    fn policy_builder_selects_only_pod_session_and_tcp_ip_ports() {
        let now = Utc::now();
        let exp = now + TimeDelta::minutes(30);
        let ip = Ipv4Addr::new(192, 168, 1, 50);
        let doc = build_egress_network_policy(
            "agent-workloads",
            "agent-run-very-long-pod-name-with-many-characters-0123456789abcdef",
            "uid-1",
            "sess-1",
            ip,
            &[5555, 8008],
            "debug TV",
            "deadbeef1234",
            now,
            exp,
        );
        let name = doc["metadata"]["name"].as_str().unwrap();
        assert!(name.starts_with("agent-egress-grant-"));
        assert!(name.len() <= 63, "name len {} > 63: {name}", name.len());
        assert_eq!(
            doc["metadata"]["labels"][MANAGED_BY_LABEL],
            MANAGED_BY_VALUE
        );
        assert_eq!(
            doc["metadata"]["labels"][GRANT_KIND_LABEL],
            GRANT_KIND_VALUE
        );
        assert_eq!(
            doc["metadata"]["annotations"][ANN_EXPIRES_AT],
            exp.to_rfc3339()
        );
        assert_eq!(
            doc["spec"]["podSelector"]["matchLabels"],
            serde_json::json!({
                "app.kubernetes.io/name": "agent",
                "agents.ergon.dev/session": "sess-1"
            })
        );
        assert_eq!(doc["spec"]["policyTypes"], serde_json::json!(["Egress"]));
        assert_eq!(
            doc["spec"]["egress"],
            serde_json::json!([{
                "to": [{"ipBlock": {"cidr": "192.168.1.50/32"}}],
                "ports": [
                    {"protocol": "TCP", "port": 5555},
                    {"protocol": "TCP", "port": 8008}
                ]
            }])
        );
    }
}

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use agent_resource_core::project_access::{
    PROJECT_ACCESS_SCHEMA_VERSION, ProjectAccessOperation, ProjectAccessRequestV1,
    ProjectResourceKind,
};
use agent_resource_core::resource_seal::{
    MAX_SCOPE_REASON_LEN, ResourceBudget, ResourceScope, validate_scope_text,
};

use crate::mcp_acl::{
    IpCidr, JsonStderrAuditSink, MAX_AUDIT_FIELD_LEN, McpAclDecision, McpAclPolicy, McpAuditEvent,
    McpAuditSink, McpAuthError, McpAuthenticator, McpPrincipal, McpRateLimiter, TrustZone,
    canonicalize_ip, extract_bearer_token,
};

/// Supported MCP Streamable HTTP protocol version (stateless single-request mode;
/// `2025-03-26` is intentionally not advertised because JSON-RPC batching is disabled).
pub const MCP_PROTOCOL_VERSION_2025_06_18: &str = "2025-06-18";
/// Ordered list of supported MCP protocol versions (newest first).
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &[MCP_PROTOCOL_VERSION_2025_06_18];

/// Default maximum HTTP request body size for `POST /mcp` (64 KiB).
pub const DEFAULT_MCP_MAX_BODY_BYTES: usize = 64 << 10;
/// Default per-principal rate limit budget across all authenticated MCP methods.
pub const DEFAULT_MCP_RATE_LIMIT_REQUESTS: usize = 60;
/// Default per-principal rate limit window.
pub const DEFAULT_MCP_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
/// Default stricter per-principal rate limit budget for mutating `tools/call` methods.
pub const DEFAULT_MCP_MUTATING_RATE_LIMIT_REQUESTS: usize = 10;
/// Default rate limit budget for unauthenticated / pre-auth requests.
pub const DEFAULT_MCP_UNAUTH_RATE_LIMIT_REQUESTS: usize = 30;
/// Default bounded timeout for `McpAuthenticator::authenticate` so a hanging
/// custom authenticator cannot pin pre-auth slots when clients disconnect.
pub const DEFAULT_MCP_AUTH_TIMEOUT: Duration = Duration::from_secs(10);

/// JSON-RPC 2.0 error code: parse error.
pub const JSONRPC_PARSE_ERROR: i64 = -32700;
/// JSON-RPC 2.0 error code: invalid request.
pub const JSONRPC_INVALID_REQUEST: i64 = -32600;
/// JSON-RPC 2.0 error code: method not found.
pub const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
/// JSON-RPC 2.0 error code: invalid params.
pub const JSONRPC_INVALID_PARAMS: i64 = -32602;
/// JSON-RPC 2.0 error code: internal error.
pub const JSONRPC_INTERNAL_ERROR: i64 = -32603;
/// MCP application error code: caller denied by ACL policy.
pub const JSONRPC_FORBIDDEN: i64 = -32003;
/// MCP application error code: caller exceeded rate limit.
pub const JSONRPC_RATE_LIMITED: i64 = -32029;

/// Standard tool catalog exposed by the `agent-resource` MCP server.
pub const MCP_TOOL_CATALOG: &[&str] = &[
    "resource_self",
    "resource_raise",
    "resource_raise_revoke",
    "ssh_status",
    "ssh_lease",
    "ssh_revoke",
    "access_status",
    "access_grant",
    "access_revoke",
    "egress_status",
    "egress_grant",
    "egress_revoke",
    "scope_status",
    "scope_seal",
    "scope_extend",
    "resource_project_access_evaluate",
    "resource_storage_mount_validate",
    "resource_storage_snapshots_list",
    "resource_storage_volume_health",
    "resource_storage_snapshot_create",
    "resource_storage_snapshots_prune",
    "resource_storage_volume_repair",
];

/// Strict typed arguments for `resource_self`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceSelfArgs {
    #[serde(default)]
    pub target: Option<String>,
}

/// Strict typed arguments for `resource_raise`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRaiseArgs {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub memory: Option<String>,
    #[serde(default)]
    pub cpu: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Strict typed arguments for `resource_raise_revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceRaiseRevokeArgs {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Strict typed arguments for `ssh_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshStatusArgs {
    #[serde(default)]
    pub target: Option<String>,
}

/// Raw JSON shape for `ssh_lease` before target/nodes normalization.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSshLeaseArgs {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    nodes: Option<Vec<String>>,
    #[serde(default)]
    minutes: Option<u64>,
    #[serde(default)]
    public_key: Option<String>,
    reason: String,
    #[serde(default)]
    approval_id: Option<String>,
    #[serde(default)]
    request_id: Option<String>,
}

/// Normalized, validated arguments for `ssh_lease`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshLeaseArgs {
    pub nodes: Vec<String>,
    #[serde(default)]
    pub minutes: Option<u64>,
    #[serde(default)]
    pub public_key: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Strict typed arguments for `ssh_revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshRevokeArgs {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Strict typed arguments for `access_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessStatusArgs {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub target: Option<String>,
}

/// Strict typed arguments for `access_grant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessGrantArgs {
    pub kind: String,
    pub target: String,
    #[serde(default)]
    pub minutes: Option<i64>,
    pub reason: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Strict typed arguments for `access_revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRevokeArgs {
    pub kind: String,
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Strict typed arguments for `egress_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressStatusArgs {
    #[serde(default)]
    pub target: Option<String>,
}

/// Strict typed arguments for `egress_grant`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressGrantArgs {
    pub cidrs: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub minutes: Option<i64>,
    pub reason: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Strict typed arguments for `egress_revoke`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EgressRevokeArgs {
    #[serde(default)]
    pub target: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

fn default_seal_true() -> bool {
    true
}

/// Strict typed arguments for `scope_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeStatusArgs {
    #[serde(default)]
    pub scope: Option<String>,
}

/// Strict typed arguments for `scope_seal`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSealArgs {
    pub scope: String,
    #[serde(default = "default_seal_true")]
    pub sealed: bool,
    pub ceiling: ResourceBudget,
    pub reason: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Strict typed arguments for `scope_extend`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeExtendArgs {
    pub scope: String,
    pub requested: ResourceBudget,
    pub reason: String,
    #[serde(default)]
    pub approval_id: Option<String>,
    #[serde(default)]
    pub request_id: Option<String>,
}

/// Strict typed arguments for `resource_project_access_evaluate`.
///
/// Intentionally omits `project_id`: the broker derives caller project identity
/// strictly from verified pod/caller credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceProjectAccessEvaluateArgs {
    #[serde(default)]
    pub schema_version: Option<u32>,
    pub kind: ProjectResourceKind,
    pub resource_id: String,
    pub operation: ProjectAccessOperation,
    #[serde(default)]
    pub reason: Option<String>,
}

/// Strict typed arguments for `resource_storage_mount_validate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceStorageMountValidateArgs {
    pub spec: Value,
}

/// Strict typed arguments for `resource_storage_snapshots_list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceStorageSnapshotsListArgs {
    pub volume_id: String,
}

/// Strict typed arguments for `resource_storage_volume_health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceStorageVolumeHealthArgs {
    pub volume_id: String,
}

/// Strict typed arguments for `resource_storage_snapshot_create`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceStorageSnapshotCreateArgs {
    pub volume_id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub backend: Option<agent_resource_core::storage_mount::XfsSnapshotBackend>,
    #[serde(default)]
    pub parent_snapshot_id: Option<String>,
}

/// Strict typed arguments for `resource_storage_snapshots_prune`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceStorageSnapshotsPruneArgs {
    pub volume_id: String,
    #[serde(default)]
    pub keep_count: Option<u32>,
    #[serde(default)]
    pub max_age_secs: Option<u64>,
    #[serde(default)]
    pub snapshot_ids: Vec<String>,
    #[serde(default)]
    pub allow_delete_all: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
}

/// Strict typed arguments for `resource_storage_volume_repair`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceStorageVolumeRepairArgs {
    pub volume_id: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allow_zero_log: bool,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub approval_id: Option<String>,
}

/// Typed, normalized MCP tool invocation passed to [`McpToolExecutor`].
///
/// Raw unvalidated JSON never reaches executor implementations.
#[derive(Debug, Clone, PartialEq)]
pub enum McpToolCall {
    ResourceSelf(ResourceSelfArgs),
    ResourceRaise(ResourceRaiseArgs),
    ResourceRaiseRevoke(ResourceRaiseRevokeArgs),
    SshStatus(SshStatusArgs),
    SshLease(SshLeaseArgs),
    SshRevoke(SshRevokeArgs),
    AccessStatus(AccessStatusArgs),
    AccessGrant(AccessGrantArgs),
    AccessRevoke(AccessRevokeArgs),
    EgressStatus(EgressStatusArgs),
    EgressGrant(EgressGrantArgs),
    EgressRevoke(EgressRevokeArgs),
    ScopeStatus(ScopeStatusArgs),
    ScopeSeal(ScopeSealArgs),
    ScopeExtend(ScopeExtendArgs),
    ResourceProjectAccessEvaluate(ResourceProjectAccessEvaluateArgs),
    ResourceStorageMountValidate(ResourceStorageMountValidateArgs),
    ResourceStorageSnapshotsList(ResourceStorageSnapshotsListArgs),
    ResourceStorageVolumeHealth(ResourceStorageVolumeHealthArgs),
    ResourceStorageSnapshotCreate(ResourceStorageSnapshotCreateArgs),
    ResourceStorageSnapshotsPrune(ResourceStorageSnapshotsPruneArgs),
    ResourceStorageVolumeRepair(ResourceStorageVolumeRepairArgs),
}

/// Error returned when parsing and normalizing a tool call's arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpToolParseError {
    UnknownTool(String),
    InvalidParams(String),
}

fn normalize_optional_target(raw: Option<String>) -> Result<Option<String>, McpToolParseError> {
    let Some(s) = raw else {
        return Ok(None);
    };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(McpToolParseError::InvalidParams(
            "target must not be empty".to_string(),
        ));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(McpToolParseError::InvalidParams(
            "target must not contain control characters".to_string(),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn normalize_required_field(field: &str, raw: String) -> Result<String, McpToolParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(McpToolParseError::InvalidParams(format!(
            "{field} must not be empty"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(McpToolParseError::InvalidParams(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(trimmed.to_string())
}

fn normalize_access_component(field: &str, raw: String) -> Result<String, McpToolParseError> {
    let norm = normalize_required_field(field, raw)?;
    if norm.contains('/') || norm.contains('*') {
        return Err(McpToolParseError::InvalidParams(format!(
            "{field} must not contain '/' or '*'"
        )));
    }
    Ok(norm)
}

fn normalize_optional_str(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

impl McpToolCall {
    /// Parses and validates a tool invocation into a strict typed variant.
    pub fn parse(name: &str, arguments: Value) -> Result<Self, McpToolParseError> {
        let parse_err = |e: serde_json::Error| {
            McpToolParseError::InvalidParams(format!("invalid arguments for '{name}': {e}"))
        };
        match name {
            "resource_self" => {
                let mut args: ResourceSelfArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                Ok(Self::ResourceSelf(args))
            }
            "resource_raise" => {
                let mut args: ResourceRaiseArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                args.reason = normalize_required_field("reason", args.reason)?;
                args.memory = normalize_optional_str(args.memory);
                args.cpu = normalize_optional_str(args.cpu);
                args.approval_id = normalize_optional_str(args.approval_id);
                args.request_id = normalize_optional_str(args.request_id);
                Ok(Self::ResourceRaise(args))
            }
            "resource_raise_revoke" => {
                let mut args: ResourceRaiseRevokeArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                args.reason = normalize_optional_str(args.reason);
                Ok(Self::ResourceRaiseRevoke(args))
            }
            "ssh_status" => {
                let mut args: SshStatusArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                Ok(Self::SshStatus(args))
            }
            "ssh_lease" => {
                let raw: RawSshLeaseArgs = serde_json::from_value(arguments).map_err(parse_err)?;
                if raw.target.is_some() && raw.nodes.is_some() {
                    return Err(McpToolParseError::InvalidParams(
                        "ssh_lease must not specify both 'target' and 'nodes'".to_string(),
                    ));
                }
                let raw_nodes = match (raw.nodes, raw.target) {
                    (Some(nodes), None) => nodes,
                    (None, Some(t)) => vec![t],
                    (None, None) => {
                        return Err(McpToolParseError::InvalidParams(
                            "ssh_lease requires 'nodes' or 'target'".to_string(),
                        ));
                    }
                    (Some(_), Some(_)) => unreachable!(),
                };
                if raw_nodes.is_empty() {
                    return Err(McpToolParseError::InvalidParams(
                        "ssh_lease 'nodes' must not be empty".to_string(),
                    ));
                }
                let mut seen = BTreeSet::new();
                let mut nodes = Vec::with_capacity(raw_nodes.len());
                for node in raw_nodes {
                    let norm = normalize_required_field("node", node)?;
                    if seen.insert(norm.clone()) {
                        nodes.push(norm);
                    }
                }
                let reason = normalize_required_field("reason", raw.reason)?;
                Ok(Self::SshLease(SshLeaseArgs {
                    nodes,
                    minutes: raw.minutes,
                    public_key: normalize_optional_str(raw.public_key),
                    reason,
                    approval_id: normalize_optional_str(raw.approval_id),
                    request_id: normalize_optional_str(raw.request_id),
                }))
            }
            "ssh_revoke" => {
                let mut args: SshRevokeArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                args.reason = normalize_optional_str(args.reason);
                Ok(Self::SshRevoke(args))
            }
            "access_status" => {
                let mut args: AccessStatusArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.kind = match normalize_optional_target(args.kind)? {
                    Some(k) => Some(normalize_access_component("kind", k)?),
                    None => None,
                };
                args.target = match normalize_optional_target(args.target)? {
                    Some(t) if args.kind.is_some() => {
                        Some(normalize_access_component("target", t)?)
                    }
                    other => other,
                };
                Ok(Self::AccessStatus(args))
            }
            "access_grant" => {
                let mut args: AccessGrantArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.kind = normalize_access_component("kind", args.kind)?;
                args.target = normalize_access_component("target", args.target)?;
                args.reason = normalize_required_field("reason", args.reason)?;
                args.approval_id = normalize_optional_str(args.approval_id);
                args.request_id = normalize_optional_str(args.request_id);
                Ok(Self::AccessGrant(args))
            }
            "access_revoke" => {
                let mut args: AccessRevokeArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.kind = normalize_access_component("kind", args.kind)?;
                args.target = match normalize_optional_target(args.target)? {
                    Some(t) => Some(normalize_access_component("target", t)?),
                    None => None,
                };
                args.reason = normalize_optional_str(args.reason);
                Ok(Self::AccessRevoke(args))
            }
            "egress_status" => {
                let mut args: EgressStatusArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                Ok(Self::EgressStatus(args))
            }
            "egress_grant" => {
                let mut args: EgressGrantArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                if args.cidrs.is_empty() {
                    return Err(McpToolParseError::InvalidParams(
                        "egress_grant 'cidrs' must not be empty".to_string(),
                    ));
                }
                let mut seen = BTreeSet::new();
                let mut normalized_cidrs = Vec::with_capacity(args.cidrs.len());
                for raw_cidr in args.cidrs {
                    let trimmed = raw_cidr.trim();
                    let parsed = IpCidr::parse(trimmed).ok_or_else(|| {
                        McpToolParseError::InvalidParams(format!(
                            "invalid CIDR or IP address: {trimmed:?}"
                        ))
                    })?;
                    let canonical = parsed.canonical_string();
                    if seen.insert(canonical.clone()) {
                        normalized_cidrs.push(canonical);
                    }
                }
                args.cidrs = normalized_cidrs;
                if args.ports.contains(&0) {
                    return Err(McpToolParseError::InvalidParams(
                        "port 0 is not allowed; ports must be in 1..=65535".to_string(),
                    ));
                }
                args.reason = normalize_required_field("reason", args.reason)?;
                args.approval_id = normalize_optional_str(args.approval_id);
                args.request_id = normalize_optional_str(args.request_id);
                Ok(Self::EgressGrant(args))
            }
            "egress_revoke" => {
                let mut args: EgressRevokeArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                args.target = normalize_optional_target(args.target)?;
                if let Some(ref t) = args.target {
                    let parsed = IpCidr::parse(t).ok_or_else(|| {
                        McpToolParseError::InvalidParams(format!(
                            "invalid target IP/CIDR for egress_revoke: {t:?}"
                        ))
                    })?;
                    args.target = Some(parsed.canonical_string());
                }
                args.reason = normalize_optional_str(args.reason);
                Ok(Self::EgressRevoke(args))
            }
            "scope_status" => {
                let mut args: ScopeStatusArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                if let Some(raw_scope) = args.scope {
                    let parsed = ResourceScope::parse_path(&raw_scope).map_err(|e| {
                        McpToolParseError::InvalidParams(format!(
                            "invalid scope for scope_status: {e}"
                        ))
                    })?;
                    args.scope = Some(parsed.path());
                }
                Ok(Self::ScopeStatus(args))
            }
            "scope_seal" => {
                let mut args: ScopeSealArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                let parsed = ResourceScope::parse_path(&args.scope).map_err(|e| {
                    McpToolParseError::InvalidParams(format!("invalid scope for scope_seal: {e}"))
                })?;
                args.scope = parsed.path();
                if args.sealed && args.ceiling.is_empty() {
                    return Err(McpToolParseError::InvalidParams(
                        "sealed scope_seal 'ceiling' must specify at least one dimension"
                            .to_string(),
                    ));
                }
                args.ceiling.validate().map_err(|e| {
                    McpToolParseError::InvalidParams(format!("invalid ceiling for scope_seal: {e}"))
                })?;
                args.reason = normalize_required_field("reason", args.reason)?;
                validate_scope_text("reason", &args.reason, MAX_SCOPE_REASON_LEN).map_err(|e| {
                    McpToolParseError::InvalidParams(format!("invalid reason for scope_seal: {e}"))
                })?;
                args.approval_id = normalize_optional_str(args.approval_id);
                args.request_id = normalize_optional_str(args.request_id);
                Ok(Self::ScopeSeal(args))
            }
            "scope_extend" => {
                let mut args: ScopeExtendArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                let parsed = ResourceScope::parse_path(&args.scope).map_err(|e| {
                    McpToolParseError::InvalidParams(format!("invalid scope for scope_extend: {e}"))
                })?;
                args.scope = parsed.path();
                if args.requested.is_empty() {
                    return Err(McpToolParseError::InvalidParams(
                        "scope_extend 'requested' budget must specify at least one dimension"
                            .to_string(),
                    ));
                }
                args.requested.validate().map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid requested budget for scope_extend: {e}"
                    ))
                })?;
                args.reason = normalize_required_field("reason", args.reason)?;
                validate_scope_text("reason", &args.reason, MAX_SCOPE_REASON_LEN).map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid reason for scope_extend: {e}"
                    ))
                })?;
                args.approval_id = normalize_optional_str(args.approval_id);
                args.request_id = normalize_optional_str(args.request_id);
                Ok(Self::ScopeExtend(args))
            }
            "resource_project_access_evaluate" => {
                let mut args: ResourceProjectAccessEvaluateArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                // I1: Do not trim resource_id or reason; reject untrimmed values consistently with REST.
                let req = ProjectAccessRequestV1 {
                    schema_version: args.schema_version.unwrap_or(PROJECT_ACCESS_SCHEMA_VERSION),
                    kind: args.kind,
                    resource_id: args.resource_id.clone(),
                    operation: args.operation,
                    reason: args.reason.clone(),
                };
                req.validate().map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid arguments for resource_project_access_evaluate: {e}"
                    ))
                })?;
                args.schema_version = Some(req.schema_version);
                Ok(Self::ResourceProjectAccessEvaluate(args))
            }
            "resource_storage_mount_validate" => {
                let args: ResourceStorageMountValidateArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                if !args.spec.is_object() {
                    return Err(McpToolParseError::InvalidParams(
                        "resource_storage_mount_validate 'spec' must be a JSON object".to_string(),
                    ));
                }
                Ok(Self::ResourceStorageMountValidate(args))
            }
            "resource_storage_snapshots_list" => {
                let args: ResourceStorageSnapshotsListArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                crate::storage_lifecycle::validate_volume_id(&args.volume_id).map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid arguments for resource_storage_snapshots_list: {e}"
                    ))
                })?;
                Ok(Self::ResourceStorageSnapshotsList(args))
            }
            "resource_storage_volume_health" => {
                let args: ResourceStorageVolumeHealthArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                crate::storage_lifecycle::validate_volume_id(&args.volume_id).map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid arguments for resource_storage_volume_health: {e}"
                    ))
                })?;
                Ok(Self::ResourceStorageVolumeHealth(args))
            }
            "resource_storage_snapshot_create" => {
                let args: ResourceStorageSnapshotCreateArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                let req = crate::storage_lifecycle::CreateSnapshotRequest {
                    volume_id: args.volume_id.clone(),
                    label: args.label.clone(),
                    backend: args.backend,
                    parent_snapshot_id: args.parent_snapshot_id.clone(),
                };
                req.validate().map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid arguments for resource_storage_snapshot_create: {e}"
                    ))
                })?;
                Ok(Self::ResourceStorageSnapshotCreate(args))
            }
            "resource_storage_snapshots_prune" => {
                let mut args: ResourceStorageSnapshotsPruneArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                let req = crate::storage_lifecycle::PruneSnapshotsRequest {
                    volume_id: args.volume_id.clone(),
                    keep_count: args.keep_count,
                    max_age_secs: args.max_age_secs,
                    snapshot_ids: args.snapshot_ids.clone(),
                    allow_delete_all: args.allow_delete_all,
                    dry_run: args.dry_run,
                    reason: args.reason.clone(),
                };
                req.validate().map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid arguments for resource_storage_snapshots_prune: {e}"
                    ))
                })?;
                args.approval_id = normalize_optional_str(args.approval_id);
                Ok(Self::ResourceStorageSnapshotsPrune(args))
            }
            "resource_storage_volume_repair" => {
                let mut args: ResourceStorageVolumeRepairArgs =
                    serde_json::from_value(arguments).map_err(parse_err)?;
                let req = crate::storage_lifecycle::RepairVolumeRequest {
                    volume_id: args.volume_id.clone(),
                    dry_run: args.dry_run,
                    allow_zero_log: args.allow_zero_log,
                    reason: args.reason.clone(),
                };
                req.validate().map_err(|e| {
                    McpToolParseError::InvalidParams(format!(
                        "invalid arguments for resource_storage_volume_repair: {e}"
                    ))
                })?;
                args.approval_id = normalize_optional_str(args.approval_id);
                Ok(Self::ResourceStorageVolumeRepair(args))
            }
            other => Err(McpToolParseError::UnknownTool(other.to_string())),
        }
    }

    /// Canonical tool name.
    pub fn tool_name(&self) -> &'static str {
        match self {
            Self::ResourceSelf(_) => "resource_self",
            Self::ResourceRaise(_) => "resource_raise",
            Self::ResourceRaiseRevoke(_) => "resource_raise_revoke",
            Self::SshStatus(_) => "ssh_status",
            Self::SshLease(_) => "ssh_lease",
            Self::SshRevoke(_) => "ssh_revoke",
            Self::AccessStatus(_) => "access_status",
            Self::AccessGrant(_) => "access_grant",
            Self::AccessRevoke(_) => "access_revoke",
            Self::EgressStatus(_) => "egress_status",
            Self::EgressGrant(_) => "egress_grant",
            Self::EgressRevoke(_) => "egress_revoke",
            Self::ScopeStatus(_) => "scope_status",
            Self::ScopeSeal(_) => "scope_seal",
            Self::ScopeExtend(_) => "scope_extend",
            Self::ResourceProjectAccessEvaluate(_) => "resource_project_access_evaluate",
            Self::ResourceStorageMountValidate(_) => "resource_storage_mount_validate",
            Self::ResourceStorageSnapshotsList(_) => "resource_storage_snapshots_list",
            Self::ResourceStorageVolumeHealth(_) => "resource_storage_volume_health",
            Self::ResourceStorageSnapshotCreate(_) => "resource_storage_snapshot_create",
            Self::ResourceStorageSnapshotsPrune(_) => "resource_storage_snapshots_prune",
            Self::ResourceStorageVolumeRepair(_) => "resource_storage_volume_repair",
        }
    }

    /// Returns the full normalized target set that MUST be authorized by ACL.
    pub fn targets(&self) -> Vec<String> {
        self.targets_with_known_access_kinds(&[])
    }

    /// Returns the full normalized target set for ACL authorization, canonicalizing
    /// a bare `access_status` `target` matching a known access kind name (e.g.
    /// `{"target": "db-read"}`) to `"db-read/*"` so bare-target `Deny` rules
    /// block it consistently with `{"kind": "db-read"}` and `{"target": "db-read/*"}`.
    pub fn targets_with_known_access_kinds(&self, known_kinds: &[String]) -> Vec<String> {
        match self {
            Self::ResourceSelf(a) => a.target.iter().cloned().collect(),
            Self::ResourceRaise(a) => a.target.iter().cloned().collect(),
            Self::ResourceRaiseRevoke(a) => a.target.iter().cloned().collect(),
            Self::SshStatus(a) => a.target.iter().cloned().collect(),
            Self::SshLease(a) => a.nodes.clone(),
            Self::SshRevoke(a) => a.target.iter().cloned().collect(),
            Self::AccessStatus(a) => match (&a.kind, &a.target) {
                (Some(k), Some(t)) => vec![format!("{k}/{t}")],
                (Some(k), None) => vec![format!("{k}/*")],
                (None, Some(t)) => {
                    if !t.contains('/') {
                        if known_kinds.iter().any(|k| k == t) {
                            vec![format!("{t}/*")]
                        } else if !known_kinds.is_empty() {
                            let mut expanded = Vec::with_capacity(known_kinds.len() + 1);
                            for k in known_kinds {
                                let candidate = format!("{k}/{t}");
                                if !expanded.contains(&candidate) {
                                    expanded.push(candidate);
                                }
                            }
                            if !expanded.contains(t) {
                                expanded.push(t.clone());
                            }
                            expanded
                        } else {
                            vec![t.clone()]
                        }
                    } else {
                        vec![t.clone()]
                    }
                }
                (None, None) => Vec::new(),
            },
            Self::AccessGrant(a) => vec![format!("{}/{}", a.kind, a.target)],
            Self::AccessRevoke(a) => match &a.target {
                Some(t) => vec![format!("{}/{}", a.kind, t)],
                None => vec![format!("{}/*", a.kind)],
            },
            Self::EgressStatus(a) => a.target.iter().cloned().collect(),
            Self::EgressGrant(a) => a.cidrs.clone(),
            Self::EgressRevoke(a) => a.target.iter().cloned().collect(),
            Self::ScopeStatus(a) => a.scope.iter().cloned().collect(),
            Self::ScopeSeal(a) => vec![a.scope.clone()],
            Self::ScopeExtend(a) => vec![a.scope.clone()],
            Self::ResourceProjectAccessEvaluate(a) => vec![a.resource_id.clone()],
            Self::ResourceStorageMountValidate(a) => a
                .spec
                .get("id")
                .and_then(Value::as_str)
                .map(|s| vec![s.to_string()])
                .unwrap_or_default(),
            Self::ResourceStorageSnapshotsList(a) => vec![a.volume_id.clone()],
            Self::ResourceStorageVolumeHealth(a) => vec![a.volume_id.clone()],
            Self::ResourceStorageSnapshotCreate(a) => vec![a.volume_id.clone()],
            Self::ResourceStorageSnapshotsPrune(a) => vec![a.volume_id.clone()],
            Self::ResourceStorageVolumeRepair(a) => vec![a.volume_id.clone()],
        }
    }

    /// Returns a compact summary string of targets for audit logging.
    pub fn audit_target(&self) -> Option<String> {
        let t = self.targets();
        if t.is_empty() {
            None
        } else {
            Some(t.join(","))
        }
    }

    /// Returns `(target_summary, target_count, target_digest)` for audit logging.
    ///
    /// When the joined target list exceeds `MAX_AUDIT_FIELD_LEN` (truncation),
    /// emits a short SHA-256 digest of the full target list alongside
    /// `target_count` so decoy targets cannot silently hide sensitive targets
    /// beyond the truncation window.
    pub fn audit_target_meta(&self) -> (Option<String>, Option<usize>, Option<String>) {
        Self::audit_target_meta_for(&self.targets())
    }

    /// Computes `(target_summary, target_count, target_digest)` for a pre-normalized
    /// target list.
    pub fn audit_target_meta_for(
        targets: &[String],
    ) -> (Option<String>, Option<usize>, Option<String>) {
        if targets.is_empty() {
            return (None, None, None);
        }
        let count = targets.len();
        let joined = targets.join(",");
        let digest = if joined.chars().count() > MAX_AUDIT_FIELD_LEN {
            let sum = Sha256::digest(joined.as_bytes());
            Some(format!("sha256:{}", &hex::encode(sum)[..16]))
        } else {
            None
        };
        (Some(joined), Some(count), digest)
    }

    /// Returns `true` if this call mutates state and requires owner approval.
    pub fn is_mutating(&self) -> bool {
        is_mutating_tool(self.tool_name())
    }
}

/// Non-serializable execution context for [`McpToolExecutor`].
///
/// Carries the verified [`McpPrincipal`] and, for `InClusterPod` callers, the
/// raw bearer token redacted from `Debug` so the executor can verify pod
/// identity via `PodRaiser::identify`.
#[derive(Clone)]
pub struct McpCallContext {
    pub principal: McpPrincipal,
    bearer_token: Option<String>,
    acl: Option<Arc<McpAclPolicy>>,
}

impl fmt::Debug for McpCallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpCallContext")
            .field("principal", &self.principal)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("has_acl", &self.acl.is_some())
            .finish()
    }
}

impl McpCallContext {
    pub fn new(principal: McpPrincipal, bearer_token: Option<String>) -> Self {
        Self {
            principal,
            bearer_token,
            acl: None,
        }
    }

    pub fn with_acl(mut self, acl: Arc<McpAclPolicy>) -> Self {
        self.acl = Some(acl);
        self
    }

    pub fn bearer_token(&self) -> Option<&str> {
        self.bearer_token.as_deref()
    }

    pub fn acl(&self) -> Option<&McpAclPolicy> {
        self.acl.as_deref()
    }
}

/// Metadata and JSON Schema for a single MCP tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Returns the standard `agent-resource` MCP tool definitions with JSON schemas.
pub fn standard_tool_definitions() -> Vec<McpToolDefinition> {
    vec![
        McpToolDefinition {
            name: "resource_self".to_string(),
            description: "Inspect the caller's current pod resource limits and usage.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional pod or resource target identifier." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_raise".to_string(),
            description:
                "Request a memory or CPU limit raise for the caller pod (requires owner approval)."
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Target pod name." },
                    "memory": { "type": "string", "description": "Requested memory limit (e.g. '4Gi')." },
                    "cpu": { "type": "string", "description": "Requested CPU limit (e.g. '2000m')." },
                    "reason": { "type": "string", "description": "Justification for the raise." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." },
                    "request_id": { "type": "string", "description": "Optional idempotency request identifier." }
                },
                "required": ["reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_raise_revoke".to_string(),
            description: "Revoke a previously applied resource raise on the target pod."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Target pod name." },
                    "reason": { "type": "string", "description": "Optional revocation reason." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "ssh_status".to_string(),
            description: "Check active SSH lease status for the caller or target node.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional target node name." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "ssh_lease".to_string(),
            description: "Request a time-bounded SSH certificate lease (requires owner approval)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Single target node name (mutually exclusive with 'nodes')." },
                    "nodes": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Target nodes requested for the SSH lease (mutually exclusive with 'target')."
                    },
                    "minutes": { "type": "integer", "minimum": 1, "description": "Lease duration in minutes." },
                    "public_key": { "type": "string", "description": "SSH public key to certify." },
                    "reason": { "type": "string", "description": "Justification for the SSH lease." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." },
                    "request_id": { "type": "string", "description": "Optional idempotency request identifier." }
                },
                "required": ["reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "ssh_revoke".to_string(),
            description: "Revoke an active SSH lease.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional target node name." },
                    "reason": { "type": "string", "description": "Optional revocation reason." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "access_status".to_string(),
            description: "Inspect active access grants for the caller or target scope.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "description": "Optional access kind filter." },
                    "target": { "type": "string", "description": "Optional access target or kind/target filter." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "access_grant".to_string(),
            description: "Request an access grant (requires owner approval).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Access resource target." },
                    "kind": { "type": "string", "description": "Access kind name." },
                    "minutes": { "type": "integer", "minimum": 1, "description": "Grant duration in minutes." },
                    "reason": { "type": "string", "description": "Justification for the access grant." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." },
                    "request_id": { "type": "string", "description": "Optional idempotency request identifier." }
                },
                "required": ["kind", "target", "reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "access_revoke".to_string(),
            description: "Revoke an active access grant.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional access resource target." },
                    "kind": { "type": "string", "description": "Access kind to revoke." },
                    "reason": { "type": "string", "description": "Optional revocation reason." }
                },
                "required": ["kind"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "egress_status".to_string(),
            description: "Inspect active LAN egress grants for the caller or target.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional CIDR or target identifier." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "egress_grant".to_string(),
            description: "Request a time-bounded LAN egress grant (requires owner approval)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cidrs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Destination IP/CIDR targets."
                    },
                    "ports": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "description": "Destination TCP ports."
                    },
                    "minutes": { "type": "integer", "minimum": 1, "description": "Grant duration in minutes." },
                    "reason": { "type": "string", "description": "Justification for the egress grant." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." },
                    "request_id": { "type": "string", "description": "Optional idempotency request identifier." }
                },
                "required": ["cidrs", "reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "egress_revoke".to_string(),
            description: "Revoke an active LAN egress grant.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Optional IP or CIDR target." },
                    "reason": { "type": "string", "description": "Optional revocation reason." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "scope_status".to_string(),
            description: "Inspect hierarchical resource budgets, seals, and extensions for a Project/Thread/MicroTask scope."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "description": "Optional canonical scope path (project/{p}, project/{p}/thread/{t}, project/{p}/thread/{t}/task/{k})." }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "scope_seal".to_string(),
            description: "Seal or update the multi-dimensional resource ceiling (CPU, memory, storage, I/O, PSI) for a scope."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "description": "Canonical scope path." },
                    "sealed": { "type": "boolean", "description": "Whether the scope ceiling is sealed (default true)." },
                    "ceiling": { "type": "object", "description": "Multi-dimensional ResourceBudget ceiling." },
                    "reason": { "type": "string", "description": "Justification for sealing or updating the ceiling." },
                    "approval_id": { "type": "string", "description": "Optional settled structured approval identifier." },
                    "request_id": { "type": "string", "description": "Optional idempotency request identifier." }
                },
                "required": ["scope", "ceiling", "reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "scope_extend".to_string(),
            description: "Request a headroom-aware multi-dimensional resource extension for a scope within parent sealed ceilings."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "scope": { "type": "string", "description": "Canonical scope path." },
                    "requested": { "type": "object", "description": "Requested ResourceBudget dimensions." },
                    "reason": { "type": "string", "description": "Justification for the extension." },
                    "approval_id": { "type": "string", "description": "Optional settled structured approval identifier." },
                    "request_id": { "type": "string", "description": "Optional idempotency request identifier." }
                },
                "required": ["scope", "requested", "reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_project_access_evaluate".to_string(),
            description: "Evaluate project-access-v1 autonomous read/edit eligibility for a project-owned secret or bucket using verified caller identity."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "schema_version": { "type": "integer", "const": 1, "description": "Contract schema version (defaults to 1)." },
                    "kind": { "type": "string", "enum": ["secret", "bucket"], "description": "Resource kind." },
                    "resource_id": { "type": "string", "description": "Secret key or bucket/namespace identifier." },
                    "operation": { "type": "string", "enum": ["read", "edit", "delete_resource", "admin"], "description": "Requested access operation." },
                    "reason": { "type": "string", "description": "Optional reason for the access evaluation." }
                },
                "required": ["kind", "resource_id", "operation"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_storage_mount_validate".to_string(),
            description: "Validate a HostXfsMountSpec JSON document against the server's HostMountPolicy (pure contract validation, no host mutations)."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "spec": {
                        "type": "object",
                        "description": "HostXfsMountSpec JSON object to validate."
                    }
                },
                "required": ["spec"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_storage_snapshots_list".to_string(),
            description: "List snapshots for a managed storage volume via the configured storage lifecycle backend."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "volume_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                        "description": "Managed volume identifier."
                    }
                },
                "required": ["volume_id"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_storage_volume_health".to_string(),
            description: "Check mount and corruption health status for a managed storage volume."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "volume_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                        "description": "Managed volume identifier."
                    }
                },
                "required": ["volume_id"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_storage_snapshot_create".to_string(),
            description: "Create a snapshot of a managed storage volume via the configured storage lifecycle backend."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "volume_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                        "description": "Managed volume identifier."
                    },
                    "label": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::storage_lifecycle::MAX_SNAPSHOT_LABEL_LEN,
                        "description": "Optional snapshot label."
                    },
                    "backend": {
                        "type": "string",
                        "enum": ["xfs_reflink", "lvm_thin"],
                        "description": "Optional snapshot backend."
                    },
                    "parent_snapshot_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                        "description": "Optional parent snapshot identifier."
                    }
                },
                "required": ["volume_id"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_storage_snapshots_prune".to_string(),
            description: "Prune snapshots for a managed storage volume. Destructive: requires structured owner approval."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "volume_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                        "description": "Managed volume identifier."
                    },
                    "keep_count": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "Optional number of most recent snapshots to keep. Value 0 requires allow_delete_all=true."
                    },
                    "max_age_secs": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": crate::storage_lifecycle::MAX_PRUNE_MAX_AGE_SECS,
                        "description": "Optional maximum snapshot age in seconds (1 to 31536000)."
                    },
                    "snapshot_ids": {
                        "type": "array",
                        "maxItems": crate::storage_lifecycle::MAX_PRUNE_SNAPSHOT_IDS,
                        "items": {
                            "type": "string",
                            "minLength": 1,
                            "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                            "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$"
                        },
                        "description": "Optional explicit snapshot identifiers to prune (mutually exclusive with keep_count and max_age_secs)."
                    },
                    "allow_delete_all": {
                        "type": "boolean",
                        "description": "Explicit opt-in required when keep_count is 0."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Preview prune actions without deleting snapshots."
                    },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::storage_lifecycle::MAX_STORAGE_REASON_LEN,
                        "description": "Optional reason for pruning snapshots."
                    },
                    "approval_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Optional settled structured approval identifier."
                    }
                },
                "required": ["volume_id"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "resource_storage_volume_repair".to_string(),
            description: "Run an offline XFS repair on a managed storage volume. Destructive: requires structured owner approval."
                .to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "volume_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": agent_resource_core::storage_mount::MAX_STORAGE_ID_LEN,
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]*$",
                        "description": "Managed volume identifier."
                    },
                    "dry_run": {
                        "type": "boolean",
                        "description": "Run repair in dry-run (-n) mode."
                    },
                    "allow_zero_log": {
                        "type": "boolean",
                        "description": "Allow destructive log zeroing (-L) if log is dirty."
                    },
                    "reason": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": crate::storage_lifecycle::MAX_STORAGE_REASON_LEN,
                        "description": "Optional reason for repairing the volume."
                    },
                    "approval_id": {
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 128,
                        "description": "Optional settled structured approval identifier."
                    }
                },
                "required": ["volume_id"],
                "additionalProperties": false
            }),
        },
    ]
}

/// Returns `true` if `tool` is a mutating tool that requires structured owner
/// approval verification before execution.
pub fn is_mutating_tool(tool: &str) -> bool {
    matches!(
        tool,
        "resource_raise"
            | "ssh_lease"
            | "access_grant"
            | "egress_grant"
            | "scope_seal"
            | "scope_extend"
            | "resource_storage_snapshot_create"
            | "resource_storage_snapshots_prune"
            | "resource_storage_volume_repair"
    )
}

/// Outcome returned by an [`McpToolExecutor`] implementation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolExecutionOutput {
    pub is_error: bool,
    pub structured_content: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl McpToolExecutionOutput {
    pub fn ok(structured_content: Value) -> Self {
        Self {
            is_error: false,
            structured_content,
            text: None,
            approval_id: None,
            decision: Some("executed".to_string()),
            reason: None,
        }
    }

    pub fn err(code: &str, message: impl Into<String>) -> Self {
        let msg = message.into();
        Self {
            is_error: true,
            structured_content: json!({
                "ok": false,
                "code": code,
                "error": msg,
            }),
            text: Some(msg),
            approval_id: None,
            decision: Some("error".to_string()),
            reason: Some(code.to_string()),
        }
    }

    pub fn approval_required(approval_id: Option<String>, payload: Value) -> Self {
        Self {
            is_error: true,
            structured_content: payload,
            text: Some("structured owner approval required".to_string()),
            approval_id,
            decision: Some("approval_required".to_string()),
            reason: Some("owner_approval_required".to_string()),
        }
    }

    pub fn approval_denied(
        approval_id: Option<String>,
        code: &str,
        message: impl Into<String>,
    ) -> Self {
        let msg = message.into();
        Self {
            is_error: true,
            structured_content: json!({
                "ok": false,
                "code": code,
                "approval_id": approval_id,
                "error": msg,
            }),
            text: Some(msg),
            approval_id,
            decision: Some("approval_denied".to_string()),
            reason: Some(code.to_string()),
        }
    }

    pub fn to_call_tool_result(&self) -> Value {
        let text = self
            .text
            .clone()
            .unwrap_or_else(|| serde_json::to_string(&self.structured_content).unwrap_or_default());
        json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": self.structured_content,
            "isError": self.is_error,
        })
    }
}

/// Pluggable execution backend for typed, ACL-authorized MCP `tools/call` requests.
#[async_trait]
pub trait McpToolExecutor: Send + Sync {
    async fn execute(&self, ctx: &McpCallContext, call: McpToolCall) -> McpToolExecutionOutput;

    /// Optional list of known access kind names used to canonicalize bare
    /// `access_status` targets (e.g. `{"target": "db-read"}` -> `"db-read/*"`)
    /// prior to ACL evaluation.
    fn known_access_kinds(&self) -> Vec<String> {
        Vec::new()
    }
}

/// Configuration and runtime dependencies for the stateless Streamable HTTP MCP server.
#[derive(Clone)]
pub struct McpServerState {
    pub authenticator: Arc<dyn McpAuthenticator>,
    pub acl: Arc<McpAclPolicy>,
    pub rate_limiter: McpRateLimiter,
    pub mutating_rate_limiter: McpRateLimiter,
    pub unauth_rate_limiter: McpRateLimiter,
    /// Separate rate limiter for anonymous `ping` and `notifications/*` traffic
    /// so unauthenticated pings cannot exhaust the failed-auth lockout bucket.
    pub anon_rate_limiter: McpRateLimiter,
    pub audit: Arc<dyn McpAuditSink>,
    pub executor: Arc<dyn McpToolExecutor>,
    pub allowed_hosts: Vec<String>,
    pub allow_any_host: bool,
    pub allowed_origins: Vec<String>,
    /// CIDRs of trusted reverse proxies allowed to supply `X-Forwarded-For`.
    ///
    /// **Required when deployed behind a reverse proxy or ingress controller:**
    /// if left empty, `X-Forwarded-For` is ignored and all clients arriving via
    /// the proxy share the proxy's peer IP rate-limit bucket.
    pub trusted_proxies: Vec<IpCidr>,
    /// Additional known access kind names used to canonicalize bare
    /// `access_status` `target` filters into `<kind>/*` or `<kind>/<target>` before ACL evaluation.
    pub known_access_kinds: Vec<String>,
    pub max_body_bytes: usize,
    /// Upper bound on `McpAuthenticator::authenticate` duration so hanging
    /// authenticators cannot pin pre-auth slots after clients disconnect.
    pub auth_timeout: Duration,
}

impl McpServerState {
    pub fn new(
        authenticator: Arc<dyn McpAuthenticator>,
        acl: Arc<McpAclPolicy>,
        executor: Arc<dyn McpToolExecutor>,
    ) -> Self {
        Self {
            authenticator,
            acl,
            rate_limiter: McpRateLimiter::new(
                DEFAULT_MCP_RATE_LIMIT_REQUESTS,
                DEFAULT_MCP_RATE_LIMIT_WINDOW,
            ),
            mutating_rate_limiter: McpRateLimiter::new(
                DEFAULT_MCP_MUTATING_RATE_LIMIT_REQUESTS,
                DEFAULT_MCP_RATE_LIMIT_WINDOW,
            ),
            unauth_rate_limiter: McpRateLimiter::new(
                DEFAULT_MCP_UNAUTH_RATE_LIMIT_REQUESTS,
                DEFAULT_MCP_RATE_LIMIT_WINDOW,
            ),
            anon_rate_limiter: McpRateLimiter::new(
                DEFAULT_MCP_UNAUTH_RATE_LIMIT_REQUESTS,
                DEFAULT_MCP_RATE_LIMIT_WINDOW,
            ),
            audit: Arc::new(JsonStderrAuditSink),
            executor,
            allowed_hosts: Vec::new(),
            allow_any_host: false,
            allowed_origins: Vec::new(),
            trusted_proxies: Vec::new(),
            known_access_kinds: Vec::new(),
            max_body_bytes: DEFAULT_MCP_MAX_BODY_BYTES,
            auth_timeout: DEFAULT_MCP_AUTH_TIMEOUT,
        }
    }

    pub fn with_rate_limiter(mut self, rate_limiter: McpRateLimiter) -> Self {
        self.rate_limiter = rate_limiter;
        self
    }

    pub fn with_mutating_rate_limiter(mut self, rate_limiter: McpRateLimiter) -> Self {
        self.mutating_rate_limiter = rate_limiter;
        self
    }

    pub fn with_unauth_rate_limiter(mut self, rate_limiter: McpRateLimiter) -> Self {
        self.anon_rate_limiter = rate_limiter.fresh_with_same_config();
        self.unauth_rate_limiter = rate_limiter;
        self
    }

    pub fn with_anon_rate_limiter(mut self, rate_limiter: McpRateLimiter) -> Self {
        self.anon_rate_limiter = rate_limiter;
        self
    }

    pub fn with_audit_sink(mut self, audit: Arc<dyn McpAuditSink>) -> Self {
        self.audit = audit;
        self
    }

    pub fn with_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.allowed_hosts = hosts;
        self
    }

    /// Explicitly opts out of the default fail-closed `Host` allowlist check.
    ///
    /// Should only be enabled in tests or behind a trusted reverse proxy that
    /// enforces host routing upstream.
    pub fn with_allow_any_host(mut self, allow: bool) -> Self {
        self.allow_any_host = allow;
        self
    }

    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    /// Configures trusted reverse-proxy CIDRs for `X-Forwarded-For` peer IP
    /// extraction.
    ///
    /// **Required when deployed behind a reverse proxy or ingress controller:**
    /// without configuring `trusted_proxies`, all proxied clients share the
    /// proxy's peer IP rate-limit bucket and one client's failed auth attempts
    /// can lock out other clients behind the same proxy.
    pub fn with_trusted_proxies(mut self, trusted_proxies: Vec<IpCidr>) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    pub fn with_known_access_kinds(mut self, kinds: Vec<String>) -> Self {
        self.known_access_kinds = kinds;
        self
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    pub fn with_auth_timeout(mut self, auth_timeout: Duration) -> Self {
        self.auth_timeout = auth_timeout;
        self
    }
}

/// Builds a standalone Axum router serving the stateless MCP endpoint at `/mcp`.
pub fn mcp_router(state: McpServerState) -> Router {
    let max_body = state.max_body_bytes;
    Router::new()
        .route(
            "/mcp",
            post(handle_mcp_post)
                .get(handle_mcp_method_not_allowed)
                .delete(handle_mcp_method_not_allowed)
                .fallback(handle_mcp_method_not_allowed),
        )
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state)
}

async fn handle_mcp_method_not_allowed() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, HeaderValue::from_static("POST"))],
        Json(json!({
            "error": "method_not_allowed",
            "message": "stateless MCP endpoint accepts POST only; SSE streams and sessions are disabled",
        })),
    )
        .into_response()
}

struct ParsedJsonRpc {
    id: Option<Value>,
    has_id: bool,
    method: String,
    params: Value,
}

fn parse_jsonrpc_request(body: &[u8]) -> Result<ParsedJsonRpc, Response> {
    let value: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            return Err(jsonrpc_error(
                None,
                JSONRPC_PARSE_ERROR,
                "parse error",
                None,
            ));
        }
    };
    let Some(obj) = value.as_object() else {
        return Err(jsonrpc_error(
            None,
            JSONRPC_INVALID_REQUEST,
            "invalid JSON-RPC request: expected a single request object",
            None,
        ));
    };

    let has_id = obj.contains_key("id");
    let id = match obj.get("id") {
        None => None,
        Some(Value::String(s)) if !s.is_empty() => Some(Value::String(s.clone())),
        Some(v @ Value::Number(_)) => Some(v.clone()),
        Some(_) => {
            return Err(jsonrpc_error(
                None,
                JSONRPC_INVALID_REQUEST,
                "invalid JSON-RPC id: must be a non-empty string or number",
                None,
            ));
        }
    };

    let jsonrpc_ok = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|v| v == "2.0");
    if !jsonrpc_ok {
        return Err(jsonrpc_error(
            id,
            JSONRPC_INVALID_REQUEST,
            "jsonrpc must be '2.0'",
            None,
        ));
    }

    let Some(method) = obj
        .get("method")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
    else {
        return Err(jsonrpc_error(
            id,
            JSONRPC_INVALID_REQUEST,
            "method must be a non-empty string",
            None,
        ));
    };

    let params = match obj.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => {
            return Err(jsonrpc_error(
                id,
                JSONRPC_INVALID_REQUEST,
                "params must be a JSON object",
                None,
            ));
        }
    };

    Ok(ParsedJsonRpc {
        id,
        has_id,
        method: method.to_string(),
        params,
    })
}

fn jsonrpc_result(id: Option<Value>, result: Value) -> Response {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "result": result,
    });
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        Json(body),
    )
        .into_response()
}

fn jsonrpc_error(
    id: Option<Value>,
    code: i64,
    message: impl Into<String>,
    data: Option<Value>,
) -> Response {
    let mut err = json!({
        "code": code,
        "message": message.into(),
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    let body = json!({
        "jsonrpc": "2.0",
        "id": id.unwrap_or(Value::Null),
        "error": err,
    });
    (
        StatusCode::OK,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        Json(body),
    )
        .into_response()
}

fn http_error(status: StatusCode, code: &str, message: impl Into<String>) -> Response {
    (
        status,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        )],
        Json(json!({
            "error": code,
            "message": message.into(),
        })),
    )
        .into_response()
}

fn validate_host_header(
    headers: &HeaderMap,
    allowed_hosts: &[String],
    allow_any_host: bool,
) -> Result<(), Response> {
    if allowed_hosts.is_empty() {
        if allow_any_host {
            return Ok(());
        }
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "Host header rejected: allowed_hosts is not configured",
        ));
    }
    let Some(raw) = headers.get(header::HOST) else {
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "Host header is required",
        ));
    };
    let host = raw.to_str().map_err(|_| {
        http_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "Host header is not valid ASCII",
        )
    })?;
    let host_lc = host.trim().to_ascii_lowercase();
    let allowed = allowed_hosts
        .iter()
        .any(|entry| entry.trim().eq_ignore_ascii_case(&host_lc));
    if !allowed {
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "Host header is not allowed",
        ));
    }
    Ok(())
}

fn validate_origin_header(headers: &HeaderMap, allowed_origins: &[String]) -> Result<(), Response> {
    let Some(raw) = headers.get(header::ORIGIN) else {
        return Ok(());
    };
    if allowed_origins.is_empty() {
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "origin_not_allowed",
            "Origin header rejected: browser origins are disabled",
        ));
    }
    let origin = raw.to_str().map_err(|_| {
        http_error(
            StatusCode::FORBIDDEN,
            "origin_not_allowed",
            "Origin header is not valid ASCII",
        )
    })?;
    let origin_lc = origin.trim().to_ascii_lowercase();
    let allowed = allowed_origins
        .iter()
        .any(|entry| entry.trim().eq_ignore_ascii_case(&origin_lc));
    if !allowed {
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "origin_not_allowed",
            "Origin header is not allowed",
        ));
    }
    Ok(())
}

fn validate_content_type(headers: &HeaderMap) -> Result<(), Response> {
    let Some(raw) = headers.get(header::CONTENT_TYPE) else {
        return Err(http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type: application/json is required",
        ));
    };
    let ct = raw.to_str().map_err(|_| {
        http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type header is not valid ASCII",
        )
    })?;
    let media_type = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type != "application/json" {
        return Err(http_error(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/json",
        ));
    }
    Ok(())
}

fn validate_protocol_version_header(headers: &HeaderMap) -> Result<(), Response> {
    let Some(raw) = headers.get("mcp-protocol-version") else {
        return Ok(());
    };
    let version = raw.to_str().map_err(|_| {
        http_error(
            StatusCode::BAD_REQUEST,
            "unsupported_protocol_version",
            "MCP-Protocol-Version header is not valid ASCII",
        )
    })?;
    if !SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&version.trim()) {
        return Err(http_error(
            StatusCode::BAD_REQUEST,
            "unsupported_protocol_version",
            "unsupported MCP-Protocol-Version",
        ));
    }
    Ok(())
}

fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    if let Some(req) = requested {
        for &supported in SUPPORTED_MCP_PROTOCOL_VERSIONS {
            if supported == req.trim() {
                return supported;
            }
        }
    }
    MCP_PROTOCOL_VERSION_2025_06_18
}

const MAX_XFF_HEADER_LEN: usize = 4096;
const MAX_XFF_ENTRIES: usize = 64;

struct OptionalPeerIp(Option<IpAddr>);

impl<S: Send + Sync> FromRequestParts<S> for OptionalPeerIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ci| canonicalize_ip(ci.0.ip()));
        Ok(Self(ip))
    }
}

/// Formats a canonicalized IP address into a rate-limit bucket key, grouping
/// IPv6 addresses by `/64` so a single IPv6 subnet cannot exhaust the limiter map.
fn format_peer_bucket(ip: IpAddr) -> String {
    match canonicalize_ip(ip) {
        IpAddr::V4(v4) => format!("ip:{v4}"),
        IpAddr::V6(v6) => {
            let prefix64 = u128::from_be_bytes(v6.octets()) & (!0u128 << 64);
            format!("ip:{}/64", std::net::Ipv6Addr::from(prefix64))
        }
    }
}

/// Computes a bounded, spoof-resistant rate-limit bucket key for unauthenticated
/// or pre-auth requests.
///
/// - Uses the verified peer `IpAddr` from `ConnectInfo<SocketAddr>` (canonicalizing
///   IPv4-mapped IPv6 addresses to IPv4 and grouping IPv6 addresses by `/64`) when
///   available, falling back to the bounded constant `"peer:unknown"` in tests
///   without `ConnectInfo`.
/// - Only parses `X-Forwarded-For` when the peer IP matches `trusted_proxies`,
///   walking all `X-Forwarded-For` header lines from last to first and entries
///   right to left within each line, enforcing bounded total length and entry count,
///   and selecting the rightmost untrusted strictly parsed `IpAddr`.
/// - Never stores raw caller-supplied header values or `Host` headers as keys.
fn unauth_bucket_key(
    peer_ip: Option<IpAddr>,
    headers: &HeaderMap,
    trusted_proxies: &[IpCidr],
) -> String {
    let Some(raw_peer) = peer_ip else {
        return "peer:unknown".to_string();
    };
    let peer = canonicalize_ip(raw_peer);
    let is_trusted_proxy = trusted_proxies.iter().any(|cidr| cidr.contains_ip(peer));
    if !is_trusted_proxy {
        return format_peer_bucket(peer);
    }
    let xff_headers: Vec<&HeaderValue> = headers.get_all("x-forwarded-for").iter().collect();
    let total_bytes: usize = xff_headers.iter().map(|h| h.len()).sum();
    if total_bytes <= MAX_XFF_HEADER_LEN && xff_headers.len() <= MAX_XFF_ENTRIES {
        let mut inspected = 0usize;
        for raw_xff in xff_headers.into_iter().rev() {
            let Ok(xff) = raw_xff.to_str() else {
                return format_peer_bucket(peer);
            };
            for part in xff.rsplit(',') {
                let trimmed = part.trim();
                if trimmed.is_empty() {
                    continue;
                }
                inspected += 1;
                if inspected > MAX_XFF_ENTRIES {
                    return format_peer_bucket(peer);
                }
                let Ok(parsed_ip) = trimmed.parse::<IpAddr>() else {
                    return format_peer_bucket(peer);
                };
                let canonical = canonicalize_ip(parsed_ip);
                if !trusted_proxies
                    .iter()
                    .any(|cidr| cidr.contains_ip(canonical))
                {
                    return format_peer_bucket(canonical);
                }
            }
        }
    }
    format_peer_bucket(peer)
}

fn auth_error_response_without_audit(err: McpAuthError) -> Response {
    let (status, code, client_msg) = match err {
        McpAuthError::MissingToken => (
            StatusCode::UNAUTHORIZED,
            "missing_token",
            "authentication required",
        ),
        McpAuthError::InvalidToken | McpAuthError::DuplicateToken => (
            StatusCode::UNAUTHORIZED,
            "invalid_token",
            "invalid credentials",
        ),
        McpAuthError::InvalidPrincipal(detail) => {
            eprintln!("mcp auth invalid principal: {detail}");
            (
                StatusCode::UNAUTHORIZED,
                "invalid_principal",
                "invalid credentials",
            )
        }
        McpAuthError::Backend(detail) => {
            eprintln!("mcp auth backend error: {detail}");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "auth_backend_error",
                "authentication service unavailable",
            )
        }
    };
    http_error(status, code, client_msg)
}

fn auth_error_response(st: &McpServerState, method: &str, err: McpAuthError) -> Response {
    let audit_reason = match &err {
        McpAuthError::MissingToken => "missing_token",
        McpAuthError::InvalidToken | McpAuthError::DuplicateToken => "invalid_token",
        McpAuthError::InvalidPrincipal(_) => "invalid_principal",
        McpAuthError::Backend(_) => "auth_backend_error",
    };
    st.audit
        .emit(McpAuditEvent::auth_denied(method, audit_reason));
    auth_error_response_without_audit(err)
}

async fn authenticate_and_rate_limit(
    st: &McpServerState,
    headers: &HeaderMap,
    peer_bucket: &str,
    req_id: &Option<Value>,
    method: &str,
) -> Result<McpCallContext, Response> {
    // Acquire an in-flight pre-auth slot in the dedicated failed-auth bucket
    // BEFORE invoking the authenticator. In-flight slots are tracked separately
    // from failures and released automatically by RAII Drop if the request
    // succeeds or is aborted, while failures convert the slot into a recorded
    // failure so concurrent bad-token bursts cannot exceed the cap.
    let auth_bucket = format!("auth:{peer_bucket}");
    let permit = match st.unauth_rate_limiter.acquire_auth_slot(&auth_bucket).await {
        Ok(p) => p,
        Err(limit_err) => {
            st.audit
                .emit(McpAuditEvent::auth_denied(method, "unauth_rate_limited"));
            return Err(http_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!(
                    "rate limit exceeded; retry after {}s",
                    limit_err.retry_after_secs
                ),
            ));
        }
    };
    // Run authentication and permit settlement inside a spawned task so an
    // HTTP client disconnect mid-authentication cannot drop the failure record
    // from the rate-limit window or skip the auth_denied audit event.
    let authenticator = st.authenticator.clone();
    let audit = st.audit.clone();
    let headers_owned = headers.clone();
    let method_owned = method.to_string();
    let auth_timeout = st.auth_timeout;
    let auth_handle = tokio::spawn(async move {
        let (outcome, audit_reason_override) =
            match tokio::time::timeout(auth_timeout, authenticator.authenticate(&headers_owned))
                .await
            {
                Ok(Ok(p)) => match p.validate() {
                    Ok(()) => {
                        drop(permit);
                        return Ok(p);
                    }
                    Err(detail) => (McpAuthError::InvalidPrincipal(detail), None),
                },
                Ok(Err(err)) => (err, None),
                Err(_) => (
                    McpAuthError::Backend("authentication timed out".to_string()),
                    Some("auth_timeout"),
                ),
            };
        permit.record_failure();
        let audit_reason = audit_reason_override.unwrap_or(match &outcome {
            McpAuthError::MissingToken => "missing_token",
            McpAuthError::InvalidToken | McpAuthError::DuplicateToken => "invalid_token",
            McpAuthError::InvalidPrincipal(_) => "invalid_principal",
            McpAuthError::Backend(_) => "auth_backend_error",
        });
        audit.emit(McpAuditEvent::auth_denied(&method_owned, audit_reason));
        Err(outcome)
    });

    let principal = match auth_handle.await {
        Ok(Ok(p)) => p,
        Ok(Err(err)) => return Err(auth_error_response_without_audit(err)),
        Err(_) => {
            // `McpAuthPermit::drop` detects thread panicking and atomically records
            // the pre-auth failure while releasing the in-flight concurrency slot.
            return Err(auth_error_response(
                st,
                method,
                McpAuthError::Backend("authentication task panicked".to_string()),
            ));
        }
    };
    if let Err(limit_err) = st.rate_limiter.check(&principal) {
        st.audit.emit(McpAuditEvent::from_principal(
            &principal,
            method,
            None,
            "rate_limited",
            None,
            None,
            Some(limit_err.to_string()),
        ));
        return Err(jsonrpc_error(
            req_id.clone(),
            JSONRPC_RATE_LIMITED,
            limit_err.to_string(),
            Some(json!({ "retry_after_secs": limit_err.retry_after_secs })),
        ));
    }
    let bearer_token = if principal.trust_zone == TrustZone::InClusterPod {
        extract_bearer_token(headers).ok().map(str::to_string)
    } else {
        None
    };
    Ok(McpCallContext::new(principal, bearer_token).with_acl(st.acl.clone()))
}

async fn handle_mcp_post(
    State(st): State<McpServerState>,
    OptionalPeerIp(peer_ip): OptionalPeerIp,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = validate_host_header(&headers, &st.allowed_hosts, st.allow_any_host) {
        return resp;
    }
    if let Err(resp) = validate_origin_header(&headers, &st.allowed_origins) {
        return resp;
    }
    if let Err(resp) = validate_content_type(&headers) {
        return resp;
    }
    if let Err(resp) = validate_protocol_version_header(&headers) {
        return resp;
    }
    if body.len() > st.max_body_bytes {
        return http_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            format!("request body exceeds {} bytes", st.max_body_bytes),
        );
    }

    let req = match parse_jsonrpc_request(&body) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let peer_bucket = unauth_bucket_key(peer_ip, &headers, &st.trusted_proxies);

    // JSON-RPC notifications (no `id`) under `notifications/*` return 202 Accepted.
    // Use a dedicated anonymous bucket so unauthenticated notifications cannot
    // exhaust the failed-auth bucket and lock out valid bearer tokens.
    if !req.has_id && req.method.starts_with("notifications/") {
        let anon_bucket = format!("anon:{peer_bucket}");
        if let Err(limit_err) = st.anon_rate_limiter.check_key(&anon_bucket) {
            return http_error(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                format!(
                    "rate limit exceeded; retry after {}s",
                    limit_err.retry_after_secs
                ),
            );
        }
        return StatusCode::ACCEPTED.into_response();
    }

    // Non-notification methods MUST include an `id`; notifications must never execute RPCs/tools.
    if !req.has_id {
        return jsonrpc_error(
            None,
            JSONRPC_INVALID_REQUEST,
            "request requires an 'id'",
            None,
        );
    }

    match req.method.as_str() {
        "initialize" => {
            if let Err(resp) =
                authenticate_and_rate_limit(&st, &headers, &peer_bucket, &req.id, "initialize")
                    .await
            {
                return resp;
            }
            let requested = req.params.get("protocolVersion").and_then(Value::as_str);
            let negotiated = negotiate_protocol_version(requested);
            jsonrpc_result(
                req.id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "agent-resource",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                }),
            )
        }
        "ping" => {
            let anon_bucket = format!("anon:{peer_bucket}");
            if let Err(limit_err) = st.anon_rate_limiter.check_key(&anon_bucket) {
                return jsonrpc_error(
                    req.id,
                    JSONRPC_RATE_LIMITED,
                    limit_err.to_string(),
                    Some(json!({ "retry_after_secs": limit_err.retry_after_secs })),
                );
            }
            jsonrpc_result(req.id, json!({}))
        }
        "tools/list" => {
            let ctx = match authenticate_and_rate_limit(
                &st,
                &headers,
                &peer_bucket,
                &req.id,
                "tools/list",
            )
            .await
            {
                Ok(c) => c,
                Err(resp) => return resp,
            };
            let allowed = st.acl.allowed_tools(&ctx.principal, MCP_TOOL_CATALOG);
            let tools: Vec<McpToolDefinition> = standard_tool_definitions()
                .into_iter()
                .filter(|def| allowed.contains(&def.name))
                .collect();
            jsonrpc_result(req.id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let ctx = match authenticate_and_rate_limit(
                &st,
                &headers,
                &peer_bucket,
                &req.id,
                "tools/call",
            )
            .await
            {
                Ok(c) => c,
                Err(resp) => return resp,
            };
            let Some(tool_name) = req
                .params
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return jsonrpc_error(
                    req.id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call requires a non-empty string 'name'",
                    None,
                );
            };
            let arguments = req
                .params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !arguments.is_object() {
                return jsonrpc_error(
                    req.id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call 'arguments' must be a JSON object",
                    None,
                );
            }

            let call = match McpToolCall::parse(tool_name, arguments) {
                Ok(c) => c,
                Err(McpToolParseError::UnknownTool(unknown)) => {
                    st.audit.emit(McpAuditEvent::from_principal(
                        &ctx.principal,
                        &unknown,
                        None,
                        "unknown_tool",
                        None,
                        None,
                        Some("tool not in catalog".to_string()),
                    ));
                    return jsonrpc_error(
                        req.id,
                        JSONRPC_METHOD_NOT_FOUND,
                        format!("unknown tool '{unknown}'"),
                        None,
                    );
                }
                Err(McpToolParseError::InvalidParams(msg)) => {
                    st.audit.emit(McpAuditEvent::from_principal(
                        &ctx.principal,
                        tool_name,
                        None,
                        "invalid_params",
                        None,
                        None,
                        Some(msg.clone()),
                    ));
                    return jsonrpc_error(req.id, JSONRPC_INVALID_PARAMS, msg, None);
                }
            };

            let mut known_kinds = st.known_access_kinds.clone();
            known_kinds.extend(st.executor.known_access_kinds());
            let targets = call.targets_with_known_access_kinds(&known_kinds);
            let (audit_target, audit_target_count, audit_target_digest) =
                McpToolCall::audit_target_meta_for(&targets);

            // Stricter rate limit bucket for mutating tools.
            if call.is_mutating()
                && let Err(limit_err) = st.mutating_rate_limiter.check(&ctx.principal)
            {
                st.audit.emit(McpAuditEvent::from_principal_with_targets(
                    &ctx.principal,
                    call.tool_name(),
                    audit_target,
                    audit_target_count,
                    audit_target_digest,
                    "rate_limited",
                    None,
                    None,
                    Some(limit_err.to_string()),
                ));
                return jsonrpc_error(
                    req.id,
                    JSONRPC_RATE_LIMITED,
                    limit_err.to_string(),
                    Some(json!({ "retry_after_secs": limit_err.retry_after_secs })),
                );
            }

            // Fail-closed multi-layer ACL check across the FULL normalized target set.
            match st
                .acl
                .evaluate_targets(&ctx.principal, call.tool_name(), &targets)
            {
                McpAclDecision::Allow => {}
                McpAclDecision::Deny { layer, reason } => {
                    st.audit.emit(McpAuditEvent::from_principal_with_targets(
                        &ctx.principal,
                        call.tool_name(),
                        audit_target,
                        audit_target_count,
                        audit_target_digest,
                        "deny",
                        Some(layer),
                        None,
                        Some(reason),
                    ));
                    // Return generic error to client without leaking internal ACL rule IDs or layers.
                    return jsonrpc_error(req.id, JSONRPC_FORBIDDEN, "forbidden", None);
                }
            }

            // Spawn execution + audit emission so a mid-request HTTP client
            // disconnect cannot drop the completion audit record.
            let tool_name_static = call.tool_name();
            let executor = st.executor.clone();
            let audit = st.audit.clone();
            let principal_for_panic = ctx.principal.clone();
            let audit_target_for_panic = audit_target.clone();
            let audit_digest_for_panic = audit_target_digest.clone();
            let handle = tokio::spawn(async move {
                let output = executor.execute(&ctx, call).await;
                audit.emit(McpAuditEvent::from_principal_with_targets(
                    &ctx.principal,
                    tool_name_static,
                    audit_target,
                    audit_target_count,
                    audit_target_digest,
                    output.decision.clone().unwrap_or_else(|| {
                        if output.is_error { "error" } else { "executed" }.to_string()
                    }),
                    None,
                    output.approval_id.clone(),
                    output.reason.clone(),
                ));
                output
            });

            match handle.await {
                Ok(output) => jsonrpc_result(req.id, output.to_call_tool_result()),
                Err(_) => {
                    st.audit.emit(McpAuditEvent::from_principal_with_targets(
                        &principal_for_panic,
                        tool_name_static,
                        audit_target_for_panic,
                        audit_target_count,
                        audit_digest_for_panic,
                        "error",
                        None,
                        None,
                        Some("executor_task_failed".to_string()),
                    ));
                    jsonrpc_error(req.id, JSONRPC_INTERNAL_ERROR, "internal error", None)
                }
            }
        }
        other => {
            if let Err(resp) =
                authenticate_and_rate_limit(&st, &headers, &peer_bucket, &req.id, other).await
            {
                return resp;
            }
            jsonrpc_error(
                req.id,
                JSONRPC_METHOD_NOT_FOUND,
                format!("method '{other}' not found"),
                None,
            )
        }
    }
}

#[cfg(test)]
mod r1_remediation_tests {
    use super::*;
    use crate::mcp_acl::{McpAclEffect, McpAclRule};
    use tokio::net::TcpListener;

    struct HangingAuth;

    #[async_trait]
    impl McpAuthenticator for HangingAuth {
        async fn authenticate(&self, headers: &HeaderMap) -> Result<McpPrincipal, McpAuthError> {
            let tok = extract_bearer_token(headers)?;
            if tok == "hang" {
                std::future::pending::<()>().await;
                unreachable!()
            }
            Ok(McpPrincipal {
                trust_zone: TrustZone::ExternalAgent,
                org: "org-a".to_string(),
                workspace: "ws-a".to_string(),
                pod: None,
                agent: "agent-a".to_string(),
                token_id: "tok-ok".to_string(),
            })
        }
    }

    struct OkExec {
        kinds: Vec<String>,
    }

    #[async_trait]
    impl McpToolExecutor for OkExec {
        async fn execute(
            &self,
            _ctx: &McpCallContext,
            _call: McpToolCall,
        ) -> McpToolExecutionOutput {
            McpToolExecutionOutput::ok(json!({ "ok": true }))
        }

        fn known_access_kinds(&self) -> Vec<String> {
            self.kinds.clone()
        }
    }

    #[tokio::test]
    async fn hanging_authenticator_times_out_and_releases_auth_slot() {
        let allow_all = McpAclRule {
            id: Some("allow".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::ExternalAgent],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        let acl = Arc::new(McpAclPolicy::try_new(vec![allow_all]).unwrap());
        let state = McpServerState::new(
            Arc::new(HangingAuth),
            acl,
            Arc::new(OkExec { kinds: Vec::new() }),
        )
        .with_allow_any_host(true)
        .with_unauth_rate_limiter(McpRateLimiter::new(1, Duration::from_millis(80)))
        .with_auth_timeout(Duration::from_millis(50));
        let app = mcp_router(state);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let client = reqwest::Client::new();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_2025_06_18 }
        });

        // Client starts a request with a hanging authenticator and disconnects mid-flight.
        let _ = client
            .post(format!("http://{addr}/mcp"))
            .header(header::AUTHORIZATION, "Bearer hang")
            .timeout(Duration::from_millis(20))
            .json(&body)
            .send()
            .await;

        // Wait past auth_timeout (50ms) + rate-limit window (80ms) so the slot is freed and cooled down.
        tokio::time::sleep(Duration::from_millis(180)).await;

        // Subsequent valid caller must NOT be permanently blocked by the disconnected hanging request.
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .header(header::AUTHORIZATION, "Bearer valid")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "valid caller must succeed after hanging auth slot times out and releases"
        );
    }

    #[tokio::test]
    async fn access_status_bare_target_expands_known_kinds_against_deny_rule() {
        let allow_all = McpAclRule {
            id: Some("allow".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::ExternalAgent],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        let deny_db_read = McpAclRule {
            id: Some("deny-db".to_string()),
            effect: McpAclEffect::Deny,
            tools: vec!["access_status".to_string()],
            targets: vec!["db-read/*".to_string()],
            ..allow_all.clone()
        };
        let acl = Arc::new(McpAclPolicy::try_new(vec![allow_all, deny_db_read]).unwrap());
        let state = McpServerState::new(
            Arc::new(HangingAuth),
            acl,
            Arc::new(OkExec {
                kinds: vec!["db-read".to_string(), "metrics".to_string()],
            }),
        )
        .with_allow_any_host(true);
        let app = mcp_router(state);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let client = reqwest::Client::new();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "access_status",
                "arguments": { "target": "prod-db" }
            }
        });
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .header(header::AUTHORIZATION, "Bearer valid")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let v: Value = resp.json().await.unwrap();
        assert_eq!(
            v["error"]["code"].as_i64(),
            Some(JSONRPC_FORBIDDEN),
            "Deny db-read/* must block bare access_status target 'prod-db', got: {v}"
        );
    }

    #[tokio::test]
    async fn panicking_authenticator_counts_toward_pre_auth_rate_limit() {
        struct PanickingAuth;
        #[async_trait]
        impl McpAuthenticator for PanickingAuth {
            async fn authenticate(
                &self,
                _headers: &HeaderMap,
            ) -> Result<McpPrincipal, McpAuthError> {
                panic!("simulated authenticator panic");
            }
        }
        struct NoopExec;
        #[async_trait]
        impl McpToolExecutor for NoopExec {
            async fn execute(
                &self,
                _ctx: &McpCallContext,
                _call: McpToolCall,
            ) -> McpToolExecutionOutput {
                McpToolExecutionOutput::ok(json!({}))
            }
        }
        let allow_all = McpAclRule {
            id: Some("allow-all".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        let acl = Arc::new(McpAclPolicy::try_new(vec![allow_all]).unwrap());
        let state = McpServerState::new(Arc::new(PanickingAuth), acl, Arc::new(NoopExec))
            .with_allow_any_host(true)
            .with_unauth_rate_limiter(McpRateLimiter::new(1, Duration::from_secs(60)));
        let app = mcp_router(state);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let client = reqwest::Client::new();
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
        });

        // First call panics inside the spawned authenticator task -> 503 and consumes the 1-slot limit.
        let r1 = client
            .post(format!("http://{addr}/mcp"))
            .header(header::AUTHORIZATION, "Bearer panic-token")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Second call must be rate limited (429), proving the panic recorded a pre-auth failure.
        let r2 = client
            .post(format!("http://{addr}/mcp"))
            .header(header::AUTHORIZATION, "Bearer panic-token")
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(
            r2.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "panicking authenticator must count toward pre-auth rate limit"
        );
    }
}

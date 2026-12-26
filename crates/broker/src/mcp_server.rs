use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::mcp_acl::{
    McpAclDecision, McpAclPolicy, McpAuditEvent, McpAuditSink, McpAuthError, McpAuthenticator,
    McpPrincipal, McpRateLimiter, NoopAuditSink,
};

/// Latest supported MCP Streamable HTTP protocol version.
pub const MCP_PROTOCOL_VERSION_2025_06_18: &str = "2025-06-18";
/// Previous supported MCP Streamable HTTP protocol version.
pub const MCP_PROTOCOL_VERSION_2025_03_26: &str = "2025-03-26";
/// Ordered list of supported MCP protocol versions (newest first).
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &[
    MCP_PROTOCOL_VERSION_2025_06_18,
    MCP_PROTOCOL_VERSION_2025_03_26,
];

/// Default maximum HTTP request body size for `POST /mcp` (64 KiB).
pub const DEFAULT_MCP_MAX_BODY_BYTES: usize = 64 << 10;
/// Default per-principal rate limit budget for `tools/call`.
pub const DEFAULT_MCP_RATE_LIMIT_REQUESTS: usize = 60;
/// Default per-principal rate limit window for `tools/call`.
pub const DEFAULT_MCP_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);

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
];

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
                    "target": { "type": "string", "description": "Target node name." },
                    "nodes": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Target nodes requested for the SSH lease."
                    },
                    "minutes": { "type": "integer", "minimum": 1, "description": "Lease duration in minutes." },
                    "public_key": { "type": "string", "description": "SSH public key to certify." },
                    "reason": { "type": "string", "description": "Justification for the SSH lease." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." }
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
                    "target": { "type": "string", "description": "Optional access kind or target." }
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
                    "target": { "type": "string", "description": "Access kind or resource target." },
                    "kind": { "type": "string", "description": "Access kind name." },
                    "minutes": { "type": "integer", "minimum": 1, "description": "Grant duration in minutes." },
                    "reason": { "type": "string", "description": "Justification for the access grant." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." }
                },
                "required": ["kind", "reason"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "access_revoke".to_string(),
            description: "Revoke an active access grant.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "target": { "type": "string", "description": "Access kind or resource target." },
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
                    "target": { "type": "string", "description": "Optional target identifier." },
                    "cidrs": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Destination CIDR prefixes."
                    },
                    "ports": {
                        "type": "array",
                        "items": { "type": "integer", "minimum": 1, "maximum": 65535 },
                        "description": "Destination TCP/UDP ports."
                    },
                    "minutes": { "type": "integer", "minimum": 1, "description": "Grant duration in minutes." },
                    "reason": { "type": "string", "description": "Justification for the egress grant." },
                    "approval_id": { "type": "string", "description": "Settled structured approval identifier." }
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
                    "target": { "type": "string", "description": "Optional CIDR or grant target." },
                    "reason": { "type": "string", "description": "Optional revocation reason." }
                },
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
        "resource_raise" | "ssh_lease" | "access_grant" | "egress_grant"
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

/// Pluggable execution backend for MCP `tools/call` requests.
#[async_trait]
pub trait McpToolExecutor: Send + Sync {
    async fn execute(
        &self,
        principal: &McpPrincipal,
        tool: &str,
        target: Option<&str>,
        arguments: &Value,
    ) -> McpToolExecutionOutput;
}

/// Configuration and runtime dependencies for the stateless Streamable HTTP MCP server.
#[derive(Clone)]
pub struct McpServerState {
    pub authenticator: Arc<dyn McpAuthenticator>,
    pub acl: Arc<McpAclPolicy>,
    pub rate_limiter: McpRateLimiter,
    pub audit: Arc<dyn McpAuditSink>,
    pub executor: Arc<dyn McpToolExecutor>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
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
            audit: Arc::new(NoopAuditSink),
            executor,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            max_body_bytes: DEFAULT_MCP_MAX_BODY_BYTES,
        }
    }

    pub fn with_rate_limiter(mut self, rate_limiter: McpRateLimiter) -> Self {
        self.rate_limiter = rate_limiter;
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

    pub fn with_allowed_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_origins = origins;
        self
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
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

/// Uses `axum::Json` locally so imports stay explicit.
use axum::Json;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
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

fn validate_host_header(headers: &HeaderMap, allowed_hosts: &[String]) -> Result<(), Response> {
    if allowed_hosts.is_empty() {
        return Ok(());
    }
    let Some(raw) = headers.get(header::HOST) else {
        return Err(http_error(
            StatusCode::FORBIDDEN,
            "invalid_host",
            "Host header is required when allowed_hosts is configured",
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
            "Host header is not in allowed_hosts",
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
            "Origin header is not in allowed_origins",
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
            format!("unsupported MCP-Protocol-Version '{version}'"),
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

fn extract_target(arguments: &Value) -> Option<&str> {
    arguments
        .get("target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            arguments
                .get("kind")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            arguments
                .get("nodes")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        })
}

fn auth_error_response(err: McpAuthError) -> Response {
    let (status, code) = match err {
        McpAuthError::MissingToken => (StatusCode::UNAUTHORIZED, "missing_token"),
        McpAuthError::InvalidToken => (StatusCode::UNAUTHORIZED, "invalid_token"),
        McpAuthError::InvalidPrincipal(_) => (StatusCode::UNAUTHORIZED, "invalid_principal"),
        McpAuthError::Backend(_) => (StatusCode::SERVICE_UNAVAILABLE, "auth_backend_error"),
    };
    http_error(status, code, err.to_string())
}

async fn handle_mcp_post(
    State(st): State<McpServerState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = validate_host_header(&headers, &st.allowed_hosts) {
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

    let req: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return jsonrpc_error(None, JSONRPC_PARSE_ERROR, format!("parse error: {e}"), None);
        }
    };
    if req.jsonrpc != "2.0" {
        return jsonrpc_error(
            req.id,
            JSONRPC_INVALID_REQUEST,
            "jsonrpc must be '2.0'",
            None,
        );
    }

    match req.method.as_str() {
        "initialize" => {
            if let Err(err) = st.authenticator.authenticate(&headers).await {
                return auth_error_response(err);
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
        "notifications/initialized" => StatusCode::ACCEPTED.into_response(),
        "ping" => jsonrpc_result(req.id, json!({})),
        "tools/list" => {
            let principal = match st.authenticator.authenticate(&headers).await {
                Ok(p) => p,
                Err(err) => return auth_error_response(err),
            };
            let allowed = st.acl.allowed_tools(&principal, MCP_TOOL_CATALOG);
            let tools: Vec<McpToolDefinition> = standard_tool_definitions()
                .into_iter()
                .filter(|def| allowed.contains(&def.name))
                .collect();
            jsonrpc_result(req.id, json!({ "tools": tools }))
        }
        "tools/call" => {
            let principal = match st.authenticator.authenticate(&headers).await {
                Ok(p) => p,
                Err(err) => return auth_error_response(err),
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
            let target = extract_target(&arguments).map(str::to_string);

            // Rate limit before ACL evaluation and tool execution.
            if let Err(limit_err) = st.rate_limiter.check(&principal) {
                st.audit.emit(McpAuditEvent::from_principal(
                    &principal,
                    tool_name,
                    target.clone(),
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

            // Fail-closed multi-layer ACL check.
            match st.acl.evaluate(&principal, tool_name, target.as_deref()) {
                McpAclDecision::Allow => {}
                McpAclDecision::Deny { layer, reason } => {
                    st.audit.emit(McpAuditEvent::from_principal(
                        &principal,
                        tool_name,
                        target.clone(),
                        "deny",
                        Some(layer),
                        None,
                        Some(reason.clone()),
                    ));
                    return jsonrpc_error(
                        req.id,
                        JSONRPC_FORBIDDEN,
                        format!("forbidden at layer '{layer}': {reason}"),
                        Some(json!({ "layer": layer, "reason": reason })),
                    );
                }
            }

            if !MCP_TOOL_CATALOG.contains(&tool_name) {
                st.audit.emit(McpAuditEvent::from_principal(
                    &principal,
                    tool_name,
                    target.clone(),
                    "unknown_tool",
                    None,
                    None,
                    Some("tool not in catalog".to_string()),
                ));
                return jsonrpc_error(
                    req.id,
                    JSONRPC_METHOD_NOT_FOUND,
                    format!("unknown tool '{tool_name}'"),
                    None,
                );
            }

            let output = st
                .executor
                .execute(&principal, tool_name, target.as_deref(), &arguments)
                .await;

            st.audit.emit(McpAuditEvent::from_principal(
                &principal,
                tool_name,
                target,
                output.decision.clone().unwrap_or_else(|| {
                    if output.is_error { "error" } else { "executed" }.to_string()
                }),
                None,
                output.approval_id.clone(),
                output.reason.clone(),
            ));

            jsonrpc_result(req.id, output.to_call_tool_result())
        }
        other => jsonrpc_error(
            req.id,
            JSONRPC_METHOD_NOT_FOUND,
            format!("method '{other}' not found"),
            None,
        ),
    }
}

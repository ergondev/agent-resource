use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use agent_resource_broker::mcp_acl::{
    InMemoryAuditSink, McpAclEffect, McpAclPolicy, McpAclRule, McpPrincipal, McpRateLimiter,
    StaticBearerAuthenticator, TrustZone,
};
use agent_resource_broker::mcp_server::{
    MCP_PROTOCOL_VERSION_2025_03_26, MCP_PROTOCOL_VERSION_2025_06_18, McpServerState,
    McpToolExecutionOutput, McpToolExecutor, mcp_router,
};

struct StubExecutor;

#[async_trait]
impl McpToolExecutor for StubExecutor {
    async fn execute(
        &self,
        principal: &McpPrincipal,
        tool: &str,
        target: Option<&str>,
        _arguments: &Value,
    ) -> McpToolExecutionOutput {
        McpToolExecutionOutput::ok(json!({
            "ok": true,
            "tool": tool,
            "target": target,
            "agent": principal.agent,
        }))
    }
}

fn principal_pod() -> McpPrincipal {
    McpPrincipal {
        token_id: "tok-pod-1".to_string(),
        trust_zone: TrustZone::InClusterPod,
        org: "acme".to_string(),
        workspace: "ws-alpha".to_string(),
        pod: Some("agent-pod-1".to_string()),
        agent: "builder".to_string(),
    }
}

fn principal_external() -> McpPrincipal {
    McpPrincipal {
        token_id: "tok-ext-1".to_string(),
        trust_zone: TrustZone::ExternalAgent,
        org: "acme".to_string(),
        workspace: "ws-beta".to_string(),
        pod: None,
        agent: "observer".to_string(),
    }
}

async fn spawn_mcp(state: McpServerState) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = mcp_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

fn build_state(
    acl: McpAclPolicy,
    rate_limiter: McpRateLimiter,
    audit: Arc<InMemoryAuditSink>,
) -> McpServerState {
    let auth = StaticBearerAuthenticator::new()
        .with_token("secret-pod-token-1", principal_pod())
        .unwrap()
        .with_token("secret-ext-token-1", principal_external())
        .unwrap();
    McpServerState::new(Arc::new(auth), Arc::new(acl), Arc::new(StubExecutor))
        .with_rate_limiter(rate_limiter)
        .with_audit_sink(audit)
}

#[tokio::test]
async fn stateless_transport_rejects_get_delete_and_never_sets_session_id() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let state = build_state(
        McpAclPolicy::deny_all(),
        McpRateLimiter::new(10, Duration::from_secs(60)),
        audit,
    );
    let base = spawn_mcp(state).await;
    let client = reqwest::Client::new();

    let get_resp = client.get(format!("{base}/mcp")).send().await.unwrap();
    assert_eq!(get_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(get_resp.headers().get("allow").unwrap(), "POST");
    assert!(get_resp.headers().get("mcp-session-id").is_none());

    let del_resp = client.delete(format!("{base}/mcp")).send().await.unwrap();
    assert_eq!(del_resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(del_resp.headers().get("allow").unwrap(), "POST");
    assert!(del_resp.headers().get("mcp-session-id").is_none());

    let ping_resp = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(ping_resp.status(), StatusCode::OK);
    assert!(ping_resp.headers().get("mcp-session-id").is_none());
    let body: Value = ping_resp.json().await.unwrap();
    assert_eq!(body["result"], json!({}));
}

#[tokio::test]
async fn security_headers_host_origin_protocol_and_body_cap_enforced() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let state = build_state(
        McpAclPolicy::deny_all(),
        McpRateLimiter::new(10, Duration::from_secs(60)),
        audit,
    )
    .with_allowed_hosts(vec!["mcp.example.com".to_string()])
    .with_allowed_origins(vec!["https://allowed.example.com".to_string()])
    .with_max_body_bytes(256);
    let base = spawn_mcp(state).await;
    let client = reqwest::Client::new();

    // Disallowed Host header -> 403
    let bad_host = client
        .post(format!("{base}/mcp"))
        .header("host", "evil.example.com")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

    // Disallowed Origin (DNS rebinding guard) -> 403
    let bad_origin = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("origin", "https://attacker.example.com")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

    // Unknown MCP-Protocol-Version -> 400
    let bad_ver = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("origin", "https://allowed.example.com")
        .header("mcp-protocol-version", "2020-01-01")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

    // Oversized body -> 413
    let huge_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "ping",
        "params": { "pad": "x".repeat(512) }
    }))
    .unwrap();
    let too_large = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("content-type", "application/json")
        .body(huge_body)
        .send()
        .await
        .unwrap();
    assert_eq!(too_large.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // Missing auth on initialize -> 401
    let no_auth = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("mcp-protocol-version", MCP_PROTOCOL_VERSION_2025_03_26)
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_2025_03_26 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

    // Valid auth on initialize -> negotiated version
    let ok_init = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("authorization", "Bearer secret-pod-token-1")
        .header("mcp-protocol-version", MCP_PROTOCOL_VERSION_2025_06_18)
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_2025_03_26 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_init.status(), StatusCode::OK);
    let init_json: Value = ok_init.json().await.unwrap();
    assert_eq!(
        init_json["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION_2025_03_26
    );
    assert_eq!(init_json["result"]["serverInfo"]["name"], "agent-resource");
    assert_eq!(
        init_json["result"]["capabilities"]["tools"]["listChanged"],
        false
    );

    // notifications/initialized -> 202 Accepted with empty body
    let notif = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(notif.status(), StatusCode::ACCEPTED);
    assert!(notif.bytes().await.unwrap().is_empty());
}

#[tokio::test]
async fn empty_allowed_origins_denies_all_browser_origins() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let state = build_state(
        McpAclPolicy::deny_all(),
        McpRateLimiter::new(10, Duration::from_secs(60)),
        audit,
    );
    let base = spawn_mcp(state).await;
    let resp = reqwest::Client::new()
        .post(format!("{base}/mcp"))
        .header("origin", "https://any-browser.example.com")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tools_list_and_call_enforce_multi_layer_acl_rate_limit_and_secret_safe_audit() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let acl = McpAclPolicy::new(vec![
        McpAclRule {
            id: Some("allow-pod".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["acme".to_string()],
            workspaces: vec!["ws-alpha".to_string()],
            pods: vec!["agent-pod-1".to_string()],
            agents: vec!["builder".to_string()],
            tools: vec!["resource_self".to_string(), "ssh_lease".to_string()],
            targets: vec!["*".to_string()],
        },
        McpAclRule {
            id: Some("deny-prod-ssh".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["ssh_lease".to_string()],
            targets: vec!["node-prod".to_string()],
        },
    ]);
    let state = build_state(
        acl,
        McpRateLimiter::new(2, Duration::from_secs(60)),
        audit.clone(),
    );
    let base = spawn_mcp(state).await;
    let client = reqwest::Client::new();

    // Pod sees only resource_self and ssh_lease
    let pod_list: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = pod_list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["resource_self", "ssh_lease"]);

    // External agent sees zero tools
    let ext_list: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-ext-token-1")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(ext_list["result"]["tools"].as_array().unwrap().is_empty());

    // 1st call: allowed
    let call_ok: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "resource_self", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(call_ok["result"]["isError"], false);

    // 2nd call: explicit deny overrides allow -> -32003
    let call_deny: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": "ssh_lease", "arguments": { "target": "node-prod", "reason": "debug" } }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(call_deny["error"]["code"], -32003);

    // 3rd call: exceeds rate limit of 2 -> -32029
    let call_rl: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": "resource_self", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(call_rl["error"]["code"], -32029);

    // Verify audit trail is complete and NEVER leaks raw bearer tokens
    let events = audit.events();
    assert_eq!(events.len(), 3);
    let serialized = serde_json::to_string(&events).unwrap();
    assert!(!serialized.contains("secret-pod-token-1"));
    assert!(!serialized.contains("secret-ext-token-1"));
    assert_eq!(events[0].decision, "executed");
    assert_eq!(events[1].decision, "deny");
    assert_eq!(events[2].decision, "rate_limited");
}

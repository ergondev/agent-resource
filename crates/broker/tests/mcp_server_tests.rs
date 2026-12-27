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
    MCP_PROTOCOL_VERSION_2025_06_18, McpCallContext, McpServerState, McpToolCall,
    McpToolExecutionOutput, McpToolExecutor, mcp_router,
};

struct StubExecutor;

#[async_trait]
impl McpToolExecutor for StubExecutor {
    async fn execute(&self, ctx: &McpCallContext, call: McpToolCall) -> McpToolExecutionOutput {
        McpToolExecutionOutput::ok(json!({
            "ok": true,
            "tool": call.tool_name(),
            "targets": call.targets(),
            "agent": ctx.principal.agent,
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
        .with_allow_any_host(true)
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
    .with_allow_any_host(false)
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
        .header("mcp-protocol-version", MCP_PROTOCOL_VERSION_2025_06_18)
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_2025_06_18 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

    // Unsupported 2025-03-26 header -> 400 (only 2025-06-18 supported)
    let old_ver = client
        .post(format!("{base}/mcp"))
        .header("host", "mcp.example.com")
        .header("authorization", "Bearer secret-pod-token-1")
        .header("mcp-protocol-version", "2025-03-26")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(old_ver.status(), StatusCode::BAD_REQUEST);

    // Valid auth on initialize -> negotiated version 2025-06-18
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
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_2025_06_18 }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_init.status(), StatusCode::OK);
    let init_json: Value = ok_init.json().await.unwrap();
    assert_eq!(
        init_json["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION_2025_06_18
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
        McpRateLimiter::new(3, Duration::from_secs(60)),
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
    // L3: client-facing -32003 error must NOT leak internal ACL rule IDs or layers
    assert_eq!(call_deny["error"]["message"], "forbidden");
    assert!(call_deny["error"]["data"].is_null());
}

#[tokio::test]
async fn default_empty_allowed_hosts_fails_closed() {
    let auth = StaticBearerAuthenticator::new()
        .with_token("secret-pod-token-1", principal_pod())
        .unwrap();
    let state = McpServerState::new(
        Arc::new(auth),
        Arc::new(McpAclPolicy::deny_all()),
        Arc::new(StubExecutor),
    );
    let base = spawn_mcp(state).await;
    let resp = reqwest::Client::new()
        .post(format!("{base}/mcp"))
        .header("host", "evil.example")
        .header("content-type", "application/json")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn jsonrpc_conformance_and_typed_args_and_generic_errors() {
    use agent_resource_broker::mcp_acl::{McpAuthError, McpAuthenticator};

    struct FailingAuth;
    #[async_trait]
    impl McpAuthenticator for FailingAuth {
        async fn authenticate(
            &self,
            _headers: &axum::http::HeaderMap,
        ) -> Result<McpPrincipal, McpAuthError> {
            Err(McpAuthError::Backend(
                "internal sqlite path /secret/db.sqlite failed".to_string(),
            ))
        }
    }

    let audit = Arc::new(InMemoryAuditSink::new());
    let acl = McpAclPolicy::new(vec![McpAclRule {
        id: Some("allow-all".to_string()),
        effect: McpAclEffect::Allow,
        trust_zones: vec![TrustZone::InClusterPod],
        orgs: vec!["*".to_string()],
        workspaces: vec!["*".to_string()],
        pods: vec!["*".to_string()],
        agents: vec!["*".to_string()],
        tools: vec!["*".to_string()],
        targets: vec!["*".to_string()],
    }]);
    let state = build_state(
        acl,
        McpRateLimiter::new(50, Duration::from_secs(60)),
        audit.clone(),
    );
    let base = spawn_mcp(state).await;
    let client = reqwest::Client::new();

    // 1. Malformed JSON -> -32700 Parse error
    let parse_err: Value = client
        .post(format!("{base}/mcp"))
        .header("content-type", "application/json")
        .body("{not valid json")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(parse_err["error"]["code"], -32700);

    // 2. Batch JSON array -> -32600 Invalid Request
    let batch: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!([{"jsonrpc": "2.0", "id": 1, "method": "ping"}]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(batch["error"]["code"], -32600);

    // 3. Missing jsonrpc: "2.0" -> -32600 Invalid Request
    let invalid_req: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!({"id": 7, "method": "ping"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(invalid_req["error"]["code"], -32600);

    // 4. Object id -> -32600 Invalid Request
    let obj_id: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!({"jsonrpc": "2.0", "id": {"a": [1]}, "method": "ping"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(obj_id["error"]["code"], -32600);

    // 5. Notification tools/call (no id) -> -32600 Invalid Request (must not execute)
    let notif_call: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": { "name": "resource_self", "arguments": {} }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(notif_call["error"]["code"], -32600);

    // 6. notifications/cancelled -> 202 Accepted
    let notif_cancel = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/cancelled"}))
        .send()
        .await
        .unwrap();
    assert_eq!(notif_cancel.status(), StatusCode::ACCEPTED);

    // 7. Unknown arg and wrong type -> -32602 Invalid params
    let unknown_arg: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "resource_self",
                "arguments": { "bogus": 1, "target": 5 }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unknown_arg["error"]["code"], -32602);

    // 8. Conflicting target + nodes on ssh_lease -> -32602 Invalid params
    let conflicting: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer secret-pod-token-1")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": { "target": "node-dev", "nodes": ["node-prod"], "reason": "r" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(conflicting["error"]["code"], -32602);

    // 9. Unsupported HTTP methods -> 405 Method Not Allowed with Allow: POST
    for m in [
        reqwest::Method::PUT,
        reqwest::Method::OPTIONS,
        reqwest::Method::HEAD,
        reqwest::Method::GET,
    ] {
        let r = client
            .request(m.clone(), format!("{base}/mcp"))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED, "method {m}");
        assert_eq!(r.headers().get("allow").unwrap(), "POST", "method {m}");
    }

    // 10. L3 + L2: Backend auth error must NOT leak internal details & must be audited
    let fail_audit = Arc::new(InMemoryAuditSink::new());
    let fail_state = McpServerState::new(
        Arc::new(FailingAuth),
        Arc::new(McpAclPolicy::deny_all()),
        Arc::new(StubExecutor),
    )
    .with_allow_any_host(true)
    .with_audit_sink(fail_audit.clone());
    let fail_base = spawn_mcp(fail_state).await;
    let fail_resp = client
        .post(format!("{fail_base}/mcp"))
        .header("authorization", "Bearer super-secret-raw-token")
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(fail_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body_text = fail_resp.text().await.unwrap();
    assert!(!body_text.contains("sqlite"));
    assert!(!body_text.contains("/secret/"));
    assert!(!body_text.contains("super-secret-raw-token"));
    let evs = fail_audit.events();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].decision, "auth_denied");
    assert!(
        !serde_json::to_string(&evs)
            .unwrap()
            .contains("super-secret-raw-token")
    );
}

#[tokio::test]
async fn r2_null_id_rejected_and_unknown_methods_and_xff_rate_limited() {
    use agent_resource_broker::mcp_acl::{IpCidr, McpAuthError, McpAuthenticator};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingAuth(Arc<AtomicUsize>);
    #[async_trait]
    impl McpAuthenticator for CountingAuth {
        async fn authenticate(
            &self,
            headers: &axum::http::HeaderMap,
        ) -> Result<McpPrincipal, McpAuthError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            if headers.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer good-tok")
            {
                Ok(principal_external())
            } else {
                Err(McpAuthError::InvalidToken)
            }
        }
    }

    let auth_calls = Arc::new(AtomicUsize::new(0));
    let audit = Arc::new(InMemoryAuditSink::new());
    let state = McpServerState::new(
        Arc::new(CountingAuth(auth_calls.clone())),
        Arc::new(McpAclPolicy::deny_all()),
        Arc::new(StubExecutor),
    )
    .with_allow_any_host(true)
    .with_unauth_rate_limiter(McpRateLimiter::new(5, Duration::from_secs(60)))
    .with_rate_limiter(McpRateLimiter::new(3, Duration::from_secs(60)))
    .with_audit_sink(audit);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = mcp_router(state);
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();

    // #16: "id": null must be rejected with -32600 Invalid Request
    let null_id: Value = client
        .post(&url)
        .json(&json!({ "jsonrpc": "2.0", "id": null, "method": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(null_id["error"]["code"], -32600);

    // #9: Authenticated unknown methods consume per-principal rate limit before returning -32601
    let mut got_not_found = 0;
    let mut got_rate_limited = 0;
    for _ in 0..6 {
        let v: Value = client
            .post(&url)
            .bearer_auth("good-tok")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "nonexistent/method" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        match v["error"]["code"].as_i64() {
            Some(-32601) => got_not_found += 1,
            Some(-32029) => got_rate_limited += 1,
            other => panic!("unexpected code {other:?}: {v}"),
        }
    }
    assert_eq!(got_not_found, 3);
    assert_eq!(got_rate_limited, 3);

    // #1 + #7 + #8: Spoofed rotating X-Forwarded-For is ignored when trusted_proxies is empty,
    // and once the failed-auth bucket (5) is exhausted, authenticator is NOT called anymore.
    let calls_before = auth_calls.load(Ordering::SeqCst);
    let mut statuses = Vec::new();
    for i in 0..20 {
        let resp = client
            .post(&url)
            .header("x-forwarded-for", format!("198.51.100.{i}"))
            .bearer_auth("bad-tok")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))
            .send()
            .await
            .unwrap();
        statuses.push(resp.status());
    }
    let calls_after = auth_calls.load(Ordering::SeqCst);
    assert_eq!(
        calls_after - calls_before,
        5,
        "authenticator must not be invoked once peer IP is locked out"
    );
    assert_eq!(
        statuses.last().copied(),
        Some(StatusCode::TOO_MANY_REQUESTS)
    );

    // Trusted proxy X-Forwarded-For parses rightmost untrusted IP strictly
    let proxy_state = McpServerState::new(
        Arc::new(
            StaticBearerAuthenticator::new()
                .with_token("good-tok", principal_external())
                .unwrap(),
        ),
        Arc::new(McpAclPolicy::deny_all()),
        Arc::new(StubExecutor),
    )
    .with_allow_any_host(true)
    .with_trusted_proxies(vec![IpCidr::parse("127.0.0.0/8").unwrap()])
    .with_unauth_rate_limiter(McpRateLimiter::new(1, Duration::from_secs(60)));
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener2,
            mcp_router(proxy_state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let url2 = format!("http://{addr2}/mcp");
    let r1: Value = client
        .post(&url2)
        .header("x-forwarded-for", "203.0.113.10, 127.0.0.1")
        .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r1["result"], json!({}));
    // Same client IP hits rate limit of 1
    let r2: Value = client
        .post(&url2)
        .header("x-forwarded-for", "203.0.113.10, 127.0.0.1")
        .json(&json!({ "jsonrpc": "2.0", "id": 2, "method": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r2["error"]["code"], -32029);
    // Different untrusted client IP behind trusted proxy gets its own bucket
    let r3: Value = client
        .post(&url2)
        .header("x-forwarded-for", "203.0.113.11, 127.0.0.1")
        .json(&json!({ "jsonrpc": "2.0", "id": 3, "method": "ping" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(r3["result"], json!({}));
}

#[tokio::test]
async fn r3_regression_m3_m4_l4_l5_l6_l7() {
    use agent_resource_broker::mcp_acl::{IpCidr, McpAuthError, McpAuthenticator, NoopAuditSink};
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    let client = reqwest::Client::new();
    let rpc = |method: &str| json!({ "jsonrpc": "2.0", "id": 1, "method": method });

    // M3: Anonymous pings & notifications/initialized MUST NOT lock out valid bearer tokens.
    {
        let auth = Arc::new(
            StaticBearerAuthenticator::new()
                .with_token("good-tok", principal_external())
                .unwrap(),
        );
        let state = McpServerState::new(
            auth,
            Arc::new(McpAclPolicy::deny_all()),
            Arc::new(StubExecutor),
        )
        .with_allow_any_host(true)
        .with_unauth_rate_limiter(McpRateLimiter::new(5, Duration::from_secs(60)))
        .with_audit_sink(Arc::new(NoopAuditSink));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{addr}/mcp");

        // Exhaust anonymous ping bucket completely.
        for _ in 0..10 {
            let _ = client.post(&url).json(&rpc("ping")).send().await.unwrap();
        }
        // Pings themselves are rate-limited.
        let limited_ping: Value = client
            .post(&url)
            .json(&rpc("ping"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(limited_ping["error"]["code"], -32029);

        // Valid bearer token on the same peer IP MUST still succeed!
        let valid = client
            .post(&url)
            .bearer_auth("good-tok")
            .json(&rpc("tools/list"))
            .send()
            .await
            .unwrap();
        assert_eq!(valid.status(), StatusCode::OK);
    }

    // M4: Multiple X-Forwarded-For header lines walk from last to first so client-controlled
    // first line cannot bypass rate limits or lock out another client.
    {
        let auth = Arc::new(
            StaticBearerAuthenticator::new()
                .with_token("good-tok", principal_external())
                .unwrap(),
        );
        let state = McpServerState::new(
            auth,
            Arc::new(McpAclPolicy::deny_all()),
            Arc::new(StubExecutor),
        )
        .with_allow_any_host(true)
        .with_trusted_proxies(vec![IpCidr::parse("127.0.0.0/8").unwrap()])
        .with_unauth_rate_limiter(McpRateLimiter::new(5, Duration::from_secs(60)))
        .with_audit_sink(Arc::new(NoopAuditSink));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{addr}/mcp");

        let mut not_limited = 0;
        for i in 0..20 {
            let status = client
                .post(&url)
                .header("x-forwarded-for", format!("198.51.100.{i}"))
                .header("x-forwarded-for", "203.0.113.7")
                .bearer_auth("bad-tok")
                .json(&rpc("tools/list"))
                .send()
                .await
                .unwrap()
                .status();
            if status == StatusCode::UNAUTHORIZED {
                not_limited += 1;
            }
        }
        assert_eq!(
            not_limited, 5,
            "attacker rotating first XFF line must still be rate-limited on proxy-appended second line"
        );
        // Victim 203.0.113.50 with valid token is unaffected.
        let victim = client
            .post(&url)
            .header("x-forwarded-for", "203.0.113.50")
            .bearer_auth("good-tok")
            .json(&rpc("tools/list"))
            .send()
            .await
            .unwrap();
        assert_eq!(victim.status(), StatusCode::OK);
    }

    // L4: Concurrent bad-token burst cannot bypass the pre-auth rate limit cap.
    {
        struct SlowBadAuth(Arc<AtomicUsize>);
        #[async_trait]
        impl McpAuthenticator for SlowBadAuth {
            async fn authenticate(
                &self,
                _headers: &axum::http::HeaderMap,
            ) -> Result<McpPrincipal, McpAuthError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(150)).await;
                Err(McpAuthError::InvalidToken)
            }
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let state = McpServerState::new(
            Arc::new(SlowBadAuth(calls.clone())),
            Arc::new(McpAclPolicy::deny_all()),
            Arc::new(StubExecutor),
        )
        .with_allow_any_host(true)
        .with_unauth_rate_limiter(McpRateLimiter::new(5, Duration::from_secs(60)))
        .with_audit_sink(Arc::new(NoopAuditSink));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{addr}/mcp");
        let joins: Vec<_> = (0..40)
            .map(|_| {
                let c = client.clone();
                let u = url.clone();
                let body = rpc("tools/list");
                tokio::spawn(async move {
                    c.post(&u)
                        .bearer_auth("bad-tok")
                        .json(&body)
                        .send()
                        .await
                        .unwrap()
                        .status()
                })
            })
            .collect();
        for j in joins {
            j.await.unwrap();
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            5,
            "concurrent bad tokens must not exceed pre-auth budget"
        );
    }

    // L6: Dual-stack [::]:0 listener canonicalizes IPv4-mapped peers against trusted_proxies.
    {
        if let Ok(ln) = TcpListener::bind("[::]:0").await {
            let port = ln.local_addr().unwrap().port();
            let auth = Arc::new(
                StaticBearerAuthenticator::new()
                    .with_token("good-tok", principal_external())
                    .unwrap(),
            );
            let state = McpServerState::new(
                auth,
                Arc::new(McpAclPolicy::deny_all()),
                Arc::new(StubExecutor),
            )
            .with_allow_any_host(true)
            .with_trusted_proxies(vec![IpCidr::parse("127.0.0.0/8").unwrap()])
            .with_unauth_rate_limiter(McpRateLimiter::new(2, Duration::from_secs(60)))
            .with_audit_sink(Arc::new(NoopAuditSink));
            tokio::spawn(async move {
                axum::serve(
                    ln,
                    mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });
            let url = format!("http://127.0.0.1:{port}/mcp");
            for _ in 0..5 {
                let _ = client
                    .post(&url)
                    .header("x-forwarded-for", "203.0.113.1")
                    .bearer_auth("bad-tok")
                    .json(&rpc("tools/list"))
                    .send()
                    .await
                    .unwrap();
            }
            // Distinct XFF client behind dual-stack proxy is NOT locked out.
            let ok = client
                .post(&url)
                .header("x-forwarded-for", "203.0.113.2")
                .bearer_auth("good-tok")
                .json(&rpc("tools/list"))
                .send()
                .await
                .unwrap();
            assert_eq!(ok.status(), StatusCode::OK);
        }
    }

    // L5: Multi-target audit event records target_count and target_digest when truncated.
    {
        let audit = Arc::new(InMemoryAuditSink::new());
        let auth = Arc::new(
            StaticBearerAuthenticator::new()
                .with_token("good-tok", principal_external())
                .unwrap(),
        );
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
        let state = McpServerState::new(
            auth,
            Arc::new(McpAclPolicy::try_new(vec![allow_all]).unwrap()),
            Arc::new(StubExecutor),
        )
        .with_allow_any_host(true)
        .with_audit_sink(audit.clone());
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{addr}/mcp");
        let mut nodes: Vec<String> = (0..20)
            .map(|i| format!("decoy-node-number-{i:03}"))
            .collect();
        nodes.push("node-prod".into());
        let _ = client
            .post(&url)
            .bearer_auth("good-tok")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "ssh_lease",
                    "arguments": { "nodes": nodes, "reason": "r" }
                }
            }))
            .send()
            .await
            .unwrap();
        let ev = audit.events().last().unwrap().clone();
        assert_eq!(ev.target_count, Some(21));
        assert!(
            ev.target_digest
                .as_deref()
                .is_some_and(|d| d.starts_with("sha256:")),
            "truncated multi-target audit event must include target_digest"
        );
    }

    // L7: access_status emits composite "{kind}/{target}" or "{kind}/*" when kind is provided.
    {
        let c1 = McpToolCall::parse(
            "access_status",
            json!({ "kind": "db-read", "target": "prod-db" }),
        )
        .unwrap();
        assert_eq!(c1.targets(), vec!["db-read/prod-db".to_string()]);
        let c2 = McpToolCall::parse("access_status", json!({ "kind": "db-read" })).unwrap();
        assert_eq!(c2.targets(), vec!["db-read/*".to_string()]);
        let c3 = McpToolCall::parse("access_status", json!({ "target": "prod-db" })).unwrap();
        assert_eq!(c3.targets(), vec!["prod-db".to_string()]);
    }
}

#[tokio::test]
async fn r4_regression_m2_pre_auth_valid_tokens_never_locked_out() {
    use agent_resource_broker::mcp_acl::{IpCidr, McpAuthError, McpAuthenticator, NoopAuditSink};
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    struct SlowValidOrBadAuth;
    #[async_trait]
    impl McpAuthenticator for SlowValidOrBadAuth {
        async fn authenticate(
            &self,
            headers: &axum::http::HeaderMap,
        ) -> Result<McpPrincipal, McpAuthError> {
            tokio::time::sleep(Duration::from_millis(80)).await;
            if headers.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer good-tok")
            {
                Ok(principal_external())
            } else {
                Err(McpAuthError::InvalidToken)
            }
        }
    }

    let client = reqwest::Client::new();
    let rpc = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });

    // 1. Valid token from new address succeeds even after max_entries distinct addresses fail once,
    //    and IPv6 /64 addresses share a single bucket.
    {
        let auth = Arc::new(
            StaticBearerAuthenticator::new()
                .with_token("good-tok", principal_external())
                .unwrap(),
        );
        let state = McpServerState::new(
            auth,
            Arc::new(McpAclPolicy::deny_all()),
            Arc::new(StubExecutor),
        )
        .with_allow_any_host(true)
        .with_trusted_proxies(vec![IpCidr::parse("127.0.0.0/8").unwrap()])
        .with_unauth_rate_limiter(McpRateLimiter::with_max_entries(
            5,
            Duration::from_secs(60),
            8,
        ))
        .with_audit_sink(Arc::new(NoopAuditSink));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{addr}/mcp");

        for i in 0..16 {
            let status = client
                .post(&url)
                .header("x-forwarded-for", format!("198.51.100.{i}"))
                .bearer_auth("bad-tok")
                .json(&rpc)
                .send()
                .await
                .unwrap()
                .status();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let valid = client
            .post(&url)
            .header("x-forwarded-for", "203.0.113.99")
            .bearer_auth("good-tok")
            .json(&rpc)
            .send()
            .await
            .unwrap();
        assert_eq!(
            valid.status(),
            StatusCode::OK,
            "valid token from new address must succeed when unauth limiter map is full"
        );

        // IPv6 /64 grouping: 6 bad tokens from different hosts in the same /64 trigger 429.
        let mut saw_429 = false;
        for i in 1..=8 {
            let st = client
                .post(&url)
                .header("x-forwarded-for", format!("2001:db8:abcd:1::{i}"))
                .bearer_auth("bad-tok")
                .json(&rpc)
                .send()
                .await
                .unwrap()
                .status();
            if st == StatusCode::TOO_MANY_REQUESTS {
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "distinct IPv6 addresses within one /64 must share a single rate-limit bucket"
        );
    }

    // 2. 20 concurrent valid requests with slow authenticator and unauth limit=5 -> 0 rejected.
    // 3. 10 aborted valid requests during slow auth -> next valid request still returns 200.
    {
        let state = McpServerState::new(
            Arc::new(SlowValidOrBadAuth),
            Arc::new(McpAclPolicy::deny_all()),
            Arc::new(StubExecutor),
        )
        .with_allow_any_host(true)
        .with_unauth_rate_limiter(McpRateLimiter::new(5, Duration::from_secs(60)))
        .with_rate_limiter(McpRateLimiter::new(200, Duration::from_secs(60)))
        .with_audit_sink(Arc::new(NoopAuditSink));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{addr}/mcp");

        // 20 concurrent valid requests (4x the unauth limit of 5) must all return 200 OK.
        let joins: Vec<_> = (0..20)
            .map(|_| {
                let c = client.clone();
                let u = url.clone();
                let body = rpc.clone();
                tokio::spawn(async move {
                    c.post(&u)
                        .bearer_auth("good-tok")
                        .json(&body)
                        .send()
                        .await
                        .unwrap()
                        .status()
                })
            })
            .collect();
        let mut rejected = 0;
        for j in joins {
            if j.await.unwrap() != StatusCode::OK {
                rejected += 1;
            }
        }
        assert_eq!(
            rejected, 0,
            "concurrent valid requests must not be rejected by pre-auth limiter"
        );

        // Abort 10 valid requests mid-authentication via short client timeout.
        let short_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(20))
            .build()
            .unwrap();
        let aborts: Vec<_> = (0..10)
            .map(|_| {
                let c = short_client.clone();
                let u = url.clone();
                let body = rpc.clone();
                tokio::spawn(async move {
                    let _ = c.post(&u).bearer_auth("good-tok").json(&body).send().await;
                })
            })
            .collect();
        for a in aborts {
            let _ = a.await;
        }
        // Wait slightly for server handlers to observe disconnect / drop permits.
        tokio::time::sleep(Duration::from_millis(120)).await;

        let after_abort = client
            .post(&url)
            .bearer_auth("good-tok")
            .json(&rpc)
            .send()
            .await
            .unwrap();
        assert_eq!(
            after_abort.status(),
            StatusCode::OK,
            "aborted valid requests must release in-flight slots and never lock out valid tokens"
        );
    }
}

#[tokio::test]
async fn scope_tools_enforce_hierarchical_acl_and_deny_unknown_fields() {
    let audit = Arc::new(InMemoryAuditSink::new());
    let acl = McpAclPolicy::try_new(vec![
        McpAclRule {
            id: Some("allow-proj-a".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["acme".to_string()],
            workspaces: vec!["ws-alpha".to_string()],
            pods: vec!["agent-pod-1".to_string()],
            agents: vec!["builder".to_string()],
            tools: vec![
                "scope_status".to_string(),
                "scope_seal".to_string(),
                "scope_extend".to_string(),
            ],
            targets: vec!["project/proj-a".to_string(), "project/proj-a/*".to_string()],
        },
        McpAclRule {
            id: Some("deny-secret-thread".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["project/proj-a/thread/secret".to_string()],
        },
    ])
    .unwrap();

    let state = build_state(acl, McpRateLimiter::new(50, Duration::from_secs(60)), audit);
    let base = spawn_mcp(state).await;
    let client = reqwest::Client::new();

    // Allowed nested MicroTask path under project/proj-a/*
    let ok_resp: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "scope_extend",
                "arguments": {
                    "scope": "project/proj-a/thread/t1/task/k1",
                    "requested": { "cpu_milli": 2000, "storage_bytes": 10737418240u64 },
                    "reason": "build artifacts"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(ok_resp["result"]["isError"], false);

    // Denied child under explicitly denied parent thread
    let deny_resp: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "scope_status",
                "arguments": { "scope": "project/proj-a/thread/secret/task/k9" }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(deny_resp["error"]["code"], -32003);

    // Unknown field rejected by #[serde(deny_unknown_fields)] -> -32602
    let unknown_field: Value = client
        .post(format!("{base}/mcp"))
        .bearer_auth("secret-pod-token-1")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "scope_seal",
                "arguments": {
                    "scope": "project/proj-a",
                    "ceiling": { "cpu_milli": 4000 },
                    "reason": "cap",
                    "extra_bogus": true
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unknown_field["error"]["code"], -32602);
}

#[tokio::test]
async fn r5_low1_access_status_bare_target_matching_known_kind_blocked_by_bare_deny() {
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    struct KnownKindExecutor;
    #[async_trait]
    impl McpToolExecutor for KnownKindExecutor {
        async fn execute(
            &self,
            _ctx: &McpCallContext,
            call: McpToolCall,
        ) -> McpToolExecutionOutput {
            McpToolExecutionOutput::ok(json!({ "executed": call.tool_name() }))
        }
        fn known_access_kinds(&self) -> Vec<String> {
            vec!["db-read".to_string()]
        }
    }

    let allow_all = McpAclRule {
        id: Some("allow-all".to_string()),
        effect: McpAclEffect::Allow,
        trust_zones: vec![TrustZone::ExternalAgent],
        orgs: vec!["*".to_string()],
        workspaces: vec!["*".to_string()],
        pods: vec!["*".to_string()],
        agents: vec!["*".to_string()],
        tools: vec!["access_status".to_string()],
        targets: vec!["*".to_string()],
    };
    let deny_prod_db = McpAclRule {
        id: Some("deny-prod-db".to_string()),
        effect: McpAclEffect::Deny,
        targets: vec!["prod-db".to_string()],
        ..allow_all.clone()
    };
    let auth = Arc::new(
        StaticBearerAuthenticator::new()
            .with_token("good-tok", principal_external())
            .unwrap(),
    );
    let state = McpServerState::new(
        auth,
        Arc::new(McpAclPolicy::try_new(vec![allow_all, deny_prod_db]).unwrap()),
        Arc::new(KnownKindExecutor),
    )
    .with_allow_any_host(true);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            ln,
            mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let url = format!("http://{addr}/mcp");
    let client = reqwest::Client::new();

    // All three forms must be blocked consistently by the bare `Deny prod-db` rule.
    for args in [
        json!({ "target": "db-read" }),
        json!({ "kind": "db-read" }),
        json!({ "target": "db-read/*" }),
    ] {
        let resp = client
            .post(&url)
            .bearer_auth("good-tok")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "access_status",
                    "arguments": args,
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            body["error"]["code"],
            json!(-32003),
            "access_status with {args} must be denied (-32003 forbidden) by bare Deny prod-db; got {body}"
        );
    }

    // A bare target that is NOT a known access kind and NOT denied still succeeds.
    let ok_resp = client
        .post(&url)
        .bearer_auth("good-tok")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "access_status",
                "arguments": { "target": "staging-db" },
            }
        }))
        .send()
        .await
        .unwrap();
    let ok_body: serde_json::Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_body["result"]["isError"], json!(false));
}

#[tokio::test]
async fn r5_low3_aborted_bad_token_request_still_records_failure_and_rate_limits() {
    use agent_resource_broker::mcp_acl::{McpAuthError, McpAuthenticator};
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    struct SlowBadAuth;
    #[async_trait]
    impl McpAuthenticator for SlowBadAuth {
        async fn authenticate(
            &self,
            _headers: &axum::http::HeaderMap,
        ) -> Result<McpPrincipal, McpAuthError> {
            tokio::time::sleep(Duration::from_millis(80)).await;
            Err(McpAuthError::InvalidToken)
        }
    }

    let audit = Arc::new(InMemoryAuditSink::new());
    let state = McpServerState::new(
        Arc::new(SlowBadAuth),
        Arc::new(McpAclPolicy::deny_all()),
        Arc::new(StubExecutor),
    )
    .with_allow_any_host(true)
    .with_unauth_rate_limiter(McpRateLimiter::new(3, Duration::from_secs(60)))
    .with_audit_sink(audit.clone());

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            ln,
            mcp_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let url = format!("http://{addr}/mcp");
    let rpc = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });

    // Send 3 bad-token requests that disconnect after 20ms (while SlowBadAuth takes 80ms).
    let short_client = reqwest::Client::builder()
        .timeout(Duration::from_millis(20))
        .build()
        .unwrap();
    for _ in 0..3 {
        let _ = short_client
            .post(&url)
            .bearer_auth("bad-tok")
            .json(&rpc)
            .send()
            .await;
    }

    // Wait for the spawned auth tasks to finish and record their failures.
    tokio::time::sleep(Duration::from_millis(160)).await;

    // 4th request must now be rate-limited (429), proving aborted bad-token requests were counted.
    let client = reqwest::Client::new();
    let fourth = client
        .post(&url)
        .bearer_auth("bad-tok")
        .json(&rpc)
        .send()
        .await
        .unwrap();
    assert_eq!(
        fourth.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "aborted mid-auth bad-token requests must still count toward the rate-limit window"
    );
    assert!(
        audit.events().len() >= 3,
        "aborted bad-token requests must still emit auth_denied audit events"
    );
}

use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use async_trait::async_trait;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use agent_resource_broker::access::{AccessBroker, AccessKind};
use agent_resource_broker::approval_failover::ApprovalFailover;
use agent_resource_broker::common::PodCaller;
use agent_resource_broker::delegation::DelegationBroker;
use agent_resource_broker::delegation_ledger::MemDelegationLedger;
use agent_resource_broker::lan_egress::{LanEgressBroker, LanEgressConfig, parse_cidr_list};
use agent_resource_broker::ledger::MemLedger;
use agent_resource_broker::podraise::PodRaiser;
use agent_resource_broker::secret_gate::{DisabledSecretGate, SecretGateClient};
use agent_resource_broker::telemetry::PodTelemetry;
use agent_resource_broker::thread_grants::MemThreadGrantStore;
use agent_resource_broker::thread_root::ThreadRootRateLimiter;
use agent_resource_core::cgroup::Pressure;
use agent_resource_core::kube::KubeApi;
use agent_resource_core::memory_policy::{AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy};

use super::{
    BrokerState, DEFAULT_ACCESS_ANNOTATION, DEFAULT_ACCESS_LABEL, DEFAULT_APPROVAL_WINDOW,
    PodRaiseLog, broker_router, broker_router_with_extensions, default_host_pressure_provider,
    format_pod_raise_log,
};

struct StubSecretGate;

#[async_trait]
impl SecretGateClient for StubSecretGate {
    async fn relay(&self, caller: &PodCaller, body: Bytes) -> Response {
        let payload: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "pod": caller.pod,
                "received": payload,
            })),
        )
            .into_response()
    }

    async fn healthy(&self) -> Result<(), String> {
        Ok(())
    }
}

async fn start_mock_kube(pod_annotations: Arc<Mutex<HashMap<String, String>>>) -> String {
    let ann_get = pod_annotations.clone();
    let ann_patch = pod_annotations.clone();

    let app = Router::new()
        .route(
            "/apis/authentication.k8s.io/v1/tokenreviews",
            post(|Json(body): Json<Value>| async move {
                let auds: Vec<String> = body["spec"]["audiences"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                let tok = body["spec"]["token"].as_str().unwrap_or("");
                if tok == "pod-token" {
                    Json(json!({
                        "status": {
                            "authenticated": true,
                            "audiences": auds,
                            "user": {
                                "username": "system:serviceaccount:agents:agent-pod",
                                "extra": {
                                    "authentication.kubernetes.io/pod-name": ["agent-1"],
                                    "authentication.kubernetes.io/pod-uid": ["uid-agent-1"]
                                }
                            }
                        }
                    }))
                } else {
                    Json(json!({ "status": { "authenticated": false, "error": "invalid" } }))
                }
            }),
        )
        .route(
            "/api/v1/namespaces/agents/pods/agent-1",
            get(move || {
                let ann = ann_get.clone();
                async move {
                    let annotations = ann.lock().await.clone();
                    Json(json!({
                        "metadata": {
                            "name": "agent-1",
                            "uid": "uid-agent-1",
                            "resourceVersion": "42",
                            "labels": {
                                "agents.ergon.dev/session": "sess-1",
                                "agents.ergon.dev/machine": "node-a"
                            },
                            "annotations": annotations
                        },
                        "spec": {
                            "nodeName": "node-a",
                            "containers": [{
                                "name": "agent",
                                "resources": {
                                    "limits": {"memory": "8Gi", "cpu": "4"},
                                    "requests": {"memory": "4Gi", "cpu": "2"}
                                },
                                "env": [
                                    {"name": "T3CODE_THREAD_ID", "value": "thread-1"}
                                ]
                            }]
                        }
                    }))
                }
            })
            .patch(move |Json(body): Json<Value>| {
                let ann = ann_patch.clone();
                async move {
                    if let Some(obj) = body["metadata"]["annotations"].as_object() {
                        let mut guard = ann.lock().await;
                        for (k, v) in obj {
                            if v.is_null() {
                                guard.remove(k);
                            } else if let Some(s) = v.as_str() {
                                guard.insert(k.clone(), s.to_string());
                            }
                        }
                    }
                    StatusCode::OK
                }
            }),
        )
        .route(
            "/api/v1/namespaces/agents/pods/agent-1/resize",
            patch(|| async { StatusCode::OK }),
        )
        .route(
            "/apis/networking.k8s.io/v1/namespaces/agents/networkpolicies",
            get(|| async { Json(json!({"items": []})) }),
        );

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, app).await;
    });
    format!("http://{addr}")
}

fn minimal_broker_state(kube_base: &str, kube_tok: &std::path::Path) -> BrokerState {
    let http = reqwest::Client::new();
    let api = Arc::new(KubeApi::new(kube_base, kube_tok, http));
    BrokerState {
        pods: Arc::new(PodRaiser::new(api, "agents")),
        ledger: Arc::new(MemLedger::default()),
        thread_grants: Arc::new(MemThreadGrantStore::default()),
        approval_window: DEFAULT_APPROVAL_WINDOW,
        approvals: None,
        secret_gate: None,
        access: None,
        access_label: DEFAULT_ACCESS_LABEL.to_string(),
        access_annotation: DEFAULT_ACCESS_ANNOTATION.to_string(),
        lan_egress: None,
        delegation: None,
        ssh: None,
        exec: None,
        telemetry: Arc::new(PodTelemetry::new()),
        thread_root_limiter: Arc::new(Mutex::new(ThreadRootRateLimiter::default())),
        draining: Arc::new(AtomicBool::new(false)),
        auto_raise: AutoRaisePolicy::default(),
        soft_overhead: SoftOverheadPolicy::default(),
        host_pressure: default_host_pressure_provider("node-a".to_string()),
        extra_metrics: None,
    }
}

#[tokio::test]
async fn disabled_subsystems_return_503_not_404() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();
    let mut state = minimal_broker_state("http://127.0.0.1:1", &kube_tok);
    state.secret_gate = Some(Arc::new(DisabledSecretGate));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let post_routes = [
        "/access/grant",
        "/access/revoke",
        "/v1/delegate-admissions/reserve",
        "/v1/delegate-admissions/consume",
        "/ssh",
        "/ssh/lease",
        "/ssh/extend",
        "/ssh/renew",
        "/ssh/revoke",
        "/ssh/cancel",
        "/exec/run",
        "/egress/grant",
        "/egress/revoke",
        "/access/egress/grant",
        "/access/egress/revoke",
    ];
    for path in post_routes {
        let r = http
            .post(format!("{base}{path}"))
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        assert_ne!(
            r.status(),
            StatusCode::NOT_FOUND,
            "disabled POST {path} must never return 404"
        );
    }

    let get_routes = [
        "/access/status",
        "/ssh",
        "/ssh/status",
        "/exec/t3-owner",
        "/egress/status",
        "/access/egress/status",
    ];
    for path in get_routes {
        let r = http.get(format!("{base}{path}")).send().await.unwrap();
        assert_eq!(
            r.status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "disabled GET {path} must return 503"
        );
    }

    // /secrets/request requires pod auth first; without Bearer token it returns 401.
    let r = http
        .post(format!("{base}/secrets/request"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn every_generic_broker_route_is_wired_and_works() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations.clone()).await;

    let http = reqwest::Client::new();
    let api = Arc::new(KubeApi::new(&kube_base, &kube_tok, http.clone()));
    let lan_cfg = LanEgressConfig {
        allowed_cidrs: parse_cidr_list("10.0.0.0/8").unwrap(),
        denied_cidrs: Vec::new(),
    };

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.secret_gate = Some(Arc::new(StubSecretGate));
    state.access = Some(Arc::new(AccessBroker::new(vec![
        AccessKind::metrics_scrape(vec!["metrics.example".to_string()]),
    ])));
    state.lan_egress = Some(Arc::new(LanEgressBroker::new(
        api.clone(),
        "agents",
        lan_cfg,
    )));
    state.delegation = Some(Arc::new(DelegationBroker::new(
        Arc::new(MemDelegationLedger::default()),
        HashMap::new(),
        http.clone(),
    )));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // Health and readiness
    assert_eq!(
        http.get(format!("{base}/healthz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{base}/readyz"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // /self with pod token
    let r = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["pod"], "agent-1");
    assert_eq!(body["node"], "node-a");

    // /secrets/request through pluggable SecretGateClient
    let r = http
        .post(format!("{base}/secrets/request"))
        .bearer_auth("pod-token")
        .json(&json!({"key": "demo"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(body["pod"], "agent-1");

    // /telemetry/choice and /telemetry/compaction
    let r = http
        .post(format!("{base}/telemetry/choice"))
        .bearer_auth("pod-token")
        .json(&json!({"event": "presented", "source": "cli"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    let r = http
        .post(format!("{base}/telemetry/compaction"))
        .bearer_auth("pod-token")
        .json(&json!({"provider": "generic", "reason": "threshold"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // /access/status
    let r = http
        .get(format!("{base}/access/status"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // /egress/status
    let r = http
        .get(format!("{base}/egress/status"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // /metrics renders telemetry and broker metrics
    let metrics = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("agent_resource_"));
}

#[tokio::test]
async fn broker_router_with_extensions_mounts_custom_routes_and_extra_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let mut state = minimal_broker_state("http://127.0.0.1:1", &kube_tok);
    state.extra_metrics = Some(Arc::new(|| "custom_extension_metric 42\n".to_string()));

    let custom_routes = Router::new()
        .route("/custom/ping", get(|| async { (StatusCode::OK, "pong") }))
        // Downstream can mount its own /secrets/request when state.secret_gate is None.
        .route(
            "/secrets/request",
            post(|| async { (StatusCode::ACCEPTED, Json(json!({"custom": true}))) }),
        );

    let router = broker_router_with_extensions(state, Some(custom_routes));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, router).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let ping = http
        .get(format!("{base}/custom/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(ping.status(), StatusCode::OK);
    assert_eq!(ping.text().await.unwrap(), "pong");

    let custom_sec = http
        .post(format!("{base}/secrets/request"))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(custom_sec.status(), StatusCode::ACCEPTED);

    let metrics = http
        .get(format!("{base}/metrics"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(metrics.contains("custom_extension_metric 42"));
}

#[tokio::test]
async fn pod_raise_auto_grants_under_low_pressure_and_falls_back_to_manual_under_pressure() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;

    let gib = 1024u64 * 1024 * 1024;
    let low_pressure = HostMemorySnapshot {
        total_bytes: 256 * gib,
        available_bytes: 200 * gib,
        swap_total_bytes: 16 * gib,
        swap_free_bytes: 16 * gib,
        psi_some: Pressure::default(),
        psi_full: Pressure::default(),
        psi_available: true,
    };

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.host_pressure = Arc::new(move |node| (node == "node-a").then_some(low_pressure));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    // Auto-raise succeeds under low pressure without manual approval.
    let r = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "12Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["approvedBy"], "auto");

    // Under high pressure (available RAM below reserve), falls back to manual approval
    // and fails closed because no approval backend is configured.
    let high_pressure = HostMemorySnapshot {
        total_bytes: 256 * gib,
        available_bytes: 8 * gib,
        swap_total_bytes: 16 * gib,
        swap_free_bytes: 0,
        psi_some: Pressure {
            avg10: 50.0,
            avg60: 40.0,
            avg300: 30.0,
            total: 999,
        },
        psi_full: Pressure {
            avg10: 25.0,
            avg60: 20.0,
            avg300: 15.0,
            total: 999,
        },
        psi_available: true,
    };
    let mut pressured_state = minimal_broker_state(&kube_base, &kube_tok);
    pressured_state.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::new(),
        http.clone(),
    )));
    pressured_state.host_pressure =
        Arc::new(move |node| (node == "node-a").then_some(high_pressure));

    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = ln2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln2, broker_router(pressured_state)).await;
    });
    let base2 = format!("http://{addr2}");

    let r2 = http
        .post(format!("{base2}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "12Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn body_limit_rejects_oversized_payloads() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let state = minimal_broker_state("http://127.0.0.1:1", &kube_tok);
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();

    let oversized = "x".repeat(300 * 1024);
    let r = http
        .post(format!("{base}/raise"))
        .header("content-type", "application/json")
        .body(oversized)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn default_host_pressure_provider_fails_closed_on_missing_or_mismatched_node() {
    let empty_local = default_host_pressure_provider(String::new());
    assert!(empty_local("").is_none());
    assert!(empty_local("node-a").is_none());

    let node_a_local = default_host_pressure_provider("node-a".to_string());
    assert!(node_a_local("").is_none());
    assert!(node_a_local("node-b").is_none());
    assert!(node_a_local("node-a").is_some());
}

#[test]
fn format_pod_raise_log_emits_structured_fields_for_grant_and_deny() {
    let gib = 1024u64 * 1024 * 1024;
    let host = HostMemorySnapshot {
        total_bytes: 256 * gib,
        available_bytes: 151 * gib,
        swap_total_bytes: 16 * gib,
        swap_free_bytes: 15 * gib,
        psi_some: Pressure {
            avg10: 0.40,
            avg60: 0.20,
            avg300: 0.10,
            total: 100,
        },
        psi_full: Pressure {
            avg10: 2.17,
            avg60: 0.36,
            avg300: 0.10,
            total: 50,
        },
        psi_available: true,
    };

    let line = format_pod_raise_log(&PodRaiseLog {
        outcome: "denied",
        status: StatusCode::FORBIDDEN.as_u16(),
        node: "node-a",
        pod: "agent-1",
        thread: "t-1",
        owner_thread: "t-1",
        from_bytes: 4 * gib,
        to_bytes: Some(8 * gib),
        from_cpu_milli: 4000,
        to_cpu_milli: None,
        approved_by: None,
        inherited: false,
        deny_code: Some("not_approved"),
        deny_reason: Some("no answered question"),
        auto_deny_code: Some("host_psi_pressure"),
        auto_deny_reason: Some("host memory PSI elevated"),
        host: Some(host),
    });
    let parsed: Value = serde_json::from_str(&line).expect("valid JSON log line");
    assert_eq!(parsed["event"], "pod_raise");
    assert_eq!(parsed["outcome"], "denied");
    assert_eq!(parsed["status"], 403);
    assert_eq!(parsed["node"], "node-a");
    assert_eq!(parsed["pod"], "agent-1");
    assert_eq!(parsed["thread"], "t-1");
    assert_eq!(parsed["fromBytes"], 4 * gib);
    assert_eq!(parsed["toBytes"], 8 * gib);
    assert_eq!(parsed["denyCode"], "not_approved");
    assert_eq!(parsed["autoDenyCode"], "host_psi_pressure");
    assert_eq!(parsed["host"]["availableBytes"], 151 * gib);
    assert_eq!(parsed["host"]["psiFullAvg10"], 2.17);
    assert_eq!(parsed["host"]["psiFullAvg60"], 0.36);

    let granted_line = format_pod_raise_log(&PodRaiseLog {
        outcome: "granted",
        status: StatusCode::OK.as_u16(),
        node: "node-a",
        pod: "agent-1",
        thread: "t-1",
        owner_thread: "t-1",
        from_bytes: 4 * gib,
        to_bytes: Some(8 * gib),
        from_cpu_milli: 4000,
        to_cpu_milli: None,
        approved_by: Some("auto"),
        inherited: false,
        deny_code: None,
        deny_reason: None,
        auto_deny_code: None,
        auto_deny_reason: None,
        host: Some(host),
    });
    let granted: Value = serde_json::from_str(&granted_line).expect("valid JSON log line");
    assert_eq!(granted["outcome"], "granted");
    assert_eq!(granted["status"], 200);
    assert_eq!(granted["approvedBy"], "auto");
    assert!(granted["denyCode"].is_null());
}

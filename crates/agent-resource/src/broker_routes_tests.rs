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
use agent_resource_broker::approval_backend::{
    ApprovalBackendError, ApprovalCardSink, ApprovalDecisionSource, CallbackDecisionCache,
    CallbackReplayCache, InMemoryApprovalBackend, SubmissionReceipt, SubmittedRequestStore,
    compute_callback_signature,
};
use agent_resource_broker::approval_failover::{ApprovalFailover, InMemoryApprovalMirror};
use agent_resource_broker::common::PodCaller;
use agent_resource_broker::delegation::DelegationBroker;
use agent_resource_broker::delegation_evidence::{
    DELEGATION_EVIDENCE_PATH, DelegationEvidenceRequest, DelegationEvidenceResponse,
};
use agent_resource_broker::delegation_ledger::{DelegationLedger, MemDelegationLedger};
use agent_resource_broker::exec::ExecBroker;
use agent_resource_broker::lan_egress::{LanEgressBroker, LanEgressConfig, parse_cidr_list};
use agent_resource_broker::ledger::MemLedger;
use agent_resource_broker::podraise::PodRaiser;
use agent_resource_broker::secret_gate::{DisabledSecretGate, SecretGateClient};
use agent_resource_broker::signer::SignResponse;
use agent_resource_broker::ssh::SshBroker;
use agent_resource_broker::telemetry::PodTelemetry;
use agent_resource_broker::thread_grants::{MemThreadGrantStore, ThreadGrantStore};
use agent_resource_broker::thread_root::ThreadRootRateLimiter;
use agent_resource_core::approval::Answer;
use agent_resource_core::approval_contract::{
    APPROVAL_CONTRACT_VERSION, ApprovalActionKind, ApprovedParameters, DecisionActorKind,
    DecisionStatus, StructuredApprovalDecision, StructuredApprovalRequest,
};
use agent_resource_core::cgroup::Pressure;
use agent_resource_core::kube::KubeApi;
use agent_resource_core::memory_policy::{AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy};
use chrono::Utc;

use super::{
    BrokerConfig, BrokerExtensions, BrokerState, DEFAULT_ACCESS_ANNOTATION, DEFAULT_ACCESS_LABEL,
    DEFAULT_APPROVAL_WINDOW, HostMemoryProvider, PodRaiseLog, broker_router,
    broker_router_with_extensions, default_host_pressure_provider, default_host_resource_provider,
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
                } else if tok == "pod-token-2" {
                    Json(json!({
                        "status": {
                            "authenticated": true,
                            "audiences": auds,
                            "user": {
                                "username": "system:serviceaccount:agents:agent-pod",
                                "extra": {
                                    "authentication.kubernetes.io/pod-name": ["agent-2"],
                                    "authentication.kubernetes.io/pod-uid": ["uid-agent-2"]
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
            "/api/v1/namespaces/agents/pods/agent-2",
            get(|| async {
                Json(json!({
                    "metadata": {
                        "name": "agent-2",
                        "uid": "uid-agent-2",
                        "resourceVersion": "43",
                        "labels": {
                            "agents.ergon.dev/session": "sess-2",
                            "agents.ergon.dev/machine": "node-a"
                        },
                        "annotations": {}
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
                                {"name": "T3CODE_THREAD_ID", "value": "thread-2"}
                            ]
                        }]
                    }
                }))
            }),
        )
        .route(
            "/api/v1/namespaces/agents/pods/agent-1/resize",
            patch(|| async { StatusCode::OK }),
        )
        .route(
            "/apis/networking.k8s.io/v1/namespaces/agents/networkpolicies",
            get(|| async { Json(json!({"items": []})) })
                .post(|| async { (StatusCode::CREATED, Json(json!({}))) }),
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
    let mut pods = PodRaiser::new(api, "agents");
    pods.thread_env = "T3CODE_THREAD_ID".to_string();
    BrokerState {
        pods: Arc::new(pods),
        ledger: Arc::new(MemLedger::default()),
        thread_grants: Arc::new(MemThreadGrantStore::default()),
        approval_window: DEFAULT_APPROVAL_WINDOW,
        approvals: None,
        approval_backend: None,
        approval_callback_hmac_secret_file: None,
        approval_callback_cache: CallbackDecisionCache::default(),
        approval_callback_replay: CallbackReplayCache::default(),
        submitted_requests: SubmittedRequestStore::default(),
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
        host_resource: default_host_resource_provider(default_host_pressure_provider(
            "node-a".to_string(),
        )),
        resource_seals: Arc::new(
            agent_resource_broker::resource_seal::ResourceSealBroker::in_memory(),
        ),
        project_access: Arc::new(
            agent_resource_broker::project_access::ProjectAccessEngine::fail_closed_default(),
        ),
        storage_lifecycle: Arc::new(
            agent_resource_broker::storage_lifecycle::DisabledStorageLifecycleBackend,
        ),
        snapshot_rate_limiter: Arc::new(Mutex::new(
            agent_resource_broker::storage_lifecycle::SnapshotRateLimiter::default(),
        )),
        extra_metrics: None,
        mcp: None,
        expiry_reaper_metrics: Arc::new(super::ExpiryReaperMetrics::default()),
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
    let mirror = Arc::new(InMemoryApprovalMirror::new());
    mirror.register_node("node-a").await;
    let mut pressured_state = minimal_broker_state(&kube_base, &kube_tok);
    pressured_state.approvals = Some(Arc::new(ApprovalFailover::new(
        Some(mirror),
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

#[tokio::test]
async fn ssh_lease_and_extend_require_verified_owner_approval_and_block_replay() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;

    // Mock SSH signer.
    let signer_app = Router::new().route(
        "/sign",
        post(|| async {
            Json(SignResponse {
                ok: true,
                certificate: "ssh-ed25519-cert-v01@openssh.com AAAATEST".into(),
                error: String::new(),
            })
        }),
    );
    let signer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signer_addr = signer_ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(signer_ln, signer_app).await;
    });

    let http = reqwest::Client::new();
    let ledger = Arc::new(MemLedger::default());
    let ssh = Arc::new(SshBroker::new(
        format!("http://{signer_addr}"),
        http.clone(),
        ledger.clone(),
        None,
        None,
    ));

    // 1. No approval source configured -> fail closed with 503 even with a made-up approvalId.
    let mut no_approval_state = minimal_broker_state(&kube_base, &kube_tok);
    no_approval_state.ledger = ledger.clone();
    no_approval_state.ssh = Some(ssh.clone());
    let ln_no = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_no = ln_no.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln_no, broker_router(no_approval_state)).await;
    });
    let r = http
        .post(format!("http://{addr_no}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 15,
            "approvalId": "forged-approval-id"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 2. Approval source configured, but no owner approval -> made-up approvalId rejected with 403.
    let mirror = Arc::new(InMemoryApprovalMirror::new());
    mirror.register_node("node-a").await;
    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.ledger = ledger.clone();
    state.ssh = Some(ssh.clone());
    state.approvals = Some(Arc::new(ApprovalFailover::new(
        Some(mirror.clone()),
        HashMap::new(),
        http.clone(),
    )));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    let r_forged = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 15,
            "approvalId": "forged-approval-id"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_forged.status(), StatusCode::FORBIDDEN);

    // 3. Verified owner approval succeeds.
    mirror
        .insert_answers(
            "node-a",
            "thread-1",
            vec![Answer {
                id: "owner-ssh-allow-1".into(),
                question: "Allow SSH on node-a for sess-1?".into(),
                label: "Allow SSH on node-a (15m)".into(),
                at: Utc::now(),
                by_agent: false,
            }],
        )
        .await;

    let r_ok = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 15,
            "approvalId": "owner-ssh-allow-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    // 4. Replaying the same owner approval is rejected.
    let r_replay = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 15,
            "approvalId": "owner-ssh-allow-1"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_replay.status(), StatusCode::FORBIDDEN);

    // 5. Extending the lease without an owner extend approval fails closed with 403.
    let r_ext_denied = http
        .post(format!("{base}/ssh/extend"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "minutes": 15
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext_denied.status(), StatusCode::FORBIDDEN);

    // 6. Extending with a verified owner extend approval succeeds.
    mirror
        .insert_answers(
            "node-a",
            "thread-1",
            vec![Answer {
                id: "owner-ssh-ext-1".into(),
                question: "Extend SSH on node-a for sess-1?".into(),
                label: "Extend SSH on node-a (+15m)".into(),
                at: Utc::now(),
                by_agent: false,
            }],
        )
        .await;
    let r_ext_ok = http
        .post(format!("{base}/ssh/extend"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "minutes": 15
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn access_grant_requires_server_side_owner_approval_or_records_auto() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();

    // 1. Owner-approved AccessKind fails closed without an approval source (503).
    let mut no_app_state = minimal_broker_state(&kube_base, &kube_tok);
    no_app_state.access = Some(Arc::new(AccessBroker::new(vec![
        AccessKind::db_read(vec!["analytics".into()]),
        AccessKind::metrics_scrape(vec!["prom".into()]).with_require_owner_approval(false),
    ])));
    let ln_no = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_no = ln_no.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln_no, broker_router(no_app_state)).await;
    });

    let r_unavail = http
        .post(format!("http://{addr_no}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "db-read", "target": "analytics", "minutes": 15}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_unavail.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Auto-granted kind succeeds and records approvedBy == "auto", never "owner".
    let r_auto = http
        .post(format!("http://{addr_no}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "metrics-scrape", "target": "prom", "minutes": 15}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_auto.status(), StatusCode::OK);
    let auto_body: Value = r_auto.json().await.unwrap();
    assert_eq!(auto_body["approvedBy"], "auto");

    // 2. With approval mirror configured, owner-approved kind fails without owner answer (403)
    // and succeeds once owner approves, recording approvedBy == "owner".
    let mirror = Arc::new(InMemoryApprovalMirror::new());
    mirror.register_node("node-a").await;
    let thread_grants = Arc::new(MemThreadGrantStore::default());
    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.thread_grants = thread_grants.clone();
    state.access = Some(Arc::new(AccessBroker::new(vec![AccessKind::db_read(
        vec!["analytics".into()],
    )])));
    state.approvals = Some(Arc::new(ApprovalFailover::new(
        Some(mirror.clone()),
        HashMap::new(),
        http.clone(),
    )));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    let r_denied = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "db-read", "target": "analytics", "minutes": 15}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_denied.status(), StatusCode::FORBIDDEN);

    mirror
        .insert_answers(
            "node-a",
            "thread-1",
            vec![Answer {
                id: "owner-db-allow-1".into(),
                question: "Allow db-read on analytics for sess-1?".into(),
                label: "Allow db-read on analytics (15m)".into(),
                at: Utc::now(),
                by_agent: false,
            }],
        )
        .await;

    let r_ok = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "db-read", "target": "analytics", "minutes": 15}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    let ok_body: Value = r_ok.json().await.unwrap();
    assert_eq!(ok_body["approvedBy"], "owner");
    let grants = thread_grants
        .list_for_thread("agents", "thread-1")
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].approved_by, "owner");
}

#[tokio::test]
async fn pod_raise_fails_closed_when_no_approval_source_is_configured() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    // approvals is None and host_pressure returns None -> auto-raise denied, must fail closed.
    state.approvals = None;
    state.host_pressure = Arc::new(|_| None);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let http = reqwest::Client::new();

    // CPU raise (never auto-granted) must fail closed with 503.
    let r = http
        .post(format!("http://{addr}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"cpu": "6"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn delegation_consume_rejects_releasing_another_pods_slot() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;

    // Mock approval reader serving delegation evidence for both threads.
    let reader_app = Router::new().route(
        DELEGATION_EVIDENCE_PATH,
        post(|Json(req): Json<DelegationEvidenceRequest>| async move {
            Json(DelegationEvidenceResponse {
                ok: true,
                environment: "node-a-env".into(),
                found: true,
                thread: req.thread.clone(),
                parent: req.parent.clone(),
                root: req.parent,
                answers: vec![],
                error: String::new(),
            })
        }),
    );
    let reader_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reader_addr = reader_ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(reader_ln, reader_app).await;
    });

    let http = reqwest::Client::new();
    let ledger = Arc::new(MemDelegationLedger::default());
    let mut reader_urls = HashMap::new();
    reader_urls.insert("node-a".to_string(), format!("http://{reader_addr}"));
    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.delegation = Some(Arc::new(DelegationBroker::new(
        ledger.clone(),
        reader_urls,
        http.clone(),
    )));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // agent-1 reserves slot req-12345678.
    let r1 = http
        .post(format!("{base}/v1/delegate-admissions/reserve"))
        .bearer_auth("pod-token")
        .json(&json!({
            "node": "node-a",
            "thread": "child-1",
            "parentThread": "thread-1",
            "requestId": "req-12345678"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(ledger.active_count("node-a", Utc::now()).await.unwrap(), 1);

    // agent-2 attempts to consume/release agent-1's slot -> rejected with 403 and slot remains active.
    let r2 = http
        .post(format!("{base}/v1/delegate-admissions/consume"))
        .bearer_auth("pod-token-2")
        .json(&json!({
            "node": "node-a",
            "thread": "child-2",
            "parentThread": "thread-2",
            "requestId": "req-12345678"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);
    assert_eq!(ledger.active_count("node-a", Utc::now()).await.unwrap(), 1);

    // agent-1 can consume its own slot.
    let r3 = http
        .post(format!("{base}/v1/delegate-admissions/consume"))
        .bearer_auth("pod-token")
        .json(&json!({
            "node": "node-a",
            "thread": "child-1",
            "parentThread": "thread-1",
            "requestId": "req-12345678"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);
}

fn make_owner_decision(
    approval_id: &str,
    request_hash: &str,
    status: DecisionStatus,
    granted: ApprovedParameters,
) -> StructuredApprovalDecision {
    StructuredApprovalDecision {
        schema_version: APPROVAL_CONTRACT_VERSION,
        approval_id: approval_id.to_string(),
        request_hash: request_hash.to_string(),
        decision: status,
        decided_by: "owner@example".to_string(),
        actor_kind: DecisionActorKind::Owner,
        decided_at: Utc::now(),
        settled: true,
        granted,
        action: None,
        thread_id: None,
        reason: None,
    }
}

#[tokio::test]
async fn structured_ssh_lease_and_extend_use_owner_granted_duration_and_enforce_single_use() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;

    let signed_valid_for = Arc::new(Mutex::new(Vec::<u64>::new()));
    let signed_capture = signed_valid_for.clone();
    let signer_app = Router::new().route(
        "/sign",
        post(move |Json(body): Json<Value>| {
            let cap = signed_capture.clone();
            async move {
                if let (Some(after), Some(before)) =
                    (body["validAfter"].as_i64(), body["validBefore"].as_i64())
                {
                    // validAfter is backdated by SSH_BACKDATE_SECS (60s).
                    cap.lock().await.push((before - after - 60) as u64);
                }
                Json(SignResponse {
                    ok: true,
                    certificate: "ssh-ed25519-cert-v01@openssh.com AAAATEST".into(),
                    error: String::new(),
                })
            }
        }),
    );
    let signer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signer_addr = signer_ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(signer_ln, signer_app).await;
    });

    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    backend
        .set_card_url_prefix("https://approvals.example/cards")
        .await;
    let ledger = Arc::new(MemLedger::default());
    let ssh = Arc::new(SshBroker::new(
        format!("http://{signer_addr}"),
        http.clone(),
        ledger.clone(),
        None,
        None,
    ));

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.ledger = ledger;
    state.ssh = Some(ssh);
    state.approval_backend = Some(backend.clone());

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // 1. Initial request returns 403 approval_required with card_url and approval_request.
    let r1 = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);
    let body1: Value = r1.json().await.unwrap();
    assert_eq!(body1["code"], "approval_required");
    let approval_id = body1["approval_id"].as_str().unwrap().to_string();
    let request_hash = body1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(body1["card_url"].as_str().unwrap().contains(&approval_id));

    // 2. Owner shortens duration from requested 30m (1800s) to 10m (600s).
    backend
        .record_decision(make_owner_decision(
            &approval_id,
            &request_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(600),
                ..Default::default()
            },
        ))
        .await;

    let r2 = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30,
            "approvalId": approval_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
    // Signer received owner's granted 600s, not requested 1800s.
    assert_eq!(*signed_valid_for.lock().await, vec![600]);

    // 3. Replaying the same one-shot approval_id fails with 409 approval_spent.
    let r_replay = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30,
            "approvalId": approval_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_replay.status(), StatusCode::CONFLICT);
    let replay_body: Value = r_replay.json().await.unwrap();
    assert_eq!(replay_body["code"], "approval_spent");

    // 4. Extending the lease also uses structured approval with owner-modified duration.
    let r_ext1 = http
        .post(format!("{base}/ssh/extend"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "minutes": 30
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext1.status(), StatusCode::FORBIDDEN);
    let ext1_body: Value = r_ext1.json().await.unwrap();
    assert_eq!(ext1_body["code"], "approval_required");
    let ext_id = ext1_body["approval_id"].as_str().unwrap().to_string();
    let ext_hash = ext1_body["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();

    backend
        .record_decision(make_owner_decision(
            &ext_id,
            &ext_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(300),
                ..Default::default()
            },
        ))
        .await;

    let r_ext2 = http
        .post(format!("{base}/ssh/extend"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "minutes": 30,
            "approvalId": ext_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ext2.status(), StatusCode::OK);
    let ext2_body: Value = r_ext2.json().await.unwrap();
    // Initial owner grant was 10m (600s) + owner extend grant was 5m (300s) = 15m total.
    assert_eq!(ext2_body["grant"]["totalMinutes"], 15);
    let signed = signed_valid_for.lock().await;
    assert_eq!(signed.len(), 2);
    assert_eq!(signed[1], 300);
}

#[tokio::test]
async fn structured_access_and_lan_egress_apply_owner_duration_and_block_replay() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();
    let api = Arc::new(KubeApi::new(&kube_base, &kube_tok, http.clone()));
    let backend = Arc::new(InMemoryApprovalBackend::new());

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.access = Some(Arc::new(AccessBroker::new(vec![AccessKind::db_read(
        vec!["analytics".into()],
    )])));
    state.lan_egress = Some(Arc::new(LanEgressBroker::new(
        api,
        "agents",
        LanEgressConfig {
            allowed_cidrs: parse_cidr_list("10.0.0.0/8").unwrap(),
            denied_cidrs: Vec::new(),
        },
    )));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // Access grant: request 30m, owner grants 5m (300s).
    let a1 = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "db-read", "target": "analytics", "minutes": 30}))
        .send()
        .await
        .unwrap();
    assert_eq!(a1.status(), StatusCode::FORBIDDEN);
    let a1_body: Value = a1.json().await.unwrap();
    assert_eq!(a1_body["code"], "approval_required");
    let acc_id = a1_body["approval_id"].as_str().unwrap().to_string();
    let acc_hash = a1_body["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();

    backend
        .record_decision(make_owner_decision(
            &acc_id,
            &acc_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(300),
                ..Default::default()
            },
        ))
        .await;

    let a2 = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({
            "kind": "db-read",
            "target": "analytics",
            "minutes": 30,
            "approvalId": acc_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(a2.status(), StatusCode::OK);
    let a2_body: Value = a2.json().await.unwrap();
    assert_eq!(a2_body["approvedBy"], "owner");

    let a_replay = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({
            "kind": "db-read",
            "target": "analytics",
            "minutes": 30,
            "approvalId": acc_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(a_replay.status(), StatusCode::CONFLICT);

    // LAN egress: request 30m, owner grants 10m (600s).
    let e1 = http
        .post(format!("{base}/egress/grant"))
        .bearer_auth("pod-token")
        .json(&json!({
            "ip": "10.0.1.5",
            "ports": [8080],
            "minutes": 30,
            "reason": "test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(e1.status(), StatusCode::FORBIDDEN);
    let e1_body: Value = e1.json().await.unwrap();
    assert_eq!(e1_body["code"], "approval_required");
    let eg_id = e1_body["approval_id"].as_str().unwrap().to_string();
    let eg_hash = e1_body["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();

    backend
        .record_decision(make_owner_decision(
            &eg_id,
            &eg_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(600),
                ..Default::default()
            },
        ))
        .await;

    let e2 = http
        .post(format!("{base}/egress/grant"))
        .bearer_auth("pod-token")
        .json(&json!({
            "ip": "10.0.1.5",
            "ports": [8080],
            "minutes": 30,
            "reason": "test",
            "approvalId": eg_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(e2.status(), StatusCode::OK);
    let e2_body: Value = e2.json().await.unwrap();
    assert_eq!(e2_body["grant"]["ip"], "10.0.1.5");

    let e_replay = http
        .post(format!("{base}/egress/grant"))
        .bearer_auth("pod-token")
        .json(&json!({
            "ip": "10.0.1.5",
            "ports": [8080],
            "minutes": 30,
            "reason": "test",
            "approvalId": eg_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(e_replay.status(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn structured_pod_raise_applies_owner_values_clamps_headroom_and_enforces_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let thread_grants = Arc::new(MemThreadGrantStore::default());

    let gib = 1024u64 * 1024 * 1024;
    // Shared mutable snapshot so we can drop available RAM between approval and apply.
    let snap = Arc::new(std::sync::Mutex::new(HostMemorySnapshot {
        total_bytes: 64 * gib,
        available_bytes: 32 * gib, // above reserve (16 GiB) -> headroom = 16 GiB, current 8 GiB -> cap 24 GiB
        swap_total_bytes: 8 * gib,
        swap_free_bytes: 8 * gib,
        psi_some: Pressure {
            avg10: 25.0,
            avg60: 20.0,
            avg300: 15.0,
            total: 100,
        }, // PSI high so auto-raise denies and forces manual structured approval
        psi_full: Pressure::default(),
        psi_available: true,
    }));

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.thread_grants = thread_grants.clone();
    let snap_reader = snap.clone();
    state.host_pressure =
        Arc::new(move |node| (node == "node-a").then(|| *snap_reader.lock().unwrap()));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // 1. Initial raise request (8Gi -> 24Gi, 4 -> 8 CPU) returns 403 approval_required.
    let r1 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "cpu": "8"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);
    let body1: Value = r1.json().await.unwrap();
    assert_eq!(body1["code"], "approval_required");
    let approval_id = body1["approval_id"].as_str().unwrap().to_string();
    let request_hash = body1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Tampered non-owner decision is rejected with 403 not_owner.
    let mut bad_actor = make_owner_decision(
        &approval_id,
        &request_hash,
        DecisionStatus::Approved,
        ApprovedParameters {
            memory_bytes: Some(16 * gib),
            cpu_millis: Some(6000),
            ..Default::default()
        },
    );
    bad_actor.actor_kind = DecisionActorKind::Agent;
    backend.record_decision(bad_actor).await;
    let r_bad_actor = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "cpu": "8", "approvalId": approval_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_bad_actor.status(), StatusCode::FORBIDDEN);
    let bad_actor_body: Value = r_bad_actor.json().await.unwrap();
    assert_eq!(bad_actor_body["code"], "not_owner");

    // 3. Tampered memory_bytes above policy ceiling is rejected with 403 policy_ceiling_exceeded.
    backend
        .record_decision(make_owner_decision(
            &approval_id,
            &request_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(128 * gib),
                cpu_millis: Some(6000),
                ..Default::default()
            },
        ))
        .await;
    let r_ceiling = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "cpu": "8", "approvalId": approval_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ceiling.status(), StatusCode::FORBIDDEN);
    let ceiling_body: Value = r_ceiling.json().await.unwrap();
    assert_eq!(ceiling_body["code"], "policy_ceiling_exceeded");

    // 4. Owner grants 20Gi memory and 6000m CPU, then live available RAM drops to 24Gi
    //    (reserve 16Gi -> 8Gi free headroom -> live cap = 8Gi + 8Gi = 16Gi < 20Gi granted).
    backend
        .record_decision(make_owner_decision(
            &approval_id,
            &request_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(20 * gib),
                cpu_millis: Some(6000),
                ..Default::default()
            },
        ))
        .await;
    snap.lock().unwrap().available_bytes = 24 * gib;

    let r_clamped = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "cpu": "8", "approvalId": approval_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_clamped.status(), StatusCode::OK);
    let clamped_body: Value = r_clamped.json().await.unwrap();
    assert_eq!(clamped_body["grantedBytes"], 20 * gib);
    assert_eq!(clamped_body["appliedBytes"], 16 * gib);
    assert_eq!(clamped_body["clamped"], true);
    assert_eq!(clamped_body["memoryBytes"], 16 * gib);
    assert_eq!(clamped_body["cpuMilli"], 6000);

    // Verify ThreadGrant persisted the owner's granted ceiling.
    let grants = thread_grants
        .list_for_thread("agents", "thread-1")
        .await
        .unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(
        grants[0].payload,
        agent_resource_broker::thread_grants::ThreadGrantPayload::PodRaise {
            memory_bytes: Some(20 * gib),
            cpu_milli: Some(6000),
        }
    );

    // 5. Live headroom drops below reserve (available 12Gi < 16Gi reserve) -> 409 headroom_exhausted.
    snap.lock().unwrap().available_bytes = 12 * gib;
    let r_exhausted = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "cpu": "8", "approvalId": approval_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_exhausted.status(), StatusCode::CONFLICT);
    let exhausted_body: Value = r_exhausted.json().await.unwrap();
    assert_eq!(exhausted_body["code"], "headroom_exhausted");

    // 6. Owner declines -> revokes existing ThreadGrant and returns 403 owner_declined.
    backend
        .record_decision(make_owner_decision(
            &approval_id,
            &request_hash,
            DecisionStatus::Declined,
            ApprovedParameters::default(),
        ))
        .await;
    let r_declined = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "cpu": "8", "approvalId": approval_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_declined.status(), StatusCode::FORBIDDEN);
    let declined_body: Value = r_declined.json().await.unwrap();
    assert_eq!(declined_body["code"], "owner_declined");
    let grants_after = thread_grants
        .list_for_thread("agents", "thread-1")
        .await
        .unwrap();
    assert!(grants_after.is_empty());
}

#[tokio::test]
async fn structured_exec_run_requires_approval_and_enforces_owner_bounds() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();
    let api = Arc::new(KubeApi::new(&kube_base, &kube_tok, http.clone()));
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let ledger = Arc::new(MemLedger::default());

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.ledger = ledger.clone();
    state.approval_backend = Some(backend.clone());
    state.exec = Some(Arc::new(ExecBroker::new(
        api,
        state.pods.clone(),
        ledger,
        vec!["agents".into()],
    )));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // 1. Without approval_id, /exec/run must NOT succeed (fixes v0.2 empty approval_id gap).
    let r1 = http
        .post(format!("{base}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 60,
            "reason": "diagnostics"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);
    let body1: Value = r1.json().await.unwrap();
    assert_eq!(body1["code"], "approval_required");
    let exec_id = body1["approval_id"].as_str().unwrap().to_string();
    let exec_hash = body1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Tampered timeout exceeding EXEC_MAX_TIMEOUT (300s) is rejected with 403 policy_ceiling_exceeded.
    backend
        .record_decision(make_owner_decision(
            &exec_id,
            &exec_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(999),
                ..Default::default()
            },
        ))
        .await;
    let r_tampered = http
        .post(format!("{base}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 60,
            "reason": "diagnostics",
            "approvalId": exec_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_tampered.status(), StatusCode::FORBIDDEN);
    let tampered_body: Value = r_tampered.json().await.unwrap();
    assert_eq!(tampered_body["code"], "policy_ceiling_exceeded");

    // 3. Owner declines -> rejected with 403 owner_declined.
    backend
        .record_decision(make_owner_decision(
            &exec_id,
            &exec_hash,
            DecisionStatus::Declined,
            ApprovedParameters::default(),
        ))
        .await;
    let r_declined = http
        .post(format!("{base}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 60,
            "reason": "diagnostics",
            "approvalId": exec_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_declined.status(), StatusCode::FORBIDDEN);
    let declined_body: Value = r_declined.json().await.unwrap();
    assert_eq!(declined_body["code"], "owner_declined");

    // 4. Valid owner approval with shortened 15s timeout passes approval gate and reaches kube exec.
    backend
        .record_decision(make_owner_decision(
            &exec_id,
            &exec_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(15),
                ..Default::default()
            },
        ))
        .await;
    let r_approved = http
        .post(format!("{base}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 60,
            "reason": "diagnostics",
            "approvalId": exec_id
        }))
        .send()
        .await
        .unwrap();
    // Mock kube does not implement WebSocket exec, so we expect a non-403/non-400 kube error
    // (confirming the approval gate accepted the owner's decision and invoked exec.run).
    assert_ne!(r_approved.status(), StatusCode::FORBIDDEN);
    assert_ne!(r_approved.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn approval_callback_verifies_hmac_and_feeds_decision_cache() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    let secret_file = dir.path().join("hmac.secret");
    fs::write(&kube_tok, "broker-sa-token").unwrap();
    fs::write(&secret_file, "super-secret-callback-key\n").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.approval_callback_hmac_secret_file = Some(secret_file);
    state.access = Some(Arc::new(AccessBroker::new(vec![AccessKind::db_read(
        vec!["analytics".into()],
    )])));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // Submit an access request to obtain approval_id and request_hash.
    let r1 = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "db-read", "target": "analytics", "minutes": 20}))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);
    let b1: Value = r1.json().await.unwrap();
    let approval_id = b1["approval_id"].as_str().unwrap().to_string();
    let request_hash = b1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let decision = make_owner_decision(
        &approval_id,
        &request_hash,
        DecisionStatus::Approved,
        ApprovedParameters {
            duration_seconds: Some(300),
            ..Default::default()
        },
    );
    let raw_body = serde_json::to_vec(&decision).unwrap();
    let ts = Utc::now().to_rfc3339();
    let good_sig = compute_callback_signature(b"super-secret-callback-key", &ts, &raw_body);

    // 1. Missing or invalid HMAC signature is rejected with 401.
    let bad_sig_res = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts)
        .header("X-Approval-Signature", "sha256=deadbeef")
        .header("content-type", "application/json")
        .body(raw_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(bad_sig_res.status(), StatusCode::UNAUTHORIZED);

    // 2. Non-owner actor with valid HMAC is rejected with 403.
    let mut non_owner = decision.clone();
    non_owner.actor_kind = DecisionActorKind::Agent;
    let non_owner_body = serde_json::to_vec(&non_owner).unwrap();
    let non_owner_sig =
        compute_callback_signature(b"super-secret-callback-key", &ts, &non_owner_body);
    let non_owner_res = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts)
        .header("X-Approval-Signature", non_owner_sig)
        .header("content-type", "application/json")
        .body(non_owner_body)
        .send()
        .await
        .unwrap();
    assert_eq!(non_owner_res.status(), StatusCode::FORBIDDEN);

    // 3. Valid signed owner callback succeeds with 200 and populates the cache.
    let ok_cb = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts)
        .header("X-Approval-Signature", good_sig)
        .header("content-type", "application/json")
        .body(raw_body)
        .send()
        .await
        .unwrap();
    assert_eq!(ok_cb.status(), StatusCode::OK);

    // 4. Subsequent /access/grant succeeds purely from the callback cache (backend has no decision).
    let r2 = http
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({
            "kind": "db-read",
            "target": "analytics",
            "minutes": 20,
            "approvalId": approval_id
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);
}

#[test]
fn broker_config_from_env_parses_approval_backend_settings() {
    let vars = [
        ("APPROVAL_BACKEND_URL", "https://approvals.example"),
        ("APPROVAL_BACKEND_TOKEN_FILE", "/run/secrets/approval-token"),
        (
            "APPROVAL_CALLBACK_HMAC_SECRET_FILE",
            "/run/secrets/callback-hmac",
        ),
    ];
    let cfg = BrokerConfig::from_env(|k| {
        vars.iter()
            .find(|(key, _)| *key == k)
            .map(|(_, v)| (*v).to_string())
    })
    .unwrap();
    assert_eq!(
        cfg.approval_backend_url.as_deref(),
        Some("https://approvals.example")
    );
    assert_eq!(
        cfg.approval_backend_token_file
            .as_deref()
            .and_then(|p| p.to_str()),
        Some("/run/secrets/approval-token")
    );
    assert_eq!(
        cfg.approval_callback_hmac_secret_file
            .as_deref()
            .and_then(|p| p.to_str()),
        Some("/run/secrets/callback-hmac")
    );
    assert!(!cfg.approval_backend_allow_insecure_http);
}

#[tokio::test]
async fn c1_exec_run_fails_closed_without_backend_or_with_unapproved_callback_only() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    let secret_file = dir.path().join("hmac.secret");
    fs::write(&kube_tok, "broker-sa-token").unwrap();
    fs::write(&secret_file, "callback-secret").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();
    let api = Arc::new(KubeApi::new(&kube_base, &kube_tok, http.clone()));
    let ledger = Arc::new(MemLedger::default());

    // (a) Neither approval backend nor callback configured -> 503 approval_unsupported.
    let mut state_none = minimal_broker_state(&kube_base, &kube_tok);
    state_none.ledger = ledger.clone();
    state_none.exec = Some(Arc::new(ExecBroker::new(
        api.clone(),
        state_none.pods.clone(),
        ledger.clone(),
        vec!["agents".into()],
    )));
    let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = ln1.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln1, broker_router(state_none)).await;
    });
    let base1 = format!("http://{addr1}");

    let r_no_id = http
        .post(format!("{base1}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 30,
            "reason": "diag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_no_id.status(), StatusCode::SERVICE_UNAVAILABLE);
    let b_no_id: Value = r_no_id.json().await.unwrap();
    assert_eq!(b_no_id["code"], "approval_unsupported");

    let r_with_id = http
        .post(format!("{base1}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 30,
            "reason": "diag",
            "approvalId": "forged-approval-id"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_with_id.status(), StatusCode::SERVICE_UNAVAILABLE);
    let b_with_id: Value = r_with_id.json().await.unwrap();
    assert_eq!(b_with_id["code"], "approval_unsupported");

    // (b) Callback-only configured without a valid decision -> 403, never runs exec.
    let mut state_cb = minimal_broker_state(&kube_base, &kube_tok);
    state_cb.ledger = ledger.clone();
    state_cb.approval_callback_hmac_secret_file = Some(secret_file);
    state_cb.exec = Some(Arc::new(ExecBroker::new(
        api,
        state_cb.pods.clone(),
        ledger,
        vec!["agents".into()],
    )));
    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = ln2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln2, broker_router(state_cb)).await;
    });
    let base2 = format!("http://{addr2}");

    let r_cb_no_id = http
        .post(format!("{base2}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 30,
            "reason": "diag"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cb_no_id.status(), StatusCode::FORBIDDEN);
    let b_cb_no_id: Value = r_cb_no_id.json().await.unwrap();
    assert_eq!(b_cb_no_id["code"], "approval_required");

    let r_cb_unknown = http
        .post(format!("{base2}/exec/run"))
        .bearer_auth("pod-token")
        .json(&json!({
            "namespace": "agents",
            "pod": "agent-2",
            "command": ["echo", "hi"],
            "timeoutSeconds": 30,
            "reason": "diag",
            "approvalId": "appr-unsubmitted"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_cb_unknown.status(), StatusCode::FORBIDDEN);
    let b_cb_unknown: Value = r_cb_unknown.json().await.unwrap();
    assert_eq!(b_cb_unknown["code"], "approval_unknown");
}

#[tokio::test]
async fn h1_rejects_unrequested_granted_params_and_extra_keys() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let gib = 1024u64 * 1024 * 1024;

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.host_pressure = Arc::new(move |node| {
        (node == "node-a").then_some(HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // 1. Memory-only request returning unrequested cpu_millis -> 403 policy_ceiling_exceeded.
    let m1 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(m1.status(), StatusCode::FORBIDDEN);
    let m1_body: Value = m1.json().await.unwrap();
    let m_id = m1_body["approval_id"].as_str().unwrap().to_string();
    let m_hash = m1_body["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &m_id,
            &m_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(12 * gib),
                cpu_millis: Some(6000),
                ..Default::default()
            },
        ))
        .await;
    let m2 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": m_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(m2.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        m2.json::<Value>().await.unwrap()["code"],
        "policy_ceiling_exceeded"
    );

    // 2. CPU-only request returning unrequested memory_bytes -> 403 policy_ceiling_exceeded.
    let c1 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"cpu": "6"}))
        .send()
        .await
        .unwrap();
    assert_eq!(c1.status(), StatusCode::FORBIDDEN);
    let c1_body: Value = c1.json().await.unwrap();
    let c_id = c1_body["approval_id"].as_str().unwrap().to_string();
    let c_hash = c1_body["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &c_id,
            &c_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(16 * gib),
                cpu_millis: Some(6000),
                ..Default::default()
            },
        ))
        .await;
    let c2 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"cpu": "6", "approvalId": c_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(c2.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        c2.json::<Value>().await.unwrap()["code"],
        "policy_ceiling_exceeded"
    );

    // 3. Unexpected extra key -> 403 policy_ceiling_exceeded.
    let mut extra = std::collections::BTreeMap::new();
    extra.insert("unexpected".to_string(), json!(true));
    backend
        .record_decision(make_owner_decision(
            &c_id,
            &c_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                cpu_millis: Some(6000),
                extra,
                ..Default::default()
            },
        ))
        .await;
    let c3 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"cpu": "6", "approvalId": c_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(c3.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        c3.json::<Value>().await.unwrap()["code"],
        "policy_ceiling_exceeded"
    );
}

async fn start_mock_kube_with_resize_capture(
    pod_node: String,
    fail_resize: Arc<AtomicBool>,
    resize_patches: Arc<Mutex<Vec<Value>>>,
) -> String {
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
            }),
        )
        .route(
            "/api/v1/namespaces/agents/pods/agent-1",
            get(move || {
                let node = pod_node.clone();
                async move {
                    Json(json!({
                        "metadata": {
                            "name": "agent-1",
                            "uid": "uid-agent-1",
                            "resourceVersion": "42",
                            "labels": {
                                "agents.ergon.dev/session": "sess-1",
                                "agents.ergon.dev/machine": node
                            },
                            "annotations": {}
                        },
                        "spec": {
                            "nodeName": node,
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
            }),
        )
        .route(
            "/api/v1/namespaces/agents/pods/agent-1/resize",
            patch(move |Json(body): Json<Value>| {
                let fail = fail_resize.clone();
                let patches = resize_patches.clone();
                async move {
                    patches.lock().await.push(body);
                    if fail.load(std::sync::atomic::Ordering::Relaxed) {
                        StatusCode::INTERNAL_SERVER_ERROR
                    } else {
                        StatusCode::OK
                    }
                }
            }),
        );

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, app).await;
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn h2_headroom_clamp_persists_on_get_self_and_failed_resize_does_not_save_grant() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let fail_resize = Arc::new(AtomicBool::new(true));
    let resize_patches = Arc::new(Mutex::new(Vec::<Value>::new()));
    let kube_base = start_mock_kube_with_resize_capture(
        "node-a".into(),
        fail_resize.clone(),
        resize_patches.clone(),
    )
    .await;

    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let thread_grants = Arc::new(MemThreadGrantStore::default());
    let gib = 1024u64 * 1024 * 1024;

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.thread_grants = thread_grants.clone();
    // 64 GiB total, 24 GiB available, 16 GiB reserve -> 8 GiB free headroom -> 8 + 8 = 16 GiB cap.
    state.host_pressure = Arc::new(move |node| {
        (node == "node-a").then_some(HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 24 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // 1. Submit and approve 20 GiB while kube /resize fails -> ThreadGrant must NOT be saved!
    let r1 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi"}))
        .send()
        .await
        .unwrap();
    let b1: Value = r1.json().await.unwrap();
    let id1 = b1["approval_id"].as_str().unwrap().to_string();
    let hash1 = b1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id1,
            &hash1,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(20 * gib),
                ..Default::default()
            },
        ))
        .await;
    let r_fail = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "approvalId": id1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fail.status(), StatusCode::BAD_GATEWAY);
    assert!(
        thread_grants
            .list_for_thread("agents", "thread-1")
            .await
            .unwrap()
            .is_empty(),
        "ThreadGrant must not be saved when resize fails"
    );

    // 2. Allow resize to succeed, submit fresh approval for 20 GiB -> clamped to 16 GiB.
    fail_resize.store(false, std::sync::atomic::Ordering::Relaxed);
    resize_patches.lock().await.clear();

    let r2 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi"}))
        .send()
        .await
        .unwrap();
    let b2: Value = r2.json().await.unwrap();
    let id2 = b2["approval_id"].as_str().unwrap().to_string();
    let hash2 = b2["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id2,
            &hash2,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(20 * gib),
                ..Default::default()
            },
        ))
        .await;
    let r_ok = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "24Gi", "approvalId": id2}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
    let ok_body: Value = r_ok.json().await.unwrap();
    assert_eq!(ok_body["grantedBytes"], 20 * gib);
    assert_eq!(ok_body["appliedBytes"], 16 * gib);

    // 3. Call GET /self -> must re-apply with live headroom clamp (16 GiB), NEVER 20 GiB!
    resize_patches.lock().await.clear();
    let r_self = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_self.status(), StatusCode::OK);
    let patches = resize_patches.lock().await;
    assert_eq!(patches.len(), 1);
    let limit_mem = patches[0]["spec"]["containers"][0]["resources"]["limits"]["memory"]
        .as_str()
        .unwrap();
    let expected_16gib = format!("{}", 16 * gib);
    let forbidden_20gib = format!("{}", 20 * gib);
    assert_eq!(limit_mem, expected_16gib);
    assert_ne!(limit_mem, forbidden_20gib);
}

struct StubHostMemoryProvider {
    node: String,
    snap: HostMemorySnapshot,
}

impl HostMemoryProvider for StubHostMemoryProvider {
    fn host_memory_snapshot(&self, node: &str) -> Option<HostMemorySnapshot> {
        (node == self.node).then_some(self.snap)
    }
}

#[tokio::test]
async fn h3_missing_host_telemetry_fails_closed_and_host_memory_provider_works() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let fail_resize = Arc::new(AtomicBool::new(false));
    let resize_patches = Arc::new(Mutex::new(Vec::<Value>::new()));
    let kube_base =
        start_mock_kube_with_resize_capture("node-b".into(), fail_resize, resize_patches).await;

    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let gib = 1024u64 * 1024 * 1024;

    // 1. Default host_pressure only knows "node-a"; pod on "node-b" has no snapshot -> 503.
    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.host_pressure = Arc::new(move |node| {
        (node == "node-a").then_some(HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 0,
            swap_free_bytes: 0,
            psi_some: Pressure::default(),
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = ln1.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln1, broker_router(state)).await;
    });
    let base1 = format!("http://{addr1}");

    let r1 = http
        .post(format!("{base1}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::FORBIDDEN);
    let b1: Value = r1.json().await.unwrap();
    let id1 = b1["approval_id"].as_str().unwrap().to_string();
    let hash1 = b1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id1,
            &hash1,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(16 * gib),
                ..Default::default()
            },
        ))
        .await;
    let r_missing = http
        .post(format!("{base1}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": id1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_missing.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        r_missing.json::<Value>().await.unwrap()["code"],
        "host_telemetry_unavailable"
    );

    // 2. Pluggable HostMemoryProvider on BrokerExtensions supplies remote node-b snapshot -> succeeds.
    let provider: Arc<dyn HostMemoryProvider> = Arc::new(StubHostMemoryProvider {
        node: "node-b".into(),
        snap: HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure::default(),
            psi_full: Pressure::default(),
            psi_available: true,
        },
    });
    let ext = BrokerExtensions {
        host_memory_provider: Some(provider.clone()),
        ..Default::default()
    };
    assert!(
        ext.host_memory_provider
            .as_ref()
            .unwrap()
            .host_memory_snapshot("node-b")
            .is_some()
    );
    assert!(
        ext.host_memory_provider
            .as_ref()
            .unwrap()
            .host_memory_snapshot("node-c")
            .is_none()
    );

    let mut state2 = minimal_broker_state(&kube_base, &kube_tok);
    state2.host_pressure = Arc::new(move |node| provider.host_memory_snapshot(node));
    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = ln2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln2, broker_router(state2)).await;
    });
    let base2 = format!("http://{addr2}");
    let r_auto = http
        .post(format!("{base2}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "12Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_auto.status(), StatusCode::OK);
}

#[tokio::test]
async fn h4_expired_request_rejected_and_pod_raise_replay_blocked_after_failure_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let fail_resize = Arc::new(AtomicBool::new(true));
    let resize_patches = Arc::new(Mutex::new(Vec::<Value>::new()));
    let kube_base =
        start_mock_kube_with_resize_capture("node-a".into(), fail_resize.clone(), resize_patches)
            .await;

    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let gib = 1024u64 * 1024 * 1024;
    let submitted_store = SubmittedRequestStore::default();

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.submitted_requests = submitted_store.clone();
    state.host_pressure = Arc::new(move |node| {
        (node == "node-a").then_some(HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // 1. Expired submitted request must be rejected with 403 approval_expired even when approved.
    let r_exp = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    let b_exp: Value = r_exp.json().await.unwrap();
    let mut expired_req: StructuredApprovalRequest =
        serde_json::from_value(b_exp["approval_request"].clone()).unwrap();
    expired_req.expires_at = Utc::now() - chrono::TimeDelta::seconds(30);
    submitted_store
        .record(expired_req.clone(), Utc::now())
        .await;
    backend
        .record_decision(make_owner_decision(
            &expired_req.approval_id,
            &expired_req.request_hash,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(16 * gib),
                ..Default::default()
            },
        ))
        .await;
    let r_exp_apply = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": expired_req.approval_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_exp_apply.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r_exp_apply.json::<Value>().await.unwrap()["code"],
        "approval_expired"
    );

    // 2. Failed resize consumes pod-raise ledger claim so replay fails with 409 approval_spent.
    let r1 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    let b1: Value = r1.json().await.unwrap();
    let id1 = b1["approval_id"].as_str().unwrap().to_string();
    let hash1 = b1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id1,
            &hash1,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(16 * gib),
                ..Default::default()
            },
        ))
        .await;
    let r_fail = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": id1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_fail.status(), StatusCode::BAD_GATEWAY);

    fail_resize.store(false, std::sync::atomic::Ordering::Relaxed);
    let r_replay_after_fail = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": id1}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_replay_after_fail.status(), StatusCode::CONFLICT);
    assert_eq!(
        r_replay_after_fail.json::<Value>().await.unwrap()["code"],
        "approval_spent"
    );

    // 3. Replay after revocation also fails with 409 approval_spent.
    let r2 = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    let b2: Value = r2.json().await.unwrap();
    let id2 = b2["approval_id"].as_str().unwrap().to_string();
    let hash2 = b2["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id2,
            &hash2,
            DecisionStatus::Approved,
            ApprovedParameters {
                memory_bytes: Some(16 * gib),
                ..Default::default()
            },
        ))
        .await;
    let r_ok = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": id2}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);

    let r_rev = http
        .post(format!("{base}/raise/revoke"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_rev.status(), StatusCode::OK);

    let r_replay_after_rev = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi", "approvalId": id2}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_replay_after_rev.status(), StatusCode::CONFLICT);
    assert_eq!(
        r_replay_after_rev.json::<Value>().await.unwrap()["code"],
        "approval_spent"
    );
}

#[tokio::test]
async fn m2_callback_replay_stale_timestamp_and_decline_finality() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    let secret_file = dir.path().join("hmac.secret");
    fs::write(&kube_tok, "broker-sa-token").unwrap();
    fs::write(&secret_file, "callback-hmac-key").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let http = reqwest::Client::new();

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_callback_hmac_secret_file = Some(secret_file);

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    let now = Utc::now();
    let d1 = make_owner_decision(
        "appr-cb-test-1",
        "hash-1",
        DecisionStatus::Approved,
        ApprovedParameters::default(),
    );
    let body1 = serde_json::to_vec(&d1).unwrap();
    let ts1 = now.to_rfc3339();
    let sig1 = compute_callback_signature(b"callback-hmac-key", &ts1, &body1);

    let ok1 = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts1)
        .header("X-Approval-Signature", &sig1)
        .header("content-type", "application/json")
        .body(body1.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(ok1.status(), StatusCode::OK);

    // Exact replay -> 409 callback_replay.
    let replay = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts1)
        .header("X-Approval-Signature", &sig1)
        .header("content-type", "application/json")
        .body(body1)
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), StatusCode::CONFLICT);
    assert_eq!(
        replay.json::<Value>().await.unwrap()["code"],
        "callback_replay"
    );

    // Older decided_at -> 409 stale_callback_decision.
    let mut older = d1.clone();
    older.decided_at = now - chrono::TimeDelta::seconds(30);
    let body_old = serde_json::to_vec(&older).unwrap();
    let ts_old = (now + chrono::TimeDelta::seconds(1)).to_rfc3339();
    let sig_old = compute_callback_signature(b"callback-hmac-key", &ts_old, &body_old);
    let stale_res = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts_old)
        .header("X-Approval-Signature", &sig_old)
        .header("content-type", "application/json")
        .body(body_old)
        .send()
        .await
        .unwrap();
    assert_eq!(stale_res.status(), StatusCode::CONFLICT);
    assert_eq!(
        stale_res.json::<Value>().await.unwrap()["code"],
        "stale_callback_decision"
    );

    // Newer decline succeeds and is terminal.
    let mut declined = d1.clone();
    declined.decision = DecisionStatus::Declined;
    declined.decided_at = now + chrono::TimeDelta::seconds(5);
    let body_dec = serde_json::to_vec(&declined).unwrap();
    let ts_dec = (now + chrono::TimeDelta::seconds(2)).to_rfc3339();
    let sig_dec = compute_callback_signature(b"callback-hmac-key", &ts_dec, &body_dec);
    let dec_res = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts_dec)
        .header("X-Approval-Signature", &sig_dec)
        .header("content-type", "application/json")
        .body(body_dec)
        .send()
        .await
        .unwrap();
    assert_eq!(dec_res.status(), StatusCode::OK);

    // Later approval cannot overwrite a decline -> 409 decline_is_final.
    let mut later_approve = d1;
    later_approve.decision = DecisionStatus::Approved;
    later_approve.decided_at = now + chrono::TimeDelta::seconds(10);
    let body_late = serde_json::to_vec(&later_approve).unwrap();
    let ts_late = (now + chrono::TimeDelta::seconds(3)).to_rfc3339();
    let sig_late = compute_callback_signature(b"callback-hmac-key", &ts_late, &body_late);
    let late_res = http
        .post(format!("{base}/v1/approvals/callback"))
        .header("X-Approval-Timestamp", &ts_late)
        .header("X-Approval-Signature", &sig_late)
        .header("content-type", "application/json")
        .body(body_late)
        .send()
        .await
        .unwrap();
    assert_eq!(late_res.status(), StatusCode::CONFLICT);
    assert_eq!(
        late_res.json::<Value>().await.unwrap()["code"],
        "decline_is_final"
    );
}

struct FailingApprovalBackend {
    err_msg: String,
}

#[async_trait]
impl ApprovalCardSink for FailingApprovalBackend {
    async fn submit(
        &self,
        _req: &StructuredApprovalRequest,
    ) -> Result<SubmissionReceipt, ApprovalBackendError> {
        Err(ApprovalBackendError::Http(self.err_msg.clone()))
    }
    async fn cancel(&self, _approval_id: &str, _reason: &str) -> Result<(), ApprovalBackendError> {
        Err(ApprovalBackendError::Http(self.err_msg.clone()))
    }
}

#[async_trait]
impl ApprovalDecisionSource for FailingApprovalBackend {
    async fn get_decision(
        &self,
        _approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        Err(ApprovalBackendError::Http(self.err_msg.clone()))
    }
    async fn get_decision_by_id(
        &self,
        _approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        Err(ApprovalBackendError::Http(self.err_msg.clone()))
    }
    async fn list_lineage_decisions(
        &self,
        _lineage_threads: &[String],
        _since: chrono::DateTime<Utc>,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        Err(ApprovalBackendError::Http(self.err_msg.clone()))
    }
}

#[tokio::test]
async fn m5_and_l2_lineage_decline_scoped_by_action_and_backend_errors_fail_closed_sanitized() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let fail_resize = Arc::new(AtomicBool::new(false));
    let resize_patches = Arc::new(Mutex::new(Vec::<Value>::new()));
    let kube_base =
        start_mock_kube_with_resize_capture("node-a".into(), fail_resize, resize_patches.clone())
            .await;

    let http = reqwest::Client::new();
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let thread_grants = Arc::new(MemThreadGrantStore::default());
    let gib = 1024u64 * 1024 * 1024;
    let now = Utc::now();

    // Seed an active durable PodRaise grant for thread-1.
    let seed_payload = agent_resource_broker::thread_grants::ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * gib),
        cpu_milli: None,
    };
    thread_grants
        .upsert(agent_resource_broker::thread_grants::ThreadGrant {
            id: agent_resource_broker::thread_grants::ThreadGrant::deterministic_id(
                "agents",
                "thread-1",
                &seed_payload,
            ),
            namespace: "agents".into(),
            owner_thread: "thread-1".into(),
            root_thread: "thread-1".into(),
            scope: agent_resource_broker::thread_grants::GrantScope::ThreadTree,
            payload: seed_payload,
            granted_at: now - chrono::TimeDelta::seconds(60),
            expires_at: now + chrono::TimeDelta::seconds(3600),
            approval_id: "appr-seed-1".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();

    // Record a NEWER SshLease decline on thread-1: must NOT revoke the PodRaise grant!
    let mut ssh_decline = make_owner_decision(
        "appr-ssh-dec-1",
        "hash-ssh",
        DecisionStatus::Declined,
        ApprovedParameters::default(),
    );
    ssh_decline.action = Some(ApprovalActionKind::SshLease);
    ssh_decline.thread_id = Some("thread-1".into());
    ssh_decline.decided_at = now;
    backend
        .record_lineage_decision("thread-1", ssh_decline)
        .await;

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.thread_grants = thread_grants.clone();
    state.host_pressure = Arc::new(move |node| {
        (node == "node-a").then_some(HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure::default(),
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });

    let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = ln1.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln1, broker_router(state)).await;
    });
    let base1 = format!("http://{addr1}");

    let r_self1 = http
        .get(format!("{base1}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_self1.status(), StatusCode::OK);
    assert_eq!(
        thread_grants
            .list_for_thread("agents", "thread-1")
            .await
            .unwrap()
            .len(),
        1,
        "SshLease decline must not revoke PodRaise grant"
    );
    assert_eq!(resize_patches.lock().await.len(), 1);

    // Now test failing backend: GET /self fails closed (no resize), POST /raise returns sanitized 502 (L2).
    resize_patches.lock().await.clear();
    let mut fail_state = minimal_broker_state(&kube_base, &kube_tok);
    fail_state.thread_grants = thread_grants.clone();
    fail_state.approval_backend = Some(Arc::new(FailingApprovalBackend {
        err_msg: "POST https://approvals.example:8443/v1/approvals failed reading /run/secrets/tok: raw-body-secret".into(),
    }));
    fail_state.host_pressure = Arc::new(move |node| {
        (node == "node-a").then_some(HostMemorySnapshot {
            total_bytes: 64 * gib,
            available_bytes: 40 * gib,
            swap_total_bytes: 8 * gib,
            swap_free_bytes: 8 * gib,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = ln2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln2, broker_router(fail_state)).await;
    });
    let base2 = format!("http://{addr2}");

    let r_self_fail = http
        .get(format!("{base2}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r_self_fail.status(), StatusCode::OK);
    assert!(
        resize_patches.lock().await.is_empty(),
        "GET /self must fail closed and skip resize on backend error"
    );

    let r_raise_fail = http
        .post(format!("{base2}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r_raise_fail.status(), StatusCode::BAD_GATEWAY);
    let body_text = r_raise_fail.text().await.unwrap();
    assert!(body_text.contains("approval_backend_error"));
    assert!(!body_text.contains("approvals.example"));
    assert!(!body_text.contains("/run/secrets/tok"));
    assert!(!body_text.contains("raw-body-secret"));
}

#[tokio::test]
async fn m7_l3_l4_l5_random_ids_validation_floor_rounding_and_legacy_deny_final() {
    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;

    let signed_valid_for = Arc::new(Mutex::new(Vec::<u64>::new()));
    let signed_capture = signed_valid_for.clone();
    let signer_app = Router::new().route(
        "/sign",
        post(move |Json(body): Json<Value>| {
            let cap = signed_capture.clone();
            async move {
                if let (Some(after), Some(before)) =
                    (body["validAfter"].as_i64(), body["validBefore"].as_i64())
                {
                    cap.lock().await.push((before - after - 60) as u64);
                }
                Json(SignResponse {
                    ok: true,
                    certificate: "ssh-ed25519-cert-v01@openssh.com AAAATEST".into(),
                    error: String::new(),
                })
            }
        }),
    );
    let signer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signer_addr = signer_ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(signer_ln, signer_app).await;
    });

    let http = reqwest::Client::new();
    let api = Arc::new(KubeApi::new(&kube_base, &kube_tok, http.clone()));
    let backend = Arc::new(InMemoryApprovalBackend::new());
    let ledger = Arc::new(MemLedger::default());
    let ssh = Arc::new(SshBroker::new(
        format!("http://{signer_addr}"),
        http.clone(),
        ledger.clone(),
        None,
        None,
    ));

    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.ledger = ledger;
    state.ssh = Some(ssh);
    state.approval_backend = Some(backend.clone());
    state.access = Some(Arc::new(AccessBroker::new(vec![AccessKind::db_read(
        vec!["analytics".into()],
    )])));
    state.lan_egress = Some(Arc::new(LanEgressBroker::new(
        api,
        "agents",
        LanEgressConfig {
            allowed_cidrs: parse_cidr_list("10.0.0.0/8").unwrap(),
            denied_cidrs: Vec::new(),
        },
    )));

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(state)).await;
    });
    let base = format!("http://{addr}");

    // M7: Two repeat requests get distinct random server-generated approval_ids.
    let s1: Value = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let s2: Value = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id1 = s1["approval_id"].as_str().unwrap().to_string();
    let id2 = s2["approval_id"].as_str().unwrap().to_string();
    // Identical pending retry reuses the same approval_id (prevents card flooding).
    assert_eq!(id1, id2);
    assert!(id1.starts_with("appr-"));
    // Once the pending card is declined, a repeat request gets a fresh random approval_id (M7).
    let hash1 = s1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id1,
            &hash1,
            DecisionStatus::Declined,
            Default::default(),
        ))
        .await;
    let s3: Value = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let id3 = s3["approval_id"].as_str().unwrap().to_string();
    assert_ne!(id1, id3);
    assert!(id3.starts_with("appr-"));

    // M7: Unknown caller-supplied approvalId -> 403 approval_unknown.
    let unk = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30,
            "approvalId": "appr-never-submitted"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(unk.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        unk.json::<Value>().await.unwrap()["code"],
        "approval_unknown"
    );

    // L3: Invalid approvalId characters -> 400 invalid_approval_id.
    let bad = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30,
            "approvalId": "../etc/passwd"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        bad.json::<Value>().await.unwrap()["code"],
        "invalid_approval_id"
    );

    // L4: Owner grants 119s -> rounds DOWN to 1m (60s), NOT 2m (120s).
    let hash1 = s1["approval_request"]["request_hash"]
        .as_str()
        .unwrap()
        .to_string();
    backend
        .record_decision(make_owner_decision(
            &id1,
            &hash1,
            DecisionStatus::Approved,
            ApprovedParameters {
                duration_seconds: Some(119),
                ..Default::default()
            },
        ))
        .await;
    let floor_res = http
        .post(format!("{base}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 30,
            "approvalId": id1
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(floor_res.status(), StatusCode::OK);
    assert_eq!(*signed_valid_for.lock().await, vec![60]);

    // L5: Explicit legacy "Deny" for SSH, access, and LAN egress returns 403 without emitting new cards.
    let mirror = Arc::new(InMemoryApprovalMirror::default());
    let now = Utc::now();
    mirror
        .insert_answers(
            "node-a",
            "thread-1",
            vec![Answer {
                id: "11111111-1111-4111-8111-111111111111".into(),
                question: "Allow action for sess-1?".into(),
                label: "Deny".into(),
                at: now,
                by_agent: false,
            }],
        )
        .await;
    let backend2 = Arc::new(InMemoryApprovalBackend::new());
    let api2 = Arc::new(KubeApi::new(&kube_base, &kube_tok, http.clone()));
    let mut state2 = minimal_broker_state(&kube_base, &kube_tok);
    state2.approvals = Some(Arc::new(ApprovalFailover::new(
        Some(mirror),
        HashMap::new(),
        http.clone(),
    )));
    state2.approval_backend = Some(backend2.clone());
    state2.ssh = Some(Arc::new(SshBroker::new(
        format!("http://{signer_addr}"),
        http.clone(),
        state2.ledger.clone(),
        None,
        None,
    )));
    state2.access = Some(Arc::new(AccessBroker::new(vec![AccessKind::db_read(
        vec!["analytics".into()],
    )])));
    state2.lan_egress = Some(Arc::new(LanEgressBroker::new(
        api2,
        "agents",
        LanEgressConfig {
            allowed_cidrs: parse_cidr_list("10.0.0.0/8").unwrap(),
            denied_cidrs: Vec::new(),
        },
    )));
    let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = ln2.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(ln2, broker_router(state2)).await;
    });
    let base2 = format!("http://{addr2}");

    let deny_ssh = http
        .post(format!("{base2}/ssh/lease"))
        .bearer_auth("pod-token")
        .json(&json!({
            "publicKey": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "nodes": ["node-a"],
            "minutes": 10
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_ssh.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        deny_ssh.json::<Value>().await.unwrap()["code"],
        "not_approved"
    );

    let deny_acc = http
        .post(format!("{base2}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "db-read", "target": "analytics", "minutes": 10}))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_acc.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        deny_acc.json::<Value>().await.unwrap()["code"],
        "not_approved"
    );

    let deny_eg = http
        .post(format!("{base2}/egress/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"ip": "10.0.1.5", "ports": [8080], "minutes": 10, "reason": "test"}))
        .send()
        .await
        .unwrap();
    assert_eq!(deny_eg.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        deny_eg.json::<Value>().await.unwrap()["code"],
        "not_approved"
    );

    assert!(
        backend2.submitted_requests().await.is_empty(),
        "explicit legacy Deny must be final and never emit new structured cards"
    );
}

#[tokio::test]
async fn unscoped_and_callback_declines_revoke_durable_pod_raise_and_beat_legacy() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use chrono::TimeDelta;
    const GIB: u64 = 1 << 30;

    async fn setup_env(
        use_backend: bool,
        callback: bool,
        seed_grant: bool,
        legacy: Option<Answer>,
    ) -> (
        tempfile::TempDir,
        String,
        Arc<InMemoryApprovalBackend>,
        Arc<MemThreadGrantStore>,
        Arc<Mutex<Vec<Value>>>,
        reqwest::Client,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("tok");
        fs::write(&tok, "x").unwrap();
        let patches = Arc::new(Mutex::new(Vec::new()));
        let kube = start_mock_kube_with_resize_capture(
            "node-a".into(),
            Arc::new(AtomicBool::new(false)),
            patches.clone(),
        )
        .await;
        let backend = Arc::new(InMemoryApprovalBackend::new());
        let grants = Arc::new(MemThreadGrantStore::default());
        let now = Utc::now();
        if seed_grant {
            let p = ThreadGrantPayload::PodRaise {
                memory_bytes: Some(16 * GIB),
                cpu_milli: None,
            };
            grants
                .upsert(ThreadGrant {
                    id: ThreadGrant::deterministic_id("agents", "thread-1", &p),
                    namespace: "agents".into(),
                    owner_thread: "thread-1".into(),
                    root_thread: "thread-1".into(),
                    scope: GrantScope::ThreadTree,
                    payload: p,
                    granted_at: now - TimeDelta::seconds(600),
                    expires_at: now + TimeDelta::hours(5),
                    approval_id: "appr-old".into(),
                    approved_by: "owner".into(),
                    revoked: false,
                    revoked_at: None,
                })
                .await
                .unwrap();
        }
        let http = reqwest::Client::new();
        let mut st = minimal_broker_state(&kube, &tok);
        if use_backend {
            st.approval_backend = Some(backend.clone());
        }
        if callback {
            let s = dir.path().join("hmac");
            fs::write(&s, "test-hmac-secret").unwrap();
            st.approval_callback_hmac_secret_file = Some(s);
        }
        st.thread_grants = grants.clone();
        if let Some(a) = legacy {
            let m = Arc::new(InMemoryApprovalMirror::new());
            m.register_node("node-a").await;
            m.insert_answers("node-a", "thread-1", vec![a]).await;
            st.approvals = Some(Arc::new(ApprovalFailover::new(
                Some(m),
                HashMap::new(),
                http.clone(),
            )));
        }
        st.host_pressure = Arc::new(move |_| {
            Some(HostMemorySnapshot {
                total_bytes: 64 * GIB,
                available_bytes: 40 * GIB,
                swap_total_bytes: 8 * GIB,
                swap_free_bytes: 8 * GIB,
                psi_some: Pressure {
                    avg10: 25.0,
                    avg60: 20.0,
                    avg300: 15.0,
                    total: 100,
                },
                psi_full: Pressure::default(),
                psi_available: true,
            })
        });
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", ln.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(ln, broker_router(st)).await;
        });
        (dir, base, backend, grants, patches, http)
    }

    fn make_decline(id: &str, action: Option<ApprovalActionKind>) -> StructuredApprovalDecision {
        let mut d = make_owner_decision(id, "h", DecisionStatus::Declined, Default::default());
        d.action = action;
        d.thread_id = Some("thread-1".into());
        d
    }

    // 1. Unscoped decline (action == None, e.g. after broker restart) blocks durable grant re-apply.
    {
        let (_dir, base, backend, grants, patches, http) = setup_env(true, false, true, None).await;
        backend
            .record_lineage_decision("thread-1", make_decline("appr-new", None))
            .await;
        let r = http
            .get(format!("{base}/self"))
            .bearer_auth("p")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(
            patches.lock().await.len(),
            0,
            "unscoped owner decline must block durable grant re-apply"
        );
        assert!(
            grants
                .list_for_thread("agents", "thread-1")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // 2. Callback-only mode: signed newer PodRaise decline blocks durable grant re-apply.
    {
        let (_dir, base, _backend, _grants, patches, http) =
            setup_env(false, true, true, None).await;
        let body = serde_json::to_vec(&make_decline(
            "appr-new",
            Some(ApprovalActionKind::PodRaise),
        ))
        .unwrap();
        let ts = Utc::now().to_rfc3339();
        let sig = compute_callback_signature(b"test-hmac-secret", &ts, &body);
        let r = http
            .post(format!("{base}/v1/approvals/callback"))
            .header("x-approval-timestamp", &ts)
            .header("x-approval-signature", sig)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let self_r = http
            .get(format!("{base}/self"))
            .bearer_auth("p")
            .send()
            .await
            .unwrap();
        assert_eq!(self_r.status(), StatusCode::OK);
        assert_eq!(
            patches.lock().await.len(),
            0,
            "callback-only decline must block durable grant re-apply"
        );
    }

    // 3. Dual mode: newer structured PodRaise decline supersedes older legacy approval.
    {
        let legacy_ans = Answer {
            id: "11111111-1111-4111-8111-111111111111".into(),
            at: Utc::now() - TimeDelta::seconds(600),
            question: "raise for sess-1".into(),
            label: "Allow 16G".into(),
            by_agent: false,
        };
        let (_dir, base, backend, _grants, _patches, http) =
            setup_env(true, false, false, Some(legacy_ans)).await;
        backend
            .record_lineage_decision(
                "thread-1",
                make_decline("appr-new", Some(ApprovalActionKind::PodRaise)),
            )
            .await;
        let r = http
            .post(format!("{base}/raise"))
            .bearer_auth("p")
            .json(&json!({"memory": "16Gi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "newer structured decline must beat older legacy approval"
        );
    }

    // 4. Identical retries without approvalId reuse the pending unexpired card (no prompt flood).
    {
        let (_dir, base, backend, _grants, _patches, http) =
            setup_env(true, false, false, None).await;
        let mut first_id = String::new();
        for i in 0..10 {
            let r = http
                .post(format!("{base}/raise"))
                .bearer_auth("p")
                .json(&json!({"memory": "16Gi"}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            let body: Value = r.json().await.unwrap();
            let id = body["approval_id"].as_str().unwrap().to_string();
            if i == 0 {
                first_id = id;
            } else {
                assert_eq!(id, first_id, "retry must reuse the pending approval_id");
            }
        }
        assert_eq!(
            backend.submitted_requests().await.len(),
            1,
            "10 identical retries must submit only 1 pending card"
        );
    }

    // 5. CPU raise with unchanged memory succeeds without tripping memory headroom clamp.
    {
        let legacy_ans = Answer {
            id: "22222222-2222-4222-8222-222222222222".into(),
            at: Utc::now() - TimeDelta::seconds(60),
            question: "raise for sess-1".into(),
            label: "Allow 8G and 8 CPUs".into(),
            by_agent: false,
        };
        let (_dir, base, _backend, _grants, _patches, http) =
            setup_env(false, false, false, Some(legacy_ans)).await;
        let r = http
            .post(format!("{base}/raise"))
            .bearer_auth("p")
            .json(&json!({"memory": "8Gi", "cpu": "8"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::OK,
            "CPU raise with unchanged memory must not fail with headroom_exhausted"
        );
    }
}

#[tokio::test]
async fn access_grant_fails_closed_when_kind_targets_empty() {
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
    let mut st = minimal_broker_state(&kube, &tok);
    st.access = Some(Arc::new(AccessBroker::new(vec![
        AccessKind::metrics_scrape(vec![]).with_require_owner_approval(false),
    ])));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let http = reqwest::Client::new();
    for target in ["", "anything"] {
        let r = http
            .post(format!("{base}/access/grant"))
            .bearer_auth("pod-token")
            .json(&json!({"kind": "metrics-scrape", "target": target, "minutes": 10}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::FORBIDDEN,
            "empty targets allowlist must fail closed for target={target:?}"
        );
        assert_eq!(
            r.json::<Value>().await.unwrap()["code"],
            "target_not_allowed"
        );
    }
}

#[tokio::test]
async fn unreadable_parent_thread_fails_closed_on_raise_and_self() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::routing::get;
    use chrono::TimeDelta;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;

    // Mock approval reader whose `/parent` returns 500 (unreadable parent chain).
    let reader_app = axum::Router::new().route(
        "/parent",
        get(|| async {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "parent lookup unavailable"})),
            )
        }),
    );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reader_url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, reader_app).await;
    });

    let grants = Arc::new(MemThreadGrantStore::default());
    let now = Utc::now();
    let p = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    grants
        .upsert(ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "thread-1", &p),
            namespace: "agents".into(),
            owner_thread: "thread-1".into(),
            root_thread: "thread-1".into(),
            scope: GrantScope::ThreadTree,
            payload: p,
            granted_at: now - TimeDelta::seconds(600),
            expires_at: now + TimeDelta::hours(5),
            approval_id: "appr-old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();

    let http = reqwest::Client::new();
    let mut readers = HashMap::new();
    readers.insert("node-a".to_string(), reader_url);
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(None, readers, http.clone())));
    st.thread_grants = grants;
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    // 1. GET /self must NOT re-apply durable pod-raise when parent chain is unreadable.
    let self_r = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(self_r.status(), StatusCode::OK);
    assert_eq!(
        patches.lock().await.len(),
        0,
        "unreadable parent thread must block durable grant re-apply on GET /self"
    );

    // 2. POST /raise must fail closed with 502 approval_unreadable.
    let raise_r = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(raise_r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(
        raise_r.json::<Value>().await.unwrap()["code"],
        "approval_unreadable"
    );
}

async fn fail_closed_review_env(
    parent_status: StatusCode,
    root_status: StatusCode,
    approvals_status: StatusCode,
    targets: Vec<String>,
    payload: agent_resource_broker::thread_grants::ThreadGrantPayload,
) -> (String, Arc<Mutex<Vec<Value>>>, tempfile::TempDir) {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::routing::get;
    use chrono::TimeDelta;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = if matches!(payload, ThreadGrantPayload::Access { .. }) {
        start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await
    } else {
        start_mock_kube_with_resize_capture(
            "node-a".into(),
            Arc::new(AtomicBool::new(false)),
            patches.clone(),
        )
        .await
    };
    let app = axum::Router::new()
        .route(
            "/parent",
            get(move || async move { (parent_status, Json(json!({"found": false}))) }),
        )
        .route(
            "/root",
            get(move || async move { (root_status, Json(json!({"found": false}))) }),
        )
        .route(
            "/approvals",
            get(move || async move { (approvals_status, Json(json!({"answers": []}))) }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reader_url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });

    let grants = Arc::new(MemThreadGrantStore::default());
    let now = Utc::now();
    grants
        .upsert(ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
            namespace: "agents".into(),
            owner_thread: "thread-1".into(),
            root_thread: "thread-1".into(),
            scope: GrantScope::ThreadTree,
            payload,
            granted_at: now - TimeDelta::seconds(600),
            expires_at: now + TimeDelta::minutes(50),
            approval_id: "appr-old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();

    let mut readers = HashMap::new();
    readers.insert("node-a".to_string(), reader_url);
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        readers,
        reqwest::Client::new(),
    )));
    st.thread_grants = grants;
    st.access = Some(Arc::new(AccessBroker::new(vec![
        AccessKind::metrics_scrape(targets),
    ])));
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });

    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });
    (base, patches, dir)
}

#[tokio::test]
async fn durable_access_reattach_skips_empty_and_delisted_targets() {
    use agent_resource_broker::thread_grants::ThreadGrantPayload;
    let payload = || ThreadGrantPayload::Access {
        access_kind: "metrics-scrape".into(),
        target: "removed".into(),
    };
    let http = reqwest::Client::new();

    // Empty allowlist must not re-attach.
    let (base, _p, _d) = fail_closed_review_env(
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        vec![],
        payload(),
    )
    .await;
    let r = http
        .get(format!("{base}/access/status"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.json::<Value>().await.unwrap()["grants"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Delisted target must not re-attach on GET /self.
    let (base, _p, _d) = fail_closed_review_env(
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        vec!["other".into()],
        payload(),
    )
    .await;
    let r = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!r.text().await.unwrap().contains("access:metrics-scrape"));

    // Control: listed target still re-attaches.
    let (base, _p, _d) = fail_closed_review_env(
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        vec!["removed".into()],
        payload(),
    )
    .await;
    let r = http
        .get(format!("{base}/access/status"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        r.json::<Value>().await.unwrap()["grants"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn unreadable_approvals_and_root_block_durable_raise_on_self_and_raise() {
    use agent_resource_broker::thread_grants::ThreadGrantPayload;
    let payload = || ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 << 30),
        cpu_milli: None,
    };
    let http = reqwest::Client::new();

    // 1. /approvals 500 blocks durable re-apply on GET /self and returns 502 on POST /raise.
    let (base, patches, _d) = fail_closed_review_env(
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::INTERNAL_SERVER_ERROR,
        vec![],
        payload(),
    )
    .await;
    let self_r = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(self_r.status(), StatusCode::OK);
    assert_eq!(patches.lock().await.len(), 0);

    let raise_r = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(raise_r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(patches.lock().await.len(), 0);

    // 2. /root 502 blocks durable re-apply on GET /self and returns 502 on POST /raise.
    let (base, patches, _d) = fail_closed_review_env(
        StatusCode::OK,
        StatusCode::BAD_GATEWAY,
        StatusCode::OK,
        vec![],
        payload(),
    )
    .await;
    let self_r = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(self_r.status(), StatusCode::OK);
    assert_eq!(patches.lock().await.len(), 0);

    let raise_r = http
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(raise_r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(patches.lock().await.len(), 0);

    // 3. Control: readable end-of-chain still re-applies durable grant on GET /self.
    let (base, patches, _d) = fail_closed_review_env(
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::OK,
        vec![],
        payload(),
    )
    .await;
    let self_r = http
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(self_r.status(), StatusCode::OK);
    assert_eq!(patches.lock().await.len(), 1);
}

struct FailGrantStore {
    inner: MemThreadGrantStore,
    fail_list: bool,
    fail_revoke: bool,
}

#[async_trait::async_trait]
impl ThreadGrantStore for FailGrantStore {
    async fn upsert(
        &self,
        g: agent_resource_broker::thread_grants::ThreadGrant,
    ) -> Result<(), agent_resource_broker::thread_grants::ThreadGrantError> {
        self.inner.upsert(g).await
    }

    async fn get(
        &self,
        id: &str,
    ) -> Result<
        Option<agent_resource_broker::thread_grants::ThreadGrant>,
        agent_resource_broker::thread_grants::ThreadGrantError,
    > {
        self.inner.get(id).await
    }

    async fn revoke(
        &self,
        id: &str,
    ) -> Result<bool, agent_resource_broker::thread_grants::ThreadGrantError> {
        if self.fail_revoke {
            return Err(serde_json::from_str::<Value>("{").unwrap_err().into());
        }
        self.inner.revoke(id).await
    }

    async fn remove_ssh_node(
        &self,
        id: &str,
        node: &str,
    ) -> Result<bool, agent_resource_broker::thread_grants::ThreadGrantError> {
        if self.fail_revoke {
            return Err(serde_json::from_str::<Value>("{").unwrap_err().into());
        }
        self.inner.remove_ssh_node(id, node).await
    }

    async fn list_for_thread(
        &self,
        ns: &str,
        t: &str,
    ) -> Result<
        Vec<agent_resource_broker::thread_grants::ThreadGrant>,
        agent_resource_broker::thread_grants::ThreadGrantError,
    > {
        if self.fail_list {
            return Err(serde_json::from_str::<Value>("{").unwrap_err().into());
        }
        self.inner.list_for_thread(ns, t).await
    }

    async fn sweep(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Result<usize, agent_resource_broker::thread_grants::ThreadGrantError> {
        self.inner.sweep(now).await
    }
}

fn seeded_grant(
    payload: agent_resource_broker::thread_grants::ThreadGrantPayload,
) -> agent_resource_broker::thread_grants::ThreadGrant {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant};
    let now = Utc::now();
    ThreadGrant {
        id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
        namespace: "agents".into(),
        owner_thread: "thread-1".into(),
        root_thread: "thread-1".into(),
        scope: GrantScope::ThreadTree,
        payload,
        granted_at: now - chrono::TimeDelta::seconds(600),
        expires_at: now + chrono::TimeDelta::minutes(50),
        approval_id: "appr-old".into(),
        approved_by: "owner".into(),
        revoked: false,
        revoked_at: None,
    }
}

#[tokio::test]
async fn access_revoke_returns_502_on_grant_store_errors() {
    use agent_resource_broker::thread_grants::ThreadGrantPayload;

    for (fail_list, fail_revoke, want) in [
        (true, false, 502u16),
        (false, true, 502),
        (false, false, 200),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("tok");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let mut st = minimal_broker_state(&kube, &tok);
        let inner = MemThreadGrantStore::default();
        inner
            .upsert(seeded_grant(ThreadGrantPayload::Access {
                access_kind: "metrics-scrape".into(),
                target: "m".into(),
            }))
            .await
            .unwrap();
        st.thread_grants = Arc::new(FailGrantStore {
            inner,
            fail_list,
            fail_revoke,
        });
        st.access = Some(Arc::new(AccessBroker::new(vec![
            AccessKind::metrics_scrape(vec!["m".into()]),
        ])));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", ln.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(ln, broker_router(st)).await;
        });
        let r = reqwest::Client::new()
            .post(format!("{base}/access/revoke"))
            .bearer_auth("pod-token")
            .json(&json!({}))
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        let b = r.text().await.unwrap();
        assert_eq!(
            s, want,
            "list_fail={fail_list} revoke_fail={fail_revoke} body={b}"
        );
        if want == 502 {
            assert!(b.contains("grant_revoke_failed"), "body={b}");
        }
    }
}

async fn raise_with_answers(answers: Value) -> (u16, String, usize, usize) {
    use agent_resource_broker::thread_grants::ThreadGrantPayload;
    use axum::routing::get;

    const GIB: u64 = 1 << 30;
    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;
    let app = axum::Router::new()
        .route("/parent", get(|| async { Json(json!({"found": false})) }))
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(move || {
                let a = answers.clone();
                async move { Json(json!({"answers": a})) }
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    let store = MemThreadGrantStore::default();
    store
        .upsert(seeded_grant(ThreadGrantPayload::PodRaise {
            memory_bytes: Some(16 * GIB),
            cpu_milli: None,
        }))
        .await
        .unwrap();
    st.thread_grants = Arc::new(store);
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });
    let c = reqwest::Client::new();
    let r = c
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    let s = r.status().as_u16();
    let b = r.text().await.unwrap();
    let after_raise = patches.lock().await.len();
    let _ = c
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    let after_self = patches.lock().await.len();
    (s, b, after_raise, after_self)
}

fn raise_ans(id: &str, label: &str, secs_ago: i64) -> Value {
    json!({
        "id": id,
        "question": "raise?",
        "label": label,
        "at": (Utc::now() - chrono::TimeDelta::seconds(secs_ago)).to_rfc3339(),
        "byAgent": false
    })
}

#[tokio::test]
async fn raise_durable_fallback_blocks_plain_newer_deny() {
    let r = raise_with_answers(json!([raise_ans("d", "Deny", 300)])).await;
    assert_eq!(r.0, 403, "body={}", r.1);
    assert_eq!(r.2, 0);
    assert_eq!(r.3, 0);
}

#[tokio::test]
async fn raise_durable_fallback_blocks_masked_newer_deny_with_later_smaller_allow() {
    let r = raise_with_answers(json!([
        raise_ans("d", "Deny", 300),
        raise_ans("a", "Allow 9G", 60)
    ]))
    .await;
    assert_eq!(r.0, 403, "body={}", r.1);
    assert!(r.1.contains("owner_declined"), "body={}", r.1);
    assert_eq!(
        r.2, 0,
        "Deny newer than durable grant must block even with a later smaller Allow"
    );
    assert_eq!(
        r.3, 0,
        "revoked durable grant must not re-apply on GET /self"
    );
}

#[tokio::test]
async fn access_grant_own_newer_deny_beats_older_parent_allow() {
    use axum::extract::Query;
    use axum::routing::get;

    for own_deny in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("tok");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let app = axum::Router::new()
            .route(
                "/parent",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    if q["thread"] == "thread-1" {
                        Json(json!({"found": true, "parent": "parent-1"}))
                    } else {
                        Json(json!({"found": false}))
                    }
                }),
            )
            .route("/root", get(|| async { Json(json!({"found": false})) }))
            .route(
                "/approvals",
                get(move |Query(q): Query<HashMap<String, String>>| async move {
                    let mk = |id: &str, label: &str, ago: i64| {
                        json!({
                            "id": id,
                            "question": "Access for session sess-1 agent-1 thread-1 ?",
                            "label": label,
                            "at": (Utc::now() - chrono::TimeDelta::seconds(ago)).to_rfc3339(),
                            "byAgent": false
                        })
                    };
                    let a = if q["thread"] == "parent-1" {
                        vec![mk("p", "Allow metrics-scrape on m (10m)", 300)]
                    } else if own_deny {
                        vec![mk("d", "Deny", 60)]
                    } else {
                        vec![]
                    };
                    Json(json!({"answers": a}))
                }),
            );
        let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", rln.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(rln, app).await;
        });
        let mut st = minimal_broker_state(&kube, &tok);
        st.approvals = Some(Arc::new(ApprovalFailover::new(
            None,
            HashMap::from([("node-a".to_string(), url)]),
            reqwest::Client::new(),
        )));
        st.access = Some(Arc::new(AccessBroker::new(vec![
            AccessKind::metrics_scrape(vec!["m".into()]).with_require_owner_approval(true),
        ])));
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", ln.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(ln, broker_router(st)).await;
        });
        let r = reqwest::Client::new()
            .post(format!("{base}/access/grant"))
            .bearer_auth("pod-token")
            .json(&json!({"kind": "metrics-scrape", "target": "m", "minutes": 10}))
            .send()
            .await
            .unwrap();
        let s = r.status().as_u16();
        let b = r.text().await.unwrap();
        if own_deny {
            assert_eq!(
                s, 403,
                "own newer Deny must win over older parent Allow; body={b}"
            );
            assert!(b.contains("the user answered"), "body={b}");
        } else {
            assert_eq!(
                s, 200,
                "control without own Deny should inherit parent Allow; body={b}"
            );
        }
    }
}

#[tokio::test]
async fn smaller_allow_after_deny_replaces_denied_durable_grant() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::routing::get;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;
    let answers = json!([raise_ans("d", "Deny", 300), raise_ans("a", "Allow 9G", 60)]);
    let app = axum::Router::new()
        .route("/parent", get(|| async { Json(json!({"found": false})) }))
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(move || {
                let a = answers.clone();
                async move { Json(json!({"answers": a})) }
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });

    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    let store = MemThreadGrantStore::default();
    let now = Utc::now();
    let payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    store
        .upsert(ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
            namespace: "agents".into(),
            owner_thread: "thread-1".into(),
            root_thread: "thread-1".into(),
            scope: GrantScope::ThreadTree,
            payload,
            granted_at: now - chrono::TimeDelta::seconds(600),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "appr-old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    st.thread_grants = Arc::new(store);
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let c = reqwest::Client::new();
    // 1. Using the newer smaller Allow (9Gi) succeeds and must REPLACE (not merge with) the denied 16Gi grant.
    let r1 = c
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "9Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(patches.lock().await.len(), 1);

    // 2. Subsequent 16Gi request must be denied (old 16Gi grant must not have been resurrected).
    let r2 = c
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "16Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::FORBIDDEN);
    assert_eq!(patches.lock().await.len(), 1);
}

#[tokio::test]
async fn child_auto_raise_does_not_mask_deny_on_parent_durable_grant() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::extract::Query;
    use axum::routing::get;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;
    let app = axum::Router::new()
        .route(
            "/parent",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("thread").map(String::as_str) == Some("thread-1") {
                    Json(json!({"found": true, "parent": "parent-1"}))
                } else {
                    Json(json!({"found": false}))
                }
            }),
        )
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("thread").map(String::as_str) == Some("parent-1") {
                    Json(json!({"answers": [raise_ans("d", "Deny", 300)]}))
                } else {
                    Json(json!({"answers": []}))
                }
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });

    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    let store = MemThreadGrantStore::default();
    let now = Utc::now();
    let parent_payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    let child_payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(9 * GIB),
        cpu_milli: None,
    };
    // Parent 16Gi grant older than Deny (t-600 < t-300).
    store
        .upsert(ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "parent-1", &parent_payload),
            namespace: "agents".into(),
            owner_thread: "parent-1".into(),
            root_thread: "parent-1".into(),
            scope: GrantScope::ThreadTree,
            payload: parent_payload,
            granted_at: now - chrono::TimeDelta::seconds(600),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "appr-parent".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    // Child 9Gi auto-raise newer than Deny (t-60 > t-300).
    store
        .upsert(ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "thread-1", &child_payload),
            namespace: "agents".into(),
            owner_thread: "thread-1".into(),
            root_thread: "parent-1".into(),
            scope: GrantScope::ThreadTree,
            payload: child_payload,
            granted_at: now - chrono::TimeDelta::seconds(60),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "auto".into(),
            approved_by: "auto".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    st.thread_grants = Arc::new(store);
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let c = reqwest::Client::new();
    let self_r = c
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    assert_eq!(self_r.status(), StatusCode::OK);
    // Only the child's 9Gi grant may apply — NEVER the denied parent's 16Gi grant.
    let applied = patches.lock().await;
    assert_eq!(applied.len(), 1);
    let patch_str = applied[0].to_string();
    assert!(
        !patch_str.contains(&(16 * GIB).to_string()) && !patch_str.contains("16Gi"),
        "denied parent 16Gi grant must never be applied: {patch_str}"
    );
}

#[tokio::test]
async fn child_deny_blocks_older_parent_allow_even_with_later_spent_child_allow() {
    use axum::extract::Query;
    use axum::routing::get;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
    let app = axum::Router::new()
        .route(
            "/parent",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("thread").map(String::as_str) == Some("thread-1") {
                    Json(json!({"found": true, "parent": "parent-1"}))
                } else {
                    Json(json!({"found": false}))
                }
            }),
        )
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let mk = |id: &str, label: &str, ago: i64| {
                    json!({
                        "id": id,
                        "question": "Access for session sess-1 agent-1 thread-1 ?",
                        "label": label,
                        "at": (Utc::now() - chrono::TimeDelta::seconds(ago)).to_rfc3339(),
                        "byAgent": false
                    })
                };
                let a = if q.get("thread").map(String::as_str) == Some("parent-1") {
                    vec![mk("p", "Allow metrics-scrape on m (10m)", 300)]
                } else {
                    vec![
                        mk("d", "Deny", 120),
                        mk("c", "Allow metrics-scrape on m (10m)", 60),
                    ]
                };
                Json(json!({"answers": a}))
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    st.access = Some(Arc::new(AccessBroker::new(vec![
        AccessKind::metrics_scrape(vec!["m".into()]).with_require_owner_approval(true),
    ])));
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let c = reqwest::Client::new();
    // 1. First grant consumes the child's newer Allow.
    let r1 = c
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "metrics-scrape", "target": "m", "minutes": 10}))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    // 2. Second grant must NOT fall back to the parent's older Allow (t-300 < child Deny at t-120).
    let r2 = c
        .post(format!("{base}/access/grant"))
        .bearer_auth("pod-token")
        .json(&json!({"kind": "metrics-scrape", "target": "m", "minutes": 10}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        r2.status(),
        StatusCode::FORBIDDEN,
        "spent child Allow must not let older parent Allow bypass child Deny"
    );
}

#[tokio::test]
async fn r2_child_deny_not_laundered_by_parent_owned_merge() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::extract::Query;
    use axum::routing::get;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;
    let app = axum::Router::new()
        .route(
            "/parent",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q["thread"] == "thread-1" {
                    Json(json!({"found": true, "parent": "parent-1"}))
                } else {
                    Json(json!({"found": false}))
                }
            }),
        )
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q["thread"] == "parent-1" {
                    Json(json!({"answers": [raise_ans("a", "Allow 9G", 60)]}))
                } else {
                    Json(json!({"answers": [raise_ans("d", "Deny", 300)]}))
                }
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    let store = Arc::new(MemThreadGrantStore::default());
    let now = Utc::now();
    let payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    let gid = ThreadGrant::deterministic_id("agents", "parent-1", &payload);
    store
        .upsert(ThreadGrant {
            id: gid.clone(),
            namespace: "agents".into(),
            owner_thread: "parent-1".into(),
            root_thread: "parent-1".into(),
            scope: GrantScope::ThreadTree,
            payload,
            granted_at: now - chrono::TimeDelta::seconds(600),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    st.thread_grants = store.clone();
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let c = reqwest::Client::new();
    let mut out = vec![];
    for m in ["16Gi", "9Gi", "16Gi"] {
        let r = c
            .post(format!("{base}/raise"))
            .bearer_auth("pod-token")
            .json(&json!({"memory": m}))
            .send()
            .await
            .unwrap();
        out.push(r.status().as_u16());
    }
    assert_eq!(out, vec![403, 200, 403]);
}

#[tokio::test]
async fn r2_self_reapply_blocked_after_parent_owned_merge() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::extract::Query;
    use axum::routing::get;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;
    let app = axum::Router::new()
        .route(
            "/parent",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q["thread"] == "thread-1" {
                    Json(json!({"found": true, "parent": "parent-1"}))
                } else {
                    Json(json!({"found": false}))
                }
            }),
        )
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q["thread"] == "parent-1" {
                    Json(json!({"answers": [raise_ans("a", "Allow 9G", 60)]}))
                } else {
                    Json(json!({"answers": [raise_ans("d", "Deny", 300)]}))
                }
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    let store = Arc::new(MemThreadGrantStore::default());
    let now = Utc::now();
    let payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    let gid = ThreadGrant::deterministic_id("agents", "parent-1", &payload);
    store
        .upsert(ThreadGrant {
            id: gid,
            namespace: "agents".into(),
            owner_thread: "parent-1".into(),
            root_thread: "parent-1".into(),
            scope: GrantScope::ThreadTree,
            payload,
            granted_at: now - chrono::TimeDelta::seconds(600),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    st.thread_grants = store;
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let c = reqwest::Client::new();
    let r = c
        .post(format!("{base}/raise"))
        .bearer_auth("pod-token")
        .json(&json!({"memory": "9Gi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let _ = c
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    let p = format!("{:?}", patches.lock().await);
    assert!(
        !p.contains(&(16 * GIB).to_string()),
        "16Gi ceiling must not be reapplied by GET /self after child Deny"
    );
}

#[tokio::test]
async fn r2_parent_pod_merge_does_not_launder_child_deny() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use axum::extract::Query;
    use axum::routing::get;
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let patches = Arc::new(Mutex::new(Vec::new()));
    let kube = start_mock_kube_with_resize_capture(
        "node-a".into(),
        Arc::new(AtomicBool::new(false)),
        patches.clone(),
    )
    .await;
    let app = axum::Router::new()
        .route(
            "/parent",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q["thread"] == "thread-1" {
                    Json(json!({"found": true, "parent": "parent-1"}))
                } else {
                    Json(json!({"found": false}))
                }
            }),
        )
        .route("/root", get(|| async { Json(json!({"found": false})) }))
        .route(
            "/approvals",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                if q["thread"] == "parent-1" {
                    Json(json!({"answers": [raise_ans("a", "Allow 9G", 60)]}))
                } else {
                    Json(json!({"answers": [raise_ans("d", "Deny", 300)]}))
                }
            }),
        );
    let rln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", rln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(rln, app).await;
    });
    let mut st = minimal_broker_state(&kube, &tok);
    st.approvals = Some(Arc::new(ApprovalFailover::new(
        None,
        HashMap::from([("node-a".to_string(), url)]),
        reqwest::Client::new(),
    )));
    let store = Arc::new(MemThreadGrantStore::default());
    let now = Utc::now();
    let payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    let gid = ThreadGrant::deterministic_id("agents", "parent-1", &payload);
    store
        .upsert(ThreadGrant {
            id: gid,
            namespace: "agents".into(),
            owner_thread: "parent-1".into(),
            root_thread: "parent-1".into(),
            scope: GrantScope::ThreadTree,
            payload,
            granted_at: now - chrono::TimeDelta::seconds(600),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    st.thread_grants = store;
    st.host_pressure = Arc::new(move |_| {
        Some(HostMemorySnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 40 * GIB,
            swap_total_bytes: 8 * GIB,
            swap_free_bytes: 8 * GIB,
            psi_some: Pressure {
                avg10: 25.0,
                avg60: 20.0,
                avg300: 15.0,
                total: 100,
            },
            psi_full: Pressure::default(),
            psi_available: true,
        })
    });
    super::persist_pod_raise_grant(
        &st,
        "node-a",
        Some(&["parent-1".to_string()]),
        "parent-1",
        "parent-1",
        Some(9 * GIB),
        None,
        "a",
        "owner",
        now - chrono::TimeDelta::seconds(60),
    )
    .await;
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", ln.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(ln, broker_router(st)).await;
    });

    let c = reqwest::Client::new();
    let _ = c
        .get(format!("{base}/self"))
        .bearer_auth("pod-token")
        .send()
        .await
        .unwrap();
    let p = format!("{:?}", patches.lock().await);
    assert!(
        !p.contains(&(16 * GIB).to_string()),
        "parent-pod merge must not launder child Deny on GET /self"
    );
}

#[tokio::test]
async fn persist_pod_raise_grant_fails_closed_when_lineage_unavailable() {
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    const GIB: u64 = 1 << 30;

    let dir = tempfile::tempdir().unwrap();
    let tok = dir.path().join("tok");
    fs::write(&tok, "x").unwrap();
    let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
    let mut st = minimal_broker_state(&kube, &tok);
    let store = Arc::new(MemThreadGrantStore::default());
    let now = Utc::now();
    let payload = ThreadGrantPayload::PodRaise {
        memory_bytes: Some(16 * GIB),
        cpu_milli: None,
    };
    let gid = ThreadGrant::deterministic_id("agents", "parent-1", &payload);
    store
        .upsert(ThreadGrant {
            id: gid.clone(),
            namespace: "agents".into(),
            owner_thread: "parent-1".into(),
            root_thread: "parent-1".into(),
            scope: GrantScope::ThreadTree,
            payload,
            granted_at: now - chrono::TimeDelta::seconds(600),
            expires_at: now + chrono::TimeDelta::minutes(50),
            approval_id: "old".into(),
            approved_by: "owner".into(),
            revoked: false,
            revoked_at: None,
        })
        .await
        .unwrap();
    st.thread_grants = store.clone();

    super::persist_pod_raise_grant(
        &st,
        "node-a",
        None,
        "parent-1",
        "parent-1",
        Some(9 * GIB),
        None,
        "new",
        "owner",
        now - chrono::TimeDelta::seconds(60),
    )
    .await;

    let stored = store.get(&gid).await.unwrap().unwrap();
    assert_eq!(
        stored.payload,
        ThreadGrantPayload::PodRaise {
            memory_bytes: Some(9 * GIB),
            cpu_milli: None,
        },
        "missing lineage must fail closed and replace instead of merging older 16Gi ceiling"
    );
}

async fn start_mock_ssh_signer() -> String {
    let signer_app = Router::new().route(
        "/sign",
        post(|| async {
            Json(SignResponse {
                ok: true,
                certificate: "ssh-ed25519-cert-v01@openssh.com AAAATEST".into(),
                error: String::new(),
            })
        }),
    );
    let signer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let signer_addr = signer_ln.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(signer_ln, signer_app).await;
    });
    format!("http://{signer_addr}")
}

#[tokio::test]
async fn broker_mcp_mutating_tools_enforce_structured_approval_gate() {
    use super::BrokerMcpExecutor;
    use agent_resource_broker::mcp_acl::{
        InMemoryAuditSink, McpAclEffect, McpAclPolicy, McpAclRule, McpPrincipal, McpRateLimiter,
        StaticBearerAuthenticator, TrustZone,
    };
    use agent_resource_broker::mcp_server::McpServerState;

    let dir = tempfile::tempdir().unwrap();
    let kube_tok = dir.path().join("kube-token");
    fs::write(&kube_tok, "broker-sa-token").unwrap();

    let pod_annotations = Arc::new(Mutex::new(HashMap::new()));
    let kube_base = start_mock_kube(pod_annotations).await;
    let signer_url = start_mock_ssh_signer().await;

    let backend = Arc::new(InMemoryApprovalBackend::new());
    let mut state = minimal_broker_state(&kube_base, &kube_tok);
    state.approval_backend = Some(backend.clone());
    state.ssh = Some(Arc::new(SshBroker::new(
        signer_url,
        reqwest::Client::new(),
        state.ledger.clone(),
        None,
        None,
    )));

    // InClusterPod principal using the real K8s pod token ("pod-token" -> agent-1 / thread-1)
    let principal = McpPrincipal {
        token_id: "tok-broker-mcp".to_string(),
        trust_zone: TrustZone::InClusterPod,
        org: "acme".to_string(),
        workspace: "ws-main".to_string(),
        pod: Some("agent-1".to_string()),
        agent: "thread-1".to_string(),
    };
    let auth = StaticBearerAuthenticator::new()
        .with_token("pod-token", principal)
        .unwrap();
    let acl = McpAclPolicy::try_new(vec![McpAclRule {
        id: Some("allow-all-test".to_string()),
        effect: McpAclEffect::Allow,
        trust_zones: vec![TrustZone::InClusterPod],
        orgs: vec!["acme".to_string()],
        workspaces: vec!["ws-main".to_string()],
        pods: vec!["agent-1".to_string()],
        agents: vec!["thread-1".to_string()],
        tools: vec!["resource_raise".to_string(), "ssh_lease".to_string()],
        targets: vec!["*".to_string()],
    }])
    .unwrap();
    let audit = Arc::new(InMemoryAuditSink::new());
    let executor = Arc::new(BrokerMcpExecutor::new(Arc::new(state.clone())));
    state.mcp = Some(
        McpServerState::new(Arc::new(auth), Arc::new(acl), executor)
            .with_allow_any_host(true)
            .with_rate_limiter(McpRateLimiter::new(50, std::time::Duration::from_secs(60)))
            .with_mutating_rate_limiter(McpRateLimiter::new(50, std::time::Duration::from_secs(60)))
            .with_audit_sink(audit.clone()),
    );

    let callback_cache = state.approval_callback_cache.clone();
    let submitted_store = state.submitted_requests.clone();
    let app = broker_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let base = format!("http://{addr}");
    let client = reqwest::Client::new();
    let pubkey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host";

    // 1. Missing approval returns structured approval_required with zero native fallback
    let missing: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .header("content-type", "application/json")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(missing["result"]["isError"], true);
    assert_eq!(
        missing["result"]["structuredContent"]["code"],
        "approval_required"
    );
    assert_eq!(
        missing["result"]["structuredContent"]["native_prompt_fallback"],
        false
    );
    let submitted = backend.submitted_requests().await;
    assert_eq!(submitted.len(), 1);
    let card = &submitted[0];
    let allow_id = card.approval_id.clone();
    let bound_hash = card.request_hash.clone();

    // 2a. Unknown (unsubmitted) approval_id is rejected as approval_unknown
    backend
        .record_decision(StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-unsubmitted".to_string(),
            request_hash: bound_hash.clone(),
            action: Some(ApprovalActionKind::SshLease),
            decision: DecisionStatus::Approved,
            settled: true,
            actor_kind: DecisionActorKind::Owner,
            decided_by: "owner-1".to_string(),
            decided_at: Utc::now(),
            granted: ApprovedParameters::default(),
            reason: None,
            thread_id: Some("thread-1".to_string()),
        })
        .await;
    let unknown_id: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": "appr-unsubmitted"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(unknown_id["result"]["isError"], true);
    assert_eq!(
        unknown_id["result"]["structuredContent"]["code"],
        "approval_unknown"
    );

    // 2b. Mismatched request_hash on a submitted approval_id is rejected
    let mut bad_hash_req = card.clone();
    bad_hash_req.approval_id = "appr-bad-hash".to_string();
    submitted_store.record(bad_hash_req, Utc::now()).await;
    backend
        .record_decision(StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-bad-hash".to_string(),
            request_hash: "wrong-hash".to_string(),
            action: Some(ApprovalActionKind::SshLease),
            decision: DecisionStatus::Approved,
            settled: true,
            actor_kind: DecisionActorKind::Owner,
            decided_by: "owner-1".to_string(),
            decided_at: Utc::now(),
            granted: ApprovedParameters::default(),
            reason: None,
            thread_id: Some("thread-1".to_string()),
        })
        .await;
    let bad_hash: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": "appr-bad-hash"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_hash["result"]["isError"], true);
    assert_eq!(
        bad_hash["result"]["structuredContent"]["code"],
        "approval_mismatch"
    );

    // 3. Mismatched thread_id on a submitted approval_id is rejected
    let mut bad_thread_req = card.clone();
    bad_thread_req.approval_id = "appr-bad-thread".to_string();
    submitted_store.record(bad_thread_req, Utc::now()).await;
    backend
        .record_decision(StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-bad-thread".to_string(),
            request_hash: bound_hash.clone(),
            action: Some(ApprovalActionKind::SshLease),
            decision: DecisionStatus::Approved,
            settled: true,
            actor_kind: DecisionActorKind::Owner,
            decided_by: "owner-1".to_string(),
            decided_at: Utc::now(),
            granted: ApprovedParameters::default(),
            reason: None,
            thread_id: Some("other-thread".to_string()),
        })
        .await;
    let bad_thread: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": "appr-bad-thread"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_thread["result"]["isError"], true);
    assert_eq!(
        bad_thread["result"]["structuredContent"]["code"],
        "approval_mismatch"
    );

    // 4. Wrong action on a submitted approval_id is rejected
    let mut bad_action_req = card.clone();
    bad_action_req.approval_id = "appr-bad-action".to_string();
    submitted_store.record(bad_action_req, Utc::now()).await;
    backend
        .record_decision(StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-bad-action".to_string(),
            request_hash: bound_hash.clone(),
            action: Some(ApprovalActionKind::PodRaise),
            decision: DecisionStatus::Approved,
            settled: true,
            actor_kind: DecisionActorKind::Owner,
            decided_by: "owner-1".to_string(),
            decided_at: Utc::now(),
            granted: ApprovedParameters::default(),
            reason: None,
            thread_id: Some("thread-1".to_string()),
        })
        .await;
    let bad_action: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": "appr-bad-action"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bad_action["result"]["isError"], true);
    assert_eq!(
        bad_action["result"]["structuredContent"]["code"],
        "approval_mismatch"
    );

    // 5. Callback Deny blocks execution
    let mut cb_deny_req = card.clone();
    cb_deny_req.approval_id = "appr-cb-deny".to_string();
    submitted_store.record(cb_deny_req, Utc::now()).await;
    callback_cache
        .insert_at(
            StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: "appr-cb-deny".to_string(),
                request_hash: bound_hash.clone(),
                action: Some(ApprovalActionKind::SshLease),
                decision: DecisionStatus::Declined,
                settled: true,
                actor_kind: DecisionActorKind::Owner,
                decided_by: "owner-1".to_string(),
                decided_at: Utc::now(),
                granted: ApprovedParameters::default(),
                reason: Some("not allowed".to_string()),
                thread_id: Some("thread-1".to_string()),
            },
            Utc::now(),
        )
        .await
        .unwrap();
    let cb_denied: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": "appr-cb-deny"
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cb_denied["result"]["isError"], true);
    assert_eq!(
        cb_denied["result"]["structuredContent"]["code"],
        "owner_declined"
    );

    // 6. Genuinely bound owner Approval with owner-reduced minutes succeeds
    backend
        .record_decision(StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: allow_id.clone(),
            request_hash: bound_hash.clone(),
            action: Some(ApprovalActionKind::SshLease),
            decision: DecisionStatus::Approved,
            settled: true,
            actor_kind: DecisionActorKind::Owner,
            decided_by: "owner-1".to_string(),
            decided_at: Utc::now(),
            granted: ApprovedParameters {
                duration_seconds: Some(600),
                ..ApprovedParameters::default()
            },
            reason: None,
            thread_id: Some("thread-1".to_string()),
        })
        .await;

    let approved: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": allow_id
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(approved["result"]["isError"], false);
    assert_eq!(
        approved["result"]["structuredContent"]["approval_id"],
        allow_id
    );
    assert_eq!(
        approved["result"]["structuredContent"]["grant"]["totalMinutes"], 10,
        "owner-reduced duration (10 min) must be applied instead of requested 30 min"
    );
    assert!(
        approved["result"]["structuredContent"]["certificate"]
            .as_str()
            .unwrap()
            .contains("ssh-ed25519-cert")
    );

    // 7. Replay of the same approval_id is rejected with approval_spent
    let replayed: Value = client
        .post(format!("{base}/mcp"))
        .header("authorization", "Bearer pod-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "ssh_lease",
                "arguments": {
                    "target": "node-a",
                    "minutes": 30,
                    "public_key": pubkey,
                    "reason": "inspect logs",
                    "approval_id": allow_id
                }
            }
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(replayed["result"]["isError"], true);
    assert_eq!(
        replayed["result"]["structuredContent"]["code"],
        "approval_spent"
    );

    let events_json = serde_json::to_string(&audit.events()).unwrap();
    assert!(!events_json.contains("pod-token"));
}

/// Regression tests converted from the R1 security review PoC suite covering
/// H1–H4, M1–M7, and L1–L5.
mod mcp_security_regressions {
    use super::super::BrokerMcpExecutor;
    use super::*;
    use agent_resource_broker::approval_backend::NoopApprovalBackend;
    use agent_resource_broker::mcp_acl::{
        McpAclEffect, McpAclPolicy, McpAclRule, McpPrincipal, McpRateLimiter,
        StaticBearerAuthenticator, TrustZone,
    };
    use agent_resource_broker::mcp_server::{McpServerState, McpToolCall, McpToolExecutor};
    use agent_resource_broker::thread_grants::{GrantScope, ThreadGrant, ThreadGrantPayload};
    use std::time::Duration;

    fn pod_principal() -> McpPrincipal {
        McpPrincipal {
            token_id: "tok-pod".into(),
            trust_zone: TrustZone::InClusterPod,
            org: "acme".into(),
            workspace: "ws".into(),
            pod: Some("agent-1".into()),
            agent: "thread-1".into(),
        }
    }

    fn ext_principal() -> McpPrincipal {
        McpPrincipal {
            token_id: "tok-ext".into(),
            trust_zone: TrustZone::ExternalAgent,
            org: "acme".into(),
            workspace: "ws".into(),
            pod: Some("agent-1".into()),
            agent: "thread-1".into(),
        }
    }

    fn rule(tz: TrustZone, effect: McpAclEffect, tools: &[&str], targets: &[&str]) -> McpAclRule {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        McpAclRule {
            id: None,
            effect,
            trust_zones: vec![tz],
            orgs: s(&["*"]),
            workspaces: s(&["*"]),
            pods: s(&["*"]),
            agents: s(&["*"]),
            tools: s(tools),
            targets: s(targets),
        }
    }

    async fn serve_mcp(
        mut st: BrokerState,
        token: &str,
        principal: McpPrincipal,
        rules: Vec<McpAclRule>,
        allow_any_host: bool,
    ) -> String {
        let auth = StaticBearerAuthenticator::new()
            .with_token(token, principal)
            .unwrap();
        let ex = Arc::new(BrokerMcpExecutor::new(Arc::new(st.clone())));
        let mut mcp = McpServerState::new(
            Arc::new(auth),
            Arc::new(McpAclPolicy::try_new(rules).unwrap()),
            ex,
        )
        .with_rate_limiter(McpRateLimiter::new(100, std::time::Duration::from_secs(60)))
        .with_mutating_rate_limiter(McpRateLimiter::new(100, std::time::Duration::from_secs(60)));
        if allow_any_host {
            mcp = mcp.with_allow_any_host(true);
        }
        st.mcp = Some(mcp);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(ln, broker_router(st)).await.unwrap();
        });
        format!("http://{a}/mcp")
    }

    async fn call_mcp(url: &str, token: &str, tool: &str, args: Value) -> Value {
        reqwest::Client::new()
            .post(url)
            .header("authorization", format!("Bearer {token}"))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": tool, "arguments": args }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn regression_a_acl_target_confusion_cidr_and_validation() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube_base = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let mut st = minimal_broker_state(&kube_base, &tok);
        let be = Arc::new(InMemoryApprovalBackend::new());
        st.approval_backend = Some(be.clone());
        let url = serve_mcp(
            st,
            "pod-token",
            pod_principal(),
            vec![
                rule(TrustZone::InClusterPod, McpAclEffect::Allow, &["*"], &["*"]),
                rule(
                    TrustZone::InClusterPod,
                    McpAclEffect::Deny,
                    &["*"],
                    &["node-prod", "10.0.0.0/8", "prod-db"],
                ),
            ],
            true,
        )
        .await;

        // Every target-confusion / decoy / whitespace / CIDR / kind-decoy case MUST be rejected
        for (name, tool, args) in [
            (
                "control",
                "ssh_lease",
                json!({"target":"node-prod","reason":"r"}),
            ),
            (
                "decoy target",
                "ssh_lease",
                json!({"target":"node-dev","nodes":["node-prod"],"reason":"r"}),
            ),
            (
                "second node",
                "ssh_lease",
                json!({"nodes":["node-dev","node-prod"],"reason":"r"}),
            ),
            (
                "trailing space",
                "ssh_lease",
                json!({"nodes":["node-prod "],"reason":"r"}),
            ),
            (
                "cidr exact",
                "egress_grant",
                json!({"cidrs":["10.0.0.0/8"],"ports":[443],"reason":"r"}),
            ),
            (
                "cidr subnet",
                "egress_grant",
                json!({"cidrs":["10.0.0.5/32"],"ports":[443],"reason":"r"}),
            ),
            (
                "cidr supernet",
                "egress_grant",
                json!({"cidrs":["0.0.0.0/0"],"ports":[443],"reason":"r"}),
            ),
            (
                "access space",
                "access_grant",
                json!({"kind":"db","target":"prod-db ","reason":"r"}),
            ),
            (
                "access kind decoy",
                "access_grant",
                json!({"kind":"prod-db","target":"x","reason":"r"}),
            ),
        ] {
            let v = call_mcp(&url, "pod-token", tool, args).await;
            let err_code = v["error"]["code"].as_i64();
            assert!(
                matches!(err_code, Some(-32003) | Some(-32602)),
                "case {name} expected -32003 or -32602, got {v}"
            );
        }
        assert_eq!(
            be.submitted_requests().await.len(),
            0,
            "no approval cards may be submitted for denied/invalid calls"
        );

        // Invalid egress CIDRs and ports must be rejected, never coerced
        for args in [
            json!({"cidrs":["10.0.0.5/8","0.0.0.0/0"],"ports":[443,99999],"reason":"r"}),
            json!({"cidrs":["garbage"],"reason":"r"}),
            json!({"cidrs":["192.168.1.1/32"],"ports":[0],"reason":"r"}),
        ] {
            let v = call_mcp(&url, "pod-token", "egress_grant", args.clone()).await;
            assert!(
                v["error"]["code"].as_i64().is_some() || v["result"]["isError"] == true,
                "invalid egress args {args} must fail, got {v}"
            );
        }

        // victim-pod target mismatch must be rejected, never rewritten to caller's pod
        let v = call_mcp(
            &url,
            "pod-token",
            "resource_raise",
            json!({"target":"victim-pod","memory":"900Ti","reason":"r"}),
        )
        .await;
        assert_eq!(v["result"]["isError"], true);
        assert_eq!(v["result"]["structuredContent"]["code"], "target_mismatch");
        assert_eq!(be.submitted_requests().await.len(), 0);
    }

    #[tokio::test]
    async fn regression_b_unbound_foreign_approval_rejected_across_all_tools() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube_base = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let mut st = minimal_broker_state(&kube_base, &tok);
        let be = Arc::new(InMemoryApprovalBackend::new());
        be.record_decision(StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-foreign".into(),
            request_hash: "hash-of-a-different-request".into(),
            action: None,
            decision: DecisionStatus::Approved,
            settled: true,
            actor_kind: DecisionActorKind::Owner,
            decided_by: "owner".into(),
            decided_at: Utc::now(),
            granted: ApprovedParameters::default(),
            reason: None,
            thread_id: Some("some-other-thread".into()),
        })
        .await;
        st.approval_backend = Some(be);
        let url = serve_mcp(
            st,
            "pod-token",
            pod_principal(),
            vec![rule(
                TrustZone::InClusterPod,
                McpAclEffect::Allow,
                &["*"],
                &["*"],
            )],
            true,
        )
        .await;

        for (tool, args) in [
            (
                "ssh_lease",
                json!({"nodes":["node-a"],"minutes":30,"reason":"r","approval_id":"appr-foreign"}),
            ),
            (
                "resource_raise",
                json!({"memory":"12Gi","reason":"r","approval_id":"appr-foreign"}),
            ),
            (
                "egress_grant",
                json!({"cidrs":["192.168.1.5/32"],"ports":[443],"reason":"r","approval_id":"appr-foreign"}),
            ),
        ] {
            let v = call_mcp(&url, "pod-token", tool, args).await;
            assert_eq!(
                v["result"]["isError"], true,
                "foreign unbound approval must NEVER succeed for {tool}, got {v}"
            );
        }
    }

    #[tokio::test]
    async fn regression_c_real_revokes_and_external_agent_isolation() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube_base = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let st = minimal_broker_state(&kube_base, &tok);
        let payload = ThreadGrantPayload::Ssh {
            nodes: vec!["node-a".into()],
            total_minutes: 60,
        };
        let gid = ThreadGrant::deterministic_id("agents", "thread-1", &payload);
        let now = Utc::now();
        st.thread_grants
            .upsert(ThreadGrant {
                id: gid.clone(),
                namespace: "agents".into(),
                owner_thread: "thread-1".into(),
                root_thread: "thread-1".into(),
                scope: GrantScope::SameThread,
                payload,
                approval_id: "a".into(),
                approved_by: "owner".into(),
                granted_at: now,
                expires_at: now + chrono::TimeDelta::minutes(60),
                revoked: false,
                revoked_at: None,
            })
            .await
            .unwrap();
        let store = st.thread_grants.clone();

        // ExternalAgent must NOT be able to call pod-scoped tools or impersonate thread-1
        let url_ext = serve_mcp(
            st.clone(),
            "ext-secret",
            ext_principal(),
            vec![rule(
                TrustZone::ExternalAgent,
                McpAclEffect::Allow,
                &["*"],
                &["*"],
            )],
            true,
        )
        .await;
        for (tool, args) in [
            ("resource_self", json!({})),
            ("resource_raise_revoke", json!({})),
            ("access_revoke", json!({"kind":"k"})),
            ("egress_revoke", json!({})),
        ] {
            let v = call_mcp(&url_ext, "ext-secret", tool, args).await;
            assert_eq!(
                v["result"]["isError"], true,
                "ExternalAgent must be refused pod-scoped tool {tool}, got {v}"
            );
            assert_eq!(
                v["result"]["structuredContent"]["code"],
                "pod_identity_required"
            );
        }
        // ExternalAgent calling ssh_revoke fails closed (ssh unconfigured) and never touches pod's thread-1 grant
        let v_ssh = call_mcp(&url_ext, "ext-secret", "ssh_revoke", json!({})).await;
        assert_eq!(v_ssh["result"]["isError"], true);
        assert_eq!(
            v_ssh["result"]["structuredContent"]["code"],
            "subsystem_unavailable"
        );
        assert!(
            !store.get(&gid).await.unwrap().unwrap().revoked,
            "ExternalAgent must not revoke pod thread-1's grant"
        );

        // Verified InClusterPod calling resource_raise_revoke revokes real raise grants;
        // unconfigured subsystems return subsystem_unavailable (never fake ok: true)
        let url_pod = serve_mcp(
            st,
            "pod-token",
            pod_principal(),
            vec![rule(
                TrustZone::InClusterPod,
                McpAclEffect::Allow,
                &["*"],
                &["*"],
            )],
            true,
        )
        .await;
        for (tool, args) in [
            ("ssh_revoke", json!({})),
            ("egress_revoke", json!({})),
            ("access_revoke", json!({"kind":"k"})),
        ] {
            let v = call_mcp(&url_pod, "pod-token", tool, args).await;
            assert_eq!(
                v["result"]["isError"], true,
                "{tool} unconfigured must error"
            );
            assert_eq!(
                v["result"]["structuredContent"]["code"],
                "subsystem_unavailable"
            );
        }
    }

    #[tokio::test]
    async fn regression_d_submit_error_callback_decline_and_card_dedup() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube_base = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let signer_url = start_mock_ssh_signer().await;
        let mut st = minimal_broker_state(&kube_base, &tok);
        st.ssh = Some(Arc::new(SshBroker::new(
            signer_url,
            reqwest::Client::new(),
            st.ledger.clone(),
            None,
            None,
        )));

        // D1: NoopApprovalBackend fails submission -> approval_backend_error (not approval_required)
        st.approval_backend = Some(Arc::new(NoopApprovalBackend));
        let ex = BrokerMcpExecutor::new(Arc::new(st.clone()));
        let ctx = agent_resource_broker::mcp_server::McpCallContext::new(ext_principal(), None);
        let call = McpToolCall::parse(
            "ssh_lease",
            json!({
                "nodes": ["node-a"],
                "minutes": 15,
                "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
                "reason": "r"
            }),
        )
        .unwrap();
        let out = ex.execute(&ctx, call.clone()).await;
        assert!(out.is_error);
        assert_eq!(out.structured_content["code"], "approval_backend_error");
        assert!(out.approval_id.is_none());

        // D3: 25 identical calls submit exactly 1 card (deduplicated via find_active_by_hash)
        let be = Arc::new(InMemoryApprovalBackend::new());
        let mut st3 = st.clone();
        st3.approval_backend = Some(be.clone());
        let ex3 = BrokerMcpExecutor::new(Arc::new(st3));
        for _ in 0..25 {
            let o = ex3.execute(&ctx, call.clone()).await;
            assert!(o.is_error);
            assert_eq!(o.structured_content["code"], "approval_required");
        }
        assert_eq!(
            be.submitted_requests().await.len(),
            1,
            "25 identical calls must deduplicate to 1 approval card"
        );
    }

    #[tokio::test]
    async fn regression_e_and_f_extensions_live_state_wiring() {
        // M5 (#17): BrokerExtensions.mcp receives live Arc<BrokerState> sharing submitted_requests
        // and approval_callback_cache; prove /mcp writes and observes live BrokerState.
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube_base = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let signer_url = start_mock_ssh_signer().await;
        let mut st = minimal_broker_state(&kube_base, &tok);
        let be = Arc::new(InMemoryApprovalBackend::new());
        st.approval_backend = Some(be.clone());
        st.ssh = Some(Arc::new(SshBroker::new(
            signer_url,
            reqwest::Client::new(),
            st.ledger.clone(),
            None,
            None,
        )));
        let builder: super::super::McpServerBuilderFn = Box::new(|live_state| {
            let auth = StaticBearerAuthenticator::new()
                .with_token("ext-tok", ext_principal())
                .unwrap();
            let acl = McpAclPolicy::try_new(vec![rule(
                TrustZone::ExternalAgent,
                McpAclEffect::Allow,
                &["*"],
                &["*"],
            )])
            .unwrap();
            McpServerState::new(
                Arc::new(auth),
                Arc::new(acl),
                Arc::new(BrokerMcpExecutor::new(live_state)),
            )
            .with_allow_any_host(true)
        });
        let live_arc = Arc::new(st.clone());
        st.mcp = Some(builder(live_arc));
        let submitted_ref = st.submitted_requests.clone();
        let callback_ref = st.approval_callback_cache.clone();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = ln.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                ln,
                broker_router(st).into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let url = format!("http://{a}/mcp");
        let args = json!({
            "nodes": ["node-a"],
            "minutes": 15,
            "public_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host",
            "reason": "m5 wiring check"
        });
        let first = call_mcp(&url, "ext-tok", "ssh_lease", args.clone()).await;
        let req_obj = &first["result"]["structuredContent"]["approval_request"];
        let approval_id = req_obj["approval_id"].as_str().unwrap().to_string();
        let request_hash = req_obj["request_hash"].as_str().unwrap().to_string();
        // Verify the request submitted through /mcp is present in the live BrokerState store
        assert!(
            submitted_ref.get(&approval_id).await.is_some(),
            "submitted approval_id must be visible in live BrokerState.submitted_requests"
        );
        // Seed an approved callback decision directly in live BrokerState.approval_callback_cache
        // and prove /mcp observes it via BrokerExtensions.mcp!
        let now = Utc::now();
        callback_ref
            .insert(StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: approval_id.clone(),
                request_hash,
                action: Some(ApprovalActionKind::SshLease),
                decision: DecisionStatus::Approved,
                settled: true,
                actor_kind: DecisionActorKind::Owner,
                decided_by: "owner".to_string(),
                decided_at: now,
                granted: ApprovedParameters {
                    duration_seconds: Some(900),
                    ..Default::default()
                },
                reason: None,
                thread_id: req_obj["subject"]["thread"].as_str().map(String::from),
            })
            .await
            .unwrap();
        let mut second_args = args;
        second_args["approval_id"] = json!(approval_id);
        let second = call_mcp(&url, "ext-tok", "ssh_lease", second_args).await;
        assert_eq!(
            second["result"]["isError"], false,
            "seeded callback decision in live BrokerState must be observed by /mcp: {second}"
        );
        assert_eq!(second["result"]["structuredContent"]["ok"], true);
    }

    #[tokio::test]
    async fn r2_security_regressions_end_to_end() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        async fn base() -> (tempfile::TempDir, BrokerState, Arc<InMemoryApprovalBackend>) {
            let dir = tempfile::tempdir().unwrap();
            let tok = dir.path().join("t");
            fs::write(&tok, "x").unwrap();
            let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
            let mut st = minimal_broker_state(&kube, &tok);
            let be = Arc::new(InMemoryApprovalBackend::new());
            st.approval_backend = Some(be.clone());
            st.ssh = Some(Arc::new(SshBroker::new(
                start_mock_ssh_signer().await,
                reqwest::Client::new(),
                st.ledger.clone(),
                None,
                None,
            )));
            (dir, st, be)
        }

        async fn serve_with_audit(
            mut st: BrokerState,
            toks: Vec<(&str, McpPrincipal)>,
            rules: Vec<McpAclRule>,
        ) -> (
            String,
            Arc<agent_resource_broker::mcp_acl::InMemoryAuditSink>,
        ) {
            let mut auth = StaticBearerAuthenticator::new();
            for (t, pr) in toks {
                auth = auth.with_token(t, pr).unwrap();
            }
            let audit = Arc::new(agent_resource_broker::mcp_acl::InMemoryAuditSink::new());
            st.mcp = Some(
                McpServerState::new(
                    Arc::new(auth),
                    Arc::new(McpAclPolicy::try_new(rules).unwrap()),
                    Arc::new(BrokerMcpExecutor::new(Arc::new(st.clone()))),
                )
                .with_allow_any_host(true)
                .with_rate_limiter(McpRateLimiter::new(100, Duration::from_secs(60)))
                .with_mutating_rate_limiter(McpRateLimiter::new(100, Duration::from_secs(60)))
                .with_audit_sink(audit.clone()),
            );
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = ln.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(
                    ln,
                    broker_router(st).into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await
                .unwrap();
            });
            (format!("http://{a}/mcp"), audit)
        }

        // #2: ssh_revoke with target="node-dev" must NOT revoke unrelated "node-prod" grant
        {
            let (_d, st, _) = base().await;
            let now = Utc::now();
            let payload = ThreadGrantPayload::Ssh {
                nodes: vec!["node-prod".into()],
                total_minutes: 60,
            };
            let g = ThreadGrant {
                id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
                namespace: "agents".into(),
                owner_thread: "thread-1".into(),
                root_thread: "thread-1".into(),
                scope: GrantScope::SameThread,
                payload,
                approval_id: "a".into(),
                approved_by: "owner".into(),
                granted_at: now,
                expires_at: now + chrono::TimeDelta::minutes(60),
                revoked: false,
                revoked_at: None,
            };
            let gid = g.id.clone();
            st.thread_grants.upsert(g).await.unwrap();
            let store = st.thread_grants.clone();
            let (url, _) = serve_with_audit(
                st,
                vec![("pod-token", pod_principal())],
                vec![
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["ssh_revoke"],
                        &["node-dev"],
                    ),
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Deny,
                        &["ssh_revoke"],
                        &["node-prod"],
                    ),
                ],
            )
            .await;
            let denied = call_mcp(
                &url,
                "pod-token",
                "ssh_revoke",
                json!({"target":"node-prod"}),
            )
            .await;
            assert_eq!(denied["error"]["code"], -32003);
            let decoy = call_mcp(
                &url,
                "pod-token",
                "ssh_revoke",
                json!({"target":"node-dev"}),
            )
            .await;
            assert_eq!(decoy["result"]["structuredContent"]["cancelled"], false);
            assert!(
                store.get(&gid).await.unwrap().is_some_and(|g| !g.revoked),
                "node-prod grant must remain active after revoking node-dev"
            );
        }

        // #3 + #4 + #15: Composite access kind/target rules cannot cross-mix, targetless
        // access_revoke is blocked by target-scoped Deny, and auto grants audit as allow_auto.
        {
            let (_d, mut st, _) = base().await;
            st.access = Some(Arc::new(AccessBroker::new(vec![
                AccessKind::db_read(vec!["analytics".into(), "prom".into(), "prod-db".into()]),
                AccessKind::metrics_scrape(vec!["prom".into(), "analytics".into()])
                    .with_require_owner_approval(false),
            ])));
            let now = Utc::now();
            let payload = ThreadGrantPayload::Access {
                access_kind: "db-read".into(),
                target: "prod-db".into(),
            };
            let g = ThreadGrant {
                id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
                namespace: "agents".into(),
                owner_thread: "thread-1".into(),
                root_thread: "thread-1".into(),
                scope: GrantScope::SameThread,
                payload,
                approval_id: "a".into(),
                approved_by: "owner".into(),
                granted_at: now,
                expires_at: now + chrono::TimeDelta::minutes(60),
                revoked: false,
                revoked_at: None,
            };
            let gid = g.id.clone();
            st.thread_grants.upsert(g).await.unwrap();
            let store = st.thread_grants.clone();
            let (url, audit) = serve_with_audit(
                st,
                vec![("pod-token", pod_principal())],
                vec![
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["access_grant"],
                        &["metrics-scrape/prom"],
                    ),
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["access_grant"],
                        &["db-read/analytics"],
                    ),
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["access_revoke"],
                        &["*"],
                    ),
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Deny,
                        &["access_revoke"],
                        &["prod-db"],
                    ),
                ],
            )
            .await;
            // Cross-rule mix must be denied
            let mixed = call_mcp(
                &url,
                "pod-token",
                "access_grant",
                json!({"kind":"metrics-scrape","target":"analytics","reason":"r"}),
            )
            .await;
            assert_eq!(mixed["error"]["code"], -32003);

            // Allowed auto-grant must be audited as "allow_auto" (not "allow_approved")
            let ok_auto = call_mcp(
                &url,
                "pod-token",
                "access_grant",
                json!({"kind":"metrics-scrape","target":"prom","reason":"r"}),
            )
            .await;
            assert_eq!(ok_auto["result"]["isError"], false);
            assert_eq!(
                audit.events().last().unwrap().decision,
                "allow_auto",
                "auto grant must audit as allow_auto"
            );

            // Targetless access_revoke must be denied when prod-db is denied
            let rev = call_mcp(
                &url,
                "pod-token",
                "access_revoke",
                json!({"kind":"db-read"}),
            )
            .await;
            assert_eq!(rev["error"]["code"], -32003);
            assert!(
                store.get(&gid).await.unwrap().is_some_and(|g| !g.revoked),
                "prod-db grant must not be revoked by targetless access_revoke"
            );
        }

        // #11: 10 concurrent identical approval calls create exactly 1 approval card
        {
            struct SlowBackend(Arc<InMemoryApprovalBackend>);
            #[async_trait::async_trait]
            impl ApprovalCardSink for SlowBackend {
                async fn submit(
                    &self,
                    r: &StructuredApprovalRequest,
                ) -> Result<SubmissionReceipt, ApprovalBackendError> {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    self.0.submit(r).await
                }
                async fn cancel(&self, a: &str, r: &str) -> Result<(), ApprovalBackendError> {
                    self.0.cancel(a, r).await
                }
            }
            #[async_trait::async_trait]
            impl ApprovalDecisionSource for SlowBackend {
                async fn get_decision(
                    &self,
                    a: &str,
                ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError>
                {
                    self.0.get_decision(a).await
                }
                async fn get_decision_by_id(
                    &self,
                    a: &str,
                ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError>
                {
                    self.0.get_decision_by_id(a).await
                }
                async fn list_lineage_decisions(
                    &self,
                    l: &[String],
                    s: chrono::DateTime<Utc>,
                ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
                    self.0.list_lineage_decisions(l, s).await
                }
            }
            let (_d, mut st, be) = base().await;
            st.approval_backend = Some(Arc::new(SlowBackend(be.clone())));
            let (url, _) = serve_with_audit(
                st,
                vec![("pod-token", pod_principal())],
                vec![rule(
                    TrustZone::InClusterPod,
                    McpAclEffect::Allow,
                    &["*"],
                    &["*"],
                )],
            )
            .await;
            let mut joins = Vec::new();
            for _ in 0..10 {
                let u = url.clone();
                joins.push(tokio::spawn(async move {
                    call_mcp(
                        &u,
                        "pod-token",
                        "ssh_lease",
                        json!({"nodes":["n"],"minutes":30,"public_key":"ssh-ed25519 AAAA t","reason":"r"}),
                    )
                    .await
                }));
            }
            for j in joins {
                j.await.unwrap();
            }
            assert_eq!(
                be.submitted_requests().await.len(),
                1,
                "10 concurrent identical calls must deduplicate to exactly 1 card"
            );
        }

        // #6: Client disconnect mid-request still completes execution and emits audit record
        {
            let (_d, mut st, be) = base().await;
            let signed = Arc::new(AtomicUsize::new(0));
            let s2 = signed.clone();
            let app = Router::new().route(
                "/sign",
                post(move || {
                    let s = s2.clone();
                    async move {
                        s.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(400)).await;
                        Json(SignResponse {
                            ok: true,
                            certificate: "cert".into(),
                            error: String::new(),
                        })
                    }
                }),
            );
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = ln.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(ln, app).await.unwrap() });
            st.ssh = Some(Arc::new(SshBroker::new(
                format!("http://{a}"),
                reqwest::Client::new(),
                st.ledger.clone(),
                None,
                None,
            )));
            let (url, audit) = serve_with_audit(
                st,
                vec![("pod-token", pod_principal())],
                vec![rule(
                    TrustZone::InClusterPod,
                    McpAclEffect::Allow,
                    &["*"],
                    &["*"],
                )],
            )
            .await;
            let mut args =
                json!({"nodes":["n"],"minutes":30,"public_key":"ssh-ed25519 AAAA t","reason":"r"});
            let first = call_mcp(&url, "pod-token", "ssh_lease", args.clone()).await;
            let r = &first["result"]["structuredContent"]["approval_request"];
            let id = r["approval_id"].as_str().unwrap().to_string();
            be.record_decision(StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: id.clone(),
                request_hash: r["request_hash"].as_str().unwrap().into(),
                action: None,
                decision: DecisionStatus::Approved,
                settled: true,
                actor_kind: DecisionActorKind::Owner,
                decided_by: "owner".into(),
                decided_at: Utc::now(),
                granted: ApprovedParameters {
                    duration_seconds: Some(1800),
                    ..Default::default()
                },
                reason: None,
                thread_id: r["subject"]["thread"].as_str().map(String::from),
            })
            .await;
            args["approval_id"] = json!(id);
            let before = audit.events().len();
            let aborted = reqwest::Client::builder()
                .timeout(Duration::from_millis(150))
                .build()
                .unwrap()
                .post(&url)
                .bearer_auth("pod-token")
                .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ssh_lease","arguments":args}}))
                .send()
                .await;
            assert!(
                aborted.is_err(),
                "client request should time out/disconnect"
            );
            tokio::time::sleep(Duration::from_millis(600)).await;
            assert_eq!(signed.load(Ordering::SeqCst), 1);
            assert_eq!(
                audit.events().len() - before,
                1,
                "audit record must still be emitted after client disconnect"
            );
            assert_eq!(audit.events().last().unwrap().decision, "allow_approved");
        }

        // #13: External caller must NOT see internal signer URL in error text
        {
            let (_d, mut st, be) = base().await;
            st.ssh = Some(Arc::new(SshBroker::new(
                "http://127.0.0.1:9/signer-internal",
                reqwest::Client::new(),
                st.ledger.clone(),
                None,
                None,
            )));
            let (url, _) = serve_with_audit(
                st,
                vec![("e", ext_principal())],
                vec![rule(
                    TrustZone::ExternalAgent,
                    McpAclEffect::Allow,
                    &["*"],
                    &["*"],
                )],
            )
            .await;
            let mut args =
                json!({"nodes":["n"],"minutes":30,"public_key":"ssh-ed25519 AAAA t","reason":"r"});
            let first = call_mcp(&url, "e", "ssh_lease", args.clone()).await;
            let r = &first["result"]["structuredContent"]["approval_request"];
            let id = r["approval_id"].as_str().unwrap().to_string();
            be.record_decision(StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: id.clone(),
                request_hash: r["request_hash"].as_str().unwrap().into(),
                action: None,
                decision: DecisionStatus::Approved,
                settled: true,
                actor_kind: DecisionActorKind::Owner,
                decided_by: "owner".into(),
                decided_at: Utc::now(),
                granted: ApprovedParameters {
                    duration_seconds: Some(1800),
                    ..Default::default()
                },
                reason: None,
                thread_id: r["subject"]["thread"].as_str().map(String::from),
            })
            .await;
            args["approval_id"] = json!(id);
            let res = call_mcp(&url, "e", "ssh_lease", args).await;
            let err_text = res["result"]["structuredContent"].to_string();
            assert!(
                !err_text.contains("signer-internal") && !err_text.contains("127.0.0.1:9"),
                "internal signer URL leaked to external caller: {err_text}"
            );
        }

        // #10: Oversized approval_id in request is truncated in audit event
        {
            let (_d, st, _) = base().await;
            let (url, audit) = serve_with_audit(
                st,
                vec![("pod-token", pod_principal())],
                vec![rule(
                    TrustZone::InClusterPod,
                    McpAclEffect::Allow,
                    &["*"],
                    &["*"],
                )],
            )
            .await;
            let _ = call_mcp(
                &url,
                "pod-token",
                "resource_raise",
                json!({"target":"agent-1","memory":"12Gi","reason":"r","approval_id":"Z".repeat(40_000)}),
            )
            .await;
            let ev = audit.events().last().unwrap().clone();
            assert!(
                ev.approval_id.as_deref().unwrap().len()
                    <= agent_resource_broker::mcp_acl::MAX_AUDIT_FIELD_LEN
            );
        }
    }

    #[tokio::test]
    async fn r3_security_regressions_m1_m2_l1_l2() {
        use agent_resource_broker::access::AccessKind;
        use agent_resource_broker::mcp_acl::{
            InMemoryAuditSink, McpAclEffect, McpAclPolicy, McpAclRule, McpPrincipal,
            McpRateLimiter, StaticBearerAuthenticator, TrustZone,
        };
        use agent_resource_broker::mcp_server::McpServerState;
        use agent_resource_broker::thread_grants::{
            GrantScope, ThreadGrant, ThreadGrantError, ThreadGrantPayload, ThreadGrantStore,
        };

        fn pod_principal() -> McpPrincipal {
            McpPrincipal {
                token_id: "tok-pod-1".into(),
                trust_zone: TrustZone::InClusterPod,
                org: "acme".into(),
                workspace: "ws".into(),
                pod: Some("agent-1".into()),
                agent: "a".into(),
            }
        }
        fn ext_principal_org(org: &str, workspace: &str) -> McpPrincipal {
            McpPrincipal {
                token_id: "svc".into(),
                trust_zone: TrustZone::ExternalAgent,
                org: org.into(),
                workspace: workspace.into(),
                pod: None,
                agent: "b".into(),
            }
        }
        fn rule(
            zone: TrustZone,
            effect: McpAclEffect,
            tools: &[&str],
            targets: &[&str],
        ) -> McpAclRule {
            McpAclRule {
                id: None,
                effect,
                trust_zones: vec![zone],
                orgs: vec!["*".into()],
                workspaces: vec!["*".into()],
                pods: vec!["*".into()],
                agents: vec!["*".into()],
                tools: tools.iter().map(|s| s.to_string()).collect(),
                targets: targets.iter().map(|s| s.to_string()).collect(),
            }
        }
        async fn base() -> (tempfile::TempDir, BrokerState, Arc<InMemoryApprovalBackend>) {
            let dir = tempfile::tempdir().unwrap();
            let tok = dir.path().join("t");
            fs::write(&tok, "x").unwrap();
            let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
            let mut st = minimal_broker_state(&kube, &tok);
            let be = Arc::new(InMemoryApprovalBackend::new());
            st.approval_backend = Some(be.clone());
            st.ssh = Some(Arc::new(SshBroker::new(
                start_mock_ssh_signer().await,
                reqwest::Client::new(),
                st.ledger.clone(),
                None,
                None,
            )));
            (dir, st, be)
        }
        async fn serve(
            mut st: BrokerState,
            toks: Vec<(&str, McpPrincipal)>,
            rules: Vec<McpAclRule>,
        ) -> String {
            let mut auth = StaticBearerAuthenticator::new();
            for (t, p) in toks {
                auth = auth.with_token(t, p).unwrap();
            }
            st.mcp = Some(
                McpServerState::new(
                    Arc::new(auth),
                    Arc::new(McpAclPolicy::try_new(rules).unwrap()),
                    Arc::new(super::super::BrokerMcpExecutor::new(Arc::new(st.clone()))),
                )
                .with_allow_any_host(true)
                .with_mutating_rate_limiter(McpRateLimiter::new(100, Duration::from_secs(60)))
                .with_audit_sink(Arc::new(InMemoryAuditSink::new())),
            );
            let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let a = ln.local_addr().unwrap();
            tokio::spawn(async move {
                axum::serve(
                    ln,
                    broker_router(st).into_make_service_with_connect_info::<std::net::SocketAddr>(),
                )
                .await
                .unwrap()
            });
            format!("http://{a}/mcp")
        }
        async fn call_mcp(url: &str, tok: &str, tool: &str, args: Value) -> Value {
            reqwest::Client::new()
                .post(url)
                .bearer_auth(tok)
                .json(&json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool,"arguments":args}}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        }

        // M1 e2e: Deny 10.0.0.5 blocks auto access_grant, owner access_grant, and targetless access_revoke.
        {
            let (_d, mut st, be) = base().await;
            st.access = Some(Arc::new(AccessBroker::new(vec![
                AccessKind::db_read(vec!["10.0.0.5".into(), "dev-db".into()]),
                AccessKind::metrics_scrape(vec!["10.0.0.5".into()])
                    .with_require_owner_approval(false),
            ])));
            let now = Utc::now();
            let payload = ThreadGrantPayload::Access {
                access_kind: "db-read".into(),
                target: "10.0.0.5".into(),
            };
            let g = ThreadGrant {
                id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
                namespace: "agents".into(),
                owner_thread: "thread-1".into(),
                root_thread: "thread-1".into(),
                scope: GrantScope::SameThread,
                payload,
                approval_id: "a".into(),
                approved_by: "owner".into(),
                granted_at: now,
                expires_at: now + chrono::TimeDelta::minutes(60),
                revoked: false,
                revoked_at: None,
            };
            let gid = g.id.clone();
            st.thread_grants.upsert(g).await.unwrap();
            let store = st.thread_grants.clone();
            let url = serve(
                st,
                vec![("pod-token", pod_principal())],
                vec![
                    rule(TrustZone::InClusterPod, McpAclEffect::Allow, &["*"], &["*"]),
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Deny,
                        &["*"],
                        &["10.0.0.5"],
                    ),
                ],
            )
            .await;

            let auto_gr = call_mcp(
                &url,
                "pod-token",
                "access_grant",
                json!({"kind":"metrics-scrape","target":"10.0.0.5","reason":"r"}),
            )
            .await;
            assert_eq!(auto_gr["error"]["code"], -32003);

            let owner_gr = call_mcp(
                &url,
                "pod-token",
                "access_grant",
                json!({"kind":"db-read","target":"10.0.0.5","reason":"r"}),
            )
            .await;
            assert_eq!(owner_gr["error"]["code"], -32003);
            assert_eq!(be.submitted_requests().await.len(), 0);

            let targetless_rv = call_mcp(
                &url,
                "pod-token",
                "access_revoke",
                json!({"kind":"db-read"}),
            )
            .await;
            assert_eq!(targetless_rv["error"]["code"], -32003);
            assert!(
                store.get(&gid).await.unwrap().is_some(),
                "durable grant must remain intact when targetless access_revoke is denied"
            );
        }

        // M2 e2e: Concurrent targeted ssh_revoke vs targeted ssh_revoke and vs revoke-all
        // cannot lose node removals or resurrect a revoked grant.
        {
            struct SlowStore(Arc<dyn ThreadGrantStore>);
            #[async_trait::async_trait]
            impl ThreadGrantStore for SlowStore {
                async fn upsert(&self, g: ThreadGrant) -> Result<(), ThreadGrantError> {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    self.0.upsert(g).await
                }
                async fn get(&self, i: &str) -> Result<Option<ThreadGrant>, ThreadGrantError> {
                    let r = self.0.get(i).await;
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    r
                }
                async fn revoke(&self, i: &str) -> Result<bool, ThreadGrantError> {
                    self.0.revoke(i).await
                }
                async fn remove_ssh_node(
                    &self,
                    i: &str,
                    node: &str,
                ) -> Result<bool, ThreadGrantError> {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    self.0.remove_ssh_node(i, node).await
                }
                async fn list_for_thread(
                    &self,
                    n: &str,
                    o: &str,
                ) -> Result<Vec<ThreadGrant>, ThreadGrantError> {
                    self.0.list_for_thread(n, o).await
                }
                async fn sweep(&self, n: chrono::DateTime<Utc>) -> Result<usize, ThreadGrantError> {
                    self.0.sweep(n).await
                }
            }

            // Case A: concurrent targeted revokes (node-a and node-b) leave only node-c.
            {
                let (_d, mut st, _) = base().await;
                let now = Utc::now();
                let payload = ThreadGrantPayload::Ssh {
                    nodes: vec!["node-a".into(), "node-b".into(), "node-c".into()],
                    total_minutes: 60,
                };
                let g = ThreadGrant {
                    id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
                    namespace: "agents".into(),
                    owner_thread: "thread-1".into(),
                    root_thread: "thread-1".into(),
                    scope: GrantScope::SameThread,
                    payload,
                    approval_id: "a".into(),
                    approved_by: "owner".into(),
                    granted_at: now,
                    expires_at: now + chrono::TimeDelta::minutes(60),
                    revoked: false,
                    revoked_at: None,
                };
                let gid = g.id.clone();
                st.thread_grants.upsert(g).await.unwrap();
                let store = st.thread_grants.clone();
                st.thread_grants = Arc::new(SlowStore(store.clone()));
                let url = serve(
                    st,
                    vec![("pod-token", pod_principal())],
                    vec![rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["*"],
                        &["*"],
                    )],
                )
                .await;
                let (_a, _b) = tokio::join!(
                    call_mcp(&url, "pod-token", "ssh_revoke", json!({"target":"node-a"})),
                    call_mcp(&url, "pod-token", "ssh_revoke", json!({"target":"node-b"})),
                );
                let remaining = store.get(&gid).await.unwrap().unwrap();
                assert_eq!(
                    remaining.payload,
                    ThreadGrantPayload::Ssh {
                        nodes: vec!["node-c".into()],
                        total_minutes: 60,
                    }
                );
            }

            // Case B: revoke-all racing targeted revoke leaves grant deleted and /ssh/renew denied.
            {
                let (_d, mut st, _) = base().await;
                let now = Utc::now();
                let payload = ThreadGrantPayload::Ssh {
                    nodes: vec!["node-a".into(), "node-b".into(), "node-c".into()],
                    total_minutes: 60,
                };
                let g = ThreadGrant {
                    id: ThreadGrant::deterministic_id("agents", "thread-1", &payload),
                    namespace: "agents".into(),
                    owner_thread: "thread-1".into(),
                    root_thread: "thread-1".into(),
                    scope: GrantScope::SameThread,
                    payload,
                    approval_id: "a".into(),
                    approved_by: "owner".into(),
                    granted_at: now,
                    expires_at: now + chrono::TimeDelta::minutes(60),
                    revoked: false,
                    revoked_at: None,
                };
                let gid = g.id.clone();
                st.thread_grants.upsert(g).await.unwrap();
                let store = st.thread_grants.clone();
                st.thread_grants = Arc::new(SlowStore(store.clone()));
                let url = serve(
                    st,
                    vec![("pod-token", pod_principal())],
                    vec![rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["*"],
                        &["*"],
                    )],
                )
                .await;
                let u2 = url.clone();
                let first = tokio::spawn(async move {
                    call_mcp(&u2, "pod-token", "ssh_revoke", json!({"target":"node-a"})).await
                });
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _all = call_mcp(&url, "pod-token", "ssh_revoke", json!({})).await;
                first.await.unwrap();

                assert!(
                    store.get(&gid).await.unwrap().is_none(),
                    "revoked durable SSH grant must NEVER be resurrected"
                );
                let renew = reqwest::Client::new()
                    .post(url.replace("/mcp", "/ssh/renew"))
                    .bearer_auth("pod-token")
                    .json(&json!({"publicKey":"ssh-ed25519 AAAA new-key","minutes":0,"reason":"r"}))
                    .send()
                    .await
                    .unwrap();
                assert_ne!(
                    renew.status(),
                    StatusCode::OK,
                    "revoked SSH grant must not allow /ssh/renew without approval"
                );
            }
        }

        // L1 e2e: Unreachable Kube API must not leak internal URL in error response.
        {
            let dir = tempfile::tempdir().unwrap();
            let tok = dir.path().join("t");
            fs::write(&tok, "x").unwrap();
            let st = minimal_broker_state("http://127.0.0.1:9/kube-internal", &tok);
            let url = serve(
                st,
                vec![("pod-token", pod_principal())],
                vec![rule(
                    TrustZone::InClusterPod,
                    McpAclEffect::Allow,
                    &["*"],
                    &["*"],
                )],
            )
            .await;
            let res = call_mcp(&url, "pod-token", "resource_self", json!({})).await;
            let text = res["result"]["structuredContent"].to_string();
            assert!(
                !text.contains("kube-internal") && !text.contains("127.0.0.1:9"),
                "internal kube URL leaked: {text}"
            );
        }

        // L2 e2e: Cross-org / cross-workspace principals with same token_id & agent are isolated.
        {
            let (_d, st, be) = base().await;
            let url = serve(
                st,
                vec![
                    ("sa", ext_principal_org("acme", "ws1")),
                    ("sb", ext_principal_org("other-org", "ws1")),
                ],
                vec![rule(
                    TrustZone::ExternalAgent,
                    McpAclEffect::Allow,
                    &["*"],
                    &["*"],
                )],
            )
            .await;
            let args = json!({"nodes":["node-a"],"minutes":30,"public_key":"ssh-ed25519 AAAA t","reason":"r"});
            let first = call_mcp(&url, "sa", "ssh_lease", args.clone()).await;
            let r = &first["result"]["structuredContent"]["approval_request"];
            let id = r["approval_id"].as_str().unwrap().to_string();
            be.record_decision(StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: id.clone(),
                request_hash: r["request_hash"].as_str().unwrap().into(),
                action: None,
                decision: DecisionStatus::Approved,
                settled: true,
                actor_kind: DecisionActorKind::Owner,
                decided_by: "owner".into(),
                decided_at: Utc::now(),
                granted: ApprovedParameters {
                    duration_seconds: Some(1800),
                    ..Default::default()
                },
                reason: None,
                thread_id: r["subject"]["thread"].as_str().map(String::from),
            })
            .await;
            let mut a2 = args.clone();
            a2["approval_id"] = json!(id);
            let cross = call_mcp(&url, "sb", "ssh_lease", a2.clone()).await;
            assert_eq!(cross["result"]["isError"], true);
            let ok = call_mcp(&url, "sa", "ssh_lease", a2).await;
            assert_eq!(ok["result"]["isError"], false);

            // Org B cannot see or revoke Org A's SSH lease.
            let st_b = call_mcp(&url, "sb", "ssh_status", json!({"target":"node-a"})).await;
            assert_eq!(
                st_b["result"]["structuredContent"]["grants"]
                    .as_array()
                    .map_or(0, Vec::len),
                0
            );
            let rv_b = call_mcp(&url, "sb", "ssh_revoke", json!({"target":"node-a"})).await;
            assert_eq!(rv_b["result"]["structuredContent"]["cancelled"], false);
            let st_a = call_mcp(&url, "sa", "ssh_status", json!({"target":"node-a"})).await;
            assert_eq!(
                st_a["result"]["structuredContent"]["grants"]
                    .as_array()
                    .map_or(0, Vec::len),
                1
            );
        }

        // R4 L1: access_status filters the kinds catalogue as well as grants.
        {
            let (_d, mut st, _) = base().await;
            st.access = Some(Arc::new(AccessBroker::new(vec![
                AccessKind::db_read(vec!["prod-db".into(), "dev-db".into()]),
                AccessKind::metrics_scrape(vec!["prom".into()]),
            ])));
            let url = serve(
                st,
                vec![("pod-token", pod_principal())],
                vec![
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Allow,
                        &["access_status"],
                        &["*"],
                    ),
                    rule(
                        TrustZone::InClusterPod,
                        McpAclEffect::Deny,
                        &["access_status"],
                        &["db-read/prod-db"],
                    ),
                ],
            )
            .await;
            let res = call_mcp(
                &url,
                "pod-token",
                "access_status",
                json!({"kind": "metrics-scrape"}),
            )
            .await;
            assert_eq!(res["result"]["isError"], false);
            let kinds = res["result"]["structuredContent"]["kinds"]
                .as_object()
                .unwrap();
            assert!(kinds.contains_key("metrics-scrape"));
            assert!(
                !kinds.contains_key("db-read"),
                "access_status kind=metrics-scrape must not leak denied db-read catalogue: {kinds:?}"
            );

            let res_dev = call_mcp(
                &url,
                "pod-token",
                "access_status",
                json!({"kind": "db-read", "target": "dev-db"}),
            )
            .await;
            assert_eq!(res_dev["result"]["isError"], false);
            let db_targets = res_dev["result"]["structuredContent"]["kinds"]["db-read"]["targets"]
                .as_array()
                .unwrap();
            assert_eq!(db_targets, &vec![json!("dev-db")]);
        }

        // R4 L4: SSH certificate key_id stays distinct for two tokens with long org/workspace names.
        {
            let long_org = "organization-with-a-very-long-identifier-name-0123456789";
            let long_ws = "workspace-with-a-very-long-identifier-name-9876543210";
            let mut p1 = ext_principal_org(long_org, long_ws);
            p1.token_id = "tok-alpha".into();
            let mut p2 = ext_principal_org(long_org, long_ws);
            p2.token_id = "tok-beta".into();
            let c1 = super::super::non_pod_caller_for_principal(&p1);
            let c2 = super::super::non_pod_caller_for_principal(&p2);
            let k1 = agent_resource_broker::ssh::key_id_token(&c1.thread);
            let k2 = agent_resource_broker::ssh::key_id_token(&c2.thread);
            assert_ne!(
                k1, k2,
                "truncated 64-char SSH key_id thread token must remain distinct for different tokens"
            );
            assert!(k1.contains("tok-alpha"));
            assert!(k2.contains("tok-beta"));
        }
    }

    #[tokio::test]
    async fn resource_sealing_rest_and_mcp_end_to_end() {
        use super::super::BrokerMcpExecutor;
        use agent_resource_broker::mcp_acl::{
            InMemoryAuditSink, McpAclEffect, McpAclPolicy, McpAclRule, McpPrincipal,
            McpRateLimiter, StaticBearerAuthenticator, TrustZone,
        };
        use agent_resource_broker::mcp_server::McpServerState;
        use agent_resource_core::resource_seal::HostResourceSnapshot;

        const GIB: u64 = 1 << 30;

        let dir = tempfile::tempdir().unwrap();
        let kube_tok = dir.path().join("kube-token");
        fs::write(&kube_tok, "broker-sa-token").unwrap();

        let calm_snap = HostResourceSnapshot {
            memory: HostMemorySnapshot {
                total_bytes: 128 * GIB,
                available_bytes: 96 * GIB,
                swap_total_bytes: 16 * GIB,
                swap_free_bytes: 16 * GIB,
                psi_some: Pressure::default(),
                psi_full: Pressure::default(),
                psi_available: true,
            },
            cpu_total_milli: 32_000,
            cpu_available_milli: 28_000,
            cpu_psi_some: Pressure::default(),
            cpu_psi_full: Pressure::default(),
            cpu_psi_available: true,
            storage_total_bytes: 1000 * GIB,
            storage_available_bytes: 800 * GIB,
            storage_total_inodes: 10_000_000,
            storage_available_inodes: 9_000_000,
            io_psi_some: Pressure::default(),
            io_psi_full: Pressure::default(),
            io_psi_available: true,
        };

        let pod_annotations = Arc::new(Mutex::new(HashMap::from([(
            "agent-resource/project".to_string(),
            "alpha".to_string(),
        )])));
        let kube = start_mock_kube(pod_annotations).await;

        let stressed = Arc::new(AtomicBool::new(false));
        let stressed_for_host = stressed.clone();

        let mut state = minimal_broker_state(&kube, &kube_tok);
        state.host_resource = Arc::new(move |_node: &str| {
            let mut s = calm_snap;
            if stressed_for_host.load(std::sync::atomic::Ordering::SeqCst) {
                s.io_psi_full.avg60 = 25.0;
            }
            Some(s)
        });

        let principal = McpPrincipal {
            token_id: "tok-scope-1".to_string(),
            trust_zone: TrustZone::InternalService,
            org: "acme".to_string(),
            workspace: "ws-1".to_string(),
            pod: None,
            agent: "orchestrator".to_string(),
        };
        let auth = StaticBearerAuthenticator::new()
            .with_token("scope-secret-token", principal)
            .unwrap();
        let acl = McpAclPolicy::try_new(vec![
            McpAclRule {
                id: Some("allow-alpha-scopes".to_string()),
                effect: McpAclEffect::Allow,
                trust_zones: vec![TrustZone::InternalService],
                orgs: vec!["acme".to_string()],
                workspaces: vec!["ws-1".to_string()],
                pods: vec!["*".to_string()],
                agents: vec!["orchestrator".to_string()],
                tools: vec![
                    "scope_status".to_string(),
                    "scope_seal".to_string(),
                    "scope_extend".to_string(),
                ],
                targets: vec!["project/alpha".to_string(), "project/alpha/*".to_string()],
            },
            McpAclRule {
                id: Some("deny-restricted-thread".to_string()),
                effect: McpAclEffect::Deny,
                trust_zones: vec![TrustZone::InternalService],
                orgs: vec!["*".to_string()],
                workspaces: vec!["*".to_string()],
                pods: vec!["*".to_string()],
                agents: vec!["*".to_string()],
                tools: vec!["*".to_string()],
                targets: vec!["project/alpha/thread/restricted".to_string()],
            },
        ])
        .unwrap();
        let audit = Arc::new(InMemoryAuditSink::new());
        let shared = Arc::new(state.clone());
        let mcp_state = McpServerState::new(
            Arc::new(auth),
            Arc::new(acl),
            Arc::new(BrokerMcpExecutor::new(shared)),
        )
        .with_allow_any_host(true)
        .with_rate_limiter(McpRateLimiter::new(100, std::time::Duration::from_secs(60)))
        .with_mutating_rate_limiter(McpRateLimiter::new(100, std::time::Duration::from_secs(60)))
        .with_audit_sink(audit.clone());
        state.mcp = Some(mcp_state);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, broker_router(state)).await;
        });
        let base = format!("http://{addr}");
        let client = reqwest::Client::new();

        // 0. Anonymous REST requests MUST fail closed with 401 Unauthorized.
        assert_eq!(
            client
                .get(format!("{base}/scopes"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .get(format!("{base}/scopes/project/alpha"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/scopes/seal"))
                .json(&json!({
                    "scope": "project/alpha",
                    "ceiling": { "cpu_milli": 8000 },
                    "reason": "anon"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            client
                .post(format!("{base}/scopes/extend"))
                .json(&json!({
                    "scope": "project/alpha/thread/thread-1",
                    "requested": { "cpu_milli": 1000 },
                    "reason": "anon"
                }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 1. Authenticated MCP (operator): Seal project/alpha with multi-dimensional ceiling.
        // H-C: project-level mutation requires an operator/privileged principal, not a pod.
        let pod_seal_resp = client
            .post(format!("{base}/scopes/seal"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/alpha",
                "sealed": true,
                "ceiling": {
                    "cpu_milli": 8000,
                    "memory_max_bytes": 16 * GIB,
                    "storage_bytes": 40 * GIB,
                    "io_write_bps": 200u64 << 20
                },
                "reason": "project ceiling"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(pod_seal_resp.status(), StatusCode::FORBIDDEN);

        let seal_resp = client
            .post(format!("{base}/mcp"))
            .bearer_auth("scope-secret-token")
            .header("content-type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "scope_seal",
                    "arguments": {
                        "scope": "project/alpha",
                        "sealed": true,
                        "ceiling": {
                            "cpu_milli": 8000,
                            "memory_max_bytes": 16 * GIB,
                            "storage_bytes": 40 * GIB,
                            "io_write_bps": 200u64 << 20
                        },
                        "reason": "project ceiling"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(seal_resp.status(), StatusCode::OK);
        let seal_rpc: Value = seal_resp.json().await.unwrap();
        assert_eq!(seal_rpc["result"]["structuredContent"]["ok"], true);

        // 2. Authenticated REST: Set thread budget within project ceiling -> 200.
        let thread_resp = client
            .post(format!("{base}/scopes/budget"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/alpha/thread/thread-1",
                "budget": {
                    "cpu_milli": 4000,
                    "memory_max_bytes": 8 * GIB,
                    "storage_bytes": 20 * GIB,
                    "io_write_bps": 100u64 << 20
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(thread_resp.status(), StatusCode::OK);

        // 3. Authenticated REST: Child MicroTask budget exceeding project ceiling -> 403 parent_seal_exceeded.
        let bad_task = client
            .post(format!("{base}/scopes/budget"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/alpha/thread/thread-1/task/k1",
                "budget": {
                    "storage_bytes": 50 * GIB
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_task.status(), StatusCode::FORBIDDEN);
        let bad_task_json: Value = bad_task.json().await.unwrap();
        assert_eq!(bad_task_json["code"], "parent_seal_exceeded");

        // 4. Authenticated REST: Extension under elevated I/O PSI -> 409 host_io_psi_pressure.
        stressed.store(true, std::sync::atomic::Ordering::SeqCst);
        let psi_denied = client
            .post(format!("{base}/scopes/extend"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/alpha/thread/thread-1",
                "requested": { "storage_bytes": 30 * GIB },
                "reason": "extra scratch"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(psi_denied.status(), StatusCode::CONFLICT);
        let psi_json: Value = psi_denied.json().await.unwrap();
        assert_eq!(psi_json["code"], "host_io_psi_pressure");
        stressed.store(false, std::sync::atomic::Ordering::SeqCst);

        // 5. Authenticated REST: Extension on calm node within project ceiling -> 200 AutoGranted.
        let ext_ok = client
            .post(format!("{base}/scopes/extend"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/alpha/thread/thread-1",
                "requested": { "storage_bytes": 30 * GIB },
                "reason": "extra scratch"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ext_ok.status(), StatusCode::OK);

        // 6. Authenticated REST: GET /scopes?scope=project/alpha lists both project and thread,
        // and GET /scopes/{*id} fetches the individual record.
        let list_resp = client
            .get(format!(
                "{base}/scopes?scope=project/alpha&limit=10&offset=0"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(list_resp.status(), StatusCode::OK);
        let list_json: Value = list_resp.json().await.unwrap();
        assert_eq!(list_json["scopes"].as_array().unwrap().len(), 2);
        assert_eq!(list_json["total"], 2);

        let get_resp = client
            .get(format!("{base}/scopes/project/alpha/thread/thread-1"))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(get_resp.status(), StatusCode::OK);

        // Sibling pod (pod-token-2, thread-2) cannot access thread-1 scope -> 403 scope_forbidden.
        let cross_pod = client
            .get(format!("{base}/scopes/project/alpha/thread/thread-1"))
            .bearer_auth("pod-token-2")
            .send()
            .await
            .unwrap();
        assert_eq!(cross_pod.status(), StatusCode::FORBIDDEN);

        // 7. MCP: scope_seal on thread/thread-1 succeeds.
        let mcp_seal = client
            .post(format!("{base}/mcp"))
            .bearer_auth("scope-secret-token")
            .header("content-type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "scope_seal",
                    "arguments": {
                        "scope": "project/alpha/thread/thread-1",
                        "sealed": true,
                        "ceiling": {
                            "cpu_milli": 4000,
                            "memory_max_bytes": 8 * GIB,
                            "storage_bytes": 30 * GIB
                        },
                        "reason": "seal thread"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp_seal.status(), StatusCode::OK);
        let mcp_seal_json: Value = mcp_seal.json().await.unwrap();
        assert_eq!(mcp_seal_json["result"]["isError"], false);

        // MCP: scope_extend on denied child thread/restricted/task/k1 fails closed by ACL (-32003).
        let mcp_acl_deny = client
            .post(format!("{base}/mcp"))
            .bearer_auth("scope-secret-token")
            .header("content-type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "scope_extend",
                    "arguments": {
                        "scope": "project/alpha/thread/restricted/task/k1",
                        "requested": { "cpu_milli": 1000 },
                        "reason": "should be denied by ACL"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let mcp_acl_deny_json: Value = mcp_acl_deny.json().await.unwrap();
        assert_eq!(mcp_acl_deny_json["error"]["code"], -32003);

        // MCP: scope_status on project/alpha returns records.
        let mcp_status = client
            .post(format!("{base}/mcp"))
            .bearer_auth("scope-secret-token")
            .header("content-type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "scope_status",
                    "arguments": { "scope": "project/alpha" }
                }
            }))
            .send()
            .await
            .unwrap();
        let mcp_status_json: Value = mcp_status.json().await.unwrap();
        assert_eq!(mcp_status_json["result"]["isError"], false);
        assert_eq!(
            mcp_status_json["result"]["structuredContent"]["scopes"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Verify bearer token never leaked into audit logs.
        for ev in audit.events() {
            let serialized = serde_json::to_string(&ev).unwrap();
            assert!(!serialized.contains("scope-secret-token"));
        }
    }
}

mod secpoc_regressions {
    use super::super::BrokerMcpExecutor;
    use super::*;
    use agent_resource_broker::mcp_acl::*;
    use agent_resource_broker::mcp_server::McpServerState;
    use agent_resource_core::approval_contract::{ApprovedParameters, DecisionStatus};

    async fn serve(
        mut state: BrokerState,
        zone: TrustZone,
        pod: Option<&str>,
        targets: Vec<&str>,
        deny: Option<&str>,
    ) -> String {
        let p = McpPrincipal {
            token_id: "t".into(),
            trust_zone: zone,
            org: "acme".into(),
            workspace: "w".into(),
            pod: pod.map(String::from),
            agent: "a".into(),
        };
        let auth = StaticBearerAuthenticator::new()
            .with_token("tok-secret-123", p)
            .unwrap();
        let rule = |effect, targets: Vec<String>| McpAclRule {
            id: None,
            effect,
            trust_zones: vec![zone],
            orgs: vec!["*".into()],
            workspaces: vec!["*".into()],
            pods: vec!["*".into()],
            agents: vec!["*".into()],
            tools: vec!["*".into()],
            targets,
        };
        let mut rules = vec![rule(
            McpAclEffect::Allow,
            targets.iter().map(|s| s.to_string()).collect(),
        )];
        if let Some(d) = deny {
            rules.push(rule(McpAclEffect::Deny, vec![d.to_string()]));
        }
        let acl = McpAclPolicy::try_new(rules).unwrap();
        let shared = Arc::new(state.clone());
        state.mcp = Some(
            McpServerState::new(
                Arc::new(auth),
                Arc::new(acl),
                Arc::new(BrokerMcpExecutor::new(shared)),
            )
            .with_allow_any_host(true),
        );
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, broker_router(state)).await;
        });
        format!("http://{addr}")
    }

    fn st() -> BrokerState {
        minimal_broker_state("http://127.0.0.1:1", std::path::Path::new("/nonexistent"))
    }

    async fn rest_anon(base: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let r = reqwest::Client::new()
            .post(format!("{base}{path}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap())
    }

    async fn tool(base: &str, name: &str, args: Value) -> Value {
        reqwest::Client::new()
            .post(format!("{base}/mcp"))
            .bearer_auth("tok-secret-123")
            .header("content-type", "application/json")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn c1_rest_requires_auth_and_rejects_self_asserted_owner_approved() {
        let b = serve(st(), TrustZone::InternalService, None, vec!["*"], None).await;
        assert_eq!(
            rest_anon(
                &b,
                "/scopes/seal",
                json!({"scope":"project/victim","ceiling":{"cpu_milli":1000},"reason":"cap"})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            rest_anon(
                &b,
                "/scopes/extend",
                json!({"scope":"project/victim","requested":{"cpu_milli":64000},"reason":"x","owner_approved":true})
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            reqwest::get(format!("{b}/scopes")).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            reqwest::get(format!("{b}/scopes/project/victim"))
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // Even with a valid authenticated pod, `owner_approved` and `sealed_by` are rejected
        // by deny_unknown_fields on the wire types.
        let dir = tempfile::tempdir().unwrap();
        let kube_tok = dir.path().join("kube-token");
        fs::write(&kube_tok, "broker-sa-token").unwrap();
        let ann = Arc::new(Mutex::new(HashMap::from([(
            "agent-resource/project".to_string(),
            "victim".to_string(),
        )])));
        let kube = start_mock_kube(ann).await;
        let auth_b = serve(
            minimal_broker_state(&kube, &kube_tok),
            TrustZone::InternalService,
            None,
            vec!["*"],
            None,
        )
        .await;
        let client = reqwest::Client::new();
        let bad_seal = client
            .post(format!("{auth_b}/scopes/seal"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/victim",
                "ceiling": {"cpu_milli": 1000},
                "reason": "cap",
                "sealed_by": "spoofed-owner"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_seal.status(), StatusCode::BAD_REQUEST);

        let bad_extend = client
            .post(format!("{auth_b}/scopes/extend"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/victim/thread/thread-1",
                "requested": {"cpu_milli": 1000},
                "reason": "x",
                "owner_approved": true
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_extend.status(), StatusCode::BAD_REQUEST);

        // L4: control characters in REST reason are rejected.
        let ctrl_seal = client
            .post(format!("{auth_b}/scopes/seal"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/victim/thread/thread-1",
                "ceiling": {"cpu_milli": 1000},
                "reason": "bad\nreason"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ctrl_seal.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn c2_c3_mcp_rejects_forged_approval_and_unapproved_unseal() {
        let mut state = st();
        let calm_snap = agent_resource_core::resource_seal::HostResourceSnapshot {
            memory: HostMemorySnapshot {
                total_bytes: 128 << 30,
                available_bytes: 96 << 30,
                swap_total_bytes: 16 << 30,
                swap_free_bytes: 16 << 30,
                psi_some: Pressure::default(),
                psi_full: Pressure::default(),
                psi_available: true,
            },
            cpu_total_milli: 128_000,
            cpu_available_milli: 120_000,
            cpu_psi_some: Pressure::default(),
            cpu_psi_full: Pressure::default(),
            cpu_psi_available: true,
            storage_total_bytes: 1000 << 30,
            storage_available_bytes: 800 << 30,
            storage_total_inodes: 10_000_000,
            storage_available_inodes: 9_000_000,
            io_psi_some: Pressure::default(),
            io_psi_full: Pressure::default(),
            io_psi_available: true,
        };
        state.host_resource = Arc::new(move |_| Some(calm_snap));
        let b = serve(
            state,
            TrustZone::ExternalAgent,
            None,
            vec!["project/a", "project/a/*"],
            None,
        )
        .await;
        let sealed = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","ceiling":{"cpu_milli":1000},"reason":"cap"}),
        )
        .await;
        assert_eq!(sealed["result"]["isError"], false);

        // Exceeding seal without approval fails closed (`approval_unsupported` when no backend configured).
        let no = tool(
            &b,
            "scope_extend",
            json!({"scope":"project/a","requested":{"cpu_milli":64000},"reason":"x"}),
        )
        .await;
        assert_eq!(no["result"]["isError"], true);
        assert_eq!(
            no["result"]["structuredContent"]["code"],
            "approval_unsupported"
        );

        // Forged approval_id MUST fail closed (never fail open when no backend configured).
        let forged = tool(
            &b,
            "scope_extend",
            json!({"scope":"project/a","requested":{"cpu_milli":64000},"reason":"x","approval_id":"made-up"}),
        )
        .await;
        assert_eq!(forged["result"]["isError"], true);
        assert_eq!(
            forged["result"]["structuredContent"]["code"],
            "approval_unsupported"
        );

        // Unsealing without owner approval MUST fail closed.
        let unseal = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","sealed":false,"ceiling":{},"reason":"x"}),
        )
        .await;
        assert_eq!(unseal["result"]["isError"], true);
        assert_eq!(
            unseal["result"]["structuredContent"]["code"],
            "approval_unsupported"
        );
    }

    #[tokio::test]
    async fn c2_c3_structured_approval_succeeds_once_and_blocks_replay() {
        let backend = Arc::new(InMemoryApprovalBackend::default());
        let mut state = st();
        state.approval_backend = Some(backend.clone());
        state.host_resource = Arc::new(|_| Some(calm_snap()));
        let b = serve(
            state,
            TrustZone::InternalService,
            None,
            vec!["project/a", "project/a/*"],
            None,
        )
        .await;

        // 1. Seal project/a.
        let s = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","ceiling":{"cpu_milli":1000},"reason":"cap"}),
        )
        .await;
        assert_eq!(s["result"]["isError"], false);

        // 2. Request unseal -> returns approval_required with approval_id + request_hash.
        let req_resp = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","sealed":false,"ceiling":{"cpu_milli":1000},"reason":"owner unlock"}),
        )
        .await;
        assert_eq!(req_resp["result"]["isError"], true);
        assert_eq!(
            req_resp["result"]["structuredContent"]["code"],
            "approval_required"
        );
        let appr_id = req_resp["result"]["structuredContent"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let req_hash = req_resp["result"]["structuredContent"]["approval_request"]["request_hash"]
            .as_str()
            .unwrap()
            .to_string();

        // 3. Owner approves the request in backend.
        backend
            .record_decision(make_owner_decision(
                &appr_id,
                &req_hash,
                DecisionStatus::Approved,
                ApprovedParameters::default(),
            ))
            .await;

        // 4. First use with approval_id succeeds.
        let ok = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","sealed":false,"ceiling":{"cpu_milli":1000},"reason":"owner unlock","approval_id":appr_id}),
        )
        .await;
        assert_eq!(ok["result"]["isError"], false);
        assert_eq!(
            ok["result"]["structuredContent"]["record"]["seal"]["sealed"],
            false
        );

        // 5. Re-seal, then replay the same approval_id -> rejected (binding current_seal
        // causes approval_mismatch, or approval_spent if hash matched).
        let reseal = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","sealed":true,"ceiling":{"cpu_milli":1000},"reason":"reseal"}),
        )
        .await;
        assert_eq!(reseal["result"]["isError"], false);
        let replay = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a","sealed":false,"ceiling":{"cpu_milli":1000},"reason":"owner unlock","approval_id":appr_id}),
        )
        .await;
        assert_eq!(replay["result"]["isError"], true);
        let replay_code = replay["result"]["structuredContent"]["code"]
            .as_str()
            .unwrap();
        assert!(
            replay_code == "approval_mismatch" || replay_code == "approval_spent",
            "unexpected replay code: {replay_code}"
        );
    }

    #[tokio::test]
    async fn h1_h4_mcp_unverified_pod_and_missing_telemetry_fail_closed() {
        // Kubernetes API is unreachable: require_verified_pod MUST fail closed.
        let b = serve(
            st(),
            TrustZone::InClusterPod,
            Some("pod-1"),
            vec!["project/a/*"],
            None,
        )
        .await;
        let ex = tool(
            &b,
            "scope_extend",
            json!({"scope":"project/a/thread/someone-else","requested":{"cpu_milli":4000,"io_write_bps":u64::MAX},"reason":"x"}),
        )
        .await;
        assert_eq!(ex["result"]["isError"], true);

        let st_resp = tool(
            &b,
            "scope_status",
            json!({"scope":"project/a/thread/someone-else"}),
        )
        .await;
        assert_eq!(st_resp["result"]["isError"], true);

        let seal_resp = tool(
            &b,
            "scope_seal",
            json!({"scope":"project/a/thread/someone-else","ceiling":{"cpu_milli":1000},"reason":"x"}),
        )
        .await;
        assert_eq!(seal_resp["result"]["isError"], true);
    }

    #[tokio::test]
    async fn m2_status_filters_denied_children() {
        let state = st();
        let host = calm_snap();
        // Seed the denied child directly in the store.
        state
            .resource_seals
            .set_budget_with_host(
                agent_resource_core::resource_seal::ResourceScope::thread("a", "secret"),
                agent_resource_core::resource_seal::ResourceBudget {
                    cpu_milli: Some(100),
                    ..Default::default()
                },
                &host,
                Utc::now(),
            )
            .await
            .unwrap();
        state
            .resource_seals
            .set_budget_with_host(
                agent_resource_core::resource_seal::ResourceScope::thread("a", "public"),
                agent_resource_core::resource_seal::ResourceBudget {
                    cpu_milli: Some(100),
                    ..Default::default()
                },
                &host,
                Utc::now(),
            )
            .await
            .unwrap();

        let b = serve(
            state,
            TrustZone::InternalService,
            None,
            vec!["project/a", "project/a/*"],
            Some("project/a/thread/secret"),
        )
        .await;

        let direct = tool(
            &b,
            "scope_status",
            json!({"scope":"project/a/thread/secret"}),
        )
        .await;
        assert_eq!(direct["error"]["code"], -32003);

        let via = tool(&b, "scope_status", json!({"scope":"project/a"})).await;
        assert_eq!(via["result"]["isError"], false);
        let serialized = via.to_string();
        assert!(!serialized.contains("secret"));
        assert!(serialized.contains("public"));
    }

    fn calm_snap() -> agent_resource_core::resource_seal::HostResourceSnapshot {
        agent_resource_core::resource_seal::HostResourceSnapshot {
            memory: agent_resource_core::memory_policy::HostMemorySnapshot {
                total_bytes: 128 << 30,
                available_bytes: 96 << 30,
                swap_total_bytes: 16 << 30,
                swap_free_bytes: 16 << 30,
                psi_some: agent_resource_core::cgroup::Pressure::default(),
                psi_full: agent_resource_core::cgroup::Pressure::default(),
                psi_available: true,
            },
            cpu_total_milli: 32_000,
            cpu_available_milli: 28_000,
            cpu_psi_available: true,
            storage_total_bytes: 1000 << 30,
            storage_available_bytes: 800 << 30,
            storage_total_inodes: 10_000_000,
            storage_available_inodes: 9_000_000,
            io_psi_available: true,
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn r2_routes_unlabelled_pod_denied_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::new()))).await;
        let state = minimal_broker_state(&kube, &tok);
        let b = serve_broker(state).await;
        let resp = reqwest::Client::new()
            .post(format!("{b}/scopes/budget"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/victim/thread/thread-1/task/k0",
                "budget": {"cpu_milli": 10}
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn r2_routes_rest_budget_enforces_extend_controls_and_503_on_missing_telemetry() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::from([(
            "agent-resource/project".to_string(),
            "alpha".to_string(),
        )]))))
        .await;
        let mut state = minimal_broker_state(&kube, &tok);
        state.host_resource = Arc::new(|_| None);
        let b = serve_broker(state).await;
        let want = json!({"cpu_milli": 512000, "memory_max_bytes": 1u64 << 50});
        let r1 = reqwest::Client::new()
            .post(format!("{b}/scopes/extend"))
            .bearer_auth("pod-token")
            .json(&json!({"scope":"project/alpha/thread/thread-1","requested":want,"reason":"x"}))
            .send()
            .await
            .unwrap();
        let r2 = reqwest::Client::new()
            .post(format!("{b}/scopes/budget"))
            .bearer_auth("pod-token")
            .json(&json!({"scope":"project/alpha/thread/thread-1","budget":want}))
            .send()
            .await
            .unwrap();
        // L-C: missing host telemetry maps to 503 Service Unavailable.
        assert_eq!(r1.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r2.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn r2_routes_pod_cannot_mutate_project_or_parent_thread() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::from([(
            "agent-resource/project".to_string(),
            "alpha".to_string(),
        )]))))
        .await;
        let state = minimal_broker_state(&kube, &tok);
        let id = state.pods.identify("pod-token").await.unwrap();
        let lin = vec!["thread-1".to_string(), "parent".to_string()];
        // Mutating parent thread is denied.
        assert!(
            super::super::authorize_pod_for_scope(
                &id,
                &lin,
                &agent_resource_core::resource_seal::ResourceScope::thread("alpha", "parent"),
                true
            )
            .is_err()
        );
        // Reading parent thread is still allowed.
        assert!(
            super::super::authorize_pod_for_scope(
                &id,
                &lin,
                &agent_resource_core::resource_seal::ResourceScope::thread("alpha", "parent"),
                false
            )
            .is_ok()
        );
        // Mutating project scope via REST is denied.
        let b = serve_broker(state).await;
        let resp = reqwest::Client::new()
            .post(format!("{b}/scopes/seal"))
            .bearer_auth("pod-token")
            .json(&json!({
                "scope": "project/alpha",
                "ceiling": {"memory_max_bytes": 1},
                "reason": "x"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn r2_routes_sealed_relaxation_approval_dedupes_and_redeems() {
        let backend = Arc::new(InMemoryApprovalBackend::default());
        let mut state =
            minimal_broker_state("http://127.0.0.1:1", std::path::Path::new("/nonexistent"));
        state.approval_backend = Some(backend.clone());
        state.host_resource = Arc::new(|_| Some(calm_snap()));
        let auth = StaticBearerAuthenticator::new()
            .with_token(
                "tok-secret-123",
                McpPrincipal {
                    token_id: "t".into(),
                    trust_zone: TrustZone::InternalService,
                    org: "acme".into(),
                    workspace: "w".into(),
                    pod: None,
                    agent: "a".into(),
                },
            )
            .unwrap();
        let acl = McpAclPolicy::try_new(vec![McpAclRule {
            id: None,
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InternalService],
            orgs: vec!["*".into()],
            workspaces: vec!["*".into()],
            pods: vec!["*".into()],
            agents: vec!["*".into()],
            tools: vec!["*".into()],
            targets: vec!["*".into()],
        }])
        .unwrap();
        let shared = Arc::new(state.clone());
        state.mcp = Some(
            McpServerState::new(
                Arc::new(auth),
                Arc::new(acl),
                Arc::new(super::super::BrokerMcpExecutor::new(shared)),
            )
            .with_allow_any_host(true),
        );
        let b = serve_broker(state).await;
        let call = |a: Value| {
            let b = b.clone();
            async move {
                reqwest::Client::new()
                    .post(format!("{b}/mcp"))
                    .bearer_auth("tok-secret-123")
                    .json(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "scope_seal", "arguments": a}
                    }))
                    .send()
                    .await
                    .unwrap()
                    .json::<Value>()
                    .await
                    .unwrap()["result"]["structuredContent"]
                    .clone()
            }
        };
        assert_eq!(
            call(json!({"scope":"project/a","ceiling":{"cpu_milli":1000},"reason":"cap"})).await["ok"],
            true
        );
        let raise = json!({"scope":"project/a","ceiling":{"cpu_milli":2000},"reason":"raise"});
        let r1 = call(raise.clone()).await;
        let r2 = call(raise.clone()).await;
        let i1 = r1["approval_id"].as_str().unwrap().to_string();
        let i2 = r2["approval_id"].as_str().unwrap().to_string();
        assert_eq!(i1, i2, "identical seal relaxation requests must dedupe");
        backend
            .record_decision(make_owner_decision(
                &i1,
                r1["approval_request"]["request_hash"].as_str().unwrap(),
                DecisionStatus::Approved,
                ApprovedParameters::default(),
            ))
            .await;
        let mut redeem = raise;
        redeem["approval_id"] = json!(i1);
        let r3 = call(redeem).await;
        assert_eq!(r3["ok"], true, "approved seal relaxation must redeem: {r3}");
        assert_eq!(r3["record"]["seal"]["ceiling"]["cpu_milli"], 2000);
    }

    async fn serve_broker(state: BrokerState) -> String {
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, broker_router(state)).await;
        });
        format!("http://{addr}")
    }

    async fn serve_r3_pod(host_ok: Arc<AtomicBool>) -> (String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::from([(
            "agent-resource/project".to_string(),
            "alpha".to_string(),
        )]))))
        .await;
        let mut state = minimal_broker_state(&kube, &tok);
        state.host_resource = Arc::new(move |_| {
            if !host_ok.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            Some(calm_snap())
        });
        (serve_broker(state).await, dir)
    }

    async fn post_as_pod(b: &str, path: &str, body: Value) -> (StatusCode, Value) {
        let r = reqwest::Client::new()
            .post(format!("{b}{path}"))
            .bearer_auth("pod-token")
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn r3_budget_omission_cannot_remove_cap() {
        let ok = Arc::new(AtomicBool::new(true));
        let (b, _d) = serve_r3_pod(ok.clone()).await;
        let t = "project/alpha/thread/thread-1";
        let r = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope":t,"budget":{"cpu_milli":1000,"memory_max_bytes":1u64<<30}}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        ok.store(false, std::sync::atomic::Ordering::SeqCst);
        let r_omit = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope":t,"budget":{"cpu_milli":1000}}),
        )
        .await;
        assert_ne!(r_omit.0, StatusCode::OK, "cap must not be removed");
        let r_empty = post_as_pod(&b, "/scopes/budget", json!({"scope":t,"budget":{}})).await;
        assert_ne!(
            r_empty.0,
            StatusCode::OK,
            "empty budget must not remove caps"
        );
    }

    #[tokio::test]
    async fn r3_budget_omission_cannot_jump_to_ceiling() {
        let (b, _d) = serve_r3_pod(Arc::new(AtomicBool::new(true))).await;
        let t = "project/alpha/thread/thread-1";
        let r = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope":t,"budget":{"cpu_milli":1000,"memory_max_bytes":1u64<<30}}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        let r = post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope":t,"ceiling":{"cpu_milli":20000,"memory_max_bytes":64u64<<30},"reason":"x"}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        let r_explicit = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope":t,"budget":{"cpu_milli":20000,"memory_max_bytes":64u64<<30}}),
        )
        .await;
        assert_ne!(r_explicit.0, StatusCode::OK);
        let r_empty = post_as_pod(&b, "/scopes/budget", json!({"scope":t,"budget":{}})).await;
        assert_ne!(
            r_empty.0,
            StatusCode::OK,
            "empty budget must not jump to ceiling"
        );
    }

    #[tokio::test]
    async fn r3_initial_seal_does_not_bypass_step_limit() {
        let (b, _d) = serve_r3_pod(Arc::new(AtomicBool::new(true))).await;
        let t = "project/alpha/thread/thread-1";
        let big = json!({"cpu_milli":20000,"memory_max_bytes":64u64<<30});
        let r_budget = post_as_pod(&b, "/scopes/budget", json!({"scope":t,"budget":big})).await;
        assert_ne!(r_budget.0, StatusCode::OK);
        let r_seal = post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope":t,"ceiling":big,"reason":"x"}),
        )
        .await;
        // Seal sets a ceiling only and MUST NOT auto-grant the large live budget.
        assert_eq!(r_seal.0, StatusCode::OK);
        assert_eq!(
            r_seal.1["record"]["budget"],
            json!({}),
            "initial seal must not auto-grant a live budget bypassing step limits"
        );
        // Subsequent /scopes/budget with the same big request must still be refused.
        let r_after = post_as_pod(&b, "/scopes/budget", json!({"scope":t,"budget":big})).await;
        assert_ne!(r_after.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn r3_operator_project_seal_works_with_stock_provider() {
        use super::super::BrokerMcpExecutor;
        use agent_resource_broker::mcp_acl::*;
        use agent_resource_broker::mcp_server::*;
        let state =
            minimal_broker_state("http://127.0.0.1:1", std::path::Path::new("/nonexistent"));
        let ex = BrokerMcpExecutor::new(Arc::new(state));
        let ctx = McpCallContext::new(
            McpPrincipal {
                token_id: "t".into(),
                trust_zone: TrustZone::InternalService,
                org: "o".into(),
                workspace: "w".into(),
                pod: None,
                agent: "a".into(),
            },
            None,
        );
        for (scope, ceiling) in [
            ("project/alpha-mem", json!({"memory_max_bytes": 1u64<<30})),
            ("project/alpha-cpu", json!({"cpu_milli": 1000})),
            ("project/alpha-storage", json!({"storage_bytes": 1u64<<30})),
        ] {
            let call = McpToolCall::parse(
                "scope_seal",
                json!({"scope":scope,"ceiling":ceiling,"reason":"cap"}),
            )
            .unwrap();
            let out = ex.execute(&ctx, call).await;
            assert!(
                !out.is_error,
                "operator project seal {scope} {ceiling} must succeed on stock provider: {out:?}"
            );
        }
    }

    #[tokio::test]
    async fn r4_empty_budget_after_seal_does_not_grant_ceiling() {
        let (b, _d) = serve_r3_pod(Arc::new(AtomicBool::new(true))).await;
        let t = "project/alpha/thread/thread-1";
        let big = json!({"cpu_milli": 20000, "memory_max_bytes": 64u64 << 30});
        let r = post_as_pod(&b, "/scopes/budget", json!({"scope": t, "budget": big})).await;
        assert_ne!(
            r.0,
            StatusCode::OK,
            "direct over-limit /scopes/budget must be rejected: {r:?}"
        );
        let r = post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope": t, "ceiling": big, "reason": "x"}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        assert_eq!(r.1["record"]["budget"], json!({}));
        let r = post_as_pod(&b, "/scopes/budget", json!({"scope": t, "budget": {}})).await;
        assert_ne!(
            r.1["record"]["budget"], big,
            "empty /scopes/budget must not grant the sealed ceiling: {r:?}"
        );
        assert_eq!(r.1["record"]["budget"], json!({}));
    }

    #[tokio::test]
    async fn r4_tighten_one_dim_does_not_inherit_other_ceiling() {
        let (b, _d) = serve_r3_pod(Arc::new(AtomicBool::new(true))).await;
        let t = "project/alpha/thread/thread-1";
        let r = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope": t, "budget": {"cpu_milli": 1000}}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        let r = post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope": t, "ceiling": {"cpu_milli": 1000, "memory_max_bytes": 64u64 << 30}, "reason": "x"}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        let r = post_as_pod(
            &b,
            "/scopes/extend",
            json!({"scope": t, "requested": {"memory_max_bytes": 64u64 << 30}, "reason": "x"}),
        )
        .await;
        assert_ne!(r.0, StatusCode::OK);
        let r = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope": t, "budget": {"cpu_milli": 999}}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        assert_eq!(r.1["record"]["budget"]["cpu_milli"], json!(999));
        assert_ne!(
            r.1["record"]["budget"]["memory_max_bytes"],
            json!(64u64 << 30),
            "tightening cpu must not inherit sealed memory ceiling into budget: {r:?}"
        );
        assert!(r.1["record"]["budget"]["memory_max_bytes"].is_null());
    }

    #[tokio::test]
    async fn r4_stock_seal_reports_unenforced_dimensions() {
        let (b, _d) = serve_r3_pod(Arc::new(AtomicBool::new(true))).await;
        let t = "project/alpha/thread/thread-1";
        let r = post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope": t, "ceiling": {"cpu_milli": 1000, "memory_max_bytes": 1u64 << 30}, "reason": "x"}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        assert_ne!(
            r.1["record"]["enforcement_status"],
            json!("applied"),
            "stock NoopResourceSealEnforcer must not report applied for a sealed scope: {r:?}"
        );
        assert_eq!(
            r.1["record"]["enforcement_status"],
            json!("partially_applied")
        );
        assert_eq!(
            r.1["record"]["unenforced_dimensions"],
            json!(["cpu_milli", "memory_max_bytes"])
        );
    }

    #[tokio::test]
    async fn r5_rest_approval_card_matches_applied_grant() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("t");
        fs::write(&tok, "x").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(HashMap::from([(
            "agent-resource/project".to_string(),
            "alpha".to_string(),
        )]))))
        .await;
        let backend = Arc::new(InMemoryApprovalBackend::default());
        let mut state = minimal_broker_state(&kube, &tok);
        state.approval_backend = Some(backend.clone());
        state.host_resource = Arc::new(|_| Some(calm_snap()));
        let b = serve_broker(state).await;
        let t = "project/alpha/thread/thread-1";
        let r = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope": t, "budget": {"cpu_milli": 1000}}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        let r = post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope": t, "ceiling": {"cpu_milli": 8000, "memory_max_bytes": 32u64 << 30}, "reason": "x"}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        let mut ask =
            json!({"scope": t, "requested": {"cpu_milli": 1100}, "reason": "small cpu bump"});
        let r1 = post_as_pod(&b, "/scopes/extend", ask.clone()).await;
        // Wait: if small cpu bump is auto-granted without approval, bump beyond step limit to trigger approval card.
        if r1.0 == StatusCode::ACCEPTED || r1.1["approval_id"].is_string() {
            let id = r1.1["approval_id"].as_str().unwrap().to_string();
            backend
                .record_decision(make_owner_decision(
                    &id,
                    r1.1["approval_request"]["request_hash"].as_str().unwrap(),
                    DecisionStatus::Approved,
                    ApprovedParameters::default(),
                ))
                .await;
            ask["approval_id"] = json!(id);
            let r2 = post_as_pod(&b, "/scopes/extend", ask).await;
            assert_eq!(r2.0, StatusCode::OK);
            assert_eq!(
                r2.1["record"]["budget"],
                r1.1["approval_request"]["target"]["target_budget"]
            );
            assert!(r2.1["record"]["budget"]["memory_max_bytes"].is_null());
        } else {
            assert_eq!(r1.0, StatusCode::OK);
            assert_eq!(r1.1["record"]["budget"], json!({"cpu_milli": 1100}));
        }
        // Explicitly test a large CPU bump that requires owner approval and verify card == applied grant.
        let mut big_ask =
            json!({"scope": t, "requested": {"cpu_milli": 7000}, "reason": "large cpu bump"});
        let r_card = post_as_pod(&b, "/scopes/extend", big_ask.clone()).await;
        let id = r_card.1["approval_id"].as_str().unwrap().to_string();
        backend
            .record_decision(make_owner_decision(
                &id,
                r_card.1["approval_request"]["request_hash"]
                    .as_str()
                    .unwrap(),
                DecisionStatus::Approved,
                ApprovedParameters::default(),
            ))
            .await;
        big_ask["approval_id"] = json!(id);
        let r_applied = post_as_pod(&b, "/scopes/extend", big_ask).await;
        assert_eq!(r_applied.0, StatusCode::OK);
        assert_eq!(
            r_applied.1["record"]["budget"],
            r_card.1["approval_request"]["target"]["target_budget"]
        );
        assert!(r_applied.1["record"]["budget"]["memory_max_bytes"].is_null());
    }

    #[tokio::test]
    async fn r5_rest_budget_cpu_raise_does_not_inherit_memory() {
        let (b, _d) = serve_r3_pod(Arc::new(AtomicBool::new(true))).await;
        let t = "project/alpha/thread/thread-1";
        post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope": t, "budget": {"cpu_milli": 1000}}),
        )
        .await;
        post_as_pod(
            &b,
            "/scopes/seal",
            json!({"scope": t, "ceiling": {"cpu_milli": 8000, "memory_max_bytes": 8u64 << 30}, "reason": "x"}),
        )
        .await;
        let r = post_as_pod(
            &b,
            "/scopes/budget",
            json!({"scope": t, "budget": {"cpu_milli": 1001}}),
        )
        .await;
        assert_eq!(r.0, StatusCode::OK);
        assert_eq!(r.1["record"]["budget"], json!({"cpu_milli": 1001}));
    }
}

#[cfg(test)]
mod project_access_route_tests {
    use super::*;
    use crate::broker_server::BrokerMcpExecutor;
    use agent_resource_broker::mcp_acl::{
        McpAclEffect, McpAclPolicy, McpAclRule, McpAuditEvent, McpAuditSink, McpPrincipal,
        StaticBearerAuthenticator, TrustZone,
    };
    use agent_resource_broker::mcp_server::McpServerState;
    use agent_resource_broker::project_access::{
        InMemoryProjectResourceRegistry, ProjectAccessAuditEvent, ProjectAccessAuditSink,
        ProjectAccessEngine,
    };
    use agent_resource_core::project_access::{
        ProjectAccessPolicy, ProjectResourceDescriptor, ProjectResourceKind,
        ResourceOwnershipScope, ResourceSensitivity,
    };
    use std::net::SocketAddr;

    #[derive(Default)]
    struct RecordingAccessAudit {
        events: Arc<std::sync::Mutex<Vec<ProjectAccessAuditEvent>>>,
    }

    #[async_trait::async_trait]
    impl ProjectAccessAuditSink for RecordingAccessAudit {
        async fn record(&self, event: &ProjectAccessAuditEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    #[derive(Default)]
    struct RecordingMcpAudit {
        events: Arc<std::sync::Mutex<Vec<McpAuditEvent>>>,
    }

    impl McpAuditSink for RecordingMcpAudit {
        fn emit(&self, event: McpAuditEvent) {
            self.events.lock().unwrap().push(event);
        }
    }

    fn test_engine_with_audit() -> (Arc<ProjectAccessEngine>, Arc<RecordingAccessAudit>) {
        let registry = Arc::new(InMemoryProjectResourceRegistry::new());
        registry
            .insert(ProjectResourceDescriptor {
                kind: ProjectResourceKind::Secret,
                resource_id: "alpha_api_key".to_string(),
                owner_project_id: Some("alpha".to_string()),
                scope: ResourceOwnershipScope::ProjectOwned,
                sensitivity: ResourceSensitivity::Standard,
                high_risk_tags: Vec::new(),
                require_approval: false,
                namespace_path: Some("projects/alpha".to_string()),
            })
            .unwrap();
        registry
            .insert(ProjectResourceDescriptor {
                kind: ProjectResourceKind::Secret,
                resource_id: "beta_api_key".to_string(),
                owner_project_id: Some("beta".to_string()),
                scope: ResourceOwnershipScope::ProjectOwned,
                sensitivity: ResourceSensitivity::Standard,
                high_risk_tags: Vec::new(),
                require_approval: false,
                namespace_path: Some("projects/beta".to_string()),
            })
            .unwrap();
        let audit = Arc::new(RecordingAccessAudit::default());
        let engine = Arc::new(ProjectAccessEngine::new(
            registry,
            audit.clone(),
            ProjectAccessPolicy::default(),
        ));
        (engine, audit)
    }

    async fn serve_with_annotations_and_audit(
        annotations: HashMap<String, String>,
        engine: Arc<ProjectAccessEngine>,
        principal: McpPrincipal,
        mcp_audit: Arc<RecordingMcpAudit>,
    ) -> (SocketAddr, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let kube_tok = dir.path().join("kube-tok");
        std::fs::write(&kube_tok, "kube-token").unwrap();
        let kube = start_mock_kube(Arc::new(Mutex::new(annotations))).await;
        let mut state = minimal_broker_state(&kube, &kube_tok);
        state.project_access = engine;

        let auth = StaticBearerAuthenticator::new()
            .with_token("pod-token", principal.clone())
            .unwrap();
        let acl = McpAclPolicy::try_new(vec![McpAclRule {
            id: Some("allow-project-access-eval".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![principal.trust_zone],
            orgs: vec![principal.org.clone()],
            workspaces: vec![principal.workspace.clone()],
            pods: principal.pod.clone().into_iter().collect(),
            agents: vec![principal.agent.clone()],
            tools: vec!["resource_project_access_evaluate".to_string()],
            targets: vec!["*".to_string()],
        }])
        .unwrap();
        let shared = Arc::new(state.clone());
        let mcp = McpServerState::new(
            Arc::new(auth),
            Arc::new(acl),
            Arc::new(BrokerMcpExecutor::new(shared)),
        )
        .with_allow_any_host(true)
        .with_audit_sink(mcp_audit);
        state.mcp = Some(mcp);

        let app = broker_router(state);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });
        (addr, kube, dir)
    }

    #[tokio::test]
    async fn rest_evaluate_grants_own_project_and_fails_closed_otherwise() {
        let principal = McpPrincipal {
            token_id: "tok-pa-1".to_string(),
            trust_zone: TrustZone::InClusterPod,
            org: "org-a".to_string(),
            workspace: "ws-a".to_string(),
            pod: Some("agent-1".to_string()),
            agent: "worker".to_string(),
        };
        let (engine, audit) = test_engine_with_audit();
        let (addr, _kube, _dir) = serve_with_annotations_and_audit(
            HashMap::from([("agent-resource/project".to_string(), "alpha".to_string())]),
            engine,
            principal,
            Arc::new(RecordingMcpAudit::default()),
        )
        .await;
        let client = reqwest::Client::new();

        // Own project secret edit -> auto_granted.
        let resp = client
            .post(format!("http://{addr}/project-access/evaluate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "alpha_api_key",
                "operation": "edit"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["outcome"], "auto_granted");
        assert_eq!(body["reason_code"], "project_owned_autonomous");
        assert_eq!(body["caller_project_id"], "alpha");
        assert_eq!(body["owner_project_id"], "alpha");

        // Cross-project secret -> requires_approval, owner_project_id redacted in client response.
        let resp = client
            .post(format!("http://{addr}/project-access/evaluate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "beta_api_key",
                "operation": "read"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["outcome"], "requires_approval");
        assert_eq!(body["reason_code"], "cross_project_access");
        assert!(body.get("owner_project_id").is_none());

        // Invalid request (leading slash) -> 400 and audited.
        let resp = client
            .post(format!("http://{addr}/project-access/evaluate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "/billing_x",
                "operation": "read"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        {
            let events = audit.events.lock().unwrap();
            assert_eq!(events.len(), 3);
            assert_eq!(events[1].owner_project_id.as_deref(), Some("beta"));
            assert_eq!(events[2].decision.reason_code, "invalid_request");
            assert!(!events[2].principal.is_empty());
        }

        // Injecting project_id in JSON body is rejected by deny_unknown_fields (422).
        let resp = client
            .post(format!("http://{addr}/project-access/evaluate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "beta_api_key",
                "operation": "read",
                "project_id": "beta"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn rest_evaluate_rejects_unlabelled_and_conflicting_pod_with_403_and_audits() {
        let principal = McpPrincipal {
            token_id: "tok-pa-2".to_string(),
            trust_zone: TrustZone::InClusterPod,
            org: "org-a".to_string(),
            workspace: "ws-a".to_string(),
            pod: Some("agent-1".to_string()),
            agent: "worker".to_string(),
        };
        let (engine, audit) = test_engine_with_audit();
        let (addr, _kube, _dir) = serve_with_annotations_and_audit(
            HashMap::new(),
            engine,
            principal.clone(),
            Arc::new(RecordingMcpAudit::default()),
        )
        .await;
        let resp = reqwest::Client::new()
            .post(format!("http://{addr}/project-access/evaluate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "alpha_api_key",
                "operation": "read"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "unbound_caller_project");
        {
            let events = audit.events.lock().unwrap();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].decision.reason_code, "unbound_caller_project");
            assert!(!events[0].principal.is_empty());
        }

        // L1: Conflicting binding keys fail closed with 403 and are audited.
        let (engine2, audit2) = test_engine_with_audit();
        let (addr2, _kube2, _dir2) = serve_with_annotations_and_audit(
            HashMap::from([
                ("agent-resource/project".to_string(), "alpha".to_string()),
                ("agent-resource.io/project".to_string(), "beta".to_string()),
            ]),
            engine2,
            principal,
            Arc::new(RecordingMcpAudit::default()),
        )
        .await;
        let resp2 = reqwest::Client::new()
            .post(format!("http://{addr2}/project-access/evaluate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "alpha_api_key",
                "operation": "read"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::FORBIDDEN);
        assert_eq!(audit2.events.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn mcp_evaluate_audits_outcome_rejects_untrimmed_and_injected_project_id() {
        let principal = McpPrincipal {
            token_id: "tok-pa-3".to_string(),
            trust_zone: TrustZone::InClusterPod,
            org: "org-a".to_string(),
            workspace: "ws-a".to_string(),
            pod: Some("agent-1".to_string()),
            agent: "worker".to_string(),
        };
        let (engine, audit) = test_engine_with_audit();
        let mcp_audit = Arc::new(RecordingMcpAudit::default());
        let (addr, _kube, _dir) = serve_with_annotations_and_audit(
            HashMap::from([("agent-resource/project".to_string(), "alpha".to_string())]),
            engine,
            principal.clone(),
            mcp_audit.clone(),
        )
        .await;
        let client = reqwest::Client::new();

        // Allowed call -> auto_granted in both response and MCP audit.
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "resource_project_access_evaluate",
                    "arguments": {
                        "kind": "secret",
                        "resource_id": "alpha_api_key",
                        "operation": "edit"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["result"]["isError"], false);
        assert_eq!(
            body["result"]["structuredContent"]["outcome"],
            "auto_granted"
        );

        // Cross-project call -> requires_approval in MCP audit (NOT "executed").
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "resource_project_access_evaluate",
                    "arguments": {
                        "kind": "secret",
                        "resource_id": "beta_api_key",
                        "operation": "read"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(
            body["result"]["structuredContent"]["outcome"],
            "requires_approval"
        );

        // I1: Untrimmed resource_id must be rejected with -32602.
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "resource_project_access_evaluate",
                    "arguments": {
                        "kind": "secret",
                        "resource_id": " alpha_api_key ",
                        "operation": "read"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32602);

        // Injected project_id arg is rejected with JSON-RPC invalid params (-32602).
        let resp = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "resource_project_access_evaluate",
                    "arguments": {
                        "kind": "secret",
                        "resource_id": "beta_api_key",
                        "operation": "read",
                        "project_id": "beta"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32602);

        {
            let mcp_events = mcp_audit.events.lock().unwrap();
            let tool_decisions: Vec<(&str, Option<&str>)> = mcp_events
                .iter()
                .filter(|e| e.decision != "allowed" && e.decision != "denied_invalid_params")
                .map(|e| (e.decision.as_str(), e.reason.as_deref()))
                .collect();
            assert!(
                tool_decisions.contains(&("auto_granted", Some("project_owned_autonomous"))),
                "missing auto_granted MCP audit event: {mcp_events:?}"
            );
            assert!(
                tool_decisions.contains(&("requires_approval", Some("cross_project_access"))),
                "missing requires_approval MCP audit event: {mcp_events:?}"
            );
        }
        assert_eq!(audit.events.lock().unwrap().len(), 2);

        // Unbound MCP pod is audited by ProjectAccessEngine.
        let (engine_u, audit_u) = test_engine_with_audit();
        let (addr_u, _kube_u, _dir_u) = serve_with_annotations_and_audit(
            HashMap::new(),
            engine_u,
            principal,
            Arc::new(RecordingMcpAudit::default()),
        )
        .await;
        let resp = client
            .post(format!("http://{addr_u}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "resource_project_access_evaluate",
                    "arguments": {
                        "kind": "secret",
                        "resource_id": "alpha_api_key",
                        "operation": "read"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["result"]["isError"], true);
        let u_events = audit_u.events.lock().unwrap();
        assert_eq!(u_events.len(), 1);
        assert_eq!(u_events[0].decision.reason_code, "unbound_caller_project");
        assert!(!u_events[0].principal.is_empty());
    }
}

mod storage_lifecycle_route_tests {
    use super::*;
    use agent_resource_broker::approval_backend::{
        ApprovalBackend, ApprovalBackendError, ApprovalCardSink, ApprovalDecisionSource,
        SubmissionReceipt,
    };
    use agent_resource_broker::mcp_acl::{
        McpAclEffect, McpAclPolicy, McpAclRule, McpPrincipal, StaticBearerAuthenticator, TrustZone,
    };
    use agent_resource_broker::mcp_server::McpServerState;
    use agent_resource_broker::storage_lifecycle::{
        CreateSnapshotRequest, PruneSnapshotsRequest, PruneSnapshotsResult, RepairVolumeRequest,
        RepairVolumeResult, SnapshotRateLimiter, SnapshotRecord, StorageCallerIdentity,
        StorageLifecycleBackend, StorageLifecycleError, VolumeHealthReport, VolumeHealthStatus,
    };
    use agent_resource_core::approval_contract::{
        APPROVAL_CONTRACT_VERSION, DecisionActorKind, DecisionStatus, StructuredApprovalDecision,
        StructuredApprovalRequest,
    };
    use agent_resource_core::storage_mount::{
        HostXfsMountSpec, MountAccessMode, MountFilesystem, StorageMountClass, XfsRepairOutcome,
        XfsSnapshotBackend,
    };
    use std::net::SocketAddr;
    use std::time::Duration;

    struct MockStorageLifecycleBackend {
        snapshots: Arc<std::sync::Mutex<Vec<SnapshotRecord>>>,
        owners: HashMap<String, String>,
    }

    impl MockStorageLifecycleBackend {
        fn new() -> Self {
            let mut owners = HashMap::new();
            owners.insert("vol-alpha".to_string(), "alpha".to_string());
            owners.insert("vol-alpha-prod".to_string(), "alpha-prod".to_string());
            owners.insert("vol-beta".to_string(), "beta".to_string());
            Self {
                snapshots: Arc::new(std::sync::Mutex::new(vec![SnapshotRecord {
                    snapshot_id: "snap-seed-1".to_string(),
                    volume_id: "vol-alpha".to_string(),
                    backend: Some(XfsSnapshotBackend::XfsReflink),
                    created_at_rfc3339: "2026-12-29T00:00:00Z".to_string(),
                    snapshot_path: "/var/lib/agent-resource/snapshots/vol-alpha/snap-seed-1"
                        .to_string(),
                    source_mount_path: Some("/var/lib/agent-resource/mounts/vol-alpha".to_string()),
                    parent_snapshot_id: None,
                    label: Some("seed".to_string()),
                    sha256_manifest: None,
                    size_bytes: 4096,
                    clean_freeze: true,
                }])),
                owners,
            }
        }
    }

    #[async_trait::async_trait]
    impl StorageLifecycleBackend for MockStorageLifecycleBackend {
        async fn authorize_volume(
            &self,
            caller: &StorageCallerIdentity,
            volume_id: &str,
            _mutating: bool,
        ) -> Result<(), StorageLifecycleError> {
            match self.owners.get(volume_id) {
                Some(owner) if owner == &caller.project_id => Ok(()),
                _ => Err(StorageLifecycleError::Forbidden(format!(
                    "caller '{}' (project '{}') does not own volume '{volume_id}'",
                    caller.principal, caller.project_id
                ))),
            }
        }

        async fn list_snapshots(
            &self,
            _caller: &StorageCallerIdentity,
            volume_id: &str,
        ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
            let guard = self.snapshots.lock().unwrap();
            Ok(guard
                .iter()
                .filter(|s| s.volume_id == volume_id)
                .cloned()
                .collect())
        }

        async fn create_snapshot(
            &self,
            _caller: &StorageCallerIdentity,
            req: CreateSnapshotRequest,
        ) -> Result<SnapshotRecord, StorageLifecycleError> {
            let rec = SnapshotRecord {
                snapshot_id: format!("snap-created-{}", req.volume_id),
                volume_id: req.volume_id.clone(),
                backend: req.backend.or(Some(XfsSnapshotBackend::XfsReflink)),
                created_at_rfc3339: "2026-12-29T00:05:00Z".to_string(),
                snapshot_path: format!(
                    "/var/lib/agent-resource/snapshots/{}/snap-created-{}",
                    req.volume_id, req.volume_id
                ),
                source_mount_path: Some(format!(
                    "/var/lib/agent-resource/mounts/{}",
                    req.volume_id
                )),
                parent_snapshot_id: req.parent_snapshot_id,
                label: req.label,
                sha256_manifest: None,
                size_bytes: 8192,
                clean_freeze: true,
            };
            self.snapshots.lock().unwrap().push(rec.clone());
            Ok(rec)
        }

        async fn prune_snapshots(
            &self,
            _caller: &StorageCallerIdentity,
            req: PruneSnapshotsRequest,
        ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
            Ok(PruneSnapshotsResult {
                volume_id: req.volume_id,
                dry_run: req.dry_run,
                removed_snapshot_ids: req.snapshot_ids,
                retained_count: 1,
                reclaimed_bytes: 4096,
            })
        }

        async fn check_volume_health(
            &self,
            _caller: &StorageCallerIdentity,
            volume_id: &str,
        ) -> Result<VolumeHealthReport, StorageLifecycleError> {
            Ok(VolumeHealthReport {
                volume_id: volume_id.to_string(),
                status: VolumeHealthStatus::Healthy,
                mount_path: Some(format!("/var/lib/agent-resource/mounts/{volume_id}")),
                device_path: Some("/dev/mapper/vg-alpha".to_string()),
                filesystem: Some(MountFilesystem::Xfs),
                mounted: true,
                read_only: false,
                corruption_detected: false,
                details: "clean".to_string(),
                checked_at_rfc3339: "2026-12-29T00:10:00Z".to_string(),
            })
        }

        async fn repair_volume(
            &self,
            _caller: &StorageCallerIdentity,
            req: RepairVolumeRequest,
        ) -> Result<RepairVolumeResult, StorageLifecycleError> {
            Ok(RepairVolumeResult {
                volume_id: req.volume_id,
                outcome: if req.dry_run {
                    XfsRepairOutcome::DryRun
                } else {
                    XfsRepairOutcome::Repaired
                },
                event_id: Some("evt-repair-1".to_string()),
                dry_run: req.dry_run,
                allow_zero_log: req.allow_zero_log,
                duration_ms: 42,
                details: "ok".to_string(),
            })
        }
    }

    #[derive(Default)]
    struct AutoApproveStorageBackend {
        decisions: std::sync::Mutex<HashMap<String, StructuredApprovalDecision>>,
        submitted: std::sync::Mutex<Vec<StructuredApprovalRequest>>,
    }

    #[async_trait::async_trait]
    impl ApprovalCardSink for AutoApproveStorageBackend {
        async fn submit(
            &self,
            req: &StructuredApprovalRequest,
        ) -> Result<SubmissionReceipt, ApprovalBackendError> {
            self.submitted.lock().unwrap().push(req.clone());
            let dec = StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: req.approval_id.clone(),
                request_hash: req.request_hash.clone(),
                action: Some(req.action.clone()),
                decision: DecisionStatus::Approved,
                settled: true,
                actor_kind: DecisionActorKind::Owner,
                decided_by: "owner-test".to_string(),
                decided_at: Utc::now(),
                reason: Some("approved for test".to_string()),
                granted: agent_resource_core::approval_contract::ApprovedParameters::default(),
                thread_id: Some(req.subject.thread.clone()),
            };
            self.decisions
                .lock()
                .unwrap()
                .insert(req.approval_id.clone(), dec);
            Ok(SubmissionReceipt {
                approval_id: req.approval_id.clone(),
                external_id: "card-1".to_string(),
                card_url: None,
            })
        }

        async fn cancel(
            &self,
            _approval_id: &str,
            _reason: &str,
        ) -> Result<(), ApprovalBackendError> {
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl ApprovalDecisionSource for AutoApproveStorageBackend {
        async fn get_decision(
            &self,
            request_hash: &str,
        ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
            Ok(self
                .decisions
                .lock()
                .unwrap()
                .values()
                .find(|d| d.request_hash == request_hash)
                .cloned())
        }

        async fn get_decision_by_id(
            &self,
            approval_id: &str,
        ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
            Ok(self.decisions.lock().unwrap().get(approval_id).cloned())
        }

        async fn list_lineage_decisions(
            &self,
            _lineage_threads: &[String],
            _since: chrono::DateTime<Utc>,
        ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
            Ok(self.decisions.lock().unwrap().values().cloned().collect())
        }
    }

    async fn start_storage_mock_kube(project: Option<&str>) -> String {
        let project = project.map(str::to_string);
        let app = axum::Router::new()
            .route(
                "/apis/authentication.k8s.io/v1/tokenreviews",
                axum::routing::post(|| async {
                    axum::Json(json!({
                        "status": {
                            "authenticated": true,
                            "audiences": ["agent-resource"],
                            "user": {
                                "username": "system:serviceaccount:agents:worker",
                                "extra": {
                                    "authentication.kubernetes.io/pod-name": ["worker-1"],
                                    "authentication.kubernetes.io/pod-uid": ["uid-1"]
                                }
                            }
                        }
                    }))
                }),
            )
            .route(
                "/api/v1/namespaces/{ns}/pods/{name}",
                axum::routing::get(move || {
                    let project = project.clone();
                    async move {
                        let mut annotations = serde_json::Map::new();
                        annotations
                            .insert("agents.ergon.dev/thread".to_string(), json!("t-storage"));
                        annotations
                            .insert("agents.ergon.dev/session".to_string(), json!("s-storage"));
                        if let Some(p) = project {
                            annotations.insert("agent-resource/project".to_string(), json!(p));
                        }
                        axum::Json(json!({
                            "metadata": {
                                "name": "worker-1",
                                "namespace": "agents",
                                "uid": "uid-1",
                                "annotations": annotations,
                                "labels": {}
                            },
                            "spec": {
                                "nodeName": "node-a",
                                "containers": [{"name": "agent"}]
                            },
                            "status": {
                                "podIP": "127.0.0.1"
                            }
                        }))
                    }
                }),
            );
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });
        format!("http://{addr}")
    }

    fn valid_mount_spec() -> HostXfsMountSpec {
        HostXfsMountSpec {
            id: "ws-alpha".to_string(),
            device_path: "/dev/vg0/ws-alpha".to_string(),
            host_mount_path: "/var/lib/agent-resource/mounts/ws-alpha".to_string(),
            container_mount_path: "/workspace".to_string(),
            class: StorageMountClass::Workspace,
            access: MountAccessMode::ReadWrite,
            filesystem: MountFilesystem::Xfs,
            mount_options: vec![
                "noatime".to_string(),
                "nodev".to_string(),
                "nosuid".to_string(),
            ],
            ephemeral: false,
            allow_live_snapshot: true,
            allow_auto_repair: true,
            project_quota_id: None,
        }
    }

    async fn serve_storage_broker_with_options(
        storage_backend: Option<Arc<dyn StorageLifecycleBackend>>,
        approval_backend: Option<Arc<dyn ApprovalBackend>>,
        acl_tools: Vec<String>,
        project: Option<&str>,
        snapshot_limit: Option<usize>,
    ) -> (SocketAddr, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let kube_tok = dir.path().join("kube-token");
        fs::write(&kube_tok, "broker-sa-token").unwrap();
        let kube_url = start_storage_mock_kube(project).await;
        let mut st = minimal_broker_state(&kube_url, &kube_tok);
        if let Some(sb) = storage_backend {
            st.storage_lifecycle = sb;
        }
        if let Some(limit) = snapshot_limit {
            st.snapshot_rate_limiter = Arc::new(Mutex::new(SnapshotRateLimiter::new(
                Duration::from_secs(60),
                limit,
            )));
        }
        st.approval_backend = approval_backend;

        let pod_principal = McpPrincipal {
            token_id: "tok-1".to_string(),
            trust_zone: TrustZone::InClusterPod,
            org: "org-a".to_string(),
            workspace: "ws-a".to_string(),
            agent: "agent-a".to_string(),
            pod: Some("worker-1".to_string()),
        };
        let non_pod_principal = McpPrincipal {
            token_id: "tok-nonpod".to_string(),
            trust_zone: TrustZone::InternalService,
            org: "org-a".to_string(),
            workspace: "ws-a".to_string(),
            agent: "agent-remote".to_string(),
            pod: None,
        };
        let auth = StaticBearerAuthenticator::new()
            .with_token("pod-token", pod_principal.clone())
            .unwrap()
            .with_token("non-pod-token", non_pod_principal.clone())
            .unwrap();
        let rules = if acl_tools.is_empty() {
            Vec::new()
        } else {
            vec![
                McpAclRule {
                    id: Some("allow-storage-tools".to_string()),
                    effect: McpAclEffect::Allow,
                    trust_zones: vec![pod_principal.trust_zone],
                    orgs: vec![pod_principal.org.clone()],
                    workspaces: vec![pod_principal.workspace.clone()],
                    pods: pod_principal.pod.clone().into_iter().collect(),
                    agents: vec![pod_principal.agent.clone()],
                    tools: acl_tools.clone(),
                    targets: vec!["*".to_string()],
                },
                McpAclRule {
                    id: Some("allow-nonpod-storage".to_string()),
                    effect: McpAclEffect::Allow,
                    trust_zones: vec![non_pod_principal.trust_zone],
                    orgs: vec![non_pod_principal.org.clone()],
                    workspaces: vec![non_pod_principal.workspace.clone()],
                    pods: vec!["*".to_string()],
                    agents: vec![non_pod_principal.agent.clone()],
                    tools: acl_tools,
                    targets: vec!["*".to_string()],
                },
            ]
        };
        let acl = McpAclPolicy::try_new(rules).unwrap();
        let executor = Arc::new(crate::broker_server::BrokerMcpExecutor::new(Arc::new(
            st.clone(),
        )));
        st.mcp = Some(
            McpServerState::new(Arc::new(auth), Arc::new(acl), executor).with_allow_any_host(true),
        );

        let app = broker_router(st);
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });
        (addr, dir)
    }

    async fn serve_storage_broker(
        storage_backend: Option<Arc<dyn StorageLifecycleBackend>>,
        approval_backend: Option<Arc<dyn ApprovalBackend>>,
        acl_tools: Vec<String>,
    ) -> (SocketAddr, tempfile::TempDir) {
        serve_storage_broker_with_options(
            storage_backend,
            approval_backend,
            acl_tools,
            Some("alpha"),
            None,
        )
        .await
    }

    #[tokio::test]
    async fn disabled_storage_lifecycle_returns_503_and_mount_validate_works() {
        let (addr, _dir) = serve_storage_broker(None, None, Vec::new()).await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "storage_lifecycle_disabled");

        let resp = client
            .post(format!("http://{addr}/v1/storage/mounts/validate"))
            .bearer_auth("pod-token")
            .json(&json!({ "spec": valid_mount_spec() }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["valid"], true);

        let mut bad_spec = valid_mount_spec();
        bad_spec.host_mount_path = "/etc/shadow".to_string();
        let resp = client
            .post(format!("http://{addr}/v1/storage/mounts/validate"))
            .bearer_auth("pod-token")
            .json(&json!({ "spec": bad_spec }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn mock_storage_lifecycle_http_routes_and_approval_replay_protection() {
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        let approvals = Arc::new(AutoApproveStorageBackend::default());
        let (addr, _dir) =
            serve_storage_broker(Some(backend), Some(approvals.clone()), Vec::new()).await;
        let client = reqwest::Client::new();

        // Invalid volume_id rejected with 400.
        let resp = client
            .get(format!("http://{addr}/v1/storage/volumes/..bad/health"))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // List snapshots succeeds.
        let resp = client
            .get(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["snapshots"].as_array().unwrap().len(), 1);

        // Create snapshot returns 201.
        let resp = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "label": "pre-repair" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CREATED);

        // Health returns 200.
        let resp = client
            .get(format!("http://{addr}/v1/storage/volumes/vol-alpha/health"))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["status"], "healthy");

        // Prune without approval_id submits and returns 403 approval_required.
        let resp = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "snapshot_ids": ["snap-seed-1"],
                "dry_run": false,
                "reason": "cleanup"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let body: Value = resp.json().await.unwrap();
        let approval_id = body["approval_id"].as_str().unwrap().to_string();

        // Retry with approved approval_id executes once.
        let resp = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "snapshot_ids": ["snap-seed-1"],
                "dry_run": false,
                "reason": "cleanup",
                "approval_id": approval_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Replay of the same approval_id is rejected with 409 approval_spent.
        let resp = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "snapshot_ids": ["snap-seed-1"],
                "dry_run": false,
                "reason": "cleanup",
                "approval_id": approval_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "approval_spent");

        // Repair with allow_zero_log requires approval and rejects replay.
        let resp = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({
                "dry_run": false,
                "allow_zero_log": true,
                "reason": "dirty log recovery"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let repair_approval_id = resp.json::<Value>().await.unwrap()["approval_id"]
            .as_str()
            .unwrap()
            .to_string();

        let resp = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({
                "dry_run": false,
                "allow_zero_log": true,
                "reason": "dirty log recovery",
                "approval_id": repair_approval_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({
                "dry_run": false,
                "allow_zero_log": true,
                "reason": "dirty log recovery",
                "approval_id": repair_approval_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn destructive_storage_routes_fail_closed_without_approval_backend() {
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        let (addr, _dir) = serve_storage_broker(Some(backend), None, Vec::new()).await;
        let client = reqwest::Client::new();

        let resp = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "keep_count": 2, "dry_run": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "approval_unsupported");

        let resp = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({ "dry_run": false, "allow_zero_log": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["code"], "approval_unsupported");
    }

    #[tokio::test]
    async fn storage_mcp_tools_deny_by_default_and_allow_when_listed() {
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        // Empty ACL -> deny by default.
        let (addr_deny, _d1) = serve_storage_broker(Some(backend.clone()), None, Vec::new()).await;
        let client = reqwest::Client::new();
        let resp = client
            .post(format!("http://{addr_deny}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshots_list",
                    "arguments": { "volume_id": "vol-alpha" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32003);

        // Allow-listed read/validate/create tools succeed.
        let (addr_allow, _d2) = serve_storage_broker(
            Some(backend),
            None,
            vec![
                "resource_storage_mount_validate".to_string(),
                "resource_storage_snapshots_list".to_string(),
                "resource_storage_volume_health".to_string(),
                "resource_storage_snapshot_create".to_string(),
            ],
        )
        .await;
        let resp = client
            .post(format!("http://{addr_allow}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_volume_health",
                    "arguments": { "volume_id": "vol-alpha" }
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["result"]["isError"], false);
        assert_eq!(body["result"]["structuredContent"]["status"], "healthy");
    }

    #[tokio::test]
    async fn h1_volume_authorization_and_snapshot_rate_limit() {
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        // Unbound pod (no project annotation) -> 403 storage_volume_forbidden on HTTP and MCP.
        let (addr_unbound, _d1) = serve_storage_broker_with_options(
            Some(backend.clone()),
            None,
            vec!["resource_storage_snapshots_list".to_string()],
            None,
            None,
        )
        .await;
        let client = reqwest::Client::new();
        let resp = client
            .get(format!(
                "http://{addr_unbound}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            resp.json::<Value>().await.unwrap()["code"],
            "storage_volume_forbidden"
        );

        let mcp_resp = client
            .post(format!("http://{addr_unbound}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshots_list",
                    "arguments": { "volume_id": "vol-alpha" }
                }
            }))
            .send()
            .await
            .unwrap();
        let mcp_body: Value = mcp_resp.json().await.unwrap();
        assert_eq!(mcp_body["result"]["isError"], true);
        assert_eq!(
            mcp_body["result"]["structuredContent"]["code"],
            "storage_volume_forbidden"
        );

        // Cross-tenant & prefix-collision volumes forbidden; rate limit enforced.
        let (addr_alpha, _d2) = serve_storage_broker_with_options(
            Some(backend),
            None,
            vec!["resource_storage_volume_health".to_string()],
            Some("alpha"),
            Some(2),
        )
        .await;
        for forbidden_vol in ["vol-beta", "vol-alphabet"] {
            let r = client
                .get(format!(
                    "http://{addr_alpha}/v1/storage/volumes/{forbidden_vol}/health"
                ))
                .bearer_auth("pod-token")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                r.json::<Value>().await.unwrap()["code"],
                "storage_volume_forbidden"
            );
        }

        // First 2 snapshot creations succeed; 3rd returns 429 rate_limit_exceeded.
        for _ in 0..2 {
            let r = client
                .post(format!(
                    "http://{addr_alpha}/v1/storage/volumes/vol-alpha/snapshots"
                ))
                .bearer_auth("pod-token")
                .json(&json!({ "label": "burst" }))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::CREATED);
        }
        let r_limited = client
            .post(format!(
                "http://{addr_alpha}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "label": "burst" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            r_limited.json::<Value>().await.unwrap()["code"],
            "rate_limit_exceeded"
        );
    }

    #[tokio::test]
    async fn h2_and_l4_reject_source_mount_path_and_policy_override() {
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        let (addr, _dir) = serve_storage_broker(
            Some(backend),
            None,
            vec![
                "resource_storage_snapshot_create".to_string(),
                "resource_storage_mount_validate".to_string(),
            ],
        )
        .await;
        let client = reqwest::Client::new();

        // H2: HTTP create rejects source_mount_path (422 Unprocessable Entity).
        let r = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "source_mount_path": "/etc/passwd" }))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // H2: MCP create rejects source_mount_path.
        let r_mcp = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshot_create",
                    "arguments": {
                        "volume_id": "vol-alpha",
                        "source_mount_path": "/etc/passwd"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let body: Value = r_mcp.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32602);

        // L4: HTTP mounts/validate rejects caller policy override (422).
        let r_pol = client
            .post(format!("http://{addr}/v1/storage/mounts/validate"))
            .bearer_auth("pod-token")
            .json(&json!({
                "spec": valid_mount_spec(),
                "policy": { "allowed_host_roots": ["/"] }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_pol.status(), StatusCode::UNPROCESSABLE_ENTITY);

        // L4: MCP mount_validate rejects caller policy override.
        let r_mcp_pol = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_mount_validate",
                    "arguments": {
                        "spec": valid_mount_spec(),
                        "policy": { "allowed_host_roots": ["/"] }
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let body_pol: Value = r_mcp_pol.json().await.unwrap();
        assert_eq!(body_pol["error"]["code"], -32602);
    }

    #[tokio::test]
    async fn m1_disabled_backend_fails_before_creating_approval_cards() {
        let approvals = Arc::new(AutoApproveStorageBackend::default());
        let (addr, _dir) = serve_storage_broker(
            None,
            Some(approvals.clone()),
            vec![
                "resource_storage_snapshots_prune".to_string(),
                "resource_storage_volume_repair".to_string(),
            ],
        )
        .await;
        let client = reqwest::Client::new();

        let r_prune = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "keep_count": 2, "dry_run": false }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_prune.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            r_prune.json::<Value>().await.unwrap()["code"],
            "storage_lifecycle_disabled"
        );

        let r_repair = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({ "dry_run": false, "allow_zero_log": true }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_repair.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            r_repair.json::<Value>().await.unwrap()["code"],
            "storage_lifecycle_disabled"
        );

        // Zero approval cards must have been created.
        assert!(approvals.submitted.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn m2_client_disconnect_does_not_cancel_mutating_backend_task() {
        struct SlowSnapshotBackend {
            started: Arc<tokio::sync::Notify>,
            completed: Arc<tokio::sync::Notify>,
            finished: Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait::async_trait]
        impl StorageLifecycleBackend for SlowSnapshotBackend {
            async fn authorize_volume(
                &self,
                caller: &StorageCallerIdentity,
                volume_id: &str,
                _mutating: bool,
            ) -> Result<(), StorageLifecycleError> {
                if caller.project_id == "alpha" && volume_id == "vol-alpha" {
                    Ok(())
                } else {
                    Err(StorageLifecycleError::Forbidden("forbidden".to_string()))
                }
            }

            async fn list_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
                Ok(Vec::new())
            }

            async fn create_snapshot(
                &self,
                _caller: &StorageCallerIdentity,
                req: CreateSnapshotRequest,
            ) -> Result<SnapshotRecord, StorageLifecycleError> {
                self.started.notify_one();
                tokio::time::sleep(Duration::from_millis(250)).await;
                self.finished
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                self.completed.notify_one();
                Ok(SnapshotRecord {
                    snapshot_id: "snap-slow".to_string(),
                    volume_id: req.volume_id,
                    backend: Some(XfsSnapshotBackend::XfsReflink),
                    created_at_rfc3339: "2026-12-29T00:05:00Z".to_string(),
                    snapshot_path: "/var/lib/agent-resource/snapshots/vol-alpha/snap-slow"
                        .to_string(),
                    source_mount_path: None,
                    parent_snapshot_id: None,
                    label: req.label,
                    sha256_manifest: None,
                    size_bytes: 1,
                    clean_freeze: true,
                })
            }

            async fn prune_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                req: PruneSnapshotsRequest,
            ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
                Ok(PruneSnapshotsResult {
                    volume_id: req.volume_id,
                    dry_run: req.dry_run,
                    removed_snapshot_ids: Vec::new(),
                    retained_count: 0,
                    reclaimed_bytes: 0,
                })
            }

            async fn check_volume_health(
                &self,
                _caller: &StorageCallerIdentity,
                volume_id: &str,
            ) -> Result<VolumeHealthReport, StorageLifecycleError> {
                Ok(VolumeHealthReport {
                    volume_id: volume_id.to_string(),
                    status: VolumeHealthStatus::Healthy,
                    mount_path: None,
                    device_path: None,
                    filesystem: None,
                    mounted: true,
                    read_only: false,
                    corruption_detected: false,
                    details: "ok".to_string(),
                    checked_at_rfc3339: "2026-12-29T00:05:00Z".to_string(),
                })
            }

            async fn repair_volume(
                &self,
                _caller: &StorageCallerIdentity,
                req: RepairVolumeRequest,
            ) -> Result<RepairVolumeResult, StorageLifecycleError> {
                Ok(RepairVolumeResult {
                    volume_id: req.volume_id,
                    outcome: XfsRepairOutcome::DryRun,
                    event_id: None,
                    dry_run: true,
                    allow_zero_log: false,
                    duration_ms: 1,
                    details: "ok".to_string(),
                })
            }
        }

        let started = Arc::new(tokio::sync::Notify::new());
        let completed = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let backend = Arc::new(SlowSnapshotBackend {
            started: started.clone(),
            completed: completed.clone(),
            finished: finished.clone(),
        });
        let (addr, _dir) = serve_storage_broker(Some(backend), None, Vec::new()).await;

        let client = reqwest::Client::new();
        let req_fut = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "label": "disconnect-test" }))
            .send();

        tokio::select! {
            _ = req_fut => {}
            _ = started.notified() => {
                // Request future is dropped right here while backend is in flight.
            }
        }

        tokio::time::timeout(Duration::from_secs(2), completed.notified())
            .await
            .expect("spawned backend task must complete even after client disconnects");
        assert!(finished.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn m3_m4_l1_l2_l3_and_concurrent_replay_and_unauth() {
        struct FailingBackend;

        #[async_trait::async_trait]
        impl StorageLifecycleBackend for FailingBackend {
            async fn authorize_volume(
                &self,
                caller: &StorageCallerIdentity,
                volume_id: &str,
                _mutating: bool,
            ) -> Result<(), StorageLifecycleError> {
                if caller.project_id == "alpha" && volume_id == "vol-alpha" {
                    Ok(())
                } else {
                    Err(StorageLifecycleError::Forbidden("forbidden".to_string()))
                }
            }

            async fn list_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
                Err(StorageLifecycleError::Backend(
                    "xfs_freeze failed on /dev/mapper/secret-vg0".to_string(),
                ))
            }
            async fn create_snapshot(
                &self,
                _caller: &StorageCallerIdentity,
                _req: CreateSnapshotRequest,
            ) -> Result<SnapshotRecord, StorageLifecycleError> {
                Err(StorageLifecycleError::Backend(
                    "secret internal command output".to_string(),
                ))
            }
            async fn prune_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                _req: PruneSnapshotsRequest,
            ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
                Err(StorageLifecycleError::Backend("secret".to_string()))
            }
            async fn check_volume_health(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<VolumeHealthReport, StorageLifecycleError> {
                Err(StorageLifecycleError::Backend("secret".to_string()))
            }
            async fn repair_volume(
                &self,
                _caller: &StorageCallerIdentity,
                _req: RepairVolumeRequest,
            ) -> Result<RepairVolumeResult, StorageLifecycleError> {
                Err(StorageLifecycleError::Backend("secret".to_string()))
            }
        }

        // L1: Backend error details are redacted from HTTP responses.
        let (addr_err, _d_err) =
            serve_storage_broker(Some(Arc::new(FailingBackend)), None, Vec::new()).await;
        let client = reqwest::Client::new();
        let r_err = client
            .get(format!(
                "http://{addr_err}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r_err.status(), StatusCode::BAD_GATEWAY);
        let err_text = r_err.text().await.unwrap();
        assert!(!err_text.contains("/dev/mapper"));
        assert!(!err_text.contains("secret-vg0"));

        // Unauthenticated returns 401.
        let r_unauth = client
            .get(format!(
                "http://{addr_err}/v1/storage/volumes/vol-alpha/snapshots"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::UNAUTHORIZED);

        let backend = Arc::new(MockStorageLifecycleBackend::new());
        let approvals = Arc::new(AutoApproveStorageBackend::default());
        let (addr, _dir) = serve_storage_broker(
            Some(backend),
            Some(approvals.clone()),
            vec![
                "resource_storage_snapshots_list".to_string(),
                "resource_storage_snapshots_prune".to_string(),
                "resource_storage_volume_repair".to_string(),
            ],
        )
        .await;

        // L2: Non-pod MCP caller rejected for host-touching storage tool.
        let r_nonpod = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("non-pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshots_list",
                    "arguments": { "volume_id": "vol-alpha" }
                }
            }))
            .send()
            .await
            .unwrap();
        let nonpod_body: Value = r_nonpod.json().await.unwrap();
        assert_eq!(nonpod_body["result"]["isError"], true);

        // M3 HTTP checks: empty selectors, keep_count=0 without allow_delete_all, mixed, max_age bounds.
        for bad_body in [
            json!({}),
            json!({ "keep_count": 0 }),
            json!({ "snapshot_ids": ["snap-1"], "keep_count": 1 }),
            json!({ "max_age_secs": 0 }),
            json!({ "max_age_secs": u64::MAX }),
        ] {
            let r_bad = client
                .post(format!(
                    "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
                ))
                .bearer_auth("pod-token")
                .json(&bad_body)
                .send()
                .await
                .unwrap();
            assert_eq!(
                r_bad.status(),
                StatusCode::BAD_REQUEST,
                "expected 400 for body {bad_body}"
            );
        }

        // M4: Prune approval summary includes explicit selectors.
        let r_req = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "keep_count": 0,
                "allow_delete_all": true,
                "dry_run": false,
                "reason": "full reset"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_req.status(), StatusCode::FORBIDDEN);
        let req_body: Value = r_req.json().await.unwrap();
        let appr_id = req_body["approval_id"].as_str().unwrap().to_string();
        let summary = req_body["approval_request"]["summary"].as_str().unwrap();
        assert!(summary.contains("keep_count=0"), "summary was: {summary}");
        assert!(
            summary.contains("allow_delete_all=true"),
            "summary was: {summary}"
        );
        assert!(summary.contains("dry_run=false"), "summary was: {summary}");

        // L3: Tampering reason with the same approval_id triggers 403 approval_mismatch.
        let r_tamper = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "keep_count": 0,
                "allow_delete_all": true,
                "dry_run": false,
                "reason": "tampered reason",
                "approval_id": appr_id
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_tamper.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            r_tamper.json::<Value>().await.unwrap()["code"],
            "approval_mismatch"
        );

        // Concurrent replay: 1 x 200, 4 x 409.
        let mut join_set = tokio::task::JoinSet::new();
        for _ in 0..5 {
            let c = client.clone();
            let a = appr_id.clone();
            join_set.spawn(async move {
                c.post(format!(
                    "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
                ))
                .bearer_auth("pod-token")
                .json(&json!({
                    "keep_count": 0,
                    "allow_delete_all": true,
                    "dry_run": false,
                    "reason": "full reset",
                    "approval_id": a
                }))
                .send()
                .await
                .unwrap()
                .status()
            });
        }
        let mut statuses = Vec::new();
        while let Some(res) = join_set.join_next().await {
            statuses.push(res.unwrap());
        }
        assert_eq!(statuses.iter().filter(|s| **s == StatusCode::OK).count(), 1);
        assert_eq!(
            statuses
                .iter()
                .filter(|s| **s == StatusCode::CONFLICT)
                .count(),
            4
        );

        // MCP prune & repair end-to-end.
        let r_mcp_prune_1 = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshots_prune",
                    "arguments": {
                        "volume_id": "vol-alpha",
                        "snapshot_ids": ["snap-seed-1"],
                        "dry_run": true,
                        "reason": "mcp prune test"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let b_p1: Value = r_mcp_prune_1.json().await.unwrap();
        assert_eq!(b_p1["result"]["isError"], true);
        let mcp_prune_aid = b_p1["result"]["structuredContent"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let r_mcp_prune_2 = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshots_prune",
                    "arguments": {
                        "volume_id": "vol-alpha",
                        "snapshot_ids": ["snap-seed-1"],
                        "dry_run": true,
                        "reason": "mcp prune test",
                        "approval_id": mcp_prune_aid
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let b_p2: Value = r_mcp_prune_2.json().await.unwrap();
        assert_eq!(b_p2["result"]["isError"], false);

        let r_mcp_rep_1 = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 32,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_volume_repair",
                    "arguments": {
                        "volume_id": "vol-alpha",
                        "dry_run": true,
                        "allow_zero_log": false,
                        "reason": "mcp repair test"
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let b_r1: Value = r_mcp_rep_1.json().await.unwrap();
        assert_eq!(b_r1["result"]["isError"], true);
        let mcp_rep_aid = b_r1["result"]["structuredContent"]["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let r_mcp_rep_2 = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 33,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_volume_repair",
                    "arguments": {
                        "volume_id": "vol-alpha",
                        "dry_run": true,
                        "allow_zero_log": false,
                        "reason": "mcp repair test",
                        "approval_id": mcp_rep_aid
                    }
                }
            }))
            .send()
            .await
            .unwrap();
        let b_r2: Value = r_mcp_rep_2.json().await.unwrap();
        assert_eq!(b_r2["result"]["isError"], false);
    }

    #[tokio::test]
    async fn r2_high1_fail_closed_auth_and_prefix_collision_denial() {
        struct UnconfiguredAuthBackend;

        #[async_trait::async_trait]
        impl StorageLifecycleBackend for UnconfiguredAuthBackend {
            async fn list_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
                Ok(Vec::new())
            }
            async fn create_snapshot(
                &self,
                _caller: &StorageCallerIdentity,
                _req: CreateSnapshotRequest,
            ) -> Result<SnapshotRecord, StorageLifecycleError> {
                unreachable!()
            }
            async fn prune_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                _req: PruneSnapshotsRequest,
            ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
                unreachable!()
            }
            async fn check_volume_health(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<VolumeHealthReport, StorageLifecycleError> {
                unreachable!()
            }
            async fn repair_volume(
                &self,
                _caller: &StorageCallerIdentity,
                _req: RepairVolumeRequest,
            ) -> Result<RepairVolumeResult, StorageLifecycleError> {
                unreachable!()
            }
        }

        let client = reqwest::Client::new();

        // 1. Backend that does NOT override authorize_volume fails closed even for matching prefix.
        let (addr_noauth, _d1) = serve_storage_broker_with_options(
            Some(Arc::new(UnconfiguredAuthBackend)),
            None,
            Vec::new(),
            Some("alpha"),
            None,
        )
        .await;
        for vol in ["alpha-data", "vol-alpha"] {
            let r = client
                .get(format!(
                    "http://{addr_noauth}/v1/storage/volumes/{vol}/snapshots"
                ))
                .bearer_auth("pod-token")
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
            assert_eq!(
                r.json::<Value>().await.unwrap()["code"],
                "storage_volume_forbidden"
            );
        }

        // 2. Ownership-backed mock: caller `alpha` denied on `vol-alpha-prod` (owned by `alpha-prod`).
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        let (addr_alpha, _d2) = serve_storage_broker_with_options(
            Some(backend.clone()),
            None,
            Vec::new(),
            Some("alpha"),
            None,
        )
        .await;
        let r = client
            .get(format!(
                "http://{addr_alpha}/v1/storage/volumes/vol-alpha-prod/health"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            r.json::<Value>().await.unwrap()["code"],
            "storage_volume_forbidden"
        );

        // 3. Ownership-backed mock: caller `vol` denied on `vol-beta` (owned by `beta`).
        let (addr_vol, _d3) =
            serve_storage_broker_with_options(Some(backend), None, Vec::new(), Some("vol"), None)
                .await;
        let r = client
            .get(format!(
                "http://{addr_vol}/v1/storage/volumes/vol-beta/health"
            ))
            .bearer_auth("pod-token")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            r.json::<Value>().await.unwrap()["code"],
            "storage_volume_forbidden"
        );
    }

    #[tokio::test]
    async fn r2_low1_low2_low4_and_mcp_gaps() {
        let client = reqwest::Client::new();

        // MCP disabled backend returns storage_lifecycle_disabled with 0 approval cards created.
        let approvals_disabled = Arc::new(AutoApproveStorageBackend::default());
        let (addr_disabled, _d1) = serve_storage_broker(
            None,
            Some(approvals_disabled.clone()),
            vec![
                "resource_storage_snapshots_prune".to_string(),
                "resource_storage_volume_repair".to_string(),
            ],
        )
        .await;
        for (id, name, args) in [
            (
                100,
                "resource_storage_snapshots_prune",
                json!({ "volume_id": "vol-alpha", "keep_count": 1, "dry_run": false }),
            ),
            (
                101,
                "resource_storage_volume_repair",
                json!({ "volume_id": "vol-alpha", "dry_run": false, "allow_zero_log": true }),
            ),
        ] {
            let r = client
                .post(format!("http://{addr_disabled}/mcp"))
                .bearer_auth("pod-token")
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": { "name": name, "arguments": args }
                }))
                .send()
                .await
                .unwrap();
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["result"]["isError"], true);
            assert_eq!(
                body["result"]["structuredContent"]["code"],
                "storage_lifecycle_disabled"
            );
        }
        assert!(approvals_disabled.submitted.lock().unwrap().is_empty());

        // Enabled broker with rate limit 2.
        let backend = Arc::new(MockStorageLifecycleBackend::new());
        let approvals = Arc::new(AutoApproveStorageBackend::default());
        let (addr, _d2) = serve_storage_broker_with_options(
            Some(backend),
            Some(approvals.clone()),
            vec![
                "resource_storage_mount_validate".to_string(),
                "resource_storage_snapshot_create".to_string(),
            ],
            Some("alpha"),
            Some(2),
        )
        .await;

        // LOW-4: Non-pod MCP caller rejected for resource_storage_mount_validate.
        let r_nonpod = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("non-pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_mount_validate",
                    "arguments": { "spec": valid_mount_spec() }
                }
            }))
            .send()
            .await
            .unwrap();
        let body_nonpod: Value = r_nonpod.json().await.unwrap();
        assert_eq!(body_nonpod["result"]["isError"], true);
        assert_eq!(
            body_nonpod["result"]["structuredContent"]["code"],
            "pod_identity_required"
        );

        // MCP snapshot create enforces rate limit.
        for i in 0..2 {
            let r = client
                .post(format!("http://{addr}/mcp"))
                .bearer_auth("pod-token")
                .header("MCP-Protocol-Version", "2025-06-18")
                .json(&json!({
                    "jsonrpc": "2.0",
                    "id": 110 + i,
                    "method": "tools/call",
                    "params": {
                        "name": "resource_storage_snapshot_create",
                        "arguments": { "volume_id": "vol-alpha", "label": "mcp-rate" }
                    }
                }))
                .send()
                .await
                .unwrap();
            let b: Value = r.json().await.unwrap();
            assert_eq!(b["result"]["isError"], false);
        }
        let r_lim = client
            .post(format!("http://{addr}/mcp"))
            .bearer_auth("pod-token")
            .header("MCP-Protocol-Version", "2025-06-18")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 112,
                "method": "tools/call",
                "params": {
                    "name": "resource_storage_snapshot_create",
                    "arguments": { "volume_id": "vol-alpha", "label": "mcp-rate" }
                }
            }))
            .send()
            .await
            .unwrap();
        let b_lim: Value = r_lim.json().await.unwrap();
        assert_eq!(b_lim["result"]["isError"], true);
        assert_eq!(
            b_lim["result"]["structuredContent"]["code"],
            "rate_limit_exceeded"
        );

        // LOW-1 & LOW-2: Approval subject uses real pod namespace ("agents"), target includes
        // project_id ("alpha"), and summary lists ALL snapshot_ids (even > 5).
        let snap_ids: Vec<String> = (1..=7).map(|i| format!("snap-id-{i}")).collect();
        let r_prune = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "snapshot_ids": snap_ids,
                "dry_run": false,
                "reason": "full list check"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_prune.status(), StatusCode::FORBIDDEN);
        let p_body: Value = r_prune.json().await.unwrap();
        assert_eq!(p_body["approval_request"]["subject"]["namespace"], "agents");
        assert_eq!(p_body["approval_request"]["target"]["project_id"], "alpha");
        let summary = p_body["approval_request"]["summary"].as_str().unwrap();
        for sid in &snap_ids {
            assert!(
                summary.contains(sid),
                "expected {sid} in summary: {summary}"
            );
        }
        assert!(!summary.contains("..."), "summary truncated IDs: {summary}");

        let r_repair = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({
                "dry_run": false,
                "allow_zero_log": true,
                "reason": "namespace check"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(r_repair.status(), StatusCode::FORBIDDEN);
        let rep_body: Value = r_repair.json().await.unwrap();
        assert_eq!(
            rep_body["approval_request"]["subject"]["namespace"],
            "agents"
        );
        assert_eq!(
            rep_body["approval_request"]["target"]["project_id"],
            "alpha"
        );
    }

    #[tokio::test]
    async fn r2_client_disconnect_does_not_cancel_prune_or_repair_tasks() {
        struct SlowMutatingBackend {
            prune_started: Arc<tokio::sync::Notify>,
            prune_completed: Arc<tokio::sync::Notify>,
            prune_finished: Arc<std::sync::atomic::AtomicBool>,
            repair_started: Arc<tokio::sync::Notify>,
            repair_completed: Arc<tokio::sync::Notify>,
            repair_finished: Arc<std::sync::atomic::AtomicBool>,
        }

        #[async_trait::async_trait]
        impl StorageLifecycleBackend for SlowMutatingBackend {
            async fn authorize_volume(
                &self,
                caller: &StorageCallerIdentity,
                volume_id: &str,
                _mutating: bool,
            ) -> Result<(), StorageLifecycleError> {
                if caller.project_id == "alpha" && volume_id == "vol-alpha" {
                    Ok(())
                } else {
                    Err(StorageLifecycleError::Forbidden("forbidden".to_string()))
                }
            }
            async fn list_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<Vec<SnapshotRecord>, StorageLifecycleError> {
                Ok(Vec::new())
            }
            async fn create_snapshot(
                &self,
                _caller: &StorageCallerIdentity,
                _req: CreateSnapshotRequest,
            ) -> Result<SnapshotRecord, StorageLifecycleError> {
                unreachable!()
            }
            async fn prune_snapshots(
                &self,
                _caller: &StorageCallerIdentity,
                req: PruneSnapshotsRequest,
            ) -> Result<PruneSnapshotsResult, StorageLifecycleError> {
                self.prune_started.notify_one();
                tokio::time::sleep(Duration::from_millis(200)).await;
                self.prune_finished
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                self.prune_completed.notify_one();
                Ok(PruneSnapshotsResult {
                    volume_id: req.volume_id,
                    dry_run: req.dry_run,
                    removed_snapshot_ids: req.snapshot_ids,
                    retained_count: 0,
                    reclaimed_bytes: 0,
                })
            }
            async fn check_volume_health(
                &self,
                _caller: &StorageCallerIdentity,
                _volume_id: &str,
            ) -> Result<VolumeHealthReport, StorageLifecycleError> {
                unreachable!()
            }
            async fn repair_volume(
                &self,
                _caller: &StorageCallerIdentity,
                req: RepairVolumeRequest,
            ) -> Result<RepairVolumeResult, StorageLifecycleError> {
                self.repair_started.notify_one();
                tokio::time::sleep(Duration::from_millis(200)).await;
                self.repair_finished
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                self.repair_completed.notify_one();
                Ok(RepairVolumeResult {
                    volume_id: req.volume_id,
                    outcome: XfsRepairOutcome::DryRun,
                    event_id: None,
                    dry_run: req.dry_run,
                    allow_zero_log: req.allow_zero_log,
                    duration_ms: 1,
                    details: "ok".to_string(),
                })
            }
        }

        let prune_started = Arc::new(tokio::sync::Notify::new());
        let prune_completed = Arc::new(tokio::sync::Notify::new());
        let prune_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let repair_started = Arc::new(tokio::sync::Notify::new());
        let repair_completed = Arc::new(tokio::sync::Notify::new());
        let repair_finished = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let backend = Arc::new(SlowMutatingBackend {
            prune_started: prune_started.clone(),
            prune_completed: prune_completed.clone(),
            prune_finished: prune_finished.clone(),
            repair_started: repair_started.clone(),
            repair_completed: repair_completed.clone(),
            repair_finished: repair_finished.clone(),
        });
        let approvals = Arc::new(AutoApproveStorageBackend::default());
        let (addr, _dir) = serve_storage_broker(Some(backend), Some(approvals), Vec::new()).await;
        let client = reqwest::Client::new();

        // Obtain prune approval, then drop request future mid-flight.
        let r = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({ "keep_count": 1, "dry_run": true, "reason": "dc prune" }))
            .send()
            .await
            .unwrap();
        let prune_aid = r.json::<Value>().await.unwrap()["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let prune_fut = client
            .post(format!(
                "http://{addr}/v1/storage/volumes/vol-alpha/snapshots/prune"
            ))
            .bearer_auth("pod-token")
            .json(&json!({
                "keep_count": 1,
                "dry_run": true,
                "reason": "dc prune",
                "approval_id": prune_aid
            }))
            .send();
        tokio::select! {
            _ = prune_fut => {}
            _ = prune_started.notified() => {}
        }
        tokio::time::timeout(Duration::from_secs(2), prune_completed.notified())
            .await
            .expect("detached prune task must finish after client disconnect");
        assert!(prune_finished.load(std::sync::atomic::Ordering::SeqCst));

        // Obtain repair approval, then drop request future mid-flight.
        let r = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({ "dry_run": true, "allow_zero_log": false, "reason": "dc repair" }))
            .send()
            .await
            .unwrap();
        let repair_aid = r.json::<Value>().await.unwrap()["approval_id"]
            .as_str()
            .unwrap()
            .to_string();
        let repair_fut = client
            .post(format!("http://{addr}/v1/storage/volumes/vol-alpha/repair"))
            .bearer_auth("pod-token")
            .json(&json!({
                "dry_run": true,
                "allow_zero_log": false,
                "reason": "dc repair",
                "approval_id": repair_aid
            }))
            .send();
        tokio::select! {
            _ = repair_fut => {}
            _ = repair_started.notified() => {}
        }
        tokio::time::timeout(Duration::from_secs(2), repair_completed.notified())
            .await
            .expect("detached repair task must finish after client disconnect");
        assert!(repair_finished.load(std::sync::atomic::Ordering::SeqCst));
    }
}

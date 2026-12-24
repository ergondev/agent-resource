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
    CallbackDecisionCache, InMemoryApprovalBackend, compute_callback_signature,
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
    APPROVAL_CONTRACT_VERSION, ApprovedParameters, DecisionActorKind, DecisionStatus,
    StructuredApprovalDecision,
};
use agent_resource_core::cgroup::Pressure;
use agent_resource_core::kube::KubeApi;
use agent_resource_core::memory_policy::{AutoRaisePolicy, HostMemorySnapshot, SoftOverheadPolicy};
use chrono::Utc;

use super::{
    BrokerConfig, BrokerState, DEFAULT_ACCESS_ANNOTATION, DEFAULT_ACCESS_LABEL,
    DEFAULT_APPROVAL_WINDOW, PodRaiseLog, broker_router, broker_router_with_extensions,
    default_host_pressure_provider, format_pod_raise_log,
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
}

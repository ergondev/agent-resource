use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::common::{ApiError, PodCaller, is_valid_request_id};
use crate::delegation_evidence::{
    DELEGATION_EVIDENCE_PATH, DelegationEvidenceRequest, DelegationEvidenceResponse,
};
use crate::delegation_ledger::{DelegationLedger, DelegationLedgerError, DelegationSlot};

pub const DEFAULT_DELEGATION_TTL: Duration = Duration::from_secs(3600);
pub const DEFAULT_DELEGATION_LIMIT: usize = 8;

/// Request body for `POST /v1/delegation/admit` (or broker delegation admission).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationAdmitRequest {
    pub node: String,
    pub thread: String,
    #[serde(default, rename = "parentThread")]
    pub parent_thread: String,
    #[serde(default, rename = "childSession")]
    pub child_session: String,
    #[serde(default, rename = "requestId")]
    pub request_id: String,
    #[serde(default, rename = "ttlSeconds")]
    pub ttl_seconds: u64,
}

/// Response for a delegation admission decision.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationAdmitResponse {
    pub ok: bool,
    pub admitted: bool,
    pub node: String,
    #[serde(rename = "slotId")]
    pub slot_id: String,
    pub active: usize,
    pub limit: usize,
    #[serde(rename = "expiresAt")]
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub environment: String,
}

/// Broker coordinating delegation evidence verification and per-node concurrency admission.
pub struct DelegationBroker {
    pub ledger: Arc<dyn DelegationLedger>,
    pub reader_urls: HashMap<String, String>,
    pub http: reqwest::Client,
    pub default_limit: usize,
    pub node_limits: HashMap<String, usize>,
    pub ttl: Duration,
    counts: Mutex<HashMap<String, u64>>,
}

impl DelegationBroker {
    pub fn new(
        ledger: Arc<dyn DelegationLedger>,
        reader_urls: HashMap<String, String>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            ledger,
            reader_urls,
            http,
            default_limit: DEFAULT_DELEGATION_LIMIT,
            node_limits: HashMap::new(),
            ttl: DEFAULT_DELEGATION_TTL,
            counts: Mutex::new(HashMap::new()),
        }
    }

    pub fn limit_for(&self, node: &str) -> usize {
        self.node_limits
            .get(node)
            .copied()
            .unwrap_or(self.default_limit)
    }

    async fn count(&self, result: &str) {
        let mut guard = self.counts.lock().await;
        *guard.entry(result.to_string()).or_insert(0) += 1;
    }

    /// Queries the approval reader for `node` to verify thread lineage and evidence.
    pub async fn fetch_evidence(
        &self,
        node: &str,
        req: &DelegationEvidenceRequest,
    ) -> Result<DelegationEvidenceResponse, ApiError> {
        let base = self.reader_urls.get(node).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unknown_node",
                format!("no approval reader configured for node {node:?}"),
            )
        })?;
        let url = format!("{}{}", base.trim_end_matches('/'), DELEGATION_EVIDENCE_PATH);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .timeout(Duration::from_secs(10))
            .send()
            .await
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "evidence_unreachable",
                    format!("approval reader for {node} unreachable: {e}"),
                )
            })?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "evidence_read_failed",
                format!("read evidence response: {e}"),
            )
        })?;
        if !status.is_success() {
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "evidence_error",
                format!("approval reader returned HTTP {}", status.as_u16()),
            ));
        }
        serde_json::from_slice::<DelegationEvidenceResponse>(&bytes).map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                "evidence_invalid",
                format!("decode evidence response: {e}"),
            )
        })
    }

    /// Verifies caller and evidence and acquires a delegation slot in the node ledger.
    pub async fn admit(
        &self,
        caller: &PodCaller,
        req: &DelegationAdmitRequest,
        now: DateTime<Utc>,
    ) -> Result<DelegationAdmitResponse, ApiError> {
        if req.node.trim().is_empty() || req.thread.trim().is_empty() {
            self.count("rejected").await;
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "node and thread are required",
            ));
        }
        let caller_thread = caller.thread.trim();
        if caller_thread.is_empty() {
            self.count("denied").await;
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "no_caller_thread",
                "caller thread is required for delegation admission",
            ));
        }
        if !req.request_id.is_empty() && !is_valid_request_id(&req.request_id) {
            self.count("rejected").await;
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request_id",
                "requestId must be 8-64 characters of [A-Za-z0-9._-]",
            ));
        }
        let ev_req = DelegationEvidenceRequest {
            thread: req.thread.clone(),
            parent: req.parent_thread.clone(),
            since: String::new(),
            request_id: req.request_id.clone(),
        };
        let ev = match self.fetch_evidence(&req.node, &ev_req).await {
            Ok(ev) => ev,
            Err(e) => {
                self.count("error").await;
                return Err(e);
            }
        };
        if !ev.ok || !ev.found {
            self.count("denied").await;
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "thread_not_found",
                format!("thread {:?} not found on node {:?}", req.thread, req.node),
            ));
        }
        if ev.parent != caller_thread && ev.root != caller_thread && ev.thread != caller_thread {
            self.count("denied").await;
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "lineage_mismatch",
                "target thread is not a descendant of the caller thread",
            ));
        }

        let ttl_secs = if req.ttl_seconds == 0 {
            self.ttl.as_secs()
        } else {
            req.ttl_seconds.min(self.ttl.as_secs())
        };
        let expires_at = now + TimeDelta::seconds(ttl_secs as i64);
        let slot_id = if req.request_id.is_empty() {
            format!("{}:{}", caller.session, req.thread)
        } else {
            req.request_id.clone()
        };
        let limit = self.limit_for(&req.node);
        let slot = DelegationSlot {
            id: slot_id.clone(),
            parent_session: caller.session.clone(),
            child_session: req.child_session.clone(),
            thread: req.thread.clone(),
            owner_uid: caller.uid.clone(),
            owner_pod: caller.pod.clone(),
            acquired_at: now,
            expires_at,
        };
        match self.ledger.acquire(&req.node, slot, limit, now).await {
            Ok(active) => {
                self.count("admitted").await;
                Ok(DelegationAdmitResponse {
                    ok: true,
                    admitted: true,
                    node: req.node.clone(),
                    slot_id,
                    active,
                    limit,
                    expires_at,
                    environment: ev.environment,
                })
            }
            Err(DelegationLedgerError::LimitReached { node, limit }) => {
                self.count("limit_reached").await;
                Err(ApiError::new(
                    StatusCode::TOO_MANY_REQUESTS,
                    "delegation_limit_reached",
                    format!("node {node} reached delegation concurrency limit {limit}"),
                ))
            }
            Err(DelegationLedgerError::AlreadyExists { id }) => {
                self.count("replayed").await;
                Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "already_admitted",
                    format!("delegation slot {id} is already active"),
                ))
            }
            Err(e) => {
                self.count("error").await;
                Err(ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "ledger_unavailable",
                    format!("delegation ledger error: {e}"),
                ))
            }
        }
    }

    pub async fn render_metrics(&self) -> String {
        let guard = self.counts.lock().await;
        let mut out = String::new();
        out.push_str(
            "# HELP agent_delegation_requests_total Delegation admission requests by result.\n",
        );
        out.push_str("# TYPE agent_delegation_requests_total counter\n");
        for res in [
            "admitted",
            "denied",
            "limit_reached",
            "replayed",
            "rejected",
            "error",
        ] {
            let n = guard.get(res).copied().unwrap_or(0);
            out.push_str(&format!(
                "agent_delegation_requests_total{{result={res:?}}} {n}\n"
            ));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation_ledger::MemDelegationLedger;
    use axum::routing::post;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn delegation_broker_verifies_lineage_and_enforces_limit() {
        let app = Router::new().route(
            DELEGATION_EVIDENCE_PATH,
            post(|Json(req): Json<DelegationEvidenceRequest>| async move {
                Json(DelegationEvidenceResponse {
                    ok: true,
                    environment: "node-a-env".to_string(),
                    found: req.thread != "missing",
                    thread: req.thread,
                    parent: "parent-thread".to_string(),
                    root: "root-thread".to_string(),
                    answers: vec![],
                    error: String::new(),
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ledger = Arc::new(MemDelegationLedger::default());
        let mut urls = HashMap::new();
        urls.insert("node-a".to_string(), format!("http://{addr}"));
        let mut broker = DelegationBroker::new(ledger, urls, reqwest::Client::new());
        broker.default_limit = 1;

        let caller = PodCaller {
            pod: "agent-1".to_string(),
            uid: "uid-1".to_string(),
            session: "sess-1".to_string(),
            node: "node-a".to_string(),
            thread: "parent-thread".to_string(),
            machine: "node-a".to_string(),
        };
        let now = Utc::now();
        let req = DelegationAdmitRequest {
            node: "node-a".to_string(),
            thread: "child-1".to_string(),
            parent_thread: "parent-thread".to_string(),
            child_session: "child-sess-1".to_string(),
            request_id: "req-12345678".to_string(),
            ttl_seconds: 120,
        };
        let resp = broker.admit(&caller, &req, now).await.unwrap();
        assert!(resp.admitted);
        assert_eq!(resp.active, 1);
        assert_eq!(resp.environment, "node-a-env");

        // Second distinct request hits limit 1.
        let req2 = DelegationAdmitRequest {
            request_id: "req-87654321".to_string(),
            thread: "child-2".to_string(),
            ..req.clone()
        };
        let err = broker.admit(&caller, &req2, now).await.unwrap_err();
        assert_eq!(err.code, "delegation_limit_reached");

        // Wrong caller thread is denied.
        let alien_caller = PodCaller {
            thread: "unrelated-thread".to_string(),
            ..caller.clone()
        };
        let err = broker.admit(&alien_caller, &req2, now).await.unwrap_err();
        assert_eq!(err.code, "lineage_mismatch");

        // Empty or whitespace caller thread is denied (cannot bypass lineage check).
        for empty_thread in ["", "   "] {
            let no_thread_caller = PodCaller {
                thread: empty_thread.to_string(),
                ..caller.clone()
            };
            let err = broker
                .admit(&no_thread_caller, &req2, now)
                .await
                .unwrap_err();
            assert_eq!(err.status, StatusCode::FORBIDDEN);
            assert_eq!(err.code, "no_caller_thread");
        }
    }
}

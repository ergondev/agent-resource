use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use agent_resource_core::kube::KubeApi;

use crate::common::{ApiError, PodCaller};
use crate::exec_k8s::{ExecResult, pod_exec};
use crate::ledger::{Ledger, LedgerError, SpentApproval, find_request, replay_answer};
use crate::podraise::PodRaiser;

pub const EXEC_USE_KIND: &str = "exec";
pub const EXEC_DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const EXEC_MAX_TIMEOUT: Duration = Duration::from_secs(300);

pub const T3_EXEC_DECISION_SQL: &str = r#"
SELECT
    e.event_id,
    e.occurred_at,
    e.payload_json
FROM orchestration_events e
WHERE e.thread_id = ?1
  AND e.event_type IN ('thread.user-input.responded', 'thread.message.sent')
  AND e.occurred_at >= ?2
ORDER BY e.occurred_at DESC, e.sequence DESC
LIMIT 40
"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3ExecDecisionRequest {
    #[serde(rename = "threadId")]
    pub thread_id: String,
    #[serde(default)]
    pub since: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3ExecDecisionEvent {
    #[serde(rename = "eventId")]
    pub event_id: String,
    #[serde(rename = "occurredAt")]
    pub occurred_at: String,
    #[serde(rename = "payloadJson")]
    pub payload_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct T3ExecDecisionResponse {
    pub events: Vec<T3ExecDecisionEvent>,
}

/// Reads recent decision events for a thread from the local SQLite database.
pub fn read_t3_exec_decisions(
    db_path: &Path,
    thread_id: &str,
    since: &str,
) -> Result<T3ExecDecisionResponse, ApiError> {
    if thread_id.trim().is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "threadId is required",
        ));
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "db_open", format!("open db: {e}")))?;
    let mut stmt = conn
        .prepare(T3_EXEC_DECISION_SQL)
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "db_query", format!("prepare: {e}")))?;
    let rows = stmt
        .query_map(params![thread_id, since], |row| {
            Ok(T3ExecDecisionEvent {
                event_id: row.get(0)?,
                occurred_at: row.get(1)?,
                payload_json: row.get(2)?,
            })
        })
        .map_err(|e| ApiError::new(StatusCode::BAD_GATEWAY, "db_query", format!("query: {e}")))?;
    let mut events = Vec::new();
    for ev in rows.flatten() {
        events.push(ev);
    }
    Ok(T3ExecDecisionResponse { events })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRunRequest {
    pub namespace: String,
    pub pod: String,
    #[serde(default)]
    pub container: String,
    pub command: Vec<String>,
    #[serde(default)]
    pub reason: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "timeoutSeconds", default)]
    pub timeout_seconds: u64,
    #[serde(rename = "ownerThreadId", default)]
    pub owner_thread_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRunResponse {
    pub namespace: String,
    pub pod: String,
    pub container: String,
    pub stdout: String,
    pub stderr: String,
    #[serde(rename = "exitCode")]
    pub exit_code: i32,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOwnerResponse {
    #[serde(rename = "threadId")]
    pub thread_id: String,
    #[serde(rename = "sessionId")]
    pub session_id: String,
    pub pod: String,
}

#[derive(Clone)]
pub struct ExecBroker {
    pub api: Arc<KubeApi>,
    pub pods: Arc<PodRaiser>,
    pub ledger: Arc<dyn Ledger>,
    pub allowed_namespaces: Vec<String>,
    counts: Arc<Mutex<HashMap<String, u64>>>,
}

impl ExecBroker {
    pub fn new(
        api: Arc<KubeApi>,
        pods: Arc<PodRaiser>,
        ledger: Arc<dyn Ledger>,
        allowed_namespaces: Vec<String>,
    ) -> Self {
        Self {
            api,
            pods,
            ledger,
            allowed_namespaces,
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn inc(&self, result: &str) {
        if let Ok(mut map) = self.counts.lock() {
            *map.entry(result.to_string()).or_insert(0) += 1;
        }
    }

    /// Returns the caller's owner thread info for `/exec/t3-owner`.
    pub fn owner_for(&self, caller: &PodCaller) -> ExecOwnerResponse {
        ExecOwnerResponse {
            thread_id: caller.thread.clone(),
            session_id: caller.session.clone(),
            pod: caller.pod.clone(),
        }
    }

    /// Executes an approved command in a target pod via `pods/exec`.
    pub async fn run(
        &self,
        caller: &PodCaller,
        req: &ExecRunRequest,
        approval_id: &str,
        now: DateTime<Utc>,
    ) -> Result<ExecRunResponse, ApiError> {
        if req.namespace.trim().is_empty() || req.pod.trim().is_empty() || req.command.is_empty() {
            self.inc("bad_request");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "namespace, pod, and command are required",
            ));
        }
        if !self.allowed_namespaces.is_empty()
            && !self.allowed_namespaces.iter().any(|n| n == &req.namespace)
        {
            self.inc("denied");
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "namespace_not_allowed",
                format!("namespace {} is not allowed for exec", req.namespace),
            ));
        }

        // Check replay via ledger if request_id provided.
        if !req.request_id.is_empty()
            && let Ok(Some(existing)) = find_request(
                self.ledger.as_ref(),
                &caller.uid,
                EXEC_USE_KIND,
                &req.request_id,
            )
            .await
        {
            let (err, metric) = replay_answer(&existing);
            self.inc(metric);
            return Err(err);
        }

        let claim_id = if !approval_id.is_empty() {
            format!("exec:{approval_id}")
        } else if !req.request_id.is_empty() {
            format!("exec:{}:{}", caller.uid, req.request_id)
        } else {
            format!(
                "exec:{}:{}",
                caller.uid,
                now.timestamp_nanos_opt().unwrap_or(0)
            )
        };

        let mut rec = SpentApproval {
            id: claim_id.clone(),
            use_kind: EXEC_USE_KIND.to_string(),
            pod_uid: caller.uid.clone(),
            pod: caller.pod.clone(),
            session: caller.session.clone(),
            thread: caller.thread.clone(),
            request_id: req.request_id.clone(),
            at: now,
            keep_until: None,
            review_node: String::new(),
            result: None,
        };
        if let Err(e) = self.ledger.claim(rec.clone()).await {
            if matches!(e, LedgerError::ApprovalSpent) {
                self.inc("spent");
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "approval_spent",
                    "this exec approval has already been used",
                ));
            }
            self.inc("error");
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "ledger_error",
                format!("claim approval: {e}"),
            ));
        }

        let timeout = if req.timeout_seconds == 0 {
            EXEC_DEFAULT_TIMEOUT
        } else {
            Duration::from_secs(req.timeout_seconds).min(EXEC_MAX_TIMEOUT)
        };

        let exec_res: ExecResult = match pod_exec(
            &self.api,
            &req.namespace,
            &req.pod,
            &req.container,
            &req.command,
            timeout,
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                let _ = self.ledger.release(&claim_id).await;
                self.inc("exec_failed");
                return Err(ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "exec_failed",
                    format!("pod exec failed: {e}"),
                ));
            }
        };

        let resp = ExecRunResponse {
            namespace: req.namespace.clone(),
            pod: req.pod.clone(),
            container: req.container.clone(),
            stdout: exec_res.stdout,
            stderr: exec_res.stderr,
            exit_code: exec_res.exit_code,
            truncated: exec_res.truncated,
        };
        rec.result = serde_json::to_value(&resp).ok();
        let _ = self.ledger.update(rec).await;
        self.inc("ok");
        Ok(resp)
    }

    pub fn write_metrics(&self, out: &mut String) {
        out.push_str("# HELP agent_resource_exec_requests_total Pod exec broker requests.\n");
        out.push_str("# TYPE agent_resource_exec_requests_total counter\n");
        if let Ok(map) = self.counts.lock() {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            for k in keys {
                out.push_str(&format!(
                    "agent_resource_exec_requests_total{{result=\"{k}\"}} {}\n",
                    map[&k]
                ));
            }
        }
    }
}

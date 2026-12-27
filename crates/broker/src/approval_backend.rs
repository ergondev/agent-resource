use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use agent_resource_core::approval_contract::{
    ApprovalActionKind, DecisionStatus, StructuredApprovalDecision, StructuredApprovalRequest,
    is_valid_approval_id,
};

/// Maximum response body size accepted from an external HTTP approval backend (256 KiB).
pub const MAX_APPROVAL_RESPONSE_BYTES: usize = 256 << 10;
/// Default connect timeout for `HttpApprovalBackend`.
pub const DEFAULT_BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default request timeout for `HttpApprovalBackend`.
pub const DEFAULT_BACKEND_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum allowed clock skew for inbound callback timestamps (+-5 minutes).
pub const DEFAULT_CALLBACK_MAX_SKEW: Duration = Duration::from_secs(5 * 60);
/// Default maximum number of cached non-decline callback decisions in `CallbackDecisionCache`.
pub const DEFAULT_CALLBACK_CACHE_CAPACITY: usize = 2048;
/// Minimum number of `Declined` decisions guaranteed to be retained by `CallbackDecisionCache`
/// independently of approval traffic volume.
pub const MIN_OWNER_DENY_RETENTION: usize = 1000;
/// Default maximum number of cached `Declined` decisions in `CallbackDecisionCache`.
pub const DEFAULT_OWNER_DENY_CACHE_CAPACITY: usize = 1024;
/// Default TTL for cached non-decline (`Approved`) callback decisions (30 minutes).
pub const DEFAULT_CALLBACK_CACHE_TTL: Duration = Duration::from_secs(30 * 60);
/// Default retention TTL for cached `Declined` owner decisions (7 days, matching
/// `THREAD_GRANT_WINDOW` so an owner decline outlives any grant it revokes).
pub const DEFAULT_OWNER_DENY_TTL: Duration = Duration::from_secs(7 * 24 * 3600);
/// Default maximum number of tracked callback replay tokens.
pub const DEFAULT_CALLBACK_REPLAY_CAPACITY: usize = 4096;
/// Default maximum number of stored submitted approval requests.
pub const DEFAULT_SUBMITTED_REQUEST_CAPACITY: usize = 4096;
/// Retention window after `expires_at` so late callers still receive `approval_expired`.
pub const DEFAULT_SUBMITTED_REQUEST_RETENTION: Duration = Duration::from_secs(24 * 3600);

/// Receipt returned by an `ApprovalCardSink` when a structured approval request is submitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct SubmissionReceipt {
    #[serde(alias = "approvalId", alias = "request_id", alias = "requestId")]
    pub approval_id: String,
    #[serde(default, alias = "externalId")]
    pub external_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none", alias = "cardUrl")]
    pub card_url: Option<String>,
}

/// Errors produced by an `ApprovalCardSink` or `ApprovalDecisionSource`.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ApprovalBackendError {
    #[error("approval backend is not configured: {0}")]
    Unconfigured(String),
    #[error("approval backend transport error: {0}")]
    Http(String),
    #[error("approval backend returned status {status}: {message}")]
    Rejected { status: u16, message: String },
    #[error("approval backend returned invalid payload: {0}")]
    InvalidResponse(String),
    #[error("approval backend response exceeded {limit} bytes")]
    ResponseTooLarge { limit: usize },
}

/// Pluggable sink that submits and cancels interactive structured approval cards.
#[async_trait]
pub trait ApprovalCardSink: Send + Sync {
    async fn submit(
        &self,
        req: &StructuredApprovalRequest,
    ) -> Result<SubmissionReceipt, ApprovalBackendError>;

    async fn cancel(&self, approval_id: &str, reason: &str) -> Result<(), ApprovalBackendError>;
}

/// Pluggable source that reads settled structured approval decisions.
#[async_trait]
pub trait ApprovalDecisionSource: Send + Sync {
    async fn get_decision(
        &self,
        approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError>;

    async fn get_decision_by_id(
        &self,
        approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError>;

    async fn list_lineage_decisions(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError>;

    /// Lists lineage decisions since `since`, optionally requesting only `Declined` decisions
    /// (`deny_only = true`) so hot-path checks (e.g. `/self` and grant reattachment) can
    /// inspect owner declines without scanning unrelated approved cards.
    async fn list_lineage_decisions_filtered(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
        deny_only: bool,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        let decisions = self.list_lineage_decisions(lineage, since).await?;
        if deny_only {
            Ok(decisions
                .into_iter()
                .filter(|d| d.decision == DecisionStatus::Declined)
                .collect())
        } else {
            Ok(decisions)
        }
    }

    /// Startup self-test verifying that this approval backend is configured and reachable.
    ///
    /// Default implementation succeeds (suitable for in-memory / no-op backends).
    async fn self_test(&self) -> Result<(), ApprovalBackendError> {
        Ok(())
    }
}

/// Combined structured approval backend (card sink + decision source).
pub trait ApprovalBackend: ApprovalCardSink + ApprovalDecisionSource + Send + Sync {}

impl<T: ApprovalCardSink + ApprovalDecisionSource + Send + Sync> ApprovalBackend for T {}

/// No-op backend that preserves pure v0.2 failover behaviour when no structured backend is wired.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopApprovalBackend;

#[async_trait]
impl ApprovalCardSink for NoopApprovalBackend {
    async fn submit(
        &self,
        _req: &StructuredApprovalRequest,
    ) -> Result<SubmissionReceipt, ApprovalBackendError> {
        Err(ApprovalBackendError::Unconfigured(
            "noop approval backend".to_string(),
        ))
    }

    async fn cancel(&self, _approval_id: &str, _reason: &str) -> Result<(), ApprovalBackendError> {
        Ok(())
    }
}

#[async_trait]
impl ApprovalDecisionSource for NoopApprovalBackend {
    async fn get_decision(
        &self,
        _approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        Ok(None)
    }

    async fn get_decision_by_id(
        &self,
        _approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        Ok(None)
    }

    async fn list_lineage_decisions(
        &self,
        _lineage: &[String],
        _since: DateTime<Utc>,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        Ok(Vec::new())
    }

    async fn list_lineage_decisions_filtered(
        &self,
        _lineage: &[String],
        _since: DateTime<Utc>,
        _deny_only: bool,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        Ok(Vec::new())
    }
}

#[derive(Debug, Default)]
struct InMemoryState {
    requests: HashMap<String, StructuredApprovalRequest>,
    decisions: HashMap<String, StructuredApprovalDecision>,
    lineage_decisions: HashMap<String, Vec<StructuredApprovalDecision>>,
    cancelled: HashMap<String, String>,
    card_url_prefix: Option<String>,
}

/// Thread-safe in-memory `ApprovalBackend` for tests and local development.
#[derive(Debug, Default, Clone)]
pub struct InMemoryApprovalBackend {
    inner: Arc<Mutex<InMemoryState>>,
}

impl InMemoryApprovalBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn set_card_url_prefix(&self, prefix: impl Into<String>) {
        self.inner.lock().await.card_url_prefix = Some(prefix.into());
    }

    pub async fn record_decision(&self, mut decision: StructuredApprovalDecision) {
        let mut st = self.inner.lock().await;
        if let Some(req) = st.requests.get(&decision.approval_id).cloned() {
            if decision.action.is_none() {
                decision.action = Some(req.action.clone());
            }
            if decision.thread_id.is_none() && !req.subject.thread.trim().is_empty() {
                decision.thread_id = Some(req.subject.thread.clone());
            }
            if !req.subject.thread.trim().is_empty() {
                st.lineage_decisions
                    .entry(req.subject.thread)
                    .or_default()
                    .push(decision.clone());
            }
        }
        st.decisions.insert(decision.approval_id.clone(), decision);
    }

    pub async fn record_lineage_decision(
        &self,
        thread: impl Into<String>,
        mut decision: StructuredApprovalDecision,
    ) {
        let thread = thread.into();
        if decision.thread_id.is_none() && !thread.trim().is_empty() {
            decision.thread_id = Some(thread.clone());
        }
        let mut st = self.inner.lock().await;
        if decision.action.is_none()
            && let Some(req) = st.requests.get(&decision.approval_id)
        {
            decision.action = Some(req.action.clone());
        }
        st.decisions
            .insert(decision.approval_id.clone(), decision.clone());
        st.lineage_decisions
            .entry(thread)
            .or_default()
            .push(decision);
    }

    pub async fn submitted_requests(&self) -> Vec<StructuredApprovalRequest> {
        self.inner.lock().await.requests.values().cloned().collect()
    }

    pub async fn get_submitted_request(
        &self,
        approval_id: &str,
    ) -> Option<StructuredApprovalRequest> {
        self.inner.lock().await.requests.get(approval_id).cloned()
    }

    pub async fn cancelled_reason(&self, approval_id: &str) -> Option<String> {
        self.inner.lock().await.cancelled.get(approval_id).cloned()
    }
}

#[async_trait]
impl ApprovalCardSink for InMemoryApprovalBackend {
    async fn submit(
        &self,
        req: &StructuredApprovalRequest,
    ) -> Result<SubmissionReceipt, ApprovalBackendError> {
        let mut st = self.inner.lock().await;
        st.requests
            .entry(req.approval_id.clone())
            .or_insert_with(|| req.clone());
        let card_url = st
            .card_url_prefix
            .as_deref()
            .map(|p| format!("{}/{}", p.trim_end_matches('/'), req.approval_id));
        Ok(SubmissionReceipt {
            approval_id: req.approval_id.clone(),
            external_id: format!("mem-{}", req.approval_id),
            card_url,
        })
    }

    async fn cancel(&self, approval_id: &str, reason: &str) -> Result<(), ApprovalBackendError> {
        self.inner
            .lock()
            .await
            .cancelled
            .insert(approval_id.to_string(), reason.to_string());
        Ok(())
    }
}

#[async_trait]
impl ApprovalDecisionSource for InMemoryApprovalBackend {
    async fn get_decision(
        &self,
        approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        Ok(self.inner.lock().await.decisions.get(approval_id).cloned())
    }

    async fn get_decision_by_id(
        &self,
        approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        Ok(self.inner.lock().await.decisions.get(approval_id).cloned())
    }

    async fn list_lineage_decisions(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        self.list_lineage_decisions_filtered(lineage, since, false)
            .await
    }

    async fn list_lineage_decisions_filtered(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
        deny_only: bool,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        let st = self.inner.lock().await;
        let mut out = Vec::new();
        for thread in lineage {
            if let Some(list) = st.lineage_decisions.get(thread) {
                for dec in list {
                    if dec.decided_at >= since
                        && (!deny_only || dec.decision == DecisionStatus::Declined)
                    {
                        out.push(dec.clone());
                    }
                }
            }
        }
        Ok(out)
    }
}

/// Generic HTTP client implementing `ApprovalBackend` against any compliant approval service.
///
/// Security hardening:
/// - Disables HTTP redirects (`reqwest::redirect::Policy::none()`).
/// - Enforces explicit connect and request timeouts.
/// - Bounds response body reads to [`MAX_APPROVAL_RESPONSE_BYTES`] (256 KiB).
/// - Reloads bearer token from `token_file` on each request to support secret rotation.
#[derive(Debug, Clone)]
pub struct HttpApprovalBackend {
    base_url: String,
    token_file: Option<PathBuf>,
    static_token: Option<String>,
    http: reqwest::Client,
    max_response_bytes: usize,
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn validate_approval_id_for_backend(approval_id: &str) -> Result<(), ApprovalBackendError> {
    if !is_valid_approval_id(approval_id) {
        return Err(ApprovalBackendError::InvalidResponse(
            "invalid approval_id format".to_string(),
        ));
    }
    Ok(())
}

impl HttpApprovalBackend {
    pub fn new(
        base_url: impl Into<String>,
        token_file: Option<PathBuf>,
    ) -> Result<Self, ApprovalBackendError> {
        Self::new_with_options(base_url, token_file, false)
    }

    /// Constructs an `HttpApprovalBackend`. Requires `https://` for non-loopback hosts
    /// unless `allow_insecure_http` is explicitly set to `true`.
    pub fn new_with_options(
        base_url: impl Into<String>,
        token_file: Option<PathBuf>,
        allow_insecure_http: bool,
    ) -> Result<Self, ApprovalBackendError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(ApprovalBackendError::Unconfigured(
                "empty APPROVAL_BACKEND_URL".to_string(),
            ));
        }
        let parsed = url::Url::parse(&trimmed).map_err(|e| {
            ApprovalBackendError::Unconfigured(format!("invalid APPROVAL_BACKEND_URL: {e}"))
        })?;
        match parsed.scheme() {
            "https" => {}
            "http" if is_loopback_host(&parsed) || allow_insecure_http => {}
            "http" => {
                return Err(ApprovalBackendError::Unconfigured(
                    "non-loopback APPROVAL_BACKEND_URL must use https:// unless allow_insecure_http is enabled".to_string(),
                ));
            }
            other => {
                return Err(ApprovalBackendError::Unconfigured(format!(
                    "unsupported APPROVAL_BACKEND_URL scheme {other:?}"
                )));
            }
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DEFAULT_BACKEND_CONNECT_TIMEOUT)
            .timeout(DEFAULT_BACKEND_REQUEST_TIMEOUT)
            .build()
            .map_err(|e| ApprovalBackendError::Http(format!("build http client: {e}")))?;
        Ok(Self {
            base_url: trimmed,
            token_file,
            static_token: None,
            http,
            max_response_bytes: MAX_APPROVAL_RESPONSE_BYTES,
        })
    }

    pub fn with_static_token(mut self, token: impl Into<String>) -> Self {
        self.static_token = Some(token.into());
        self
    }

    pub fn with_max_response_bytes(mut self, limit: usize) -> Self {
        self.max_response_bytes = limit;
        self
    }

    async fn read_bearer_token(&self) -> Result<Option<String>, ApprovalBackendError> {
        if let Some(ref path) = self.token_file {
            let raw = tokio::fs::read_to_string(path).await.map_err(|e| {
                ApprovalBackendError::Unconfigured(format!(
                    "read approval backend token {}: {e}",
                    path.display()
                ))
            })?;
            let trimmed = raw.trim().to_string();
            if trimmed.is_empty() {
                return Err(ApprovalBackendError::Unconfigured(format!(
                    "approval backend token file {} is empty",
                    path.display()
                )));
            }
            return Ok(Some(trimmed));
        }
        Ok(self.static_token.clone())
    }

    async fn read_bounded_body(
        &self,
        mut resp: reqwest::Response,
    ) -> Result<Vec<u8>, ApprovalBackendError> {
        if let Some(len) = resp.content_length()
            && len as usize > self.max_response_bytes
        {
            return Err(ApprovalBackendError::ResponseTooLarge {
                limit: self.max_response_bytes,
            });
        }
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ApprovalBackendError::Http(format!("read response chunk: {e}")))?
        {
            if buf.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(ApprovalBackendError::ResponseTooLarge {
                    limit: self.max_response_bytes,
                });
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn apply_auth(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, ApprovalBackendError> {
        if let Some(token) = self.read_bearer_token().await? {
            Ok(req.bearer_auth(token))
        } else {
            Ok(req)
        }
    }
}

#[derive(Debug, Deserialize)]
struct DecisionEnvelope {
    #[serde(default)]
    status: String,
    #[serde(default)]
    decision: Option<StructuredApprovalDecision>,
}

#[derive(Debug, Deserialize)]
struct LineageEnvelope {
    #[serde(default)]
    decisions: Vec<StructuredApprovalDecision>,
}

fn encode_path_segment(seg: &str) -> String {
    url::form_urlencoded::byte_serialize(seg.as_bytes()).collect()
}

#[async_trait]
impl ApprovalCardSink for HttpApprovalBackend {
    async fn submit(
        &self,
        req: &StructuredApprovalRequest,
    ) -> Result<SubmissionReceipt, ApprovalBackendError> {
        validate_approval_id_for_backend(&req.approval_id)?;
        let url = format!("{}/v1/approvals/requests", self.base_url);
        let builder = self.apply_auth(self.http.post(&url).json(req)).await?;
        let resp = builder.send().await.map_err(|e| {
            ApprovalBackendError::Http(format!(
                "POST {}: {}",
                crate::common::redact_url_for_log(&url),
                e.without_url()
            ))
        })?;
        let status = resp.status();
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let receipt = serde_json::from_slice::<SubmissionReceipt>(&bytes)
            .map_err(|e| ApprovalBackendError::InvalidResponse(format!("decode receipt: {e}")))?;
        if receipt.approval_id != req.approval_id {
            return Err(ApprovalBackendError::InvalidResponse(format!(
                "receipt approval_id {:?} does not match request approval_id {:?}",
                receipt.approval_id, req.approval_id
            )));
        }
        Ok(receipt)
    }

    async fn cancel(&self, approval_id: &str, reason: &str) -> Result<(), ApprovalBackendError> {
        validate_approval_id_for_backend(approval_id)?;
        let url = format!(
            "{}/v1/approvals/requests/{}/cancel",
            self.base_url,
            encode_path_segment(approval_id)
        );
        let builder = self
            .apply_auth(
                self.http
                    .post(&url)
                    .json(&serde_json::json!({ "reason": reason })),
            )
            .await?;
        let resp = builder.send().await.map_err(|e| {
            ApprovalBackendError::Http(format!(
                "POST {}: {}",
                crate::common::redact_url_for_log(&url),
                e.without_url()
            ))
        })?;
        let status = resp.status();
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        Ok(())
    }
}

#[async_trait]
impl ApprovalDecisionSource for HttpApprovalBackend {
    async fn get_decision(
        &self,
        approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        validate_approval_id_for_backend(approval_id)?;
        let url = format!(
            "{}/v1/approvals/requests/{}/decision",
            self.base_url,
            encode_path_segment(approval_id)
        );
        let builder = self.apply_auth(self.http.get(&url)).await?;
        let resp = builder.send().await.map_err(|e| {
            ApprovalBackendError::Http(format!(
                "GET {}: {}",
                crate::common::redact_url_for_log(&url),
                e.without_url()
            ))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let val: serde_json::Value = serde_json::from_slice(&bytes)
            .map_err(|e| ApprovalBackendError::InvalidResponse(format!("decode json: {e}")))?;
        if val.get("status").is_some() {
            let env: DecisionEnvelope = serde_json::from_value(val).map_err(|e| {
                ApprovalBackendError::InvalidResponse(format!("decode decision envelope: {e}"))
            })?;
            if env.status.eq_ignore_ascii_case("decided") {
                Ok(env.decision)
            } else {
                Ok(None)
            }
        } else {
            let dec: StructuredApprovalDecision = serde_json::from_value(val).map_err(|e| {
                ApprovalBackendError::InvalidResponse(format!("decode decision: {e}"))
            })?;
            Ok(Some(dec))
        }
    }

    async fn get_decision_by_id(
        &self,
        approval_id: &str,
    ) -> Result<Option<StructuredApprovalDecision>, ApprovalBackendError> {
        validate_approval_id_for_backend(approval_id)?;
        let url = format!(
            "{}/v1/approvals/decisions/{}",
            self.base_url,
            encode_path_segment(approval_id)
        );
        let builder = self.apply_auth(self.http.get(&url)).await?;
        let resp = builder.send().await.map_err(|e| {
            ApprovalBackendError::Http(format!(
                "GET {}: {}",
                crate::common::redact_url_for_log(&url),
                e.without_url()
            ))
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let dec = serde_json::from_slice::<StructuredApprovalDecision>(&bytes)
            .map_err(|e| ApprovalBackendError::InvalidResponse(format!("decode decision: {e}")))?;
        Ok(Some(dec))
    }

    async fn list_lineage_decisions(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        self.list_lineage_decisions_filtered(lineage, since, false)
            .await
    }

    async fn list_lineage_decisions_filtered(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
        deny_only: bool,
    ) -> Result<Vec<StructuredApprovalDecision>, ApprovalBackendError> {
        if lineage.is_empty() {
            return Ok(Vec::new());
        }
        let mut parsed = url::Url::parse(&format!("{}/v1/approvals/lineage", self.base_url))
            .map_err(|e| ApprovalBackendError::Http(format!("invalid base url: {e}")))?;
        {
            let mut pairs = parsed.query_pairs_mut();
            pairs
                .append_pair("threads", &lineage.join(","))
                .append_pair("since", &since.to_rfc3339());
            if deny_only {
                pairs.append_pair("deny_only", "true");
            }
        }
        let url = parsed.to_string();
        let builder = self.apply_auth(self.http.get(&url)).await?;
        let resp = builder.send().await.map_err(|e| {
            ApprovalBackendError::Http(format!(
                "GET {}: {}",
                crate::common::redact_url_for_log(&url),
                e.without_url()
            ))
        })?;
        let status = resp.status();
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let env = serde_json::from_slice::<LineageEnvelope>(&bytes)
            .map_err(|e| ApprovalBackendError::InvalidResponse(format!("decode lineage: {e}")))?;
        if deny_only {
            Ok(env
                .decisions
                .into_iter()
                .filter(|d| d.decision == DecisionStatus::Declined)
                .collect())
        } else {
            Ok(env.decisions)
        }
    }

    async fn self_test(&self) -> Result<(), ApprovalBackendError> {
        // Local credential check always fails fast (missing/unreadable/empty token file).
        let _ = self.read_bearer_token().await?;

        let health_url = format!("{}/healthz", self.base_url);
        let redacted_health_url = crate::common::redact_url_for_log(&health_url);
        let builder = self.apply_auth(self.http.get(&health_url)).await?;
        let resp = builder.send().await.map_err(|e| {
            ApprovalBackendError::Http(format!("GET {redacted_health_url}: {}", e.without_url()))
        })?;
        let status = resp.status();
        let bytes = self.read_bounded_body(resp).await?;
        if status.is_success() {
            return Ok(());
        }
        // Some compliant approval backends only implement the documented contract routes
        // (`/v1/approvals/*`) and return 404 on `/healthz`. Probe `/v1/approvals/lineage`
        // as a fallback before failing.
        if status == reqwest::StatusCode::NOT_FOUND {
            let mut lineage_url =
                url::Url::parse(&format!("{}/v1/approvals/lineage", self.base_url))
                    .map_err(|e| ApprovalBackendError::Http(format!("invalid base url: {e}")))?;
            lineage_url
                .query_pairs_mut()
                .append_pair("threads", "self-test")
                .append_pair("since", &Utc::now().to_rfc3339())
                .append_pair("deny_only", "true");
            let l_url = lineage_url.to_string();
            let redacted_l_url = crate::common::redact_url_for_log(&l_url);
            let l_builder = self.apply_auth(self.http.get(&l_url)).await?;
            let l_resp = l_builder.send().await.map_err(|e| {
                ApprovalBackendError::Http(format!("GET {redacted_l_url}: {}", e.without_url()))
            })?;
            let l_status = l_resp.status();
            let l_bytes = self.read_bounded_body(l_resp).await?;
            if l_status.is_success() {
                return Ok(());
            }
            return Err(ApprovalBackendError::Rejected {
                status: l_status.as_u16(),
                message: String::from_utf8_lossy(&l_bytes).into_owned(),
            });
        }
        Err(ApprovalBackendError::Rejected {
            status: status.as_u16(),
            message: String::from_utf8_lossy(&bytes).into_owned(),
        })
    }
}

/// Errors returned by [`CallbackDecisionCache::insert`] / [`CallbackDecisionCache::insert_at`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallbackCacheError {
    #[error("invalid approval_id format")]
    InvalidApprovalId,
    #[error("stale callback decision cannot overwrite newer decision")]
    StaleDecision,
    #[error("declined decision is final and cannot be overwritten by an approval")]
    DeclineIsFinal,
}

#[derive(Debug, Clone)]
struct CachedCallbackEntry {
    decision: StructuredApprovalDecision,
    expires_at: DateTime<Utc>,
}

/// Bounded in-memory cache of decisions received via `POST /v1/approvals/callback`.
///
/// Enforces monotonic `decided_at`, terminal/final declines, entry expiry, a dedicated
/// partition for `Declined` decisions retaining at least [`MIN_OWNER_DENY_RETENTION`] (1,000)
/// cards with a dedicated [`DEFAULT_OWNER_DENY_TTL`] (7-day) retention window and per-thread
/// fairness so neither high approval volume nor a noisy sibling thread can evict another
/// thread's owner decline.
#[derive(Debug, Clone)]
pub struct CallbackDecisionCache {
    capacity: usize,
    deny_capacity: usize,
    max_denies_per_thread: Option<usize>,
    ttl: Duration,
    deny_ttl: Duration,
    deny_evictions_total: Arc<AtomicU64>,
    inner: Arc<Mutex<CallbackCacheInner>>,
}

#[derive(Debug, Default)]
struct CallbackCacheInner {
    approvals_map: HashMap<String, CachedCallbackEntry>,
    approvals_order: VecDeque<String>,
    denies_map: HashMap<String, CachedCallbackEntry>,
    denies_order: VecDeque<String>,
}

impl Default for CallbackDecisionCache {
    fn default() -> Self {
        Self::new(DEFAULT_CALLBACK_CACHE_CAPACITY)
    }
}

impl CallbackDecisionCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            deny_capacity: DEFAULT_OWNER_DENY_CACHE_CAPACITY.max(MIN_OWNER_DENY_RETENTION),
            max_denies_per_thread: None,
            ttl: DEFAULT_CALLBACK_CACHE_TTL,
            deny_ttl: DEFAULT_OWNER_DENY_TTL,
            deny_evictions_total: Arc::new(AtomicU64::new(0)),
            inner: Arc::new(Mutex::new(CallbackCacheInner::default())),
        }
    }

    /// Configures the dedicated `Declined` partition capacity (floored at
    /// [`MIN_OWNER_DENY_RETENTION`] so at least 1,000 owner declines are retained).
    pub fn with_deny_capacity(mut self, deny_capacity: usize) -> Self {
        self.deny_capacity = deny_capacity.max(MIN_OWNER_DENY_RETENTION);
        self
    }

    /// Configures an optional hard maximum number of declines retained per thread before
    /// per-thread eviction drops the oldest decline from that same thread.
    pub fn with_max_denies_per_thread(mut self, max_per_thread: usize) -> Self {
        self.max_denies_per_thread = Some(max_per_thread.max(1));
        self
    }

    /// Configures the TTL for cached `Approved` callback decisions.
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Configures the dedicated retention TTL for cached `Declined` owner decisions.
    pub fn with_deny_ttl(mut self, deny_ttl: Duration) -> Self {
        self.deny_ttl = deny_ttl;
        self
    }

    /// Returns the cumulative number of `Declined` entries evicted due to capacity or
    /// per-thread fairness limits.
    pub fn deny_evictions_total(&self) -> u64 {
        self.deny_evictions_total.load(Ordering::Relaxed)
    }

    fn prune_expired(st: &mut CallbackCacheInner, now: DateTime<Utc>) {
        st.approvals_map.retain(|_, entry| entry.expires_at > now);
        st.approvals_order
            .retain(|id| st.approvals_map.contains_key(id));
        st.denies_map.retain(|_, entry| entry.expires_at > now);
        st.denies_order.retain(|id| st.denies_map.contains_key(id));
    }

    fn evict_decline_if_needed(
        &self,
        st: &mut CallbackCacheInner,
        incoming_thread: Option<&str>,
        now: DateTime<Utc>,
    ) {
        // 1. Optional hard per-thread cap: prevent a single noisy thread from consuming the pool.
        if let (Some(tid), Some(max_per_thread)) = (incoming_thread, self.max_denies_per_thread) {
            let mut thread_count = st
                .denies_map
                .values()
                .filter(|e| e.decision.thread_id.as_deref() == Some(tid))
                .count();
            while thread_count >= max_per_thread {
                let victim_pos = st.denies_order.iter().position(|id| {
                    st.denies_map
                        .get(id)
                        .and_then(|e| e.decision.thread_id.as_deref())
                        == Some(tid)
                });
                let Some(pos) = victim_pos else {
                    break;
                };
                if let Some(evicted_id) = st.denies_order.remove(pos) {
                    st.denies_map.remove(&evicted_id);
                    thread_count -= 1;
                    let total = self.deny_evictions_total.fetch_add(1, Ordering::Relaxed) + 1;
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "ts": now.to_rfc3339(),
                            "level": "warn",
                            "event": "owner_deny_evicted",
                            "reason": "per_thread_cap",
                            "approval_id": evicted_id,
                            "thread_id": tid,
                            "deny_evictions_total": total,
                        })
                    );
                }
            }
        }

        // 2. Global capacity cap: evict the oldest decline from the thread with the most
        // declines (breaking ties by oldest insertion order) so one noisy thread cannot
        // evict another thread's sole decline.
        while st.denies_order.len() >= self.deny_capacity {
            let mut counts: HashMap<Option<&str>, usize> = HashMap::new();
            for entry in st.denies_map.values() {
                *counts
                    .entry(entry.decision.thread_id.as_deref())
                    .or_insert(0) += 1;
            }
            let max_count = counts.values().copied().max().unwrap_or(0);
            let victim_pos = st.denies_order.iter().position(|id| {
                let tid = st
                    .denies_map
                    .get(id)
                    .and_then(|e| e.decision.thread_id.as_deref());
                counts.get(&tid).copied().unwrap_or(0) == max_count
            });
            let pos = victim_pos.unwrap_or(0);
            if let Some(evicted_id) = st.denies_order.remove(pos) {
                let evicted_tid = st
                    .denies_map
                    .remove(&evicted_id)
                    .and_then(|e| e.decision.thread_id);
                let total = self.deny_evictions_total.fetch_add(1, Ordering::Relaxed) + 1;
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "ts": now.to_rfc3339(),
                        "level": "warn",
                        "event": "owner_deny_evicted",
                        "reason": "global_capacity",
                        "approval_id": evicted_id,
                        "thread_id": evicted_tid,
                        "deny_evictions_total": total,
                    })
                );
            } else {
                break;
            }
        }
    }

    pub async fn insert(
        &self,
        decision: StructuredApprovalDecision,
    ) -> Result<(), CallbackCacheError> {
        self.insert_at(decision, Utc::now()).await
    }

    pub async fn insert_at(
        &self,
        decision: StructuredApprovalDecision,
        now: DateTime<Utc>,
    ) -> Result<(), CallbackCacheError> {
        if !is_valid_approval_id(&decision.approval_id) {
            return Err(CallbackCacheError::InvalidApprovalId);
        }
        let is_decline = decision.decision == DecisionStatus::Declined;
        let ttl_delta = if is_decline {
            TimeDelta::from_std(self.deny_ttl).unwrap_or_else(|_| TimeDelta::days(7))
        } else {
            TimeDelta::from_std(self.ttl).unwrap_or_else(|_| TimeDelta::minutes(30))
        };
        let expires_at = now + ttl_delta;

        let mut st = self.inner.lock().await;
        Self::prune_expired(&mut st, now);

        let id = decision.approval_id.clone();

        if let Some(existing) = st.denies_map.get(&id) {
            if !is_decline {
                return Err(CallbackCacheError::DeclineIsFinal);
            }
            if decision.decided_at < existing.decision.decided_at {
                return Err(CallbackCacheError::StaleDecision);
            }
            st.denies_map.insert(
                id,
                CachedCallbackEntry {
                    decision,
                    expires_at,
                },
            );
            return Ok(());
        }

        if let Some(existing) = st.approvals_map.get(&id) {
            if decision.decided_at < existing.decision.decided_at {
                return Err(CallbackCacheError::StaleDecision);
            }
            if is_decline {
                st.approvals_map.remove(&id);
                st.approvals_order.retain(|k| k != &id);
                let tid = decision.thread_id.clone();
                self.evict_decline_if_needed(&mut st, tid.as_deref(), now);
                st.denies_order.push_back(id.clone());
                st.denies_map.insert(
                    id,
                    CachedCallbackEntry {
                        decision,
                        expires_at,
                    },
                );
            } else {
                st.approvals_map.insert(
                    id,
                    CachedCallbackEntry {
                        decision,
                        expires_at,
                    },
                );
            }
            return Ok(());
        }

        if is_decline {
            let tid = decision.thread_id.clone();
            self.evict_decline_if_needed(&mut st, tid.as_deref(), now);
            st.denies_order.push_back(id.clone());
            st.denies_map.insert(
                id,
                CachedCallbackEntry {
                    decision,
                    expires_at,
                },
            );
        } else {
            while st.approvals_order.len() >= self.capacity {
                if let Some(oldest) = st.approvals_order.pop_front() {
                    st.approvals_map.remove(&oldest);
                }
            }
            st.approvals_order.push_back(id.clone());
            st.approvals_map.insert(
                id,
                CachedCallbackEntry {
                    decision,
                    expires_at,
                },
            );
        }
        Ok(())
    }

    pub async fn get(&self, approval_id: &str) -> Option<StructuredApprovalDecision> {
        self.get_at(approval_id, Utc::now()).await
    }

    pub async fn get_at(
        &self,
        approval_id: &str,
        now: DateTime<Utc>,
    ) -> Option<StructuredApprovalDecision> {
        if !is_valid_approval_id(approval_id) {
            return None;
        }
        let mut st = self.inner.lock().await;
        if let Some(entry) = st.denies_map.get(approval_id) {
            if entry.expires_at <= now {
                st.denies_map.remove(approval_id);
                st.denies_order.retain(|id| id != approval_id);
                return None;
            }
            return Some(entry.decision.clone());
        }
        if let Some(entry) = st.approvals_map.get(approval_id) {
            if entry.expires_at <= now {
                st.approvals_map.remove(approval_id);
                st.approvals_order.retain(|id| id != approval_id);
                return None;
            }
            return Some(entry.decision.clone());
        }
        None
    }

    pub async fn list_lineage_decisions_at(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Vec<StructuredApprovalDecision> {
        self.list_lineage_decisions_filtered_at(lineage, since, now, false)
            .await
    }

    /// Hot-path query returning only `Declined` decisions matching `lineage` since `since`.
    ///
    /// Scans only the dedicated `Declined` partition without inspecting unrelated approved cards.
    pub async fn list_lineage_denies_at(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Vec<StructuredApprovalDecision> {
        self.list_lineage_decisions_filtered_at(lineage, since, now, true)
            .await
    }

    pub async fn list_lineage_decisions_filtered_at(
        &self,
        lineage: &[String],
        since: DateTime<Utc>,
        now: DateTime<Utc>,
        deny_only: bool,
    ) -> Vec<StructuredApprovalDecision> {
        if lineage.is_empty() {
            return Vec::new();
        }
        let mut st = self.inner.lock().await;
        Self::prune_expired(&mut st, now);
        let matches_lineage = |entry: &&CachedCallbackEntry| {
            entry.decision.decided_at > since
                && entry
                    .decision
                    .thread_id
                    .as_ref()
                    .is_none_or(|tid| lineage.iter().any(|t| t == tid))
        };
        let mut out: Vec<StructuredApprovalDecision> = st
            .denies_map
            .values()
            .filter(matches_lineage)
            .map(|entry| entry.decision.clone())
            .collect();
        if !deny_only {
            out.extend(
                st.approvals_map
                    .values()
                    .filter(matches_lineage)
                    .map(|entry| entry.decision.clone()),
            );
        }
        out
    }

    pub async fn len(&self) -> usize {
        let st = self.inner.lock().await;
        st.approvals_map.len() + st.denies_map.len()
    }

    pub async fn deny_len(&self) -> usize {
        self.inner.lock().await.denies_map.len()
    }

    pub async fn is_empty(&self) -> bool {
        let st = self.inner.lock().await;
        st.approvals_map.is_empty() && st.denies_map.is_empty()
    }
}

/// Computes a deterministic replay-tracking digest over `(timestamp, signature, raw_body)`.
pub fn callback_replay_key(timestamp: &str, signature: &str, raw_body: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(timestamp.trim().as_bytes());
    h.update(b"\n");
    h.update(signature.trim().as_bytes());
    h.update(b"\n");
    h.update(raw_body);
    hex::encode(h.finalize())
}

/// Bounded in-memory replay cache tracking signed approval callbacks across the skew window.
#[derive(Debug, Clone)]
pub struct CallbackReplayCache {
    capacity: usize,
    inner: Arc<Mutex<CallbackReplayInner>>,
}

#[derive(Debug, Default)]
struct CallbackReplayInner {
    seen: HashMap<String, DateTime<Utc>>,
    order: VecDeque<String>,
}

impl Default for CallbackReplayCache {
    fn default() -> Self {
        Self::new(DEFAULT_CALLBACK_REPLAY_CAPACITY)
    }
}

impl CallbackReplayCache {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Arc::new(Mutex::new(CallbackReplayInner::default())),
        }
    }

    /// Returns `true` if `key` has not been seen before and records it until `expires_at`;
    /// returns `false` if `key` is a replay of a previously accepted callback.
    pub async fn check_and_record(
        &self,
        key: String,
        expires_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> bool {
        let mut guard = self.inner.lock().await;
        let st = &mut *guard;
        st.seen.retain(|_, exp| *exp > now);
        st.order.retain(|k| st.seen.contains_key(k));
        if st.seen.contains_key(&key) {
            return false;
        }
        while st.order.len() >= self.capacity {
            if let Some(oldest) = st.order.pop_front() {
                st.seen.remove(&oldest);
            }
        }
        st.order.push_back(key.clone());
        st.seen.insert(key, expires_at);
        true
    }
}

/// Snapshot of a structured approval request persisted at submission time.
#[derive(Debug, Clone)]
pub struct SubmittedRequestRecord {
    pub approval_id: String,
    pub request_hash: String,
    pub expires_at: DateTime<Utc>,
    pub action: ApprovalActionKind,
    pub thread_id: String,
    pub settled: bool,
    pub request: StructuredApprovalRequest,
}

/// Bounded in-memory store of broker/host-submitted structured approval requests.
///
/// Used to enforce original `request_hash` and `expires_at`, prevent callers from minting
/// arbitrary `approvalId` values, and scope lineage declines by action.
#[derive(Debug, Clone)]
pub struct SubmittedRequestStore {
    capacity: usize,
    retention: Duration,
    inner: Arc<Mutex<SubmittedRequestInner>>,
    submission_locks: Arc<std::sync::Mutex<HashMap<String, std::sync::Weak<Mutex<()>>>>>,
}

#[derive(Debug, Default)]
struct SubmittedRequestInner {
    map: HashMap<String, SubmittedRequestRecord>,
    order: VecDeque<String>,
}

impl Default for SubmittedRequestStore {
    fn default() -> Self {
        Self::new(DEFAULT_SUBMITTED_REQUEST_CAPACITY)
    }
}

impl SubmittedRequestStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            retention: DEFAULT_SUBMITTED_REQUEST_RETENTION,
            inner: Arc::new(Mutex::new(SubmittedRequestInner::default())),
            submission_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
        }
    }

    /// Returns a per-`(action, request_hash)` async mutex to serialize concurrent
    /// approval submissions for identical requests so only one card is created.
    pub fn submission_lock(
        &self,
        action: &ApprovalActionKind,
        request_hash: &str,
    ) -> Arc<Mutex<()>> {
        let key = format!("{action:?}:{request_hash}");
        let mut locks = self
            .submission_locks
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if locks.len() > 256 {
            locks.retain(|_, w| w.strong_count() > 0);
        }
        if let Some(existing) = locks.get(&key).and_then(std::sync::Weak::upgrade) {
            return existing;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(key, Arc::downgrade(&lock));
        lock
    }

    fn prune_stale(st: &mut SubmittedRequestInner, now: DateTime<Utc>, retention: Duration) {
        let keep = TimeDelta::from_std(retention).unwrap_or_else(|_| TimeDelta::hours(24));
        st.map.retain(|_, rec| rec.expires_at + keep > now);
        st.order.retain(|id| st.map.contains_key(id));
    }

    pub async fn record(&self, req: StructuredApprovalRequest, now: DateTime<Utc>) {
        if !is_valid_approval_id(&req.approval_id) {
            return;
        }
        let rec = SubmittedRequestRecord {
            approval_id: req.approval_id.clone(),
            request_hash: req.request_hash.clone(),
            expires_at: req.expires_at,
            action: req.action.clone(),
            thread_id: req.subject.thread.clone(),
            settled: false,
            request: req,
        };
        let mut st = self.inner.lock().await;
        Self::prune_stale(&mut st, now, self.retention);
        let id = rec.approval_id.clone();
        if let Some(existing) = st.map.get_mut(&id) {
            *existing = rec;
            return;
        }
        while st.order.len() >= self.capacity {
            if let Some(oldest) = st.order.pop_front() {
                st.map.remove(&oldest);
            }
        }
        st.order.push_back(id.clone());
        st.map.insert(id, rec);
    }

    pub async fn get(&self, approval_id: &str) -> Option<SubmittedRequestRecord> {
        if !is_valid_approval_id(approval_id) {
            return None;
        }
        self.inner.lock().await.map.get(approval_id).cloned()
    }

    pub async fn find_active_by_hash(
        &self,
        action: &ApprovalActionKind,
        request_hash: &str,
        now: DateTime<Utc>,
    ) -> Option<SubmittedRequestRecord> {
        let mut st = self.inner.lock().await;
        Self::prune_stale(&mut st, now, self.retention);
        st.map
            .values()
            .find(|rec| {
                !rec.settled
                    && rec.action == *action
                    && rec.request_hash == request_hash
                    && rec.expires_at > now
            })
            .cloned()
    }

    pub async fn mark_settled(&self, approval_id: &str) {
        if !is_valid_approval_id(approval_id) {
            return;
        }
        if let Some(rec) = self.inner.lock().await.map.get_mut(approval_id) {
            rec.settled = true;
        }
    }

    pub async fn action_for(&self, approval_id: &str) -> Option<ApprovalActionKind> {
        if !is_valid_approval_id(approval_id) {
            return None;
        }
        self.inner
            .lock()
            .await
            .map
            .get(approval_id)
            .map(|r| r.action.clone())
    }
}

/// Computes RFC 2104 HMAC-SHA256(key, msg).
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&out);
    result
}

/// Formats `X-Approval-Signature` (`sha256=<hex>`) over `timestamp + "." + raw_body`.
pub fn compute_callback_signature(secret: &[u8], timestamp: &str, raw_body: &[u8]) -> String {
    let mut payload = Vec::with_capacity(timestamp.len() + 1 + raw_body.len());
    payload.extend_from_slice(timestamp.as_bytes());
    payload.push(b'.');
    payload.extend_from_slice(raw_body);
    let mac = hmac_sha256(secret, &payload);
    format!("sha256={}", hex::encode(mac))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Verifies `X-Approval-Timestamp` (RFC3339, within `+-max_skew`) and constant-time
/// HMAC-SHA256 `X-Approval-Signature: sha256=<hex>` over `timestamp + "." + raw_body`.
pub fn verify_callback_signature(
    secret: &[u8],
    timestamp: &str,
    signature: &str,
    raw_body: &[u8],
    now: DateTime<Utc>,
    max_skew: Duration,
) -> Result<(), String> {
    if secret.is_empty() {
        return Err("empty callback HMAC secret".to_string());
    }
    let ts_trimmed = timestamp.trim();
    let parsed_ts = DateTime::parse_from_rfc3339(ts_trimmed)
        .map_err(|e| format!("invalid X-Approval-Timestamp: {e}"))?
        .with_timezone(&Utc);
    let skew = TimeDelta::from_std(max_skew).unwrap_or_else(|_| TimeDelta::minutes(5));
    let diff = now.signed_duration_since(parsed_ts);
    if diff > skew || diff < -skew {
        return Err(format!(
            "X-Approval-Timestamp {ts_trimmed} outside allowed +-{}s skew",
            max_skew.as_secs()
        ));
    }

    let provided_hex = signature
        .trim()
        .strip_prefix("sha256=")
        .ok_or_else(|| "X-Approval-Signature must start with sha256=".to_string())?;
    let provided_bytes = hex::decode(provided_hex)
        .map_err(|_| "X-Approval-Signature contains invalid hex".to_string())?;

    let mut payload = Vec::with_capacity(ts_trimmed.len() + 1 + raw_body.len());
    payload.extend_from_slice(ts_trimmed.as_bytes());
    payload.push(b'.');
    payload.extend_from_slice(raw_body);
    let expected = hmac_sha256(secret, &payload);

    if !constant_time_eq(&provided_bytes, &expected) {
        return Err("X-Approval-Signature mismatch".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_resource_core::approval_contract::{
        APPROVAL_CONTRACT_VERSION, ApprovalActionKind, ApprovalGrantScope, ApprovalSubject,
        ApprovedParameters, DecisionActorKind, DecisionStatus,
    };
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn hmac_sha256_matches_rfc4231_test_vector_1() {
        // RFC 4231 Test Case 1: Key = 20 bytes of 0x0b, Data = "Hi There"
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex::encode(mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn verify_callback_signature_enforces_hmac_and_skew() {
        let now = Utc::now();
        let ts = now.to_rfc3339();
        let body = br#"{"approval_id":"appr-1"}"#;
        let secret = b"super-secret-key";
        let sig = compute_callback_signature(secret, &ts, body);

        assert!(
            verify_callback_signature(secret, &ts, &sig, body, now, DEFAULT_CALLBACK_MAX_SKEW)
                .is_ok()
        );

        // Wrong secret fails.
        assert!(
            verify_callback_signature(
                b"other-secret",
                &ts,
                &sig,
                body,
                now,
                DEFAULT_CALLBACK_MAX_SKEW
            )
            .is_err()
        );

        // Tampered body fails.
        assert!(
            verify_callback_signature(
                secret,
                &ts,
                &sig,
                br#"{"approval_id":"appr-2"}"#,
                now,
                DEFAULT_CALLBACK_MAX_SKEW
            )
            .is_err()
        );

        // Stale timestamp (>5m) fails.
        let stale_ts = (now - TimeDelta::minutes(6)).to_rfc3339();
        let stale_sig = compute_callback_signature(secret, &stale_ts, body);
        assert!(
            verify_callback_signature(
                secret,
                &stale_ts,
                &stale_sig,
                body,
                now,
                DEFAULT_CALLBACK_MAX_SKEW
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn callback_cache_evicts_oldest_when_full() {
        let cache = CallbackDecisionCache::new(2);
        let now = Utc::now();
        let mk = |id: &str| StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: id.to_string(),
            request_hash: "h".to_string(),
            decision: DecisionStatus::Approved,
            decided_by: "owner".to_string(),
            actor_kind: DecisionActorKind::Owner,
            decided_at: now,
            settled: true,
            granted: ApprovedParameters::default(),
            reason: None,
            action: None,
            thread_id: None,
        };
        cache.insert(mk("a")).await.unwrap();
        cache.insert(mk("b")).await.unwrap();
        cache.insert(mk("c")).await.unwrap();
        assert_eq!(cache.len().await, 2);
        assert!(cache.get("a").await.is_none());
        assert!(cache.get("b").await.is_some());
        assert!(cache.get("c").await.is_some());
    }

    #[tokio::test]
    async fn callback_cache_rejects_stale_updates_makes_declines_final_and_expires() {
        let cache = CallbackDecisionCache::new(16)
            .with_ttl(Duration::from_secs(60))
            .with_deny_ttl(Duration::from_secs(60));
        let now = Utc::now();
        let mk = |status: DecisionStatus, at: DateTime<Utc>| StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-mono-1".to_string(),
            request_hash: "h".to_string(),
            decision: status,
            decided_by: "owner".to_string(),
            actor_kind: DecisionActorKind::Owner,
            decided_at: at,
            settled: true,
            granted: ApprovedParameters::default(),
            reason: None,
            action: None,
            thread_id: None,
        };

        // Insert approved at t0.
        cache
            .insert_at(mk(DecisionStatus::Approved, now), now)
            .await
            .unwrap();
        // Older timestamp is rejected.
        assert_eq!(
            cache
                .insert_at(
                    mk(DecisionStatus::Approved, now - TimeDelta::seconds(5)),
                    now
                )
                .await,
            Err(CallbackCacheError::StaleDecision)
        );
        // Newer decline supersedes approval.
        cache
            .insert_at(
                mk(DecisionStatus::Declined, now + TimeDelta::seconds(5)),
                now + TimeDelta::seconds(5),
            )
            .await
            .unwrap();
        // Approval cannot overwrite a decline, even with a newer timestamp.
        assert_eq!(
            cache
                .insert_at(
                    mk(DecisionStatus::Approved, now + TimeDelta::seconds(10)),
                    now + TimeDelta::seconds(10),
                )
                .await,
            Err(CallbackCacheError::DeclineIsFinal)
        );
        // Entry expires after TTL.
        assert!(
            cache
                .get_at("appr-mono-1", now + TimeDelta::seconds(120))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn callback_replay_cache_rejects_duplicate_within_skew_window() {
        let replay = CallbackReplayCache::new(16);
        let now = Utc::now();
        let key = callback_replay_key(&now.to_rfc3339(), "sha256=abc", b"{}");
        let exp = now + TimeDelta::minutes(5);
        assert!(replay.check_and_record(key.clone(), exp, now).await);
        assert!(
            !replay
                .check_and_record(key.clone(), exp, now + TimeDelta::seconds(10))
                .await
        );
        // After expiry, pruned.
        assert!(
            replay
                .check_and_record(
                    key,
                    exp + TimeDelta::minutes(10),
                    now + TimeDelta::minutes(6)
                )
                .await
        );
    }

    #[tokio::test]
    async fn http_backend_enforces_https_empty_token_and_approval_id_validation() {
        // Non-loopback HTTP rejected by default.
        assert!(HttpApprovalBackend::new("http://approvals.example.test", None).is_err());
        // Explicit opt-in allows non-loopback HTTP.
        assert!(
            HttpApprovalBackend::new_with_options("http://approvals.example.test", None, true)
                .is_ok()
        );
        // HTTPS allowed.
        assert!(HttpApprovalBackend::new("https://approvals.example.test", None).is_ok());
        // Loopback HTTP allowed.
        assert!(HttpApprovalBackend::new("http://127.0.0.1:8080", None).is_ok());
        assert!(HttpApprovalBackend::new("http://localhost:8080", None).is_ok());
        assert!(HttpApprovalBackend::new("http://[::1]:8080", None).is_ok());

        // Empty token file rejected on call.
        let dir = tempfile::tempdir().unwrap();
        let empty_tok = dir.path().join("empty-token");
        std::fs::write(&empty_tok, "   \n").unwrap();
        let backend = HttpApprovalBackend::new("http://127.0.0.1:1", Some(empty_tok)).unwrap();
        let err = backend.get_decision("appr-1").await.unwrap_err();
        assert!(err.to_string().contains("empty"));

        // Invalid approval_id rejected before URL interpolation.
        let bad_id_err = backend.get_decision("../escape").await.unwrap_err();
        assert!(matches!(
            bad_id_err,
            ApprovalBackendError::InvalidResponse(_)
        ));
    }

    #[tokio::test]
    async fn http_approval_backend_round_trip_and_security_controls() {
        #[derive(Clone)]
        struct MockState {
            expected_token: Arc<Mutex<String>>,
            decisions: Arc<Mutex<HashMap<String, StructuredApprovalDecision>>>,
            cancelled: Arc<Mutex<Vec<(String, String)>>>,
        }

        let state = MockState {
            expected_token: Arc::new(Mutex::new("tok-v1".to_string())),
            decisions: Arc::new(Mutex::new(HashMap::new())),
            cancelled: Arc::new(Mutex::new(Vec::new())),
        };

        let app = Router::new()
            .route(
                "/v1/approvals/requests",
                post(
                    |State(st): State<MockState>,
                     headers: HeaderMap,
                     Json(req): Json<StructuredApprovalRequest>| async move {
                        let expected = format!("Bearer {}", st.expected_token.lock().await);
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != expected {
                            return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                        }
                        (
                            StatusCode::CREATED,
                            Json(serde_json::json!({
                                "approval_id": req.approval_id,
                                "external_id": "ext-123",
                                "card_url": format!("https://approvals.example.test/cards/{}", req.approval_id),
                            })),
                        )
                    },
                ),
            )
            .route(
                "/v1/approvals/requests/{id}/decision",
                get(
                    |State(st): State<MockState>, axum::extract::Path(id): axum::extract::Path<String>| async move {
                        if let Some(dec) = st.decisions.lock().await.get(&id).cloned() {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "status": "decided",
                                    "decision": dec,
                                })),
                            )
                        } else {
                            (
                                StatusCode::OK,
                                Json(serde_json::json!({ "status": "pending" })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/v1/approvals/decisions/{id}",
                get(
                    |State(st): State<MockState>, axum::extract::Path(id): axum::extract::Path<String>| async move {
                        if let Some(dec) = st.decisions.lock().await.get(&id).cloned() {
                            (StatusCode::OK, Json(serde_json::to_value(dec).unwrap()))
                        } else {
                            (StatusCode::NOT_FOUND, Json(serde_json::json!({})))
                        }
                    },
                ),
            )
            .route(
                "/v1/approvals/lineage",
                get(|State(st): State<MockState>| async move {
                    let list: Vec<_> = st.decisions.lock().await.values().cloned().collect();
                    (StatusCode::OK, Json(serde_json::json!({ "decisions": list })))
                }),
            )
            .route(
                "/v1/approvals/requests/{id}/cancel",
                post(
                    |State(st): State<MockState>,
                     axum::extract::Path(id): axum::extract::Path<String>,
                     Json(body): Json<serde_json::Value>| async move {
                        let reason = body["reason"].as_str().unwrap_or("").to_string();
                        st.cancelled.lock().await.push((id, reason));
                        (StatusCode::OK, Json(serde_json::json!({ "ok": true })))
                    },
                ),
            )
            .route(
                "/v1/approvals/decisions/redirect-me",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(axum::http::header::LOCATION, "http://127.0.0.1:1/")],
                    )
                }),
            )
            .route(
                "/v1/approvals/decisions/oversized",
                get(|| async { "x".repeat(300 << 10) }),
            )
            .with_state(state.clone());

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("token");
        std::fs::write(&tok_path, "tok-v1\n").unwrap();

        let backend = HttpApprovalBackend::new(format!("http://{addr}"), Some(tok_path.clone()))
            .expect("http backend");

        let now = Utc::now();
        let req = StructuredApprovalRequest {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-http-1".to_string(),
            request_hash: String::new(),
            action: ApprovalActionKind::SshLease,
            grant_scope: ApprovalGrantScope::OneShot,
            title: "SSH".to_string(),
            summary: "SSH on node-a".to_string(),
            reason: "debug".to_string(),
            expires_at: now + TimeDelta::minutes(10),
            subject: ApprovalSubject {
                node: "node-a".to_string(),
                ..Default::default()
            },
            target: serde_json::json!({"nodes": ["node-a"]}),
            controls: vec![],
        }
        .with_computed_hash();

        let receipt = backend.submit(&req).await.unwrap();
        assert_eq!(receipt.approval_id, "appr-http-1");
        assert_eq!(receipt.external_id, "ext-123");
        assert_eq!(
            receipt.card_url.as_deref(),
            Some("https://approvals.example.test/cards/appr-http-1")
        );

        // Rotate token on disk and verify next submit picks it up without restart.
        *state.expected_token.lock().await = "tok-v2".to_string();
        std::fs::write(&tok_path, "tok-v2\n").unwrap();
        assert!(backend.submit(&req).await.is_ok());

        // Pending decision returns None.
        assert!(backend.get_decision("appr-http-1").await.unwrap().is_none());

        // Insert decision and read via get_decision, get_decision_by_id, and list_lineage_decisions.
        let dec = StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-http-1".to_string(),
            request_hash: req.request_hash.clone(),
            decision: DecisionStatus::Approved,
            decided_by: "owner-1".to_string(),
            actor_kind: DecisionActorKind::Owner,
            decided_at: now,
            settled: true,
            granted: ApprovedParameters {
                duration_seconds: Some(900),
                ..Default::default()
            },
            reason: None,
            action: None,
            thread_id: None,
        };
        state
            .decisions
            .lock()
            .await
            .insert("appr-http-1".to_string(), dec.clone());

        assert_eq!(
            backend.get_decision("appr-http-1").await.unwrap(),
            Some(dec.clone())
        );
        assert_eq!(
            backend.get_decision_by_id("appr-http-1").await.unwrap(),
            Some(dec.clone())
        );

        let all_lineage = backend
            .list_lineage_decisions(&["thread-1".to_string()], now - TimeDelta::minutes(5))
            .await
            .unwrap();
        assert_eq!(all_lineage.len(), 1);

        // deny_only=true filters out approved cards.
        let denies_only = backend
            .list_lineage_decisions_filtered(
                &["thread-1".to_string()],
                now - TimeDelta::minutes(5),
                true,
            )
            .await
            .unwrap();
        assert!(denies_only.is_empty());

        // Add a Declined decision and verify deny_only=true returns it.
        let deny_dec = StructuredApprovalDecision {
            approval_id: "appr-http-deny-1".to_string(),
            decision: DecisionStatus::Declined,
            ..dec.clone()
        };
        state
            .decisions
            .lock()
            .await
            .insert("appr-http-deny-1".to_string(), deny_dec.clone());
        let denies_after = backend
            .list_lineage_decisions_filtered(
                &["thread-1".to_string()],
                now - TimeDelta::minutes(5),
                true,
            )
            .await
            .unwrap();
        assert_eq!(denies_after, vec![deny_dec]);

        let lin = backend
            .list_lineage_decisions(&["t1".to_string()], now - TimeDelta::minutes(5))
            .await
            .unwrap();
        assert_eq!(lin.len(), 2);

        // Cancel works.
        backend.cancel("appr-http-1", "superseded").await.unwrap();
        assert_eq!(state.cancelled.lock().await.len(), 1);

        // Redirect is NOT followed (fails as non-2xx Rejected 302).
        let redir_err = backend.get_decision_by_id("redirect-me").await.unwrap_err();
        assert!(matches!(
            redir_err,
            ApprovalBackendError::Rejected { status: 302, .. }
        ));

        // Oversized response (>256 KiB) is rejected.
        let big_err = backend.get_decision_by_id("oversized").await.unwrap_err();
        assert!(matches!(
            big_err,
            ApprovalBackendError::ResponseTooLarge { .. }
        ));
    }

    #[tokio::test]
    async fn callback_cache_retains_at_least_1000_owner_declines_under_approval_flood() {
        let now = Utc::now();
        // Even if caller passes a small approval capacity, deny retention is floored at 1,000.
        let cache = CallbackDecisionCache::new(64);
        assert!(cache.deny_capacity >= MIN_OWNER_DENY_RETENTION);

        for i in 0..1_000usize {
            let dec = StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: format!("appr-deny-{i:04}"),
                request_hash: format!("sha256:{i:064x}"),
                decision: DecisionStatus::Declined,
                decided_by: "owner-1".to_string(),
                actor_kind: DecisionActorKind::Owner,
                decided_at: now + TimeDelta::milliseconds(i as i64),
                settled: true,
                granted: ApprovedParameters::default(),
                reason: Some("no".to_string()),
                action: Some(ApprovalActionKind::PodRaise),
                thread_id: Some("thread-1".to_string()),
            };
            cache.insert_at(dec, now).await.unwrap();
        }
        assert_eq!(cache.deny_len().await, 1_000);

        // Flood with 3,000 approved decisions; non-deny entries evict first and never evict declines.
        for i in 0..3_000usize {
            let dec = StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: format!("appr-ok-{i:04}"),
                request_hash: format!("sha256:a{i:063x}"),
                decision: DecisionStatus::Approved,
                decided_by: "owner-1".to_string(),
                actor_kind: DecisionActorKind::Owner,
                decided_at: now + TimeDelta::milliseconds(10_000 + i as i64),
                settled: true,
                granted: ApprovedParameters::default(),
                reason: None,
                action: Some(ApprovalActionKind::PodRaise),
                thread_id: Some("thread-1".to_string()),
            };
            cache.insert_at(dec, now).await.unwrap();
        }

        assert_eq!(
            cache.deny_len().await,
            1_000,
            "all 1,000 owner declines must survive approval flood"
        );
        assert!(cache.get_at("appr-deny-0000", now).await.is_some());
        assert!(cache.get_at("appr-deny-0999", now).await.is_some());

        // deny_only query returns only declines and never scans/returns approved cards.
        let denies = cache
            .list_lineage_denies_at(&["thread-1".to_string()], now - TimeDelta::seconds(1), now)
            .await;
        assert_eq!(denies.len(), 1_000);
        assert!(
            denies
                .iter()
                .all(|d| d.decision == DecisionStatus::Declined)
        );
        let filtered = cache
            .list_lineage_decisions_filtered_at(
                &["thread-1".to_string()],
                now - TimeDelta::seconds(1),
                now,
                true,
            )
            .await;
        assert_eq!(filtered.len(), 1_000);
    }

    #[tokio::test]
    async fn http_approval_backend_self_test_checks_healthz_and_token() {
        let healthy = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let h = healthy.clone();
        let app = Router::new().route(
            "/healthz",
            get(move || {
                let h = h.clone();
                async move {
                    if h.load(std::sync::atomic::Ordering::SeqCst) {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        );
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let tok_path = dir.path().join("token");
        std::fs::write(&tok_path, "secret-token\n").unwrap();

        let backend = HttpApprovalBackend::new(format!("http://{addr}"), Some(tok_path.clone()))
            .expect("http backend");
        assert!(backend.self_test().await.is_ok());

        healthy.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(backend.self_test().await.is_err());

        healthy.store(true, std::sync::atomic::Ordering::SeqCst);
        std::fs::remove_file(&tok_path).unwrap();
        assert!(backend.self_test().await.is_err());
    }

    #[tokio::test]
    async fn http_approval_backend_self_test_falls_back_to_lineage_on_healthz_404() {
        let app = Router::new().route(
            "/v1/approvals/lineage",
            get(|| async { axum::Json(serde_json::json!({ "decisions": [] })) }),
        );
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let backend = HttpApprovalBackend::new(format!("http://{addr}"), None).unwrap();
        assert!(
            backend.self_test().await.is_ok(),
            "404 on /healthz must fall back to documented /v1/approvals/lineage route"
        );
    }

    #[tokio::test]
    async fn callback_cache_declines_survive_past_30m_while_approvals_expire() {
        let cache = CallbackDecisionCache::default();
        let t0 = Utc::now();

        let decline = StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-decline-7d".to_string(),
            request_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000001"
                .to_string(),
            decision: DecisionStatus::Declined,
            decided_by: "owner-1".to_string(),
            actor_kind: DecisionActorKind::Owner,
            decided_at: t0,
            settled: true,
            granted: ApprovedParameters::default(),
            reason: Some("revoked".to_string()),
            action: Some(ApprovalActionKind::PodRaise),
            thread_id: Some("thread-victim".to_string()),
        };
        let approval = StructuredApprovalDecision {
            approval_id: "appr-allow-30m".to_string(),
            decision: DecisionStatus::Approved,
            ..decline.clone()
        };
        cache.insert_at(decline, t0).await.unwrap();
        cache.insert_at(approval, t0).await.unwrap();

        let t_31m = t0 + TimeDelta::minutes(31);
        assert!(
            cache.get_at("appr-allow-30m", t_31m).await.is_none(),
            "Approved entry should expire after 30m"
        );
        assert!(
            cache.get_at("appr-decline-7d", t_31m).await.is_some(),
            "Declined entry must survive past 30m"
        );

        let t_6d = t0 + TimeDelta::days(6);
        assert!(
            cache.get_at("appr-decline-7d", t_6d).await.is_some(),
            "Declined entry must survive across 7-day grant window"
        );
        let t_8d = t0 + TimeDelta::days(8);
        assert!(
            cache.get_at("appr-decline-7d", t_8d).await.is_none(),
            "Declined entry should expire after 7d deny TTL"
        );
    }

    #[tokio::test]
    async fn callback_cache_cross_thread_fairness_protects_victim_decline() {
        let cache = CallbackDecisionCache::default();
        let now = Utc::now();

        let victim = StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-victim-deny".to_string(),
            request_hash: "sha256:0000000000000000000000000000000000000000000000000000000000000002"
                .to_string(),
            decision: DecisionStatus::Declined,
            decided_by: "owner-1".to_string(),
            actor_kind: DecisionActorKind::Owner,
            decided_at: now,
            settled: true,
            granted: ApprovedParameters::default(),
            reason: None,
            action: Some(ApprovalActionKind::PodRaise),
            thread_id: Some("thread-victim".to_string()),
        };
        cache.insert_at(victim, now).await.unwrap();

        // Flood with 1,200 declines from a noisy sibling thread.
        for i in 0..1_200usize {
            let noisy = StructuredApprovalDecision {
                schema_version: APPROVAL_CONTRACT_VERSION,
                approval_id: format!("appr-noisy-{i:04}"),
                request_hash: format!("sha256:b{i:063x}"),
                decision: DecisionStatus::Declined,
                decided_by: "owner-1".to_string(),
                actor_kind: DecisionActorKind::Owner,
                decided_at: now + TimeDelta::milliseconds(i as i64 + 1),
                settled: true,
                granted: ApprovedParameters::default(),
                reason: None,
                action: Some(ApprovalActionKind::PodRaise),
                thread_id: Some("thread-noisy".to_string()),
            };
            cache.insert_at(noisy, now).await.unwrap();
        }

        assert!(
            cache.get_at("appr-victim-deny", now).await.is_some(),
            "noisy sibling thread must never evict victim thread's decline"
        );
        assert!(
            cache.deny_evictions_total() > 0,
            "eviction counter must increment when declines are evicted"
        );
    }

    #[tokio::test]
    async fn http_approval_backend_self_test_redacts_credentials_and_query_in_error() {
        let dead_ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_ln.local_addr().unwrap();
        drop(dead_ln);

        // Percent-encoded slash in userinfo passes URL parsing and must be redacted on connect error.
        let backend = HttpApprovalBackend::new_with_options(
            format!("http://svc:hunter%2F2@{dead_addr}/api"),
            None,
            true,
        )
        .unwrap();
        let err = backend.self_test().await.unwrap_err().to_string();
        assert!(!err.contains("hunter"), "secret leaked in error: {err}");
        assert!(err.contains("<redacted>@"), "expected redaction in: {err}");

        // Raw slash in userinfo fails URL parsing and must not leak credentials.
        let bad = HttpApprovalBackend::new_with_options(
            format!("http://svc:hunter/2@{dead_addr}/api"),
            None,
            true,
        );
        let bad_err = bad.unwrap_err().to_string();
        assert!(
            !bad_err.contains("hunter/2"),
            "secret leaked in parse error: {bad_err}"
        );

        // Query string in base URL must not leak via reqwest error formatting.
        let query_backend = HttpApprovalBackend::new_with_options(
            format!("http://svc:hunter2@{dead_addr}/api?token=SECRETQ"),
            None,
            true,
        )
        .unwrap();
        let st_err = query_backend.self_test().await.unwrap_err().to_string();
        assert!(
            !st_err.contains("hunter2"),
            "password leaked in self_test: {st_err}"
        );
        assert!(
            !st_err.contains("SECRETQ"),
            "query leaked in self_test: {st_err}"
        );
        assert!(
            st_err.contains("<redacted>@"),
            "expected userinfo redaction: {st_err}"
        );
        assert!(
            st_err.contains("?<redacted>"),
            "expected query redaction: {st_err}"
        );

        // `cancel` and `submit` must also redact credentials and query strings.
        let cancel_err = query_backend
            .cancel("appr-redact-1", "test")
            .await
            .unwrap_err()
            .to_string();
        assert!(
            !cancel_err.contains("hunter2"),
            "password leaked in cancel: {cancel_err}"
        );
        assert!(
            !cancel_err.contains("SECRETQ"),
            "query leaked in cancel: {cancel_err}"
        );
        assert!(
            cancel_err.contains("<redacted>@"),
            "expected redaction in cancel: {cancel_err}"
        );

        let req = StructuredApprovalRequest {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-redact-2".to_string(),
            request_hash: String::new(),
            action: ApprovalActionKind::PodRaise,
            grant_scope: ApprovalGrantScope::OneShot,
            title: "Pod raise".to_string(),
            summary: "Raise pod".to_string(),
            reason: "test".to_string(),
            expires_at: Utc::now() + TimeDelta::minutes(5),
            subject: ApprovalSubject {
                node: "node-1".to_string(),
                ..Default::default()
            },
            target: serde_json::json!({}),
            controls: vec![],
        }
        .with_computed_hash();
        let submit_err = query_backend.submit(&req).await.unwrap_err().to_string();
        assert!(
            !submit_err.contains("hunter2"),
            "password leaked in submit: {submit_err}"
        );
        assert!(
            !submit_err.contains("SECRETQ"),
            "query leaked in submit: {submit_err}"
        );
        assert!(
            submit_err.contains("<redacted>@"),
            "expected redaction in submit: {submit_err}"
        );
    }
}

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use agent_resource_core::approval_contract::{
    StructuredApprovalDecision, StructuredApprovalRequest,
};

/// Maximum response body size accepted from an external HTTP approval backend (256 KiB).
pub const MAX_APPROVAL_RESPONSE_BYTES: usize = 256 << 10;
/// Default connect timeout for `HttpApprovalBackend`.
pub const DEFAULT_BACKEND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default request timeout for `HttpApprovalBackend`.
pub const DEFAULT_BACKEND_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum allowed clock skew for inbound callback timestamps (+-5 minutes).
pub const DEFAULT_CALLBACK_MAX_SKEW: Duration = Duration::from_secs(5 * 60);
/// Default maximum number of cached callback decisions in `CallbackDecisionCache`.
pub const DEFAULT_CALLBACK_CACHE_CAPACITY: usize = 2048;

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

    pub async fn record_decision(&self, decision: StructuredApprovalDecision) {
        let mut st = self.inner.lock().await;
        if let Some(req) = st.requests.get(&decision.approval_id).cloned()
            && !req.subject.thread.trim().is_empty()
        {
            st.lineage_decisions
                .entry(req.subject.thread)
                .or_default()
                .push(decision.clone());
        }
        st.decisions.insert(decision.approval_id.clone(), decision);
    }

    pub async fn record_lineage_decision(
        &self,
        thread: impl Into<String>,
        decision: StructuredApprovalDecision,
    ) {
        let mut st = self.inner.lock().await;
        st.decisions
            .insert(decision.approval_id.clone(), decision.clone());
        st.lineage_decisions
            .entry(thread.into())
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
        let st = self.inner.lock().await;
        let mut out = Vec::new();
        for thread in lineage {
            if let Some(list) = st.lineage_decisions.get(thread) {
                for dec in list {
                    if dec.decided_at >= since {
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

impl HttpApprovalBackend {
    pub fn new(
        base_url: impl Into<String>,
        token_file: Option<PathBuf>,
    ) -> Result<Self, ApprovalBackendError> {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_string();
        if trimmed.is_empty() {
            return Err(ApprovalBackendError::Unconfigured(
                "empty APPROVAL_BACKEND_URL".to_string(),
            ));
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
                ApprovalBackendError::Http(format!(
                    "read approval backend token {}: {e}",
                    path.display()
                ))
            })?;
            let trimmed = raw.trim().to_string();
            return Ok((!trimmed.is_empty()).then_some(trimmed));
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
        let url = format!("{}/v1/approvals/requests", self.base_url);
        let builder = self.apply_auth(self.http.post(&url).json(req)).await?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApprovalBackendError::Http(format!("POST {url}: {e}")))?;
        let status = resp.status();
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        serde_json::from_slice::<SubmissionReceipt>(&bytes)
            .map_err(|e| ApprovalBackendError::InvalidResponse(format!("decode receipt: {e}")))
    }

    async fn cancel(&self, approval_id: &str, reason: &str) -> Result<(), ApprovalBackendError> {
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
        let resp = builder
            .send()
            .await
            .map_err(|e| ApprovalBackendError::Http(format!("POST {url}: {e}")))?;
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
        let url = format!(
            "{}/v1/approvals/requests/{}/decision",
            self.base_url,
            encode_path_segment(approval_id)
        );
        let builder = self.apply_auth(self.http.get(&url)).await?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApprovalBackendError::Http(format!("GET {url}: {e}")))?;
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
        let url = format!(
            "{}/v1/approvals/decisions/{}",
            self.base_url,
            encode_path_segment(approval_id)
        );
        let builder = self.apply_auth(self.http.get(&url)).await?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApprovalBackendError::Http(format!("GET {url}: {e}")))?;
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
        if lineage.is_empty() {
            return Ok(Vec::new());
        }
        let mut parsed = url::Url::parse(&format!("{}/v1/approvals/lineage", self.base_url))
            .map_err(|e| ApprovalBackendError::Http(format!("invalid base url: {e}")))?;
        parsed
            .query_pairs_mut()
            .append_pair("threads", &lineage.join(","))
            .append_pair("since", &since.to_rfc3339());
        let url = parsed.to_string();
        let builder = self.apply_auth(self.http.get(&url)).await?;
        let resp = builder
            .send()
            .await
            .map_err(|e| ApprovalBackendError::Http(format!("GET {url}: {e}")))?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        let bytes = self.read_bounded_body(resp).await?;
        if !status.is_success() {
            return Err(ApprovalBackendError::Rejected {
                status: status.as_u16(),
                message: String::from_utf8_lossy(&bytes).into_owned(),
            });
        }
        let env = serde_json::from_slice::<LineageEnvelope>(&bytes)
            .map_err(|e| ApprovalBackendError::InvalidResponse(format!("decode lineage: {e}")))?;
        Ok(env.decisions)
    }
}

/// Bounded in-memory cache of decisions received via `POST /v1/approvals/callback`.
#[derive(Debug, Clone)]
pub struct CallbackDecisionCache {
    capacity: usize,
    inner: Arc<Mutex<CallbackCacheInner>>,
}

#[derive(Debug, Default)]
struct CallbackCacheInner {
    map: HashMap<String, StructuredApprovalDecision>,
    order: VecDeque<String>,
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
            inner: Arc::new(Mutex::new(CallbackCacheInner::default())),
        }
    }

    pub async fn insert(&self, decision: StructuredApprovalDecision) {
        let mut st = self.inner.lock().await;
        let id = decision.approval_id.clone();
        if let std::collections::hash_map::Entry::Occupied(mut e) = st.map.entry(id.clone()) {
            e.insert(decision);
            return;
        }
        while st.order.len() >= self.capacity {
            if let Some(oldest) = st.order.pop_front() {
                st.map.remove(&oldest);
            }
        }
        st.order.push_back(id.clone());
        st.map.insert(id, decision);
    }

    pub async fn get(&self, approval_id: &str) -> Option<StructuredApprovalDecision> {
        self.inner.lock().await.map.get(approval_id).cloned()
    }

    pub async fn len(&self) -> usize {
        self.inner.lock().await.map.len()
    }

    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.map.is_empty()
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
        };
        cache.insert(mk("a")).await;
        cache.insert(mk("b")).await;
        cache.insert(mk("c")).await;
        assert_eq!(cache.len().await, 2);
        assert!(cache.get("a").await.is_none());
        assert!(cache.get("b").await.is_some());
        assert!(cache.get("c").await.is_some());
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
        let lin = backend
            .list_lineage_decisions(&["t1".to_string()], now - TimeDelta::minutes(5))
            .await
            .unwrap();
        assert_eq!(lin.len(), 1);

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
}

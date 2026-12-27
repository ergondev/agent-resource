use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::sync::Mutex;

use agent_resource_core::approval::Answer;

pub const DEFAULT_MIRROR_MAX_LAG: Duration = Duration::from_secs(30);
pub const DEFAULT_READER_TIMEOUT: Duration = Duration::from_secs(15);

/// Result of reading approval answers from a primary `ApprovalMirror`.
#[derive(Debug, Clone)]
pub struct MirrorReadResult {
    pub answers: Vec<Answer>,
    pub head_lag: Option<Duration>,
    pub settled: bool,
}

/// Pluggable primary approval mirror read before falling back to per-node approval readers.
#[async_trait]
pub trait ApprovalMirror: Send + Sync {
    /// Returns true if this mirror tracks approvals for `node`.
    fn has_source(&self, _node: &str) -> bool {
        true
    }

    /// Returns `true` if this mirror is backed by a real approval source.
    ///
    /// Placeholder mirrors such as [`NoopApprovalMirror`] return `false` so startup
    /// self-tests do not treat them as a healthy approval source.
    fn has_backing_source(&self) -> bool {
        true
    }

    /// Reads mirrored answers for `(node, thread_id)` since `since`.
    async fn read_answers(
        &self,
        node: &str,
        thread_id: &str,
        since: DateTime<Utc>,
    ) -> Result<MirrorReadResult, String>;

    /// Optional Prometheus metrics exported by the mirror implementation.
    fn render_metrics(&self) -> String {
        String::new()
    }
}

/// No-op mirror that has no sources configured, causing reads to go straight to node readers.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopApprovalMirror;

#[async_trait]
impl ApprovalMirror for NoopApprovalMirror {
    fn has_source(&self, _node: &str) -> bool {
        false
    }

    fn has_backing_source(&self) -> bool {
        false
    }

    async fn read_answers(
        &self,
        node: &str,
        _thread_id: &str,
        _since: DateTime<Utc>,
    ) -> Result<MirrorReadResult, String> {
        Err(format!("no approval mirror source for node {node:?}"))
    }
}

/// In-memory approval mirror for tests and local development.
#[derive(Debug, Default, Clone)]
pub struct InMemoryApprovalMirror {
    inner: Arc<Mutex<InMemoryMirrorState>>,
}

#[derive(Debug, Default)]
struct InMemoryMirrorState {
    sources: HashSet<String>,
    answers: HashMap<(String, String), Vec<Answer>>,
    head_lag: HashMap<String, Duration>,
    settled: HashMap<String, bool>,
}

impl InMemoryApprovalMirror {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn register_node(&self, node: impl Into<String>) {
        self.inner.lock().await.sources.insert(node.into());
    }

    pub async fn insert_answers(
        &self,
        node: impl Into<String>,
        thread_id: impl Into<String>,
        answers: Vec<Answer>,
    ) {
        let node = node.into();
        let mut st = self.inner.lock().await;
        st.sources.insert(node.clone());
        st.answers.insert((node, thread_id.into()), answers);
    }

    pub async fn set_head_lag(&self, node: impl Into<String>, lag: Duration) {
        let node = node.into();
        let mut st = self.inner.lock().await;
        st.sources.insert(node.clone());
        st.head_lag.insert(node, lag);
    }

    pub async fn set_settled(&self, node: impl Into<String>, settled: bool) {
        let node = node.into();
        let mut st = self.inner.lock().await;
        st.sources.insert(node.clone());
        st.settled.insert(node, settled);
    }
}

#[async_trait]
impl ApprovalMirror for InMemoryApprovalMirror {
    fn has_source(&self, node: &str) -> bool {
        self.inner
            .try_lock()
            .map(|st| st.sources.contains(node))
            .unwrap_or(true)
    }

    async fn read_answers(
        &self,
        node: &str,
        thread_id: &str,
        since: DateTime<Utc>,
    ) -> Result<MirrorReadResult, String> {
        let st = self.inner.lock().await;
        if !st.sources.contains(node) {
            return Err(format!("no approval mirror source for node {node:?}"));
        }
        let answers = st
            .answers
            .get(&(node.to_string(), thread_id.to_string()))
            .map(|list| list.iter().filter(|a| a.at >= since).cloned().collect())
            .unwrap_or_default();
        let head_lag = st.head_lag.get(node).copied();
        let settled = st.settled.get(node).copied().unwrap_or(true);
        Ok(MirrorReadResult {
            answers,
            head_lag,
            settled,
        })
    }
}

/// Reason the broker fell back from the primary approval mirror to a node's direct approval reader.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FailoverReason {
    MirrorError,
    MirrorStale,
    MirrorUnsettled,
    NoMirrorSource,
}

impl FailoverReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MirrorError => "mirror_error",
            Self::MirrorStale => "mirror_stale",
            Self::MirrorUnsettled => "mirror_unsettled",
            Self::NoMirrorSource => "no_mirror_source",
        }
    }
}

/// Wire payload returned by an approval reader's `GET /approvals` endpoint.
#[derive(Debug, Clone, Deserialize)]
struct ReaderApprovalsWire {
    #[serde(default)]
    answers: Vec<ReaderAnswerWire>,
}

#[derive(Debug, Clone, Deserialize)]
struct ReaderAnswerWire {
    id: String,
    question: String,
    label: String,
    at: DateTime<Utc>,
    #[serde(rename = "byAgent", default)]
    by_agent: bool,
}

/// Structured result returned by [`ApprovalFailover::self_test`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFailoverSelfTestReport {
    pub healthy_readers: usize,
    pub total_readers: usize,
    pub mirror_healthy: bool,
    pub errors: Vec<String>,
}

impl ApprovalFailoverSelfTestReport {
    /// Returns `true` when at least one real approval source (a healthy reader or
    /// a backing primary mirror) is available.
    pub fn has_healthy_source(&self) -> bool {
        self.healthy_readers > 0 || self.mirror_healthy
    }
}

/// Coordinates primary approval reads from an `ApprovalMirror` with automatic failover to
/// per-node approval readers.
pub struct ApprovalFailover {
    pub mirror: Option<Arc<dyn ApprovalMirror>>,
    pub readers: HashMap<String, String>,
    pub reader_token_file: Option<PathBuf>,
    pub http: reqwest::Client,
    pub max_mirror_lag: Duration,
    fallback_counts: Mutex<HashMap<String, u64>>,
    self_test_failures: Mutex<HashMap<String, u64>>,
}

impl ApprovalFailover {
    pub fn new(
        mirror: Option<Arc<dyn ApprovalMirror>>,
        readers: HashMap<String, String>,
        http: reqwest::Client,
    ) -> Self {
        Self {
            mirror,
            readers,
            reader_token_file: None,
            http,
            max_mirror_lag: DEFAULT_MIRROR_MAX_LAG,
            fallback_counts: Mutex::new(HashMap::new()),
            self_test_failures: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_reader_token_file(mut self, token_file: Option<PathBuf>) -> Self {
        self.reader_token_file = token_file;
        self
    }

    async fn record_fallback(&self, node: &str, reason: FailoverReason) {
        let mut guard = self.fallback_counts.lock().await;
        *guard
            .entry(format!("{node}|{}", reason.as_str()))
            .or_insert(0) += 1;
    }

    async fn record_self_test_failure(&self, node: &str) {
        let mut guard = self.self_test_failures.lock().await;
        *guard.entry(node.to_string()).or_insert(0) += 1;
    }

    /// Reads the projected approval reader bearer token from disk if configured.
    pub async fn read_reader_token(&self) -> Result<Option<String>, String> {
        match &self.reader_token_file {
            Some(path) => {
                let raw = tokio::fs::read_to_string(path)
                    .await
                    .map_err(|e| format!("read approval reader token {}: {e}", path.display()))?;
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err(format!("approval reader token {} is empty", path.display()));
                }
                if trimmed.chars().any(|c| c.is_control()) {
                    return Err(format!(
                        "approval reader token {} contains control characters",
                        path.display()
                    ));
                }
                Ok(Some(trimmed.to_string()))
            }
            None => Ok(None),
        }
    }

    /// Startup self-test verifying configured reader credentials and probing each
    /// configured approval reader's `/healthz` endpoint concurrently.
    ///
    /// Local misconfigurations (missing/empty/invalid token file or malformed reader URL)
    /// always return `Err(...)`. Reachability probe failures are recorded in metrics,
    /// logged with redacted URLs, and returned in [`ApprovalFailoverSelfTestReport::errors`]
    /// so the caller can decide whether another healthy approval source allows degraded startup.
    pub async fn self_test(&self) -> Result<ApprovalFailoverSelfTestReport, String> {
        let token = self.read_reader_token().await?;
        let mut nodes: Vec<&String> = self.readers.keys().collect();
        nodes.sort();
        // Validate every reader URL locally first so malformed config always fails fast.
        let mut parsed_readers = Vec::with_capacity(nodes.len());
        for node in nodes {
            let base = &self.readers[node];
            let redacted_base = crate::common::redact_url_for_log(base);
            let mut parsed = url::Url::parse(base).map_err(|e| {
                format!(
                    "approval reader self-test for node {node:?}: invalid url {redacted_base:?}: {e}"
                )
            })?;
            parsed.set_path("/healthz");
            parsed.set_query(None);
            parsed_readers.push((node.clone(), parsed));
        }

        let total_readers = parsed_readers.len();
        let mut join_set = tokio::task::JoinSet::new();
        for (node, parsed) in parsed_readers {
            let http = self.http.clone();
            let tok = token.clone();
            join_set.spawn(async move {
                let redacted_url = crate::common::redact_url_for_log(parsed.as_str());
                let mut req = http.get(parsed.as_str());
                if let Some(ref t) = tok {
                    req = req.bearer_auth(t);
                }
                match req.send().await {
                    Ok(resp) if resp.status().is_success() => (node, Ok(())),
                    Ok(resp) => {
                        let status = resp.status().as_u16();
                        let msg = format!(
                            "approval reader self-test for node {node:?} ({redacted_url}) returned HTTP {status}"
                        );
                        (node, Err((Some(status), msg)))
                    }
                    Err(e) => {
                        let msg = format!(
                            "approval reader self-test for node {node:?} ({redacted_url}): {}",
                            e.without_url()
                        );
                        (node, Err((None, msg)))
                    }
                }
            });
        }

        let mut results = Vec::with_capacity(total_readers);
        while let Some(joined) = join_set.join_next().await {
            match joined {
                Ok(entry) => results.push(entry),
                Err(join_err) => {
                    results.push((
                        "<task>".to_string(),
                        Err((
                            None,
                            format!("approval reader self-test task panicked: {join_err}"),
                        )),
                    ));
                }
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));

        let mut healthy_readers = 0usize;
        let mut errors: Vec<String> = Vec::new();
        for (node, outcome) in results {
            match outcome {
                Ok(()) => healthy_readers += 1,
                Err((status, msg)) => {
                    self.record_self_test_failure(&node).await;
                    if let Some(code) = status {
                        eprintln!(
                            "{}",
                            serde_json::json!({
                                "event": "approval_reader_self_test_degraded",
                                "node": node,
                                "status": code,
                                "error": msg,
                            })
                        );
                    } else {
                        eprintln!(
                            "{}",
                            serde_json::json!({
                                "event": "approval_reader_self_test_degraded",
                                "node": node,
                                "error": msg,
                            })
                        );
                    }
                    errors.push(msg);
                }
            }
        }

        let mirror_healthy = self.mirror.as_ref().is_some_and(|m| m.has_backing_source());
        Ok(ApprovalFailoverSelfTestReport {
            healthy_readers,
            total_readers,
            mirror_healthy,
            errors,
        })
    }

    /// Reads answers directly from a node's approval reader (`GET /approvals?thread=...&since=...`).
    pub async fn read_from_reader(
        &self,
        node: &str,
        thread_id: &str,
        since: DateTime<Utc>,
    ) -> Result<Vec<Answer>, String> {
        let base = self
            .readers
            .get(node)
            .ok_or_else(|| format!("no approval reader configured for node {node:?}"))?;
        let token = self.read_reader_token().await?;
        fetch_approval_reader(&self.http, base, thread_id, since, token.as_deref()).await
    }

    /// Reads approval answers for `(node, thread_id)` from the primary mirror first, falling back
    /// to the node's direct approval reader when the mirror fails, is stale, has no source for
    /// `node`, or `settles` returns `false` on the mirrored answers.
    pub async fn answers_with_failover<F>(
        &self,
        node: &str,
        thread_id: &str,
        since: DateTime<Utc>,
        _now: DateTime<Utc>,
        settles: F,
    ) -> Result<Vec<Answer>, String>
    where
        F: Fn(&[Answer]) -> bool,
    {
        let mut mirror_answers: Option<Vec<Answer>> = None;
        let mut mirror_trusted = false;
        let fallback_reason: Option<FailoverReason>;

        if let Some(mirror) = &self.mirror {
            if mirror.has_source(node) {
                match mirror.read_answers(node, thread_id, since).await {
                    Ok(res) => {
                        let stale = res.head_lag.is_some_and(|lag| lag > self.max_mirror_lag);
                        if !stale && res.settled && settles(&res.answers) {
                            return Ok(res.answers);
                        }
                        mirror_trusted = !stale && res.settled;
                        mirror_answers = Some(res.answers);
                        fallback_reason = Some(if stale {
                            FailoverReason::MirrorStale
                        } else {
                            FailoverReason::MirrorUnsettled
                        });
                    }
                    Err(_) => {
                        fallback_reason = Some(FailoverReason::MirrorError);
                    }
                }
            } else {
                fallback_reason = Some(FailoverReason::NoMirrorSource);
            }
        } else {
            fallback_reason = Some(FailoverReason::NoMirrorSource);
        }

        if let Some(reason) = fallback_reason {
            if self.readers.contains_key(node) {
                self.record_fallback(node, reason).await;
                match self.read_from_reader(node, thread_id, since).await {
                    Ok(reader_ans) => {
                        return Ok(match mirror_answers {
                            Some(m_ans) => merge_answers(m_ans, reader_ans),
                            None => reader_ans,
                        });
                    }
                    Err(reader_err) => {
                        if mirror_trusted && let Some(m_ans) = mirror_answers {
                            return Ok(m_ans);
                        }
                        return Err(reader_err);
                    }
                }
            } else if mirror_trusted && let Some(m_ans) = mirror_answers {
                return Ok(m_ans);
            } else if !mirror_trusted && mirror_answers.is_some() {
                return Err(format!(
                    "approval mirror for node {node:?} is {} and no approval reader is configured",
                    reason.as_str()
                ));
            }
        }

        Err(format!("no approval source available for node {node:?}"))
    }

    pub async fn render_metrics(&self) -> String {
        let guard = self.fallback_counts.lock().await;
        let mut out = String::new();
        out.push_str("# HELP agent_approval_failover_total Approval reads that fell back from the primary mirror to a node approval reader.\n");
        out.push_str("# TYPE agent_approval_failover_total counter\n");
        let mut keys: Vec<&String> = guard.keys().collect();
        keys.sort();
        for key in keys {
            if let Some((node, reason)) = key.split_once('|') {
                let n = guard[key];
                out.push_str(&format!(
                    "agent_approval_failover_total{{node={node:?},reason={reason:?}}} {n}\n"
                ));
            }
        }
        let st_guard = self.self_test_failures.lock().await;
        if !st_guard.is_empty() {
            out.push_str("# HELP agent_approval_reader_self_test_failures_total Approval reader startup self-test probe failures by node.\n");
            out.push_str("# TYPE agent_approval_reader_self_test_failures_total counter\n");
            let mut st_nodes: Vec<&String> = st_guard.keys().collect();
            st_nodes.sort();
            for node in st_nodes {
                let n = st_guard[node];
                out.push_str(&format!(
                    "agent_approval_reader_self_test_failures_total{{node={node:?}}} {n}\n"
                ));
            }
        }
        if let Some(mirror) = &self.mirror {
            out.push_str(&mirror.render_metrics());
        }
        out
    }
}

/// Formats a `reqwest::Error` with `is_timeout`, `is_connect`, and the full `source()` chain
/// so callers and logs keep the underlying cause instead of only `error sending request for url`.
fn format_reqwest_error(err: &reqwest::Error) -> String {
    use std::error::Error as _;

    let mut flags = Vec::new();
    if err.is_timeout() {
        flags.push("timeout");
    }
    if err.is_connect() {
        flags.push("connect");
    }
    let mut out = if flags.is_empty() {
        format!("{err}")
    } else {
        format!("[{}] {err}", flags.join(","))
    };
    let mut src = err.source();
    while let Some(cause) = src {
        out.push_str(&format!(": {cause}"));
        src = cause.source();
    }
    out
}

/// Fetches answers from `GET <base>/approvals?thread=<thread>&since=<rfc3339>`.
pub async fn fetch_approval_reader(
    client: &reqwest::Client,
    base_url: &str,
    thread_id: &str,
    since: DateTime<Utc>,
    bearer_token: Option<&str>,
) -> Result<Vec<Answer>, String> {
    let mut url = url::Url::parse(base_url).map_err(|e| {
        format!(
            "invalid approval reader URL {:?}: {e}",
            crate::common::redact_url_for_log(base_url)
        )
    })?;
    url.set_path("/approvals");
    url.query_pairs_mut()
        .append_pair("thread", thread_id)
        .append_pair("since", &since.to_rfc3339());
    let mut req = client.get(url).timeout(DEFAULT_READER_TIMEOUT);
    if let Some(tok) = bearer_token {
        req = req.bearer_auth(tok);
    }
    let resp = req.send().await.map_err(|e| {
        format!(
            "approval reader request failed: {}",
            format_reqwest_error(&e)
        )
    })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("approval reader HTTP {}", status.as_u16()));
    }
    let wire: ReaderApprovalsWire = resp
        .json()
        .await
        .map_err(|e| format!("decode approval reader JSON: {e}"))?;
    Ok(wire
        .answers
        .into_iter()
        .map(|a| Answer {
            id: a.id,
            question: a.question,
            label: a.label,
            at: a.at,
            by_agent: a.by_agent,
        })
        .collect())
}

/// Merges two answer slices deduplicating by `Answer::id`, preserving chronological order.
pub fn merge_answers(primary: Vec<Answer>, secondary: Vec<Answer>) -> Vec<Answer> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(primary.len() + secondary.len());
    for a in primary.into_iter().chain(secondary) {
        if seen.insert(a.id.clone()) {
            out.push(a);
        }
    }
    out.sort_by_key(|a| a.at);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn merge_answers_deduplicates_by_id_and_sorts() {
        let t1 = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let t2 = DateTime::parse_from_rfc3339("2026-12-19T10:01:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let a1 = Answer {
            id: "a1".into(),
            question: "q1".into(),
            label: "Allow".into(),
            at: t2,
            by_agent: false,
        };
        let a2 = Answer {
            id: "a2".into(),
            question: "q2".into(),
            label: "Allow".into(),
            at: t1,
            by_agent: false,
        };
        let merged = merge_answers(vec![a1.clone()], vec![a1, a2]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].id, "a2");
        assert_eq!(merged[1].id, "a1");
    }

    #[tokio::test]
    async fn in_memory_mirror_satisfies_settled_reads_without_reader() {
        let mirror = Arc::new(InMemoryApprovalMirror::new());
        let at = DateTime::parse_from_rfc3339("2026-12-19T10:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        mirror
            .insert_answers(
                "node-a",
                "thread-1",
                vec![Answer {
                    id: "m-1".into(),
                    question: "Allow 16G?".into(),
                    label: "Allow 16G".into(),
                    at,
                    by_agent: false,
                }],
            )
            .await;

        let fo = ApprovalFailover::new(Some(mirror), HashMap::new(), reqwest::Client::new());
        let since = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ans = fo
            .answers_with_failover("node-a", "thread-1", since, Utc::now(), |a| !a.is_empty())
            .await
            .unwrap();
        assert_eq!(ans.len(), 1);
        assert_eq!(ans[0].id, "m-1");
    }

    #[tokio::test]
    async fn stale_or_unsettled_mirror_allow_is_rejected_and_falls_back_to_reader() {
        let at_allow = DateTime::parse_from_rfc3339("2026-12-19T10:05:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let since = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        // 1. Stale mirror with Allow and no reader must fail closed.
        let stale_mirror = Arc::new(InMemoryApprovalMirror::new());
        stale_mirror
            .insert_answers(
                "node-a",
                "thread-1",
                vec![Answer {
                    id: "m-allow".into(),
                    question: "Allow 16G?".into(),
                    label: "Allow 16G".into(),
                    at: at_allow,
                    by_agent: false,
                }],
            )
            .await;
        stale_mirror
            .set_head_lag("node-a", DEFAULT_MIRROR_MAX_LAG + Duration::from_secs(5))
            .await;
        let fo_no_reader = ApprovalFailover::new(
            Some(stale_mirror.clone()),
            HashMap::new(),
            reqwest::Client::new(),
        );
        let err = fo_no_reader
            .answers_with_failover("node-a", "thread-1", since, Utc::now(), |a| !a.is_empty())
            .await
            .unwrap_err();
        assert!(err.contains("mirror_stale"), "got: {err}");

        // 2. Unsettled mirror with Allow and no reader must fail closed.
        let unsettled_mirror = Arc::new(InMemoryApprovalMirror::new());
        unsettled_mirror
            .insert_answers(
                "node-a",
                "thread-1",
                vec![Answer {
                    id: "m-allow".into(),
                    question: "Allow 16G?".into(),
                    label: "Allow 16G".into(),
                    at: at_allow,
                    by_agent: false,
                }],
            )
            .await;
        unsettled_mirror.set_settled("node-a", false).await;
        let fo_unsettled = ApprovalFailover::new(
            Some(unsettled_mirror),
            HashMap::new(),
            reqwest::Client::new(),
        );
        let err = fo_unsettled
            .answers_with_failover("node-a", "thread-1", since, Utc::now(), |a| !a.is_empty())
            .await
            .unwrap_err();
        assert!(err.contains("mirror_unsettled"), "got: {err}");

        // 3. Stale mirror with Allow falls back to reader so a newer Deny is not bypassed.
        let app = Router::new().route(
            "/approvals",
            get(|| async {
                Json(serde_json::json!({
                    "found": true,
                    "answers": [{
                        "id": "r-deny",
                        "question": "Allow 16G?",
                        "label": "Deny",
                        "at": "2026-12-19T10:06:00Z",
                        "byAgent": false
                    }]
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}"));
        let fo_with_reader =
            ApprovalFailover::new(Some(stale_mirror), readers, reqwest::Client::new());
        let ans = fo_with_reader
            .answers_with_failover("node-a", "thread-1", since, Utc::now(), |a| !a.is_empty())
            .await
            .unwrap();
        assert_eq!(ans.len(), 2);
        assert_eq!(ans[1].id, "r-deny");
        assert_eq!(ans[1].label, "Deny");
        let metrics = fo_with_reader.render_metrics().await;
        assert!(metrics.contains("reason=\"mirror_stale\""));
    }

    #[tokio::test]
    async fn failover_falls_back_to_reader_when_no_mirror() {
        let app = Router::new().route(
            "/approvals",
            get(|| async {
                Json(serde_json::json!({
                    "found": true,
                    "answers": [{
                        "id": "r-1",
                        "question": "Allow 16G?",
                        "label": "Allow 16G",
                        "at": "2026-12-19T10:05:00Z",
                        "byAgent": false
                    }]
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}"));
        let fo = ApprovalFailover::new(
            Some(Arc::new(NoopApprovalMirror)),
            readers,
            reqwest::Client::new(),
        );
        let since = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ans = fo
            .answers_with_failover("node-a", "thread-1", since, Utc::now(), |a| !a.is_empty())
            .await
            .unwrap();
        assert_eq!(ans.len(), 1);
        assert_eq!(ans[0].id, "r-1");
        let metrics = fo.render_metrics().await;
        assert!(metrics.contains("reason=\"no_mirror_source\""));
    }

    #[tokio::test]
    async fn failover_sends_bearer_token_and_rereads_on_rotation() {
        use axum::http::{HeaderMap, StatusCode, header};

        let seen = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = seen.clone();
        let app = Router::new().route(
            "/approvals",
            get(move |headers: HeaderMap| {
                let seen = seen_srv.clone();
                async move {
                    let Some(auth) = headers
                        .get(header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string)
                    else {
                        return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({})));
                    };
                    seen.lock().await.push(auth);
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "found": true,
                            "answers": [{
                                "id": "r-auth",
                                "question": "Allow 16G?",
                                "label": "Allow 16G",
                                "at": "2026-12-19T10:05:00Z",
                                "byAgent": false
                            }]
                        })),
                    )
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, "  token-v1\n").unwrap();

        let mut readers = HashMap::new();
        readers.insert("node-b".to_string(), format!("http://{addr}"));
        let fo = ApprovalFailover::new(None, readers, reqwest::Client::new())
            .with_reader_token_file(Some(token_path.clone()));
        let since = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let ans1 = fo
            .read_from_reader("node-b", "thread-1", since)
            .await
            .unwrap();
        assert_eq!(ans1.len(), 1);
        assert_eq!(ans1[0].id, "r-auth");

        // Rotate the projected token on disk without reconstructing ApprovalFailover.
        std::fs::write(&token_path, "token-v2\n").unwrap();

        let ans2 = fo
            .read_from_reader("node-b", "thread-1", since)
            .await
            .unwrap();
        assert_eq!(ans2.len(), 1);

        let recorded = seen.lock().await.clone();
        assert_eq!(recorded, vec!["Bearer token-v1", "Bearer token-v2"]);
    }

    #[tokio::test]
    async fn failover_missing_or_empty_token_file_errors_without_sending() {
        let hits = Arc::new(Mutex::new(0u64));
        let hits_srv = hits.clone();
        let app = Router::new().route(
            "/approvals",
            get(move || {
                let hits = hits_srv.clone();
                async move {
                    *hits.lock().await += 1;
                    Json(serde_json::json!({ "found": true, "answers": [] }))
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        let empty = dir.path().join("empty");
        std::fs::write(&empty, "  \n\t ").unwrap();

        let mut readers = HashMap::new();
        readers.insert("node-b".to_string(), format!("http://{addr}"));
        let since = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let fo_missing = ApprovalFailover::new(None, readers.clone(), reqwest::Client::new())
            .with_reader_token_file(Some(missing));
        let err = fo_missing
            .read_from_reader("node-b", "thread-1", since)
            .await
            .unwrap_err();
        assert!(err.contains("read approval reader token"), "got: {err}");

        let fo_empty = ApprovalFailover::new(None, readers, reqwest::Client::new())
            .with_reader_token_file(Some(empty));
        let err = fo_empty
            .read_from_reader("node-b", "thread-1", since)
            .await
            .unwrap_err();
        assert!(err.contains("is empty"), "got: {err}");

        assert_eq!(*hits.lock().await, 0);
    }

    #[tokio::test]
    async fn format_reqwest_error_preserves_connect_flag_and_source() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let err = reqwest::Client::new()
            .get(format!("http://{addr}/approvals"))
            .timeout(Duration::from_secs(2))
            .send()
            .await
            .unwrap_err();
        let formatted = format_reqwest_error(&err);
        assert!(formatted.contains("[connect]"), "got: {formatted}");
        assert!(
            formatted.contains("error sending request"),
            "got: {formatted}"
        );
        assert!(
            formatted.contains(": "),
            "expected source chain in: {formatted}"
        );
    }

    #[tokio::test]
    async fn self_test_probes_readers_concurrently_and_redacts_urls() {
        use axum::routing::get;

        let slow_app = Router::new().route(
            "/healthz",
            get(|| async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                axum::http::StatusCode::UNAUTHORIZED
            }),
        );
        let ln1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = ln1.local_addr().unwrap();
        let ln2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = ln2.local_addr().unwrap();
        let ln3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = ln3.local_addr().unwrap();
        for ln in [ln1, ln2, ln3] {
            let app = slow_app.clone();
            tokio::spawn(async move {
                let _ = axum::serve(ln, app).await;
            });
        }

        let mut readers = HashMap::new();
        readers.insert(
            "node-c".to_string(),
            format!("http://svc:hunter%2F2@{addr3}/base?token=secret"),
        );
        readers.insert(
            "node-a".to_string(),
            format!("http://user:pw@{addr1}/base?api_key=xyz"),
        );
        readers.insert("node-b".to_string(), format!("http://{addr2}/base"));

        let fo = ApprovalFailover::new(
            Some(Arc::new(NoopApprovalMirror)),
            readers,
            reqwest::Client::new(),
        );
        let start = std::time::Instant::now();
        let report = fo.self_test().await.expect("returns structured report");
        let elapsed = start.elapsed();

        assert!(
            elapsed < Duration::from_millis(600),
            "3x250ms probes must run concurrently, took {elapsed:?}"
        );
        assert_eq!(report.total_readers, 3);
        assert_eq!(report.healthy_readers, 0);
        assert!(!report.mirror_healthy, "NoopApprovalMirror is not healthy");
        assert!(!report.has_healthy_source());
        assert_eq!(report.errors.len(), 3);
        assert!(report.errors[0].contains("node-a"));
        assert!(report.errors[1].contains("node-b"));
        assert!(report.errors[2].contains("node-c"));
        for err in &report.errors {
            assert!(!err.contains("hunter"), "secret leaked: {err}");
            assert!(!err.contains("pw@"), "secret leaked: {err}");
            assert!(!err.contains("secret"), "query leaked: {err}");
            assert!(!err.contains("xyz"), "query leaked: {err}");
        }

        // Raw slash in password fails URL parsing and still redacts userinfo + query.
        let mut bad_readers = HashMap::new();
        bad_readers.insert(
            "node-bad".to_string(),
            format!("http://svc:hunter/2@{addr3}/base?token=secret"),
        );
        let fo_bad = ApprovalFailover::new(None, bad_readers, reqwest::Client::new());
        let bad_err = fo_bad.self_test().await.unwrap_err();
        assert!(!bad_err.contains("hunter/2"), "secret leaked: {bad_err}");
        assert!(!bad_err.contains("secret"), "query leaked: {bad_err}");
        assert!(
            bad_err.contains("<redacted>@"),
            "expected redaction: {bad_err}"
        );
        assert!(
            bad_err.contains("?<redacted>"),
            "expected query redaction: {bad_err}"
        );
    }
}

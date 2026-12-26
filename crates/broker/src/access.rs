use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::common::{ApiError, MAX_REASON, is_valid_request_id};

pub const DEFAULT_RESOURCE_PREFIX: &str = "agent-resource.ergon.dev";
pub const DEFAULT_AGENTS_PREFIX: &str = "agents.ergon.dev";
pub const ACCESS_GRANTS_ANNOTATION: &str = "agent-resource.ergon.dev/access-grants";
pub const ACCESS_DEFAULT_MINUTES: i64 = 15;
pub const ACCESS_MAX_MINUTES: i64 = 120;

static ACCESS_KIND_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9-]{0,31}$").expect("valid access kind regex"));

/// Describes one access grant kind (e.g., `metrics-scrape`, `db-read`, or custom kinds).
#[derive(Debug, Clone)]
pub struct AccessKind {
    pub name: String,
    pub label_key: String,
    pub label_value: String,
    pub default_minutes: i64,
    pub max_minutes: i64,
    pub description: String,
    pub targets: Vec<String>,
    pub require_owner_approval: bool,
}

impl AccessKind {
    /// Creates the built-in `metrics-scrape` access kind with the default label prefix.
    pub fn metrics_scrape(targets: Vec<String>) -> Self {
        Self::metrics_scrape_with_prefix(DEFAULT_RESOURCE_PREFIX, targets)
    }

    /// Creates the `metrics-scrape` access kind with a custom Kubernetes label prefix.
    pub fn metrics_scrape_with_prefix(prefix: &str, targets: Vec<String>) -> Self {
        let p = prefix.trim().trim_end_matches('/');
        Self {
            name: "metrics-scrape".to_string(),
            label_key: format!("{p}/access-metrics-scrape"),
            label_value: "true".to_string(),
            default_minutes: 15,
            max_minutes: 60,
            description: "Read-only Prometheus-compatible metrics scrape access".to_string(),
            targets,
            require_owner_approval: true,
        }
    }

    /// Creates the built-in `db-read` access kind with the default label prefix.
    pub fn db_read(targets: Vec<String>) -> Self {
        Self::db_read_with_prefix(DEFAULT_AGENTS_PREFIX, targets)
    }

    /// Creates the `db-read` access kind with a custom Kubernetes label prefix.
    pub fn db_read_with_prefix(prefix: &str, targets: Vec<String>) -> Self {
        let p = prefix.trim().trim_end_matches('/');
        Self {
            name: "db-read".to_string(),
            label_key: format!("{p}/access-dbread"),
            label_value: "granted".to_string(),
            default_minutes: 15,
            max_minutes: 60,
            description: "Owner-approved read-only Postgres tenant/scope query access".to_string(),
            targets,
            require_owner_approval: true,
        }
    }

    /// Controls whether grants of this kind require server-side owner approval.
    pub fn with_require_owner_approval(mut self, require: bool) -> Self {
        self.require_owner_approval = require;
        self
    }
}

/// Exact owner approval answers accepted for an access grant request.
pub fn access_allow_answers(kind: &str, target: &str, minutes: i64) -> Vec<String> {
    let target = target.trim();
    if target.is_empty() {
        vec![
            format!("Allow {kind} ({minutes}m)"),
            format!("Allow {kind}"),
        ]
    } else {
        vec![
            format!("Allow {kind} on {target} ({minutes}m)"),
            format!("Allow {kind} on {target}"),
            format!("Allow {kind} {target} ({minutes}m)"),
            format!("Allow {kind} {target}"),
            format!("Allow {kind} ({minutes}m)"),
            format!("Allow {kind}"),
        ]
    }
}

/// Parses `POD_ACCESS_METRICS` strictly — either a valid JSON object
/// (`{"metrics-target":[9090],...}`) or comma-separated target names (`ACCESS_METRICS_TARGETS`).
///
/// Fails fast when a value beginning with `{` is malformed JSON instead of silently
/// falling back to comma-splitting.
pub fn parse_access_metrics_strict(raw: &str) -> Result<Vec<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed.starts_with('{') {
        let map = serde_json::from_str::<HashMap<String, serde_json::Value>>(trimmed)
            .map_err(|e| format!("invalid JSON in POD_ACCESS_METRICS: {e}"))?;
        let mut names: Vec<String> = map
            .into_keys()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        names.sort();
        return Ok(names);
    }
    Ok(parse_access_metrics(raw))
}

/// Parses `POD_ACCESS_METRICS` — either a JSON map (`{"metrics-target":[9090],...}`)
/// or comma-separated target names (`ACCESS_METRICS_TARGETS`).
pub fn parse_access_metrics(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('{')
        && let Ok(map) = serde_json::from_str::<HashMap<String, serde_json::Value>>(trimmed)
    {
        let mut names: Vec<String> = map
            .into_keys()
            .map(|k| k.trim().to_string())
            .filter(|k| !k.is_empty())
            .collect();
        names.sort();
        return names;
    }
    trimmed
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Request payload for granting or revoking an access kind on an agent pod.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessRequest {
    pub kind: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub minutes: i64,
    #[serde(default)]
    pub reason: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "approvalId", alias = "approval_id", default)]
    pub approval_id: String,
}

impl AccessRequest {
    pub fn validate<'a>(
        &self,
        kinds: &'a HashMap<String, AccessKind>,
    ) -> Result<&'a AccessKind, ApiError> {
        if !ACCESS_KIND_RE.is_match(&self.kind) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_kind",
                format!("invalid access kind {:?}", self.kind),
            ));
        }
        let kind = kinds.get(&self.kind).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unknown_kind",
                format!("access kind {:?} is not configured", self.kind),
            )
        })?;
        if kind.targets.is_empty() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "target_not_allowed",
                format!("no targets are allowed for access kind {:?}", self.kind),
            ));
        }
        let target = self.target.trim();
        if target.is_empty() || !kind.targets.iter().any(|t| t == target) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_target",
                format!(
                    "target {:?} is not allowed for access kind {:?}",
                    self.target, self.kind
                ),
            ));
        }
        if self.minutes < 0 || self.minutes > kind.max_minutes {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_minutes",
                format!("minutes must be between 1 and {}", kind.max_minutes),
            ));
        }
        if self.reason.len() > MAX_REASON {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "reason_too_long",
                format!("reason exceeds {MAX_REASON} bytes"),
            ));
        }
        if !self.request_id.is_empty() && !is_valid_request_id(&self.request_id) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_request_id",
                "requestId must be 8-64 characters of [A-Za-z0-9._-]",
            ));
        }
        Ok(kind)
    }

    pub fn effective_minutes(&self, kind: &AccessKind) -> i64 {
        if self.minutes <= 0 {
            kind.default_minutes
        } else {
            self.minutes.min(kind.max_minutes)
        }
    }
}

/// One active or expired access grant recorded in a pod's annotation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AccessEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
    #[serde(rename = "grantedAt")]
    pub granted_at: DateTime<Utc>,
    #[serde(rename = "expiresAt")]
    pub expires_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval: String,
}

/// Parses `AccessEntry` records from a pod's annotations (checking custom annotation key or default).
pub fn entries_of_key(annotations: &HashMap<String, String>, key: &str) -> Vec<AccessEntry> {
    let Some(raw) = annotations
        .get(key)
        .or_else(|| annotations.get(ACCESS_GRANTS_ANNOTATION))
    else {
        return Vec::new();
    };
    serde_json::from_str::<Vec<AccessEntry>>(raw).unwrap_or_default()
}

/// Parses `AccessEntry` records from a pod's `ACCESS_GRANTS_ANNOTATION` JSON value.
pub fn entries_of(annotations: &HashMap<String, String>) -> Vec<AccessEntry> {
    entries_of_key(annotations, ACCESS_GRANTS_ANNOTATION)
}

/// Filters `entries` to those not yet expired at `now`.
pub fn active_entries(entries: &[AccessEntry], now: DateTime<Utc>) -> Vec<AccessEntry> {
    entries
        .iter()
        .filter(|e| e.expires_at > now)
        .cloned()
        .collect()
}

/// Builds a JSON Merge Patch body for a Kubernetes Pod to set/clear access labels and annotation
/// using the default `ACCESS_GRANTS_ANNOTATION` key.
pub fn access_pod_patch(
    entries: &[AccessEntry],
    kinds: &HashMap<String, AccessKind>,
    now: DateTime<Utc>,
) -> serde_json::Value {
    access_pod_patch_with_annotation(entries, kinds, ACCESS_GRANTS_ANNOTATION, now)
}

/// Builds a JSON Merge Patch body for a Kubernetes Pod to set/clear access labels and a
/// configurable grants annotation key.
pub fn access_pod_patch_with_annotation(
    entries: &[AccessEntry],
    kinds: &HashMap<String, AccessKind>,
    annotation_key: &str,
    now: DateTime<Utc>,
) -> serde_json::Value {
    let active = active_entries(entries, now);
    let mut labels = serde_json::Map::new();
    for kind in kinds.values() {
        let has_active = active.iter().any(|e| e.kind == kind.name);
        if has_active {
            labels.insert(
                kind.label_key.clone(),
                serde_json::Value::String(kind.label_value.clone()),
            );
        } else {
            labels.insert(kind.label_key.clone(), serde_json::Value::Null);
        }
    }
    let mut annotations = serde_json::Map::new();
    if active.is_empty() {
        annotations.insert(annotation_key.to_string(), serde_json::Value::Null);
    } else {
        let encoded = serde_json::to_string(&active).unwrap_or_else(|_| "[]".to_string());
        annotations.insert(
            annotation_key.to_string(),
            serde_json::Value::String(encoded),
        );
    }
    serde_json::json!({
        "metadata": {
            "labels": labels,
            "annotations": annotations,
        }
    })
}

/// Access grant broker tracking configured kinds, counters, and sweep metrics.
pub struct AccessBroker {
    pub kinds: HashMap<String, AccessKind>,
    pub annotation_key: String,
    pub sweep_interval: Duration,
    state: Arc<Mutex<AccessMetricsState>>,
}

#[derive(Default)]
struct AccessMetricsState {
    requests: HashMap<String, u64>,
    issued: HashMap<String, u64>,
    active: HashMap<String, u64>,
    swept: bool,
    oldest_over_secs: f64,
    sweep_errs: u64,
}

impl AccessBroker {
    pub fn new(kinds: Vec<AccessKind>) -> Self {
        let map = kinds.into_iter().map(|k| (k.name.clone(), k)).collect();
        Self {
            kinds: map,
            annotation_key: ACCESS_GRANTS_ANNOTATION.to_string(),
            sweep_interval: Duration::from_secs(30),
            state: Arc::new(Mutex::new(AccessMetricsState::default())),
        }
    }

    pub fn with_annotation_key(mut self, key: impl Into<String>) -> Self {
        self.annotation_key = key.into();
        self
    }

    pub fn register_kind(&mut self, kind: AccessKind) {
        self.kinds.insert(kind.name.clone(), kind);
    }

    pub fn kind_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.kinds.keys().cloned().collect();
        names.sort();
        names
    }

    pub async fn record_request(&self, kind: &str, result: &str) {
        let mut st = self.state.lock().await;
        *st.requests.entry(format!("{kind}|{result}")).or_insert(0) += 1;
        if result == "issued" {
            *st.issued.entry(kind.to_string()).or_insert(0) += 1;
        }
    }

    pub async fn record_sweep(
        &self,
        active_by_kind: BTreeMap<String, u64>,
        oldest_over_secs: f64,
        had_error: bool,
    ) {
        let mut st = self.state.lock().await;
        if had_error {
            st.sweep_errs += 1;
        }
        st.swept = true;
        st.active = active_by_kind.into_iter().collect();
        st.oldest_over_secs = oldest_over_secs.max(0.0);
    }

    /// Computes a new `AccessEntry` for an approved request.
    pub fn build_entry(
        &self,
        req: &AccessRequest,
        approval_digest: &str,
        now: DateTime<Utc>,
    ) -> Result<AccessEntry, ApiError> {
        let kind = req.validate(&self.kinds)?;
        let mins = req.effective_minutes(kind);
        Ok(AccessEntry {
            kind: kind.name.clone(),
            target: req.target.trim().to_string(),
            granted_at: now,
            expires_at: now + TimeDelta::minutes(mins),
            approval: approval_digest.to_string(),
        })
    }

    /// Renders Prometheus metrics for access grant requests and active grants.
    pub async fn render_metrics(&self) -> String {
        let st = self.state.lock().await;
        let mut out = String::new();
        let results = [
            "issued",
            "replayed",
            "rejected",
            "not_allowed",
            "denied",
            "rate_limited",
            "in_progress",
            "error",
            "revoked",
        ];
        out.push_str("# HELP agent_access_requests_total Access grant requests of agent pods to this replica since start, by kind and result.\n");
        out.push_str("# TYPE agent_access_requests_total counter\n");
        let mut kinds = self.kind_names();
        kinds.push("unknown".to_string());
        for k in &kinds {
            for r in results {
                let n = st.requests.get(&format!("{k}|{r}")).copied().unwrap_or(0);
                out.push_str(&format!(
                    "agent_access_requests_total{{kind={k:?},result={r:?}}} {n}\n"
                ));
            }
        }
        out.push_str("# HELP agent_access_grants_issued_total Access grants issued by this replica since start, by kind.\n");
        out.push_str("# TYPE agent_access_grants_issued_total counter\n");
        for k in self.kind_names() {
            let n = st.issued.get(&k).copied().unwrap_or(0);
            out.push_str(&format!(
                "agent_access_grants_issued_total{{kind={k:?}}} {n}\n"
            ));
        }
        if st.swept {
            out.push_str("# HELP agent_access_grants_active Access grants not yet expired, by kind, as the last sweep saw them (every replica sees the same pods: use max).\n");
            out.push_str("# TYPE agent_access_grants_active gauge\n");
            for k in self.kind_names() {
                let n = st.active.get(&k).copied().unwrap_or(0);
                out.push_str(&format!("agent_access_grants_active{{kind={k:?}}} {n}\n"));
            }
            out.push_str("# HELP agent_access_grant_oldest_expired_seconds Seconds the oldest grant has been past its expiry and its label could not be cleared (0 when none). More than 300 means the cleanup failed.\n");
            out.push_str("# TYPE agent_access_grant_oldest_expired_seconds gauge\n");
            out.push_str(&format!(
                "agent_access_grant_oldest_expired_seconds {:.0}\n",
                st.oldest_over_secs
            ));
        }
        out.push_str("# HELP agent_access_sweep_errors_total Failed list or clear calls of the access sweep since start.\n");
        out.push_str("# TYPE agent_access_sweep_errors_total counter\n");
        out.push_str(&format!(
            "agent_access_sweep_errors_total {}\n",
            st.sweep_errs
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_pod_patch_sets_and_clears_labels_by_expiry() {
        let broker = AccessBroker::new(vec![AccessKind::metrics_scrape(vec![
            "metrics-target".into(),
        ])]);
        let now = Utc::now();
        let active = AccessEntry {
            kind: "metrics-scrape".into(),
            target: String::new(),
            granted_at: now,
            expires_at: now + TimeDelta::minutes(10),
            approval: "abc123".into(),
        };
        let patch = access_pod_patch(&[active], &broker.kinds, now);
        assert_eq!(
            patch["metadata"]["labels"]["agent-resource.ergon.dev/access-metrics-scrape"],
            "true"
        );
        assert!(patch["metadata"]["annotations"][ACCESS_GRANTS_ANNOTATION].is_string());

        let later = now + TimeDelta::minutes(15);
        let clear_patch = access_pod_patch(&[], &broker.kinds, later);
        assert!(
            clear_patch["metadata"]["labels"]["agent-resource.ergon.dev/access-metrics-scrape"]
                .is_null()
        );
        assert!(clear_patch["metadata"]["annotations"][ACCESS_GRANTS_ANNOTATION].is_null());
    }

    #[test]
    fn custom_prefix_is_applied_to_access_kind() {
        let kind = AccessKind::metrics_scrape_with_prefix("custom.example.org/", vec![]);
        assert_eq!(kind.label_key, "custom.example.org/access-metrics-scrape");
    }

    #[tokio::test]
    async fn access_broker_metrics_render_expected_series() {
        let broker = AccessBroker::new(vec![AccessKind::metrics_scrape(vec![])]);
        broker.record_request("metrics-scrape", "issued").await;
        let mut active = BTreeMap::new();
        active.insert("metrics-scrape".to_string(), 2);
        broker.record_sweep(active, 0.0, false).await;
        let text = broker.render_metrics().await;
        assert!(
            text.contains(
                "agent_access_requests_total{kind=\"metrics-scrape\",result=\"issued\"} 1"
            )
        );
        assert!(text.contains("agent_access_grants_issued_total{kind=\"metrics-scrape\"} 1"));
        assert!(text.contains("agent_access_grants_active{kind=\"metrics-scrape\"} 2"));
    }

    #[test]
    fn validate_rejects_unallowed_or_missing_target_when_targets_configured() {
        let broker = AccessBroker::new(vec![AccessKind::metrics_scrape(vec![
            "metrics-a".into(),
            "metrics-b".into(),
        ])]);
        let now = Utc::now();

        let bad_req = AccessRequest {
            kind: "metrics-scrape".into(),
            target: "unallowed-target".into(),
            minutes: 15,
            reason: "scrape".into(),
            request_id: String::new(),
            approval_id: String::new(),
        };
        let err = broker.build_entry(&bad_req, "digest", now).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "invalid_target");

        let empty_req = AccessRequest {
            target: "   ".into(),
            ..bad_req.clone()
        };
        let err = broker.build_entry(&empty_req, "digest", now).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.code, "invalid_target");

        let ok_req = AccessRequest {
            target: "metrics-a".into(),
            ..bad_req
        };
        let entry = broker.build_entry(&ok_req, "digest", now).unwrap();
        assert_eq!(entry.target, "metrics-a");
    }

    #[test]
    fn validate_fails_closed_when_targets_empty() {
        let broker = AccessBroker::new(vec![AccessKind::metrics_scrape(vec![])]);
        let now = Utc::now();

        for target in ["", "   ", "anything"] {
            let req = AccessRequest {
                kind: "metrics-scrape".into(),
                target: target.into(),
                minutes: 15,
                reason: "scrape".into(),
                request_id: String::new(),
                approval_id: String::new(),
            };
            let err = broker.build_entry(&req, "digest", now).unwrap_err();
            assert_eq!(err.status, StatusCode::FORBIDDEN);
            assert_eq!(err.code, "target_not_allowed");
        }
    }
}

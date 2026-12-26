use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::http::{HeaderMap, header};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Trust zone classification for an authenticated MCP caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustZone {
    InClusterPod,
    InternalService,
    ExternalAgent,
}

impl fmt::Display for TrustZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InClusterPod => write!(f, "in_cluster_pod"),
            Self::InternalService => write!(f, "internal_service"),
            Self::ExternalAgent => write!(f, "external_agent"),
        }
    }
}

/// Authenticated identity for an MCP request.
///
/// Raw bearer tokens are intentionally absent from this struct so they cannot
/// accidentally be logged, serialized, or emitted in audit events.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct McpPrincipal {
    pub token_id: String,
    pub trust_zone: TrustZone,
    pub org: String,
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    pub agent: String,
}

impl McpPrincipal {
    /// Validates all identity fields strictly: required fields must be non-empty
    /// and no field may contain ASCII or Unicode control characters.
    pub fn validate(&self) -> Result<(), String> {
        validate_ident("token_id", &self.token_id)?;
        validate_ident("org", &self.org)?;
        validate_ident("workspace", &self.workspace)?;
        validate_ident("agent", &self.agent)?;
        if let Some(ref pod) = self.pod {
            validate_ident("pod", pod)?;
        }
        Ok(())
    }
}

fn validate_ident(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.trim().is_empty() {
        return Err(format!("{field} must not be whitespace only"));
    }
    if value.chars().any(char::is_control) {
        return Err(format!("{field} must not contain control characters"));
    }
    Ok(())
}

/// Errors produced during MCP bearer authentication.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpAuthError {
    #[error("missing bearer token")]
    MissingToken,
    #[error("invalid bearer token")]
    InvalidToken,
    #[error("invalid principal: {0}")]
    InvalidPrincipal(String),
    #[error("authentication backend error: {0}")]
    Backend(String),
}

/// Pluggable authenticator that resolves an HTTP request's headers into a
/// verified [`McpPrincipal`].
#[async_trait]
pub trait McpAuthenticator: Send + Sync {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<McpPrincipal, McpAuthError>;
}

/// Entry stored inside [`StaticBearerAuthenticator`].
///
/// Only the SHA-256 digest of the bearer token is retained in memory.
#[derive(Clone)]
struct StaticBearerEntry {
    digest: [u8; 32],
    principal: McpPrincipal,
}

/// Built-in static bearer token authenticator using constant-time SHA-256
/// digest comparison.
///
/// Raw tokens are hashed on insertion and discarded immediately so they are
/// never logged or leaked via `Debug`.
#[derive(Clone, Default)]
pub struct StaticBearerAuthenticator {
    entries: Vec<StaticBearerEntry>,
}

impl fmt::Debug for StaticBearerAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaticBearerAuthenticator")
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

impl StaticBearerAuthenticator {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a static bearer token for `principal`.
    ///
    /// Fails closed if the token is empty/contains control chars or if
    /// `principal.validate()` fails.
    pub fn with_token(
        mut self,
        raw_token: &str,
        principal: McpPrincipal,
    ) -> Result<Self, McpAuthError> {
        if raw_token.is_empty()
            || raw_token
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(McpAuthError::InvalidToken);
        }
        principal
            .validate()
            .map_err(McpAuthError::InvalidPrincipal)?;
        let digest = sha256_bytes(raw_token.as_bytes());
        self.entries.push(StaticBearerEntry { digest, principal });
        Ok(self)
    }

    /// Registers a pre-hashed SHA-256 token digest for `principal`.
    pub fn with_token_digest(
        mut self,
        digest: [u8; 32],
        principal: McpPrincipal,
    ) -> Result<Self, McpAuthError> {
        principal
            .validate()
            .map_err(McpAuthError::InvalidPrincipal)?;
        self.entries.push(StaticBearerEntry { digest, principal });
        Ok(self)
    }

    /// Number of registered static tokens.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns true if no tokens are registered (all requests will be denied).
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[async_trait]
impl McpAuthenticator for StaticBearerAuthenticator {
    async fn authenticate(&self, headers: &HeaderMap) -> Result<McpPrincipal, McpAuthError> {
        let token = extract_bearer_token(headers)?;
        let candidate = sha256_bytes(token.as_bytes());

        // Scan every entry in constant time so timing does not leak which token matched.
        let mut matched: Option<&McpPrincipal> = None;
        for entry in &self.entries {
            if constant_time_eq_32(&candidate, &entry.digest) {
                matched = Some(&entry.principal);
            }
        }

        let principal = matched.ok_or(McpAuthError::InvalidToken)?;
        principal
            .validate()
            .map_err(McpAuthError::InvalidPrincipal)?;
        Ok(principal.clone())
    }
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let sum = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&sum);
    out
}

/// Constant-time equality comparison for two 32-byte SHA-256 digests.
fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Extracts a bearer token from the `Authorization` header.
///
/// Rejects missing headers, non-Bearer schemes, empty tokens, whitespace, and
/// control characters.
pub fn extract_bearer_token(headers: &HeaderMap) -> Result<&str, McpAuthError> {
    let Some(raw) = headers.get(header::AUTHORIZATION) else {
        return Err(McpAuthError::MissingToken);
    };
    let val = raw.to_str().map_err(|_| McpAuthError::InvalidToken)?;
    let (scheme, rest) = val.split_once(' ').ok_or(McpAuthError::InvalidToken)?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return Err(McpAuthError::InvalidToken);
    }
    let token = rest;
    if token.is_empty() || token.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(McpAuthError::InvalidToken);
    }
    Ok(token)
}

/// Effect of an ACL rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAclEffect {
    Allow,
    Deny,
}

/// Layer reported when an ACL evaluation denies access.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpAclLayer {
    Principal,
    ExplicitDeny,
    DefaultDeny,
    TrustZone,
    Org,
    Workspace,
    Pod,
    Agent,
    Tool,
    Target,
}

impl fmt::Display for McpAclLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Principal => write!(f, "principal"),
            Self::ExplicitDeny => write!(f, "explicit_deny"),
            Self::DefaultDeny => write!(f, "default_deny"),
            Self::TrustZone => write!(f, "trust_zone"),
            Self::Org => write!(f, "org"),
            Self::Workspace => write!(f, "workspace"),
            Self::Pod => write!(f, "pod"),
            Self::Agent => write!(f, "agent"),
            Self::Tool => write!(f, "tool"),
            Self::Target => write!(f, "target"),
        }
    }
}

/// Single multi-layer ACL rule.
///
/// Every allowlist field is fail-closed: an empty vector matches NOTHING.
/// Explicit wildcard `"*"` must be configured when matching all values of a
/// string field (`orgs`, `workspaces`, `pods`, `agents`, `tools`, `targets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAclRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub effect: McpAclEffect,
    #[serde(default)]
    pub trust_zones: Vec<TrustZone>,
    #[serde(default)]
    pub orgs: Vec<String>,
    #[serde(default)]
    pub workspaces: Vec<String>,
    #[serde(default)]
    pub pods: Vec<String>,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    #[serde(default)]
    pub targets: Vec<String>,
}

impl McpAclRule {
    fn matches_trust_zone(&self, zone: TrustZone) -> bool {
        !self.trust_zones.is_empty() && self.trust_zones.contains(&zone)
    }

    fn matches_required_str(list: &[String], value: &str) -> bool {
        if list.is_empty() {
            return false;
        }
        list.iter().any(|entry| entry == "*" || entry == value)
    }

    fn matches_optional_str(list: &[String], value: Option<&str>) -> bool {
        if list.is_empty() {
            return false;
        }
        if list.iter().any(|entry| entry == "*") {
            return true;
        }
        match value {
            Some(v) => list.iter().any(|entry| entry == v),
            None => false,
        }
    }

    /// Returns `true` if every layer matches `(principal, tool, target)`.
    pub fn matches(&self, principal: &McpPrincipal, tool: &str, target: Option<&str>) -> bool {
        self.first_mismatch(principal, tool, target).is_none()
    }

    /// Returns the first layer that does not match, or `None` if all layers match.
    fn first_mismatch(
        &self,
        principal: &McpPrincipal,
        tool: &str,
        target: Option<&str>,
    ) -> Option<McpAclLayer> {
        if !self.matches_trust_zone(principal.trust_zone) {
            return Some(McpAclLayer::TrustZone);
        }
        if !Self::matches_required_str(&self.orgs, &principal.org) {
            return Some(McpAclLayer::Org);
        }
        if !Self::matches_required_str(&self.workspaces, &principal.workspace) {
            return Some(McpAclLayer::Workspace);
        }
        if !Self::matches_optional_str(&self.pods, principal.pod.as_deref()) {
            return Some(McpAclLayer::Pod);
        }
        if !Self::matches_required_str(&self.agents, &principal.agent) {
            return Some(McpAclLayer::Agent);
        }
        if !Self::matches_required_str(&self.tools, tool) {
            return Some(McpAclLayer::Tool);
        }
        if !Self::matches_optional_str(&self.targets, target) {
            return Some(McpAclLayer::Target);
        }
        None
    }

    /// Checks whether this rule matches `(principal, tool)` for tool listing
    /// (requires `targets` to be non-empty, without requiring a specific target).
    fn matches_for_list(&self, principal: &McpPrincipal, tool: &str) -> bool {
        self.matches_trust_zone(principal.trust_zone)
            && Self::matches_required_str(&self.orgs, &principal.org)
            && Self::matches_required_str(&self.workspaces, &principal.workspace)
            && Self::matches_optional_str(&self.pods, principal.pod.as_deref())
            && Self::matches_required_str(&self.agents, &principal.agent)
            && Self::matches_required_str(&self.tools, tool)
            && !self.targets.is_empty()
    }

    /// Checks whether this `Deny` rule blocks `(principal, tool)` across all targets.
    fn denies_all_targets_for_list(&self, principal: &McpPrincipal, tool: &str) -> bool {
        self.effect == McpAclEffect::Deny
            && self.matches_trust_zone(principal.trust_zone)
            && Self::matches_required_str(&self.orgs, &principal.org)
            && Self::matches_required_str(&self.workspaces, &principal.workspace)
            && Self::matches_optional_str(&self.pods, principal.pod.as_deref())
            && Self::matches_required_str(&self.agents, &principal.agent)
            && Self::matches_required_str(&self.tools, tool)
            && self.targets.iter().any(|entry| entry == "*")
    }
}

/// Outcome of an [`McpAclPolicy`] evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "decision")]
pub enum McpAclDecision {
    Allow,
    Deny { layer: McpAclLayer, reason: String },
}

impl McpAclDecision {
    pub fn is_allow(&self) -> bool {
        matches!(self, Self::Allow)
    }

    pub fn layer(&self) -> Option<McpAclLayer> {
        match self {
            Self::Allow => None,
            Self::Deny { layer, .. } => Some(*layer),
        }
    }

    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Allow => None,
            Self::Deny { reason, .. } => Some(reason.as_str()),
        }
    }
}

/// Fail-closed multi-layer ACL policy.
///
/// - Empty rule sets deny all requests.
/// - Empty allowlist fields within a rule match nothing.
/// - Any matching `Deny` rule overrides all `Allow` rules at every layer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAclPolicy {
    #[serde(default)]
    pub rules: Vec<McpAclRule>,
}

impl McpAclPolicy {
    pub fn new(rules: Vec<McpAclRule>) -> Self {
        Self { rules }
    }

    /// Empty default-deny policy.
    pub fn deny_all() -> Self {
        Self { rules: Vec::new() }
    }

    /// Evaluates `(principal, tool, target)` against all rules.
    ///
    /// Returns [`McpAclDecision::Allow`] only if `principal` is valid, zero
    /// `Deny` rules match, and at least one `Allow` rule matches every layer.
    pub fn evaluate(
        &self,
        principal: &McpPrincipal,
        tool: &str,
        target: Option<&str>,
    ) -> McpAclDecision {
        if let Err(err) = principal.validate() {
            return McpAclDecision::Deny {
                layer: McpAclLayer::Principal,
                reason: err,
            };
        }
        if tool.is_empty() || tool.chars().any(char::is_control) {
            return McpAclDecision::Deny {
                layer: McpAclLayer::Tool,
                reason: "invalid tool name".to_string(),
            };
        }
        if let Some(t) = target
            && (t.is_empty() || t.chars().any(char::is_control))
        {
            return McpAclDecision::Deny {
                layer: McpAclLayer::Target,
                reason: "invalid target value".to_string(),
            };
        }

        // Explicit Deny always wins across every rule and layer.
        for rule in &self.rules {
            if rule.effect == McpAclEffect::Deny && rule.matches(principal, tool, target) {
                let reason = match &rule.id {
                    Some(id) => format!("explicit deny rule '{id}' matched"),
                    None => "explicit deny rule matched".to_string(),
                };
                return McpAclDecision::Deny {
                    layer: McpAclLayer::ExplicitDeny,
                    reason,
                };
            }
        }

        let mut deepest_mismatch: Option<(usize, McpAclLayer)> = None;
        for rule in &self.rules {
            if rule.effect != McpAclEffect::Allow {
                continue;
            }
            match rule.first_mismatch(principal, tool, target) {
                None => return McpAclDecision::Allow,
                Some(layer) => {
                    let rank = layer_rank(layer);
                    if deepest_mismatch.is_none_or(|(best, _)| rank > best) {
                        deepest_mismatch = Some((rank, layer));
                    }
                }
            }
        }

        let layer = deepest_mismatch
            .map(|(_, l)| l)
            .unwrap_or(McpAclLayer::DefaultDeny);
        let reason = if self.rules.is_empty() {
            "no ACL rules configured (fail-closed default deny)".to_string()
        } else {
            format!("no allow rule matched at layer '{layer}'")
        };
        McpAclDecision::Deny { layer, reason }
    }

    /// Returns the subset of `catalog` tools that `principal` is allowed to
    /// discover via `tools/list`.
    ///
    /// A tool is included when at least one `Allow` rule matches `(principal, tool)`
    /// with a non-empty `targets` allowlist and no `Deny` rule blocks all targets.
    /// Individual `tools/call` invocations still enforce exact target matching.
    pub fn allowed_tools(&self, principal: &McpPrincipal, catalog: &[&str]) -> Vec<String> {
        if principal.validate().is_err() {
            return Vec::new();
        }
        let mut allowed = Vec::new();
        for &tool in catalog {
            let denied_all = self
                .rules
                .iter()
                .any(|rule| rule.denies_all_targets_for_list(principal, tool));
            if denied_all {
                continue;
            }
            let permitted = self.rules.iter().any(|rule| {
                rule.effect == McpAclEffect::Allow && rule.matches_for_list(principal, tool)
            });
            if permitted {
                allowed.push(tool.to_string());
            }
        }
        allowed
    }
}

fn layer_rank(layer: McpAclLayer) -> usize {
    match layer {
        McpAclLayer::DefaultDeny => 0,
        McpAclLayer::Principal => 1,
        McpAclLayer::TrustZone => 2,
        McpAclLayer::Org => 3,
        McpAclLayer::Workspace => 4,
        McpAclLayer::Pod => 5,
        McpAclLayer::Agent => 6,
        McpAclLayer::Tool => 7,
        McpAclLayer::Target => 8,
        McpAclLayer::ExplicitDeny => 9,
    }
}

/// Error returned when a principal exceeds its rate limit budget.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("rate limit exceeded; retry after {retry_after_secs}s")]
pub struct McpRateLimitError {
    pub retry_after_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PrincipalRateKey {
    token_id: String,
    org: String,
    workspace: String,
    agent: String,
}

impl From<&McpPrincipal> for PrincipalRateKey {
    fn from(p: &McpPrincipal) -> Self {
        Self {
            token_id: p.token_id.clone(),
            org: p.org.clone(),
            workspace: p.workspace.clone(),
            agent: p.agent.clone(),
        }
    }
}

#[derive(Debug)]
struct WindowEntry {
    window_start: Instant,
    count: usize,
}

/// Per-principal fixed-window rate limiter.
///
/// Fails closed if `max_requests == 0` or `window` is zero.
#[derive(Clone)]
pub struct McpRateLimiter {
    max_requests: usize,
    window: Duration,
    max_entries: usize,
    state: Arc<Mutex<HashMap<PrincipalRateKey, WindowEntry>>>,
}

impl McpRateLimiter {
    pub const DEFAULT_MAX_ENTRIES: usize = 4096;

    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self::with_max_entries(max_requests, window, Self::DEFAULT_MAX_ENTRIES)
    }

    pub fn with_max_entries(max_requests: usize, window: Duration, max_entries: usize) -> Self {
        Self {
            max_requests,
            window,
            max_entries: max_entries.max(1),
            state: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Checks and consumes one request unit for `principal`.
    pub fn check(&self, principal: &McpPrincipal) -> Result<(), McpRateLimitError> {
        self.check_at(principal, Instant::now())
    }

    /// Deterministic clock entry point for unit tests.
    pub fn check_at(
        &self,
        principal: &McpPrincipal,
        now: Instant,
    ) -> Result<(), McpRateLimitError> {
        if self.max_requests == 0 || self.window.is_zero() {
            return Err(McpRateLimitError {
                retry_after_secs: 1,
            });
        }

        let key = PrincipalRateKey::from(principal);
        let mut map = self.state.lock().unwrap_or_else(|e| e.into_inner());

        if map.len() >= self.max_entries && !map.contains_key(&key) {
            map.retain(|_, entry| now.duration_since(entry.window_start) < self.window);
            if map.len() >= self.max_entries {
                return Err(McpRateLimitError {
                    retry_after_secs: self.window.as_secs().max(1),
                });
            }
        }

        let entry = map.entry(key).or_insert(WindowEntry {
            window_start: now,
            count: 0,
        });

        let elapsed = now.duration_since(entry.window_start);
        if elapsed >= self.window {
            entry.window_start = now;
            entry.count = 1;
            return Ok(());
        }

        if entry.count >= self.max_requests {
            let remaining = self.window.saturating_sub(elapsed);
            let retry_after_secs = remaining.as_secs().max(1);
            return Err(McpRateLimitError { retry_after_secs });
        }

        entry.count += 1;
        Ok(())
    }
}

/// Secret-safe structured audit record emitted for every MCP `tools/call`.
///
/// Bearer tokens and raw `Authorization` headers must never appear in this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpAuditEvent {
    pub timestamp: DateTime<Utc>,
    pub token_id: String,
    pub trust_zone: TrustZone,
    pub org: String,
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    pub agent: String,
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub decision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_layer: Option<McpAclLayer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl McpAuditEvent {
    pub fn from_principal(
        principal: &McpPrincipal,
        tool: impl Into<String>,
        target: Option<String>,
        decision: impl Into<String>,
        deny_layer: Option<McpAclLayer>,
        approval_id: Option<String>,
        reason: Option<String>,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            token_id: principal.token_id.clone(),
            trust_zone: principal.trust_zone,
            org: principal.org.clone(),
            workspace: principal.workspace.clone(),
            pod: principal.pod.clone(),
            agent: principal.agent.clone(),
            tool: tool.into(),
            target,
            decision: decision.into(),
            deny_layer,
            approval_id,
            reason,
        }
    }
}

/// Pluggable sink for structured [`McpAuditEvent`] records.
pub trait McpAuditSink: Send + Sync {
    fn emit(&self, event: McpAuditEvent);
}

/// Audit sink that discards all events.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopAuditSink;

impl McpAuditSink for NoopAuditSink {
    fn emit(&self, _event: McpAuditEvent) {}
}

/// Audit sink that writes one JSON line per event to stderr.
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonStderrAuditSink;

impl McpAuditSink for JsonStderrAuditSink {
    fn emit(&self, event: McpAuditEvent) {
        if let Ok(line) = serde_json::to_string(&event) {
            eprintln!("{line}");
        }
    }
}

/// In-memory audit sink for tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryAuditSink {
    events: Arc<Mutex<Vec<McpAuditEvent>>>,
}

impl InMemoryAuditSink {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> Vec<McpAuditEvent> {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

impl McpAuditSink for InMemoryAuditSink {
    fn emit(&self, event: McpAuditEvent) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn sample_principal(zone: TrustZone) -> McpPrincipal {
        McpPrincipal {
            token_id: "tok-alpha".to_string(),
            trust_zone: zone,
            org: "acme".to_string(),
            workspace: "ws-1".to_string(),
            pod: Some("agent-pod-1".to_string()),
            agent: "planner".to_string(),
        }
    }

    fn base_allow_rule() -> McpAclRule {
        McpAclRule {
            id: Some("allow-alpha".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["acme".to_string()],
            workspaces: vec!["ws-1".to_string()],
            pods: vec!["agent-pod-1".to_string()],
            agents: vec!["planner".to_string()],
            tools: vec!["resource_self".to_string(), "ssh_lease".to_string()],
            targets: vec!["*".to_string()],
        }
    }

    #[test]
    fn principal_validation_rejects_empty_and_control_chars() {
        let mut p = sample_principal(TrustZone::InClusterPod);
        assert!(p.validate().is_ok());

        p.token_id = String::new();
        assert!(p.validate().is_err());

        p = sample_principal(TrustZone::InClusterPod);
        p.org = "acme\nline2".to_string();
        assert!(p.validate().is_err());

        p = sample_principal(TrustZone::InClusterPod);
        p.pod = Some("".to_string());
        assert!(p.validate().is_err());

        p = sample_principal(TrustZone::InClusterPod);
        p.agent = "   ".to_string();
        assert!(p.validate().is_err());
    }

    #[tokio::test]
    async fn static_bearer_authenticator_validates_and_hides_raw_tokens() {
        let secret = "super-secret-bearer-token-xyz";
        let auth = StaticBearerAuthenticator::new()
            .with_token(secret, sample_principal(TrustZone::InClusterPod))
            .expect("register token");

        let debug_str = format!("{auth:?}");
        assert!(!debug_str.contains(secret));

        let mut headers = HeaderMap::new();
        assert_eq!(
            auth.authenticate(&headers).await,
            Err(McpAuthError::MissingToken)
        );

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic dXNlcjpwYXNz"),
        );
        assert_eq!(
            auth.authenticate(&headers).await,
            Err(McpAuthError::InvalidToken)
        );

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong-token"),
        );
        assert_eq!(
            auth.authenticate(&headers).await,
            Err(McpAuthError::InvalidToken)
        );

        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
        );
        let principal = auth.authenticate(&headers).await.expect("valid token");
        assert_eq!(principal.token_id, "tok-alpha");
    }

    #[test]
    fn acl_policy_fails_closed_on_empty_policy_and_empty_fields() {
        let p = sample_principal(TrustZone::InClusterPod);

        let empty_policy = McpAclPolicy::deny_all();
        let d = empty_policy.evaluate(&p, "resource_self", None);
        assert_eq!(d.layer(), Some(McpAclLayer::DefaultDeny));

        // Each empty allowlist field must match nothing.
        let mut r = base_allow_rule();
        r.trust_zones.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );

        let mut r = base_allow_rule();
        r.orgs.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );

        let mut r = base_allow_rule();
        r.workspaces.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );

        let mut r = base_allow_rule();
        r.pods.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );

        let mut r = base_allow_rule();
        r.agents.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );

        let mut r = base_allow_rule();
        r.tools.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );

        let mut r = base_allow_rule();
        r.targets.clear();
        assert!(
            !McpAclPolicy::new(vec![r])
                .evaluate(&p, "resource_self", None)
                .is_allow()
        );
    }

    #[test]
    fn acl_policy_explicit_deny_overrides_allow() {
        let p = sample_principal(TrustZone::InClusterPod);
        let allow = base_allow_rule();
        let deny = McpAclRule {
            id: Some("deny-ssh".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["ssh_lease".to_string()],
            targets: vec!["node-prod".to_string()],
        };
        let policy = McpAclPolicy::new(vec![allow, deny]);

        assert!(policy.evaluate(&p, "resource_self", None).is_allow());
        assert!(
            policy
                .evaluate(&p, "ssh_lease", Some("node-dev"))
                .is_allow()
        );

        let denied = policy.evaluate(&p, "ssh_lease", Some("node-prod"));
        assert!(!denied.is_allow());
        assert_eq!(denied.layer(), Some(McpAclLayer::ExplicitDeny));
        assert!(denied.reason().unwrap().contains("deny-ssh"));
    }

    #[test]
    fn acl_policy_allowed_tools_filters_catalog_and_respects_wildcard_deny() {
        let p = sample_principal(TrustZone::InClusterPod);
        let mut allow = base_allow_rule();
        allow.targets = vec!["node-a".to_string()];

        let deny_ssh = McpAclRule {
            id: Some("deny-all-ssh".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["ssh_lease".to_string()],
            targets: vec!["*".to_string()],
        };

        let policy = McpAclPolicy::new(vec![allow, deny_ssh]);
        let catalog = ["resource_self", "ssh_lease", "access_grant"];
        let allowed = policy.allowed_tools(&p, &catalog);
        assert_eq!(allowed, vec!["resource_self".to_string()]);
    }

    #[test]
    fn rate_limiter_enforces_window_and_fails_closed_on_zero_budget() {
        let p = sample_principal(TrustZone::ExternalAgent);
        let t0 = Instant::now();

        let closed = McpRateLimiter::new(0, Duration::from_secs(60));
        assert!(closed.check_at(&p, t0).is_err());

        let limiter = McpRateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check_at(&p, t0).is_ok());
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(5)).is_ok());
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(10)).is_err());
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(61)).is_ok());
    }
}

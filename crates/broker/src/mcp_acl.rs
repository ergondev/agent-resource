use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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
    /// Validates all identity fields strictly: required fields must be non-empty,
    /// `InClusterPod` principals must declare a non-empty `pod`, and no field may
    /// contain disallowed characters.
    pub fn validate(&self) -> Result<(), String> {
        validate_ident("token_id", &self.token_id)?;
        validate_ident("org", &self.org)?;
        validate_ident("workspace", &self.workspace)?;
        validate_ident("agent", &self.agent)?;
        match (&self.trust_zone, &self.pod) {
            (TrustZone::InClusterPod, None) => {
                return Err("pod must be set for in_cluster_pod trust_zone".to_string());
            }
            (_, Some(pod)) => validate_ident("pod", pod)?,
            (_, None) => {}
        }
        Ok(())
    }
}

/// Maximum length for principal identifier fields.
pub const MAX_PRINCIPAL_IDENT_LEN: usize = 256;
/// Maximum length for audit event string fields (`tool`, `target`, `reason`, `approval_id`, etc.).
pub const MAX_AUDIT_FIELD_LEN: usize = 256;

fn validate_ident(field: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("{field} must not be empty"));
    }
    if value.len() > MAX_PRINCIPAL_IDENT_LEN {
        return Err(format!(
            "{field} exceeds maximum length of {MAX_PRINCIPAL_IDENT_LEN}"
        ));
    }
    if value.trim() != value {
        return Err(format!(
            "{field} must not contain leading or trailing whitespace"
        ));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "{field} must contain only ASCII [A-Za-z0-9._-] characters"
        ));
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
    #[error("duplicate bearer token")]
    DuplicateToken,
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
        if self
            .entries
            .iter()
            .any(|e| constant_time_eq_32(&e.digest, &digest))
        {
            return Err(McpAuthError::DuplicateToken);
        }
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
        if self
            .entries
            .iter()
            .any(|e| constant_time_eq_32(&e.digest, &digest))
        {
            return Err(McpAuthError::DuplicateToken);
        }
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

/// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to `IpAddr::V4(a.b.c.d)`.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Parsed IPv4 or IPv6 CIDR prefix for ACL target containment and overlap checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

impl IpCidr {
    /// Parses `a.b.c.d/p`, `a.b.c.d` (`/32`), `addr6/p`, or `addr6` (`/128`).
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() {
            return None;
        }
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part.parse().ok()?;
            let prefix: u8 = prefix_part.parse().ok()?;
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => {
                    let mask = ipv4_mask(prefix);
                    Some(Self::V4 {
                        network: u32::from_be_bytes(v4.octets()) & mask,
                        prefix,
                    })
                }
                IpAddr::V6(v6) if prefix <= 128 => {
                    if prefix >= 96
                        && let Some(v4) = v6.to_ipv4_mapped()
                    {
                        let v4_prefix = prefix - 96;
                        let mask = ipv4_mask(v4_prefix);
                        return Some(Self::V4 {
                            network: u32::from_be_bytes(v4.octets()) & mask,
                            prefix: v4_prefix,
                        });
                    }
                    let mask = ipv6_mask(prefix);
                    Some(Self::V6 {
                        network: u128::from_be_bytes(v6.octets()) & mask,
                        prefix,
                    })
                }
                _ => None,
            }
        } else {
            let ip: IpAddr = s.parse().ok()?;
            match canonicalize_ip(ip) {
                IpAddr::V4(v4) => Some(Self::V4 {
                    network: u32::from_be_bytes(v4.octets()),
                    prefix: 32,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    network: u128::from_be_bytes(v6.octets()),
                    prefix: 128,
                }),
            }
        }
    }

    /// Returns `true` if `self` completely contains `other` (`other` is a subnet of or equal to `self`).
    pub fn contains_cidr(&self, other: &Self) -> bool {
        match (*self, *other) {
            (
                Self::V4 {
                    network: n1,
                    prefix: p1,
                },
                Self::V4 {
                    network: n2,
                    prefix: p2,
                },
            ) => p1 <= p2 && (n2 & ipv4_mask(p1)) == n1,
            (
                Self::V6 {
                    network: n1,
                    prefix: p1,
                },
                Self::V6 {
                    network: n2,
                    prefix: p2,
                },
            ) => p1 <= p2 && (n2 & ipv6_mask(p1)) == n1,
            _ => false,
        }
    }

    /// Returns `true` if `self` contains the given IP address.
    ///
    /// Canonicalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4 first
    /// so dual-stack listeners match IPv4 CIDRs consistently.
    pub fn contains_ip(&self, ip: IpAddr) -> bool {
        let host = match canonicalize_ip(ip) {
            IpAddr::V4(v4) => Self::V4 {
                network: u32::from_be_bytes(v4.octets()),
                prefix: 32,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: u128::from_be_bytes(v6.octets()),
                prefix: 128,
            },
        };
        self.contains_cidr(&host)
    }

    /// Returns `true` if `self` and `other` share at least one IP address.
    pub fn overlaps(&self, other: &Self) -> bool {
        self.contains_cidr(other) || other.contains_cidr(self)
    }

    /// Returns canonical string representation (`network/prefix`).
    pub fn canonical_string(&self) -> String {
        match *self {
            Self::V4 { network, prefix } => format!("{}/{}", Ipv4Addr::from(network), prefix),
            Self::V6 { network, prefix } => format!("{}/{}", Ipv6Addr::from(network), prefix),
        }
    }
}

const fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        !0u32 << (32 - prefix)
    }
}

const fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        !0u128 << (128 - prefix)
    }
}

/// Single multi-layer ACL rule.
///
/// Every allowlist field is fail-closed: an empty vector matches NOTHING.
/// Explicit wildcard `"*"` must be configured when matching all values of a
/// string field (`orgs`, `workspaces`, `pods`, `agents`, `tools`, `targets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAclRule {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub effect: McpAclEffect,
    pub trust_zones: Vec<TrustZone>,
    pub orgs: Vec<String>,
    pub workspaces: Vec<String>,
    pub pods: Vec<String>,
    pub agents: Vec<String>,
    pub tools: Vec<String>,
    pub targets: Vec<String>,
}

fn is_integer_or_hex_ip(raw: &str) -> bool {
    let s = raw.trim_end_matches('.');
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn is_numeric_hex_or_x_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    label
        .bytes()
        .all(|b| b.is_ascii_digit() || b == b'x' || b == b'X')
}

fn is_malformed_dotted_ipv4(raw: &str) -> bool {
    let s = raw.trim_end_matches('.');
    let had_trailing_dot = s.len() != raw.len();
    if s.is_empty() || !s.contains('.') {
        return false;
    }
    if s.parse::<Ipv4Addr>().is_ok() {
        return had_trailing_dot;
    }
    if s.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return true;
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() >= 2 && parts.iter().all(|p| is_numeric_hex_or_x_label(p)) {
        return true;
    }
    if parts.len() == 4 {
        // Reject IPv4-like patterns such as "10.0.0.x" where the first 3 dotted labels
        // are numeric octets.
        if parts[..3]
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        {
            return true;
        }
    }
    false
}

fn is_ip_dash_range(s: &str) -> bool {
    if let Some((raw_start, raw_end)) = s.split_once('-') {
        let start = raw_start.trim();
        let end = raw_end.trim();
        let start_is_ip = start.parse::<IpAddr>().is_ok() || is_malformed_dotted_ipv4(start);
        let end_is_ip_or_octet = end.parse::<IpAddr>().is_ok()
            || is_malformed_dotted_ipv4(end)
            || (!end.is_empty() && end.bytes().all(|b| b.is_ascii_digit()));
        !start.is_empty() && !end.is_empty() && start_is_ip && end_is_ip_or_octet
    } else {
        false
    }
}

fn validate_non_cidr_target_part(label: &str, item: &str, part: &str) -> Result<(), String> {
    if part.chars().any(char::is_whitespace) {
        return Err(format!(
            "rule '{label}': targets entry {item:?} must not contain whitespace"
        ));
    }
    if part.contains(',') {
        return Err(format!(
            "rule '{label}': targets entry {item:?} must not contain ',' (use separate list entries)"
        ));
    }
    if part.contains(':') {
        return Err(format!(
            "rule '{label}': targets entry {item:?} contains ':' but is not a valid IPv6 address or CIDR"
        ));
    }
    if is_integer_or_hex_ip(part) {
        return Err(format!(
            "rule '{label}': targets entry {item:?} uses unsupported integer or hex IP form (use dotted IPv4/CIDR)"
        ));
    }
    if is_malformed_dotted_ipv4(part) {
        return Err(format!(
            "rule '{label}': targets entry {item:?} is a malformed IPv4 address"
        ));
    }
    if is_ip_dash_range(part) {
        return Err(format!(
            "rule '{label}': targets entry {item:?} uses unsupported IP range syntax (use CIDR notation)"
        ));
    }
    Ok(())
}

fn validate_target_rule_entry(label: &str, item: &str) -> Result<(), String> {
    if item == "*" {
        return Ok(());
    }
    if item.chars().any(char::is_whitespace) {
        return Err(format!(
            "rule '{label}': targets entry {item:?} must not contain whitespace"
        ));
    }
    if item.contains(',') {
        return Err(format!(
            "rule '{label}': targets entry {item:?} must not contain ',' (use separate list entries)"
        ));
    }
    if IpCidr::parse(item).is_some() {
        return Ok(());
    }
    if item.contains('/') {
        let segments: Vec<&str> = item.split('/').collect();
        if segments.len() < 2 || segments.iter().any(|s| s.is_empty()) {
            return Err(format!(
                "rule '{label}': targets entry {item:?} is malformed"
            ));
        }
        // Reject invalid CIDR strings such as "10.0.0.0/33", "2001:db8::/129",
        // "167772165/32", "0x0a000005/32", or "10.0.x.x/16".
        let left = segments[0];
        let looks_like_ip = left.parse::<IpAddr>().is_ok()
            || left.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || is_integer_or_hex_ip(left)
            || is_malformed_dotted_ipv4(left)
            || left.contains(':');
        if looks_like_ip {
            return Err(format!(
                "rule '{label}': targets entry {item:?} is not a valid IP CIDR"
            ));
        }
        // Only allow "*" as the final segment (e.g. "kind/*", "project/p1/*").
        for (idx, seg) in segments.iter().enumerate() {
            let is_last = idx + 1 == segments.len();
            if seg.contains('*') && !(is_last && *seg == "*") {
                return Err(format!(
                    "rule '{label}': targets entry {item:?} uses unsupported partial wildcard"
                ));
            }
            if *seg != "*" && !(segments.len() == 2 && is_last && IpCidr::parse(seg).is_some()) {
                validate_non_cidr_target_part(label, item, seg)?;
            }
        }
        return Ok(());
    }
    if item.contains('*') {
        return Err(format!(
            "rule '{label}': targets entry {item:?} uses unsupported partial wildcard"
        ));
    }
    validate_non_cidr_target_part(label, item, item)?;
    Ok(())
}

impl McpAclRule {
    /// Validates that no match layer is empty and no string entry is empty,
    /// malformed, an invalid CIDR, or an unsupported partial wildcard.
    pub fn validate(&self) -> Result<(), String> {
        let label = self.id.as_deref().unwrap_or("<unnamed>");
        if self.trust_zones.is_empty() {
            return Err(format!("rule '{label}': trust_zones must not be empty"));
        }
        for (field, list) in [
            ("orgs", &self.orgs),
            ("workspaces", &self.workspaces),
            ("pods", &self.pods),
            ("agents", &self.agents),
            ("tools", &self.tools),
            ("targets", &self.targets),
        ] {
            if list.is_empty() {
                return Err(format!("rule '{label}': {field} must not be empty"));
            }
            for item in list {
                if item.is_empty() || item.trim() != item || item.chars().any(char::is_control) {
                    return Err(format!(
                        "rule '{label}': {field} contains empty, whitespace-padded, or control-char entry"
                    ));
                }
                if field == "targets" {
                    validate_target_rule_entry(label, item)?;
                } else if item.contains('*') && item != "*" {
                    return Err(format!(
                        "rule '{label}': {field} entry {item:?} uses unsupported partial wildcard"
                    ));
                }
            }
        }
        Ok(())
    }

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

    fn matches_target_for_allow(list: &[String], value: Option<&str>) -> bool {
        if list.is_empty() {
            return false;
        }
        if list.iter().any(|entry| entry == "*") {
            return true;
        }
        let Some(v) = value else {
            return false;
        };
        let req_cidr = IpCidr::parse(v);
        let req_composite = if req_cidr.is_none() {
            v.split_once('/')
        } else {
            None
        };
        list.iter().any(|entry| {
            if entry == v {
                return true;
            }
            if let (Some(rule_cidr), Some(rc)) = (IpCidr::parse(entry), req_cidr) {
                return rule_cidr.contains_cidr(&rc);
            }
            // Composite/hierarchical prefix wildcard: "{prefix}/*" matches any target
            // starting with "{prefix}/" (e.g. "db-read/*", "project/p1/*").
            if let Some(prefix) = entry.strip_suffix("/*")
                && let Some(rest) = v.strip_prefix(prefix)
                && rest.starts_with('/')
            {
                return true;
            }
            // Composite access target "{kind}/{target}" (or "{kind}/*") is matched by "{kind}/*".
            if let Some((kind, _)) = req_composite
                && let Some((ek, et)) = entry.split_once('/')
                && et == "*"
                && ek == kind
            {
                return true;
            }
            false
        })
    }

    fn matches_target_for_deny(list: &[String], value: Option<&str>) -> bool {
        if list.is_empty() {
            return false;
        }
        if list.iter().any(|entry| entry == "*") {
            return true;
        }
        // Fail closed: when a target-scoped Deny rule matches principal & tool,
        // a targetless call (e.g. broad "revoke all") must be denied rather than
        // bypassing the target-scoped Deny.
        let Some(v) = value else {
            return true;
        };
        let req_cidr = IpCidr::parse(v);
        let req_composite = if req_cidr.is_none() {
            v.split_once('/')
        } else {
            None
        };
        list.iter().any(|entry| {
            if entry == v {
                return true;
            }
            // Hierarchical prefix wildcard Deny "{prefix}/*" blocks any "{prefix}/..." target.
            if let Some(prefix) = entry.strip_suffix("/*")
                && let Some(rest) = v.strip_prefix(prefix)
                && rest.starts_with('/')
            {
                return true;
            }
            // Hierarchical parent Deny "{prefix}" blocks child targets "{prefix}/...".
            if req_cidr.is_none()
                && IpCidr::parse(entry).is_none()
                && let Some(rest) = v.strip_prefix(entry)
                && rest.starts_with('/')
            {
                return true;
            }
            // Targetless prefix request "{prefix}/*" is blocked fail-closed by any Deny under "{prefix}/...".
            if let Some(req_prefix) = v.strip_suffix("/*")
                && let Some(rest) = entry.strip_prefix(req_prefix)
                && rest.starts_with('/')
            {
                return true;
            }
            if let (Some(rule_cidr), Some(rc)) = (IpCidr::parse(entry), req_cidr) {
                return rule_cidr.overlaps(&rc);
            }
            if let Some((req_kind, req_target)) = req_composite {
                if let Some(entry_cidr) = IpCidr::parse(entry) {
                    // Bare IP/CIDR Deny rule:
                    // - blocks targetless "{kind}/*" fail-closed
                    // - blocks "{kind}/{target}" when target parses as an overlapping IP/CIDR
                    //   (or matches literally).
                    if req_target == "*" || entry == req_target || entry == req_kind {
                        return true;
                    }
                    if let Some(target_cidr) = IpCidr::parse(req_target)
                        && entry_cidr.overlaps(&target_cidr)
                    {
                        return true;
                    }
                } else if let Some((ek, et)) = entry.split_once('/') {
                    // Deny "{kind}/*" blocks any "{kind}/{target}" or "{kind}/*".
                    if ek == req_kind && et == "*" {
                        return true;
                    }
                    // Targetless "{kind}/*" request is blocked by any "{kind}/{specific}" Deny.
                    if req_target == "*" && ek == req_kind {
                        return true;
                    }
                    // Composite IP/CIDR Deny "{kind}/{ip}" overlaps "{kind}/{target_ip}".
                    if ek == req_kind
                        && let (Some(et_cidr), Some(rt_cidr)) =
                            (IpCidr::parse(et), IpCidr::parse(req_target))
                        && et_cidr.overlaps(&rt_cidr)
                    {
                        return true;
                    }
                } else {
                    // Bare target-scoped Deny (e.g. "prod-db" or "prod"):
                    // - blocks targetless "{kind}/*" fail-closed
                    // - blocks "{kind}/{target}" if entry matches target, kind,
                    //   or any path segment in a hierarchical target (e.g. "project/prod/thread/x").
                    if req_target == "*"
                        || entry == req_target
                        || entry == req_kind
                        || v.split('/').any(|seg| seg == entry)
                    {
                        return true;
                    }
                }
            } else if IpCidr::parse(entry).is_none()
                && let Some((ek, et)) = entry.split_once('/')
            {
                // Bare non-composite request target (e.g. access_status filter "prod-db" or "db-read")
                // is blocked fail-closed by a composite Deny "{kind}/{target}" whose kind or target matches.
                if ek == v || et == v {
                    return true;
                }
                if let (Some(et_cidr), Some(rc)) = (IpCidr::parse(et), req_cidr)
                    && et_cidr.overlaps(&rc)
                {
                    return true;
                }
            }
            false
        })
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
        let target_ok = match self.effect {
            McpAclEffect::Allow => Self::matches_target_for_allow(&self.targets, target),
            McpAclEffect::Deny => Self::matches_target_for_deny(&self.targets, target),
        };
        if !target_ok {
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
#[serde(deny_unknown_fields)]
pub struct McpAclPolicy {
    #[serde(default)]
    pub rules: Vec<McpAclRule>,
}

impl McpAclPolicy {
    pub fn new(rules: Vec<McpAclRule>) -> Self {
        Self { rules }
    }

    /// Constructs and validates an [`McpAclPolicy`], rejecting any rule with
    /// empty or malformed match layers.
    pub fn try_new(rules: Vec<McpAclRule>) -> Result<Self, String> {
        let policy = Self { rules };
        policy.validate()?;
        Ok(policy)
    }

    /// Validates all rules in the policy.
    pub fn validate(&self) -> Result<(), String> {
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }

    /// Empty default-deny policy.
    pub fn deny_all() -> Self {
        Self { rules: Vec::new() }
    }

    /// Evaluates `(principal, tool, targets)` across the full normalized target set.
    ///
    /// - If `targets` is empty, evaluates `(principal, tool, None)`.
    /// - If `targets` is non-empty, requires zero matching `Deny` rules on ANY target
    ///   and at least one matching `Allow` rule on EVERY target.
    pub fn evaluate_targets(
        &self,
        principal: &McpPrincipal,
        tool: &str,
        targets: &[String],
    ) -> McpAclDecision {
        if targets.is_empty() {
            return self.evaluate(principal, tool, None);
        }
        // Check Deny across all targets first so explicit Deny always takes precedence.
        for t in targets {
            let decision = self.evaluate(principal, tool, Some(t.as_str()));
            if decision.layer() == Some(McpAclLayer::ExplicitDeny) {
                return decision;
            }
        }
        for t in targets {
            let decision = self.evaluate(principal, tool, Some(t.as_str()));
            if !decision.is_allow() {
                return decision;
            }
        }
        McpAclDecision::Allow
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
            && (t.is_empty() || t.trim() != t || t.chars().any(char::is_control))
        {
            return McpAclDecision::Deny {
                layer: McpAclLayer::Target,
                reason: "invalid target value".to_string(),
            };
        }

        // Fail closed if any Deny rule is malformed (e.g. empty match layer).
        for rule in &self.rules {
            if rule.effect == McpAclEffect::Deny
                && let Err(err) = rule.validate()
            {
                return McpAclDecision::Deny {
                    layer: McpAclLayer::ExplicitDeny,
                    reason: format!("invalid deny rule fails closed: {err}"),
                };
            }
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

#[derive(Debug)]
struct SlidingWindowEntry {
    timestamps: VecDeque<Instant>,
    in_flight: usize,
    notify: Arc<tokio::sync::Notify>,
}

impl Default for SlidingWindowEntry {
    fn default() -> Self {
        Self {
            timestamps: VecDeque::new(),
            in_flight: 0,
            notify: Arc::new(tokio::sync::Notify::new()),
        }
    }
}

#[derive(Debug, Default)]
struct RateLimiterInner {
    map: HashMap<String, SlidingWindowEntry>,
    checks: u64,
}

/// RAII guard for an in-flight pre-auth slot obtained from [`McpRateLimiter::acquire_auth_slot`].
///
/// Dropping this guard releases the in-flight slot without recording a failure
/// (used on successful authentication or client abort). Call [`Self::record_failure`]
/// to atomically convert the in-flight slot into a recorded failed-auth attempt.
pub struct McpAuthPermit {
    state: Arc<Mutex<RateLimiterInner>>,
    key: String,
    settled: bool,
}

impl McpAuthPermit {
    /// Atomically converts this in-flight slot into a recorded failure and wakes waiters.
    pub fn record_failure(mut self) {
        self.settled = true;
        let now = Instant::now();
        let notify = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.map.get_mut(&self.key) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
                entry.timestamps.push_back(now);
                Some(Arc::clone(&entry.notify))
            } else {
                None
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }
}

impl Drop for McpAuthPermit {
    fn drop(&mut self) {
        if self.settled {
            return;
        }
        // If the spawned auth task panicked while holding this permit, count it
        // toward the pre-auth rate limit as well as releasing the in-flight slot.
        let panicked = std::thread::panicking();
        let now = Instant::now();
        let notify = {
            let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.map.get_mut(&self.key) {
                entry.in_flight = entry.in_flight.saturating_sub(1);
                if panicked {
                    entry.timestamps.push_back(now);
                }
                let n = Arc::clone(&entry.notify);
                if entry.timestamps.is_empty() && entry.in_flight == 0 {
                    inner.map.remove(&self.key);
                }
                Some(n)
            } else {
                None
            }
        };
        if let Some(n) = notify {
            n.notify_waiters();
        }
    }
}

/// Per-key sliding-window rate limiter.
///
/// Prevents boundary double-bursts by tracking exact request timestamps within
/// the trailing `window`. Fails closed if `max_requests == 0` or `window` is zero.
/// Keys longer than [`Self::MAX_KEY_LEN`] are hashed to a fixed-size digest so
/// caller-controlled strings cannot exhaust memory, and expired keys are pruned
/// periodically.
#[derive(Clone)]
pub struct McpRateLimiter {
    max_requests: usize,
    window: Duration,
    max_entries: usize,
    state: Arc<Mutex<RateLimiterInner>>,
}

impl McpRateLimiter {
    pub const DEFAULT_MAX_ENTRIES: usize = 4096;
    pub const MAX_KEY_LEN: usize = 256;
    const PRUNE_INTERVAL: u64 = 64;

    pub fn new(max_requests: usize, window: Duration) -> Self {
        Self::with_max_entries(max_requests, window, Self::DEFAULT_MAX_ENTRIES)
    }

    pub fn with_max_entries(max_requests: usize, window: Duration, max_entries: usize) -> Self {
        Self {
            max_requests,
            window,
            max_entries: max_entries.max(1),
            state: Arc::new(Mutex::new(RateLimiterInner::default())),
        }
    }

    /// Creates a new independent limiter with the same budget, window, and entry cap.
    pub fn fresh_with_same_config(&self) -> Self {
        Self::with_max_entries(self.max_requests, self.window, self.max_entries)
    }

    fn normalize_key(key: &str) -> String {
        if key.len() <= Self::MAX_KEY_LEN {
            return key.to_string();
        }
        let digest = sha256_bytes(key.as_bytes());
        let mut hex = String::with_capacity(2 + 64);
        hex.push_str("h:");
        for b in digest {
            use fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    }

    fn prune_expired(
        map: &mut HashMap<String, SlidingWindowEntry>,
        window: Duration,
        now: Instant,
    ) {
        map.retain(|_, entry| {
            while let Some(&front) = entry.timestamps.front() {
                if now.duration_since(front) >= window {
                    entry.timestamps.pop_front();
                } else {
                    break;
                }
            }
            !entry.timestamps.is_empty() || entry.in_flight > 0
        });
    }

    fn evict_lowest_idle(map: &mut HashMap<String, SlidingWindowEntry>) -> bool {
        let candidate = map
            .iter()
            .filter(|(_, e)| e.in_flight == 0)
            .min_by_key(|(_, e)| (e.timestamps.len(), e.timestamps.back().copied()))
            .map(|(k, _)| k.clone());
        if let Some(k) = candidate {
            map.remove(&k);
            true
        } else {
            false
        }
    }

    fn principal_key(principal: &McpPrincipal) -> String {
        format!(
            "p:{}:{}:{}:{}",
            principal.token_id, principal.org, principal.workspace, principal.agent
        )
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
        let key = Self::principal_key(principal);
        self.check_key_at(&key, now)
    }

    /// Checks whether `key` is already rate-limited without consuming a request unit.
    ///
    /// Useful for pre-auth lockout checks so exhausted IPs are rejected before
    /// invoking expensive authenticators, while valid requests do not consume
    /// failed-auth budget.
    pub fn is_limited_key(&self, key: &str) -> Result<(), McpRateLimitError> {
        self.is_limited_key_at(key, Instant::now())
    }

    /// Deterministic clock entry point for [`Self::is_limited_key`].
    pub fn is_limited_key_at(&self, key: &str, now: Instant) -> Result<(), McpRateLimitError> {
        if self.max_requests == 0 || self.window.is_zero() {
            return Err(McpRateLimitError {
                retry_after_secs: 1,
            });
        }
        let norm = Self::normalize_key(key);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = inner.map.get_mut(&norm) else {
            return Ok(());
        };
        while let Some(&front) = entry.timestamps.front() {
            if now.duration_since(front) >= self.window {
                entry.timestamps.pop_front();
            } else {
                break;
            }
        }
        if entry.timestamps.is_empty() {
            if entry.in_flight == 0 {
                inner.map.remove(&norm);
            }
            return Ok(());
        }
        if entry.timestamps.len() >= self.max_requests {
            let oldest = entry.timestamps.front().copied().unwrap_or(now);
            let elapsed = now.duration_since(oldest);
            let remaining = self.window.saturating_sub(elapsed);
            let retry_after_secs = remaining.as_secs().max(1);
            return Err(McpRateLimitError { retry_after_secs });
        }
        Ok(())
    }

    /// Checks and consumes one request unit for an arbitrary bucket key (e.g. client IP or unauth bucket).
    pub fn check_key(&self, key: &str) -> Result<(), McpRateLimitError> {
        self.check_key_at(key, Instant::now())
    }

    /// Acquires an in-flight pre-auth slot for `key`, tracking in-flight attempts
    /// separately from recorded failures and returning an RAII [`McpAuthPermit`].
    ///
    /// - Immediately rejects with [`McpRateLimitError`] if `key` already has
    ///   `>= max_requests` recorded failures within the trailing window.
    /// - If `failures + in_flight >= max_requests` (meaning in-flight attempts are
    ///   still resolving), waits asynchronously until an in-flight attempt finishes,
    ///   then re-checks: if those attempts succeeded, valid concurrent requests proceed
    ///   without spurious 429s; if they failed and hit `max_requests`, waiting requests
    ///   are rejected immediately without calling the authenticator.
    /// - Never rejects valid tokens due to `max_entries` map pressure: prunes expired
    ///   entries, evicts the lowest-count idle entry, or falls back to a shared overflow
    ///   bucket.
    pub async fn acquire_auth_slot(&self, key: &str) -> Result<McpAuthPermit, McpRateLimitError> {
        if self.max_requests == 0 || self.window.is_zero() {
            return Err(McpRateLimitError {
                retry_after_secs: 1,
            });
        }

        let norm = Self::normalize_key(key);
        loop {
            let wait_future = {
                let now = Instant::now();
                let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
                inner.checks = inner.checks.wrapping_add(1);
                if inner.checks.is_multiple_of(Self::PRUNE_INTERVAL) {
                    Self::prune_expired(&mut inner.map, self.window, now);
                }

                let actual_key = if inner.map.contains_key(&norm)
                    || inner.map.len() < self.max_entries
                {
                    norm.clone()
                } else {
                    Self::prune_expired(&mut inner.map, self.window, now);
                    if inner.map.len() < self.max_entries || Self::evict_lowest_idle(&mut inner.map)
                    {
                        norm.clone()
                    } else {
                        "__overflow__".to_string()
                    }
                };

                let entry = inner.map.entry(actual_key.clone()).or_default();
                while let Some(&front) = entry.timestamps.front() {
                    if now.duration_since(front) >= self.window {
                        entry.timestamps.pop_front();
                    } else {
                        break;
                    }
                }

                if entry.timestamps.len() >= self.max_requests {
                    let oldest = entry.timestamps.front().copied().unwrap_or(now);
                    let elapsed = now.duration_since(oldest);
                    let remaining = self.window.saturating_sub(elapsed);
                    let retry_after_secs = remaining.as_secs().max(1);
                    return Err(McpRateLimitError { retry_after_secs });
                }

                if entry.timestamps.len() + entry.in_flight < self.max_requests {
                    entry.in_flight += 1;
                    return Ok(McpAuthPermit {
                        state: Arc::clone(&self.state),
                        key: actual_key,
                        settled: false,
                    });
                }

                // Failures are below the limit, but in-flight attempts fill the remaining
                // budget. Register for wakeup before dropping the lock.
                Arc::clone(&entry.notify).notified_owned()
            };

            wait_future.await;
        }
    }

    /// Reserves one request unit for `key` before an expensive async operation
    /// (such as authentication) and returns the reservation timestamp so callers
    /// can refund it via [`Self::refund_key`] on success.
    pub fn reserve_key(&self, key: &str) -> Result<Instant, McpRateLimitError> {
        let now = Instant::now();
        self.check_key_at(key, now)?;
        Ok(now)
    }

    /// Refunds a reservation previously obtained from [`Self::reserve_key`].
    pub fn refund_key(&self, key: &str, token: Instant) {
        let norm = Self::normalize_key(key);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner.map.get_mut(&norm) {
            if let Some(pos) = entry.timestamps.iter().rposition(|&t| t == token) {
                entry.timestamps.remove(pos);
            }
            if entry.timestamps.is_empty() && entry.in_flight == 0 {
                inner.map.remove(&norm);
            }
        }
    }

    /// Deterministic clock entry point for arbitrary keys.
    pub fn check_key_at(&self, key: &str, now: Instant) -> Result<(), McpRateLimitError> {
        if self.max_requests == 0 || self.window.is_zero() {
            return Err(McpRateLimitError {
                retry_after_secs: 1,
            });
        }

        let norm = Self::normalize_key(key);
        let mut inner = self.state.lock().unwrap_or_else(|e| e.into_inner());
        inner.checks = inner.checks.wrapping_add(1);
        if inner.checks.is_multiple_of(Self::PRUNE_INTERVAL) {
            Self::prune_expired(&mut inner.map, self.window, now);
        }

        if inner.map.len() >= self.max_entries && !inner.map.contains_key(&norm) {
            Self::prune_expired(&mut inner.map, self.window, now);
            if inner.map.len() >= self.max_entries {
                return Err(McpRateLimitError {
                    retry_after_secs: self.window.as_secs().max(1),
                });
            }
        }

        let entry = inner.map.entry(norm).or_default();
        while let Some(&front) = entry.timestamps.front() {
            if now.duration_since(front) >= self.window {
                entry.timestamps.pop_front();
            } else {
                break;
            }
        }

        if entry.timestamps.len() >= self.max_requests {
            let oldest = entry.timestamps.front().copied().unwrap_or(now);
            let elapsed = now.duration_since(oldest);
            let remaining = self.window.saturating_sub(elapsed);
            let retry_after_secs = remaining.as_secs().max(1);
            return Err(McpRateLimitError { retry_after_secs });
        }

        entry.timestamps.push_back(now);
        Ok(())
    }
}

fn truncate_audit_str(s: String, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s;
    }
    s.chars().take(max_chars).collect()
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_digest: Option<String>,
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
        Self::from_principal_with_targets(
            principal,
            tool,
            target,
            None,
            None,
            decision,
            deny_layer,
            approval_id,
            reason,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_principal_with_targets(
        principal: &McpPrincipal,
        tool: impl Into<String>,
        target: Option<String>,
        target_count: Option<usize>,
        target_digest: Option<String>,
        decision: impl Into<String>,
        deny_layer: Option<McpAclLayer>,
        approval_id: Option<String>,
        reason: Option<String>,
    ) -> Self {
        Self {
            timestamp: Utc::now(),
            token_id: truncate_audit_str(principal.token_id.clone(), MAX_AUDIT_FIELD_LEN),
            trust_zone: principal.trust_zone,
            org: truncate_audit_str(principal.org.clone(), MAX_AUDIT_FIELD_LEN),
            workspace: truncate_audit_str(principal.workspace.clone(), MAX_AUDIT_FIELD_LEN),
            pod: principal
                .pod
                .clone()
                .map(|p| truncate_audit_str(p, MAX_AUDIT_FIELD_LEN)),
            agent: truncate_audit_str(principal.agent.clone(), MAX_AUDIT_FIELD_LEN),
            tool: truncate_audit_str(tool.into(), MAX_AUDIT_FIELD_LEN),
            target: target.map(|t| truncate_audit_str(t, MAX_AUDIT_FIELD_LEN)),
            target_count,
            target_digest: target_digest.map(|d| truncate_audit_str(d, MAX_AUDIT_FIELD_LEN)),
            decision: truncate_audit_str(decision.into(), MAX_AUDIT_FIELD_LEN),
            deny_layer,
            approval_id: approval_id.map(|a| truncate_audit_str(a, MAX_AUDIT_FIELD_LEN)),
            reason: reason.map(|r| truncate_audit_str(r, MAX_AUDIT_FIELD_LEN)),
        }
    }

    /// Secret-safe audit record for failed authentication attempts (never includes raw tokens).
    pub fn auth_denied(method: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            timestamp: Utc::now(),
            token_id: "unauthenticated".to_string(),
            trust_zone: TrustZone::ExternalAgent,
            org: String::new(),
            workspace: String::new(),
            pod: None,
            agent: String::new(),
            tool: truncate_audit_str(method.into(), MAX_AUDIT_FIELD_LEN),
            target: None,
            target_count: None,
            target_digest: None,
            decision: "auth_denied".to_string(),
            deny_layer: Some(McpAclLayer::Principal),
            approval_id: None,
            reason: Some(truncate_audit_str(reason.into(), MAX_AUDIT_FIELD_LEN)),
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

    #[test]
    fn sliding_window_prevents_boundary_double_burst() {
        let p = sample_principal(TrustZone::ExternalAgent);
        let t0 = Instant::now();
        let limiter = McpRateLimiter::new(2, Duration::from_secs(60));
        // Two requests near end of first 60s window
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(55)).is_ok());
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(59)).is_ok());
        // At t0+61s, both prior timestamps are still within the trailing 60s window!
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(61)).is_err());
        // Once t0+55s ages out at t0+115s, one slot opens
        assert!(limiter.check_at(&p, t0 + Duration::from_secs(115)).is_ok());
    }

    #[test]
    fn principal_validation_rejects_whitespace_wildcard_and_bidi_chars() {
        for bad in [
            " acme",
            "acme ",
            "*",
            "acme*",
            "acme\u{200B}corp",
            "acme\u{202E}corp",
            "acme/corp",
        ] {
            let mut p = sample_principal(TrustZone::ExternalAgent);
            p.org = bad.to_string();
            assert!(
                p.validate().is_err(),
                "expected principal with org={bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn duplicate_token_digest_is_rejected() {
        let p1 = sample_principal(TrustZone::ExternalAgent);
        let p2 = sample_principal(TrustZone::InternalService);
        let auth = StaticBearerAuthenticator::new()
            .with_token("same-secret-token", p1)
            .unwrap();
        let err = auth
            .with_token("same-secret-token", p2)
            .expect_err("duplicate token must be rejected");
        assert!(matches!(err, McpAuthError::DuplicateToken));
    }

    #[test]
    fn acl_policy_rejects_unknown_fields_missing_layers_and_targetless_bypass() {
        // Missing fields / typo in JSON must fail deserialization
        let bad_missing = serde_json::from_str::<McpAclPolicy>(
            r#"{"rules":[{"id":"no-ssh","effect":"deny","tools":["ssh_lease"]}]}"#,
        );
        assert!(bad_missing.is_err());

        let bad_typo = serde_json::from_str::<McpAclPolicy>(
            r#"{"rules":[{"id":"typo","effect":"deny","trust_zones":["external_agent"],"orgs":["*"],"workspaces":["*"],"pods":["*"],"agents":["*"],"tools":["ssh_lease"],"target":["*"]}]}"#,
        );
        assert!(bad_typo.is_err());

        // try_new rejects empty match layers
        let mut empty_layer = base_allow_rule();
        empty_layer.tools.clear();
        assert!(McpAclPolicy::try_new(vec![empty_layer]).is_err());

        // Broken Deny rule fails closed even if constructed via ::new
        let broken_deny = McpAclRule {
            id: Some("broken".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec![],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["ssh_lease".to_string()],
            targets: vec!["*".to_string()],
        };
        let policy = McpAclPolicy::new(vec![base_allow_rule(), broken_deny]);
        let p = sample_principal(TrustZone::InClusterPod);
        assert!(!policy.evaluate(&p, "resource_self", None).is_allow());

        // Target-scoped Deny denies targetless call (None)
        let target_deny = McpAclRule {
            id: Some("deny-prod".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["ssh_lease".to_string()],
            targets: vec!["node-prod".to_string()],
        };
        let policy2 = McpAclPolicy::new(vec![base_allow_rule(), target_deny]);
        assert!(!policy2.evaluate(&p, "ssh_lease", None).is_allow());
        assert!(
            policy2
                .evaluate(&p, "ssh_lease", Some("node-dev"))
                .is_allow()
        );
    }

    #[test]
    fn cidr_containment_and_overlap_enforced_in_acl() {
        let p = sample_principal(TrustZone::InClusterPod);
        let mut allow = base_allow_rule();
        allow.tools = vec!["egress_grant".to_string()];
        allow.targets = vec!["10.0.0.0/8".to_string()];
        let deny = McpAclRule {
            id: Some("deny-10-1".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["egress_grant".to_string()],
            targets: vec!["10.1.0.0/16".to_string()],
        };
        let policy = McpAclPolicy::new(vec![allow, deny]);

        // Subnet inside 10.0.0.0/8 outside 10.1.0.0/16 is allowed
        assert!(
            policy
                .evaluate_targets(&p, "egress_grant", &["10.2.0.5/32".to_string()])
                .is_allow()
        );
        // Host inside denied 10.1.0.0/16 is denied
        assert!(
            !policy
                .evaluate_targets(&p, "egress_grant", &["10.1.2.3/32".to_string()])
                .is_allow()
        );
        // Supernet 0.0.0.0/0 overlaps denied 10.1.0.0/16 -> denied
        assert!(
            !policy
                .evaluate_targets(&p, "egress_grant", &["0.0.0.0/0".to_string()])
                .is_allow()
        );
        // Multi-target with one denied -> denied
        assert!(
            !policy
                .evaluate_targets(
                    &p,
                    "egress_grant",
                    &["10.2.0.5/32".to_string(), "10.1.0.1/32".to_string()]
                )
                .is_allow()
        );
    }

    #[test]
    fn audit_event_truncates_long_fields() {
        let p = sample_principal(TrustZone::ExternalAgent);
        let long = "x".repeat(500);
        let ev = McpAuditEvent::from_principal(
            &p,
            &long,
            Some(long.clone()),
            "deny",
            None,
            None,
            Some(long.clone()),
        );
        assert!(ev.tool.len() <= MAX_AUDIT_FIELD_LEN);
        assert!(ev.target.as_deref().unwrap().len() <= MAX_AUDIT_FIELD_LEN);
        assert!(ev.reason.as_deref().unwrap().len() <= MAX_AUDIT_FIELD_LEN);
    }

    #[test]
    fn r2_regressions_principal_cidrs_wildcards_composite_targets_and_audit_truncation() {
        // #5: InClusterPod with pod=None fails validation
        let mut pod_missing = sample_principal(TrustZone::InClusterPod);
        pod_missing.pod = None;
        assert!(pod_missing.validate().is_err());

        // #12: ':' in identifiers rejected
        let mut colon_p = sample_principal(TrustZone::ExternalAgent);
        colon_p.token_id = "svc:a".to_string();
        assert!(colon_p.validate().is_err());
        let mut colon_agent = sample_principal(TrustZone::ExternalAgent);
        colon_agent.agent = "a:b".to_string();
        assert!(colon_agent.validate().is_err());

        // #14: Invalid CIDR and partial wildcards rejected at policy validation time
        for bad_target in [
            "10.0.0.0/33",
            "2001:db8::/129",
            "256.0.0.1/24",
            "prod-*",
            "*-prod",
            "db-read/prod-*",
            "*/prod-db",
        ] {
            let mut r = base_allow_rule();
            r.effect = McpAclEffect::Deny;
            r.targets = vec![bad_target.to_string()];
            assert!(
                McpAclPolicy::try_new(vec![base_allow_rule(), r]).is_err(),
                "expected invalid target {bad_target:?} to be rejected"
            );
        }

        // #4 + #3: Composite access kind/target rules cannot be cross-mixed, and
        // target-scoped Deny blocks targetless "{kind}/*" revoke.
        let p = sample_principal(TrustZone::InClusterPod);
        let mut allow_metrics = base_allow_rule();
        allow_metrics.tools = vec!["access_grant".to_string()];
        allow_metrics.targets = vec!["metrics-scrape/prom".to_string()];
        let mut allow_db = base_allow_rule();
        allow_db.tools = vec!["access_grant".to_string()];
        allow_db.targets = vec!["db-read/analytics".to_string()];
        let pol = McpAclPolicy::try_new(vec![allow_metrics, allow_db]).unwrap();
        assert!(
            pol.evaluate_targets(&p, "access_grant", &["metrics-scrape/prom".to_string()])
                .is_allow()
        );
        assert!(
            pol.evaluate_targets(&p, "access_grant", &["db-read/analytics".to_string()])
                .is_allow()
        );
        assert!(
            !pol.evaluate_targets(
                &p,
                "access_grant",
                &["metrics-scrape/analytics".to_string()]
            )
            .is_allow()
        );
        assert!(
            !pol.evaluate_targets(&p, "access_grant", &["db-read/prom".to_string()])
                .is_allow()
        );

        let mut allow_revoke = base_allow_rule();
        allow_revoke.tools = vec!["access_revoke".to_string()];
        allow_revoke.targets = vec!["*".to_string()];
        let deny_prod = McpAclRule {
            id: Some("deny-prod-db".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["access_revoke".to_string()],
            targets: vec!["prod-db".to_string()],
        };
        let pol_revoke = McpAclPolicy::try_new(vec![allow_revoke, deny_prod]).unwrap();
        assert!(
            !pol_revoke
                .evaluate_targets(&p, "access_revoke", &["db-read/prod-db".to_string()])
                .is_allow()
        );
        assert!(
            !pol_revoke
                .evaluate_targets(&p, "access_revoke", &["db-read/*".to_string()])
                .is_allow()
        );
        assert!(
            pol_revoke
                .evaluate_targets(&p, "access_revoke", &["db-read/dev-db".to_string()])
                .is_allow()
        );

        // #10: Audit approval_id truncated to MAX_AUDIT_FIELD_LEN
        let ev = McpAuditEvent::from_principal(
            &p,
            "resource_raise",
            None,
            "approval_denied",
            None,
            Some("Z".repeat(40_000)),
            None,
        );
        assert_eq!(
            ev.approval_id.as_deref().unwrap().len(),
            MAX_AUDIT_FIELD_LEN
        );

        // #1: Rate limiter hashes oversized keys and prunes expired entries
        let t0 = Instant::now();
        let rl = McpRateLimiter::with_max_entries(2, Duration::from_secs(10), 4);
        let huge_key = "k".repeat(100_000);
        assert!(rl.check_key_at(&huge_key, t0).is_ok());
        assert!(
            rl.check_key_at(&huge_key, t0 + Duration::from_secs(1))
                .is_ok()
        );
        assert!(
            rl.check_key_at(&huge_key, t0 + Duration::from_secs(2))
                .is_err()
        );
        assert!(
            rl.is_limited_key_at(&huge_key, t0 + Duration::from_secs(2))
                .is_err()
        );
        assert!(
            rl.is_limited_key_at(&huge_key, t0 + Duration::from_secs(12))
                .is_ok()
        );
    }

    #[test]
    fn r3_regression_m1_ip_cidr_deny_blocks_composite_access_targets() {
        let p = sample_principal(TrustZone::InClusterPod);
        let allow_all = McpAclRule {
            id: Some("allow-all".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        for deny_entry in ["10.0.0.5", "10.0.0.0/8", "db-read/10.0.0.5"] {
            let deny_rule = McpAclRule {
                id: Some(format!("deny-{deny_entry}")),
                effect: McpAclEffect::Deny,
                trust_zones: vec![TrustZone::InClusterPod],
                orgs: vec!["*".to_string()],
                workspaces: vec!["*".to_string()],
                pods: vec!["*".to_string()],
                agents: vec!["*".to_string()],
                tools: vec!["*".to_string()],
                targets: vec![deny_entry.to_string()],
            };
            let pol = McpAclPolicy::try_new(vec![allow_all.clone(), deny_rule]).unwrap();
            assert!(
                !pol.evaluate_targets(&p, "access_grant", &["db-read/10.0.0.5".to_string()])
                    .is_allow(),
                "deny={deny_entry} must block db-read/10.0.0.5"
            );
            assert!(
                !pol.evaluate_targets(&p, "access_revoke", &["db-read/*".to_string()])
                    .is_allow(),
                "deny={deny_entry} must block targetless db-read/*"
            );
            // Non-matching non-IP target remains allowed.
            assert!(
                pol.evaluate_targets(&p, "access_grant", &["db-read/dev-db".to_string()])
                    .is_allow(),
                "deny={deny_entry} should not block unrelated db-read/dev-db"
            );
        }
        // Unrelated IP target remains allowed when Deny is specific IP.
        let deny_ip = McpAclRule {
            id: Some("deny-ip".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["10.0.0.5".to_string()],
        };
        let pol = McpAclPolicy::try_new(vec![allow_all, deny_ip]).unwrap();
        assert!(
            pol.evaluate_targets(&p, "access_grant", &["db-read/10.0.0.6".to_string()])
                .is_allow()
        );
    }

    #[test]
    fn r3_regression_l3_malformed_ip_and_range_entries_rejected() {
        let make_rule = |target: &str| McpAclRule {
            id: Some("test".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec![target.to_string()],
        };
        for invalid in [
            "10.0.0.256",
            "10.0.0",
            "10.0.0.0-10.0.0.255",
            "db-read/10.0.0.256",
            "db-read/10.0.0.0-10.0.0.255",
            "10.0.0.0/33",
        ] {
            assert!(
                McpAclPolicy::try_new(vec![make_rule(invalid)]).is_err(),
                "malformed/inert target entry {invalid:?} must be rejected"
            );
        }
        for valid in [
            "node-1",
            "prod-db",
            "db-read/prod-db",
            "db-read/10.0.0.5",
            "10.0.0.5",
            "10.0.0.0/8",
            "2001:db8::/32",
        ] {
            assert!(
                McpAclPolicy::try_new(vec![make_rule(valid)]).is_ok(),
                "valid target entry {valid:?} must be accepted"
            );
        }
    }

    #[test]
    fn r3_regression_l6_ipv4_mapped_ipv6_canonicalized() {
        let cidr = IpCidr::parse("127.0.0.0/8").unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert_eq!(canonicalize_ip(mapped), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(cidr.contains_ip(mapped));
    }

    #[test]
    fn r3_regression_l7_composite_deny_blocks_access_status_filters() {
        let p = sample_principal(TrustZone::InClusterPod);
        let allow = McpAclRule {
            id: Some("allow".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        let deny = McpAclRule {
            id: Some("deny-db".to_string()),
            effect: McpAclEffect::Deny,
            trust_zones: vec![TrustZone::InClusterPod],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["db-read/prod-db".to_string()],
        };
        let pol = McpAclPolicy::try_new(vec![allow, deny]).unwrap();
        for blocked in ["prod-db", "db-read", "db-read/prod-db", "db-read/*"] {
            assert!(
                !pol.evaluate_targets(&p, "access_status", &[blocked.to_string()])
                    .is_allow(),
                "access_status target={blocked} must be blocked by Deny db-read/prod-db"
            );
        }
        for permitted in ["dev-db", "db-read/dev-db", "metrics-scrape/prom"] {
            assert!(
                pol.evaluate_targets(&p, "access_status", &[permitted.to_string()])
                    .is_allow(),
                "access_status target={permitted} should be allowed"
            );
        }
    }

    #[test]
    fn r3_regression_l4_reserve_and_refund_key() {
        let rl = McpRateLimiter::new(2, Duration::from_secs(60));
        let t1 = rl.reserve_key("auth:ip:1.2.3.4").unwrap();
        let _t2 = rl.reserve_key("auth:ip:1.2.3.4").unwrap();
        assert!(rl.reserve_key("auth:ip:1.2.3.4").is_err());
        rl.refund_key("auth:ip:1.2.3.4", t1);
        assert!(rl.reserve_key("auth:ip:1.2.3.4").is_ok());
    }

    #[test]
    fn r4_regression_l2_ip_cidr_parse_canonicalizes_ipv4_mapped_ipv6() {
        let deny = IpCidr::parse("10.0.0.0/8").unwrap();
        let mapped = IpCidr::parse("::ffff:10.0.0.5").unwrap();
        assert!(deny.contains_cidr(&mapped));
        assert!(deny.overlaps(&mapped));
        assert_eq!(mapped, IpCidr::parse("10.0.0.5/32").unwrap());

        let mapped_net = IpCidr::parse("::ffff:10.0.0.0/104").unwrap();
        assert_eq!(mapped_net, deny);

        let proxy = IpCidr::parse("::ffff:127.0.0.1").unwrap();
        assert!(proxy.contains_ip("127.0.0.1".parse().unwrap()));
        assert!(proxy.contains_ip("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn r4_regression_l3_rejects_ip_like_malformed_deny_entries() {
        let allow_all = McpAclRule {
            id: Some("allow".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::ExternalAgent],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        for bad in [
            "10.0.0.0-255",
            "10.0.0.0 - 10.0.0.255",
            "10.0.0.x",
            "10.0.0.5:22",
            "2001:db8::zz",
            "db-read/10.0.0.5:5432",
        ] {
            let deny = McpAclRule {
                id: Some("bad-deny".to_string()),
                effect: McpAclEffect::Deny,
                targets: vec![bad.to_string()],
                ..allow_all.clone()
            };
            assert!(
                McpAclPolicy::try_new(vec![allow_all.clone(), deny]).is_err(),
                "malformed IP-like deny entry {bad:?} must be rejected at policy validation"
            );
        }
    }

    #[tokio::test]
    async fn r4_regression_m2_acquire_auth_slot_map_full_concurrent_and_abort() {
        // 1. Filling max_entries with 1-failure buckets must not reject a new valid caller.
        let rl = McpRateLimiter::with_max_entries(5, Duration::from_secs(60), 8);
        for i in 0..8 {
            let p = rl
                .acquire_auth_slot(&format!("auth:ip:10.0.0.{i}"))
                .await
                .unwrap();
            p.record_failure();
        }
        let fresh = rl.acquire_auth_slot("auth:ip:198.51.100.1").await.unwrap();
        drop(fresh); // valid auth -> 0 failures

        // 2. Aborting / dropping permits before completion leaves 0 failures.
        for _ in 0..10 {
            let p = rl.acquire_auth_slot("auth:ip:198.51.100.2").await.unwrap();
            drop(p);
        }
        assert!(rl.is_limited_key("auth:ip:198.51.100.2").is_ok());
    }

    #[test]
    fn scope_deny_matches_bare_segment_and_prefix() {
        let allow = McpAclRule {
            id: Some("allow-scopes".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::InternalService],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["scope_status".to_string(), "scope_seal".to_string()],
            targets: vec!["*".to_string()],
        };
        let deny_bare = McpAclRule {
            id: Some("deny-prod".to_string()),
            effect: McpAclEffect::Deny,
            targets: vec!["prod".to_string()],
            ..allow.clone()
        };
        let policy = McpAclPolicy::try_new(vec![allow.clone(), deny_bare]).unwrap();
        let principal = McpPrincipal {
            token_id: "tok-1".to_string(),
            trust_zone: TrustZone::InternalService,
            org: "acme".to_string(),
            workspace: "ws".to_string(),
            pod: None,
            agent: "svc".to_string(),
        };
        assert!(
            !policy
                .evaluate(&principal, "scope_status", Some("project/prod"))
                .is_allow()
        );
        assert!(
            !policy
                .evaluate(&principal, "scope_status", Some("project/prod/thread/t1"))
                .is_allow()
        );
        assert!(
            !policy
                .evaluate(
                    &principal,
                    "scope_seal",
                    Some("project/prod/thread/t1/task/m1")
                )
                .is_allow()
        );
        assert!(
            policy
                .evaluate(&principal, "scope_status", Some("project/prod-2/thread/t1"))
                .is_allow()
        );

        let deny_prefix = McpAclRule {
            id: Some("deny-project-prod".to_string()),
            effect: McpAclEffect::Deny,
            targets: vec!["project/prod".to_string()],
            ..allow.clone()
        };
        let policy_prefix = McpAclPolicy::try_new(vec![allow, deny_prefix]).unwrap();
        assert!(
            !policy_prefix
                .evaluate(&principal, "scope_status", Some("project/prod/thread/t1"))
                .is_allow()
        );
        assert!(
            policy_prefix
                .evaluate(&principal, "scope_status", Some("project/dev/thread/t1"))
                .is_allow()
        );
    }

    #[test]
    fn r5_low2_rejects_commas_integer_hex_ips_and_multi_x_dotted() {
        let allow_all = McpAclRule {
            id: Some("allow".to_string()),
            effect: McpAclEffect::Allow,
            trust_zones: vec![TrustZone::ExternalAgent],
            orgs: vec!["*".to_string()],
            workspaces: vec!["*".to_string()],
            pods: vec!["*".to_string()],
            agents: vec!["*".to_string()],
            tools: vec!["*".to_string()],
            targets: vec!["*".to_string()],
        };
        for bad in [
            "10.0.0.5,10.0.0.6",
            "db-read/10.0.0.5,10.0.0.6",
            "167772165",
            "0x0a000005",
            "0X0A000005",
            "db-read/167772165",
            "db-read/0x0a000005",
            "10.0.x.x",
            "10.x.x.x",
            "10.X.0.X",
            "db-read/10.0.x.x",
            "0x0a.0.0.5",
            "0x0a.0x00.0x00.0x05",
            "0xa.5",
            "10.x",
            "10.0.x",
            "0x0a000005.",
            "db-read/0x0a.0.0.5",
            "db-read/0x0a000005.",
            "10.0.0.5.",
            "db-read/10.0.0.5.",
            "10.0.0.5..",
            "db-read/10.0.0.5..",
            "0x0a000005..",
            "db-read/0x0a000005..",
        ] {
            let deny = McpAclRule {
                id: Some("bad-deny".to_string()),
                effect: McpAclEffect::Deny,
                targets: vec![bad.to_string()],
                ..allow_all.clone()
            };
            assert!(
                McpAclPolicy::try_new(vec![allow_all.clone(), deny]).is_err(),
                "R5-LOW-2 entry {bad:?} must be rejected at policy validation"
            );
        }
    }
}

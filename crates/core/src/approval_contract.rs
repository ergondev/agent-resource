use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Current wire schema version for structured approval requests and decisions.
pub const APPROVAL_CONTRACT_VERSION: u32 = 1;

/// Canonical Draft 2020-12 JSON Schema describing the Approval Contract V1 wire types.
pub const APPROVAL_CONTRACT_V1_SCHEMA_JSON: &str =
    include_str!("../schemas/approval-contract-v1.schema.json");

/// Returns the canonical Draft 2020-12 JSON Schema for Approval Contract V1.
pub fn approval_contract_v1_schema_json() -> &'static str {
    APPROVAL_CONTRACT_V1_SCHEMA_JSON
}

/// Maximum permitted length of an `approval_id`.
pub const MAX_APPROVAL_ID_LEN: usize = 128;

/// Maximum future clock skew tolerated on `decision.decided_at` (seconds).
pub const MAX_DECISION_FUTURE_SKEW_SECS: i64 = 60;

/// Returns `true` iff `id` matches `^[A-Za-z0-9_-]{1,128}$`.
pub fn is_valid_approval_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_APPROVAL_ID_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Action kind covered by a structured approval request.
///
/// Serializes and deserializes as a plain `snake_case` string (`"ssh_lease"`,
/// `"pod_raise"`, etc.); unknown strings deserialize into `Custom(String)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ApprovalActionKind {
    SshLease,
    SshExtend,
    AccessGrant,
    LanEgress,
    PodRaise,
    HostRaise,
    PodExec,
    SecretRequest,
    ScopeSeal,
    ScopeExtend,
    Custom(String),
}

impl ApprovalActionKind {
    pub fn as_str(&self) -> &str {
        match self {
            Self::SshLease => "ssh_lease",
            Self::SshExtend => "ssh_extend",
            Self::AccessGrant => "access_grant",
            Self::LanEgress => "lan_egress",
            Self::PodRaise => "pod_raise",
            Self::HostRaise => "host_raise",
            Self::PodExec => "pod_exec",
            Self::SecretRequest => "secret_request",
            Self::ScopeSeal => "scope_seal",
            Self::ScopeExtend => "scope_extend",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn from_wire(s: &str) -> Self {
        match s {
            "ssh_lease" => Self::SshLease,
            "ssh_extend" => Self::SshExtend,
            "access_grant" => Self::AccessGrant,
            "lan_egress" => Self::LanEgress,
            "pod_raise" => Self::PodRaise,
            "host_raise" => Self::HostRaise,
            "pod_exec" => Self::PodExec,
            "secret_request" => Self::SecretRequest,
            "scope_seal" => Self::ScopeSeal,
            "scope_extend" => Self::ScopeExtend,
            other => Self::Custom(other.to_string()),
        }
    }
}

impl Serialize for ApprovalActionKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ApprovalActionKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(Self::from_wire(&s))
    }
}

/// Scope of an approved grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalGrantScope {
    OneShot,
    SameThread,
    ThreadTree,
}

/// Caller identity and execution context for a structured approval request.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApprovalSubject {
    pub node: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub namespace: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pod: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pod_uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thread: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
}

/// Live host memory and pressure context attached to a `MemorySlider` control.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct MemoryHeadroomHint {
    pub host_total_bytes: u64,
    pub host_available_bytes: u64,
    pub host_reserve_ratio: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_some_avg60: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub psi_full_avg60: Option<f64>,
}

/// Interactive parameter control rendered by an approval UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApprovalControl {
    DurationSelect {
        id: String,
        label: String,
        options_secs: Vec<u64>,
        requested_secs: u64,
        min_secs: u64,
        max_secs: u64,
        #[serde(default)]
        allow_custom: bool,
    },
    MemorySlider {
        id: String,
        label: String,
        current_bytes: u64,
        requested_bytes: u64,
        min_bytes: u64,
        max_bytes: u64,
        step_bytes: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        headroom: Option<MemoryHeadroomHint>,
    },
    CpuSlider {
        id: String,
        label: String,
        current_milli: u64,
        requested_milli: u64,
        min_milli: u64,
        max_milli: u64,
        step_milli: u64,
    },
}

/// Structured approval request emitted by the broker to an external approval UI/backend.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StructuredApprovalRequest {
    pub schema_version: u32,
    pub approval_id: String,
    pub request_hash: String,
    pub action: ApprovalActionKind,
    pub grant_scope: ApprovalGrantScope,
    pub title: String,
    pub summary: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub expires_at: DateTime<Utc>,
    pub subject: ApprovalSubject,
    pub target: serde_json::Value,
    #[serde(default)]
    pub controls: Vec<ApprovalControl>,
}

impl StructuredApprovalRequest {
    /// Computes the canonical SHA-256 hex digest binding this request's identity,
    /// subject, target, and control bounds.
    pub fn compute_hash(&self) -> String {
        compute_request_hash(
            self.schema_version,
            &self.action,
            self.grant_scope,
            &self.subject,
            &self.target,
            &self.controls,
        )
    }

    /// Populates `self.request_hash` with `self.compute_hash()`.
    pub fn with_computed_hash(mut self) -> Self {
        self.request_hash = self.compute_hash();
        self
    }
}

/// Recursively sorts all JSON object keys to produce deterministic canonical JSON.
pub fn canonicalize_json(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<String, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.clone(), canonicalize_json(v));
            }
            let mut out = serde_json::Map::with_capacity(sorted.len());
            for (k, v) in sorted {
                out.insert(k, v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json).collect())
        }
        other => other.clone(),
    }
}

/// Computes the deterministic SHA-256 hex digest of
/// `(schema_version, action, grant_scope, subject, target, controls)` using canonical
/// recursively-sorted JSON.
///
/// Informational live telemetry (`MemorySlider::headroom`) is stripped before hashing so
/// fluctuating host memory/PSI readings between card submission and owner approval do not
/// invalidate `request_hash`.
pub fn compute_request_hash(
    schema_version: u32,
    action: &ApprovalActionKind,
    grant_scope: ApprovalGrantScope,
    subject: &ApprovalSubject,
    target: &serde_json::Value,
    controls: &[ApprovalControl],
) -> String {
    let normalized_controls: Vec<ApprovalControl> = controls
        .iter()
        .map(|c| match c {
            ApprovalControl::MemorySlider {
                id,
                label,
                current_bytes,
                requested_bytes,
                min_bytes,
                max_bytes,
                step_bytes,
                headroom: _,
            } => ApprovalControl::MemorySlider {
                id: id.clone(),
                label: label.clone(),
                current_bytes: *current_bytes,
                requested_bytes: *requested_bytes,
                min_bytes: *min_bytes,
                max_bytes: *max_bytes,
                step_bytes: *step_bytes,
                headroom: None,
            },
            other => other.clone(),
        })
        .collect();
    let payload = serde_json::json!({
        "schema_version": schema_version,
        "action": action,
        "grant_scope": grant_scope,
        "subject": subject,
        "target": target,
        "controls": normalized_controls,
    });
    let canonical = canonicalize_json(&payload);
    let encoded = serde_json::to_string(&canonical).expect("canonical JSON serialization");
    hex::encode(Sha256::digest(encoded.as_bytes()))
}

/// Outcome of a structured approval decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionStatus {
    Approved,
    Declined,
}

/// Actor category that recorded a decision. Only `Owner` decisions are accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionActorKind {
    Owner,
    Agent,
    System,
}

/// Owner-selected parameters returned with an approved decision.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct ApprovedParameters {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millis: Option<u64>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// Decision returned by an approval backend or callback for a `StructuredApprovalRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub struct StructuredApprovalDecision {
    pub schema_version: u32,
    pub approval_id: String,
    pub request_hash: String,
    pub decision: DecisionStatus,
    pub decided_by: String,
    pub actor_kind: DecisionActorKind,
    pub decided_at: DateTime<Utc>,
    pub settled: bool,
    #[serde(default)]
    pub granted: ApprovedParameters,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ApprovalActionKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
}

/// Validated, bounds-checked grant extracted from a `StructuredApprovalDecision`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGrant {
    pub approval_id: String,
    pub decided_by: String,
    pub decided_at: DateTime<Utc>,
    pub granted: ApprovedParameters,
}

/// Fail-closed validation errors returned by [`validate_structured_decision`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalValidationError {
    #[error("unsupported approval schema version {got} (expected {expected})")]
    UnsupportedSchemaVersion { expected: u32, got: u32 },
    #[error("invalid approval_id: {detail}")]
    InvalidApprovalId { detail: String },
    #[error("approval_id mismatch: expected {expected:?}, got {got:?}")]
    ApprovalIdMismatch { expected: String, got: String },
    #[error("action mismatch: expected {expected:?}, got {got:?}")]
    ActionMismatch {
        expected: ApprovalActionKind,
        got: ApprovalActionKind,
    },
    #[error("decision actor {actor_kind:?} is not an owner")]
    NotOwner { actor_kind: DecisionActorKind },
    #[error("decision is not settled")]
    NotSettled,
    #[error("request_hash mismatch: expected {expected}, got {got}")]
    RequestHashMismatch { expected: String, got: String },
    #[error("decision timestamp {decided_at} is too far in the future relative to {now}")]
    FutureDecision {
        decided_at: DateTime<Utc>,
        now: DateTime<Utc>,
    },
    #[error("approval expired: {detail}")]
    Expired { detail: String },
    #[error("owner declined approval{}", reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default())]
    OwnerDeclined { reason: Option<String> },
    #[error("granted parameter for control {control_id:?} violates policy ceiling: {detail}")]
    PolicyCeilingExceeded { control_id: String, detail: String },
    #[error("unexpected granted parameter {parameter:?} not requested by approval controls")]
    UnexpectedParameter { parameter: String },
}

/// Validates a `StructuredApprovalDecision` against its `StructuredApprovalRequest`,
/// current clock `now`, and `approval_window` (maximum decision age for initial approval).
pub fn validate_structured_decision(
    req: &StructuredApprovalRequest,
    decision: &StructuredApprovalDecision,
    now: DateTime<Utc>,
    approval_window: Duration,
) -> Result<ValidatedGrant, ApprovalValidationError> {
    if req.schema_version != APPROVAL_CONTRACT_VERSION {
        return Err(ApprovalValidationError::UnsupportedSchemaVersion {
            expected: APPROVAL_CONTRACT_VERSION,
            got: req.schema_version,
        });
    }
    if decision.schema_version != APPROVAL_CONTRACT_VERSION {
        return Err(ApprovalValidationError::UnsupportedSchemaVersion {
            expected: APPROVAL_CONTRACT_VERSION,
            got: decision.schema_version,
        });
    }
    if !is_valid_approval_id(&req.approval_id) {
        return Err(ApprovalValidationError::InvalidApprovalId {
            detail: "request approval_id is empty or contains invalid characters".to_string(),
        });
    }
    if !is_valid_approval_id(&decision.approval_id) {
        return Err(ApprovalValidationError::InvalidApprovalId {
            detail: "decision approval_id is empty or contains invalid characters".to_string(),
        });
    }
    if decision.approval_id != req.approval_id {
        return Err(ApprovalValidationError::ApprovalIdMismatch {
            expected: req.approval_id.clone(),
            got: decision.approval_id.clone(),
        });
    }
    if let Some(ref decided_action) = decision.action
        && decided_action != &req.action
    {
        return Err(ApprovalValidationError::ActionMismatch {
            expected: req.action.clone(),
            got: decided_action.clone(),
        });
    }
    if decision.actor_kind != DecisionActorKind::Owner {
        return Err(ApprovalValidationError::NotOwner {
            actor_kind: decision.actor_kind,
        });
    }
    if !decision.settled {
        return Err(ApprovalValidationError::NotSettled);
    }
    let expected_hash = if req.request_hash.is_empty() {
        req.compute_hash()
    } else {
        req.request_hash.clone()
    };
    if decision.request_hash != expected_hash {
        return Err(ApprovalValidationError::RequestHashMismatch {
            expected: expected_hash,
            got: decision.request_hash.clone(),
        });
    }
    let max_future = now + TimeDelta::seconds(MAX_DECISION_FUTURE_SKEW_SECS);
    if decision.decided_at > max_future {
        return Err(ApprovalValidationError::FutureDecision {
            decided_at: decision.decided_at,
            now,
        });
    }
    if now > req.expires_at {
        return Err(ApprovalValidationError::Expired {
            detail: format!("request expired at {}", req.expires_at.to_rfc3339()),
        });
    }
    let window_delta =
        TimeDelta::from_std(approval_window).unwrap_or_else(|_| TimeDelta::seconds(600));
    let age = now.signed_duration_since(decision.decided_at);
    if age > window_delta {
        return Err(ApprovalValidationError::Expired {
            detail: format!(
                "decision at {} exceeded approval window of {}s",
                decision.decided_at.to_rfc3339(),
                approval_window.as_secs()
            ),
        });
    }
    if decision.decision == DecisionStatus::Declined {
        return Err(ApprovalValidationError::OwnerDeclined {
            reason: decision.reason.clone(),
        });
    }

    if let Some(extra_key) = decision.granted.extra.keys().next() {
        return Err(ApprovalValidationError::UnexpectedParameter {
            parameter: format!("extra.{extra_key}"),
        });
    }

    let mut has_duration = false;
    let mut has_memory = false;
    let mut has_cpu = false;

    for control in &req.controls {
        match control {
            ApprovalControl::DurationSelect {
                id,
                min_secs,
                max_secs,
                ..
            } => {
                has_duration = true;
                let Some(val) = decision.granted.duration_seconds else {
                    return Err(ApprovalValidationError::PolicyCeilingExceeded {
                        control_id: id.clone(),
                        detail: "missing granted duration_seconds".to_string(),
                    });
                };
                if val < *min_secs || val > *max_secs {
                    return Err(ApprovalValidationError::PolicyCeilingExceeded {
                        control_id: id.clone(),
                        detail: format!(
                            "duration_seconds {val} outside allowed range [{min_secs}, {max_secs}]"
                        ),
                    });
                }
            }
            ApprovalControl::MemorySlider {
                id,
                min_bytes,
                max_bytes,
                ..
            } => {
                has_memory = true;
                let Some(val) = decision.granted.memory_bytes else {
                    return Err(ApprovalValidationError::PolicyCeilingExceeded {
                        control_id: id.clone(),
                        detail: "missing granted memory_bytes".to_string(),
                    });
                };
                if val < *min_bytes || val > *max_bytes {
                    return Err(ApprovalValidationError::PolicyCeilingExceeded {
                        control_id: id.clone(),
                        detail: format!(
                            "memory_bytes {val} outside allowed range [{min_bytes}, {max_bytes}]"
                        ),
                    });
                }
            }
            ApprovalControl::CpuSlider {
                id,
                min_milli,
                max_milli,
                ..
            } => {
                has_cpu = true;
                let Some(val) = decision.granted.cpu_millis else {
                    return Err(ApprovalValidationError::PolicyCeilingExceeded {
                        control_id: id.clone(),
                        detail: "missing granted cpu_millis".to_string(),
                    });
                };
                if val < *min_milli || val > *max_milli {
                    return Err(ApprovalValidationError::PolicyCeilingExceeded {
                        control_id: id.clone(),
                        detail: format!(
                            "cpu_millis {val} outside allowed range [{min_milli}, {max_milli}]"
                        ),
                    });
                }
            }
        }
    }

    if decision.granted.duration_seconds.is_some() && !has_duration {
        return Err(ApprovalValidationError::UnexpectedParameter {
            parameter: "duration_seconds".to_string(),
        });
    }
    if decision.granted.memory_bytes.is_some() && !has_memory {
        return Err(ApprovalValidationError::UnexpectedParameter {
            parameter: "memory_bytes".to_string(),
        });
    }
    if decision.granted.cpu_millis.is_some() && !has_cpu {
        return Err(ApprovalValidationError::UnexpectedParameter {
            parameter: "cpu_millis".to_string(),
        });
    }

    Ok(ValidatedGrant {
        approval_id: decision.approval_id.clone(),
        decided_by: decision.decided_by.clone(),
        decided_at: decision.decided_at,
        granted: decision.granted.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_request(now: DateTime<Utc>) -> StructuredApprovalRequest {
        StructuredApprovalRequest {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-1".to_string(),
            request_hash: String::new(),
            action: ApprovalActionKind::SshLease,
            grant_scope: ApprovalGrantScope::OneShot,
            title: "Allow SSH lease".to_string(),
            summary: "SSH on node-a for 30m".to_string(),
            reason: "debug service".to_string(),
            expires_at: now + TimeDelta::minutes(10),
            subject: ApprovalSubject {
                node: "node-a".to_string(),
                namespace: "agents".to_string(),
                pod: "agent-1".to_string(),
                pod_uid: "uid-1".to_string(),
                session: "sess-1".to_string(),
                thread: "thread-1".to_string(),
                lineage: vec!["thread-1".to_string()],
                unit: String::new(),
            },
            target: json!({"nodes": ["node-a"], "b": 2, "a": 1}),
            controls: vec![ApprovalControl::DurationSelect {
                id: "duration".to_string(),
                label: "Lease duration".to_string(),
                options_secs: vec![900, 1800, 3600],
                requested_secs: 1800,
                min_secs: 60,
                max_secs: 3600,
                allow_custom: true,
            }],
        }
        .with_computed_hash()
    }

    fn sample_decision(
        req: &StructuredApprovalRequest,
        now: DateTime<Utc>,
    ) -> StructuredApprovalDecision {
        StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: req.approval_id.clone(),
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
        }
    }

    #[test]
    fn action_kind_serializes_as_plain_snake_case_strings() {
        let cases = [
            (ApprovalActionKind::SshLease, "\"ssh_lease\""),
            (ApprovalActionKind::SshExtend, "\"ssh_extend\""),
            (ApprovalActionKind::AccessGrant, "\"access_grant\""),
            (ApprovalActionKind::LanEgress, "\"lan_egress\""),
            (ApprovalActionKind::PodRaise, "\"pod_raise\""),
            (ApprovalActionKind::HostRaise, "\"host_raise\""),
            (ApprovalActionKind::PodExec, "\"pod_exec\""),
            (ApprovalActionKind::SecretRequest, "\"secret_request\""),
            (ApprovalActionKind::ScopeSeal, "\"scope_seal\""),
            (ApprovalActionKind::ScopeExtend, "\"scope_extend\""),
            (
                ApprovalActionKind::Custom("custom_action".to_string()),
                "\"custom_action\"",
            ),
        ];
        for (kind, expected) in cases {
            let encoded = serde_json::to_string(&kind).unwrap();
            assert_eq!(encoded, expected);
            let decoded: ApprovalActionKind = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, kind);
        }
    }

    #[test]
    fn request_hash_is_canonical_across_json_key_orders() {
        let now = Utc::now();
        let req1 = sample_request(now);
        let mut req2 = sample_request(now);
        req2.target = json!({"a": 1, "b": 2, "nodes": ["node-a"]});
        req2.request_hash = req2.compute_hash();
        assert_eq!(req1.request_hash, req2.request_hash);
        assert_eq!(req1.request_hash.len(), 64);

        // Changing target changes hash.
        req2.target = json!({"a": 1, "b": 3, "nodes": ["node-a"]});
        assert_ne!(req1.request_hash, req2.compute_hash());
    }

    #[test]
    fn wire_types_use_snake_case_fields() {
        let now = Utc::now();
        let req = sample_request(now);
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["schema_version"], 1);
        assert_eq!(v["approval_id"], "appr-1");
        assert_eq!(v["grant_scope"], "one_shot");
        assert_eq!(v["controls"][0]["type"], "duration_select");
        assert_eq!(v["controls"][0]["options_secs"], json!([900, 1800, 3600]));
        assert!(v["subject"].get("unit").is_none());

        let dec = sample_decision(&req, now);
        let dv = serde_json::to_value(&dec).unwrap();
        assert_eq!(dv["decision"], "approved");
        assert_eq!(dv["actor_kind"], "owner");
        assert_eq!(dv["granted"]["duration_seconds"], 900);
    }

    #[test]
    fn validate_decision_enforces_all_security_invariants() {
        let now = Utc::now();
        let window = Duration::from_secs(600);
        let req = sample_request(now);
        let dec = sample_decision(&req, now);

        // Happy path (owner lowered duration from 1800s to 900s).
        let valid = validate_structured_decision(&req, &dec, now, window).unwrap();
        assert_eq!(valid.granted.duration_seconds, Some(900));

        // Wrong schema version.
        let mut bad_ver = dec.clone();
        bad_ver.schema_version = 99;
        assert!(matches!(
            validate_structured_decision(&req, &bad_ver, now, window),
            Err(ApprovalValidationError::UnsupportedSchemaVersion {
                expected: 1,
                got: 99
            })
        ));

        // Non-owner actor rejected.
        let mut agent_dec = dec.clone();
        agent_dec.actor_kind = DecisionActorKind::Agent;
        assert!(matches!(
            validate_structured_decision(&req, &agent_dec, now, window),
            Err(ApprovalValidationError::NotOwner {
                actor_kind: DecisionActorKind::Agent
            })
        ));

        // Unsettled rejected.
        let mut unsettled = dec.clone();
        unsettled.settled = false;
        assert!(matches!(
            validate_structured_decision(&req, &unsettled, now, window),
            Err(ApprovalValidationError::NotSettled)
        ));

        // Hash mismatch rejected.
        let mut bad_hash = dec.clone();
        bad_hash.request_hash = "deadbeef".to_string();
        assert!(matches!(
            validate_structured_decision(&req, &bad_hash, now, window),
            Err(ApprovalValidationError::RequestHashMismatch { .. })
        ));

        // Request expired rejected.
        let after_expiry = req.expires_at + TimeDelta::seconds(1);
        assert!(matches!(
            validate_structured_decision(&req, &dec, after_expiry, window),
            Err(ApprovalValidationError::Expired { .. })
        ));

        // OneShot window expired rejected.
        let mut stale_dec = dec.clone();
        stale_dec.decided_at = now - TimeDelta::seconds(601);
        assert!(matches!(
            validate_structured_decision(&req, &stale_dec, now, window),
            Err(ApprovalValidationError::Expired { .. })
        ));

        // Declined rejected with reason.
        let mut declined = dec.clone();
        declined.decision = DecisionStatus::Declined;
        declined.reason = Some("too risky".to_string());
        assert_eq!(
            validate_structured_decision(&req, &declined, now, window),
            Err(ApprovalValidationError::OwnerDeclined {
                reason: Some("too risky".to_string())
            })
        );

        // Tampered parameter above policy ceiling rejected.
        let mut tampered_high = dec.clone();
        tampered_high.granted.duration_seconds = Some(7200);
        assert!(matches!(
            validate_structured_decision(&req, &tampered_high, now, window),
            Err(ApprovalValidationError::PolicyCeilingExceeded { .. })
        ));

        // Tampered parameter below min rejected.
        let mut tampered_low = dec.clone();
        tampered_low.granted.duration_seconds = Some(10);
        assert!(matches!(
            validate_structured_decision(&req, &tampered_low, now, window),
            Err(ApprovalValidationError::PolicyCeilingExceeded { .. })
        ));

        // Missing parameter rejected.
        let mut missing_param = dec;
        missing_param.granted.duration_seconds = None;
        assert!(matches!(
            validate_structured_decision(&req, &missing_param, now, window),
            Err(ApprovalValidationError::PolicyCeilingExceeded { .. })
        ));
    }

    #[test]
    fn rejects_unrequested_granted_parameters_and_extra_keys() {
        let now = Utc::now();
        let window = Duration::from_secs(600);

        // Memory-only request returning cpu_millis must be rejected.
        let mut mem_req = sample_request(now);
        mem_req.action = ApprovalActionKind::PodRaise;
        mem_req.grant_scope = ApprovalGrantScope::ThreadTree;
        mem_req.controls = vec![ApprovalControl::MemorySlider {
            id: "memory".to_string(),
            label: "Memory".to_string(),
            current_bytes: 8 << 30,
            requested_bytes: 16 << 30,
            min_bytes: 8 << 30,
            max_bytes: 32 << 30,
            step_bytes: 1 << 30,
            headroom: None,
        }];
        mem_req.request_hash = mem_req.compute_hash();

        let mut mem_dec = sample_decision(&mem_req, now);
        mem_dec.granted = ApprovedParameters {
            duration_seconds: None,
            memory_bytes: Some(16 << 30),
            cpu_millis: Some(8_000),
            extra: BTreeMap::new(),
        };
        assert_eq!(
            validate_structured_decision(&mem_req, &mem_dec, now, window),
            Err(ApprovalValidationError::UnexpectedParameter {
                parameter: "cpu_millis".to_string(),
            })
        );

        // CPU-only request returning memory_bytes must be rejected.
        let mut cpu_req = sample_request(now);
        cpu_req.action = ApprovalActionKind::PodRaise;
        cpu_req.grant_scope = ApprovalGrantScope::ThreadTree;
        cpu_req.controls = vec![ApprovalControl::CpuSlider {
            id: "cpu".to_string(),
            label: "CPU".to_string(),
            current_milli: 2_000,
            requested_milli: 4_000,
            min_milli: 2_000,
            max_milli: 8_000,
            step_milli: 1_000,
        }];
        cpu_req.request_hash = cpu_req.compute_hash();

        let mut cpu_dec = sample_decision(&cpu_req, now);
        cpu_dec.granted = ApprovedParameters {
            duration_seconds: None,
            memory_bytes: Some(64 << 30),
            cpu_millis: Some(4_000),
            extra: BTreeMap::new(),
        };
        assert_eq!(
            validate_structured_decision(&cpu_req, &cpu_dec, now, window),
            Err(ApprovalValidationError::UnexpectedParameter {
                parameter: "memory_bytes".to_string(),
            })
        );

        // Unexpected extra key must be rejected.
        let mut extra_dec = sample_decision(&mem_req, now);
        extra_dec.granted = ApprovedParameters {
            duration_seconds: None,
            memory_bytes: Some(16 << 30),
            cpu_millis: None,
            extra: BTreeMap::from([("root".to_string(), json!(true))]),
        };
        assert_eq!(
            validate_structured_decision(&mem_req, &extra_dec, now, window),
            Err(ApprovalValidationError::UnexpectedParameter {
                parameter: "extra.root".to_string(),
            })
        );
    }

    #[test]
    fn rejects_future_dated_decisions_beyond_clock_skew() {
        let now = Utc::now();
        let window = Duration::from_secs(600);
        let req = sample_request(now);

        // Within 60s skew is accepted.
        let mut within_skew = sample_decision(&req, now);
        within_skew.decided_at = now + TimeDelta::seconds(MAX_DECISION_FUTURE_SKEW_SECS);
        assert!(validate_structured_decision(&req, &within_skew, now, window).is_ok());

        // Beyond 60s skew is rejected.
        let mut too_future = sample_decision(&req, now);
        too_future.decided_at = now + TimeDelta::seconds(MAX_DECISION_FUTURE_SKEW_SECS + 1);
        assert!(matches!(
            validate_structured_decision(&req, &too_future, now, window),
            Err(ApprovalValidationError::FutureDecision { .. })
        ));
    }

    #[test]
    fn rejects_mismatched_or_invalid_approval_ids_and_stale_thread_tree_decisions() {
        let now = Utc::now();
        let window = Duration::from_secs(600);
        let req = sample_request(now);

        // Mismatched decision.approval_id.
        let mut mismatched = sample_decision(&req, now);
        mismatched.approval_id = "appr-other".to_string();
        assert!(matches!(
            validate_structured_decision(&req, &mismatched, now, window),
            Err(ApprovalValidationError::ApprovalIdMismatch { .. })
        ));

        // Empty or path-traversal approval_id.
        let mut bad_id = sample_decision(&req, now);
        bad_id.approval_id = "../etc/passwd".to_string();
        assert!(matches!(
            validate_structured_decision(&req, &bad_id, now, window),
            Err(ApprovalValidationError::InvalidApprovalId { .. })
        ));
        assert!(!is_valid_approval_id(""));
        assert!(!is_valid_approval_id("../foo"));
        assert!(!is_valid_approval_id(&"a".repeat(MAX_APPROVAL_ID_LEN + 1)));
        assert!(is_valid_approval_id("appr-0123_AZaz"));

        // Stale ThreadTree decision also rejected by approval_window.
        let mut pod_req = sample_request(now);
        pod_req.action = ApprovalActionKind::PodRaise;
        pod_req.grant_scope = ApprovalGrantScope::ThreadTree;
        pod_req.request_hash = pod_req.compute_hash();
        let mut stale_pod_dec = sample_decision(&pod_req, now);
        stale_pod_dec.decided_at = now - TimeDelta::seconds(601);
        assert!(matches!(
            validate_structured_decision(&pod_req, &stale_pod_dec, now, window),
            Err(ApprovalValidationError::Expired { .. })
        ));
    }

    fn assert_object_keys_match_schema_def(
        schema: &serde_json::Value,
        def_name: &str,
        value: &serde_json::Value,
    ) {
        let def = &schema["$defs"][def_name];
        let props = def["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("missing $defs.{def_name}.properties"));
        let obj = value
            .as_object()
            .unwrap_or_else(|| panic!("expected JSON object for {def_name}"));
        for key in obj.keys() {
            assert!(
                props.contains_key(key),
                "field {key:?} missing from $defs.{def_name}.properties"
            );
        }
        if let Some(required) = def["required"].as_array() {
            for req_key in required {
                let name = req_key.as_str().expect("required key must be string");
                assert!(
                    obj.contains_key(name),
                    "required field {name:?} missing from serialized {def_name}"
                );
            }
        }
    }

    fn assert_enum_variants_match_schema(
        values: &[serde_json::Value],
        schema_enum: &serde_json::Value,
        label: &str,
    ) {
        let expected: std::collections::BTreeSet<String> = schema_enum
            .as_array()
            .unwrap_or_else(|| panic!("expected enum array for {label}"))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let actual: std::collections::BTreeSet<String> = values
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        assert_eq!(actual, expected, "enum drift detected for {label}");
    }

    #[test]
    fn approval_contract_v1_schema_is_valid_draft_2020_12() {
        let schema: serde_json::Value = serde_json::from_str(approval_contract_v1_schema_json())
            .expect("schema JSON must parse");
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(
            schema["$id"],
            "https://ergondev.github.io/agent-resource/schemas/approval-contract-v1.schema.json"
        );
        assert_eq!(
            APPROVAL_CONTRACT_V1_SCHEMA_JSON,
            approval_contract_v1_schema_json()
        );

        let defs = schema["$defs"]
            .as_object()
            .expect("schema must contain $defs object");
        for required_def in [
            "ApprovalActionKind",
            "ApprovalGrantScope",
            "ApprovalSubject",
            "MemoryHeadroomHint",
            "DurationSelectControl",
            "MemorySliderControl",
            "CpuSliderControl",
            "ApprovalControl",
            "StructuredApprovalRequest",
            "DecisionStatus",
            "DecisionActorKind",
            "ApprovedParameters",
            "StructuredApprovalDecision",
        ] {
            assert!(
                defs.contains_key(required_def),
                "missing $defs.{required_def}"
            );
        }
    }

    #[test]
    fn approval_contract_v1_schema_matches_wire_types_and_enums() {
        let schema: serde_json::Value = serde_json::from_str(approval_contract_v1_schema_json())
            .expect("schema JSON must parse");
        let now = Utc::now();

        // Check enum variants match schema definitions.
        let action_variants: Vec<serde_json::Value> = [
            ApprovalActionKind::SshLease,
            ApprovalActionKind::SshExtend,
            ApprovalActionKind::AccessGrant,
            ApprovalActionKind::LanEgress,
            ApprovalActionKind::PodRaise,
            ApprovalActionKind::HostRaise,
            ApprovalActionKind::PodExec,
            ApprovalActionKind::SecretRequest,
            ApprovalActionKind::ScopeSeal,
            ApprovalActionKind::ScopeExtend,
        ]
        .iter()
        .map(|v| serde_json::to_value(v).unwrap())
        .collect();
        assert_enum_variants_match_schema(
            &action_variants,
            &schema["$defs"]["ApprovalActionKind"]["anyOf"][0]["enum"],
            "ApprovalActionKind",
        );

        let scope_variants: Vec<serde_json::Value> = [
            ApprovalGrantScope::OneShot,
            ApprovalGrantScope::SameThread,
            ApprovalGrantScope::ThreadTree,
        ]
        .iter()
        .map(|v| serde_json::to_value(v).unwrap())
        .collect();
        assert_enum_variants_match_schema(
            &scope_variants,
            &schema["$defs"]["ApprovalGrantScope"]["enum"],
            "ApprovalGrantScope",
        );

        let status_variants: Vec<serde_json::Value> =
            [DecisionStatus::Approved, DecisionStatus::Declined]
                .iter()
                .map(|v| serde_json::to_value(v).unwrap())
                .collect();
        assert_enum_variants_match_schema(
            &status_variants,
            &schema["$defs"]["DecisionStatus"]["enum"],
            "DecisionStatus",
        );

        let actor_variants: Vec<serde_json::Value> = [
            DecisionActorKind::Owner,
            DecisionActorKind::Agent,
            DecisionActorKind::System,
        ]
        .iter()
        .map(|v| serde_json::to_value(v).unwrap())
        .collect();
        assert_enum_variants_match_schema(
            &actor_variants,
            &schema["$defs"]["DecisionActorKind"]["enum"],
            "DecisionActorKind",
        );

        // Populate every optional field so drift in skip_serializing_if fields is caught.
        let full_req = StructuredApprovalRequest {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: "appr-full-1".to_string(),
            request_hash: String::new(),
            action: ApprovalActionKind::PodRaise,
            grant_scope: ApprovalGrantScope::ThreadTree,
            title: "Raise pod resources".to_string(),
            summary: "Increase memory, CPU, and lease duration".to_string(),
            reason: "compile peak".to_string(),
            expires_at: now + TimeDelta::minutes(10),
            subject: ApprovalSubject {
                node: "node-a".to_string(),
                namespace: "agents".to_string(),
                pod: "agent-1".to_string(),
                pod_uid: "uid-1".to_string(),
                session: "sess-1".to_string(),
                thread: "thread-1".to_string(),
                lineage: vec!["thread-1".to_string()],
                unit: "agent-1.service".to_string(),
            },
            target: json!({"pod": "agent-1"}),
            controls: vec![
                ApprovalControl::DurationSelect {
                    id: "duration".to_string(),
                    label: "Duration".to_string(),
                    options_secs: vec![900, 1800],
                    requested_secs: 900,
                    min_secs: 60,
                    max_secs: 3600,
                    allow_custom: true,
                },
                ApprovalControl::MemorySlider {
                    id: "memory".to_string(),
                    label: "Memory".to_string(),
                    current_bytes: 8 << 30,
                    requested_bytes: 16 << 30,
                    min_bytes: 8 << 30,
                    max_bytes: 32 << 30,
                    step_bytes: 1 << 30,
                    headroom: Some(MemoryHeadroomHint {
                        host_total_bytes: 64 << 30,
                        host_available_bytes: 40 << 30,
                        host_reserve_ratio: 0.25,
                        psi_some_avg60: Some(0.1),
                        psi_full_avg60: Some(0.0),
                    }),
                },
                ApprovalControl::CpuSlider {
                    id: "cpu".to_string(),
                    label: "CPU".to_string(),
                    current_milli: 2_000,
                    requested_milli: 4_000,
                    min_milli: 1_000,
                    max_milli: 8_000,
                    step_milli: 500,
                },
            ],
        }
        .with_computed_hash();

        let req_val = serde_json::to_value(&full_req).unwrap();
        assert_object_keys_match_schema_def(&schema, "StructuredApprovalRequest", &req_val);
        assert_object_keys_match_schema_def(&schema, "ApprovalSubject", &req_val["subject"]);
        assert_object_keys_match_schema_def(
            &schema,
            "DurationSelectControl",
            &req_val["controls"][0],
        );
        assert_object_keys_match_schema_def(
            &schema,
            "MemorySliderControl",
            &req_val["controls"][1],
        );
        assert_object_keys_match_schema_def(
            &schema,
            "MemoryHeadroomHint",
            &req_val["controls"][1]["headroom"],
        );
        assert_object_keys_match_schema_def(&schema, "CpuSliderControl", &req_val["controls"][2]);

        let full_dec = StructuredApprovalDecision {
            schema_version: APPROVAL_CONTRACT_VERSION,
            approval_id: full_req.approval_id.clone(),
            request_hash: full_req.request_hash.clone(),
            decision: DecisionStatus::Approved,
            decided_by: "owner-1".to_string(),
            actor_kind: DecisionActorKind::Owner,
            decided_at: now,
            settled: true,
            granted: ApprovedParameters {
                duration_seconds: Some(900),
                memory_bytes: Some(16 << 30),
                cpu_millis: Some(4_000),
                extra: BTreeMap::new(),
            },
            reason: Some("approved".to_string()),
            action: Some(ApprovalActionKind::PodRaise),
            thread_id: Some("thread-1".to_string()),
        };

        let dec_val = serde_json::to_value(&full_dec).unwrap();
        assert_object_keys_match_schema_def(&schema, "StructuredApprovalDecision", &dec_val);
        assert_object_keys_match_schema_def(&schema, "ApprovedParameters", &dec_val["granted"]);

        // Ensure every declared property is actually exercised by the full samples above,
        // except `ApprovedParameters.extra` which is closed (`maxProperties: 0`) and skipped when empty.
        for (def_name, val) in [
            ("StructuredApprovalRequest", &req_val),
            ("ApprovalSubject", &req_val["subject"]),
            ("DurationSelectControl", &req_val["controls"][0]),
            ("MemorySliderControl", &req_val["controls"][1]),
            ("MemoryHeadroomHint", &req_val["controls"][1]["headroom"]),
            ("CpuSliderControl", &req_val["controls"][2]),
            ("StructuredApprovalDecision", &dec_val),
            ("ApprovedParameters", &dec_val["granted"]),
        ] {
            let props = schema["$defs"][def_name]["properties"].as_object().unwrap();
            let obj = val.as_object().unwrap();
            for prop_name in props.keys() {
                if def_name == "ApprovedParameters" && prop_name == "extra" {
                    continue;
                }
                assert!(
                    obj.contains_key(prop_name),
                    "schema property $defs.{def_name}.properties.{prop_name} was not exercised by sample"
                );
            }
        }
    }

    #[test]
    fn approval_contract_v1_schema_root_copy_matches_crate_embedded_schema() {
        let root_schema = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../schemas/approval-contract-v1.schema.json"),
        )
        .expect("root schemas/approval-contract-v1.schema.json must exist");
        assert_eq!(
            root_schema, APPROVAL_CONTRACT_V1_SCHEMA_JSON,
            "root schemas/approval-contract-v1.schema.json drifted from crates/core/schemas/approval-contract-v1.schema.json"
        );
    }

    #[test]
    fn approval_contract_v1_schema_enforces_strictness_and_draft_2020_12_validation() {
        let schema: serde_json::Value = serde_json::from_str(approval_contract_v1_schema_json())
            .expect("schema JSON must parse");

        // Every object $def must be closed (`additionalProperties: false`).
        for def_name in [
            "ApprovalSubject",
            "MemoryHeadroomHint",
            "DurationSelectControl",
            "MemorySliderControl",
            "CpuSliderControl",
            "StructuredApprovalRequest",
            "ApprovedParameters",
            "StructuredApprovalDecision",
        ] {
            assert_eq!(
                schema["$defs"][def_name]["additionalProperties"],
                json!(false),
                "$defs.{def_name} must set additionalProperties: false"
            );
        }
        assert_eq!(
            schema["$defs"]["ApprovedParameters"]["properties"]["extra"]["additionalProperties"],
            json!(false),
            "ApprovedParameters.extra must be closed"
        );
        assert_eq!(
            schema["$defs"]["ApprovedParameters"]["properties"]["extra"]["maxProperties"],
            json!(0),
            "ApprovedParameters.extra must enforce maxProperties: 0"
        );

        // Compile real Draft 2020-12 validator with format validation enabled.
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile as Draft 2020-12");

        let now = Utc::now();
        let req = sample_request(now);
        let dec = sample_decision(&req, now);
        let req_val = serde_json::to_value(&req).unwrap();
        let dec_val = serde_json::to_value(&dec).unwrap();

        // Valid request and valid decision must pass.
        assert!(
            validator.is_valid(&req_val),
            "valid request rejected: {:?}",
            validator.iter_errors(&req_val).collect::<Vec<_>>()
        );
        assert!(
            validator.is_valid(&dec_val),
            "valid decision rejected: {:?}",
            validator.iter_errors(&dec_val).collect::<Vec<_>>()
        );

        // Populated `granted.extra` must be rejected (M1).
        let mut smuggled_extra = dec_val.clone();
        smuggled_extra["granted"]["extra"] = json!({"root": true});
        assert!(
            !validator.is_valid(&smuggled_extra),
            "populated granted.extra must be rejected"
        );

        // Unknown top-level / nested fields must be rejected.
        let mut unknown_top = dec_val.clone();
        unknown_top["unexpected"] = json!(true);
        assert!(!validator.is_valid(&unknown_top));

        let mut unknown_granted = dec_val.clone();
        unknown_granted["granted"]["root"] = json!(true);
        assert!(!validator.is_valid(&unknown_granted));

        // Wrong schema_version or missing required fields must be rejected.
        let mut wrong_ver = dec_val.clone();
        wrong_ver["schema_version"] = json!(2);
        assert!(!validator.is_valid(&wrong_ver));

        let mut missing_req = dec_val.clone();
        missing_req.as_object_mut().unwrap().remove("settled");
        assert!(!validator.is_valid(&missing_req));

        // Trailing newline in approval_id or request_hash must be rejected (L1).
        let mut newline_id = dec_val.clone();
        newline_id["approval_id"] = json!("appr-1\n");
        assert!(
            !validator.is_valid(&newline_id),
            "approval_id with trailing newline must be rejected"
        );

        let mut newline_hash = dec_val.clone();
        newline_hash["request_hash"] = json!(format!("{}\n", req.request_hash));
        assert!(
            !validator.is_valid(&newline_hash),
            "request_hash with trailing newline must be rejected"
        );

        // u64 overflow (2^64) must be rejected (L2).
        let mut overflow_dur = dec_val.clone();
        overflow_dur["granted"]["duration_seconds"] =
            serde_json::from_str("18446744073709551616").unwrap();
        assert!(
            !validator.is_valid(&overflow_dur),
            "u64 overflow in duration_seconds must be rejected"
        );

        // Invalid date-time must be rejected when format validation is enabled (L2).
        let mut bad_date = dec_val;
        bad_date["decided_at"] = json!("never");
        assert!(
            !validator.is_valid(&bad_date),
            "invalid date-time must be rejected"
        );
    }
}

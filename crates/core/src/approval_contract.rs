use std::collections::BTreeMap;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

/// Current wire schema version for structured approval requests and decisions.
pub const APPROVAL_CONTRACT_VERSION: u32 = 1;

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
    #[error("decision actor {actor_kind:?} is not an owner")]
    NotOwner { actor_kind: DecisionActorKind },
    #[error("decision is not settled")]
    NotSettled,
    #[error("request_hash mismatch: expected {expected}, got {got}")]
    RequestHashMismatch { expected: String, got: String },
    #[error("approval expired: {detail}")]
    Expired { detail: String },
    #[error("owner declined approval{}", reason.as_deref().map(|r| format!(": {r}")).unwrap_or_default())]
    OwnerDeclined { reason: Option<String> },
    #[error("granted parameter for control {control_id:?} violates policy ceiling: {detail}")]
    PolicyCeilingExceeded { control_id: String, detail: String },
}

/// Validates a `StructuredApprovalDecision` against its `StructuredApprovalRequest`,
/// current clock `now`, and `approval_window` (for `OneShot` grants).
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
    if now > req.expires_at {
        return Err(ApprovalValidationError::Expired {
            detail: format!("request expired at {}", req.expires_at.to_rfc3339()),
        });
    }
    if req.grant_scope == ApprovalGrantScope::OneShot {
        let window_delta =
            TimeDelta::from_std(approval_window).unwrap_or_else(|_| TimeDelta::seconds(600));
        let age = now.signed_duration_since(decision.decided_at);
        if age > window_delta {
            return Err(ApprovalValidationError::Expired {
                detail: format!(
                    "one-shot decision at {} exceeded approval window of {}s",
                    decision.decided_at.to_rfc3339(),
                    approval_window.as_secs()
                ),
            });
        }
    }
    if decision.decision == DecisionStatus::Declined {
        return Err(ApprovalValidationError::OwnerDeclined {
            reason: decision.reason.clone(),
        });
    }

    for control in &req.controls {
        match control {
            ApprovalControl::DurationSelect {
                id,
                min_secs,
                max_secs,
                ..
            } => {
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
}

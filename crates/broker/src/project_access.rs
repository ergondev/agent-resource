use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use agent_resource_core::project_access::{
    PROJECT_ACCESS_SCHEMA_VERSION, ProjectAccessDecisionV1, ProjectAccessOutcome,
    ProjectAccessPolicy, ProjectAccessRequestV1, ProjectResourceDescriptor, ProjectResourceKind,
    VerifiedCallerIdentity, evaluate_project_access, sanitize_caller_project_id,
    sanitize_resource_id,
};

/// Audit record emitted for every `project-access-v1` evaluation, including rejections.
///
/// Retains attribution (`principal`, `thread_id`, `reason`) and the authoritative
/// `owner_project_id` even when `decision.owner_project_id` is redacted for cross-project callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectAccessAuditEvent {
    pub decision: ProjectAccessDecisionV1,
    pub principal: String,
    pub thread_id: Option<String>,
    pub reason: Option<String>,
    pub owner_project_id: Option<String>,
}

/// Pluggable async resolver that maps `(kind, resource_id)` to its authoritative
/// ownership and sensitivity descriptor.
///
/// Returning `Ok(None)` indicates the resource owner is unknown; [`ProjectAccessEngine`]
/// fails closed with [`ProjectAccessOutcome::RequiresApproval`] (`unknown_resource_owner`).
/// Returning `Err(_)` indicates a resolver backend error; [`ProjectAccessEngine`] fails
/// closed with [`ProjectAccessOutcome::Denied`] (`resolver_error`).
#[async_trait]
pub trait ProjectResourceOwnershipResolver: Send + Sync {
    async fn resolve(
        &self,
        kind: ProjectResourceKind,
        resource_id: &str,
    ) -> Result<Option<ProjectResourceDescriptor>, String>;
}

/// Pluggable async audit sink notified for every [`ProjectAccessAuditEvent`].
#[async_trait]
pub trait ProjectAccessAuditSink: Send + Sync {
    async fn record(&self, event: &ProjectAccessAuditEvent);
}

/// No-op audit sink used when no external audit backend is wired.
#[derive(Debug, Default)]
pub struct NoopProjectAccessAuditSink;

#[async_trait]
impl ProjectAccessAuditSink for NoopProjectAccessAuditSink {
    async fn record(&self, _event: &ProjectAccessAuditEvent) {}
}

/// In-memory ownership registry suitable for tests and embedded deployments.
#[derive(Debug, Default, Clone)]
pub struct InMemoryProjectResourceRegistry {
    entries: Arc<RwLock<HashMap<(ProjectResourceKind, String), ProjectResourceDescriptor>>>,
}

impl InMemoryProjectResourceRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a resource descriptor, rejecting owner changes on an existing `(kind, resource_id)`.
    pub fn insert(&self, descriptor: ProjectResourceDescriptor) -> Result<(), String> {
        let key = (descriptor.kind, descriptor.resource_id.clone());
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = map.get(&key)
            && existing.owner_project_id != descriptor.owner_project_id
        {
            return Err(format!(
                "refusing to change owner_project_id for ({:?}, {:?}) from {:?} to {:?}",
                descriptor.kind,
                descriptor.resource_id,
                existing.owner_project_id,
                descriptor.owner_project_id
            ));
        }
        map.insert(key, descriptor);
        Ok(())
    }

    pub fn remove(&self, kind: ProjectResourceKind, resource_id: &str) {
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        map.remove(&(kind, resource_id.to_string()));
    }
}

#[async_trait]
impl ProjectResourceOwnershipResolver for InMemoryProjectResourceRegistry {
    async fn resolve(
        &self,
        kind: ProjectResourceKind,
        resource_id: &str,
    ) -> Result<Option<ProjectResourceDescriptor>, String> {
        let map = self.entries.read().unwrap_or_else(|e| e.into_inner());
        Ok(map.get(&(kind, resource_id.to_string())).cloned())
    }
}

/// Broker-side orchestrator that resolves resource ownership, evaluates the fail-closed
/// `project-access-v1` policy, and records an audit event for every decision.
#[derive(Clone)]
pub struct ProjectAccessEngine {
    resolver: Arc<dyn ProjectResourceOwnershipResolver>,
    audit: Arc<dyn ProjectAccessAuditSink>,
    policy: ProjectAccessPolicy,
}

impl ProjectAccessEngine {
    pub fn new(
        resolver: Arc<dyn ProjectResourceOwnershipResolver>,
        audit: Arc<dyn ProjectAccessAuditSink>,
        policy: ProjectAccessPolicy,
    ) -> Self {
        Self {
            resolver,
            audit,
            policy,
        }
    }

    /// Returns a fail-closed default engine with an empty registry and no-op audit sink.
    pub fn fail_closed_default() -> Self {
        Self::new(
            Arc::new(InMemoryProjectResourceRegistry::new()),
            Arc::new(NoopProjectAccessAuditSink),
            ProjectAccessPolicy::default(),
        )
    }

    pub fn policy(&self) -> &ProjectAccessPolicy {
        &self.policy
    }

    /// Evaluates a request against resolved ownership and records the resulting audit event.
    pub async fn evaluate(
        &self,
        caller: &VerifiedCallerIdentity,
        request: &ProjectAccessRequestV1,
    ) -> ProjectAccessDecisionV1 {
        self.evaluate_at(caller, request, Utc::now()).await
    }

    /// Evaluates a request at an explicit timestamp (useful for deterministic tests).
    pub async fn evaluate_at(
        &self,
        caller: &VerifiedCallerIdentity,
        request: &ProjectAccessRequestV1,
        now: DateTime<Utc>,
    ) -> ProjectAccessDecisionV1 {
        let mut audit_owner_project_id: Option<String> = None;
        let sanitized_caller = sanitize_caller_project_id(caller.project_id.as_deref());
        let sanitized_resource = sanitize_resource_id(&request.resource_id);

        let decision = if self.policy.validate().is_err() {
            ProjectAccessDecisionV1 {
                schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
                outcome: ProjectAccessOutcome::Denied,
                reason_code: "invalid_policy".to_string(),
                caller_project_id: sanitized_caller,
                owner_project_id: None,
                kind: request.kind,
                resource_id: sanitized_resource,
                operation: request.operation,
                evaluated_at: now.to_rfc3339(),
            }
        } else if request.validate().is_err() {
            ProjectAccessDecisionV1 {
                schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
                outcome: ProjectAccessOutcome::Denied,
                reason_code: "invalid_request".to_string(),
                caller_project_id: sanitized_caller,
                owner_project_id: None,
                kind: request.kind,
                resource_id: sanitized_resource,
                operation: request.operation,
                evaluated_at: now.to_rfc3339(),
            }
        } else if caller.validate().is_err() {
            ProjectAccessDecisionV1 {
                schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
                outcome: ProjectAccessOutcome::Denied,
                reason_code: "invalid_caller_identity".to_string(),
                caller_project_id: sanitized_caller,
                owner_project_id: None,
                kind: request.kind,
                resource_id: sanitized_resource,
                operation: request.operation,
                evaluated_at: now.to_rfc3339(),
            }
        } else if caller.project_id.is_none() {
            ProjectAccessDecisionV1 {
                schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
                outcome: ProjectAccessOutcome::Denied,
                reason_code: "unbound_caller_project".to_string(),
                caller_project_id: None,
                owner_project_id: None,
                kind: request.kind,
                resource_id: sanitized_resource,
                operation: request.operation,
                evaluated_at: now.to_rfc3339(),
            }
        } else {
            match self
                .resolver
                .resolve(request.kind, &request.resource_id)
                .await
            {
                Ok(Some(descriptor)) => {
                    audit_owner_project_id = descriptor.owner_project_id.clone();
                    evaluate_project_access(caller, request, &descriptor, &self.policy, now)
                }
                Ok(None) => ProjectAccessDecisionV1 {
                    schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
                    outcome: ProjectAccessOutcome::RequiresApproval,
                    reason_code: "unknown_resource_owner".to_string(),
                    caller_project_id: sanitized_caller,
                    owner_project_id: None,
                    kind: request.kind,
                    resource_id: sanitized_resource,
                    operation: request.operation,
                    evaluated_at: now.to_rfc3339(),
                },
                Err(_) => ProjectAccessDecisionV1 {
                    schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
                    outcome: ProjectAccessOutcome::Denied,
                    reason_code: "resolver_error".to_string(),
                    caller_project_id: sanitized_caller,
                    owner_project_id: None,
                    kind: request.kind,
                    resource_id: sanitized_resource,
                    operation: request.operation,
                    evaluated_at: now.to_rfc3339(),
                },
            }
        };

        let event = ProjectAccessAuditEvent {
            decision: decision.clone(),
            principal: caller.principal.clone(),
            thread_id: caller.thread_id.clone(),
            reason: request.reason.clone(),
            owner_project_id: audit_owner_project_id,
        };
        self.audit.record(&event).await;
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_resource_core::project_access::{
        ProjectAccessOperation, ResourceOwnershipScope, ResourceSensitivity,
    };
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingAuditSink {
        events: Arc<Mutex<Vec<ProjectAccessAuditEvent>>>,
    }

    #[async_trait]
    impl ProjectAccessAuditSink for RecordingAuditSink {
        async fn record(&self, event: &ProjectAccessAuditEvent) {
            self.events.lock().unwrap().push(event.clone());
        }
    }

    struct FailingResolver;

    #[async_trait]
    impl ProjectResourceOwnershipResolver for FailingResolver {
        async fn resolve(
            &self,
            _kind: ProjectResourceKind,
            _resource_id: &str,
        ) -> Result<Option<ProjectResourceDescriptor>, String> {
            Err("backend offline".to_string())
        }
    }

    #[tokio::test]
    async fn engine_resolves_evaluates_and_audits() {
        let registry = Arc::new(InMemoryProjectResourceRegistry::new());
        registry
            .insert(ProjectResourceDescriptor {
                kind: ProjectResourceKind::Secret,
                resource_id: "alpha_key".to_string(),
                owner_project_id: Some("alpha".to_string()),
                scope: ResourceOwnershipScope::ProjectOwned,
                sensitivity: ResourceSensitivity::Standard,
                high_risk_tags: Vec::new(),
                require_approval: false,
                namespace_path: Some("projects/alpha".to_string()),
            })
            .unwrap();
        registry
            .insert(ProjectResourceDescriptor {
                kind: ProjectResourceKind::Secret,
                resource_id: "beta_key".to_string(),
                owner_project_id: Some("beta".to_string()),
                scope: ResourceOwnershipScope::ProjectOwned,
                sensitivity: ResourceSensitivity::Standard,
                high_risk_tags: Vec::new(),
                require_approval: false,
                namespace_path: Some("projects/beta".to_string()),
            })
            .unwrap();
        // M2: Changing owner on an existing (kind, resource_id) must be rejected.
        assert!(
            registry
                .insert(ProjectResourceDescriptor {
                    kind: ProjectResourceKind::Secret,
                    resource_id: "alpha_key".to_string(),
                    owner_project_id: Some("beta".to_string()),
                    scope: ResourceOwnershipScope::ProjectOwned,
                    sensitivity: ResourceSensitivity::Standard,
                    high_risk_tags: Vec::new(),
                    require_approval: false,
                    namespace_path: Some("projects/beta".to_string()),
                })
                .is_err()
        );

        let audit = Arc::new(RecordingAuditSink::default());
        let engine =
            ProjectAccessEngine::new(registry, audit.clone(), ProjectAccessPolicy::default());

        let caller = VerifiedCallerIdentity {
            project_id: Some("alpha".to_string()),
            thread_id: Some("t-1".to_string()),
            principal: "pod/alpha-1".to_string(),
        };
        let req = ProjectAccessRequestV1 {
            schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
            kind: ProjectResourceKind::Secret,
            resource_id: "alpha_key".to_string(),
            operation: ProjectAccessOperation::Edit,
            reason: Some("routine update".to_string()),
        };
        let dec = engine.evaluate(&caller, &req).await;
        assert_eq!(dec.outcome, ProjectAccessOutcome::AutoGranted);
        assert_eq!(dec.reason_code, "project_owned_autonomous");
        assert_eq!(dec.owner_project_id.as_deref(), Some("alpha"));

        let cross_req = ProjectAccessRequestV1 {
            resource_id: "beta_key".to_string(),
            ..req.clone()
        };
        let dec_cross = engine.evaluate(&caller, &cross_req).await;
        assert_eq!(dec_cross.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec_cross.reason_code, "cross_project_access");
        assert_eq!(dec_cross.owner_project_id, None);

        let unknown_req = ProjectAccessRequestV1 {
            resource_id: "missing_key".to_string(),
            ..req
        };
        let dec2 = engine.evaluate(&caller, &unknown_req).await;
        assert_eq!(dec2.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec2.reason_code, "unknown_resource_owner");

        let events = audit.events.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].principal, "pod/alpha-1");
        assert_eq!(events[0].thread_id.as_deref(), Some("t-1"));
        assert_eq!(events[0].reason.as_deref(), Some("routine update"));
        assert_eq!(events[0].owner_project_id.as_deref(), Some("alpha"));
        // Audit retains owner_project_id even though decision redacted it.
        assert_eq!(events[1].decision.owner_project_id, None);
        assert_eq!(events[1].owner_project_id.as_deref(), Some("beta"));
    }

    #[tokio::test]
    async fn engine_fails_closed_on_resolver_error() {
        let audit = Arc::new(RecordingAuditSink::default());
        let engine = ProjectAccessEngine::new(
            Arc::new(FailingResolver),
            audit.clone(),
            ProjectAccessPolicy::default(),
        );
        let caller = VerifiedCallerIdentity {
            project_id: Some("alpha".to_string()),
            thread_id: None,
            principal: "pod/alpha-1".to_string(),
        };
        let req = ProjectAccessRequestV1 {
            schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
            kind: ProjectResourceKind::Bucket,
            resource_id: "project-alpha".to_string(),
            operation: ProjectAccessOperation::Read,
            reason: None,
        };
        let dec = engine.evaluate(&caller, &req).await;
        assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
        assert_eq!(dec.reason_code, "resolver_error");
        assert_eq!(audit.events.lock().unwrap().len(), 1);
    }
}

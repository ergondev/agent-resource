use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Current wire schema version for project-scoped autonomous access evaluation.
pub const PROJECT_ACCESS_SCHEMA_VERSION: u32 = 1;

/// Canonical `$id` for the Draft 2020-12 JSON Schema for `project-access-v1`.
pub const PROJECT_ACCESS_SCHEMA_ID: &str =
    "https://ergondev.github.io/agent-resource/schemas/project-access-v1.schema.json";

/// Canonical Draft 2020-12 JSON Schema describing the `project-access-v1` wire types.
pub const PROJECT_ACCESS_V1_SCHEMA_JSON: &str =
    include_str!("../schemas/project-access-v1.schema.json");

/// Returns the canonical Draft 2020-12 JSON Schema for `project-access-v1`.
pub fn project_access_v1_schema_json() -> &'static str {
    PROJECT_ACCESS_V1_SCHEMA_JSON
}

/// Maximum length for canonical project identifiers.
pub const MAX_PROJECT_ID_LEN: usize = 128;
/// Maximum length for caller thread identifiers.
pub const MAX_THREAD_ID_LEN: usize = 128;
/// Maximum length for verified principal identifiers.
pub const MAX_PRINCIPAL_LEN: usize = 256;
/// Maximum length for resource identifiers (secret key or bucket/namespace ID).
pub const MAX_RESOURCE_ID_LEN: usize = 256;
/// Maximum length for high-risk classification tags.
pub const MAX_HIGH_RISK_TAG_LEN: usize = 64;
/// Maximum length for optional namespace paths.
pub const MAX_NAMESPACE_PATH_LEN: usize = 512;
/// Maximum length for optional request reason strings.
pub const MAX_ACCESS_REASON_LEN: usize = 512;
/// Maximum length for a DNS-safe bucket slug (RFC 1123 label limit).
pub const MAX_BUCKET_SLUG_LEN: usize = 63;

/// Resource kind covered by `project-access-v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectResourceKind {
    Secret,
    Bucket,
}

/// Operation requested on a project resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectAccessOperation {
    Read,
    Edit,
    DeleteResource,
    Admin,
}

/// Ownership boundary of a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceOwnershipScope {
    ProjectOwned,
    SharedOrg,
    GlobalRoot,
}

/// Sensitivity tier of a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceSensitivity {
    Standard,
    HighRisk,
}

/// Outcome of evaluating a project-scoped access request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectAccessOutcome {
    AutoGranted,
    RequiresApproval,
    Denied,
}

/// Verified caller identity bound by the broker or runtime from authenticated credentials.
///
/// `project_id` MUST come from verified caller/pod identity and MUST NEVER be accepted
/// as a self-asserted request body field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCallerIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thread_id: Option<String>,
    pub principal: String,
}

impl VerifiedCallerIdentity {
    /// Validates all identity fields strictly.
    pub fn validate(&self) -> Result<(), String> {
        if self.principal.is_empty()
            || self.principal.len() > MAX_PRINCIPAL_LEN
            || self.principal.trim() != self.principal
            || self.principal.chars().any(char::is_control)
        {
            return Err(format!(
                "principal must be non-empty, <= {MAX_PRINCIPAL_LEN} chars, trimmed, and contain no control characters"
            ));
        }
        if let Some(ref pid) = self.project_id
            && !is_valid_project_id(pid)
        {
            return Err(format!(
                "invalid caller project_id {pid:?}: expected 1..={MAX_PROJECT_ID_LEN} chars matching [A-Za-z0-9._-] without '.' or '..'"
            ));
        }
        if let Some(ref tid) = self.thread_id
            && (tid.is_empty()
                || tid.len() > MAX_THREAD_ID_LEN
                || tid.trim() != tid
                || tid.chars().any(char::is_control))
        {
            return Err(format!(
                "thread_id must be non-empty, <= {MAX_THREAD_ID_LEN} chars, trimmed, and contain no control characters"
            ));
        }
        Ok(())
    }
}

/// Ownership and risk descriptor for a single secret or bucket resource.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectResourceDescriptor {
    pub kind: ProjectResourceKind,
    pub resource_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_project_id: Option<String>,
    pub scope: ResourceOwnershipScope,
    pub sensitivity: ResourceSensitivity,
    #[serde(default)]
    pub high_risk_tags: Vec<String>,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_path: Option<String>,
}

impl ProjectResourceDescriptor {
    /// Validates all descriptor fields strictly.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.resource_id) {
            return Err(format!(
                "invalid resource_id {:?}: must be non-empty, <= {MAX_RESOURCE_ID_LEN} chars, and contain no control chars or '..'",
                self.resource_id
            ));
        }
        if let Some(ref owner) = self.owner_project_id
            && !is_valid_project_id(owner)
        {
            return Err(format!(
                "invalid owner_project_id {owner:?}: expected 1..={MAX_PROJECT_ID_LEN} chars matching [A-Za-z0-9._-] without '.' or '..'"
            ));
        }
        for tag in &self.high_risk_tags {
            if !is_valid_high_risk_tag(tag) {
                return Err(format!(
                    "invalid high_risk_tag {tag:?}: expected ^[a-z0-9][a-z0-9_-]{{0,63}}$"
                ));
            }
        }
        if let Some(ref ns) = self.namespace_path
            && !is_valid_namespace_path(ns)
        {
            return Err(format!(
                "invalid namespace_path {ns:?}: expected slash-separated [A-Za-z0-9._-] segments without '.' or '..'"
            ));
        }
        Ok(())
    }
}

/// Request payload for `project-access-v1` evaluation.
///
/// Intentionally omits `project_id`: the evaluator always takes the caller's project
/// binding from [`VerifiedCallerIdentity`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAccessRequestV1 {
    pub schema_version: u32,
    pub kind: ProjectResourceKind,
    pub resource_id: String,
    pub operation: ProjectAccessOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl ProjectAccessRequestV1 {
    /// Validates the request payload strictly.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != PROJECT_ACCESS_SCHEMA_VERSION {
            return Err(format!(
                "unsupported schema_version {} (expected {PROJECT_ACCESS_SCHEMA_VERSION})",
                self.schema_version
            ));
        }
        if !is_valid_resource_id(&self.resource_id) {
            return Err(format!(
                "invalid resource_id {:?}: must be non-empty, <= {MAX_RESOURCE_ID_LEN} chars, and contain no control chars or '..'",
                self.resource_id
            ));
        }
        if let Some(ref reason) = self.reason
            && (reason.len() > MAX_ACCESS_REASON_LEN || reason.chars().any(char::is_control))
        {
            return Err(format!(
                "reason must be <= {MAX_ACCESS_REASON_LEN} chars and contain no control characters"
            ));
        }
        Ok(())
    }
}

/// Policy controlling autonomous read/edit access on project-owned resources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAccessPolicy {
    pub autonomous_project_read: bool,
    pub autonomous_project_edit: bool,
    pub autonomous_delete_resource: bool,
    pub autonomous_admin: bool,
    #[serde(default)]
    pub protected_resource_patterns: Vec<String>,
    pub fail_closed_on_unknown_owner: bool,
}

impl Default for ProjectAccessPolicy {
    fn default() -> Self {
        Self {
            autonomous_project_read: true,
            autonomous_project_edit: true,
            autonomous_delete_resource: false,
            autonomous_admin: false,
            protected_resource_patterns: Vec::new(),
            fail_closed_on_unknown_owner: true,
        }
    }
}

impl ProjectAccessPolicy {
    /// Returns `true` if `resource_id` matches any configured protected pattern.
    ///
    /// Patterns ending with `*` perform a prefix match (e.g. `billing_*`). All other
    /// patterns perform an exact match. Empty patterns are ignored.
    pub fn matches_protected_pattern(&self, resource_id: &str) -> bool {
        self.protected_resource_patterns.iter().any(|pattern| {
            let p = pattern.trim();
            if p.is_empty() {
                return false;
            }
            if let Some(prefix) = p.strip_suffix('*') {
                resource_id.starts_with(prefix)
            } else {
                resource_id == p
            }
        })
    }

    /// Returns whether `operation` is eligible for autonomous grant under this policy.
    pub fn allows_autonomous_operation(&self, operation: ProjectAccessOperation) -> bool {
        match operation {
            ProjectAccessOperation::Read => self.autonomous_project_read,
            ProjectAccessOperation::Edit => self.autonomous_project_edit,
            ProjectAccessOperation::DeleteResource => self.autonomous_delete_resource,
            ProjectAccessOperation::Admin => self.autonomous_admin,
        }
    }
}

/// Decision returned by [`evaluate_project_access`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAccessDecisionV1 {
    pub schema_version: u32,
    pub outcome: ProjectAccessOutcome,
    pub reason_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_project_id: Option<String>,
    pub kind: ProjectResourceKind,
    pub resource_id: String,
    pub operation: ProjectAccessOperation,
    pub evaluated_at: String,
}

/// Validates a canonical `project_id` (`1..=128` chars of `[A-Za-z0-9._-]`, no `/`, not `.` or `..`).
pub fn is_valid_project_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_PROJECT_ID_LEN
        && id != "."
        && id != ".."
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a resource identifier (non-empty, `<= 256` chars, no control chars or `..`).
pub fn is_valid_resource_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_RESOURCE_ID_LEN
        && id.trim() == id
        && !id.contains("..")
        && !id.chars().any(char::is_control)
}

/// Validates a high-risk tag (`^[a-z0-9][a-z0-9_-]{0,63}$`).
pub fn is_valid_high_risk_tag(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_HIGH_RISK_TAG_LEN
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
}

/// Validates a slash-separated namespace path segment-by-segment (`[A-Za-z0-9._-]`, no `.`/`..`).
pub fn is_valid_namespace_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > MAX_NAMESPACE_PATH_LEN
        || path.starts_with('/')
        || path.ends_with('/')
    {
        return false;
    }
    path.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

/// Converts a canonical `project_id` into a deterministic lowercase DNS-safe bucket slug
/// (`[a-z0-9-]`, max 63 chars, replacing `.` and `_` with `-`, collapsing and trimming `-`).
pub fn project_bucket_slug(project_id: &str) -> Result<String, String> {
    if !is_valid_project_id(project_id) {
        return Err(format!("invalid project_id {project_id:?}"));
    }
    let mut slug = String::with_capacity(project_id.len().min(MAX_BUCKET_SLUG_LEN));
    let mut prev_dash = true; // trims leading dashes automatically
    for ch in project_id.chars() {
        let mapped = match ch {
            'a'..='z' | '0'..='9' => Some(ch),
            'A'..='Z' => Some(ch.to_ascii_lowercase()),
            '.' | '_' | '-' => Some('-'),
            _ => None,
        };
        let Some(c) = mapped else {
            return Err(format!("invalid character {ch:?} in project_id"));
        };
        if c == '-' {
            if !prev_dash {
                slug.push('-');
                prev_dash = true;
            }
        } else {
            slug.push(c);
            prev_dash = false;
        }
    }
    if slug.len() > MAX_BUCKET_SLUG_LEN {
        slug.truncate(MAX_BUCKET_SLUG_LEN);
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        return Err(format!(
            "project_id {project_id:?} produces an empty bucket slug"
        ));
    }
    Ok(slug)
}

fn decision(
    caller: &VerifiedCallerIdentity,
    request: &ProjectAccessRequestV1,
    owner_project_id: Option<String>,
    outcome: ProjectAccessOutcome,
    reason_code: &str,
    now: DateTime<Utc>,
) -> ProjectAccessDecisionV1 {
    ProjectAccessDecisionV1 {
        schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
        outcome,
        reason_code: reason_code.to_string(),
        caller_project_id: caller.project_id.clone(),
        owner_project_id,
        kind: request.kind,
        resource_id: request.resource_id.clone(),
        operation: request.operation,
        evaluated_at: now.to_rfc3339(),
    }
}

/// Fail-closed evaluator for `project-access-v1`.
///
/// Returns [`ProjectAccessOutcome::AutoGranted`] ONLY when every ownership, scope,
/// sensitivity, protected-pattern, namespace containment, and operation-policy check passes.
pub fn evaluate_project_access(
    caller: &VerifiedCallerIdentity,
    request: &ProjectAccessRequestV1,
    descriptor: &ProjectResourceDescriptor,
    policy: &ProjectAccessPolicy,
    now: DateTime<Utc>,
) -> ProjectAccessDecisionV1 {
    if request.validate().is_err() {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::Denied,
            "invalid_request",
            now,
        );
    }
    if caller.validate().is_err() {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::Denied,
            "invalid_caller_identity",
            now,
        );
    }
    if descriptor.validate().is_err() {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::Denied,
            "invalid_descriptor",
            now,
        );
    }
    if descriptor.kind != request.kind || descriptor.resource_id != request.resource_id {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::Denied,
            "descriptor_mismatch",
            now,
        );
    }

    let Some(caller_project) = caller.project_id.as_deref() else {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::Denied,
            "unbound_caller_project",
            now,
        );
    };

    match descriptor.scope {
        ResourceOwnershipScope::GlobalRoot => {
            return decision(
                caller,
                request,
                descriptor.owner_project_id.clone(),
                ProjectAccessOutcome::RequiresApproval,
                "global_root_resource",
                now,
            );
        }
        ResourceOwnershipScope::SharedOrg => {
            return decision(
                caller,
                request,
                descriptor.owner_project_id.clone(),
                ProjectAccessOutcome::RequiresApproval,
                "shared_org_resource",
                now,
            );
        }
        ResourceOwnershipScope::ProjectOwned => {}
    }

    let Some(owner_project) = descriptor.owner_project_id.as_deref() else {
        return decision(
            caller,
            request,
            None,
            ProjectAccessOutcome::RequiresApproval,
            "unknown_resource_owner",
            now,
        );
    };

    if owner_project != caller_project {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::RequiresApproval,
            "cross_project_access",
            now,
        );
    }

    if let Some(ref ns) = descriptor.namespace_path {
        let exact = format!("projects/{caller_project}");
        let prefix = format!("projects/{caller_project}/");
        if ns != &exact && !ns.starts_with(&prefix) {
            return decision(
                caller,
                request,
                descriptor.owner_project_id.clone(),
                ProjectAccessOutcome::RequiresApproval,
                "cross_project_access",
                now,
            );
        }
    }

    if descriptor.sensitivity == ResourceSensitivity::HighRisk
        || !descriptor.high_risk_tags.is_empty()
    {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::RequiresApproval,
            "high_risk_resource",
            now,
        );
    }

    if descriptor.require_approval {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::RequiresApproval,
            "explicit_approval_required",
            now,
        );
    }

    if policy.matches_protected_pattern(&descriptor.resource_id) {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::RequiresApproval,
            "protected_pattern_match",
            now,
        );
    }

    if !policy.allows_autonomous_operation(request.operation) {
        return decision(
            caller,
            request,
            descriptor.owner_project_id.clone(),
            ProjectAccessOutcome::RequiresApproval,
            "operation_requires_approval",
            now,
        );
    }

    decision(
        caller,
        request,
        descriptor.owner_project_id.clone(),
        ProjectAccessOutcome::AutoGranted,
        "project_owned_autonomous",
        now,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn caller(project_id: Option<&str>) -> VerifiedCallerIdentity {
        VerifiedCallerIdentity {
            project_id: project_id.map(str::to_string),
            thread_id: Some("thread-1".to_string()),
            principal: "pod/agent-1".to_string(),
        }
    }

    fn request(
        kind: ProjectResourceKind,
        resource_id: &str,
        operation: ProjectAccessOperation,
    ) -> ProjectAccessRequestV1 {
        ProjectAccessRequestV1 {
            schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
            kind,
            resource_id: resource_id.to_string(),
            operation,
            reason: Some("routine project update".to_string()),
        }
    }

    fn owned_descriptor(
        kind: ProjectResourceKind,
        resource_id: &str,
        owner: &str,
    ) -> ProjectResourceDescriptor {
        ProjectResourceDescriptor {
            kind,
            resource_id: resource_id.to_string(),
            owner_project_id: Some(owner.to_string()),
            scope: ResourceOwnershipScope::ProjectOwned,
            sensitivity: ResourceSensitivity::Standard,
            high_risk_tags: Vec::new(),
            require_approval: false,
            namespace_path: Some(format!("projects/{owner}/assets")),
        }
    }

    #[test]
    fn auto_grants_project_owned_read_and_edit() {
        let now = Utc::now();
        let policy = ProjectAccessPolicy::default();
        let c = caller(Some("alpha"));
        let desc = owned_descriptor(ProjectResourceKind::Secret, "alpha_api_key", "alpha");

        for op in [ProjectAccessOperation::Read, ProjectAccessOperation::Edit] {
            let dec = evaluate_project_access(
                &c,
                &request(ProjectResourceKind::Secret, "alpha_api_key", op),
                &desc,
                &policy,
                now,
            );
            assert_eq!(dec.outcome, ProjectAccessOutcome::AutoGranted);
            assert_eq!(dec.reason_code, "project_owned_autonomous");
            assert_eq!(dec.caller_project_id.as_deref(), Some("alpha"));
            assert_eq!(dec.owner_project_id.as_deref(), Some("alpha"));
        }
    }

    #[test]
    fn exact_namespace_path_is_allowed_and_prefix_confusion_is_blocked() {
        let now = Utc::now();
        let policy = ProjectAccessPolicy::default();
        let c = caller(Some("alpha"));
        let mut desc = owned_descriptor(ProjectResourceKind::Bucket, "project-alpha", "alpha");
        desc.namespace_path = Some("projects/alpha".to_string());

        let ok = evaluate_project_access(
            &c,
            &request(
                ProjectResourceKind::Bucket,
                "project-alpha",
                ProjectAccessOperation::Read,
            ),
            &desc,
            &policy,
            now,
        );
        assert_eq!(ok.outcome, ProjectAccessOutcome::AutoGranted);

        // Prefix confusion: projects/alpha-other must NOT match caller project "alpha".
        desc.namespace_path = Some("projects/alpha-other/data".to_string());
        let blocked = evaluate_project_access(
            &c,
            &request(
                ProjectResourceKind::Bucket,
                "project-alpha",
                ProjectAccessOperation::Read,
            ),
            &desc,
            &policy,
            now,
        );
        assert_eq!(blocked.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(blocked.reason_code, "cross_project_access");
    }

    #[test]
    fn fails_closed_for_all_non_autonomous_cases() {
        let now = Utc::now();
        let policy = ProjectAccessPolicy {
            protected_resource_patterns: vec!["billing_*".to_string(), "prod_key".to_string()],
            ..Default::default()
        };

        // 1. Unbound caller project -> Denied
        let dec = evaluate_project_access(
            &caller(None),
            &request(
                ProjectResourceKind::Secret,
                "alpha_key",
                ProjectAccessOperation::Read,
            ),
            &owned_descriptor(ProjectResourceKind::Secret, "alpha_key", "alpha"),
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
        assert_eq!(dec.reason_code, "unbound_caller_project");

        // 2. Global root scope
        let mut root = owned_descriptor(ProjectResourceKind::Secret, "root_key", "alpha");
        root.scope = ResourceOwnershipScope::GlobalRoot;
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "root_key",
                ProjectAccessOperation::Read,
            ),
            &root,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "global_root_resource");

        // 3. Shared org scope
        let mut shared = owned_descriptor(ProjectResourceKind::Bucket, "shared_bucket", "alpha");
        shared.scope = ResourceOwnershipScope::SharedOrg;
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Bucket,
                "shared_bucket",
                ProjectAccessOperation::Edit,
            ),
            &shared,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "shared_org_resource");

        // 4. Unknown owner
        let mut unknown = owned_descriptor(ProjectResourceKind::Secret, "orphan_key", "alpha");
        unknown.owner_project_id = None;
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "orphan_key",
                ProjectAccessOperation::Read,
            ),
            &unknown,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "unknown_resource_owner");

        // 5. Cross-project access
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "beta_key",
                ProjectAccessOperation::Read,
            ),
            &owned_descriptor(ProjectResourceKind::Secret, "beta_key", "beta"),
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "cross_project_access");

        // 6. High-risk sensitivity
        let mut hr = owned_descriptor(ProjectResourceKind::Secret, "alpha_key", "alpha");
        hr.sensitivity = ResourceSensitivity::HighRisk;
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "alpha_key",
                ProjectAccessOperation::Read,
            ),
            &hr,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "high_risk_resource");

        // 7. Non-empty high_risk_tags forces HighRisk even when sensitivity is Standard
        let mut tagged = owned_descriptor(ProjectResourceKind::Secret, "alpha_key", "alpha");
        tagged.high_risk_tags = vec!["signing-key".to_string()];
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "alpha_key",
                ProjectAccessOperation::Edit,
            ),
            &tagged,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "high_risk_resource");

        // 8. Explicit per-resource require_approval override
        let mut explicit = owned_descriptor(ProjectResourceKind::Secret, "alpha_key", "alpha");
        explicit.require_approval = true;
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "alpha_key",
                ProjectAccessOperation::Read,
            ),
            &explicit,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
        assert_eq!(dec.reason_code, "explicit_approval_required");

        // 9. Protected pattern match (prefix and exact)
        for id in ["billing_stripe_key", "prod_key"] {
            let dec = evaluate_project_access(
                &caller(Some("alpha")),
                &request(
                    ProjectResourceKind::Secret,
                    id,
                    ProjectAccessOperation::Read,
                ),
                &owned_descriptor(ProjectResourceKind::Secret, id, "alpha"),
                &policy,
                now,
            );
            assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
            assert_eq!(dec.reason_code, "protected_pattern_match");
        }

        // 10. DeleteResource and Admin require approval by default
        for op in [
            ProjectAccessOperation::DeleteResource,
            ProjectAccessOperation::Admin,
        ] {
            let dec = evaluate_project_access(
                &caller(Some("alpha")),
                &request(ProjectResourceKind::Bucket, "project-alpha", op),
                &owned_descriptor(ProjectResourceKind::Bucket, "project-alpha", "alpha"),
                &policy,
                now,
            );
            assert_eq!(dec.outcome, ProjectAccessOutcome::RequiresApproval);
            assert_eq!(dec.reason_code, "operation_requires_approval");
        }
    }

    #[test]
    fn rejects_invalid_inputs_and_descriptor_mismatch() {
        let now = Utc::now();
        let policy = ProjectAccessPolicy::default();

        // Wrong schema version
        let mut bad_req = request(
            ProjectResourceKind::Secret,
            "alpha_key",
            ProjectAccessOperation::Read,
        );
        bad_req.schema_version = 2;
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &bad_req,
            &owned_descriptor(ProjectResourceKind::Secret, "alpha_key", "alpha"),
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
        assert_eq!(dec.reason_code, "invalid_request");

        // Path traversal in namespace_path
        let mut bad_desc = owned_descriptor(ProjectResourceKind::Bucket, "project-alpha", "alpha");
        bad_desc.namespace_path = Some("projects/alpha/../beta".to_string());
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Bucket,
                "project-alpha",
                ProjectAccessOperation::Read,
            ),
            &bad_desc,
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
        assert_eq!(dec.reason_code, "invalid_descriptor");

        // Descriptor mismatch
        let dec = evaluate_project_access(
            &caller(Some("alpha")),
            &request(
                ProjectResourceKind::Secret,
                "alpha_key",
                ProjectAccessOperation::Read,
            ),
            &owned_descriptor(ProjectResourceKind::Secret, "other_key", "alpha"),
            &policy,
            now,
        );
        assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
        assert_eq!(dec.reason_code, "descriptor_mismatch");
    }

    #[test]
    fn project_bucket_slug_is_deterministic_and_dns_safe() {
        assert_eq!(
            project_bucket_slug("Alpha_One.Two").unwrap(),
            "alpha-one-two"
        );
        assert_eq!(project_bucket_slug("--foo__..bar--").unwrap(), "foo-bar");
        let long_id = "a".repeat(80);
        let slug = project_bucket_slug(&long_id).unwrap();
        assert_eq!(slug.len(), MAX_BUCKET_SLUG_LEN);
        assert!(project_bucket_slug("..").is_err());
        assert!(project_bucket_slug("a/b").is_err());
        assert!(project_bucket_slug("___").is_err());
    }

    #[test]
    fn deny_unknown_fields_enforced_on_all_contract_structs() {
        assert!(
            serde_json::from_value::<ProjectAccessRequestV1>(json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "alpha_key",
                "operation": "read",
                "project_id": "spoofed"
            }))
            .is_err(),
            "caller must not be able to inject project_id into request"
        );
        assert!(
            serde_json::from_value::<VerifiedCallerIdentity>(json!({
                "principal": "pod/a",
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ProjectResourceDescriptor>(json!({
                "kind": "secret",
                "resource_id": "k",
                "scope": "project_owned",
                "sensitivity": "standard",
                "extra": true
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<ProjectAccessPolicy>(json!({
                "autonomous_project_read": true,
                "autonomous_project_edit": true,
                "autonomous_delete_resource": false,
                "autonomous_admin": false,
                "fail_closed_on_unknown_owner": true,
                "extra": true
            }))
            .is_err()
        );
    }

    #[test]
    fn project_access_v1_schema_root_copy_matches_crate_embedded_schema() {
        let root_schema = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../schemas/project-access-v1.schema.json"),
        )
        .expect("root schemas/project-access-v1.schema.json must exist");
        assert_eq!(
            root_schema, PROJECT_ACCESS_V1_SCHEMA_JSON,
            "root schemas/project-access-v1.schema.json drifted from crates/core/schemas/project-access-v1.schema.json"
        );
    }

    #[test]
    fn project_access_v1_schema_enforces_strictness_and_draft_2020_12_validation() {
        let schema: serde_json::Value =
            serde_json::from_str(project_access_v1_schema_json()).expect("schema JSON must parse");
        assert_eq!(schema["$id"], json!(PROJECT_ACCESS_SCHEMA_ID));

        for def_name in [
            "VerifiedCallerIdentity",
            "ProjectResourceDescriptor",
            "ProjectAccessRequestV1",
            "ProjectAccessPolicy",
            "ProjectAccessDecisionV1",
        ] {
            assert_eq!(
                schema["$defs"][def_name]["additionalProperties"],
                json!(false),
                "$defs.{def_name} must set additionalProperties: false"
            );
        }

        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile as Draft 2020-12");

        let now = Utc::now();
        let req = request(
            ProjectResourceKind::Secret,
            "alpha_api_key",
            ProjectAccessOperation::Edit,
        );
        let c = caller(Some("alpha"));
        let desc = owned_descriptor(ProjectResourceKind::Secret, "alpha_api_key", "alpha");
        let policy = ProjectAccessPolicy::default();
        let dec = evaluate_project_access(&c, &req, &desc, &policy, now);

        for (label, val) in [
            ("request", serde_json::to_value(&req).unwrap()),
            ("decision", serde_json::to_value(&dec).unwrap()),
            ("descriptor", serde_json::to_value(&desc).unwrap()),
            ("caller", serde_json::to_value(&c).unwrap()),
            ("policy", serde_json::to_value(&policy).unwrap()),
        ] {
            assert!(
                validator.is_valid(&val),
                "valid {label} rejected: {:?}",
                validator.iter_errors(&val).collect::<Vec<_>>()
            );
        }

        // Reject injected project_id on request.
        let mut injected = serde_json::to_value(&req).unwrap();
        injected["project_id"] = json!("beta");
        assert!(!validator.is_valid(&injected));

        // Reject wrong schema_version.
        let mut bad_ver = serde_json::to_value(&req).unwrap();
        bad_ver["schema_version"] = json!(2);
        assert!(!validator.is_valid(&bad_ver));

        // Reject invalid high_risk_tag.
        let mut bad_tag = serde_json::to_value(&desc).unwrap();
        bad_tag["high_risk_tags"] = json!(["INVALID TAG"]);
        assert!(!validator.is_valid(&bad_tag));

        // Reject invalid date-time on decision.
        let mut bad_date = serde_json::to_value(&dec).unwrap();
        bad_date["evaluated_at"] = json!("not-a-timestamp");
        assert!(!validator.is_valid(&bad_date));
    }
}

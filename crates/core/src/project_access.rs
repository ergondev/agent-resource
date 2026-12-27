use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};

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

/// Deserializes a field that may be omitted (`#[serde(default)]`) but rejects explicit JSON `null`.
fn reject_explicit_null<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// Verified caller identity bound by the broker or runtime from authenticated credentials.
///
/// `project_id` MUST come from verified caller/pod identity and MUST NEVER be accepted
/// as a self-asserted request body field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCallerIdentity {
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub project_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub thread_id: Option<String>,
    pub principal: String,
}

impl VerifiedCallerIdentity {
    /// Validates all identity fields strictly.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_trimmed_text(&self.principal, MAX_PRINCIPAL_LEN) {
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
            && !is_valid_trimmed_text(tid, MAX_THREAD_ID_LEN)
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
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_project_id: Option<String>,
    pub scope: ResourceOwnershipScope,
    pub sensitivity: ResourceSensitivity,
    #[serde(default)]
    pub high_risk_tags: Vec<String>,
    #[serde(default)]
    pub require_approval: bool,
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub namespace_path: Option<String>,
}

impl ProjectResourceDescriptor {
    /// Validates all descriptor fields strictly.
    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_resource_id(&self.resource_id) {
            return Err(format!(
                "invalid resource_id {:?}: expected ^[A-Za-z0-9][A-Za-z0-9._:/-]{{0,255}}$ without '..'",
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
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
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
                "invalid resource_id {:?}: expected ^[A-Za-z0-9][A-Za-z0-9._:/-]{{0,255}}$ without '..'",
                self.resource_id
            ));
        }
        if let Some(ref reason) = self.reason
            && !is_valid_trimmed_text(reason, MAX_ACCESS_REASON_LEN)
        {
            return Err(format!(
                "reason must be non-empty, <= {MAX_ACCESS_REASON_LEN} chars, trimmed, and contain no control characters"
            ));
        }
        Ok(())
    }
}

/// Policy controlling autonomous read/edit access on project-owned resources.
///
/// Unknown resource ownership always fails closed (`requires_approval`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAccessPolicy {
    pub autonomous_project_read: bool,
    pub autonomous_project_edit: bool,
    pub autonomous_delete_resource: bool,
    pub autonomous_admin: bool,
    #[serde(default)]
    pub protected_resource_patterns: Vec<String>,
}

impl Default for ProjectAccessPolicy {
    fn default() -> Self {
        Self {
            autonomous_project_read: true,
            autonomous_project_edit: true,
            autonomous_delete_resource: false,
            autonomous_admin: false,
            protected_resource_patterns: Vec::new(),
        }
    }
}

impl ProjectAccessPolicy {
    /// Validates the policy configuration strictly so misconfigured policies fail closed.
    pub fn validate(&self) -> Result<(), String> {
        for pattern in &self.protected_resource_patterns {
            if pattern.is_empty()
                || pattern.len() > MAX_RESOURCE_ID_LEN
                || pattern.trim() != pattern
                || !pattern.is_ascii()
                || pattern.bytes().any(|b| !(0x21..=0x7e).contains(&b))
            {
                return Err(format!(
                    "invalid protected_resource_pattern {pattern:?}: must be 1..={MAX_RESOURCE_ID_LEN} printable non-whitespace ASCII characters"
                ));
            }
        }
        Ok(())
    }

    /// Returns `true` if `resource_id` matches any configured protected pattern.
    ///
    /// Matching is ASCII case-insensitive and supports `*` wildcards anywhere in a
    /// pattern (for example `billing_*`, `*signing*`, `*_signing_key`, `alpha_*_key`).
    pub fn matches_protected_pattern(&self, resource_id: &str) -> bool {
        let target = resource_id.to_ascii_lowercase();
        self.protected_resource_patterns.iter().any(|pattern| {
            if pattern.is_empty() || !pattern.is_ascii() {
                return false;
            }
            let pat = pattern.to_ascii_lowercase();
            glob_match_ascii(pat.as_bytes(), target.as_bytes())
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
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub caller_project_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "reject_explicit_null",
        skip_serializing_if = "Option::is_none"
    )]
    pub owner_project_id: Option<String>,
    pub kind: ProjectResourceKind,
    pub resource_id: String,
    pub operation: ProjectAccessOperation,
    pub evaluated_at: String,
}

/// Validates a trimmed non-empty string with no C0, DEL, C1, or Unicode line/paragraph separators.
pub fn is_valid_trimmed_text(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && s.trim() == s
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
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

/// Validates a resource identifier against the strict ASCII allowlist
/// `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$` with no `..` sequence.
pub fn is_valid_resource_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_RESOURCE_ID_LEN
        && bytes[0].is_ascii_alphanumeric()
        && !id.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

/// Iterative wildcard matcher supporting `*` anywhere in `pattern`.
fn glob_match_ascii(pattern: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx: usize = 0;

    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(s) = star_idx {
            pi = s + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == b'*' {
        pi += 1;
    }
    pi == pattern.len()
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
/// (`[a-z0-9-]`, max 63 chars). Whenever normalization loses information (uppercase, `.`, `_`,
/// consecutive/leading/trailing `-`, or length > 63), appends a deterministic 8-hex-char SHA-256
/// suffix of the raw `project_id` so distinct IDs never collide.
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
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        return Err(format!(
            "project_id {project_id:?} produces an empty bucket slug"
        ));
    }
    if slug == project_id && slug.len() <= MAX_BUCKET_SLUG_LEN {
        return Ok(slug);
    }
    let digest = Sha256::digest(project_id.as_bytes());
    let hash8 = hex::encode(&digest[..4]);
    let max_prefix = MAX_BUCKET_SLUG_LEN - 1 - hash8.len();
    if slug.len() > max_prefix {
        slug.truncate(max_prefix);
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        Ok(hash8)
    } else {
        Ok(format!("{slug}-{hash8}"))
    }
}

/// Sanitizes `caller_project_id` so every emitted decision stays schema-valid.
pub fn sanitize_caller_project_id(project_id: Option<&str>) -> Option<String> {
    project_id
        .filter(|pid| is_valid_project_id(pid))
        .map(str::to_string)
}

/// Sanitizes `resource_id` so every emitted decision stays schema-valid.
pub fn sanitize_resource_id(resource_id: &str) -> String {
    if is_valid_resource_id(resource_id) {
        resource_id.to_string()
    } else {
        "invalid_resource_id".to_string()
    }
}

fn decision(
    caller: &VerifiedCallerIdentity,
    request: &ProjectAccessRequestV1,
    owner_project_id: Option<String>,
    outcome: ProjectAccessOutcome,
    reason_code: &str,
    now: DateTime<Utc>,
) -> ProjectAccessDecisionV1 {
    let caller_project_id = sanitize_caller_project_id(caller.project_id.as_deref());
    // L3: Redact owner_project_id in client-facing decisions when caller != owner.
    let visible_owner = match (&caller_project_id, owner_project_id) {
        (Some(c), Some(o)) if c == &o && is_valid_project_id(&o) => Some(o),
        _ => None,
    };
    ProjectAccessDecisionV1 {
        schema_version: PROJECT_ACCESS_SCHEMA_VERSION,
        outcome,
        reason_code: reason_code.to_string(),
        caller_project_id,
        owner_project_id: visible_owner,
        kind: request.kind,
        resource_id: sanitize_resource_id(&request.resource_id),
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
    if policy.validate().is_err() {
        return decision(
            caller,
            request,
            None,
            ProjectAccessOutcome::Denied,
            "invalid_policy",
            now,
        );
    }
    if request.validate().is_err() {
        return decision(
            caller,
            request,
            None,
            ProjectAccessOutcome::Denied,
            "invalid_request",
            now,
        );
    }
    if caller.validate().is_err() {
        return decision(
            caller,
            request,
            None,
            ProjectAccessOutcome::Denied,
            "invalid_caller_identity",
            now,
        );
    }
    if descriptor.validate().is_err() {
        return decision(
            caller,
            request,
            None,
            ProjectAccessOutcome::Denied,
            "invalid_descriptor",
            now,
        );
    }
    if descriptor.kind != request.kind || descriptor.resource_id != request.resource_id {
        return decision(
            caller,
            request,
            None,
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

        // 5. Cross-project access (L3: client-facing owner_project_id is redacted)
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
        assert_eq!(dec.owner_project_id, None);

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
    fn project_bucket_slug_is_deterministic_collision_free_and_dns_safe() {
        // Pure canonical lowercase [a-z0-9-] <= 63 stays clean.
        assert_eq!(project_bucket_slug("a-b").unwrap(), "a-b");
        // Distinct IDs that normalize similarly NEVER collide.
        let variants = ["a.b", "a_b", "a-b", "A-B", "a--b", "-a-b-"];
        let slugs: Vec<String> = variants
            .iter()
            .map(|id| project_bucket_slug(id).unwrap())
            .collect();
        for s in &slugs {
            assert!(s.len() <= MAX_BUCKET_SLUG_LEN, "slug too long: {s}");
            assert!(
                s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            );
            assert!(!s.starts_with('-') && !s.ends_with('-'));
        }
        let unique: std::collections::HashSet<&String> = slugs.iter().collect();
        assert_eq!(unique.len(), variants.len(), "slug collision: {slugs:?}");

        let long_a = format!("{}{}", "a".repeat(70), "1");
        let long_b = format!("{}{}", "a".repeat(70), "2");
        let slug_a = project_bucket_slug(&long_a).unwrap();
        let slug_b = project_bucket_slug(&long_b).unwrap();
        assert!(slug_a.len() <= MAX_BUCKET_SLUG_LEN);
        assert!(slug_b.len() <= MAX_BUCKET_SLUG_LEN);
        assert_ne!(slug_a, slug_b);
        assert!(project_bucket_slug("..").is_err());
        assert!(project_bucket_slug("a/b").is_err());
        assert!(project_bucket_slug("___").is_err());
    }

    #[test]
    fn h1_protected_patterns_glob_case_insensitive_and_policy_validation() {
        let now = Utc::now();
        let policy = ProjectAccessPolicy {
            protected_resource_patterns: vec![
                "billing_*".to_string(),
                "*signing*".to_string(),
                "*_signing_key".to_string(),
                "alpha_*_key".to_string(),
            ],
            ..Default::default()
        };
        policy.validate().unwrap();

        for protected_id in [
            "billing_key",
            "BILLING_X",
            "alpha_signing_key",
            "SIGNING_CERT",
            "alpha_prod_key",
            "ALPHA_PROD_KEY",
        ] {
            let dec = evaluate_project_access(
                &caller(Some("alpha")),
                &request(
                    ProjectResourceKind::Secret,
                    protected_id,
                    ProjectAccessOperation::Read,
                ),
                &owned_descriptor(ProjectResourceKind::Secret, protected_id, "alpha"),
                &policy,
                now,
            );
            assert_eq!(
                dec.outcome,
                ProjectAccessOutcome::RequiresApproval,
                "expected protection for {protected_id}"
            );
            assert_eq!(dec.reason_code, "protected_pattern_match");
        }

        // Valid ordinary secret keys pass cleanly.
        for valid_id in [
            "DB_PASSWORD",
            "my-app/api-key",
            "projects/alpha/obj",
            "alpha_config",
        ] {
            assert!(is_valid_resource_id(valid_id), "should accept {valid_id}");
        }

        // Invalid resource IDs are rejected.
        for bad_id in [
            "/billing_x",
            "%2e%2e",
            "alpha\u{200b}key",
            "\u{ff21}lpha_key",
            " billing_key",
            "billing_key ",
            "alpha/../beta",
            "alpha\nkey",
        ] {
            assert!(!is_valid_resource_id(bad_id), "should reject {bad_id:?}");
        }

        // Invalid policies fail closed with Denied / invalid_policy.
        for bad_pattern in ["", "   ", "billing key", "alpha\nkey", "café"] {
            let bad_policy = ProjectAccessPolicy {
                protected_resource_patterns: vec![bad_pattern.to_string()],
                ..Default::default()
            };
            assert!(
                bad_policy.validate().is_err(),
                "policy pattern should fail: {bad_pattern:?}"
            );
            let dec = evaluate_project_access(
                &caller(Some("alpha")),
                &request(
                    ProjectResourceKind::Secret,
                    "alpha_config",
                    ProjectAccessOperation::Read,
                ),
                &owned_descriptor(ProjectResourceKind::Secret, "alpha_config", "alpha"),
                &bad_policy,
                now,
            );
            assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
            assert_eq!(dec.reason_code, "invalid_policy");
        }
    }

    #[test]
    fn l4_denied_decisions_for_invalid_inputs_remain_schema_valid() {
        let schema: serde_json::Value =
            serde_json::from_str(project_access_v1_schema_json()).expect("schema JSON must parse");
        let validator = jsonschema::draft202012::options()
            .should_validate_formats(true)
            .build(&schema)
            .expect("schema must compile");
        let now = Utc::now();
        let policy = ProjectAccessPolicy::default();

        let bad_caller = caller(Some("a/../b"));
        let bad_req = request(
            ProjectResourceKind::Secret,
            "/billing_x\u{200b}",
            ProjectAccessOperation::Read,
        );
        let desc = owned_descriptor(ProjectResourceKind::Secret, "alpha_key", "alpha");
        let dec = evaluate_project_access(&bad_caller, &bad_req, &desc, &policy, now);
        assert_eq!(dec.outcome, ProjectAccessOutcome::Denied);
        assert_eq!(dec.caller_project_id, None);
        assert_eq!(dec.owner_project_id, None);
        assert_eq!(dec.resource_id, "invalid_resource_id");
        let val = serde_json::to_value(&dec).unwrap();
        assert!(
            validator.is_valid(&val),
            "denied decision must be schema-valid: {:?}",
            validator.iter_errors(&val).collect::<Vec<_>>()
        );
    }

    #[test]
    fn deny_unknown_fields_and_explicit_null_enforced_on_all_contract_structs() {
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
            serde_json::from_value::<ProjectAccessRequestV1>(json!({
                "schema_version": 1,
                "kind": "secret",
                "resource_id": "alpha_key",
                "operation": "read",
                "reason": null
            }))
            .is_err(),
            "explicit null reason must be rejected"
        );
        assert!(
            serde_json::from_value::<VerifiedCallerIdentity>(json!({
                "principal": "pod/a",
                "project_id": null
            }))
            .is_err()
        );
        assert!(
            serde_json::from_value::<VerifiedCallerIdentity>(json!({
                "principal": "pod/a",
                "thread_id": null
            }))
            .is_err()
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
                "namespace_path": null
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
                "fail_closed_on_unknown_owner": true
            }))
            .is_err(),
            "removed fail_closed_on_unknown_owner must be rejected"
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

        // Shared accept/reject parity table validated against BOTH Rust and Draft 2020-12 JSON Schema.
        let req_cases = [
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "DB_PASSWORD", "operation": "read"}),
                true,
            ),
            (
                json!({"schema_version": 1, "kind": "bucket", "resource_id": "projects/alpha/obj", "operation": "edit", "reason": "sync"}),
                true,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "alpha_key\n", "operation": "read"}),
                false,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "/billing_x", "operation": "read"}),
                false,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": " alpha_key", "operation": "read"}),
                false,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "alpha_key", "operation": "read", "reason": " leading"}),
                false,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "alpha_key", "operation": "read", "reason": "bad\u{2028}line"}),
                false,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "alpha_key", "operation": "read", "reason": null}),
                false,
            ),
            (
                json!({"schema_version": 1, "kind": "secret", "resource_id": "alpha_key", "operation": "read", "reason": "ok\n"}),
                false,
            ),
        ];
        for (val, expect_ok) in req_cases {
            let rust_ok = serde_json::from_value::<ProjectAccessRequestV1>(val.clone())
                .ok()
                .is_some_and(|r| r.validate().is_ok());
            let schema_ok = validator.is_valid(&val);
            assert_eq!(
                rust_ok, expect_ok,
                "Rust parity mismatch for {val}: got {rust_ok}, expected {expect_ok}"
            );
            assert_eq!(
                schema_ok, expect_ok,
                "JSON Schema parity mismatch for {val}: got {schema_ok}, expected {expect_ok}"
            );
        }
    }
}

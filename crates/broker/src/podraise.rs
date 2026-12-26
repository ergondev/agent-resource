use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize};

use agent_resource_core::approval::{
    Answer, is_deny, parse_raise_allow_cpu, parse_raise_allow_memory, verify_thread_raise_approval,
};
use agent_resource_core::kube::KubeApi;
use agent_resource_core::memory_policy::{SoftOverheadLimits, SoftOverheadPolicy};

use crate::approval_failover::ApprovalFailover;
use crate::approval_parent::read_lineage_approvals_with_sources;
use crate::common::{ApiError, PodCaller};

pub const DEFAULT_POD_AUDIENCE: &str = "agent-resource";
pub const DEFAULT_POD_CONTAINER: &str = "agent";
pub const DEFAULT_THREAD_ENV: &str = "T3_THREAD_ID";
pub const DEFAULT_POD_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_HOST_RESERVE: u64 = 4 << 30;
pub const DEFAULT_MAX_POD_MEMORY: u64 = 48 << 30;
pub const DEFAULT_MAX_POD_CPU_MILLI: u64 = 16_000;
pub const DEFAULT_AGENTS_PREFIX: &str = "agents.ergon.dev/";

/// Configurable Kubernetes pod label and annotation keys used for pod identity resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodIdentityLabels {
    pub session_label: String,
    pub thread_annotation: String,
    pub machine_label: String,
}

impl Default for PodIdentityLabels {
    fn default() -> Self {
        Self::from_prefix(DEFAULT_AGENTS_PREFIX)
    }
}

impl PodIdentityLabels {
    pub fn from_prefix(prefix: &str) -> Self {
        let p = prefix.trim();
        let p = if p.is_empty() {
            DEFAULT_AGENTS_PREFIX.to_string()
        } else if p.ends_with('/') {
            p.to_string()
        } else {
            format!("{p}/")
        };
        Self {
            session_label: format!("{p}session"),
            thread_annotation: format!("{p}thread"),
            machine_label: format!("{p}machine"),
        }
    }

    pub fn from_env() -> Self {
        match std::env::var("AGENT_RESOURCE_AGENTS_PREFIX") {
            Ok(val) if !val.trim().is_empty() => Self::from_prefix(&val),
            _ => Self::default(),
        }
    }
}

/// Extended pod identity including annotations, labels, resourceVersion, and container resources.
#[derive(Debug, Clone, Default)]
pub struct IdentifiedPod {
    pub caller: PodCaller,
    pub resource_version: String,
    pub annotations: HashMap<String, String>,
    pub labels: HashMap<String, String>,
    pub mem_limit_bytes: u64,
    pub mem_request_bytes: u64,
    pub cpu_limit_milli: u64,
    pub cpu_request_milli: u64,
}

impl IdentifiedPod {
    /// Returns true if the pod's main container has Kubernetes Guaranteed QoS
    /// (`requests == limits` for both memory and CPU, and both are non-zero).
    /// Guaranteed pods cannot change QoS class during in-place resize, so
    /// `requests.memory` must stay equal to `limits.memory`.
    pub fn is_guaranteed_qos(&self) -> bool {
        self.mem_limit_bytes > 0
            && self.cpu_limit_milli > 0
            && self.mem_request_bytes == self.mem_limit_bytes
            && self.cpu_request_milli == self.cpu_limit_milli
    }
}

/// Manages Kubernetes pod identification (TokenReview + Pod lookup) and in-place
/// pod memory/CPU resize.
#[derive(Clone)]
pub struct PodRaiser {
    pub api: Arc<KubeApi>,
    pub namespace: String,
    pub audience: String,
    pub container: String,
    pub thread_env: String,
    pub orchestrator: String,
    pub max_memory_bytes: u64,
    pub max_cpu_milli: u64,
    pub host_reserve_bytes: u64,
    pub interval: Duration,
    pub identity_labels: PodIdentityLabels,
}

impl PodRaiser {
    pub fn new(api: Arc<KubeApi>, namespace: impl Into<String>) -> Self {
        Self {
            api,
            namespace: namespace.into(),
            audience: DEFAULT_POD_AUDIENCE.to_string(),
            container: DEFAULT_POD_CONTAINER.to_string(),
            thread_env: DEFAULT_THREAD_ENV.to_string(),
            orchestrator: "t3".to_string(),
            max_memory_bytes: DEFAULT_MAX_POD_MEMORY,
            max_cpu_milli: DEFAULT_MAX_POD_CPU_MILLI,
            host_reserve_bytes: DEFAULT_HOST_RESERVE,
            interval: DEFAULT_POD_INTERVAL,
            identity_labels: PodIdentityLabels::default(),
        }
    }

    pub fn with_identity_labels(mut self, labels: PodIdentityLabels) -> Self {
        self.identity_labels = labels;
        self
    }

    /// Identifies the calling pod from its projected ServiceAccount bearer token.
    pub async fn identify(&self, token: &str) -> Result<IdentifiedPod, ApiError> {
        self.identify_with_audiences(token, &[self.audience.as_str()])
            .await
    }

    /// Identifies the calling pod using one of the given token audiences (e.g., `agent-secrets`).
    pub async fn identify_with_audiences(
        &self,
        token: &str,
        audiences: &[&str],
    ) -> Result<IdentifiedPod, ApiError> {
        if token.trim().is_empty() {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "missing bearer token",
            ));
        }
        let id = self
            .api
            .review_pod_token(token, audiences)
            .await
            .map_err(|e| {
                eprintln!("pod token review failed: {e}");
                ApiError::new(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "token review failed",
                )
            })?;
        if id.name.is_empty() || id.uid.is_empty() {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "not_a_pod",
                "token does not carry pod name and uid",
            ));
        }
        self.identify_for(&id.name, &id.uid).await
    }

    /// Loads Pod metadata, container limits, and thread info for `(pod_name, pod_uid)`.
    pub async fn identify_for(
        &self,
        pod_name: &str,
        pod_uid: &str,
    ) -> Result<IdentifiedPod, ApiError> {
        let path = format!(
            "/api/v1/namespaces/{}/pods/{}",
            urlencoding(self.namespace.as_str()),
            urlencoding(pod_name)
        );
        let pod: KubePodObj = self
            .api
            .do_json::<(), KubePodObj>(
                reqwest::Method::GET,
                &path,
                None,
                None,
                Some(Duration::from_secs(5)),
            )
            .await
            .map_err(|e| {
                eprintln!("pod identify_for({pod_name}) failed: {e}");
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "pod_unreadable",
                    format!("cannot read pod {pod_name}"),
                )
            })?;
        if pod.metadata.uid != pod_uid {
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "pod_uid_mismatch",
                "pod uid does not match token",
            ));
        }

        let mut mem_limit = 0u64;
        let mut mem_req = 0u64;
        let mut cpu_limit = 0u64;
        let mut cpu_req = 0u64;
        let mut thread = String::new();

        for c in &pod.spec.containers {
            if c.name == self.container || pod.spec.containers.len() == 1 {
                if let Some(m) = c.resources.limits.get("memory") {
                    mem_limit = parse_quantity(m).unwrap_or(0);
                }
                if let Some(m) = c.resources.requests.get("memory") {
                    mem_req = parse_quantity(m).unwrap_or(0);
                }
                if let Some(cpu) = c.resources.limits.get("cpu") {
                    cpu_limit = parse_milli_cpu(cpu).unwrap_or(0);
                }
                if let Some(cpu) = c.resources.requests.get("cpu") {
                    cpu_req = parse_milli_cpu(cpu).unwrap_or(0);
                }
                for env in &c.env {
                    if env.name == self.thread_env && !env.value.is_empty() {
                        thread = env.value.clone();
                    }
                }
            }
        }

        let session = pod
            .metadata
            .labels
            .get(&self.identity_labels.session_label)
            .cloned()
            .unwrap_or_else(|| pod_name.to_string());
        if thread.is_empty()
            && let Some(t) = pod
                .metadata
                .annotations
                .get(&self.identity_labels.thread_annotation)
        {
            thread = t.clone();
        }
        let machine = pod
            .metadata
            .labels
            .get(&self.identity_labels.machine_label)
            .cloned()
            .unwrap_or_else(|| pod.spec.node_name.clone());

        Ok(IdentifiedPod {
            caller: PodCaller {
                pod: pod.metadata.name,
                uid: pod.metadata.uid,
                session,
                node: pod.spec.node_name,
                thread,
                machine,
            },
            resource_version: pod.metadata.resource_version,
            annotations: pod.metadata.annotations,
            labels: pod.metadata.labels,
            mem_limit_bytes: mem_limit,
            mem_request_bytes: mem_req,
            cpu_limit_milli: cpu_limit,
            cpu_request_milli: cpu_req,
        })
    }

    /// Computes the memory ceiling for a pod given host allocatable bytes.
    pub fn ceiling(&self, node_allocatable: u64) -> u64 {
        let host_cap = node_allocatable.saturating_sub(self.host_reserve_bytes);
        if host_cap == 0 {
            self.max_memory_bytes
        } else {
            self.max_memory_bytes.min(host_cap)
        }
    }

    /// Computes the CPU ceiling in millicores.
    pub fn cpu_ceiling(&self, node_allocatable_milli: u64) -> u64 {
        if node_allocatable_milli == 0 {
            self.max_cpu_milli
        } else {
            self.max_cpu_milli
                .min(node_allocatable_milli.saturating_sub(1000))
        }
    }

    /// Applies an in-place pod resource resize (`PATCH /pods/<name>/resize`).
    pub async fn resize_patch(
        &self,
        pod_name: &str,
        memory_bytes: Option<u64>,
        cpu_milli: Option<u64>,
    ) -> Result<(), ApiError> {
        let _ = self
            .resize_patch_with_overhead(
                pod_name,
                memory_bytes,
                cpu_milli,
                true,
                &SoftOverheadPolicy::default(),
            )
            .await?;
        Ok(())
    }

    /// Applies an in-place pod resource resize (`PATCH /pods/<name>/resize`),
    /// preserving a soft-overhead gap (`requests.memory = memory.high < limits.memory = memory.max`)
    /// for Burstable pods so kubelet MemoryQoS / cgroup throttling slows the pod
    /// while it requests more memory instead of hard OOM-killing immediately.
    ///
    /// For Guaranteed pods (`is_guaranteed == true`), `requests.memory` stays equal to
    /// `limits.memory` so Kubernetes does not reject an immutable QoS class change.
    pub async fn resize_patch_with_overhead(
        &self,
        pod_name: &str,
        memory_bytes: Option<u64>,
        cpu_milli: Option<u64>,
        is_guaranteed: bool,
        soft_overhead: &SoftOverheadPolicy,
    ) -> Result<Option<SoftOverheadLimits>, ApiError> {
        let mut limits = serde_json::Map::new();
        let mut requests = serde_json::Map::new();
        let mut applied_soft = None;
        if let Some(m) = memory_bytes {
            let max_str = format!("{m}");
            limits.insert("memory".into(), serde_json::Value::String(max_str.clone()));
            if is_guaranteed {
                requests.insert("memory".into(), serde_json::Value::String(max_str));
                applied_soft = Some(SoftOverheadLimits {
                    memory_high: m,
                    memory_max: m,
                    overhead_bytes: 0,
                });
            } else {
                let soft = soft_overhead.for_max(m);
                requests.insert(
                    "memory".into(),
                    serde_json::Value::String(format!("{}", soft.memory_high)),
                );
                applied_soft = Some(soft);
            }
        }
        if let Some(c) = cpu_milli {
            let s = format!("{c}m");
            limits.insert("cpu".into(), serde_json::Value::String(s.clone()));
            requests.insert("cpu".into(), serde_json::Value::String(s));
        }
        let body = serde_json::json!({
            "spec": {
                "containers": [{
                    "name": self.container,
                    "resources": {
                        "limits": limits,
                        "requests": requests
                    }
                }]
            }
        });
        let path = format!(
            "/api/v1/namespaces/{}/pods/{}/resize",
            urlencoding(&self.namespace),
            urlencoding(pod_name)
        );
        self.api
            .do_empty(
                reqwest::Method::PATCH,
                &path,
                Some("application/strategic-merge-patch+json"),
                Some(&body),
                Some(Duration::from_secs(10)),
            )
            .await
            .map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "resize_failed",
                    format!("cannot resize pod {pod_name}: {e}"),
                )
            })?;
        Ok(applied_soft)
    }
}

/// Parses a Kubernetes CPU quantity (`"500m"`, `"2"`, `"1.5"`) into millicores.
pub fn parse_milli_cpu(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty cpu quantity".into());
    }
    if let Some(m) = s.strip_suffix('m') {
        let v: u64 = m
            .parse()
            .map_err(|_| format!("invalid milli-cpu quantity {raw:?}"))?;
        return Ok(v);
    }
    let cores: f64 = s
        .parse()
        .map_err(|_| format!("invalid cpu quantity {raw:?}"))?;
    if !cores.is_finite() || cores < 0.0 {
        return Err(format!("invalid cpu quantity {raw:?}"));
    }
    Ok((cores * 1000.0).round() as u64)
}

/// Parses a Kubernetes memory quantity (`"8Gi"`, `"512Mi"`, `"4G"`, `"1048576"`) into bytes.
pub fn parse_quantity(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty quantity".into());
    }
    let suffixes: &[(&str, u64)] = &[
        ("Ki", 1024),
        ("Mi", 1024 * 1024),
        ("Gi", 1024 * 1024 * 1024),
        ("Ti", 1024 * 1024 * 1024 * 1024),
        ("K", 1_000),
        ("M", 1_000_000),
        ("G", 1_000_000_000),
        ("T", 1_000_000_000_000),
    ];
    for (suf, mult) in suffixes {
        if let Some(num) = s.strip_suffix(suf) {
            let v: f64 = num
                .trim()
                .parse()
                .map_err(|_| format!("invalid quantity {raw:?}"))?;
            if !v.is_finite() || v < 0.0 {
                return Err(format!("invalid quantity {raw:?}"));
            }
            return Ok((v * (*mult as f64)).round() as u64);
        }
    }
    s.parse::<u64>()
        .map_err(|_| format!("invalid quantity {raw:?}"))
}

#[derive(Debug, Deserialize)]
struct KubePodObj {
    metadata: KubePodMeta,
    spec: KubePodSpec,
}

#[derive(Debug, Deserialize)]
struct KubePodMeta {
    #[serde(default)]
    name: String,
    #[serde(default)]
    uid: String,
    #[serde(rename = "resourceVersion", default)]
    resource_version: String,
    #[serde(default)]
    annotations: HashMap<String, String>,
    #[serde(default)]
    labels: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct KubePodSpec {
    #[serde(rename = "nodeName", default)]
    node_name: String,
    #[serde(default)]
    containers: Vec<KubeContainerSpec>,
}

#[derive(Debug, Deserialize)]
struct KubeContainerSpec {
    #[serde(default)]
    name: String,
    #[serde(default)]
    resources: KubeResources,
    #[serde(default)]
    env: Vec<KubeEnvVar>,
}

#[derive(Debug, Default, Deserialize)]
struct KubeResources {
    #[serde(default)]
    limits: HashMap<String, String>,
    #[serde(default)]
    requests: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct KubeEnvVar {
    #[serde(default)]
    name: String,
    #[serde(default)]
    value: String,
}

/// Verified owner approval for a pod memory/CPU raise along with its resolved thread lineage
/// and the specific thread in which the owner answered.
#[derive(Debug, Clone)]
pub struct VerifiedRaiseApproval {
    pub answer: Answer,
    pub owner_thread: String,
    pub lineage: Vec<String>,
    pub approved_memory_bytes: Option<u64>,
    pub approved_cpu_milli: Option<u64>,
}

/// Returns the newest owner-authored `"Deny"` answer (and its owning thread) newer than `since`,
/// if any exists in `answers`.
pub fn newer_owner_deny(
    answers: &[Answer],
    sources: &HashMap<String, String>,
    since: DateTime<Utc>,
) -> Option<(Answer, String)> {
    answers
        .iter()
        .filter(|a| !a.by_agent && is_deny(&a.label) && a.at > since)
        .max_by_key(|a| a.at)
        .map(|a| {
            let thread = sources.get(&a.id).cloned().unwrap_or_default();
            (a.clone(), thread)
        })
}

/// Verifies a thread-level (or ancestor-thread) owner approval for a pod memory/CPU raise,
/// returning the matching answer, the thread where it was granted, and the full lineage.
pub async fn verify_pod_raise_approval_with_lineage(
    failover: &ApprovalFailover,
    caller: &PodCaller,
    mem_bytes: Option<u64>,
    cpu_milli: Option<u64>,
    now: DateTime<Utc>,
) -> Result<VerifiedRaiseApproval, ApiError> {
    let thread = caller.thread.trim();
    if thread.is_empty() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "no_thread",
            "pod has no thread id for approval verification",
        ));
    }
    let (lineage, answers, sources) = read_lineage_approvals_with_sources(
        failover,
        &caller.node,
        thread,
        DateTime::<Utc>::UNIX_EPOCH,
        now,
        |ans| verify_thread_raise_approval(ans, mem_bytes, cpu_milli).is_ok(),
    )
    .await
    .map_err(|e| {
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "approval_unavailable",
            format!("cannot read approvals: {e}"),
        )
    })?;

    let answer = verify_thread_raise_approval(&answers, mem_bytes, cpu_milli)
        .cloned()
        .map_err(|e| ApiError::new(StatusCode::FORBIDDEN, "not_approved", e))?;
    let owner_thread = sources
        .get(&answer.id)
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| thread.to_string());
    let approved_memory_bytes = parse_raise_allow_memory(&answer.label).or(mem_bytes);
    let approved_cpu_milli = parse_raise_allow_cpu(&answer.label)
        .map(|cores| cores.saturating_mul(1000))
        .or(cpu_milli);

    Ok(VerifiedRaiseApproval {
        answer,
        owner_thread,
        lineage,
        approved_memory_bytes,
        approved_cpu_milli,
    })
}

/// Verifies a thread-level (or ancestor-thread) owner approval for a pod memory/CPU raise.
///
/// Queries the pod's thread and all ancestor threads from `UNIX_EPOCH` (no 10-minute expiry)
/// so a single `"Allow <size>"` answer in a thread or parent thread covers the thread and
/// all of its child pods until superseded by a newer `"Deny"`.
pub async fn verify_pod_raise_approval(
    failover: &ApprovalFailover,
    caller: &PodCaller,
    mem_bytes: Option<u64>,
    cpu_milli: Option<u64>,
    now: DateTime<Utc>,
) -> Result<Answer, ApiError> {
    verify_pod_raise_approval_with_lineage(failover, caller, mem_bytes, cpu_milli, now)
        .await
        .map(|v| v.answer)
}

fn deserialize_cpu_field<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Option::<serde_json::Value>::deserialize(deserializer)?;
    match val {
        None | Some(serde_json::Value::Null) => Ok(String::new()),
        Some(serde_json::Value::String(s)) => Ok(s),
        Some(serde_json::Value::Number(n)) => {
            if n.as_u64() == Some(0) {
                Ok(String::new())
            } else {
                Ok(n.to_string())
            }
        }
        Some(other) => Err(serde::de::Error::custom(format!(
            "invalid cpu field: {other}"
        ))),
    }
}

/// Request body for `POST /raise` (or `POST /pod/raise`) from an agent pod.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodRaiseRequest {
    #[serde(alias = "to", default)]
    pub memory: String,
    #[serde(default, deserialize_with = "deserialize_cpu_field")]
    pub cpu: String,
    #[serde(default)]
    pub reason: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "approvalId", alias = "approval_id", default)]
    pub approval_id: String,
}

/// Response body for `GET /self`.
#[derive(Debug, Serialize)]
pub struct PodSelfResponse {
    pub ok: bool,
    pub pod: String,
    pub uid: String,
    pub session: String,
    pub node: String,
    pub thread: String,
    #[serde(rename = "memoryLimitBytes")]
    pub memory_limit_bytes: u64,
    #[serde(rename = "memoryHighBytes")]
    pub memory_high_bytes: u64,
    #[serde(rename = "softOverheadBytes")]
    pub soft_overhead_bytes: u64,
    #[serde(rename = "cpuLimitMilli")]
    pub cpu_limit_milli: u64,
    #[serde(rename = "maxMemoryBytes")]
    pub max_memory_bytes: u64,
    #[serde(rename = "maxCpuMilli")]
    pub max_cpu_milli: u64,
    #[serde(rename = "autoRaiseEnabled")]
    pub auto_raise_enabled: bool,
    #[serde(rename = "autoRaiseMaxMemoryBytes")]
    pub auto_raise_max_memory_bytes: u64,
    #[serde(
        rename = "reappliedGrants",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub reapplied_grants: Vec<String>,
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_k8s_quantities() {
        assert_eq!(parse_milli_cpu("500m").unwrap(), 500);
        assert_eq!(parse_milli_cpu("2").unwrap(), 2000);
        assert_eq!(parse_milli_cpu("1.5").unwrap(), 1500);
        assert_eq!(parse_quantity("8Gi").unwrap(), 8 * 1024 * 1024 * 1024);
        assert_eq!(parse_quantity("512Mi").unwrap(), 512 * 1024 * 1024);
        assert_eq!(parse_quantity("1000").unwrap(), 1000);
    }

    #[test]
    fn pod_raise_request_accepts_to_and_numeric_cpu() {
        let req: PodRaiseRequest =
            serde_json::from_str(r#"{"to":"16G","cpu":8,"reason":"cargo build"}"#).unwrap();
        assert_eq!(req.memory, "16G");
        assert_eq!(req.cpu, "8");
        assert_eq!(req.reason, "cargo build");

        let req2: PodRaiseRequest =
            serde_json::from_str(r#"{"memory":"16Gi","cpu":"4","reason":"build"}"#).unwrap();
        assert_eq!(req2.memory, "16Gi");
        assert_eq!(req2.cpu, "4");
    }

    #[tokio::test]
    async fn verify_pod_raise_approval_walks_ancestor_thread_and_persists_past_10m() {
        use axum::extract::Query;
        use axum::routing::get;
        use axum::{Json, Router};
        use chrono::TimeDelta;
        use tokio::net::TcpListener;

        let now = Utc::now();
        let old_allow_at = (now - TimeDelta::hours(2)).to_rfc3339();
        let old_allow_clone = old_allow_at.clone();

        let app = Router::new()
            .route(
                "/parent",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    match q.get("thread").map(String::as_str) {
                        Some("child-thread") => Json(serde_json::json!({
                            "found": true,
                            "parent": "parent-thread"
                        })),
                        Some("parent-thread") => Json(serde_json::json!({
                            "found": true,
                            "parent": "root-thread"
                        })),
                        _ => Json(serde_json::json!({ "found": false })),
                    }
                }),
            )
            .route(
                "/root",
                get(|| async { Json(serde_json::json!({ "found": false })) }),
            )
            .route(
                "/approvals",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let allow_ts = old_allow_clone.clone();
                    async move {
                        if q.get("thread").map(String::as_str) == Some("root-thread") {
                            Json(serde_json::json!({
                                "found": true,
                                "answers": [{
                                    "id": "ans-root-16g",
                                    "question": "Raise memory for this thread?",
                                    "label": "Allow 16G",
                                    "at": allow_ts,
                                    "byAgent": false
                                }]
                            }))
                        } else {
                            Json(serde_json::json!({ "found": true, "answers": [] }))
                        }
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}"));
        let failover = ApprovalFailover::new(None, readers, reqwest::Client::new());
        let caller = PodCaller {
            pod: "agent-run-child-1".into(),
            uid: "uid-1".into(),
            session: "run-child-1".into(),
            node: "node-a".into(),
            thread: "child-thread".into(),
            machine: "node-a".into(),
        };
        let gib = 1024u64 * 1024 * 1024;

        // 16G and 12G succeed for child pod without naming run-child-1 and past 10m window.
        let ans = verify_pod_raise_approval(&failover, &caller, Some(16 * gib), None, now)
            .await
            .unwrap();
        assert_eq!(ans.id, "ans-root-16g");

        let ans_small = verify_pod_raise_approval(&failover, &caller, Some(12 * gib), None, now)
            .await
            .unwrap();
        assert_eq!(ans_small.id, "ans-root-16g");

        // 20G is refused.
        let err = verify_pod_raise_approval(&failover, &caller, Some(20 * gib), None, now)
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "not_approved");
        assert!(err.message.contains("the user allowed"));
    }

    #[tokio::test]
    async fn verify_pod_raise_approval_later_deny_in_child_overrides_parent_allow() {
        use axum::extract::Query;
        use axum::routing::get;
        use axum::{Json, Router};
        use chrono::TimeDelta;
        use tokio::net::TcpListener;

        let now = Utc::now();
        let allow_ts = (now - TimeDelta::hours(1)).to_rfc3339();
        let deny_ts = (now - TimeDelta::minutes(5)).to_rfc3339();

        let app = Router::new()
            .route(
                "/parent",
                get(|Query(q): Query<HashMap<String, String>>| async move {
                    if q.get("thread").map(String::as_str) == Some("child-thread") {
                        Json(serde_json::json!({ "found": true, "parent": "parent-thread" }))
                    } else {
                        Json(serde_json::json!({ "found": false }))
                    }
                }),
            )
            .route(
                "/root",
                get(|| async { Json(serde_json::json!({ "found": false })) }),
            )
            .route(
                "/approvals",
                get(move |Query(q): Query<HashMap<String, String>>| {
                    let allow_ts = allow_ts.clone();
                    let deny_ts = deny_ts.clone();
                    async move {
                        match q.get("thread").map(String::as_str) {
                            Some("parent-thread") => Json(serde_json::json!({
                                "found": true,
                                "answers": [{
                                    "id": "ans-allow",
                                    "question": "Allow 16G?",
                                    "label": "Allow 16G",
                                    "at": allow_ts,
                                    "byAgent": false
                                }]
                            })),
                            Some("child-thread") => Json(serde_json::json!({
                                "found": true,
                                "answers": [{
                                    "id": "ans-deny",
                                    "question": "Allow 16G?",
                                    "label": "Deny",
                                    "at": deny_ts,
                                    "byAgent": false
                                }]
                            })),
                            _ => Json(serde_json::json!({ "found": true, "answers": [] })),
                        }
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}"));
        let failover = ApprovalFailover::new(None, readers, reqwest::Client::new());
        let caller = PodCaller {
            pod: "agent-run-child-2".into(),
            uid: "uid-2".into(),
            session: "run-child-2".into(),
            node: "node-a".into(),
            thread: "child-thread".into(),
            machine: "node-a".into(),
        };
        let gib = 1024u64 * 1024 * 1024;

        let err = verify_pod_raise_approval(&failover, &caller, Some(16 * gib), None, now)
            .await
            .unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.code, "not_approved");
        assert!(err.message.contains("Deny"));
    }

    #[tokio::test]
    async fn resize_patch_with_overhead_sets_soft_gap_for_burstable_and_equal_for_guaranteed() {
        use axum::routing::patch;
        use axum::{Json, Router};
        use std::sync::Mutex;
        use tokio::net::TcpListener;

        let captured: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_clone = captured.clone();
        let app = Router::new().route(
            "/api/v1/namespaces/agent-workloads/pods/pod-1/resize",
            patch(move |Json(body): Json<serde_json::Value>| {
                let cap = cap_clone.clone();
                async move {
                    cap.lock().unwrap().push(body);
                    StatusCode::OK
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let tok_file = dir.path().join("token");
        std::fs::write(&tok_file, "tok").unwrap();
        let api = Arc::new(KubeApi::new(
            format!("http://{addr}"),
            &tok_file,
            reqwest::Client::new(),
        ));
        let raiser = PodRaiser::new(api, "agent-workloads");
        let gib = 1024u64 * 1024 * 1024;
        let policy = SoftOverheadPolicy::default();

        // Burstable pod: requests.memory = memory.high < limits.memory = memory.max.
        let soft = raiser
            .resize_patch_with_overhead("pod-1", Some(10 * gib), None, false, &policy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(soft.memory_max, 10 * gib);
        assert_eq!(soft.memory_high, 8 * gib);
        assert_eq!(soft.overhead_bytes, 2 * gib);

        // Guaranteed pod: requests.memory == limits.memory.
        let guar = raiser
            .resize_patch_with_overhead("pod-1", Some(10 * gib), None, true, &policy)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(guar.memory_max, 10 * gib);
        assert_eq!(guar.memory_high, 10 * gib);
        assert_eq!(guar.overhead_bytes, 0);

        let bodies = captured.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        let burstable_res = &bodies[0]["spec"]["containers"][0]["resources"];
        assert_eq!(burstable_res["limits"]["memory"], format!("{}", 10 * gib));
        assert_eq!(burstable_res["requests"]["memory"], format!("{}", 8 * gib));

        let guaranteed_res = &bodies[1]["spec"]["containers"][0]["resources"];
        assert_eq!(guaranteed_res["limits"]["memory"], format!("{}", 10 * gib));
        assert_eq!(
            guaranteed_res["requests"]["memory"],
            format!("{}", 10 * gib)
        );
    }

    #[test]
    fn identified_pod_qos_classification() {
        let gib = 1024u64 * 1024 * 1024;
        let burstable = IdentifiedPod {
            mem_limit_bytes: 12 * gib,
            mem_request_bytes: 8 * gib,
            cpu_limit_milli: 4000,
            cpu_request_milli: 1000,
            ..Default::default()
        };
        assert!(!burstable.is_guaranteed_qos());

        let guaranteed = IdentifiedPod {
            mem_limit_bytes: 12 * gib,
            mem_request_bytes: 12 * gib,
            cpu_limit_milli: 4000,
            cpu_request_milli: 4000,
            ..Default::default()
        };
        assert!(guaranteed.is_guaranteed_qos());
    }
}

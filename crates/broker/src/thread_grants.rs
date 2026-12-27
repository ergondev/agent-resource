use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use agent_resource_core::kube::{KubeApi, KubeError};

use crate::ledger::label_value;

pub const THREAD_GRANT_PREFIX: &str = "tgrant-";
pub const THREAD_GRANT_LABEL_STATE: &str = "agent-resource.ergon.dev/thread-grant";
pub const THREAD_GRANT_LABEL_KIND: &str = "agent-resource.ergon.dev/grant-kind";
pub const THREAD_GRANT_LABEL_THREAD: &str = "agent-resource.ergon.dev/thread-hash";
pub const THREAD_GRANT_LABEL_NS: &str = "agent-resource.ergon.dev/grant-ns";
pub const THREAD_GRANT_ANNOTATION: &str = "agent-resource.ergon.dev/thread-grant-data";

/// Inheritance scope for a durable thread grant.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GrantScope {
    /// Covers the owning thread and all descendant child threads whose verified lineage
    /// contains `owner_thread`.
    ThreadTree,
    /// Covers only pods whose own verified thread equals `owner_thread` (enables pod-restart
    /// survival across new pod UIDs while preserving child isolation).
    SameThread,
}

/// Durable, credential-free authorization payload persisted across pod and broker restarts.
///
/// Never stores private keys, signed certificates, database passwords, or secret values.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ThreadGrantPayload {
    /// Memory and/or CPU raise ceiling approved for a thread tree.
    PodRaise {
        #[serde(
            rename = "memoryBytes",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        memory_bytes: Option<u64>,
        #[serde(rename = "cpuMilli", default, skip_serializing_if = "Option::is_none")]
        cpu_milli: Option<u64>,
    },
    /// Access grant (`metrics-scrape` or `db-read`) re-attached with its original expiry.
    Access {
        #[serde(rename = "accessKind")]
        access_kind: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        target: String,
    },
    /// SSH authorization metadata (targets and original expiry only; fresh certs are minted
    /// for each pod's own keypair and UID).
    Ssh {
        nodes: Vec<String>,
        #[serde(rename = "totalMinutes")]
        total_minutes: u64,
    },
}

impl ThreadGrantPayload {
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::PodRaise { .. } => "pod-raise",
            Self::Access { .. } => "access",
            Self::Ssh { .. } => "ssh",
        }
    }

    pub fn key_suffix(&self) -> String {
        match self {
            Self::PodRaise { .. } => "pod-raise".to_string(),
            Self::Access {
                access_kind,
                target,
            } => format!("access:{access_kind}:{target}"),
            Self::Ssh { .. } => "ssh".to_string(),
        }
    }
}

/// One durable grant record keyed by `(namespace, owner_thread, payload kind/target)` rather
/// than an ephemeral pod UID.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadGrant {
    pub id: String,
    pub namespace: String,
    #[serde(rename = "ownerThread")]
    pub owner_thread: String,
    #[serde(
        rename = "rootThread",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub root_thread: String,
    pub scope: GrantScope,
    pub payload: ThreadGrantPayload,
    #[serde(
        rename = "approvalId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub approval_id: String,
    #[serde(
        rename = "approvedBy",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub approved_by: String,
    #[serde(rename = "grantedAt")]
    pub granted_at: DateTime<Utc>,
    #[serde(rename = "expiresAt")]
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub revoked: bool,
    #[serde(rename = "revokedAt", default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
}

impl ThreadGrant {
    /// Computes the deterministic grant id for `(namespace, owner_thread, payload)`.
    pub fn deterministic_id(
        namespace: &str,
        owner_thread: &str,
        payload: &ThreadGrantPayload,
    ) -> String {
        format!(
            "{}:{}:{}",
            namespace.trim(),
            owner_thread.trim(),
            payload.key_suffix()
        )
    }

    /// Returns true while this grant is neither revoked nor expired at `now`.
    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        !self.revoked && self.expires_at > now
    }

    /// Returns true if a pod with verified `lineage` (`[caller_thread, parent, ..., root]`)
    /// is authorized to inherit this grant under its `scope`.
    pub fn matches_lineage(&self, lineage: &[String]) -> bool {
        let Some(caller_thread) = lineage.first() else {
            return false;
        };
        if self.owner_thread.trim().is_empty() {
            return false;
        }
        match self.scope {
            GrantScope::ThreadTree => lineage.iter().any(|t| t == &self.owner_thread),
            GrantScope::SameThread => caller_thread == &self.owner_thread,
        }
    }
}

/// Deterministic Kubernetes Lease name for a grant id (`tgrant-<sha256[:32]>`).
pub fn grant_lease_name(id: &str) -> String {
    let sum = Sha256::digest(id.as_bytes());
    format!("{THREAD_GRANT_PREFIX}{}", &hex::encode(sum)[..32])
}

/// Deterministic 16-hex-char label value for indexing grants by `owner_thread`.
pub fn thread_hash(owner_thread: &str) -> String {
    let sum = Sha256::digest(owner_thread.as_bytes());
    hex::encode(sum)[..16].to_string()
}

#[derive(Debug, thiserror::Error)]
pub enum ThreadGrantError {
    #[error("kubernetes error: {0}")]
    Kube(#[from] KubeError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Durable store for thread-scoped grants (backed by Kubernetes Leases or an in-memory map).
#[async_trait]
pub trait ThreadGrantStore: Send + Sync {
    async fn upsert(&self, grant: ThreadGrant) -> Result<(), ThreadGrantError>;
    async fn get(&self, id: &str) -> Result<Option<ThreadGrant>, ThreadGrantError>;
    async fn revoke(&self, id: &str) -> Result<bool, ThreadGrantError>;
    /// Atomically removes a single SSH node from an existing active SSH grant.
    ///
    /// Never recreates a deleted or absent grant. If removing `node` leaves the
    /// grant with zero nodes, the grant is deleted. Returns `Ok(true)` if the
    /// node was present and removed, or `Ok(false)` if the grant was absent,
    /// already revoked, not an SSH grant, or did not include `node`.
    async fn remove_ssh_node(&self, id: &str, node: &str) -> Result<bool, ThreadGrantError>;
    async fn list_for_thread(
        &self,
        namespace: &str,
        owner_thread: &str,
    ) -> Result<Vec<ThreadGrant>, ThreadGrantError>;
    async fn sweep(&self, now: DateTime<Utc>) -> Result<usize, ThreadGrantError>;
}

/// Returns all active, unexpired grants in `namespace` matching the caller's verified `lineage`.
pub async fn active_grants_for_lineage(
    store: &dyn ThreadGrantStore,
    namespace: &str,
    lineage: &[String],
    now: DateTime<Utc>,
) -> Result<Vec<ThreadGrant>, ThreadGrantError> {
    if lineage.is_empty() || namespace.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for tid in lineage {
        let trimmed = tid.trim();
        if trimmed.is_empty() {
            continue;
        }
        let grants = store.list_for_thread(namespace, trimmed).await?;
        for g in grants {
            if g.namespace == namespace
                && g.is_active(now)
                && g.matches_lineage(lineage)
                && seen.insert(g.id.clone())
            {
                out.push(g);
            }
        }
    }
    Ok(out)
}

/// Aggregated effective memory/CPU raise ceiling from active `PodRaise` grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveRaiseGrant {
    pub memory_bytes: Option<u64>,
    pub cpu_milli: Option<u64>,
    pub owner_thread: String,
    pub granted_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub approval_id: String,
    pub approved_by: String,
}

/// Computes the highest active `PodRaise` memory/CPU ceiling across `grants`.
pub fn effective_raise_for_grants(grants: &[ThreadGrant]) -> Option<EffectiveRaiseGrant> {
    let mut max_mem: Option<u64> = None;
    let mut max_cpu: Option<u64> = None;
    let mut best_owner = String::new();
    let mut latest_granted: Option<DateTime<Utc>> = None;
    let mut latest_expires: Option<DateTime<Utc>> = None;
    let mut best_approval = String::new();
    let mut best_approved_by = String::new();

    for g in grants {
        if let ThreadGrantPayload::PodRaise {
            memory_bytes,
            cpu_milli,
        } = g.payload
        {
            if let Some(m) = memory_bytes
                && m > 0
            {
                max_mem = Some(max_mem.map_or(m, |cur| cur.max(m)));
            }
            if let Some(c) = cpu_milli
                && c > 0
            {
                max_cpu = Some(max_cpu.map_or(c, |cur| cur.max(c)));
            }
            if latest_granted.is_none_or(|cur| g.granted_at >= cur) {
                latest_granted = Some(g.granted_at);
                latest_expires = Some(g.expires_at);
                best_owner = g.owner_thread.clone();
                best_approval = g.approval_id.clone();
                best_approved_by = g.approved_by.clone();
            }
        }
    }

    if max_mem.is_none() && max_cpu.is_none() {
        return None;
    }
    Some(EffectiveRaiseGrant {
        memory_bytes: max_mem,
        cpu_milli: max_cpu,
        owner_thread: best_owner,
        granted_at: latest_granted?,
        expires_at: latest_expires?,
        approval_id: best_approval,
        approved_by: best_approved_by,
    })
}

/// Returns `Some(EffectiveRaiseGrant)` if the active `PodRaise` grants cover the requested
/// `(need_mem_bytes, need_cpu_milli)`.
pub fn grants_cover_raise(
    grants: &[ThreadGrant],
    need_mem_bytes: Option<u64>,
    need_cpu_milli: Option<u64>,
) -> Option<EffectiveRaiseGrant> {
    let eff = effective_raise_for_grants(grants)?;
    if let Some(need_mem) = need_mem_bytes
        && need_mem > 0
        && eff.memory_bytes.is_none_or(|m| m < need_mem)
    {
        return None;
    }
    if let Some(need_cpu) = need_cpu_milli
        && need_cpu > 0
        && eff.cpu_milli.is_none_or(|c| c < need_cpu)
    {
        return None;
    }
    Some(eff)
}

#[derive(Debug, Serialize, Deserialize)]
struct LeaseObj {
    #[serde(rename = "apiVersion", default = "lease_api_ver")]
    api_version: String,
    #[serde(default = "lease_kind")]
    kind: String,
    metadata: LeaseMeta,
    #[serde(default)]
    spec: serde_json::Value,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct LeaseMeta {
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    namespace: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    uid: String,
    #[serde(
        rename = "resourceVersion",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    resource_version: String,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    labels: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    annotations: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
struct LeaseList {
    #[serde(default)]
    items: Vec<LeaseObj>,
}

fn lease_api_ver() -> String {
    "coordination.k8s.io/v1".to_string()
}

fn lease_kind() -> String {
    "Lease".to_string()
}

/// Configurable Kubernetes label and annotation keys for `KubeThreadGrantStore`.
#[derive(Debug, Clone)]
pub struct ThreadGrantLabels {
    pub state: String,
    pub kind: String,
    pub thread: String,
    pub ns: String,
    pub data_annotation: String,
}

impl Default for ThreadGrantLabels {
    fn default() -> Self {
        Self {
            state: THREAD_GRANT_LABEL_STATE.to_string(),
            kind: THREAD_GRANT_LABEL_KIND.to_string(),
            thread: THREAD_GRANT_LABEL_THREAD.to_string(),
            ns: THREAD_GRANT_LABEL_NS.to_string(),
            data_annotation: THREAD_GRANT_ANNOTATION.to_string(),
        }
    }
}

impl ThreadGrantLabels {
    pub fn from_prefix(prefix: &str) -> Self {
        let p = prefix.trim().trim_end_matches('/');
        Self {
            state: format!("{p}/thread-grant"),
            kind: format!("{p}/grant-kind"),
            thread: format!("{p}/thread-hash"),
            ns: format!("{p}/grant-ns"),
            data_annotation: format!("{p}/thread-grant-data"),
        }
    }
}

/// Kubernetes Lease-backed durable thread grant store.
///
/// Reuses the broker's existing `coordination.k8s.io/leases` RBAC in `ledger_namespace`.
#[derive(Clone)]
pub struct KubeThreadGrantStore {
    api: KubeApi,
    namespace: String,
    timeout: Duration,
    labels: ThreadGrantLabels,
}

impl KubeThreadGrantStore {
    pub fn new(api: KubeApi, namespace: impl Into<String>) -> Self {
        Self {
            api,
            namespace: namespace.into(),
            timeout: Duration::from_secs(10),
            labels: ThreadGrantLabels::default(),
        }
    }

    pub fn with_label_prefix(mut self, prefix: &str) -> Self {
        self.labels = ThreadGrantLabels::from_prefix(prefix);
        self
    }

    fn lease_path(&self, name: &str) -> String {
        format!(
            "/apis/coordination.k8s.io/v1/namespaces/{}/leases/{name}",
            self.namespace
        )
    }

    fn collection_path(&self) -> String {
        format!(
            "/apis/coordination.k8s.io/v1/namespaces/{}/leases",
            self.namespace
        )
    }

    fn build_lease(
        &self,
        grant: &ThreadGrant,
        resource_version: String,
        uid: String,
    ) -> Result<LeaseObj, ThreadGrantError> {
        let mut labels = HashMap::new();
        labels.insert(
            self.labels.state.clone(),
            if grant.revoked {
                "revoked".to_string()
            } else {
                "active".to_string()
            },
        );
        labels.insert(
            self.labels.kind.clone(),
            grant.payload.kind_label().to_string(),
        );
        labels.insert(self.labels.thread.clone(), thread_hash(&grant.owner_thread));
        let ns_label = label_value(&grant.namespace);
        if !ns_label.is_empty() {
            labels.insert(self.labels.ns.clone(), ns_label);
        }

        let mut annotations = HashMap::new();
        annotations.insert(
            self.labels.data_annotation.clone(),
            serde_json::to_string(grant)?,
        );
        Ok(LeaseObj {
            api_version: lease_api_ver(),
            kind: lease_kind(),
            metadata: LeaseMeta {
                name: grant_lease_name(&grant.id),
                namespace: self.namespace.clone(),
                uid,
                resource_version,
                labels,
                annotations,
            },
            spec: serde_json::json!({}),
        })
    }
}

#[async_trait]
impl ThreadGrantStore for KubeThreadGrantStore {
    async fn upsert(&self, grant: ThreadGrant) -> Result<(), ThreadGrantError> {
        let name = grant_lease_name(&grant.id);
        match self
            .api
            .do_json::<(), LeaseObj>(
                Method::GET,
                &self.lease_path(&name),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(existing) => {
                let lease = self.build_lease(
                    &grant,
                    existing.metadata.resource_version,
                    existing.metadata.uid,
                )?;
                self.api
                    .do_empty(
                        Method::PUT,
                        &self.lease_path(&name),
                        Some("application/json"),
                        Some(&lease),
                        Some(self.timeout),
                    )
                    .await?;
                Ok(())
            }
            Err(e) if e.is_status(404) => {
                let lease = self.build_lease(&grant, String::new(), String::new())?;
                match self
                    .api
                    .do_empty(
                        Method::POST,
                        &self.collection_path(),
                        Some("application/json"),
                        Some(&lease),
                        Some(self.timeout),
                    )
                    .await
                {
                    Ok(()) => Ok(()),
                    Err(ce) if ce.is_status(409) => {
                        let existing: LeaseObj = self
                            .api
                            .do_json::<(), LeaseObj>(
                                Method::GET,
                                &self.lease_path(&name),
                                None,
                                None,
                                Some(self.timeout),
                            )
                            .await?;
                        let updated = self.build_lease(
                            &grant,
                            existing.metadata.resource_version,
                            existing.metadata.uid,
                        )?;
                        self.api
                            .do_empty(
                                Method::PUT,
                                &self.lease_path(&name),
                                Some("application/json"),
                                Some(&updated),
                                Some(self.timeout),
                            )
                            .await?;
                        Ok(())
                    }
                    Err(e) => Err(ThreadGrantError::Kube(e)),
                }
            }
            Err(e) => Err(ThreadGrantError::Kube(e)),
        }
    }

    async fn get(&self, id: &str) -> Result<Option<ThreadGrant>, ThreadGrantError> {
        match self
            .api
            .do_json::<(), LeaseObj>(
                Method::GET,
                &self.lease_path(&grant_lease_name(id)),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(lease) => {
                let Some(raw) = lease.metadata.annotations.get(&self.labels.data_annotation) else {
                    return Ok(None);
                };
                Ok(Some(serde_json::from_str(raw)?))
            }
            Err(e) if e.is_status(404) => Ok(None),
            Err(e) => Err(ThreadGrantError::Kube(e)),
        }
    }

    async fn revoke(&self, id: &str) -> Result<bool, ThreadGrantError> {
        match self
            .api
            .do_empty::<()>(
                Method::DELETE,
                &self.lease_path(&grant_lease_name(id)),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(()) => Ok(true),
            Err(e) if e.is_status(404) => Ok(false),
            Err(e) => Err(ThreadGrantError::Kube(e)),
        }
    }

    async fn remove_ssh_node(&self, id: &str, node: &str) -> Result<bool, ThreadGrantError> {
        const MAX_CONFLICT_RETRIES: usize = 8;
        let name = grant_lease_name(id);
        for attempt in 0..MAX_CONFLICT_RETRIES {
            let existing: LeaseObj = match self
                .api
                .do_json::<(), LeaseObj>(
                    Method::GET,
                    &self.lease_path(&name),
                    None,
                    None,
                    Some(self.timeout),
                )
                .await
            {
                Ok(lease) => lease,
                Err(e) if e.is_status(404) => return Ok(false),
                Err(e) => return Err(ThreadGrantError::Kube(e)),
            };
            let Some(raw) = existing
                .metadata
                .annotations
                .get(&self.labels.data_annotation)
            else {
                return Ok(false);
            };
            let mut grant: ThreadGrant = serde_json::from_str(raw)?;
            if grant.revoked {
                return Ok(false);
            }
            let ThreadGrantPayload::Ssh { ref mut nodes, .. } = grant.payload else {
                return Ok(false);
            };
            if !nodes.iter().any(|n| n == node) {
                return Ok(false);
            }
            nodes.retain(|n| n != node);
            if nodes.is_empty() {
                return match self
                    .api
                    .do_empty::<()>(
                        Method::DELETE,
                        &self.lease_path(&name),
                        None,
                        None,
                        Some(self.timeout),
                    )
                    .await
                {
                    Ok(()) => Ok(true),
                    Err(e) if e.is_status(404) => Ok(false),
                    Err(e) => Err(ThreadGrantError::Kube(e)),
                };
            }
            let updated = self.build_lease(
                &grant,
                existing.metadata.resource_version,
                existing.metadata.uid,
            )?;
            match self
                .api
                .do_empty(
                    Method::PUT,
                    &self.lease_path(&name),
                    Some("application/json"),
                    Some(&updated),
                    Some(self.timeout),
                )
                .await
            {
                Ok(()) => return Ok(true),
                Err(e) if e.is_status(404) => return Ok(false),
                Err(e) if e.is_status(409) && attempt + 1 < MAX_CONFLICT_RETRIES => continue,
                Err(e) => return Err(ThreadGrantError::Kube(e)),
            }
        }
        Ok(false)
    }

    async fn list_for_thread(
        &self,
        namespace: &str,
        owner_thread: &str,
    ) -> Result<Vec<ThreadGrant>, ThreadGrantError> {
        let th = thread_hash(owner_thread);
        let selector = format!("{}=active,{}={th}", self.labels.state, self.labels.thread);
        let path = format!("{}?labelSelector={selector}", self.collection_path());
        let list: LeaseList = self
            .api
            .do_json::<(), LeaseList>(Method::GET, &path, None, None, Some(self.timeout))
            .await?;
        let mut out = Vec::new();
        for item in list.items {
            if let Some(raw) = item.metadata.annotations.get(&self.labels.data_annotation)
                && let Ok(grant) = serde_json::from_str::<ThreadGrant>(raw)
                && grant.namespace == namespace
                && grant.owner_thread == owner_thread
            {
                out.push(grant);
            }
        }
        Ok(out)
    }

    async fn sweep(&self, now: DateTime<Utc>) -> Result<usize, ThreadGrantError> {
        let path = format!(
            "{}?labelSelector={}",
            self.collection_path(),
            self.labels.state
        );
        let list: LeaseList = self
            .api
            .do_json::<(), LeaseList>(Method::GET, &path, None, None, Some(self.timeout))
            .await?;
        let mut removed = 0;
        for item in list.items {
            if let Some(raw) = item.metadata.annotations.get(&self.labels.data_annotation)
                && let Ok(grant) = serde_json::from_str::<ThreadGrant>(raw)
                && !grant.is_active(now)
            {
                let mut preconditions = serde_json::Map::new();
                if !item.metadata.uid.is_empty() {
                    preconditions.insert(
                        "uid".to_string(),
                        serde_json::Value::String(item.metadata.uid.clone()),
                    );
                }
                if !item.metadata.resource_version.is_empty() {
                    preconditions.insert(
                        "resourceVersion".to_string(),
                        serde_json::Value::String(item.metadata.resource_version.clone()),
                    );
                }
                let delete_res = if preconditions.is_empty() {
                    self.api
                        .do_empty::<()>(
                            Method::DELETE,
                            &self.lease_path(&item.metadata.name),
                            None,
                            None,
                            Some(self.timeout),
                        )
                        .await
                } else {
                    let body = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "DeleteOptions",
                        "preconditions": preconditions,
                    });
                    self.api
                        .do_empty(
                            Method::DELETE,
                            &self.lease_path(&item.metadata.name),
                            Some("application/json"),
                            Some(&body),
                            Some(self.timeout),
                        )
                        .await
                };
                match delete_res {
                    Ok(()) => removed += 1,
                    // 404: already deleted. 409 / 412: concurrently renewed (uid/resourceVersion changed).
                    Err(e) if e.is_status(404) || e.is_status(409) || e.is_status(412) => {}
                    Err(e) => return Err(ThreadGrantError::Kube(e)),
                }
            }
        }
        Ok(removed)
    }
}

/// In-memory thread grant store for unit tests and local development.
#[derive(Clone, Default)]
pub struct MemThreadGrantStore {
    grants: Arc<Mutex<HashMap<String, ThreadGrant>>>,
}

#[async_trait]
impl ThreadGrantStore for MemThreadGrantStore {
    async fn upsert(&self, grant: ThreadGrant) -> Result<(), ThreadGrantError> {
        self.grants.lock().await.insert(grant.id.clone(), grant);
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<ThreadGrant>, ThreadGrantError> {
        Ok(self.grants.lock().await.get(id).cloned())
    }

    async fn revoke(&self, id: &str) -> Result<bool, ThreadGrantError> {
        Ok(self.grants.lock().await.remove(id).is_some())
    }

    async fn remove_ssh_node(&self, id: &str, node: &str) -> Result<bool, ThreadGrantError> {
        let mut map = self.grants.lock().await;
        let Some(grant) = map.get_mut(id) else {
            return Ok(false);
        };
        if grant.revoked {
            return Ok(false);
        }
        let ThreadGrantPayload::Ssh { ref mut nodes, .. } = grant.payload else {
            return Ok(false);
        };
        if !nodes.iter().any(|n| n == node) {
            return Ok(false);
        }
        nodes.retain(|n| n != node);
        if nodes.is_empty() {
            map.remove(id);
        }
        Ok(true)
    }

    async fn list_for_thread(
        &self,
        namespace: &str,
        owner_thread: &str,
    ) -> Result<Vec<ThreadGrant>, ThreadGrantError> {
        Ok(self
            .grants
            .lock()
            .await
            .values()
            .filter(|g| g.namespace == namespace && g.owner_thread == owner_thread)
            .cloned()
            .collect())
    }

    async fn sweep(&self, now: DateTime<Utc>) -> Result<usize, ThreadGrantError> {
        let mut map = self.grants.lock().await;
        let before = map.len();
        map.retain(|_, g| g.is_active(now));
        Ok(before - map.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn sample_raise(
        ns: &str,
        owner_thread: &str,
        mem_gib: u64,
        expires_at: DateTime<Utc>,
    ) -> ThreadGrant {
        let payload = ThreadGrantPayload::PodRaise {
            memory_bytes: Some(mem_gib * (1 << 30)),
            cpu_milli: None,
        };
        ThreadGrant {
            id: ThreadGrant::deterministic_id(ns, owner_thread, &payload),
            namespace: ns.to_string(),
            owner_thread: owner_thread.to_string(),
            root_thread: owner_thread.to_string(),
            scope: GrantScope::ThreadTree,
            payload,
            approval_id: "ans-1".to_string(),
            approved_by: "owner".to_string(),
            granted_at: expires_at - TimeDelta::hours(1),
            expires_at,
            revoked: false,
            revoked_at: None,
        }
    }

    #[tokio::test]
    async fn thread_tree_grant_inherited_by_children_and_rejects_unrelated_or_other_ns() {
        let store = MemThreadGrantStore::default();
        let now = Utc::now();
        let grant = sample_raise("agent-workloads", "root-1", 16, now + TimeDelta::hours(24));
        store.upsert(grant).await.unwrap();

        // Root thread matches.
        let root_hits =
            active_grants_for_lineage(&store, "agent-workloads", &["root-1".into()], now)
                .await
                .unwrap();
        assert_eq!(root_hits.len(), 1);

        // Child and grandchild threads inherit root grant.
        let child_hits = active_grants_for_lineage(
            &store,
            "agent-workloads",
            &["grandchild-1".into(), "child-1".into(), "root-1".into()],
            now,
        )
        .await
        .unwrap();
        assert_eq!(child_hits.len(), 1);
        assert!(grants_cover_raise(&child_hits, Some(16 << 30), None).is_some());
        assert!(grants_cover_raise(&child_hits, Some(24 << 30), None).is_none());

        // Unrelated thread is rejected.
        let unrelated =
            active_grants_for_lineage(&store, "agent-workloads", &["other-thread".into()], now)
                .await
                .unwrap();
        assert!(unrelated.is_empty());

        // Different namespace is rejected.
        let wrong_ns = active_grants_for_lineage(
            &store,
            "other-ns",
            &["child-1".into(), "root-1".into()],
            now,
        )
        .await
        .unwrap();
        assert!(wrong_ns.is_empty());
    }

    #[tokio::test]
    async fn same_thread_scope_survives_restart_but_isolates_children() {
        let store = MemThreadGrantStore::default();
        let now = Utc::now();
        let payload = ThreadGrantPayload::Ssh {
            nodes: vec!["node-a".into()],
            total_minutes: 15,
        };
        let grant = ThreadGrant {
            id: ThreadGrant::deterministic_id("agent-workloads", "root-1", &payload),
            namespace: "agent-workloads".into(),
            owner_thread: "root-1".into(),
            root_thread: "root-1".into(),
            scope: GrantScope::SameThread,
            payload,
            approval_id: "ans-ssh".into(),
            approved_by: "owner".into(),
            granted_at: now - TimeDelta::minutes(2),
            expires_at: now + TimeDelta::minutes(13),
            revoked: false,
            revoked_at: None,
        };
        store.upsert(grant).await.unwrap();

        // Same thread (e.g., restarted pod with new UID) matches.
        let same = active_grants_for_lineage(&store, "agent-workloads", &["root-1".into()], now)
            .await
            .unwrap();
        assert_eq!(same.len(), 1);

        // Child thread does NOT inherit SameThread SSH grant.
        let child = active_grants_for_lineage(
            &store,
            "agent-workloads",
            &["child-1".into(), "root-1".into()],
            now,
        )
        .await
        .unwrap();
        assert!(child.is_empty());
    }

    #[tokio::test]
    async fn expiry_revocation_and_sweep_work_cleanly() {
        let store = MemThreadGrantStore::default();
        let now = Utc::now();

        let active = sample_raise(
            "agent-workloads",
            "t-active",
            16,
            now + TimeDelta::minutes(30),
        );
        let expired = sample_raise(
            "agent-workloads",
            "t-expired",
            16,
            now - TimeDelta::seconds(1),
        );
        store.upsert(active.clone()).await.unwrap();
        store.upsert(expired.clone()).await.unwrap();

        assert!(
            active_grants_for_lineage(&store, "agent-workloads", &["t-expired".into()], now)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(store.sweep(now).await.unwrap(), 1);
        assert!(store.get(&expired.id).await.unwrap().is_none());
        assert!(store.get(&active.id).await.unwrap().is_some());

        assert!(store.revoke(&active.id).await.unwrap());
        assert!(!store.revoke(&active.id).await.unwrap());
        assert!(
            active_grants_for_lineage(&store, "agent-workloads", &["t-active".into()], now)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn lease_name_and_thread_hash_are_valid_k8s_identifiers() {
        let name = grant_lease_name("agent-workloads:thread-1:pod-raise");
        assert!(name.starts_with(THREAD_GRANT_PREFIX));
        assert_eq!(name.len(), THREAD_GRANT_PREFIX.len() + 32);
        let th = thread_hash("thread-1");
        assert_eq!(th.len(), 16);
        assert!(th.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn remove_ssh_node_is_atomic_and_never_recreates_deleted_grant() {
        let store = MemThreadGrantStore::default();
        let now = Utc::now();
        let payload = ThreadGrantPayload::Ssh {
            nodes: vec!["node-a".into(), "node-b".into(), "node-c".into()],
            total_minutes: 60,
        };
        let grant = ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "t1", &payload),
            namespace: "agents".into(),
            owner_thread: "t1".into(),
            root_thread: "t1".into(),
            scope: GrantScope::SameThread,
            payload,
            approval_id: "a1".into(),
            approved_by: "owner".into(),
            granted_at: now,
            expires_at: now + TimeDelta::minutes(60),
            revoked: false,
            revoked_at: None,
        };
        let gid = grant.id.clone();
        store.upsert(grant).await.unwrap();

        // Removing missing node is a no-op.
        assert!(!store.remove_ssh_node(&gid, "node-zzz").await.unwrap());
        // Concurrent node removals both stick.
        let (r1, r2) = tokio::join!(
            store.remove_ssh_node(&gid, "node-a"),
            store.remove_ssh_node(&gid, "node-b")
        );
        assert!(r1.unwrap());
        assert!(r2.unwrap());
        let left = store.get(&gid).await.unwrap().unwrap();
        assert_eq!(
            left.payload,
            ThreadGrantPayload::Ssh {
                nodes: vec!["node-c".into()],
                total_minutes: 60,
            }
        );

        // Removing the last node deletes the grant completely.
        assert!(store.remove_ssh_node(&gid, "node-c").await.unwrap());
        assert!(store.get(&gid).await.unwrap().is_none());

        // Calling remove_ssh_node on a deleted grant returns false and never recreates it.
        assert!(!store.remove_ssh_node(&gid, "node-c").await.unwrap());
        assert!(store.get(&gid).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn r4_regression_kube_remove_ssh_node_sends_uid_and_never_recreates_deleted_lease() {
        use axum::{
            Json, Router,
            extract::{Path, State},
            http::StatusCode,
            routing::get,
        };
        use std::sync::Arc;
        use tokio::net::TcpListener;
        use tokio::sync::{Mutex, Notify};

        #[derive(Clone)]
        struct FakeKubeState {
            leases: Arc<Mutex<HashMap<String, serde_json::Value>>>,
            get_seen: Arc<Notify>,
            allow_put: Arc<Notify>,
            put_saw_uid: Arc<Mutex<Option<String>>>,
        }

        async fn get_lease(
            State(st): State<FakeKubeState>,
            Path((_ns, name)): Path<(String, String)>,
        ) -> Result<Json<serde_json::Value>, StatusCode> {
            let guard = st.leases.lock().await;
            let res = guard
                .get(&name)
                .cloned()
                .ok_or(StatusCode::NOT_FOUND)
                .map(Json);
            drop(guard);
            st.get_seen.notify_one();
            res
        }

        async fn put_lease(
            State(st): State<FakeKubeState>,
            Path((_ns, name)): Path<(String, String)>,
            Json(body): Json<serde_json::Value>,
        ) -> StatusCode {
            st.allow_put.notified().await;
            let req_uid = body["metadata"]["uid"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            *st.put_saw_uid.lock().await = Some(req_uid.clone());
            let mut guard = st.leases.lock().await;
            // Mimic real Kubernetes API server PUT semantics:
            // - If the object was deleted and PUT omits metadata.uid, Kubernetes recreates it (201).
            // - If the object was deleted and PUT carries metadata.uid, Kubernetes returns 409 Conflict.
            match guard.entry(name) {
                std::collections::hash_map::Entry::Vacant(e) => {
                    if !req_uid.is_empty() {
                        return StatusCode::CONFLICT;
                    }
                    e.insert(body);
                    StatusCode::CREATED
                }
                std::collections::hash_map::Entry::Occupied(mut e) => {
                    e.insert(body);
                    StatusCode::OK
                }
            }
        }

        async fn delete_lease(
            State(st): State<FakeKubeState>,
            Path((_ns, name)): Path<(String, String)>,
        ) -> StatusCode {
            if st.leases.lock().await.remove(&name).is_some() {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            }
        }

        let now = Utc::now();
        let payload = ThreadGrantPayload::Ssh {
            nodes: vec!["node-a".into(), "node-b".into(), "node-c".into()],
            total_minutes: 60,
        };
        let grant = ThreadGrant {
            id: ThreadGrant::deterministic_id("agents", "t1", &payload),
            namespace: "agents".into(),
            owner_thread: "t1".into(),
            root_thread: "t1".into(),
            scope: GrantScope::SameThread,
            payload,
            approval_id: "a1".into(),
            approved_by: "owner".into(),
            granted_at: now,
            expires_at: now + TimeDelta::minutes(60),
            revoked: false,
            revoked_at: None,
        };
        let gid = grant.id.clone();
        let lease_name = grant_lease_name(&gid);
        let labels = ThreadGrantLabels::default();

        let mut initial_leases = HashMap::new();
        initial_leases.insert(
            lease_name.clone(),
            serde_json::json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {
                    "name": lease_name,
                    "namespace": "broker-ns",
                    "uid": "11111111-2222-3333-4444-555555555555",
                    "resourceVersion": "42",
                    "annotations": {
                        labels.data_annotation.clone(): serde_json::to_string(&grant).unwrap(),
                    }
                },
                "spec": {}
            }),
        );

        let fake_state = FakeKubeState {
            leases: Arc::new(Mutex::new(initial_leases)),
            get_seen: Arc::new(Notify::new()),
            allow_put: Arc::new(Notify::new()),
            put_saw_uid: Arc::new(Mutex::new(None)),
        };

        let app = Router::new()
            .route(
                "/apis/coordination.k8s.io/v1/namespaces/{ns}/leases/{name}",
                get(get_lease).put(put_lease).delete(delete_lease),
            )
            .with_state(fake_state.clone());

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("token");
        std::fs::write(&tok, "fake-k8s-token").unwrap();
        let api = KubeApi::new(format!("http://{addr}"), tok, reqwest::Client::new());
        let store = Arc::new(KubeThreadGrantStore::new(api, "broker-ns"));

        let store_task = Arc::clone(&store);
        let gid_task = gid.clone();
        let remove_handle =
            tokio::spawn(async move { store_task.remove_ssh_node(&gid_task, "node-a").await });

        // Wait until remove_ssh_node has completed GET, then delete the Lease (revoke-all race).
        fake_state.get_seen.notified().await;
        assert!(store.revoke(&gid).await.unwrap());
        fake_state.allow_put.notify_one();

        let removed = remove_handle.await.unwrap().unwrap();
        assert!(
            !removed,
            "remove_ssh_node must return false after revoke-all deleted the Lease"
        );
        assert_eq!(
            fake_state.put_saw_uid.lock().await.as_deref(),
            Some("11111111-2222-3333-4444-555555555555"),
            "PUT must include metadata.uid from GET so Kubernetes returns 409 instead of recreating"
        );
        assert!(
            store.get(&gid).await.unwrap().is_none(),
            "deleted Lease must stay deleted and never be recreated by PUT"
        );
    }

    #[tokio::test]
    async fn sweep_sends_delete_preconditions_and_preserves_concurrently_renewed_grant() {
        use axum::extract::{Path as AxumPath, State};
        use axum::http::StatusCode;
        use axum::routing::get;
        use axum::{Json, Router};
        use tokio::net::TcpListener;

        #[derive(Clone)]
        struct PrecondState {
            current_rv: Arc<Mutex<String>>,
            current_uid: String,
            delete_saw_preconditions: Arc<Mutex<Option<serde_json::Value>>>,
            deleted: Arc<std::sync::atomic::AtomicBool>,
        }

        async fn list_leases(
            State(st): State<PrecondState>,
        ) -> (StatusCode, Json<serde_json::Value>) {
            let now = Utc::now();
            let expired = ThreadGrant {
                id: "tg-renew-race".to_string(),
                namespace: "agents".to_string(),
                owner_thread: "thread-1".to_string(),
                root_thread: "thread-1".to_string(),
                scope: GrantScope::ThreadTree,
                payload: ThreadGrantPayload::PodRaise {
                    memory_bytes: Some(8 << 30),
                    cpu_milli: None,
                },
                approval_id: "appr-old".to_string(),
                approved_by: "owner".to_string(),
                granted_at: now - TimeDelta::hours(2),
                expires_at: now - TimeDelta::seconds(5),
                revoked: false,
                revoked_at: None,
            };
            let labels = ThreadGrantLabels::default();
            // Simulate concurrent renewal bumping resourceVersion from "10" -> "11" right as list returns.
            *st.current_rv.lock().await = "11".to_string();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "items": [{
                        "apiVersion": "coordination.k8s.io/v1",
                        "kind": "Lease",
                        "metadata": {
                            "name": grant_lease_name(&expired.id),
                            "namespace": "broker-ns",
                            "uid": st.current_uid,
                            "resourceVersion": "10",
                            "annotations": {
                                labels.data_annotation: serde_json::to_string(&expired).unwrap(),
                            }
                        },
                        "spec": {}
                    }]
                })),
            )
        }

        async fn delete_lease_checked(
            State(st): State<PrecondState>,
            AxumPath((_ns, _name)): AxumPath<(String, String)>,
            body: Option<Json<serde_json::Value>>,
        ) -> StatusCode {
            let rv = st.current_rv.lock().await.clone();
            if let Some(Json(v)) = body {
                *st.delete_saw_preconditions.lock().await = v.get("preconditions").cloned();
                let req_rv = v
                    .pointer("/preconditions/resourceVersion")
                    .and_then(|x| x.as_str());
                let req_uid = v.pointer("/preconditions/uid").and_then(|x| x.as_str());
                if req_rv != Some(rv.as_str()) || req_uid != Some(st.current_uid.as_str()) {
                    return StatusCode::CONFLICT;
                }
            }
            st.deleted.store(true, std::sync::atomic::Ordering::SeqCst);
            StatusCode::OK
        }

        let st = PrecondState {
            current_rv: Arc::new(Mutex::new("10".to_string())),
            current_uid: "uid-renew-123".to_string(),
            delete_saw_preconditions: Arc::new(Mutex::new(None)),
            deleted: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };

        let app = Router::new()
            .route(
                "/apis/coordination.k8s.io/v1/namespaces/{ns}/leases",
                get(list_leases),
            )
            .route(
                "/apis/coordination.k8s.io/v1/namespaces/{ns}/leases/{name}",
                axum::routing::delete(delete_lease_checked),
            )
            .with_state(st.clone());

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("token");
        std::fs::write(&tok, "fake-k8s-token").unwrap();
        let api = KubeApi::new(format!("http://{addr}"), tok, reqwest::Client::new());
        let store = KubeThreadGrantStore::new(api, "broker-ns");

        let removed = store.sweep(Utc::now()).await.expect("sweep should succeed");
        assert_eq!(removed, 0, "renewed grant must not be counted as removed");
        assert!(
            !st.deleted.load(std::sync::atomic::Ordering::SeqCst),
            "renewed grant must not be deleted"
        );
        let pre = st
            .delete_saw_preconditions
            .lock()
            .await
            .clone()
            .expect("DELETE must send preconditions");
        assert_eq!(pre["uid"], "uid-renew-123");
        assert_eq!(pre["resourceVersion"], "10");
    }
}

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use agent_resource_core::kube::{KubeApi, KubeError};

use crate::common::ApiError;

pub const LEDGER_PREFIX: &str = "approval-";
pub const LEDGER_LABEL_KIND: &str = "agent-resource.ergon.dev/ledger";
pub const LEDGER_LABEL_POD: &str = "agent-resource.ergon.dev/pod-uid";
pub const LEDGER_LABEL_USE: &str = "agent-resource.ergon.dev/use";
pub const LEDGER_LABEL_REVIEW: &str = "agent-resource.ergon.dev/review-node";
pub const LEDGER_ANNOTATION: &str = "agent-resource.ergon.dev/spent";
pub const LEDGER_EPOCH_LEASE: &str = "approval-ledger-epoch";
pub const LEDGER_KEEP: Duration = Duration::from_secs(7 * 24 * 3600);
pub const LEDGER_SWEEP_PERIOD: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SpentApproval {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub use_kind: String,
    #[serde(rename = "podUID", default, skip_serializing_if = "String::is_empty")]
    pub pod_uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pod: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thread: String,
    #[serde(
        rename = "requestId",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub request_id: String,
    pub at: DateTime<Utc>,
    #[serde(rename = "keepUntil", default, skip_serializing_if = "Option::is_none")]
    pub keep_until: Option<DateTime<Utc>>,
    #[serde(
        rename = "reviewNode",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub review_node: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
}

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("approval already spent")]
    ApprovalSpent,
    #[error("ledger conflict")]
    Conflict,
    #[error("kubernetes error: {0}")]
    Kube(#[from] KubeError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Abstract spent-approval ledger (backed by Kubernetes Leases or in-memory map).
#[async_trait]
pub trait Ledger: Send + Sync {
    async fn claim(&self, rec: SpentApproval) -> Result<(), LedgerError>;
    async fn release(&self, id: &str) -> Result<(), LedgerError>;
    async fn update(&self, rec: SpentApproval) -> Result<(), LedgerError>;
    async fn takeover(&self, rec: SpentApproval) -> Result<(), LedgerError>;
    async fn get(&self, id: &str) -> Result<Option<SpentApproval>, LedgerError>;
    async fn for_pod(&self, pod_uid: &str) -> Result<Vec<SpentApproval>, LedgerError>;
    async fn for_review(
        &self,
        use_kind: &str,
        review_node: &str,
    ) -> Result<Vec<SpentApproval>, LedgerError>;
    async fn sweep(&self, cutoff: DateTime<Utc>) -> Result<usize, LedgerError>;
    async fn epoch(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>, LedgerError>;
}

/// Deterministic Lease name for a spent approval id (`approval-<sha256[:32]>`).
pub fn ledger_name(id: &str) -> String {
    let sum = Sha256::digest(id.as_bytes());
    format!("{LEDGER_PREFIX}{}", &hex::encode(sum)[..32])
}

/// Sanitizes a value for use as a Kubernetes label value (max 63 chars, `[A-Za-z0-9._-]`).
pub fn label_value(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .take(63)
        .collect();
    clean
        .trim_matches(|c| !char::is_ascii_alphanumeric(&c))
        .to_string()
}

/// Returns true when a ledger record is older than `cutoff` and past its `keep_until`.
pub fn ledger_expired(rec: &SpentApproval, cutoff: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    if let Some(keep) = rec.keep_until
        && keep > now
    {
        return false;
    }
    rec.at < cutoff
}

/// Formats the standard 409 conflict response for a replayed request.
pub fn replay_answer(replay: &SpentApproval) -> (ApiError, &'static str) {
    if replay.result.is_some() {
        (
            ApiError::new(
                StatusCode::CONFLICT,
                "already_done",
                format!(
                    "this request was done at {} and its result is no longer active (revoked, expired or replaced); ask the owner again for a new request",
                    replay.at.to_rfc3339()
                ),
            ),
            "rejected",
        )
    } else {
        (
            ApiError::new(
                StatusCode::CONFLICT,
                "in_progress",
                "this request is being served by another broker replica; retry with the same request",
            ),
            "in_progress",
        )
    }
}

/// Searches a pod's ledger records for an existing `(use_kind, request_id)` entry.
pub async fn find_request(
    ledger: &dyn Ledger,
    pod_uid: &str,
    use_kind: &str,
    request_id: &str,
) -> Result<Option<SpentApproval>, LedgerError> {
    if request_id.is_empty() {
        return Ok(None);
    }
    let recs = ledger.for_pod(pod_uid).await?;
    Ok(recs
        .into_iter()
        .find(|r| r.request_id == request_id && r.use_kind == use_kind))
}

/// Configurable Kubernetes label and annotation keys for `KubeLedger`.
#[derive(Debug, Clone)]
pub struct LedgerLabels {
    pub kind: String,
    pub pod: String,
    pub use_kind: String,
    pub review: String,
    pub spent_annotation: String,
}

impl Default for LedgerLabels {
    fn default() -> Self {
        Self {
            kind: LEDGER_LABEL_KIND.to_string(),
            pod: LEDGER_LABEL_POD.to_string(),
            use_kind: LEDGER_LABEL_USE.to_string(),
            review: LEDGER_LABEL_REVIEW.to_string(),
            spent_annotation: LEDGER_ANNOTATION.to_string(),
        }
    }
}

impl LedgerLabels {
    pub fn from_prefix(prefix: &str) -> Self {
        let p = prefix.trim().trim_end_matches('/');
        Self {
            kind: format!("{p}/ledger"),
            pod: format!("{p}/pod-uid"),
            use_kind: format!("{p}/use"),
            review: format!("{p}/review-node"),
            spent_annotation: format!("{p}/spent"),
        }
    }
}

/// Kubernetes Lease-backed ledger.
#[derive(Clone)]
pub struct KubeLedger {
    api: KubeApi,
    namespace: String,
    timeout: Duration,
    labels: LedgerLabels,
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

impl KubeLedger {
    pub fn new(api: KubeApi, namespace: impl Into<String>) -> Self {
        Self {
            api,
            namespace: namespace.into(),
            timeout: Duration::from_secs(10),
            labels: LedgerLabels::default(),
        }
    }

    pub fn with_label_prefix(mut self, prefix: &str) -> Self {
        self.labels = LedgerLabels::from_prefix(prefix);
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
        rec: &SpentApproval,
        resource_version: String,
    ) -> Result<LeaseObj, LedgerError> {
        let mut labels = HashMap::new();
        labels.insert(self.labels.kind.clone(), "spent".to_string());
        if !rec.pod_uid.is_empty() {
            let lv = label_value(&rec.pod_uid);
            if !lv.is_empty() {
                labels.insert(self.labels.pod.clone(), lv);
            }
        }
        if !rec.use_kind.is_empty() {
            let lv = label_value(&rec.use_kind);
            if !lv.is_empty() {
                labels.insert(self.labels.use_kind.clone(), lv);
            }
        }
        if !rec.review_node.is_empty() {
            let lv = label_value(&rec.review_node);
            if !lv.is_empty() {
                labels.insert(self.labels.review.clone(), lv);
            }
        }
        let mut annotations = HashMap::new();
        annotations.insert(
            self.labels.spent_annotation.clone(),
            serde_json::to_string(rec)?,
        );
        Ok(LeaseObj {
            api_version: lease_api_ver(),
            kind: lease_kind(),
            metadata: LeaseMeta {
                name: ledger_name(&rec.id),
                namespace: self.namespace.clone(),
                resource_version,
                labels,
                annotations,
            },
            spec: serde_json::json!({}),
        })
    }
}

#[async_trait]
impl Ledger for KubeLedger {
    async fn claim(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let lease = self.build_lease(&rec, String::new())?;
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
            Err(e) if e.is_status(409) => Err(LedgerError::ApprovalSpent),
            Err(e) => Err(LedgerError::Kube(e)),
        }
    }

    async fn release(&self, id: &str) -> Result<(), LedgerError> {
        match self
            .api
            .do_empty::<()>(
                Method::DELETE,
                &self.lease_path(&ledger_name(id)),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if e.is_status(404) => Ok(()),
            Err(e) => Err(LedgerError::Kube(e)),
        }
    }

    async fn update(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let name = ledger_name(&rec.id);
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
        let lease = self.build_lease(&rec, existing.metadata.resource_version)?;
        match self
            .api
            .do_empty(
                Method::PUT,
                &self.lease_path(&name),
                Some("application/json"),
                Some(&lease),
                Some(self.timeout),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(e) if e.is_status(409) => Err(LedgerError::Conflict),
            Err(e) => Err(LedgerError::Kube(e)),
        }
    }

    async fn takeover(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        match self.update(rec.clone()).await {
            Ok(()) => Ok(()),
            Err(LedgerError::Kube(e)) if e.is_status(404) => self.claim(rec).await,
            Err(e) => Err(e),
        }
    }

    async fn get(&self, id: &str) -> Result<Option<SpentApproval>, LedgerError> {
        match self
            .api
            .do_json::<(), LeaseObj>(
                Method::GET,
                &self.lease_path(&ledger_name(id)),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(lease) => {
                let Some(raw) = lease
                    .metadata
                    .annotations
                    .get(&self.labels.spent_annotation)
                else {
                    return Ok(None);
                };
                Ok(Some(serde_json::from_str(raw)?))
            }
            Err(e) if e.is_status(404) => Ok(None),
            Err(e) => Err(LedgerError::Kube(e)),
        }
    }

    async fn for_pod(&self, pod_uid: &str) -> Result<Vec<SpentApproval>, LedgerError> {
        let lv = label_value(pod_uid);
        let selector = format!("{}=spent,{}={lv}", self.labels.kind, self.labels.pod);
        let path = format!("{}?labelSelector={selector}", self.collection_path());
        let list: LeaseList = self
            .api
            .do_json::<(), LeaseList>(Method::GET, &path, None, None, Some(self.timeout))
            .await?;
        let mut out = Vec::new();
        for item in list.items {
            if let Some(raw) = item.metadata.annotations.get(&self.labels.spent_annotation)
                && let Ok(rec) = serde_json::from_str::<SpentApproval>(raw)
            {
                out.push(rec);
            }
        }
        Ok(out)
    }

    async fn for_review(
        &self,
        use_kind: &str,
        review_node: &str,
    ) -> Result<Vec<SpentApproval>, LedgerError> {
        let mut parts = vec![format!("{}=spent", self.labels.kind)];
        if !use_kind.is_empty() {
            let lv = label_value(use_kind);
            if !lv.is_empty() {
                parts.push(format!("{}={lv}", self.labels.use_kind));
            }
        }
        if !review_node.is_empty() {
            let lv = label_value(review_node);
            if !lv.is_empty() {
                parts.push(format!("{}={lv}", self.labels.review));
            }
        }
        let path = format!(
            "{}?labelSelector={}",
            self.collection_path(),
            parts.join(",")
        );
        let list: LeaseList = self
            .api
            .do_json::<(), LeaseList>(Method::GET, &path, None, None, Some(self.timeout))
            .await?;
        let mut out = Vec::new();
        for item in list.items {
            if let Some(raw) = item.metadata.annotations.get(&self.labels.spent_annotation)
                && let Ok(rec) = serde_json::from_str::<SpentApproval>(raw)
            {
                out.push(rec);
            }
        }
        Ok(out)
    }

    async fn sweep(&self, cutoff: DateTime<Utc>) -> Result<usize, LedgerError> {
        let path = format!(
            "{}?labelSelector={}=spent",
            self.collection_path(),
            self.labels.kind
        );
        let list: LeaseList = self
            .api
            .do_json::<(), LeaseList>(Method::GET, &path, None, None, Some(self.timeout))
            .await?;
        let now = Utc::now();
        let mut removed = 0;
        for item in list.items {
            if let Some(raw) = item.metadata.annotations.get(&self.labels.spent_annotation)
                && let Ok(rec) = serde_json::from_str::<SpentApproval>(raw)
                && ledger_expired(&rec, cutoff, now)
            {
                match self
                    .api
                    .do_empty::<()>(
                        Method::DELETE,
                        &self.lease_path(&item.metadata.name),
                        None,
                        None,
                        Some(self.timeout),
                    )
                    .await
                {
                    Ok(()) => removed += 1,
                    Err(e) if e.is_status(404) => {}
                    Err(e) => return Err(LedgerError::Kube(e)),
                }
            }
        }
        Ok(removed)
    }

    async fn epoch(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>, LedgerError> {
        match self
            .api
            .do_json::<(), LeaseObj>(
                Method::GET,
                &self.lease_path(LEDGER_EPOCH_LEASE),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(lease) => {
                if let Some(raw) = lease
                    .metadata
                    .annotations
                    .get(&self.labels.spent_annotation)
                    && let Ok(dt) = DateTime::parse_from_rfc3339(raw)
                {
                    return Ok(dt.with_timezone(&Utc));
                }
                Ok(now)
            }
            Err(e) if e.is_status(404) => {
                let mut annotations = HashMap::new();
                annotations.insert(self.labels.spent_annotation.clone(), now.to_rfc3339());
                let lease = LeaseObj {
                    api_version: lease_api_ver(),
                    kind: lease_kind(),
                    metadata: LeaseMeta {
                        name: LEDGER_EPOCH_LEASE.to_string(),
                        namespace: self.namespace.clone(),
                        resource_version: String::new(),
                        labels: HashMap::new(),
                        annotations,
                    },
                    spec: serde_json::json!({}),
                };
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
                    Ok(()) => Ok(now),
                    Err(e) if e.is_status(409) => {
                        let lease: LeaseObj = self
                            .api
                            .do_json::<(), LeaseObj>(
                                Method::GET,
                                &self.lease_path(LEDGER_EPOCH_LEASE),
                                None,
                                None,
                                Some(self.timeout),
                            )
                            .await?;
                        if let Some(raw) = lease
                            .metadata
                            .annotations
                            .get(&self.labels.spent_annotation)
                            && let Ok(dt) = DateTime::parse_from_rfc3339(raw)
                        {
                            return Ok(dt.with_timezone(&Utc));
                        }
                        Ok(now)
                    }
                    Err(e) => Err(LedgerError::Kube(e)),
                }
            }
            Err(e) => Err(LedgerError::Kube(e)),
        }
    }
}

/// In-memory spent-approval ledger for tests and local development.
#[derive(Clone, Default)]
pub struct MemLedger {
    records: Arc<Mutex<HashMap<String, SpentApproval>>>,
    epoch: Arc<Mutex<Option<DateTime<Utc>>>>,
}

#[async_trait]
impl Ledger for MemLedger {
    async fn claim(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let mut map = self.records.lock().await;
        if map.contains_key(&rec.id) {
            return Err(LedgerError::ApprovalSpent);
        }
        map.insert(rec.id.clone(), rec);
        Ok(())
    }

    async fn release(&self, id: &str) -> Result<(), LedgerError> {
        self.records.lock().await.remove(id);
        Ok(())
    }

    async fn update(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let mut map = self.records.lock().await;
        if !map.contains_key(&rec.id) {
            return Err(LedgerError::Conflict);
        }
        map.insert(rec.id.clone(), rec);
        Ok(())
    }

    async fn takeover(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        self.records.lock().await.insert(rec.id.clone(), rec);
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<SpentApproval>, LedgerError> {
        Ok(self.records.lock().await.get(id).cloned())
    }

    async fn for_pod(&self, pod_uid: &str) -> Result<Vec<SpentApproval>, LedgerError> {
        Ok(self
            .records
            .lock()
            .await
            .values()
            .filter(|r| r.pod_uid == pod_uid)
            .cloned()
            .collect())
    }

    async fn for_review(
        &self,
        use_kind: &str,
        review_node: &str,
    ) -> Result<Vec<SpentApproval>, LedgerError> {
        Ok(self
            .records
            .lock()
            .await
            .values()
            .filter(|r| {
                (use_kind.is_empty() || r.use_kind == use_kind)
                    && (review_node.is_empty() || r.review_node == review_node)
            })
            .cloned()
            .collect())
    }

    async fn sweep(&self, cutoff: DateTime<Utc>) -> Result<usize, LedgerError> {
        let mut map = self.records.lock().await;
        let now = Utc::now();
        let before = map.len();
        map.retain(|_, r| !ledger_expired(r, cutoff, now));
        Ok(before - map.len())
    }

    async fn epoch(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>, LedgerError> {
        let mut guard = self.epoch.lock().await;
        if let Some(t) = *guard {
            return Ok(t);
        }
        *guard = Some(now);
        Ok(now)
    }
}

/// Persisted JSON file-backed spent-approval ledger (atomic temp-file + rename writes).
#[derive(Clone)]
pub struct FileLedger {
    inner: Arc<Mutex<FileLedgerState>>,
}

#[derive(Debug)]
struct FileLedgerState {
    path: PathBuf,
    records: HashMap<String, SpentApproval>,
    epoch: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct FileLedgerSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    epoch: Option<DateTime<Utc>>,
    #[serde(default)]
    records: HashMap<String, SpentApproval>,
}

static FILE_LEDGER_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

impl FileLedger {
    /// Opens an existing ledger file or initializes a new empty ledger at `path`.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, LedgerError> {
        let path = path.into();
        let snapshot = match std::fs::read_to_string(&path) {
            Ok(raw) if raw.trim().is_empty() => FileLedgerSnapshot::default(),
            Ok(raw) => serde_json::from_str::<FileLedgerSnapshot>(&raw)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => FileLedgerSnapshot::default(),
            Err(e) => return Err(LedgerError::Io(e)),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(FileLedgerState {
                path,
                records: snapshot.records,
                epoch: snapshot.epoch,
            })),
        })
    }

    fn persist(st: &mut FileLedgerState) -> Result<(), LedgerError> {
        let now = Utc::now();
        let cutoff = sweep_cutoff(now);
        st.records.retain(|_, r| !ledger_expired(r, cutoff, now));

        if let Some(parent) = st.path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let snap = FileLedgerSnapshot {
            epoch: st.epoch,
            records: st.records.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&snap)?;
        let seq = FILE_LEDGER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let file_name = st
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ledger.json");
        let tmp_path = st
            .path
            .with_file_name(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

        let write_result = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp_path, &st.path)?;
            Ok(())
        })();

        if let Err(e) = write_result {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(LedgerError::Io(e));
        }
        Ok(())
    }
}

#[async_trait]
impl Ledger for FileLedger {
    async fn claim(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let mut st = self.inner.lock().await;
        if st.records.contains_key(&rec.id) {
            return Err(LedgerError::ApprovalSpent);
        }
        st.records.insert(rec.id.clone(), rec);
        Self::persist(&mut st)
    }

    async fn release(&self, id: &str) -> Result<(), LedgerError> {
        let mut st = self.inner.lock().await;
        if st.records.remove(id).is_some() {
            Self::persist(&mut st)?;
        }
        Ok(())
    }

    async fn update(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let mut st = self.inner.lock().await;
        if !st.records.contains_key(&rec.id) {
            return Err(LedgerError::Conflict);
        }
        st.records.insert(rec.id.clone(), rec);
        Self::persist(&mut st)
    }

    async fn takeover(&self, rec: SpentApproval) -> Result<(), LedgerError> {
        let mut st = self.inner.lock().await;
        st.records.insert(rec.id.clone(), rec);
        Self::persist(&mut st)
    }

    async fn get(&self, id: &str) -> Result<Option<SpentApproval>, LedgerError> {
        Ok(self.inner.lock().await.records.get(id).cloned())
    }

    async fn for_pod(&self, pod_uid: &str) -> Result<Vec<SpentApproval>, LedgerError> {
        Ok(self
            .inner
            .lock()
            .await
            .records
            .values()
            .filter(|r| r.pod_uid == pod_uid)
            .cloned()
            .collect())
    }

    async fn for_review(
        &self,
        use_kind: &str,
        review_node: &str,
    ) -> Result<Vec<SpentApproval>, LedgerError> {
        Ok(self
            .inner
            .lock()
            .await
            .records
            .values()
            .filter(|r| {
                (use_kind.is_empty() || r.use_kind == use_kind)
                    && (review_node.is_empty() || r.review_node == review_node)
            })
            .cloned()
            .collect())
    }

    async fn sweep(&self, cutoff: DateTime<Utc>) -> Result<usize, LedgerError> {
        let mut st = self.inner.lock().await;
        let now = Utc::now();
        let before = st.records.len();
        st.records.retain(|_, r| !ledger_expired(r, cutoff, now));
        let removed = before - st.records.len();
        if removed > 0 {
            Self::persist(&mut st)?;
        }
        Ok(removed)
    }

    async fn epoch(&self, now: DateTime<Utc>) -> Result<DateTime<Utc>, LedgerError> {
        let mut st = self.inner.lock().await;
        if let Some(t) = st.epoch {
            return Ok(t);
        }
        st.epoch = Some(now);
        Self::persist(&mut st)?;
        Ok(now)
    }
}

/// Convenience helper: computes the default sweep cutoff (`now - LEDGER_KEEP`).
pub fn sweep_cutoff(now: DateTime<Utc>) -> DateTime<Utc> {
    now - TimeDelta::seconds(LEDGER_KEEP.as_secs() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_name_and_label_value_are_valid_k8s_identifiers() {
        let name = ledger_name("approval-id-1");
        assert!(name.starts_with(LEDGER_PREFIX));
        assert_eq!(name.len(), LEDGER_PREFIX.len() + 32);
        assert_eq!(label_value("pod/uid:123"), "pod-uid-123");
    }

    #[tokio::test]
    async fn mem_ledger_claim_replay_sweep_and_epoch() {
        let ledger = MemLedger::default();
        let now = Utc::now();
        let ep1 = ledger.epoch(now).await.unwrap();
        let ep2 = ledger.epoch(now + TimeDelta::seconds(60)).await.unwrap();
        assert_eq!(ep1, ep2);

        let rec = SpentApproval {
            id: "ans-1".into(),
            use_kind: "access-db-read".into(),
            pod_uid: "uid-1".into(),
            pod: "pod-1".into(),
            session: "sess-1".into(),
            thread: "t-1".into(),
            request_id: "req-12345678".into(),
            at: now - TimeDelta::days(10),
            keep_until: None,
            review_node: String::new(),
            result: Some(serde_json::json!({"ok": true})),
        };
        ledger.claim(rec.clone()).await.unwrap();
        assert!(matches!(
            ledger.claim(rec.clone()).await,
            Err(LedgerError::ApprovalSpent)
        ));

        let found = find_request(&ledger, "uid-1", "access-db-read", "req-12345678")
            .await
            .unwrap()
            .unwrap();
        let (err, res) = replay_answer(&found);
        assert_eq!(err.code, "already_done");
        assert_eq!(res, "rejected");

        let removed = ledger.sweep(sweep_cutoff(now)).await.unwrap();
        assert_eq!(removed, 1);
        assert!(ledger.get("ans-1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn file_ledger_persists_across_reopen_and_sweeps_expired() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("host-ledger.json");
        let now = Utc::now();

        let ledger1 = FileLedger::open(&path).unwrap();
        let ep1 = ledger1.epoch(now).await.unwrap();

        let fresh = SpentApproval {
            id: "host-raise:appr-fresh".into(),
            use_kind: "host-raise".into(),
            pod_uid: String::new(),
            pod: String::new(),
            session: String::new(),
            thread: String::new(),
            request_id: String::new(),
            at: now,
            keep_until: None,
            review_node: "node-a".into(),
            result: None,
        };
        ledger1.claim(fresh.clone()).await.unwrap();

        // Reopen from disk and verify replay is rejected and epoch persisted.
        let ledger2 = FileLedger::open(&path).unwrap();
        assert_eq!(
            ledger2.epoch(now + TimeDelta::minutes(5)).await.unwrap(),
            ep1
        );
        assert!(matches!(
            ledger2.claim(fresh).await,
            Err(LedgerError::ApprovalSpent)
        ));

        // Claim an already-expired record; on-write sweep cleans it up.
        let expired = SpentApproval {
            id: "host-raise:appr-old".into(),
            use_kind: "host-raise".into(),
            pod_uid: String::new(),
            pod: String::new(),
            session: String::new(),
            thread: String::new(),
            request_id: String::new(),
            at: now - TimeDelta::days(10),
            keep_until: None,
            review_node: "node-a".into(),
            result: None,
        };
        ledger2.claim(expired).await.unwrap();
        assert!(ledger2.get("host-raise:appr-old").await.unwrap().is_none());
        assert!(
            ledger2
                .get("host-raise:appr-fresh")
                .await
                .unwrap()
                .is_some()
        );
    }
}

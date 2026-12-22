use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use agent_resource_core::kube::{KubeApi, KubeError};

pub const DELEGATION_LEASE_PREFIX: &str = "t3-delegation-";
pub const DELEGATION_STATE_ANNOTATION: &str = "agent-resource.ergon.dev/delegation-ledger";
pub const DELEGATION_CAS_RETRIES: usize = 5;

/// One active delegation slot tracked in the per-node Lease ledger.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationSlot {
    pub id: String,
    pub parent_session: String,
    pub child_session: String,
    pub thread: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub owner_pod: String,
    pub acquired_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl DelegationSlot {
    /// Returns true if this slot is owned by the given caller identity.
    pub fn is_owned_by(&self, owner_uid: &str, owner_pod: &str) -> bool {
        if !self.owner_uid.is_empty() {
            !owner_uid.is_empty() && self.owner_uid == owner_uid
        } else if !self.owner_pod.is_empty() {
            !owner_pod.is_empty() && self.owner_pod == owner_pod
        } else {
            false
        }
    }
}

/// Persisted state stored in the Lease annotation for one node.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationNodeState {
    pub slots: Vec<DelegationSlot>,
}

#[derive(Debug, thiserror::Error)]
pub enum DelegationLedgerError {
    #[error("delegation concurrency limit ({limit}) reached on node {node}")]
    LimitReached { node: String, limit: usize },
    #[error("delegation slot {id} already exists")]
    AlreadyExists { id: String },
    #[error("delegation slot {id} is owned by another caller")]
    Forbidden { id: String },
    #[error("delegation ledger conflict after retries")]
    Conflict,
    #[error("kubernetes error: {0}")]
    Kube(#[from] KubeError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Abstract delegation concurrency ledger (implemented by KubeLease and in-memory mock).
#[async_trait]
pub trait DelegationLedger: Send + Sync {
    async fn acquire(
        &self,
        node: &str,
        slot: DelegationSlot,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError>;

    async fn release(
        &self,
        node: &str,
        slot_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError>;

    async fn release_owned(
        &self,
        node: &str,
        slot_id: &str,
        owner_uid: &str,
        owner_pod: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError>;

    async fn active_count(
        &self,
        node: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError>;
}

pub fn delegation_lease_name(node: &str) -> String {
    let clean: String = node
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('-');
    format!("{DELEGATION_LEASE_PREFIX}{trimmed}")
}

/// Kubernetes Lease-backed delegation ledger using optimistic concurrency (`resourceVersion` CAS).
#[derive(Clone)]
pub struct KubeDelegationLedger {
    api: KubeApi,
    namespace: String,
    timeout: Duration,
    annotation_key: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct LeaseObject {
    #[serde(rename = "apiVersion", default = "lease_api_version")]
    api_version: String,
    #[serde(default = "lease_kind")]
    kind: String,
    metadata: LeaseMeta,
    #[serde(default)]
    spec: serde_json::Value,
}

fn lease_api_version() -> String {
    "coordination.k8s.io/v1".to_string()
}

fn lease_kind() -> String {
    "Lease".to_string()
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
    annotations: HashMap<String, String>,
}

impl KubeDelegationLedger {
    pub fn new(api: KubeApi, namespace: impl Into<String>) -> Self {
        Self {
            api,
            namespace: namespace.into(),
            timeout: Duration::from_secs(10),
            annotation_key: DELEGATION_STATE_ANNOTATION.to_string(),
        }
    }

    pub fn with_annotation_key(mut self, key: impl Into<String>) -> Self {
        let key = key.into();
        if !key.trim().is_empty() {
            self.annotation_key = key;
        }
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

    async fn read_or_empty(
        &self,
        name: &str,
    ) -> Result<(Option<LeaseObject>, DelegationNodeState), DelegationLedgerError> {
        match self
            .api
            .do_json::<(), LeaseObject>(
                Method::GET,
                &self.lease_path(name),
                None,
                None,
                Some(self.timeout),
            )
            .await
        {
            Ok(lease) => {
                let state = lease
                    .metadata
                    .annotations
                    .get(&self.annotation_key)
                    .map(|raw| serde_json::from_str::<DelegationNodeState>(raw))
                    .transpose()?
                    .unwrap_or_default();
                Ok((Some(lease), state))
            }
            Err(e) if e.is_status(404) => Ok((None, DelegationNodeState::default())),
            Err(e) => Err(DelegationLedgerError::Kube(e)),
        }
    }

    async fn write_lease(
        &self,
        name: &str,
        existing: Option<LeaseObject>,
        state: &DelegationNodeState,
    ) -> Result<(), DelegationLedgerError> {
        let encoded = serde_json::to_string(state)?;
        match existing {
            Some(mut lease) => {
                lease
                    .metadata
                    .annotations
                    .insert(self.annotation_key.clone(), encoded);
                let _: serde_json::Value = self
                    .api
                    .do_json(
                        Method::PUT,
                        &self.lease_path(name),
                        Some("application/json"),
                        Some(&lease),
                        Some(self.timeout),
                    )
                    .await?;
                Ok(())
            }
            None => {
                let mut annotations = HashMap::new();
                annotations.insert(self.annotation_key.clone(), encoded);
                let lease = LeaseObject {
                    api_version: lease_api_version(),
                    kind: lease_kind(),
                    metadata: LeaseMeta {
                        name: name.to_string(),
                        namespace: self.namespace.clone(),
                        resource_version: String::new(),
                        annotations,
                    },
                    spec: serde_json::json!({}),
                };
                let _: serde_json::Value = self
                    .api
                    .do_json(
                        Method::POST,
                        &self.collection_path(),
                        Some("application/json"),
                        Some(&lease),
                        Some(self.timeout),
                    )
                    .await?;
                Ok(())
            }
        }
    }
}

#[async_trait]
impl DelegationLedger for KubeDelegationLedger {
    async fn acquire(
        &self,
        node: &str,
        slot: DelegationSlot,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let name = delegation_lease_name(node);
        for _ in 0..DELEGATION_CAS_RETRIES {
            let (existing, mut state) = self.read_or_empty(&name).await?;
            state.slots.retain(|s| s.expires_at > now);
            if state.slots.iter().any(|s| s.id == slot.id) {
                return Err(DelegationLedgerError::AlreadyExists {
                    id: slot.id.clone(),
                });
            }
            if limit > 0 && state.slots.len() >= limit {
                return Err(DelegationLedgerError::LimitReached {
                    node: node.to_string(),
                    limit,
                });
            }
            state.slots.push(slot.clone());
            let active = state.slots.len();
            match self.write_lease(&name, existing, &state).await {
                Ok(()) => return Ok(active),
                Err(DelegationLedgerError::Kube(e)) if e.is_status(409) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(DelegationLedgerError::Conflict)
    }

    async fn release(
        &self,
        node: &str,
        slot_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let name = delegation_lease_name(node);
        for _ in 0..DELEGATION_CAS_RETRIES {
            let (existing, mut state) = self.read_or_empty(&name).await?;
            let Some(lease) = existing else {
                return Ok(0);
            };
            state
                .slots
                .retain(|s| s.expires_at > now && s.id != slot_id);
            let active = state.slots.len();
            match self.write_lease(&name, Some(lease), &state).await {
                Ok(()) => return Ok(active),
                Err(DelegationLedgerError::Kube(e)) if e.is_status(409) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(DelegationLedgerError::Conflict)
    }

    async fn release_owned(
        &self,
        node: &str,
        slot_id: &str,
        owner_uid: &str,
        owner_pod: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let name = delegation_lease_name(node);
        for _ in 0..DELEGATION_CAS_RETRIES {
            let (existing, mut state) = self.read_or_empty(&name).await?;
            let Some(lease) = existing else {
                return Ok(0);
            };
            state.slots.retain(|s| s.expires_at > now);
            if let Some(slot) = state.slots.iter().find(|s| s.id == slot_id)
                && !slot.is_owned_by(owner_uid, owner_pod)
            {
                return Err(DelegationLedgerError::Forbidden {
                    id: slot_id.to_string(),
                });
            }
            state.slots.retain(|s| s.id != slot_id);
            let active = state.slots.len();
            match self.write_lease(&name, Some(lease), &state).await {
                Ok(()) => return Ok(active),
                Err(DelegationLedgerError::Kube(e)) if e.is_status(409) => continue,
                Err(e) => return Err(e),
            }
        }
        Err(DelegationLedgerError::Conflict)
    }

    async fn active_count(
        &self,
        node: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let name = delegation_lease_name(node);
        let (_, mut state) = self.read_or_empty(&name).await?;
        state.slots.retain(|s| s.expires_at > now);
        Ok(state.slots.len())
    }
}

/// In-memory delegation ledger for unit tests and local development.
#[derive(Clone, Default)]
pub struct MemDelegationLedger {
    inner: Arc<Mutex<HashMap<String, DelegationNodeState>>>,
}

#[async_trait]
impl DelegationLedger for MemDelegationLedger {
    async fn acquire(
        &self,
        node: &str,
        slot: DelegationSlot,
        limit: usize,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let mut map = self.inner.lock().await;
        let state = map.entry(node.to_string()).or_default();
        state.slots.retain(|s| s.expires_at > now);
        if state.slots.iter().any(|s| s.id == slot.id) {
            return Err(DelegationLedgerError::AlreadyExists { id: slot.id });
        }
        if limit > 0 && state.slots.len() >= limit {
            return Err(DelegationLedgerError::LimitReached {
                node: node.to_string(),
                limit,
            });
        }
        state.slots.push(slot);
        Ok(state.slots.len())
    }

    async fn release(
        &self,
        node: &str,
        slot_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let mut map = self.inner.lock().await;
        let Some(state) = map.get_mut(node) else {
            return Ok(0);
        };
        state
            .slots
            .retain(|s| s.expires_at > now && s.id != slot_id);
        Ok(state.slots.len())
    }

    async fn release_owned(
        &self,
        node: &str,
        slot_id: &str,
        owner_uid: &str,
        owner_pod: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let mut map = self.inner.lock().await;
        let Some(state) = map.get_mut(node) else {
            return Ok(0);
        };
        state.slots.retain(|s| s.expires_at > now);
        if let Some(slot) = state.slots.iter().find(|s| s.id == slot_id)
            && !slot.is_owned_by(owner_uid, owner_pod)
        {
            return Err(DelegationLedgerError::Forbidden {
                id: slot_id.to_string(),
            });
        }
        state.slots.retain(|s| s.id != slot_id);
        Ok(state.slots.len())
    }

    async fn active_count(
        &self,
        node: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, DelegationLedgerError> {
        let mut map = self.inner.lock().await;
        let Some(state) = map.get_mut(node) else {
            return Ok(0);
        };
        state.slots.retain(|s| s.expires_at > now);
        Ok(state.slots.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    #[test]
    fn lease_name_sanitizes_node() {
        assert_eq!(delegation_lease_name("node-a"), "t3-delegation-node-a");
        assert_eq!(delegation_lease_name("worker-4"), "t3-delegation-worker-4");
    }

    #[tokio::test]
    async fn mem_delegation_ledger_enforces_limit_and_prunes_expired() {
        let ledger = MemDelegationLedger::default();
        let now = Utc::now();
        let s1 = DelegationSlot {
            id: "slot-1".to_string(),
            parent_session: "p1".to_string(),
            child_session: "c1".to_string(),
            thread: "t1".to_string(),
            owner_uid: "uid-1".to_string(),
            owner_pod: "pod-1".to_string(),
            acquired_at: now,
            expires_at: now + TimeDelta::seconds(60),
        };
        let s2 = DelegationSlot {
            id: "slot-2".to_string(),
            parent_session: "p1".to_string(),
            child_session: "c2".to_string(),
            thread: "t2".to_string(),
            owner_uid: "uid-1".to_string(),
            owner_pod: "pod-1".to_string(),
            acquired_at: now,
            expires_at: now + TimeDelta::seconds(60),
        };

        assert_eq!(
            ledger.acquire("node-a", s1.clone(), 1, now).await.unwrap(),
            1
        );
        assert!(matches!(
            ledger.acquire("node-a", s1.clone(), 1, now).await,
            Err(DelegationLedgerError::AlreadyExists { .. })
        ));
        assert!(matches!(
            ledger.acquire("node-a", s2.clone(), 1, now).await,
            Err(DelegationLedgerError::LimitReached { .. })
        ));
        // After expiry, slot 2 can be acquired.
        let later = now + TimeDelta::seconds(61);
        assert_eq!(ledger.acquire("node-a", s2, 1, later).await.unwrap(), 1);
        assert_eq!(ledger.release("node-a", "slot-2", later).await.unwrap(), 0);
        assert_eq!(ledger.active_count("node-a", later).await.unwrap(), 0);
    }
}

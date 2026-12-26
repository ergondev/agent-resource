use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use agent_resource_core::kube::KubeApi;

use crate::common::{ApiError, PodCaller};
use crate::ledger::{Ledger, LedgerError, SpentApproval};
use crate::signer::{
    CertSigner, ExternalNodePolicy, SSH_BACKDATE_SECS, SSH_EXTEND_CAP_MINUTES, SignRequest,
    SignResponse, SocketSigner, StaticExternalNodePolicy,
};
use crate::ssh_tee::{ShadowPayload, ShadowTee};

pub const SSH_USE_KIND: &str = "ssh";
pub const SSH_DEFAULT_MINUTES: u64 = 15;
pub const SSH_MAX_MINUTES: u64 = 60;
pub const SSH_UID_BASE: u32 = 20_000;
pub const SSH_UID_SPAN: u32 = 40_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshGrant {
    pub id: String,
    #[serde(rename = "podUID")]
    pub pod_uid: String,
    pub pod: String,
    #[serde(default)]
    pub thread: String,
    #[serde(default)]
    pub session: String,
    pub user: String,
    pub uid: u32,
    pub nodes: Vec<String>,
    #[serde(rename = "keyId")]
    pub key_id: String,
    pub serial: u64,
    #[serde(rename = "issuedAt")]
    pub issued_at: DateTime<Utc>,
    #[serde(rename = "expiresAt")]
    pub expires_at: DateTime<Utc>,
    #[serde(rename = "totalMinutes")]
    pub total_minutes: u64,
    #[serde(default)]
    pub cancelled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshLeaseRequest {
    #[serde(rename = "publicKey")]
    pub public_key: String,
    pub nodes: Vec<String>,
    #[serde(default)]
    pub minutes: u64,
    #[serde(default)]
    pub reason: String,
    #[serde(rename = "requestId", default)]
    pub request_id: String,
    #[serde(rename = "approvalId", alias = "approval_id", default)]
    pub approval_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshLeaseResponse {
    pub grant: SshGrant,
    pub certificate: String,
    #[serde(
        rename = "caPublicKey",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub ca_public_key: String,
}

/// Deterministic POSIX username for a pod UID (`agent-<10 hex>`).
pub fn ssh_user_for(pod_uid: &str) -> String {
    let sum = Sha256::digest(pod_uid.as_bytes());
    format!("agent-{}", &hex::encode(sum)[..10])
}

/// Deterministic non-system UID for a pod UID in `[20000, 60000)`.
pub fn ssh_uid_for(pod_uid: &str) -> u32 {
    let sum = Sha256::digest(pod_uid.as_bytes());
    let n = u32::from_be_bytes([sum[0], sum[1], sum[2], sum[3]]);
    SSH_UID_BASE + (n % SSH_UID_SPAN)
}

/// Formats the structured OpenSSH certificate key_id (`v1,u=...,t=...,p=...,s=...,a=...,e=...,n=...`).
#[allow(clippy::too_many_arguments)]
pub fn ssh_key_id(
    user: &str,
    thread: &str,
    pod: &str,
    session: &str,
    approval: &str,
    expires_unix: i64,
    nodes: &[String],
) -> String {
    let mut sorted: Vec<&str> = nodes.iter().map(|s| s.as_str()).collect();
    sorted.sort_unstable();
    sorted.dedup();
    format!(
        "v1,u={},t={},p={},s={},a={},e={},n={}",
        key_id_token(user),
        key_id_token(thread),
        key_id_token(pod),
        key_id_token(session),
        key_id_token(approval),
        expires_unix,
        sorted.join("+")
    )
}

pub fn key_id_token(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
        .take(64)
        .collect();
    if clean.is_empty() {
        "-".to_string()
    } else {
        clean
    }
}

/// Exact owner approval answers accepted for an initial SSH lease on `nodes`.
pub fn allow_answers(nodes: &[String], minutes: u64) -> Vec<String> {
    let joined = nodes.join(", ");
    vec![
        format!("Allow SSH on {joined} ({minutes}m)"),
        format!("Allow SSH on {joined}"),
        format!("Allow {joined}"),
    ]
}

/// Exact owner approval answers accepted for extending an SSH lease.
pub fn extend_answers(nodes: &[String], minutes: u64) -> Vec<String> {
    let joined = nodes.join(", ");
    vec![
        format!("Extend SSH on {joined} (+{minutes}m)"),
        format!("Extend SSH on {joined}"),
        format!("Extend {joined}"),
    ]
}

/// Validates requested nodes against the configured `ExternalNodePolicy` (alone-node rules and TTL caps).
pub fn validate_ssh_nodes(
    policy: &dyn ExternalNodePolicy,
    nodes: &[String],
    minutes: u64,
) -> Result<(Vec<String>, u64), ApiError> {
    if nodes.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "bad_request",
            "at least one node is required",
        ));
    }
    let mut set = BTreeSet::new();
    for n in nodes {
        let t = n.trim();
        if t.is_empty()
            || !t
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_node",
                format!("invalid node name {n:?}"),
            ));
        }
        set.insert(t.to_string());
    }
    let clean: Vec<String> = set.into_iter().collect();
    let mut cap = SSH_MAX_MINUTES;
    for n in &clean {
        if let Some(ext) = policy.get(n.as_str()) {
            if ext.alone && clean.len() > 1 {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "alone_node",
                    format!("node {n} must be requested alone"),
                ));
            }
            if ext.max_minutes > 0 {
                cap = cap.min(ext.max_minutes as u64);
            }
        }
    }
    let mins = if minutes == 0 {
        SSH_DEFAULT_MINUTES.min(cap)
    } else {
        minutes.min(cap)
    };
    Ok((clean, mins))
}

#[derive(Clone)]
pub struct SshBroker {
    pub signer_url: String,
    pub unix_signer: Option<SocketSigner>,
    pub signer_client: reqwest::Client,
    pub ledger: Arc<dyn Ledger>,
    pub kube: Option<Arc<KubeApi>>,
    pub shadow: Option<ShadowTee>,
    pub external_nodes: Arc<dyn ExternalNodePolicy>,
    grants: Arc<Mutex<HashMap<String, SshGrant>>>,
    counts: Arc<Mutex<HashMap<String, u64>>>,
    serial: Arc<std::sync::atomic::AtomicU64>,
}

impl SshBroker {
    pub fn new(
        signer_url: impl Into<String>,
        signer_client: reqwest::Client,
        ledger: Arc<dyn Ledger>,
        kube: Option<Arc<KubeApi>>,
        shadow: Option<ShadowTee>,
    ) -> Self {
        let raw = signer_url.into();
        let unix_signer = if raw.starts_with('/') {
            Some(SocketSigner::new(&raw, None, false))
        } else {
            None
        };
        Self {
            signer_url: raw.trim_end_matches('/').to_string(),
            unix_signer,
            signer_client,
            ledger,
            kube,
            shadow,
            external_nodes: Arc::new(StaticExternalNodePolicy::empty()),
            grants: Arc::new(Mutex::new(HashMap::new())),
            counts: Arc::new(Mutex::new(HashMap::new())),
            serial: Arc::new(std::sync::atomic::AtomicU64::new(
                Utc::now().timestamp() as u64
            )),
        }
    }

    pub fn with_unix_signer(mut self, signer: SocketSigner) -> Self {
        self.unix_signer = Some(signer);
        self
    }

    pub fn with_external_nodes(mut self, policy: Arc<dyn ExternalNodePolicy>) -> Self {
        self.external_nodes = policy;
        self
    }

    pub fn inc(&self, result: &str) {
        if let Ok(mut m) = self.counts.lock() {
            *m.entry(result.to_string()).or_insert(0) += 1;
        }
    }

    pub fn active_grants(&self, now: DateTime<Utc>) -> Vec<SshGrant> {
        let Ok(map) = self.grants.lock() else {
            return Vec::new();
        };
        map.values()
            .filter(|g| !g.cancelled && g.expires_at > now)
            .cloned()
            .collect()
    }

    pub fn active_grant_for_pod(&self, pod_uid: &str, now: DateTime<Utc>) -> Option<SshGrant> {
        let map = self.grants.lock().ok()?;
        map.get(pod_uid)
            .filter(|g| !g.cancelled && g.expires_at > now)
            .cloned()
    }

    pub fn sweep_expired(&self, now: DateTime<Utc>) -> usize {
        let Ok(mut map) = self.grants.lock() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, g| !g.cancelled && g.expires_at > now);
        before - map.len()
    }

    pub async fn check_signer(&self) -> Result<(), String> {
        if let Some(ref sock) = self.unix_signer {
            return sock.healthy().await;
        }
        let url = format!("{}/healthz", self.signer_url);
        let resp = self
            .signer_client
            .get(&url)
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .map_err(|e| format!("signer healthz: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("signer healthz status {}", resp.status()));
        }
        Ok(())
    }

    /// Issues an initial SSH lease for `caller`, calling `ssh-signer` to sign the certificate.
    pub async fn lease(
        &self,
        caller: &PodCaller,
        req: &SshLeaseRequest,
        now: DateTime<Utc>,
    ) -> Result<SshLeaseResponse, ApiError> {
        if req.public_key.trim().is_empty() {
            self.inc("bad_request");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "publicKey is required",
            ));
        }
        let approval_id = req.approval_id.trim();
        if approval_id.is_empty() {
            self.inc("bad_request");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "approvalId is required",
            ));
        }
        let (nodes, mins) =
            validate_ssh_nodes(self.external_nodes.as_ref(), &req.nodes, req.minutes)?;
        let user = if nodes.len() == 1
            && let Some(ext) = self.external_nodes.get(nodes[0].as_str())
        {
            ext.login_user
        } else {
            ssh_user_for(&caller.uid)
        };
        let uid = ssh_uid_for(&caller.uid);
        let serial = self
            .serial
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let expires_at = now + TimeDelta::minutes(mins as i64);
        let key_id = ssh_key_id(
            &user,
            &caller.thread,
            &caller.pod,
            &caller.session,
            approval_id,
            expires_at.timestamp(),
            &nodes,
        );

        let claim_id = format!("ssh:{approval_id}");
        let rec = SpentApproval {
            id: claim_id.clone(),
            use_kind: SSH_USE_KIND.to_string(),
            pod_uid: caller.uid.clone(),
            pod: caller.pod.clone(),
            session: caller.session.clone(),
            thread: caller.thread.clone(),
            request_id: req.request_id.clone(),
            at: now,
            keep_until: Some(expires_at),
            review_node: nodes.first().cloned().unwrap_or_default(),
            result: None,
        };
        if let Err(e) = self.ledger.claim(rec.clone()).await {
            if matches!(e, LedgerError::ApprovalSpent) {
                self.inc("spent");
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "approval_spent",
                    "approval already spent",
                ));
            }
            self.inc("error");
            return Err(ApiError::new(
                StatusCode::BAD_GATEWAY,
                "ledger_error",
                e.to_string(),
            ));
        }

        let sign_req = SignRequest {
            public_key: req.public_key.clone(),
            user: user.clone(),
            key_id: key_id.clone(),
            serial,
            valid_after: (now.timestamp() - SSH_BACKDATE_SECS).max(0),
            valid_before: expires_at.timestamp().max(0),
        };
        let certificate = if let Some(ref sock) = self.unix_signer {
            match sock.sign(&sign_req).await {
                Ok(cert) => cert,
                Err(e) => {
                    let _ = self.ledger.release(&claim_id).await;
                    self.inc("signer_error");
                    eprintln!("ssh signer socket error: {e}");
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_error",
                        "ssh signer request failed",
                    ));
                }
            }
        } else {
            let sign_url = format!("{}/sign", self.signer_url);
            let sign_resp: SignResponse = match self
                .signer_client
                .post(&sign_url)
                .timeout(Duration::from_secs(5))
                .json(&sign_req)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r.json().await.map_err(|e| {
                    self.inc("signer_error");
                    eprintln!("ssh signer decode error: {e}");
                    ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_decode",
                        "ssh signer returned an invalid response",
                    )
                })?,
                Ok(r) => {
                    let st = r.status();
                    let body = r.text().await.unwrap_or_default();
                    let _ = self.ledger.release(&claim_id).await;
                    self.inc("signer_error");
                    eprintln!("ssh signer rejected ({st}): {body}");
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_rejected",
                        format!("ssh signer rejected request ({st})"),
                    ));
                }
                Err(e) => {
                    let _ = self.ledger.release(&claim_id).await;
                    self.inc("signer_error");
                    eprintln!("ssh signer unreachable: {e}");
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_unreachable",
                        "ssh signer is unreachable",
                    ));
                }
            };
            sign_resp.certificate
        };

        let grant = SshGrant {
            id: claim_id.clone(),
            pod_uid: caller.uid.clone(),
            pod: caller.pod.clone(),
            thread: caller.thread.clone(),
            session: caller.session.clone(),
            user,
            uid,
            nodes: nodes.clone(),
            key_id,
            serial,
            issued_at: now,
            expires_at,
            total_minutes: mins,
            cancelled: false,
        };
        if let Ok(mut map) = self.grants.lock() {
            map.insert(caller.uid.clone(), grant.clone());
        }
        if let Some(ref tee) = self.shadow {
            tee.send(ShadowPayload {
                path: "/ssh/lease".into(),
                pod: caller.pod.clone(),
                pod_uid: caller.uid.clone(),
                thread: caller.thread.clone(),
                session: caller.session.clone(),
                status: 200,
                result: "ok".into(),
                nodes,
            });
        }
        self.inc("ok");
        Ok(SshLeaseResponse {
            grant,
            certificate,
            ca_public_key: String::new(),
        })
    }

    /// Extends an active SSH lease up to `SSH_EXTEND_CAP_MINUTES` (240m) using a verified owner
    /// `approval_id`.
    pub async fn extend(
        &self,
        caller: &PodCaller,
        public_key: &str,
        add_minutes: u64,
        approval_id: &str,
        now: DateTime<Utc>,
    ) -> Result<SshLeaseResponse, ApiError> {
        let approval_id = approval_id.trim();
        if approval_id.is_empty() {
            self.inc("bad_request");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "approvalId is required",
            ));
        }
        let existing = {
            let map = self.grants.lock().map_err(|_| {
                ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "lock", "lock poisoned")
            })?;
            map.get(&caller.uid).cloned()
        };
        let Some(prev) = existing.filter(|g| !g.cancelled && g.expires_at > now) else {
            self.inc("no_grant");
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "no_active_grant",
                "no active SSH grant to renew",
            ));
        };
        let mins = if add_minutes == 0 {
            SSH_DEFAULT_MINUTES
        } else {
            add_minutes.min(SSH_MAX_MINUTES)
        };
        if prev.total_minutes + mins > SSH_EXTEND_CAP_MINUTES as u64 {
            self.inc("cap_exceeded");
            return Err(ApiError::new(
                StatusCode::FORBIDDEN,
                "extend_cap",
                format!("total SSH duration exceeds {SSH_EXTEND_CAP_MINUTES}m cap"),
            ));
        }
        let mut req = SshLeaseRequest {
            public_key: public_key.to_string(),
            nodes: prev.nodes.clone(),
            minutes: mins,
            reason: "extend".into(),
            request_id: String::new(),
            approval_id: approval_id.to_string(),
        };
        let mut resp = self.lease(caller, &req, now).await?;
        resp.grant.total_minutes = prev.total_minutes + mins;
        req.minutes = resp.grant.total_minutes;
        if let Ok(mut map) = self.grants.lock() {
            map.insert(caller.uid.clone(), resp.grant.clone());
        }
        Ok(resp)
    }

    /// Alias for [`Self::extend`].
    pub async fn renew(
        &self,
        caller: &PodCaller,
        public_key: &str,
        add_minutes: u64,
        approval_id: &str,
        now: DateTime<Utc>,
    ) -> Result<SshLeaseResponse, ApiError> {
        self.extend(caller, public_key, add_minutes, approval_id, now)
            .await
    }

    /// Re-attaches an active unexpired thread SSH authorization to a restarted pod (new UID,
    /// new public key) with the same target nodes and the original `expires_at` (never extending).
    #[allow(clippy::too_many_arguments)]
    pub async fn reattach(
        &self,
        caller: &PodCaller,
        public_key: &str,
        nodes: &[String],
        expires_at: DateTime<Utc>,
        total_minutes: u64,
        approval_id: &str,
        now: DateTime<Utc>,
    ) -> Result<SshLeaseResponse, ApiError> {
        if public_key.trim().is_empty() {
            self.inc("bad_request");
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "bad_request",
                "publicKey is required",
            ));
        }
        if expires_at <= now {
            self.inc("expired");
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "no_active_grant",
                "SSH grant has expired",
            ));
        }
        let (clean_nodes, _) =
            validate_ssh_nodes(self.external_nodes.as_ref(), nodes, SSH_DEFAULT_MINUTES)?;
        let user = if clean_nodes.len() == 1
            && let Some(ext) = self.external_nodes.get(clean_nodes[0].as_str())
        {
            ext.login_user
        } else {
            ssh_user_for(&caller.uid)
        };
        let uid = ssh_uid_for(&caller.uid);
        let serial = self
            .serial
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let key_id = ssh_key_id(
            &user,
            &caller.thread,
            &caller.pod,
            &caller.session,
            approval_id,
            expires_at.timestamp(),
            &clean_nodes,
        );
        let sign_req = SignRequest {
            public_key: public_key.to_string(),
            user: user.clone(),
            key_id: key_id.clone(),
            serial,
            valid_after: (now.timestamp() - SSH_BACKDATE_SECS).max(0),
            valid_before: expires_at.timestamp().max(0),
        };
        let certificate = if let Some(ref sock) = self.unix_signer {
            sock.sign(&sign_req).await.map_err(|e| {
                self.inc("signer_error");
                eprintln!("ssh signer socket error: {e}");
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    "signer_error",
                    "ssh signer request failed",
                )
            })?
        } else {
            let sign_url = format!("{}/sign", self.signer_url);
            let sign_resp: SignResponse = match self
                .signer_client
                .post(&sign_url)
                .timeout(Duration::from_secs(5))
                .json(&sign_req)
                .send()
                .await
            {
                Ok(r) if r.status().is_success() => r.json().await.map_err(|e| {
                    self.inc("signer_error");
                    eprintln!("ssh signer decode error: {e}");
                    ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_decode",
                        "ssh signer returned an invalid response",
                    )
                })?,
                Ok(r) => {
                    let st = r.status();
                    let body = r.text().await.unwrap_or_default();
                    self.inc("signer_error");
                    eprintln!("ssh signer rejected ({st}): {body}");
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_rejected",
                        format!("ssh signer rejected request ({st})"),
                    ));
                }
                Err(e) => {
                    self.inc("signer_error");
                    eprintln!("ssh signer unreachable: {e}");
                    return Err(ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        "signer_unreachable",
                        "ssh signer is unreachable",
                    ));
                }
            };
            sign_resp.certificate
        };

        let grant = SshGrant {
            id: format!("ssh:{}:{serial}", caller.uid),
            pod_uid: caller.uid.clone(),
            pod: caller.pod.clone(),
            thread: caller.thread.clone(),
            session: caller.session.clone(),
            user,
            uid,
            nodes: clean_nodes,
            key_id,
            serial,
            issued_at: now,
            expires_at,
            total_minutes,
            cancelled: false,
        };
        if let Ok(mut map) = self.grants.lock() {
            map.insert(caller.uid.clone(), grant.clone());
        }
        self.inc("reattached");
        Ok(SshLeaseResponse {
            grant,
            certificate,
            ca_public_key: String::new(),
        })
    }

    /// Revokes an active SSH grant for `pod_uid`.
    pub fn cancel(&self, pod_uid: &str) -> bool {
        if let Ok(mut map) = self.grants.lock()
            && let Some(g) = map.get_mut(pod_uid)
        {
            g.cancelled = true;
            self.inc("cancelled");
            return true;
        }
        false
    }

    /// Revokes a single `node` from an active SSH grant for `pod_uid`.
    ///
    /// If the grant covers other nodes, only `node` is removed; if `node` was the
    /// last node in the grant, the grant is marked cancelled. Grants that do not
    /// contain `node` are left untouched.
    pub fn cancel_node(&self, pod_uid: &str, node: &str) -> bool {
        if let Ok(mut map) = self.grants.lock()
            && let Some(g) = map.get_mut(pod_uid)
            && !g.cancelled
            && g.nodes.iter().any(|n| n == node)
        {
            g.nodes.retain(|n| n != node);
            if g.nodes.is_empty() {
                g.cancelled = true;
            }
            self.inc("cancelled");
            return true;
        }
        false
    }

    /// Revokes all active in-memory SSH grants belonging to `thread` (including grants held by
    /// deleted/restarted pods of the same thread).
    pub fn cancel_for_thread(&self, thread: &str) -> bool {
        let trimmed = thread.trim();
        if trimmed.is_empty() {
            return false;
        }
        let mut any = false;
        if let Ok(mut map) = self.grants.lock() {
            for g in map.values_mut() {
                if !g.cancelled && g.thread == trimmed {
                    g.cancelled = true;
                    any = true;
                }
            }
        }
        if any {
            self.inc("cancelled");
        }
        any
    }

    /// Revokes a single `node` from active in-memory SSH grants belonging to `thread`.
    ///
    /// Leaves grants that do not contain `node` untouched.
    pub fn cancel_node_for_thread(&self, thread: &str, node: &str) -> bool {
        let trimmed = thread.trim();
        if trimmed.is_empty() {
            return false;
        }
        let mut any = false;
        if let Ok(mut map) = self.grants.lock() {
            for g in map.values_mut() {
                if !g.cancelled && g.thread == trimmed && g.nodes.iter().any(|n| n == node) {
                    g.nodes.retain(|n| n != node);
                    if g.nodes.is_empty() {
                        g.cancelled = true;
                    }
                    any = true;
                }
            }
        }
        if any {
            self.inc("cancelled");
        }
        any
    }

    pub fn write_metrics(&self, out: &mut String) {
        let active = self.active_grants(Utc::now()).len();
        out.push_str("# HELP agent_resource_ssh_active_grants Currently active SSH leases.\n");
        out.push_str("# TYPE agent_resource_ssh_active_grants gauge\n");
        out.push_str(&format!("agent_resource_ssh_active_grants {active}\n"));
        out.push_str("# HELP agent_resource_ssh_requests_total SSH broker requests.\n");
        out.push_str("# TYPE agent_resource_ssh_requests_total counter\n");
        if let Ok(map) = self.counts.lock() {
            let mut keys: Vec<_> = map.keys().cloned().collect();
            keys.sort();
            for k in keys {
                out.push_str(&format!(
                    "agent_resource_ssh_requests_total{{result=\"{k}\"}} {}\n",
                    map[&k]
                ));
            }
        }
        if let Some(ref tee) = self.shadow {
            tee.write_metrics(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::ExternalNode;

    #[test]
    fn deterministic_user_uid_and_key_id() {
        let u1 = ssh_user_for("pod-uid-abc");
        let u2 = ssh_user_for("pod-uid-abc");
        assert_eq!(u1, u2);
        assert!(u1.starts_with("agent-"));
        assert_eq!(u1.len(), 16);

        let uid = ssh_uid_for("pod-uid-abc");
        assert!((SSH_UID_BASE..SSH_UID_BASE + SSH_UID_SPAN).contains(&uid));

        let kid = ssh_key_id(
            &u1,
            "t-1",
            "pod-1",
            "s-1",
            "a-1",
            1_700_000_000,
            &["node-b".into(), "node-a".into()],
        );
        assert!(kid.starts_with("v1,u=agent-"));
        assert!(kid.ends_with(",n=node-a+node-b"));
    }

    #[tokio::test]
    async fn lease_rejects_empty_approval_id_and_blocks_replay() {
        use crate::ledger::MemLedger;
        use axum::routing::post;
        use axum::{Json, Router};
        use tokio::net::TcpListener;

        let app = Router::new().route(
            "/sign",
            post(|| async {
                Json(SignResponse {
                    ok: true,
                    certificate: "ssh-ed25519-cert-v01@openssh.com AAAATEST".into(),
                    error: String::new(),
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ledger = Arc::new(MemLedger::default());
        let broker = SshBroker::new(
            format!("http://{addr}"),
            reqwest::Client::new(),
            ledger,
            None,
            None,
        );
        let caller = PodCaller {
            pod: "agent-1".into(),
            uid: "pod-uid-1".into(),
            session: "sess-1".into(),
            node: "node-a".into(),
            thread: "thread-1".into(),
            machine: "node-a".into(),
        };
        let now = Utc::now();

        // Empty and whitespace-only approval_id must be rejected.
        for bad_id in ["", "   \t\n "] {
            let req = SshLeaseRequest {
                public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host".into(),
                nodes: vec!["node-a".into()],
                minutes: 15,
                reason: "inspect host".into(),
                request_id: "req-12345678".into(),
                approval_id: bad_id.into(),
            };
            let err = broker.lease(&caller, &req, now).await.unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
            assert_eq!(err.code, "bad_request");
        }

        // First lease with a valid approval_id succeeds.
        let req = SshLeaseRequest {
            public_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest test@host".into(),
            nodes: vec!["node-a".into()],
            minutes: 15,
            reason: "inspect host".into(),
            request_id: "req-12345678".into(),
            approval_id: "appr-ssh-1".into(),
        };
        let resp = broker.lease(&caller, &req, now).await.unwrap();
        assert_eq!(resp.grant.id, "ssh:appr-ssh-1");
        assert!(resp.grant.user.starts_with("agent-"));
        assert_eq!(resp.grant.user.len(), 16);

        // Reusing the same approval_id must fail with approval_spent.
        let err = broker.lease(&caller, &req, now).await.unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert_eq!(err.code, "approval_spent");
    }

    #[test]
    fn validate_alone_node_policy() {
        let policy = StaticExternalNodePolicy::empty().with_node(
            "ext-ops",
            ExternalNode {
                principal: "ext-ops".into(),
                login_user: "opsuser".into(),
                alone: true,
                max_minutes: 15,
            },
        );
        assert!(validate_ssh_nodes(&policy, &["ext-ops".into(), "node-a".into()], 15).is_err());
        let (nodes, mins) = validate_ssh_nodes(&policy, &["ext-ops".into()], 60).unwrap();
        assert_eq!(nodes, vec!["ext-ops"]);
        assert_eq!(mins, 15);
    }
}

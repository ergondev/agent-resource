use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use hyper::Method;
use regex::Regex;
use serde::{Deserialize, Serialize};
use ssh_key::certificate::{Builder as CertBuilder, CertType};
use ssh_key::{Algorithm, PrivateKey, PublicKey};

use crate::unix_http::{UnixHttpClient, check_signer_dir};

pub const SSH_EXTEND_CAP_MINUTES: i64 = 240;
pub const SSH_BACKDATE_SECS: i64 = 60;
pub const SIGNER_MAX_TTL_SECS: i64 = SSH_EXTEND_CAP_MINUTES * 60 + 120;
pub const SIGNER_MAX_BODY: usize = 64 << 10;
const MAX_CA_KEY_BYTES: u64 = 64 << 10;

static SIGNER_USER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^agent-[0-9a-f]{10}$").expect("valid user regex"));
static SIGNER_KEY_ID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v1,u=([a-z_][a-z0-9_-]{0,31}),t=[A-Za-z0-9._:+-]{1,128},p=[A-Za-z0-9._:+-]{1,128},s=[A-Za-z0-9._:+-]{1,128},a=[A-Za-z0-9._:+-]{1,128},e=([0-9]{9,12}),n=([a-z0-9+-]{1,80})$")
        .expect("valid key id regex")
});

/// External SSH target metadata for non-cluster nodes that do not use `agent-<10hex>` userdb.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalNode {
    pub principal: String,
    pub login_user: String,
    #[serde(default)]
    pub alone: bool,
    #[serde(default)]
    pub max_minutes: i64,
}

/// Pluggable policy describing external SSH targets (hosts that use dedicated login users,
/// scoped certificate principals, single-node restrictions, or shorter TTL caps).
pub trait ExternalNodePolicy: Send + Sync {
    /// Returns external node metadata for `node`, if `node` is an external target.
    fn get(&self, node: &str) -> Option<ExternalNode>;

    /// Returns true if `user` is a configured external login user on any target.
    fn is_external_login_user(&self, user: &str) -> bool;

    /// Returns true if external login user `user` is permitted for the exact `nodes` list.
    fn validate_user_for_nodes(&self, user: &str, nodes: &[String]) -> bool;
}

/// Static map-backed `ExternalNodePolicy` (empty by default).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StaticExternalNodePolicy {
    #[serde(default)]
    pub nodes: HashMap<String, ExternalNode>,
}

impl StaticExternalNodePolicy {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn from_nodes(nodes: HashMap<String, ExternalNode>) -> Self {
        Self { nodes }
    }

    pub fn with_node(mut self, name: impl Into<String>, node: ExternalNode) -> Self {
        self.nodes.insert(name.into(), node);
        self
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::empty());
        }
        let nodes: HashMap<String, ExternalNode> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid external node policy JSON: {e}"))?;
        Ok(Self { nodes })
    }
}

impl ExternalNodePolicy for StaticExternalNodePolicy {
    fn get(&self, node: &str) -> Option<ExternalNode> {
        self.nodes.get(node).cloned()
    }

    fn is_external_login_user(&self, user: &str) -> bool {
        self.nodes.values().any(|n| n.login_user == user)
    }

    fn validate_user_for_nodes(&self, user: &str, nodes: &[String]) -> bool {
        matches!(nodes, [only] if self.nodes.get(only).is_some_and(|n| n.login_user == user))
    }
}

/// Login user on the given SSH target node.
pub fn ssh_login_user(policy: &dyn ExternalNodePolicy, node: &str, agent_user: &str) -> String {
    policy
        .get(node)
        .map(|e| e.login_user)
        .unwrap_or_else(|| agent_user.to_string())
}

/// SSH certificate principals for a user and node list: the agent user (when `agent-<10 hex>`)
/// plus any external node principals (deduplicated). External login usernames that differ from
/// the configured `principal` are never emitted as certificate principals.
pub fn ssh_principals(
    policy: &dyn ExternalNodePolicy,
    user: &str,
    nodes: &[String],
) -> Vec<String> {
    let mut out = Vec::new();
    if SIGNER_USER_RE.is_match(user) {
        out.push(user.to_string());
    }
    for n in nodes {
        if let Some(e) = policy.get(n.as_str())
            && !out.iter().any(|p| p == &e.principal)
        {
            out.push(e.principal);
        }
    }
    out
}

/// Request sent to the SSH certificate signer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignRequest {
    #[serde(rename = "publicKey")]
    pub public_key: String,
    pub user: String,
    #[serde(rename = "keyId")]
    pub key_id: String,
    pub serial: u64,
    #[serde(rename = "validAfter")]
    pub valid_after: i64,
    #[serde(rename = "validBefore")]
    pub valid_before: i64,
}

impl SignRequest {
    pub fn validate(
        &self,
        now: DateTime<Utc>,
        allowed_nodes: Option<&HashSet<String>>,
        max_minutes: i64,
        external_nodes: &dyn ExternalNodePolicy,
    ) -> Result<(PublicKey, Vec<String>), String> {
        let is_agent_user = SIGNER_USER_RE.is_match(&self.user);
        let is_ext_user = !is_agent_user && external_nodes.is_external_login_user(&self.user);
        if !is_agent_user && !is_ext_user {
            return Err(format!("invalid user {:?}", self.user));
        }
        let caps = SIGNER_KEY_ID_RE
            .captures(&self.key_id)
            .ok_or_else(|| format!("invalid keyId {:?}", self.key_id))?;
        if caps[1] != self.user {
            return Err("keyId user mismatch".to_string());
        }
        let key_expiry: i64 = caps[2]
            .parse()
            .map_err(|_| "invalid keyId expiry".to_string())?;
        if key_expiry != self.valid_before {
            return Err("keyId expiry mismatch".to_string());
        }
        let nodes: Vec<String> = caps[3]
            .split('+')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if nodes.is_empty() {
            return Err("keyId has no nodes".to_string());
        }
        if is_ext_user && !external_nodes.validate_user_for_nodes(&self.user, &nodes) {
            return Err(format!(
                "user {:?} is not allowed for nodes {:?}",
                self.user, nodes
            ));
        }
        let mut cap_mins = if max_minutes > 0 {
            max_minutes.min(SSH_EXTEND_CAP_MINUTES)
        } else {
            SSH_EXTEND_CAP_MINUTES
        };
        for n in &nodes {
            if let Some(allowed) = allowed_nodes
                && !allowed.is_empty()
                && !allowed.contains(n)
            {
                return Err(format!("node {n:?} is not allowed"));
            }
            if let Some(e) = external_nodes.get(n.as_str()) {
                if e.alone && nodes.len() > 1 {
                    return Err(format!("node {n} must be requested alone"));
                }
                if e.max_minutes > 0 && e.max_minutes < cap_mins {
                    cap_mins = e.max_minutes;
                }
            }
        }
        if self.valid_after <= 0 || self.valid_before <= self.valid_after {
            return Err("invalid validity window".to_string());
        }
        let now_unix = now.timestamp();
        let max_ttl = cap_mins * 60 + SSH_BACKDATE_SECS + 60;
        if self.valid_before - self.valid_after > max_ttl {
            return Err(format!(
                "requested TTL {}s exceeds maximum {}s",
                self.valid_before - self.valid_after,
                max_ttl
            ));
        }
        if self.valid_after > now_unix + 120 || self.valid_before < now_unix {
            return Err("validity window out of range".to_string());
        }
        let pub_key = PublicKey::from_openssh(self.public_key.trim())
            .map_err(|e| format!("invalid public key: {e}"))?;
        if pub_key.algorithm() != Algorithm::Ed25519 {
            return Err(format!(
                "public key must be ssh-ed25519, got {}",
                pub_key.algorithm()
            ));
        }
        Ok((pub_key, nodes))
    }
}

/// Abstract SSH user certificate signer.
#[async_trait]
pub trait CertSigner: Send + Sync {
    async fn sign(&self, req: &SignRequest) -> Result<String, String>;
    async fn healthy(&self) -> Result<(), String>;
}

/// In-process Ed25519 OpenSSH user certificate signer (also backs the signer container's HTTP server).
#[derive(Clone)]
pub struct LocalSigner {
    ca: Arc<PrivateKey>,
    nodes: Option<HashSet<String>>,
    max_minutes: i64,
    external_nodes: Arc<dyn ExternalNodePolicy>,
    now: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>,
}

impl LocalSigner {
    pub fn new(ca: PrivateKey) -> Result<Self, String> {
        if ca.algorithm() != Algorithm::Ed25519 {
            return Err(format!(
                "SSH CA key must be ed25519, got {}",
                ca.algorithm()
            ));
        }
        Ok(Self {
            ca: Arc::new(ca),
            nodes: None,
            max_minutes: SSH_EXTEND_CAP_MINUTES,
            external_nodes: Arc::new(StaticExternalNodePolicy::empty()),
            now: Arc::new(Utc::now),
        })
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let meta =
            fs::metadata(path).map_err(|e| format!("stat SSH CA {}: {e}", path.display()))?;
        if meta.len() > MAX_CA_KEY_BYTES {
            return Err(format!(
                "SSH CA {} exceeds maximum size ({} bytes)",
                path.display(),
                MAX_CA_KEY_BYTES
            ));
        }
        let raw =
            fs::read_to_string(path).map_err(|e| format!("read SSH CA {}: {e}", path.display()))?;
        let ca = PrivateKey::from_openssh(raw.trim())
            .map_err(|e| format!("parse SSH CA {}: {e}", path.display()))?;
        Self::new(ca)
    }

    pub fn with_nodes(mut self, nodes: HashSet<String>) -> Self {
        self.nodes = Some(nodes);
        self
    }

    pub fn with_max_minutes(mut self, max_minutes: i64) -> Self {
        self.max_minutes = max_minutes;
        self
    }

    pub fn with_external_nodes(mut self, policy: Arc<dyn ExternalNodePolicy>) -> Self {
        self.external_nodes = policy;
        self
    }

    pub fn with_clock<F>(mut self, now: F) -> Self
    where
        F: Fn() -> DateTime<Utc> + Send + Sync + 'static,
    {
        self.now = Arc::new(now);
        self
    }

    pub fn sign_sync(&self, req: &SignRequest) -> Result<String, String> {
        let now = (self.now)();
        let (pub_key, nodes) = req.validate(
            now,
            self.nodes.as_ref(),
            self.max_minutes,
            self.external_nodes.as_ref(),
        )?;

        let mut builder = CertBuilder::new_with_random_nonce(
            &mut rand::thread_rng(),
            pub_key,
            req.valid_after as u64,
            req.valid_before as u64,
        )
        .map_err(|e| format!("cert builder init: {e}"))?;
        builder
            .serial(req.serial)
            .map_err(|e| format!("cert serial: {e}"))?;
        builder
            .key_id(&req.key_id)
            .map_err(|e| format!("cert key_id: {e}"))?;
        builder
            .cert_type(CertType::User)
            .map_err(|e| format!("cert type: {e}"))?;
        for principal in ssh_principals(self.external_nodes.as_ref(), &req.user, &nodes) {
            builder
                .valid_principal(principal)
                .map_err(|e| format!("cert principal: {e}"))?;
        }
        builder
            .extension("permit-pty", "")
            .map_err(|e| format!("cert extension: {e}"))?;
        let cert = builder
            .sign(&*self.ca)
            .map_err(|e| format!("sign ssh cert: {e}"))?;
        cert.to_openssh()
            .map(|s| format!("{s}\n"))
            .map_err(|e| format!("encode ssh cert: {e}"))
    }

    /// Builds the Axum router serving `/healthz` and `/sign`.
    pub fn router(self) -> Router {
        Router::new()
            .route("/healthz", get(handle_signer_healthz))
            .route("/sign", post(handle_signer_sign))
            .with_state(Arc::new(self))
    }
}

#[async_trait]
impl CertSigner for LocalSigner {
    async fn sign(&self, req: &SignRequest) -> Result<String, String> {
        self.sign_sync(req)
    }

    async fn healthy(&self) -> Result<(), String> {
        Ok(())
    }
}

async fn handle_signer_healthz() -> Response {
    (StatusCode::OK, "ok\n").into_response()
}

#[derive(Serialize, Deserialize)]
pub struct SignResponse {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub certificate: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

async fn handle_signer_sign(
    State(signer): State<Arc<LocalSigner>>,
    body: axum::body::Bytes,
) -> Response {
    if body.len() > SIGNER_MAX_BODY {
        return (
            StatusCode::BAD_REQUEST,
            Json(SignResponse {
                ok: false,
                certificate: String::new(),
                error: "request body too large".to_string(),
            }),
        )
            .into_response();
    }
    let req: SignRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(SignResponse {
                    ok: false,
                    certificate: String::new(),
                    error: format!("invalid JSON: {e}"),
                }),
            )
                .into_response();
        }
    };
    match signer.sign_sync(&req) {
        Ok(cert) => (
            StatusCode::OK,
            Json(SignResponse {
                ok: true,
                certificate: cert,
                error: String::new(),
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(SignResponse {
                ok: false,
                certificate: String::new(),
                error: e,
            }),
        )
            .into_response(),
    }
}

/// Broker-side client talking to the signer container over a unix socket with `SO_PEERCRED` check.
#[derive(Debug, Clone)]
pub struct SocketSigner {
    pub path: PathBuf,
    pub peer_uid: Option<u32>,
    client: UnixHttpClient,
    dir: PathBuf,
    check_dir: bool,
}

impl SocketSigner {
    pub fn new(path: impl Into<PathBuf>, peer_uid: Option<u32>, check_dir: bool) -> Self {
        let path = path.into();
        let dir = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
        let mut client = UnixHttpClient::new(&path, "signer")
            .with_timeout(Duration::from_secs(10))
            .with_max_response_bytes(1 << 20);
        if let Some(uid) = peer_uid {
            client = client.with_peer_uid(uid, "signer");
        }
        Self {
            path,
            peer_uid,
            client,
            dir,
            check_dir,
        }
    }

    pub fn from_socket_and_uid(socket: &str, uid_str: &str) -> Result<Option<Self>, String> {
        if socket.trim().is_empty() {
            return Ok(None);
        }
        let peer_uid = if uid_str.trim().is_empty() {
            None
        } else {
            let uid: u32 = uid_str
                .trim()
                .parse()
                .map_err(|e| format!("invalid peer uid {uid_str:?}: {e}"))?;
            Some(uid)
        };
        Ok(Some(Self::new(socket.trim(), peer_uid, true)))
    }

    pub fn from_env() -> Result<Option<Self>, String> {
        let path = std::env::var("POD_SSH_SIGNER_SOCKET")
            .or_else(|_| std::env::var("SSH_SIGNER_SOCKET"))
            .unwrap_or_default();
        let uid_str = std::env::var("POD_SSH_SIGNER_UID")
            .or_else(|_| std::env::var("SSH_SIGNER_UID"))
            .unwrap_or_default();
        Self::from_socket_and_uid(&path, &uid_str)
    }

    pub fn unix_client(&self) -> &UnixHttpClient {
        &self.client
    }
}

#[async_trait]
impl CertSigner for SocketSigner {
    async fn sign(&self, req: &SignRequest) -> Result<String, String> {
        if self.check_dir {
            check_signer_dir(&self.dir)?;
        }
        let body = serde_json::to_vec(req).map_err(|e| format!("encode sign request: {e}"))?;
        let (status, resp_bytes) = self
            .client
            .request(Method::POST, "/sign", Some(body), Some("application/json"))
            .await
            .map_err(|e| format!("signer call failed: {e}"))?;
        #[derive(Deserialize)]
        struct Wire {
            ok: bool,
            #[serde(default)]
            certificate: String,
            #[serde(default)]
            error: String,
        }
        let wire: Wire =
            serde_json::from_slice(&resp_bytes).map_err(|e| format!("signer response: {e}"))?;
        if status != 200 || !wire.ok {
            let msg = if wire.error.is_empty() {
                format!("signer status {status}")
            } else {
                wire.error
            };
            return Err(msg);
        }
        Ok(wire.certificate)
    }

    async fn healthy(&self) -> Result<(), String> {
        if self.check_dir {
            check_signer_dir(&self.dir)?;
        }
        let (status, _) = self
            .client
            .request(Method::GET, "/healthz", None, None)
            .await
            .map_err(|e| format!("signer healthz failed: {e}"))?;
        if status != 200 {
            return Err(format!("signer healthz status {status}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix_http::{bind_unix_socket, serve_unix_router};
    use ssh_key::Certificate;

    fn test_ed25519_key() -> PrivateKey {
        PrivateKey::random(&mut rand::thread_rng(), Algorithm::Ed25519).unwrap()
    }

    fn sample_external_policy() -> Arc<StaticExternalNodePolicy> {
        Arc::new(
            StaticExternalNodePolicy::empty()
                .with_node(
                    "ext-agent",
                    ExternalNode {
                        principal: "extagent".into(),
                        login_user: "extagent".into(),
                        alone: false,
                        max_minutes: 0,
                    },
                )
                .with_node(
                    "ext-ops",
                    ExternalNode {
                        principal: "ext-ops".into(),
                        login_user: "opsuser".into(),
                        alone: true,
                        max_minutes: 15,
                    },
                )
                .with_node(
                    "ext-win",
                    ExternalNode {
                        principal: "winrunner".into(),
                        login_user: "winrunner".into(),
                        alone: false,
                        max_minutes: 0,
                    },
                ),
        )
    }

    #[test]
    fn principals_and_login_user_for_cluster_and_external_nodes() {
        let policy = sample_external_policy();
        assert_eq!(
            ssh_login_user(policy.as_ref(), "node-a", "agent-0123456789"),
            "agent-0123456789"
        );
        assert_eq!(
            ssh_principals(policy.as_ref(), "agent-0123456789", &["node-a".into()]),
            vec!["agent-0123456789"]
        );
        assert_eq!(
            ssh_login_user(policy.as_ref(), "ext-agent", "agent-0123456789"),
            "extagent"
        );
        assert_eq!(
            ssh_principals(policy.as_ref(), "agent-0123456789", &["ext-agent".into()]),
            vec!["agent-0123456789", "extagent"]
        );
        assert_eq!(
            ssh_login_user(policy.as_ref(), "ext-ops", "agent-0123456789"),
            "opsuser"
        );
        assert_eq!(
            ssh_principals(policy.as_ref(), "agent-0123456789", &["ext-ops".into()]),
            vec!["agent-0123456789", "ext-ops"]
        );
        assert_eq!(
            ssh_login_user(policy.as_ref(), "ext-win", "agent-0123456789"),
            "winrunner"
        );
    }

    #[test]
    fn local_signer_issues_valid_ed25519_user_cert_with_permit_pty() {
        let ca = test_ed25519_key();
        let user = test_ed25519_key();
        let now = Utc::now();
        let exp = now.timestamp() + 600;
        let signer = LocalSigner::new(ca.clone())
            .unwrap()
            .with_clock(move || now);
        let key_id = format!("v1,u=agent-0123456789,t=t1,p=p1,s=s1,a=a1,e={exp},n=node-a");
        let req = SignRequest {
            public_key: user.public_key().to_openssh().unwrap(),
            user: "agent-0123456789".to_string(),
            key_id: key_id.clone(),
            serial: 42,
            valid_after: now.timestamp() - 60,
            valid_before: exp,
        };
        let cert_str = signer.sign_sync(&req).unwrap();
        let cert = Certificate::from_openssh(cert_str.trim()).unwrap();
        assert_eq!(cert.cert_type(), CertType::User);
        assert_eq!(cert.key_id(), key_id);
        assert_eq!(cert.serial(), 42);
        assert_eq!(cert.valid_principals(), &["agent-0123456789".to_string()]);
        assert!(cert.extensions().get("permit-pty").is_some());
        assert_eq!(cert.signature_key(), ca.public_key().key_data());
    }

    #[test]
    fn local_signer_rejects_excessive_ttl_and_bad_user() {
        let ca = test_ed25519_key();
        let user = test_ed25519_key();
        let now = Utc::now();
        let signer = LocalSigner::new(ca).unwrap().with_clock(move || now);
        let bad_exp = now.timestamp() + SIGNER_MAX_TTL_SECS + 600;
        let bad_ttl = SignRequest {
            public_key: user.public_key().to_openssh().unwrap(),
            user: "agent-0123456789".to_string(),
            key_id: format!("v1,u=agent-0123456789,t=t1,p=p1,s=s1,a=a1,e={bad_exp},n=node-a"),
            serial: 1,
            valid_after: now.timestamp(),
            valid_before: bad_exp,
        };
        assert!(signer.sign_sync(&bad_ttl).is_err());

        let exp = now.timestamp() + 60;
        let bad_user = SignRequest {
            public_key: user.public_key().to_openssh().unwrap(),
            user: "root".to_string(),
            key_id: format!("v1,u=root,t=t1,p=p1,s=s1,a=a1,e={exp},n=node-a"),
            serial: 2,
            valid_after: now.timestamp(),
            valid_before: exp,
        };
        assert!(signer.sign_sync(&bad_user).is_err());
    }

    #[tokio::test]
    async fn socket_signer_roundtrip_over_unix_socket() {
        let ca = test_ed25519_key();
        let user = test_ed25519_key();
        let now = Utc::now();
        let exp = now.timestamp() + 300;
        let signer = LocalSigner::new(ca)
            .unwrap()
            .with_external_nodes(sample_external_policy())
            .with_clock(move || now);

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("signer").join("ssh-signer.sock");
        let listener = bind_unix_socket(&sock).unwrap();
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_unix_router(listener, signer.router(), rx));

        let uid = unsafe { libc::geteuid() };
        let client = SocketSigner::new(&sock, Some(uid), true);
        client.healthy().await.unwrap();
        let req = SignRequest {
            public_key: user.public_key().to_openssh().unwrap(),
            user: "agent-0123456789".to_string(),
            key_id: format!("v1,u=agent-0123456789,t=t1,p=p1,s=s1,a=a1,e={exp},n=ext-agent"),
            serial: 7,
            valid_after: now.timestamp() - 10,
            valid_before: exp,
        };
        let cert_str = client.sign(&req).await.unwrap();
        let cert = Certificate::from_openssh(cert_str.trim()).unwrap();
        assert_eq!(
            cert.valid_principals(),
            &["agent-0123456789".to_string(), "extagent".to_string()]
        );

        let _ = tx.send(true);
        let _ = srv.await;
    }

    #[test]
    fn local_signer_accepts_configured_external_users_with_scoped_principals() {
        let ca = test_ed25519_key();
        let user = test_ed25519_key();
        let now = Utc::now();
        let exp = now.timestamp() + 600;
        let signer = LocalSigner::new(ca)
            .unwrap()
            .with_external_nodes(sample_external_policy())
            .with_clock(move || now);

        // ext-ops: login user opsuser, certificate principal strictly ext-ops (never opsuser).
        let ops_req = SignRequest {
            public_key: user.public_key().to_openssh().unwrap(),
            user: "opsuser".to_string(),
            key_id: format!("v1,u=opsuser,t=t1,p=p1,s=s1,a=a1,e={exp},n=ext-ops"),
            serial: 10,
            valid_after: now.timestamp() - 60,
            valid_before: exp,
        };
        let ops_cert_str = signer.sign_sync(&ops_req).unwrap();
        let ops_cert = Certificate::from_openssh(ops_cert_str.trim()).unwrap();
        assert_eq!(ops_cert.valid_principals(), &["ext-ops".to_string()]);

        // ext-agent: login user extagent, certificate principal strictly extagent (deduplicated).
        let agent_req = SignRequest {
            public_key: user.public_key().to_openssh().unwrap(),
            user: "extagent".to_string(),
            key_id: format!("v1,u=extagent,t=t1,p=p1,s=s1,a=a1,e={exp},n=ext-agent"),
            serial: 11,
            valid_after: now.timestamp() - 60,
            valid_before: exp,
        };
        let agent_cert_str = signer.sign_sync(&agent_req).unwrap();
        let agent_cert = Certificate::from_openssh(agent_cert_str.trim()).unwrap();
        assert_eq!(agent_cert.valid_principals(), &["extagent".to_string()]);
    }

    #[test]
    fn local_signer_rejects_mismatched_external_users_and_arbitrary_users() {
        let ca = test_ed25519_key();
        let user = test_ed25519_key();
        let now = Utc::now();
        let exp = now.timestamp() + 600;
        let signer = LocalSigner::new(ca)
            .unwrap()
            .with_external_nodes(sample_external_policy())
            .with_clock(move || now);
        let pub_key = user.public_key().to_openssh().unwrap();

        let rejected = [
            // Arbitrary / privileged users
            ("root", "ext-ops"),
            ("admin", "ext-agent"),
            ("ubuntu", "node-a"),
            ("agent-1234", "node-a"),
            // External users bound to the wrong node or combined with another node
            ("opsuser", "node-a"),
            ("opsuser", "ext-agent"),
            ("opsuser", "ext-ops+node-a"),
            ("extagent", "node-a"),
            ("extagent", "ext-ops"),
            ("extagent", "ext-agent+node-a"),
        ];
        for (u, nodes) in rejected {
            let req = SignRequest {
                public_key: pub_key.clone(),
                user: u.to_string(),
                key_id: format!("v1,u={u},t=t1,p=p1,s=s1,a=a1,e={exp},n={nodes}"),
                serial: 20,
                valid_after: now.timestamp() - 60,
                valid_before: exp,
            };
            assert!(
                signer.sign_sync(&req).is_err(),
                "expected rejection for user={u} nodes={nodes}"
            );
        }

        // ext-ops 15-minute TTL cap still enforced for opsuser
        let over_cap = now.timestamp() + 20 * 60;
        let req = SignRequest {
            public_key: pub_key,
            user: "opsuser".to_string(),
            key_id: format!("v1,u=opsuser,t=t1,p=p1,s=s1,a=a1,e={over_cap},n=ext-ops"),
            serial: 21,
            valid_after: now.timestamp(),
            valid_before: over_cap,
        };
        assert!(signer.sign_sync(&req).is_err());
    }
}

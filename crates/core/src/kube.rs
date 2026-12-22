use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::text::clip_n;

#[derive(Debug, Error)]
pub enum KubeError {
    #[error("KUBERNETES_SERVICE_HOST is not set (not in a cluster)")]
    NotInCluster,
    #[error("kubernetes API {status}: {body}")]
    Status { status: u16, body: String },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Config(String),
}

impl KubeError {
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Status { status, .. } => Some(*status),
            _ => None,
        }
    }

    pub fn is_status(&self, code: u16) -> bool {
        self.status_code() == Some(code)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodTokenIdentity {
    pub username: String,
    pub name: String,
    pub uid: String,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[error("{message}")]
pub struct PodAuthError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
}

impl PodAuthError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }
}

/// Small Kubernetes HTTP API client: one bearer token file (re-read at every
/// call, as the kubelet rotates it) and one CA.
#[derive(Clone)]
pub struct KubeApi {
    base: String,
    token_file: PathBuf,
    ca_pem: Option<Vec<u8>>,
    client: reqwest::Client,
}

impl KubeApi {
    /// Builds the client from the pod's own ServiceAccount.
    pub fn in_cluster() -> Result<Self, KubeError> {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").unwrap_or_default();
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_default();
        if host.is_empty() || port.is_empty() {
            return Err(KubeError::NotInCluster);
        }
        let dir = Path::new("/var/run/secrets/kubernetes.io/serviceaccount");
        let ca = fs::read(dir.join("ca.crt"))?;
        let cert = reqwest::Certificate::from_pem(&ca)
            .map_err(|e| KubeError::Config(format!("ca.crt has no certificate: {e}")))?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(cert)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let base = if host.contains(':') {
            format!("https://[{host}]:{port}")
        } else {
            format!("https://{host}:{port}")
        };
        Ok(Self {
            base,
            token_file: dir.join("token"),
            ca_pem: Some(ca),
            client,
        })
    }

    /// Constructs a `KubeApi` against an arbitrary base URL and token file (for tests).
    pub fn new(
        base: impl Into<String>,
        token_file: impl Into<PathBuf>,
        client: reqwest::Client,
    ) -> Self {
        Self {
            base: base.into().trim_end_matches('/').to_string(),
            token_file: token_file.into(),
            ca_pem: None,
            client,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    pub fn ca_pem(&self) -> Option<&[u8]> {
        self.ca_pem.as_deref()
    }

    pub fn read_token(&self) -> Result<String, KubeError> {
        Ok(fs::read_to_string(&self.token_file)?.trim().to_string())
    }

    pub async fn do_json<B: Serialize + ?Sized, R: DeserializeOwned>(
        &self,
        method: reqwest::Method,
        path: &str,
        content_type: Option<&str>,
        body: Option<&B>,
        timeout: Option<Duration>,
    ) -> Result<R, KubeError> {
        let tok = fs::read_to_string(&self.token_file)?;
        let url = format!("{}{}", self.base, path);
        let mut req = self
            .client
            .request(method, &url)
            .header(AUTHORIZATION, format!("Bearer {}", tok.trim()))
            .header(ACCEPT, "application/json");
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        if let Some(b) = body {
            let raw = serde_json::to_vec(b)?;
            if let Some(ct) = content_type {
                req = req.header(CONTENT_TYPE, ct);
            }
            req = req.body(raw);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await?;
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            return Err(KubeError::Status {
                status,
                body: clip_n(&text, 200),
            });
        }
        let parsed = serde_json::from_slice(&bytes)?;
        Ok(parsed)
    }

    /// Sends a Kubernetes API request and discards any 2xx response body.
    pub async fn do_empty<B: Serialize + ?Sized>(
        &self,
        method: reqwest::Method,
        path: &str,
        content_type: Option<&str>,
        body: Option<&B>,
        timeout: Option<Duration>,
    ) -> Result<(), KubeError> {
        let tok = fs::read_to_string(&self.token_file)?;
        let url = format!("{}{}", self.base, path);
        let mut req = self
            .client
            .request(method, &url)
            .header(AUTHORIZATION, format!("Bearer {}", tok.trim()))
            .header(ACCEPT, "application/json");
        if let Some(t) = timeout {
            req = req.timeout(t);
        }
        if let Some(b) = body {
            let raw = serde_json::to_vec(b)?;
            if let Some(ct) = content_type {
                req = req.header(CONTENT_TYPE, ct);
            }
            req = req.body(raw);
        }
        let resp = req.send().await?;
        let status = resp.status().as_u16();
        let bytes = resp.bytes().await?;
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&bytes);
            return Err(KubeError::Status {
                status,
                body: clip_n(&text, 200),
            });
        }
        Ok(())
    }

    /// Verifies a projected ServiceAccount token via `TokenReview`.
    pub async fn review_pod_token(
        &self,
        token: &str,
        audiences: &[&str],
    ) -> Result<PodTokenIdentity, PodAuthError> {
        if token.is_empty() {
            return Err(PodAuthError::new(
                401,
                "no_token",
                "send the pod token as Authorization: Bearer",
            ));
        }
        #[derive(Serialize)]
        struct TokenReviewReq<'a> {
            #[serde(rename = "apiVersion")]
            api_version: &'static str,
            kind: &'static str,
            spec: TokenReviewSpec<'a>,
        }
        #[derive(Serialize)]
        struct TokenReviewSpec<'a> {
            token: &'a str,
            audiences: &'a [&'a str],
        }
        #[derive(Deserialize)]
        struct TokenReviewResp {
            #[serde(default)]
            status: TokenReviewStatus,
        }
        #[derive(Default, Deserialize)]
        struct TokenReviewStatus {
            #[serde(default)]
            authenticated: bool,
            #[serde(default)]
            error: String,
            #[serde(default)]
            audiences: Vec<String>,
            #[serde(default)]
            user: TokenReviewUser,
        }
        #[derive(Default, Deserialize)]
        struct TokenReviewUser {
            #[serde(default)]
            username: String,
            #[serde(default)]
            extra: HashMap<String, Vec<String>>,
        }

        let body = TokenReviewReq {
            api_version: "authentication.k8s.io/v1",
            kind: "TokenReview",
            spec: TokenReviewSpec { token, audiences },
        };
        let tr: TokenReviewResp = self
            .do_json(
                reqwest::Method::POST,
                "/apis/authentication.k8s.io/v1/tokenreviews",
                Some("application/json"),
                Some(&body),
                Some(Duration::from_secs(3)),
            )
            .await
            .map_err(|e| {
                PodAuthError::new(
                    502,
                    "token_review_failed",
                    format!("cannot check the token: {e}"),
                )
            })?;

        let st = tr.status;
        if !st.authenticated || !st.error.is_empty() {
            return Err(PodAuthError::new(
                401,
                "bad_token",
                "the token is not valid",
            ));
        }
        let aud_ok = st
            .audiences
            .iter()
            .any(|a| audiences.iter().any(|want| a == want));
        if !aud_ok {
            let first = audiences.first().copied().unwrap_or("");
            return Err(PodAuthError::new(
                401,
                "bad_audience",
                format!("the token is not for {first}"),
            ));
        }
        let one = |key: &str| -> String {
            st.user
                .extra
                .get(key)
                .filter(|v| v.len() == 1)
                .map(|v| v[0].clone())
                .unwrap_or_default()
        };
        Ok(PodTokenIdentity {
            username: st.user.username,
            name: one("authentication.kubernetes.io/pod-name"),
            uid: one("authentication.kubernetes.io/pod-uid"),
        })
    }
}

/// Extracts the bearer token from an `Authorization` header value.
pub fn extract_bearer(header_value: Option<&str>) -> Option<&str> {
    let raw = header_value?;
    let tok = raw.strip_prefix("Bearer ")?;
    if tok.is_empty() { None } else { Some(tok) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::post;
    use axum::{Json, Router};
    use serde_json::json;
    use tempfile::tempdir;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn review_pod_token_happy_and_error_paths() {
        let app = Router::new().route(
            "/apis/authentication.k8s.io/v1/tokenreviews",
            post(|Json(body): Json<serde_json::Value>| async move {
                let tok = body["spec"]["token"].as_str().unwrap_or("");
                match tok {
                    "good-tok" => Json(json!({
                        "status": {
                            "authenticated": true,
                            "audiences": ["approval-reader"],
                            "user": {
                                "username": "system:serviceaccount:default:broker",
                                "extra": {
                                    "authentication.kubernetes.io/pod-name": ["broker-0"],
                                    "authentication.kubernetes.io/pod-uid": ["uid-123"]
                                }
                            }
                        }
                    })),
                    "wrong-aud" => Json(json!({
                        "status": {
                            "authenticated": true,
                            "audiences": ["other"],
                            "user": { "username": "system:serviceaccount:default:broker" }
                        }
                    })),
                    _ => Json(json!({
                        "status": { "authenticated": false, "error": "invalid" }
                    })),
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = tempdir().unwrap();
        let tok_file = dir.path().join("token");
        fs::write(&tok_file, "sa-token\n").unwrap();
        let api = KubeApi::new(format!("http://{addr}"), &tok_file, reqwest::Client::new());

        let id = api
            .review_pod_token("good-tok", &["approval-reader"])
            .await
            .unwrap();
        assert_eq!(id.username, "system:serviceaccount:default:broker");
        assert_eq!(id.name, "broker-0");
        assert_eq!(id.uid, "uid-123");

        let err = api
            .review_pod_token("wrong-aud", &["approval-reader"])
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);
        assert_eq!(err.code, "bad_audience");

        let err = api
            .review_pod_token("bad", &["approval-reader"])
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);
        assert_eq!(err.code, "bad_token");

        let err = api
            .review_pod_token("", &["approval-reader"])
            .await
            .unwrap_err();
        assert_eq!(err.status, 401);
        assert_eq!(err.code, "no_token");
    }
}

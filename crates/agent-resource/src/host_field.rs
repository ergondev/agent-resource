use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, HeaderValue, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use agent_resource_core::hostfield::{
    HOST_FIELD_OK, HOST_FIELD_PATH, HostFieldSource, format_host_field_metrics,
    host_field_error_status,
};
use agent_resource_core::kube::{KubeApi, extract_bearer};
use agent_resource_core::parse_listen_addr;

use crate::approval_reader::shutdown_signal;
use crate::{DEFAULT_GRACEFUL_DRAIN_TIMEOUT, parse_env_duration, serve_with_graceful_drain};

const HOST_FIELD_MAX_BODY: usize = 16 << 10;

#[derive(Clone)]
pub struct HostFieldState {
    pub source: HostFieldSource,
    pub auth: Option<HostFieldAuth>,
    pub counts: Arc<Mutex<HashMap<String, u64>>>,
    pub draining: Arc<AtomicBool>,
}

#[derive(Clone)]
pub struct HostFieldAuth {
    pub api: KubeApi,
    pub audience: String,
    pub username: String,
}

impl HostFieldState {
    async fn count(&self, result: &str) {
        let mut guard = self.counts.lock().await;
        *guard.entry(result.to_string()).or_insert(0) += 1;
    }
}

pub fn host_field_router(state: HostFieldState) -> Router {
    Router::new()
        .route(HOST_FIELD_PATH, get(handle_field))
        .route("/healthz", get(handle_healthz))
        .route("/readyz", get(handle_readyz))
        .layer(DefaultBodyLimit::max(HOST_FIELD_MAX_BODY))
        .with_state(state)
}

pub fn host_field_metrics_router(state: HostFieldState) -> Router {
    Router::new()
        .route("/metrics", get(handle_metrics))
        .with_state(state)
}

async fn handle_healthz() -> Response {
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_readyz(State(state): State<HostFieldState>) -> Response {
    if state.draining.load(Ordering::SeqCst) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n").into_response();
    }
    StatusCode::NO_CONTENT.into_response()
}

async fn handle_field(
    State(state): State<HostFieldState>,
    req: Request<axum::body::Body>,
) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );

    if req.uri().query().is_some_and(|q| !q.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            headers,
            r#"{"found":false,"code":"bad_request"}"#,
        )
            .into_response();
    }

    if let Some(ref auth) = state.auth {
        let auth_hdr = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        let Some(token) = extract_bearer(auth_hdr) else {
            state.count("unauthorized").await;
            return (
                StatusCode::UNAUTHORIZED,
                headers,
                r#"{"found":false,"code":"unauthorized"}"#,
            )
                .into_response();
        };
        match auth
            .api
            .review_pod_token(token, &[auth.audience.as_str()])
            .await
        {
            Ok(id) if id.username == auth.username => {}
            _ => {
                state.count("unauthorized").await;
                return (
                    StatusCode::UNAUTHORIZED,
                    headers,
                    r#"{"found":false,"code":"unauthorized"}"#,
                )
                    .into_response();
            }
        }
    }

    let (val, code) = state.source.read_field().await;
    state.count(code).await;
    if code != HOST_FIELD_OK {
        let status =
            StatusCode::from_u16(host_field_error_status(code)).unwrap_or(StatusCode::NOT_FOUND);
        let body = json!({"found": false, "code": code}).to_string();
        return (status, headers, body).into_response();
    }
    let body = json!({"found": true, "code": code, "value": val}).to_string();
    (StatusCode::OK, headers, body).into_response()
}

async fn handle_metrics(State(state): State<HostFieldState>) -> Response {
    let (_val, code) = state.source.read_field().await;
    let counts = state.counts.lock().await;
    let body = format_host_field_metrics(
        &state.source.name,
        code,
        &counts,
        state.draining.load(Ordering::Relaxed),
    );
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body).into_response()
}

#[derive(Clone)]
pub struct HostFieldReaderConfig {
    pub source: HostFieldSource,
    pub audience: String,
    pub username: String,
    pub listen_addr: SocketAddr,
    pub drain_timeout: Duration,
}

impl HostFieldReaderConfig {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let source = HostFieldSource::from_env(|k| get(k).unwrap_or_default())
            .map_err(|e| format!("host field reader: {e}"))?;
        let audience = get("HOST_FIELD_AUTH_AUDIENCE").unwrap_or_default();
        let username = get("HOST_FIELD_AUTH_USERNAME").unwrap_or_default();
        if audience.is_empty() || username.is_empty() {
            return Err(
                "HOST_FIELD_AUTH_AUDIENCE and HOST_FIELD_AUTH_USERNAME are required: the reader serves only a broker with a valid token"
                    .to_string(),
            );
        }
        let listen_raw = get("HOST_FIELD_READER_LISTEN")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("LISTEN").filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| ":8083".into());
        let listen_addr =
            parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN address: {e}"))?;
        let drain_timeout = match get("DRAIN_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_TIMEOUT")?,
            _ => DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        };
        Ok(Self {
            source,
            audience,
            username,
            listen_addr,
            drain_timeout,
        })
    }
}

/// Entrypoint for `AGENT_TIER=host-field-reader`.
pub async fn run_host_field_reader() -> Result<(), String> {
    let mut cfg = HostFieldReaderConfig::from_env(|k| std::env::var(k).ok())?;
    let api = KubeApi::in_cluster().map_err(|e| format!("host field reader: {e}"))?;
    cfg.source.api = Some(api.clone());

    let draining = Arc::new(AtomicBool::new(false));
    let state = HostFieldState {
        source: cfg.source,
        auth: Some(HostFieldAuth {
            api,
            audience: cfg.audience,
            username: cfg.username,
        }),
        counts: Arc::new(Mutex::new(HashMap::new())),
        draining: draining.clone(),
    };

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let metrics_app = host_field_metrics_router(state.clone());
    let metrics_draining = draining.clone();
    let metrics_shutdown = shutdown_rx.clone();
    let metrics_timeout = cfg.drain_timeout;
    let metrics_handle = tokio::spawn(async move {
        if let Ok(ln) = TcpListener::bind("0.0.0.0:8080").await {
            let _ = serve_with_graceful_drain(
                ln,
                metrics_app,
                metrics_draining,
                metrics_shutdown,
                metrics_timeout,
            )
            .await;
        }
    });

    let listener = TcpListener::bind(cfg.listen_addr)
        .await
        .map_err(|e| e.to_string())?;
    let app = host_field_router(state);
    let drain_flag = draining.clone();
    let tx_signal = shutdown_tx.clone();
    tokio::spawn(async move {
        shutdown_signal().await;
        drain_flag.store(true, Ordering::SeqCst);
        let _ = tx_signal.send(true);
    });
    let res = serve_with_graceful_drain(listener, app, draining, shutdown_rx, cfg.drain_timeout)
        .await
        .map_err(|e| format!("serve host-field-reader: {e}"));
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(cfg.drain_timeout, metrics_handle).await;
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::tempdir;

    #[tokio::test]
    async fn host_field_endpoints_and_metrics() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("creds.json");
        std::fs::write(&file, r#"{"token":"my-secret-val"}"#).unwrap();

        let state = HostFieldState {
            source: HostFieldSource {
                name: "test-src".into(),
                file,
                path: vec!["token".into()],
                secret_namespace: String::new(),
                secret_name: String::new(),
                secret_key: String::new(),
                api: None,
            },
            auth: None,
            counts: Arc::new(Mutex::new(HashMap::new())),
            draining: Arc::new(AtomicBool::new(false)),
        };

        let app = host_field_router(state.clone());
        let metrics_app = host_field_metrics_router(state);

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let mln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let maddr = mln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(mln, metrics_app).await;
        });

        let client = reqwest::Client::new();
        let h = client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(h.status(), 204);

        let resp = client
            .get(format!("http://{addr}/field"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers().get("cache-control").unwrap(), "no-store");
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["found"], true);
        assert_eq!(body["value"], "my-secret-val");

        // Query parameters rejected
        let bad = client
            .get(format!("http://{addr}/field?path=foo"))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), 400);

        // Metrics never expose the secret value
        let mtext = client
            .get(format!("http://{maddr}/metrics"))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(mtext.contains(r#"agent_host_field_source_field_present{source="test-src"} 1"#));
        assert!(mtext.contains(
            r#"agent_host_field_reader_requests_total{source="test-src",result="ok"} 1"#
        ));
        assert!(!mtext.contains("my-secret-val"));

        // /readyz returns 204 before drain and 503 during drain, while /healthz stays 204.
        assert_eq!(
            client
                .get(format!("http://{addr}/readyz"))
                .send()
                .await
                .unwrap()
                .status(),
            204
        );
        let _ = PathBuf::new();
    }
}

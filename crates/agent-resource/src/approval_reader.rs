use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Extension, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use chrono::DateTime;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use hyper_util::service::TowerToHyperService;
use serde::Serialize;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt;

use agent_resource_core::kube::{KubeApi, extract_bearer};
use agent_resource_core::parse_listen_addr;
use agent_resource_core::t3state::{
    T3State, approval_answers_for_session, approval_answers_for_thread, write_approval_metrics,
};
use agent_resource_core::tls::{
    build_client_tls, build_reader_http_client, build_server_tls, cert_matches_dns_san,
};

use crate::{
    DEFAULT_GRACEFUL_DRAIN_TIMEOUT, parse_env_duration, serve_with_graceful_drain,
    validate_http_url,
};

pub const READER_TLS_DIR: &str = "/etc/approval-reader-tls";
const MAX_UPSTREAM_RESPONSE: usize = 1 << 20;
const MAX_THREAD_ID_LEN: usize = 256;

#[derive(Clone, Default)]
pub struct PeerCertDer(pub Option<Vec<u8>>);

#[derive(Clone)]
pub struct ApprovalMetrics {
    counts: Arc<Mutex<HashMap<String, u64>>>,
}

impl Default for ApprovalMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalMetrics {
    pub fn new() -> Self {
        Self {
            counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub async fn record(&self, result: &str) {
        let mut guard = self.counts.lock().await;
        *guard.entry(result.to_string()).or_insert(0) += 1;
    }

    pub async fn render(&self, draining: bool) -> String {
        let guard = self.counts.lock().await;
        let mut out = String::new();
        write_approval_metrics(&mut out);
        out.push_str("# HELP agent_approval_reader_requests_total Requests to this approval reader since start, by result.\n");
        out.push_str("# TYPE agent_approval_reader_requests_total counter\n");
        for res in ["ok", "error", "unauthorized"] {
            let count = guard.get(res).copied().unwrap_or(0);
            out.push_str(&format!(
                "agent_approval_reader_requests_total{{result={res:?}}} {count}\n"
            ));
        }
        let up = i32::from(!draining);
        out.push_str("# HELP agent_approval_reader_up 1 while this approval reader serves (0 while it drains).\n");
        out.push_str("# TYPE agent_approval_reader_up gauge\n");
        out.push_str(&format!("agent_approval_reader_up {up}\n"));
        out
    }
}

#[derive(Clone)]
pub struct ApprovalDbState {
    pub db: Arc<T3State>,
    pub environment_file: Option<PathBuf>,
    pub draining: Arc<AtomicBool>,
}

#[derive(Serialize)]
struct AnswerWire {
    id: String,
    question: String,
    label: String,
    at: String,
    #[serde(rename = "byAgent")]
    by_agent: bool,
}

#[derive(Serialize)]
struct HeadWire {
    sequence: i64,
    at: String,
}

#[derive(Serialize)]
struct ApprovalsResponse {
    found: bool,
    answers: Vec<AnswerWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    head: Option<HeadWire>,
}

#[derive(Serialize)]
struct ParentResponse {
    found: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    parent: String,
}

#[derive(Serialize)]
struct RootResponse {
    found: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    root: String,
    #[serde(rename = "rootTitle", skip_serializing_if = "String::is_empty")]
    root_title: String,
}

/// Builds the core SQLite-backed approval reader router (`/healthz`, `/approvals`, `/parent`,
/// `/root`, `/v1/delegate-evidence`, `/v1/t3-exec-decision`).
pub fn approval_db_router(state: ApprovalDbState) -> Router {
    approval_db_router_with_extensions(state, None)
}

/// Builds the SQLite-backed approval reader router and optionally merges downstream extension
/// routes (for example, deployment-specific evidence endpoints) behind the same mTLS/token guard.
pub fn approval_db_router_with_extensions(
    state: ApprovalDbState,
    extra_routes: Option<Router>,
) -> Router {
    let base = Router::new()
        .route("/healthz", get(handle_db_healthz))
        .route("/readyz", get(handle_db_healthz))
        .route("/approvals", get(handle_approvals))
        .route("/parent", get(handle_parent))
        .route("/root", get(handle_root))
        .route(
            agent_resource_broker::delegation_evidence::DELEGATION_EVIDENCE_PATH,
            post(handle_delegate_evidence),
        )
        .route("/v1/t3-exec-decision", post(handle_t3_exec_decision))
        .layer(DefaultBodyLimit::max(MAX_UPSTREAM_RESPONSE))
        .with_state(state);
    match extra_routes {
        Some(extra) => base.merge(extra),
        None => base,
    }
}

async fn handle_t3_exec_decision(
    State(state): State<ApprovalDbState>,
    axum::Json(req): axum::Json<agent_resource_broker::exec::T3ExecDecisionRequest>,
) -> Response {
    let db_path = state.db.path().to_path_buf();
    let res = tokio::task::spawn_blocking(move || {
        agent_resource_broker::exec::read_t3_exec_decisions(&db_path, &req.thread_id, &req.since)
    })
    .await;
    match res {
        Ok(Ok(ev)) => (StatusCode::OK, axum::Json(ev)).into_response(),
        Ok(Err(e)) => e.into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()).into_response(),
    }
}

async fn handle_delegate_evidence(
    State(state): State<ApprovalDbState>,
    body: axum::body::Bytes,
) -> Response {
    let Some(ref env_file) = state.environment_file else {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "ok": false,
                "error": "delegation evidence is not enabled on this reader"
            })),
        )
            .into_response();
    };
    let req = match agent_resource_broker::delegation_evidence::parse_evidence_request(&body) {
        Ok(r) => r,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                axum::Json(serde_json::json!({"ok": false, "error": e})),
            )
                .into_response();
        }
    };
    let env_file = env_file.clone();
    let db_path = state.db.path().to_path_buf();
    let res = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let env_id = agent_resource_broker::delegation_evidence::read_environment_id(&env_file)?;
        agent_resource_broker::delegation_evidence::query_delegation_evidence(
            &db_path, &env_id, &req,
        )
    })
    .await;
    match res {
        Ok(Ok(ev)) => (StatusCode::OK, axum::Json(ev)).into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({"ok": false, "error": e})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({"ok": false, "error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn handle_db_healthz(State(state): State<ApprovalDbState>) -> Response {
    if state.draining.load(Ordering::Relaxed) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n").into_response();
    }
    let db = state.db.clone();
    let check_delegation = state.environment_file.is_some();
    let env_file = state.environment_file.clone();

    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        db.check_schema(check_delegation)
            .map_err(|e| e.to_string())?;
        if let Some(ref f) = env_file {
            let raw = std::fs::read_to_string(f).map_err(|e| e.to_string())?;
            if raw.trim().is_empty() {
                return Err("delegation environment unavailable".into());
            }
        }
        Ok(())
    })
    .await;

    match res {
        Ok(Ok(())) => StatusCode::NO_CONTENT.into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            "approval source unavailable\n",
        )
            .into_response(),
    }
}

async fn handle_approvals(
    State(state): State<ApprovalDbState>,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    if params.len() != 2 && params.len() != 3 {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    }
    let mut thread = None;
    let mut since_raw = None;
    let mut session = None;
    for (k, v) in params {
        match k.as_str() {
            "thread" if thread.is_none() => thread = Some(v),
            "since" if since_raw.is_none() => since_raw = Some(v),
            "session" if session.is_none() => session = Some(v),
            _ => return (StatusCode::BAD_REQUEST, "invalid request\n").into_response(),
        }
    }
    let (Some(thread), Some(since_raw)) = (thread, since_raw) else {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    };
    if thread.is_empty()
        || thread.len() > MAX_THREAD_ID_LEN
        || since_raw.len() > 64
        || session
            .as_deref()
            .is_some_and(|s| s.is_empty() || s.len() > MAX_THREAD_ID_LEN)
    {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    }
    let Ok(since) = DateTime::parse_from_rfc3339(&since_raw) else {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    };
    let since_utc = since.with_timezone(&chrono::Utc);

    let db = state.db.clone();
    let res = tokio::task::spawn_blocking(move || {
        let ev = db.thread_evidence(&thread, since_utc)?;
        let head = db.head().ok();
        Ok::<_, agent_resource_core::t3state::T3StateError>((ev, head))
    })
    .await;

    let (ev, head) = match res {
        Ok(Ok(pair)) => pair,
        _ => return (StatusCode::BAD_GATEWAY, "approval source unavailable\n").into_response(),
    };

    let filtered = match session.as_deref() {
        None | Some("*") => approval_answers_for_thread(ev.answers),
        Some(sess) => approval_answers_for_session(ev.answers, sess),
    };
    let answers = filtered
        .into_iter()
        .map(|a| AnswerWire {
            id: a.id,
            question: a.question,
            label: a.label,
            at: a.at.to_rfc3339(),
            by_agent: a.by_agent,
        })
        .collect();
    let head_wire = head.map(|h| HeadWire {
        sequence: h.sequence,
        at: h.at.to_rfc3339(),
    });

    axum::Json(ApprovalsResponse {
        found: ev.found,
        answers,
        head: head_wire,
    })
    .into_response()
}

async fn handle_parent(
    State(state): State<ApprovalDbState>,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    if params.len() != 1 || params[0].0 != "thread" {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    }
    let thread = params[0].1.clone();
    if thread.is_empty() || thread.len() > MAX_THREAD_ID_LEN {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    }
    let db = state.db.clone();
    let res = tokio::task::spawn_blocking(move || db.parent_of(&thread)).await;
    match res {
        Ok(Ok(p)) => axum::Json(ParentResponse {
            found: p.found,
            parent: p.parent,
        })
        .into_response(),
        _ => (StatusCode::BAD_GATEWAY, "approval source unavailable\n").into_response(),
    }
}

async fn handle_root(
    State(state): State<ApprovalDbState>,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    if params.len() != 1 || params[0].0 != "thread" {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    }
    let thread = params[0].1.clone();
    if thread.is_empty() || thread.len() > MAX_THREAD_ID_LEN {
        return (StatusCode::BAD_REQUEST, "invalid request\n").into_response();
    }
    let db = state.db.clone();
    let res = tokio::task::spawn_blocking(move || db.root_of(&thread)).await;
    match res {
        Ok(Ok(r)) => axum::Json(RootResponse {
            found: r.found,
            root: r.root,
            root_title: r.root_title,
        })
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("root resolution failed: {e}\n"),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "thread source unavailable\n",
        )
            .into_response(),
    }
}

#[derive(Clone)]
pub struct DbGuardState {
    pub inner: Router,
    pub peer_san: String,
    pub writer_ready_url: String,
    pub writer_client: reqwest::Client,
    pub draining: Arc<AtomicBool>,
}

/// Wraps the DB router with `/livez`, mTLS peer DNS SAN verification, and writer readiness check.
pub fn reader_db_router(state: DbGuardState) -> Router {
    Router::new()
        .fallback(any(handle_db_guarded))
        .with_state(state)
}

async fn handle_db_guarded(
    State(state): State<DbGuardState>,
    Extension(peer_cert): Extension<PeerCertDer>,
    req: Request<Body>,
) -> Response {
    if state.draining.load(Ordering::Relaxed) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n").into_response();
    }
    if req.method() == Method::GET && req.uri().path() == "/livez" {
        return StatusCode::NO_CONTENT.into_response();
    }
    let authorized = peer_cert
        .0
        .as_deref()
        .map(|der| {
            let cert = rustls::pki_types::CertificateDer::from(der);
            cert_matches_dns_san(Some(&[cert]), &state.peer_san)
        })
        .unwrap_or(false);
    if !authorized {
        return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
    }
    let writer_ok = match state
        .writer_client
        .get(&state.writer_ready_url)
        .send()
        .await
    {
        Ok(resp) => resp.status() == reqwest::StatusCode::OK,
        Err(_) => false,
    };
    if !writer_ok {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "approval writer unavailable\n",
        )
            .into_response();
    }
    state.inner.clone().oneshot(req).await.into_response()
}

/// Validates that `address` is an HTTPS origin without path/query/fragment/userinfo.
pub fn validate_upstream_origin(address: &str) -> Result<url::Url, String> {
    let base = url::Url::parse(address)
        .map_err(|_| "T3_APPROVAL_UPSTREAM must be an HTTPS service origin".to_string())?;
    if base.scheme() != "https"
        || base.host_str().unwrap_or("").is_empty()
        || !base.username().is_empty()
        || base.password().is_some()
        || (base.path() != "" && base.path() != "/")
        || base.query().is_some()
        || base.fragment().is_some()
    {
        return Err("T3_APPROVAL_UPSTREAM must be an HTTPS service origin".to_string());
    }
    Ok(base)
}

#[derive(Clone)]
pub struct UpstreamProxyState {
    pub base: url::Url,
    pub client: reqwest::Client,
    pub extra_post_paths: Vec<String>,
}

pub fn upstream_proxy_router(state: UpstreamProxyState) -> Router {
    Router::new()
        .fallback(any(handle_upstream_proxy))
        .layer(DefaultBodyLimit::max(MAX_UPSTREAM_RESPONSE))
        .with_state(state)
}

async fn handle_upstream_proxy(
    State(state): State<UpstreamProxyState>,
    req: Request<Body>,
) -> Response {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    let evidence_get = method == Method::GET
        && matches!(
            path.as_str(),
            "/healthz" | "/approvals" | "/parent" | "/root"
        );
    let evidence_post = method == Method::POST
        && (matches!(
            path.as_str(),
            "/v1/delegate-evidence" | "/v1/t3-exec-decision"
        ) || state.extra_post_paths.iter().any(|p| p == &path));
    if !evidence_get && !evidence_post {
        return (StatusCode::NOT_FOUND, "not found\n").into_response();
    }

    let mut target = state.base.clone();
    target.set_path(&path);
    target.set_query(req.uri().query());

    let resp = if evidence_post {
        let ct = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let req_bytes = match axum::body::to_bytes(req.into_body(), MAX_UPSTREAM_RESPONSE).await {
            Ok(b) => b,
            Err(_) => {
                return (StatusCode::BAD_REQUEST, "request body too large\n").into_response();
            }
        };
        match state
            .client
            .post(target)
            .header(reqwest::header::CONTENT_TYPE, ct)
            .body(req_bytes)
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "approval source unavailable\n",
                )
                    .into_response();
            }
        }
    } else {
        match state.client.get(target).send().await {
            Ok(r) => r,
            Err(_) => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "approval source unavailable\n",
                )
                    .into_response();
            }
        }
    };
    let status = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let body = match resp.bytes().await {
        Ok(b) if b.len() <= MAX_UPSTREAM_RESPONSE => b,
        _ => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "approval source unavailable\n",
            )
                .into_response();
        }
    };
    if status >= 500 || (300..400).contains(&status) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "approval source unavailable\n",
        )
            .into_response();
    }

    let mut headers = HeaderMap::new();
    if let Some(ct) = content_type
        && let Ok(val) = HeaderValue::from_str(&ct)
    {
        headers.insert(header::CONTENT_TYPE, val);
    }
    let axum_status = StatusCode::from_u16(status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
    (axum_status, headers, body).into_response()
}

#[derive(Clone)]
pub struct StandaloneAuthState {
    pub inner: Router,
    pub api: KubeApi,
    pub audience: String,
    pub username: String,
    pub metrics: ApprovalMetrics,
    pub draining: Arc<AtomicBool>,
    pub allow_livez: bool,
}

pub fn standalone_reader_router(state: StandaloneAuthState) -> Router {
    Router::new()
        .fallback(any(handle_standalone_auth))
        .with_state(state)
}

async fn handle_standalone_auth(
    State(state): State<StandaloneAuthState>,
    req: Request<Body>,
) -> Response {
    if state.draining.load(Ordering::Relaxed) {
        return (StatusCode::SERVICE_UNAVAILABLE, "draining\n").into_response();
    }
    if state.allow_livez && req.method() == Method::GET && req.uri().path() == "/livez" {
        return StatusCode::NO_CONTENT.into_response();
    }
    // `/healthz` and `/readyz` are open on the standalone reader for kubelet probes.
    if req.method() == Method::GET
        && (req.uri().path() == "/healthz" || req.uri().path() == "/readyz")
    {
        return state.inner.clone().oneshot(req).await.into_response();
    }

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some(token) = extract_bearer(auth_header) else {
        state.metrics.record("unauthorized").await;
        return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
    };
    match state
        .api
        .review_pod_token(token, &[state.audience.as_str()])
        .await
    {
        Ok(id) if id.username == state.username => {}
        _ => {
            state.metrics.record("unauthorized").await;
            return (StatusCode::UNAUTHORIZED, "unauthorized\n").into_response();
        }
    }

    let resp = state.inner.clone().oneshot(req).await.into_response();
    if resp.status().is_success() {
        state.metrics.record("ok").await;
    } else {
        state.metrics.record("error").await;
    }
    resp
}

pub fn reader_metrics_router(metrics: ApprovalMetrics, draining: Arc<AtomicBool>) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let metrics = metrics.clone();
            let draining = draining.clone();
            async move {
                let body = metrics.render(draining.load(Ordering::Relaxed)).await;
                ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], body)
            }
        }),
    )
}

/// Serves an axum `Router` over mTLS, attaching peer leaf cert DER as `PeerCertDer` extension,
/// and draining active connections up to [`DEFAULT_GRACEFUL_DRAIN_TIMEOUT`] on shutdown.
pub async fn serve_mtls(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    draining: Arc<AtomicBool>,
    shutdown: tokio::sync::oneshot::Receiver<()>,
) -> Result<(), String> {
    serve_mtls_with_drain_timeout(
        listener,
        acceptor,
        app,
        draining,
        shutdown,
        DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
    )
    .await
}

/// Serves an axum `Router` over mTLS, attaching peer leaf cert DER as `PeerCertDer` extension,
/// and draining active connections bounded by `drain_timeout` on shutdown.
pub async fn serve_mtls_with_drain_timeout(
    listener: TcpListener,
    acceptor: TlsAcceptor,
    app: Router,
    draining: Arc<AtomicBool>,
    mut shutdown: tokio::sync::oneshot::Receiver<()>,
    drain_timeout: Duration,
) -> Result<(), String> {
    let (conn_shutdown_tx, conn_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut connections: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = &mut shutdown => {
                draining.store(true, Ordering::SeqCst);
                let _ = conn_shutdown_tx.send(true);
                break;
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, _addr) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                let mut conn_shutdown = conn_shutdown_rx.clone();
                connections.spawn(async move {
                    let tls_stream = match acceptor.accept(stream).await {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    let peer_der = tls_stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .and_then(|certs| certs.first())
                        .map(|c| c.as_ref().to_vec());

                    let svc = tower::service_fn(move |mut req: Request<hyper::body::Incoming>| {
                        let app = app.clone();
                        let peer = PeerCertDer(peer_der.clone());
                        async move {
                            req.extensions_mut().insert(peer);
                            let req = req.map(Body::new);
                            Ok::<_, std::convert::Infallible>(app.oneshot(req).await.into_response())
                        }
                    });
                    let io = TokioIo::new(tls_stream);
                    let builder = HyperBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(io, TowerToHyperService::new(svc));
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = &mut conn => {}
                        _ = async { let _ = conn_shutdown.wait_for(|v| *v).await; } => {
                            conn.as_mut().graceful_shutdown();
                            let _ = conn.await;
                        }
                    }
                });
            }
        }
    }
    if !connections.is_empty() {
        let _ = tokio::time::timeout(drain_timeout, async {
            while connections.join_next().await.is_some() {}
        })
        .await;
        connections.abort_all();
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalReaderConfig {
    pub tier: String,
    pub listen_addr: SocketAddr,
    pub db_path: String,
    pub upstream: String,
    pub tls_dir: PathBuf,
    pub peer_san: String,
    pub writer_ready_url: String,
    pub auth_audience: String,
    pub auth_username: String,
    pub environment_file: Option<PathBuf>,
    pub drain_timeout: Duration,
}

impl ApprovalReaderConfig {
    pub fn from_env<F>(tier: &str, get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let db_path = get("T3_APPROVAL_DB").unwrap_or_default();
        let upstream = get("T3_APPROVAL_UPSTREAM").unwrap_or_default();
        let tls_dir = get("T3_APPROVAL_TLS_DIR")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| READER_TLS_DIR.into());
        let listen_raw = get("APPROVAL_READER_LISTEN")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("LISTEN").filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| ":8082".into());
        let listen_addr =
            parse_listen_addr(&listen_raw).map_err(|e| format!("invalid LISTEN address: {e}"))?;
        let peer_san = get("T3_APPROVAL_TLS_CLIENT").unwrap_or_default();
        let writer_ready_url = get("T3_APPROVAL_WRITER_READY").unwrap_or_default();
        let auth_audience = get("T3_APPROVAL_AUTH_AUDIENCE").unwrap_or_default();
        let auth_username = get("T3_APPROVAL_AUTH_USERNAME").unwrap_or_default();
        let environment_file = get("T3_APPROVAL_ENVIRONMENT_ID_FILE")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let drain_timeout = match get("DRAIN_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_TIMEOUT")?,
            _ => DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        };

        if !upstream.is_empty() {
            validate_http_url(&upstream, "T3_APPROVAL_UPSTREAM", true)?;
        }
        if !writer_ready_url.is_empty() {
            validate_http_url(&writer_ready_url, "T3_APPROVAL_WRITER_READY", true)?;
        }

        if tier == "approval-reader-db" {
            if db_path.is_empty()
                || peer_san.is_empty()
                || writer_ready_url.is_empty()
                || !upstream.is_empty()
            {
                return Err(
                    "the database reader requires a database, a TLS client identity and a writer readiness URL"
                        .to_string(),
                );
            }
        } else {
            if auth_audience.is_empty() || auth_username.is_empty() {
                return Err(
                    "T3_APPROVAL_AUTH_AUDIENCE and T3_APPROVAL_AUTH_USERNAME are required"
                        .to_string(),
                );
            }
            if db_path.is_empty() == upstream.is_empty() {
                return Err(
                    "set exactly one of T3_APPROVAL_DB and T3_APPROVAL_UPSTREAM".to_string()
                );
            }
        }

        Ok(Self {
            tier: tier.to_string(),
            listen_addr,
            db_path,
            upstream,
            tls_dir: PathBuf::from(tls_dir),
            peer_san,
            writer_ready_url,
            auth_audience,
            auth_username,
            environment_file,
            drain_timeout,
        })
    }
}

/// Entrypoint for `AGENT_TIER=approval-reader` and `AGENT_TIER=approval-reader-db`.
pub async fn run_approval_reader(tier: &str) -> Result<(), String> {
    run_approval_reader_with_extensions(tier, None, Vec::new()).await
}

/// Extensible entrypoint for `AGENT_TIER=approval-reader` and `AGENT_TIER=approval-reader-db`.
///
/// Downstream deployments can pass `extra_routes` (merged onto the SQLite DB router behind
/// the mTLS/TokenReview guard) and `extra_proxy_post_paths` (additional POST paths forwarded
/// when running in `T3_APPROVAL_UPSTREAM` proxy mode).
pub async fn run_approval_reader_with_extensions(
    tier: &str,
    extra_routes: Option<Router>,
    extra_proxy_post_paths: Vec<String>,
) -> Result<(), String> {
    let cfg = ApprovalReaderConfig::from_env(tier, |k| std::env::var(k).ok())?;
    let draining = Arc::new(AtomicBool::new(false));

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = shutdown_signal().await;
        let _ = tx.send(());
    });

    if cfg.tier == "approval-reader-db" {
        let server_tls = build_server_tls(&cfg.tls_dir).map_err(|e| e.to_string())?;
        let acceptor = TlsAcceptor::from(server_tls);
        let db_router = approval_db_router_with_extensions(
            ApprovalDbState {
                db: Arc::new(T3State::new(&cfg.db_path)),
                environment_file: cfg.environment_file,
                draining: draining.clone(),
            },
            extra_routes,
        );
        let writer_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(1))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string())?;
        let guarded = reader_db_router(DbGuardState {
            inner: db_router,
            peer_san: cfg.peer_san,
            writer_ready_url: cfg.writer_ready_url,
            writer_client,
            draining: draining.clone(),
        });
        let listener = TcpListener::bind(cfg.listen_addr)
            .await
            .map_err(|e| e.to_string())?;
        serve_mtls_with_drain_timeout(listener, acceptor, guarded, draining, rx, cfg.drain_timeout)
            .await
    } else {
        let api = KubeApi::in_cluster().map_err(|e| e.to_string())?;
        let metrics = ApprovalMetrics::new();

        let (inner, allow_livez) = if !cfg.upstream.is_empty() {
            let base = validate_upstream_origin(&cfg.upstream)?;
            let client_tls = build_client_tls(&cfg.tls_dir, true).map_err(|e| e.to_string())?;
            let client = build_reader_http_client(client_tls, Duration::from_secs(5), None)
                .map_err(|e| e.to_string())?;
            (
                upstream_proxy_router(UpstreamProxyState {
                    base,
                    client,
                    extra_post_paths: extra_proxy_post_paths,
                }),
                true,
            )
        } else {
            (
                approval_db_router_with_extensions(
                    ApprovalDbState {
                        db: Arc::new(T3State::new(&cfg.db_path)),
                        environment_file: cfg.environment_file,
                        draining: draining.clone(),
                    },
                    extra_routes,
                ),
                false,
            )
        };

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let metrics_router = reader_metrics_router(metrics.clone(), draining.clone());
        let metrics_draining = draining.clone();
        let metrics_shutdown = shutdown_rx.clone();
        let metrics_timeout = cfg.drain_timeout;
        let metrics_handle = tokio::spawn(async move {
            if let Ok(ln) = TcpListener::bind("0.0.0.0:8080").await {
                let _ = serve_with_graceful_drain(
                    ln,
                    metrics_router,
                    metrics_draining,
                    metrics_shutdown,
                    metrics_timeout,
                )
                .await;
            }
        });

        let app = standalone_reader_router(StandaloneAuthState {
            inner,
            api,
            audience: cfg.auth_audience,
            username: cfg.auth_username,
            metrics,
            draining: draining.clone(),
            allow_livez,
        });
        let listener = TcpListener::bind(cfg.listen_addr)
            .await
            .map_err(|e| e.to_string())?;
        let drain_flag = draining.clone();
        let tx_signal = shutdown_tx.clone();
        tokio::spawn(async move {
            let _ = rx.await;
            drain_flag.store(true, Ordering::SeqCst);
            let _ = tx_signal.send(true);
        });
        let res =
            serve_with_graceful_drain(listener, app, draining, shutdown_rx, cfg.drain_timeout)
                .await;
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(cfg.drain_timeout, metrics_handle).await;
        res
    }
}

pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, SanType};
    use rusqlite::Connection;
    use tempfile::tempdir;

    fn init_test_db(path: &std::path::Path) {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE orchestration_events (
                sequence INTEGER PRIMARY KEY,
                aggregate_kind TEXT,
                stream_id TEXT,
                stream_version INTEGER,
                event_type TEXT,
                command_id TEXT,
                occurred_at TEXT,
                payload_json TEXT
            );
            CREATE TABLE orchestration_v2_projection_runtime_requests (
                runtime_request_id TEXT,
                thread_id TEXT,
                kind TEXT,
                status TEXT,
                resolved_at TEXT,
                payload_json TEXT
            );
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                title TEXT,
                payload_json TEXT,
                archived_at TEXT,
                deleted_at TEXT
            );
            CREATE TABLE orchestration_v2_projection_subagents (
                thread_id TEXT,
                child_thread_id TEXT,
                origin TEXT
            );
            INSERT INTO orchestration_v2_projection_threads(thread_id, title, payload_json)
            VALUES ('root-1', 'Root Title', '{}');
            INSERT INTO orchestration_v2_projection_threads(thread_id, title, payload_json)
            VALUES ('thread:delegated-task:child-1', 'Child Title', '{"lineage":{"parentThreadId":"root-1"}}');
            INSERT INTO orchestration_v2_projection_subagents(thread_id, child_thread_id, origin)
            VALUES ('root-1', 'thread:delegated-task:child-1', 'app_owned');
            INSERT INTO orchestration_events(sequence, aggregate_kind, stream_id, stream_version, event_type, command_id, occurred_at, payload_json)
            VALUES (10, 'thread', 'root-1', 1, 'turn-item.updated', 'ui:cmd:1', '2026-12-19T12:00:00Z',
                '{"questionAnswer":{"requestId":"req-1","questionTextById":{"q1":"Raise memory for sess-1?"},"answers":{"q1":"Allow 16G"}}}');
            INSERT INTO orchestration_v2_projection_runtime_requests(runtime_request_id, thread_id, kind, status, resolved_at, payload_json)
            VALUES ('req-1', 'root-1', 'user_input', 'resolved', '2026-12-19T12:00:00.000Z', '{}');
            "#,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn db_router_serves_healthz_approvals_parent_and_root() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.sqlite");
        init_test_db(&db_path);

        let extra = Router::new().route("/v1/custom-check", get(|| async { StatusCode::OK }));
        let app = approval_db_router_with_extensions(
            ApprovalDbState {
                db: Arc::new(T3State::new(&db_path)),
                environment_file: None,
                draining: Arc::new(AtomicBool::new(false)),
            },
            Some(extra),
        );

        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let client = reqwest::Client::new();
        let health = client
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), 204);

        let custom = client
            .get(format!("http://{addr}/v1/custom-check"))
            .send()
            .await
            .unwrap();
        assert_eq!(custom.status(), 200);

        let approvals: serde_json::Value = client
            .get(format!(
                "http://{addr}/approvals?thread=root-1&since=2026-12-19T11:00:00Z&session=sess-1"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(approvals["found"], true);
        assert_eq!(approvals["answers"].as_array().unwrap().len(), 1);
        assert_eq!(approvals["answers"][0]["label"], "Allow 16G");
        assert_eq!(approvals["head"]["sequence"], 10);

        let thread_approvals: serde_json::Value = client
            .get(format!(
                "http://{addr}/approvals?thread=root-1&since=1970-01-01T00:00:00Z"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(thread_approvals["found"], true);
        assert_eq!(thread_approvals["answers"].as_array().unwrap().len(), 1);
        assert_eq!(thread_approvals["answers"][0]["label"], "Allow 16G");

        let parent: serde_json::Value = client
            .get(format!(
                "http://{addr}/parent?thread=thread:delegated-task:child-1"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(parent["found"], true);
        assert_eq!(parent["parent"], "root-1");

        let root: serde_json::Value = client
            .get(format!(
                "http://{addr}/root?thread=thread:delegated-task:child-1"
            ))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(root["found"], true);
        assert_eq!(root["root"], "root-1");
        assert_eq!(root["rootTitle"], "Root Title");
    }

    #[tokio::test]
    async fn mtls_db_reader_enforces_san_and_allows_livez() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("state.sqlite");
        init_test_db(&db_path);

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let srv_key = KeyPair::generate().unwrap();
        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params
            .subject_alt_names
            .push(SanType::IpAddress("127.0.0.1".parse().unwrap()));
        let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

        let cli_key = KeyPair::generate().unwrap();
        let cli_params =
            CertificateParams::new(vec!["reader-peer.agent-workloads.svc".to_string()]).unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &ca_cert, &ca_key).unwrap();

        let srv_dir = dir.path().join("srv-tls");
        let cli_dir = dir.path().join("cli-tls");
        std::fs::create_dir_all(&srv_dir).unwrap();
        std::fs::create_dir_all(&cli_dir).unwrap();
        std::fs::write(srv_dir.join("ca.crt"), ca_cert.pem()).unwrap();
        std::fs::write(srv_dir.join("tls.crt"), srv_cert.pem()).unwrap();
        std::fs::write(srv_dir.join("tls.key"), srv_key.serialize_pem()).unwrap();
        std::fs::write(cli_dir.join("ca.crt"), ca_cert.pem()).unwrap();
        std::fs::write(cli_dir.join("tls.crt"), cli_cert.pem()).unwrap();
        std::fs::write(cli_dir.join("tls.key"), cli_key.serialize_pem()).unwrap();

        let writer_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let writer_addr = writer_ln.local_addr().unwrap();
        tokio::spawn(async move {
            let app = Router::new().route("/ready", get(|| async { StatusCode::OK }));
            let _ = axum::serve(writer_ln, app).await;
        });

        let draining = Arc::new(AtomicBool::new(false));
        let inner = approval_db_router(ApprovalDbState {
            db: Arc::new(T3State::new(&db_path)),
            environment_file: None,
            draining: draining.clone(),
        });
        let guarded = reader_db_router(DbGuardState {
            inner,
            peer_san: "reader-peer.agent-workloads.svc".into(),
            writer_ready_url: format!("http://{writer_addr}/ready"),
            writer_client: reqwest::Client::new(),
            draining: draining.clone(),
        });

        let server_tls = build_server_tls(&srv_dir).unwrap();
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        let (_tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let _ = serve_mtls(ln, TlsAcceptor::from(server_tls), guarded, draining, rx).await;
        });

        let ca_req = reqwest::Certificate::from_pem(ca_cert.pem().as_bytes()).unwrap();
        let no_cert_client = reqwest::Client::builder()
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(ca_req)
            .build()
            .unwrap();
        let livez = no_cert_client
            .get(format!("https://localhost:{}/livez", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(livez.status(), 204);
        let unauth = no_cert_client
            .get(format!("https://localhost:{}/healthz", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), 401);

        let cli_tls = build_client_tls(&cli_dir, true).unwrap();
        let mtls_client = build_reader_http_client(cli_tls, Duration::from_secs(5), None).unwrap();
        let healthz = mtls_client
            .get(format!("https://localhost:{}/healthz", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(healthz.status(), 204);
    }

    #[tokio::test]
    async fn root_route_returns_500_on_cycle_and_400_on_oversized_id() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("state.sqlite");
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE projection_threads (
                thread_id TEXT PRIMARY KEY,
                title TEXT NOT NULL DEFAULT '',
                parent_thread_id TEXT
             );
             INSERT INTO projection_threads (thread_id, title, parent_thread_id)
             VALUES ('cyc-a', '', 'cyc-b'), ('cyc-b', '', 'cyc-a');",
        )
        .unwrap();
        drop(conn);

        let app = approval_db_router(ApprovalDbState {
            db: Arc::new(T3State::new(&db_path)),
            environment_file: None,
            draining: Arc::new(AtomicBool::new(false)),
        });
        let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ln.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(ln, app).await;
        });

        let client = reqwest::Client::new();
        let cyc = client
            .get(format!("http://{addr}/root?thread=cyc-a"))
            .send()
            .await
            .unwrap();
        assert_eq!(cyc.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let oversized = "t".repeat(MAX_THREAD_ID_LEN + 1);
        let bad = client
            .get(format!("http://{addr}/root?thread={oversized}"))
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    }
}

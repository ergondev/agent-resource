use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::Router;
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1 as client_http1;
use hyper::{Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperBuilder;
use hyper_util::service::TowerToHyperService;
use tokio::net::{UnixListener, UnixStream};
use tokio::task::JoinSet;

use agent_resource_core::lock::{DEFAULT_LOCK_ACQUIRE_TIMEOUT, StateLock};

/// Default bounded timeout (5 seconds) for Unix socket lock acquisition and connect.
pub const DEFAULT_SOCKET_LOCK_TIMEOUT: Duration = DEFAULT_LOCK_ACQUIRE_TIMEOUT;
/// Default graceful drain timeout for in-flight Unix socket HTTP connections (30 seconds).
pub const DEFAULT_UNIX_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

/// Creates and locks down the unix socket parent folder to mode 0750, rejecting symlinks
/// or world-accessible modes.
pub fn prepare_signer_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("create socket dir {}: {e}", dir.display()))?;
    let meta =
        fs::symlink_metadata(dir).map_err(|e| format!("stat socket dir {}: {e}", dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o750))
        .map_err(|e| format!("chmod socket dir {}: {e}", dir.display()))?;
    check_signer_dir(dir)
}

/// Verifies that the unix socket parent folder is a real directory with no world permissions
/// (`mode & 0o007 == 0`).
pub fn check_signer_dir(dir: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(dir).map_err(|e| format!("stat socket dir {}: {e}", dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(format!("{} is not a directory", dir.display()));
    }
    let perm = meta.mode() & 0o777;
    if perm & 0o007 != 0 {
        return Err(format!(
            "socket directory {} is world-accessible (mode {:04o})",
            dir.display(),
            perm
        ));
    }
    Ok(())
}

/// Binds a unix socket at `path` inside a secured 0750 directory with socket mode 0660.
pub fn bind_unix_socket(path: &Path) -> Result<UnixListener, String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("socket path {} has no parent directory", path.display()))?;
    prepare_signer_dir(dir)?;
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path)
        .map_err(|e| format!("bind unix socket {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))
        .map_err(|e| format!("chmod unix socket {}: {e}", path.display()))?;
    Ok(listener)
}

/// Binds a unix socket at `path` inside a secured 0750 directory with socket mode 0660,
/// acquiring a sibling `<path>.lock` exclusive `flock` with a bounded `timeout` first so
/// concurrent daemons fail fast instead of hanging or clobbering a live socket.
pub fn bind_unix_socket_with_lock(
    path: &Path,
    timeout: Duration,
) -> Result<(UnixListener, StateLock), String> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("socket path {} has no parent directory", path.display()))?;
    prepare_signer_dir(dir)?;
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock = StateLock::new(PathBuf::from(lock_os));
    lock.acquire_with_timeout(timeout)
        .map_err(|e| format!("acquire unix socket lock for {}: {e}", path.display()))?;
    let listener = bind_unix_socket(path)?;
    Ok((listener, lock))
}

/// Serves an Axum `Router` over an already-bound `UnixListener` until `shutdown` resolves,
/// draining in-flight connections up to [`DEFAULT_UNIX_DRAIN_TIMEOUT`].
pub async fn serve_unix_router(
    listener: UnixListener,
    router: Router,
    shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<(), String> {
    serve_unix_router_with_drain_timeout(listener, router, shutdown, DEFAULT_UNIX_DRAIN_TIMEOUT)
        .await
}

/// Serves an Axum `Router` over an already-bound `UnixListener` until `shutdown` resolves,
/// then drains in-flight connections up to `drain_timeout`.
pub async fn serve_unix_router_with_drain_timeout(
    listener: UnixListener,
    router: Router,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<(), String> {
    let mut connections: JoinSet<()> = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|e| format!("unix accept: {e}"))?;
                let svc = TowerToHyperService::new(router.clone().into_service());
                let mut conn_shutdown = shutdown.clone();
                connections.spawn(async move {
                    let io = TokioIo::new(stream);
                    let builder = HyperBuilder::new(TokioExecutor::new());
                    let conn = builder.serve_connection(io, svc);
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

/// Error returned by `UnixHttpClient`.
#[derive(Debug, thiserror::Error)]
pub enum UnixHttpError {
    #[error("connect unix socket: {0}")]
    Connect(std::io::Error),
    #[error("peer credential check failed: {0}")]
    PeerCred(String),
    #[error("http transport error: {0}")]
    Http(String),
    #[error("request timed out")]
    Timeout,
}

impl UnixHttpError {
    /// True when the peer was never reached (connect failure or peer UID mismatch).
    pub fn is_connect_error(&self) -> bool {
        matches!(self, Self::Connect(_) | Self::PeerCred(_))
    }
}

/// HTTP/1.1 client over a unix domain socket with optional `SO_PEERCRED` UID verification.
#[derive(Debug, Clone)]
pub struct UnixHttpClient {
    pub path: PathBuf,
    pub host_header: String,
    pub peer_uid: Option<u32>,
    pub peer_label: String,
    pub timeout: Duration,
    pub max_response_bytes: usize,
}

impl UnixHttpClient {
    pub fn new(path: impl Into<PathBuf>, host_header: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            host_header: host_header.into(),
            peer_uid: None,
            peer_label: "gate".to_string(),
            timeout: Duration::from_secs(10),
            max_response_bytes: 1 << 20,
        }
    }

    pub fn with_peer_uid(mut self, uid: u32, label: impl Into<String>) -> Self {
        self.peer_uid = Some(uid);
        self.peer_label = label.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    pub async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
    ) -> Result<(u16, Vec<u8>), UnixHttpError> {
        self.request_with_headers(method, path, body, content_type, &[])
            .await
    }

    pub async fn request_with_headers(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> Result<(u16, Vec<u8>), UnixHttpError> {
        tokio::time::timeout(
            self.timeout,
            self.request_inner(method, path, body, content_type, extra_headers),
        )
        .await
        .map_err(|_| UnixHttpError::Timeout)?
    }

    async fn request_inner(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
        content_type: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> Result<(u16, Vec<u8>), UnixHttpError> {
        let connect_timeout = self.timeout.min(DEFAULT_SOCKET_LOCK_TIMEOUT);
        let stream = tokio::time::timeout(connect_timeout, UnixStream::connect(&self.path))
            .await
            .map_err(|_| UnixHttpError::Timeout)?
            .map_err(UnixHttpError::Connect)?;
        if let Some(want_uid) = self.peer_uid {
            let cred = stream
                .peer_cred()
                .map_err(|e| UnixHttpError::PeerCred(e.to_string()))?;
            if cred.uid() != want_uid {
                return Err(UnixHttpError::PeerCred(format!(
                    "the process behind the socket runs as uid {}, not the {} uid {}",
                    cred.uid(),
                    self.peer_label,
                    want_uid
                )));
            }
        }
        let io = TokioIo::new(stream);
        let (mut sender, conn) = client_http1::handshake(io)
            .await
            .map_err(|e| UnixHttpError::Http(e.to_string()))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", &self.host_header);
        if let Some(ct) = content_type {
            builder = builder.header("content-type", ct);
        }
        for &(k, v) in extra_headers {
            builder = builder.header(k, v);
        }
        let payload = body.map(Bytes::from).unwrap_or_default();
        let req = builder
            .body(Full::new(payload))
            .map_err(|e| UnixHttpError::Http(e.to_string()))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| UnixHttpError::Http(e.to_string()))?;
        let status = resp.status().as_u16();
        let mut collected = Vec::new();
        let mut resp_body = resp.into_body();
        while let Some(frame) = resp_body.frame().await {
            let frame = frame.map_err(|e| UnixHttpError::Http(e.to_string()))?;
            if let Some(chunk) = frame.data_ref() {
                let remaining = self.max_response_bytes.saturating_sub(collected.len());
                if remaining == 0 {
                    break;
                }
                let take = chunk.len().min(remaining);
                collected.extend_from_slice(&chunk[..take]);
            }
        }
        Ok((status, collected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;

    #[test]
    fn check_signer_dir_rejects_world_accessible() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sockdir");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_signer_dir(&sub).is_err());
        prepare_signer_dir(&sub).unwrap();
        assert!(check_signer_dir(&sub).is_ok());
    }

    #[tokio::test]
    async fn unix_http_roundtrip_and_peer_uid_check() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("run").join("test.sock");
        let listener = bind_unix_socket(&sock).unwrap();
        let router = Router::new().route("/healthz", get(|| async { "ok\n" }));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_unix_router(listener, router, rx));

        let uid = unsafe { libc::geteuid() };
        let ok_client = UnixHttpClient::new(&sock, "test").with_peer_uid(uid, "test");
        let (status, body) = ok_client
            .request(Method::GET, "/healthz", None, None)
            .await
            .unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"ok\n");

        let bad_client =
            UnixHttpClient::new(&sock, "test").with_peer_uid(uid.wrapping_add(1), "test");
        let err = bad_client
            .request(Method::GET, "/healthz", None, None)
            .await
            .unwrap_err();
        assert!(err.is_connect_error());

        let _ = tx.send(true);
        let _ = srv.await;
    }

    #[tokio::test]
    async fn bind_unix_socket_with_lock_enforces_bounded_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("run").join("locked.sock");
        let (_listener1, lock1) =
            bind_unix_socket_with_lock(&sock, Duration::from_secs(1)).expect("first bind");

        let start = std::time::Instant::now();
        let err = bind_unix_socket_with_lock(&sock, Duration::from_millis(80))
            .err()
            .expect("second bind must time out while lock is held");
        assert!(
            err.contains("timed out"),
            "expected timeout error, got: {err}"
        );
        assert!(start.elapsed() >= Duration::from_millis(70));

        drop(lock1);
        let (_listener2, _lock2) =
            bind_unix_socket_with_lock(&sock, Duration::from_secs(1)).expect("bind after release");
    }

    #[tokio::test]
    async fn unix_http_idle_keepalive_closes_promptly_on_shutdown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("run").join("keepalive.sock");
        let listener = bind_unix_socket(&sock).unwrap();
        let router = Router::new().route("/healthz", get(|| async { "ok\n" }));
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = tokio::spawn(serve_unix_router_with_drain_timeout(
            listener,
            router,
            rx,
            Duration::from_secs(5),
        ));

        // Open a persistent HTTP/1.1 keep-alive connection and leave it idle after one request.
        let mut stream = UnixStream::connect(&sock).await.unwrap();
        stream
            .write_all(
                b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\n",
            )
            .await
            .unwrap();
        let mut buf = [0u8; 256];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n]).contains("200 OK"),
            "initial request must succeed"
        );

        let start = std::time::Instant::now();
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), srv)
            .await
            .expect("idle keep-alive connection must not block shutdown until drain_timeout")
            .expect("join")
            .expect("serve ok");
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use agent_resource_core::kube::KubeApi;

pub const EXEC_OUT_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone, Default)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub truncated: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ExecK8sError {
    #[error("invalid kube api url: {0}")]
    Url(String),
    #[error("token read error: {0}")]
    Token(String),
    #[error("tls config error: {0}")]
    Tls(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("websocket upgrade failed: {0}")]
    Upgrade(String),
    #[error("exec timed out")]
    Timeout,
    #[error("exec protocol error: {0}")]
    Protocol(String),
}

impl ExecK8sError {
    /// Returns true only when execution failed strictly before the remote command could start.
    pub fn failed_before_start(&self) -> bool {
        matches!(
            self,
            Self::Url(_) | Self::Token(_) | Self::Tls(_) | Self::Upgrade(_)
        )
    }
}

fn contains_header_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Runs a non-interactive command in a pod container using the Kubernetes WebSocket
/// `pods/exec` subprotocol (`v4.channel.k8s.io`).
pub async fn pod_exec(
    api: &KubeApi,
    namespace: &str,
    pod: &str,
    container: &str,
    command: &[String],
    timeout: Duration,
) -> Result<ExecResult, ExecK8sError> {
    tokio::time::timeout(
        timeout,
        pod_exec_inner(api, namespace, pod, container, command),
    )
    .await
    .map_err(|_| ExecK8sError::Timeout)?
}

async fn pod_exec_inner(
    api: &KubeApi,
    namespace: &str,
    pod: &str,
    container: &str,
    command: &[String],
) -> Result<ExecResult, ExecK8sError> {
    let base = Url::parse(api.base()).map_err(|e| ExecK8sError::Url(e.to_string()))?;
    let host = base
        .host_str()
        .ok_or_else(|| ExecK8sError::Url("missing host".into()))?
        .to_string();
    if contains_header_control_chars(&host) {
        return Err(ExecK8sError::Url("host contains control characters".into()));
    }
    let is_tls = base.scheme() == "https" || base.scheme() == "wss";
    let port = base.port().unwrap_or(if is_tls { 443 } else { 80 });

    let mut path = format!(
        "/api/v1/namespaces/{}/pods/{}/exec?stdout=true&stderr=true",
        url_encode(namespace),
        url_encode(pod)
    );
    if !container.is_empty() {
        path.push_str("&container=");
        path.push_str(&url_encode(container));
    }
    for arg in command {
        path.push_str("&command=");
        path.push_str(&url_encode(arg));
    }

    let token = api
        .read_token()
        .map_err(|e| ExecK8sError::Token(e.to_string()))?;
    if contains_header_control_chars(&token) {
        return Err(ExecK8sError::Token(
            "token contains control characters".into(),
        ));
    }

    let tcp = TcpStream::connect((host.as_str(), port)).await?;
    if is_tls {
        let mut root_store = rustls::RootCertStore::empty();
        if let Some(ca_pem) = api.ca_pem() {
            let mut reader = std::io::Cursor::new(ca_pem);
            for cert in rustls_pemfile::certs(&mut reader) {
                let cert = cert.map_err(|e| ExecK8sError::Tls(e.to_string()))?;
                root_store
                    .add(cert)
                    .map_err(|e| ExecK8sError::Tls(e.to_string()))?;
            }
        }
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ExecK8sError::Tls(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(cfg));
        let server_name =
            ServerName::try_from(host.clone()).map_err(|e| ExecK8sError::Tls(e.to_string()))?;
        let stream = connector.connect(server_name, tcp).await?;
        run_ws_exec(stream, &host, port, &path, &token).await
    } else {
        run_ws_exec(tcp, &host, port, &path, &token).await
    }
}

async fn run_ws_exec<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host: &str,
    port: u16,
    path: &str,
    token: &str,
) -> Result<ExecResult, ExecK8sError> {
    if contains_header_control_chars(host)
        || contains_header_control_chars(path)
        || contains_header_control_chars(token)
    {
        return Err(ExecK8sError::Protocol(
            "HTTP upgrade header contains control characters".into(),
        ));
    }

    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ws_key = B64.encode(nonce);

    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}:{port}\r\n\
         Authorization: Bearer {token}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {ws_key}\r\n\
         Sec-WebSocket-Protocol: v4.channel.k8s.io\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // Read HTTP response headers until \r\n\r\n.
    let mut header_buf = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(ExecK8sError::Upgrade(
                "unexpected EOF in HTTP headers".into(),
            ));
        }
        header_buf.push(byte[0]);
        if header_buf.len() > 16384 {
            return Err(ExecK8sError::Upgrade("HTTP header too large".into()));
        }
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&header_buf);
    let first_line = header_str.lines().next().unwrap_or("");
    if !first_line.contains(" 101 ") {
        return Err(ExecK8sError::Upgrade(first_line.to_string()));
    }

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut status_json = Vec::new();
    let mut truncated = false;

    loop {
        let Some((opcode, payload)) = read_ws_frame(&mut stream).await? else {
            break;
        };
        match opcode {
            // Binary or text data frame
            0x01 | 0x02 => {
                if payload.is_empty() {
                    continue;
                }
                let channel = payload[0];
                let data = &payload[1..];
                match channel {
                    1 => append_capped(&mut stdout, data, EXEC_OUT_LIMIT, &mut truncated),
                    2 => append_capped(&mut stderr, data, EXEC_OUT_LIMIT, &mut truncated),
                    3 => status_json.extend_from_slice(data),
                    _ => {}
                }
            }
            // Close frame
            0x08 => break,
            // Ping -> reply with Pong
            0x09 => {
                write_ws_pong(&mut stream, &payload).await?;
            }
            // Pong or continuation
            _ => {}
        }
    }

    let exit_code = parse_exec_status(&status_json);
    Ok(ExecResult {
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
        exit_code,
        truncated,
    })
}

fn append_capped(buf: &mut Vec<u8>, data: &[u8], limit: usize, truncated: &mut bool) {
    if buf.len() >= limit {
        if !data.is_empty() {
            *truncated = true;
        }
        return;
    }
    let remain = limit - buf.len();
    if data.len() > remain {
        buf.extend_from_slice(&data[..remain]);
        *truncated = true;
    } else {
        buf.extend_from_slice(data);
    }
}

async fn read_ws_frame<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<(u8, Vec<u8>)>, ExecK8sError> {
    let mut hdr = [0u8; 2];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(ExecK8sError::Io(e)),
    }
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    let mut len = (hdr[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        stream.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        stream.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len > 16 * 1024 * 1024 {
        return Err(ExecK8sError::Protocol("websocket frame too large".into()));
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        stream.read_exact(&mut payload).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

async fn write_ws_pong<S: AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> Result<(), ExecK8sError> {
    let len = payload.len().min(125);
    let mut mask = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut mask);
    let mut frame = Vec::with_capacity(6 + len);
    frame.push(0x8a); // FIN + Pong
    frame.push(0x80 | (len as u8)); // MASK + len
    frame.extend_from_slice(&mask);
    for (i, &b) in payload[..len].iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct KubeStatus {
    #[serde(default)]
    status: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    details: Option<KubeStatusDetails>,
}

#[derive(Debug, Deserialize)]
struct KubeStatusDetails {
    #[serde(default)]
    causes: Vec<KubeStatusCause>,
}

#[derive(Debug, Deserialize)]
struct KubeStatusCause {
    #[serde(default)]
    reason: String,
    #[serde(default)]
    message: String,
}

pub fn parse_exec_status(raw: &[u8]) -> i32 {
    if raw.is_empty() {
        return 0;
    }
    let Ok(st) = serde_json::from_slice::<KubeStatus>(raw) else {
        return 1;
    };
    if st.status.eq_ignore_ascii_case("Success") {
        return 0;
    }
    if st.reason == "NonZeroExitCode"
        && let Some(details) = st.details
    {
        for c in details.causes {
            if c.reason == "ExitCode"
                && let Ok(code) = c.message.trim().parse::<i32>()
            {
                return code;
            }
        }
    }
    1
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_exec_status_codes() {
        assert_eq!(parse_exec_status(b""), 0);
        assert_eq!(parse_exec_status(br#"{"status":"Success"}"#), 0);
        assert_eq!(
            parse_exec_status(
                br#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"42"}]}}"#
            ),
            42
        );
        assert_eq!(parse_exec_status(br#"{"status":"Failure"}"#), 1);
    }
}

pub mod approval_reader;
pub mod broker_server;
pub mod collector;
pub mod host_field;
pub mod peers;
pub mod raise;
pub mod server;

use std::collections::HashSet;
use std::future::IntoFuture;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use tokio::net::TcpListener;

use agent_resource_broker::signer::{
    ExternalNodePolicy, LocalSigner, SocketSigner, StaticExternalNodePolicy,
};
use agent_resource_broker::unix_http::{
    DEFAULT_SOCKET_LOCK_TIMEOUT, DEFAULT_UNIX_DRAIN_TIMEOUT, bind_unix_socket_with_lock,
    prepare_signer_dir, serve_unix_router_with_drain_timeout,
};
use agent_resource_core::tls::approval_reader_probe;

use crate::approval_reader::{READER_TLS_DIR, run_approval_reader, shutdown_signal};
use crate::broker_server::run_broker;
use crate::collector::run_collector;
use crate::host_field::run_host_field_reader;
use crate::server::run_host_agent;

/// Default bounded graceful drain timeout for HTTP and Unix-socket servers on `SIGTERM`/`SIGINT`.
pub const DEFAULT_GRACEFUL_DRAIN_TIMEOUT: Duration = DEFAULT_UNIX_DRAIN_TIMEOUT;

/// Default pre-stop / readiness-propagation grace window during which `/readyz` returns `503`
/// while the listener continues accepting probe connections before closing the listener.
pub const DEFAULT_DRAIN_GRACE_PERIOD: Duration = Duration::from_millis(500);

/// Default periodic expiry-reap interval for broker background grant sweeping.
pub const DEFAULT_EXPIRY_REAP_INTERVAL: Duration = Duration::from_secs(15);

/// Maximum allowed periodic expiry-reap interval (1 hour) so misconfigured huge intervals
/// cannot disable background grant revocation or panic `tokio::time::interval`.
pub const MAX_EXPIRY_REAP_INTERVAL: Duration = Duration::from_secs(3600);

/// Fail-fast boolean parser for environment variables.
///
/// Accepts `1`, `true`, `yes`, `on` (true) and `0`, `false`, `no`, `off` (false) case-insensitively.
/// Any other non-empty value returns an error instead of silently falling back to a default.
pub fn parse_env_bool(raw: &str, var_name: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean for {var_name}: {other:?} (expected true/false/1/0/yes/no/on/off)"
        )),
    }
}

/// Fail-fast positive duration parser for environment variables.
///
/// Supports `<n>ms`, `<n>s`, `<n>m`, `<n>h`, or bare `<n>` (seconds). Rejects zero, negative,
/// non-numeric, or overflowing values.
pub fn parse_env_duration(raw: &str, var_name: &str) -> Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("empty duration for {var_name}"));
    }
    let dur = if let Some(ms) = s.strip_suffix("ms") {
        let v: u64 = ms
            .parse()
            .map_err(|_| format!("invalid duration for {var_name}: {raw:?}"))?;
        Duration::from_millis(v)
    } else if let Some(h) = s.strip_suffix('h') {
        let v: u64 = h
            .parse()
            .map_err(|_| format!("invalid duration for {var_name}: {raw:?}"))?;
        let secs = v
            .checked_mul(3600)
            .ok_or_else(|| format!("duration overflow for {var_name}: {raw:?}"))?;
        Duration::from_secs(secs)
    } else if let Some(m) = s.strip_suffix('m') {
        let v: u64 = m
            .parse()
            .map_err(|_| format!("invalid duration for {var_name}: {raw:?}"))?;
        let secs = v
            .checked_mul(60)
            .ok_or_else(|| format!("duration overflow for {var_name}: {raw:?}"))?;
        Duration::from_secs(secs)
    } else if let Some(sec) = s.strip_suffix('s') {
        let v: u64 = sec
            .parse()
            .map_err(|_| format!("invalid duration for {var_name}: {raw:?}"))?;
        Duration::from_secs(v)
    } else {
        let v: u64 = s
            .parse()
            .map_err(|_| format!("invalid duration for {var_name}: {raw:?}"))?;
        Duration::from_secs(v)
    };
    if dur.is_zero() {
        return Err(format!(
            "invalid duration for {var_name}: {raw:?} (must be > 0)"
        ));
    }
    Ok(dur)
}

/// Returns `true` if `url` targets a loopback host (`localhost`, `127.0.0.0/8`, or `::1`).
pub fn is_loopback_url(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

pub use agent_resource_broker::common::redact_url_for_log;

/// Redacts embedded userinfo (`user:pass@`) and query strings from a URL string for safe error/log messages.
pub fn redact_url_for_error(raw: &str) -> String {
    redact_url_for_log(raw)
}

/// Fail-fast HTTP(S) URL validator for environment variables.
///
/// Accepts `https://` unconditionally, and `http://` when `allow_http` is `true` or
/// `allow_loopback_http` is `true` and the host is a loopback address (`127.0.0.1`,
/// `localhost`, `[::1]`). Error messages redact any embedded userinfo credentials.
pub fn validate_http_url_with_loopback(
    raw: &str,
    var_name: &str,
    allow_http: bool,
    allow_loopback_http: bool,
) -> Result<String, String> {
    let trimmed = raw.trim();
    let redacted = redact_url_for_error(trimmed);
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| format!("invalid URL for {var_name} ({redacted}): {e}"))?;
    let scheme = parsed.scheme();
    let loopback_ok = allow_loopback_http && is_loopback_url(&parsed);
    let scheme_ok = scheme == "https" || ((allow_http || loopback_ok) && scheme == "http");
    if !scheme_ok {
        return Err(format!(
            "invalid URL scheme for {var_name} ({redacted}): expected {}",
            if allow_http {
                "http or https"
            } else if allow_loopback_http {
                "https (or http on loopback)"
            } else {
                "https"
            }
        ));
    }
    if parsed.host_str().is_none() {
        return Err(format!(
            "invalid URL for {var_name} ({redacted}): missing host"
        ));
    }
    Ok(trimmed.to_string())
}

/// Fail-fast HTTP(S) URL validator for environment variables.
pub fn validate_http_url(raw: &str, var_name: &str, allow_http: bool) -> Result<String, String> {
    validate_http_url_with_loopback(raw, var_name, allow_http, false)
}

/// Waits until `rx` observes `true` (or its sender closes), returning `()` so it is `Send`
/// across `tokio::select!` branches.
pub async fn wait_for_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

/// Serves an Axum `Router` with immediate readiness flip, a readiness-propagation grace window
/// ([`DEFAULT_DRAIN_GRACE_PERIOD`]), and bounded graceful drain.
///
/// When `shutdown_rx` becomes `true`, `draining` is flipped to `true` (`Ordering::SeqCst`)
/// immediately so `/readyz` actively returns `503 Service Unavailable` to new probes during the
/// grace window while load balancers drain endpoints; then `axum::serve` stops accepting new
/// connections and gives in-flight requests up to `drain_timeout` to complete cleanly.
pub async fn serve_with_graceful_drain(
    listener: TcpListener,
    app: Router,
    draining: Arc<AtomicBool>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> Result<(), String> {
    serve_with_graceful_drain_and_grace(
        listener,
        app,
        draining,
        shutdown_rx,
        DEFAULT_DRAIN_GRACE_PERIOD,
        drain_timeout,
    )
    .await
}

/// Serves an Axum `Router` with immediate readiness flip, a configurable pre-stop /
/// readiness-propagation grace period (`drain_grace_period`), and bounded graceful drain.
pub async fn serve_with_graceful_drain_and_grace(
    listener: TcpListener,
    app: Router,
    draining: Arc<AtomicBool>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    drain_grace_period: Duration,
    drain_timeout: Duration,
) -> Result<(), String> {
    let (graceful_tx, graceful_rx) = tokio::sync::oneshot::channel::<()>();
    let mut srv = Box::pin(
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = graceful_rx.await;
        })
        .into_future(),
    );

    let shutdown_triggered = tokio::select! {
        res = &mut srv => {
            return res.map_err(|e| format!("serve error: {e}"));
        }
        _ = wait_for_shutdown(&mut shutdown_rx) => {
            draining.store(true, Ordering::SeqCst);
            true
        }
    };

    if shutdown_triggered {
        // Keep accepting connections (including fresh `/readyz` probes, which now return 503)
        // during the readiness-propagation grace window before stopping the accept loop.
        if !drain_grace_period.is_zero() {
            let grace = tokio::time::sleep(drain_grace_period);
            tokio::select! {
                res = &mut srv => {
                    return res.map_err(|e| format!("serve drain error: {e}"));
                }
                _ = grace => {}
            }
        }
        let _ = graceful_tx.send(());
        match tokio::time::timeout(drain_timeout, srv).await {
            Ok(res) => res.map_err(|e| format!("serve drain error: {e}"))?,
            Err(_) => {
                eprintln!(
                    "{}",
                    serde_json::json!({
                        "event": "graceful_drain_timeout",
                        "timeout_secs": drain_timeout.as_secs(),
                    })
                );
            }
        }
    }
    Ok(())
}

/// Returns a watch receiver that flips to `true` on `SIGINT` or `SIGTERM`.
pub fn shutdown_watch() -> tokio::sync::watch::Receiver<bool> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = tx.send(true);
    });
    rx
}

/// Configuration for the `AGENT_TIER=ssh-signer` daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshSignerConfig {
    pub socket: PathBuf,
    pub ca_key_file: PathBuf,
    pub nodes: HashSet<String>,
    pub max_minutes: Option<i64>,
    pub external_nodes_json: Option<String>,
    pub socket_lock_timeout: Duration,
    pub drain_timeout: Duration,
}

impl SshSignerConfig {
    pub fn from_env<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let sock = get("SSH_SIGNER_SOCKET")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/run/ssh-signer/sock/signer.sock".to_string());
        let ca_path = get("SSH_CA_KEY_FILE")
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "/etc/agent-ssh-ca/ca".to_string());
        let mut nodes: HashSet<String> = HashSet::new();
        if let Some(raw) = get("POD_SSH_NODES") {
            for entry in raw.split(',') {
                let entry = entry.trim();
                if entry.is_empty() {
                    continue;
                }
                let name = entry.split('=').next().unwrap_or("").trim();
                if !name.is_empty() {
                    nodes.insert(name.to_ascii_lowercase());
                }
            }
        }
        if let Some(raw) = get("SSH_ALLOWED_NODES") {
            for entry in raw.split(',') {
                let name = entry.trim();
                if !name.is_empty() {
                    nodes.insert(name.to_ascii_lowercase());
                }
            }
        }
        let max_minutes = get("POD_SSH_EXTEND_CAP_MINUTES")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| get("POD_SSH_MAX_MINUTES").filter(|s| !s.trim().is_empty()))
            .map(|v| {
                let parsed = v
                    .trim()
                    .parse::<i64>()
                    .map_err(|e| format!("invalid POD_SSH_EXTEND_CAP_MINUTES {v:?}: {e}"))?;
                if parsed <= 0 {
                    return Err(format!(
                        "invalid POD_SSH_EXTEND_CAP_MINUTES {v:?}: must be > 0"
                    ));
                }
                Ok(parsed)
            })
            .transpose()?;
        let external_nodes_json = get("SSH_EXTERNAL_NODES_JSON").filter(|s| !s.trim().is_empty());
        if let Some(ref raw) = external_nodes_json {
            StaticExternalNodePolicy::from_json(raw)
                .map_err(|e| format!("invalid SSH_EXTERNAL_NODES_JSON: {e}"))?;
        }
        let socket_lock_timeout = match get("SOCKET_LOCK_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "SOCKET_LOCK_TIMEOUT")?,
            _ => DEFAULT_SOCKET_LOCK_TIMEOUT,
        };
        let drain_timeout = match get("DRAIN_TIMEOUT") {
            Some(raw) if !raw.trim().is_empty() => parse_env_duration(&raw, "DRAIN_TIMEOUT")?,
            _ => DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
        };
        Ok(Self {
            socket: PathBuf::from(sock),
            ca_key_file: PathBuf::from(ca_path),
            nodes,
            max_minutes,
            external_nodes_json,
            socket_lock_timeout,
            drain_timeout,
        })
    }
}

/// Entrypoint for `AGENT_TIER=ssh-signer` using `StaticExternalNodePolicy` (from
/// `SSH_EXTERNAL_NODES_JSON` if set, otherwise empty).
pub async fn run_ssh_signer() -> Result<(), String> {
    let cfg = SshSignerConfig::from_env(|k| std::env::var(k).ok())?;
    let policy = match cfg.external_nodes_json.as_deref() {
        Some(raw) => Arc::new(StaticExternalNodePolicy::from_json(raw)?),
        None => Arc::new(StaticExternalNodePolicy::empty()),
    };
    run_ssh_signer_with_config(cfg, policy).await
}

/// Entrypoint for `AGENT_TIER=ssh-signer` with a caller-supplied `ExternalNodePolicy`.
pub async fn run_ssh_signer_with_policy(policy: Arc<dyn ExternalNodePolicy>) -> Result<(), String> {
    let cfg = SshSignerConfig::from_env(|k| std::env::var(k).ok())?;
    run_ssh_signer_with_config(cfg, policy).await
}

async fn run_ssh_signer_with_config(
    cfg: SshSignerConfig,
    policy: Arc<dyn ExternalNodePolicy>,
) -> Result<(), String> {
    let mut signer = LocalSigner::from_file(&cfg.ca_key_file)?.with_external_nodes(policy);
    if !cfg.nodes.is_empty() {
        signer = signer.with_nodes(cfg.nodes);
    }
    if let Some(max_m) = cfg.max_minutes {
        signer = signer.with_max_minutes(max_m);
    }
    if let Some(parent) = cfg.socket.parent() {
        prepare_signer_dir(parent)?;
    }
    let (listener, _socket_lock) =
        bind_unix_socket_with_lock(&cfg.socket, cfg.socket_lock_timeout)?;
    serve_unix_router_with_drain_timeout(
        listener,
        signer.router(),
        shutdown_watch(),
        cfg.drain_timeout,
    )
    .await
}

/// Dispatches built-in CLI subcommands (`approval-reader-probe`, `ssh-signer-health`, `schema`).
///
/// Returns `None` when `args` does not match a built-in subcommand, allowing callers to fall
/// through to custom subcommands or tier dispatch.
pub async fn dispatch_subcommand(args: &[String]) -> Option<Result<(), String>> {
    if args.len() <= 1 {
        return None;
    }
    match args[1].as_str() {
        "approval-reader-probe" => {
            if args.len() != 4 {
                Some(Err(
                    "usage: approval-reader-probe (live|ready) <service>".to_string()
                ))
            } else {
                let tls_dir = std::env::var("T3_APPROVAL_TLS_DIR")
                    .unwrap_or_else(|_| READER_TLS_DIR.to_string());
                Some(
                    approval_reader_probe(Path::new(&tls_dir), 8082, &args[2..])
                        .await
                        .map_err(|e| format!("approval-reader-probe: {e}")),
                )
            }
        }
        "ssh-signer-health" => Some(match SocketSigner::from_env() {
            Ok(Some(signer)) => {
                let client = signer.unix_client();
                client
                    .request(hyper::Method::GET, "/healthz", None, None)
                    .await
                    .map_err(|e| format!("ssh-signer-health: {e}"))
                    .and_then(|(status, _)| {
                        if (200..300).contains(&status) {
                            Ok(())
                        } else {
                            Err(format!("ssh-signer-health: status {status}"))
                        }
                    })
            }
            Ok(None) => Err("ssh-signer-health: SSH_SIGNER_SOCKET not set".to_string()),
            Err(e) => Err(format!("ssh-signer-health: {e}")),
        }),
        "schema" => {
            if args.len() != 3 {
                Some(Err(
                    "usage: schema <approval-contract-v1|project-access-v1|storage-mount-v1>"
                        .to_string(),
                ))
            } else {
                let schema = match args[2].as_str() {
                    "approval-contract-v1" => Some(
                        agent_resource_core::approval_contract::approval_contract_v1_schema_json(),
                    ),
                    "project-access-v1" => {
                        Some(agent_resource_core::project_access::project_access_v1_schema_json())
                    }
                    "storage-mount-v1" => {
                        Some(agent_resource_core::storage_mount::storage_mount_v1_schema_json())
                    }
                    _ => None,
                };
                match schema {
                    Some(schema) => {
                        use std::io::Write as _;
                        let mut stdout = std::io::stdout().lock();
                        Some(
                            stdout
                                .write_all(schema.as_bytes())
                                .and_then(|()| stdout.flush())
                                .map_err(|e| format!("schema: {e}")),
                        )
                    }
                    None => Some(Err(format!(
                        "unsupported schema {:?} (expected approval-contract-v1, project-access-v1, or storage-mount-v1)",
                        args[2]
                    ))),
                }
            }
        }
        _ => None,
    }
}

/// Dispatches built-in `AGENT_TIER` values (`agent`, `collector`, `host-field-reader`,
/// `approval-reader`, `approval-reader-db`, `ssh-signer`, `broker`).
pub async fn dispatch_tier(tier: &str) -> Result<(), String> {
    match tier {
        "approval-reader" | "approval-reader-db" => run_approval_reader(tier).await,
        "host-field-reader" => run_host_field_reader().await,
        "collector" => run_collector().await,
        "ssh-signer" => run_ssh_signer().await,
        "broker" => run_broker().await,
        "agent" | "" => run_host_agent().await,
        other => Err(format!("unsupported AGENT_TIER {other:?}")),
    }
}

/// Runs the tier selected by `AGENT_TIER` (defaults to `agent`).
pub async fn run_by_tier() -> ExitCode {
    let tier = std::env::var("AGENT_TIER").unwrap_or_default();
    if let Err(e) = dispatch_tier(&tier).await {
        eprintln!("agent-resource: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Standard CLI entrypoint: handles built-in subcommands or falls through to `AGENT_TIER`.
pub async fn run_cli(args: &[String]) -> ExitCode {
    if let Some(res) = dispatch_subcommand(args).await {
        if let Err(e) = res {
            eprintln!("agent-resource: {e}");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    run_by_tier().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval_reader::ApprovalReaderConfig;
    use crate::broker_server::BrokerConfig;
    use crate::host_field::HostFieldReaderConfig;

    fn env_map<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| (*v).to_string())
        }
    }

    #[test]
    fn broker_config_accepts_standard_env() {
        let env = env_map(&[
            ("LISTEN", ":8080"),
            ("POD_RAISE_LISTEN", ":8081"),
            ("POD_NAMESPACE", "agent-resource"),
            ("POD_RAISE_NAMESPACE", "agent-workloads"),
            ("POD_RAISE_AUDIENCE", "agent-resource"),
            ("POD_RAISE_CONTAINER", "agent"),
            ("POD_RAISE_THREAD_ENV", "T3CODE_THREAD_ID"),
            ("POD_SSH_SIGNER_SOCKET", "/run/ssh-signer/sock/signer.sock"),
            ("POD_SSH_SIGNER_UID", "10901"),
            ("POD_EXEC_ALLOWED_NAMESPACES", "agent-workloads,default"),
            (
                "T3_APPROVAL_FALLBACK_READERS",
                r#"{"node-a":"http://approval-reader-node-a.agent-resource.svc:8082/approvals"}"#,
            ),
            (
                "T3_APPROVAL_FALLBACK_TOKEN_FILE",
                "/var/run/approval-reader/token",
            ),
        ]);
        let cfg = BrokerConfig::from_env(env).expect("broker config");
        assert_eq!(cfg.listen_addr, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(
            cfg.pod_raise_listen_addr,
            Some("0.0.0.0:8081".parse().unwrap())
        );
        assert_eq!(cfg.ledger_namespace, "agent-resource");
        assert_eq!(cfg.pod_raise_namespace, "agent-workloads");
        assert_eq!(cfg.pod_raise_audience, "agent-resource");
        assert_eq!(cfg.pod_raise_container, "agent");
        assert_eq!(cfg.pod_raise_thread_env, "T3CODE_THREAD_ID");
        assert_eq!(
            cfg.ssh_signer_socket.as_deref(),
            Some("/run/ssh-signer/sock/signer.sock")
        );
        assert_eq!(cfg.ssh_signer_uid, Some(10901));
        assert_eq!(
            cfg.exec_allowed_namespaces,
            vec!["agent-workloads", "default"]
        );
        assert_eq!(
            cfg.fallback_token_file,
            Some(PathBuf::from("/var/run/approval-reader/token"))
        );
    }

    #[test]
    fn broker_config_rejects_malformed_approval_readers() {
        let bad = BrokerConfig::from_env(env_map(&[(
            "T3_APPROVAL_FALLBACK_READERS",
            "not-valid-json",
        )]));
        let err = bad.expect_err("malformed approval readers must fail closed");
        assert!(
            err.contains("T3_APPROVAL_FALLBACK_READERS"),
            "unexpected error: {err}"
        );

        let bad_path = BrokerConfig::from_env(env_map(&[(
            "T3_APPROVAL_FALLBACK_READERS",
            r#"{"node-a":"http://reader:8082/wrong-path"}"#,
        )]));
        assert!(bad_path.is_err());
    }

    #[test]
    fn ssh_signer_accepts_pod_ssh_nodes_and_extend_cap() {
        let cfg = SshSignerConfig::from_env(env_map(&[
            ("SSH_CA_KEY_FILE", "/etc/agent-ssh-ca/ca"),
            ("SSH_SIGNER_SOCKET", "/run/ssh-signer/sock/signer.sock"),
            (
                "POD_SSH_NODES",
                "node-a=10.0.0.11,node-b=10.0.0.12,node-c=10.0.0.13",
            ),
            ("POD_SSH_EXTEND_CAP_MINUTES", "240"),
            (
                "SSH_EXTERNAL_NODES_JSON",
                r#"{"ext-node":{"principal":"ext-node","login_user":"ext-user","alone":true,"max_minutes":30}}"#,
            ),
        ]))
        .expect("ssh-signer config");
        assert_eq!(cfg.ca_key_file, PathBuf::from("/etc/agent-ssh-ca/ca"));
        assert_eq!(
            cfg.socket,
            PathBuf::from("/run/ssh-signer/sock/signer.sock")
        );
        assert!(cfg.nodes.contains("node-a"));
        assert!(cfg.nodes.contains("node-b"));
        assert!(cfg.nodes.contains("node-c"));
        assert_eq!(cfg.max_minutes, Some(240));
        let policy =
            StaticExternalNodePolicy::from_json(cfg.external_nodes_json.as_deref().unwrap())
                .expect("external nodes json");
        assert!(policy.get("ext-node").is_some());
    }

    #[test]
    fn approval_reader_and_host_field_reader_accept_standard_env() {
        let ar = ApprovalReaderConfig::from_env(
            "approval-reader",
            env_map(&[
                ("T3_APPROVAL_DB", "/t3-state/state.sqlite"),
                ("T3_APPROVAL_AUTH_AUDIENCE", "agent-approval-reader"),
                (
                    "T3_APPROVAL_AUTH_USERNAME",
                    "system:serviceaccount:agent-resource:agent-resource-broker",
                ),
                (
                    "T3_APPROVAL_ENVIRONMENT_ID_FILE",
                    "/t3-state/environment-id",
                ),
            ]),
        )
        .expect("approval-reader config");
        assert_eq!(ar.listen_addr, "0.0.0.0:8082".parse().unwrap());
        assert_eq!(ar.db_path, "/t3-state/state.sqlite");
        assert_eq!(
            ar.environment_file,
            Some(PathBuf::from("/t3-state/environment-id"))
        );

        let hf = HostFieldReaderConfig::from_env(env_map(&[
            ("HOST_FIELD_NAME", "oauth-token"),
            ("HOST_FIELD_K8S_SECRET", "agent-workloads/oauth-creds"),
            ("HOST_FIELD_K8S_KEY", "token"),
            ("HOST_FIELD_AUTH_AUDIENCE", "agent-host-field-reader"),
            (
                "HOST_FIELD_AUTH_USERNAME",
                "system:serviceaccount:agent-resource:agent-resource-broker",
            ),
        ]))
        .expect("host-field-reader config");
        assert_eq!(hf.listen_addr, "0.0.0.0:8083".parse().unwrap());
        assert_eq!(hf.source.name, "oauth-token");
        assert_eq!(hf.source.secret_namespace, "agent-workloads");
        assert_eq!(hf.source.secret_name, "oauth-creds");
        assert_eq!(hf.source.secret_key, "token");
    }
}

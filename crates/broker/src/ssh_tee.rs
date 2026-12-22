use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use url::Url;

pub const SHADOW_TEE_QUEUE_CAP: usize = 64;
pub const SHADOW_TEE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShadowPayload {
    pub path: String,
    pub pod: String,
    #[serde(rename = "podUID", default, skip_serializing_if = "String::is_empty")]
    pub pod_uid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thread: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub result: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
}

/// Validates that a shadow URL is HTTP/HTTPS with a host and no credentials.
pub fn parse_shadow_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty shadow URL".into());
    }
    let u = Url::parse(trimmed).map_err(|e| format!("invalid shadow URL: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("unsupported scheme {}", u.scheme()));
    }
    if u.host_str().is_none() {
        return Err("shadow URL missing host".into());
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("shadow URL must not carry userinfo".into());
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

/// Asynchronous best-effort tee of SSH grant decisions to a shadow receiver.
#[derive(Clone)]
pub struct ShadowTee {
    tx: tokio::sync::mpsc::Sender<ShadowPayload>,
    sent: Arc<AtomicU64>,
    dropped: Arc<AtomicU64>,
    failed: Arc<AtomicU64>,
}

impl ShadowTee {
    pub fn start(base_url: String, client: reqwest::Client) -> Self {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ShadowPayload>(SHADOW_TEE_QUEUE_CAP);
        let sent = Arc::new(AtomicU64::new(0));
        let dropped = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicU64::new(0));
        let s = sent.clone();
        let f = failed.clone();
        tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                let url = format!("{base_url}/ssh/shadow");
                match client
                    .post(&url)
                    .timeout(SHADOW_TEE_TIMEOUT)
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        s.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        f.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        Self {
            tx,
            sent,
            dropped,
            failed,
        }
    }

    pub fn from_env(client: reqwest::Client) -> Option<Self> {
        let raw = std::env::var("POD_SSH_SHADOW_URL")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("AGENT_SSH_SHADOW_URL").ok())
            .unwrap_or_default();
        let base = parse_shadow_url(&raw).ok()?;
        Some(Self::start(base, client))
    }

    pub fn send(&self, payload: ShadowPayload) {
        if self.tx.try_send(payload).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn write_metrics(&self, out: &mut String) {
        out.push_str("# HELP agent_resource_ssh_shadow_tee_total Shadow tee events.\n");
        out.push_str("# TYPE agent_resource_ssh_shadow_tee_total counter\n");
        out.push_str(&format!(
            "agent_resource_ssh_shadow_tee_total{{result=\"sent\"}} {}\n",
            self.sent.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "agent_resource_ssh_shadow_tee_total{{result=\"dropped\"}} {}\n",
            self.dropped.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "agent_resource_ssh_shadow_tee_total{{result=\"failed\"}} {}\n",
            self.failed.load(Ordering::Relaxed)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_url_validation() {
        assert!(parse_shadow_url("https://shadow.example/v1/").is_ok());
        assert!(parse_shadow_url("http://127.0.0.1:8080").is_ok());
        assert!(parse_shadow_url("ftp://host/x").is_err());
        assert!(parse_shadow_url("https://user:pass@host/x").is_err());
        assert!(parse_shadow_url("").is_err());
    }
}

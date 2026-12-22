use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerStatus {
    pub name: String,
    pub url: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<serde_json::Value>,
}

/// Manages sibling host-agent peers configured via `PEERS` (`name=url,...`).
#[derive(Clone, Default)]
pub struct PeerPool {
    peers: Arc<HashMap<String, String>>,
    client: reqwest::Client,
    last: Arc<Mutex<HashMap<String, PeerStatus>>>,
}

impl PeerPool {
    pub fn from_spec(spec: &str) -> Self {
        let mut map = HashMap::new();
        for part in spec.split(',') {
            let trimmed = part.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some((name, url)) = trimmed.split_once('=') {
                let n = name.trim();
                let u = url.trim().trim_end_matches('/');
                if !n.is_empty() && !u.is_empty() {
                    map.insert(n.to_string(), u.to_string());
                }
            }
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_default();
        Self {
            peers: Arc::new(map),
            client,
            last: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.peers.keys().cloned().collect();
        names.sort();
        names
    }

    pub async fn probe_all(&self) -> Vec<PeerStatus> {
        let mut out = Vec::with_capacity(self.peers.len());
        for (name, base) in self.peers.iter() {
            let url = format!("{base}/status");
            let st = match self.client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    let body = resp.json::<serde_json::Value>().await.ok();
                    PeerStatus {
                        name: name.clone(),
                        url: base.clone(),
                        ok: true,
                        error: String::new(),
                        body,
                    }
                }
                Ok(resp) => PeerStatus {
                    name: name.clone(),
                    url: base.clone(),
                    ok: false,
                    error: format!("status {}", resp.status()),
                    body: None,
                },
                Err(e) => PeerStatus {
                    name: name.clone(),
                    url: base.clone(),
                    ok: false,
                    error: e.to_string(),
                    body: None,
                },
            };
            if let Ok(mut guard) = self.last.lock() {
                guard.insert(name.clone(), st.clone());
            }
            out.push(st);
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_peer_spec() {
        let pool = PeerPool::from_spec("node-a=http://10.0.0.1:9105/, node-b=http://10.0.0.2:9105");
        assert_eq!(pool.names(), vec!["node-a", "node-b"]);
    }
}

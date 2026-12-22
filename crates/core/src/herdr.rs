use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Health and count snapshot of an enricher (e.g. Herdr or T3).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EnricherStatus {
    pub name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub matched: usize,
}

/// Map of unit/session/pane identifiers to human-readable agent names.
#[derive(Debug, Clone, Default)]
pub struct AgentNames {
    pub by_pane: HashMap<String, String>,
    pub by_session: HashMap<String, String>,
    pub by_cwd: HashMap<String, String>,
}

/// Queries the local Herdr Unix socket for live tmux/agent names.
#[derive(Debug, Clone)]
pub struct HerdrEnricher {
    pub socket_path: PathBuf,
    pub timeout: Duration,
}

impl HerdrEnricher {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: Duration::from_secs(2),
        }
    }

    pub fn fetch(&self) -> Result<AgentNames, String> {
        if self.socket_path.as_os_str().is_empty() {
            return Ok(AgentNames::default());
        }
        let mut stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| format!("connect herdr {:?}: {e}", self.socket_path))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));
        stream
            .write_all(b"GET /api/agents HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .map_err(|e| format!("write herdr: {e}"))?;
        let mut raw = Vec::new();
        stream
            .take(512 << 10)
            .read_to_end(&mut raw)
            .map_err(|e| format!("read herdr: {e}"))?;
        let body = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|idx| &raw[idx + 4..])
            .unwrap_or(&raw);
        parse_herdr_agents(body)
    }
}

#[derive(Deserialize)]
struct HerdrAgentWire {
    #[serde(default)]
    name: String,
    #[serde(default)]
    pane: String,
    #[serde(default)]
    session: String,
    #[serde(default)]
    cwd: String,
}

pub fn parse_herdr_agents(body: &[u8]) -> Result<AgentNames, String> {
    let list: Vec<HerdrAgentWire> =
        serde_json::from_slice(body).map_err(|e| format!("parse herdr json: {e}"))?;
    let mut names = AgentNames::default();
    for item in list {
        if item.name.is_empty() {
            continue;
        }
        if !item.pane.is_empty() {
            names.by_pane.insert(item.pane, item.name.clone());
        }
        if !item.session.is_empty() {
            names.by_session.insert(item.session, item.name.clone());
        }
        if !item.cwd.is_empty() {
            names.by_cwd.insert(item.cwd, item.name);
        }
    }
    Ok(names)
}

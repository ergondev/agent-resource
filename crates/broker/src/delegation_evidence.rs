use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;

use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use serde::{Deserialize, Serialize};

pub const DELEGATION_EVIDENCE_PATH: &str = "/v1/delegate-evidence";
pub const MAX_DELEGATION_EVIDENCE_BODY: usize = 64 << 10;
const MAX_ENV_ID_FILE_BYTES: u64 = 4096;

/// Request body for `POST /v1/delegate-evidence`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DelegationEvidenceRequest {
    pub thread: String,
    #[serde(default)]
    pub parent: String,
    #[serde(default)]
    pub since: String,
    #[serde(default, rename = "requestId")]
    pub request_id: String,
}

/// One answered question or delegation approval record returned by the evidence endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationAnswer {
    pub id: String,
    pub question: String,
    pub label: String,
    pub at: DateTime<Utc>,
    #[serde(rename = "byAgent", default)]
    pub by_agent: bool,
}

/// Response from `POST /v1/delegate-evidence`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DelegationEvidenceResponse {
    pub ok: bool,
    #[serde(default)]
    pub environment: String,
    pub found: bool,
    #[serde(default)]
    pub thread: String,
    #[serde(default)]
    pub parent: String,
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub answers: Vec<DelegationAnswer>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Checks a raw JSON payload for duplicate object keys at any nesting depth.
pub fn reject_duplicate_json_keys(raw: &[u8]) -> Result<(), String> {
    let s = std::str::from_utf8(raw).map_err(|e| format!("invalid UTF-8: {e}"))?;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    skip_ws(bytes, &mut i);
    check_value(bytes, &mut i, 0)?;
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err("trailing characters after JSON value".to_string());
    }
    Ok(())
}

fn skip_ws(b: &[u8], i: &mut usize) {
    while *i < b.len() && matches!(b[*i], b' ' | b'\t' | b'\r' | b'\n') {
        *i += 1;
    }
}

fn check_value(b: &[u8], i: &mut usize, depth: usize) -> Result<(), String> {
    if depth > 64 {
        return Err("JSON nesting too deep".to_string());
    }
    skip_ws(b, i);
    if *i >= b.len() {
        return Err("unexpected end of JSON".to_string());
    }
    match b[*i] {
        b'{' => {
            *i += 1;
            skip_ws(b, i);
            let mut seen = HashSet::new();
            if *i < b.len() && b[*i] == b'}' {
                *i += 1;
                return Ok(());
            }
            loop {
                skip_ws(b, i);
                let key = parse_json_string(b, i)?;
                if !seen.insert(key.clone()) {
                    return Err(format!("duplicate JSON key {key:?}"));
                }
                skip_ws(b, i);
                if *i >= b.len() || b[*i] != b':' {
                    return Err("expected ':' after object key".to_string());
                }
                *i += 1;
                check_value(b, i, depth + 1)?;
                skip_ws(b, i);
                if *i >= b.len() {
                    return Err("unterminated JSON object".to_string());
                }
                match b[*i] {
                    b',' => *i += 1,
                    b'}' => {
                        *i += 1;
                        return Ok(());
                    }
                    _ => return Err("expected ',' or '}' in JSON object".to_string()),
                }
            }
        }
        b'[' => {
            *i += 1;
            skip_ws(b, i);
            if *i < b.len() && b[*i] == b']' {
                *i += 1;
                return Ok(());
            }
            loop {
                check_value(b, i, depth + 1)?;
                skip_ws(b, i);
                if *i >= b.len() {
                    return Err("unterminated JSON array".to_string());
                }
                match b[*i] {
                    b',' => *i += 1,
                    b']' => {
                        *i += 1;
                        return Ok(());
                    }
                    _ => return Err("expected ',' or ']' in JSON array".to_string()),
                }
            }
        }
        b'"' => {
            let _ = parse_json_string(b, i)?;
            Ok(())
        }
        b't' => expect_lit(b, i, b"true"),
        b'f' => expect_lit(b, i, b"false"),
        b'n' => expect_lit(b, i, b"null"),
        b'-' | b'0'..=b'9' => {
            while *i < b.len() && matches!(b[*i], b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9') {
                *i += 1;
            }
            Ok(())
        }
        other => Err(format!("unexpected byte 0x{other:02x} in JSON")),
    }
}

fn expect_lit(b: &[u8], i: &mut usize, lit: &[u8]) -> Result<(), String> {
    if b.len() - *i < lit.len() || &b[*i..*i + lit.len()] != lit {
        return Err("invalid JSON literal".to_string());
    }
    *i += lit.len();
    Ok(())
}

fn parse_json_string(b: &[u8], i: &mut usize) -> Result<String, String> {
    if *i >= b.len() || b[*i] != b'"' {
        return Err("expected JSON string".to_string());
    }
    let start = *i;
    *i += 1;
    while *i < b.len() {
        match b[*i] {
            b'\\' => {
                *i += 2;
            }
            b'"' => {
                *i += 1;
                let slice = std::str::from_utf8(&b[start..*i])
                    .map_err(|e| format!("invalid UTF-8 string: {e}"))?;
                return serde_json::from_str(slice)
                    .map_err(|e| format!("invalid JSON string: {e}"));
            }
            _ => *i += 1,
        }
    }
    Err("unterminated JSON string".to_string())
}

/// Parses a `DelegationEvidenceRequest` strictly (no unknown fields, no duplicate keys).
pub fn parse_evidence_request(raw: &[u8]) -> Result<DelegationEvidenceRequest, String> {
    if raw.len() > MAX_DELEGATION_EVIDENCE_BODY {
        return Err("request body too large".to_string());
    }
    reject_duplicate_json_keys(raw)?;
    let req: DelegationEvidenceRequest =
        serde_json::from_slice(raw).map_err(|e| format!("invalid JSON: {e}"))?;
    let thread = req.thread.trim();
    if thread.is_empty() || thread.len() > 256 {
        return Err("thread is required and must be at most 256 characters".to_string());
    }
    if req.parent.len() > 256 {
        return Err("parent must be at most 256 characters".to_string());
    }
    Ok(req)
}

/// Reads the environment id from `env_file` (trimmed, non-empty, bounded to 4 KiB).
pub fn read_environment_id(env_file: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(env_file)
        .map_err(|e| format!("stat environment file {}: {e}", env_file.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to read symlinked environment file {}",
            env_file.display()
        ));
    }
    if meta.len() > MAX_ENV_ID_FILE_BYTES {
        return Err(format!(
            "environment file {} exceeds {} bytes",
            env_file.display(),
            MAX_ENV_ID_FILE_BYTES
        ));
    }
    let file = fs::File::open(env_file)
        .map_err(|e| format!("read environment file {}: {e}", env_file.display()))?;
    let mut raw = String::new();
    file.take(MAX_ENV_ID_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .map_err(|e| format!("read environment file {}: {e}", env_file.display()))?;
    if raw.len() as u64 > MAX_ENV_ID_FILE_BYTES {
        return Err(format!(
            "environment file {} exceeds {} bytes",
            env_file.display(),
            MAX_ENV_ID_FILE_BYTES
        ));
    }
    let id = raw.trim().to_string();
    if id.is_empty() {
        return Err("delegation environment file is empty".to_string());
    }
    Ok(id)
}

/// Queries the SQLite state database for delegation evidence for `req.thread`.
pub fn query_delegation_evidence(
    db_path: &Path,
    environment_id: &str,
    req: &DelegationEvidenceRequest,
) -> Result<DelegationEvidenceResponse, String> {
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("open state db: {e}"))?;
    let _ = conn.busy_timeout(std::time::Duration::from_secs(3));

    let since_dt = if req.since.trim().is_empty() {
        None
    } else {
        Some(
            DateTime::parse_from_rfc3339(req.since.trim())
                .map_err(|e| format!("invalid since timestamp: {e}"))?
                .with_timezone(&Utc),
        )
    };

    // Look up thread and parent chain in projection_threads (if table exists).
    let mut parent = String::new();
    let mut found = false;
    let thread_row: Option<Option<String>> = conn
        .query_row(
            "SELECT parent_thread_id FROM projection_threads WHERE thread_id = ?1 LIMIT 1",
            params![req.thread],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| format!("query projection_threads: {e}"))?;

    if let Some(p) = thread_row {
        found = true;
        parent = p.unwrap_or_default();
    }

    // Walk up to root (bounded to 32 hops to prevent cycles).
    let mut root = req.thread.clone();
    if found {
        let mut cur = parent.clone();
        let mut hops = 0;
        while !cur.is_empty() && hops < 32 {
            root = cur.clone();
            hops += 1;
            let next: Option<Option<String>> = conn
                .query_row(
                    "SELECT parent_thread_id FROM projection_threads WHERE thread_id = ?1 LIMIT 1",
                    params![cur],
                    |row| row.get(0),
                )
                .optional()
                .map_err(|e| format!("walk projection_threads: {e}"))?;
            match next {
                Some(Some(p)) if !p.is_empty() && p != root => cur = p,
                _ => break,
            }
        }
    }

    // Collect answered user-input events for the target thread (and parent if requested).
    let mut answers = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT event_id, occurred_at, payload_json FROM orchestration_events \
             WHERE aggregate_id = ?1 AND type = 'thread.user-input.responded' \
             ORDER BY sequence ASC",
        )
        .map_err(|e| format!("prepare orchestration_events: {e}"))?;
    let rows = stmt
        .query_map(params![req.thread], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|e| format!("query orchestration_events: {e}"))?;

    for row in rows {
        let (event_id, occurred_at, payload_json) =
            row.map_err(|e| format!("scan orchestration_events: {e}"))?;
        let at = match DateTime::parse_from_rfc3339(&occurred_at) {
            Ok(dt) => dt.with_timezone(&Utc),
            Err(_) => continue,
        };
        if let Some(since) = since_dt
            && at < since
        {
            continue;
        }
        if reject_duplicate_json_keys(payload_json.as_bytes()).is_err() {
            continue;
        }
        let val: serde_json::Value = match serde_json::from_str(&payload_json) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let question = val
            .get("question")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let label = val
            .get("label")
            .or_else(|| val.get("answer"))
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let by_agent = val
            .get("byAgent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        answers.push(DelegationAnswer {
            id: event_id,
            question,
            label,
            at,
            by_agent,
        });
    }

    Ok(DelegationEvidenceResponse {
        ok: true,
        environment: environment_id.to_string(),
        found,
        thread: req.thread.clone(),
        parent,
        root,
        answers,
        error: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_json_keys_are_rejected() {
        let dup = br#"{"thread":"t1","thread":"t2"}"#;
        assert!(parse_evidence_request(dup).is_err());

        let nested_dup = br#"{"a":{"x":1,"x":2}}"#;
        assert!(reject_duplicate_json_keys(nested_dup).is_err());

        let ok = br#"{"thread":"t1","parent":"p1"}"#;
        let parsed = parse_evidence_request(ok).unwrap();
        assert_eq!(parsed.thread, "t1");
        assert_eq!(parsed.parent, "p1");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let extra = br#"{"thread":"t1","evil":true}"#;
        assert!(parse_evidence_request(extra).is_err());
    }

    #[test]
    fn query_delegation_evidence_walks_parent_chain_and_reads_answers() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("state.sqlite");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE projection_threads (thread_id TEXT PRIMARY KEY, parent_thread_id TEXT);
             CREATE TABLE orchestration_events (
                 sequence INTEGER PRIMARY KEY,
                 event_id TEXT NOT NULL,
                 aggregate_id TEXT NOT NULL,
                 type TEXT NOT NULL,
                 occurred_at TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             INSERT INTO projection_threads VALUES ('root-1', NULL);
             INSERT INTO projection_threads VALUES ('parent-1', 'root-1');
             INSERT INTO projection_threads VALUES ('child-1', 'parent-1');
             INSERT INTO orchestration_events VALUES (
                 1, 'ev-1', 'child-1', 'thread.user-input.responded',
                 '2026-12-19T10:00:00Z',
                 '{\"question\":\"Delegate?\",\"label\":\"Allow\",\"byAgent\":false}'
             );",
        )
        .unwrap();
        drop(conn);

        let req = DelegationEvidenceRequest {
            thread: "child-1".to_string(),
            parent: "parent-1".to_string(),
            since: "2026-12-19T09:00:00Z".to_string(),
            request_id: "req-12345678".to_string(),
        };
        let resp = query_delegation_evidence(&db, "node-a-env", &req).unwrap();
        assert!(resp.ok);
        assert!(resp.found);
        assert_eq!(resp.environment, "node-a-env");
        assert_eq!(resp.parent, "parent-1");
        assert_eq!(resp.root, "root-1");
        assert_eq!(resp.answers.len(), 1);
        assert_eq!(resp.answers[0].id, "ev-1");
        assert_eq!(resp.answers[0].label, "Allow");
    }
}

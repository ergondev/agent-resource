use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, SecondsFormat, Utc};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::approval::{self, Answer};
use crate::text::clip_n;

pub const DELEGATION_QUESTION_TITLE: &str = "Delegation memory approval";
pub const DELEGATED_THREAD_PREFIX: &str = "thread:delegated-task:";

pub const MAX_ANSWER_LABEL: usize = 3000;
pub const MAX_ANSWER_QUESTION: usize = 3000;
pub const MAX_ANSWER_FIELD_BYTES: usize = 4 * MAX_ANSWER_LABEL;
pub const MAX_ANSWER_ID_BYTES: usize = 512;
pub const MAX_ROOT_HOPS: usize = 16;
pub const MAX_THREAD_ID_LEN: usize = 256;
pub const MAX_ROOT_TITLE_LEN: usize = 200;

const MAX_SEEN_REQUESTS: usize = 4096;

const T3_ANSWERS_SQL: &str = r#"SELECT r.runtime_request_id, r.resolved_at,
  COALESCE(q.value,''),
  COALESCE(json_extract(ev.payload_json,'$.questionAnswer.answers.'||json_quote(q.key)),''),
  COALESCE(ev.command_id,''),
  COALESCE(q.key,''),
  COALESCE(json_extract(ev.payload_json,'$.questions'), json_extract(r.payload_json,'$.questions'), '')
FROM orchestration_v2_projection_runtime_requests r
LEFT JOIN orchestration_events ev ON ev.sequence = (
  SELECT e.sequence FROM orchestration_events e
  WHERE e.aggregate_kind = 'thread' AND e.stream_id = r.thread_id
    AND e.stream_version >= COALESCE((SELECT MAX(m.stream_version) FROM orchestration_events m
                                      WHERE m.aggregate_kind = 'thread' AND m.stream_id = r.thread_id), 0) - 20000
    AND e.event_type = 'turn-item.updated'
    AND e.command_id IS NOT NULL
    AND json_extract(e.payload_json,'$.questionAnswer.requestId') = r.runtime_request_id
  ORDER BY e.stream_version DESC LIMIT 1)
LEFT JOIN json_each(ev.payload_json,'$.questionAnswer.questionTextById') q
WHERE r.thread_id = ? AND r.kind = 'user_input' AND r.status = 'resolved' AND r.resolved_at >= ?
AND substr(COALESCE(q.value,''), 1, length(?) + 1) != (? || char(10))
ORDER BY r.resolved_at DESC LIMIT 20"#;

const D1_HEAD_SQL: &str =
    "SELECT sequence, occurred_at FROM orchestration_events ORDER BY sequence DESC LIMIT 1";

const THREAD_ROOT_ROW_SQL: &str = r#"SELECT COALESCE(title,''),
  COALESCE(CAST(CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.delegatedFrom.threadId') END AS TEXT),''),
  COALESCE(CAST(CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.lineage.parentThreadId') END AS TEXT),''),
  COALESCE(CAST(CASE WHEN json_valid(payload_json) THEN json_extract(payload_json,'$.delegatedFrom.title') END AS TEXT),'')
FROM orchestration_v2_projection_threads WHERE thread_id = ? LIMIT 2"#;

const PARENT_OF_SQL: &str = r#"
SELECT s.thread_id, s.origin, COALESCE(json_extract(t.payload_json,'$.lineage.parentThreadId'),''),
       (SELECT count(*) FROM orchestration_v2_projection_subagents c WHERE c.child_thread_id = t.thread_id)
FROM orchestration_v2_projection_subagents s
JOIN orchestration_v2_projection_threads t ON t.thread_id = s.child_thread_id
JOIN orchestration_v2_projection_threads p ON p.thread_id = s.thread_id
WHERE s.child_thread_id = ? AND p.archived_at IS NULL AND p.deleted_at IS NULL AND t.archived_at IS NULL AND t.deleted_at IS NULL
LIMIT 2"#;

#[derive(Debug, Error)]
pub enum T3StateError {
    #[error("t3 state: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("t3 state: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadEvidence {
    pub found: bool,
    pub answers: Vec<Answer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeadInfo {
    pub sequence: i64,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadRoot {
    pub found: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root: String,
    #[serde(
        default,
        rename = "rootTitle",
        skip_serializing_if = "String::is_empty"
    )]
    pub root_title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentThread {
    pub found: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
}

#[derive(Debug, Deserialize)]
struct T3QuestionOption {
    #[serde(default)]
    value: String,
    #[serde(default)]
    label: String,
}

#[derive(Debug, Deserialize)]
struct T3Question {
    #[serde(default)]
    id: String,
    #[serde(default)]
    header: String,
    #[serde(default)]
    options: Vec<T3QuestionOption>,
}

static ANSWER_SEEN: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

const PROV_OWNER: usize = 0;
const PROV_AGENT: usize = 1;
const PROV_UNKNOWN: usize = 2;

fn answer_provenance(command_id: &str) -> usize {
    if command_id.is_empty() {
        PROV_UNKNOWN
    } else if approval::from_agent(command_id) {
        PROV_AGENT
    } else {
        PROV_OWNER
    }
}

/// Renders `agent_approval_answers_seen_total` in Prometheus text format.
pub fn write_approval_metrics(out: &mut String) {
    out.push_str("# HELP agent_approval_answers_seen_total Answered questions read by the approval check, by who resolved them (owner, agent, or unknown when no resolving event was found).\n# TYPE agent_approval_answers_seen_total counter\n");
    for (i, name) in ["owner", "agent", "unknown"].iter().enumerate() {
        let _ = writeln!(
            out,
            "agent_approval_answers_seen_total{{provenance=\"{name}\"}} {}",
            ANSWER_SEEN[i].load(Ordering::Relaxed)
        );
    }
}

/// Read-only reader for T3 Code's `statev2.sqlite`.
/// Opens each query with `SQLITE_OPEN_READ_ONLY` (never immutable, so WAL is
/// always visible) and closes immediately so T3's sync process can acquire
/// exclusive DB/WAL locks during recovery.
pub struct T3State {
    path: PathBuf,
    seen: Mutex<HashSet<String>>,
}

impl T3State {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            seen: Mutex::new(HashSet::new()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn open_ro(&self) -> Result<Connection, T3StateError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(&self.path, flags)?;
        conn.pragma_update(None, "busy_timeout", 2000i64)?;
        conn.pragma_update(None, "query_only", 1i64)?;
        conn.pragma_update(None, "cache_size", -2048i64)?;
        Ok(conn)
    }

    fn count_once(&self, request_id: &str, command_id: &str) {
        let mut guard = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if guard.contains(request_id) {
            return;
        }
        if guard.len() >= MAX_SEEN_REQUESTS {
            guard.clear();
        }
        guard.insert(request_id.to_string());
        ANSWER_SEEN[answer_provenance(command_id)].fetch_add(1, Ordering::Relaxed);
    }

    /// Checks that the core approval tables exist (and optionally delegation tables).
    pub fn check_schema(&self, require_delegation: bool) -> Result<(), T3StateError> {
        let conn = self.open_ro()?;
        let n: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name IN ('orchestration_events','orchestration_v2_projection_runtime_requests','orchestration_v2_projection_threads')",
            [],
            |row| row.get(0),
        )?;
        if n != 3 {
            return Err(T3StateError::Invalid("schema missing".to_string()));
        }
        if require_delegation {
            let ready: i64 = conn.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE name IN ('orchestration_v2_projection_subagents','projection_projects')",
                [],
                |row| row.get(0),
            )?;
            if ready != 2 {
                return Err(T3StateError::Invalid(
                    "delegation schema missing".to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Reads the newest event sequence and timestamp of the T3 database.
    pub fn head(&self) -> Result<HeadInfo, T3StateError> {
        let conn = self.open_ro()?;
        let (seq, at_str): (i64, String) =
            conn.query_row(D1_HEAD_SQL, [], |row| Ok((row.get(0)?, row.get(1)?)))?;
        let at = DateTime::parse_from_rfc3339(&at_str)
            .map_err(|e| T3StateError::Invalid(format!("invalid occurred_at: {e}")))?
            .with_timezone(&Utc);
        Ok(HeadInfo { sequence: seq, at })
    }

    /// Reads answered user-input questions for `thread` resolved since `since`.
    pub fn answers(&self, thread: &str, since: DateTime<Utc>) -> Result<Vec<Answer>, T3StateError> {
        let conn = self.open_ro()?;
        let since_str = since.to_rfc3339_opts(SecondsFormat::Millis, true);
        let mut stmt = conn.prepare(T3_ANSWERS_SQL)?;
        let rows = stmt.query_map(
            params![
                thread,
                since_str,
                DELEGATION_QUESTION_TITLE,
                DELEGATION_QUESTION_TITLE
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )?;

        let mut out = Vec::with_capacity(20);
        for row_res in rows {
            let (id, at_str, question, answer, command_id, question_id, questions_json) = row_res?;
            let Ok(when_fixed) = DateTime::parse_from_rfc3339(&at_str) else {
                continue;
            };
            let when = when_fixed.with_timezone(&Utc);
            self.count_once(&id, &command_id);
            if answer.is_empty() && question.is_empty() {
                continue;
            }
            if answer.len() > 4096 || question.len() > 4096 {
                return Err(T3StateError::Invalid(
                    "approval answer exceeds limit".to_string(),
                ));
            }
            let labels: Vec<String> = if answer.trim_start().starts_with('[') {
                serde_json::from_str::<Vec<String>>(&answer)
                    .unwrap_or_else(|_| vec![answer.clone()])
            } else {
                vec![answer.clone()]
            };
            let questions = parse_t3_questions(&questions_json);
            let resolved_question = resolve_question_text(&question_id, &question, &questions);
            let id_question = if question.is_empty() {
                &resolved_question
            } else {
                &question
            };
            for (i, label) in labels.iter().enumerate() {
                if out.len() >= 20 {
                    return Err(T3StateError::Invalid(
                        "approval answer count exceeds limit".to_string(),
                    ));
                }
                let resolved = resolve_option_label(&question_id, label, &questions);
                out.push(Answer {
                    id: bound_answer_id(&id, &clip_n(id_question, 60), i),
                    question: clip_n(&resolved_question, MAX_ANSWER_QUESTION),
                    label: clip_n(&resolved, MAX_ANSWER_LABEL),
                    at: when,
                    by_agent: approval::from_agent(&command_id),
                });
            }
        }
        Ok(out)
    }

    /// Checks whether `thread` belongs to this database and returns its answers.
    pub fn thread_evidence(
        &self,
        thread: &str,
        since: DateTime<Utc>,
    ) -> Result<ThreadEvidence, T3StateError> {
        let conn = self.open_ro()?;
        let found: i64 = conn.query_row(
            "SELECT count(*) FROM orchestration_v2_projection_threads WHERE thread_id = ? LIMIT 2",
            params![thread],
            |row| row.get(0),
        )?;
        drop(conn);
        if found > 1 {
            return Err(T3StateError::Invalid("duplicate thread owner".to_string()));
        }
        if found == 0 {
            return Ok(ThreadEvidence {
                found: false,
                answers: Vec::new(),
            });
        }
        let answers = self.answers(thread, since)?;
        Ok(ThreadEvidence {
            found: true,
            answers,
        })
    }

    /// Reads one thread row for root resolution.
    fn thread_row(
        &self,
        conn: &Connection,
        thread: &str,
    ) -> Result<Option<(String, String, String, String)>, T3StateError> {
        let mut stmt = conn.prepare(THREAD_ROOT_ROW_SQL)?;
        let mut rows = stmt.query(params![thread])?;
        let Some(first) = rows.next()? else {
            return Ok(None);
        };
        let row = (
            first.get::<_, String>(0)?,
            first.get::<_, String>(1)?,
            first.get::<_, String>(2)?,
            first.get::<_, String>(3)?,
        );
        if rows.next()?.is_some() {
            return Err(T3StateError::Invalid("duplicate thread row".to_string()));
        }
        Ok(Some(row))
    }

    /// Resolves the root thread id and title for `thread` (matching `thread_root.go`).
    pub fn root_of(&self, thread: &str) -> Result<ThreadRoot, T3StateError> {
        let conn = self.open_ro()?;
        let Some((own_title, mut delegated_from, mut lineage, mut delegated_title)) =
            self.thread_row(&conn, thread)?
        else {
            return Ok(ThreadRoot {
                found: false,
                root: String::new(),
                root_title: String::new(),
            });
        };
        let mut seen = HashSet::new();
        seen.insert(thread.to_string());
        let mut cur = thread.to_string();
        let mut cur_title = own_title;

        for hop in 0..=MAX_ROOT_HOPS {
            let (next, via_delegation) = if !delegated_from.is_empty() {
                (delegated_from.clone(), true)
            } else {
                (lineage.clone(), false)
            };
            if next.is_empty() {
                return Ok(ThreadRoot {
                    found: true,
                    root: cur,
                    root_title: clip_n(&cur_title, MAX_ROOT_TITLE_LEN),
                });
            }
            if hop >= MAX_ROOT_HOPS {
                return Err(T3StateError::Invalid(format!(
                    "root thread resolution exceeded {MAX_ROOT_HOPS} hops"
                )));
            }
            if next.len() > MAX_THREAD_ID_LEN {
                return Err(T3StateError::Invalid(
                    "root thread id exceeds maximum length".to_string(),
                ));
            }
            if seen.contains(&next) {
                return Err(T3StateError::Invalid(format!(
                    "root thread cycle detected at {next:?}"
                )));
            }
            seen.insert(next.clone());
            let link_title = delegated_title.clone();
            match self.thread_row(&conn, &next)? {
                None => {
                    if via_delegation && !link_title.trim().is_empty() {
                        return Ok(ThreadRoot {
                            found: true,
                            root: next,
                            root_title: clip_n(&link_title, MAX_ROOT_TITLE_LEN),
                        });
                    }
                    return Err(T3StateError::Invalid(format!(
                        "missing ancestor thread {next:?}"
                    )));
                }
                Some((t, df, lin, dt)) => {
                    cur = next;
                    cur_title = t;
                    delegated_from = df;
                    lineage = lin;
                    delegated_title = dt;
                }
            }
        }
        Err(T3StateError::Invalid(format!(
            "root thread resolution exceeded {MAX_ROOT_HOPS} hops"
        )))
    }

    /// Returns the verified delegation parent of a delegated-task thread.
    pub fn parent_of(&self, thread: &str) -> Result<ParentThread, T3StateError> {
        if !thread.starts_with(DELEGATED_THREAD_PREFIX) {
            return Ok(ParentThread {
                found: false,
                parent: String::new(),
            });
        }
        let conn = self.open_ro()?;
        let mut stmt = conn.prepare(PARENT_OF_SQL)?;
        let mut rows = stmt.query(params![thread])?;
        let Some(first) = rows.next()? else {
            return Ok(ParentThread {
                found: false,
                parent: String::new(),
            });
        };
        let parent: String = first.get(0)?;
        let origin: String = first.get(1)?;
        let lineage: String = first.get(2)?;
        let links: i64 = first.get(3)?;
        if rows.next()?.is_some()
            || links != 1
            || origin != "app_owned"
            || lineage.is_empty()
            || lineage != parent
            || parent == thread
        {
            return Ok(ParentThread {
                found: false,
                parent: String::new(),
            });
        }
        Ok(ParentThread {
            found: true,
            parent,
        })
    }
}

/// Filters answers to those that name `session` as a whole token and have an
/// "allow..." or "deny..." label.
pub fn approval_answers_for_session(answers: Vec<Answer>, session: &str) -> Vec<Answer> {
    answers
        .into_iter()
        .filter(|a| {
            let label = a.label.trim().to_ascii_lowercase();
            approval::session_named(&a.question, session)
                && (label.starts_with("allow") || approval::is_deny(&label))
        })
        .collect()
}

/// Filters answers to thread-scoped "allow..." or "deny..." labels without requiring
/// a specific session token in the question text.
pub fn approval_answers_for_thread(answers: Vec<Answer>) -> Vec<Answer> {
    answers
        .into_iter()
        .filter(|a| {
            let label = a.label.trim().to_ascii_lowercase();
            label.starts_with("allow") || approval::is_deny(&label)
        })
        .collect()
}

/// Validates and parses `T3_POD_APPROVAL_READERS` JSON map.
pub fn parse_approval_readers(raw: &str) -> Result<HashMap<String, String>, String> {
    if raw.len() > 16 << 10 {
        return Err("approval reader configuration too large".to_string());
    }
    let peers: HashMap<String, String> = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if peers.len() > 64 {
        return Err("invalid approval reader count".to_string());
    }
    for (node, address) in &peers {
        let u = Url::parse(address).map_err(|_| format!("invalid approval reader for {node:?}"))?;
        if node.is_empty()
            || node.len() > 253
            || (u.scheme() != "http" && u.scheme() != "https")
            || u.host_str().unwrap_or("").is_empty()
            || !u.username().is_empty()
            || u.password().is_some()
            || u.path() != "/approvals"
            || u.query().is_some()
            || u.fragment().is_some()
        {
            return Err(format!("invalid approval reader for {node:?}"));
        }
    }
    Ok(peers)
}

fn parse_t3_questions(raw: &str) -> Vec<T3Question> {
    if raw.is_empty() || raw.len() > 65536 {
        return Vec::new();
    }
    serde_json::from_str(raw).unwrap_or_default()
}

fn resolve_question_text(
    question_id: &str,
    raw_question: &str,
    questions: &[T3Question],
) -> String {
    if question_id.is_empty() || questions.is_empty() {
        return raw_question.to_string();
    }
    for q in questions {
        if q.id != question_id {
            continue;
        }
        let header = q.header.trim();
        if header.is_empty() {
            return raw_question.to_string();
        }
        if raw_question.trim().is_empty() {
            return clip_n(header, MAX_ANSWER_QUESTION);
        }
        if raw_question.contains(header) {
            return clip_n(raw_question, MAX_ANSWER_QUESTION);
        }
        let h = clip_n(header, MAX_ANSWER_QUESTION);
        let r = clip_n(raw_question, MAX_ANSWER_QUESTION);
        if r.contains(&h) {
            return r;
        }
        let budget = MAX_ANSWER_QUESTION - 1;
        let h_runes = h.chars().count();
        let r_runes = r.chars().count();
        if h_runes + r_runes <= budget {
            return format!("{h}\n{r}");
        }
        let half = budget / 2;
        if r_runes <= half {
            return format!("{}\n{r}", clip_n(&h, budget - r_runes));
        }
        if h_runes <= half {
            let rem = budget.saturating_sub(r_runes);
            if rem >= 2 {
                return format!("{}\n{r}", clip_n(&h, rem));
            }
            return r;
        }
        return format!("{}\n{}", clip_n(&h, half), clip_n(&r, budget - half));
    }
    raw_question.to_string()
}

fn resolve_option_label(question_id: &str, raw_value: &str, questions: &[T3Question]) -> String {
    if question_id.is_empty() || raw_value.is_empty() || questions.is_empty() {
        return raw_value.to_string();
    }
    for q in questions {
        if q.id != question_id {
            continue;
        }
        let mut matched: Option<&str> = None;
        for opt in &q.options {
            if opt.value.is_empty() || opt.value != raw_value || opt.label.is_empty() {
                continue;
            }
            if let Some(prev) = matched
                && prev != opt.label
            {
                return raw_value.to_string();
            }
            matched = Some(&opt.label);
        }
        return matched.unwrap_or(raw_value).to_string();
    }
    raw_value.to_string()
}

/// Builds a bounded answer id (<= 512 bytes), appending `~<sha256[:16] hex>` when truncated.
pub fn bound_answer_id(id: &str, question: &str, i: usize) -> String {
    let full = format!("{id}#{question}#{i}");
    if full.len() <= MAX_ANSWER_ID_BYTES {
        return full;
    }
    let sum = Sha256::digest(full.as_bytes());
    let mut cut = MAX_ANSWER_ID_BYTES - 1 - 32;
    while cut > 0 && !full.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}~{}", &full[..cut], hex::encode(&sum[..16]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn create_test_db(path: &Path) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE orchestration_v2_projection_threads (
                thread_id TEXT PRIMARY KEY,
                project_id TEXT,
                title TEXT,
                payload_json TEXT,
                archived_at TEXT,
                deleted_at TEXT
            );
            CREATE TABLE orchestration_v2_projection_runtime_requests (
                runtime_request_id TEXT PRIMARY KEY,
                thread_id TEXT,
                kind TEXT,
                status TEXT,
                resolved_at TEXT,
                payload_json TEXT
            );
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
            CREATE TABLE orchestration_v2_projection_subagents (
                subagent_id TEXT PRIMARY KEY,
                thread_id TEXT,
                child_thread_id TEXT,
                origin TEXT
            );
            CREATE TABLE projection_projects (
                project_id TEXT PRIMARY KEY,
                title TEXT,
                workspace_root TEXT,
                favicon_path TEXT,
                project_icon_json TEXT
            );
            "#,
        )
        .unwrap();
        conn
    }

    #[test]
    fn bound_answer_id_short_and_long() {
        assert_eq!(bound_answer_id("req1", "q1", 0), "req1#q1#0");
        let long_id = "a".repeat(600);
        let bounded = bound_answer_id(&long_id, "q", 0);
        assert!(bounded.len() <= MAX_ANSWER_ID_BYTES);
        assert!(bounded.contains('~'));
        assert_eq!(bounded, bound_answer_id(&long_id, "q", 0));
    }

    #[test]
    fn sqlite_answers_head_root_and_parent() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("statev2.sqlite");
        let conn = create_test_db(&db_path);

        let owner_cmd = "12345678-1234-4123-8123-123456789abc";
        let agent_cmd = "mcp:12345678-1234-4123-8123-123456789abc";
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, title, payload_json) VALUES (?, ?, ?)",
            params!["root-1", "Root Thread", "{}"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, title, payload_json) VALUES (?, ?, ?)",
            params![
                "thread:delegated-task:child-1",
                "Child Thread",
                r#"{"delegatedFrom":{"threadId":"root-1","title":"Root Thread"},"lineage":{"parentThreadId":"root-1"}}"#
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_subagents (subagent_id, thread_id, child_thread_id, origin) VALUES (?, ?, ?, ?)",
            params!["sub-1", "root-1", "thread:delegated-task:child-1", "app_owned"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_runtime_requests (runtime_request_id, thread_id, kind, status, resolved_at, payload_json) VALUES (?, ?, 'user_input', 'resolved', ?, ?)",
            params![
                "req-owner",
                "root-1",
                "2026-12-19T10:00:00.000Z",
                r#"{"questions":[{"id":"q1","header":"Raise sess-1?","options":[{"value":"1","label":"Allow 16G"},{"value":"2","label":"Deny"}]}]}"#
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_events (sequence, aggregate_kind, stream_id, stream_version, event_type, command_id, occurred_at, payload_json) VALUES (1, 'thread', 'root-1', 1, 'turn-item.updated', ?, '2026-12-19T10:00:00.000Z', ?)",
            params![
                owner_cmd,
                r#"{"questionAnswer":{"requestId":"req-owner","questionTextById":{"q1":"Choose option"},"answers":{"q1":"1"}}}"#
            ],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_runtime_requests (runtime_request_id, thread_id, kind, status, resolved_at, payload_json) VALUES (?, ?, 'user_input', 'resolved', ?, '{}')",
            params!["req-agent", "root-1", "2026-12-19T10:01:00.000Z"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_events (sequence, aggregate_kind, stream_id, stream_version, event_type, command_id, occurred_at, payload_json) VALUES (2, 'thread', 'root-1', 2, 'turn-item.updated', ?, '2026-12-19T10:01:00.000Z', ?)",
            params![
                agent_cmd,
                r#"{"questionAnswer":{"requestId":"req-agent","questionTextById":{"q1":"Raise sess-1?"},"answers":{"q1":"Allow 32G"}}}"#
            ],
        )
        .unwrap();
        drop(conn);

        let state = T3State::new(&db_path);
        state.check_schema(true).unwrap();

        let head = state.head().unwrap();
        assert_eq!(head.sequence, 2);

        let since = DateTime::parse_from_rfc3339("2026-12-19T09:50:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let ev = state.thread_evidence("root-1", since).unwrap();
        assert!(ev.found);
        assert_eq!(ev.answers.len(), 2);
        let owner_ans = ev.answers.iter().find(|a| !a.by_agent).unwrap();
        assert_eq!(owner_ans.label, "Allow 16G");
        assert!(owner_ans.question.contains("Raise sess-1?"));
        let agent_ans = ev.answers.iter().find(|a| a.by_agent).unwrap();
        assert_eq!(agent_ans.label, "Allow 32G");

        let filtered = approval_answers_for_session(ev.answers, "sess-1");
        assert_eq!(filtered.len(), 2);

        let root = state.root_of("thread:delegated-task:child-1").unwrap();
        assert!(root.found);
        assert_eq!(root.root, "root-1");
        assert_eq!(root.root_title, "Root Thread");

        let parent = state.parent_of("thread:delegated-task:child-1").unwrap();
        assert!(parent.found);
        assert_eq!(parent.parent, "root-1");

        let missing = state.thread_evidence("does-not-exist", since).unwrap();
        assert!(!missing.found);
        assert!(missing.answers.is_empty());
    }

    #[test]
    fn parse_approval_readers_validation() {
        let ok =
            parse_approval_readers(r#"{"node-1":"http://reader-node-1:8082/approvals"}"#).unwrap();
        assert_eq!(ok["node-1"], "http://reader-node-1:8082/approvals");
        let ok_https =
            parse_approval_readers(r#"{"node-1":"https://reader-node-1:8082/approvals"}"#).unwrap();
        assert_eq!(ok_https["node-1"], "https://reader-node-1:8082/approvals");
        assert!(
            parse_approval_readers(r#"{"node-1":"ftp://reader-node-1:8082/approvals"}"#).is_err()
        );
        assert!(parse_approval_readers(r#"{"node-1":"http://reader-node-1:8082/other"}"#).is_err());
    }

    #[test]
    fn root_of_fails_closed_on_cycle_hop_overflow_and_missing_ancestor() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("statev2.sqlite");
        let conn = create_test_db(&db_path);

        // Cycle: cyc-a -> cyc-b -> cyc-a
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, title, payload_json) VALUES (?, ?, ?)",
            params!["cyc-a", "A", r#"{"lineage":{"parentThreadId":"cyc-b"}}"#],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, title, payload_json) VALUES (?, ?, ?)",
            params!["cyc-b", "B", r#"{"lineage":{"parentThreadId":"cyc-a"}}"#],
        )
        .unwrap();

        // Missing ancestor without delegation title
        conn.execute(
            "INSERT INTO orchestration_v2_projection_threads (thread_id, title, payload_json) VALUES (?, ?, ?)",
            params!["orphan-1", "Orphan", r#"{"lineage":{"parentThreadId":"gone-parent"}}"#],
        )
        .unwrap();

        // Chain exceeding MAX_ROOT_HOPS (0 -> 1 -> ... -> MAX_ROOT_HOPS + 1)
        for i in 0..=(MAX_ROOT_HOPS + 1) {
            let tid = format!("hop-{i}");
            let payload = if i <= MAX_ROOT_HOPS {
                format!(r#"{{"lineage":{{"parentThreadId":"hop-{}"}}}}"#, i + 1)
            } else {
                "{}".to_string()
            };
            conn.execute(
                "INSERT INTO orchestration_v2_projection_threads (thread_id, title, payload_json) VALUES (?, ?, ?)",
                params![tid, tid, payload],
            )
            .unwrap();
        }
        drop(conn);

        let state = T3State::new(&db_path);

        let cyc_err = state.root_of("cyc-a").unwrap_err().to_string();
        assert!(cyc_err.contains("cycle"), "got: {cyc_err}");

        let hop_err = state.root_of("hop-0").unwrap_err().to_string();
        assert!(
            hop_err.contains(&format!("exceeded {MAX_ROOT_HOPS} hops")),
            "got: {hop_err}"
        );

        let miss_err = state.root_of("orphan-1").unwrap_err().to_string();
        assert!(miss_err.contains("missing ancestor"), "got: {miss_err}");
    }
}

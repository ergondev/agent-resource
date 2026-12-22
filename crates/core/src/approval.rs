use std::collections::HashSet;
use std::sync::LazyLock;
use std::time::Duration;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};

pub const DEFAULT_WINDOW: Duration = Duration::from_secs(10 * 60);
/// Default lookback window for thread-level memory/CPU raise grants (7 days).
pub const THREAD_GRANT_WINDOW: Duration = Duration::from_secs(7 * 24 * 3600);

static DENY_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)^\s*deny\b").unwrap());
static OWNER_COMMAND_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").unwrap()
});
static ALLOW_MEM_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:\(recommended\)\s+)?allow\s+([0-9.]+\s*[kmgt]i?b?)\b").unwrap()
});
static ALLOW_CPU_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)^\s*(?:\(recommended\)\s+)?allow\s+(?:[0-9.]+\s*[kmgt]i?b?\s+(?:and|\+|&)\s+)?(\d+)\s*(?:v?cpus?|cores?)\b",
    )
    .unwrap()
});

/// Reports whether a label is a memory or CPU raise allow option (`Allow <size>` or `Allow <N> CPUs`).
pub fn is_raise_allow_label(label: &str) -> bool {
    ALLOW_MEM_RE.is_match(label) || ALLOW_CPU_RE.is_match(label)
}

/// Parses the allowed memory size (bytes) from an `Allow <size>` label.
pub fn parse_raise_allow_memory(label: &str) -> Option<u64> {
    let caps = ALLOW_MEM_RE.captures(label)?;
    let raw = caps.get(1)?.as_str();
    let parsed = crate::units::parse_size(raw).ok()?;
    if parsed.inf {
        return None;
    }
    Some(parsed.v)
}

/// Parses the allowed CPU core count from an `Allow <N> CPUs` or `Allow <size> and <N> CPUs` label.
pub fn parse_raise_allow_cpu(label: &str) -> Option<u64> {
    let caps = ALLOW_CPU_RE.captures(label)?;
    caps.get(1)?.as_str().parse::<u64>().ok()
}

/// Checks whether a raise allow label covers the requested memory bytes and/or CPU millicores.
pub fn cover_raise_label(
    label: &str,
    need_mem_bytes: Option<u64>,
    need_cpu_milli: Option<u64>,
) -> Result<(), String> {
    if let Some(need_mem) = need_mem_bytes
        && need_mem > 0
    {
        let allowed = parse_raise_allow_memory(label)
            .ok_or_else(|| format!("the answer {label:?} allows no memory"))?;
        if allowed < need_mem {
            return Err(format!(
                "the user allowed {}, less than the {} requested",
                crate::units::format_size(allowed),
                crate::units::format_size(need_mem)
            ));
        }
    }
    if let Some(need_cpu) = need_cpu_milli
        && need_cpu > 0
    {
        let need_cores = need_cpu.div_ceil(1000);
        let allowed = parse_raise_allow_cpu(label)
            .ok_or_else(|| format!("the answer {label:?} allows no CPUs"))?;
        if allowed < need_cores {
            return Err(format!(
                "the user allowed {allowed} CPUs, less than the {need_cores} requested"
            ));
        }
    }
    Ok(())
}

/// One answered user-input question in a T3 thread.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answer {
    pub id: String,
    pub question: String,
    pub label: String,
    pub at: DateTime<Utc>,
    #[serde(rename = "byAgent", default)]
    pub by_agent: bool,
}

/// Reports whether a label is a "Deny" option.
pub fn is_deny(label: &str) -> bool {
    DENY_RE.is_match(label)
}

/// Reports whether a T3 command id belongs to an agent or system, not to the
/// owner's client. Only a bare UUID version 4 counts as the owner.
pub fn from_agent(command_id: &str) -> bool {
    !OWNER_COMMAND_ID.is_match(command_id)
}

/// Reports whether `question` names `session` as a whole token.
pub fn session_named(question: &str, session: &str) -> bool {
    if session.is_empty() {
        return false;
    }
    let is_name = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let q = question.as_bytes();
    let mut from = 0;
    while from <= question.len() {
        let Some(rel) = question[from..].find(session) else {
            return false;
        };
        let i = from + rel;
        let end = i + session.len();
        let step = question[i..].chars().next().map_or(1, char::len_utf8);
        from = i + step;
        if i > 0 && (is_name(q[i - 1]) || q[i - 1] == b'.') {
            continue;
        }
        if end < q.len() {
            let c = q[end];
            if is_name(c)
                || c == b'%'
                || (c == b':' && end + 1 < q.len() && is_name(q[end + 1]))
                || (c == b'.' && end + 1 < q.len() && is_name(q[end + 1]))
            {
                continue;
            }
        }
        return true;
    }
    false
}

pub type CoverFn<'a> = &'a dyn Fn(&str) -> Result<(), String>;

pub struct Policy<'a> {
    pub now: Option<DateTime<Utc>>,
    pub window: Option<Duration>,
    pub session: &'a str,
    pub allow: &'a dyn Fn(&str) -> bool,
    pub used: &'a HashSet<String>,
    pub cover: Option<CoverFn<'a>>,
    pub want: &'a str,
}

/// Returns the newest answer that approves the request, or an error explaining why none does.
pub fn newest<'a>(answers: &'a [Answer], p: &Policy<'_>) -> Result<&'a Answer, String> {
    let now = p.now.unwrap_or_else(Utc::now);
    let window = p.window.unwrap_or(DEFAULT_WINDOW);
    let window = if window.is_zero() {
        DEFAULT_WINDOW
    } else {
        window
    };
    let oldest = now - chrono::Duration::from_std(window).unwrap_or_default();

    let mut found: Vec<&Answer> = Vec::new();
    let mut agent_made = 0usize;
    for a in answers {
        if !(p.allow)(&a.label) && !is_deny(&a.label) {
            continue;
        }
        if a.by_agent {
            agent_made += 1;
            continue;
        }
        if a.at < oldest {
            continue;
        }
        if !p.session.is_empty() && !session_named(&a.question, p.session) {
            continue;
        }
        found.push(a);
    }
    if found.is_empty() {
        let mins = (window.as_secs() + 30) / 60;
        let mut msg = format!(
            "no answered question in this thread in the last {mins}m0s names this session with an {} or \"Deny\" option",
            p.want
        );
        if agent_made > 0 {
            msg.push_str(&format!(
                " ({agent_made} answer(s) made by an agent tool were ignored: only the owner's own answer counts)"
            ));
        }
        return Err(msg);
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.at));

    let mut first_err: Option<String> = None;
    for a in found {
        if is_deny(&a.label) {
            return Err(first_err.unwrap_or_else(|| format!("the user answered {:?}", a.label)));
        }
        if p.used.contains(&a.id) {
            if first_err.is_none() {
                first_err = Some("that approval was already used; ask again".to_string());
            }
            continue;
        }
        if let Some(cover) = p.cover
            && let Err(e) = cover(&a.label)
        {
            if first_err.is_none() {
                first_err = Some(e);
            }
            continue;
        }
        return Ok(a);
    }
    Err(first_err.unwrap_or_else(|| "no matching approval".to_string()))
}

/// Evaluates thread-level (and ancestor-thread) memory/CPU raise approvals.
///
/// Unlike one-shot session-scoped approvals (`newest`), a thread-level memory or CPU
/// raise grant:
/// - applies to the thread and any child pods/agents launched by that thread without
///   requiring the child pod session ID to be named in the question (legacy questions
///   that name a session continue to work as well);
/// - lasts for the lifetime of the thread (no 10-minute expiry);
/// - is reusable across multiple child pods of the thread until superseded by a newer
///   `"Deny"` answer from the owner;
/// - always ignores agent-authored answers (`by_agent == true`).
pub fn verify_thread_raise_approval(
    answers: &[Answer],
    need_mem_bytes: Option<u64>,
    need_cpu_milli: Option<u64>,
) -> Result<&Answer, String> {
    let mut found: Vec<&Answer> = Vec::new();
    let mut agent_made = 0usize;
    for a in answers {
        if !is_raise_allow_label(&a.label) && !is_deny(&a.label) {
            continue;
        }
        if a.by_agent {
            agent_made += 1;
            continue;
        }
        found.push(a);
    }
    if found.is_empty() {
        let mut msg =
            "no answered question in this thread or its parent threads with an \"Allow <size>\" or \"Deny\" option"
                .to_string();
        if agent_made > 0 {
            msg.push_str(&format!(
                " ({agent_made} answer(s) made by an agent tool were ignored: only the owner's own answer counts)"
            ));
        }
        return Err(msg);
    }
    found.sort_by_key(|a| std::cmp::Reverse(a.at));

    let mut first_err: Option<String> = None;
    for a in found {
        if is_deny(&a.label) {
            return Err(first_err.unwrap_or_else(|| format!("the user answered {:?}", a.label)));
        }
        if let Err(e) = cover_raise_label(&a.label, need_mem_bytes, need_cpu_milli) {
            if first_err.is_none() {
                first_err = Some(e);
            }
            continue;
        }
        return Ok(a);
    }
    Err(first_err.unwrap_or_else(|| "no matching approval".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_agent_checks_bare_uuid_v4() {
        assert!(!from_agent("12345678-1234-4123-8123-123456789abc"));
        assert!(from_agent(""));
        assert!(from_agent("mcp:12345678-1234-4123-8123-123456789abc"));
        assert!(from_agent("server:abc"));
        assert!(from_agent("12345678-1234-1123-8123-123456789abc")); // v1, not v4
    }

    #[test]
    fn session_named_whole_token() {
        assert!(session_named("Raise session agent-1 to 16G?", "agent-1"));
        assert!(session_named("agent-1.", "agent-1"));
        assert!(!session_named(
            "Raise session agent-1-child to 16G?",
            "agent-1"
        ));
        assert!(!session_named(
            "Raise session agent-1.sub to 16G?",
            "agent-1"
        ));
        assert!(!session_named("Raise session agent-1:x to 16G?", "agent-1"));
        assert!(!session_named(
            "Raise session agent-1%3Ax to 16G?",
            "agent-1"
        ));
        assert!(!session_named("anything", ""));
    }

    #[test]
    fn session_named_handles_non_ascii_session_names() {
        assert!(session_named("Raise session α-1 to 16G?", "α-1"));
        assert!(!session_named("Raise session α-1-child to 16G?", "α-1"));
        assert!(session_named("Skip α-1-child and raise α-1 to 16G?", "α-1"));
        assert!(!session_named("Raise xé-session to 16G?", "é-session"));
    }

    #[test]
    fn newest_deny_cancels_older_allow() {
        let now = Utc::now();
        let answers = vec![
            Answer {
                id: "1".into(),
                question: "Allow sess-1?".into(),
                label: "Allow 16G".into(),
                at: now - chrono::Duration::seconds(60),
                by_agent: false,
            },
            Answer {
                id: "2".into(),
                question: "Allow sess-1?".into(),
                label: "Deny".into(),
                at: now - chrono::Duration::seconds(10),
                by_agent: false,
            },
        ];
        let used = HashSet::new();
        let allow = |l: &str| l.starts_with("Allow ");
        let pol = Policy {
            now: Some(now),
            window: None,
            session: "sess-1",
            allow: &allow,
            used: &used,
            cover: None,
            want: "\"Allow <size>\"",
        };
        assert!(newest(&answers, &pol).is_err());
    }

    #[test]
    fn thread_raise_grants_without_session_name_and_enforces_size() {
        let now = Utc::now();
        let answers = vec![Answer {
            id: "a-thread-1".into(),
            question: "Allow 16G memory limit for this thread and child pods?".into(),
            label: "Allow 16G".into(),
            at: now - chrono::Duration::minutes(2),
            by_agent: false,
        }];
        let gib = 1024u64 * 1024 * 1024;
        let ok_16 = verify_thread_raise_approval(&answers, Some(16 * gib), None).unwrap();
        assert_eq!(ok_16.id, "a-thread-1");
        let ok_12 = verify_thread_raise_approval(&answers, Some(12 * gib), None).unwrap();
        assert_eq!(ok_12.id, "a-thread-1");
        let err_20 = verify_thread_raise_approval(&answers, Some(20 * gib), None).unwrap_err();
        assert!(err_20.starts_with("the user allowed"), "err={err_20}");
    }

    #[test]
    fn thread_raise_accepts_allow_for_thread_older_than_10_minutes() {
        let now = Utc::now();
        let answers = vec![Answer {
            id: "a-old".into(),
            question: "Memory raise for thread".into(),
            label: "Allow 16G for thread".into(),
            at: now - chrono::Duration::hours(3),
            by_agent: false,
        }];
        let gib = 1024u64 * 1024 * 1024;
        let ok = verify_thread_raise_approval(&answers, Some(16 * gib), None).unwrap();
        assert_eq!(ok.id, "a-old");
    }

    #[test]
    fn thread_raise_later_deny_overrides_earlier_allow() {
        let now = Utc::now();
        let answers = vec![
            Answer {
                id: "a-allow".into(),
                question: "Allow 16G for thread?".into(),
                label: "Allow 16G".into(),
                at: now - chrono::Duration::hours(2),
                by_agent: false,
            },
            Answer {
                id: "a-deny".into(),
                question: "Allow 16G for thread?".into(),
                label: "Deny".into(),
                at: now - chrono::Duration::minutes(30),
                by_agent: false,
            },
        ];
        let gib = 1024u64 * 1024 * 1024;
        let err = verify_thread_raise_approval(&answers, Some(16 * gib), None).unwrap_err();
        assert!(err.contains("Deny"), "err={err}");
    }

    #[test]
    fn thread_raise_ignores_agent_authored_answers() {
        let now = Utc::now();
        let answers = vec![Answer {
            id: "a-agent".into(),
            question: "Allow 16G?".into(),
            label: "Allow 16G".into(),
            at: now - chrono::Duration::seconds(5),
            by_agent: true,
        }];
        let gib = 1024u64 * 1024 * 1024;
        let err = verify_thread_raise_approval(&answers, Some(16 * gib), None).unwrap_err();
        assert!(err.starts_with("no answered question"), "err={err}");
        assert!(err.contains("agent tool were ignored"), "err={err}");
    }

    #[test]
    fn thread_raise_supports_cpu_and_combined_labels() {
        let now = Utc::now();
        let answers = vec![Answer {
            id: "a-both".into(),
            question: "Raise thread limits?".into(),
            label: "Allow 24G and 8 CPUs".into(),
            at: now - chrono::Duration::minutes(45),
            by_agent: false,
        }];
        let gib = 1024u64 * 1024 * 1024;
        assert!(verify_thread_raise_approval(&answers, Some(24 * gib), Some(8000)).is_ok());
        assert!(verify_thread_raise_approval(&answers, Some(16 * gib), Some(4000)).is_ok());
        assert!(verify_thread_raise_approval(&answers, Some(24 * gib), Some(12000)).is_err());
    }

    #[test]
    fn raise_allow_labels_accept_optional_recommended_prefix() {
        let gib = 1024u64 * 1024 * 1024;
        assert!(is_raise_allow_label("(Recommended) Allow 8Gi"));
        assert_eq!(
            parse_raise_allow_memory("(Recommended) Allow 8Gi"),
            Some(8 * gib)
        );
        assert_eq!(
            parse_raise_allow_memory("  (recommended)  Allow 16G  "),
            Some(16 * gib)
        );
        assert_eq!(parse_raise_allow_memory("Allow 8Gi"), Some(8 * gib));

        assert!(is_raise_allow_label("(Recommended) Allow 4 CPUs"));
        assert_eq!(parse_raise_allow_cpu("(Recommended) Allow 4 CPUs"), Some(4));
        assert_eq!(
            parse_raise_allow_memory("(Recommended) Allow 24Gi and 8 CPUs"),
            Some(24 * gib)
        );
        assert_eq!(
            parse_raise_allow_cpu("(Recommended) Allow 24Gi and 8 CPUs"),
            Some(8)
        );

        // Unrecognized prefixes still do not match.
        assert!(!is_raise_allow_label("(Other) Allow 8Gi"));
        assert_eq!(parse_raise_allow_memory("(Other) Allow 8Gi"), None);
        assert_eq!(parse_raise_allow_cpu("(Other) Allow 4 CPUs"), None);

        let now = Utc::now();
        let answers = vec![Answer {
            id: "a-rec".into(),
            question: "Raise pod memory to 8Gi?".into(),
            label: "(Recommended) Allow 8Gi".into(),
            at: now - chrono::Duration::seconds(10),
            by_agent: false,
        }];
        let ok = verify_thread_raise_approval(&answers, Some(8 * gib), None).unwrap();
        assert_eq!(ok.id, "a-rec");
        assert!(verify_thread_raise_approval(&answers, Some(16 * gib), None).is_err());
    }
}

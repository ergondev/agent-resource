use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

/// Agent metadata discovered from `/proc/<pid>` for a cgroup unit.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AgentInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cwd: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pane: String,
}

/// Extracts `--session <id>` or `--resume <id>` from a command-line argument vector.
pub fn session_arg(args: &[String]) -> String {
    for (i, a) in args.iter().enumerate() {
        if let Some(v) = a
            .strip_prefix("--session=")
            .or_else(|| a.strip_prefix("--resume="))
            && !v.is_empty()
        {
            return v.to_string();
        }
        if (a == "--session" || a == "--resume" || a == "-r")
            && let Some(next) = args.get(i + 1)
            && !next.starts_with('-')
            && !next.is_empty()
        {
            return next.clone();
        }
    }
    String::new()
}

/// Inspects a list of PIDs in `/proc` to identify an agent session (Claude, Codex, OpenCode, T3).
pub fn inspect_pids(proc_root: &Path, pids: &[i32]) -> AgentInfo {
    let mut info = AgentInfo::default();
    for &pid in pids {
        let pdir = proc_root.join(pid.to_string());
        let cmdline = match fs::read(pdir.join("cmdline")) {
            Ok(b) if !b.is_empty() => b,
            _ => continue,
        };
        let args: Vec<String> = cmdline
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        if args.is_empty() {
            continue;
        }
        let bin = Path::new(&args[0])
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&args[0])
            .to_ascii_lowercase();

        let kind = if bin.contains("claude") || args.iter().any(|a| a.contains("claude-code")) {
            "claude"
        } else if bin.contains("codex") {
            "codex"
        } else if bin.contains("opencode") {
            "opencode"
        } else if bin.contains("t3") || args.iter().any(|a| a.contains("t3-code")) {
            "t3"
        } else {
            continue;
        };

        info.kind = kind.to_string();
        if info.session.is_empty() {
            info.session = session_arg(&args);
        }
        if info.cwd.is_empty()
            && let Ok(cwd) = fs::read_link(pdir.join("cwd"))
        {
            info.cwd = cwd.to_string_lossy().into_owned();
            if let Some(proj) = cwd.file_name().and_then(|s| s.to_str()) {
                info.project = proj.to_string();
            }
        }
        break;
    }
    info
}

/// Produces a friendly display label for an agent unit.
pub fn agent_display_name(unit: &str, info: &AgentInfo) -> String {
    if !info.name.is_empty() {
        return info.name.clone();
    }
    if !info.project.is_empty() && !info.kind.is_empty() {
        return format!("{} ({})", info.project, info.kind);
    }
    if !info.kind.is_empty() {
        return info.kind.clone();
    }
    unit.to_string()
}

/// Formats a T3 display name from thread title and session id.
pub fn t3_display_name(title: &str, session: &str) -> String {
    let t = title.trim();
    if !t.is_empty() {
        t.to_string()
    } else {
        session.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_session_arg() {
        let args: Vec<String> = ["claude", "--resume", "sess-42"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(session_arg(&args), "sess-42");
        let args2: Vec<String> = ["claude", "--session=abc"]
            .into_iter()
            .map(String::from)
            .collect();
        assert_eq!(session_arg(&args2), "abc");
    }
}

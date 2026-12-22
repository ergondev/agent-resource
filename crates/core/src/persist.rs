use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes `data` atomically to `path` via a temporary file in the same directory
/// followed by `rename`.
pub fn write_atomic(path: &Path, data: &[u8], prefix: &str, mode: Option<u32>) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let mut last_err = None;
    for _ in 0..32 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = dir.join(format!("{prefix}{pid}-{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        match opts.open(&tmp_path) {
            Ok(mut f) => {
                let res = (|| -> io::Result<()> {
                    f.write_all(data)?;
                    f.flush()?;
                    drop(f);
                    if let Some(m) = mode {
                        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(m))?;
                    }
                    fs::rename(&tmp_path, path)?;
                    Ok(())
                })();
                if res.is_err() {
                    let _ = fs::remove_file(&tmp_path);
                }
                return res;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "temp collision")))
}

/// Copies files listed in `names` from `legacy_dir` into `dest_dir` if they do
/// not already exist in `dest_dir`. Never replaces an existing file or writes
/// to `legacy_dir`.
pub fn import_legacy_files(legacy_dir: &Path, dest_dir: &Path, names: &[String]) -> Vec<String> {
    let mut imported = Vec::new();
    for name in names {
        if name.is_empty()
            || name == "."
            || name == ".."
            || Path::new(name).file_name().and_then(|s| s.to_str()) != Some(name.as_str())
        {
            continue;
        }
        let dst = dest_dir.join(name);
        if dst.exists() {
            continue;
        }
        let Ok(bytes) = fs::read(legacy_dir.join(name)) else {
            continue;
        };
        if write_atomic(&dst, &bytes, ".agent-resource-import-", Some(0o640)).is_ok() {
            imported.push(name.clone());
        }
    }
    imported
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PersistedState {
    #[serde(default)]
    pub changes: Vec<serde_json::Value>,
    #[serde(default)]
    pub raised: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub overrides: HashMap<String, HashMap<String, u64>>,
    #[serde(default, rename = "usedApprovals")]
    pub used_approvals: HashMap<String, DateTime<Utc>>,
    #[serde(
        default,
        rename = "defaultApplied",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub default_applied: HashMap<String, serde_json::Value>,
    #[serde(
        default,
        rename = "podRaised",
        skip_serializing_if = "HashMap::is_empty"
    )]
    pub pod_raised: HashMap<String, serde_json::Value>,
}

pub const MAX_CHANGES: usize = 100;

/// Loads persisted state from `state_file`, falling back to `legacy_file` once
/// when `state_file` does not exist. Returns `(state, imported_from_legacy)`.
pub fn load_state(
    state_file: &Path,
    legacy_file: Option<&Path>,
) -> io::Result<(PersistedState, bool)> {
    let (bytes, imported) = match fs::read(state_file) {
        Ok(b) => (b, false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(legacy) = legacy_file
                && let Ok(lb) = fs::read(legacy)
            {
                (lb, true)
            } else {
                return Ok((PersistedState::default(), false));
            }
        }
        Err(e) => return Err(e),
    };
    let mut st: PersistedState = serde_json::from_slice(&bytes)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if st.changes.len() > MAX_CHANGES {
        let start = st.changes.len() - MAX_CHANGES;
        st.changes = st.changes.split_off(start);
    }
    Ok((st, imported))
}

pub fn save_state(state_file: &Path, state: &PersistedState) -> io::Result<()> {
    let bytes =
        serde_json::to_vec(state).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    write_atomic(state_file, &bytes, ".agent-resource-state-", None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn atomic_save_and_load_state() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("state.json");
        let (empty, imported) = load_state(&path, None).unwrap();
        assert!(!imported);
        assert!(empty.changes.is_empty());

        let mut st = PersistedState::default();
        st.overrides.insert(
            "unit.scope".into(),
            HashMap::from([("MemoryMax".into(), 1024)]),
        );
        save_state(&path, &st).unwrap();

        let (loaded, imported) = load_state(&path, None).unwrap();
        assert!(!imported);
        assert_eq!(loaded, st);
    }

    #[test]
    fn legacy_import_and_copy() {
        let dir = tempdir().unwrap();
        let legacy = dir.path().join("legacy");
        let current = dir.path().join("current");
        fs::create_dir_all(&legacy).unwrap();
        fs::create_dir_all(&current).unwrap();

        fs::write(legacy.join("default.json"), b"{\"a\":1}").unwrap();
        fs::write(current.join("keep.json"), b"new").unwrap();
        fs::write(legacy.join("keep.json"), b"old").unwrap();

        let copied = import_legacy_files(
            &legacy,
            &current,
            &[
                "default.json".into(),
                "keep.json".into(),
                "../escape".into(),
                "missing.json".into(),
            ],
        );
        assert_eq!(copied, vec!["default.json".to_string()]);
        assert_eq!(
            fs::read(current.join("default.json")).unwrap(),
            b"{\"a\":1}"
        );
        assert_eq!(fs::read(current.join("keep.json")).unwrap(), b"new");
    }
}

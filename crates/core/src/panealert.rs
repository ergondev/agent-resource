use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Per-pane alert JSON written for tmux/herdr status bars.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PaneAlert {
    pub unit: String,
    pub severity: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub pane: String,
}

/// Directory storing one JSON file per active pane alert.
#[derive(Debug, Clone)]
pub struct PaneAlertDir {
    pub dir: PathBuf,
}

/// Sanitizes a pane/unit identifier into a safe filename `<clean>.json`.
pub fn pane_file_name(id: &str) -> String {
    let clean: String = id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('.');
    if trimmed.is_empty() {
        "pane.json".to_string()
    } else {
        format!("{trimmed}.json")
    }
}

impl PaneAlertDir {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Reconciles the directory contents with the current list of `alerts`.
    pub fn update(&self, alerts: &[PaneAlert]) -> Result<(), String> {
        if self.dir.as_os_str().is_empty() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir).map_err(|e| format!("create pane alert dir: {e}"))?;

        let mut keep = HashSet::new();
        for a in alerts {
            let key = if a.pane.is_empty() { &a.unit } else { &a.pane };
            let name = pane_file_name(key);
            keep.insert(name.clone());
            let target = self.dir.join(&name);
            let tmp = self.dir.join(format!(".{name}.tmp"));
            let data = serde_json::to_vec(a).map_err(|e| e.to_string())?;
            fs::write(&tmp, data).map_err(|e| e.to_string())?;
            fs::rename(&tmp, &target).map_err(|e| e.to_string())?;
        }

        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(s) = name.to_str() else { continue };
                if s.ends_with(".json") && !keep.contains(s) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }

    pub fn path(&self) -> &Path {
        &self.dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn pane_alert_dir_writes_and_prunes() {
        let dir = tempdir().unwrap();
        let store = PaneAlertDir::new(dir.path());
        store
            .update(&[PaneAlert {
                unit: "agents-a.slice".into(),
                severity: "warning".into(),
                message: "high ram".into(),
                pane: "%1".into(),
            }])
            .unwrap();
        assert!(dir.path().join("_1.json").exists());
        store.update(&[]).unwrap();
        assert!(!dir.path().join("_1.json").exists());
    }
}

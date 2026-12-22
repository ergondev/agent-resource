use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Persisted default limits for a backend or orchestrator layer.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackendDefaults {
    #[serde(default)]
    pub units: HashMap<String, HashMap<String, String>>,
    #[serde(default)]
    pub env: HashMap<String, String>,
}

/// Trait for reading and writing persisted defaults.
pub trait DefaultsStore: Send + Sync {
    fn read(&self) -> Result<BackendDefaults, String>;
    fn write(&self, defaults: &BackendDefaults) -> Result<(), String>;
}

/// Stores systemd drop-in `.conf` files under a systemd user config directory.
#[derive(Debug, Clone)]
pub struct DropInDefaults {
    pub dir: PathBuf,
    pub drop_in_name: String,
}

fn validate_unit_name(unit: &str) -> Result<(), String> {
    if unit.is_empty()
        || unit == "."
        || unit == ".."
        || unit.contains("..")
        || !unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'-'))
    {
        return Err(format!("invalid systemd unit name: {unit:?}"));
    }
    Ok(())
}

fn validate_drop_in_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'-'))
    {
        return Err(format!("invalid drop-in filename: {name:?}"));
    }
    Ok(())
}

fn validate_property_kv(key: &str, value: &str) -> Result<(), String> {
    if key.is_empty()
        || key.contains(['\n', '\r', '\0', '='])
        || key.bytes().any(|b| b.is_ascii_control())
    {
        return Err(format!("invalid systemd property key: {key:?}"));
    }
    if value.contains(['\n', '\r', '\0']) {
        return Err(format!("invalid systemd property value for {key:?}"));
    }
    Ok(())
}

impl DropInDefaults {
    pub fn new(dir: impl Into<PathBuf>, drop_in_name: impl Into<String>) -> Self {
        Self {
            dir: dir.into(),
            drop_in_name: drop_in_name.into(),
        }
    }

    pub fn write_unit(
        &self,
        unit: &str,
        props: &HashMap<String, String>,
    ) -> Result<PathBuf, String> {
        validate_unit_name(unit)?;
        validate_drop_in_name(&self.drop_in_name)?;
        let unit_dir = self.dir.join(format!("{unit}.d"));
        let mut keys: Vec<&String> = props.keys().collect();
        keys.sort();
        let mut content = String::from("[Slice]\n");
        if unit.ends_with(".service") {
            content = String::from("[Service]\n");
        } else if unit.ends_with(".scope") {
            content = String::from("[Scope]\n");
        }
        for k in keys {
            let v = &props[k];
            validate_property_kv(k, v)?;
            if !v.is_empty() {
                content.push_str(&format!("{k}={v}\n"));
            }
        }
        fs::create_dir_all(&unit_dir).map_err(|e| format!("create drop-in dir: {e}"))?;
        let target = unit_dir.join(&self.drop_in_name);
        let tmp = unit_dir.join(format!(".{}.tmp", self.drop_in_name));
        fs::write(&tmp, content).map_err(|e| format!("write drop-in: {e}"))?;
        fs::rename(&tmp, &target).map_err(|e| format!("rename drop-in: {e}"))?;
        Ok(target)
    }
}

/// Reads and writes `KEY=VALUE` environment default files.
#[derive(Debug, Clone)]
pub struct EnvFileDefaults {
    pub path: PathBuf,
}

impl EnvFileDefaults {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn read_env(&self) -> Result<HashMap<String, String>, String> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&self.path).map_err(|e| format!("read env file: {e}"))?;
        let mut out = HashMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                out.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        Ok(out)
    }

    pub fn write_env(&self, map: &HashMap<String, String>) -> Result<(), String> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create env dir: {e}"))?;
        }
        let mut keys: Vec<&String> = map.keys().collect();
        keys.sort();
        let mut out = String::new();
        for k in keys {
            out.push_str(&format!("{k}={}\n", map[k]));
        }
        let tmp = self.path.with_extension("tmp");
        fs::write(&tmp, out).map_err(|e| format!("write env file: {e}"))?;
        fs::rename(&tmp, &self.path).map_err(|e| format!("rename env file: {e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn dropin_and_env_roundtrip() {
        let dir = tempdir().unwrap();
        let dropins = DropInDefaults::new(dir.path(), "50-agent-resource.conf");
        let props = HashMap::from([("MemoryHigh".into(), "8G".into())]);
        let path = dropins.write_unit("agents.slice", &props).unwrap();
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("[Slice]"));
        assert!(text.contains("MemoryHigh=8G"));

        let env_store = EnvFileDefaults::new(dir.path().join("defaults.env"));
        env_store
            .write_env(&HashMap::from([("AGENT_MEM_HIGH".into(), "8G".into())]))
            .unwrap();
        assert_eq!(env_store.read_env().unwrap()["AGENT_MEM_HIGH"], "8G");
    }

    #[test]
    fn dropin_rejects_unit_path_traversal_and_unsafe_names() {
        let dir = tempdir().unwrap();
        let dropins = DropInDefaults::new(dir.path(), "50-agent-resource.conf");
        let props = HashMap::from([("MemoryHigh".into(), "8G".into())]);

        for bad_unit in [
            "",
            ".",
            "..",
            "../evil.service",
            "sub/unit.service",
            "sub\\unit.service",
            "evil..unit.service",
            "bad\0unit.service",
            "bad\nunit.service",
            "bad unit.service",
        ] {
            assert!(
                dropins.write_unit(bad_unit, &props).is_err(),
                "expected error for unit {bad_unit:?}"
            );
        }

        let bad_dropin = DropInDefaults::new(dir.path(), "../escape.conf");
        assert!(bad_dropin.write_unit("agents.slice", &props).is_err());
    }

    #[test]
    fn dropin_rejects_newline_and_nul_injection_in_properties() {
        let dir = tempdir().unwrap();
        let dropins = DropInDefaults::new(dir.path(), "50-agent-resource.conf");

        let newline_val =
            HashMap::from([("MemoryHigh".into(), "8G\nExecStartPre=/bin/true".into())]);
        assert!(dropins.write_unit("agents.service", &newline_val).is_err());

        let cr_val = HashMap::from([("MemoryHigh".into(), "8G\rExecStartPre=/bin/true".into())]);
        assert!(dropins.write_unit("agents.service", &cr_val).is_err());

        let nul_val = HashMap::from([("MemoryHigh".into(), "8G\0".into())]);
        assert!(dropins.write_unit("agents.service", &nul_val).is_err());

        let newline_key = HashMap::from([("MemoryHigh\nExecStartPre".into(), "8G".into())]);
        assert!(dropins.write_unit("agents.service", &newline_key).is_err());
    }
}

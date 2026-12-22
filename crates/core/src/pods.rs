use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::cgroup::{Reader, read_kv, read_trim};
use crate::units::{Bytes, parse_cgroup_value};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PodClass {
    pub class: String,
    pub pods: usize,
    pub current: u64,
    pub anon: u64,
    pub file: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PodMemory {
    pub current: u64,
    pub max: Bytes,
    pub classes: Vec<PodClass>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

fn is_pod_slice(name: &str) -> bool {
    name.starts_with("kubepods-")
        && name.contains("pod")
        && name.ends_with(".slice")
        && name != "kubepods-burstable.slice"
        && name != "kubepods-besteffort.slice"
}

fn add_pod_dir(c: &mut PodClass, dir: &Path) {
    if let Ok(v) = read_trim(&dir.join("memory.current"))
        && let Ok(n) = v.parse::<u64>()
    {
        c.current += n;
    }
    let st = read_kv(&dir.join("memory.stat"));
    c.anon += st.get("anon").copied().unwrap_or(0);
    c.file += st.get("file").copied().unwrap_or(0);
}

fn list_pod_slices(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
        .filter(|e| e.file_name().to_str().map(is_pod_slice).unwrap_or(false))
        .map(|e| e.path())
        .collect()
}

impl Reader {
    /// Reads `<root>/<slice>` (e.g. `kubepods.slice`). Returns `None` when `slice` is empty.
    pub fn pod_memory(&self, slice: &str) -> Option<PodMemory> {
        if slice.is_empty() {
            return None;
        }
        let top = self.root.join(slice);
        let mut pm = PodMemory::default();
        match read_trim(&top.join("memory.current")) {
            Ok(s) => pm.current = s.parse().unwrap_or(0),
            Err(e) => {
                pm.error = e.to_string();
                return Some(pm);
            }
        }
        pm.max = Bytes::unlimited();
        if let Ok(v) = read_trim(&top.join("memory.max"))
            && let Ok(b) = parse_cgroup_value(&v)
        {
            pm.max = b;
        }

        let mut g = PodClass {
            class: "guaranteed".to_string(),
            ..PodClass::default()
        };
        for p in list_pod_slices(&top) {
            g.pods += 1;
            add_pod_dir(&mut g, &p);
        }
        pm.classes.push(g);

        for cl in ["burstable", "besteffort"] {
            let mut c = PodClass {
                class: cl.to_string(),
                ..PodClass::default()
            };
            let dir = top.join(format!("kubepods-{cl}.slice"));
            if dir.is_dir() {
                add_pod_dir(&mut c, &dir);
                c.pods = list_pod_slices(&dir).len();
            }
            pm.classes.push(c);
        }
        Some(pm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn read_pod_memory_classes() {
        let dir = tempdir().unwrap();
        let top = dir.path().join("kubepods.slice");
        let gpod = top.join("kubepods-pod123.slice");
        let burstable = top.join("kubepods-burstable.slice");
        let bpod = burstable.join("kubepods-burstable-pod456.slice");
        fs::create_dir_all(&gpod).unwrap();
        fs::create_dir_all(&bpod).unwrap();

        fs::write(top.join("memory.current"), "1000\n").unwrap();
        fs::write(top.join("memory.max"), "max\n").unwrap();
        fs::write(gpod.join("memory.current"), "300\n").unwrap();
        fs::write(gpod.join("memory.stat"), "anon 200\nfile 100\n").unwrap();
        fs::write(burstable.join("memory.current"), "700\n").unwrap();
        fs::write(burstable.join("memory.stat"), "anon 500\nfile 200\n").unwrap();

        let reader = Reader {
            root: dir.path().to_path_buf(),
            ..Reader::default()
        };
        let pm = reader.pod_memory("kubepods.slice").unwrap();
        assert_eq!(pm.current, 1000);
        assert!(pm.max.inf);
        assert_eq!(pm.classes.len(), 3);
        assert_eq!(pm.classes[0].class, "guaranteed");
        assert_eq!(pm.classes[0].pods, 1);
        assert_eq!(pm.classes[0].current, 300);
        assert_eq!(pm.classes[1].class, "burstable");
        assert_eq!(pm.classes[1].pods, 1);
        assert_eq!(pm.classes[1].current, 700);
        assert_eq!(pm.classes[2].class, "besteffort");
        assert_eq!(pm.classes[2].pods, 0);
    }
}

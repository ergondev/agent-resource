use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maps a host-visible path prefix to a container-mounted path prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMap {
    pub from: String,
    pub to: String,
}

/// Resolved project favicon bytes and MIME type.
#[derive(Debug, Clone)]
pub struct ProjectIcon {
    pub content_type: &'static str,
    pub bytes: Vec<u8>,
}

const MAX_ICON_BYTES: u64 = 256 << 10;

/// Parses comma-separated `from=to` or plain root paths from `PROJECT_ICON_ROOTS`.
pub fn parse_icon_roots(raw: &str) -> Vec<PathMap> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|entry| {
            if let Some((from, to)) = entry.split_once('=') {
                PathMap {
                    from: from.trim().to_string(),
                    to: to.trim().to_string(),
                }
            } else {
                PathMap {
                    from: entry.to_string(),
                    to: entry.to_string(),
                }
            }
        })
        .collect()
}

/// Resolves a project icon (`favicon.svg`, `favicon.png`, `favicon.ico`, `icon.svg`, `icon.png`)
/// under one of the allowed `roots`. Prevents path traversal outside `roots`.
pub fn resolve_icon(project_path: &str, roots: &[PathMap]) -> Option<ProjectIcon> {
    let trimmed = project_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let (canon_base, mapped): (PathBuf, PathBuf) = roots.iter().find_map(|pm| {
        let rest = trimmed.strip_prefix(&pm.from)?;
        if !rest.is_empty() && !rest.starts_with('/') {
            return None;
        }
        let rel = rest.trim_start_matches('/');
        let base = Path::new(&pm.to);
        let candidate = if rel.is_empty() {
            base.to_path_buf()
        } else {
            base.join(rel)
        };
        let canon_base = fs::canonicalize(base).ok()?;
        let canon_cand = fs::canonicalize(&candidate).ok()?;
        if canon_cand.starts_with(&canon_base) {
            Some((canon_base, canon_cand))
        } else {
            None
        }
    })?;

    for (name, mime) in [
        ("favicon.svg", "image/svg+xml"),
        ("favicon.png", "image/png"),
        ("favicon.ico", "image/x-icon"),
        ("icon.svg", "image/svg+xml"),
        ("icon.png", "image/png"),
    ] {
        let p = mapped.join(name);
        let Ok(canon_icon) = fs::canonicalize(&p) else {
            continue;
        };
        if !canon_icon.starts_with(&canon_base) || !canon_icon.starts_with(&mapped) {
            continue;
        }
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let Ok(file) = opts.open(&canon_icon) else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_ICON_BYTES {
            continue;
        }
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        if file
            .take(MAX_ICON_BYTES + 1)
            .read_to_end(&mut bytes)
            .is_ok()
            && (bytes.len() as u64) <= MAX_ICON_BYTES
        {
            return Some(ProjectIcon {
                content_type: mime,
                bytes,
            });
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resolves_icon_within_allowed_root() {
        let dir = tempdir().unwrap();
        let proj = dir.path().join("my-app");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("favicon.svg"), b"<svg/>").unwrap();

        let roots = parse_icon_roots(&format!("/host/repos={}", dir.path().display()));
        let icon = resolve_icon("/host/repos/my-app", &roots).unwrap();
        assert_eq!(icon.content_type, "image/svg+xml");
        assert_eq!(icon.bytes, b"<svg/>");
        assert!(resolve_icon("/host/repos/../etc", &roots).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_icon_outside_project_root() {
        use std::os::unix::fs::symlink;

        let allowed = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let secret = outside.path().join("secret.svg");
        fs::write(&secret, b"<svg>secret</svg>").unwrap();

        let proj = allowed.path().join("my-app");
        fs::create_dir_all(&proj).unwrap();
        symlink(&secret, proj.join("favicon.svg")).unwrap();

        let roots = parse_icon_roots(&format!("/host/repos={}", allowed.path().display()));
        assert!(resolve_icon("/host/repos/my-app", &roots).is_none());
    }
}

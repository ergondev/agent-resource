use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::PathBuf;
use std::sync::LazyLock;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use regex::Regex;
use serde::Deserialize;
use thiserror::Error;

use crate::kube::{KubeApi, KubeError};

/// Maximum file size read by the host field reader (1 MiB).
pub const HOST_FIELD_MAX_FILE: usize = 1 << 20;
/// Maximum value length (matching Go's `secretMaxValue` = 60_000).
pub const HOST_FIELD_MAX_VALUE: usize = 60_000;
/// HTTP path served by the host field reader.
pub const HOST_FIELD_PATH: &str = "/field";

pub const HOST_FIELD_OK: &str = "ok";
pub const HOST_FIELD_NO_FILE: &str = "no_file";
pub const HOST_FIELD_BAD_FILE: &str = "bad_file";
pub const HOST_FIELD_NO_FIELD: &str = "no_field";
pub const HOST_FIELD_BAD_FIELD: &str = "bad_field";
pub const HOST_FIELD_API_ERROR: &str = "api_error";

pub const HOST_FIELD_METRIC_RESULTS: [&str; 7] = [
    HOST_FIELD_OK,
    HOST_FIELD_NO_FILE,
    HOST_FIELD_BAD_FILE,
    HOST_FIELD_NO_FIELD,
    HOST_FIELD_BAD_FIELD,
    HOST_FIELD_API_ERROR,
    "unauthorized",
];

static K8S_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$").expect("valid regex"));
static K8S_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,253}$").expect("valid regex"));

#[derive(Debug, Error)]
pub enum HostFieldConfigError {
    #[error("{0}")]
    Invalid(String),
}

/// One file JSON field or one Kubernetes Secret key that this reader may read.
#[derive(Clone)]
pub struct HostFieldSource {
    pub name: String,
    pub file: PathBuf,
    pub path: Vec<String>,
    pub secret_namespace: String,
    pub secret_name: String,
    pub secret_key: String,
    pub api: Option<KubeApi>,
}

/// Validates that `v` is one printable line: non-empty, <= `HOST_FIELD_MAX_VALUE`,
/// and no space, control character, or DEL (`0x7f`).
pub fn check_host_field_value(v: &str) -> (String, &'static str) {
    if v.is_empty() || v.len() > HOST_FIELD_MAX_VALUE || v.chars().any(|c| c <= ' ' || c == '\x7f')
    {
        return (String::new(), HOST_FIELD_BAD_FIELD);
    }
    (v.to_string(), HOST_FIELD_OK)
}

#[derive(Deserialize)]
struct SecretResponse {
    #[serde(default)]
    data: HashMap<String, String>,
}

impl HostFieldSource {
    /// Parses `HOST_FIELD_NAME` with either `HOST_FIELD_FILE` + `HOST_FIELD_PATH`
    /// or `HOST_FIELD_K8S_SECRET` (`namespace/name`) + `HOST_FIELD_K8S_KEY`.
    /// Both together are refused.
    pub fn from_env<F: Fn(&str) -> String>(getenv: F) -> Result<Self, HostFieldConfigError> {
        let name = getenv("HOST_FIELD_NAME");
        let file = getenv("HOST_FIELD_FILE");
        let secret_ref = getenv("HOST_FIELD_K8S_SECRET");

        if !secret_ref.is_empty() {
            let (ns, sname) = secret_ref.split_once('/').ok_or_else(|| {
                HostFieldConfigError::Invalid(
                    "a Secret source needs HOST_FIELD_NAME, HOST_FIELD_K8S_SECRET as namespace/name and HOST_FIELD_K8S_KEY, and no HOST_FIELD_FILE".to_string(),
                )
            })?;
            let skey = getenv("HOST_FIELD_K8S_KEY");
            if name.is_empty()
                || !file.is_empty()
                || !K8S_NAME_RE.is_match(ns)
                || !K8S_NAME_RE.is_match(sname)
                || !K8S_KEY_RE.is_match(&skey)
            {
                return Err(HostFieldConfigError::Invalid(
                    "a Secret source needs HOST_FIELD_NAME, HOST_FIELD_K8S_SECRET as namespace/name and HOST_FIELD_K8S_KEY, and no HOST_FIELD_FILE".to_string(),
                ));
            }
            return Ok(Self {
                name,
                file: PathBuf::new(),
                path: Vec::new(),
                secret_namespace: ns.to_string(),
                secret_name: sname.to_string(),
                secret_key: skey,
                api: None,
            });
        }

        if name.is_empty() || file.is_empty() {
            return Err(HostFieldConfigError::Invalid(
                "HOST_FIELD_NAME and HOST_FIELD_FILE are required".to_string(),
            ));
        }
        let path_raw = getenv("HOST_FIELD_PATH");
        let path: Vec<String> = serde_json::from_str(&path_raw).map_err(|_| {
            HostFieldConfigError::Invalid(
                r#"HOST_FIELD_PATH must be a JSON array of keys, for example ["credentials","app.terraform.io","token"]"#.to_string(),
            )
        })?;
        if path.is_empty() {
            return Err(HostFieldConfigError::Invalid(
                r#"HOST_FIELD_PATH must be a JSON array of keys, for example ["credentials","app.terraform.io","token"]"#.to_string(),
            ));
        }
        Ok(Self {
            name,
            file: PathBuf::from(file),
            path,
            secret_namespace: String::new(),
            secret_name: String::new(),
            secret_key: String::new(),
            api: None,
        })
    }

    /// Reads the field value and returns `(value, code)`. `value` is empty unless `code == HOST_FIELD_OK`.
    pub async fn read_field(&self) -> (String, &'static str) {
        if !self.secret_name.is_empty() {
            return self.read_secret_key().await;
        }
        self.read_file_field()
    }

    async fn read_secret_key(&self) -> (String, &'static str) {
        let Some(api) = &self.api else {
            return (String::new(), HOST_FIELD_API_ERROR);
        };
        if !K8S_NAME_RE.is_match(&self.secret_namespace)
            || !K8S_NAME_RE.is_match(&self.secret_name)
            || !K8S_KEY_RE.is_match(&self.secret_key)
        {
            return (String::new(), HOST_FIELD_API_ERROR);
        }
        let path = format!(
            "/api/v1/namespaces/{}/secrets/{}",
            self.secret_namespace, self.secret_name
        );
        let res: Result<SecretResponse, KubeError> = api
            .do_json::<(), SecretResponse>(
                reqwest::Method::GET,
                &path,
                None,
                None,
                Some(Duration::from_secs(4)),
            )
            .await;
        let sec = match res {
            Ok(s) => s,
            Err(KubeError::Status { status: 404, .. }) => {
                return (String::new(), HOST_FIELD_NO_FILE);
            }
            Err(_) => return (String::new(), HOST_FIELD_API_ERROR),
        };
        let Some(enc) = sec.data.get(&self.secret_key) else {
            return (String::new(), HOST_FIELD_NO_FIELD);
        };
        let Ok(raw) = BASE64_STANDARD.decode(enc) else {
            return (String::new(), HOST_FIELD_BAD_FIELD);
        };
        let Ok(val) = String::from_utf8(raw) else {
            return (String::new(), HOST_FIELD_BAD_FIELD);
        };
        check_host_field_value(&val)
    }

    fn read_file_field(&self) -> (String, &'static str) {
        let meta = match fs::symlink_metadata(&self.file) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (String::new(), HOST_FIELD_NO_FILE);
            }
            Err(_) => return (String::new(), HOST_FIELD_BAD_FILE),
        };
        // Refuse symlinks, non-regular files, and oversized files.
        if !meta.file_type().is_file() || meta.len() > HOST_FIELD_MAX_FILE as u64 {
            return (String::new(), HOST_FIELD_BAD_FILE);
        }
        let Ok(file) = File::open(&self.file) else {
            return (String::new(), HOST_FIELD_BAD_FILE);
        };
        let mut raw = Vec::new();
        let mut limited = file.take((HOST_FIELD_MAX_FILE + 1) as u64);
        if limited.read_to_end(&mut raw).is_err() || raw.len() > HOST_FIELD_MAX_FILE {
            return (String::new(), HOST_FIELD_BAD_FILE);
        }
        let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return (String::new(), HOST_FIELD_BAD_FILE);
        };
        let mut cur = &doc;
        for k in &self.path {
            let Some(obj) = cur.as_object() else {
                return (String::new(), HOST_FIELD_NO_FIELD);
            };
            let Some(next) = obj.get(k) else {
                return (String::new(), HOST_FIELD_NO_FIELD);
            };
            cur = next;
        }
        let Some(v) = cur.as_str() else {
            return (String::new(), HOST_FIELD_BAD_FIELD);
        };
        check_host_field_value(v)
    }
}

/// Maps a non-OK host field result code to its HTTP status code.
pub fn host_field_error_status(code: &str) -> u16 {
    match code {
        HOST_FIELD_BAD_FILE | HOST_FIELD_BAD_FIELD => 422,
        HOST_FIELD_API_ERROR => 502,
        _ => 404,
    }
}

/// Renders the Prometheus exposition metrics for `host-field-reader`.
pub fn format_host_field_metrics(
    source_name: &str,
    probe_code: &str,
    counts: &HashMap<String, u64>,
    draining: bool,
) -> String {
    let present = i32::from(probe_code == HOST_FIELD_OK);
    let file_there = i32::from(probe_code != HOST_FIELD_NO_FILE);
    let up = i32::from(!draining);
    let qname = format!("{source_name:?}");

    let mut out = String::new();
    out.push_str("# HELP agent_host_field_source_file_present 1 when the file of the host field source exists.\n");
    out.push_str("# TYPE agent_host_field_source_file_present gauge\n");
    out.push_str(&format!(
        "agent_host_field_source_file_present{{source={qname}}} {file_there}\n"
    ));
    out.push_str("# HELP agent_host_field_source_field_present 1 when the file holds a valid field. The value is never exported.\n");
    out.push_str("# TYPE agent_host_field_source_field_present gauge\n");
    out.push_str(&format!(
        "agent_host_field_source_field_present{{source={qname}}} {present}\n"
    ));
    out.push_str("# HELP agent_host_field_reader_requests_total Requests to this host field reader since start, by source and result.\n");
    out.push_str("# TYPE agent_host_field_reader_requests_total counter\n");
    for res in HOST_FIELD_METRIC_RESULTS {
        let count = counts.get(res).copied().unwrap_or(0);
        out.push_str(&format!(
            "agent_host_field_reader_requests_total{{source={qname},result={res:?}}} {count}\n"
        ));
    }
    out.push_str(
        "# HELP agent_host_field_reader_up 1 while this reader serves (0 while it drains).\n",
    );
    out.push_str("# TYPE agent_host_field_reader_up gauge\n");
    out.push_str(&format!(
        "agent_host_field_reader_up{{source={qname}}} {up}\n"
    ));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn check_value_rules() {
        assert_eq!(
            check_host_field_value("abc-123_XYZ"),
            ("abc-123_XYZ".to_string(), HOST_FIELD_OK)
        );
        assert_eq!(
            check_host_field_value(""),
            (String::new(), HOST_FIELD_BAD_FIELD)
        );
        assert_eq!(
            check_host_field_value("has space"),
            (String::new(), HOST_FIELD_BAD_FIELD)
        );
        assert_eq!(
            check_host_field_value("has\nnewline"),
            (String::new(), HOST_FIELD_BAD_FIELD)
        );
        assert_eq!(
            check_host_field_value("has\x7fdel"),
            (String::new(), HOST_FIELD_BAD_FIELD)
        );
        let too_long = "a".repeat(HOST_FIELD_MAX_VALUE + 1);
        assert_eq!(
            check_host_field_value(&too_long),
            (String::new(), HOST_FIELD_BAD_FIELD)
        );
    }

    #[tokio::test]
    async fn read_file_field_cases() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("creds.json");
        fs::write(
            &path,
            r#"{"credentials":{"app.terraform.io":{"token":"secret-tok"}}}"#,
        )
        .unwrap();

        let src = HostFieldSource {
            name: "tf".into(),
            file: path.clone(),
            path: vec![
                "credentials".into(),
                "app.terraform.io".into(),
                "token".into(),
            ],
            secret_namespace: String::new(),
            secret_name: String::new(),
            secret_key: String::new(),
            api: None,
        };
        assert_eq!(
            src.read_field().await,
            ("secret-tok".to_string(), HOST_FIELD_OK)
        );

        // Symlink refused
        let link = dir.path().join("link.json");
        symlink(&path, &link).unwrap();
        let mut link_src = src.clone();
        link_src.file = link;
        assert_eq!(
            link_src.read_field().await,
            (String::new(), HOST_FIELD_BAD_FILE)
        );

        // Missing file
        let mut missing_src = src.clone();
        missing_src.file = dir.path().join("missing.json");
        assert_eq!(
            missing_src.read_field().await,
            (String::new(), HOST_FIELD_NO_FILE)
        );

        // Missing field
        let mut no_field_src = src.clone();
        no_field_src.path = vec!["credentials".into(), "other".into()];
        assert_eq!(
            no_field_src.read_field().await,
            (String::new(), HOST_FIELD_NO_FIELD)
        );

        // Non-string field
        let mut bad_field_src = src.clone();
        bad_field_src.path = vec!["credentials".into()];
        assert_eq!(
            bad_field_src.read_field().await,
            (String::new(), HOST_FIELD_BAD_FIELD)
        );
    }

    #[test]
    fn from_env_validation() {
        let env_file = |k: &str| match k {
            "HOST_FIELD_NAME" => "tf".into(),
            "HOST_FIELD_FILE" => "/etc/tf.json".into(),
            "HOST_FIELD_PATH" => r#"["credentials","token"]"#.into(),
            _ => String::new(),
        };
        let src = HostFieldSource::from_env(env_file).unwrap();
        assert_eq!(src.name, "tf");
        assert_eq!(src.path, vec!["credentials", "token"]);

        let env_secret = |k: &str| match k {
            "HOST_FIELD_NAME" => "app".into(),
            "HOST_FIELD_K8S_SECRET" => "app/app-secrets".into(),
            "HOST_FIELD_K8S_KEY" => "admin_token".into(),
            _ => String::new(),
        };
        let src = HostFieldSource::from_env(env_secret).unwrap();
        assert_eq!(src.secret_namespace, "app");
        assert_eq!(src.secret_name, "app-secrets");
        assert_eq!(src.secret_key, "admin_token");

        // Both file and secret refused
        let env_both = |k: &str| match k {
            "HOST_FIELD_NAME" => "app".into(),
            "HOST_FIELD_FILE" => "/etc/tf.json".into(),
            "HOST_FIELD_K8S_SECRET" => "app/app-secrets".into(),
            "HOST_FIELD_K8S_KEY" => "admin_token".into(),
            _ => String::new(),
        };
        assert!(HostFieldSource::from_env(env_both).is_err());
    }
}

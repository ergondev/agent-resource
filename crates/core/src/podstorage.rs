use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use tokio::sync::Mutex;

pub const MAX_KUBELET_SUMMARY_BYTES: usize = 16 << 20;
pub const POD_STORAGE_REFRESH: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodStorageSample {
    pub node: String,
    pub namespace: String,
    pub pod: String,
    pub pod_uid: String,
    pub used_bytes: u64,
    pub timestamp: DateTime<Utc>,
}

#[derive(Deserialize)]
struct KubeletSummary {
    #[serde(default)]
    pods: Vec<KubeletPod>,
}

#[derive(Deserialize)]
struct KubeletPod {
    #[serde(rename = "podRef")]
    pod_ref: KubeletPodRef,
    #[serde(rename = "ephemeral-storage")]
    storage: Option<KubeletStorage>,
}

#[derive(Deserialize)]
struct KubeletPodRef {
    #[serde(default)]
    name: String,
    #[serde(default)]
    namespace: String,
    #[serde(default)]
    uid: String,
}

#[derive(Deserialize)]
struct KubeletStorage {
    #[serde(rename = "usedBytes")]
    used_bytes: Option<u64>,
    time: Option<DateTime<Utc>>,
}

struct PodStorageState {
    last_fetch: Option<std::time::Instant>,
    samples: Vec<PodStorageSample>,
}

pub struct PodStorageCollector {
    node: String,
    url: String,
    token_file: PathBuf,
    max_age: chrono::Duration,
    namespaces: Vec<String>,
    client: reqwest::Client,
    state: Mutex<PodStorageState>,
}

impl PodStorageCollector {
    pub fn new(
        node: &str,
        host_ip: &str,
        port: &str,
        token_file: impl Into<PathBuf>,
        ca_file: &Path,
        max_age: Duration,
        timeout: Duration,
    ) -> Result<Self, String> {
        let node = node.trim().to_string();
        if node.is_empty() {
            return Err("NODE_NAME is required for kubelet TLS verification".to_string());
        }
        let ca_pem = fs::read(ca_file).map_err(|e| format!("read kubelet CA: {e}"))?;
        let cert = reqwest::Certificate::from_pem(&ca_pem)
            .map_err(|e| format!("kubelet CA file {:?} has no certificates: {e}", ca_file))?;

        let port_num: u16 = port
            .parse()
            .map_err(|_| format!("invalid kubelet port {port:?}"))?;
        let ip: std::net::IpAddr = host_ip
            .parse()
            .map_err(|_| format!("invalid host IP {host_ip:?}"))?;
        let addr = SocketAddr::new(ip, port_num);

        // Resolve `node` to `host_ip:port` so TLS SNI and cert verification use `node`.
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .use_rustls_tls()
            .tls_built_in_root_certs(false)
            .add_root_certificate(cert)
            .min_tls_version(reqwest::tls::Version::TLS_1_2)
            .redirect(reqwest::redirect::Policy::none())
            .resolve(&node, addr)
            .build()
            .map_err(|e| format!("build kubelet client: {e}"))?;

        let url = format!("https://{node}:{port_num}/stats/summary");
        let max_age_chrono =
            chrono::Duration::from_std(max_age).unwrap_or_else(|_| chrono::Duration::seconds(120));

        Ok(Self {
            node,
            url,
            token_file: token_file.into(),
            max_age: max_age_chrono,
            namespaces: Vec::new(),
            client,
            state: Mutex::new(PodStorageState {
                last_fetch: None,
                samples: Vec::new(),
            }),
        })
    }

    /// Restricts collected samples to pods in the given namespaces.
    /// An empty list collects pods from all namespaces.
    pub fn with_namespaces<I, S>(mut self, namespaces: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.namespaces = namespaces.into_iter().map(Into::into).collect();
        self
    }

    pub async fn collect(&self) -> Vec<PodStorageSample> {
        let mut st = self.state.lock().await;
        let now_inst = std::time::Instant::now();
        if let Some(last) = st.last_fetch
            && now_inst.duration_since(last) < POD_STORAGE_REFRESH
        {
            return self.fresh(&st.samples, Utc::now());
        }
        st.last_fetch = Some(now_inst);
        match self.fetch().await {
            Ok(data) => {
                let now = Utc::now();
                st.samples =
                    parse_pod_storage(&data, &self.node, now, self.max_age, &self.namespaces);
                self.fresh(&st.samples, Utc::now())
            }
            Err(_) => {
                st.samples.clear();
                Vec::new()
            }
        }
    }

    async fn fetch(&self) -> Result<Vec<u8>, String> {
        let token =
            fs::read_to_string(&self.token_file).map_err(|e| format!("read kubelet token: {e}"))?;
        let resp = self
            .client
            .get(&self.url)
            .bearer_auth(token.trim())
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("kubelet summary returned {}", resp.status()));
        }
        let body = resp.bytes().await.map_err(|e| e.to_string())?;
        if body.len() > MAX_KUBELET_SUMMARY_BYTES {
            return Err(format!(
                "kubelet summary exceeds {MAX_KUBELET_SUMMARY_BYTES} bytes"
            ));
        }
        Ok(body.to_vec())
    }

    fn fresh(&self, samples: &[PodStorageSample], now: DateTime<Utc>) -> Vec<PodStorageSample> {
        let min_age = chrono::Duration::seconds(-30);
        samples
            .iter()
            .filter(|s| {
                let age = now - s.timestamp;
                age >= min_age && age <= self.max_age
            })
            .cloned()
            .collect()
    }
}

pub fn parse_pod_storage(
    data: &[u8],
    node: &str,
    now: DateTime<Utc>,
    max_age: chrono::Duration,
    namespaces: &[String],
) -> Vec<PodStorageSample> {
    let Ok(summary) = serde_json::from_slice::<KubeletSummary>(data) else {
        return Vec::new();
    };
    let min_age = chrono::Duration::seconds(-30);
    let mut out = Vec::with_capacity(summary.pods.len());
    for pod in summary.pods {
        let Some(storage) = pod.storage else {
            continue;
        };
        let (Some(used_bytes), Some(ts)) = (storage.used_bytes, storage.time) else {
            continue;
        };
        let namespace_allowed = namespaces.is_empty()
            || namespaces
                .iter()
                .any(|ns| ns.as_str() == pod.pod_ref.namespace);
        if !namespace_allowed || pod.pod_ref.name.is_empty() || pod.pod_ref.uid.is_empty() {
            continue;
        }
        let age = now - ts;
        if age < min_age || age > max_age {
            continue;
        }
        out.push(PodStorageSample {
            node: node.to_string(),
            namespace: pod.pod_ref.namespace,
            pod: pod.pod_ref.name,
            pod_uid: pod.pod_ref.uid,
            used_bytes,
            timestamp: ts,
        });
    }
    out
}

pub fn service_account_ca(token_file: &Path) -> PathBuf {
    token_file
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .join("ca.crt")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pod_storage_filters_agents_and_freshness() {
        let now = Utc::now();
        let fresh_ts = (now - chrono::Duration::seconds(10)).to_rfc3339();
        let stale_ts = (now - chrono::Duration::seconds(300)).to_rfc3339();
        let body = serde_json::json!({
            "pods": [
                {
                    "podRef": {"name": "a1", "namespace": "agents", "uid": "u1"},
                    "ephemeral-storage": {"usedBytes": 12345, "time": fresh_ts}
                },
                {
                    "podRef": {"name": "a2", "namespace": "agents", "uid": "u2"},
                    "ephemeral-storage": {"usedBytes": 999, "time": stale_ts}
                },
                {
                    "podRef": {"name": "other", "namespace": "kube-system", "uid": "u3"},
                    "ephemeral-storage": {"usedBytes": 500, "time": fresh_ts}
                }
            ]
        });
        let samples = parse_pod_storage(
            &serde_json::to_vec(&body).unwrap(),
            "node-1",
            now,
            chrono::Duration::seconds(120),
            &["agents".to_string()],
        );
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].pod, "a1");
        assert_eq!(samples[0].used_bytes, 12345);

        let all_ns = parse_pod_storage(
            &serde_json::to_vec(&body).unwrap(),
            "node-1",
            now,
            chrono::Duration::seconds(120),
            &[],
        );
        assert_eq!(all_ns.len(), 2);
    }
}

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

pub const THREAD_ROOT_WINDOW: Duration = Duration::from_secs(60);
pub const THREAD_ROOT_LIMIT_PER_MIN: usize = 12;

/// Response returned by an approval reader's `GET /root?thread=<id>` endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ThreadRootResponse {
    pub found: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub root: String,
    #[serde(
        rename = "rootTitle",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub root_title: String,
}

/// Fetches the root thread id and title from a node's approval reader `/root` endpoint.
pub async fn fetch_thread_root(
    client: &reqwest::Client,
    reader_base_url: &str,
    thread_id: &str,
) -> Result<ThreadRootResponse, String> {
    fetch_thread_root_with_token(client, reader_base_url, thread_id, None).await
}

/// Fetches the root thread id and title from a node's approval reader `/root` endpoint
/// with an optional Bearer token.
pub async fn fetch_thread_root_with_token(
    client: &reqwest::Client,
    reader_base_url: &str,
    thread_id: &str,
    bearer_token: Option<&str>,
) -> Result<ThreadRootResponse, String> {
    let mut url = url::Url::parse(reader_base_url)
        .map_err(|e| format!("invalid approval reader URL {reader_base_url:?}: {e}"))?;
    url.set_path("/root");
    url.query_pairs_mut().append_pair("thread", thread_id);
    let mut req = client.get(url).timeout(Duration::from_secs(5));
    if let Some(tok) = bearer_token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("approval reader /root request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("approval reader /root HTTP {}", status.as_u16()));
    }
    resp.json::<ThreadRootResponse>()
        .await
        .map_err(|e| format!("decode /root response: {e}"))
}

/// Fixed-window per-pod rate limiter for `/v1/thread-root`.
#[derive(Debug)]
pub struct ThreadRootRateLimiter {
    window_start: Instant,
    counts: HashMap<String, usize>,
    window: Duration,
    limit: usize,
}

impl Default for ThreadRootRateLimiter {
    fn default() -> Self {
        Self::new(THREAD_ROOT_WINDOW, THREAD_ROOT_LIMIT_PER_MIN)
    }
}

impl ThreadRootRateLimiter {
    pub fn new(window: Duration, limit: usize) -> Self {
        Self {
            window_start: Instant::now(),
            counts: HashMap::new(),
            window,
            limit,
        }
    }

    pub fn allow(&mut self, key: &str, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= self.window {
            self.window_start = now;
            self.counts.clear();
        }
        let count = self.counts.entry(key.to_string()).or_insert(0);
        if *count >= self.limit {
            return false;
        }
        *count += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Query;
    use axum::routing::get;
    use axum::{Json, Router};
    use tokio::net::TcpListener;

    #[test]
    fn thread_root_rate_limiter_enforces_limit_and_resets_window() {
        let mut lim = ThreadRootRateLimiter::new(Duration::from_secs(60), 2);
        let t0 = Instant::now();
        assert!(lim.allow("pod-1", t0));
        assert!(lim.allow("pod-1", t0));
        assert!(!lim.allow("pod-1", t0));
        assert!(lim.allow("pod-2", t0));
        let t1 = t0 + Duration::from_secs(61);
        assert!(lim.allow("pod-1", t1));
    }

    #[tokio::test]
    async fn fetch_thread_root_parses_reader_response() {
        let app = Router::new().route(
            "/root",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let t = q.get("thread").cloned().unwrap_or_default();
                Json(ThreadRootResponse {
                    found: t == "child-1",
                    root: "root-1".to_string(),
                    root_title: "Main task".to_string(),
                })
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let resp = fetch_thread_root(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            "child-1",
        )
        .await
        .unwrap();
        assert!(resp.found);
        assert_eq!(resp.root, "root-1");
        assert_eq!(resp.root_title, "Main task");
    }
}

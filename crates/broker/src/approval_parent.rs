use std::collections::HashSet;
use std::time::Duration;

use chrono::{DateTime, TimeDelta, Utc};
use serde::Deserialize;

use agent_resource_core::approval::Answer;

use crate::approval_failover::{ApprovalFailover, merge_answers};
use crate::thread_root::fetch_thread_root_with_token;

pub const MAX_ANCESTOR_HOPS: usize = 16;

/// Wire payload returned by an approval reader's `GET /parent?thread=<id>` endpoint.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct ParentThreadResponse {
    pub found: bool,
    #[serde(default)]
    pub parent: String,
}

/// Queries `<reader_base_url>/parent?thread=<thread_id>` to resolve the parent thread of a child thread.
pub async fn fetch_parent_thread(
    client: &reqwest::Client,
    reader_base_url: &str,
    thread_id: &str,
) -> Result<ParentThreadResponse, String> {
    fetch_parent_thread_with_token(client, reader_base_url, thread_id, None).await
}

/// Queries `<reader_base_url>/parent?thread=<thread_id>` with an optional Bearer token.
pub async fn fetch_parent_thread_with_token(
    client: &reqwest::Client,
    reader_base_url: &str,
    thread_id: &str,
    bearer_token: Option<&str>,
) -> Result<ParentThreadResponse, String> {
    let mut url = url::Url::parse(reader_base_url)
        .map_err(|e| format!("invalid approval reader URL {reader_base_url:?}: {e}"))?;
    url.set_path("/parent");
    url.query_pairs_mut().append_pair("thread", thread_id);
    let mut req = client.get(url).timeout(Duration::from_secs(5));
    if let Some(tok) = bearer_token {
        req = req.bearer_auth(tok);
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("approval reader /parent request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        return Err(format!("approval reader /parent HTTP {}", status.as_u16()));
    }
    resp.json::<ParentThreadResponse>()
        .await
        .map_err(|e| format!("decode /parent response: {e}"))
}

/// Computes the parent-approval lookup window (capped at the approval window around `now`).
pub fn parent_window(now: DateTime<Utc>, window: Duration) -> DateTime<Utc> {
    now - TimeDelta::seconds(window.as_secs() as i64)
}

/// Checks whether any session in `sessions` shares `thread_id` under a different session name
/// (prevents ambiguous cross-session inheritance).
pub fn thread_has_other_session(
    thread_id: &str,
    own_session: &str,
    sessions: &[(String, String)],
) -> bool {
    sessions
        .iter()
        .any(|(sess, thread)| thread == thread_id && sess != own_session)
}

/// Reads approval answers from the parent thread of `thread_id` on `node` using `failover`.
pub async fn read_parent_approvals<F>(
    failover: &ApprovalFailover,
    node: &str,
    thread_id: &str,
    window: Duration,
    now: DateTime<Utc>,
    settles: F,
) -> Result<(Option<String>, Vec<Answer>), String>
where
    F: Fn(&[Answer]) -> bool,
{
    let Some(reader_url) = failover.readers.get(node) else {
        return Ok((None, Vec::new()));
    };
    let token = failover.read_reader_token().await?;
    let parent_resp =
        fetch_parent_thread_with_token(&failover.http, reader_url, thread_id, token.as_deref())
            .await?;
    if !parent_resp.found || parent_resp.parent.is_empty() {
        return Ok((None, Vec::new()));
    }
    let since = parent_window(now, window);
    let answers = failover
        .answers_with_failover(node, &parent_resp.parent, since, now, settles)
        .await?;
    Ok((Some(parent_resp.parent), answers))
}

/// Walks parent links (`/parent`, falling back to `/root` when `/parent` stops early)
/// to collect `thread_id` and all of its ancestor threads up to `MAX_ANCESTOR_HOPS`.
///
/// Fails closed if any `/parent` or `/root` lookup errors, if a cycle is detected, or if
/// the parent chain exceeds `MAX_ANCESTOR_HOPS`, so an unreadable or truncated parent chain
/// can never miss an ancestor owner Deny.
pub async fn collect_ancestor_threads(
    client: &reqwest::Client,
    reader_base_url: &str,
    thread_id: &str,
) -> Result<Vec<String>, String> {
    collect_ancestor_threads_with_token(client, reader_base_url, thread_id, None).await
}

pub async fn collect_ancestor_threads_with_token(
    client: &reqwest::Client,
    reader_base_url: &str,
    thread_id: &str,
    bearer_token: Option<&str>,
) -> Result<Vec<String>, String> {
    let tid = thread_id.trim();
    if tid.is_empty() {
        return Ok(Vec::new());
    }
    let mut lineage = vec![tid.to_string()];
    let mut seen = HashSet::new();
    seen.insert(tid.to_string());
    let mut cur = tid.to_string();

    for _ in 0..MAX_ANCESTOR_HOPS {
        match fetch_parent_thread_with_token(client, reader_base_url, &cur, bearer_token).await {
            Ok(resp) if resp.found && !resp.parent.trim().is_empty() => {
                let next = resp.parent.trim().to_string();
                if !seen.insert(next.clone()) {
                    return Err(format!("parent thread cycle detected at {next:?}"));
                }
                lineage.push(next.clone());
                cur = next;
            }
            Ok(_) => {
                // End of `/parent` chain: fallback to `/root` so delegated/cross-origin threads
                // still find their owner root thread. Fail closed on `/root` errors.
                let root_resp =
                    fetch_thread_root_with_token(client, reader_base_url, &cur, bearer_token)
                        .await?;
                if root_resp.found && !root_resp.root.trim().is_empty() {
                    let root = root_resp.root.trim().to_string();
                    if seen.insert(root.clone()) {
                        lineage.push(root);
                    }
                }
                return Ok(lineage);
            }
            Err(e) => return Err(e),
        }
    }
    Err(format!(
        "parent thread lineage exceeded {MAX_ANCESTOR_HOPS} hops"
    ))
}

/// Reads and merges approval answers across `thread_id` and all of its ancestor threads,
/// preserving the owning thread id of each answer.
///
/// Pass `since = DateTime::<Utc>::UNIX_EPOCH` for thread-lifetime grants (such as memory/CPU
/// raises) so older owner approvals in the thread or an ancestor thread are returned.
pub async fn read_lineage_approvals_with_sources<F>(
    failover: &ApprovalFailover,
    node: &str,
    thread_id: &str,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
    settles: F,
) -> Result<
    (
        Vec<String>,
        Vec<Answer>,
        std::collections::HashMap<String, String>,
    ),
    String,
>
where
    F: Fn(&[Answer]) -> bool,
{
    let token = failover.read_reader_token().await?;
    let lineage = match failover.readers.get(node) {
        Some(reader_url) => {
            collect_ancestor_threads_with_token(
                &failover.http,
                reader_url,
                thread_id,
                token.as_deref(),
            )
            .await?
        }
        None => vec![thread_id.to_string()],
    };
    if lineage.is_empty() {
        return Err(format!("no approval source available for node {node:?}"));
    }
    let mut merged: Vec<Answer> = Vec::new();
    let mut sources: std::collections::HashMap<String, String> = std::collections::HashMap::new();

    for tid in &lineage {
        let ans = failover
            .answers_with_failover(node, tid, since, now, &settles)
            .await?;
        for a in &ans {
            sources.entry(a.id.clone()).or_insert_with(|| tid.clone());
        }
        merged = merge_answers(merged, ans);
    }

    Ok((lineage, merged, sources))
}

/// Reads and merges approval answers across `thread_id` and all of its ancestor threads.
///
/// Pass `since = DateTime::<Utc>::UNIX_EPOCH` for thread-lifetime grants (such as memory/CPU
/// raises) so older owner approvals in the thread or an ancestor thread are returned.
pub async fn read_lineage_approvals<F>(
    failover: &ApprovalFailover,
    node: &str,
    thread_id: &str,
    since: DateTime<Utc>,
    now: DateTime<Utc>,
    settles: F,
) -> Result<(Vec<String>, Vec<Answer>), String>
where
    F: Fn(&[Answer]) -> bool,
{
    let (lineage, merged, _sources) =
        read_lineage_approvals_with_sources(failover, node, thread_id, since, now, settles).await?;
    Ok((lineage, merged))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::{Json, Router};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    #[test]
    fn thread_has_other_session_detects_foreign_session() {
        let sessions = vec![
            ("sess-a".to_string(), "t-1".to_string()),
            ("sess-b".to_string(), "t-1".to_string()),
        ];
        assert!(thread_has_other_session("t-1", "sess-a", &sessions));
        assert!(!thread_has_other_session("t-2", "sess-a", &sessions));
    }

    #[tokio::test]
    async fn read_parent_approvals_resolves_parent_and_fetches_answers() {
        let app = Router::new()
            .route(
                "/parent",
                get(|| async {
                    Json(serde_json::json!({
                        "found": true,
                        "parent": "parent-t1"
                    }))
                }),
            )
            .route(
                "/root",
                get(|| async {
                    Json(serde_json::json!({
                        "found": false,
                        "root": ""
                    }))
                }),
            )
            .route(
                "/approvals",
                get(|| async {
                    Json(serde_json::json!({
                        "found": true,
                        "answers": [{
                            "id": "p-ans-1",
                            "question": "Allow db-read?",
                            "label": "Allow db-read",
                            "at": "2026-12-19T10:05:00Z",
                            "byAgent": false
                        }]
                    }))
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}"));
        let fo = ApprovalFailover::new(None, readers, reqwest::Client::new());
        let (parent, ans) = read_parent_approvals(
            &fo,
            "node-a",
            "child-t1",
            Duration::from_secs(600),
            Utc::now(),
            |a| !a.is_empty(),
        )
        .await
        .unwrap();
        assert_eq!(parent.as_deref(), Some("parent-t1"));
        assert_eq!(ans.len(), 1);
        assert_eq!(ans[0].id, "p-ans-1");
    }

    #[tokio::test]
    async fn read_lineage_approvals_fails_closed_when_child_read_errors() {
        use axum::extract::Query;
        use axum::http::StatusCode;

        let app = Router::new()
            .route(
                "/parent",
                get(|Query(params): Query<HashMap<String, String>>| async move {
                    if params.get("thread").map(String::as_str) == Some("child-t1") {
                        Json(serde_json::json!({
                            "found": true,
                            "parent": "parent-t1"
                        }))
                    } else {
                        Json(serde_json::json!({
                            "found": false,
                            "parent": ""
                        }))
                    }
                }),
            )
            .route(
                "/root",
                get(|| async {
                    Json(serde_json::json!({
                        "found": false,
                        "root": ""
                    }))
                }),
            )
            .route(
                "/approvals",
                get(|Query(params): Query<HashMap<String, String>>| async move {
                    if params.get("thread").map(String::as_str) == Some("child-t1") {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(serde_json::json!({ "error": "child store failed" })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "found": true,
                            "answers": [{
                                "id": "p-allow-1",
                                "question": "Allow 16G?",
                                "label": "Allow 16G",
                                "at": "2026-12-19T10:05:00Z",
                                "byAgent": false
                            }]
                        })),
                    )
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut readers = HashMap::new();
        readers.insert("node-a".to_string(), format!("http://{addr}"));
        let fo = ApprovalFailover::new(None, readers, reqwest::Client::new());
        let err = read_lineage_approvals_with_sources(
            &fo,
            "node-a",
            "child-t1",
            DateTime::<Utc>::UNIX_EPOCH,
            Utc::now(),
            |a| !a.is_empty(),
        )
        .await
        .unwrap_err();
        assert!(err.contains("HTTP 500"), "got: {err}");
    }

    #[tokio::test]
    async fn collect_ancestor_threads_fails_closed_when_parent_unreadable() {
        use axum::http::StatusCode;

        let app = Router::new().route(
            "/parent",
            get(|| async {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": "parent lookup failed" })),
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let err = collect_ancestor_threads(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            "child-t1",
        )
        .await
        .unwrap_err();
        assert!(err.contains("HTTP 500"), "got: {err}");
    }

    #[tokio::test]
    async fn collect_ancestor_threads_fails_closed_when_root_unreadable() {
        use axum::http::StatusCode;

        let app = Router::new()
            .route(
                "/parent",
                get(|| async { Json(serde_json::json!({ "found": false, "parent": "" })) }),
            )
            .route(
                "/root",
                get(|| async {
                    (
                        StatusCode::BAD_GATEWAY,
                        Json(serde_json::json!({ "error": "root lookup failed" })),
                    )
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let err = collect_ancestor_threads(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            "child-t1",
        )
        .await
        .unwrap_err();
        assert!(err.contains("HTTP 502"), "got: {err}");
    }

    #[tokio::test]
    async fn collect_ancestor_threads_fails_closed_on_cycle() {
        let app = Router::new().route(
            "/parent",
            get(|| async { Json(serde_json::json!({ "found": true, "parent": "child-t1" })) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let err = collect_ancestor_threads(
            &reqwest::Client::new(),
            &format!("http://{addr}"),
            "child-t1",
        )
        .await
        .unwrap_err();
        assert!(err.contains("cycle"), "got: {err}");
    }

    #[tokio::test]
    async fn collect_ancestor_threads_fails_closed_when_exceeding_max_hops() {
        use axum::extract::Query;

        let app = Router::new().route(
            "/parent",
            get(|Query(params): Query<HashMap<String, String>>| async move {
                let tid = params.get("thread").cloned().unwrap_or_default();
                let next_idx: usize = tid
                    .strip_prefix("t-")
                    .and_then(|s| s.parse().ok())
                    .map(|n: usize| n + 1)
                    .unwrap_or(0);
                Json(serde_json::json!({
                    "found": true,
                    "parent": format!("t-{next_idx}")
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let err =
            collect_ancestor_threads(&reqwest::Client::new(), &format!("http://{addr}"), "t-0")
                .await
                .unwrap_err();
        assert!(
            err.contains(&format!("exceeded {MAX_ANCESTOR_HOPS} hops")),
            "got: {err}"
        );
    }
}

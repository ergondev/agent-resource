use std::collections::HashMap;
use std::sync::Mutex;

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::common::ApiError;

pub const TELEMETRY_MAX_BODY: usize = 8 << 10;

const CHOICE_LATENCY_BOUNDS: [f64; 6] = [0.05, 0.25, 1.0, 5.0, 15.0, 60.0];
const COMPACTION_DURATION_BOUNDS: [f64; 6] = [1.0, 5.0, 15.0, 30.0, 60.0, 180.0];

/// Pluggable telemetry sink for agent pod choice-hook and context-compaction events.
pub trait TelemetrySink: Send + Sync {
    fn record_choice_hook(&self, body: &[u8]) -> Response;
    fn record_compaction(&self, body: &[u8]) -> Response;
    fn render_prometheus(&self) -> String;
}

#[derive(Debug, Default)]
struct TelemetryState {
    choice_events: HashMap<String, u64>,
    choice_latency_buckets: [u64; 7],
    choice_latency_sum: f64,
    choice_latency_count: u64,
    compaction_events: HashMap<String, u64>,
    compaction_tokens_freed: HashMap<String, u64>,
    compaction_duration_buckets: [u64; 7],
    compaction_duration_sum: f64,
    compaction_duration_count: u64,
}

/// Collects agent pod choice-hook and context-compaction telemetry for Prometheus-compatible scrapers.
#[derive(Debug, Default)]
pub struct PodTelemetry {
    state: Mutex<TelemetryState>,
}

#[derive(Debug, Deserialize)]
pub struct ChoiceHookEvent {
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(rename = "latencySeconds", default)]
    pub latency_seconds: Option<f64>,
    #[serde(rename = "latency_ms", default)]
    pub latency_ms: Option<f64>,
}

#[derive(Debug, Deserialize)]
pub struct CompactionEvent {
    #[serde(default)]
    pub trigger: String,
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub outcome: String,
    #[serde(default)]
    pub role: String,
    #[serde(rename = "model_family", default)]
    pub model_family: String,
    #[serde(default)]
    pub tokens_before: Option<u64>,
    #[serde(default)]
    pub tokens_after: Option<u64>,
    #[serde(rename = "durationSeconds", default)]
    pub duration_seconds: Option<f64>,
    #[serde(rename = "duration_ms", default)]
    pub duration_ms: Option<f64>,
}

fn sanitize_label(raw: &str) -> String {
    let s: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(48)
        .collect();
    if s.is_empty() {
        "unknown".to_string()
    } else {
        s
    }
}

impl PodTelemetry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_choice_hook(&self, body: &[u8]) -> Response {
        if body.len() > TELEMETRY_MAX_BODY {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "telemetry body too large",
            )
            .into_response();
        }
        let ev: ChoiceHookEvent = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("invalid JSON: {e}"),
                )
                .into_response();
            }
        };
        let key = format!(
            "{}|{}|{}",
            sanitize_label(&ev.provider),
            sanitize_label(&ev.action),
            sanitize_label(&ev.outcome)
        );
        let mut guard = self.state.lock().unwrap();
        *guard.choice_events.entry(key).or_insert(0) += 1;
        let lat_opt = ev
            .latency_seconds
            .or_else(|| ev.latency_ms.map(|ms| ms / 1000.0));
        if let Some(lat) = lat_opt
            && lat.is_finite()
            && lat >= 0.0
        {
            let mut idx = 0;
            while idx < CHOICE_LATENCY_BOUNDS.len() && lat > CHOICE_LATENCY_BOUNDS[idx] {
                idx += 1;
            }
            guard.choice_latency_buckets[idx] += 1;
            guard.choice_latency_sum += lat;
            guard.choice_latency_count += 1;
        }
        (StatusCode::OK, axum::Json(serde_json::json!({"ok": true}))).into_response()
    }

    pub fn record_compaction(&self, body: &[u8]) -> Response {
        if body.len() > TELEMETRY_MAX_BODY {
            return ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "body_too_large",
                "telemetry body too large",
            )
            .into_response();
        }
        let ev: CompactionEvent = match serde_json::from_slice(body) {
            Ok(v) => v,
            Err(e) => {
                return ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "bad_request",
                    format!("invalid JSON: {e}"),
                )
                .into_response();
            }
        };
        let key = format!(
            "{}|{}|{}|{}|{}",
            sanitize_label(&ev.trigger),
            sanitize_label(&ev.provider),
            sanitize_label(&ev.outcome),
            sanitize_label(&ev.role),
            sanitize_label(&ev.model_family)
        );
        let mut guard = self.state.lock().unwrap();
        *guard.compaction_events.entry(key).or_insert(0) += 1;
        let freed = ev
            .tokens_before
            .zip(ev.tokens_after)
            .map(|(before, after)| before.saturating_sub(after))
            .unwrap_or(0);
        let token_key = format!(
            "{}|{}",
            sanitize_label(&ev.provider),
            sanitize_label(&ev.model_family)
        );
        *guard.compaction_tokens_freed.entry(token_key).or_insert(0) += freed;
        let dur_opt = ev
            .duration_seconds
            .or_else(|| ev.duration_ms.map(|ms| ms / 1000.0));
        if let Some(dur) = dur_opt
            && dur.is_finite()
            && dur >= 0.0
        {
            let mut idx = 0;
            while idx < COMPACTION_DURATION_BOUNDS.len() && dur > COMPACTION_DURATION_BOUNDS[idx] {
                idx += 1;
            }
            guard.compaction_duration_buckets[idx] += 1;
            guard.compaction_duration_sum += dur;
            guard.compaction_duration_count += 1;
        }
        (StatusCode::OK, axum::Json(serde_json::json!({"ok": true}))).into_response()
    }

    pub fn write_metrics(&self, out: &mut String) {
        let guard = self.state.lock().unwrap();
        out.push_str(
            "# HELP agent_choice_hook_events_total Choice hook telemetry events from agent pods.\n",
        );
        out.push_str("# TYPE agent_choice_hook_events_total counter\n");
        let mut keys: Vec<&String> = guard.choice_events.keys().collect();
        keys.sort();
        for k in keys {
            let parts: Vec<&str> = k.split('|').collect();
            if parts.len() == 3 {
                out.push_str(&format!(
                    "agent_choice_hook_events_total{{provider={:?},action={:?},outcome={:?}}} {}\n",
                    parts[0], parts[1], parts[2], guard.choice_events[k]
                ));
            }
        }
        out.push_str("# HELP agent_choice_hook_latency_seconds Choice hook latency in seconds.\n");
        out.push_str("# TYPE agent_choice_hook_latency_seconds histogram\n");
        let mut cum = 0u64;
        for (i, le) in CHOICE_LATENCY_BOUNDS.iter().enumerate() {
            cum += guard.choice_latency_buckets[i];
            out.push_str(&format!(
                "agent_choice_hook_latency_seconds_bucket{{le=\"{le}\"}} {cum}\n"
            ));
        }
        out.push_str(&format!(
            "agent_choice_hook_latency_seconds_bucket{{le=\"+Inf\"}} {}\n",
            guard.choice_latency_count
        ));
        out.push_str(&format!(
            "agent_choice_hook_latency_seconds_sum {}\nagent_choice_hook_latency_seconds_count {}\n",
            guard.choice_latency_sum, guard.choice_latency_count
        ));

        out.push_str(
            "# HELP agent_compaction_events_total Context compaction events from agent pods.\n",
        );
        out.push_str("# TYPE agent_compaction_events_total counter\n");
        let mut ckeys: Vec<&String> = guard.compaction_events.keys().collect();
        ckeys.sort();
        for k in ckeys {
            let parts: Vec<&str> = k.split('|').collect();
            if parts.len() == 5 {
                out.push_str(&format!(
                    "agent_compaction_events_total{{trigger={:?},provider={:?},outcome={:?},role={:?},model_family={:?}}} {}\n",
                    parts[0], parts[1], parts[2], parts[3], parts[4], guard.compaction_events[k]
                ));
            }
        }
        out.push_str(
            "# HELP agent_compaction_tokens_freed_total Tokens freed by context compaction.\n",
        );
        out.push_str("# TYPE agent_compaction_tokens_freed_total counter\n");
        let mut tkeys: Vec<&String> = guard.compaction_tokens_freed.keys().collect();
        tkeys.sort();
        for k in tkeys {
            let parts: Vec<&str> = k.split('|').collect();
            if parts.len() == 2 {
                out.push_str(&format!(
                    "agent_compaction_tokens_freed_total{{provider={:?},model_family={:?}}} {}\n",
                    parts[0], parts[1], guard.compaction_tokens_freed[k]
                ));
            }
        }
        out.push_str(
            "# HELP agent_compaction_duration_seconds Context compaction duration in seconds.\n",
        );
        out.push_str("# TYPE agent_compaction_duration_seconds histogram\n");
        let mut ccum = 0u64;
        for (i, le) in COMPACTION_DURATION_BOUNDS.iter().enumerate() {
            ccum += guard.compaction_duration_buckets[i];
            out.push_str(&format!(
                "agent_compaction_duration_seconds_bucket{{le=\"{le}\"}} {ccum}\n"
            ));
        }
        out.push_str(&format!(
            "agent_compaction_duration_seconds_bucket{{le=\"+Inf\"}} {}\n",
            guard.compaction_duration_count
        ));
        out.push_str(&format!(
            "agent_compaction_duration_seconds_sum {}\nagent_compaction_duration_seconds_count {}\n",
            guard.compaction_duration_sum, guard.compaction_duration_count
        ));
    }
}

impl TelemetrySink for PodTelemetry {
    fn record_choice_hook(&self, body: &[u8]) -> Response {
        PodTelemetry::record_choice_hook(self, body)
    }

    fn record_compaction(&self, body: &[u8]) -> Response {
        PodTelemetry::record_compaction(self, body)
    }

    fn render_prometheus(&self) -> String {
        let mut out = String::new();
        self.write_metrics(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_records_and_renders_metrics() {
        let t = PodTelemetry::new();
        let sink: &dyn TelemetrySink = &t;
        let r1 = sink.record_choice_hook(
            br#"{"provider":"provider-a","action":"allow","outcome":"ok","latencySeconds":0.4}"#,
        );
        assert_eq!(r1.status(), StatusCode::OK);
        let r2 = sink.record_compaction(
            br#"{"trigger":"periodic","provider":"provider-b","outcome":"done","role":"main","model_family":"other","tokens_before":120,"tokens_after":20,"durationSeconds":12.5}"#,
        );
        assert_eq!(r2.status(), StatusCode::OK);
        let m = sink.render_prometheus();
        assert!(m.contains(
            "agent_choice_hook_events_total{provider=\"provider-a\",action=\"allow\",outcome=\"ok\"} 1"
        ));
        assert!(m.contains("agent_compaction_events_total{trigger=\"periodic\",provider=\"provider-b\",outcome=\"done\",role=\"main\",model_family=\"other\"} 1"));
        assert!(m.contains(
            "agent_compaction_tokens_freed_total{provider=\"provider-b\",model_family=\"other\"} 100"
        ));
    }
}

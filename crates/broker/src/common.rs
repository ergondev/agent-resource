use std::sync::LazyLock;
use std::time::Duration;

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

pub const MAX_REASON: usize = 500;
pub const POD_READ_BUDGET: Duration = Duration::from_secs(10);
pub const POD_WRITE_BUDGET: Duration = Duration::from_secs(15);
pub const APPROVAL_NONE_YET: &str = "no answered question in the last";
pub const APPROVAL_LAG_STEP: Duration = Duration::from_millis(500);

static REQUEST_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{8,64}$").expect("valid request id regex"));

/// Verified agent pod identity resolved from a projected ServiceAccount token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PodCaller {
    pub pod: String,
    pub uid: String,
    pub session: String,
    pub node: String,
    pub thread: String,
    pub machine: String,
}

/// Structured HTTP error response for broker endpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

#[derive(Serialize)]
struct ErrorBody<'a> {
    ok: bool,
    code: &'a str,
    error: &'a str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(ErrorBody {
                ok: false,
                code: &self.code,
                error: &self.message,
            }),
        )
            .into_response()
    }
}

/// Short 12-hex-char SHA-256 digest of an approval id for audit logs.
pub fn approval_digest(id: &str) -> String {
    let sum = Sha256::digest(id.as_bytes());
    hex::encode(sum)[..12].to_string()
}

/// Validates a broker idempotency `requestId` (`^[A-Za-z0-9._-]{8,64}$`).
pub fn is_valid_request_id(id: &str) -> bool {
    REQUEST_ID_RE.is_match(id)
}

/// Redacts embedded userinfo (`user:pass@`) and query strings (`?...`) from a URL string
/// for safe inclusion in error and log messages.
///
/// Handles standard URLs, URLs whose password contains `/`, `?`, or `#` before `@`,
/// scheme-less authority strings (`user:pass@host:port/path`), and query strings (`?token=secret`).
pub fn redact_url_for_log(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return "<invalid-url>".to_string();
    }

    // Strip userinfo (up to the last `@`) BEFORE splitting on `?` or `#` so passwords
    // containing `?` or `#` (e.g. `http://svc:hun?ter2@host/p`) never leak a prefix.
    // If `?` or `#` appears before the last `@`, the input is ambiguous between a
    // password containing `?`/`#` and a query/fragment containing `@` (e.g.
    // `http://host/api?token=abc@SECRETTAIL`), so fail closed and redact everything
    // after the scheme.
    let (prefix, remainder) = if let Some(scheme_end) = trimmed.find("://") {
        let scheme = &trimmed[..scheme_end];
        let rest = &trimmed[scheme_end + 3..];
        if let Some(at_pos) = rest.rfind('@') {
            if rest[..at_pos].contains(['?', '#']) {
                return format!("{scheme}://<redacted>");
            }
            (format!("{scheme}://<redacted>@"), &rest[at_pos + 1..])
        } else {
            (format!("{scheme}://"), rest)
        }
    } else if let Some(at_pos) = trimmed.rfind('@') {
        if trimmed[..at_pos].contains(['?', '#']) {
            return "<redacted>".to_string();
        }
        ("<redacted>@".to_string(), &trimmed[at_pos + 1..])
    } else if let Ok(mut parsed) = url::Url::parse(trimmed) {
        if !parsed.username().is_empty() || parsed.password().is_some() {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
        }
        parsed.set_fragment(None);
        if parsed.query().is_some() {
            parsed.set_query(None);
            return format!("{}?<redacted>", parsed.as_str());
        }
        return parsed.to_string();
    } else {
        return "<invalid-url>".to_string();
    };

    let (without_frag, _) = remainder
        .split_once('#')
        .map_or((remainder, None), |(l, r)| (l, Some(r)));
    let (before_query, has_query) = without_frag
        .split_once('?')
        .map_or((without_frag, false), |(l, _)| (l, true));

    if has_query {
        format!("{prefix}{before_query}?<redacted>")
    } else {
        format!("{prefix}{before_query}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_digest_is_12_lowercase_hex_chars() {
        let d = approval_digest("q-123");
        assert_eq!(d.len(), 12);
        assert!(
            d.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert_eq!(d, approval_digest("q-123"));
        assert_ne!(d, approval_digest("q-124"));
    }

    #[test]
    fn request_id_validation_enforces_charset_and_length() {
        assert!(is_valid_request_id("req-12345678"));
        assert!(is_valid_request_id("a.b_c-1234"));
        assert!(!is_valid_request_id("short"));
        assert!(!is_valid_request_id("has space 1234"));
        assert!(!is_valid_request_id(&"a".repeat(65)));
    }

    #[test]
    fn redact_url_for_log_strips_userinfo_slash_passwords_and_queries() {
        assert_eq!(
            redact_url_for_log("svc:hunter2@host:8080"),
            "<redacted>@host:8080"
        );
        assert_eq!(
            redact_url_for_log("http://svc:hunter/2@host/path"),
            "http://<redacted>@host/path"
        );
        assert_eq!(
            redact_url_for_log("https://example.com/healthz?token=secret"),
            "https://example.com/healthz?<redacted>"
        );
        assert_eq!(
            redact_url_for_log("http://svc:hunter/2@host/path?token=secret#frag"),
            "http://<redacted>@host/path?<redacted>"
        );
        assert_eq!(
            redact_url_for_log("svc:hunter2@host:8080/path?api_key=abc"),
            "<redacted>@host:8080/path?<redacted>"
        );
        assert_eq!(
            redact_url_for_log("http://svc:hun?ter2@host/p"),
            "http://<redacted>"
        );
        assert_eq!(
            redact_url_for_log("http://svc:hun#ter2@host/p?token=secret#frag"),
            "http://<redacted>"
        );
        assert_eq!(
            redact_url_for_log("svc:hun?ter#2@host:8080/p?k=v"),
            "<redacted>"
        );
        assert_eq!(
            redact_url_for_log("http://host/api?token=abc@SECRETTAIL"),
            "http://<redacted>"
        );
        assert_eq!(
            redact_url_for_log("http://host/api#frag@SECRETTAIL"),
            "http://<redacted>"
        );
        assert_eq!(
            redact_url_for_log("host/api?token=abc@SECRETTAIL"),
            "<redacted>"
        );
        assert_eq!(redact_url_for_log("not-a-url"), "<invalid-url>");
        assert_eq!(redact_url_for_log(""), "<invalid-url>");
    }
}

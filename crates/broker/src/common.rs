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
}

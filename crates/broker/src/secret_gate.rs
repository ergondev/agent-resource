use async_trait::async_trait;
use axum::body::Bytes;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::common::{ApiError, PodCaller};

/// Pluggable abstraction for downstream secret-request gates.
///
/// Downstream deployments can implement this trait to wire a secret manager or
/// sidecar gate into the generic broker router without coupling the core crate
/// to any specific vault backend.
#[async_trait]
pub trait SecretGateClient: Send + Sync {
    async fn relay(&self, caller: &PodCaller, body: Bytes) -> Response;
    async fn healthy(&self) -> Result<(), String>;
}

/// Default secret gate implementation returned when no secret backend is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct DisabledSecretGate;

#[async_trait]
impl SecretGateClient for DisabledSecretGate {
    async fn relay(&self, _caller: &PodCaller, _body: Bytes) -> Response {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "secret_gate_disabled",
            "no secret gate backend is configured on this broker",
        )
        .into_response()
    }

    async fn healthy(&self) -> Result<(), String> {
        Err("secret gate is disabled".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disabled_secret_gate_returns_service_unavailable() {
        let gate = DisabledSecretGate;
        let caller = PodCaller::default();
        let resp = gate.relay(&caller, Bytes::from_static(b"{}")).await;
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(gate.healthy().await.is_err());
    }
}

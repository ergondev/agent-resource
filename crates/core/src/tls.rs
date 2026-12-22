use std::fs;
use std::io::BufReader;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use thiserror::Error;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::{FromDer, X509Certificate};

pub const READER_TLS_DIR: &str = "/etc/approval-reader-tls";
pub const DEFAULT_READER_PORT: u16 = 8082;

#[derive(Debug, Error)]
pub enum TlsError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls error: {0}")]
    Rustls(#[from] rustls::Error),
    #[error("{0}")]
    Config(String),
}

pub fn load_root_store(dir: &Path) -> Result<RootCertStore, TlsError> {
    let ca_bytes = fs::read(dir.join("ca.crt"))?;
    let mut reader = BufReader::new(ca_bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::Config(
            "approval reader TLS CA has no certificate".to_string(),
        ));
    }
    let mut store = RootCertStore::empty();
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(TlsError::Config(
            "approval reader TLS CA has no certificate".to_string(),
        ));
    }
    Ok(store)
}

pub fn load_identity(
    dir: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    let cert_bytes = fs::read(dir.join("tls.crt"))?;
    let mut cert_reader = BufReader::new(cert_bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<Result<_, _>>()?;
    if certs.is_empty() {
        return Err(TlsError::Config(
            "approval reader TLS cert is empty".to_string(),
        ));
    }
    let key_bytes = fs::read(dir.join("tls.key"))?;
    let mut key_reader = BufReader::new(key_bytes.as_slice());
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| TlsError::Config("approval reader TLS key is empty".to_string()))?;
    Ok((certs, key))
}

#[allow(deprecated)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Builds a rustls `ServerConfig` with `VerifyClientCertIfGiven` semantics
/// (`allow_unauthenticated`) so `/livez` works without a client cert while
/// database routes verify the peer DNS SAN.
pub fn build_server_tls(dir: &Path) -> Result<Arc<ServerConfig>, TlsError> {
    let provider = crypto_provider();
    let roots = load_root_store(dir)?;
    let (certs, key) = load_identity(dir)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|e| TlsError::Config(format!("client verifier: {e}")))?;
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Builds a rustls `ClientConfig` trusting `ca.crt` in `dir`, optionally presenting
/// the client cert/key from `tls.crt` + `tls.key`.
pub fn build_client_tls(dir: &Path, with_client_auth: bool) -> Result<ClientConfig, TlsError> {
    let provider = crypto_provider();
    let roots = load_root_store(dir)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
        .with_root_certificates(roots);
    let cfg = if with_client_auth {
        let (certs, key) = load_identity(dir)?;
        builder.with_client_auth_cert(certs, key)?
    } else {
        builder.with_no_client_auth()
    };
    Ok(cfg)
}

/// Builds a `reqwest::Client` configured for approval-reader upstream/probe calls
/// (no redirects, no connection pooling so Service failover resolves fresh endpoints).
pub fn build_reader_http_client(
    tls: ClientConfig,
    timeout: Duration,
    resolve_override: Option<(&str, std::net::SocketAddr)>,
) -> Result<reqwest::Client, TlsError> {
    let mut b = reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .timeout(timeout)
        .pool_max_idle_per_host(0)
        .redirect(reqwest::redirect::Policy::none());
    if let Some((host, addr)) = resolve_override {
        b = b.resolve(host, addr);
    }
    b.build()
        .map_err(|e| TlsError::Config(format!("reqwest client: {e}")))
}

/// Checks whether the leaf client certificate in `certs` has an exact DNS SAN equal to `peer`.
pub fn cert_matches_dns_san(certs: Option<&[CertificateDer<'_>]>, peer: &str) -> bool {
    let Some(chain) = certs else {
        return false;
    };
    let Some(leaf) = chain.first() else {
        return false;
    };
    let Ok((_, cert)) = X509Certificate::from_der(leaf.as_ref()) else {
        return false;
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return false;
    };
    san.value.general_names.iter().any(|gn| match gn {
        GeneralName::DNSName(name) => *name == peer,
        _ => false,
    })
}

/// Runs `approval-reader-probe (live|ready) <service DNS name>[:port]`.
pub async fn approval_reader_probe(
    tls_dir: &Path,
    default_port: u16,
    args: &[String],
) -> Result<(), String> {
    if args.len() != 2 || args[1].is_empty() {
        return Err(
            "usage: approval-reader-probe (live|ready) <service DNS name>[:port]".to_string(),
        );
    }
    let mode = args[0].as_str();
    let (service, port) = match args[1].rsplit_once(':') {
        Some((host, port_str)) if !host.is_empty() => {
            let parsed = port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid probe port {port_str:?}"))?;
            (host, parsed)
        }
        _ => (args[1].as_str(), default_port),
    };
    let (url, client) = match mode {
        "live" => {
            let tls = build_client_tls(tls_dir, false).map_err(|e| e.to_string())?;
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            let client =
                build_reader_http_client(tls, Duration::from_secs(5), Some((service, addr)))
                    .map_err(|e| e.to_string())?;
            (format!("https://{service}:{port}/livez"), client)
        }
        "ready" => {
            let tls = build_client_tls(tls_dir, true).map_err(|e| e.to_string())?;
            let client = build_reader_http_client(tls, Duration::from_secs(5), None)
                .map_err(|e| e.to_string())?;
            (format!("https://{service}:{port}/healthz"), client)
        }
        _ => {
            return Err(
                "usage: approval-reader-probe (live|ready) <service DNS name>[:port]".to_string(),
            );
        }
    };
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("approval reader probe: {e}"))?;
    if resp.status().as_u16() != 204 {
        return Err(format!(
            "approval reader probe: HTTP {}",
            resp.status().as_u16()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use tempfile::tempdir;

    #[test]
    fn cert_san_matching_and_tls_load() {
        let dir = tempdir().unwrap();

        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "test-ca");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_params = CertificateParams::new(vec!["reader.example.svc".to_string()]).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        fs::write(dir.path().join("ca.crt"), ca_cert.pem()).unwrap();
        fs::write(dir.path().join("tls.crt"), leaf_cert.pem()).unwrap();
        fs::write(dir.path().join("tls.key"), leaf_key.serialize_pem()).unwrap();

        let _srv = build_server_tls(dir.path()).unwrap();
        let _cli = build_client_tls(dir.path(), true).unwrap();

        let der = CertificateDer::from(leaf_cert.der().to_vec());
        assert!(cert_matches_dns_san(
            Some(std::slice::from_ref(&der)),
            "reader.example.svc"
        ));
        assert!(!cert_matches_dns_san(Some(&[der]), "other.example.svc"));
        assert!(!cert_matches_dns_san(None, "reader.example.svc"));
    }
}

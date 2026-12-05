#![forbid(unsafe_code)]

use crate::NetError;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::{Arc, Once};

static CRYPTO_INIT: Once = Once::new();

pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

#[derive(Clone)]
pub struct SelfSignedCert {
    pub cert_der: Vec<u8>,
    pub key_der: Vec<u8>,
}

/// Generates an ephemeral self-signed TLS 1.3 certificate for `localhost` / `127.0.0.1`.
pub fn generate_self_signed_localhost() -> Result<SelfSignedCert, NetError> {
    ensure_crypto_provider();
    let ck =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .map_err(|e| NetError::Transport(format!("rcgen failed: {e}")))?;
    Ok(SelfSignedCert {
        cert_der: ck.cert.der().to_vec(),
        key_der: ck.key_pair.serialize_der(),
    })
}

/// Builds a TLS 1.3 `rustls::ServerConfig` with ALPN protocols (e.g. `b"zep/1"`).
pub fn build_server_tls_config(
    cert: &SelfSignedCert,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, NetError> {
    ensure_crypto_provider();
    let certs = vec![CertificateDer::from(cert.cert_der.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone()));
    let mut cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| NetError::Transport(format!("server tls config: {e}")))?;
    cfg.alpn_protocols = alpn;
    cfg.max_early_data_size = u32::MAX;
    Ok(Arc::new(cfg))
}

/// Builds a TLS 1.3 `rustls::ClientConfig` trusting the provided root/pinned certificate DER.
pub fn build_client_tls_config(
    trusted_cert_der: &[u8],
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, NetError> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trusted_cert_der.to_vec()))
        .map_err(|e| NetError::Transport(format!("add root cert: {e}")))?;
    let mut cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    cfg.enable_early_data = true;
    Ok(Arc::new(cfg))
}

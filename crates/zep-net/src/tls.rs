#![forbid(unsafe_code)]

use crate::NetError;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::sync::{Arc, Once};

/// Hard cap on TLS 1.3 / QUIC 0-RTT early data when explicitly enabled (64 KiB).
pub const MAX_0RTT_EARLY_DATA_BYTES: u32 = 64 * 1024;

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

/// Generates an ephemeral self-signed TLS 1.3 certificate for `localhost` / `127.0.0.1` / `::1`.
pub fn generate_self_signed_localhost() -> Result<SelfSignedCert, NetError> {
    ensure_crypto_provider();
    let ck = rcgen::generate_simple_self_signed(vec![
        "localhost".to_owned(),
        "127.0.0.1".to_owned(),
        "::1".to_owned(),
    ])
    .map_err(|e| NetError::Transport(format!("rcgen failed: {e}")))?;
    Ok(SelfSignedCert {
        cert_der: ck.cert.der().to_vec(),
        key_der: ck.key_pair.serialize_der(),
    })
}

/// Builds a strict **TLS 1.3-only** `rustls::ServerConfig` with 0-RTT early data disabled
/// (`max_early_data_size = 0`, safe default against replay).
pub fn build_server_tls_config(
    cert: &SelfSignedCert,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ServerConfig>, NetError> {
    build_server_tls_config_with_0rtt(cert, alpn, false)
}

/// Builds a strict **TLS 1.3-only** `rustls::ServerConfig`.
/// Per RFC 9001 §4.6.1, QUIC requires `max_early_data_size` to be either `0` (disabled) or
/// `u32::MAX` (`0xffffffff`, enabled, bounded by QUIC transport flow-control windows).
/// Callers enabling 0-RTT MUST enforce [`crate::NoiseIkStrikeRegister`] against replays.
pub fn build_server_tls_config_with_0rtt(
    cert: &SelfSignedCert,
    alpn: Vec<Vec<u8>>,
    enable_quic_0rtt: bool,
) -> Result<Arc<ServerConfig>, NetError> {
    ensure_crypto_provider();
    let certs = vec![CertificateDer::from(cert.cert_der.clone())];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_der.clone()));
    let mut cfg = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| NetError::Transport(format!("server tls config: {e}")))?;
    cfg.alpn_protocols = alpn;
    cfg.max_early_data_size = if enable_quic_0rtt { u32::MAX } else { 0 };
    Ok(Arc::new(cfg))
}

/// Builds a strict **TLS 1.3-only** `rustls::ClientConfig` trusting the provided pinned cert DER.
pub fn build_client_tls_config(
    trusted_cert_der: &[u8],
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, NetError> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots
        .add(CertificateDer::from(trusted_cert_der.to_vec()))
        .map_err(|e| NetError::Transport(format!("add root cert: {e}")))?;
    build_client_tls_config_from_roots(roots, alpn, true)
}

/// Builds a strict **TLS 1.3-only** `rustls::ClientConfig` trusting standard Mozilla WebPKI roots.
pub fn build_client_tls_config_webpki(alpn: Vec<Vec<u8>>) -> Result<Arc<ClientConfig>, NetError> {
    ensure_crypto_provider();
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_client_tls_config_from_roots(roots, alpn, false)
}

fn build_client_tls_config_from_roots(
    roots: RootCertStore,
    alpn: Vec<Vec<u8>>,
    enable_early_data: bool,
) -> Result<Arc<ClientConfig>, NetError> {
    let mut cfg = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn;
    cfg.enable_early_data = enable_early_data;
    Ok(Arc::new(cfg))
}

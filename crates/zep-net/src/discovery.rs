#![forbid(unsafe_code)]

//! Standard ZEP v4.0 Service Discovery & Zero-Trust Federation:
//! - Remote discovery via `GET /.well-known/zep.json` ([`ZepDiscoveryManifest`]).
//! - Local zero-config auto-discovery via `$XDG_RUNTIME_DIR/zep/services.d/*.json`
//!   ([`LocalServiceDescriptor`]).
//! - Token exchange contract (`POST /zep/token`) mapping OAuth 2.1 / owner grants to
//!   short-lived, scope-attenuated `zep-cap` Ed25519 capability tokens.

use crate::NetError;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const WELL_KNOWN_PATH: &str = "/.well-known/zep.json";
pub const TOKEN_EXCHANGE_PATH: &str = "/zep/token";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportEndpoint {
    pub uri: String,
    #[serde(default)]
    pub zero_rtt: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthDiscovery {
    pub token_exchange_url: String,
    pub methods: Vec<String>,
}

/// Normative `/.well-known/zep.json` remote service discovery manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZepDiscoveryManifest {
    pub zep_version: String,
    pub wire_version: u8,
    pub codecs: Vec<String>,
    pub server_id: String,
    pub noise_static_pubkey: String,
    pub root_authority_pubkey: String,
    pub transports: Vec<TransportEndpoint>,
    pub auth: Option<AuthDiscovery>,
    pub capabilities_digest_blake3: String,
}

impl ZepDiscoveryManifest {
    pub fn to_json_pretty(&self) -> Result<String, NetError> {
        serde_json::to_string_pretty(self)
            .map_err(|e| NetError::Transport(format!("serialize manifest: {e}")))
    }

    pub fn from_json(raw: &str) -> Result<Self, NetError> {
        let m: Self = serde_json::from_str(raw)
            .map_err(|e| NetError::Transport(format!("parse manifest: {e}")))?;
        m.validate()?;
        Ok(m)
    }

    pub fn validate(&self) -> Result<(), NetError> {
        if self.server_id.trim().is_empty() {
            return Err(NetError::Transport("manifest missing server_id".into()));
        }
        decode_hex32(&self.noise_static_pubkey)?;
        decode_hex32(&self.root_authority_pubkey)?;
        decode_hex32(&self.capabilities_digest_blake3)?;
        if self.transports.is_empty() {
            return Err(NetError::Transport(
                "manifest must advertise at least one transport".into(),
            ));
        }
        Ok(())
    }

    pub fn noise_pubkey_bytes(&self) -> Result<[u8; 32], NetError> {
        decode_hex32(&self.noise_static_pubkey)
    }

    pub fn root_pubkey_bytes(&self) -> Result<[u8; 32], NetError> {
        decode_hex32(&self.root_authority_pubkey)
    }
}

/// Request body for `POST /zep/token` exchanging an owner grant / OAuth token for a `zep-cap`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangeRequest {
    pub grant_type: String,
    pub credential: String,
    pub subject_pubkey_hex: String,
    #[serde(default)]
    pub requested_caps: Vec<u32>,
    #[serde(default)]
    pub requested_prefixes: Vec<String>,
    pub ttl_secs: Option<u64>,
}

/// Response body for `POST /zep/token`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenExchangeResponse {
    pub token_hex: String,
    pub expires_at_unix: u64,
    pub root_authority_pubkey: String,
    pub noise_static_pubkey: String,
}

/// Local zero-config service descriptor stored under `$XDG_RUNTIME_DIR/zep/services.d/<name>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalServiceDescriptor {
    pub name: String,
    pub pid: u32,
    pub zep_version: String,
    pub transports: Vec<TransportEndpoint>,
    pub http_discovery_url: Option<String>,
    pub noise_static_pubkey: String,
    pub root_authority_pubkey: String,
    pub capabilities_digest_blake3: String,
}

/// Returns the default local ZEP service registry directory (`$XDG_RUNTIME_DIR/zep/services.d`
/// or a user-scoped temp directory on systems without `XDG_RUNTIME_DIR`).
pub fn default_services_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("zep").join("services.d");
        }
    }
    std::env::temp_dir().join("zep-services.d")
}

/// Writes a service descriptor file to `dir/<safe_name>.json` and returns its path.
pub fn write_local_descriptor(
    dir: &Path,
    desc: &LocalServiceDescriptor,
) -> Result<PathBuf, NetError> {
    if desc.name.trim().is_empty()
        || desc.name.contains('/')
        || desc.name.contains('\\')
        || desc.name.contains("..")
    {
        return Err(NetError::Transport("invalid local service name".into()));
    }
    fs::create_dir_all(dir)?;
    let file = dir.join(format!("{}.json", desc.name));
    let payload = serde_json::to_string_pretty(desc)
        .map_err(|e| NetError::Transport(format!("serialize descriptor: {e}")))?;
    fs::write(&file, payload)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&file, fs::Permissions::from_mode(0o600));
    }
    Ok(file)
}

/// Discovers all valid local ZEP service descriptors in `dir`.
pub fn discover_local_services(dir: &Path) -> Result<Vec<LocalServiceDescriptor>, NetError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(desc) = serde_json::from_str::<LocalServiceDescriptor>(&raw) {
                out.push(desc);
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn decode_hex32(hex: &str) -> Result<[u8; 32], NetError> {
    if hex.len() != 64 {
        return Err(NetError::Transport(format!(
            "expected 64-char hex key, got {} chars",
            hex.len()
        )));
    }
    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

pub fn decode_hex_vec(hex: &str) -> Result<Vec<u8>, NetError> {
    if !hex.len().is_multiple_of(2) {
        return Err(NetError::Transport("odd hex length".into()));
    }
    let bytes = hex.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in 0..(bytes.len() / 2) {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, NetError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(NetError::Transport("invalid hex character".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_manifest_and_local_registry_roundtrip() {
        let manifest = ZepDiscoveryManifest {
            zep_version: "4.0.0".into(),
            wire_version: 1,
            codecs: vec!["zep-canon".into(), "rkyv".into()],
            server_id: "pc-control.local".into(),
            noise_static_pubkey: hex_encode(&[0x11; 32]),
            root_authority_pubkey: hex_encode(&[0x22; 32]),
            transports: vec![
                TransportEndpoint {
                    uri: "zep+quic://127.0.0.1:4433".into(),
                    zero_rtt: true,
                },
                TransportEndpoint {
                    uri: "zep+wss://127.0.0.1:8443/zep".into(),
                    zero_rtt: false,
                },
            ],
            auth: Some(AuthDiscovery {
                token_exchange_url: "http://127.0.0.1:8820/zep/token".into(),
                methods: vec!["owner_grant".into()],
            }),
            capabilities_digest_blake3: hex_encode(&[0x33; 32]),
        };

        let raw = manifest.to_json_pretty().unwrap();
        let parsed = ZepDiscoveryManifest::from_json(&raw).unwrap();
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.noise_pubkey_bytes().unwrap(), [0x11; 32]);
        assert_eq!(parsed.root_pubkey_bytes().unwrap(), [0x22; 32]);

        // Local service registry roundtrip in temp dir
        let dir = std::env::temp_dir().join(format!("zep_disc_test_{}", std::process::id()));
        let desc = LocalServiceDescriptor {
            name: "pc-control".into(),
            pid: std::process::id(),
            zep_version: "4.0.0".into(),
            transports: manifest.transports.clone(),
            http_discovery_url: Some("http://127.0.0.1:8820/.well-known/zep.json".into()),
            noise_static_pubkey: manifest.noise_static_pubkey.clone(),
            root_authority_pubkey: manifest.root_authority_pubkey.clone(),
            capabilities_digest_blake3: manifest.capabilities_digest_blake3.clone(),
        };
        let p = write_local_descriptor(&dir, &desc).unwrap();
        let found = discover_local_services(&dir).unwrap();
        assert_eq!(found, vec![desc]);
        let _ = fs::remove_file(p);
        let _ = fs::remove_dir_all(&dir);
    }
}

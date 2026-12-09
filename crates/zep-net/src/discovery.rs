#![forbid(unsafe_code)]

//! Standard ZEP v7.0.1 Service Discovery & Zero-Trust Federation:
//! - Remote discovery via `GET /.well-known/zep.json` ([`ZepDiscoveryManifest`]).
//! - Local zero-config auto-discovery via `$XDG_RUNTIME_DIR/zep/services.d/*.json`
//!   ([`LocalServiceDescriptor`]).
//! - Token exchange contract (`POST /zep/token`) mapping OAuth 2.1 / owner grants to
//!   short-lived, scope-attenuated `zep-cap` Ed25519 capability tokens.

use crate::NetError;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(any(all(unix, not(target_os = "linux")), windows))]
use std::process::Command;
use zep_sec::{random_u64, verify_domain_message, AuthorityKeypair};

pub const WELL_KNOWN_PATH: &str = "/.well-known/zep.json";
pub const TOKEN_EXCHANGE_PATH: &str = "/zep/token";
const MANIFEST_SIG_DOMAIN: &[u8] = b"ZEP-MANIFEST-V1";

/// Best-effort cross-platform PID liveness probe used to prune stale local service descriptors.
/// Returns `true` when liveness cannot be determined, so an unknown probe never deletes a file.
#[cfg(target_os = "linux")]
fn is_pid_alive(pid: u32) -> bool {
    pid != 0 && Path::new("/proc").join(pid.to_string()).exists()
}

#[cfg(all(unix, not(target_os = "linux")))]
fn is_pid_alive(pid: u32) -> bool {
    pid != 0
        && Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .status()
            .map(|s| s.success())
            .unwrap_or(true)
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let filter = format!("PID eq {pid}");
    Command::new("tasklist")
        .args(["/FI", &filter, "/NH"])
        .output()
        .map(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            text.split_whitespace()
                .any(|field| field == pid.to_string())
        })
        .unwrap_or(true)
}

#[cfg(not(any(unix, windows)))]
fn is_pid_alive(_pid: u32) -> bool {
    true
}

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
    /// Optional detached Ed25519 signature by `root_authority_pubkey` binding all manifest fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_hex: Option<String>,
}

fn is_valid_transport_uri(uri: &str) -> bool {
    let trimmed = uri.trim();
    (trimmed.starts_with("zep+quic://")
        || trimmed.starts_with("zep+wss://")
        || trimmed.starts_with("zep+shm://"))
        && trimmed.len() > 10
        && !trimmed.chars().any(|c| c.is_control())
}

fn is_valid_http_url(url: &str) -> bool {
    let trimmed = url.trim();
    (trimmed.starts_with("https://") || trimmed.starts_with("http://"))
        && !trimmed.chars().any(|c| c.is_control())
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

    fn canonical_signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let push_str = |buf: &mut Vec<u8>, s: &str| {
            buf.extend_from_slice(&(s.len() as u32).to_le_bytes());
            buf.extend_from_slice(s.as_bytes());
        };
        push_str(&mut out, &self.zep_version);
        out.push(self.wire_version);
        out.extend_from_slice(&(self.codecs.len() as u32).to_le_bytes());
        for c in &self.codecs {
            push_str(&mut out, c);
        }
        push_str(&mut out, &self.server_id);
        push_str(&mut out, &self.noise_static_pubkey);
        push_str(&mut out, &self.root_authority_pubkey);
        out.extend_from_slice(&(self.transports.len() as u32).to_le_bytes());
        for t in &self.transports {
            push_str(&mut out, &t.uri);
            out.push(u8::from(t.zero_rtt));
        }
        match &self.auth {
            Some(a) => {
                out.push(1);
                push_str(&mut out, &a.token_exchange_url);
                out.extend_from_slice(&(a.methods.len() as u32).to_le_bytes());
                for m in &a.methods {
                    push_str(&mut out, m);
                }
            }
            None => out.push(0),
        }
        push_str(&mut out, &self.capabilities_digest_blake3);
        out
    }

    /// Signs the manifest with the server's `root_authority` Ed25519 keypair, binding the
    /// advertised `noise_static_pubkey`, transports, auth URL, and capabilities digest.
    pub fn sign(&mut self, root_authority: &AuthorityKeypair) {
        let payload = self.canonical_signing_bytes();
        let sig = root_authority.sign_domain_message(MANIFEST_SIG_DOMAIN, &payload);
        self.signature_hex = Some(hex_encode(&sig));
    }

    /// Strictly verifies the Ed25519 manifest signature against `self.root_authority_pubkey`.
    pub fn verify_signature(&self) -> Result<(), NetError> {
        let sig_hex = self
            .signature_hex
            .as_deref()
            .ok_or_else(|| NetError::Transport("manifest is missing signature_hex".into()))?;
        let sig_vec = decode_hex_vec(sig_hex)?;
        let sig: [u8; 64] = sig_vec
            .try_into()
            .map_err(|_| NetError::Transport("manifest signature must be 64 bytes".into()))?;
        let root_pub = self.root_pubkey_bytes()?;
        let payload = self.canonical_signing_bytes();
        verify_domain_message(&root_pub, MANIFEST_SIG_DOMAIN, &payload, &sig)
            .map_err(|e| NetError::Transport(format!("manifest signature invalid: {e}")))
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
        for ep in &self.transports {
            if !is_valid_transport_uri(&ep.uri) {
                return Err(NetError::Transport(format!(
                    "manifest contains invalid transport uri '{}'",
                    ep.uri
                )));
            }
        }
        if let Some(auth) = &self.auth {
            if !is_valid_http_url(&auth.token_exchange_url) {
                return Err(NetError::Transport(format!(
                    "manifest contains invalid auth url '{}'",
                    auth.token_exchange_url
                )));
            }
        }
        if self.signature_hex.is_some() {
            self.verify_signature()?;
        }
        Ok(())
    }

    /// Validates all manifest fields and requires a valid Ed25519 signature over the canonical
    /// manifest payload (rejects unsigned manifests).
    pub fn validate_signed(&self) -> Result<(), NetError> {
        self.validate()?;
        self.verify_signature()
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

impl LocalServiceDescriptor {
    pub fn validate(&self) -> Result<(), NetError> {
        if !is_safe_service_name(&self.name) {
            return Err(NetError::Transport("invalid local service name".into()));
        }
        decode_hex32(&self.noise_static_pubkey)?;
        decode_hex32(&self.root_authority_pubkey)?;
        decode_hex32(&self.capabilities_digest_blake3)?;
        if self.transports.is_empty() {
            return Err(NetError::Transport("descriptor has no transports".into()));
        }
        for ep in &self.transports {
            if !is_valid_transport_uri(&ep.uri) {
                return Err(NetError::Transport(
                    "descriptor has invalid transport uri".into(),
                ));
            }
        }
        if let Some(url) = &self.http_discovery_url {
            if !is_valid_http_url(url) {
                return Err(NetError::Transport(
                    "descriptor has invalid http url".into(),
                ));
            }
        }
        Ok(())
    }
}

fn is_safe_service_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 64 || name.starts_with('.') || name.contains("..") {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Returns a private, user-scoped local ZEP service registry directory:
/// 1. `$XDG_RUNTIME_DIR/zep/services.d`
/// 2. `$HOME/.local/state/zep/services.d` (Unix) / `%LOCALAPPDATA%\zep\services.d` (Windows)
/// 3. User-scoped temp directory (never a shared world-writable `/tmp/zep-services.d`).
pub fn default_services_dir() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("zep").join("services.d");
        }
    }
    #[cfg(windows)]
    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        if !local_app.trim().is_empty() {
            return PathBuf::from(local_app).join("zep").join("services.d");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home)
                .join(".local")
                .join("state")
                .join("zep")
                .join("services.d");
        }
    }
    let user_raw = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| format!("pid{}", std::process::id()));
    let user_clean: String = user_raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(32)
        .collect();
    let suffix = if user_clean.is_empty() {
        format!("pid{}", std::process::id())
    } else {
        user_clean
    };
    std::env::temp_dir()
        .join(format!("zep-user-{suffix}"))
        .join("services.d")
}

/// Atomically writes a service descriptor file to `dir/<safe_name>.json` with `0600` permissions
/// at creation time, refusing symlinked directories or symlinked target files.
pub fn write_local_descriptor(
    dir: &Path,
    desc: &LocalServiceDescriptor,
) -> Result<PathBuf, NetError> {
    desc.validate()?;
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(NetError::Transport(
                "services directory must be a real directory (symlink refused)".into(),
            ));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }

    let file = dir.join(format!("{}.json", desc.name));
    if let Ok(meta) = fs::symlink_metadata(&file) {
        if meta.file_type().is_symlink() {
            return Err(NetError::Transport(
                "refusing to overwrite symlinked service descriptor".into(),
            ));
        }
    }

    let payload = serde_json::to_string_pretty(desc)
        .map_err(|e| NetError::Transport(format!("serialize descriptor: {e}")))?;

    let tmp_name = format!(".{}.{}.tmp", desc.name, random_u64());
    let tmp_path = dir.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp_path)?;
    f.write_all(payload.as_bytes())?;
    f.sync_all()?;
    drop(f);

    if let Err(e) = fs::rename(&tmp_path, &file) {
        let _ = fs::remove_file(&tmp_path);
        return Err(NetError::Io(e));
    }
    Ok(file)
}

/// Discovers all valid local ZEP service descriptors in `dir`, ignoring symlinks and invalid files.
pub fn discover_local_services(dir: &Path) -> Result<Vec<LocalServiceDescriptor>, NetError> {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return Ok(Vec::new());
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(NetError::Transport(
            "refusing to read services from symlinked or non-directory path".into(),
        ));
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 256 * 1024 {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(desc) = serde_json::from_str::<LocalServiceDescriptor>(&raw) {
                if desc.validate().is_ok() {
                    // Prune descriptors whose daemon crashed without cleaning up.
                    if !is_pid_alive(desc.pid) {
                        let _ = fs::remove_file(&p);
                        continue;
                    }
                    out.push(desc);
                }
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
        let root_auth = AuthorityKeypair::generate();
        let mut manifest = ZepDiscoveryManifest {
            zep_version: "7.0.1".into(),
            wire_version: 1,
            codecs: vec!["zep-canon".into(), "rkyv".into()],
            server_id: "pc-control.local".into(),
            noise_static_pubkey: hex_encode(&[0x11; 32]),
            root_authority_pubkey: hex_encode(&root_auth.public_bytes()),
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
            signature_hex: None,
        };
        manifest.sign(&root_auth);
        manifest.verify_signature().unwrap();

        let raw = manifest.to_json_pretty().unwrap();
        let parsed = ZepDiscoveryManifest::from_json(&raw).unwrap();
        assert_eq!(parsed, manifest);
        assert_eq!(parsed.noise_pubkey_bytes().unwrap(), [0x11; 32]);
        assert_eq!(
            parsed.root_pubkey_bytes().unwrap(),
            root_auth.public_bytes()
        );

        // Tampering with noise_static_pubkey after signing must fail signature verification!
        let mut tampered = parsed.clone();
        tampered.noise_static_pubkey = hex_encode(&[0x99; 32]);
        assert!(tampered.verify_signature().is_err());
        assert!(tampered.validate().is_err());

        // Local service registry roundtrip + safe name validation in temp dir
        let dir = std::env::temp_dir().join(format!("zep_disc_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let desc = LocalServiceDescriptor {
            name: "pc-control".into(),
            pid: std::process::id(),
            zep_version: "7.0.1".into(),
            transports: manifest.transports.clone(),
            http_discovery_url: Some("http://127.0.0.1:8820/.well-known/zep.json".into()),
            noise_static_pubkey: manifest.noise_static_pubkey.clone(),
            root_authority_pubkey: manifest.root_authority_pubkey.clone(),
            capabilities_digest_blake3: manifest.capabilities_digest_blake3.clone(),
        };
        let p = write_local_descriptor(&dir, &desc).unwrap();
        let found = discover_local_services(&dir).unwrap();
        assert_eq!(found, vec![desc.clone()]);

        // A descriptor whose daemon PID is gone must be pruned and its file removed.
        let mut stale = desc.clone();
        stale.name = "stale-daemon".into();
        stale.pid = u32::MAX;
        let stale_path = write_local_descriptor(&dir, &stale).unwrap();
        let found = discover_local_services(&dir).unwrap();
        assert_eq!(found, vec![desc.clone()], "stale descriptor must be pruned");
        assert!(
            !stale_path.exists(),
            "stale descriptor file must be removed"
        );

        // Windows reserved device name & NTFS ADS colon must be rejected.
        let mut bad_desc = desc.clone();
        bad_desc.name = "CON".into();
        assert!(write_local_descriptor(&dir, &bad_desc).is_err());
        bad_desc.name = "svc:ads".into();
        assert!(write_local_descriptor(&dir, &bad_desc).is_err());

        let _ = fs::remove_file(p);
        let _ = fs::remove_dir_all(&dir);
    }
}

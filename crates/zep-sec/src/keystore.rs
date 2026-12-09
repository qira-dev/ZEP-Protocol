//! Dual-key rotation keystore (`KeyRing`) for zero-downtime root-authority rotation.
//!
//! A keyring holds the `active` signing key plus an optional `previous` key that remains trusted
//! for verification during an overlap window. The on-disk format is a small, strict text file
//! written atomically with mode `0600` (directory `0700`); loading rejects group/world-readable
//! files on Unix.

use crate::capability::{AuthorityKeypair, CapabilityToken, VerifiedCapability};
use crate::{random_bytes, SecError};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const KEYRING_MAGIC: &str = "ZEP-KEYRING-V1";
pub const KEYRING_ENC_MAGIC: &str = "ZEP-KEYRING-ENC-V1";
const KEYRING_KDF_ROUNDS: u32 = 100_000;

/// Active + optional previous root authority keys.
pub struct KeyRing {
    active: AuthorityKeypair,
    previous: Option<AuthorityKeypair>,
}

impl KeyRing {
    pub fn generate() -> Self {
        Self {
            active: AuthorityKeypair::generate(),
            previous: None,
        }
    }

    pub fn from_seeds(active: [u8; 32], previous: Option<[u8; 32]>) -> Self {
        Self {
            active: AuthorityKeypair::from_secret_bytes(active),
            previous: previous.map(AuthorityKeypair::from_secret_bytes),
        }
    }

    pub fn active(&self) -> &AuthorityKeypair {
        &self.active
    }

    pub fn previous_public(&self) -> Option<[u8; 32]> {
        self.previous.as_ref().map(AuthorityKeypair::public_bytes)
    }

    /// Active first, then previous (both trusted during the overlap window).
    pub fn trusted_roots(&self) -> Vec<[u8; 32]> {
        let mut roots = vec![self.active.public_bytes()];
        if let Some(prev) = &self.previous {
            roots.push(prev.public_bytes());
        }
        roots
    }

    /// Generates a new active key, demoting the old active key to `previous`.
    /// Returns the new active public key.
    pub fn rotate(&mut self) -> [u8; 32] {
        let next = AuthorityKeypair::generate();
        let old = std::mem::replace(&mut self.active, next);
        self.previous = Some(old);
        self.active.public_bytes()
    }

    /// Drops the `previous` key. Returns `true` if one was present.
    pub fn revoke_previous(&mut self) -> bool {
        self.previous.take().is_some()
    }

    /// Verifies a capability chain against the active + previous roots.
    pub fn verify_chain(
        &self,
        token: &CapabilityToken,
        now_unix: u64,
    ) -> Result<VerifiedCapability, SecError> {
        token.verify_chain_any(&self.trusted_roots(), now_unix)
    }

    /// Atomically writes the keyring with `0600` permissions (parent dir `0700`).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let mut suffix = [0u8; 8];
        random_bytes(&mut suffix);
        let tmp = path.with_extension(format!("tmp-{}", hex(&suffix)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;

        let active_hex = Zeroizing::new(hex(&self.active.to_secret_bytes()));
        let prev_hex = self
            .previous
            .as_ref()
            .map(|k| Zeroizing::new(hex(&k.to_secret_bytes())));
        let body = Zeroizing::new(format!(
            "{KEYRING_MAGIC}\nactive={}\nprevious={}\n",
            *active_hex,
            prev_hex.as_ref().map(|s| s.as_str()).unwrap_or("-")
        ));
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);

        // Rename replaces the destination atomically on POSIX; on Windows it fails if the
        // destination exists, so remove it first (the keyring is not read concurrently).
        #[cfg(windows)]
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Loads and validates a keyring file. Rejects symlinks and group/world-readable files on Unix
    /// using fd-level `O_NOFOLLOW` + `fstat` (eliminating symlink/mode TOCTOU).
    pub fn load(path: &Path) -> io::Result<Self> {
        let raw = read_keyring_file_secure(path)?;
        let mut lines = raw.lines();
        if lines.next() != Some(KEYRING_MAGIC) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid keyring magic",
            ));
        }
        let active_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("active="))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing active key"))?;
        let prev_line = lines
            .next()
            .and_then(|l| l.strip_prefix("previous="))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing previous slot"))?;
        if lines.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing keyring data",
            ));
        }

        let active = Zeroizing::new(decode_hex32(active_hex)?);
        let previous = if prev_line == "-" {
            None
        } else {
            Some(Zeroizing::new(decode_hex32(prev_line)?))
        };
        Ok(Self::from_seeds(*active, previous.map(|p| *p)))
    }

    /// Atomically writes a passphrase-encrypted keyring (`ZEP-KEYRING-ENC-V1`) using stretched
    /// salted BLAKE3 KDF + ChaCha20-Poly1305 AEAD with `0600` permissions.
    pub fn save_encrypted(&self, path: &Path, passphrase: &str) -> io::Result<()> {
        if passphrase.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "passphrase must not be empty",
            ));
        }
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                }
            }
        }

        let mut salt = [0u8; 16];
        let mut nonce_bytes = [0u8; 12];
        random_bytes(&mut salt);
        random_bytes(&mut nonce_bytes);

        let key = Zeroizing::new(derive_keyring_key(passphrase, &salt));
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());

        // Plaintext: 1 byte has_prev + 32 bytes active + optional 32 bytes previous
        let mut pt = Zeroizing::new(Vec::with_capacity(65));
        if let Some(prev) = &self.previous {
            pt.push(1);
            pt.extend_from_slice(&self.active.to_secret_bytes());
            pt.extend_from_slice(&prev.to_secret_bytes());
        } else {
            pt.push(0);
            pt.extend_from_slice(&self.active.to_secret_bytes());
        }

        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: pt.as_slice(),
                    aad: KEYRING_ENC_MAGIC.as_bytes(),
                },
            )
            .map_err(|_| io::Error::other("keyring encryption failed"))?;

        let mut suffix = [0u8; 8];
        random_bytes(&mut suffix);
        let tmp = path.with_extension(format!("tmp-{}", hex(&suffix)));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        let body = format!(
            "{KEYRING_ENC_MAGIC}\nsalt={}\nnonce={}\nciphertext={}\n",
            hex(&salt),
            hex(&nonce_bytes),
            hex(&ct),
        );
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);

        #[cfg(windows)]
        let _ = fs::remove_file(path);
        fs::rename(&tmp, path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    /// Loads and decrypts a `ZEP-KEYRING-ENC-V1` file using `passphrase`.
    pub fn load_encrypted(path: &Path, passphrase: &str) -> io::Result<Self> {
        let raw = read_keyring_file_secure(path)?;
        let mut lines = raw.lines();
        if lines.next() != Some(KEYRING_ENC_MAGIC) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid encrypted keyring magic",
            ));
        }
        let salt_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("salt="))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing salt"))?;
        let nonce_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("nonce="))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing nonce"))?;
        let ct_hex = lines
            .next()
            .and_then(|l| l.strip_prefix("ciphertext="))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing ciphertext"))?;
        if lines.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trailing encrypted keyring data",
            ));
        }

        let salt_vec = decode_hex_vec(salt_hex)?;
        let nonce_vec = decode_hex_vec(nonce_hex)?;
        let ct = decode_hex_vec(ct_hex)?;
        if salt_vec.len() != 16 || nonce_vec.len() != 12 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid salt or nonce length",
            ));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&salt_vec);

        let key = Zeroizing::new(derive_keyring_key(passphrase, &salt));
        let cipher = ChaCha20Poly1305::new(key.as_ref().into());
        let pt = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce_vec),
                    Payload {
                        msg: ct.as_slice(),
                        aad: KEYRING_ENC_MAGIC.as_bytes(),
                    },
                )
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "decryption failed (wrong passphrase or tampered keyring)",
                    )
                })?,
        );

        match pt.first().copied() {
            Some(0) if pt.len() == 33 => {
                let mut active = Zeroizing::new([0u8; 32]);
                active.copy_from_slice(&pt[1..33]);
                Ok(Self::from_seeds(*active, None))
            }
            Some(1) if pt.len() == 65 => {
                let mut active = Zeroizing::new([0u8; 32]);
                let mut prev = Zeroizing::new([0u8; 32]);
                active.copy_from_slice(&pt[1..33]);
                prev.copy_from_slice(&pt[33..65]);
                Ok(Self::from_seeds(*active, Some(*prev)))
            }
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "corrupt decrypted keyring payload",
            )),
        }
    }
}

/// Trusted root issuer entry inside a multi-issuer [`TrustBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedIssuer {
    pub pubkey: [u8; 32],
    pub label: String,
    /// Optional capability ceiling: if `Some`, tokens issued by this root may only grant
    /// capabilities inside this allowlist.
    pub allowed_caps: Option<Vec<u32>>,
}

/// Multi-issuer trust bundle for federated enterprise ZEP deployments.
#[derive(Debug, Clone, Default)]
pub struct TrustBundle {
    issuers: Vec<TrustedIssuer>,
}

impl TrustBundle {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_issuer(
        &mut self,
        pubkey: [u8; 32],
        label: impl Into<String>,
        allowed_caps: Option<Vec<u32>>,
    ) {
        self.issuers.retain(|i| i.pubkey != pubkey);
        self.issuers.push(TrustedIssuer {
            pubkey,
            label: label.into(),
            allowed_caps,
        });
    }

    pub fn remove_issuer(&mut self, pubkey: &[u8; 32]) -> bool {
        let before = self.issuers.len();
        self.issuers.retain(|i| &i.pubkey != pubkey);
        self.issuers.len() != before
    }

    pub fn trusted_pubkeys(&self) -> Vec<[u8; 32]> {
        self.issuers.iter().map(|i| i.pubkey).collect()
    }

    pub fn issuers(&self) -> &[TrustedIssuer] {
        &self.issuers
    }

    /// Verifies `token` against all issuers in the bundle and enforces the matched issuer's
    /// optional capability ceiling.
    pub fn verify_token(
        &self,
        token: &CapabilityToken,
        now_unix: u64,
    ) -> Result<VerifiedCapability, SecError> {
        let issuer = self
            .issuers
            .iter()
            .find(|i| i.pubkey == token.issuer_pubkey)
            .ok_or(SecError::UntrustedIssuer)?;
        let verified = token.verify_chain(&issuer.pubkey, now_unix)?;
        if let Some(ceiling) = &issuer.allowed_caps {
            for &cap in &verified.effective_scope.cap_ids {
                if !ceiling.contains(&cap) {
                    return Err(SecError::CapNotPermitted(cap));
                }
            }
        }
        Ok(verified)
    }
}

fn read_keyring_file_secure(path: &Path) -> io::Result<Zeroizing<String>> {
    use std::io::Read;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NOFOLLOW is 0x20000 on Linux x86_64/arm64, 0x0100 on macOS/BSD.
        #[cfg(target_os = "linux")]
        const O_NOFOLLOW: i32 = 0o400000;
        #[cfg(any(
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        const O_NOFOLLOW: i32 = 0x0100;
        #[cfg(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        ))]
        opts.custom_flags(O_NOFOLLOW);
    }
    let mut file = opts.open(path).map_err(|e| {
        if e.raw_os_error() == Some(40) || e.raw_os_error() == Some(62) {
            io::Error::new(
                io::ErrorKind::PermissionDenied,
                "keyring path must not be a symlink",
            )
        } else {
            e
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "keyring path must be a regular file",
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "keyring file must be mode 0600",
            ));
        }
    }
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)?;
    Ok(raw)
}

fn derive_keyring_key(passphrase: &str, salt: &[u8; 16]) -> [u8; 32] {
    let mut material = Zeroizing::new(Vec::with_capacity(passphrase.len() + salt.len()));
    material.extend_from_slice(salt);
    material.extend_from_slice(passphrase.as_bytes());
    let mut state = Zeroizing::new(blake3::derive_key("ZEP-KEYRING-KDF-V1", &material));
    for round in 0..KEYRING_KDF_ROUNDS {
        let mut hasher = blake3::Hasher::new_keyed(&state);
        hasher.update(salt);
        hasher.update(&round.to_le_bytes());
        *state = *hasher.finalize().as_bytes();
    }
    *state
}

fn decode_hex_vec(s: &str) -> io::Result<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "odd hex length"));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn decode_hex32(s: &str) -> io::Result<[u8; 32]> {
    if s.len() != 64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected 64 hex characters",
        ));
    }
    let bytes = s.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hex digit",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "zep-keyring-{tag}-{}-{}",
            std::process::id(),
            crate::random_u64()
        ))
    }

    #[test]
    fn keyring_rotate_revoke_and_reload() {
        let dir = temp_path("ring");
        let path = dir.join("keys.zep");
        let mut ring = KeyRing::generate();
        let first = ring.active().public_bytes();
        ring.save(&path).unwrap();

        let loaded = KeyRing::load(&path).unwrap();
        assert_eq!(loaded.trusted_roots(), vec![first]);

        let second = ring.rotate();
        assert_ne!(first, second);
        assert_eq!(ring.trusted_roots(), vec![second, first]);
        ring.save(&path).unwrap();

        let loaded = KeyRing::load(&path).unwrap();
        assert_eq!(loaded.trusted_roots(), vec![second, first]);
        assert_eq!(loaded.previous_public(), Some(first));

        assert!(ring.revoke_previous());
        assert!(!ring.revoke_previous());
        assert_eq!(ring.trusted_roots(), vec![second]);
        ring.save(&path).unwrap();
        assert_eq!(KeyRing::load(&path).unwrap().trusted_roots(), vec![second]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn keyring_file_is_private_and_rejects_loose_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_path("perm");
        let path = dir.join("keys.zep");
        KeyRing::generate().save(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(KeyRing::load(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyring_rejects_corrupt_files() {
        let dir = temp_path("corrupt");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.zep");
        fs::write(&path, "not-a-keyring").unwrap();
        assert!(KeyRing::load(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_keeps_old_tokens_valid_only_during_overlap() {
        use crate::capability::CapabilityScope;
        use std::time::{SystemTime, UNIX_EPOCH};

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut ring = KeyRing::generate();
        let holder = AuthorityKeypair::generate();
        let token = CapabilityToken::mint(
            ring.active(),
            holder.public_bytes(),
            CapabilityScope {
                cap_ids: vec![1],
                path_prefixes: vec!["/tmp".into()],
                max_timeout_ms: 1_000,
                max_rate_per_sec: 10,
                expires_at_unix: now + 300,
                delegatable: false,
            },
        );
        assert!(ring.verify_chain(&token, now).is_ok());

        let before = ring.active().public_bytes();
        let after = ring.rotate();
        assert_ne!(before, after);
        assert!(
            ring.verify_chain(&token, now).is_ok(),
            "a token minted by the previous root must verify during the overlap"
        );

        assert!(ring.revoke_previous());
        assert!(matches!(
            ring.verify_chain(&token, now),
            Err(SecError::UntrustedIssuer)
        ));
    }

    #[test]
    fn encrypted_keyring_roundtrip_and_wrong_passphrase_rejected() {
        let dir = temp_path("enc");
        let path = dir.join("keys.enc.zep");
        let mut ring = KeyRing::generate();
        let first = ring.active().public_bytes();
        let second = ring.rotate();
        ring.save_encrypted(&path, "correct-horse-battery-staple")
            .unwrap();

        let loaded = KeyRing::load_encrypted(&path, "correct-horse-battery-staple").unwrap();
        assert_eq!(loaded.trusted_roots(), vec![second, first]);

        let err = KeyRing::load_encrypted(&path, "wrong-passphrase")
            .err()
            .expect("wrong passphrase must fail");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_bundle_verifies_multi_issuer_and_enforces_cap_ceiling() {
        use crate::capability::CapabilityScope;

        let root_a = AuthorityKeypair::generate();
        let root_b = AuthorityKeypair::generate();
        let untrusted = AuthorityKeypair::generate();
        let holder = AuthorityKeypair::generate();

        let mut bundle = TrustBundle::new();
        bundle.add_issuer(root_a.public_bytes(), "org-readonly", Some(vec![1, 2]));
        bundle.add_issuer(root_b.public_bytes(), "org-admin", None);

        let ok_tok = CapabilityToken::mint(
            &root_a,
            holder.public_bytes(),
            CapabilityScope {
                cap_ids: vec![1, 2],
                path_prefixes: vec![],
                max_timeout_ms: 5_000,
                max_rate_per_sec: 10,
                expires_at_unix: 2_000_000_000,
                delegatable: false,
            },
        );
        assert!(bundle.verify_token(&ok_tok, 1_900_000_000).is_ok());

        let over_ceiling = CapabilityToken::mint(
            &root_a,
            holder.public_bytes(),
            CapabilityScope {
                cap_ids: vec![1, 8],
                path_prefixes: vec![],
                max_timeout_ms: 5_000,
                max_rate_per_sec: 10,
                expires_at_unix: 2_000_000_000,
                delegatable: false,
            },
        );
        assert_eq!(
            bundle.verify_token(&over_ceiling, 1_900_000_000),
            Err(SecError::CapNotPermitted(8))
        );

        let admin_tok = CapabilityToken::mint(
            &root_b,
            holder.public_bytes(),
            CapabilityScope {
                cap_ids: vec![8],
                path_prefixes: vec![],
                max_timeout_ms: 5_000,
                max_rate_per_sec: 10,
                expires_at_unix: 2_000_000_000,
                delegatable: false,
            },
        );
        assert!(bundle.verify_token(&admin_tok, 1_900_000_000).is_ok());

        let rogue_tok = CapabilityToken::mint(
            &untrusted,
            holder.public_bytes(),
            CapabilityScope {
                cap_ids: vec![1],
                path_prefixes: vec![],
                max_timeout_ms: 5_000,
                max_rate_per_sec: 10,
                expires_at_unix: 2_000_000_000,
                delegatable: false,
            },
        );
        assert_eq!(
            bundle.verify_token(&rogue_tok, 1_900_000_000),
            Err(SecError::UntrustedIssuer)
        );
    }
}

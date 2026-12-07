//! Dual-key rotation keystore (`KeyRing`) for zero-downtime root-authority rotation.
//!
//! A keyring holds the `active` signing key plus an optional `previous` key that remains trusted
//! for verification during an overlap window. The on-disk format is a small, strict text file
//! written atomically with mode `0600` (directory `0700`); loading rejects group/world-readable
//! files on Unix.

use crate::capability::{AuthorityKeypair, CapabilityToken, VerifiedCapability};
use crate::{random_bytes, SecError};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const KEYRING_MAGIC: &str = "ZEP-KEYRING-V1";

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
        let body = format!(
            "{KEYRING_MAGIC}\nactive={}\nprevious={}\n",
            *active_hex,
            prev_hex.as_ref().map(|s| s.as_str()).unwrap_or("-")
        );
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

    /// Loads and validates a keyring file. Rejects group/world-readable files on Unix.
    pub fn load(path: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::symlink_metadata(path)?;
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "keyring path must not be a symlink",
                ));
            }
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "keyring file must be mode 0600",
                ));
            }
        }

        let raw = fs::read_to_string(path)?;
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
}

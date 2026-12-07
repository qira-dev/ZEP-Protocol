#![forbid(unsafe_code)]

use crate::noise::random_bytes;
use crate::SecError;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const TOKEN_MAGIC: [u8; 4] = *b"ZCAP";
const AUTH_POP_MAGIC: [u8; 4] = *b"ZPOP";
const AUTH_POP_DOMAIN: &[u8] = b"ZEP-AUTH-POP-V1";
const TOKEN_VERSION: u8 = 1;
const MAX_ATTENUATIONS: usize = 16;
const MAX_CAPS: usize = 512;
const MAX_PREFIXES: usize = 128;

/// Ed25519 keypair for minting or attenuating capability tokens.
#[derive(Clone)]
pub struct AuthorityKeypair {
    signing: SigningKey,
}

impl AuthorityKeypair {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        random_bytes(&mut *seed);
        let signing = SigningKey::from_bytes(&seed);
        Self { signing }
    }

    pub fn from_secret_bytes(secret: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&secret),
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing.verifying_key()
    }

    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Exports the 32-byte Ed25519 signing seed. Callers should zeroize copies when done.
    pub fn to_secret_bytes(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    pub(crate) fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.signing.sign(msg).to_bytes()
    }

    /// Domain-separated Ed25519 signature over `(domain || payload)`.
    pub fn sign_domain_message(&self, domain: &[u8], payload: &[u8]) -> [u8; 64] {
        let mut buf = Vec::with_capacity(domain.len() + 8 + payload.len());
        buf.extend_from_slice(domain);
        buf.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        buf.extend_from_slice(payload);
        self.signing.sign(&buf).to_bytes()
    }
}

/// Strictly verifies a domain-separated Ed25519 signature over `(domain || payload)`,
/// rejecting weak / small-subgroup keys and non-canonical signatures.
pub fn verify_domain_message(
    pubkey: &[u8; 32],
    domain: &[u8],
    payload: &[u8],
    sig: &[u8; 64],
) -> Result<(), SecError> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| SecError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(SecError::InvalidSignature);
    }
    let mut buf = Vec::with_capacity(domain.len() + 8 + payload.len());
    buf.extend_from_slice(domain);
    buf.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    buf.extend_from_slice(payload);
    let signature = Signature::from_bytes(sig);
    vk.verify_strict(&buf, &signature)
        .map_err(|_| SecError::InvalidSignature)
}

impl std::fmt::Debug for AuthorityKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorityKeypair")
            .field("public", &self.public_bytes())
            .field("signing", &"<redacted>")
            .finish()
    }
}

/// Scope constraints carried by a capability token or an attenuation block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityScope {
    /// Explicit allowlist of capability IDs (empty = no capabilities allowed).
    pub cap_ids: Vec<u32>,
    /// Allowed absolute path prefixes for filesystem tools (e.g. `"/home/user/work"`).
    pub path_prefixes: Vec<String>,
    /// Maximum allowed per-invocation timeout in milliseconds.
    pub max_timeout_ms: u32,
    /// Maximum allowed invocations per second (`0` = denied).
    pub max_rate_per_sec: u32,
    /// Unix timestamp (seconds) after which the token is expired.
    pub expires_at_unix: u64,
    /// Whether the holder may offline-attenuate this token for subagents.
    pub delegatable: bool,
}

impl CapabilityScope {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.cap_ids.len() as u16).to_le_bytes());
        for &id in &self.cap_ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
        out.extend_from_slice(&(self.path_prefixes.len() as u16).to_le_bytes());
        for p in &self.path_prefixes {
            let b = p.as_bytes();
            let len = b.len().min(u16::MAX as usize) as u16;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&b[..len as usize]);
        }
        out.extend_from_slice(&self.max_timeout_ms.to_le_bytes());
        out.extend_from_slice(&self.max_rate_per_sec.to_le_bytes());
        out.extend_from_slice(&self.expires_at_unix.to_le_bytes());
        out.push(u8::from(self.delegatable));
    }

    fn decode_from(r: &mut TokenReader<'_>) -> Result<Self, SecError> {
        let cap_count = r.read_u16()? as usize;
        if cap_count > MAX_CAPS {
            return Err(SecError::InvalidTokenFormat("too many cap_ids"));
        }
        let mut cap_ids = Vec::with_capacity(cap_count);
        for _ in 0..cap_count {
            cap_ids.push(r.read_u32()?);
        }

        let pref_count = r.read_u16()? as usize;
        if pref_count > MAX_PREFIXES {
            return Err(SecError::InvalidTokenFormat("too many path_prefixes"));
        }
        let mut path_prefixes = Vec::with_capacity(pref_count);
        for _ in 0..pref_count {
            path_prefixes.push(r.read_str()?);
        }

        let max_timeout_ms = r.read_u32()?;
        let max_rate_per_sec = r.read_u32()?;
        let expires_at_unix = r.read_u64()?;
        let delegatable_byte = r.read_u8()?;
        let delegatable = match delegatable_byte {
            0 => false,
            1 => true,
            _ => return Err(SecError::InvalidTokenFormat("invalid delegatable bool")),
        };

        Ok(Self {
            cap_ids,
            path_prefixes,
            max_timeout_ms,
            max_rate_per_sec,
            expires_at_unix,
            delegatable,
        })
    }

    /// Validates that `child` is strictly narrower than or equal to `self` (no escalation).
    fn validate_narrowing(&self, child: &Self) -> Result<(), SecError> {
        if !self.delegatable {
            return Err(SecError::DelegationDenied);
        }
        for &cid in &child.cap_ids {
            if !self.cap_ids.contains(&cid) {
                return Err(SecError::ScopeEscalation(
                    "cap_id not present in parent scope",
                ));
            }
        }
        for child_prefix in &child.path_prefixes {
            let norm_child = normalize_safe_path(child_prefix).ok_or(SecError::ScopeEscalation(
                "unsafe path prefix in attenuation",
            ))?;
            let covered = self.path_prefixes.iter().any(|parent_prefix| {
                normalize_safe_path(parent_prefix)
                    .is_some_and(|norm_parent| is_path_within(&norm_child, &norm_parent))
            });
            if !covered {
                return Err(SecError::ScopeEscalation(
                    "path_prefix escapes parent scope",
                ));
            }
        }
        if child.max_timeout_ms > self.max_timeout_ms {
            return Err(SecError::ScopeEscalation("max_timeout_ms exceeds parent"));
        }
        if child.max_rate_per_sec > self.max_rate_per_sec {
            return Err(SecError::ScopeEscalation("max_rate_per_sec exceeds parent"));
        }
        if child.expires_at_unix > self.expires_at_unix {
            return Err(SecError::ScopeEscalation("expires_at_unix exceeds parent"));
        }
        Ok(())
    }
}

/// Offline delegation block signed by the previous holder's Ed25519 key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttenuationBlock {
    pub narrowed_scope: CapabilityScope,
    pub next_subject_pubkey: [u8; 32],
    pub signature: [u8; 64],
}

/// Ed25519 attenuated capability token (`zep-cap`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityToken {
    pub token_id: u128,
    pub issuer_pubkey: [u8; 32],
    pub subject_pubkey: [u8; 32],
    pub root_scope: CapabilityScope,
    pub root_signature: [u8; 64],
    pub attenuations: Vec<AttenuationBlock>,
}

impl CapabilityToken {
    /// Mints a new root capability token signed by the root authority.
    pub fn mint(
        authority: &AuthorityKeypair,
        subject_pubkey: [u8; 32],
        root_scope: CapabilityScope,
    ) -> Self {
        let mut id_bytes = [0u8; 16];
        random_bytes(&mut id_bytes);
        let token_id = u128::from_le_bytes(id_bytes);
        let issuer_pubkey = authority.public_bytes();
        let signing_input =
            Self::root_signing_bytes(token_id, &issuer_pubkey, &subject_pubkey, &root_scope);
        let root_signature = authority.sign(&signing_input);
        Self {
            token_id,
            issuer_pubkey,
            subject_pubkey,
            root_scope,
            root_signature,
            attenuations: Vec::new(),
        }
    }

    /// Offline attenuation: current token holder mints a strictly narrower token for a subagent
    /// without contacting the root authority.
    pub fn attenuate(
        &self,
        holder_key: &AuthorityKeypair,
        narrowed_scope: CapabilityScope,
        next_subject_pubkey: [u8; 32],
    ) -> Result<Self, SecError> {
        if self.attenuations.len() >= MAX_ATTENUATIONS {
            return Err(SecError::DelegationDenied);
        }
        let next_vk = VerifyingKey::from_bytes(&next_subject_pubkey)
            .map_err(|_| SecError::InvalidSignature)?;
        if next_vk.is_weak() {
            return Err(SecError::InvalidSignature);
        }
        let (current_subject, current_scope, prev_sig) = match self.attenuations.last() {
            Some(last) => (
                &last.next_subject_pubkey,
                &last.narrowed_scope,
                &last.signature,
            ),
            None => (&self.subject_pubkey, &self.root_scope, &self.root_signature),
        };
        if &holder_key.public_bytes() != current_subject {
            return Err(SecError::InvalidSignature);
        }
        current_scope.validate_narrowing(&narrowed_scope)?;

        let signing_input =
            Self::attenuation_signing_bytes(prev_sig, &narrowed_scope, &next_subject_pubkey);
        let signature = holder_key.sign(&signing_input);

        let mut next = self.clone();
        next.attenuations.push(AttenuationBlock {
            narrowed_scope,
            next_subject_pubkey,
            signature,
        });
        Ok(next)
    }

    /// Verifies the full Ed25519 signature chain from `trusted_root_pubkey`, enforces monotonic
    /// attenuation at every hop, and checks expiry against `now_unix`.
    pub fn verify_chain(
        &self,
        trusted_root_pubkey: &[u8; 32],
        now_unix: u64,
    ) -> Result<VerifiedCapability, SecError> {
        if &self.issuer_pubkey != trusted_root_pubkey {
            return Err(SecError::UntrustedIssuer);
        }
        if self.attenuations.len() > MAX_ATTENUATIONS {
            return Err(SecError::InvalidTokenFormat("too many attenuations"));
        }

        // 1. Verify root signature (strict Ed25519 + reject weak/small-order keys)
        let root_vk = VerifyingKey::from_bytes(&self.issuer_pubkey)
            .map_err(|_| SecError::InvalidSignature)?;
        if root_vk.is_weak() {
            return Err(SecError::InvalidSignature);
        }
        let root_sig = Signature::from_bytes(&self.root_signature);
        let root_msg = Self::root_signing_bytes(
            self.token_id,
            &self.issuer_pubkey,
            &self.subject_pubkey,
            &self.root_scope,
        );
        root_vk
            .verify_strict(&root_msg, &root_sig)
            .map_err(|_| SecError::InvalidSignature)?;

        let mut effective_scope = self.root_scope.clone();
        let mut current_subject = self.subject_pubkey;
        let mut prev_sig = self.root_signature;

        // 2. Verify each attenuation block in order
        for block in &self.attenuations {
            let holder_vk = VerifyingKey::from_bytes(&current_subject)
                .map_err(|_| SecError::InvalidSignature)?;
            if holder_vk.is_weak() {
                return Err(SecError::InvalidSignature);
            }
            let sig = Signature::from_bytes(&block.signature);
            let msg = Self::attenuation_signing_bytes(
                &prev_sig,
                &block.narrowed_scope,
                &block.next_subject_pubkey,
            );
            holder_vk
                .verify_strict(&msg, &sig)
                .map_err(|_| SecError::InvalidSignature)?;

            effective_scope.validate_narrowing(&block.narrowed_scope)?;

            effective_scope = block.narrowed_scope.clone();
            current_subject = block.next_subject_pubkey;
            prev_sig = block.signature;
        }

        // Reject weak final subject key (prevents trivial PoP bypass with identity key)
        let final_vk =
            VerifyingKey::from_bytes(&current_subject).map_err(|_| SecError::InvalidSignature)?;
        if final_vk.is_weak() {
            return Err(SecError::InvalidSignature);
        }

        // 3. Enforce expiry
        if now_unix > effective_scope.expires_at_unix {
            return Err(SecError::TokenExpired {
                expires_at: effective_scope.expires_at_unix,
                now: now_unix,
            });
        }

        Ok(VerifiedCapability {
            token_id: self.token_id,
            subject_pubkey: current_subject,
            effective_scope,
        })
    }

    /// Verifies the chain against any of `trusted_root_pubkeys` (dual-key rotation overlap).
    /// The token's issuer must exactly match one trusted root; signature verification is then
    /// identical to [`Self::verify_chain`].
    pub fn verify_chain_any(
        &self,
        trusted_root_pubkeys: &[[u8; 32]],
        now_unix: u64,
    ) -> Result<VerifiedCapability, SecError> {
        if !trusted_root_pubkeys.contains(&self.issuer_pubkey) {
            return Err(SecError::UntrustedIssuer);
        }
        self.verify_chain(&self.issuer_pubkey, now_unix)
    }

    fn root_signing_bytes(
        token_id: u128,
        issuer: &[u8; 32],
        subject: &[u8; 32],
        scope: &CapabilityScope,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(b"ZEP-CAP-V1-ROOT");
        out.extend_from_slice(&token_id.to_le_bytes());
        out.extend_from_slice(issuer);
        out.extend_from_slice(subject);
        scope.encode_into(&mut out);
        out
    }

    fn attenuation_signing_bytes(
        prev_sig: &[u8; 64],
        narrowed_scope: &CapabilityScope,
        next_subject: &[u8; 32],
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(160);
        out.extend_from_slice(b"ZEP-CAP-V1-ATTEN");
        out.extend_from_slice(prev_sig);
        out.extend_from_slice(next_subject);
        narrowed_scope.encode_into(&mut out);
        out
    }

    /// Encodes the token into compact zero-JSON binary format (`ZCAP` + version).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256 + self.attenuations.len() * 128);
        out.extend_from_slice(&TOKEN_MAGIC);
        out.push(TOKEN_VERSION);
        out.extend_from_slice(&self.token_id.to_le_bytes());
        out.extend_from_slice(&self.issuer_pubkey);
        out.extend_from_slice(&self.subject_pubkey);
        self.root_scope.encode_into(&mut out);
        out.extend_from_slice(&self.root_signature);
        out.push(self.attenuations.len() as u8);
        for blk in &self.attenuations {
            blk.narrowed_scope.encode_into(&mut out);
            out.extend_from_slice(&blk.next_subject_pubkey);
            out.extend_from_slice(&blk.signature);
        }
        out
    }

    /// Decodes a binary `zep-cap` token.
    pub fn decode(buf: &[u8]) -> Result<Self, SecError> {
        let mut r = TokenReader::new(buf);
        let magic = r.take(4)?;
        if magic != TOKEN_MAGIC {
            return Err(SecError::InvalidTokenFormat("bad magic"));
        }
        let ver = r.read_u8()?;
        if ver != TOKEN_VERSION {
            return Err(SecError::InvalidTokenFormat("unsupported version"));
        }
        let token_id = r.read_u128()?;
        let issuer_pubkey = r.read_arr32()?;
        let subject_pubkey = r.read_arr32()?;
        let root_scope = CapabilityScope::decode_from(&mut r)?;
        let root_signature = r.read_arr64()?;
        let att_count = r.read_u8()? as usize;
        if att_count > MAX_ATTENUATIONS {
            return Err(SecError::InvalidTokenFormat("too many attenuations"));
        }
        let mut attenuations = Vec::with_capacity(att_count);
        for _ in 0..att_count {
            let narrowed_scope = CapabilityScope::decode_from(&mut r)?;
            let next_subject_pubkey = r.read_arr32()?;
            let signature = r.read_arr64()?;
            attenuations.push(AttenuationBlock {
                narrowed_scope,
                next_subject_pubkey,
                signature,
            });
        }
        if r.remaining() != 0 {
            return Err(SecError::InvalidTokenFormat("trailing bytes"));
        }
        Ok(Self {
            token_id,
            issuer_pubkey,
            subject_pubkey,
            root_scope,
            root_signature,
            attenuations,
        })
    }
}

/// Verified effective capability attached to an authenticated ZEP session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCapability {
    pub token_id: u128,
    pub subject_pubkey: [u8; 32],
    pub effective_scope: CapabilityScope,
}

impl VerifiedCapability {
    /// Authorizes a single tool execution against the effective scope.
    pub fn authorize_exec(
        &self,
        cap_id: u32,
        target_path: Option<&str>,
        timeout_ms: Option<u32>,
        now_unix: u64,
    ) -> Result<(), SecError> {
        if now_unix > self.effective_scope.expires_at_unix {
            return Err(SecError::TokenExpired {
                expires_at: self.effective_scope.expires_at_unix,
                now: now_unix,
            });
        }
        if !self.effective_scope.cap_ids.contains(&cap_id) {
            return Err(SecError::CapNotPermitted(cap_id));
        }
        if let Some(req_ms) = timeout_ms {
            if req_ms > self.effective_scope.max_timeout_ms {
                return Err(SecError::TimeoutExceeded {
                    requested_ms: req_ms,
                    max_ms: self.effective_scope.max_timeout_ms,
                });
            }
        }
        if let Some(path) = target_path {
            let norm = normalize_safe_path(path)
                .ok_or_else(|| SecError::PathNotPermitted(path.to_owned()))?;
            let allowed = self.effective_scope.path_prefixes.iter().any(|pref| {
                normalize_safe_path(pref).is_some_and(|norm_pref| is_path_within(&norm, &norm_pref))
            });
            if !allowed {
                return Err(SecError::PathNotPermitted(path.to_owned()));
            }
        }
        Ok(())
    }
}

/// O(1) zero-allocation per-second rate limiter enforcing `max_rate_per_sec`.
#[derive(Debug)]
pub struct RateLimiter {
    max_per_sec: u32,
    window_start: Instant,
    count: u32,
}

impl RateLimiter {
    pub fn new(max_per_sec: u32) -> Self {
        Self {
            max_per_sec,
            window_start: Instant::now(),
            count: 0,
        }
    }

    pub fn check_and_record(&mut self) -> Result<(), SecError> {
        if self.max_per_sec == 0 {
            return Err(SecError::RateLimitExceeded { max_per_sec: 0 });
        }
        let now = Instant::now();
        if now.saturating_duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count = 0;
        }
        if self.count >= self.max_per_sec {
            return Err(SecError::RateLimitExceeded {
                max_per_sec: self.max_per_sec,
            });
        }
        self.count += 1;
        Ok(())
    }
}

fn pop_signing_bytes(handshake_hash: &[u8; 32], token_id: u128) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTH_POP_DOMAIN.len() + 32 + 16);
    out.extend_from_slice(AUTH_POP_DOMAIN);
    out.extend_from_slice(handshake_hash);
    out.extend_from_slice(&token_id.to_le_bytes());
    out
}

/// Encodes an `Opcode::Auth` payload carrying a `zep-cap` token together with a strict Ed25519
/// Proof-of-Possession signature binding the holder's key to the active Noise `handshake_hash`.
/// Format: `b"ZPOP" (4B) || token_len (u32 LE) || token_bytes || ed25519_sig (64B)`.
pub fn encode_auth_with_pop(
    token_bytes: &[u8],
    holder_key: &AuthorityKeypair,
    handshake_hash: &[u8; 32],
    token_id: u128,
) -> Vec<u8> {
    let msg = pop_signing_bytes(handshake_hash, token_id);
    let sig = holder_key.sign(&msg);
    let mut out = Vec::with_capacity(4 + 4 + token_bytes.len() + 64);
    out.extend_from_slice(&AUTH_POP_MAGIC);
    out.extend_from_slice(&(token_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(token_bytes);
    out.extend_from_slice(&sig);
    out
}

/// Verifies an `Opcode::Auth` Proof-of-Possession envelope (`b"ZPOP"`) against
/// `trusted_root_pubkey` and the active Noise session's `handshake_hash`.
/// Rejects bare bearer tokens without Proof-of-Possession with `SecError::InvalidSignature`.
pub fn verify_auth_with_pop(
    payload: &[u8],
    trusted_root_pubkey: &[u8; 32],
    handshake_hash: &[u8; 32],
    now_unix: u64,
) -> Result<VerifiedCapability, SecError> {
    verify_auth_with_pop_any(payload, &[*trusted_root_pubkey], handshake_hash, now_unix)
}

/// Like [`verify_auth_with_pop`], but accepts any root in a rotation trust bundle
/// (`active` + `previous` keys) during a dual-key overlap window.
pub fn verify_auth_with_pop_any(
    payload: &[u8],
    trusted_root_pubkeys: &[[u8; 32]],
    handshake_hash: &[u8; 32],
    now_unix: u64,
) -> Result<VerifiedCapability, SecError> {
    if payload.len() < 4 + 4 + 64 || payload[0..4] != AUTH_POP_MAGIC {
        return Err(SecError::InvalidSignature);
    }
    let tok_len = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let sig_start = 8usize
        .checked_add(tok_len)
        .ok_or(SecError::InvalidTokenFormat("auth pop overflow"))?;
    if sig_start + 64 != payload.len() {
        return Err(SecError::InvalidTokenFormat("auth pop length mismatch"));
    }
    let tok_bytes = &payload[8..sig_start];
    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&payload[sig_start..sig_start + 64]);

    let token = CapabilityToken::decode(tok_bytes)?;
    let vc = token.verify_chain_any(trusted_root_pubkeys, now_unix)?;
    let vk =
        VerifyingKey::from_bytes(&vc.subject_pubkey).map_err(|_| SecError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(SecError::InvalidSignature);
    }
    let msg = pop_signing_bytes(handshake_hash, vc.token_id);
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify_strict(&msg, &sig)
        .map_err(|_| SecError::InvalidSignature)?;
    Ok(vc)
}

const WIN_RESERVED_NAMES: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn is_windows_reserved_component(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches(['.', ' ']);
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    WIN_RESERVED_NAMES
        .iter()
        .any(|r| stem.eq_ignore_ascii_case(r))
}

/// Normalizes an absolute POSIX (`/a/b`) or Windows (`C:\a\b`, `\\?\C:\a\b`) path into a
/// canonical slash-separated form, rejecting NUL bytes, relative paths, `..` traversal,
/// backslash smuggling on POSIX paths, NTFS ADS (`:`), and Windows reserved device names.
fn normalize_safe_path(raw: &str) -> Option<String> {
    // macOS APFS stores names decomposed (NFD); normalize user-supplied paths to NFC so a
    // path cannot dodge a `path_prefixes` check via a canonically-equivalent spelling.
    #[cfg(target_os = "macos")]
    let nfc_raw: String = {
        use unicode_normalization::UnicodeNormalization;
        raw.nfc().collect()
    };
    #[cfg(target_os = "macos")]
    let raw: &str = &nfc_raw;

    if raw.is_empty() || raw.contains('\0') {
        return None;
    }

    // Strip Windows extended-length prefix `\\?\` when followed by a drive letter.
    let stripped = raw
        .strip_prefix(r"\\?\")
        .or_else(|| raw.strip_prefix("//?/"))
        .unwrap_or(raw);

    let b = stripped.as_bytes();
    let (prefix, rest) = if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        // Windows absolute drive path: require separator after `C:` or exact `C:`
        if b.len() > 2 && b[2] != b'\\' && b[2] != b'/' {
            return None;
        }
        let drive = (b[0] as char).to_ascii_lowercase();
        (format!("/{drive}:"), &stripped[2..])
    } else if stripped.starts_with('/') {
        // POSIX path: reject any backslash (prevents Windows-style `\..` smuggling).
        if stripped.contains('\\') {
            return None;
        }
        ("/".to_owned(), stripped)
    } else {
        return None;
    };

    let mut parts = Vec::new();
    for seg in rest.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') || is_windows_reserved_component(seg) {
            return None;
        }
        parts.push(seg);
    }

    if prefix == "/" {
        if parts.is_empty() {
            Some("/".to_owned())
        } else {
            Some(format!("/{}", parts.join("/")))
        }
    } else if parts.is_empty() {
        Some(prefix)
    } else {
        Some(format!("{prefix}/{}", parts.join("/")))
    }
}

/// Public boundary-aware canonical path containment check.
/// Returns `true` iff both `path` and `prefix` normalize safely and `path` is equal to
/// or strictly inside `prefix`.
pub fn is_safe_path_within(path: &str, prefix: &str) -> bool {
    let (Some(np), Some(npref)) = (normalize_safe_path(path), normalize_safe_path(prefix)) else {
        return false;
    };
    is_path_within(&np, &npref)
}

/// Boundary-aware prefix check: `/home/u/work` allows `/home/u/work/a.txt` but NOT `/home/u/work2`.
/// On Windows drive prefixes (`/c:/...`), comparison is ASCII case-insensitive.
fn is_path_within(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/') && !(path.len() >= 3 && path.as_bytes()[2] == b':');
    }
    let win_drive = prefix.len() >= 3 && prefix.as_bytes()[2] == b':';
    if win_drive {
        let p_low = path.to_ascii_lowercase();
        let pref_low = prefix.to_ascii_lowercase();
        if p_low == pref_low {
            return true;
        }
        return p_low
            .strip_prefix(&pref_low)
            .is_some_and(|rest| rest.starts_with('/'));
    }
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/'))
}

struct TokenReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> TokenReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], SecError> {
        if self
            .pos
            .checked_add(n)
            .is_none_or(|end| end > self.buf.len())
        {
            return Err(SecError::InvalidTokenFormat("unexpected EOF"));
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn read_u8(&mut self) -> Result<u8, SecError> {
        Ok(self.take(1)?[0])
    }
    fn read_u16(&mut self) -> Result<u16, SecError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn read_u32(&mut self) -> Result<u32, SecError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn read_u64(&mut self) -> Result<u64, SecError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn read_u128(&mut self) -> Result<u128, SecError> {
        let b = self.take(16)?;
        let mut a = [0u8; 16];
        a.copy_from_slice(b);
        Ok(u128::from_le_bytes(a))
    }
    fn read_arr32(&mut self) -> Result<[u8; 32], SecError> {
        let b = self.take(32)?;
        let mut a = [0u8; 32];
        a.copy_from_slice(b);
        Ok(a)
    }
    fn read_arr64(&mut self) -> Result<[u8; 64], SecError> {
        let b = self.take(64)?;
        let mut a = [0u8; 64];
        a.copy_from_slice(b);
        Ok(a)
    }
    fn read_str(&mut self) -> Result<String, SecError> {
        let len = self.read_u16()? as usize;
        let b = self.take(len)?;
        std::str::from_utf8(b)
            .map(str::to_owned)
            .map_err(|_| SecError::InvalidTokenFormat("invalid utf8"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_root_scope(exp: u64) -> CapabilityScope {
        CapabilityScope {
            cap_ids: vec![1, 2, 3, 4],
            path_prefixes: vec!["/home/user/work".to_owned()],
            max_timeout_ms: 10_000,
            max_rate_per_sec: 100,
            expires_at_unix: exp,
            delegatable: true,
        }
    }

    #[test]
    fn mint_encode_decode_verify_and_attenuate() {
        let root = AuthorityKeypair::generate();
        let orchestrator = AuthorityKeypair::generate();
        let subagent = AuthorityKeypair::generate();
        let now = 1_750_000_000u64;

        let root_tok = CapabilityToken::mint(
            &root,
            orchestrator.public_bytes(),
            sample_root_scope(now + 3600),
        );

        // Offline attenuation by orchestrator for subagent
        let sub_scope = CapabilityScope {
            cap_ids: vec![2],
            path_prefixes: vec!["/home/user/work/repoA".to_owned()],
            max_timeout_ms: 2_000,
            max_rate_per_sec: 10,
            expires_at_unix: now + 300,
            delegatable: false,
        };
        let sub_tok = root_tok
            .attenuate(&orchestrator, sub_scope, subagent.public_bytes())
            .unwrap();

        let wire = sub_tok.encode();
        let decoded = CapabilityToken::decode(&wire).unwrap();
        let verified = decoded.verify_chain(&root.public_bytes(), now).unwrap();

        assert!(verified
            .authorize_exec(2, Some("/home/user/work/repoA/README.md"), Some(1500), now)
            .is_ok());
        // Disallowed cap
        assert_eq!(
            verified.authorize_exec(3, None, None, now),
            Err(SecError::CapNotPermitted(3))
        );
        // Path prefix boundary attack (/home/user/work/repoA2 must be denied!)
        assert!(matches!(
            verified.authorize_exec(2, Some("/home/user/work/repoA2/secret"), None, now),
            Err(SecError::PathNotPermitted(_))
        ));
        // Path traversal attack (..)
        assert!(matches!(
            verified.authorize_exec(2, Some("/home/user/work/repoA/../secret"), None, now),
            Err(SecError::PathNotPermitted(_))
        ));
        // Timeout exceeded
        assert!(matches!(
            verified.authorize_exec(2, Some("/home/user/work/repoA/a"), Some(5000), now),
            Err(SecError::TimeoutExceeded { .. })
        ));
    }

    #[test]
    fn attenuation_cannot_escalate_scope_even_if_forged_on_wire() {
        let root = AuthorityKeypair::generate();
        let orchestrator = AuthorityKeypair::generate();
        let subagent = AuthorityKeypair::generate();
        let now = 1_750_000_000u64;

        let root_tok = CapabilityToken::mint(
            &root,
            orchestrator.public_bytes(),
            sample_root_scope(now + 600),
        );

        // Attempt to escalate cap_id=99 via API is blocked immediately
        let escalated_scope = CapabilityScope {
            cap_ids: vec![1, 99],
            path_prefixes: vec!["/home/user/work".to_owned()],
            max_timeout_ms: 10_000,
            max_rate_per_sec: 100,
            expires_at_unix: now + 600,
            delegatable: false,
        };
        assert!(matches!(
            root_tok.attenuate(
                &orchestrator,
                escalated_scope.clone(),
                subagent.public_bytes()
            ),
            Err(SecError::ScopeEscalation(_))
        ));

        // Even if a malicious orchestrator manually signs a forged widening block,
        // verify_chain MUST reject it with ScopeEscalation!
        let msg = CapabilityToken::attenuation_signing_bytes(
            &root_tok.root_signature,
            &escalated_scope,
            &subagent.public_bytes(),
        );
        let sig = orchestrator.sign(&msg);
        let mut forged = root_tok.clone();
        forged.attenuations.push(AttenuationBlock {
            narrowed_scope: escalated_scope,
            next_subject_pubkey: subagent.public_bytes(),
            signature: sig,
        });
        assert!(matches!(
            forged.verify_chain(&root.public_bytes(), now),
            Err(SecError::ScopeEscalation(_))
        ));
    }

    #[test]
    fn expired_and_tampered_tokens_rejected() {
        let root = AuthorityKeypair::generate();
        let holder = AuthorityKeypair::generate();
        let now = 1_750_000_000u64;

        let tok = CapabilityToken::mint(&root, holder.public_bytes(), sample_root_scope(now - 1));
        assert!(matches!(
            tok.verify_chain(&root.public_bytes(), now),
            Err(SecError::TokenExpired { .. })
        ));

        let mut tampered =
            CapabilityToken::mint(&root, holder.public_bytes(), sample_root_scope(now + 100));
        tampered.root_scope.cap_ids.push(999);
        assert_eq!(
            tampered.verify_chain(&root.public_bytes(), now),
            Err(SecError::InvalidSignature)
        );
    }

    #[test]
    fn rate_limiter_enforces_max_per_sec() {
        let mut rl = RateLimiter::new(3);
        assert!(rl.check_and_record().is_ok());
        assert!(rl.check_and_record().is_ok());
        assert!(rl.check_and_record().is_ok());
        assert_eq!(
            rl.check_and_record(),
            Err(SecError::RateLimitExceeded { max_per_sec: 3 })
        );
    }

    #[test]
    fn audit_regression_pop_weak_keys_and_windows_paths() {
        let root = AuthorityKeypair::generate();
        let holder = AuthorityKeypair::generate();
        let thief = AuthorityKeypair::generate();
        let now = 1_750_000_000u64;
        let hs = [0x5A; 32];
        let other_hs = [0x99; 32];

        let tok = CapabilityToken::mint(&root, holder.public_bytes(), sample_root_scope(now + 60));
        let tok_bytes = tok.encode();

        // 1. Bare bearer token rejected by verify_auth_with_pop
        assert_eq!(
            verify_auth_with_pop(&tok_bytes, &root.public_bytes(), &hs, now),
            Err(SecError::InvalidSignature)
        );
        // 2. Valid PoP accepted
        let pop = encode_auth_with_pop(&tok_bytes, &holder, &hs, tok.token_id);
        let vc = verify_auth_with_pop(&pop, &root.public_bytes(), &hs, now).unwrap();
        assert_eq!(vc.subject_pubkey, holder.public_bytes());
        // 3. Wrong handshake hash rejected
        assert_eq!(
            verify_auth_with_pop(&pop, &root.public_bytes(), &other_hs, now),
            Err(SecError::InvalidSignature)
        );
        // 4. Stolen token signed by thief rejected
        let thief_pop = encode_auth_with_pop(&tok_bytes, &thief, &hs, tok.token_id);
        assert_eq!(
            verify_auth_with_pop(&thief_pop, &root.public_bytes(), &hs, now),
            Err(SecError::InvalidSignature)
        );

        // 5. Weak / identity Ed25519 subject key rejected
        let identity_pk = [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        let weak_tok = CapabilityToken::mint(&root, identity_pk, sample_root_scope(now + 60));
        assert_eq!(
            weak_tok.verify_chain(&root.public_bytes(), now),
            Err(SecError::InvalidSignature)
        );

        // 6. Windows paths, backslash smuggling, ADS, and reserved device names
        let win_scope = CapabilityScope {
            cap_ids: vec![1],
            path_prefixes: vec![r"C:\Work\repo".into()],
            max_timeout_ms: 5000,
            max_rate_per_sec: 10,
            expires_at_unix: now + 60,
            delegatable: false,
        };
        let win_tok = CapabilityToken::mint(&root, holder.public_bytes(), win_scope);
        let win_vc = win_tok.verify_chain(&root.public_bytes(), now).unwrap();
        assert!(win_vc
            .authorize_exec(1, Some(r"\\?\C:\Work\repo\src\a.rs"), None, now)
            .is_ok());
        assert!(win_vc
            .authorize_exec(1, Some(r"c:\work\repo\README.md"), None, now)
            .is_ok());
        assert!(win_vc
            .authorize_exec(1, Some(r"C:\Work\repo2\evil.rs"), None, now)
            .is_err());
        assert!(win_vc
            .authorize_exec(1, Some(r"C:\Work\repo\file.txt:ads"), None, now)
            .is_err());
        assert!(win_vc
            .authorize_exec(1, Some(r"C:\Work\repo\NUL"), None, now)
            .is_err());
        // POSIX backslash smuggling rejected
        assert_eq!(normalize_safe_path(r"/srv/ws/a\..\..\etc/passwd"), None);
    }
}

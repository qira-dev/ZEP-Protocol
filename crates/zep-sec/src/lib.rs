#![forbid(unsafe_code)]

//! Phase 3 Security Layer for ZEP (Zero-copy Execution Protocol):
//! - `noise`: Noise_IK & Noise_XX E2EE handshake (X25519 + ChaCha20-Poly1305 + BLAKE3)
//!   with monotonic seq+epoch AEAD nonce/AD binding, replay protection, and automatic rekeying.
//! - `capability`: Ed25519 attenuated capability tokens (`zep-cap`) with offline delegation,
//!   anti-escalation verification, path-traversal defense, expiry, and rate limiting.
//! - `pinning`: Constant-time BLAKE3 schema-hash pinning against tool-poisoning / rug-pulls.

pub mod approval;
pub mod capability;
pub mod keystore;
pub mod noise;
pub mod pinning;
pub mod policy;

use std::fmt;
use zep_wire::ErrorCode;

pub use approval::{
    sign_approval, sign_approval_bound, verify_approval, verify_approval_bound, ApprovalBroker,
    DenyAllApprovalBroker, LocalKeyApprovalBroker,
};

pub use capability::{
    encode_auth_with_pop, is_safe_path_within, verify_auth_with_pop, verify_auth_with_pop_any,
    verify_domain_message, AttenuationBlock, AuthorityKeypair, CapabilityScope, CapabilityToken,
    RateLimiter, VerifiedCapability,
};
pub use keystore::{KeyRing, TrustBundle, TrustedIssuer};
pub use noise::{
    random_bytes, random_u64, NoiseHandshake, NoisePattern, NoiseRole, NoiseSession, StaticKeypair,
    AEAD_TAG_LEN, DEFAULT_REKEY_FRAMES, DEFAULT_REKEY_SECS,
};
pub use pinning::{hash_schema, verify_schema_pin};
pub use policy::{PolicyDecision, PolicyEngine, PolicyRequest, PolicyRule};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecError {
    /// Low-order or all-zero X25519 DH output.
    InvalidDhKey,
    /// AEAD encryption or decryption/authentication tag mismatch.
    AeadFailed,
    /// Handshake message malformed, wrong length, or called out of order.
    HandshakeState(&'static str),
    /// Frame missing required E2EE flag or payload_len mismatch.
    InvalidFrameMeta(&'static str),
    /// Strictly monotonic sequence number violated (replay or reorder).
    ReplayDetected { expected_gt: u64, got: u64 },
    /// Ed25519 signature invalid or malformed key/signature bytes.
    InvalidSignature,
    /// Token binary encoding malformed or unsupported version/magic.
    InvalidTokenFormat(&'static str),
    /// Token issuer does not match trusted root authority public key.
    UntrustedIssuer,
    /// Capability token expired.
    TokenExpired { expires_at: u64, now: u64 },
    /// Attenuation attempted on a non-delegatable token.
    DelegationDenied,
    /// Attenuation block attempted to widen scope beyond parent capability.
    ScopeEscalation(&'static str),
    /// Requested capability ID is not permitted by token scope.
    CapNotPermitted(u32),
    /// Requested filesystem path is outside allowed prefixes or contains traversal.
    PathNotPermitted(String),
    /// Requested execution timeout exceeds token max_timeout_ms.
    TimeoutExceeded { requested_ms: u32, max_ms: u32 },
    /// Per-second rate limit exceeded.
    RateLimitExceeded { max_per_sec: u32 },
    /// BLAKE3 schema hash mismatch (tool poisoning / rug-pull detected).
    SchemaDrift,
}

impl SecError {
    /// Maps a security error to its deterministic ZEP wire `ErrorCode`.
    pub fn to_wire_code(&self) -> ErrorCode {
        match self {
            Self::InvalidDhKey
            | Self::AeadFailed
            | Self::HandshakeState(_)
            | Self::InvalidFrameMeta(_) => ErrorCode::CryptoError,
            Self::ReplayDetected { .. } => ErrorCode::ReplayDetected,
            Self::InvalidSignature | Self::InvalidTokenFormat(_) | Self::UntrustedIssuer => {
                ErrorCode::AuthDenied
            }
            Self::TokenExpired { .. } => ErrorCode::TokenExpired,
            Self::DelegationDenied
            | Self::ScopeEscalation(_)
            | Self::CapNotPermitted(_)
            | Self::PathNotPermitted(_)
            | Self::TimeoutExceeded { .. }
            | Self::RateLimitExceeded { .. } => ErrorCode::ScopeDenied,
            Self::SchemaDrift => ErrorCode::SchemaDrift,
        }
    }
}

impl fmt::Display for SecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDhKey => write!(f, "invalid X25519 DH shared secret"),
            Self::AeadFailed => write!(f, "ChaCha20-Poly1305 AEAD verification failed"),
            Self::HandshakeState(msg) => write!(f, "Noise handshake state error: {msg}"),
            Self::InvalidFrameMeta(msg) => write!(f, "invalid E2EE frame metadata: {msg}"),
            Self::ReplayDetected { expected_gt, got } => {
                write!(
                    f,
                    "replay detected: seq {got} <= last accepted {expected_gt}"
                )
            }
            Self::InvalidSignature => write!(f, "Ed25519 signature verification failed"),
            Self::InvalidTokenFormat(msg) => write!(f, "malformed capability token: {msg}"),
            Self::UntrustedIssuer => write!(f, "capability token issuer is not trusted"),
            Self::TokenExpired { expires_at, now } => {
                write!(
                    f,
                    "capability token expired (expires_at={expires_at}, now={now})"
                )
            }
            Self::DelegationDenied => write!(f, "capability token is not delegatable"),
            Self::ScopeEscalation(msg) => {
                write!(f, "capability attenuation scope escalation: {msg}")
            }
            Self::CapNotPermitted(id) => write!(f, "capability id {id} not permitted by token"),
            Self::PathNotPermitted(p) => write!(f, "path '{p}' not permitted by token scope"),
            Self::TimeoutExceeded {
                requested_ms,
                max_ms,
            } => write!(f, "timeout {requested_ms}ms exceeds token max {max_ms}ms"),
            Self::RateLimitExceeded { max_per_sec } => {
                write!(f, "rate limit exceeded (max {max_per_sec}/sec)")
            }
            Self::SchemaDrift => write!(f, "BLAKE3 schema hash drift detected"),
        }
    }
}

impl std::error::Error for SecError {}

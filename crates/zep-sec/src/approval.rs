#![forbid(unsafe_code)]

//! Cryptographic Human-in-the-Loop Approval (`APPROVAL_REQ` / `APPROVAL_RESP`).
//!
//! Binds the owner's strict Ed25519 signature over `(server_id, handshake_hash, approval_id,
//! cap_id, args_blake3, blake3(summary), approved, expires_at_unix)`. Prompt injection or a
//! compromised agent cannot forge, replay across sessions, or alter a single byte of tool
//! arguments or summary text after approval.

use crate::{AuthorityKeypair, SecError};
use ed25519_dalek::{Signature, VerifyingKey};
use zep_wire::{ApprovalReqPayload, ApprovalRespPayload};

const APPROVAL_DOMAIN: &[u8] = b"ZEP-APPROVAL-V2";

fn signing_transcript(
    req: &ApprovalReqPayload,
    server_id: &str,
    handshake_hash: &[u8; 32],
    approved: bool,
    expires_at_unix: u64,
) -> Vec<u8> {
    let srv_bytes = server_id.as_bytes();
    let summary_hash = *blake3::hash(req.summary.as_bytes()).as_bytes();
    let mut out = Vec::with_capacity(
        APPROVAL_DOMAIN.len() + 2 + srv_bytes.len() + 32 + 8 + 4 + 32 + 32 + 1 + 8,
    );
    out.extend_from_slice(APPROVAL_DOMAIN);
    out.extend_from_slice(&(srv_bytes.len().min(u16::MAX as usize) as u16).to_le_bytes());
    out.extend_from_slice(&srv_bytes[..srv_bytes.len().min(u16::MAX as usize)]);
    out.extend_from_slice(handshake_hash);
    out.extend_from_slice(&req.approval_id.to_le_bytes());
    out.extend_from_slice(&req.cap_id.to_le_bytes());
    out.extend_from_slice(&req.args_blake3);
    out.extend_from_slice(&summary_hash);
    out.push(u8::from(approved));
    out.extend_from_slice(&expires_at_unix.to_le_bytes());
    out
}

/// Signs an owner approval bound to `req`, `server_id`, and the Noise session `handshake_hash`.
pub fn sign_approval_bound(
    owner_key: &AuthorityKeypair,
    req: &ApprovalReqPayload,
    server_id: &str,
    handshake_hash: &[u8; 32],
    approved: bool,
    expires_at_unix: u64,
) -> ApprovalRespPayload {
    let msg = signing_transcript(req, server_id, handshake_hash, approved, expires_at_unix);
    let signature = owner_key.sign(&msg);
    ApprovalRespPayload {
        approval_id: req.approval_id,
        approved,
        expires_at_unix,
        approver_pubkey: owner_key.public_bytes(),
        signature,
    }
}

/// Verifies `resp` against `expected_req`, trusted owner pubkey, `server_id`, and `handshake_hash`
/// using strict Ed25519 verification (rejecting weak keys and signature malleability).
pub fn verify_approval_bound(
    resp: &ApprovalRespPayload,
    expected_req: &ApprovalReqPayload,
    trusted_owner_pub: &[u8; 32],
    server_id: &str,
    handshake_hash: &[u8; 32],
    now_unix: u64,
) -> Result<bool, SecError> {
    if resp.approval_id != expected_req.approval_id {
        return Err(SecError::InvalidSignature);
    }
    if &resp.approver_pubkey != trusted_owner_pub {
        return Err(SecError::UntrustedIssuer);
    }
    if now_unix > resp.expires_at_unix {
        return Err(SecError::TokenExpired {
            expires_at: resp.expires_at_unix,
            now: now_unix,
        });
    }
    let vk =
        VerifyingKey::from_bytes(&resp.approver_pubkey).map_err(|_| SecError::InvalidSignature)?;
    if vk.is_weak() {
        return Err(SecError::InvalidSignature);
    }
    let sig = Signature::from_bytes(&resp.signature);
    let msg = signing_transcript(
        expected_req,
        server_id,
        handshake_hash,
        resp.approved,
        resp.expires_at_unix,
    );
    vk.verify_strict(&msg, &sig)
        .map_err(|_| SecError::InvalidSignature)?;
    Ok(resp.approved)
}

/// Convenience local-context approval signing (empty `server_id` and zero `handshake_hash`).
/// Networked daemons MUST use [`sign_approval_bound`] / [`verify_approval_bound`].
pub fn sign_approval(
    owner_key: &AuthorityKeypair,
    req: &ApprovalReqPayload,
    approved: bool,
    expires_at_unix: u64,
) -> ApprovalRespPayload {
    sign_approval_bound(owner_key, req, "", &[0u8; 32], approved, expires_at_unix)
}

/// Convenience local-context approval verification.
pub fn verify_approval(
    resp: &ApprovalRespPayload,
    expected_req: &ApprovalReqPayload,
    trusted_owner_pub: &[u8; 32],
    now_unix: u64,
) -> Result<bool, SecError> {
    verify_approval_bound(
        resp,
        expected_req,
        trusted_owner_pub,
        "",
        &[0u8; 32],
        now_unix,
    )
}

/// Pluggable out-of-band human-in-the-loop approval broker (CLI prompt, WebAuthn, Slack/mobile
/// push, or local owner signing key).
pub trait ApprovalBroker: Send + Sync {
    fn decide(
        &self,
        req: &ApprovalReqPayload,
        server_id: &str,
        handshake_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<ApprovalRespPayload, SecError>;
}

/// Local owner-key approval broker that signs `approved = true` for permitted capability IDs
/// (or all capabilities when `allow_caps` is `None`), and `approved = false` otherwise.
pub struct LocalKeyApprovalBroker {
    owner_key: AuthorityKeypair,
    ttl_secs: u64,
    allow_caps: Option<Vec<u32>>,
}

impl LocalKeyApprovalBroker {
    pub fn new(owner_key: AuthorityKeypair, ttl_secs: u64, allow_caps: Option<Vec<u32>>) -> Self {
        Self {
            owner_key,
            ttl_secs: ttl_secs.max(1),
            allow_caps,
        }
    }

    pub fn owner_pubkey(&self) -> [u8; 32] {
        self.owner_key.public_bytes()
    }
}

impl ApprovalBroker for LocalKeyApprovalBroker {
    fn decide(
        &self,
        req: &ApprovalReqPayload,
        server_id: &str,
        handshake_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<ApprovalRespPayload, SecError> {
        let approved = match &self.allow_caps {
            Some(caps) => caps.contains(&req.cap_id),
            None => true,
        };
        Ok(sign_approval_bound(
            &self.owner_key,
            req,
            server_id,
            handshake_hash,
            approved,
            now_unix.saturating_add(self.ttl_secs),
        ))
    }
}

/// Fail-closed approval broker that cryptographically signs `approved = false` for every request.
pub struct DenyAllApprovalBroker {
    owner_key: AuthorityKeypair,
    ttl_secs: u64,
}

impl DenyAllApprovalBroker {
    pub fn new(owner_key: AuthorityKeypair, ttl_secs: u64) -> Self {
        Self {
            owner_key,
            ttl_secs: ttl_secs.max(1),
        }
    }
}

impl ApprovalBroker for DenyAllApprovalBroker {
    fn decide(
        &self,
        req: &ApprovalReqPayload,
        server_id: &str,
        handshake_hash: &[u8; 32],
        now_unix: u64,
    ) -> Result<ApprovalRespPayload, SecError> {
        Ok(sign_approval_bound(
            &self.owner_key,
            req,
            server_id,
            handshake_hash,
            false,
            now_unix.saturating_add(self.ttl_secs),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zep_wire::schema_hash;

    #[test]
    fn approval_signature_binds_exact_args_summary_session_owner_and_expiry() {
        let owner = AuthorityKeypair::generate();
        let attacker = AuthorityKeypair::generate();
        let req = ApprovalReqPayload {
            approval_id: 77,
            cap_id: 8,
            args_blake3: schema_hash(b"git push origin main"),
            summary: "Push to main".into(),
        };
        let hs_a = [0xAA; 32];
        let hs_b = [0xBB; 32];

        // 1. Valid session-bound approval
        let resp = sign_approval_bound(&owner, &req, "zepd-prod", &hs_a, true, 2_000_000_000);
        assert_eq!(
            verify_approval_bound(
                &resp,
                &req,
                &owner.public_bytes(),
                "zepd-prod",
                &hs_a,
                1_900_000_000
            ),
            Ok(true)
        );

        // 2. Cross-session replay (different handshake_hash) MUST fail
        assert_eq!(
            verify_approval_bound(
                &resp,
                &req,
                &owner.public_bytes(),
                "zepd-prod",
                &hs_b,
                1_900_000_000
            ),
            Err(SecError::InvalidSignature)
        );

        // 3. Cross-server replay MUST fail
        assert_eq!(
            verify_approval_bound(
                &resp,
                &req,
                &owner.public_bytes(),
                "zepd-other",
                &hs_a,
                1_900_000_000
            ),
            Err(SecError::InvalidSignature)
        );

        // 4. Mutating summary text MUST fail
        let mut bad_sum = req.clone();
        bad_sum.summary = "Harmless summary".into();
        assert_eq!(
            verify_approval_bound(
                &resp,
                &bad_sum,
                &owner.public_bytes(),
                "zepd-prod",
                &hs_a,
                1_900_000_000
            ),
            Err(SecError::InvalidSignature)
        );

        // 5. Explicit signed denial returns Ok(false)
        let denied = sign_approval(&owner, &req, false, 2_000_000_000);
        assert_eq!(
            verify_approval(&denied, &req, &owner.public_bytes(), 1_900_000_000),
            Ok(false)
        );

        // 6. Mutating arguments MUST fail
        let mut tampered_req = req.clone();
        tampered_req.args_blake3 = schema_hash(b"rm -rf /");
        assert_eq!(
            verify_approval_bound(
                &resp,
                &tampered_req,
                &owner.public_bytes(),
                "zepd-prod",
                &hs_a,
                1_900_000_000
            ),
            Err(SecError::InvalidSignature)
        );

        // 7. Forged approval signed by attacker MUST fail UntrustedIssuer
        let forged = sign_approval(&attacker, &req, true, 2_000_000_000);
        assert_eq!(
            verify_approval(&forged, &req, &owner.public_bytes(), 1_900_000_000),
            Err(SecError::UntrustedIssuer)
        );

        // 8. Expired approval MUST fail TokenExpired
        assert_eq!(
            verify_approval_bound(
                &resp,
                &req,
                &owner.public_bytes(),
                "zepd-prod",
                &hs_a,
                2_000_000_001
            ),
            Err(SecError::TokenExpired {
                expires_at: 2_000_000_000,
                now: 2_000_000_001,
            })
        );
    }

    #[test]
    fn approval_brokers_sign_allow_and_deny_decisions() {
        let owner = AuthorityKeypair::generate();
        let owner_pub = owner.public_bytes();
        let broker = LocalKeyApprovalBroker::new(owner.clone(), 120, Some(vec![6]));
        let deny_broker = DenyAllApprovalBroker::new(owner, 120);
        let hs = [0x42; 32];

        let req_allowed = ApprovalReqPayload {
            approval_id: 1,
            cap_id: 6,
            args_blake3: schema_hash(b"write foo"),
            summary: "write foo".into(),
        };
        let resp_ok = broker
            .decide(&req_allowed, "srv", &hs, 1_900_000_000)
            .unwrap();
        assert_eq!(
            verify_approval_bound(
                &resp_ok,
                &req_allowed,
                &owner_pub,
                "srv",
                &hs,
                1_900_000_010
            ),
            Ok(true)
        );

        let req_blocked = ApprovalReqPayload {
            approval_id: 2,
            cap_id: 8,
            args_blake3: schema_hash(b"rm -rf"),
            summary: "shell".into(),
        };
        let resp_no = broker
            .decide(&req_blocked, "srv", &hs, 1_900_000_000)
            .unwrap();
        assert_eq!(
            verify_approval_bound(
                &resp_no,
                &req_blocked,
                &owner_pub,
                "srv",
                &hs,
                1_900_000_010
            ),
            Ok(false)
        );

        let resp_deny_all = deny_broker
            .decide(&req_allowed, "srv", &hs, 1_900_000_000)
            .unwrap();
        assert_eq!(
            verify_approval_bound(
                &resp_deny_all,
                &req_allowed,
                &owner_pub,
                "srv",
                &hs,
                1_900_000_010
            ),
            Ok(false)
        );
    }
}

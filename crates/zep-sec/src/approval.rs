#![forbid(unsafe_code)]

//! Cryptographic Human-in-the-Loop Approval (`APPROVAL_REQ` / `APPROVAL_RESP`).
//!
//! Binds the owner's Ed25519 signature over `(approval_id, cap_id, args_blake3, approved,
//! expires_at_unix)`. Prompt injection or a compromised agent cannot forge, replay, or alter a
//! single byte of tool arguments after approval.

use crate::{AuthorityKeypair, SecError};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use zep_wire::{ApprovalReqPayload, ApprovalRespPayload};

const APPROVAL_DOMAIN: &[u8] = b"ZEP-APPROVAL-V1";

fn signing_transcript(req: &ApprovalReqPayload, approved: bool, expires_at_unix: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(APPROVAL_DOMAIN.len() + 8 + 4 + 32 + 1 + 8);
    out.extend_from_slice(APPROVAL_DOMAIN);
    out.extend_from_slice(&req.approval_id.to_le_bytes());
    out.extend_from_slice(&req.cap_id.to_le_bytes());
    out.extend_from_slice(&req.args_blake3);
    out.push(u8::from(approved));
    out.extend_from_slice(&expires_at_unix.to_le_bytes());
    out
}

/// Signs an owner approval or explicit denial bound to `req`.
pub fn sign_approval(
    owner_key: &AuthorityKeypair,
    req: &ApprovalReqPayload,
    approved: bool,
    expires_at_unix: u64,
) -> ApprovalRespPayload {
    let msg = signing_transcript(req, approved, expires_at_unix);
    let signature = owner_key.sign(&msg);
    ApprovalRespPayload {
        approval_id: req.approval_id,
        approved,
        expires_at_unix,
        approver_pubkey: owner_key.public_bytes(),
        signature,
    }
}

/// Verifies `resp` against the pending `expected_req` and trusted owner Ed25519 public key.
/// Returns `Ok(true)` if cryptographically approved, `Ok(false)` if cryptographically denied,
/// or `Err(SecError)` if forged, untrusted, expired, or bound to different arguments.
pub fn verify_approval(
    resp: &ApprovalRespPayload,
    expected_req: &ApprovalReqPayload,
    trusted_owner_pub: &[u8; 32],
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
    let sig = Signature::from_bytes(&resp.signature);
    let msg = signing_transcript(expected_req, resp.approved, resp.expires_at_unix);
    vk.verify(&msg, &sig)
        .map_err(|_| SecError::InvalidSignature)?;
    Ok(resp.approved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zep_wire::schema_hash;

    #[test]
    fn approval_signature_binds_exact_args_owner_and_expiry() {
        let owner = AuthorityKeypair::generate();
        let attacker = AuthorityKeypair::generate();
        let req = ApprovalReqPayload {
            approval_id: 77,
            cap_id: 8,
            args_blake3: schema_hash(b"git push origin main"),
            summary: "Push to main".into(),
        };

        // 1. Valid approval
        let resp = sign_approval(&owner, &req, true, 2_000_000_000);
        assert_eq!(
            verify_approval(&resp, &req, &owner.public_bytes(), 1_900_000_000),
            Ok(true)
        );

        // 2. Explicit signed denial returns Ok(false)
        let denied = sign_approval(&owner, &req, false, 2_000_000_000);
        assert_eq!(
            verify_approval(&denied, &req, &owner.public_bytes(), 1_900_000_000),
            Ok(false)
        );

        // 3. Mutating arguments after approval MUST fail signature check
        let mut tampered_req = req.clone();
        tampered_req.args_blake3 = schema_hash(b"rm -rf /");
        assert_eq!(
            verify_approval(&resp, &tampered_req, &owner.public_bytes(), 1_900_000_000),
            Err(SecError::InvalidSignature)
        );

        // 4. Forged approval signed by attacker MUST fail UntrustedIssuer
        let forged = sign_approval(&attacker, &req, true, 2_000_000_000);
        assert_eq!(
            verify_approval(&forged, &req, &owner.public_bytes(), 1_900_000_000),
            Err(SecError::UntrustedIssuer)
        );

        // 5. Expired approval MUST fail TokenExpired
        assert_eq!(
            verify_approval(&resp, &req, &owner.public_bytes(), 2_000_000_001),
            Err(SecError::TokenExpired {
                expires_at: 2_000_000_000,
                now: 2_000_000_001,
            })
        );
    }
}

//! Every domain-separated byte string the protocol commits to.
//!
//! Each function below is the single definition of one transcript. Signers,
//! guardians, the recovery client and the tests all call the same function, so a
//! field can never be signed by one party and verified with a different layout.

use gp_crypto::{sha256, LengthPrefixed};
use gp_types::*;

// ---------------------------------------------------------------------------
// Domain labels. Every label is versioned; changing a transcript layout means
// bumping its label, which makes old and new peers fail closed instead of
// silently disagreeing.
// ---------------------------------------------------------------------------

pub const DOM_REQUEST: &str = "gp/recovery-request/v1";
pub const DOM_CANCEL_VOTE: &str = "gp/cancel-vote/v1";
pub const DOM_RELEASE_VOTE: &str = "gp/release-vote/v1";
pub const DOM_GUARDIAN_CONTRIBUTION: &str = "gp/guardian-contribution/v1";
pub const DOM_GUARDIAN_LEAF: &str = "gp/guardian-leaf/v1";
pub const DOM_SIGNER_LEAF: &str = "gp/signer-leaf/v1";
pub const DOM_SEALED_BOX: &str = "gp/sealed-box/v1";
pub const DOM_PAYLOAD_AAD: &str = "gp/payload/v1";
pub const DOM_GUARDIAN_DEK_SHARE: &str = "gp/guardian-dek-share/v1";
pub const DOM_RECOVERY_DESCRIPTOR: &str = "gp/recovery-descriptor/v1";
pub const DOM_SIGNER_A_SHARE_AAD: &str = "gp/signer-a-share/v1";
pub const DOM_CONTRIBUTION_SEAL_AAD: &str = "gp/guardian-contribution-seal/v1";
pub const DOM_MAILBOX_EPOCH: &str = "gp/mailbox-epoch/v1";

// ---------------------------------------------------------------------------
// Signed transcripts
// ---------------------------------------------------------------------------

/// The transcript every signer signs when approving a recovery.
///
/// It covers the *entire* request, including the exact one-time recovery
/// recipient key. This is what makes recipient substitution by a relay fail: a
/// swapped recipient key produces a different transcript, so every approval over
/// it stops verifying.
pub fn request_transcript(req: &RecoveryRequest) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_REQUEST);
    t.push_u16(req.protocol_version)
        .push_str(&req.crypto_suite)
        .push_bytes(req.config_id.as_bytes())
        .push_u64(req.config_version)
        .push_bytes(req.request_id.as_bytes())
        .push_bytes(req.recovery_recipient_key.as_slice())
        .push_u64(req.requested_at)
        .push_bytes(req.nonce.as_bytes())
        .push_u64(req.expiry);
    t.finish()
}

/// The transcript a signer signs when voting to cancel.
pub fn cancel_transcript(
    protocol_version: u16,
    config_id: &ConfigId,
    config_version: ConfigVersion,
    request_id: &RequestId,
    reason: CancelReason,
    nonce: &Nonce,
    signer_index: SignerIndex,
) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_CANCEL_VOTE);
    t.push_u16(protocol_version)
        .push_bytes(config_id.as_bytes())
        .push_u64(config_version)
        .push_bytes(request_id.as_bytes())
        .push_u32(reason_code(reason))
        .push_bytes(nonce.as_bytes())
        .push_u16(signer_index);
    t.finish()
}

pub fn cancel_vote_transcript(v: &CancelRequest) -> Vec<u8> {
    cancel_transcript(
        v.protocol_version,
        &v.config_id,
        v.config_version,
        &v.request_id,
        v.reason_code,
        &v.nonce,
        v.signer_index,
    )
}

fn reason_code(r: CancelReason) -> u32 {
    match r {
        CancelReason::OwnerDenied => 1,
        CancelReason::SuspectedCompromise => 2,
        CancelReason::IdentityCheckFailed => 3,
        CancelReason::Other => 255,
    }
}

/// The transcript a signer signs in the second phase, after the delay.
///
/// It re-binds the recipient key so a release vote collected for one request can
/// never be replayed against a request with a different recipient.
pub fn release_transcript(
    protocol_version: u16,
    config_id: &ConfigId,
    config_version: ConfigVersion,
    request_id: &RequestId,
    recovery_recipient_key: &[u8],
    nonce: &Nonce,
    signer_index: SignerIndex,
) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_RELEASE_VOTE);
    t.push_u16(protocol_version)
        .push_bytes(config_id.as_bytes())
        .push_u64(config_version)
        .push_bytes(request_id.as_bytes())
        .push_bytes(recovery_recipient_key)
        .push_bytes(nonce.as_bytes())
        .push_u16(signer_index);
    t.finish()
}

pub fn release_vote_transcript(v: &ReleaseVote) -> Vec<u8> {
    release_transcript(
        v.protocol_version,
        &v.config_id,
        v.config_version,
        &v.request_id,
        v.recovery_recipient_key.as_slice(),
        &v.nonce,
        v.signer_index,
    )
}

/// The transcript a guardian signs over its released contribution.
///
/// Bound to config id and version, request id, recipient and guardian index, so
/// a contribution from one session is useless in another.
pub fn guardian_contribution_transcript(c: &GuardianContribution) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_GUARDIAN_CONTRIBUTION);
    t.push_u16(c.protocol_version)
        .push_bytes(c.config_id.as_bytes())
        .push_u64(c.config_version)
        .push_bytes(c.request_id.as_bytes())
        .push_u16(c.guardian_index)
        .push_bytes(c.recovery_recipient_key.as_slice())
        .push_bytes(&sha256(c.ciphertext_fragment.as_slice()))
        .push_bytes(&sealed_box_digest(&c.encrypted_dek_share));
    t.finish()
}

// ---------------------------------------------------------------------------
// Commitments
// ---------------------------------------------------------------------------

/// Canonical digest of a sealed box, so nonce and ciphertext are committed to
/// together and cannot be swapped independently.
pub fn sealed_box_digest(s: &SealedBox) -> [u8; 32] {
    let mut t = LengthPrefixed::new(DOM_SEALED_BOX);
    t.push_bytes(s.nonce.as_slice())
        .push_bytes(s.ciphertext.as_slice());
    t.digest()
}

/// `leaf_i = H(label || config_id || version || i || H(F_i) || H(E_i))`
pub fn guardian_leaf(
    config_id: &ConfigId,
    config_version: ConfigVersion,
    guardian_index: GuardianIndex,
    fragment: &[u8],
    encrypted_dek_share: &SealedBox,
) -> [u8; 32] {
    let mut t = LengthPrefixed::new(DOM_GUARDIAN_LEAF);
    t.push_bytes(config_id.as_bytes())
        .push_u64(config_version)
        .push_u16(guardian_index)
        .push_bytes(&sha256(fragment))
        .push_bytes(&sealed_box_digest(encrypted_dek_share));
    t.digest()
}

/// Signer enrollment leaf. Commits the signer's index to its verifying key, so
/// membership can be proved without any global signer list being published.
pub fn signer_leaf(
    config_id: &ConfigId,
    config_version: ConfigVersion,
    signer_index: SignerIndex,
    verifying_key: &[u8],
) -> [u8; 32] {
    let mut t = LengthPrefixed::new(DOM_SIGNER_LEAF);
    t.push_bytes(config_id.as_bytes())
        .push_u64(config_version)
        .push_u16(signer_index)
        .push_bytes(verifying_key);
    t.digest()
}

// ---------------------------------------------------------------------------
// AEAD associated data and HKDF contexts
// ---------------------------------------------------------------------------

/// Associated data for the payload ciphertext `C`.
pub fn payload_aad(config_id: &ConfigId, config_version: ConfigVersion) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_PAYLOAD_AAD);
    t.push_bytes(config_id.as_bytes()).push_u64(config_version);
    t.finish()
}

/// HKDF context for the per-guardian DEK-share wrapping key `K_i`.
///
/// `K_i = HKDF(A, label || config_id || config_version || i)`
pub fn guardian_share_kdf_context(
    config_id: &ConfigId,
    config_version: ConfigVersion,
    guardian_index: GuardianIndex,
) -> Vec<Vec<u8>> {
    vec![
        config_id.as_bytes().to_vec(),
        config_version.to_be_bytes().to_vec(),
        guardian_index.to_be_bytes().to_vec(),
    ]
}

/// Associated data for `E_i`. Changing the config id, version or guardian index
/// makes the share fail to authenticate.
pub fn guardian_share_aad(
    config_id: &ConfigId,
    config_version: ConfigVersion,
    guardian_index: GuardianIndex,
) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_GUARDIAN_DEK_SHARE);
    t.push_bytes(config_id.as_bytes())
        .push_u64(config_version)
        .push_u16(guardian_index);
    t.finish()
}

/// HKDF context for the Recovery Descriptor sealing key.
pub fn descriptor_kdf_context(
    config_id: &ConfigId,
    config_version: ConfigVersion,
) -> Vec<Vec<u8>> {
    vec![
        config_id.as_bytes().to_vec(),
        config_version.to_be_bytes().to_vec(),
    ]
}

pub fn descriptor_aad(config_id: &ConfigId, config_version: ConfigVersion) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_RECOVERY_DESCRIPTOR);
    t.push_bytes(config_id.as_bytes()).push_u64(config_version);
    t.finish()
}

/// Associated data binding a sealed A share to the exact request and signer.
pub fn signer_a_share_aad(req: &RecoveryRequest, signer_index: SignerIndex) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_SIGNER_A_SHARE_AAD);
    t.push_bytes(&sha256(&request_transcript(req)))
        .push_u16(signer_index);
    t.finish()
}

/// Associated data binding a sealed guardian contribution to the exact request
/// and guardian.
pub fn contribution_seal_aad(req: &RecoveryRequest, guardian_index: GuardianIndex) -> Vec<u8> {
    let mut t = LengthPrefixed::new(DOM_CONTRIBUTION_SEAL_AAD);
    t.push_bytes(&sha256(&request_transcript(req)))
        .push_u16(guardian_index);
    t.finish()
}

/// Epoch-rotated mailbox identifier.
///
/// Only the outer, rotating value ever appears in a transport header. Honest
/// caveat, surfaced in the observer panel: anyone who already holds the
/// long-lived handle (for signers, anyone holding the Recovery Card) can
/// recompute the rotation and link epochs. Rotation stops a *passive observer*
/// from linking, not a holder of the card.
pub fn rotate_mailbox(handle: &MailboxHandle, epoch: u64) -> MailboxId {
    let mut t = LengthPrefixed::new(DOM_MAILBOX_EPOCH);
    t.push_bytes(handle.as_bytes()).push_u64(epoch);
    let d = t.digest();
    let mut id = [0u8; 16];
    id.copy_from_slice(&d[..16]);
    MailboxId(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> RecoveryRequest {
        RecoveryRequest {
            protocol_version: 1,
            crypto_suite: gp_crypto::CRYPTO_SUITE.to_string(),
            config_id: ConfigId([1u8; 32]),
            config_version: 3,
            request_id: RequestId([2u8; 32]),
            recovery_recipient_key: Blob(vec![9u8; 64]),
            requested_at: 1000,
            nonce: Nonce([4u8; 32]),
            expiry: 9000,
        }
    }

    #[test]
    fn every_request_field_is_covered() {
        let base = request_transcript(&req());

        let mut r = req();
        r.protocol_version = 2;
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.crypto_suite = "other".into();
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.config_id = ConfigId([7u8; 32]);
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.config_version = 4;
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.request_id = RequestId([7u8; 32]);
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.recovery_recipient_key = Blob(vec![8u8; 64]);
        assert_ne!(request_transcript(&r), base, "recipient must be bound");

        let mut r = req();
        r.requested_at = 1001;
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.nonce = Nonce([5u8; 32]);
        assert_ne!(request_transcript(&r), base);

        let mut r = req();
        r.expiry = 9001;
        assert_ne!(request_transcript(&r), base);
    }

    #[test]
    fn transcripts_are_domain_separated() {
        let r = req();
        let approve = request_transcript(&r);
        let release = release_transcript(
            r.protocol_version,
            &r.config_id,
            r.config_version,
            &r.request_id,
            r.recovery_recipient_key.as_slice(),
            &r.nonce,
            0,
        );
        let cancel = cancel_transcript(
            r.protocol_version,
            &r.config_id,
            r.config_version,
            &r.request_id,
            CancelReason::OwnerDenied,
            &r.nonce,
            0,
        );
        assert_ne!(approve, release);
        assert_ne!(approve, cancel);
        assert_ne!(release, cancel);
    }

    #[test]
    fn guardian_leaf_binds_index_and_version() {
        let sealed = SealedBox {
            nonce: Blob(vec![0u8; 24]),
            ciphertext: Blob(vec![1u8; 40]),
        };
        let cid = ConfigId([1u8; 32]);
        let base = guardian_leaf(&cid, 1, 0, b"frag", &sealed);
        assert_ne!(guardian_leaf(&cid, 1, 1, b"frag", &sealed), base);
        assert_ne!(guardian_leaf(&cid, 2, 0, b"frag", &sealed), base);
        assert_ne!(guardian_leaf(&ConfigId([2u8; 32]), 1, 0, b"frag", &sealed), base);
        assert_ne!(guardian_leaf(&cid, 1, 0, b"frag2", &sealed), base);
    }

    #[test]
    fn share_contexts_differ_per_guardian() {
        let cid = ConfigId([1u8; 32]);
        assert_ne!(
            guardian_share_kdf_context(&cid, 1, 0),
            guardian_share_kdf_context(&cid, 1, 1)
        );
        assert_ne!(guardian_share_aad(&cid, 1, 0), guardian_share_aad(&cid, 1, 1));
        assert_ne!(guardian_share_aad(&cid, 1, 0), guardian_share_aad(&cid, 2, 0));
    }

    #[test]
    fn mailbox_ids_rotate_and_are_stable_per_epoch() {
        let h = MailboxHandle([3u8; 16]);
        assert_eq!(rotate_mailbox(&h, 5), rotate_mailbox(&h, 5));
        assert_ne!(rotate_mailbox(&h, 5), rotate_mailbox(&h, 6));
        assert_ne!(rotate_mailbox(&h, 5), rotate_mailbox(&MailboxHandle([4u8; 16]), 5));
    }

    #[test]
    fn seal_aads_bind_request_and_index() {
        let r = req();
        let mut r2 = req();
        r2.request_id = RequestId([9u8; 32]);
        assert_ne!(signer_a_share_aad(&r, 0), signer_a_share_aad(&r, 1));
        assert_ne!(signer_a_share_aad(&r, 0), signer_a_share_aad(&r2, 0));
        assert_ne!(contribution_seal_aad(&r, 0), signer_a_share_aad(&r, 0));
    }
}

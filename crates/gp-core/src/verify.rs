//! Shared, side-effect-free validation.
//!
//! Guardians and the recovery client run the *same* checks against the same
//! transcripts. Anything a guardian would reject, the client rejects too.

use std::collections::BTreeSet;

use gp_crypto::merkle_verify;
use gp_types::*;

use crate::convert;

/// The subset of configuration state needed to validate a message. Produced both
/// by a guardian's `PolicyRecord` and by the recovery client's `ConfigCapsule`,
/// so neither can drift from the other.
#[derive(Clone, Debug)]
pub struct ValidationContext {
    pub protocol_version: u16,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub thresholds: Thresholds,
    pub signer_set_commitment: Digest32,
    pub replay: ReplayParams,
}

impl From<&PolicyRecord> for ValidationContext {
    fn from(p: &PolicyRecord) -> Self {
        Self {
            protocol_version: p.protocol_version,
            config_id: p.config_id,
            config_version: p.config_version,
            thresholds: p.thresholds,
            signer_set_commitment: p.signer_set_commitment,
            replay: p.replay_protection,
        }
    }
}

impl From<&ConfigCapsule> for ValidationContext {
    fn from(c: &ConfigCapsule) -> Self {
        Self {
            protocol_version: c.protocol_version,
            config_id: c.config_id,
            config_version: c.config_version,
            thresholds: c.thresholds,
            signer_set_commitment: c.signer_set_commitment,
            replay: c.replay_protection,
        }
    }
}

/// Version, suite, config binding, expiry and lifetime checks on a request.
pub fn check_request(
    ctx: &ValidationContext,
    req: &RecoveryRequest,
    now: Millis,
) -> Result<(), ProtocolError> {
    if req.protocol_version != ctx.protocol_version {
        return Err(ProtocolError::UnsupportedVersion(req.protocol_version));
    }
    if req.crypto_suite != gp_crypto::CRYPTO_SUITE {
        return Err(ProtocolError::SuiteMismatch {
            expected: gp_crypto::CRYPTO_SUITE.to_string(),
            got: req.crypto_suite.clone(),
        });
    }
    if req.config_id != ctx.config_id {
        return Err(ProtocolError::WrongConfigId);
    }
    // A stale config version is rejected outright: after a rotation, everything
    // bound to the old version is dead.
    if req.config_version != ctx.config_version {
        return Err(ProtocolError::StaleConfigVersion {
            local: ctx.config_version,
            message: req.config_version,
        });
    }
    if req.recovery_recipient_key.len() != gp_crypto::RECIPIENT_KEY_LEN {
        return Err(ProtocolError::Malformed(
            "recovery recipient key has the wrong length".into(),
        ));
    }
    if req.expiry <= req.requested_at {
        return Err(ProtocolError::Malformed("expiry precedes request time".into()));
    }
    if req.expiry - req.requested_at > ctx.replay.max_request_lifetime_ms {
        return Err(ProtocolError::LifetimeTooLong);
    }
    if now >= req.expiry {
        return Err(ProtocolError::Expired {
            expiry: req.expiry,
            now,
        });
    }
    Ok(())
}

/// Verify one signer's membership proof and its signature over the exact request.
pub fn verify_signer_approval(
    ctx: &ValidationContext,
    req: &RecoveryRequest,
    approval: &SignerApproval,
) -> Result<(), ProtocolError> {
    verify_signer_membership(
        ctx,
        approval.signer_index,
        approval.verifying_key.as_slice(),
        &approval.signer_membership_proof,
    )?;
    let transcript = gp_wire::request_transcript(req);
    gp_crypto::sign::verify(
        approval.verifying_key.as_slice(),
        &transcript,
        approval.signer_signature.as_slice(),
    )
    .map_err(|_| ProtocolError::BadSignerSignature(approval.signer_index))
}

/// Verify that `(index, verifying_key)` is committed under the signer-set root.
///
/// This is what lets a signer prove it belongs without any global signer list
/// existing anywhere public.
pub fn verify_signer_membership(
    ctx: &ValidationContext,
    signer_index: SignerIndex,
    verifying_key: &[u8],
    proof: &MerkleProof,
) -> Result<(), ProtocolError> {
    if signer_index >= ctx.thresholds.signer_count {
        return Err(ProtocolError::SignerNotMember(signer_index));
    }
    if proof.index != signer_index as u32 || proof.leaf_count != ctx.thresholds.signer_count as u32
    {
        return Err(ProtocolError::SignerNotMember(signer_index));
    }
    let leaf = gp_wire::signer_leaf(
        &ctx.config_id,
        ctx.config_version,
        signer_index,
        verifying_key,
    );
    if merkle_verify(
        &leaf,
        signer_index as usize,
        &convert::from_proof(proof),
        &ctx.signer_set_commitment.0,
    ) {
        Ok(())
    } else {
        Err(ProtocolError::SignerNotMember(signer_index))
    }
}

/// Verify a `BeginRecoveryCertificate`: the request itself, then a threshold of
/// distinct, individually valid signer approvals over that exact request.
pub fn verify_begin_certificate(
    ctx: &ValidationContext,
    cert: &BeginRecoveryCertificate,
    now: Millis,
) -> Result<(), ProtocolError> {
    check_request(ctx, &cert.request, now)?;
    let mut seen = BTreeSet::new();
    for approval in &cert.approvals {
        if !seen.insert(approval.signer_index) {
            return Err(ProtocolError::Duplicate(approval.signer_index));
        }
        verify_signer_approval(ctx, &cert.request, approval)?;
    }
    let need = ctx.thresholds.signer_threshold;
    if (seen.len() as u16) < need {
        return Err(ProtocolError::ThresholdNotMet {
            have: seen.len() as u16,
            need,
        });
    }
    Ok(())
}

/// Verify a `CancelCertificate`. Cancellation binds to config and request id
/// only — it deliberately does not bind to the recipient, so that a cancellation
/// stays valid no matter which recipient the attacker put in the request.
pub fn verify_cancel_certificate(
    ctx: &ValidationContext,
    cert: &CancelCertificate,
) -> Result<(), ProtocolError> {
    if cert.config_id != ctx.config_id {
        return Err(ProtocolError::WrongConfigId);
    }
    if cert.config_version != ctx.config_version {
        return Err(ProtocolError::StaleConfigVersion {
            local: ctx.config_version,
            message: cert.config_version,
        });
    }
    let mut seen = BTreeSet::new();
    for vote in &cert.votes {
        if vote.config_id != ctx.config_id
            || vote.config_version != ctx.config_version
            || vote.request_id != cert.request_id
        {
            return Err(ProtocolError::WrongRequestId);
        }
        if !seen.insert(vote.signer_index) {
            return Err(ProtocolError::Duplicate(vote.signer_index));
        }
        verify_signer_membership(
            ctx,
            vote.signer_index,
            vote.verifying_key.as_slice(),
            &vote.signer_membership_proof,
        )?;
        gp_crypto::sign::verify(
            vote.verifying_key.as_slice(),
            &gp_wire::cancel_vote_transcript(vote),
            vote.signer_signature.as_slice(),
        )
        .map_err(|_| ProtocolError::BadSignerSignature(vote.signer_index))?;
    }
    let need = ctx.thresholds.cancellation_threshold;
    if (seen.len() as u16) < need {
        return Err(ProtocolError::ThresholdNotMet {
            have: seen.len() as u16,
            need,
        });
    }
    Ok(())
}

/// Verify a `ReleaseCertificate`: a fresh threshold of votes bound to the same
/// immutable request, including the same recipient and nonce.
pub fn verify_release_certificate(
    ctx: &ValidationContext,
    cert: &ReleaseCertificate,
    now: Millis,
) -> Result<(), ProtocolError> {
    check_request(ctx, &cert.request, now)?;
    let mut seen = BTreeSet::new();
    for vote in &cert.votes {
        if vote.config_id != ctx.config_id || vote.config_version != ctx.config_version {
            return Err(ProtocolError::StaleConfigVersion {
                local: ctx.config_version,
                message: vote.config_version,
            });
        }
        if vote.request_id != cert.request.request_id {
            return Err(ProtocolError::WrongRequestId);
        }
        if vote.recovery_recipient_key != cert.request.recovery_recipient_key {
            return Err(ProtocolError::RecipientMismatch);
        }
        if vote.nonce != cert.request.nonce {
            return Err(ProtocolError::NonceMismatch);
        }
        if !seen.insert(vote.signer_index) {
            return Err(ProtocolError::Duplicate(vote.signer_index));
        }
        verify_signer_membership(
            ctx,
            vote.signer_index,
            vote.verifying_key.as_slice(),
            &vote.signer_membership_proof,
        )?;
        gp_crypto::sign::verify(
            vote.verifying_key.as_slice(),
            &gp_wire::release_vote_transcript(vote),
            vote.signer_signature.as_slice(),
        )
        .map_err(|_| ProtocolError::BadSignerSignature(vote.signer_index))?;
    }
    let need = ctx.thresholds.signer_threshold;
    if (seen.len() as u16) < need {
        return Err(ProtocolError::ThresholdNotMet {
            have: seen.len() as u16,
            need,
        });
    }
    Ok(())
}

/// Verify a released guardian contribution.
///
/// Three independent checks, in this order:
/// 1. the guardian's Ed25519 signature over the canonical contribution transcript,
/// 2. the request/recipient/index binding,
/// 3. the committed Merkle leaf, which is what actually catches a guardian that
///    corrupts `F_i` or `E_i`. Reed-Solomon is never asked to detect tampering.
pub fn verify_guardian_contribution(
    ctx: &ValidationContext,
    req: &RecoveryRequest,
    contribution: &GuardianContribution,
    expected_verifying_key: &[u8],
    guardian_material_commitment: &Digest32,
) -> Result<(), ProtocolError> {
    let idx = contribution.guardian_index;
    if contribution.protocol_version != ctx.protocol_version {
        return Err(ProtocolError::UnsupportedVersion(contribution.protocol_version));
    }
    if contribution.config_id != ctx.config_id {
        return Err(ProtocolError::WrongConfigId);
    }
    if contribution.config_version != ctx.config_version {
        return Err(ProtocolError::StaleConfigVersion {
            local: ctx.config_version,
            message: contribution.config_version,
        });
    }
    if contribution.request_id != req.request_id {
        return Err(ProtocolError::WrongRequestId);
    }
    if contribution.recovery_recipient_key != req.recovery_recipient_key {
        return Err(ProtocolError::RecipientMismatch);
    }
    if idx >= ctx.thresholds.guardian_count {
        return Err(ProtocolError::Malformed("guardian index out of range".into()));
    }

    gp_crypto::sign::verify(
        expected_verifying_key,
        &gp_wire::guardian_contribution_transcript(contribution),
        contribution.guardian_signature.as_slice(),
    )
    .map_err(|_| ProtocolError::BadGuardianSignature(idx))?;

    let leaf = gp_wire::guardian_leaf(
        &ctx.config_id,
        ctx.config_version,
        idx,
        contribution.ciphertext_fragment.as_slice(),
        &contribution.encrypted_dek_share,
    );
    if contribution.merkle_path_proof.index != idx as u32
        || contribution.merkle_path_proof.leaf_count != ctx.thresholds.guardian_count as u32
        || !merkle_verify(
            &leaf,
            idx as usize,
            &convert::from_proof(&contribution.merkle_path_proof),
            &guardian_material_commitment.0,
        )
    {
        return Err(ProtocolError::GuardianMaterialMismatch);
    }
    Ok(())
}

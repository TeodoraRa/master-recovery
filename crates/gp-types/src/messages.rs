//! Canonical protocol messages.
//!
//! Every signature in this module is computed over an explicit, domain-separated,
//! length-prefixed transcript built in `gp-wire`. No signature is ever computed
//! over an arbitrary Rust serialization of these structs.

use serde::{Deserialize, Serialize};

use crate::config::{KemSealedBox, MerkleProof, SealedBox};
use crate::ids::*;

/// The immutable object every approval, cancellation, release vote and guardian
/// contribution binds to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRequest {
    pub protocol_version: u16,
    pub crypto_suite: String,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub request_id: RequestId,
    /// Fresh one-time hybrid-KEM encapsulation key of the recovery device.
    pub recovery_recipient_key: Blob,
    pub requested_at: Millis,
    pub nonce: Nonce,
    pub expiry: Millis,
}

/// The part of a signer's answer that is signed and that guardians verify.
///
/// It deliberately does not carry the encrypted A share: guardians never need it,
/// so it is not put in front of them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerApproval {
    pub signer_index: SignerIndex,
    pub verifying_key: Blob,
    pub signer_membership_proof: MerkleProof,
    pub signer_signature: Blob,
}

/// A signer's full answer to the recovery client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerContribution {
    pub request: RecoveryRequest,
    pub approval: SignerApproval,
    /// The signer's Shamir share of A, sealed to the exact approved recipient.
    pub encrypted_a_share: KemSealedBox,
}

/// Threshold-valid set of approvals for one exact request. Starts the
/// guardian-local delay.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeginRecoveryCertificate {
    pub request: RecoveryRequest,
    pub approvals: Vec<SignerApproval>,
}

/// Why a signer cancelled. Pseudonymous; never contains owner identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CancelReason {
    OwnerDenied,
    SuspectedCompromise,
    IdentityCheckFailed,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelRequest {
    pub protocol_version: u16,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub request_id: RequestId,
    pub reason_code: CancelReason,
    pub nonce: Nonce,
    pub signer_index: SignerIndex,
    pub verifying_key: Blob,
    pub signer_membership_proof: MerkleProof,
    pub signer_signature: Blob,
}

/// Threshold-valid set of cancellation votes. Permanently kills a request for
/// every honest node that observes it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CancelCertificate {
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub request_id: RequestId,
    pub votes: Vec<CancelRequest>,
}

/// A fresh, post-delay approval for the same immutable request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseVote {
    pub protocol_version: u16,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub request_id: RequestId,
    pub recovery_recipient_key: Blob,
    pub nonce: Nonce,
    pub signer_index: SignerIndex,
    pub verifying_key: Blob,
    pub signer_membership_proof: MerkleProof,
    pub signer_signature: Blob,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseCertificate {
    pub request: RecoveryRequest,
    pub votes: Vec<ReleaseVote>,
}

/// What a guardian returns after its delay elapsed and a valid release
/// certificate arrived.
///
/// The whole object is additionally sealed to the exact recovery recipient with
/// the hybrid KEM + AEAD stack. KEM + AEAD is encryption, not a signature, so
/// `guardian_signature` is a separate Ed25519 signature over the canonical
/// contribution transcript.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianContribution {
    pub protocol_version: u16,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub request_id: RequestId,
    pub guardian_index: GuardianIndex,
    pub recovery_recipient_key: Blob,
    pub ciphertext_fragment: Blob,
    pub encrypted_dek_share: SealedBox,
    pub merkle_path_proof: MerkleProof,
    pub guardian_signature: Blob,
}

/// Guardian-local record of an accepted `BeginRecoveryCertificate`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRecovery {
    pub request_id: RequestId,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    /// Exact recipient key the guardian will ever release to for this request.
    pub recipient: Blob,
    pub started_at_monotonic: Millis,
    pub not_before: Millis,
    pub expiry: Millis,
    pub state: SlotRecoveryState,
}

/// Guardian-side lifecycle of one request against one slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotRecoveryState {
    DelayPending,
    Releasable,
    Released,
    Cancelled,
    Expired,
}

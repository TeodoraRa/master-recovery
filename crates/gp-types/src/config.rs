//! Configuration-level protocol objects: the Config Capsule, the Recovery
//! Descriptor, the Recovery Card and the guardian-side records.

use serde::{Deserialize, Serialize};

use crate::ids::*;

/// Protocol version implemented by this prototype.
pub const PROTOCOL_VERSION: u16 = 1;

/// Production floor for the recovery delay: 24 hours.
///
/// The simulator compresses this for visualization, but a configuration that
/// claims to be a production configuration must not go below it.
pub const PRODUCTION_MIN_RECOVERY_DELAY_MS: Millis = 24 * 60 * 60 * 1000;

/// Thresholds and counts for one configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Thresholds {
    /// m — number of authorization signers.
    pub signer_count: u16,
    /// s — signer approvals required to reconstruct A and to release.
    pub signer_threshold: u16,
    /// signed cancellation votes required to permanently kill a request.
    pub cancellation_threshold: u16,
    /// n — number of storage guardians.
    pub guardian_count: u16,
    /// k — guardian contributions required to reconstruct DEK and the ciphertext.
    pub guardian_threshold: u16,
}

impl Thresholds {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.signer_threshold == 0 || self.signer_threshold > self.signer_count {
            return Err("signer_threshold must be in 1..=signer_count");
        }
        if self.cancellation_threshold == 0 || self.cancellation_threshold > self.signer_count {
            return Err("cancellation_threshold must be in 1..=signer_count");
        }
        if self.guardian_threshold == 0 || self.guardian_threshold > self.guardian_count {
            return Err("guardian_threshold must be in 1..=guardian_count");
        }
        if self.signer_count > 255 || self.guardian_count > 255 {
            return Err("this prototype supports at most 255 signers and 255 guardians");
        }
        Ok(())
    }
}

/// Replay-protection parameters carried in the Config Capsule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayParams {
    /// Maximum accepted lifetime of a recovery request, in milliseconds.
    pub max_request_lifetime_ms: Millis,
    /// Minimum spacing between accepted recovery requests for one config, used
    /// to rate-limit spam against signer mailboxes (see the Recovery Card note).
    pub min_request_spacing_ms: Millis,
}

impl Default for ReplayParams {
    fn default() -> Self {
        Self {
            max_request_lifetime_ms: 7 * 24 * 60 * 60 * 1000,
            min_request_spacing_ms: 60 * 1000,
        }
    }
}

/// The retrievable, pseudonymous bootstrap object for a configuration.
///
/// Contains no A, no DEK, no plaintext secret and no plaintext guardian roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigCapsule {
    pub protocol_version: u16,
    pub crypto_suite: String,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,

    pub thresholds: Thresholds,
    pub minimum_recovery_delay_ms: Millis,

    /// Merkle root over signer enrollment leaves. Lets a signer prove membership
    /// without any global signer list being published.
    pub signer_set_commitment: Digest32,
    /// Merkle root over guardian material leaves (`F_i`, `E_i`).
    pub guardian_material_commitment: Digest32,

    /// `RecoveryDescriptor` sealed under a key derived from A.
    pub encrypted_recovery_descriptor: SealedBox,

    pub replay_protection: ReplayParams,
}

/// An XChaCha20-Poly1305 sealed box: 24-byte nonce plus ciphertext.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedBox {
    pub nonce: Blob,
    pub ciphertext: Blob,
}

/// A payload sealed to a one-time recovery recipient: hybrid KEM ciphertext plus
/// an AEAD sealed box under the KEM-derived key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KemSealedBox {
    pub kem_ciphertext: Blob,
    pub nonce: Blob,
    pub ciphertext: Blob,
}

/// Private recovery-routing material. Lives only inside
/// `ConfigCapsule::encrypted_recovery_descriptor`, sealed under a key derived
/// from A, so the guardian roster is never public.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryDescriptor {
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub guardians: Vec<GuardianRoutingEntry>,
    pub guardian_material_commitment: Digest32,
    pub erasure: ErasureParams,
    /// Length of the AEAD ciphertext `C` before erasure coding, needed to strip
    /// shard padding after reconstruction.
    pub ciphertext_len: u64,
}

/// One guardian's private routing entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianRoutingEntry {
    pub guardian_index: GuardianIndex,
    pub slot_id: SlotId,
    pub mailbox: MailboxHandle,
    /// Ed25519 verifying key used to check released contributions.
    pub verifying_key: Blob,
}

/// Reed-Solomon parameters over the encrypted payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErasureParams {
    /// k — data shards required for reconstruction.
    pub data_shards: u16,
    /// n — total shards, one per guardian.
    pub total_shards: u16,
    pub shard_len: u32,
}

/// The printable / scannable recovery locator.
///
/// Non-confidential but privacy-sensitive: it contains no key material and no
/// guardian roster, but it does reveal pseudonymous recovery-locator metadata
/// and can be used to spam signer mailboxes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCard {
    pub config_id: ConfigId,
    /// Locator understood by the config store.
    pub capsule_locator: String,
    pub signer_mailboxes: Vec<MailboxHandle>,
    pub signer_set_commitment: Digest32,
}

/// Pseudonymous policy data a guardian needs in order to validate a recovery.
///
/// Deliberately excludes any owner identity and any guardian roster.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyRecord {
    pub protocol_version: u16,
    pub config_id: ConfigId,
    pub config_version: ConfigVersion,
    pub guardian_index: GuardianIndex,
    pub thresholds: Thresholds,
    pub minimum_recovery_delay_ms: Millis,
    pub signer_set_commitment: Digest32,
    pub guardian_material_commitment: Digest32,
    pub replay_protection: ReplayParams,
}

/// Merkle inclusion proof.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleProof {
    pub index: u32,
    pub leaf_count: u32,
    /// Sibling digests bottom-up; `right = true` means the sibling is on the right.
    pub siblings: Vec<(Digest32, bool)>,
}

/// Everything one guardian stores for one slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianRecord {
    pub slot_id: SlotId,
    /// `F_i` — one Reed-Solomon shard of the AEAD ciphertext.
    pub ciphertext_fragment: Blob,
    /// `E_i` — the guardian's Shamir DEK share, sealed under a key derived from A.
    pub encrypted_dek_share: SealedBox,
    pub integrity_proof: MerkleProof,
    pub policy: PolicyRecord,
}

/// Everything one signer is handed at setup: its Shamir share of A, its proof of
/// membership in the committed signer set, and the (public) Config Capsule.
///
/// Note what is *not* here: no DEK material, no guardian roster. The capsule's
/// descriptor is sealed under A, which one signer alone cannot reconstruct.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerEnrollment {
    pub signer_index: SignerIndex,
    pub a_share: Blob,
    pub membership_proof: MerkleProof,
    pub capsule: ConfigCapsule,
}

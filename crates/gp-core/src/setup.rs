//! Owner-side setup.
//!
//! A single deterministic function: given the secret, the enrolled signer and
//! guardian public material, and an injected RNG, it produces everything the
//! rest of the protocol needs. No clock, no filesystem, no sockets, no OS RNG.
//!
//! ```text
//! secret --AEAD(DEK)--> C --Reed-Solomon(k,n)--> F_1..F_n --> guardians
//! DEK    --Shamir(k,n)--> D_1..D_n --AEAD(K_i = HKDF(A,..,i))--> E_i --> guardians
//! A      --Shamir(s,m)--> A_1..A_m --> signers
//! ```

use gp_crypto::{merkle_proof, merkle_root, Aead, DetRng};
use gp_types::*;
use zeroize::Zeroizing;

use crate::{convert, CoreError};

/// What the owner enrolls before setup runs.
#[derive(Clone, Debug)]
pub struct Enrollment {
    /// Ed25519 verifying keys the signers generated themselves.
    pub signer_verifying_keys: Vec<Vec<u8>>,
    /// Opaque mailbox handles for the signers, used by the Recovery Card.
    pub signer_mailboxes: Vec<MailboxHandle>,
    /// Ed25519 verifying keys the guardians generated themselves.
    pub guardian_verifying_keys: Vec<Vec<u8>>,
    /// Opaque mailbox handles for the guardians. These go into the Recovery
    /// Descriptor only, never into the Recovery Card and never anywhere public.
    pub guardian_mailboxes: Vec<MailboxHandle>,
}

#[derive(Clone, Debug)]
pub struct SetupParams {
    pub thresholds: Thresholds,
    pub minimum_recovery_delay_ms: Millis,
    pub replay_protection: ReplayParams,
    /// Set for a real deployment. Enforces the 24-hour floor; the simulator
    /// leaves it off so the delay can be compressed for the demo.
    pub production: bool,
}

/// Everything one signer is handed at setup. Defined in `gp-types` because it
/// also travels on the wire during enrollment.
pub type SignerPackage = SignerEnrollment;

/// Result of setup.
pub struct SetupOutput {
    pub capsule: ConfigCapsule,
    pub card: RecoveryCard,
    pub signer_packages: Vec<SignerPackage>,
    pub guardian_records: Vec<GuardianRecord>,
    /// Returned for owner-side visualization and rotation. It is *not* published;
    /// the published copy lives sealed inside the capsule.
    pub descriptor: RecoveryDescriptor,
    /// Returned so the demo can show that these exist only on the owner device.
    /// Both are zeroized when this value is dropped.
    pub authorization_key: Zeroizing<[u8; 32]>,
    pub data_encryption_key: Zeroizing<[u8; 32]>,
}

pub fn setup(
    secret: &[u8],
    params: &SetupParams,
    enrollment: &Enrollment,
    rng: &mut DetRng,
) -> Result<SetupOutput, CoreError> {
    params
        .thresholds
        .validate()
        .map_err(|e| CoreError::BadParameters(e.to_string()))?;
    let t = params.thresholds;

    if params.production && params.minimum_recovery_delay_ms < PRODUCTION_MIN_RECOVERY_DELAY_MS {
        return Err(CoreError::BadParameters(
            "a production configuration must enforce a recovery delay of at least 24 hours".into(),
        ));
    }
    if enrollment.signer_verifying_keys.len() != t.signer_count as usize
        || enrollment.signer_mailboxes.len() != t.signer_count as usize
    {
        return Err(CoreError::BadParameters(
            "signer enrollment does not match signer_count".into(),
        ));
    }
    if enrollment.guardian_verifying_keys.len() != t.guardian_count as usize
        || enrollment.guardian_mailboxes.len() != t.guardian_count as usize
    {
        return Err(CoreError::BadParameters(
            "guardian enrollment does not match guardian_count".into(),
        ));
    }
    if secret.is_empty() {
        return Err(CoreError::BadParameters("secret is empty".into()));
    }

    let config_id = ConfigId(rng.array());
    let config_version: ConfigVersion = 1;
    let a: Zeroizing<[u8; 32]> = Zeroizing::new(rng.array());
    let dek: Zeroizing<[u8; 32]> = Zeroizing::new(rng.array());

    // --- A -> Shamir(s-of-m) -> signers -------------------------------------
    let a_shares = gp_crypto::shamir_split(a.as_ref(), t.signer_threshold, t.signer_count, rng)?;

    // --- secret -> AEAD(DEK) -> C -------------------------------------------
    let payload_aad = gp_wire::payload_aad(&config_id, config_version);
    let c = Aead::seal(&dek, secret, &payload_aad, rng);
    let c_bytes = convert::sealed_to_bytes(&c);

    // --- C -> Reed-Solomon(k-of-n) -> F_i -----------------------------------
    let fragments = gp_crypto::rs_encode(&c_bytes, t.guardian_threshold, t.guardian_count)?;
    let shard_len = fragments[0].len() as u32;

    // --- DEK -> Shamir(k-of-n) -> D_i, each wrapped under an A-derived key ---
    let d_shares =
        gp_crypto::shamir_split(dek.as_ref(), t.guardian_threshold, t.guardian_count, rng)?;

    let mut encrypted_dek_shares = Vec::with_capacity(t.guardian_count as usize);
    for i in 0..t.guardian_count {
        let ctx = gp_wire::guardian_share_kdf_context(&config_id, config_version, i);
        let ctx_refs: Vec<&[u8]> = ctx.iter().map(|v| v.as_slice()).collect();
        let k_i = gp_crypto::derive_key(a.as_ref(), gp_wire::DOM_GUARDIAN_DEK_SHARE, &ctx_refs);
        let aad = gp_wire::guardian_share_aad(&config_id, config_version, i);
        let sealed = Aead::seal(&k_i, d_shares[i as usize].as_slice(), &aad, rng);
        encrypted_dek_shares.push(convert::aead_to_sealed_box(&sealed));
    }

    // --- commit guardian material -------------------------------------------
    let guardian_leaves: Vec<[u8; 32]> = (0..t.guardian_count)
        .map(|i| {
            gp_wire::guardian_leaf(
                &config_id,
                config_version,
                i,
                &fragments[i as usize],
                &encrypted_dek_shares[i as usize],
            )
        })
        .collect();
    let guardian_material_commitment = Digest32(merkle_root(&guardian_leaves));

    // --- commit signer enrollment -------------------------------------------
    let signer_leaves: Vec<[u8; 32]> = (0..t.signer_count)
        .map(|i| {
            gp_wire::signer_leaf(
                &config_id,
                config_version,
                i,
                &enrollment.signer_verifying_keys[i as usize],
            )
        })
        .collect();
    let signer_set_commitment = Digest32(merkle_root(&signer_leaves));

    // --- Recovery Descriptor, sealed under a key derived from A -------------
    let mut slot_ids = Vec::with_capacity(t.guardian_count as usize);
    for _ in 0..t.guardian_count {
        slot_ids.push(SlotId(rng.array()));
    }
    let descriptor = RecoveryDescriptor {
        config_id,
        config_version,
        guardians: (0..t.guardian_count)
            .map(|i| GuardianRoutingEntry {
                guardian_index: i,
                slot_id: slot_ids[i as usize],
                mailbox: enrollment.guardian_mailboxes[i as usize],
                verifying_key: Blob(enrollment.guardian_verifying_keys[i as usize].clone()),
            })
            .collect(),
        guardian_material_commitment,
        erasure: ErasureParams {
            data_shards: t.guardian_threshold,
            total_shards: t.guardian_count,
            shard_len,
        },
        ciphertext_len: c_bytes.len() as u64,
    };

    let desc_ctx = gp_wire::descriptor_kdf_context(&config_id, config_version);
    let desc_refs: Vec<&[u8]> = desc_ctx.iter().map(|v| v.as_slice()).collect();
    let k_desc = gp_crypto::derive_key(a.as_ref(), gp_wire::DOM_RECOVERY_DESCRIPTOR, &desc_refs);
    let desc_bytes = serde_json::to_vec(&descriptor)
        .map_err(|e| CoreError::Encoding(e.to_string()))?;
    let sealed_desc = Aead::seal(
        &k_desc,
        &desc_bytes,
        &gp_wire::descriptor_aad(&config_id, config_version),
        rng,
    );

    let capsule = ConfigCapsule {
        protocol_version: PROTOCOL_VERSION,
        crypto_suite: gp_crypto::CRYPTO_SUITE.to_string(),
        config_id,
        config_version,
        thresholds: t,
        minimum_recovery_delay_ms: params.minimum_recovery_delay_ms,
        signer_set_commitment,
        guardian_material_commitment,
        encrypted_recovery_descriptor: convert::aead_to_sealed_box(&sealed_desc),
        replay_protection: params.replay_protection,
    };

    // --- per-actor packages --------------------------------------------------
    let signer_packages = (0..t.signer_count)
        .map(|i| SignerPackage {
            signer_index: i,
            a_share: Blob(a_shares[i as usize].as_slice().to_vec()),
            membership_proof: convert::to_proof(
                i as u32,
                t.signer_count as u32,
                merkle_proof(&signer_leaves, i as usize).expect("index in range"),
            ),
            capsule: capsule.clone(),
        })
        .collect();

    let guardian_records = (0..t.guardian_count)
        .map(|i| GuardianRecord {
            slot_id: slot_ids[i as usize],
            ciphertext_fragment: Blob(fragments[i as usize].clone()),
            encrypted_dek_share: encrypted_dek_shares[i as usize].clone(),
            integrity_proof: convert::to_proof(
                i as u32,
                t.guardian_count as u32,
                merkle_proof(&guardian_leaves, i as usize).expect("index in range"),
            ),
            policy: PolicyRecord {
                protocol_version: PROTOCOL_VERSION,
                config_id,
                config_version,
                guardian_index: i,
                thresholds: t,
                minimum_recovery_delay_ms: params.minimum_recovery_delay_ms,
                signer_set_commitment,
                guardian_material_commitment,
                replay_protection: params.replay_protection,
            },
        })
        .collect();

    let card = RecoveryCard {
        config_id,
        capsule_locator: format!("gp-capsule:{config_id}"),
        signer_mailboxes: enrollment.signer_mailboxes.clone(),
        signer_set_commitment,
    };

    Ok(SetupOutput {
        capsule,
        card,
        signer_packages,
        guardian_records,
        descriptor,
        authorization_key: a,
        data_encryption_key: dek,
    })
}

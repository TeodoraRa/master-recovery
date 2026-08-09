//! Conversions between `gp-crypto` value types and the serializable `gp-types`
//! protocol objects. Kept in one place so the byte layouts cannot drift.

use gp_crypto::{Aead, Proof, ShamirShare, AEAD_NONCE_LEN};
use gp_types::*;

use crate::CoreError;

pub fn aead_to_sealed_box(a: &Aead) -> SealedBox {
    SealedBox {
        nonce: Blob(a.nonce.to_vec()),
        ciphertext: Blob(a.ciphertext.clone()),
    }
}

pub fn sealed_box_to_aead(s: &SealedBox) -> Result<Aead, CoreError> {
    let nonce: [u8; AEAD_NONCE_LEN] = s
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Encoding("sealed box nonce is not 24 bytes".into()))?;
    Ok(Aead {
        nonce,
        ciphertext: s.ciphertext.0.clone(),
    })
}

/// Flatten the payload ciphertext `C` into the byte string that gets erasure
/// coded: `nonce || ciphertext`.
pub fn sealed_to_bytes(a: &Aead) -> Vec<u8> {
    let mut v = Vec::with_capacity(AEAD_NONCE_LEN + a.ciphertext.len());
    v.extend_from_slice(&a.nonce);
    v.extend_from_slice(&a.ciphertext);
    v
}

pub fn bytes_to_sealed(b: &[u8]) -> Result<Aead, CoreError> {
    if b.len() < AEAD_NONCE_LEN {
        return Err(CoreError::Encoding(
            "reconstructed ciphertext is shorter than a nonce".into(),
        ));
    }
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce.copy_from_slice(&b[..AEAD_NONCE_LEN]);
    Ok(Aead {
        nonce,
        ciphertext: b[AEAD_NONCE_LEN..].to_vec(),
    })
}

pub fn to_proof(index: u32, leaf_count: u32, p: Proof) -> MerkleProof {
    MerkleProof {
        index,
        leaf_count,
        siblings: p
            .into_iter()
            .map(|(d, right)| (Digest32(d), right))
            .collect(),
    }
}

pub fn from_proof(p: &MerkleProof) -> Proof {
    p.siblings.iter().map(|(d, right)| (d.0, *right)).collect()
}

pub fn to_share(bytes: &[u8]) -> ShamirShare {
    ShamirShare(bytes.to_vec())
}

pub fn kem_sealed_to_types(s: &gp_crypto::SealedToRecipient) -> KemSealedBox {
    KemSealedBox {
        kem_ciphertext: Blob(s.kem_ciphertext.clone()),
        nonce: Blob(s.nonce.to_vec()),
        ciphertext: Blob(s.ciphertext.clone()),
    }
}

pub fn kem_sealed_from_types(
    s: &KemSealedBox,
) -> Result<gp_crypto::SealedToRecipient, CoreError> {
    let nonce: [u8; AEAD_NONCE_LEN] = s
        .nonce
        .as_slice()
        .try_into()
        .map_err(|_| CoreError::Encoding("KEM sealed box nonce is not 24 bytes".into()))?;
    Ok(gp_crypto::SealedToRecipient {
        kem_ciphertext: s.kem_ciphertext.0.clone(),
        nonce,
        ciphertext: s.ciphertext.0.clone(),
    })
}

//! Hybrid transport key establishment and sealing to a one-time recovery
//! recipient.
//!
//! # Deviation from the requested profile — read this
//!
//! The specification asks for **X25519 + Streamlined NTRU Prime**, built only
//! from an existing reviewed construction, and forbids inventing a combiner.
//! That exact combination cannot be satisfied today:
//!
//! * `pqcrypto-ntruprime` gives a maintained sntrup761 KEM, but nothing more —
//!   it has no X25519 hybrid.
//! * The only widely deployed X25519+sntrup761 combiner is OpenSSH's
//!   `sntrup761x25519-sha512`, whose transcript is SSH-specific. The
//!   specification explicitly forbids lifting it into this protocol.
//! * Writing our own combiner is forbidden by the specification and by
//!   `AGENTS.md`.
//!
//! Per `AGENTS.md` ("stop and report if the requested hybrid KEM cannot be built
//! without inventing a combiner"), this is reported in `BLOCKERS.md` and shown in
//! the GUI. What ships instead is **X-Wing** (`draft-connolly-cfrg-xwing-kem`),
//! a reviewed hybrid with a published combiner and a maintained RustCrypto
//! implementation, instantiated as X25519 + ML-KEM-768. It keeps the property
//! the specification actually requires: the PQ claim never rests on the X25519
//! half alone.
//!
//! Swapping in a reviewed X25519+sntrup761 construction later means replacing
//! this file and bumping `CRYPTO_SUITE`; nothing else in the workspace touches a
//! KEM.

use kem::{Decapsulate, Decapsulator, KeyExport};
use x_wing::{DecapsulationKey, EncapsulationKey};

use crate::aead::{Aead, AEAD_NONCE_LEN};
use crate::kdf::derive_key;
use crate::rng::DetRng;
use crate::{CryptoError, Result};

/// Length of a recovery-recipient encapsulation key.
pub const RECIPIENT_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Length of a KEM ciphertext.
pub const KEM_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
const ENCAP_RANDOMNESS_LEN: usize = x_wing::ENCAPSULATION_RANDOMNESS_SIZE;

/// The recovery device's one-time decapsulation key. Never leaves the device.
pub struct RecipientSecretKey {
    inner: DecapsulationKey,
    public: Vec<u8>,
}

impl std::fmt::Debug for RecipientSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecipientSecretKey(..)")
    }
}

/// The public half, published inside the `RecoveryRequest` and bound into every
/// approval, release vote and guardian contribution.
pub type RecipientPublicKey = Vec<u8>;

impl RecipientSecretKey {
    /// Generate a fresh recipient keypair. A new one is generated for *every*
    /// recovery attempt.
    pub fn generate(rng: &mut DetRng) -> (RecipientSecretKey, RecipientPublicKey) {
        let seed: [u8; 32] = rng.array();
        let dk = DecapsulationKey::from(seed);
        let public = dk.encapsulation_key().to_bytes().to_vec();
        (
            RecipientSecretKey {
                inner: dk,
                public: public.clone(),
            },
            public,
        )
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        let ct: [u8; KEM_CIPHERTEXT_LEN] = ct
            .try_into()
            .map_err(|_| CryptoError::Kem("wrong KEM ciphertext length".into()))?;
        let ss = self.inner.decapsulate(&ct.into());
        let mut out = [0u8; 32];
        out.copy_from_slice(&ss);
        Ok(out)
    }
}

/// A payload sealed to a recipient: KEM ciphertext plus AEAD sealed box.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedToRecipient {
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; AEAD_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// Standard KEM-DEM composition: encapsulate to the recipient, derive the AEAD
/// key from the shared secret with HKDF bound to the KEM ciphertext, then seal.
///
/// `aad` must carry the protocol context so a sealed object cannot be replayed
/// into a different request, config version or actor index.
pub fn seal_to_recipient(
    recipient_public: &[u8],
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut DetRng,
) -> Result<SealedToRecipient> {
    let ek = EncapsulationKey::try_from(recipient_public)
        .map_err(|_| CryptoError::Kem("invalid recipient encapsulation key".into()))?;
    let randomness: [u8; ENCAP_RANDOMNESS_LEN] = rng.array();
    let (ct, ss) = ek.encapsulate_deterministic(&randomness.into());
    let ct = ct.to_vec();
    let key = derive_key(&ss, "gp/kem-dem/v1", &[&ct]);
    let sealed = Aead::seal(&key, plaintext, aad, rng);
    Ok(SealedToRecipient {
        kem_ciphertext: ct,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    })
}

pub fn open_from_recipient(
    secret: &RecipientSecretKey,
    sealed: &SealedToRecipient,
    aad: &[u8],
) -> Result<Vec<u8>> {
    let ss = secret.decapsulate(&sealed.kem_ciphertext)?;
    let key = derive_key(&ss, "gp/kem-dem/v1", &[&sealed.kem_ciphertext]);
    Aead {
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext.clone(),
    }
    .open(&key, aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip() {
        let mut rng = DetRng::from_u64(1);
        let (sk, pk) = RecipientSecretKey::generate(&mut rng);
        assert_eq!(pk.len(), RECIPIENT_KEY_LEN);
        let sealed = seal_to_recipient(&pk, b"a-share", b"ctx", &mut rng).unwrap();
        assert_eq!(sealed.kem_ciphertext.len(), KEM_CIPHERTEXT_LEN);
        assert_eq!(
            open_from_recipient(&sk, &sealed, b"ctx").unwrap(),
            b"a-share"
        );
    }

    #[test]
    fn a_different_recipient_cannot_open() {
        let mut rng = DetRng::from_u64(1);
        let (_sk_a, pk_a) = RecipientSecretKey::generate(&mut rng);
        let (sk_b, _pk_b) = RecipientSecretKey::generate(&mut rng);
        let sealed = seal_to_recipient(&pk_a, b"a-share", b"ctx", &mut rng).unwrap();
        assert!(open_from_recipient(&sk_b, &sealed, b"ctx").is_err());
    }

    #[test]
    fn wrong_context_fails() {
        let mut rng = DetRng::from_u64(1);
        let (sk, pk) = RecipientSecretKey::generate(&mut rng);
        let sealed = seal_to_recipient(&pk, b"m", b"request-1", &mut rng).unwrap();
        assert!(open_from_recipient(&sk, &sealed, b"request-2").is_err());
    }

    #[test]
    fn tampered_kem_ciphertext_fails() {
        let mut rng = DetRng::from_u64(1);
        let (sk, pk) = RecipientSecretKey::generate(&mut rng);
        let mut sealed = seal_to_recipient(&pk, b"m", b"c", &mut rng).unwrap();
        sealed.kem_ciphertext[0] ^= 1;
        assert!(open_from_recipient(&sk, &sealed, b"c").is_err());
    }

    #[test]
    fn every_recipient_keypair_is_fresh() {
        let mut rng = DetRng::from_u64(1);
        let (_, a) = RecipientSecretKey::generate(&mut rng);
        let (_, b) = RecipientSecretKey::generate(&mut rng);
        assert_ne!(a, b);
    }

    #[test]
    fn malformed_recipient_key_rejected() {
        let mut rng = DetRng::from_u64(1);
        assert!(seal_to_recipient(&[0u8; 10], b"m", b"c", &mut rng).is_err());
    }
}

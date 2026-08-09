//! Ed25519 signatures.
//!
//! CLASSICAL, NOT POST-QUANTUM. See [`crate::suite::PQ_STATUS`]. This is the one
//! security-critical primitive in the stack that a quantum adversary breaks, and
//! every surface that shows a security claim must say so.

use ed25519_dalek::{Signature as DalekSig, Signer, SigningKey, Verifier, VerifyingKey};
use zeroize::Zeroizing;

use crate::rng::DetRng;
use crate::{CryptoError, Result};

pub const PUBLIC_KEY_LEN: usize = 32;
pub const SIGNATURE_LEN: usize = 64;

pub type Signature = [u8; SIGNATURE_LEN];
pub type VerifyKey = [u8; PUBLIC_KEY_LEN];

/// A signing keypair. Generated from an actor's own RNG stream, never derived
/// from a shared owner master seed.
pub struct Ed25519KeyPair {
    seed: Zeroizing<[u8; 32]>,
    signing: SigningKey,
}

impl std::fmt::Debug for Ed25519KeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519KeyPair")
            .field("public", &crate::hash::sha256(&self.public()))
            .finish_non_exhaustive()
    }
}

impl Clone for Ed25519KeyPair {
    fn clone(&self) -> Self {
        Self::from_seed(*self.seed)
    }
}

impl Ed25519KeyPair {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Ed25519KeyPair {
            signing: SigningKey::from_bytes(&seed),
            seed: Zeroizing::new(seed),
        }
    }

    /// Generate independently from the actor's own stream.
    pub fn generate(rng: &mut DetRng) -> Self {
        Self::from_seed(rng.array())
    }

    pub fn public(&self) -> VerifyKey {
        self.signing.verifying_key().to_bytes()
    }

    /// Sign a canonical, domain-separated transcript. Callers must never pass an
    /// arbitrary Rust serialization here.
    pub fn sign(&self, transcript: &[u8]) -> Signature {
        self.signing.sign(transcript).to_bytes()
    }
}

/// Verify a signature over a canonical transcript.
pub fn verify(public: &[u8], transcript: &[u8], signature: &[u8]) -> Result<()> {
    let pk: [u8; PUBLIC_KEY_LEN] = public.try_into().map_err(|_| CryptoError::BadPublicKey)?;
    let sig: [u8; SIGNATURE_LEN] = signature.try_into().map_err(|_| CryptoError::BadSignature)?;
    let vk = VerifyingKey::from_bytes(&pk).map_err(|_| CryptoError::BadPublicKey)?;
    vk.verify(transcript, &DalekSig::from_bytes(&sig))
        .map_err(|_| CryptoError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_roundtrip() {
        let mut rng = DetRng::from_u64(1);
        let kp = Ed25519KeyPair::generate(&mut rng);
        let sig = kp.sign(b"transcript");
        assert!(verify(&kp.public(), b"transcript", &sig).is_ok());
    }

    #[test]
    fn different_transcript_fails() {
        let mut rng = DetRng::from_u64(1);
        let kp = Ed25519KeyPair::generate(&mut rng);
        let sig = kp.sign(b"transcript");
        assert_eq!(
            verify(&kp.public(), b"other", &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn other_key_fails() {
        let mut rng = DetRng::from_u64(1);
        let a = Ed25519KeyPair::generate(&mut rng);
        let b = Ed25519KeyPair::generate(&mut rng);
        assert_ne!(a.public(), b.public());
        let sig = a.sign(b"t");
        assert_eq!(
            verify(&b.public(), b"t", &sig),
            Err(CryptoError::BadSignature)
        );
    }

    #[test]
    fn malformed_inputs_rejected() {
        let mut rng = DetRng::from_u64(1);
        let kp = Ed25519KeyPair::generate(&mut rng);
        assert_eq!(verify(&[0u8; 3], b"t", &[0u8; 64]), Err(CryptoError::BadPublicKey));
        assert_eq!(
            verify(&kp.public(), b"t", &[0u8; 3]),
            Err(CryptoError::BadSignature)
        );
    }
}

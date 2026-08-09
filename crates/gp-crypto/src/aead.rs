//! XChaCha20-Poly1305.
//!
//! XChaCha extends the *nonce* construction of ChaCha20-Poly1305 to 192 bits; it
//! is not an "extended-key ChaCha". The extended nonce is what lets us draw a
//! fresh random nonce per encryption without a counter, which is exactly what a
//! stateless protocol like this one needs.

use chacha20poly1305::aead::{Aead as _, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305};

use crate::rng::DetRng;
use crate::{CryptoError, Result};

pub const AEAD_KEY_LEN: usize = 32;
pub const AEAD_NONCE_LEN: usize = 24;
pub const AEAD_TAG_LEN: usize = 16;

/// A sealed box: the nonce it was encrypted under plus the AEAD ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Aead {
    pub nonce: [u8; AEAD_NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

impl Aead {
    /// Encrypt with a fresh nonce drawn from the injected RNG.
    ///
    /// `aad` must always carry the protocol context (config id, version, index,
    /// request id, ...) so a ciphertext cannot be replayed into another context.
    pub fn seal(key: &[u8; AEAD_KEY_LEN], plaintext: &[u8], aad: &[u8], rng: &mut DetRng) -> Aead {
        let nonce: [u8; AEAD_NONCE_LEN] = rng.array();
        Self::seal_with_nonce(key, &nonce, plaintext, aad)
    }

    pub fn seal_with_nonce(
        key: &[u8; AEAD_KEY_LEN],
        nonce: &[u8; AEAD_NONCE_LEN],
        plaintext: &[u8],
        aad: &[u8],
    ) -> Aead {
        let cipher = XChaCha20Poly1305::new(key.into());
        let ciphertext = cipher
            .encrypt(
                nonce.into(),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("XChaCha20-Poly1305 encryption does not fail for in-memory buffers");
        Aead {
            nonce: *nonce,
            ciphertext,
        }
    }

    /// Decrypt and authenticate. Any tampering of the ciphertext, the nonce or
    /// the associated data fails here.
    pub fn open(&self, key: &[u8; AEAD_KEY_LEN], aad: &[u8]) -> Result<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new(key.into());
        cipher
            .decrypt(
                (&self.nonce).into(),
                Payload {
                    msg: &self.ciphertext,
                    aad,
                },
            )
            .map_err(|_| CryptoError::AeadAuth)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> [u8; 32] {
        [42u8; 32]
    }

    #[test]
    fn roundtrip() {
        let mut rng = DetRng::from_u64(1);
        let s = Aead::seal(&key(), b"secret", b"ctx", &mut rng);
        assert_eq!(s.open(&key(), b"ctx").unwrap(), b"secret");
    }

    #[test]
    fn wrong_key_fails() {
        let mut rng = DetRng::from_u64(1);
        let s = Aead::seal(&key(), b"secret", b"ctx", &mut rng);
        assert_eq!(s.open(&[7u8; 32], b"ctx"), Err(CryptoError::AeadAuth));
    }

    #[test]
    fn wrong_aad_fails() {
        let mut rng = DetRng::from_u64(1);
        let s = Aead::seal(&key(), b"secret", b"ctx", &mut rng);
        assert_eq!(s.open(&key(), b"other"), Err(CryptoError::AeadAuth));
    }

    #[test]
    fn tampered_ciphertext_fails() {
        let mut rng = DetRng::from_u64(1);
        let mut s = Aead::seal(&key(), b"secret", b"ctx", &mut rng);
        s.ciphertext[0] ^= 1;
        assert_eq!(s.open(&key(), b"ctx"), Err(CryptoError::AeadAuth));
    }

    #[test]
    fn nonces_differ_per_encryption() {
        let mut rng = DetRng::from_u64(1);
        let a = Aead::seal(&key(), b"x", b"c", &mut rng);
        let b = Aead::seal(&key(), b"x", b"c", &mut rng);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }
}

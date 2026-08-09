//! Thin wrappers over maintained cryptographic libraries.
//!
//! Rules enforced by this crate:
//!
//! * No cryptographic primitive is implemented here. Shamir field arithmetic,
//!   Reed-Solomon maths, XChaCha20-Poly1305, Ed25519, X25519 and ML-KEM all come
//!   from external maintained crates.
//! * The Merkle helper is a composition of SHA-256 calls with explicit domain
//!   separation, not a new primitive.
//! * No randomness is read from the OS anywhere in the workspace. Every random
//!   value comes from an explicitly seeded [`DetRng`] so that any run is
//!   replayable.

pub mod aead;
pub mod erasure;
pub mod hash;
pub mod kdf;
pub mod kem;
pub mod merkle;
pub mod rng;
pub mod shamir;
pub mod sign;
pub mod suite;

pub use aead::{Aead, AEAD_KEY_LEN, AEAD_NONCE_LEN, AEAD_TAG_LEN};
pub use erasure::{rs_encode, rs_reconstruct};
pub use hash::{sha256, LengthPrefixed};
pub use kdf::derive_key;
pub use kem::{
    open_from_recipient, seal_to_recipient, RecipientPublicKey, RecipientSecretKey,
    SealedToRecipient, KEM_CIPHERTEXT_LEN, RECIPIENT_KEY_LEN,
};
pub use merkle::{merkle_proof, merkle_root, merkle_verify, Proof};
pub use rng::DetRng;
pub use shamir::{shamir_combine, shamir_split, ShamirShare};
pub use sign::{Ed25519KeyPair, Signature, VerifyKey};
pub use suite::{CRYPTO_SUITE, PQ_STATUS};

use zeroize::Zeroizing;

/// A 256-bit symmetric secret that is zeroized on drop.
pub type SecretKey = Zeroizing<[u8; 32]>;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("AEAD authentication failed")]
    AeadAuth,
    #[error("bad key or nonce length")]
    BadLength,
    #[error("shamir error: {0}")]
    Shamir(String),
    #[error("erasure coding error: {0}")]
    Erasure(String),
    #[error("invalid signature")]
    BadSignature,
    #[error("invalid public key encoding")]
    BadPublicKey,
    #[error("KEM error: {0}")]
    Kem(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

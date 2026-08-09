//! Protocol data types.
//!
//! This crate contains types only. It performs no cryptography and no I/O.

pub mod config;
pub mod hex;
pub mod ids;
pub mod messages;
pub mod state;

pub use config::*;
pub use ids::*;
pub use messages::*;
pub use state::*;

/// Errors any protocol component can produce while validating a message.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProtocolError {
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),
    #[error("crypto suite mismatch: expected {expected}, got {got}")]
    SuiteMismatch { expected: String, got: String },
    #[error("wrong config id")]
    WrongConfigId,
    #[error("stale config version: local {local}, message {message}")]
    StaleConfigVersion { local: u64, message: u64 },
    #[error("request id mismatch")]
    WrongRequestId,
    #[error("request expired at {expiry}, now {now}")]
    Expired { expiry: u64, now: u64 },
    #[error("request lifetime exceeds the configured maximum")]
    LifetimeTooLong,
    #[error("recovery recipient does not match the approved recipient")]
    RecipientMismatch,
    #[error("nonce mismatch")]
    NonceMismatch,
    #[error("invalid signature from signer {0}")]
    BadSignerSignature(u16),
    #[error("invalid signature from guardian {0}")]
    BadGuardianSignature(u16),
    #[error("signer {0} is not a member of the committed signer set")]
    SignerNotMember(u16),
    #[error("guardian material does not match the committed Merkle root")]
    GuardianMaterialMismatch,
    #[error("duplicate contribution from index {0}")]
    Duplicate(u16),
    #[error("threshold not met: have {have}, need {need}")]
    ThresholdNotMet { have: u16, need: u16 },
    #[error("replayed or already-known request id")]
    Replay,
    #[error("request was cancelled and can never be released")]
    Cancelled,
    #[error("guardian delay has not elapsed: not_before {not_before}, now {now}")]
    DelayNotElapsed { not_before: u64, now: u64 },
    #[error("no begin certificate was accepted for this request")]
    NoBeginCertificate,
    #[error("guardian state is ambiguous; failing closed")]
    FailClosed,
    #[error("rate limited: requests for this config are spaced too closely")]
    RateLimited,
    #[error("malformed message: {0}")]
    Malformed(String),
    #[error("cryptographic operation failed: {0}")]
    Crypto(String),
}

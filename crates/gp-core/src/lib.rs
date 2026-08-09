//! Deterministic protocol state machines.
//!
//! This crate is the shared brain of the CLI, the real local processes and the
//! simulator: all three drive exactly the same transitions, so a behaviour seen
//! on stage is the behaviour that ships.
//!
//! Hard constraints, enforced by review and by the absence of the corresponding
//! dependencies:
//!
//! * no sockets, no filesystem, no environment reads,
//! * no system clock — monotonic time is passed in with every event,
//! * no OS randomness — a seeded [`gp_crypto::DetRng`] is injected at construction,
//! * every outward effect is returned as an `Action` for the host to execute.

pub mod client;
pub mod convert;
pub mod guardian;
pub mod setup;
pub mod signer;
pub mod verify;

pub use client::{ClientAction, ClientEvent, RecoveryClientCore};
pub use guardian::{GuardianAction, GuardianBehavior, GuardianCore, GuardianEvent};
pub use setup::{setup, Enrollment, SetupOutput, SetupParams, SignerPackage};
pub use signer::{SignerAction, SignerBehavior, SignerCore, SignerEvent};

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    #[error("bad parameters: {0}")]
    BadParameters(String),
    #[error("encoding error: {0}")]
    Encoding(String),
    #[error(transparent)]
    Crypto(#[from] gp_crypto::CryptoError),
    #[error(transparent)]
    Protocol(#[from] gp_types::ProtocolError),
}

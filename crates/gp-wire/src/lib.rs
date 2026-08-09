//! Canonical protocol encoding.
//!
//! Everything that is signed, hashed, committed to, or used as AEAD associated
//! data is built here, by hand, from explicit domain labels and length-prefixed
//! fields in a fixed order. No signature in this workspace is ever computed over
//! a `serde` output, because a serializer's field order and framing are not part
//! of the protocol and could change under us.
//!
//! `serde_json` *is* used, but only for things nobody signs: local storage, IPC
//! and the opaque bodies that transports carry.

pub mod frame;
pub mod transcript;

pub use frame::{decode_frame, encode_frame, FrameError, MAX_MESSAGE_LEN};
pub use transcript::*;

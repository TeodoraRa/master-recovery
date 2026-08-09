//! Transport: cells, mailboxes, routes and metadata modes.
//!
//! This crate owns *how* bytes move and what an observer can see while they do.
//! It owns no protocol state — it never inspects a `RecoveryRequest`, and the
//! only thing it can read off a cell is what a real relay could read.
//!
//! The honest boundary: the cell body is opaque here because in the simulator we
//! never hand it to a relay. A production deployment would need real per-hop
//! onion encryption; that is out of scope and is stated as such in `BLOCKERS.md`.

pub mod cell;
pub mod mailbox;
pub mod mode;
pub mod payload;

pub use cell::{Cell, SizeBucket, BUCKETS};
pub use mailbox::MailboxRegistry;
pub use mode::{MetadataConfig, MetadataMode};
pub use payload::{Payload, PayloadKind};

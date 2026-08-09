//! The outer packet.
//!
//! A cell carries only what the current hop needs: a rotating opaque mailbox id
//! and a size bucket. No config id, request id, signer id, guardian index or
//! recovery recipient ever appears out here — all of that stays inside the
//! end-to-end payload.
//!
//! Real cells and cover cells are constructed by the *same* function, so they
//! cannot differ in shape. That is what makes them indistinguishable to the
//! observer panel.

use gp_types::MailboxId;
use serde::{Deserialize, Serialize};

/// Size classes. A padded cell is always exactly one of these lengths.
pub const BUCKETS: [usize; 5] = [1024, 4096, 16384, 65536, 262144];

pub type SizeBucket = usize;

/// Smallest bucket that fits `len`, or the largest bucket if it overflows (an
/// oversized payload is split by the caller before it gets here).
pub fn bucket_for(len: usize) -> SizeBucket {
    *BUCKETS.iter().find(|b| **b >= len).unwrap_or(&BUCKETS[BUCKETS.len() - 1])
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cell {
    /// Where this hop forwards to. Rotated per epoch in BASIC and STRONG.
    pub next_mailbox: MailboxId,
    /// Epoch this cell belongs to. Zero when epochs are disabled.
    pub epoch: u64,
    /// The declared size class. Equals `body.len()` whenever padding is on.
    pub size_bucket: SizeBucket,
    /// Opaque to every relay and to the observer.
    pub body: Vec<u8>,
}

impl Cell {
    /// Build a cell. `pad` is set by the metadata mode, never by the caller's
    /// knowledge of whether this is real traffic.
    pub fn new(next_mailbox: MailboxId, epoch: u64, mut body: Vec<u8>, pad: bool) -> Cell {
        let size_bucket = if pad {
            let b = bucket_for(body.len());
            // Length-prefix before padding so the receiver can strip it again.
            let mut framed = Vec::with_capacity(b);
            framed.extend_from_slice(&(body.len() as u32).to_be_bytes());
            framed.append(&mut body);
            framed.resize(b, 0);
            body = framed;
            b
        } else {
            body.len()
        };
        Cell {
            next_mailbox,
            epoch,
            size_bucket,
            body,
        }
    }

    /// Recover the payload bytes, undoing padding if it was applied.
    pub fn payload_bytes(&self, padded: bool) -> Option<&[u8]> {
        if !padded {
            return Some(&self.body);
        }
        if self.body.len() < 4 {
            return None;
        }
        let len =
            u32::from_be_bytes([self.body[0], self.body[1], self.body[2], self.body[3]]) as usize;
        self.body.get(4..4 + len)
    }

    /// What the wire observer is allowed to measure.
    pub fn observed_len(&self) -> usize {
        self.body.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mb() -> MailboxId {
        MailboxId([7u8; 16])
    }

    #[test]
    fn padding_hides_exact_length() {
        let small = Cell::new(mb(), 1, vec![1u8; 10], true);
        let larger = Cell::new(mb(), 1, vec![2u8; 900], true);
        assert_eq!(small.observed_len(), larger.observed_len());
        assert_eq!(small.size_bucket, BUCKETS[0]);
    }

    #[test]
    fn padded_payload_roundtrips() {
        let body = vec![9u8; 300];
        let c = Cell::new(mb(), 0, body.clone(), true);
        assert_eq!(c.payload_bytes(true).unwrap(), &body[..]);
    }

    #[test]
    fn unpadded_payload_roundtrips() {
        let body = vec![9u8; 300];
        let c = Cell::new(mb(), 0, body.clone(), false);
        assert_eq!(c.payload_bytes(false).unwrap(), &body[..]);
        assert_eq!(c.observed_len(), 300);
    }

    #[test]
    fn real_and_cover_cells_are_shape_identical() {
        // Same constructor, same bucket, same field set: nothing distinguishes
        // them from outside.
        let real = Cell::new(mb(), 4, vec![1u8; 120], true);
        let cover = Cell::new(mb(), 4, vec![0u8; 64], true);
        assert_eq!(real.observed_len(), cover.observed_len());
        assert_eq!(real.size_bucket, cover.size_bucket);
        assert_eq!(real.epoch, cover.epoch);
    }

    #[test]
    fn buckets_are_monotonic() {
        assert_eq!(bucket_for(0), BUCKETS[0]);
        assert_eq!(bucket_for(BUCKETS[0]), BUCKETS[0]);
        assert_eq!(bucket_for(BUCKETS[0] + 1), BUCKETS[1]);
        assert_eq!(bucket_for(usize::MAX), BUCKETS[4]);
    }
}

//! Metadata-resistance modes.
//!
//! The three modes are deliberately unequal, and the GUI shows exactly what each
//! one does and does not buy.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MetadataMode {
    /// Direct encrypted delivery. Baseline for the demo only. No anonymity claim
    /// whatsoever: an observer sees who talks to whom, and when.
    Off,
    /// Multi-hop routing, randomized forwarding delay, opaque rotating mailbox
    /// ids, no public plaintext event log. Volume and timing still correlate.
    Basic,
    /// Basic plus fixed-size bucketed cells, epoch batching, continuous cover
    /// traffic in both directions, and identical real/dummy outer format.
    Strong,
}

impl MetadataMode {
    pub fn label(self) -> &'static str {
        match self {
            MetadataMode::Off => "OFF",
            MetadataMode::Basic => "BASIC",
            MetadataMode::Strong => "STRONG",
        }
    }

    /// What an observer can still learn. Shown verbatim in the observer panel —
    /// no mode claims "the observer learns nothing".
    pub fn remaining_leakage(self) -> &'static str {
        match self {
            MetadataMode::Off => {
                "Everything except content: exact sender, exact receiver, exact timing, exact \
                 sizes. A recovery is trivially identifiable. Baseline only."
            }
            MetadataMode::Basic => {
                "Per-hop links, packet counts, exact sizes and burst shape. An observer that sees \
                 every link can still correlate a request burst with the response burst by timing \
                 and volume. Mailbox ids are opaque, but anyone holding the Recovery Card can \
                 recompute the signer mailbox rotation."
            }
            MetadataMode::Strong => {
                "Size buckets (not exact sizes), total volume over time, and the number of cells \
                 per epoch. Endpoints still know their own role: a signer knows it was asked to \
                 approve something, and a guardian knows one of its opaque slots was touched. \
                 Threshold collusion, or an adversary controlling every hop, is out of scope."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataConfig {
    pub mode: MetadataMode,
    /// Number of mix hops between sender and receiver.
    pub hops: u8,
    /// Epoch length. Cells are batched and released per epoch in STRONG mode.
    pub epoch_ms: u64,
    /// Cover cells each participant emits per epoch in STRONG mode.
    pub cover_cells_per_epoch: u8,
    /// Maximum randomized extra delay applied per hop, in milliseconds.
    pub max_hop_jitter_ms: u64,
}

impl MetadataConfig {
    pub fn for_mode(mode: MetadataMode) -> Self {
        match mode {
            MetadataMode::Off => MetadataConfig {
                mode,
                hops: 0,
                epoch_ms: 0,
                cover_cells_per_epoch: 0,
                max_hop_jitter_ms: 0,
            },
            MetadataMode::Basic => MetadataConfig {
                mode,
                hops: 3,
                epoch_ms: 0,
                cover_cells_per_epoch: 0,
                max_hop_jitter_ms: 120,
            },
            MetadataMode::Strong => MetadataConfig {
                mode,
                hops: 3,
                epoch_ms: 200,
                cover_cells_per_epoch: 2,
                max_hop_jitter_ms: 120,
            },
        }
    }

    /// STRONG pads every cell into a size bucket so real and dummy cells are
    /// indistinguishable by length.
    pub fn pads_cells(&self) -> bool {
        self.mode == MetadataMode::Strong
    }

    /// STRONG batches cells into epochs and rotates mailbox ids per epoch.
    pub fn batches_epochs(&self) -> bool {
        self.mode == MetadataMode::Strong
    }

    pub fn emits_cover_traffic(&self) -> bool {
        self.mode == MetadataMode::Strong && self.cover_cells_per_epoch > 0
    }

    /// In OFF mode the mailbox handle is used directly, which is exactly the
    /// linkable identifier the other modes remove.
    pub fn rotates_mailboxes(&self) -> bool {
        self.mode != MetadataMode::Off
    }

    pub fn epoch_of(&self, now_ms: u64) -> u64 {
        now_ms.checked_div(self.epoch_ms).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_are_ordered_in_strength() {
        assert!(!MetadataConfig::for_mode(MetadataMode::Off).rotates_mailboxes());
        assert!(MetadataConfig::for_mode(MetadataMode::Basic).rotates_mailboxes());
        assert!(!MetadataConfig::for_mode(MetadataMode::Basic).emits_cover_traffic());
        assert!(MetadataConfig::for_mode(MetadataMode::Strong).emits_cover_traffic());
        assert!(MetadataConfig::for_mode(MetadataMode::Strong).pads_cells());
    }

    #[test]
    fn every_mode_states_its_remaining_leakage() {
        for m in [MetadataMode::Off, MetadataMode::Basic, MetadataMode::Strong] {
            let text = m.remaining_leakage();
            assert!(!text.is_empty());
            assert!(!text.to_lowercase().contains("learns nothing"));
        }
    }

    #[test]
    fn epochs_advance() {
        let c = MetadataConfig::for_mode(MetadataMode::Strong);
        assert_eq!(c.epoch_of(0), 0);
        assert_ne!(c.epoch_of(0), c.epoch_of(c.epoch_ms));
    }
}

//! Simulation parameters. Everything the GUI can turn is here, and every run is
//! fully determined by this struct — same struct, same trace, byte for byte.

use gp_core::{GuardianBehavior, SignerBehavior};
use gp_transport::{MetadataConfig, MetadataMode};
use gp_types::{Millis, Thresholds};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimConfig {
    /// The only source of randomness in the entire run.
    pub seed: u64,
    pub thresholds: Thresholds,

    /// The 24-hour minimum delay, compressed for the demo. The production floor
    /// is enforced separately by `SetupParams::production`.
    pub delay_ms: Millis,
    /// What the compressed delay stands for. Shown in the GUI so nobody thinks
    /// the real system waits three seconds.
    pub delay_represents_ms: Millis,

    pub metadata_mode: MetadataMode,
    pub mix_node_count: u8,
    pub cover_cells_per_epoch: u8,

    pub base_latency_ms: u64,
    pub latency_jitter_ms: u64,
    /// Percent chance a cell is dropped on a hop.
    pub loss_percent: u8,
    /// Percent chance a cell is duplicated on a hop.
    pub duplication_percent: u8,
    /// Percent chance a *mix node specifically* drops a cell it should forward.
    pub mix_drop_percent: u8,

    pub offline_signers: Vec<u16>,
    pub offline_guardians: Vec<u16>,
    /// Kept as a pair list rather than a map: a JSON object forces integer keys
    /// through strings, which does not survive a round trip back into Rust, and
    /// this struct crosses the IPC boundary in both directions.
    pub signer_behaviors: Vec<(u16, SignerBehavior)>,
    pub guardian_behaviors: Vec<(u16, GuardianBehavior)>,

    /// If set, these signers issue cancellation votes at this time.
    pub cancel_at_ms: Option<Millis>,
    pub cancelling_signers: Vec<u16>,

    pub secret: Vec<u8>,
    pub request_lifetime_ms: Millis,
    /// When the recovery client wakes up on its fresh device.
    pub recovery_starts_at_ms: Millis,
    /// How long to wait for a guardian before treating it as an erasure.
    pub guardian_timeout_ms: Millis,
    pub max_time_ms: Millis,
}

impl Default for SimConfig {
    fn default() -> Self {
        SimConfig {
            seed: 20260808,
            thresholds: Thresholds {
                signer_count: 3,
                signer_threshold: 2,
                cancellation_threshold: 2,
                guardian_count: 8,
                guardian_threshold: 5,
            },
            // 24 hours, compressed to 3 seconds on stage.
            delay_ms: 3_000,
            delay_represents_ms: 24 * 60 * 60 * 1000,
            metadata_mode: MetadataMode::Strong,
            mix_node_count: 4,
            cover_cells_per_epoch: 4,
            base_latency_ms: 40,
            latency_jitter_ms: 60,
            loss_percent: 0,
            duplication_percent: 0,
            mix_drop_percent: 0,
            offline_signers: Vec::new(),
            offline_guardians: Vec::new(),
            signer_behaviors: Vec::new(),
            guardian_behaviors: Vec::new(),
            cancel_at_ms: None,
            cancelling_signers: Vec::new(),
            secret: b"correct horse battery staple - master key backup".to_vec(),
            request_lifetime_ms: 25_000,
            recovery_starts_at_ms: 2_000,
            guardian_timeout_ms: 1_200,
            max_time_ms: 40_000,
        }
    }
}

impl SimConfig {
    /// The guardian timeout has to exceed a full round trip under the *active*
    /// metadata mode, otherwise STRONG mode's epoch batching would make every
    /// guardian look unresponsive. Scaled rather than hardcoded.
    pub fn effective_guardian_timeout_ms(&self) -> Millis {
        let m = self.metadata();
        let per_hop = self.base_latency_ms + self.latency_jitter_ms + m.epoch_ms;
        let round_trip = 2 * (m.hops as u64 + 1) * per_hop;
        self.guardian_timeout_ms.max(round_trip + per_hop)
    }

    pub fn metadata(&self) -> MetadataConfig {
        let mut c = MetadataConfig::for_mode(self.metadata_mode);
        c.cover_cells_per_epoch = if self.metadata_mode == MetadataMode::Strong {
            self.cover_cells_per_epoch
        } else {
            0
        };
        c.hops = c.hops.min(self.mix_node_count);
        c.max_hop_jitter_ms = self.latency_jitter_ms;
        c
    }

    /// Leg 3 of the demo: one guardian corrupts what it returns.
    pub fn with_corrupt_guardian(self, index: u16) -> Self {
        self.with_guardian_behavior(index, GuardianBehavior::CorruptFragment)
    }

    pub fn with_guardian_behavior(mut self, index: u16, behavior: GuardianBehavior) -> Self {
        self.guardian_behaviors.retain(|(i, _)| *i != index);
        self.guardian_behaviors.push((index, behavior));
        self
    }

    pub fn with_signer_behavior(mut self, index: u16, behavior: SignerBehavior) -> Self {
        self.signer_behaviors.retain(|(i, _)| *i != index);
        self.signer_behaviors.push((index, behavior));
        self
    }

    pub fn guardian_behavior(&self, index: u16) -> GuardianBehavior {
        self.guardian_behaviors
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, b)| *b)
            .unwrap_or_default()
    }

    pub fn signer_behavior(&self, index: u16) -> SignerBehavior {
        self.signer_behaviors
            .iter()
            .find(|(i, _)| *i == index)
            .map(|(_, b)| *b)
            .unwrap_or_default()
    }

    /// Leg 2 of the demo: the third signer is unavailable.
    pub fn with_offline_signer(mut self, index: u16) -> Self {
        self.offline_signers.push(index);
        self
    }

    pub fn with_offline_guardian(mut self, index: u16) -> Self {
        self.offline_guardians.push(index);
        self
    }

    /// Leg 4: a threshold cancellation lands before the delay expires.
    pub fn with_cancellation(mut self, at_ms: Millis, signers: Vec<u16>) -> Self {
        self.cancel_at_ms = Some(at_ms);
        self.cancelling_signers = signers;
        self
    }

    pub fn with_mode(mut self, mode: MetadataMode) -> Self {
        self.metadata_mode = mode;
        self
    }

    pub fn validate(&self) -> Result<(), String> {
        self.thresholds.validate().map_err(|e| e.to_string())?;
        if self.secret.is_empty() {
            return Err("secret is empty".into());
        }
        if self.loss_percent > 100 || self.duplication_percent > 100 || self.mix_drop_percent > 100 {
            return Err("percentages must be 0..=100".into());
        }
        if self.metadata_mode != MetadataMode::Off && self.mix_node_count == 0 {
            return Err("BASIC and STRONG modes need at least one mix node".into());
        }
        Ok(())
    }
}

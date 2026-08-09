//! Deterministic simulator.
//!
//! Virtual clocks, a virtual network, seeded randomness, Byzantine toggles,
//! metadata modes and cover traffic. The same `gp-core` state machines the real
//! processes use drive every actor here — the simulator adds a network and a
//! clock, not a second implementation.

pub mod config;
pub mod sim;
pub mod trace;

pub use config::SimConfig;
pub use sim::run;
pub use trace::{
    ActorView, KnowledgeRow, ObserverRecord, ObserverSummary, RunSummary, Trace, TraceEvent,
};

/// The four demo legs, as ready-made configurations.
pub mod scenarios {
    use super::SimConfig;
    use gp_transport::MetadataMode;

    /// Legs 1 and 2: setup, then recovery with one signer unavailable.
    pub fn happy_path(seed: u64) -> SimConfig {
        SimConfig {
            seed,
            ..SimConfig::default()
        }
        .with_offline_signer(2)
    }

    /// Leg 3: a guardian corrupts what it returns and another goes dark.
    /// Recovery still completes from replacement contributions.
    pub fn malicious_guardian(seed: u64) -> SimConfig {
        happy_path(seed)
            .with_corrupt_guardian(1)
            .with_offline_guardian(3)
    }

    /// Leg 4: a threshold cancellation lands during the delay.
    pub fn cancellation_race(seed: u64) -> SimConfig {
        let base = happy_path(seed);
        let cancel_at = base.recovery_starts_at_ms + base.delay_ms;
        base.with_cancellation(cancel_at, vec![0, 1])
    }

    /// Leg 5: the same seeded recovery in each metadata mode.
    pub fn metadata_comparison(seed: u64) -> Vec<SimConfig> {
        [MetadataMode::Off, MetadataMode::Basic, MetadataMode::Strong]
            .into_iter()
            .map(|m| happy_path(seed).with_mode(m))
            .collect()
    }
}

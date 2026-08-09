//! The recorded run.
//!
//! A `Trace` is everything the GUI needs and nothing the protocol actors were
//! allowed to see. It has two deliberately separate views:
//!
//! * `events` — the kernel's view, including which packets were real. Used for
//!   animation and for scoring the observer's difficulty.
//! * `observer` — only what a passive global observer can measure. The
//!   real/dummy bit is *not* in it, and no code path copies it in.

use std::collections::BTreeMap;

use gp_transport::PayloadKind;
use gp_types::{ActorId, ActorKind, Millis, RecoveryState};
use serde::{Deserialize, Serialize};

/// Node placement, so the GUI graph is readable the moment it opens.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActorView {
    pub id: ActorId,
    pub label: String,
    pub kind: ActorKind,
    pub x: f32,
    pub y: f32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum TraceEvent {
    /// One hop of one cell. `real` is kernel-only truth.
    Packet {
        t: Millis,
        packet_id: u64,
        from: ActorId,
        to: ActorId,
        kind: PayloadKind,
        real: bool,
        size_bucket: usize,
        epoch: u64,
        mailbox: String,
        dropped: bool,
    },
    /// A protocol state transition. These are the eight allowed states only.
    State {
        t: Millis,
        actor: ActorId,
        state: RecoveryState,
    },
    /// Guardian-slot lifecycle, shown on the guardian nodes.
    Slot {
        t: Millis,
        actor: ActorId,
        state: String,
        detail: String,
    },
    Log {
        t: Millis,
        actor: ActorId,
        text: String,
    },
    /// Cryptographic object visualization for the setup and reconstruction legs.
    Crypto {
        t: Millis,
        step: String,
        detail: String,
    },
    /// A contribution that failed verification and became an erasure.
    Rejected {
        t: Millis,
        actor: ActorId,
        guardian_index: u16,
        reason: String,
    },
    Recovered {
        t: Millis,
        matches_original: bool,
        preview: String,
    },
}

impl TraceEvent {
    pub fn time(&self) -> Millis {
        match self {
            TraceEvent::Packet { t, .. }
            | TraceEvent::State { t, .. }
            | TraceEvent::Slot { t, .. }
            | TraceEvent::Log { t, .. }
            | TraceEvent::Crypto { t, .. }
            | TraceEvent::Rejected { t, .. }
            | TraceEvent::Recovered { t, .. } => *t,
        }
    }
}

/// Exactly what a passive global observer measures on a link. There is no
/// `real` field here, and there never should be.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObserverRecord {
    pub t: Millis,
    pub from: String,
    pub to: String,
    pub size_bucket: usize,
    pub epoch: u64,
    /// The rotating opaque mailbox id, as seen on this link.
    pub mailbox: String,
}

/// The observer panel's honest scorecard.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ObserverSummary {
    pub mode: String,
    pub total_cells: usize,
    /// Kernel-only. Displayed next to the observer's view to show the gap, and
    /// clearly labelled as privileged information the observer does not have.
    pub real_cells_kernel_only: usize,
    pub cover_cells_kernel_only: usize,
    pub bucket_histogram: BTreeMap<usize, usize>,
    pub cells_per_link: BTreeMap<String, usize>,
    pub distinct_mailbox_ids: usize,

    // --- how hard is this to pick apart? ---------------------------------
    //
    // The observer groups what it sees into `(link, epoch)` classes and reads
    // off a signature: how many cells, and which size buckets. A class that
    // carries real traffic is a problem only if its signature never occurs
    // among the classes that carry cover traffic alone — that is the case where
    // "this looks unusual" is a correct inference.
    //
    // Both numbers below are computed from the run, not asserted, and the
    // comparison uses only data the observer actually has.
    /// Classes that carried at least one real cell.
    pub real_classes: usize,
    /// Of those, how many have a signature no cover-only class ever produced.
    pub distinguishable_real_classes: usize,
    /// With no cover traffic at all, every observed cell is a real one and there
    /// is nothing to hide behind. That is the honest bottom line for OFF/BASIC.
    pub can_trivially_isolate_real_flow: bool,
    pub remaining_leakage: String,
}

/// One row of the "who knows what" matrix.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KnowledgeRow {
    pub party: String,
    pub owner_identity: String,
    pub plaintext_secret: String,
    pub authorization_key_a: String,
    pub dek: String,
    pub guardian_roster: String,
    pub knows_a_recovery_happened: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunSummary {
    pub seed: u64,
    pub final_state: RecoveryState,
    pub recovered: bool,
    pub secret_matches: bool,
    pub signer_approvals: usize,
    pub valid_guardian_contributions: usize,
    pub rejected_guardians: Vec<u16>,
    pub guardians_that_released: Vec<u16>,
    pub guardians_that_refused: Vec<(u16, String)>,
    pub delay_ms: Millis,
    pub delay_represents_ms: Millis,
    pub wall_ms: Millis,
    pub notes: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Trace {
    pub config: crate::SimConfig,
    pub crypto_suite: String,
    pub pq_status: String,
    pub transport_profile_note: String,
    pub actors: Vec<ActorView>,
    pub events: Vec<TraceEvent>,
    /// A bounded sample of raw observations, for the observer table in the GUI.
    /// Every statistic in `observer` is computed over the *full* set; only this
    /// display sample is truncated. `observer_records_truncated` says so.
    pub observer_records: Vec<ObserverRecord>,
    pub observer_records_truncated: bool,
    pub observer: ObserverSummary,
    pub knowledge: Vec<KnowledgeRow>,
    pub summary: RunSummary,
    /// The Recovery Card, shown in the GUI with its privacy caveat.
    pub recovery_card: Option<serde_json::Value>,
    pub card_caveat: String,
}

impl Trace {
    pub fn duration_ms(&self) -> Millis {
        self.events.last().map(|e| e.time()).unwrap_or(0)
    }
}

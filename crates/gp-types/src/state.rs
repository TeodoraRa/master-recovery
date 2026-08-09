//! The recovery state machine's state set.
//!
//! This is the complete set. No component may introduce a hidden alternate state
//! that bypasses these transitions.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoveryState {
    Created,
    AwaitingApprovals,
    Authorized,
    DelayPending,
    Cancelled,
    Releasing,
    Completed,
    Expired,
}

impl RecoveryState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            RecoveryState::Cancelled | RecoveryState::Completed | RecoveryState::Expired
        )
    }

    pub fn label(self) -> &'static str {
        match self {
            RecoveryState::Created => "Created",
            RecoveryState::AwaitingApprovals => "AwaitingApprovals",
            RecoveryState::Authorized => "Authorized",
            RecoveryState::DelayPending => "DelayPending",
            RecoveryState::Cancelled => "Cancelled",
            RecoveryState::Releasing => "Releasing",
            RecoveryState::Completed => "Completed",
            RecoveryState::Expired => "Expired",
        }
    }
}

/// Which class an actor belongs to. Used for routing, visualization and the
/// "who knows what" matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ActorKind {
    OwnerClient,
    Signer,
    Guardian,
    MixNode,
    RecoveryClient,
    ConfigStore,
}

impl ActorKind {
    pub fn label(self) -> &'static str {
        match self {
            ActorKind::OwnerClient => "owner",
            ActorKind::Signer => "signer",
            ActorKind::Guardian => "guardian",
            ActorKind::MixNode => "mix",
            ActorKind::RecoveryClient => "recovery",
            ActorKind::ConfigStore => "config-store",
        }
    }
}

/// Stable actor identity inside one simulation or process group.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ActorId {
    pub kind: ActorKind,
    pub index: u16,
}

impl ActorId {
    pub fn new(kind: ActorKind, index: u16) -> Self {
        Self { kind, index }
    }

    pub fn label(&self) -> String {
        format!("{}-{}", self.kind.label(), self.index)
    }
}

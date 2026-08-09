//! Mailbox registry and epoch rotation.
//!
//! A mailbox handle is a long-lived opaque pseudonym for an actor. What appears
//! on the wire is `rotate(handle, epoch)`, so a passive observer cannot link a
//! deposit-era cell to a recovery-era cell by mailbox id alone.
//!
//! Stated plainly, because the observer panel says so too: rotation is derived
//! from the handle, so anyone who *already holds* the handle can follow the
//! rotation. For signer mailboxes that includes anyone holding the Recovery
//! Card. Rotation defeats an observer, not a card thief.

use std::collections::BTreeMap;

use gp_types::{ActorId, MailboxHandle, MailboxId};

use crate::mode::MetadataConfig;

#[derive(Debug, Default)]
pub struct MailboxRegistry {
    /// Long-lived handle -> owning actor.
    owners: BTreeMap<MailboxHandle, ActorId>,
    /// Rotated ids currently valid, so a hop can resolve a cell it receives.
    rotated: BTreeMap<MailboxId, MailboxHandle>,
}

impl MailboxRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, handle: MailboxHandle, actor: ActorId) {
        self.owners.insert(handle, actor);
    }

    pub fn owner_of_handle(&self, handle: &MailboxHandle) -> Option<&ActorId> {
        self.owners.get(handle)
    }

    /// Wire identifier for `handle` in `epoch` under the active mode.
    pub fn wire_id(&mut self, handle: &MailboxHandle, cfg: &MetadataConfig, epoch: u64) -> MailboxId {
        let id = if cfg.rotates_mailboxes() {
            gp_wire::rotate_mailbox(handle, epoch)
        } else {
            // OFF mode publishes the stable handle. This is the linkable
            // baseline the other modes exist to remove.
            MailboxId(*handle.as_bytes())
        };
        self.rotated.insert(id, *handle);
        id
    }

    /// Resolve a wire identifier back to its owner. A relay can only do this for
    /// the next hop it was handed; the registry models the network's routing
    /// table, not knowledge held by any single actor.
    pub fn resolve(&self, id: &MailboxId) -> Option<&ActorId> {
        self.rotated.get(id).and_then(|h| self.owners.get(h))
    }

    pub fn handles(&self) -> impl Iterator<Item = (&MailboxHandle, &ActorId)> {
        self.owners.iter()
    }

    pub fn len(&self) -> usize {
        self.owners.len()
    }

    pub fn is_empty(&self) -> bool {
        self.owners.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::MetadataMode;
    use gp_types::ActorKind;

    fn setup() -> (MailboxRegistry, MailboxHandle, ActorId) {
        let mut r = MailboxRegistry::new();
        let h = MailboxHandle([1u8; 16]);
        let a = ActorId::new(ActorKind::Signer, 0);
        r.register(h, a.clone());
        (r, h, a)
    }

    #[test]
    fn off_mode_exposes_the_stable_handle() {
        let (mut r, h, a) = setup();
        let cfg = MetadataConfig::for_mode(MetadataMode::Off);
        let id0 = r.wire_id(&h, &cfg, 0);
        let id1 = r.wire_id(&h, &cfg, 9);
        assert_eq!(id0, id1, "OFF mode is the linkable baseline");
        assert_eq!(r.resolve(&id0), Some(&a));
    }

    #[test]
    fn rotating_modes_change_the_wire_id_per_epoch() {
        let (mut r, h, a) = setup();
        for mode in [MetadataMode::Basic, MetadataMode::Strong] {
            let cfg = MetadataConfig::for_mode(mode);
            let id0 = r.wire_id(&h, &cfg, 0);
            let id1 = r.wire_id(&h, &cfg, 1);
            assert_ne!(id0, id1);
            assert_ne!(id0, MailboxId(*h.as_bytes()));
            assert_eq!(r.resolve(&id0), Some(&a));
            assert_eq!(r.resolve(&id1), Some(&a));
        }
    }

    #[test]
    fn unknown_ids_do_not_resolve() {
        let (r, _, _) = setup();
        assert!(r.resolve(&MailboxId([0xff; 16])).is_none());
    }
}

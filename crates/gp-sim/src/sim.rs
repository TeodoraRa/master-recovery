//! The simulation kernel.
//!
//! Virtual monotonic clock, virtual network, seeded randomness, adversarial
//! toggles, cover traffic, epoch batching and deterministic replay.
//!
//! The kernel is privileged: it knows which cells are real, because it has to
//! draw them. Protocol actors are handed events, never that bit, and the
//! observer view is built from a separate record type that has no field for it.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use gp_core::{
    setup, ClientAction, ClientEvent, Enrollment, GuardianAction, GuardianCore, GuardianEvent,
    RecoveryClientCore, SetupParams, SignerAction, SignerCore, SignerEvent,
};
use gp_crypto::{DetRng, Ed25519KeyPair};
use gp_transport::{Cell, MailboxRegistry, MetadataConfig, Payload, PayloadKind};
use gp_types::*;

use crate::config::SimConfig;
use crate::trace::*;

const TICK_MS: Millis = 100;
/// How often the hosts retry anything that has not landed yet.
const RETRANSMIT_MS: Millis = 1_200;
/// Cap on raw observations kept for display. Statistics use all of them.
const OBSERVER_SAMPLE: usize = 4_000;

/// Kernel-only bookkeeping for one `(link, epoch)` observation class.
#[derive(Default)]
struct ClassTruth {
    real: usize,
    cover: usize,
    buckets: Vec<usize>,
}

impl ClassTruth {
    /// Exactly what the observer can measure about this class.
    fn signature(&self) -> (usize, Vec<usize>) {
        let mut b = self.buckets.clone();
        b.sort_unstable();
        (self.real + self.cover, b)
    }
}

// ---------------------------------------------------------------------------
// Scheduling
// ---------------------------------------------------------------------------

/// A cell in flight.
///
/// The body is the *encoded* payload: the sender serialized and framed it once,
/// and every hop forwards those bytes without looking inside. The endpoint
/// unpads, deframes and parses them back. That is what makes the wire format
/// load-bearing rather than decorative — a field that does not survive the round
/// trip breaks the protocol here, not just in a unit test.
///
/// `kind` and `real` are kernel-only bookkeeping for animation and scoring. They
/// are not part of the cell and never reach an actor.
struct Packet {
    id: u64,
    origin: ActorId,
    route: Vec<ActorId>,
    body: Vec<u8>,
    kind: PayloadKind,
    real: bool,
}

enum SimEvent {
    Hop { packet: Box<Packet>, hop: usize },
    Tick,
    CoverTick,
    StartRecovery,
    TriggerCancel,
    GuardianTimeout,
    /// Re-drive anything that has not landed yet. A relay can always drop
    /// traffic, so every phase retries rather than assuming delivery.
    Retransmit,
}

struct Scheduled {
    at: Millis,
    seq: u64,
    event: SimEvent,
}

// Ordering is by (time, sequence) only, so the queue is a total order and the
// run is reproducible regardless of how events were inserted.
impl Ord for Scheduled {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .at
            .cmp(&self.at)
            .then_with(|| other.seq.cmp(&self.seq))
    }
}
impl PartialOrd for Scheduled {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Scheduled {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at && self.seq == other.seq
    }
}
impl Eq for Scheduled {}

// ---------------------------------------------------------------------------
// Simulation
// ---------------------------------------------------------------------------

pub struct Sim {
    cfg: SimConfig,
    mcfg: MetadataConfig,
    now: Millis,
    seq: u64,
    packet_seq: u64,
    queue: BinaryHeap<Scheduled>,
    rng: DetRng,

    registry: MailboxRegistry,
    handles: BTreeMap<ActorId, MailboxHandle>,

    signer_keys: Vec<Ed25519KeyPair>,
    guardian_keys: Vec<Ed25519KeyPair>,
    signers: Vec<Option<SignerCore>>,
    guardians: Vec<Option<GuardianCore>>,
    client: Option<RecoveryClientCore>,

    card: Option<RecoveryCard>,
    /// Kept so the owner can retry a deposit or enrollment that was dropped.
    setup_capsule: Option<ConfigCapsule>,
    setup_guardian_records: Vec<GuardianRecord>,
    setup_signer_packages: Vec<gp_core::SignerPackage>,
    stored_capsule: Option<ConfigCapsule>,
    /// At most one guardian timeout may be in flight. Scheduling one per
    /// replacement request compounds: every timeout can request several
    /// replacements, each of which would schedule another timeout.
    timeout_scheduled: bool,
    begin_certificate: Option<BeginRecoveryCertificate>,
    release_certificate: Option<ReleaseCertificate>,
    release_requested: bool,
    cancel_votes: BTreeMap<SignerIndex, CancelRequest>,
    cancel_certificate: Option<CancelCertificate>,

    mix_nodes: Vec<ActorId>,
    events: Vec<TraceEvent>,
    observer: Vec<ObserverRecord>,
    real_cells: usize,
    cover_cells: usize,
    /// Kernel-only truth per `(link, epoch)` observation class: how many real
    /// cells, how many cover cells, and the bucket multiset the observer sees.
    class_truth: BTreeMap<(String, u64), ClassTruth>,

    released_by: BTreeSet<GuardianIndex>,
    refused_by: Vec<(GuardianIndex, String)>,
    recovered: Option<Vec<u8>>,
    finish_at: Option<Millis>,
    notes: Vec<String>,
}

const OWNER: ActorId = ActorId {
    kind: ActorKind::OwnerClient,
    index: 0,
};
const CONFIG_STORE: ActorId = ActorId {
    kind: ActorKind::ConfigStore,
    index: 0,
};
const RECOVERY: ActorId = ActorId {
    kind: ActorKind::RecoveryClient,
    index: 0,
};

/// Run one scenario to completion and return its trace.
pub fn run(cfg: SimConfig) -> Result<Trace, String> {
    cfg.validate()?;
    let mut sim = Sim::new(cfg)?;
    sim.perform_setup()?;
    sim.drive();
    Ok(sim.finish())
}

impl Sim {
    fn new(cfg: SimConfig) -> Result<Sim, String> {
        let mcfg = cfg.metadata();
        let mut rng = DetRng::from_u64(cfg.seed);

        // Each signer and each guardian generates its own key from its own
        // stream. No key is derived from a single owner master seed.
        let signer_keys: Vec<Ed25519KeyPair> = (0..cfg.thresholds.signer_count)
            .map(|i| Ed25519KeyPair::generate(&mut rng.child("signer-key", i as u64)))
            .collect();
        let guardian_keys: Vec<Ed25519KeyPair> = (0..cfg.thresholds.guardian_count)
            .map(|i| Ed25519KeyPair::generate(&mut rng.child("guardian-key", i as u64)))
            .collect();

        let mut sim = Sim {
            mcfg,
            now: 0,
            seq: 0,
            packet_seq: 0,
            queue: BinaryHeap::new(),
            rng,
            registry: MailboxRegistry::new(),
            handles: BTreeMap::new(),
            signers: (0..cfg.thresholds.signer_count).map(|_| None).collect(),
            guardians: (0..cfg.thresholds.guardian_count).map(|_| None).collect(),
            signer_keys,
            guardian_keys,
            client: None,
            card: None,
            setup_capsule: None,
            setup_guardian_records: Vec::new(),
            setup_signer_packages: Vec::new(),
            stored_capsule: None,
            timeout_scheduled: false,
            begin_certificate: None,
            release_certificate: None,
            release_requested: false,
            cancel_votes: BTreeMap::new(),
            cancel_certificate: None,
            mix_nodes: Vec::new(),
            events: Vec::new(),
            observer: Vec::new(),
            real_cells: 0,
            cover_cells: 0,
            class_truth: BTreeMap::new(),
            released_by: BTreeSet::new(),
            refused_by: Vec::new(),
            recovered: None,
            finish_at: None,
            notes: Vec::new(),
            cfg,
        };

        // Register a mailbox handle for every actor.
        let mut all = vec![OWNER, CONFIG_STORE, RECOVERY];
        for i in 0..sim.cfg.thresholds.signer_count {
            all.push(ActorId::new(ActorKind::Signer, i));
        }
        for i in 0..sim.cfg.thresholds.guardian_count {
            all.push(ActorId::new(ActorKind::Guardian, i));
        }
        for i in 0..sim.cfg.mix_node_count as u16 {
            let id = ActorId::new(ActorKind::MixNode, i);
            sim.mix_nodes.push(id.clone());
            all.push(id);
        }
        for actor in all {
            let handle = MailboxHandle(sim.rng.array());
            sim.registry.register(handle, actor.clone());
            sim.handles.insert(actor, handle);
        }
        Ok(sim)
    }

    // -- setup ---------------------------------------------------------------

    fn perform_setup(&mut self) -> Result<(), String> {
        let t = self.cfg.thresholds;
        let enrollment = Enrollment {
            signer_verifying_keys: self.signer_keys.iter().map(|k| k.public().to_vec()).collect(),
            signer_mailboxes: (0..t.signer_count)
                .map(|i| self.handles[&ActorId::new(ActorKind::Signer, i)])
                .collect(),
            guardian_verifying_keys: self
                .guardian_keys
                .iter()
                .map(|k| k.public().to_vec())
                .collect(),
            guardian_mailboxes: (0..t.guardian_count)
                .map(|i| self.handles[&ActorId::new(ActorKind::Guardian, i)])
                .collect(),
        };
        let params = SetupParams {
            thresholds: t,
            minimum_recovery_delay_ms: self.cfg.delay_ms,
            replay_protection: ReplayParams {
                max_request_lifetime_ms: self.cfg.request_lifetime_ms.max(1),
                // The simulator compresses everything, including the anti-spam
                // window, so a demo run is not rate limited against itself.
                min_request_spacing_ms: 0,
            },
            // The compressed delay is only legal because this is a simulation.
            production: false,
        };
        let mut setup_rng = self.rng.child("owner-setup", 0);
        let out = setup(&self.cfg.secret, &params, &enrollment, &mut setup_rng)
            .map_err(|e| e.to_string())?;

        self.crypto("secret -> DEK", "random 256-bit DEK generated on the owner device");
        self.crypto(
            "DEK + secret -> C",
            &format!(
                "XChaCha20-Poly1305 over {} plaintext bytes, AAD binds config id and version",
                self.cfg.secret.len()
            ),
        );
        self.crypto(
            "C -> Reed-Solomon fragments",
            &format!(
                "{}-of-{} erasure coding, {} bytes per fragment",
                t.guardian_threshold, t.guardian_count, out.descriptor.erasure.shard_len
            ),
        );
        self.crypto(
            "A -> Shamir signer shares",
            &format!("{}-of-{} split of the authorization key A", t.signer_threshold, t.signer_count),
        );
        self.crypto(
            "DEK -> Shamir guardian shares -> E_i",
            &format!(
                "{}-of-{} split, each share sealed under K_i = HKDF(A, ..., guardian index)",
                t.guardian_threshold, t.guardian_count
            ),
        );
        self.crypto(
            "guardian material -> Merkle root",
            &format!(
                "root {} committed in the capsule and in every guardian policy record",
                out.capsule.guardian_material_commitment.short()
            ),
        );
        self.crypto(
            "Recovery Descriptor sealed under A",
            "the guardian roster is not public: it lives only inside this sealed descriptor",
        );

        self.card = Some(out.card.clone());
        self.setup_capsule = Some(out.capsule.clone());
        self.setup_guardian_records = out.guardian_records.clone();
        self.setup_signer_packages = out.signer_packages.clone();

        // Distribute over the real transport, so the deposit traffic is visible
        // in the observer panel next to the later recovery traffic.
        for (i, record) in out.guardian_records.iter().enumerate() {
            let to = ActorId::new(ActorKind::Guardian, i as u16);
            self.send(
                OWNER,
                to,
                Payload::GuardianDeposit(Box::new(record.clone())),
                true,
            );
        }
        for pkg in &out.signer_packages {
            let to = ActorId::new(ActorKind::Signer, pkg.signer_index);
            self.send(OWNER, to, Payload::SignerEnroll(Box::new(pkg.clone())), true);
        }
        self.send(
            OWNER,
            CONFIG_STORE,
            Payload::CapsulePublish(Box::new(out.capsule.clone())),
            true,
        );

        self.log(OWNER, "setup complete; A and DEK are being zeroized on this device");

        // Schedule the rest of the run.
        self.schedule(self.cfg.recovery_starts_at_ms, SimEvent::StartRecovery);
        self.schedule(TICK_MS, SimEvent::Tick);
        self.schedule(RETRANSMIT_MS, SimEvent::Retransmit);
        if self.mcfg.emits_cover_traffic() {
            self.schedule(self.mcfg.epoch_ms.max(1), SimEvent::CoverTick);
        }
        if let Some(at) = self.cfg.cancel_at_ms {
            self.schedule(at, SimEvent::TriggerCancel);
        }
        Ok(())
    }

    // -- event loop ----------------------------------------------------------

    fn drive(&mut self) {
        while let Some(item) = self.queue.pop() {
            if item.at > self.cfg.max_time_ms {
                break;
            }
            self.now = item.at;
            match item.event {
                SimEvent::Hop { packet, hop } => self.on_hop(*packet, hop),
                SimEvent::Tick => self.on_tick(),
                SimEvent::CoverTick => self.on_cover_tick(),
                SimEvent::StartRecovery => self.on_start_recovery(),
                SimEvent::TriggerCancel => self.on_trigger_cancel(),
                SimEvent::GuardianTimeout => self.on_guardian_timeout(),
                SimEvent::Retransmit => self.on_retransmit(),
            }
        }
    }

    fn schedule(&mut self, at: Millis, event: SimEvent) {
        self.seq += 1;
        self.queue.push(Scheduled {
            at,
            seq: self.seq,
            event,
        });
    }

    fn on_tick(&mut self) {
        let now = self.now;
        for slot in 0..self.guardians.len() {
            let actions = match self.guardians[slot].as_mut() {
                Some(g) => g.handle(GuardianEvent::Tick { now }),
                None => continue,
            };
            self.apply_guardian_actions(slot as GuardianIndex, actions);
        }
        if let Some(client) = self.client.as_mut() {
            let actions = client.handle(ClientEvent::Tick { now });
            self.apply_client_actions(actions);
        }
        let done = self
            .client
            .as_ref()
            .map(|c| c.state.is_terminal())
            .unwrap_or(false);
        if done && self.finish_at.is_none() {
            // Let a little traffic run on after the protocol finishes, so the
            // observer panel does not show recovery ending exactly when traffic
            // stops.
            self.finish_at = Some(self.now + 1_000);
        }
        if self.finish_at.map(|f| self.now < f).unwrap_or(true) {
            self.schedule(self.now + TICK_MS, SimEvent::Tick);
        }
    }

    fn on_start_recovery(&mut self) {
        self.log(
            RECOVERY,
            "fresh device, blank state; Recovery Card scanned, fetching the Config Capsule",
        );
        let locator = self
            .card
            .as_ref()
            .map(|c| c.capsule_locator.clone())
            .unwrap_or_default();
        self.send(
            RECOVERY,
            CONFIG_STORE,
            Payload::CapsuleRequest { locator },
            true,
        );
    }

    fn on_trigger_cancel(&mut self) {
        let Some(request) = self.client.as_ref().map(|c| c.request().clone()) else {
            return;
        };
        let now = self.now;
        for &idx in &self.cfg.cancelling_signers.clone() {
            let Some(signer) = self.signers.get_mut(idx as usize).and_then(|s| s.as_mut()) else {
                continue;
            };
            let actions = signer.handle(SignerEvent::CancelInstruction {
                request_id: request.request_id,
                reason: CancelReason::OwnerDenied,
                now,
            });
            let from = ActorId::new(ActorKind::Signer, idx);
            self.log(
                from.clone(),
                "owner denied this recovery; signing a cancellation vote and refusing to release",
            );
            self.apply_signer_actions(from, actions);
        }
    }

    /// Retry whatever has not arrived yet.
    ///
    /// Availability cannot be forced cryptographically, so every actor keeps
    /// re-sending until it sees the effect it wanted. All of these messages are
    /// idempotent by construction: a signer re-approving the identical request,
    /// or a guardian re-accepting the identical Begin certificate, changes
    /// nothing and starts no second delay.
    fn on_retransmit(&mut self) {
        if self.finish_at.map(|f| self.now >= f).unwrap_or(false) {
            return;
        }

        // Setup material that never landed.
        for (i, record) in self.setup_guardian_records.clone().into_iter().enumerate() {
            if self.guardians.get(i).map(|g| g.is_none()).unwrap_or(false)
                && !self.cfg.offline_guardians.contains(&(i as u16))
            {
                let to = ActorId::new(ActorKind::Guardian, i as u16);
                self.send(OWNER, to, Payload::GuardianDeposit(Box::new(record)), true);
            }
        }
        for pkg in self.setup_signer_packages.clone() {
            let i = pkg.signer_index as usize;
            if self.signers.get(i).map(|s| s.is_none()).unwrap_or(false)
                && !self.cfg.offline_signers.contains(&pkg.signer_index)
            {
                let to = ActorId::new(ActorKind::Signer, pkg.signer_index);
                self.send(OWNER, to, Payload::SignerEnroll(Box::new(pkg)), true);
            }
        }
        if self.stored_capsule.is_none() {
            if let Some(capsule) = self.setup_capsule.clone() {
                self.send(
                    OWNER,
                    CONFIG_STORE,
                    Payload::CapsulePublish(Box::new(capsule)),
                    true,
                );
            }
        }

        // Recovery phases.
        if self.now >= self.cfg.recovery_starts_at_ms {
            match self.client.as_ref().map(|c| (c.state, c.request().clone())) {
                None => self.on_start_recovery(),
                Some((RecoveryState::AwaitingApprovals, request)) => {
                    self.resend_to_signers(Payload::RecoveryRequest(Box::new(request)));
                }
                Some((RecoveryState::DelayPending, request)) => {
                    // Both halves: guardians that missed the Begin certificate,
                    // and signers that still owe a release vote.
                    if let Some(cert) = self.begin_certificate.clone() {
                        for (_, dest) in self.guardian_targets() {
                            self.send(RECOVERY, dest, Payload::Begin(Box::new(cert.clone())), true);
                        }
                    }
                    if self.release_requested {
                        self.resend_to_signers(Payload::ReleaseRequest(Box::new(request)));
                    }
                }
                Some((RecoveryState::Releasing, _)) => {
                    let outstanding = self
                        .client
                        .as_ref()
                        .map(|c| c.unfulfilled_guardians())
                        .unwrap_or_default();
                    if let Some(cert) = self.release_certificate.clone() {
                        for (idx, dest) in self.guardian_targets() {
                            if outstanding.contains(&idx) {
                                self.send(
                                    RECOVERY,
                                    dest,
                                    Payload::Release(Box::new(cert.clone())),
                                    true,
                                );
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        self.schedule(self.now + RETRANSMIT_MS, SimEvent::Retransmit);
    }

    fn resend_to_signers(&mut self, payload: Payload) {
        let mailboxes = self
            .card
            .as_ref()
            .map(|c| c.signer_mailboxes.clone())
            .unwrap_or_default();
        for handle in mailboxes {
            if let Some(dest) = self.registry.owner_of_handle(&handle).cloned() {
                self.send(RECOVERY, dest, payload.clone(), true);
            }
        }
    }

    fn arm_guardian_timeout(&mut self) {
        if self.timeout_scheduled {
            return;
        }
        self.timeout_scheduled = true;
        let at = self.now + self.cfg.effective_guardian_timeout_ms();
        self.schedule(at, SimEvent::GuardianTimeout);
    }

    fn on_guardian_timeout(&mut self) {
        self.timeout_scheduled = false;
        let outstanding = match self.client.as_ref() {
            Some(c) if c.state == RecoveryState::Releasing => c.outstanding_guardians(),
            _ => return,
        };
        for idx in outstanding {
            let actions = self
                .client
                .as_mut()
                .map(|c| c.note_guardian_timeout(idx))
                .unwrap_or_default();
            self.apply_client_actions(actions);
        }
    }

    // -- network -------------------------------------------------------------

    fn epoch(&self) -> u64 {
        self.mcfg.epoch_of(self.now)
    }

    /// Build a route: a few mix hops, then the destination.
    fn route_to(&mut self, dest: ActorId) -> Vec<ActorId> {
        let mut route = Vec::new();
        let hops = self.mcfg.hops as usize;
        if hops > 0 && !self.mix_nodes.is_empty() {
            let mut available: Vec<ActorId> = self.mix_nodes.clone();
            for _ in 0..hops.min(available.len()) {
                let pick = self.rng.below(available.len() as u64) as usize;
                route.push(available.remove(pick));
            }
        }
        route.push(dest);
        route
    }

    fn send(&mut self, from: ActorId, to: ActorId, payload: Payload, real: bool) {
        // Serialize and length-prefix once, at the sender. `encode_frame`
        // enforces the protocol's maximum message length, so an oversized
        // message fails here instead of silently becoming a huge cell.
        let body = match gp_wire::encode_frame(&payload.encode()) {
            Ok(b) => b,
            Err(e) => {
                self.log(from, &format!("refusing to send an unframeable message: {e}"));
                return;
            }
        };
        let route = self.route_to(to);
        self.packet_seq += 1;
        let packet = Packet {
            id: self.packet_seq,
            origin: from,
            route,
            kind: payload.kind(),
            body,
            real,
        };
        let at = self.hop_time();
        self.schedule(at, SimEvent::Hop {
            packet: Box::new(packet),
            hop: 0,
        });
    }

    /// Latency plus jitter, then — in STRONG mode — quantized up to the next
    /// epoch boundary. That quantization is the batching an observer sees.
    fn hop_time(&mut self) -> Millis {
        let jitter = if self.mcfg.max_hop_jitter_ms > 0 {
            self.rng.below(self.mcfg.max_hop_jitter_ms + 1)
        } else {
            0
        };
        let mut at = self.now + self.cfg.base_latency_ms + jitter;
        if self.mcfg.batches_epochs() && self.mcfg.epoch_ms > 0 {
            let e = self.mcfg.epoch_ms;
            at = at.div_ceil(e) * e;
        }
        at
    }

    fn on_hop(&mut self, packet: Packet, hop: usize) {
        let to = packet.route[hop].clone();
        let from = if hop == 0 {
            packet.origin.clone()
        } else {
            packet.route[hop - 1].clone()
        };

        // The cell as it appears on this link.
        let handle = self.handles[&to];
        let epoch = self.epoch();
        let mailbox = self.registry.wire_id(&handle, &self.mcfg, epoch);
        let cell = Cell::new(mailbox, epoch, packet.body.clone(), self.mcfg.pads_cells());

        // Loss and duplication.
        let is_mix_hop = to.kind == ActorKind::MixNode;
        let drop_pct = if is_mix_hop {
            self.cfg.loss_percent.max(self.cfg.mix_drop_percent)
        } else {
            self.cfg.loss_percent
        };
        let dropped = drop_pct > 0 && self.rng.below(100) < drop_pct as u64;
        let duplicate =
            self.cfg.duplication_percent > 0 && self.rng.below(100) < self.cfg.duplication_percent as u64;

        self.record_cell(&packet, &from, &to, &cell, dropped);
        if dropped {
            return;
        }

        if hop + 1 < packet.route.len() {
            let at = self.hop_time();
            // A relay forwards the bytes it was handed. It never parses them.
            let next = Packet {
                id: packet.id,
                origin: packet.origin.clone(),
                route: packet.route.clone(),
                body: packet.body.clone(),
                kind: packet.kind,
                real: packet.real,
            };
            self.schedule(at, SimEvent::Hop {
                packet: Box::new(next),
                hop: hop + 1,
            });
            if duplicate {
                let at2 = self.hop_time();
                self.schedule(at2, SimEvent::Hop {
                    packet: Box::new(packet),
                    hop: hop + 1,
                });
            }
            return;
        }

        // Final hop. The endpoint does the real work: strip the cell padding,
        // deframe, and parse. Anything malformed is dropped exactly as a real
        // implementation would drop it, and only now can the endpoint tell real
        // traffic from cover.
        let padded = self.mcfg.pads_cells();
        let Some(framed) = cell.payload_bytes(padded) else {
            self.log(to, "dropped a cell with unreadable padding");
            return;
        };
        let body = match gp_wire::decode_frame(framed) {
            Ok((body, _)) => body,
            Err(e) => {
                self.log(to, &format!("dropped a malformed frame: {e}"));
                return;
            }
        };
        let Some(payload) = Payload::decode(body) else {
            self.log(to, "dropped a cell whose payload failed to parse");
            return;
        };
        self.deliver(packet.origin.clone(), to, payload);
    }

    fn record_cell(&mut self, packet: &Packet, from: &ActorId, to: &ActorId, cell: &Cell, dropped: bool) {
        let link = format!("{}->{}", from.label(), to.label());
        let mailbox_hex = gp_types::hex::encode(&cell.next_mailbox.0[..6]);

        self.events.push(TraceEvent::Packet {
            t: self.now,
            packet_id: packet.id,
            from: from.clone(),
            to: to.clone(),
            kind: packet.kind,
            real: packet.real,
            size_bucket: cell.size_bucket,
            epoch: cell.epoch,
            mailbox: mailbox_hex.clone(),
            dropped,
        });

        if dropped {
            return;
        }

        // The observer record deliberately has no real/dummy field.
        self.observer.push(ObserverRecord {
            t: self.now,
            from: from.label(),
            to: to.label(),
            size_bucket: cell.size_bucket,
            epoch: cell.epoch,
            mailbox: mailbox_hex,
        });

        if packet.real {
            self.real_cells += 1;
        } else {
            self.cover_cells += 1;
        }
        let entry = self
            .class_truth
            .entry((link, cell.epoch))
            .or_default();
        if packet.real {
            entry.real += 1;
        } else {
            entry.cover += 1;
        }
        entry.buckets.push(cell.size_bucket);
    }

    /// Pick the size bucket a cover cell should aim for, sampled over the
    /// buckets real protocol traffic actually occupies.
    fn cover_size_target(&mut self) -> usize {
        let usable = gp_transport::BUCKETS.len().min(3);
        gp_transport::BUCKETS[self.rng.below(usable as u64) as usize]
    }

    fn on_cover_tick(&mut self) {
        if !self.mcfg.emits_cover_traffic() {
            return;
        }
        if self.finish_at.map(|f| self.now >= f).unwrap_or(false) {
            return;
        }
        let actors: Vec<ActorId> = self.handles.keys().cloned().collect();
        for actor in &actors {
            for _ in 0..self.mcfg.cover_cells_per_epoch {
                let pick = self.rng.below(actors.len() as u64) as usize;
                let dest = actors[pick].clone();
                if dest == *actor {
                    continue;
                }
                // Cover payloads go through the same send path as real ones and
                // are drawn to land in the same size buckets. Padding alone is
                // not enough: if every cover cell were small it would sit in the
                // smallest bucket, and the bucket histogram would hand the
                // observer a clean separator. The observer panel scores exactly
                // that, which is how this requirement was found.
                let bucket = self.cover_size_target();
                let filler_len = bucket.saturating_sub(512).max(64);
                let filler = self.rng.bytes(filler_len);
                self.send(
                    actor.clone(),
                    dest,
                    Payload::Cover {
                        filler: Blob(filler),
                    },
                    false,
                );
            }
        }
        self.schedule(self.now + self.mcfg.epoch_ms.max(1), SimEvent::CoverTick);
    }

    // -- delivery ------------------------------------------------------------

    fn deliver(&mut self, from: ActorId, to: ActorId, payload: Payload) {
        let now = self.now;
        match (to.kind, payload) {
            // --- setup -------------------------------------------------------
            (ActorKind::Guardian, Payload::GuardianDeposit(record)) => {
                let i = to.index as usize;
                if i < self.guardians.len() && self.guardians[i].is_none() {
                    let key = self.guardian_keys[i].clone();
                    let rng = self.rng.child("guardian-runtime", i as u64);
                    let mut core = GuardianCore::new(*record, key, rng);
                    core.behavior = self.cfg.guardian_behavior(i as u16);
                    let slot = core.slot_id();
                    self.guardians[i] = Some(core);
                    self.slot(
                        to,
                        "Stored",
                        &format!("slot {} holds one fragment and one sealed DEK share", slot.short()),
                    );
                }
            }
            (ActorKind::Signer, Payload::SignerEnroll(pkg)) => {
                let i = to.index as usize;
                if i < self.signers.len() && self.signers[i].is_none() {
                    let key = self.signer_keys[i].clone();
                    let rng = self.rng.child("signer-runtime", i as u64);
                    let mut core = SignerCore::new(*pkg, key, rng);
                    core.behavior = self.cfg.signer_behavior(i as u16);
                    self.signers[i] = Some(core);
                    self.log(to, "holds one Shamir share of A; cannot see the guardian roster");
                }
            }
            (ActorKind::ConfigStore, Payload::CapsulePublish(capsule)) => {
                self.stored_capsule = Some(*capsule);
                self.log(
                    to,
                    "Config Capsule stored: thresholds, commitments and the sealed descriptor only",
                );
            }
            (ActorKind::ConfigStore, Payload::CapsuleRequest { .. }) => {
                if let Some(capsule) = self.stored_capsule.clone() {
                    self.send(
                        to,
                        from,
                        Payload::CapsuleResponse(Box::new(capsule)),
                        true,
                    );
                }
            }

            // --- recovery client ---------------------------------------------
            (ActorKind::RecoveryClient, Payload::CapsuleResponse(capsule)) => {
                if self.client.is_some() {
                    return;
                }
                let Some(card) = self.card.clone() else { return };
                let rng = self.rng.child("recovery-client", 0);
                let mut core = RecoveryClientCore::new(
                    card,
                    *capsule,
                    now,
                    self.cfg.request_lifetime_ms,
                    rng,
                );
                let actions = core.start();
                self.client = Some(core);
                self.apply_client_actions(actions);
            }
            (ActorKind::RecoveryClient, Payload::SignerContribution(c)) => {
                let actions = self
                    .client
                    .as_mut()
                    .map(|cl| cl.handle(ClientEvent::SignerContribution(c)))
                    .unwrap_or_default();
                self.apply_client_actions(actions);
            }
            (ActorKind::RecoveryClient, Payload::ReleaseVote(v)) => {
                let actions = self
                    .client
                    .as_mut()
                    .map(|cl| cl.handle(ClientEvent::ReleaseVote(v)))
                    .unwrap_or_default();
                self.apply_client_actions(actions);
            }
            (
                ActorKind::RecoveryClient,
                Payload::GuardianSealed {
                    guardian_index,
                    sealed,
                },
            ) => {
                let actions = self
                    .client
                    .as_mut()
                    .map(|cl| {
                        cl.handle(ClientEvent::GuardianSealed {
                            guardian_index,
                            sealed,
                        })
                    })
                    .unwrap_or_default();
                self.apply_client_actions(actions);
            }
            (ActorKind::RecoveryClient, Payload::Cancel(cert)) => {
                let actions = self
                    .client
                    .as_mut()
                    .map(|cl| cl.handle(ClientEvent::CancelObserved(cert)))
                    .unwrap_or_default();
                self.apply_client_actions(actions);
            }

            // --- signers -----------------------------------------------------
            (ActorKind::Signer, Payload::RecoveryRequest(request)) => {
                if self.cfg.offline_signers.contains(&to.index) {
                    self.log(to, "offline: request never seen");
                    return;
                }
                let actions = match self.signers.get_mut(to.index as usize).and_then(|s| s.as_mut())
                {
                    Some(s) => s.handle(SignerEvent::Request {
                        request: *request,
                        now,
                    }),
                    None => return,
                };
                self.log(
                    to.clone(),
                    "external identity check performed out of band; binding to this exact request and recipient",
                );
                self.apply_signer_actions(to, actions);
            }
            (ActorKind::Signer, Payload::ReleaseRequest(request)) => {
                if self.cfg.offline_signers.contains(&to.index) {
                    return;
                }
                let actions = match self.signers.get_mut(to.index as usize).and_then(|s| s.as_mut())
                {
                    Some(s) => s.handle(SignerEvent::ReleaseRequest {
                        request: *request,
                        now,
                    }),
                    None => return,
                };
                self.apply_signer_actions(to, actions);
            }

            // --- cancellation aggregation ------------------------------------
            (ActorKind::OwnerClient, Payload::CancelVote(vote)) => {
                self.cancel_votes.insert(vote.signer_index, *vote);
                let need = self.cfg.thresholds.cancellation_threshold as usize;
                if self.cancel_votes.len() >= need && self.cancel_certificate.is_none() {
                    let request_id = self
                        .cancel_votes
                        .values()
                        .next()
                        .map(|v| v.request_id)
                        .expect("non-empty");
                    let cert = CancelCertificate {
                        config_id: self.cancel_votes.values().next().unwrap().config_id,
                        config_version: self.cancel_votes.values().next().unwrap().config_version,
                        request_id,
                        votes: self.cancel_votes.values().cloned().collect(),
                    };
                    self.cancel_certificate = Some(cert.clone());
                    self.log(
                        OWNER,
                        &format!(
                            "cancellation threshold reached ({need} votes); broadcasting the certificate"
                        ),
                    );
                    for i in 0..self.cfg.thresholds.guardian_count {
                        self.send(
                            OWNER,
                            ActorId::new(ActorKind::Guardian, i),
                            Payload::Cancel(Box::new(cert.clone())),
                            true,
                        );
                    }
                    self.send(OWNER, RECOVERY, Payload::Cancel(Box::new(cert)), true);
                }
            }

            // --- guardians ----------------------------------------------------
            (ActorKind::Guardian, Payload::Begin(cert)) => {
                if self.cfg.offline_guardians.contains(&to.index) {
                    return;
                }
                let actions = match self.guardians.get_mut(to.index as usize).and_then(|g| g.as_mut())
                {
                    Some(g) => g.handle(GuardianEvent::Begin {
                        certificate: cert,
                        now,
                    }),
                    None => return,
                };
                self.apply_guardian_actions(to.index, actions);
            }
            (ActorKind::Guardian, Payload::Release(cert)) => {
                if self.cfg.offline_guardians.contains(&to.index) {
                    self.log(to, "offline: cannot release");
                    return;
                }
                let actions = match self.guardians.get_mut(to.index as usize).and_then(|g| g.as_mut())
                {
                    Some(g) => g.handle(GuardianEvent::Release {
                        certificate: cert,
                        now,
                    }),
                    None => return,
                };
                self.apply_guardian_actions(to.index, actions);
            }
            (ActorKind::Guardian, Payload::Cancel(cert)) => {
                if self.cfg.offline_guardians.contains(&to.index) {
                    return;
                }
                let actions = match self.guardians.get_mut(to.index as usize).and_then(|g| g.as_mut())
                {
                    Some(g) => g.handle(GuardianEvent::Cancel {
                        certificate: cert,
                        now,
                    }),
                    None => return,
                };
                self.apply_guardian_actions(to.index, actions);
            }

            // --- cover traffic -------------------------------------------------
            (_, Payload::Cover { .. }) => {
                // Recognisable only now that it has been opened. Discarded
                // silently: the endpoint does not report it, and the observer was
                // never told.
            }
            _ => {}
        }
    }

    // -- action application ---------------------------------------------------

    fn apply_signer_actions(&mut self, signer: ActorId, actions: Vec<SignerAction>) {
        for action in actions {
            match action {
                SignerAction::Contribute(c) => {
                    self.send(
                        signer.clone(),
                        RECOVERY,
                        Payload::SignerContribution(c),
                        true,
                    );
                }
                SignerAction::Release(v) => {
                    self.send(signer.clone(), RECOVERY, Payload::ReleaseVote(v), true);
                }
                SignerAction::Cancel(v) => {
                    self.send(signer.clone(), OWNER, Payload::CancelVote(v), true);
                }
                SignerAction::Refused { reason } => {
                    self.log(signer.clone(), &format!("refused: {reason}"));
                }
            }
        }
    }

    fn apply_guardian_actions(&mut self, index: GuardianIndex, actions: Vec<GuardianAction>) {
        let actor = ActorId::new(ActorKind::Guardian, index);
        for action in actions {
            match action {
                GuardianAction::Accepted {
                    request_id,
                    not_before,
                } => {
                    self.slot(
                        actor.clone(),
                        "DelayPending",
                        &format!(
                            "begin certificate accepted for {}; monotonic not_before = {} ms",
                            request_id.short(),
                            not_before
                        ),
                    );
                }
                GuardianAction::DelayElapsed { request_id } => {
                    self.slot(
                        actor.clone(),
                        "Releasable",
                        &format!("delay elapsed for {}", request_id.short()),
                    );
                }
                GuardianAction::Released { sealed, .. } => {
                    self.released_by.insert(index);
                    self.slot(actor.clone(), "Released", "sealed to the exact recovery recipient");
                    self.send(
                        actor.clone(),
                        RECOVERY,
                        Payload::GuardianSealed {
                            guardian_index: index,
                            sealed,
                        },
                        true,
                    );
                }
                GuardianAction::Cancelled { request_id } => {
                    self.slot(
                        actor.clone(),
                        "Cancelled",
                        &format!("{} is permanently dead at this guardian", request_id.short()),
                    );
                }
                GuardianAction::Expired { request_id } => {
                    self.slot(
                        actor.clone(),
                        "Expired",
                        &format!("{} expired", request_id.short()),
                    );
                }
                GuardianAction::Rejected { reason, .. } => {
                    self.refused_by.push((index, reason.clone()));
                    self.slot(actor.clone(), "Refused", &reason);
                }
            }
        }
    }

    fn apply_client_actions(&mut self, actions: Vec<ClientAction>) {
        for action in actions {
            match action {
                ClientAction::StateChanged(state) => {
                    self.events.push(TraceEvent::State {
                        t: self.now,
                        actor: RECOVERY,
                        state,
                    });
                }
                ClientAction::SendRequest(request) => {
                    let mailboxes = self
                        .card
                        .as_ref()
                        .map(|c| c.signer_mailboxes.clone())
                        .unwrap_or_default();
                    for handle in mailboxes {
                        if let Some(dest) = self.registry.owner_of_handle(&handle).cloned() {
                            self.send(
                                RECOVERY,
                                dest,
                                Payload::RecoveryRequest(request.clone()),
                                true,
                            );
                        }
                    }
                }
                ClientAction::SendBegin { certificate, .. } => {
                    self.begin_certificate = Some((*certificate).clone());
                    self.crypto(
                        "A -> Recovery Descriptor",
                        "descriptor unsealed locally; guardian routing is known only to this device",
                    );
                    let targets = self.guardian_targets();
                    for (_, dest) in targets {
                        self.send(RECOVERY, dest, Payload::Begin(certificate.clone()), true);
                    }
                    let now = self.now;
                    if let Some(c) = self.client.as_mut() {
                        c.note_begin_sent(now);
                    }
                }
                ClientAction::RequestReleaseVotes(request) => {
                    self.release_requested = true;
                    let mailboxes = self
                        .card
                        .as_ref()
                        .map(|c| c.signer_mailboxes.clone())
                        .unwrap_or_default();
                    for handle in mailboxes {
                        if let Some(dest) = self.registry.owner_of_handle(&handle).cloned() {
                            self.send(
                                RECOVERY,
                                dest,
                                Payload::ReleaseRequest(request.clone()),
                                true,
                            );
                        }
                    }
                }
                ClientAction::SendRelease {
                    certificate,
                    guardians,
                } => {
                    self.release_certificate = Some((*certificate).clone());
                    let targets = self.guardian_targets();
                    for (idx, dest) in targets {
                        if guardians.contains(&idx) {
                            self.send(RECOVERY, dest, Payload::Release(certificate.clone()), true);
                        }
                    }
                    self.arm_guardian_timeout();
                }
                ClientAction::RequestFromGuardian(idx) => {
                    if let Some(cert) = self.release_certificate.clone() {
                        let targets = self.guardian_targets();
                        for (i, dest) in targets {
                            if i == idx {
                                self.send(
                                    RECOVERY,
                                    dest,
                                    Payload::Release(Box::new(cert.clone())),
                                    true,
                                );
                            }
                        }
                        self.arm_guardian_timeout();
                    }
                }
                ClientAction::Rejected {
                    guardian_index,
                    reason,
                } => {
                    self.events.push(TraceEvent::Rejected {
                        t: self.now,
                        actor: RECOVERY,
                        guardian_index,
                        reason,
                    });
                }
                ClientAction::Recovered(secret) => {
                    let matches = secret.as_slice() == self.cfg.secret.as_slice();
                    self.crypto(
                        "k E_i -> D_i -> DEK, k F_i -> C, DEK + C -> secret",
                        "every step of this happened on the recovery device",
                    );
                    self.events.push(TraceEvent::Recovered {
                        t: self.now,
                        matches_original: matches,
                        preview: preview(&secret),
                    });
                    self.recovered = Some(secret.to_vec());
                }
                ClientAction::Failed(reason) => {
                    self.log(RECOVERY, &format!("recovery failed: {reason}"));
                    self.notes.push(format!("client failure: {reason}"));
                }
                ClientAction::Log(text) => self.log(RECOVERY, &text),
            }
        }
    }

    /// Guardian routing, taken from the descriptor the client unsealed. The
    /// simulator resolves handles the way the network would.
    fn guardian_targets(&self) -> Vec<(GuardianIndex, ActorId)> {
        let Some(client) = self.client.as_ref() else {
            return Vec::new();
        };
        let Some(descriptor) = client.descriptor() else {
            return Vec::new();
        };
        descriptor
            .guardians
            .iter()
            .filter_map(|g| {
                self.registry
                    .owner_of_handle(&g.mailbox)
                    .cloned()
                    .map(|a| (g.guardian_index, a))
            })
            .collect()
    }

    // -- trace helpers --------------------------------------------------------

    fn log(&mut self, actor: ActorId, text: &str) {
        self.events.push(TraceEvent::Log {
            t: self.now,
            actor,
            text: text.to_string(),
        });
    }

    fn slot(&mut self, actor: ActorId, state: &str, detail: &str) {
        self.events.push(TraceEvent::Slot {
            t: self.now,
            actor,
            state: state.to_string(),
            detail: detail.to_string(),
        });
    }

    fn crypto(&mut self, step: &str, detail: &str) {
        self.events.push(TraceEvent::Crypto {
            t: self.now,
            step: step.to_string(),
            detail: detail.to_string(),
        });
    }

    // -- finish ---------------------------------------------------------------

    fn finish(mut self) -> Trace {
        let final_state = self
            .client
            .as_ref()
            .map(|c| c.state)
            .unwrap_or(RecoveryState::Created);
        let secret_matches = self
            .recovered
            .as_ref()
            .map(|s| s == &self.cfg.secret)
            .unwrap_or(false);

        if final_state == RecoveryState::Cancelled {
            self.notes.push(
                "A threshold cancellation landed before release. No honest guardian released for \
                 this request, and no honest signer will vote to release it later."
                    .into(),
            );
        }
        if !self.refused_by.is_empty() {
            self.notes.push(format!(
                "{} guardian refusal(s) recorded — each is a guardian failing closed rather than \
                 guessing.",
                self.refused_by.len()
            ));
        }

        let observer = self.build_observer_summary();
        let knowledge = self.build_knowledge_matrix();
        let actors = self.build_actor_views();

        let summary = RunSummary {
            seed: self.cfg.seed,
            final_state,
            recovered: self.recovered.is_some(),
            secret_matches,
            signer_approvals: self
                .client
                .as_ref()
                .map(|c| c.approvals_collected())
                .unwrap_or(0),
            valid_guardian_contributions: self
                .client
                .as_ref()
                .map(|c| c.valid_contributions())
                .unwrap_or(0),
            rejected_guardians: self
                .client
                .as_ref()
                .map(|c| c.rejected_guardians())
                .unwrap_or_default(),
            guardians_that_released: self.released_by.iter().copied().collect(),
            guardians_that_refused: self.refused_by.clone(),
            delay_ms: self.cfg.delay_ms,
            delay_represents_ms: self.cfg.delay_represents_ms,
            wall_ms: self.now,
            notes: self.notes.clone(),
        };

        Trace {
            crypto_suite: gp_crypto::CRYPTO_SUITE.to_string(),
            pq_status: gp_crypto::PQ_STATUS.to_string(),
            transport_profile_note: gp_crypto::suite::TRANSPORT_PROFILE_NOTE.to_string(),
            actors,
            events: self.events,
            observer_records_truncated: self.observer.len() > OBSERVER_SAMPLE,
            observer_records: {
                let mut r = self.observer;
                r.truncate(OBSERVER_SAMPLE);
                r
            },
            observer,
            knowledge,
            summary,
            recovery_card: self
                .card
                .as_ref()
                .and_then(|c| serde_json::to_value(c).ok()),
            card_caveat: "Non-confidential but privacy-sensitive recovery locator. It contains no \
                          secret key material and no guardian roster. Stealing it is not enough to \
                          recover the secret, but it does reveal pseudonymous locator metadata and \
                          can be used to spam or phish the signer mailboxes."
                .to_string(),
            config: self.cfg,
        }
    }

    fn build_observer_summary(&self) -> ObserverSummary {
        let mut bucket_histogram: BTreeMap<usize, usize> = BTreeMap::new();
        let mut cells_per_link: BTreeMap<String, usize> = BTreeMap::new();
        let mut mailboxes: BTreeSet<&str> = BTreeSet::new();
        for r in &self.observer {
            *bucket_histogram.entry(r.size_bucket).or_insert(0) += 1;
            *cells_per_link
                .entry(format!("{}->{}", r.from, r.to))
                .or_insert(0) += 1;
            mailboxes.insert(&r.mailbox);
        }

        // Score the observer using only what the observer has. For each
        // `(link, epoch)` class, its signature is the cell count plus the sorted
        // multiset of size buckets. Collect the signatures produced by classes
        // that carried nothing but cover traffic; a class carrying real traffic
        // is "distinguishable" exactly when its signature never appears in that
        // set, because only then does the class stand out on its own.
        let mut cover_only_signatures: BTreeSet<(usize, Vec<usize>)> = BTreeSet::new();
        for truth in self.class_truth.values() {
            if truth.real == 0 {
                cover_only_signatures.insert(truth.signature());
            }
        }
        let real_class_truths: Vec<&ClassTruth> =
            self.class_truth.values().filter(|c| c.real > 0).collect();
        let real_classes = real_class_truths.len();
        let distinguishable_real_classes = real_class_truths
            .iter()
            .filter(|c| !cover_only_signatures.contains(&c.signature()))
            .count();

        ObserverSummary {
            mode: self.cfg.metadata_mode.label().to_string(),
            total_cells: self.observer.len(),
            real_cells_kernel_only: self.real_cells,
            cover_cells_kernel_only: self.cover_cells,
            bucket_histogram,
            cells_per_link,
            distinct_mailbox_ids: mailboxes.len(),
            real_classes,
            distinguishable_real_classes,
            can_trivially_isolate_real_flow: self.cover_cells == 0,
            remaining_leakage: self.cfg.metadata_mode.remaining_leakage().to_string(),
        }
    }

    /// The honest version of "who knows what". Nothing here claims a party is
    /// blind to something it can plainly see.
    fn build_knowledge_matrix(&self) -> Vec<KnowledgeRow> {
        let asked_signers = self.client.is_some();
        let touched_guardians = !self.released_by.is_empty() || !self.refused_by.is_empty();
        let recovered = self.recovered.is_some();
        let no = "no".to_string();
        vec![
            KnowledgeRow {
                party: "Owner client".into(),
                owner_identity: "yes (it is the owner)".into(),
                plaintext_secret: "yes, during setup only".into(),
                authorization_key_a: "yes, during setup only".into(),
                dek: "yes, during setup only".into(),
                guardian_roster: "yes".into(),
                knows_a_recovery_happened: "only if it aggregates cancellations".into(),
            },
            KnowledgeRow {
                party: "Individual signer".into(),
                owner_identity: "out of band only — the protocol never sends it".into(),
                plaintext_secret: no.clone(),
                authorization_key_a: "one Shamir share; a threshold of signers can reconstruct A".into(),
                dek: no.clone(),
                guardian_roster: "no — the descriptor in its capsule is sealed under A".into(),
                knows_a_recovery_happened: if asked_signers {
                    "yes — it was asked to approve. Unavoidable.".into()
                } else {
                    "not asked in this run".into()
                },
            },
            KnowledgeRow {
                party: "Signer threshold, colluding".into(),
                owner_identity: "out of band only".into(),
                plaintext_secret: "no — it still needs k guardian contributions".into(),
                authorization_key_a: "yes — this is the trust assumption, stated openly".into(),
                dek: no.clone(),
                guardian_roster: "yes — A unseals the descriptor".into(),
                knows_a_recovery_happened: "yes".into(),
            },
            KnowledgeRow {
                party: "Individual guardian".into(),
                owner_identity: no.clone(),
                plaintext_secret: no.clone(),
                authorization_key_a: "no — this is why its stored share is inert".into(),
                dek: "no — its DEK share is sealed under an A-derived key".into(),
                guardian_roster: "no — it does not learn the other guardians".into(),
                knows_a_recovery_happened: if touched_guardians {
                    "yes, for its own opaque slot. Unavoidable.".into()
                } else {
                    "not touched in this run".into()
                },
            },
            KnowledgeRow {
                party: "Mix node".into(),
                owner_identity: no.clone(),
                plaintext_secret: no.clone(),
                authorization_key_a: no.clone(),
                dek: no.clone(),
                guardian_roster: no.clone(),
                knows_a_recovery_happened: "adjacent-hop timing and volume only".into(),
            },
            KnowledgeRow {
                party: "Config store".into(),
                owner_identity: no.clone(),
                plaintext_secret: no.clone(),
                authorization_key_a: no.clone(),
                dek: no.clone(),
                guardian_roster: "no — it holds the descriptor sealed, not open".into(),
                knows_a_recovery_happened: "it saw a capsule fetch for this config".into(),
            },
            KnowledgeRow {
                party: "Passive global observer".into(),
                owner_identity: no.clone(),
                plaintext_secret: no.clone(),
                authorization_key_a: no.clone(),
                dek: no.clone(),
                guardian_roster: no,
                knows_a_recovery_happened: self.cfg.metadata_mode.remaining_leakage().to_string(),
            },
            KnowledgeRow {
                party: "Recovery client".into(),
                owner_identity: "whatever the human operating it knows".into(),
                plaintext_secret: if recovered {
                    "yes, after successful local reconstruction".into()
                } else {
                    "no — this run did not complete".into()
                },
                authorization_key_a: "yes, transiently; zeroized after use".into(),
                dek: "yes, transiently; zeroized after use".into(),
                guardian_roster: "yes, after unsealing the descriptor".into(),
                knows_a_recovery_happened: "yes".into(),
            },
        ]
    }

    fn build_actor_views(&self) -> Vec<ActorView> {
        let t = self.cfg.thresholds;
        let mut views = vec![
            view(OWNER, "Owner", 90.0, 260.0),
            view(CONFIG_STORE, "Config store", 90.0, 470.0),
            view(RECOVERY, "Recovery device", 1010.0, 360.0),
        ];
        for i in 0..t.signer_count {
            views.push(view(
                ActorId::new(ActorKind::Signer, i),
                &format!("Signer {i}"),
                330.0,
                120.0 + i as f32 * 110.0,
            ));
        }
        for i in 0..self.cfg.mix_node_count as u16 {
            views.push(view(
                ActorId::new(ActorKind::MixNode, i),
                &format!("Mix {i}"),
                560.0,
                140.0 + i as f32 * 120.0,
            ));
        }
        for i in 0..t.guardian_count {
            views.push(view(
                ActorId::new(ActorKind::Guardian, i),
                &format!("Guardian {i}"),
                800.0,
                60.0 + i as f32 * 78.0,
            ));
        }
        views
    }
}

fn view(id: ActorId, label: &str, x: f32, y: f32) -> ActorView {
    ActorView {
        kind: id.kind,
        id,
        label: label.to_string(),
        x,
        y,
    }
}

fn preview(secret: &[u8]) -> String {
    match std::str::from_utf8(secret) {
        Ok(s) if s.chars().all(|c| !c.is_control() || c == '\n') => s.to_string(),
        _ => format!("<{} binary bytes>", secret.len()),
    }
}

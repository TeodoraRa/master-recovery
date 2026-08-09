//! Storage guardian state machine.
//!
//! A guardian holds one erasure-coded fragment of the *encrypted* payload and
//! one Shamir DEK share that is itself sealed under a key derived from A. It has
//! no A, so its stored material is inert on its own. It does not know the owner,
//! and it does not know which other guardians exist.
//!
//! It enforces two things nobody else can: the monotonic minimum delay, and the
//! permanence of a cancellation. On anything ambiguous it fails closed.

use std::collections::BTreeMap;

use gp_crypto::{DetRng, Ed25519KeyPair};
use gp_types::*;

use crate::convert;
use crate::verify::{
    verify_begin_certificate, verify_cancel_certificate, verify_release_certificate,
    ValidationContext,
};

/// Adversarial toggles used by the demo. Everything except `Honest` is a
/// deliberate protocol violation that the recovery client must catch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum GuardianBehavior {
    #[default]
    Honest,
    /// Returns a mangled `F_i`. Caught by the Merkle commitment.
    CorruptFragment,
    /// Returns a mangled `E_i`. Caught by the Merkle commitment.
    CorruptDekShare,
    /// Signs with the wrong key. Caught by the signature check.
    ForgeSignature,
    /// Accepts everything but never returns material. Caught by timeout, then
    /// replaced by another guardian.
    WithholdRelease,
    /// Ignores its own delay policy. Models a guardian in the compromised-set
    /// threat case: it releases early, but its `E_i` is still useless without A.
    IgnoresDelay,
}

#[derive(Debug)]
pub enum GuardianEvent {
    Begin {
        certificate: Box<BeginRecoveryCertificate>,
        now: Millis,
    },
    Cancel {
        certificate: Box<CancelCertificate>,
        now: Millis,
    },
    Release {
        certificate: Box<ReleaseCertificate>,
        now: Millis,
    },
    Tick {
        now: Millis,
    },
}

#[derive(Debug)]
pub enum GuardianAction {
    /// Begin accepted; the local delay is now running.
    Accepted {
        request_id: RequestId,
        not_before: Millis,
    },
    /// The delay elapsed. Visualization only — no material moves here.
    DelayElapsed { request_id: RequestId },
    /// Material released, sealed to the exact approved recipient.
    Released {
        request_id: RequestId,
        sealed: Box<KemSealedBox>,
    },
    /// A valid cancellation was observed. Permanent for this guardian.
    Cancelled { request_id: RequestId },
    Expired { request_id: RequestId },
    Rejected {
        request_id: Option<RequestId>,
        reason: String,
    },
}

pub struct GuardianCore {
    pub guardian_index: GuardianIndex,
    pub behavior: GuardianBehavior,
    keypair: Ed25519KeyPair,
    record: GuardianRecord,
    /// Requests this guardian has accepted a Begin certificate for.
    pending: BTreeMap<RequestId, PendingRecovery>,
    /// Request ids seen in any terminal or in-flight state. Replay protection:
    /// a request id is usable exactly once against this slot.
    seen: BTreeMap<RequestId, SlotRecoveryState>,
    rng: DetRng,
}

impl GuardianCore {
    pub fn new(record: GuardianRecord, keypair: Ed25519KeyPair, rng: DetRng) -> Self {
        GuardianCore {
            guardian_index: record.policy.guardian_index,
            behavior: GuardianBehavior::default(),
            keypair,
            record,
            pending: BTreeMap::new(),
            seen: BTreeMap::new(),
            rng,
        }
    }

    pub fn verifying_key(&self) -> Vec<u8> {
        self.keypair.public().to_vec()
    }

    pub fn slot_id(&self) -> SlotId {
        self.record.slot_id
    }

    pub fn pending(&self, id: &RequestId) -> Option<&PendingRecovery> {
        self.pending.get(id)
    }

    pub fn slot_state(&self, id: &RequestId) -> Option<SlotRecoveryState> {
        self.seen.get(id).copied()
    }

    fn ctx(&self) -> ValidationContext {
        ValidationContext::from(&self.record.policy)
    }

    pub fn handle(&mut self, event: GuardianEvent) -> Vec<GuardianAction> {
        match event {
            GuardianEvent::Begin { certificate, now } => self.on_begin(*certificate, now),
            GuardianEvent::Cancel { certificate, now } => self.on_cancel(*certificate, now),
            GuardianEvent::Release { certificate, now } => self.on_release(*certificate, now),
            GuardianEvent::Tick { now } => self.on_tick(now),
        }
    }

    fn on_begin(&mut self, cert: BeginRecoveryCertificate, now: Millis) -> Vec<GuardianAction> {
        let ctx = self.ctx();
        let id = cert.request.request_id;

        if let Err(e) = verify_begin_certificate(&ctx, &cert, now) {
            return vec![reject(Some(id), e)];
        }

        match self.seen.get(&id) {
            Some(SlotRecoveryState::Cancelled) => {
                return vec![reject(Some(id), ProtocolError::Cancelled)]
            }
            Some(SlotRecoveryState::Released) | Some(SlotRecoveryState::Expired) => {
                return vec![reject(Some(id), ProtocolError::Replay)]
            }
            Some(_) => {
                // Idempotent re-delivery is fine, but only for the identical
                // request. A different recipient under a known id is an attack.
                if let Some(p) = self.pending.get(&id) {
                    if p.recipient != cert.request.recovery_recipient_key {
                        return vec![reject(Some(id), ProtocolError::RecipientMismatch)];
                    }
                    return vec![GuardianAction::Accepted {
                        request_id: id,
                        not_before: p.not_before,
                    }];
                }
                return vec![reject(Some(id), ProtocolError::FailClosed)];
            }
            None => {}
        }

        let not_before = now.saturating_add(self.record.policy.minimum_recovery_delay_ms);
        let pending = PendingRecovery {
            request_id: id,
            config_id: cert.request.config_id,
            config_version: cert.request.config_version,
            recipient: cert.request.recovery_recipient_key.clone(),
            started_at_monotonic: now,
            not_before,
            expiry: cert.request.expiry,
            state: SlotRecoveryState::DelayPending,
        };
        self.pending.insert(id, pending);
        self.seen.insert(id, SlotRecoveryState::DelayPending);
        vec![GuardianAction::Accepted {
            request_id: id,
            not_before,
        }]
    }

    fn on_cancel(&mut self, cert: CancelCertificate, _now: Millis) -> Vec<GuardianAction> {
        let ctx = self.ctx();
        let id = cert.request_id;
        if let Err(e) = verify_cancel_certificate(&ctx, &cert) {
            return vec![reject(Some(id), e)];
        }
        if self.seen.get(&id) == Some(&SlotRecoveryState::Released) {
            // Too late to matter for this guardian, but still record it so the
            // request can never start again here.
            self.seen.insert(id, SlotRecoveryState::Cancelled);
            self.pending.remove(&id);
            return vec![GuardianAction::Cancelled { request_id: id }];
        }
        // A valid cancellation is permanent, even for a request this guardian
        // has never seen a Begin for — that is what stops a late Begin racing in.
        self.seen.insert(id, SlotRecoveryState::Cancelled);
        if let Some(p) = self.pending.get_mut(&id) {
            p.state = SlotRecoveryState::Cancelled;
        }
        vec![GuardianAction::Cancelled { request_id: id }]
    }

    fn on_tick(&mut self, now: Millis) -> Vec<GuardianAction> {
        let mut actions = Vec::new();
        for (id, p) in self.pending.iter_mut() {
            match p.state {
                SlotRecoveryState::DelayPending if now >= p.expiry => {
                    p.state = SlotRecoveryState::Expired;
                    actions.push(GuardianAction::Expired { request_id: *id });
                }
                SlotRecoveryState::DelayPending if now >= p.not_before => {
                    p.state = SlotRecoveryState::Releasable;
                    actions.push(GuardianAction::DelayElapsed { request_id: *id });
                }
                SlotRecoveryState::Releasable if now >= p.expiry => {
                    p.state = SlotRecoveryState::Expired;
                    actions.push(GuardianAction::Expired { request_id: *id });
                }
                _ => {}
            }
        }
        for a in &actions {
            if let GuardianAction::Expired { request_id } = a {
                self.seen.insert(*request_id, SlotRecoveryState::Expired);
            }
        }
        actions
    }

    fn on_release(&mut self, cert: ReleaseCertificate, now: Millis) -> Vec<GuardianAction> {
        let ctx = self.ctx();
        let id = cert.request.request_id;

        // Order matters: cancellation beats everything, then the delay, then the
        // certificate. Anything unexpected is a refusal, never a release.
        if self.seen.get(&id) == Some(&SlotRecoveryState::Cancelled) {
            return vec![reject(Some(id), ProtocolError::Cancelled)];
        }
        if self.seen.get(&id) == Some(&SlotRecoveryState::Released) {
            return vec![reject(Some(id), ProtocolError::Replay)];
        }
        let Some(pending) = self.pending.get(&id).cloned() else {
            // No Begin was ever accepted here: fail closed rather than guess.
            return vec![reject(Some(id), ProtocolError::NoBeginCertificate)];
        };
        if pending.state == SlotRecoveryState::Cancelled {
            return vec![reject(Some(id), ProtocolError::Cancelled)];
        }
        if now >= pending.expiry {
            return vec![reject(Some(id), ProtocolError::Expired {
                expiry: pending.expiry,
                now,
            })];
        }
        if pending.recipient != cert.request.recovery_recipient_key {
            return vec![reject(Some(id), ProtocolError::RecipientMismatch)];
        }
        if let Err(e) = verify_release_certificate(&ctx, &cert, now) {
            return vec![reject(Some(id), e)];
        }
        if now < pending.not_before && self.behavior != GuardianBehavior::IgnoresDelay {
            return vec![reject(Some(id), ProtocolError::DelayNotElapsed {
                not_before: pending.not_before,
                now,
            })];
        }
        if self.behavior == GuardianBehavior::WithholdRelease {
            return vec![reject(
                Some(id),
                ProtocolError::Malformed("guardian is withholding its contribution".into()),
            )];
        }

        // --- build the contribution -----------------------------------------
        let mut fragment = self.record.ciphertext_fragment.0.clone();
        let mut dek_share = self.record.encrypted_dek_share.clone();
        if self.behavior == GuardianBehavior::CorruptFragment && !fragment.is_empty() {
            fragment[0] ^= 0xff;
        }
        if self.behavior == GuardianBehavior::CorruptDekShare && !dek_share.ciphertext.is_empty() {
            dek_share.ciphertext.0[0] ^= 0xff;
        }

        let mut contribution = GuardianContribution {
            protocol_version: self.record.policy.protocol_version,
            config_id: self.record.policy.config_id,
            config_version: self.record.policy.config_version,
            request_id: id,
            guardian_index: self.guardian_index,
            recovery_recipient_key: cert.request.recovery_recipient_key.clone(),
            ciphertext_fragment: Blob(fragment),
            encrypted_dek_share: dek_share,
            merkle_path_proof: self.record.integrity_proof.clone(),
            guardian_signature: Blob(Vec::new()),
        };
        let transcript = gp_wire::guardian_contribution_transcript(&contribution);
        let signing_key = if self.behavior == GuardianBehavior::ForgeSignature {
            Ed25519KeyPair::from_seed([0xAA; 32])
        } else {
            self.keypair.clone()
        };
        contribution.guardian_signature = Blob(signing_key.sign(&transcript).to_vec());

        let body = match serde_json::to_vec(&contribution) {
            Ok(b) => b,
            Err(e) => {
                return vec![reject(
                    Some(id),
                    ProtocolError::Malformed(e.to_string()),
                )]
            }
        };
        // KEM + AEAD to the exact approved recipient. This is encryption only;
        // authenticity comes from `guardian_signature` above.
        let aad = gp_wire::contribution_seal_aad(&cert.request, self.guardian_index);
        let sealed = match gp_crypto::seal_to_recipient(
            cert.request.recovery_recipient_key.as_slice(),
            &body,
            &aad,
            &mut self.rng,
        ) {
            Ok(s) => s,
            Err(e) => return vec![reject(Some(id), ProtocolError::Crypto(e.to_string()))],
        };

        self.seen.insert(id, SlotRecoveryState::Released);
        if let Some(p) = self.pending.get_mut(&id) {
            p.state = SlotRecoveryState::Released;
        }
        vec![GuardianAction::Released {
            request_id: id,
            sealed: Box::new(convert::kem_sealed_to_types(&sealed)),
        }]
    }
}

fn reject(request_id: Option<RequestId>, e: ProtocolError) -> GuardianAction {
    GuardianAction::Rejected {
        request_id,
        reason: e.to_string(),
    }
}

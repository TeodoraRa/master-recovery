//! Recovery client state machine.
//!
//! Runs on a brand-new device that holds nothing. It generates a fresh one-time
//! recipient keypair, drives the full
//! `Created -> AwaitingApprovals -> Authorized -> DelayPending -> Releasing ->
//! Completed` path, and performs every plaintext reconstruction locally.
//!
//! Nothing here trusts the network: each signer contribution and each guardian
//! contribution is verified against the same transcripts guardians use, and an
//! invalid guardian response is turned into an erasure and replaced.

use std::collections::{BTreeMap, BTreeSet};

use gp_crypto::{DetRng, RecipientSecretKey};
use gp_types::*;
use zeroize::Zeroizing;

use crate::convert;
use crate::verify::{
    verify_cancel_certificate, verify_guardian_contribution, verify_signer_approval,
    ValidationContext,
};

#[derive(Debug)]
pub enum ClientEvent {
    SignerContribution(Box<SignerContribution>),
    ReleaseVote(Box<ReleaseVote>),
    GuardianSealed {
        guardian_index: GuardianIndex,
        sealed: Box<KemSealedBox>,
    },
    CancelObserved(Box<CancelCertificate>),
    Tick {
        now: Millis,
    },
}

#[derive(Debug)]
pub enum ClientAction {
    StateChanged(RecoveryState),
    /// Send the request to the signer mailboxes listed on the Recovery Card.
    SendRequest(Box<RecoveryRequest>),
    /// Threshold reached: start every guardian's local delay.
    SendBegin {
        certificate: Box<BeginRecoveryCertificate>,
        guardians: Vec<GuardianIndex>,
    },
    /// The delay elapsed: ask the signers for fresh release votes.
    RequestReleaseVotes(Box<RecoveryRequest>),
    SendRelease {
        certificate: Box<ReleaseCertificate>,
        guardians: Vec<GuardianIndex>,
    },
    /// A guardian response was rejected; pull in a replacement.
    RequestFromGuardian(GuardianIndex),
    Rejected {
        guardian_index: GuardianIndex,
        reason: String,
    },
    /// Plaintext, reconstructed locally. Never leaves this device.
    Recovered(Zeroizing<Vec<u8>>),
    Failed(String),
    Log(String),
}

/// A guardian contribution that passed every check.
struct VerifiedContribution {
    fragment: Vec<u8>,
    encrypted_dek_share: SealedBox,
}

pub struct RecoveryClientCore {
    pub state: RecoveryState,
    capsule: ConfigCapsule,
    card: RecoveryCard,
    request: RecoveryRequest,
    recipient: RecipientSecretKey,

    approvals: BTreeMap<SignerIndex, SignerApproval>,
    a_shares: BTreeMap<SignerIndex, Vec<u8>>,
    authorization_key: Option<Zeroizing<[u8; 32]>>,
    descriptor: Option<RecoveryDescriptor>,

    release_votes: BTreeMap<SignerIndex, ReleaseVote>,
    release_requested: bool,

    contributions: BTreeMap<GuardianIndex, VerifiedContribution>,
    rejected: BTreeSet<GuardianIndex>,
    asked: BTreeSet<GuardianIndex>,

    not_before: Option<Millis>,
}

impl RecoveryClientCore {
    /// Build a request for this configuration. A fresh recipient keypair is
    /// generated here and nowhere else; the decapsulation key never leaves.
    pub fn new(
        card: RecoveryCard,
        capsule: ConfigCapsule,
        now: Millis,
        lifetime_ms: Millis,
        mut rng: DetRng,
    ) -> Self {
        let (recipient, public) = RecipientSecretKey::generate(&mut rng);
        let request = RecoveryRequest {
            protocol_version: capsule.protocol_version,
            crypto_suite: gp_crypto::CRYPTO_SUITE.to_string(),
            config_id: capsule.config_id,
            config_version: capsule.config_version,
            request_id: RequestId(rng.array()),
            recovery_recipient_key: Blob(public),
            requested_at: now,
            nonce: Nonce(rng.array()),
            expiry: now.saturating_add(lifetime_ms.min(capsule.replay_protection.max_request_lifetime_ms)),
        };
        RecoveryClientCore {
            state: RecoveryState::Created,
            capsule,
            card,
            request,
            recipient,
            approvals: BTreeMap::new(),
            a_shares: BTreeMap::new(),
            authorization_key: None,
            descriptor: None,
            release_votes: BTreeMap::new(),
            release_requested: false,
            contributions: BTreeMap::new(),
            rejected: BTreeSet::new(),
            asked: BTreeSet::new(),
            not_before: None,
        }
    }

    pub fn request(&self) -> &RecoveryRequest {
        &self.request
    }

    pub fn card(&self) -> &RecoveryCard {
        &self.card
    }

    /// Guardian routing, available only after A has been reconstructed. Before
    /// that the roster is sealed and this returns `None` — which is the whole
    /// point of putting it in the descriptor.
    pub fn descriptor(&self) -> Option<&RecoveryDescriptor> {
        self.descriptor.as_ref()
    }

    pub fn approvals_collected(&self) -> usize {
        self.approvals.len()
    }

    pub fn valid_contributions(&self) -> usize {
        self.contributions.len()
    }

    pub fn rejected_guardians(&self) -> Vec<GuardianIndex> {
        self.rejected.iter().copied().collect()
    }

    fn ctx(&self) -> ValidationContext {
        ValidationContext::from(&self.capsule)
    }

    /// Emit the request to the signer mailboxes on the card.
    pub fn start(&mut self) -> Vec<ClientAction> {
        if self.state != RecoveryState::Created {
            return vec![];
        }
        self.state = RecoveryState::AwaitingApprovals;
        vec![
            ClientAction::Log(format!(
                "fresh recovery recipient generated; request {} covers {} signer mailboxes",
                self.request.request_id.short(),
                self.card.signer_mailboxes.len()
            )),
            ClientAction::SendRequest(Box::new(self.request.clone())),
            ClientAction::StateChanged(RecoveryState::AwaitingApprovals),
        ]
    }

    pub fn handle(&mut self, event: ClientEvent) -> Vec<ClientAction> {
        if self.state.is_terminal() {
            return vec![];
        }
        match event {
            ClientEvent::SignerContribution(c) => self.on_signer_contribution(*c),
            ClientEvent::ReleaseVote(v) => self.on_release_vote(*v),
            ClientEvent::GuardianSealed {
                guardian_index,
                sealed,
            } => self.on_guardian_sealed(guardian_index, *sealed),
            ClientEvent::CancelObserved(c) => self.on_cancel(*c),
            ClientEvent::Tick { now } => self.on_tick(now),
        }
    }

    // -- signer phase --------------------------------------------------------

    fn on_signer_contribution(&mut self, c: SignerContribution) -> Vec<ClientAction> {
        if self.state != RecoveryState::AwaitingApprovals {
            return vec![];
        }
        // The contribution must be for *our* exact request, byte for byte.
        if c.request != self.request {
            return vec![ClientAction::Log(
                "discarded a signer contribution bound to a different request".into(),
            )];
        }
        let idx = c.approval.signer_index;
        if self.approvals.contains_key(&idx) {
            return vec![ClientAction::Log(format!(
                "discarded duplicate contribution from signer {idx}"
            ))];
        }
        if let Err(e) = verify_signer_approval(&self.ctx(), &self.request, &c.approval) {
            return vec![ClientAction::Log(format!(
                "signer {idx} contribution rejected: {e}"
            ))];
        }

        let aad = gp_wire::signer_a_share_aad(&self.request, idx);
        let sealed = match convert::kem_sealed_from_types(&c.encrypted_a_share) {
            Ok(s) => s,
            Err(e) => return vec![ClientAction::Log(format!("signer {idx}: {e}"))],
        };
        let share = match gp_crypto::open_from_recipient(&self.recipient, &sealed, &aad) {
            Ok(s) => s,
            Err(e) => {
                return vec![ClientAction::Log(format!(
                    "signer {idx} A share failed to decrypt to this recipient: {e}"
                ))]
            }
        };

        self.approvals.insert(idx, c.approval);
        self.a_shares.insert(idx, share);

        let mut actions = vec![ClientAction::Log(format!(
            "signer {idx} approved ({}/{} needed)",
            self.approvals.len(),
            self.capsule.thresholds.signer_threshold
        ))];
        if self.approvals.len() as u16 >= self.capsule.thresholds.signer_threshold {
            actions.extend(self.authorize());
        }
        actions
    }

    /// Reconstruct A, then unseal the Recovery Descriptor with it.
    fn authorize(&mut self) -> Vec<ClientAction> {
        let shares: Vec<gp_crypto::ShamirShare> = self
            .a_shares
            .values()
            .map(|v| convert::to_share(v))
            .collect();
        let a = match gp_crypto::shamir_combine(&shares, self.capsule.thresholds.signer_threshold) {
            Ok(a) => a,
            Err(e) => return vec![ClientAction::Failed(format!("could not reconstruct A: {e}"))],
        };
        if a.len() != 32 {
            return vec![ClientAction::Failed(
                "reconstructed A has the wrong length".into(),
            )];
        }
        let mut a32 = Zeroizing::new([0u8; 32]);
        a32.copy_from_slice(&a);

        let ctx = gp_wire::descriptor_kdf_context(&self.capsule.config_id, self.capsule.config_version);
        let refs: Vec<&[u8]> = ctx.iter().map(|v| v.as_slice()).collect();
        let k_desc = gp_crypto::derive_key(a32.as_ref(), gp_wire::DOM_RECOVERY_DESCRIPTOR, &refs);
        let sealed = match convert::sealed_box_to_aead(&self.capsule.encrypted_recovery_descriptor) {
            Ok(s) => s,
            Err(e) => return vec![ClientAction::Failed(e.to_string())],
        };
        let aad = gp_wire::descriptor_aad(&self.capsule.config_id, self.capsule.config_version);
        // If A were wrong, this AEAD open is where it fails — loudly, not silently.
        let plain = match sealed.open(&k_desc, &aad) {
            Ok(p) => p,
            Err(e) => {
                return vec![ClientAction::Failed(format!(
                    "recovery descriptor did not authenticate under the reconstructed A: {e}"
                ))]
            }
        };
        let descriptor: RecoveryDescriptor = match serde_json::from_slice(&plain) {
            Ok(d) => d,
            Err(e) => return vec![ClientAction::Failed(format!("malformed descriptor: {e}"))],
        };
        if descriptor.config_id != self.capsule.config_id
            || descriptor.config_version != self.capsule.config_version
            || descriptor.guardian_material_commitment != self.capsule.guardian_material_commitment
        {
            return vec![ClientAction::Failed(
                "descriptor does not match the capsule it was sealed in".into(),
            )];
        }

        let guardians: Vec<GuardianIndex> =
            descriptor.guardians.iter().map(|g| g.guardian_index).collect();
        self.authorization_key = Some(a32);
        self.descriptor = Some(descriptor);
        self.state = RecoveryState::Authorized;

        let certificate = BeginRecoveryCertificate {
            request: self.request.clone(),
            approvals: self.approvals.values().cloned().collect(),
        };
        let mut actions = vec![
            ClientAction::Log(format!(
                "A reconstructed from {} shares; descriptor unsealed, {} guardians discovered privately",
                self.a_shares.len(),
                guardians.len()
            )),
            ClientAction::StateChanged(RecoveryState::Authorized),
            ClientAction::SendBegin {
                certificate: Box::new(certificate),
                guardians,
            },
        ];
        self.state = RecoveryState::DelayPending;
        actions.push(ClientAction::StateChanged(RecoveryState::DelayPending));
        actions
    }

    // -- delay, release, cancellation ---------------------------------------

    fn on_tick(&mut self, now: Millis) -> Vec<ClientAction> {
        let mut actions = Vec::new();
        if now >= self.request.expiry {
            self.state = RecoveryState::Expired;
            return vec![
                ClientAction::Log("recovery request expired".into()),
                ClientAction::StateChanged(RecoveryState::Expired),
            ];
        }
        if self.state == RecoveryState::DelayPending {
            if self.not_before.is_none() {
                self.not_before = Some(now.saturating_add(self.capsule.minimum_recovery_delay_ms));
            }
            if !self.release_requested && now >= self.not_before.unwrap_or(u64::MAX) {
                self.release_requested = true;
                actions.push(ClientAction::Log(
                    "minimum delay elapsed; requesting fresh release votes".into(),
                ));
                actions.push(ClientAction::RequestReleaseVotes(Box::new(
                    self.request.clone(),
                )));
            }
        }
        actions
    }

    /// Called by the host when the Begin certificate has actually gone out, so
    /// the client's delay estimate starts from the same moment the guardians do.
    pub fn note_begin_sent(&mut self, now: Millis) {
        self.not_before = Some(now.saturating_add(self.capsule.minimum_recovery_delay_ms));
    }

    fn on_release_vote(&mut self, vote: ReleaseVote) -> Vec<ClientAction> {
        if self.state != RecoveryState::DelayPending {
            return vec![];
        }
        if vote.request_id != self.request.request_id
            || vote.recovery_recipient_key != self.request.recovery_recipient_key
            || vote.nonce != self.request.nonce
        {
            return vec![ClientAction::Log(
                "discarded a release vote that was not bound to this request".into(),
            )];
        }
        let idx = vote.signer_index;
        if self.release_votes.contains_key(&idx) {
            return vec![];
        }
        if let Err(e) = crate::verify::verify_signer_membership(
            &self.ctx(),
            idx,
            vote.verifying_key.as_slice(),
            &vote.signer_membership_proof,
        ) {
            return vec![ClientAction::Log(format!("release vote from {idx}: {e}"))];
        }
        if gp_crypto::sign::verify(
            vote.verifying_key.as_slice(),
            &gp_wire::release_vote_transcript(&vote),
            vote.signer_signature.as_slice(),
        )
        .is_err()
        {
            return vec![ClientAction::Log(format!(
                "release vote from signer {idx} had a bad signature"
            ))];
        }
        self.release_votes.insert(idx, vote);

        let mut actions = vec![ClientAction::Log(format!(
            "release vote {}/{}",
            self.release_votes.len(),
            self.capsule.thresholds.signer_threshold
        ))];
        if self.release_votes.len() as u16 >= self.capsule.thresholds.signer_threshold {
            let k = self.capsule.thresholds.guardian_threshold as usize;
            let targets: Vec<GuardianIndex> = self
                .descriptor
                .as_ref()
                .map(|d| d.guardians.iter().map(|g| g.guardian_index).take(k).collect())
                .unwrap_or_default();
            self.asked.extend(targets.iter().copied());
            self.state = RecoveryState::Releasing;
            actions.push(ClientAction::StateChanged(RecoveryState::Releasing));
            actions.push(ClientAction::SendRelease {
                certificate: Box::new(ReleaseCertificate {
                    request: self.request.clone(),
                    votes: self.release_votes.values().cloned().collect(),
                }),
                guardians: targets,
            });
        }
        actions
    }

    fn on_cancel(&mut self, cert: CancelCertificate) -> Vec<ClientAction> {
        if cert.request_id != self.request.request_id {
            return vec![];
        }
        if let Err(e) = verify_cancel_certificate(&self.ctx(), &cert) {
            return vec![ClientAction::Log(format!(
                "ignored an invalid cancellation certificate: {e}"
            ))];
        }
        self.state = RecoveryState::Cancelled;
        vec![
            ClientAction::Log(format!(
                "threshold cancellation observed ({} votes); this request is permanently dead",
                cert.votes.len()
            )),
            ClientAction::StateChanged(RecoveryState::Cancelled),
        ]
    }

    // -- guardian phase and final reconstruction -----------------------------

    fn on_guardian_sealed(
        &mut self,
        guardian_index: GuardianIndex,
        sealed: KemSealedBox,
    ) -> Vec<ClientAction> {
        if self.state != RecoveryState::Releasing {
            return vec![];
        }
        if self.contributions.contains_key(&guardian_index) {
            return vec![];
        }
        match self.try_accept(guardian_index, sealed) {
            Ok(()) => {
                let mut actions = vec![ClientAction::Log(format!(
                    "guardian {guardian_index} contribution verified ({}/{} needed)",
                    self.contributions.len(),
                    self.capsule.thresholds.guardian_threshold
                ))];
                if self.contributions.len() as u16 >= self.capsule.thresholds.guardian_threshold {
                    actions.extend(self.reconstruct());
                }
                actions
            }
            Err(reason) => {
                self.rejected.insert(guardian_index);
                let mut actions = vec![ClientAction::Rejected {
                    guardian_index,
                    reason,
                }];
                actions.extend(self.request_replacement());
                actions
            }
        }
    }

    /// Treat a rejected contribution as an erasure and pull in the next guardian
    /// that has not been asked yet.
    fn request_replacement(&mut self) -> Vec<ClientAction> {
        let Some(descriptor) = self.descriptor.as_ref() else {
            return vec![];
        };
        let need = self.capsule.thresholds.guardian_threshold as usize;
        // Computed from the filtered set rather than by subtracting counts: a
        // guardian can be in both `rejected` and `contributions` if it answered
        // late, and subtracting would underflow.
        let outstanding = self.outstanding_guardians().len();
        if self.contributions.len() + outstanding >= need {
            return vec![];
        }
        let next = descriptor
            .guardians
            .iter()
            .map(|g| g.guardian_index)
            .find(|i| !self.asked.contains(i));
        match next {
            Some(i) => {
                self.asked.insert(i);
                vec![
                    ClientAction::Log(format!(
                        "erasure recorded; requesting replacement contribution from guardian {i}"
                    )),
                    ClientAction::RequestFromGuardian(i),
                ]
            }
            None => vec![ClientAction::Log(
                "no unqueried guardians remain; waiting on outstanding responses".into(),
            )],
        }
    }

    /// Ask one more guardian even though nothing was rejected — used when a
    /// guardian times out rather than answering.
    pub fn escalate_to_next_guardian(&mut self) -> Vec<ClientAction> {
        self.request_replacement()
    }

    /// Guardians that were asked but have not produced a valid contribution —
    /// whether they are still pending or were already written off. A host that
    /// retransmits should keep talking to all of them: being written off once is
    /// not a reason to stop trying, only a reason to ask someone else as well.
    pub fn unfulfilled_guardians(&self) -> Vec<GuardianIndex> {
        self.asked
            .iter()
            .filter(|i| !self.contributions.contains_key(i))
            .copied()
            .collect()
    }

    /// Guardians that were asked and have neither answered nor been rejected.
    pub fn outstanding_guardians(&self) -> Vec<GuardianIndex> {
        self.asked
            .iter()
            .filter(|i| !self.contributions.contains_key(i) && !self.rejected.contains(i))
            .copied()
            .collect()
    }

    /// A guardian went quiet. Silence is an erasure like any other: record it and
    /// pull in a replacement. Availability cannot be cryptographically forced, so
    /// this is the only correct response.
    pub fn note_guardian_timeout(&mut self, idx: GuardianIndex) -> Vec<ClientAction> {
        if self.state != RecoveryState::Releasing
            || self.contributions.contains_key(&idx)
            || self.rejected.contains(&idx)
        {
            return vec![];
        }
        self.rejected.insert(idx);
        let mut actions = vec![ClientAction::Rejected {
            guardian_index: idx,
            reason: "no response before the timeout".into(),
        }];
        actions.extend(self.request_replacement());
        actions
    }

    fn try_accept(
        &mut self,
        guardian_index: GuardianIndex,
        sealed: KemSealedBox,
    ) -> Result<(), String> {
        let aad = gp_wire::contribution_seal_aad(&self.request, guardian_index);
        let sealed = convert::kem_sealed_from_types(&sealed).map_err(|e| e.to_string())?;
        let body = gp_crypto::open_from_recipient(&self.recipient, &sealed, &aad)
            .map_err(|e| format!("not sealed to this recovery recipient: {e}"))?;
        let contribution: GuardianContribution =
            serde_json::from_slice(&body).map_err(|e| format!("malformed contribution: {e}"))?;
        if contribution.guardian_index != guardian_index {
            return Err("guardian index does not match the queried slot".into());
        }

        let descriptor = self.descriptor.as_ref().ok_or("descriptor not yet unsealed")?;
        let entry = descriptor
            .guardians
            .iter()
            .find(|g| g.guardian_index == guardian_index)
            .ok_or("guardian is not in the descriptor")?;

        verify_guardian_contribution(
            &ValidationContext::from(&self.capsule),
            &self.request,
            &contribution,
            entry.verifying_key.as_slice(),
            &self.capsule.guardian_material_commitment,
        )
        .map_err(|e| e.to_string())?;

        self.contributions.insert(
            guardian_index,
            VerifiedContribution {
                fragment: contribution.ciphertext_fragment.0,
                encrypted_dek_share: contribution.encrypted_dek_share,
            },
        );
        // A guardian we had written off as unresponsive can still answer late.
        // A valid contribution is valid whenever it arrives.
        self.rejected.remove(&guardian_index);
        Ok(())
    }

    /// Local, final reconstruction. Every step happens on this device.
    fn reconstruct(&mut self) -> Vec<ClientAction> {
        let Some(a) = self.authorization_key.as_ref() else {
            return vec![ClientAction::Failed("A is not available".into())];
        };
        let Some(descriptor) = self.descriptor.as_ref() else {
            return vec![ClientAction::Failed("descriptor is not available".into())];
        };
        let t = self.capsule.thresholds;

        // 1. A -> K_i -> D_i
        let mut d_shares = Vec::new();
        for (idx, c) in &self.contributions {
            let ctx = gp_wire::guardian_share_kdf_context(
                &self.capsule.config_id,
                self.capsule.config_version,
                *idx,
            );
            let refs: Vec<&[u8]> = ctx.iter().map(|v| v.as_slice()).collect();
            let k_i = gp_crypto::derive_key(a.as_ref(), gp_wire::DOM_GUARDIAN_DEK_SHARE, &refs);
            let aad = gp_wire::guardian_share_aad(
                &self.capsule.config_id,
                self.capsule.config_version,
                *idx,
            );
            let sealed = match convert::sealed_box_to_aead(&c.encrypted_dek_share) {
                Ok(s) => s,
                Err(e) => return vec![ClientAction::Failed(e.to_string())],
            };
            match sealed.open(&k_i, &aad) {
                Ok(d) => d_shares.push(gp_crypto::ShamirShare(d)),
                Err(e) => {
                    return vec![ClientAction::Failed(format!(
                        "encrypted DEK share from guardian {idx} did not authenticate under A: {e}"
                    ))]
                }
            }
        }

        // 2. k D_i -> DEK
        let dek = match gp_crypto::shamir_combine(&d_shares, t.guardian_threshold) {
            Ok(d) => d,
            Err(e) => return vec![ClientAction::Failed(format!("DEK reconstruction failed: {e}"))],
        };
        if dek.len() != 32 {
            return vec![ClientAction::Failed("reconstructed DEK has the wrong length".into())];
        }
        let mut dek32 = Zeroizing::new([0u8; 32]);
        dek32.copy_from_slice(&dek);

        // 3. k F_i -> C
        let mut shards: Vec<Option<Vec<u8>>> = vec![None; t.guardian_count as usize];
        for (idx, c) in &self.contributions {
            if (*idx as usize) < shards.len() {
                shards[*idx as usize] = Some(c.fragment.clone());
            }
        }
        let c_bytes = match gp_crypto::rs_reconstruct(
            shards,
            descriptor.erasure.data_shards,
            descriptor.erasure.total_shards,
            descriptor.ciphertext_len as usize,
        ) {
            Ok(c) => c,
            Err(e) => {
                return vec![ClientAction::Failed(format!(
                    "ciphertext reconstruction failed: {e}"
                ))]
            }
        };

        // 4. DEK + C -> secret
        let sealed = match convert::bytes_to_sealed(&c_bytes) {
            Ok(s) => s,
            Err(e) => return vec![ClientAction::Failed(e.to_string())],
        };
        let aad = gp_wire::payload_aad(&self.capsule.config_id, self.capsule.config_version);
        let secret = match sealed.open(&dek32, &aad) {
            Ok(s) => Zeroizing::new(s),
            Err(e) => {
                return vec![ClientAction::Failed(format!(
                    "payload did not authenticate under the reconstructed DEK: {e}"
                ))]
            }
        };

        // 5. Drop everything that is no longer needed. `Zeroizing` wipes A, the
        // DEK and the D_i shares; the recipient decapsulation key is wiped when
        // this core is dropped.
        self.authorization_key = None;
        self.a_shares.clear();

        self.state = RecoveryState::Completed;
        vec![
            ClientAction::Log(format!(
                "reconstructed {} bytes locally from {} guardian contributions",
                secret.len(),
                self.contributions.len()
            )),
            ClientAction::Recovered(secret),
            ClientAction::StateChanged(RecoveryState::Completed),
        ]
    }
}

//! Protocol-level security tests.
//!
//! These drive the real cores directly, with no network in the way, and check
//! the invariants from `SECURITY.md` one at a time.

use gp_core::verify::*;
use gp_core::*;
use gp_crypto::{Aead, DetRng, Ed25519KeyPair};
use gp_types::*;

const NOW: Millis = 1_000;
const DELAY: Millis = 5_000;

struct World {
    out: SetupOutput,
    signers: Vec<SignerCore>,
    guardians: Vec<GuardianCore>,
    signer_keys: Vec<Ed25519KeyPair>,
}

fn thresholds() -> Thresholds {
    Thresholds {
        signer_count: 3,
        signer_threshold: 2,
        cancellation_threshold: 2,
        guardian_count: 8,
        guardian_threshold: 5,
    }
}

fn build(secret: &[u8]) -> World {
    let mut rng = DetRng::from_u64(7);
    let t = thresholds();
    let signer_keys: Vec<Ed25519KeyPair> = (0..t.signer_count)
        .map(|i| Ed25519KeyPair::generate(&mut rng.child("s", i as u64)))
        .collect();
    let guardian_keys: Vec<Ed25519KeyPair> = (0..t.guardian_count)
        .map(|i| Ed25519KeyPair::generate(&mut rng.child("g", i as u64)))
        .collect();
    let enrollment = Enrollment {
        signer_verifying_keys: signer_keys.iter().map(|k| k.public().to_vec()).collect(),
        signer_mailboxes: (0..t.signer_count).map(|i| MailboxHandle([i as u8; 16])).collect(),
        guardian_verifying_keys: guardian_keys.iter().map(|k| k.public().to_vec()).collect(),
        guardian_mailboxes: (0..t.guardian_count)
            .map(|i| MailboxHandle([0x80 | i as u8; 16]))
            .collect(),
    };
    let params = SetupParams {
        thresholds: t,
        minimum_recovery_delay_ms: DELAY,
        replay_protection: ReplayParams {
            max_request_lifetime_ms: 100_000,
            min_request_spacing_ms: 0,
        },
        production: false,
    };
    let out = setup(secret, &params, &enrollment, &mut rng.child("setup", 0)).unwrap();
    let signers = out
        .signer_packages
        .iter()
        .enumerate()
        .map(|(i, p)| SignerCore::new(p.clone(), signer_keys[i].clone(), rng.child("sr", i as u64)))
        .collect();
    let guardians = out
        .guardian_records
        .iter()
        .enumerate()
        .map(|(i, r)| {
            GuardianCore::new(r.clone(), guardian_keys[i].clone(), rng.child("gr", i as u64))
        })
        .collect();
    World {
        out,
        signers,
        guardians,
        signer_keys,
    }
}

fn client(w: &World, seed: u64) -> RecoveryClientCore {
    RecoveryClientCore::new(
        w.out.card.clone(),
        w.out.capsule.clone(),
        NOW,
        60_000,
        DetRng::from_u64(seed),
    )
}

/// Drive the signer phase and return the client, authorized.
fn authorize(w: &mut World, c: &mut RecoveryClientCore) {
    c.start();
    let request = c.request().clone();
    for i in 0..w.out.capsule.thresholds.signer_threshold as usize {
        for action in w.signers[i].handle(SignerEvent::Request {
            request: request.clone(),
            now: NOW,
        }) {
            if let SignerAction::Contribute(contribution) = action {
                c.handle(ClientEvent::SignerContribution(contribution));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Setup separation
// ---------------------------------------------------------------------------

#[test]
fn guardians_never_hold_a_plaintext_dek_share_or_the_secret() {
    let secret = b"a very memorable passphrase";
    let w = build(secret);
    for record in &w.out.guardian_records {
        let blob = serde_json::to_vec(record).unwrap();
        let hay = String::from_utf8_lossy(&blob).to_lowercase();
        let needle = gp_types::hex::encode(secret);
        assert!(!hay.contains(&needle), "plaintext secret found in a guardian record");
        let dek_hex = gp_types::hex::encode(w.out.data_encryption_key.as_ref());
        assert!(!hay.contains(&dek_hex), "the DEK appears in a guardian record");
        let a_hex = gp_types::hex::encode(w.out.authorization_key.as_ref());
        assert!(!hay.contains(&a_hex), "A appears in a guardian record");
    }
}

#[test]
fn the_config_capsule_holds_no_key_material_and_no_roster() {
    let w = build(b"secret");
    let blob = serde_json::to_string(&w.out.capsule).unwrap();
    assert!(!blob.contains(&gp_types::hex::encode(w.out.authorization_key.as_ref())));
    assert!(!blob.contains(&gp_types::hex::encode(w.out.data_encryption_key.as_ref())));
    for g in &w.out.descriptor.guardians {
        assert!(
            !blob.contains(&g.slot_id.to_string()),
            "a guardian slot id leaked into the public capsule"
        );
    }
}

#[test]
fn a_production_configuration_cannot_undercut_the_24_hour_delay() {
    let mut rng = DetRng::from_u64(1);
    let t = thresholds();
    let enrollment = Enrollment {
        signer_verifying_keys: (0..t.signer_count).map(|_| vec![0u8; 32]).collect(),
        signer_mailboxes: (0..t.signer_count).map(|i| MailboxHandle([i as u8; 16])).collect(),
        guardian_verifying_keys: (0..t.guardian_count).map(|_| vec![0u8; 32]).collect(),
        guardian_mailboxes: (0..t.guardian_count).map(|i| MailboxHandle([i as u8; 16])).collect(),
    };
    let params = SetupParams {
        thresholds: t,
        minimum_recovery_delay_ms: 60_000,
        replay_protection: ReplayParams::default(),
        production: true,
    };
    assert!(setup(b"s", &params, &enrollment, &mut rng).is_err());

    let ok = SetupParams {
        minimum_recovery_delay_ms: PRODUCTION_MIN_RECOVERY_DELAY_MS,
        ..params
    };
    assert!(setup(b"s", &ok, &enrollment, &mut rng).is_ok());
}

// ---------------------------------------------------------------------------
// A, and the A-derived share wrapping
// ---------------------------------------------------------------------------

fn open_share_with(a: &[u8; 32], w: &World, index: GuardianIndex) -> bool {
    let capsule = &w.out.capsule;
    let ctx = gp_wire::guardian_share_kdf_context(&capsule.config_id, capsule.config_version, index);
    let refs: Vec<&[u8]> = ctx.iter().map(|v| v.as_slice()).collect();
    let k = gp_crypto::derive_key(a, gp_wire::DOM_GUARDIAN_DEK_SHARE, &refs);
    let sealed = &w.out.guardian_records[index as usize].encrypted_dek_share;
    let aead = Aead {
        nonce: sealed.nonce.as_slice().try_into().unwrap(),
        ciphertext: sealed.ciphertext.0.clone(),
    };
    let aad = gp_wire::guardian_share_aad(&capsule.config_id, capsule.config_version, index);
    aead.open(&k, &aad).is_ok()
}

#[test]
fn the_correct_a_opens_every_encrypted_dek_share() {
    let w = build(b"secret");
    for i in 0..w.out.capsule.thresholds.guardian_count {
        assert!(open_share_with(&w.out.authorization_key, &w, i));
    }
}

#[test]
fn a_wrong_a_opens_nothing() {
    let w = build(b"secret");
    let mut wrong = *w.out.authorization_key;
    wrong[0] ^= 1;
    for i in 0..w.out.capsule.thresholds.guardian_count {
        assert!(!open_share_with(&wrong, &w, i), "guardian {i} opened under a wrong A");
    }
}

#[test]
fn a_share_context_is_bound_to_config_version_and_index() {
    let w = build(b"secret");
    let capsule = &w.out.capsule;
    let a = &w.out.authorization_key;
    let sealed = &w.out.guardian_records[3].encrypted_dek_share;
    let aead = Aead {
        nonce: sealed.nonce.as_slice().try_into().unwrap(),
        ciphertext: sealed.ciphertext.0.clone(),
    };

    // Right key, wrong index in the associated data.
    let ctx = gp_wire::guardian_share_kdf_context(&capsule.config_id, capsule.config_version, 3);
    let refs: Vec<&[u8]> = ctx.iter().map(|v| v.as_slice()).collect();
    let k = gp_crypto::derive_key(a.as_ref(), gp_wire::DOM_GUARDIAN_DEK_SHARE, &refs);
    let wrong_index_aad =
        gp_wire::guardian_share_aad(&capsule.config_id, capsule.config_version, 4);
    assert!(aead.open(&k, &wrong_index_aad).is_err());

    // Wrong index in the key derivation.
    let ctx4 = gp_wire::guardian_share_kdf_context(&capsule.config_id, capsule.config_version, 4);
    let refs4: Vec<&[u8]> = ctx4.iter().map(|v| v.as_slice()).collect();
    let k4 = gp_crypto::derive_key(a.as_ref(), gp_wire::DOM_GUARDIAN_DEK_SHARE, &refs4);
    let right_aad = gp_wire::guardian_share_aad(&capsule.config_id, capsule.config_version, 3);
    assert!(aead.open(&k4, &right_aad).is_err());

    // Bumped config version.
    let ctx_v2 = gp_wire::guardian_share_kdf_context(&capsule.config_id, capsule.config_version + 1, 3);
    let refs_v2: Vec<&[u8]> = ctx_v2.iter().map(|v| v.as_slice()).collect();
    let k_v2 = gp_crypto::derive_key(a.as_ref(), gp_wire::DOM_GUARDIAN_DEK_SHARE, &refs_v2);
    assert!(aead.open(&k_v2, &right_aad).is_err());
}

#[test]
fn the_recovery_descriptor_only_opens_under_the_real_a() {
    let w = build(b"secret");
    let capsule = &w.out.capsule;
    let sealed = &capsule.encrypted_recovery_descriptor;
    let aead = Aead {
        nonce: sealed.nonce.as_slice().try_into().unwrap(),
        ciphertext: sealed.ciphertext.0.clone(),
    };
    let aad = gp_wire::descriptor_aad(&capsule.config_id, capsule.config_version);
    let ctx = gp_wire::descriptor_kdf_context(&capsule.config_id, capsule.config_version);
    let refs: Vec<&[u8]> = ctx.iter().map(|v| v.as_slice()).collect();

    let right = gp_crypto::derive_key(
        w.out.authorization_key.as_ref(),
        gp_wire::DOM_RECOVERY_DESCRIPTOR,
        &refs,
    );
    assert!(aead.open(&right, &aad).is_ok());

    let mut wrong_a = *w.out.authorization_key;
    wrong_a[31] ^= 0x80;
    let wrong = gp_crypto::derive_key(&wrong_a, gp_wire::DOM_RECOVERY_DESCRIPTOR, &refs);
    assert!(aead.open(&wrong, &aad).is_err());
}

// ---------------------------------------------------------------------------
// Recipient binding and replay
// ---------------------------------------------------------------------------

#[test]
fn swapping_the_recovery_recipient_invalidates_every_approval() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    c.start();
    let request = c.request().clone();
    let contribution = match w.signers[0]
        .handle(SignerEvent::Request {
            request: request.clone(),
            now: NOW,
        })
        .remove(0)
    {
        SignerAction::Contribute(c) => *c,
        other => panic!("expected a contribution, got {other:?}"),
    };

    let ctx = ValidationContext::from(&w.out.capsule);
    assert!(verify_signer_approval(&ctx, &request, &contribution.approval).is_ok());

    // A relay substitutes its own recipient key. The approval stops verifying.
    let mut tampered = request.clone();
    tampered.recovery_recipient_key = Blob(vec![0x11; gp_crypto::RECIPIENT_KEY_LEN]);
    assert_eq!(
        verify_signer_approval(&ctx, &tampered, &contribution.approval),
        Err(ProtocolError::BadSignerSignature(0))
    );
}

#[test]
fn an_approval_for_one_request_cannot_be_lifted_onto_another() {
    let mut w = build(b"secret");
    let mut first = client(&w, 1);
    first.start();
    let contribution = match w.signers[0]
        .handle(SignerEvent::Request {
            request: first.request().clone(),
            now: NOW,
        })
        .remove(0)
    {
        SignerAction::Contribute(c) => c,
        other => panic!("{other:?}"),
    };

    // A second, independent recovery attempt with its own fresh recipient.
    let mut second = client(&w, 2);
    second.start();
    assert_ne!(first.request().request_id, second.request().request_id);
    second.handle(ClientEvent::SignerContribution(contribution));
    assert_eq!(second.approvals_collected(), 0);
}

#[test]
fn a_stale_config_version_is_rejected() {
    let w = build(b"secret");
    let c = client(&w, 1);
    let ctx = ValidationContext::from(&w.out.capsule);
    let mut stale = c.request().clone();
    stale.config_version = w.out.capsule.config_version + 1;
    assert!(matches!(
        check_request(&ctx, &stale, NOW),
        Err(ProtocolError::StaleConfigVersion { .. })
    ));

    let mut wrong_config = c.request().clone();
    wrong_config.config_id = ConfigId([9u8; 32]);
    assert_eq!(
        check_request(&ctx, &wrong_config, NOW),
        Err(ProtocolError::WrongConfigId)
    );
}

#[test]
fn an_expired_request_is_rejected() {
    let w = build(b"secret");
    let c = client(&w, 1);
    let ctx = ValidationContext::from(&w.out.capsule);
    let req = c.request().clone();
    assert!(check_request(&ctx, &req, NOW).is_ok());
    assert!(matches!(
        check_request(&ctx, &req, req.expiry),
        Err(ProtocolError::Expired { .. })
    ));
}

#[test]
fn a_request_that_outlives_the_configured_maximum_is_rejected() {
    let w = build(b"secret");
    let ctx = ValidationContext::from(&w.out.capsule);
    let mut req = client(&w, 1).request().clone();
    req.expiry = req.requested_at + ctx.replay.max_request_lifetime_ms + 1;
    assert_eq!(check_request(&ctx, &req, NOW), Err(ProtocolError::LifetimeTooLong));
}

#[test]
fn a_non_member_cannot_forge_membership() {
    let w = build(b"secret");
    let ctx = ValidationContext::from(&w.out.capsule);
    let mut rng = DetRng::from_u64(99);
    let outsider = Ed25519KeyPair::generate(&mut rng);
    // Reuse a real signer's Merkle path with a different key.
    let proof = w.out.signer_packages[0].membership_proof.clone();
    assert_eq!(
        verify_signer_membership(&ctx, 0, &outsider.public(), &proof),
        Err(ProtocolError::SignerNotMember(0))
    );
    // And a real key at the wrong index fails too.
    assert_eq!(
        verify_signer_membership(&ctx, 1, &w.signer_keys[0].public(), &proof),
        Err(ProtocolError::SignerNotMember(1))
    );
}

// ---------------------------------------------------------------------------
// Guardian behaviour
// ---------------------------------------------------------------------------

fn begin_certificate(w: &mut World, c: &mut RecoveryClientCore) -> BeginRecoveryCertificate {
    let request = c.request().clone();
    let approvals: Vec<SignerApproval> = (0..w.out.capsule.thresholds.signer_threshold as usize)
        .filter_map(|i| {
            match w.signers[i]
                .handle(SignerEvent::Request {
                    request: request.clone(),
                    now: NOW,
                })
                .remove(0)
            {
                SignerAction::Contribute(c) => Some(c.approval),
                _ => None,
            }
        })
        .collect();
    BeginRecoveryCertificate { request, approvals }
}

fn release_certificate(w: &mut World, request: &RecoveryRequest, now: Millis) -> ReleaseCertificate {
    let votes: Vec<ReleaseVote> = (0..w.out.capsule.thresholds.signer_threshold as usize)
        .filter_map(|i| {
            w.signers[i]
                .handle(SignerEvent::ReleaseRequest {
                    request: request.clone(),
                    now,
                })
                .into_iter()
                .find_map(|a| match a {
                    SignerAction::Release(v) => Some(*v),
                    _ => None,
                })
        })
        .collect();
    ReleaseCertificate {
        request: request.clone(),
        votes,
    }
}

#[test]
fn a_guardian_will_not_release_before_its_delay_elapses() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let begin = begin_certificate(&mut w, &mut c);
    let request = begin.request.clone();

    let accepted = w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW,
    });
    assert!(matches!(accepted[0], GuardianAction::Accepted { .. }));

    let release = release_certificate(&mut w, &request, NOW);
    let early = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release.clone()),
        now: NOW + DELAY - 1,
    });
    match &early[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("delay")),
        other => panic!("guardian released early: {other:?}"),
    }

    let on_time = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release),
        now: NOW + DELAY,
    });
    assert!(matches!(on_time[0], GuardianAction::Released { .. }));
}

#[test]
fn a_guardian_will_not_release_without_a_begin_certificate() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let request = begin_certificate(&mut w, &mut c).request;
    let release = release_certificate(&mut w, &request, NOW);
    let actions = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release),
        now: NOW + DELAY,
    });
    match &actions[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("begin certificate")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_guardian_will_not_release_to_a_substituted_recipient() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let begin = begin_certificate(&mut w, &mut c);
    let request = begin.request.clone();
    w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW,
    });

    let mut release = release_certificate(&mut w, &request, NOW);
    release.request.recovery_recipient_key = Blob(vec![0x22; gp_crypto::RECIPIENT_KEY_LEN]);
    let actions = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release),
        now: NOW + DELAY,
    });
    match &actions[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("recipient")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_begin_certificate_below_the_threshold_is_rejected() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let mut begin = begin_certificate(&mut w, &mut c);
    begin.approvals.truncate(1);
    let actions = w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW,
    });
    match &actions[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("threshold")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn duplicate_approvals_do_not_count_toward_the_threshold() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let mut begin = begin_certificate(&mut w, &mut c);
    begin.approvals[1] = begin.approvals[0].clone();
    let actions = w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW,
    });
    match &actions[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("duplicate")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_cancelled_request_can_never_be_released() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let begin = begin_certificate(&mut w, &mut c);
    let request = begin.request.clone();
    w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW,
    });

    // Two signers vote to cancel.
    let votes: Vec<CancelRequest> = (0..2)
        .map(|i| {
            match w.signers[i]
                .handle(SignerEvent::CancelInstruction {
                    request_id: request.request_id,
                    reason: CancelReason::OwnerDenied,
                    now: NOW + 1,
                })
                .remove(0)
            {
                SignerAction::Cancel(v) => *v,
                other => panic!("{other:?}"),
            }
        })
        .collect();
    let cert = CancelCertificate {
        config_id: request.config_id,
        config_version: request.config_version,
        request_id: request.request_id,
        votes,
    };
    let actions = w.guardians[0].handle(GuardianEvent::Cancel {
        certificate: Box::new(cert),
        now: NOW + 1,
    });
    assert!(matches!(actions[0], GuardianAction::Cancelled { .. }));

    // Even a perfectly valid release certificate, after the delay, is refused.
    let release = release_certificate(&mut w, &request, NOW + DELAY);
    let actions = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release),
        now: NOW + DELAY,
    });
    match &actions[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("cancelled")),
        other => panic!("guardian released a cancelled request: {other:?}"),
    }
}

#[test]
fn a_signer_that_cancelled_refuses_to_vote_for_release() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let request = begin_certificate(&mut w, &mut c).request;
    w.signers[0].handle(SignerEvent::CancelInstruction {
        request_id: request.request_id,
        reason: CancelReason::SuspectedCompromise,
        now: NOW,
    });
    let actions = w.signers[0].handle(SignerEvent::ReleaseRequest {
        request: request.clone(),
        now: NOW + DELAY,
    });
    match &actions[0] {
        SignerAction::Refused { reason } => assert!(reason.contains("cancelled")),
        other => panic!("a cancelled signer voted to release: {other:?}"),
    }
}

#[test]
fn a_guardian_releases_a_request_id_at_most_once() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let begin = begin_certificate(&mut w, &mut c);
    let request = begin.request.clone();
    w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW,
    });
    let release = release_certificate(&mut w, &request, NOW + DELAY);
    let first = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release.clone()),
        now: NOW + DELAY,
    });
    assert!(matches!(first[0], GuardianAction::Released { .. }));

    let replay = w.guardians[0].handle(GuardianEvent::Release {
        certificate: Box::new(release),
        now: NOW + DELAY + 1,
    });
    match &replay[0] {
        GuardianAction::Rejected { reason, .. } => assert!(reason.contains("replay")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn re_delivering_the_same_begin_certificate_does_not_restart_the_delay() {
    let mut w = build(b"secret");
    let mut c = client(&w, 1);
    let begin = begin_certificate(&mut w, &mut c);
    let first = w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin.clone()),
        now: NOW,
    });
    let second = w.guardians[0].handle(GuardianEvent::Begin {
        certificate: Box::new(begin),
        now: NOW + 2_000,
    });
    let (a, b) = match (&first[0], &second[0]) {
        (
            GuardianAction::Accepted { not_before: a, .. },
            GuardianAction::Accepted { not_before: b, .. },
        ) => (*a, *b),
        other => panic!("{other:?}"),
    };
    assert_eq!(a, b, "a retransmitted Begin must not extend the delay");
}

// ---------------------------------------------------------------------------
// Integrity of released material
// ---------------------------------------------------------------------------

#[test]
fn a_tampered_fragment_or_share_fails_the_commitment() {
    let w = build(b"secret");
    let capsule = &w.out.capsule;
    let ctx = ValidationContext::from(capsule);
    let c = client(&w, 1);
    let request = c.request().clone();
    let record = &w.out.guardian_records[2];

    let mut rng = DetRng::from_u64(5);
    let key = Ed25519KeyPair::generate(&mut rng);

    let make = |fragment: Vec<u8>, share: SealedBox| {
        let mut contribution = GuardianContribution {
            protocol_version: capsule.protocol_version,
            config_id: capsule.config_id,
            config_version: capsule.config_version,
            request_id: request.request_id,
            guardian_index: 2,
            recovery_recipient_key: request.recovery_recipient_key.clone(),
            ciphertext_fragment: Blob(fragment),
            encrypted_dek_share: share,
            merkle_path_proof: record.integrity_proof.clone(),
            guardian_signature: Blob(Vec::new()),
        };
        let sig = key.sign(&gp_wire::guardian_contribution_transcript(&contribution));
        contribution.guardian_signature = Blob(sig.to_vec());
        contribution
    };

    // Honest content, correct key: passes.
    let good = make(
        record.ciphertext_fragment.0.clone(),
        record.encrypted_dek_share.clone(),
    );
    assert!(verify_guardian_contribution(
        &ctx,
        &request,
        &good,
        &key.public(),
        &capsule.guardian_material_commitment
    )
    .is_ok());

    // Flipped fragment byte: caught by the Merkle commitment, not by Reed-Solomon.
    let mut bad_fragment = record.ciphertext_fragment.0.clone();
    bad_fragment[0] ^= 0xff;
    let tampered = make(bad_fragment, record.encrypted_dek_share.clone());
    assert_eq!(
        verify_guardian_contribution(
            &ctx,
            &request,
            &tampered,
            &key.public(),
            &capsule.guardian_material_commitment
        ),
        Err(ProtocolError::GuardianMaterialMismatch)
    );

    // Flipped byte in the sealed DEK share: same.
    let mut bad_share = record.encrypted_dek_share.clone();
    bad_share.ciphertext.0[0] ^= 0xff;
    let tampered = make(record.ciphertext_fragment.0.clone(), bad_share);
    assert_eq!(
        verify_guardian_contribution(
            &ctx,
            &request,
            &tampered,
            &key.public(),
            &capsule.guardian_material_commitment
        ),
        Err(ProtocolError::GuardianMaterialMismatch)
    );
}

#[test]
fn a_contribution_signed_by_the_wrong_key_is_rejected() {
    let w = build(b"secret");
    let capsule = &w.out.capsule;
    let ctx = ValidationContext::from(capsule);
    let request = client(&w, 1).request().clone();
    let record = &w.out.guardian_records[2];
    let mut rng = DetRng::from_u64(5);
    let real = Ed25519KeyPair::generate(&mut rng);
    let impostor = Ed25519KeyPair::generate(&mut rng);

    let mut contribution = GuardianContribution {
        protocol_version: capsule.protocol_version,
        config_id: capsule.config_id,
        config_version: capsule.config_version,
        request_id: request.request_id,
        guardian_index: 2,
        recovery_recipient_key: request.recovery_recipient_key.clone(),
        ciphertext_fragment: record.ciphertext_fragment.clone(),
        encrypted_dek_share: record.encrypted_dek_share.clone(),
        merkle_path_proof: record.integrity_proof.clone(),
        guardian_signature: Blob(Vec::new()),
    };
    let sig = impostor.sign(&gp_wire::guardian_contribution_transcript(&contribution));
    contribution.guardian_signature = Blob(sig.to_vec());

    assert_eq!(
        verify_guardian_contribution(
            &ctx,
            &request,
            &contribution,
            &real.public(),
            &capsule.guardian_material_commitment
        ),
        Err(ProtocolError::BadGuardianSignature(2))
    );
}

// ---------------------------------------------------------------------------
// Full local path, no network
// ---------------------------------------------------------------------------

#[test]
fn the_whole_path_runs_locally_and_returns_the_original_secret() {
    let secret = b"the one true master key material";
    let mut w = build(secret);
    let mut c = client(&w, 1);
    authorize(&mut w, &mut c);
    assert_eq!(c.state, RecoveryState::DelayPending);
    assert!(c.descriptor().is_some(), "A unsealed the descriptor");

    let request = c.request().clone();

    // Start every guardian's delay with a properly built certificate.
    let approvals: Vec<SignerApproval> = (0..2)
        .map(|i| {
            match w.signers[i]
                .handle(SignerEvent::Request {
                    request: request.clone(),
                    now: NOW,
                })
                .remove(0)
            {
                SignerAction::Contribute(x) => x.approval,
                other => panic!("{other:?}"),
            }
        })
        .collect();
    let begin = BeginRecoveryCertificate {
        request: request.clone(),
        approvals,
    };
    for g in w.guardians.iter_mut() {
        g.handle(GuardianEvent::Begin {
            certificate: Box::new(begin.clone()),
            now: NOW,
        });
    }

    // Delay elapses, release votes are gathered.
    let after = NOW + DELAY;
    c.handle(ClientEvent::Tick { now: after });
    let release = release_certificate(&mut w, &request, after);
    for vote in &release.votes {
        c.handle(ClientEvent::ReleaseVote(Box::new(vote.clone())));
    }
    assert_eq!(c.state, RecoveryState::Releasing);

    // Guardians release; the client verifies and reconstructs.
    let mut recovered = None;
    for i in 0..w.out.capsule.thresholds.guardian_count as usize {
        let actions = w.guardians[i].handle(GuardianEvent::Release {
            certificate: Box::new(release.clone()),
            now: after,
        });
        for action in actions {
            if let GuardianAction::Released { sealed, .. } = action {
                for out in c.handle(ClientEvent::GuardianSealed {
                    guardian_index: i as GuardianIndex,
                    sealed,
                }) {
                    if let ClientAction::Recovered(s) = out {
                        recovered = Some(s.to_vec());
                    }
                }
            }
        }
    }
    assert_eq!(c.state, RecoveryState::Completed);
    assert_eq!(recovered.as_deref(), Some(&secret[..]));
}

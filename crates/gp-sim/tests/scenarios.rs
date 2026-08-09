//! The four demo legs, run as tests. If these pass, the demo runs.

use gp_sim::{run, scenarios, SimConfig, TraceEvent};
use gp_transport::MetadataMode;
use gp_types::RecoveryState;

const SEED: u64 = 20260808;

fn logs(t: &gp_sim::Trace) -> String {
    t.events
        .iter()
        .filter_map(|e| match e {
            TraceEvent::Log { text, .. } => Some(text.clone()),
            TraceEvent::Slot { state, detail, .. } => Some(format!("{state}: {detail}")),
            TraceEvent::Rejected { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn leg_1_and_2_setup_then_recovery_with_one_signer_offline() {
    let t = run(scenarios::happy_path(SEED)).unwrap();
    assert_eq!(t.summary.final_state, RecoveryState::Completed);
    assert!(t.summary.recovered);
    assert!(
        t.summary.secret_matches,
        "the recovered bytes must equal the original secret"
    );
    // Exactly the threshold, not all three: signer 2 was offline.
    assert_eq!(t.summary.signer_approvals, 2);
    assert_eq!(t.summary.valid_guardian_contributions, 5);

    // The eight required states are the only ones that appear.
    let states: Vec<RecoveryState> = t
        .events
        .iter()
        .filter_map(|e| match e {
            TraceEvent::State { state, .. } => Some(*state),
            _ => None,
        })
        .collect();
    assert_eq!(
        states,
        vec![
            RecoveryState::AwaitingApprovals,
            RecoveryState::Authorized,
            RecoveryState::DelayPending,
            RecoveryState::Releasing,
            RecoveryState::Completed,
        ]
    );
}

#[test]
fn the_delay_is_actually_enforced() {
    let cfg = scenarios::happy_path(SEED);
    let t = run(cfg.clone()).unwrap();
    let begin = t
        .events
        .iter()
        .find_map(|e| match e {
            TraceEvent::State { t, state, .. } if *state == RecoveryState::DelayPending => Some(*t),
            _ => None,
        })
        .expect("delay started");
    let releasing = t
        .events
        .iter()
        .find_map(|e| match e {
            TraceEvent::State { t, state, .. } if *state == RecoveryState::Releasing => Some(*t),
            _ => None,
        })
        .expect("release phase reached");
    assert!(
        releasing - begin >= cfg.delay_ms,
        "release happened {} ms after begin, less than the {} ms delay",
        releasing - begin,
        cfg.delay_ms
    );
}

#[test]
fn a_longer_delay_pushes_the_release_out() {
    let mut cfg = scenarios::happy_path(SEED);
    cfg.delay_ms = 8_000;
    let t = run(cfg).unwrap();
    assert_eq!(t.summary.final_state, RecoveryState::Completed);
    let releasing = t
        .events
        .iter()
        .find_map(|e| match e {
            TraceEvent::State { t, state, .. } if *state == RecoveryState::Releasing => Some(*t),
            _ => None,
        })
        .unwrap();
    assert!(releasing >= 10_000);
}

#[test]
fn leg_3_corrupt_and_offline_guardians_are_replaced() {
    let t = run(scenarios::malicious_guardian(SEED)).unwrap();
    assert_eq!(t.summary.final_state, RecoveryState::Completed);
    assert!(t.summary.secret_matches);
    assert_eq!(t.summary.valid_guardian_contributions, 5);

    // The corrupt guardian was caught by the commitment, not by Reed-Solomon.
    assert!(
        t.summary.rejected_guardians.contains(&1),
        "the corrupting guardian must be rejected, got {:?}",
        t.summary.rejected_guardians
    );
    let text = logs(&t);
    assert!(
        text.contains("committed Merkle root") || text.contains("guardian material"),
        "rejection reason should name the integrity check, got:\n{text}"
    );
    assert!(text.contains("replacement contribution"));
}

#[test]
fn a_guardian_that_forges_its_signature_is_caught() {
    let cfg = scenarios::happy_path(SEED);
    let cfg = cfg.with_guardian_behavior(2, gp_core::GuardianBehavior::ForgeSignature);
    let t = run(cfg).unwrap();
    assert_eq!(t.summary.final_state, RecoveryState::Completed);
    assert!(t.summary.rejected_guardians.contains(&2));
    assert!(logs(&t).contains("signature"));
}

#[test]
fn leg_4_cancellation_before_release_is_permanent() {
    let t = run(scenarios::cancellation_race(SEED)).unwrap();
    assert_eq!(t.summary.final_state, RecoveryState::Cancelled);
    assert!(!t.summary.recovered, "nothing may be reconstructed");
    assert!(
        t.summary.guardians_that_released.is_empty(),
        "no honest guardian may release after a valid cancellation, released: {:?}",
        t.summary.guardians_that_released
    );
    let text = logs(&t);
    assert!(text.contains("permanently dead"));
}

#[test]
fn a_cancelled_signer_will_not_vote_to_release() {
    // Cancel, then let the release phase run its course anyway.
    let t = run(scenarios::cancellation_race(SEED)).unwrap();
    let text = logs(&t);
    assert!(
        text.contains("cancelled and can never be released") || text.contains("permanently dead"),
        "expected a refusal grounded in the cancellation, got:\n{text}"
    );
}

#[test]
fn deterministic_replay_is_byte_identical() {
    let a = run(scenarios::malicious_guardian(SEED)).unwrap();
    let b = run(scenarios::malicious_guardian(SEED)).unwrap();
    assert_eq!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap(),
        "the same seed must produce the same trace"
    );
}

#[test]
fn a_different_seed_produces_a_different_run() {
    let a = run(scenarios::happy_path(SEED)).unwrap();
    let b = run(scenarios::happy_path(SEED + 1)).unwrap();
    assert_ne!(
        serde_json::to_string(&a).unwrap(),
        serde_json::to_string(&b).unwrap()
    );
    // ...but both still succeed. Determinism is not fragility.
    assert!(a.summary.secret_matches && b.summary.secret_matches);
}

#[test]
fn leg_5_metadata_modes_differ_measurably() {
    let traces: Vec<_> = scenarios::metadata_comparison(SEED)
        .into_iter()
        .map(|c| run(c).unwrap())
        .collect();
    let (off, basic, strong) = (&traces[0], &traces[1], &traces[2]);

    assert_eq!(off.observer.mode, "OFF");
    assert_eq!(strong.observer.mode, "STRONG");

    // OFF and BASIC carry no cover traffic at all, so every observed cell is a
    // real one and the observer isolates the flow trivially.
    assert_eq!(off.observer.cover_cells_kernel_only, 0);
    assert_eq!(basic.observer.cover_cells_kernel_only, 0);
    assert!(off.observer.can_trivially_isolate_real_flow);
    assert!(basic.observer.can_trivially_isolate_real_flow);

    // STRONG actually generates cover traffic and collapses exact lengths into a
    // handful of buckets. It does not collapse them into *one* bucket, and the
    // specification is explicit that full size hiding is out of scope.
    assert!(strong.observer.cover_cells_kernel_only > strong.observer.real_cells_kernel_only);
    assert!(strong.observer.bucket_histogram.len() <= gp_transport::BUCKETS.len());
    let off_exact_sizes: std::collections::BTreeSet<usize> =
        off.observer_records.iter().map(|r| r.size_bucket).collect();
    assert!(
        off_exact_sizes.len() > strong.observer.bucket_histogram.len(),
        "OFF exposes {} distinct exact sizes, STRONG exposes {} buckets",
        off_exact_sizes.len(),
        strong.observer.bucket_histogram.len()
    );

    // Mailbox ids rotate in BASIC and STRONG, and do not in OFF.
    assert!(basic.observer.distinct_mailbox_ids > off.observer.distinct_mailbox_ids);
    assert!(strong.observer.distinct_mailbox_ids > off.observer.distinct_mailbox_ids);

    // Every mode still succeeds and still states what it leaks.
    for t in &traces {
        assert!(t.summary.secret_matches);
        assert!(!t.observer.remaining_leakage.is_empty());
    }
}

#[test]
fn the_observer_view_never_carries_the_real_dummy_bit() {
    let t = run(scenarios::happy_path(SEED)).unwrap();
    let json = serde_json::to_value(&t.observer_records).unwrap();
    let text = json.to_string();
    assert!(!text.contains("real"), "observer records must not leak the kernel's truth");
    assert!(t.observer.total_cells > 0);
}

#[test]
fn strong_mode_makes_real_classes_harder_to_pick_out() {
    let strong = run(scenarios::happy_path(SEED).with_mode(MetadataMode::Strong)).unwrap();
    let off = run(scenarios::happy_path(SEED).with_mode(MetadataMode::Off)).unwrap();

    // With no cover traffic there is nothing to hide behind: every class that
    // carries real cells stands out, because no other kind of class exists.
    assert_eq!(off.observer.real_classes, off.observer.distinguishable_real_classes);
    assert!(off.observer.can_trivially_isolate_real_flow);

    // STRONG puts real cells into classes whose observable signature also occurs
    // among cover-only classes, so a strict majority stop standing out. Measured
    // from the run, using only data the observer has.
    assert!(!strong.observer.can_trivially_isolate_real_flow);
    let hidden = strong.observer.real_classes - strong.observer.distinguishable_real_classes;
    assert!(
        hidden * 2 > strong.observer.real_classes,
        "only {}/{} real classes were indistinguishable",
        hidden,
        strong.observer.real_classes
    );
    // Not all of them, and the demo says so. Protocol messages that overflow the
    // largest bucket cover traffic imitates still stand out by size — which is
    // exactly the size leakage the specification puts out of scope.
    assert!(
        strong.observer.distinguishable_real_classes > 0,
        "claiming zero distinguishable classes would overstate what this buys"
    );
}

#[test]
fn recovery_survives_packet_loss_and_duplication() {
    let mut cfg = scenarios::happy_path(SEED);
    cfg.loss_percent = 10;
    cfg.duplication_percent = 10;
    cfg.max_time_ms = 60_000;
    cfg.request_lifetime_ms = 50_000;
    let t = run(cfg).unwrap();
    assert_eq!(t.summary.final_state, RecoveryState::Completed);
    assert!(t.summary.secret_matches);
}

#[test]
fn without_the_signer_threshold_nothing_is_authorized() {
    let cfg = scenarios::happy_path(SEED)
        .with_offline_signer(1)
        .with_offline_signer(0);
    let t = run(cfg).unwrap();
    assert_ne!(t.summary.final_state, RecoveryState::Completed);
    assert!(!t.summary.recovered);
    assert_eq!(t.summary.signer_approvals, 0);
}

#[test]
fn one_approval_short_of_the_threshold_stalls_then_expires() {
    let mut cfg = scenarios::happy_path(SEED);
    cfg.thresholds.signer_threshold = 3;
    let t = run(cfg).unwrap();
    assert_eq!(t.summary.signer_approvals, 2);
    // It does not hang forever: the request runs out its lifetime and the
    // client moves to Expired, which is one of the eight allowed states.
    assert_eq!(t.summary.final_state, RecoveryState::Expired);
    assert!(!t.summary.recovered);
}

#[test]
fn too_few_live_guardians_means_no_reconstruction() {
    let mut cfg = scenarios::happy_path(SEED);
    // k = 5, so knocking out four leaves only four usable guardians.
    for g in [0u16, 1, 2, 3] {
        cfg = cfg.with_offline_guardian(g);
    }
    let t = run(cfg).unwrap();
    assert!(!t.summary.recovered);
    assert!(t.summary.valid_guardian_contributions < 5);
}

#[test]
fn the_knowledge_matrix_stays_honest() {
    let t = run(scenarios::happy_path(SEED)).unwrap();
    let signer = t
        .knowledge
        .iter()
        .find(|r| r.party == "Individual signer")
        .unwrap();
    assert!(signer.guardian_roster.starts_with("no"));
    assert!(signer.knows_a_recovery_happened.contains("Unavoidable"));

    let guardian = t
        .knowledge
        .iter()
        .find(|r| r.party == "Individual guardian")
        .unwrap();
    assert!(guardian.authorization_key_a.starts_with("no"));
    assert!(guardian.knows_a_recovery_happened.contains("Unavoidable"));

    let colluding = t
        .knowledge
        .iter()
        .find(|r| r.party == "Signer threshold, colluding")
        .unwrap();
    assert!(
        colluding.guardian_roster.starts_with("yes"),
        "the signer-threshold assumption must be stated, not hidden"
    );
}

#[test]
fn the_config_capsule_and_card_carry_no_roster() {
    let t = run(scenarios::happy_path(SEED)).unwrap();
    let card = t.recovery_card.expect("card is produced at setup");
    let text = card.to_string();
    assert!(text.contains("signer_mailboxes"));
    assert!(!text.contains("guardian"));
    assert!(t.card_caveat.contains("privacy-sensitive"));
}

#[test]
fn the_pq_status_is_never_overstated() {
    let t = run(scenarios::happy_path(SEED)).unwrap();
    assert!(t.pq_status.contains("NOT FULLY POST-QUANTUM"));
    assert!(t.pq_status.contains("CLASSICAL"));
    assert!(t.transport_profile_note.contains("NTRU Prime"));
}

#[test]
fn a_configuration_survives_a_json_round_trip() {
    // The GUI sends this struct back as JSON, so it has to deserialize into
    // exactly what it came from.
    let cfg = scenarios::malicious_guardian(SEED).with_offline_signer(1);
    let text = serde_json::to_string(&cfg).unwrap();
    let back: SimConfig = serde_json::from_str(&text).unwrap();
    assert_eq!(cfg, back);
    assert_eq!(
        serde_json::to_string(&run(cfg).unwrap().summary).unwrap(),
        serde_json::to_string(&run(back).unwrap().summary).unwrap()
    );
}

#[test]
fn a_bad_configuration_is_rejected_rather_than_run() {
    let mut cfg = SimConfig::default();
    cfg.thresholds.guardian_threshold = 99;
    assert!(run(cfg).is_err());

    assert!(run(SimConfig {
        secret: Vec::new(),
        ..SimConfig::default()
    })
    .is_err());
}

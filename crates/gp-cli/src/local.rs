//! File-backed setup and recovery.
//!
//! This is the non-simulated path: real durable state in `gp-storage`, driven by
//! the same `gp-core` state machines the simulator uses. There is no network
//! here — messages are handed between the cores directly — so what it proves is
//! the protocol and the storage layer, not the transport.

use std::collections::BTreeMap;

use gp_core::{
    setup as core_setup, ClientAction, ClientEvent, Enrollment, GuardianAction, GuardianCore,
    GuardianEvent, RecoveryClientCore, SetupParams, SignerAction, SignerCore, SignerEvent,
};
use gp_crypto::{DetRng, Ed25519KeyPair};
use gp_storage::{FileStore, Store};
use gp_types::*;
use serde::{Deserialize, Serialize};

use crate::{opt, Opts};

/// Per-actor private state the CLI persists between `setup` and `recover`.
///
/// A real deployment would keep each of these on a different machine owned by a
/// different person; a single directory is a hackathon convenience and is
/// labelled as such in the output.
#[derive(Serialize, Deserialize)]
struct ActorSecret {
    seed: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Meta {
    delay_ms: Millis,
    request_lifetime_ms: Millis,
    thresholds: Thresholds,
}

fn read_secret(spec: &str) -> Result<Vec<u8>, String> {
    match spec.strip_prefix('@') {
        Some(path) => std::fs::read(path).map_err(|e| format!("could not read {path}: {e}")),
        None => Ok(spec.as_bytes().to_vec()),
    }
}

pub fn setup(o: &Opts) -> Result<(), String> {
    let secret = read_secret(
        o.get("secret")
            .ok_or("--secret TEXT or --secret @FILE is required")?,
    )?;
    let dir = opt(o, "dir", "gp-store");
    let seed: u64 = opt(o, "seed", "20260808")
        .parse()
        .map_err(|_| "seed must be a number".to_string())?;
    let t = Thresholds {
        signer_count: num(o, "signers", 3)?,
        signer_threshold: num(o, "signer-threshold", 2)?,
        cancellation_threshold: num(o, "cancel-threshold", 2)?,
        guardian_count: num(o, "guardians", 8)?,
        guardian_threshold: num(o, "guardian-threshold", 5)?,
    };
    // The CLI writes a real configuration, so the production 24-hour floor
    // applies unless the operator explicitly asks for a compressed delay.
    let production = !o.contains_key("compressed-delay");
    let delay_ms: Millis = if production {
        opt(o, "delay-ms", "86400000")
            .parse()
            .map_err(|_| "delay-ms must be a number".to_string())?
    } else {
        opt(o, "delay-ms", "3000")
            .parse()
            .map_err(|_| "delay-ms must be a number".to_string())?
    };

    let mut store = FileStore::open(dir).map_err(|e| e.to_string())?;
    let mut rng = DetRng::from_u64(seed);

    // Each signer and guardian generates its own key from its own stream.
    let mut signer_keys = Vec::new();
    let mut guardian_keys = Vec::new();
    for i in 0..t.signer_count {
        let s: [u8; 32] = rng.child("signer-key", i as u64).array();
        signer_keys.push(Ed25519KeyPair::from_seed(s));
        store
            .put(&format!("signer-{i}"), "key", &ActorSecret { seed: s.to_vec() })
            .map_err(|e| e.to_string())?;
    }
    for i in 0..t.guardian_count {
        let s: [u8; 32] = rng.child("guardian-key", i as u64).array();
        guardian_keys.push(Ed25519KeyPair::from_seed(s));
        store
            .put(&format!("guardian-{i}"), "key", &ActorSecret { seed: s.to_vec() })
            .map_err(|e| e.to_string())?;
    }

    let enrollment = Enrollment {
        signer_verifying_keys: signer_keys.iter().map(|k| k.public().to_vec()).collect(),
        signer_mailboxes: (0..t.signer_count)
            .map(|i| MailboxHandle(rng.child("signer-mailbox", i as u64).array()))
            .collect(),
        guardian_verifying_keys: guardian_keys.iter().map(|k| k.public().to_vec()).collect(),
        guardian_mailboxes: (0..t.guardian_count)
            .map(|i| MailboxHandle(rng.child("guardian-mailbox", i as u64).array()))
            .collect(),
    };
    let params = SetupParams {
        thresholds: t,
        minimum_recovery_delay_ms: delay_ms,
        replay_protection: ReplayParams::default(),
        production,
    };
    let out = core_setup(&secret, &params, &enrollment, &mut rng.child("setup", 0))
        .map_err(|e| e.to_string())?;

    store
        .put("config-store", "capsule", &out.capsule)
        .map_err(|e| e.to_string())?;
    store
        .put("owner", "card", &out.card)
        .map_err(|e| e.to_string())?;
    store
        .put(
            "owner",
            "meta",
            &Meta {
                delay_ms,
                request_lifetime_ms: 7 * 24 * 60 * 60 * 1000,
                thresholds: t,
            },
        )
        .map_err(|e| e.to_string())?;
    for pkg in &out.signer_packages {
        store
            .put(&format!("signer-{}", pkg.signer_index), "package", pkg)
            .map_err(|e| e.to_string())?;
    }
    for (i, rec) in out.guardian_records.iter().enumerate() {
        store
            .put(&format!("guardian-{i}"), "record", rec)
            .map_err(|e| e.to_string())?;
    }

    println!("protected {} bytes into {dir}", secret.len());
    println!(
        "  {} signers (threshold {}), {} guardians (threshold {})",
        t.signer_count, t.signer_threshold, t.guardian_count, t.guardian_threshold
    );
    println!(
        "  minimum recovery delay {:.1} h{}",
        delay_ms as f64 / 3_600_000.0,
        if production {
            ""
        } else {
            "  [COMPRESSED — not a production configuration]"
        }
    );
    println!("\nRecovery Card");
    println!("{}", serde_json::to_string_pretty(&out.card).unwrap());
    println!(
        "\nThe card is non-confidential but privacy-sensitive: no key material and no\n\
         guardian roster, but it does reveal recovery-locator metadata and can be used to\n\
         spam the signer mailboxes.\n\
         A and the DEK existed only in this process and are now zeroized.\n"
    );
    println!(
        "NOTE: every actor's private state is under {dir} for convenience. In a real\n\
         deployment those directories live on machines owned by different people."
    );
    Ok(())
}

fn num(o: &Opts, key: &str, default: u16) -> Result<u16, String> {
    opt(o, key, &default.to_string())
        .parse()
        .map_err(|_| format!("--{key} must be a number"))
}

pub fn recover(o: &Opts) -> Result<(), String> {
    let dir = opt(o, "dir", "gp-store");
    let store = FileStore::open(dir).map_err(|e| e.to_string())?;

    let card: RecoveryCard = store.get("owner", "card").map_err(|e| e.to_string())?;
    let meta: Meta = store.get("owner", "meta").map_err(|e| e.to_string())?;
    let capsule: ConfigCapsule = store
        .get("config-store", "capsule")
        .map_err(|e| e.to_string())?;
    let t = meta.thresholds;

    let approvers: Vec<u16> = match o.get("approve") {
        Some(list) => list
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect(),
        None => (0..t.signer_threshold).collect(),
    };
    if (approvers.len() as u16) < t.signer_threshold {
        return Err(format!(
            "{} approving signers named, but the threshold is {}",
            approvers.len(),
            t.signer_threshold
        ));
    }

    let mut rng = DetRng::from_u64(opt(o, "seed", "1").parse().unwrap_or(1));
    let mut signers: BTreeMap<u16, SignerCore> = BTreeMap::new();
    for i in 0..t.signer_count {
        let ns = format!("signer-{i}");
        let key: ActorSecret = store.get(&ns, "key").map_err(|e| e.to_string())?;
        let pkg: SignerEnrollment = store.get(&ns, "package").map_err(|e| e.to_string())?;
        let seed: [u8; 32] = key.seed.try_into().map_err(|_| "bad signer key")?;
        signers.insert(
            i,
            SignerCore::new(
                pkg,
                Ed25519KeyPair::from_seed(seed),
                rng.child("signer", i as u64),
            ),
        );
    }
    let mut guardians: BTreeMap<u16, GuardianCore> = BTreeMap::new();
    for i in 0..t.guardian_count {
        let ns = format!("guardian-{i}");
        let key: ActorSecret = store.get(&ns, "key").map_err(|e| e.to_string())?;
        let record: GuardianRecord = store.get(&ns, "record").map_err(|e| e.to_string())?;
        let seed: [u8; 32] = key.seed.try_into().map_err(|_| "bad guardian key")?;
        guardians.insert(
            i,
            GuardianCore::new(
                record,
                Ed25519KeyPair::from_seed(seed),
                rng.child("guardian", i as u64),
            ),
        );
    }

    // A monotonic clock the operator advances explicitly. Guardians enforce the
    // delay against this; nothing here can shorten it.
    let mut now: Millis = 0;
    let mut client = RecoveryClientCore::new(
        card,
        capsule.clone(),
        now,
        meta.request_lifetime_ms,
        rng.child("recovery-client", 0),
    );
    for a in client.start() {
        report(&a);
    }
    let request = client.request().clone();
    println!("fresh recovery recipient generated on this device");

    for i in &approvers {
        let Some(signer) = signers.get_mut(i) else {
            continue;
        };
        for action in signer.handle(SignerEvent::Request {
            request: request.clone(),
            now,
        }) {
            match action {
                SignerAction::Contribute(c) => {
                    for a in client.handle(ClientEvent::SignerContribution(c)) {
                        report(&a);
                    }
                }
                SignerAction::Refused { reason } => println!("  signer {i} refused: {reason}"),
                _ => {}
            }
        }
    }
    if client.state != RecoveryState::DelayPending {
        return Err(format!(
            "did not reach the delay phase; state is {}",
            client.state.label()
        ));
    }

    // Begin: start every guardian's local delay.
    let approvals: Vec<SignerApproval> = approvers
        .iter()
        .filter_map(|i| {
            signers.get_mut(i).and_then(|s| {
                s.handle(SignerEvent::Request {
                    request: request.clone(),
                    now,
                })
                .into_iter()
                .find_map(|a| match a {
                    SignerAction::Contribute(c) => Some(c.approval),
                    _ => None,
                })
            })
        })
        .collect();
    let begin = BeginRecoveryCertificate {
        request: request.clone(),
        approvals,
    };
    for (i, g) in guardians.iter_mut() {
        for a in g.handle(GuardianEvent::Begin {
            certificate: Box::new(begin.clone()),
            now,
        }) {
            if let GuardianAction::Accepted { not_before, .. } = a {
                println!("  guardian {i} accepted; not_before = {not_before} ms");
            }
        }
    }

    // Advance the monotonic clock past the delay.
    now += meta.delay_ms;
    println!(
        "\nadvancing the monotonic clock by {:.1} h to clear the minimum delay",
        meta.delay_ms as f64 / 3_600_000.0
    );
    for a in client.handle(ClientEvent::Tick { now }) {
        report(&a);
    }
    for g in guardians.values_mut() {
        g.handle(GuardianEvent::Tick { now });
    }

    // Release votes.
    let mut votes = Vec::new();
    for i in &approvers {
        if let Some(signer) = signers.get_mut(i) {
            for a in signer.handle(SignerEvent::ReleaseRequest {
                request: request.clone(),
                now,
            }) {
                match a {
                    SignerAction::Release(v) => {
                        votes.push((*v).clone());
                        for out in client.handle(ClientEvent::ReleaseVote(v)) {
                            report(&out);
                        }
                    }
                    SignerAction::Refused { reason } => {
                        println!("  signer {i} refused to release: {reason}")
                    }
                    _ => {}
                }
            }
        }
    }
    if client.state != RecoveryState::Releasing {
        return Err(format!(
            "release threshold not met; state is {}",
            client.state.label()
        ));
    }
    let release = ReleaseCertificate {
        request: request.clone(),
        votes,
    };

    // Guardians release, the client verifies and reconstructs locally.
    let mut recovered: Option<Vec<u8>> = None;
    for (i, g) in guardians.iter_mut() {
        for a in g.handle(GuardianEvent::Release {
            certificate: Box::new(release.clone()),
            now,
        }) {
            match a {
                GuardianAction::Released { sealed, .. } => {
                    for out in client.handle(ClientEvent::GuardianSealed {
                        guardian_index: *i,
                        sealed,
                    }) {
                        if let ClientAction::Recovered(s) = &out {
                            recovered = Some(s.to_vec());
                        }
                        report(&out);
                    }
                }
                GuardianAction::Rejected { reason, .. } => {
                    println!("  guardian {i} refused: {reason}")
                }
                _ => {}
            }
        }
        if client.state == RecoveryState::Completed {
            break;
        }
    }

    match recovered {
        Some(bytes) => {
            println!("\nfinal state: {}", client.state.label());
            match std::str::from_utf8(&bytes) {
                Ok(text) if text.chars().all(|c| !c.is_control() || c == '\n') => {
                    println!("recovered secret:\n{text}")
                }
                _ => {
                    if let Some(path) = o.get("out") {
                        std::fs::write(path, &bytes).map_err(|e| e.to_string())?;
                        println!("recovered {} binary bytes -> {path}", bytes.len());
                    } else {
                        println!(
                            "recovered {} binary bytes; pass --out PATH to write them",
                            bytes.len()
                        );
                    }
                }
            }
            Ok(())
        }
        None => Err(format!(
            "recovery did not complete; state is {}",
            client.state.label()
        )),
    }
}

fn report(a: &ClientAction) {
    match a {
        ClientAction::Log(text) => println!("  {text}"),
        ClientAction::StateChanged(s) => println!("  state → {}", s.label()),
        ClientAction::Rejected {
            guardian_index,
            reason,
        } => println!("  guardian {guardian_index} rejected: {reason}"),
        ClientAction::Failed(reason) => println!("  FAILED: {reason}"),
        _ => {}
    }
}

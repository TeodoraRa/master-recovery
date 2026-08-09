//! `gp` — command line for setup, recovery, the scripted demo, deterministic
//! replay and the GUI simulator.

use std::collections::BTreeMap;
use std::process::ExitCode;

mod local;

const USAGE: &str = "\
gp — Guardian Protocol prototype

USAGE
    gp <command> [options]

COMMANDS
    demo    [--scenario NAME] [--seed N]   run a demo leg and narrate it
    replay  [--scenario NAME] [--seed N] [--json PATH]
                                           run twice, prove the trace is identical
    serve   [--port N]                     start the visual simulator (default 8781)
    setup   --secret TEXT|@FILE --dir DIR  protect a secret into a local store
    recover --dir DIR [--approve LIST]     recover it on a simulated fresh device
    info                                   crypto suite, PQ status, scope

SCENARIOS
    happy, malicious, cancel, metadata-off, metadata-basic, metadata-strong
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let opts = parse(&args[1..]);
    let result = match args[0].as_str() {
        "demo" => demo(&opts),
        "replay" => replay(&opts),
        "serve" => serve(&opts),
        "setup" => local::setup(&opts),
        "recover" => local::recover(&opts),
        "info" => info(),
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            Ok(())
        }
        other => Err(format!("unknown command {other:?}\n\n{USAGE}")),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

pub type Opts = BTreeMap<String, String>;

fn parse(args: &[String]) -> Opts {
    let mut out = Opts::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i].trim_start_matches("--").to_string();
        let value = args
            .get(i + 1)
            .filter(|v| !v.starts_with("--"))
            .cloned()
            .unwrap_or_else(|| "true".into());
        i += if value == "true" { 1 } else { 2 };
        out.insert(key, value);
    }
    out
}

pub fn opt<'a>(o: &'a Opts, key: &str, default: &'a str) -> &'a str {
    o.get(key).map(|s| s.as_str()).unwrap_or(default)
}

fn info() -> Result<(), String> {
    println!("crypto suite : {}", gp_crypto::CRYPTO_SUITE);
    println!("protocol     : v{}", gp_types::PROTOCOL_VERSION);
    println!("ipc          : v{}", gp_ipc::IPC_VERSION);
    println!();
    println!("{}", gp_crypto::PQ_STATUS);
    println!();
    println!("{}", gp_crypto::suite::TRANSPORT_PROFILE_NOTE);
    Ok(())
}

fn serve(o: &Opts) -> Result<(), String> {
    let port: u16 = opt(o, "port", "8781")
        .parse()
        .map_err(|_| "port must be a number".to_string())?;
    gp_gui_sim::serve(port)
}

fn scenario_config(o: &Opts) -> Result<gp_sim::SimConfig, String> {
    let name = opt(o, "scenario", "happy");
    let seed: u64 = opt(o, "seed", "20260808")
        .parse()
        .map_err(|_| "seed must be a number".to_string())?;
    gp_ipc::config_for(name, seed).map_err(|e| e.to_string())
}

fn demo(o: &Opts) -> Result<(), String> {
    let cfg = scenario_config(o)?;
    let trace = gp_sim::run(cfg)?;
    narrate(&trace);
    Ok(())
}

fn narrate(t: &gp_sim::Trace) {
    use gp_sim::TraceEvent;
    println!("== {} ==", gp_crypto::CRYPTO_SUITE);
    println!("{}\n", gp_crypto::PQ_STATUS);

    println!("-- cryptographic objects --");
    for e in &t.events {
        if let TraceEvent::Crypto { t, step, detail } = e {
            println!("  [{:>7.2}s] {step}\n              {detail}", *t as f64 / 1000.0);
        }
    }

    println!("\n-- protocol timeline --");
    for e in &t.events {
        match e {
            TraceEvent::State { t, state, .. } => {
                println!("  [{:>7.2}s] STATE  {}", *t as f64 / 1000.0, state.label())
            }
            TraceEvent::Log { t, actor, text } => {
                println!("  [{:>7.2}s] {:<12} {text}", *t as f64 / 1000.0, actor.label())
            }
            TraceEvent::Slot {
                t,
                actor,
                state,
                detail,
            } => println!(
                "  [{:>7.2}s] {:<12} {state}: {detail}",
                *t as f64 / 1000.0,
                actor.label()
            ),
            TraceEvent::Rejected {
                t,
                guardian_index,
                reason,
                ..
            } => println!(
                "  [{:>7.2}s] REJECT guardian {guardian_index}: {reason}",
                *t as f64 / 1000.0
            ),
            TraceEvent::Recovered {
                t,
                matches_original,
                preview,
            } => println!(
                "  [{:>7.2}s] RECOVERED (matches original: {matches_original})\n              {preview}",
                *t as f64 / 1000.0
            ),
            _ => {}
        }
    }

    let s = &t.summary;
    println!("\n-- summary --");
    println!("  seed                    {}", s.seed);
    println!("  final state             {}", s.final_state.label());
    println!(
        "  secret recovered        {}",
        if s.recovered {
            if s.secret_matches {
                "yes, byte-identical to the original"
            } else {
                "reconstructed, but it does NOT match"
            }
        } else {
            "no"
        }
    );
    println!("  signer approvals        {}", s.signer_approvals);
    println!("  guardian contributions  {}", s.valid_guardian_contributions);
    println!("  rejected guardians      {:?}", s.rejected_guardians);
    println!(
        "  delay enforced          {:.1}s, standing for {}h in production",
        s.delay_ms as f64 / 1000.0,
        s.delay_represents_ms / 3_600_000
    );
    for n in &s.notes {
        println!("  note: {n}");
    }

    let o = &t.observer;
    let hidden = o.real_classes.saturating_sub(o.distinguishable_real_classes);
    println!("\n-- metadata, mode {} --", o.mode);
    println!("  cells observed          {}", o.total_cells);
    println!(
        "  real / cover            {} / {}   (kernel-only; the observer is never told)",
        o.real_cells_kernel_only, o.cover_cells_kernel_only
    );
    println!(
        "  classes carrying real traffic that do not stand out: {hidden} of {}",
        o.real_classes
    );
    println!(
        "  observer can trivially isolate the recovery flow: {}",
        o.can_trivially_isolate_real_flow
    );
    println!("  remaining leakage:\n    {}", o.remaining_leakage);
}

fn replay(o: &Opts) -> Result<(), String> {
    let cfg = scenario_config(o)?;
    let a = gp_sim::run(cfg.clone())?;
    let b = gp_sim::run(cfg)?;
    let ja = serde_json::to_string(&a).map_err(|e| e.to_string())?;
    let jb = serde_json::to_string(&b).map_err(|e| e.to_string())?;

    let da = gp_types::hex::encode(&gp_crypto::sha256(ja.as_bytes())[..8]);
    let db = gp_types::hex::encode(&gp_crypto::sha256(jb.as_bytes())[..8]);
    println!("run 1 digest {da}");
    println!("run 2 digest {db}");
    if ja != jb {
        return Err("the same seed produced two different traces".into());
    }
    println!("identical — the run is reproducible from seed {}", a.summary.seed);

    if let Some(path) = o.get("json") {
        std::fs::write(path, &ja).map_err(|e| e.to_string())?;
        println!("trace written to {path} ({} bytes)", ja.len());
    }
    Ok(())
}

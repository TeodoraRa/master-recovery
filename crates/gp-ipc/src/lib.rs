//! Versioned local IPC shared by the CLI, the GUI backend and the test harness.
//!
//! Everything the UI can do goes through this one vocabulary. The UI never
//! manipulates protocol state directly:
//!
//! ```text
//! UI action -> IPC command -> backend/core event -> state transition -> IPC update -> UI render
//! ```
//!
//! The transport is a local HTTP loopback gateway (`gp-gui-sim`), because a
//! browser cannot speak a Unix domain socket. On a native Unix deployment the
//! same envelopes would go over UDS unchanged.

use gp_sim::{SimConfig, Trace};
use serde::{Deserialize, Serialize};

/// Bumped whenever a command or response shape changes. A peer that sees a
/// version it does not know refuses rather than guessing.
pub const IPC_VERSION: u16 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Envelope<T> {
    pub ipc_version: u16,
    /// Correlates a response with its command.
    pub id: u64,
    pub body: T,
}

impl<T> Envelope<T> {
    pub fn new(id: u64, body: T) -> Self {
        Envelope {
            ipc_version: IPC_VERSION,
            id,
            body,
        }
    }

    pub fn check_version(&self) -> Result<(), IpcError> {
        if self.ipc_version == IPC_VERSION {
            Ok(())
        } else {
            Err(IpcError::Version {
                expected: IPC_VERSION,
                got: self.ipc_version,
            })
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum Command {
    /// Liveness plus suite/version banner.
    Info,
    /// Run one of the named demo legs.
    RunScenario { name: String, seed: u64 },
    /// Run an arbitrary configuration assembled by the GUI controls.
    Run { config: Box<SimConfig> },
    /// Default configuration, so the GUI can populate its controls.
    DefaultConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum Response {
    Info {
        ipc_version: u16,
        protocol_version: u16,
        crypto_suite: String,
        pq_status: String,
        transport_profile_note: String,
        scenarios: Vec<ScenarioInfo>,
    },
    Trace(Box<Trace>),
    Config(Box<SimConfig>),
    Error {
        message: String,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScenarioInfo {
    pub name: String,
    pub title: String,
    pub description: String,
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum IpcError {
    #[error("IPC version mismatch: this build speaks {expected}, peer sent {got}")]
    Version { expected: u16, got: u16 },
    #[error("malformed request: {0}")]
    Malformed(String),
}

/// The demo legs, in the order `DEMO.md` runs them.
pub fn scenarios() -> Vec<ScenarioInfo> {
    vec![
        ScenarioInfo {
            name: "happy".into(),
            title: "Legs 1–2 · Setup and recovery".into(),
            description: "Protect a secret, then recover it on a blank device with one of the \
                          three signers unavailable."
                .into(),
        },
        ScenarioInfo {
            name: "malicious".into(),
            title: "Leg 3 · Malicious and offline guardians".into(),
            description: "One guardian corrupts its fragment and another goes dark. Both are \
                          caught, treated as erasures, and replaced."
                .into(),
        },
        ScenarioInfo {
            name: "cancel".into(),
            title: "Leg 4 · Cancellation race".into(),
            description: "A threshold cancellation lands during the delay. The request is \
                          permanently dead and no honest guardian releases."
                .into(),
        },
        ScenarioInfo {
            name: "metadata-off".into(),
            title: "Leg 5 · Metadata OFF".into(),
            description: "Baseline. Direct encrypted routes, exact sizes, no anonymity claim."
                .into(),
        },
        ScenarioInfo {
            name: "metadata-basic".into(),
            title: "Leg 5 · Metadata BASIC".into(),
            description: "Multi-hop routing, randomized delays, rotating opaque mailbox ids.".into(),
        },
        ScenarioInfo {
            name: "metadata-strong".into(),
            title: "Leg 5 · Metadata STRONG".into(),
            description: "Bucketed cells, epoch batching, and continuous cover traffic in both \
                          directions."
                .into(),
        },
    ]
}

/// Resolve a scenario name into a configuration.
pub fn config_for(name: &str, seed: u64) -> Result<SimConfig, IpcError> {
    use gp_sim::scenarios as s;
    use gp_transport::MetadataMode;
    Ok(match name {
        "happy" => s::happy_path(seed),
        "malicious" => s::malicious_guardian(seed),
        "cancel" => s::cancellation_race(seed),
        "metadata-off" => s::happy_path(seed).with_mode(MetadataMode::Off),
        "metadata-basic" => s::happy_path(seed).with_mode(MetadataMode::Basic),
        "metadata-strong" => s::happy_path(seed).with_mode(MetadataMode::Strong),
        other => return Err(IpcError::Malformed(format!("unknown scenario {other:?}"))),
    })
}

/// Execute one command. Shared by the GUI backend, the CLI and the tests, so
/// all three drive exactly the same code.
pub fn handle(command: Command) -> Response {
    match command {
        Command::Info => Response::Info {
            ipc_version: IPC_VERSION,
            protocol_version: gp_types::PROTOCOL_VERSION,
            crypto_suite: gp_crypto::CRYPTO_SUITE.to_string(),
            pq_status: gp_crypto::PQ_STATUS.to_string(),
            transport_profile_note: gp_crypto::suite::TRANSPORT_PROFILE_NOTE.to_string(),
            scenarios: scenarios(),
        },
        Command::DefaultConfig => Response::Config(Box::default()),
        Command::RunScenario { name, seed } => match config_for(&name, seed) {
            Ok(cfg) => run(cfg),
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        },
        Command::Run { config } => run(*config),
    }
}

fn run(cfg: SimConfig) -> Response {
    match gp_sim::run(cfg) {
        Ok(t) => Response::Trace(Box::new(t)),
        Err(message) => Response::Error { message },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn info_reports_an_honest_banner() {
        match handle(Command::Info) {
            Response::Info {
                ipc_version,
                pq_status,
                scenarios,
                ..
            } => {
                assert_eq!(ipc_version, IPC_VERSION);
                assert!(pq_status.contains("NOT FULLY POST-QUANTUM"));
                assert_eq!(scenarios.len(), 6);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn every_advertised_scenario_resolves() {
        for s in scenarios() {
            assert!(config_for(&s.name, 1).is_ok(), "{}", s.name);
        }
        assert!(config_for("nope", 1).is_err());
    }

    #[test]
    fn a_version_mismatch_is_refused() {
        let mut e = Envelope::new(1, Command::Info);
        assert!(e.check_version().is_ok());
        e.ipc_version = 99;
        assert!(e.check_version().is_err());
    }

    #[test]
    fn commands_round_trip_as_json() {
        let e = Envelope::new(7, Command::RunScenario {
            name: "happy".into(),
            seed: 3,
        });
        let text = serde_json::to_string(&e).unwrap();
        let back: Envelope<Command> = serde_json::from_str(&text).unwrap();
        assert_eq!(back.id, 7);
        assert!(back.check_version().is_ok());
    }
}

#[cfg(test)]
mod wire_shape {
    use super::*;

    /// Pins the exact JSON the browser frontend parses. Internally tagged
    /// newtype variants flatten, so a trace response is `{"response":"trace",
    /// "config":…}` and not a nested `{"0":…}`.
    #[test]
    fn trace_response_is_flat() {
        let r = handle(Command::RunScenario {
            name: "happy".into(),
            seed: 1,
        });
        let v = serde_json::to_value(&r).unwrap();
        assert_eq!(v["response"], "trace");
        assert!(v.get("summary").is_some(), "got keys: {:?}", v.as_object().map(|o| o.keys().collect::<Vec<_>>()));
        assert!(v.get("0").is_none());
    }

    #[test]
    fn config_response_is_flat() {
        let v = serde_json::to_value(handle(Command::DefaultConfig)).unwrap();
        assert_eq!(v["response"], "config");
        assert!(v.get("seed").is_some());
    }

    #[test]
    fn commands_use_the_names_the_frontend_sends() {
        let v: Command = serde_json::from_str(r#"{"command":"info"}"#).unwrap();
        assert!(matches!(v, Command::Info));
        let v: Command =
            serde_json::from_str(r#"{"command":"run_scenario","name":"happy","seed":3}"#).unwrap();
        assert!(matches!(v, Command::RunScenario { .. }));
        let v: Command = serde_json::from_str(r#"{"command":"default_config"}"#).unwrap();
        assert!(matches!(v, Command::DefaultConfig));
    }
}

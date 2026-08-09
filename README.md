# Guardian Protocol

A working prototype of a **metadata-resistant, post-quantum-skewed, decentralized
secret recovery protocol**. Store any secret with independent storage guardians;
recover it later from a brand-new device, after a minimum delay, with recovery
approved by trusted signers — while the network learns as little as possible
about who owns the secret, which guardians hold its material, and when a real
recovery is happening.

> **Honest scope.** This is a hackathon prototype. The secret sharing,
> encryption, integrity, recipient binding, threshold recovery, cancellation
> state machine and local reconstruction are real. The anonymity transport is
> simulated, and the system is post-quantum-*skewed* rather than post-quantum
> while signer signatures remain Ed25519. See [BLOCKERS.md](BLOCKERS.md).

---

## Quick start

```sh
cargo test                     # the whole suite (~1 min)
cargo run -p gp-cli -- demo    # the scripted demo, narrated
cargo run -p gp-cli -- serve   # the visual simulator at http://127.0.0.1:8781
```

Protect and recover a real secret through the file-backed path:

```sh
cargo run -p gp-cli -- setup   --secret "my seed phrase" --dir ./gp-store
cargo run -p gp-cli -- recover --dir ./gp-store
```

`setup` writes a production configuration, so it enforces the full 24-hour
minimum delay; `recover` advances an explicit monotonic clock past it. Pass
`--compressed-delay` for a demo-speed configuration.

**[RUNBOOK.md](RUNBOOK.md)** walks through every command, what to click in the
simulator, how to read the metadata numbers, and how to verify the scope claims
yourself instead of taking this file's word for them.

---

## How it works

Two keys per secret, deliberately held by different people:

```text
A    authorization key   →  Shamir(s-of-m)  →  the signers
DEK  data-encryption key →  Shamir(k-of-n)  →  the guardians, but sealed under A
```

Setup, on the owner's device and nowhere else:

```text
secret ──AEAD(DEK)──▶ C ──Reed-Solomon(k,n)──▶ F₁…Fₙ ──▶ guardians
DEK    ──Shamir(k,n)──▶ D₁…Dₙ ──AEAD(Kᵢ)──▶ E₁…Eₙ ──▶ guardians
                                    where Kᵢ = HKDF(A, …‖config_id‖version‖i)
A      ──Shamir(s,m)──▶ A₁…Aₘ ──▶ signers
```

Guardian *i* stores one ciphertext fragment, one sealed DEK share, a Merkle
proof and a pseudonymous policy record. It holds no A, so its material is inert.
Signers hold shares of A but none of the guardian material. Neither side can
recover alone.

Recovery, on a blank device:

```text
scan Recovery Card → fetch Config Capsule → generate a fresh one-time KEM recipient
  → s signer approvals, each bound to this exact request and recipient
  → reconstruct A → unseal the Recovery Descriptor → learn the guardian roster privately
  → BeginRecoveryCertificate → guardians start a monotonic delay
  → [ cancellation window ]
  → ReleaseCertificate → guardians release, sealed to that exact recipient
  → verify → k Eᵢ → DEK, k Fᵢ → C, DEK+C → secret, locally
```

The guardian roster is never published. It lives inside the Recovery Descriptor,
sealed under a key derived from A, so learning it requires the signer threshold —
which is a stated trust assumption, not a hidden one.

### The eight recovery states

```text
Created → AwaitingApprovals → Authorized → DelayPending → Releasing → Completed
                                                ↓              ↓
                                            Cancelled       Expired
```

There is no path around them. A threshold-valid cancellation is permanent for
every honest node that observes it, and a signer that voted to cancel will never
vote to release.

---

## The demo

Five legs, all deterministic from a seed, all runnable from the GUI sidebar or
the CLI:

| Leg | Command | What it shows |
|---|---|---|
| 1–2 | `gp demo --scenario happy` | Setup, then recovery on a blank device with one of three signers unavailable |
| 3 | `gp demo --scenario malicious` | A guardian corrupts its fragment and another goes dark; both are caught, treated as erasures, and replaced |
| 4 | `gp demo --scenario cancel` | A threshold cancellation lands during the delay; the request is permanently dead |
| 5 | `gp demo --scenario metadata-off\|-basic\|-strong` | The same seeded recovery under three metadata modes |

```sh
cargo run -p gp-cli -- replay --scenario malicious --seed 20260808
```

runs it twice and compares digests — the same seed produces a byte-identical
trace, so the demo cannot fail differently on stage than it did in rehearsal.

### The simulator

`gp serve` opens a node canvas with live packet animation, the recovery state
machine, a scrubable timeline, and five inspector panels: the protocol log, the
cryptographic objects as they are built and taken apart, the observer view, the
"who knows what" matrix, and the Recovery Card with its privacy caveat.

The **Kernel view / Observer view** toggle is the point of the metadata leg. In
kernel view, real cells are coloured by message type and cover cells are dimmed.
In observer view every cell renders identically — because that is exactly how
much a passive observer can tell them apart.

---

## Metadata modes

| | OFF | BASIC | STRONG |
|---|---|---|---|
| multi-hop routing | — | ✓ | ✓ |
| randomized delays | — | ✓ | ✓ |
| rotating opaque mailbox ids | — | ✓ | ✓ |
| fixed-size bucketed cells | — | — | ✓ |
| epoch batching | — | — | ✓ |
| continuous cover traffic | — | — | ✓ |
| identical real/dummy outer format | — | — | ✓ |

The observer panel scores this rather than asserting it. It groups observations
into `(link, epoch)` classes, reads off each class's signature — cell count plus
size buckets — and counts how many classes carrying real traffic have a signature
that cover-only classes also produce. In OFF and BASIC there is no cover traffic
at all, so every observed cell is a real one and the answer is zero. In STRONG,
roughly 80% of real classes stop standing out.

**What is still visible in STRONG**: size buckets, total volume over time, cells
per epoch. And endpoints still know their own role — a signer that is asked to
approve knows it is participating in *some* recovery, and a guardian that
releases knows one of its opaque slots was touched. Those are unavoidable and the
UI says so.

**Not claimed**: perfect anonymity, information-theoretic metadata privacy, full
size hiding, post-quantum security, availability against an adversary that drops
every route, or privacy against threshold collusion.

---

## Workspace

```text
crates/
  gp-types      protocol types only — no crypto, no I/O
  gp-crypto     the only crate that touches cryptographic primitives
  gp-wire       canonical encoding: every signed transcript is built by hand
  gp-core       deterministic state machines — no clock, no sockets, no OS RNG
  gp-storage    durable state (in-memory and JSON file backends)
  gp-transport  cells, mailboxes, routes, metadata modes
  gp-sim        virtual clock and network, adversarial toggles, cover traffic
  gp-ipc        versioned local IPC shared by CLI, GUI and tests
  gp-gui-sim    loopback HTTP gateway + the embedded single-page simulator
  gp-cli        setup, recovery, demo, replay, serve
```

Three rules hold the design together:

1. **`gp-core` is pure.** No system clock, no filesystem, no sockets, no
   environment, no OS randomness. Time, entropy, storage results and network
   events are injected; every outward effect comes back as an `Action` the host
   executes. The simulator and the real CLI path drive the *same* transitions.
2. **`gp-crypto` is the only door to a cryptographic library.** Everything else
   in the workspace goes through its wrappers. No primitive maths is implemented
   by hand; the Merkle helper is a composition of SHA-256 calls with explicit
   domain separation, not a new primitive.
3. **Nothing is signed over a `serde` output.** Every signature, commitment and
   AEAD associated-data string is built in `gp-wire` from an explicit domain
   label and length-prefixed fields in a fixed order.

### Cryptography

| | |
|---|---|
| Transport KEM | X-Wing (X25519 + ML-KEM-768) — **not** the requested profile, see [BLOCKERS.md](BLOCKERS.md) |
| AEAD | XChaCha20-Poly1305, 256-bit key, 192-bit nonce, fresh nonce per encryption |
| Signatures | Ed25519 — **classical, not post-quantum** |
| Hash / KDF | SHA-256, HKDF-SHA256, domain-separated everywhere |
| Secret sharing | Shamir over GF(256) via `sharks` |
| Erasure coding | Reed-Solomon via `reed-solomon-erasure` |

Reed-Solomon is never asked to detect tampering. Corruption is caught by the AEAD
and the Merkle commitment; erasure coding only restores availability once invalid
contributions have been rejected.

---

## Tests

```sh
cargo test --workspace   # everything (~85 s; the stall scenarios run a full timeline)
make test                # the same, plus clippy and three replay determinism checks
make gui-check           # render-check the browser frontend against real traces (needs node)
```

`make` is optional — if it is not on your PATH, the `test` target is just
`cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`,
and `gp replay` for each scenario.

Roughly 100 tests. The ones that matter:

- **`gp-crypto`** — s-of-m and k-of-n reconstruction, failure below threshold,
  AEAD tamper detection, Merkle proofs across many tree sizes, KEM recipient
  isolation, and a test asserting that Reed-Solomon *does not* catch a flipped
  bit, which is why the commitment exists.
- **`gp-core/tests/protocol.rs`** — the correct A opens every sealed DEK share and
  a wrong A opens none; share contexts are bound to config id, version and
  guardian index; swapping the recovery recipient invalidates every approval; an
  approval cannot be lifted onto another request; stale versions, expired
  requests and over-long lifetimes are rejected; non-members cannot forge
  membership; guardians refuse to release early, without a Begin certificate, to
  a substituted recipient, below threshold, or after a cancellation; a
  retransmitted Begin does not restart the delay; tampered material fails the
  commitment.
- **`gp-sim/tests/scenarios.rs`** — the four demo legs end to end, recovery under
  10% packet loss and duplication, byte-identical replay from a seed, and the
  metadata-mode comparison including a check that the observer view never carries
  the kernel's real/dummy bit.

---

## What is real and what is not

This is a real protocol implementation. It is **not** a real network
implementation, and the line between those two things sits in exactly one place.

**Real Rust, running real primitives:**

- the A/DEK split, Shamir sharing, Reed-Solomon coding, XChaCha20-Poly1305, the
  hybrid KEM, Ed25519, HKDF, and the Merkle commitments;
- the canonical wire format — every signed transcript, commitment and AEAD
  associated-data string, built byte by byte in `gp-wire`;
- the three state machines and every verification rule they enforce;
- serialization and parsing on the live path. The sender encodes and frames a
  message once, relays forward opaque bytes, and the endpoint unpads, deframes
  and parses. A field that did not survive that round trip would break the run,
  not just a unit test.

**Not real: there are no protocol sockets.** No TCP, no UDP, no Unix domain
sockets carry protocol messages. `gp-sim` moves the encoded bytes over a virtual
network — an event queue with a virtual monotonic clock, modelled latency,
jitter, loss, duplication, multi-hop routes, epoch batching and cover traffic.
The only socket in the workspace is the GUI's loopback HTTP server, and it serves
the user interface, not the protocol.

Consequently, also not real: per-hop onion encryption. In the simulator a relay
is never handed a cell body it could read, so no layered encryption is needed to
keep it honest. A deployment would need genuine per-hop encryption before any
metadata claim survives contact with a hostile relay.

**What that costs, and what it does not.** Nothing in the cryptography or the
state machines depends on the transport being simulated: `gp-core` already takes
network events as injected input and returns sends as `Action`s for a host to
execute, so putting a socket underneath it is a host-layer change, not a protocol
change. What the simulation *does* buy is the thing a socket cannot — a
deterministic, replayable adversary, and an observer view that can be scored.

**Compressed**: the 24-hour delay, in the simulator only. `gp setup` writes a
production configuration and enforces the real 24 hours. It is a guardian policy
against a monotonic clock, not a trust-free cryptographic timelock. A compromised
signer threshold can authorize a malicious recovery; the delay and cancellation
exist to give the legitimate owner a reaction window, not to make that harmless.

**Out of scope**, and not implemented: production mixnet, PIR, anonymous ZK
signer membership, on-chain reputation or slashing, payment escrow, drand
timelock, formal verification.

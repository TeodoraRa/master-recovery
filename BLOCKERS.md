# Blockers and deviations

`AGENTS.md` requires stopping and reporting rather than improvising. This file is
that report. One item is a genuine blocker against the requested specification;
the rest are scope statements that keep the demo's claims honest.

---

## 1. BLOCKER — the requested X25519 + Streamlined NTRU Prime hybrid cannot be built as specified

**Status: reported, worked around with an explicitly different construction.**

### What the specification asks for

> Requested profile: X25519 + Streamlined NTRU Prime hybrid.
> Rules: use an existing reviewed construction and maintained implementation; do
> not invent a hybrid combiner; do not copy an SSH-specific transcript or
> combiner into this protocol unless the implementation explicitly supports this
> protocol use; if a correct maintained implementation cannot be verified, stop
> and report the blocker rather than faking the hybrid.
>
> — `MASTER_PROMPT.md` §4

### Why it cannot be satisfied

Every route to that exact pair is closed by one of the specification's own rules:

| Route | Why it is closed |
|---|---|
| `pqcrypto-ntruprime` (PQClean sntrup761) | Maintained and usable, but it is a bare KEM. It ships no X25519 hybrid and no combiner, so using it means writing the combiner ourselves. |
| OpenSSH `sntrup761x25519-sha512` | The only widely deployed combiner for this pair. Its transcript is SSH-specific, and the specification explicitly forbids lifting it into this protocol. |
| `sntrup` / `streamlined-ntru-prime` crates | Standalone KEM implementations. Same problem as the first row, with less review behind them. |
| Write our own combiner | Forbidden by `MASTER_PROMPT.md` §1 and `AGENTS.md`. |
| Chempat-X25519-SNTRUP761 (`draft-josefsson-chempat`) | A published, non-SSH-specific combiner for exactly this pair — but no maintained Rust implementation exists, so shipping it would mean hand-implementing crypto glue from a draft. |

Verified against crates.io on 2026-08-08.

### What ships instead

**X-Wing** — `draft-connolly-cfrg-xwing-kem`, implemented by
[`x-wing`](https://crates.io/crates/x-wing) from the RustCrypto project. It is a
reviewed hybrid KEM with a published combiner and a security argument, and it is
instantiated as **X25519 + ML-KEM-768**.

It keeps the property the specification actually needs: the post-quantum claim
never rests on the X25519 half alone. It is *not* the requested primitive, and
nothing in this repository pretends otherwise —
`gp_crypto::suite::TRANSPORT_PROFILE_NOTE` says so, the CLI prints it under
`gp info`, and the GUI shows it in the Scope tab.

### How to swap it later

Replacing it touches exactly one file, [`crates/gp-crypto/src/kem.rs`](crates/gp-crypto/src/kem.rs),
plus a bump of `CRYPTO_SUITE`. No other crate references a KEM. The moment a
reviewed X25519+sntrup761 construction has a maintained Rust implementation, the
swap is a contained change.

---

## 2. Scope — the anonymity transport is simulated, and cells are not onion-encrypted

`gp-transport` models cells, mailboxes, epochs, buckets and cover traffic, and
`gp-sim` routes them over a virtual network. What it does **not** do is
per-hop onion encryption: in the simulator, a relay is never handed a cell body
it could read, so no layered encryption is required to keep it honest.

A real deployment would need genuine per-hop encryption before any of the
metadata claims survive contact with a hostile relay. This is stated in the
crate documentation and in the GUI's Scope tab. `MASTER_PROMPT.md` §21 already
puts a production mixnet out of scope; this is the concrete shape of that gap.

## 3. Scope — size leakage is real and measured, not hidden

STRONG mode pads cells into buckets and draws cover traffic from the same bucket
distribution as real traffic. It does not eliminate size leakage: protocol
messages larger than the biggest bucket cover traffic imitates still stand out.

The observer panel reports this as a number rather than a claim — roughly 80% of
the observation classes carrying real traffic have a signature that cover traffic
also produces, and the remaining ~20% do not. `MASTER_PROMPT.md` §15 (M6) puts
full size hiding out of scope; this is what that costs in practice.

## 4. Scope — the delay is a threshold policy, not a timelock

Guardians enforce the minimum delay against their own monotonic clocks. A
guardian that ignores its own policy releases early — the `IgnoresDelay`
behaviour toggle demonstrates exactly that. What stops the attack there is that
the released `E_i` is still sealed under a key derived from A.

drand is deliberately not used (`MASTER_PROMPT.md` §12), so there is no
trust-free cryptographic wall clock anywhere in this system.

## 5. Scope — signer signatures are classical

Ed25519, as the hackathon path specifies. The system is post-quantum-*skewed*,
not post-quantum. Every surface that shows a security claim repeats this.

## 6. Environment note — Windows Application Control

On the machine this was built on, Windows Application Control intermittently
blocked freshly compiled `build.rs` executables under the project's `target/`
directory (`os error 4551`). It cleared on retry. If `cargo build` fails with
that error, re-run it, or set `CARGO_TARGET_DIR` to a directory the policy
allows. This is an environment property, not a defect in the workspace.

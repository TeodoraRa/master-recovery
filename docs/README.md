# Guardian Protocol Hackathon Spec

This folder contains the corrected English project specification for a metadata-resistant, post-quantum-skewed decentralized secret recovery prototype.

## Core Idea

For every secret:

```text
A   = authorization key
DEK = data-encryption key
```

- A is Shamir-shared to trusted authorization signers.
- The secret is encrypted locally with DEK.
- The encrypted payload is Reed-Solomon erasure-coded across storage guardians.
- DEK is Shamir-shared across storage guardians.
- Each guardian's DEK share is encrypted under a per-guardian key derived from A.
- Recovery from a new device first requires the signer threshold to reconstruct A.
- A unlocks the private Recovery Descriptor and allows the recovery client to decrypt guardian DEK shares after guardians release them.
- Guardians enforce a minimum 24-hour local monotonic delay.
- Recovery uses a Begin certificate and a later Release certificate, with cancellation during the delay.
- Final DEK reconstruction, ciphertext reconstruction, and plaintext decryption happen only on the new recovery device.

## Metadata Resistance

The guardian roster is never published in plaintext. It is stored inside the Recovery Descriptor encrypted under A.

The simulator provides OFF, BASIC, and STRONG metadata modes. STRONG mode uses the already-defined mixnet-style mechanisms:

- multi-hop routing,
- fixed-size/bucketed cells,
- randomized delays,
- epoch batching,
- rotating opaque mailbox ids,
- dummy request and response traffic,
- continuous cover traffic.

The project does not claim perfect anonymity or full size hiding.

## Files

- `MASTER_PROMPT.md` — complete build instruction set and source of truth.
- `AGENTS.md` — rules for coding agents working in the repository.
- `PROTOCOL.md` — exact setup and recovery protocol.
- `SECURITY.md` — threat assumptions, security invariants, and non-claims.
- `METADATA_RESISTANCE.md` — metadata goals, leakage model, and simulator behavior.
- `ARCHITECTURE.md` — Rust workspace and component boundaries.
- `DEMO.md` — four-minute hackathon demo script.

## Important Scope Notes

- No OTP layer.
- No separate custody key G.
- No drand security-critical timelock.
- Signer signatures remain Ed25519 for the hackathon path and are therefore not post-quantum.
- The requested X25519 + Streamlined NTRU Prime hybrid must not be implemented with a custom combiner.
  As built, that exact pair had no reviewed combiner with a maintained Rust implementation, so the
  implementation ships X-Wing (X25519 + ML-KEM-768) instead and reports the deviation. See
  `../BLOCKERS.md` §1.
- The anonymity transport is simulated for the hackathon.

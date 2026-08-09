# Runbook — how to see and run everything

Every command below is copy-pasteable from the repository root. Expected output
is shown so you can tell at a glance whether something is wrong.

**Prerequisites:** Rust 1.85+ (built on 1.97). `node` is optional and only used
by the frontend render check. `make` is optional. Nothing needs network access
after the first `cargo build` fetches crates.

---

## 1. Sixty seconds

```sh
cargo build --release          # ~2 min the first time, seconds after
./target/release/gp info       # what this is, and what it is not
./target/release/gp demo       # the whole protocol, narrated
```

`gp info` prints the crypto suite and two caveats you should read before
believing anything else — the post-quantum status, and the transport-profile
deviation explained in [BLOCKERS.md](BLOCKERS.md).

---

## 2. The visual simulator — start here

```sh
./target/release/gp serve
```

Then open **http://127.0.0.1:8781**. Add `--port N` if 8781 is taken.

It loads the "setup and recovery" leg and starts playing immediately. What to do,
in the order that tells the story:

**Watch the canvas.** Owner (left) → guardians and signers → recovery device
(right), through four mix nodes. Coloured dots are real protocol messages; faint
grey dots are cover traffic. The label under each node is its live state.

**Follow the state pills** under the canvas:
`AwaitingApprovals → Authorized → DelayPending → Releasing → Completed`. Those
are five of the eight states in the machine; the other three are `Created`,
`Cancelled` and `Expired`.

**Open the Crypto tab** (right panel). It lists the cryptographic objects as they
are built — the DEK, the AEAD ciphertext, the Reed-Solomon fragments, the Shamir
splits, the per-guardian sealing keys derived from A, the Merkle root, and the
descriptor sealed under A.

**Press the "Kernel view" button** above the state pills to switch to
**Observer view**. This is the point of the whole metadata argument: in kernel
view real and cover traffic look different because the simulator drew them and
knows which is which. In observer view every cell renders identically, because
that is exactly how much a passive observer can distinguish.

**Open the Observer tab.** It reports what an observer measured, then scores how
much of it stands out — see §5. The "privileged view" block is labelled as
information the observer does not have.

**Open the Who knows what tab.** Every party, and what it inherently learns.
Note the rows that say *yes*: a signer knows it was asked to approve something, a
guardian knows one of its slots was touched, and a colluding signer threshold can
reconstruct A and read the guardian roster. Those are stated, not hidden.

**Then run the other legs** from the sidebar:

| Sidebar button | What to watch for |
|---|---|
| Legs 1–2 | Signer 2 never responds; recovery completes on two approvals |
| Leg 3 | Log turns red — guardian 1's material fails the Merkle check, guardian 3 times out, both are replaced |
| Leg 4 | State goes to `Cancelled`; every guardian logs "permanently dead"; nothing is recovered |
| Leg 5 (×3) | Compare the Observer tab across OFF / BASIC / STRONG |

**Then turn the knobs.** Sliders and dropdowns on the left, then **Run**. Try
packet loss at 20%, or set guardian 1 to "forges its signature", or drag the
delay to 12 s and watch `DelayPending` hold. Every run is a pure function of
those controls plus the seed — set the same seed twice and you get the identical
trace.

Stop the server with Ctrl-C.

---

## 3. The command line

```sh
gp demo    [--scenario NAME] [--seed N]
gp replay  [--scenario NAME] [--seed N] [--json PATH]
gp serve   [--port N]
gp setup   --secret TEXT|@FILE --dir DIR
gp recover --dir DIR [--approve LIST] [--out PATH]
gp info
```

Scenarios: `happy`, `malicious`, `cancel`, `metadata-off`, `metadata-basic`,
`metadata-strong`.

### The four demo legs

```sh
./target/release/gp demo --scenario happy
./target/release/gp demo --scenario malicious
./target/release/gp demo --scenario cancel
```

`--scenario malicious` is the most interesting read. Look for:

```text
[  11.40s] REJECT guardian 1: guardian material does not match the committed Merkle root
[  11.40s] recovery-0   erasure recorded; requesting replacement contribution from guardian 5
[  12.50s] REJECT guardian 3: no response before the timeout
[  14.00s] recovery-0   reconstructed 48 bytes locally from 5 guardian contributions
[  14.00s] RECOVERED (matches original: true)
```

A corrupted fragment is caught by the *commitment*, not by Reed-Solomon, and a
silent guardian is caught by timeout. Both become erasures and both are replaced.

`--scenario cancel` ends differently, and should:

```text
final state             Cancelled
secret recovered        no
```

with all eight guardians logging `Refused: request was cancelled and can never be
released`.

### Determinism

```sh
./target/release/gp replay --scenario malicious --seed 20260808
```

```text
run 1 digest 56d9d97adb9102cf
run 2 digest 56d9d97adb9102cf
identical — the run is reproducible from seed 20260808
```

Add `--json trace.json` to dump the full trace for inspection.

---

## 4. The file-backed path — no simulator involved

This is the one that answers "is the protocol real". It writes durable state to
disk and drives the same `gp-core` state machines with no network and no
simulator anywhere.

```sh
./target/release/gp setup --secret "my seed phrase: abandon ability able" --dir ./gp-store
```

This writes a **production** configuration, so it enforces the real 24-hour
minimum delay (`--compressed-delay` for a demo-speed one). It prints the Recovery
Card and its privacy caveat.

Look at what actually landed on disk:

```sh
ls ./gp-store                       # owner, config-store, signer-0..2, guardian-0..7
cat ./gp-store/guardian-3/record.json
```

A guardian record holds an opaque slot id, one ciphertext fragment, one sealed
DEK share, a Merkle proof, and a pseudonymous policy record. There is no owner
identity, no plaintext, and no list of the other guardians.

```sh
cat ./gp-store/owner/card.json      # config id, capsule locator, signer mailboxes
cat ./gp-store/config-store/capsule.json | head -20
```

The capsule holds thresholds, commitments and the *sealed* descriptor. Search it
for a guardian mailbox and you will not find one.

Now recover:

```sh
./target/release/gp recover --dir ./gp-store
```

```text
  signer 0 approved (1/2 needed)
  signer 1 approved (2/2 needed)
  A reconstructed from 2 shares; descriptor unsealed, 8 guardians discovered privately
  state → Authorized
  state → DelayPending
  guardian 0 accepted; not_before = 86400000 ms
  ...
advancing the monotonic clock by 24.0 h to clear the minimum delay
  state → Releasing
  reconstructed 55 bytes locally from 5 guardian contributions
final state: Completed
recovered secret:
my seed phrase: abandon ability able
```

`not_before = 86400000 ms` is the real 24 hours. The clock is explicit and
monotonic; nothing in the recovery path can shorten it.

Try breaking it:

```sh
./target/release/gp recover --dir ./gp-store --approve 0      # one signer only
```

```text
error: 1 approving signers named, but the threshold is 2
```

Binary secrets work too:

```sh
./target/release/gp setup   --secret @somefile.bin --dir ./gp-bin
./target/release/gp recover --dir ./gp-bin --out recovered.bin
cmp somefile.bin recovered.bin && echo identical
```

---

## 5. Reading the metadata numbers

```sh
for m in off basic strong; do
  ./target/release/gp demo --scenario metadata-$m 2>&1 \
    | grep -A5 -- "-- metadata"
done
```

```text
-- metadata, mode OFF --
  cells observed          66
  real / cover            66 / 0
  classes carrying real traffic that do not stand out: 0 of 32
  observer can trivially isolate the recovery flow: true

-- metadata, mode BASIC --
  cells observed          292
  real / cover            292 / 0
  classes carrying real traffic that do not stand out: 0 of 68
  observer can trivially isolate the recovery flow: true

-- metadata, mode STRONG --
  cells observed          17040
  real / cover            392 / 16648
  classes carrying real traffic that do not stand out: 232 of 299
  observer can trivially isolate the recovery flow: false
```

How to read this. The observer groups what it sees into `(link, epoch)` classes
and reads off a signature: how many cells, and which size buckets. A class that
carries real traffic only *stands out* if its signature never occurs among the
classes carrying cover traffic alone.

- **OFF and BASIC** have no cover traffic at all, so every observed cell is a real
  one and there is nothing to hide behind. Zero classes are hidden. BASIC still
  buys multi-hop routing and rotating mailbox ids, which is not nothing — but it
  does not stop a volume-and-timing correlation.
- **STRONG** hides about 78% of them. The remaining ~22% are protocol messages
  larger than the biggest bucket cover traffic imitates. That is size leakage,
  and it is explicitly out of scope rather than papered over.

The `real / cover` split is kernel-only. It is computed by the simulator because
it drew the packets; no relay, endpoint or observer view is ever handed that bit.

---

## 6. Tests

```sh
cargo test --workspace
```

~130 tests, about 85 seconds. Three of the scenario tests deliberately run a full
timeline to a stall, which is most of that time.

Run a layer at a time to see what each proves:

```sh
cargo test -p gp-crypto     # primitives: sharing, coding, AEAD, Merkle, KEM
cargo test -p gp-wire       # every field of every signed transcript is covered
cargo test -p gp-core       # the protocol's security invariants, no network
cargo test -p gp-transport  # cells, buckets, mailbox rotation, wire round trip
cargo test -p gp-sim        # the four demo legs end to end
```

Two worth reading by name:

```sh
cargo test -p gp-core --test protocol -- --nocapture
```

`a_wrong_a_opens_nothing`, `swapping_the_recovery_recipient_invalidates_every_approval`,
`a_cancelled_request_can_never_be_released`,
`a_guardian_will_not_release_before_its_delay_elapses`,
`re_delivering_the_same_begin_certificate_does_not_restart_the_delay`.

```sh
cargo test -p gp-crypto erasure
```

Includes `corrupted_shard_is_not_detected_by_rs`, which asserts that Reed-Solomon
happily reconstructs garbage from a flipped bit. That test exists to document why
the Merkle commitment is not optional.

Everything at once, the way CI would:

```sh
make test          # cargo test + clippy -D warnings + three replay checks
```

If `make` is not on your PATH, that is:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
./target/release/gp replay --scenario happy     --seed 20260808
./target/release/gp replay --scenario malicious --seed 20260808
./target/release/gp replay --scenario cancel    --seed 20260808
```

### Checking the browser frontend

The Rust tests cannot see whether the page reads the trace format correctly.
This loads the real page script into a stub DOM and drives every render function
over four scenarios:

```sh
./target/release/gp serve --port 8795 &
node tools/gui-check.mjs 8795
kill %1
```

Or `make gui-check`, which does the same and cleans up after itself.

---

## 7. Verifying the claims yourself

Do not take the README's word for the scope. Check it:

```sh
# No protocol sockets. The only hit is the GUI's loopback server.
grep -rn "TcpListener\|TcpStream\|UdpSocket\|UnixStream\|std::net" crates --include=*.rs
```

```sh
# gp-core is pure: no clock, no filesystem, no sockets, no OS randomness.
grep -rn "SystemTime\|Instant::now\|std::fs\|std::net\|std::env\|OsRng" crates/gp-core/src
```

```sh
# Only gp-crypto depends on a cryptographic library.
grep -l "chacha20poly1305\|ed25519-dalek\|x-wing\|sharks\|reed-solomon" crates/*/Cargo.toml
```

```sh
# Nothing is signed over a serde output — every transcript is built by hand.
sed -n '1,40p' crates/gp-wire/src/transcript.rs
```

---

## 8. Where the code lives

| Looking for | Read |
|---|---|
| what setup actually does | `crates/gp-core/src/setup.rs` |
| every rule a guardian enforces | `crates/gp-core/src/guardian.rs` |
| the cancel-beats-release invariant | `crates/gp-core/src/signer.rs` |
| local reconstruction | `crates/gp-core/src/client.rs`, `fn reconstruct` |
| every signed byte string | `crates/gp-wire/src/transcript.rs` |
| the transport-profile blocker | `crates/gp-crypto/src/kem.rs` header, and `BLOCKERS.md` |
| cover traffic and observer scoring | `crates/gp-sim/src/sim.rs`, `fn on_cover_tick` / `fn build_observer_summary` |
| the frontend | `crates/gp-gui-sim/src/index.html` |

---

## 9. Troubleshooting

**`os error 4551` during `cargo build`.** Windows Application Control blocking a
freshly compiled build script under `target/`. Re-run the build; it clears. If it
persists, set `CARGO_TARGET_DIR` to a directory the policy allows.

**Port already in use.** `gp serve --port 9000`.

**`make: command not found`.** Use the explicit commands in §6.

**The GUI feels heavy in STRONG mode.** A STRONG run generates ~17 000 cells and
the trace is several MB. The page keeps every real cell and samples cover traffic
down for rendering; all statistics are still computed over the full set,
server-side. Lower "Cover cells / epoch" if you want a lighter animation.

**A scenario ends in `Expired`.** That is a real outcome, not a crash — a request
that cannot reach its threshold runs out its lifetime. `gp demo` prints the final
state and the reason.

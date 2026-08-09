//! Crypto-suite identity and the honest post-quantum status string.

/// Identifier bound into every signed transcript and every AEAD associated-data
/// context. A peer running a different suite fails verification rather than
/// silently interoperating.
pub const CRYPTO_SUITE: &str = "gp-suite-v1:\
xwing-x25519-mlkem768/\
xchacha20poly1305/\
hkdf-sha256/\
ed25519-classical/\
shamir-gf256/\
reed-solomon-gf256";

/// Shown verbatim in the GUI, the CLI banner and the README.
///
/// The prototype is post-quantum-*skewed*, not post-quantum. Signer signatures
/// are Ed25519 and are therefore classical.
pub const PQ_STATUS: &str = "POST-QUANTUM-SKEWED, NOT FULLY POST-QUANTUM. \
Transport key establishment is a hybrid KEM (X25519 + ML-KEM-768 via X-Wing), so the \
confidentiality of transported shares does not rest on X25519 alone. Signer and guardian \
signatures are Ed25519 and are CLASSICAL: an adversary with a cryptographically relevant \
quantum computer could forge them. Do not describe this system as post-quantum secure.";

/// The requested transport profile, and why it is not what ships. See BLOCKERS.md.
pub const TRANSPORT_PROFILE_NOTE: &str = "Requested profile was X25519 + Streamlined NTRU Prime. \
No maintained crate implements a reviewed general-purpose combiner for that pair, and inventing \
one is forbidden by the specification, so the shipped hybrid is X-Wing (X25519 + ML-KEM-768), a \
reviewed construction with a published combiner. See BLOCKERS.md.";

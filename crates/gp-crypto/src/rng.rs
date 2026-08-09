//! Deterministic, explicitly seeded randomness.
//!
//! Nothing in this workspace calls the OS RNG. Every actor is handed a `DetRng`
//! seeded from the simulation seed (or, in a real deployment, from a seed the
//! host process generates once at startup and never shares). That is what makes
//! the demo replayable from a fixed seed.

use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;

use crate::hash::LengthPrefixed;

/// ChaCha20-based CSPRNG with an explicit 32-byte seed.
pub struct DetRng {
    inner: ChaCha20Rng,
}

impl std::fmt::Debug for DetRng {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DetRng(..)")
    }
}

impl DetRng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        DetRng {
            inner: ChaCha20Rng::from_seed(seed),
        }
    }

    /// Seed from a small integer. Convenience for demo seeds typed by a human.
    pub fn from_u64(seed: u64) -> Self {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_be_bytes());
        Self::from_seed(crate::hash::sha256(&s))
    }

    /// Derive an independent child stream, labelled so that two different roles
    /// never share a stream.
    ///
    /// This models independent key generation: each signer and each guardian is
    /// constructed with its own child stream and generates its own private key,
    /// rather than every key being derived from one owner master seed.
    pub fn child(&mut self, label: &str, index: u64) -> DetRng {
        let mut base = [0u8; 32];
        self.inner.fill_bytes(&mut base);
        let mut lp = LengthPrefixed::new("gp/rng-child/v1");
        lp.push_bytes(&base).push_str(label).push_u64(index);
        DetRng::from_seed(lp.digest())
    }

    pub fn fill(&mut self, out: &mut [u8]) {
        self.inner.fill_bytes(out);
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.inner.fill_bytes(&mut v);
        v
    }

    pub fn array<const N: usize>(&mut self) -> [u8; N] {
        let mut a = [0u8; N];
        self.inner.fill_bytes(&mut a);
        a
    }

    /// Uniform value in `0..n`. Used only for simulation decisions (route choice,
    /// packet loss), never for key material.
    pub fn below(&mut self, n: u64) -> u64 {
        assert!(n > 0, "below(0) is undefined");
        // Rejection sampling keeps the distribution uniform and deterministic.
        let zone = u64::MAX - (u64::MAX % n);
        loop {
            let mut b = [0u8; 8];
            self.inner.fill_bytes(&mut b);
            let v = u64::from_be_bytes(b);
            if v < zone {
                return v % n;
            }
        }
    }

    /// Escape hatch for crates that require a `rand::Rng` (the Shamir dealer).
    pub(crate) fn rand_compat(&mut self) -> &mut ChaCha20Rng {
        &mut self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_seed_same_stream() {
        let mut a = DetRng::from_u64(7);
        let mut b = DetRng::from_u64(7);
        assert_eq!(a.bytes(64), b.bytes(64));
    }

    #[test]
    fn different_seed_different_stream() {
        let mut a = DetRng::from_u64(7);
        let mut b = DetRng::from_u64(8);
        assert_ne!(a.bytes(64), b.bytes(64));
    }

    #[test]
    fn children_are_independent_and_reproducible() {
        let mut root = DetRng::from_u64(1);
        let mut s0 = root.child("signer", 0);
        let mut g0 = root.child("guardian", 0);
        assert_ne!(s0.bytes(32), g0.bytes(32));

        let mut root2 = DetRng::from_u64(1);
        let mut s0b = root2.child("signer", 0);
        let mut root3 = DetRng::from_u64(1);
        let mut s0c = root3.child("signer", 0);
        assert_eq!(s0b.bytes(32), s0c.bytes(32));
    }

    #[test]
    fn below_is_in_range() {
        let mut r = DetRng::from_u64(3);
        for _ in 0..200 {
            assert!(r.below(5) < 5);
        }
    }
}

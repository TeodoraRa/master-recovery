//! Shamir secret sharing over GF(256), via the `sharks` crate.
//!
//! No field arithmetic is implemented here and no custom prime is hardcoded. The
//! 256-bit secrets in this protocol (A and DEK) are shared byte-wise by the
//! library, which is why the threshold and share count are limited to 255.

use sharks::{Share, Sharks};
use zeroize::Zeroizing;

use crate::rng::DetRng;
use crate::{CryptoError, Result};

/// One serialized Shamir share (x-coordinate plus y-bytes).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ShamirShare(pub Vec<u8>);

impl std::fmt::Debug for ShamirShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ShamirShare({} bytes)", self.0.len())
    }
}

impl ShamirShare {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The share's x-coordinate. Distinct per shareholder.
    pub fn x(&self) -> Option<u8> {
        self.0.first().copied()
    }
}

/// Split `secret` into `count` shares, any `threshold` of which reconstruct it.
pub fn shamir_split(
    secret: &[u8],
    threshold: u16,
    count: u16,
    rng: &mut DetRng,
) -> Result<Vec<ShamirShare>> {
    if threshold == 0 || threshold > count {
        return Err(CryptoError::Shamir(
            "threshold must be in 1..=count".into(),
        ));
    }
    if count > 255 {
        return Err(CryptoError::Shamir("at most 255 shares".into()));
    }
    let dealer = Sharks(threshold as u8);
    Ok(dealer
        .dealer_rng(secret, rng.rand_compat())
        .take(count as usize)
        .map(|s| ShamirShare(Vec::from(&s)))
        .collect())
}

/// Reconstruct from at least `threshold` distinct valid shares.
///
/// Fewer shares, or shares from a different split, fail or return garbage — the
/// caller authenticates the result (A via the descriptor AEAD, DEK via the
/// payload AEAD), it does not trust this function to detect wrong input.
pub fn shamir_combine(shares: &[ShamirShare], threshold: u16) -> Result<Zeroizing<Vec<u8>>> {
    if threshold == 0 {
        return Err(CryptoError::Shamir("threshold must be >= 1".into()));
    }
    if shares.len() < threshold as usize {
        return Err(CryptoError::Shamir(format!(
            "need {} shares, got {}",
            threshold,
            shares.len()
        )));
    }
    let parsed: std::result::Result<Vec<Share>, _> = shares
        .iter()
        .map(|s| Share::try_from(s.0.as_slice()))
        .collect();
    let parsed = parsed.map_err(|e| CryptoError::Shamir(e.to_string()))?;
    Sharks(threshold as u8)
        .recover(parsed.as_slice())
        .map(Zeroizing::new)
        .map_err(|e| CryptoError::Shamir(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret() -> [u8; 32] {
        let mut s = [0u8; 32];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8 ^ 0xa5;
        }
        s
    }

    #[test]
    fn any_threshold_subset_reconstructs() {
        let mut rng = DetRng::from_u64(1);
        let shares = shamir_split(&secret(), 2, 3, &mut rng).unwrap();
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            let subset = vec![shares[i].clone(), shares[j].clone()];
            assert_eq!(&shamir_combine(&subset, 2).unwrap()[..], &secret()[..]);
        }
    }

    #[test]
    fn insufficient_shares_do_not_reconstruct() {
        let mut rng = DetRng::from_u64(1);
        let shares = shamir_split(&secret(), 3, 5, &mut rng).unwrap();
        assert!(shamir_combine(&shares[..2], 3).is_err());
        // Even if the caller lies about the threshold, two shares of a 3-of-5
        // split must not yield the secret.
        if let Ok(v) = shamir_combine(&shares[..2], 2) {
            assert_ne!(&v[..], &secret()[..]);
        }
    }

    #[test]
    fn shares_are_distinct() {
        let mut rng = DetRng::from_u64(1);
        let shares = shamir_split(&secret(), 5, 8, &mut rng).unwrap();
        let xs: std::collections::BTreeSet<_> = shares.iter().filter_map(|s| s.x()).collect();
        assert_eq!(xs.len(), 8);
        assert!(!xs.contains(&0));
    }

    #[test]
    fn k_of_n_dek_split() {
        let mut rng = DetRng::from_u64(9);
        let shares = shamir_split(&secret(), 5, 8, &mut rng).unwrap();
        let subset: Vec<_> = shares.iter().skip(2).take(5).cloned().collect();
        assert_eq!(&shamir_combine(&subset, 5).unwrap()[..], &secret()[..]);
    }

    #[test]
    fn bad_parameters_rejected() {
        let mut rng = DetRng::from_u64(1);
        assert!(shamir_split(&secret(), 0, 3, &mut rng).is_err());
        assert!(shamir_split(&secret(), 4, 3, &mut rng).is_err());
    }
}

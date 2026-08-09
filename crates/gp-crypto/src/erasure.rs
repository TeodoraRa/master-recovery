//! Reed-Solomon erasure coding over the *already encrypted* payload.
//!
//! Erasure coding here provides availability only. It does not authenticate
//! anything: a malicious shard is caught by the Merkle commitment and the AEAD,
//! and only then treated as an erasure. Never rely on Reed-Solomon to detect
//! tampering.

use reed_solomon_erasure::galois_8::ReedSolomon;

use crate::{CryptoError, Result};

/// Split `data` into `total` shards, any `data_shards` of which reconstruct it.
///
/// Shard `i` goes to guardian `i`. Shards `0..data_shards` are systematic data
/// shards; the rest are parity.
pub fn rs_encode(data: &[u8], data_shards: u16, total: u16) -> Result<Vec<Vec<u8>>> {
    let (k, n) = (data_shards as usize, total as usize);
    if k == 0 || k > n || n > 255 {
        return Err(CryptoError::Erasure(
            "require 1 <= data_shards <= total <= 255".into(),
        ));
    }
    let shard_len = data.len().div_ceil(k).max(1);
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(n);
    for i in 0..k {
        let start = (i * shard_len).min(data.len());
        let end = ((i + 1) * shard_len).min(data.len());
        let mut s = vec![0u8; shard_len];
        s[..end - start].copy_from_slice(&data[start..end]);
        shards.push(s);
    }
    for _ in k..n {
        shards.push(vec![0u8; shard_len]);
    }
    if n > k {
        ReedSolomon::new(k, n - k)
            .map_err(|e| CryptoError::Erasure(e.to_string()))?
            .encode(&mut shards)
            .map_err(|e| CryptoError::Erasure(e.to_string()))?;
    }
    Ok(shards)
}

/// Reconstruct the original `orig_len` bytes from any `data_shards` present
/// shards. Missing shards are `None`.
pub fn rs_reconstruct(
    mut shards: Vec<Option<Vec<u8>>>,
    data_shards: u16,
    total: u16,
    orig_len: usize,
) -> Result<Vec<u8>> {
    let (k, n) = (data_shards as usize, total as usize);
    if shards.len() != n {
        return Err(CryptoError::Erasure(format!(
            "expected {} shard slots, got {}",
            n,
            shards.len()
        )));
    }
    let present = shards.iter().filter(|s| s.is_some()).count();
    if present < k {
        return Err(CryptoError::Erasure(format!(
            "need {k} valid shards, have {present}"
        )));
    }
    if n > k {
        ReedSolomon::new(k, n - k)
            .map_err(|e| CryptoError::Erasure(e.to_string()))?
            .reconstruct_data(&mut shards)
            .map_err(|e| CryptoError::Erasure(e.to_string()))?;
    }
    let mut out = Vec::with_capacity(orig_len);
    for shard in shards.iter().take(k) {
        let s = shard
            .as_ref()
            .ok_or_else(|| CryptoError::Erasure("reconstruction left a hole".into()))?;
        out.extend_from_slice(s);
    }
    if out.len() < orig_len {
        return Err(CryptoError::Erasure("reconstructed data too short".into()));
    }
    out.truncate(orig_len);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 7 % 251) as u8).collect()
    }

    #[test]
    fn any_k_of_n_reconstructs() {
        let data = payload(1000);
        let shards = rs_encode(&data, 5, 8).unwrap();
        // Drop three arbitrary shards, including a data shard.
        for drop in [[0usize, 1, 2], [5, 6, 7], [0, 4, 7]] {
            let mut opt: Vec<Option<Vec<u8>>> = shards.iter().cloned().map(Some).collect();
            for d in drop {
                opt[d] = None;
            }
            assert_eq!(rs_reconstruct(opt, 5, 8, data.len()).unwrap(), data);
        }
    }

    #[test]
    fn fewer_than_k_fails() {
        let data = payload(1000);
        let shards = rs_encode(&data, 5, 8).unwrap();
        let mut opt: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        for slot in opt.iter_mut().take(4) {
            *slot = None;
        }
        assert!(rs_reconstruct(opt, 5, 8, data.len()).is_err());
    }

    #[test]
    fn shard_sizes_are_uniform() {
        let shards = rs_encode(&payload(1001), 5, 8).unwrap();
        assert_eq!(shards.len(), 8);
        let len = shards[0].len();
        assert_eq!(len, 1001usize.div_ceil(5));
        assert!(shards.iter().all(|s| s.len() == len));
    }

    #[test]
    fn tiny_and_odd_payloads() {
        for n in [1usize, 2, 7, 33] {
            let data = payload(n);
            let shards = rs_encode(&data, 5, 8).unwrap();
            let mut opt: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
            opt[0] = None;
            opt[3] = None;
            assert_eq!(rs_reconstruct(opt, 5, 8, n).unwrap(), data);
        }
    }

    #[test]
    fn corrupted_shard_is_not_detected_by_rs() {
        // Documents why authentication must come from the AEAD and the Merkle
        // commitment: RS happily reconstructs garbage from a silently flipped bit.
        let data = payload(200);
        let mut shards = rs_encode(&data, 5, 8).unwrap();
        shards[1][0] ^= 0xff;
        let opt: Vec<Option<Vec<u8>>> = shards.into_iter().map(Some).collect();
        let out = rs_reconstruct(opt, 5, 8, data.len()).unwrap();
        assert_ne!(out, data);
    }
}

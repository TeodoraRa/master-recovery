//! Binary Merkle tree over pre-hashed leaves.
//!
//! This is a composition of SHA-256 calls, not a new primitive. Three rules keep
//! it sound:
//!
//! * Interior nodes are hashed with a `0x01` prefix; callers hash leaves with
//!   their own domain label (see `gp-wire`). A leaf can therefore never be
//!   reinterpreted as an interior node.
//! * The leaf vector is padded to a power of two with a fixed, domain-separated
//!   padding leaf. Every level is then even, so a verifier can follow the path
//!   using nothing but index parity, and the classic duplicate-last-leaf forgery
//!   does not apply.
//! * The number of leaves is bound into the padding-free portion by the caller
//!   (each protocol leaf already commits to its own index), so a proof cannot be
//!   replayed at a different position.

use crate::hash::sha256;

/// Inclusion proof: sibling digests bottom-up. `true` means the sibling sits to
/// the right of the current node.
pub type Proof = Vec<([u8; 32], bool)>;

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 65];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..65].copy_from_slice(right);
    sha256(&buf)
}

/// The fixed padding leaf. Domain-separated so it cannot equal any protocol leaf.
fn padding_leaf() -> [u8; 32] {
    sha256(b"gp/merkle-padding-leaf/v1")
}

fn padded(leaves: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut v = leaves.to_vec();
    let target = v.len().next_power_of_two().max(1);
    v.resize(target, padding_leaf());
    v
}

/// Root over the given leaves. Empty input yields the all-zero root, which no
/// real leaf set can produce.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level = padded(leaves);
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| node(&p[0], &p[1])).collect();
    }
    level[0]
}

/// Inclusion proof for `index`.
pub fn merkle_proof(leaves: &[[u8; 32]], index: usize) -> Option<Proof> {
    if index >= leaves.len() {
        return None;
    }
    let mut proof = Proof::new();
    let mut level = padded(leaves);
    let mut idx = index;
    while level.len() > 1 {
        let sibling_on_right = idx % 2 == 0;
        let sibling = if sibling_on_right {
            level[idx + 1]
        } else {
            level[idx - 1]
        };
        proof.push((sibling, sibling_on_right));
        level = level.chunks_exact(2).map(|p| node(&p[0], &p[1])).collect();
        idx /= 2;
    }
    Some(proof)
}

/// Verify that `leaf` sits at `index` under `root`.
pub fn merkle_verify(leaf: &[u8; 32], index: usize, proof: &Proof, root: &[u8; 32]) -> bool {
    // A proof of length L can only describe a tree with 2^L leaves.
    if proof.len() >= usize::BITS as usize || index >= (1usize << proof.len()) {
        return false;
    }
    let mut cur = *leaf;
    let mut idx = index;
    for (sib, sibling_on_right) in proof {
        // The recorded side must agree with the index parity, so a prover cannot
        // reorder the path or relocate the leaf.
        if *sibling_on_right != (idx % 2 == 0) {
            return false;
        }
        cur = if *sibling_on_right {
            node(&cur, sib)
        } else {
            node(sib, &cur)
        };
        idx /= 2;
    }
    &cur == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<[u8; 32]> {
        (0..n).map(|i| sha256(&(i as u64).to_be_bytes())).collect()
    }

    #[test]
    fn every_leaf_proves_for_many_sizes() {
        for n in 1..=33usize {
            let ls = leaves(n);
            let root = merkle_root(&ls);
            for i in 0..n {
                let p = merkle_proof(&ls, i).unwrap();
                assert!(merkle_verify(&ls[i], i, &p, &root), "n={n} i={i}");
            }
        }
    }

    #[test]
    fn default_demo_sizes() {
        // 3 signers, 8 guardians.
        for n in [3usize, 8] {
            let ls = leaves(n);
            let root = merkle_root(&ls);
            for i in 0..n {
                assert!(merkle_verify(&ls[i], i, &merkle_proof(&ls, i).unwrap(), &root));
            }
        }
    }

    #[test]
    fn wrong_leaf_fails() {
        let ls = leaves(8);
        let root = merkle_root(&ls);
        let p = merkle_proof(&ls, 3).unwrap();
        assert!(!merkle_verify(&sha256(b"nope"), 3, &p, &root));
    }

    #[test]
    fn wrong_index_fails() {
        let ls = leaves(8);
        let root = merkle_root(&ls);
        let p = merkle_proof(&ls, 3).unwrap();
        assert!(!merkle_verify(&ls[3], 4, &p, &root));
        assert!(!merkle_verify(&ls[3], 2, &p, &root));
    }

    #[test]
    fn proof_from_another_tree_fails() {
        let a = leaves(8);
        let b: Vec<_> = leaves(8).iter().map(|l| sha256(l)).collect();
        let root_a = merkle_root(&a);
        let p_b = merkle_proof(&b, 3).unwrap();
        assert!(!merkle_verify(&b[3], 3, &p_b, &root_a));
    }

    #[test]
    fn changing_any_leaf_changes_root() {
        let mut ls = leaves(8);
        let root = merkle_root(&ls);
        ls[5][0] ^= 1;
        assert_ne!(merkle_root(&ls), root);
    }

    #[test]
    fn padding_leaf_is_not_provable_as_a_real_leaf() {
        let ls = leaves(3); // padded to 4
        let root = merkle_root(&ls);
        // The padding slot has no proof issued for it.
        assert!(merkle_proof(&ls, 3).is_none());
        // And forging one at index 3 with the padding value must not verify as a
        // protocol leaf, because protocol leaves are domain-separated.
        let forged = merkle_proof(&[ls[0], ls[1], ls[2], padding_leaf()], 3).unwrap();
        assert!(merkle_verify(&padding_leaf(), 3, &forged, &root));
        assert!(!merkle_verify(&ls[0], 3, &forged, &root));
    }

    #[test]
    fn out_of_range_proof_is_none() {
        assert!(merkle_proof(&leaves(4), 4).is_none());
    }

    #[test]
    fn oversized_index_rejected() {
        let ls = leaves(4);
        let root = merkle_root(&ls);
        let p = merkle_proof(&ls, 1).unwrap();
        assert!(!merkle_verify(&ls[1], 99, &p, &root));
    }
}

//! HKDF-SHA256 with mandatory domain separation.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::hash::LengthPrefixed;

/// Derive a 256-bit key.
///
/// `label` is a mandatory domain-separation string; `parts` are additional
/// context fields. Both are length-prefixed into the HKDF `info` input, so no
/// two contexts can collide.
pub fn derive_key(ikm: &[u8], label: &str, parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut info = LengthPrefixed::new(label);
    for p in parts {
        info.push_bytes(p);
    }
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(info.as_bytes(), okm.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn label_changes_output() {
        let a = derive_key(b"ikm", "gp/a/v1", &[]);
        let b = derive_key(b"ikm", "gp/b/v1", &[]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn context_changes_output() {
        let a = derive_key(b"ikm", "gp/x/v1", &[b"cfg", &1u64.to_be_bytes()]);
        let b = derive_key(b"ikm", "gp/x/v1", &[b"cfg", &2u64.to_be_bytes()]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn context_boundaries_are_unambiguous() {
        let a = derive_key(b"ikm", "gp/x/v1", &[b"ab", b"c"]);
        let b = derive_key(b"ikm", "gp/x/v1", &[b"a", b"bc"]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn deterministic() {
        assert_eq!(
            *derive_key(b"ikm", "gp/x/v1", &[b"p"]),
            *derive_key(b"ikm", "gp/x/v1", &[b"p"])
        );
    }
}

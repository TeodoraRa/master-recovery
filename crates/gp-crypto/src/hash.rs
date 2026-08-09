//! SHA-256 and the length-prefixed byte builder every domain-separated input is
//! built with.

use sha2::{Digest, Sha256};

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Unambiguous byte builder: every appended field is prefixed with its length, so
/// no two different field sequences can produce the same encoding.
///
/// `gp-wire` builds all protocol transcripts on top of this. `gp-crypto` uses it
/// for HKDF `info` strings and AEAD associated data.
#[derive(Clone, Debug, Default)]
pub struct LengthPrefixed {
    buf: Vec<u8>,
}

impl LengthPrefixed {
    /// Start a builder with a mandatory domain-separation label.
    pub fn new(domain: &str) -> Self {
        let mut lp = LengthPrefixed { buf: Vec::new() };
        lp.push_bytes(domain.as_bytes());
        lp
    }

    pub fn push_bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf
            .extend_from_slice(&(b.len() as u64).to_be_bytes());
        self.buf.extend_from_slice(b);
        self
    }

    pub fn push_str(&mut self, s: &str) -> &mut Self {
        self.push_bytes(s.as_bytes())
    }

    pub fn push_u16(&mut self, v: u16) -> &mut Self {
        self.push_bytes(&v.to_be_bytes())
    }

    pub fn push_u32(&mut self, v: u32) -> &mut Self {
        self.push_bytes(&v.to_be_bytes())
    }

    pub fn push_u64(&mut self, v: u64) -> &mut Self {
        self.push_bytes(&v.to_be_bytes())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }

    pub fn digest(&self) -> [u8; 32] {
        sha256(&self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixing_is_unambiguous() {
        let mut a = LengthPrefixed::new("d");
        a.push_str("ab").push_str("c");
        let mut b = LengthPrefixed::new("d");
        b.push_str("a").push_str("bc");
        assert_ne!(a.finish(), b.finish());
    }

    #[test]
    fn domain_separates() {
        assert_ne!(
            LengthPrefixed::new("dom/a").finish(),
            LengthPrefixed::new("dom/b").finish()
        );
    }
}

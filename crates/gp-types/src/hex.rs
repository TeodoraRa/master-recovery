//! Minimal hex encoding. Not cryptography — only used to make protocol objects
//! readable in JSON storage, IPC payloads and the GUI.

pub fn encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn decode(s: &str) -> Result<Vec<u8>, HexError> {
    let s = s.as_bytes();
    if s.len() % 2 != 0 {
        return Err(HexError::OddLength);
    }
    let nib = |c: u8| -> Result<u8, HexError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(HexError::BadDigit),
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.chunks_exact(2) {
        out.push((nib(pair[0])? << 4) | nib(pair[1])?);
    }
    Ok(out)
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HexError {
    #[error("hex string has odd length")]
    OddLength,
    #[error("invalid hex digit")]
    BadDigit,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let v = vec![0u8, 1, 15, 16, 254, 255];
        assert_eq!(decode(&encode(&v)).unwrap(), v);
        assert_eq!(encode(&[0xde, 0xad]), "dead");
        assert!(decode("abc").is_err());
        assert!(decode("zz").is_err());
    }
}

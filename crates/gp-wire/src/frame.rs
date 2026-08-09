//! Length-prefixed framing with an explicit maximum message size.

/// Hard cap on a single protocol message. Larger payloads must be split across
/// guardians by erasure coding, not sent as one message.
pub const MAX_MESSAGE_LEN: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("message of {0} bytes exceeds the {MAX_MESSAGE_LEN}-byte maximum")]
    TooLarge(usize),
    #[error("truncated frame")]
    Truncated,
}

pub fn encode_frame(body: &[u8]) -> Result<Vec<u8>, FrameError> {
    if body.len() > MAX_MESSAGE_LEN {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

/// Decode one frame, returning the body and the number of bytes consumed.
pub fn decode_frame(buf: &[u8]) -> Result<(&[u8], usize), FrameError> {
    if buf.len() < 4 {
        return Err(FrameError::Truncated);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len > MAX_MESSAGE_LEN {
        return Err(FrameError::TooLarge(len));
    }
    if buf.len() < 4 + len {
        return Err(FrameError::Truncated);
    }
    Ok((&buf[4..4 + len], 4 + len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let f = encode_frame(b"hello").unwrap();
        let (body, used) = decode_frame(&f).unwrap();
        assert_eq!(body, b"hello");
        assert_eq!(used, 9);
    }

    #[test]
    fn back_to_back_frames() {
        let mut buf = encode_frame(b"aa").unwrap();
        buf.extend(encode_frame(b"bbb").unwrap());
        let (a, used) = decode_frame(&buf).unwrap();
        assert_eq!(a, b"aa");
        let (b, _) = decode_frame(&buf[used..]).unwrap();
        assert_eq!(b, b"bbb");
    }

    #[test]
    fn truncated_and_oversized_rejected() {
        assert_eq!(decode_frame(&[0, 0]), Err(FrameError::Truncated));
        assert_eq!(decode_frame(&[0, 0, 0, 9, 1]), Err(FrameError::Truncated));
        assert_eq!(
            decode_frame(&[0xff, 0xff, 0xff, 0xff]),
            Err(FrameError::TooLarge(u32::MAX as usize))
        );
    }
}

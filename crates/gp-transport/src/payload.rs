//! The end-to-end payload carried inside a cell.
//!
//! Everything the specification says must stay out of outer headers lives here:
//! config id, request id, signer index, guardian index, recipient key.
//!
//! `Cover` is the dummy payload. It is produced by the same code path as real
//! traffic and is only recognisable *after* an endpoint opens the cell — which
//! is exactly the property a mixnet gives you. The simulator kernel knows which
//! is which for animation; relays and the observer never do.

use gp_types::*;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum Payload {
    /// Owner -> guardian mailbox, during setup.
    GuardianDeposit(Box<GuardianRecord>),
    /// Owner -> signer mailbox, during setup.
    SignerEnroll(Box<SignerEnrollment>),
    /// Owner -> config store, during setup.
    CapsulePublish(Box<ConfigCapsule>),
    /// Recovery client -> signer mailbox.
    RecoveryRequest(Box<RecoveryRequest>),
    /// Signer -> recovery client.
    SignerContribution(Box<SignerContribution>),
    /// Recovery client -> guardian mailbox. Starts the guardian-local delay.
    Begin(Box<BeginRecoveryCertificate>),
    /// Signer -> whoever is aggregating cancellation votes.
    CancelVote(Box<CancelRequest>),
    /// Aggregator -> guardians and the recovery client.
    Cancel(Box<CancelCertificate>),
    /// Recovery client -> signer, asking for a post-delay vote.
    ReleaseRequest(Box<RecoveryRequest>),
    /// Signer -> recovery client.
    ReleaseVote(Box<ReleaseVote>),
    /// Recovery client -> guardian mailbox.
    Release(Box<ReleaseCertificate>),
    /// Guardian -> recovery client, sealed to the exact recipient.
    GuardianSealed {
        guardian_index: GuardianIndex,
        sealed: Box<KemSealedBox>,
    },
    /// Recovery client -> config store.
    CapsuleRequest { locator: String },
    /// Config store -> recovery client.
    CapsuleResponse(Box<ConfigCapsule>),
    /// Cover traffic. Discarded by whoever opens it.
    Cover { filler: Blob },
}

/// Coarse classification used only by the simulator kernel for animation and
/// scoring. Never given to a relay, an endpoint, or the observer view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PayloadKind {
    Deposit,
    Enroll,
    Request,
    Approval,
    Begin,
    Cancel,
    ReleaseRequest,
    ReleaseVote,
    Release,
    Contribution,
    Capsule,
    Cover,
}

impl Payload {
    pub fn kind(&self) -> PayloadKind {
        match self {
            Payload::GuardianDeposit(_) => PayloadKind::Deposit,
            Payload::SignerEnroll(_) => PayloadKind::Enroll,
            Payload::CapsulePublish(_) => PayloadKind::Capsule,
            Payload::RecoveryRequest(_) => PayloadKind::Request,
            Payload::SignerContribution(_) => PayloadKind::Approval,
            Payload::Begin(_) => PayloadKind::Begin,
            Payload::CancelVote(_) | Payload::Cancel(_) => PayloadKind::Cancel,
            Payload::ReleaseRequest(_) => PayloadKind::ReleaseRequest,
            Payload::ReleaseVote(_) => PayloadKind::ReleaseVote,
            Payload::Release(_) => PayloadKind::Release,
            Payload::GuardianSealed { .. } => PayloadKind::Contribution,
            Payload::CapsuleRequest { .. } | Payload::CapsuleResponse(_) => PayloadKind::Capsule,
            Payload::Cover { .. } => PayloadKind::Cover,
        }
    }

    pub fn is_cover(&self) -> bool {
        matches!(self, Payload::Cover { .. })
    }

    pub fn encode(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("protocol payloads are always serializable")
    }

    pub fn decode(bytes: &[u8]) -> Option<Payload> {
        serde_json::from_slice(bytes).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cover_roundtrips_and_is_recognisable_only_after_opening() {
        let p = Payload::Cover {
            filler: Blob(vec![0u8; 32]),
        };
        let bytes = p.encode();
        let back = Payload::decode(&bytes).unwrap();
        assert!(back.is_cover());
        assert_eq!(back.kind(), PayloadKind::Cover);
    }

    #[test]
    fn garbage_does_not_decode() {
        assert!(Payload::decode(b"not json").is_none());
    }
}

#[cfg(test)]
mod round_trip {
    use super::*;
    use crate::cell::{bucket_for, Cell, BUCKETS};

    /// The simulator serializes at the sender, forwards opaque bytes through
    /// every hop, and parses at the endpoint. If a payload did not survive that
    /// trip the protocol would break, so pin it here explicitly rather than
    /// relying on the end-to-end scenarios to notice.
    #[test]
    fn a_payload_survives_framing_padding_and_parsing() {
        let payload = Payload::CapsuleRequest {
            locator: "gp-capsule:abc".into(),
        };
        for padded in [false, true] {
            let framed = gp_wire::encode_frame(&payload.encode()).unwrap();
            let cell = Cell::new(MailboxId([1u8; 16]), 3, framed, padded);
            let out = cell.payload_bytes(padded).expect("padding is readable");
            let (body, _) = gp_wire::decode_frame(out).expect("frame is readable");
            let back = Payload::decode(body).expect("payload parses");
            assert_eq!(back.kind(), payload.kind());
        }
    }

    #[test]
    fn padding_does_not_disturb_payloads_at_any_bucket_boundary() {
        for target in BUCKETS.iter().take(3) {
            // A payload sized to sit just under, on, and just over a boundary.
            for len in [target - 600, target - 520, target - 500] {
                let payload = Payload::Cover {
                    filler: Blob(vec![7u8; len]),
                };
                let framed = gp_wire::encode_frame(&payload.encode()).unwrap();
                let want = bucket_for(framed.len());
                let cell = Cell::new(MailboxId([2u8; 16]), 0, framed, true);
                assert_eq!(cell.size_bucket, want);
                assert_eq!(cell.observed_len(), want);
                let out = cell.payload_bytes(true).unwrap();
                let (body, _) = gp_wire::decode_frame(out).unwrap();
                assert!(Payload::decode(body).unwrap().is_cover());
            }
        }
    }

    #[test]
    fn a_corrupted_cell_is_rejected_rather_than_misparsed() {
        let payload = Payload::CapsuleRequest {
            locator: "x".into(),
        };
        let framed = gp_wire::encode_frame(&payload.encode()).unwrap();
        let mut cell = Cell::new(MailboxId([3u8; 16]), 0, framed, true);
        cell.body[10] ^= 0xff;
        let out = cell.payload_bytes(true).unwrap();
        // Either the frame or the payload fails; neither may parse into
        // something that looks valid.
        let parsed = gp_wire::decode_frame(out)
            .ok()
            .and_then(|(body, _)| Payload::decode(body));
        assert!(parsed.is_none(), "a corrupted cell parsed as a valid payload");
    }
}

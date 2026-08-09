//! Opaque protocol identifiers.
//!
//! All identifiers are random or derived opaque byte strings. None of them
//! encode an owner's real-world identity, and none of them are intended to be
//! published in a public mapping.

use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

use crate::hex;

macro_rules! byte_id {
    ($name:ident, $len:expr, $doc:expr) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; $len]);

        impl $name {
            pub const LEN: usize = $len;

            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            pub fn from_slice(b: &[u8]) -> Option<Self> {
                let arr: [u8; $len] = b.try_into().ok()?;
                Some(Self(arr))
            }

            /// Short form used in logs and the GUI.
            pub fn short(&self) -> String {
                hex::encode(&self.0[..4])
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.short())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&hex::encode(&self.0))
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&hex::encode(&self.0))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                let v = hex::decode(&s).map_err(D::Error::custom)?;
                Self::from_slice(&v).ok_or_else(|| D::Error::custom("wrong identifier length"))
            }
        }
    };
}

byte_id!(ConfigId, 32, "Random 256-bit opaque configuration identifier.");
byte_id!(RequestId, 32, "Random 256-bit opaque recovery-request identifier.");
byte_id!(Nonce, 32, "Random 256-bit per-request nonce.");
byte_id!(
    MailboxHandle,
    16,
    "Long-lived opaque mailbox handle. Rotated per epoch before it appears on the wire."
);
byte_id!(
    MailboxId,
    16,
    "Epoch-rotated opaque mailbox identifier as it appears in outer transport headers."
);
byte_id!(
    SlotId,
    16,
    "Opaque per-guardian storage slot identifier. Carries no owner identity."
);
byte_id!(Digest32, 32, "A 32-byte hash digest / commitment.");

/// Monotonic configuration version. Bumped on every rotation.
pub type ConfigVersion = u64;

/// Index of a signer inside its configuration.
pub type SignerIndex = u16;

/// Index of a guardian inside its configuration.
pub type GuardianIndex = u16;

/// Milliseconds on an injected monotonic clock. Never wall-clock inside `gp-core`.
pub type Millis = u64;

/// Arbitrary-length opaque byte blob with hex JSON representation.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Blob(pub Vec<u8>);

impl Blob {
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<Vec<u8>> for Blob {
    fn from(v: Vec<u8>) -> Self {
        Blob(v)
    }
}

impl From<&[u8]> for Blob {
    fn from(v: &[u8]) -> Self {
        Blob(v.to_vec())
    }
}

impl fmt::Debug for Blob {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Blob({} bytes)", self.0.len())
    }
}

impl Serialize for Blob {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Blob {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        hex::decode(&s).map(Blob).map_err(D::Error::custom)
    }
}

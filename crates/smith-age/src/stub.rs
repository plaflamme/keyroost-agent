use std::{fmt, str::FromStr};

use bech32::{Bech32, Hrp, primitives::decode::CheckedHrpstring};
use smith_core::card::{PivSlot as Slot, Serial};

use crate::{
    backend::{retired_slot_from_byte, retired_slot_to_byte},
    error::AgeError,
};

/// Age plugin name used in identity stubs and recipient/identity plugin invocation.
pub const PLUGIN_NAME: &str = "smith-agent";

/// Bech32 human-readable part (HRP) for `smith-agent` age identity stubs.
pub const IDENTITY_HRP: &str = "age-plugin-smith-agent-";

/// Stub format version for `p256tagv2`.
pub const STUB_VERSION_P256TAGV2: u8 = 1;

/// Exact byte length of a v1 binary stub payload (`4B serial || 1B slot || 1B version || 32B tag`).
pub const STUB_V1_LEN: usize = 38;

/// Cryptographic key-binding payload stored in an identity stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StubBinding {
    /// Version 1 (`p256tagv2`): `SHA-256(compressed_33B_p256_point)`.
    Tag([u8; 32]),
}

/// Decoded `AGE-PLUGIN-SMITH-AGENT-1...` identity stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stub {
    /// Non-zero 32-bit PIV card serial number.
    pub serial: Serial,
    /// PIV retired slot (`0x82..=0x95`).
    pub slot: Slot,
    /// Key-binding payload for this stub version.
    pub binding: StubBinding,
    /// Validated 38-byte binary representation, only constructible via [`Stub::new`]
    /// or [`Stub::from_bytes`].
    bytes: [u8; STUB_V1_LEN],
}

impl Stub {
    /// Construct a new v1 (`p256tagv2`) identity stub, validating that `serial`
    /// fits in a non-zero `u32` and `slot` is a PIV retired slot (`0x82..=0x95`).
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidStub`] if `serial` exceeds `u32::MAX` or `slot` is not retired.
    pub fn new(serial: Serial, slot: Slot, binding: StubBinding) -> Result<Self, AgeError> {
        let serial_u32 = u32::try_from(serial.get())
            .map_err(|_| AgeError::InvalidStub("PIV serial exceeds 32-bit range".into()))?;
        let slot_byte = retired_slot_to_byte(slot).ok_or_else(|| {
            AgeError::InvalidStub(format!(
                "slot {slot:?} is not a PIV retired slot (0x82..=0x95)"
            ))
        })?;
        let mut bytes = [0u8; STUB_V1_LEN];
        bytes[0..4].copy_from_slice(&serial_u32.to_le_bytes());
        bytes[4] = slot_byte;
        match binding {
            StubBinding::Tag(tag) => {
                bytes[5] = STUB_VERSION_P256TAGV2;
                bytes[6..38].copy_from_slice(&tag);
            }
        }
        Ok(Self {
            serial,
            slot,
            binding,
            bytes,
        })
    }

    /// Encode this stub into its 38-byte binary representation.
    #[must_use]
    pub const fn to_bytes(&self) -> [u8; STUB_V1_LEN] {
        self.bytes
    }

    /// Human-readable PIN prompt description for unlocking this identity on the smart card.
    #[must_use]
    pub(crate) fn pin_prompt_description(&self) -> String {
        format!(
            "Please unlock age identity (PIV slot {:02x} on card {})",
            self.slot.key_ref(),
            self.serial,
        )
    }

    /// Decode a binary stub payload, rejecting legacy 9-byte stubs, unknown
    /// versions, non-retired slots, zero serials, and truncated or trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidStub`] if any structural or field check fails.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AgeError> {
        if bytes.len() < 6 {
            return Err(AgeError::InvalidStub(format!(
                "stub payload too short: expected {STUB_V1_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        if bytes.len() == 9 {
            return Err(AgeError::InvalidStub(
                "legacy 9-byte stubs are not supported".into(),
            ));
        }

        let version = bytes[5];
        if version != STUB_VERSION_P256TAGV2 {
            return Err(AgeError::InvalidStub(format!(
                "unsupported stub version {version}"
            )));
        }

        if bytes.len() != STUB_V1_LEN {
            return Err(AgeError::InvalidStub(format!(
                "invalid v1 stub length: expected {STUB_V1_LEN} bytes, got {}",
                bytes.len()
            )));
        }

        let serial_u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let serial = Serial::new(u128::from(serial_u32))
            .ok_or_else(|| AgeError::InvalidStub("stub serial must be non-zero".into()))?;

        let slot = retired_slot_from_byte(bytes[4]).ok_or_else(|| {
            AgeError::InvalidStub(format!(
                "invalid PIV slot 0x{:02x}: expected retired slot 0x82..=0x95",
                bytes[4]
            ))
        })?;

        let mut tag = [0u8; 32];
        tag.copy_from_slice(&bytes[6..38]);
        Self::new(serial, slot, StubBinding::Tag(tag))
    }

    /// Encode this stub as an uppercase Bech32 age plugin identity string
    /// (`AGE-PLUGIN-SMITH-AGENT-1...`).
    #[must_use]
    pub fn to_bech32(&self) -> String {
        let hrp = Hrp::parse_unchecked(IDENTITY_HRP);
        bech32::encode_upper::<Bech32>(hrp, &self.to_bytes()).unwrap_or_else(|_| String::new())
    }

    /// Parse a Bech32-encoded `AGE-PLUGIN-SMITH-AGENT-1...` identity stub
    /// (case-insensitive per Bech32).
    ///
    /// # Errors
    ///
    /// Returns [`AgeError::InvalidStub`] if Bech32 decoding, HRP matching, or
    /// binary payload validation fails.
    pub fn from_bech32(s: &str) -> Result<Self, AgeError> {
        let parsed = CheckedHrpstring::new::<Bech32>(s)
            .map_err(|err| AgeError::InvalidStub(format!("invalid Bech32 encoding: {err}")))?;
        let expected_hrp = Hrp::parse_unchecked(IDENTITY_HRP);
        if parsed.hrp() != expected_hrp {
            return Err(AgeError::InvalidStub(format!(
                "unexpected identity HRP '{}'",
                parsed.hrp()
            )));
        }
        let data: Vec<u8> = parsed.byte_iter().collect();
        Self::from_bytes(&data)
    }
}

impl fmt::Display for Stub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bech32())
    }
}

impl FromStr for Stub {
    type Err = AgeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_bech32(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_serial() -> Serial {
        Serial::new(0x1234_5678).expect("non-zero serial")
    }

    fn sample_tag() -> [u8; 32] {
        [0xAB; 32]
    }

    #[test]
    fn stub_v1_round_trip_binary_and_bech32() {
        let stub = Stub::new(
            sample_serial(),
            Slot::Retired(1),
            StubBinding::Tag(sample_tag()),
        )
        .expect("valid stub");

        let bytes = stub.to_bytes();
        assert_eq!(bytes.len(), STUB_V1_LEN);
        assert_eq!(&bytes[0..4], &0x1234_5678_u32.to_le_bytes());
        assert_eq!(bytes[4], 0x82);
        assert_eq!(bytes[5], STUB_VERSION_P256TAGV2);
        assert_eq!(&bytes[6..38], &sample_tag());

        assert_eq!(Stub::from_bytes(&bytes).expect("decode bytes"), stub);

        let bech = stub.to_bech32();
        assert!(
            bech.starts_with("AGE-PLUGIN-SMITH-AGENT-1"),
            "unexpected stub prefix: {bech}"
        );
        assert_eq!(Stub::from_bech32(&bech).expect("decode uppercase"), stub);

        let lower = bech.to_ascii_lowercase();
        assert_eq!(Stub::from_bech32(&lower).expect("decode lowercase"), stub);
    }

    #[test]
    fn stub_accepts_all_20_retired_slots() {
        for n in 1..=20_u8 {
            let stub = Stub::new(
                sample_serial(),
                Slot::Retired(n),
                StubBinding::Tag(sample_tag()),
            )
            .expect("retired slot should be valid");
            let decoded = Stub::from_bech32(&stub.to_bech32()).expect("round trip");
            assert_eq!(decoded, stub);
        }
    }

    #[test]
    fn stub_rejects_non_retired_slots_and_oversized_serial() {
        for slot in [
            Slot::Authentication,
            Slot::Signature,
            Slot::KeyManagement,
            Slot::CardAuthentication,
            Slot::Retired(0),
            Slot::Retired(21),
        ] {
            assert!(matches!(
                Stub::new(sample_serial(), slot, StubBinding::Tag(sample_tag())),
                Err(AgeError::InvalidStub(_))
            ));
        }

        let big_serial = Serial::new(u128::from(u32::MAX) + 1).expect("non-zero");
        assert!(matches!(
            Stub::new(big_serial, Slot::Retired(1), StubBinding::Tag(sample_tag())),
            Err(AgeError::InvalidStub(_))
        ));
    }

    #[test]
    fn stub_rejects_legacy_truncated_trailing_zero_serial_bad_slot_and_unknown_version() {
        // Legacy 9-byte stub
        let legacy = [0x78, 0x56, 0x34, 0x12, 0x82, 0x01, 0xAA, 0xBB, 0xCC];
        assert!(matches!(
            Stub::from_bytes(&legacy),
            Err(AgeError::InvalidStub(_))
        ));

        // Truncated payloads
        assert!(matches!(
            Stub::from_bytes(&[]),
            Err(AgeError::InvalidStub(_))
        ));
        assert!(matches!(
            Stub::from_bytes(&[1, 2, 3, 4, 0x82]),
            Err(AgeError::InvalidStub(_))
        ));

        let valid = Stub::new(
            sample_serial(),
            Slot::Retired(5),
            StubBinding::Tag(sample_tag()),
        )
        .unwrap()
        .to_bytes();

        // 37 bytes (truncated)
        assert!(matches!(
            Stub::from_bytes(&valid[..37]),
            Err(AgeError::InvalidStub(_))
        ));

        // 39 bytes (trailing byte)
        let mut extra = valid.to_vec();
        extra.push(0x00);
        assert!(matches!(
            Stub::from_bytes(&extra),
            Err(AgeError::InvalidStub(_))
        ));

        // Unknown versions (0, 2, 99)
        for ver in [0_u8, 2, 99] {
            let mut bad_ver = valid;
            bad_ver[5] = ver;
            assert!(matches!(
                Stub::from_bytes(&bad_ver),
                Err(AgeError::InvalidStub(_))
            ));
        }

        // Zero serial
        let mut zero_serial = valid;
        zero_serial[0..4].copy_from_slice(&0_u32.to_le_bytes());
        assert!(matches!(
            Stub::from_bytes(&zero_serial),
            Err(AgeError::InvalidStub(_))
        ));

        // Non-retired slot bytes
        for bad_slot in [0x81_u8, 0x96, 0x9A, 0x9C, 0x9D, 0x9E] {
            let mut bad = valid;
            bad[4] = bad_slot;
            assert!(matches!(
                Stub::from_bytes(&bad),
                Err(AgeError::InvalidStub(_))
            ));
        }
    }

    #[test]
    fn stub_rejects_wrong_hrp_and_bad_bech32() {
        let wrong_hrp = bech32::encode_upper::<Bech32>(
            Hrp::parse_unchecked("age-plugin-other-"),
            &[0x01; STUB_V1_LEN],
        )
        .unwrap();
        assert!(matches!(
            Stub::from_bech32(&wrong_hrp),
            Err(AgeError::InvalidStub(_))
        ));

        // Mixed-case Bech32 is invalid
        let valid = Stub::new(
            sample_serial(),
            Slot::Retired(1),
            StubBinding::Tag(sample_tag()),
        )
        .unwrap()
        .to_bech32();
        let idx = valid
            .rfind(|c: char| c.is_ascii_alphabetic())
            .expect("bech32 string has alphabetic chars");
        let flipped = valid[idx..=idx].to_ascii_lowercase();
        let mixed = format!("{}{}{}", &valid[..idx], flipped, &valid[idx + 1..]);
        assert!(matches!(
            Stub::from_bech32(&mixed),
            Err(AgeError::InvalidStub(_))
        ));
    }
}

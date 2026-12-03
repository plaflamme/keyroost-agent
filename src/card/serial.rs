use std::{fmt, num::NonZeroU128, str::FromStr};

/// Non-zero smart-card serial number.
///
/// Accepts decimal integers (for example `12345678`) or `0x`/`0X`-prefixed
/// hexadecimal integers (for example `0x37806840` or 16-byte Nitrokey serials)
/// when parsed with [`FromStr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Serial(NonZeroU128);

impl Serial {
    /// Creates a [`Serial`] from a raw integer, returning `None` if `value == 0`.
    #[must_use]
    pub const fn new(value: u128) -> Option<Self> {
        match NonZeroU128::new(value) {
            Some(nz) => Some(Self(nz)),
            None => None,
        }
    }

    /// Returns the underlying non-zero `u128` value.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0.get()
    }

    /// Returns the big-endian byte representation of this serial number.
    #[must_use]
    pub const fn to_be_bytes(self) -> [u8; 16] {
        self.0.get().to_be_bytes()
    }

    /// Parses a trimmed decimal serial string, returning `None` if empty,
    /// non-decimal, or zero.
    #[must_use]
    pub fn from_decimal(s: &str) -> Option<Self> {
        s.trim().parse::<u128>().ok().and_then(Self::new)
    }
}

impl fmt::Display for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::LowerHex for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::LowerHex::fmt(&self.0, f)
    }
}

impl fmt::UpperHex for Serial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::UpperHex::fmt(&self.0, f)
    }
}

impl From<NonZeroU128> for Serial {
    fn from(value: NonZeroU128) -> Self {
        Self(value)
    }
}

impl TryFrom<u128> for Serial {
    type Error = &'static str;

    fn try_from(value: u128) -> Result<Self, Self::Error> {
        Self::new(value).ok_or("card serial must be non-zero")
    }
}

impl FromStr for Serial {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Err("card serial cannot be empty".to_owned());
        }

        let parsed = if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "invalid hexadecimal card serial '{s}': expected 0x followed by hex digits"
                ));
            }
            u128::from_str_radix(hex, 16)
                .map_err(|_| format!("invalid card serial '{s}': value too large"))?
        } else {
            if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!(
                    "invalid card serial '{s}': expected a decimal integer or 0x-prefixed hex value"
                ));
            }
            trimmed
                .parse::<u128>()
                .map_err(|_| format!("invalid card serial '{s}': value too large"))?
        };

        Self::new(parsed).ok_or_else(|| "card serial must be non-zero".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::Serial;

    #[test]
    fn from_decimal_parses_non_zero_and_rejects_invalid() {
        assert_eq!(Serial::from_decimal("12345678"), Serial::new(12_345_678));
        assert_eq!(Serial::from_decimal(" 42 \n"), Serial::new(42));
        assert_eq!(Serial::from_decimal("0"), None);
        assert_eq!(Serial::from_decimal(""), None);
        assert_eq!(Serial::from_decimal("0x10"), None);
        assert_eq!(Serial::from_decimal("not-a-number"), None);
    }

    #[test]
    fn from_str_accepts_decimal_and_hex_and_rejects_zero_and_invalid() {
        assert_eq!(
            "12345678".parse::<Serial>(),
            Ok(Serial::new(12_345_678).unwrap())
        );
        assert_eq!(" 42 ".parse::<Serial>(), Ok(Serial::new(42).unwrap()));
        assert_eq!(
            "0x37806840".parse::<Serial>(),
            Ok(Serial::new(0x3780_6840).unwrap())
        );
        assert_eq!(
            "0X000102030405060708090a0b0c0d0e0f".parse::<Serial>(),
            Ok(Serial::new(0x0001_0203_0405_0607_0809_0a0b_0c0d_0e0f).unwrap())
        );
        assert_eq!(
            "0xffffffffffffffffffffffffffffffff".parse::<Serial>(),
            Ok(Serial::new(u128::MAX).unwrap())
        );

        for invalid in [
            "",
            "   ",
            "0",
            "0x0",
            "0x",
            "0xGG",
            "-1",
            "123abc",
            "340282366920938463463374607431768211456",
            "0x100000000000000000000000000000000",
        ] {
            assert!(
                invalid.parse::<Serial>().is_err(),
                "expected error for '{invalid}'"
            );
        }
    }
}

use std::fmt;

/// Errors returned by `smith-age` stub parsing, certificate inspection,
/// `p256tagv2` cryptography, and PIV backend operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum AgeError {
    /// Underlying smart-card or PC/SC error from `smith-core`.
    Card(smith_core::Error),
    /// Invalid or unsupported age plugin identity stub.
    InvalidStub(String),
    /// Invalid `age1tag1...` recipient encoding or public key.
    InvalidRecipient(String),
    /// Malformed `p256tagv2` stanza (tag, args, base64, point, or body length).
    InvalidStanza(String),
    /// Invalid or non-P-256 X.509 certificate in a PIV slot.
    InvalidCertificate(String),
    /// The stanza's 4-byte `p256tagv2` tag did not match the candidate identity.
    TagMismatch,
    /// HPKE / ECDH / AEAD cryptographic failure.
    Crypto(String),
    /// User cancelled the PIN entry prompt.
    UserCancelled,
    /// Expected card serial or PIV slot was not found.
    NotFound,
}

impl fmt::Display for AgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Card(err) => write!(f, "smart-card error: {err}"),
            Self::InvalidStub(msg) => write!(f, "invalid identity stub: {msg}"),
            Self::InvalidRecipient(msg) => write!(f, "invalid recipient: {msg}"),
            Self::InvalidStanza(msg) => write!(f, "invalid p256tagv2 stanza: {msg}"),
            Self::InvalidCertificate(msg) => write!(f, "invalid PIV certificate: {msg}"),
            Self::TagMismatch => write!(f, "p256tagv2 tag mismatch"),
            Self::Crypto(msg) => write!(f, "cryptographic error: {msg}"),
            Self::UserCancelled => write!(f, "PIN entry cancelled by user"),
            Self::NotFound => write!(f, "smart card or PIV slot not found"),
        }
    }
}

impl std::error::Error for AgeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Card(err) => Some(err),
            _ => None,
        }
    }
}

impl From<smith_core::Error> for AgeError {
    fn from(value: smith_core::Error) -> Self {
        Self::Card(value)
    }
}

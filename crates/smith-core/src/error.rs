use std::fmt::Display;

use keyroost_piv::{x509::X509Error, x509_parse::X509ParseError};
use keyroost_transport::TransportError;

/// Core error type for smart-card and pinentry operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// A smart-card PC/SC transport or APDU error.
    Transport(TransportError),
    /// A PIV X.509 certificate error.
    X509(X509Error),
    /// A PIV X.509 certificate parsing error.
    X509Parse(X509ParseError),
    /// A pinentry invocation or protocol error.
    Pinentry(String),
    /// A smart-card session, worker, or protocol error.
    Card(String),
}

impl Error {
    /// Returns `true` when this error originates from the underlying PC/SC
    /// transport (e.g. card removed, card reset, reader unavailable), meaning
    /// any persistent card session should be torn down and reopened on the next
    /// request.
    #[must_use]
    pub fn is_transport_error(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportError::Pcsc(_) | TransportError::PcscUnavailable(_))
        )
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "{error}"),
            Self::X509(error) => write!(f, "{error}"),
            Self::X509Parse(error) => write!(f, "{error}"),
            Self::Pinentry(msg) | Self::Card(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(err) => Some(err),
            Self::X509(err) => Some(err),
            Self::X509Parse(err) => Some(err),
            Self::Pinentry(_) | Self::Card(_) => None,
        }
    }
}

impl From<TransportError> for Error {
    fn from(value: TransportError) -> Self {
        Self::Transport(value)
    }
}

impl From<X509Error> for Error {
    fn from(value: X509Error) -> Self {
        Self::X509(value)
    }
}

impl From<X509ParseError> for Error {
    fn from(value: X509ParseError) -> Self {
        Self::X509Parse(value)
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use keyroost_transport::TransportError;

    #[test]
    fn non_transport_errors_are_not_classified_as_transport_errors() {
        let cases = [
            Error::from(TransportError::PivSecurityNotSatisfied),
            Error::from(TransportError::PivPinRejected {
                tries_remaining: Some(2),
            }),
            Error::from(TransportError::PivBadPinLength),
            Error::from(TransportError::OpenPgpPinRejected {
                tries_remaining: Some(2),
            }),
            Error::from(TransportError::Apdu {
                label: "PSO:CDS",
                sw1: 0x69,
                sw2: 0x82,
            }),
            Error::Card("generic".into()),
            Error::Pinentry("pinentry failed".into()),
        ];

        for err in cases {
            assert!(
                !err.is_transport_error(),
                "unexpected transport classification: {err}"
            );
        }
    }
}

use std::fmt::Display;

use keyroost_piv::{x509::X509Error, x509_parse::X509ParseError};
use keyroost_transport::TransportError;

/// Core error type for smart-card, pinentry, and I/O operations.
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// An I/O error.
    Io(std::io::Error),
    /// Any other boxed error (transport, X.509, protocol, or card error).
    Other(Box<dyn std::error::Error + Send + Sync + 'static>),
    /// Synthetic transport error used in unit tests.
    #[cfg(any(test, feature = "test-support"))]
    MockTransport,
}

impl Error {
    /// Returns `true` when this error originates from the underlying PC/SC
    /// transport (e.g. card removed, card reset, reader unavailable), meaning
    /// any persistent card session should be torn down and reopened on the next
    /// request.
    #[must_use]
    pub fn is_transport_error(&self) -> bool {
        #[cfg(any(test, feature = "test-support"))]
        if matches!(self, Self::MockTransport) {
            return true;
        }
        let Self::Other(inner) = self else {
            return false;
        };
        matches!(
            inner.downcast_ref::<TransportError>(),
            Some(TransportError::Pcsc(_) | TransportError::PcscUnavailable(_))
        )
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "{error}"),
            Self::Other(other) => write!(f, "{other}"),
            #[cfg(any(test, feature = "test-support"))]
            Self::MockTransport => write!(f, "mock transport error"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<TransportError> for Error {
    fn from(value: TransportError) -> Self {
        Self::Other(Box::new(value))
    }
}

impl From<X509Error> for Error {
    fn from(value: X509Error) -> Self {
        Self::Other(Box::new(value))
    }
}

impl From<X509ParseError> for Error {
    fn from(value: X509ParseError) -> Self {
        Self::Other(Box::new(value))
    }
}

#[cfg(test)]
mod tests {
    use super::Error;
    use keyroost_transport::TransportError;

    #[test]
    fn non_transport_errors_are_not_classified_as_transport_errors() {
        let cases = [
            Error::from(std::io::Error::other("io")),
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
            Error::Other("generic".into()),
        ];

        for err in cases {
            assert!(
                !err.is_transport_error(),
                "unexpected transport classification: {err}"
            );
        }
    }
}

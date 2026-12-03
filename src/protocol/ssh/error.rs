use std::fmt::Display;

use ssh_agent_lib::{proto::Error as ProtoError, ssh_key};

#[non_exhaustive]
#[derive(Debug)]
pub(crate) enum SshError {
    Core(smith_core::Error),
    SshKey(ssh_key::Error),
    Signature(signature::Error),
}

impl SshError {
    pub(crate) fn is_transport_error(&self) -> bool {
        matches!(self, Self::Core(err) if err.is_transport_error())
    }

    pub(crate) fn other(
        err: impl Into<Box<dyn std::error::Error + Send + Sync + 'static>>,
    ) -> Self {
        Self::Core(smith_core::Error::Other(err.into()))
    }
}

impl Display for SshError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Core(error) => write!(f, "{error}"),
            Self::SshKey(error) => write!(f, "{error}"),
            Self::Signature(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for SshError {}

impl From<smith_core::Error> for SshError {
    fn from(value: smith_core::Error) -> Self {
        Self::Core(value)
    }
}

impl From<std::io::Error> for SshError {
    fn from(value: std::io::Error) -> Self {
        Self::Core(smith_core::Error::from(value))
    }
}

impl From<ssh_key::Error> for SshError {
    fn from(value: ssh_key::Error) -> Self {
        Self::SshKey(value)
    }
}

impl From<ssh_key::sec1::Error> for SshError {
    fn from(value: ssh_key::sec1::Error) -> Self {
        Self::SshKey(ssh_key::Error::Ecdsa(value))
    }
}

impl From<signature::Error> for SshError {
    fn from(value: signature::Error) -> Self {
        Self::Signature(value)
    }
}

impl From<SshError> for ssh_agent_lib::error::AgentError {
    fn from(value: SshError) -> Self {
        match value {
            SshError::Core(smith_core::Error::Io(error)) => {
                ssh_agent_lib::error::AgentError::IO(error)
            }
            SshError::Core(smith_core::Error::Other(error)) => {
                ssh_agent_lib::error::AgentError::Other(error)
            }
            #[cfg(test)]
            SshError::Core(smith_core::Error::MockTransport) => {
                ssh_agent_lib::error::AgentError::Other("mock transport error".into())
            }
            SshError::Core(other) => ssh_agent_lib::error::AgentError::Other(Box::new(other)),
            SshError::SshKey(error) => {
                ssh_agent_lib::error::AgentError::Proto(ProtoError::SshKey(error))
            }
            SshError::Signature(error) => {
                ssh_agent_lib::error::AgentError::Proto(ProtoError::SshSignature(error))
            }
        }
    }
}

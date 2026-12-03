//! `OpenSSH` `session-bind@openssh.com` agent protocol extension.
//!
//! Tracks cryptographically verified SSH transport session bindings per agent
//! connection, following `OpenSSH` `PROTOCOL.agent` section 1.

use std::fmt;

use ssh_agent_lib::{
    proto::extension::SessionBind,
    ssh_encoding::Decode,
    ssh_key::{HashAlg, public::KeyData},
};

/// Maximum number of session bindings permitted on a single agent connection
/// (matches `OpenSSH`'s `AGENT_MAX_SESSION_IDS`).
pub(crate) const MAX_SESSION_BINDINGS: usize = 16;

/// A single verified SSH transport session binding on an agent connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionBinding {
    /// Remote server host public key.
    pub(crate) host_key: KeyData,
    /// SSH transport session identifier (exchange hash `H` from initial KEX).
    pub(crate) session_id: Vec<u8>,
    /// Whether this binding is for agent forwarding (`true`) or user
    /// authentication (`false`).
    pub(crate) is_forwarding: bool,
}

impl SessionBinding {
    /// Human-readable description of the bound host key (`<alg> <SHA256-fp>`).
    pub(crate) fn host_key_summary(&self) -> String {
        format!(
            "{} {}",
            self.host_key.algorithm(),
            self.host_key.fingerprint(HashAlg::Sha256)
        )
    }
}

/// Errors returned when validating or recording a `session-bind@openssh.com`
/// extension request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SessionBindError {
    /// Extension payload failed to decode or contained trailing bytes.
    InvalidPayload(String),
    /// The `session_id` field was empty.
    EmptySessionId,
    /// The server host key signature over `session_id` failed verification.
    InvalidSignature,
    /// Re-binding an existing `session_id` with a different host key.
    HostKeyMismatch,
    /// Attempting to downgrade a forwarding binding back to authentication.
    ForwardingDowngrade,
    /// Attempting to bind a new `session_id` after a non-forwarding binding.
    NotForwarding,
    /// Connection already reached [`MAX_SESSION_BINDINGS`].
    TooManyBindings,
}

impl fmt::Display for SessionBindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPayload(msg) => write!(f, "invalid session-bind payload: {msg}"),
            Self::EmptySessionId => write!(f, "session-bind session_id must not be empty"),
            Self::InvalidSignature => {
                write!(f, "session-bind hostkey signature verification failed")
            }
            Self::HostKeyMismatch => {
                write!(f, "session-bind hostkey does not match existing binding")
            }
            Self::ForwardingDowngrade => {
                write!(f, "cannot downgrade forwarding session binding to auth")
            }
            Self::NotForwarding => {
                write!(
                    f,
                    "cannot bind additional session on non-forwarding connection"
                )
            }
            Self::TooManyBindings => {
                write!(
                    f,
                    "exceeded maximum of {MAX_SESSION_BINDINGS} session bindings per connection"
                )
            }
        }
    }
}

impl std::error::Error for SessionBindError {}

/// Decode a `session-bind@openssh.com` extension payload, rejecting trailing
/// bytes.
pub(crate) fn decode_session_bind(mut payload: &[u8]) -> Result<SessionBind, SessionBindError> {
    let bind = SessionBind::decode(&mut payload)
        .map_err(|e| SessionBindError::InvalidPayload(e.to_string()))?;
    if !payload.is_empty() {
        return Err(SessionBindError::InvalidPayload(format!(
            "{} trailing byte(s)",
            payload.len()
        )));
    }
    Ok(bind)
}

/// Per-connection list of verified `session-bind@openssh.com` bindings.
#[derive(Debug, Default, Clone)]
pub(crate) struct SessionBindings {
    bindings: Vec<SessionBinding>,
}

impl SessionBindings {
    /// Verify and record a `session-bind@openssh.com` request on this
    /// connection.
    ///
    /// Returns a reference to the resulting [`SessionBinding`] on success.
    pub(crate) fn bind(
        &mut self,
        request: SessionBind,
    ) -> Result<&SessionBinding, SessionBindError> {
        if request.session_id.is_empty() {
            return Err(SessionBindError::EmptySessionId);
        }

        request
            .verify_signature()
            .map_err(|_| SessionBindError::InvalidSignature)?;

        if let Some(idx) = self
            .bindings
            .iter()
            .position(|b| b.session_id == request.session_id)
        {
            let existing = &mut self.bindings[idx];
            if existing.host_key != request.host_key {
                return Err(SessionBindError::HostKeyMismatch);
            }
            if existing.is_forwarding && !request.is_forwarding {
                return Err(SessionBindError::ForwardingDowngrade);
            }
            if !existing.is_forwarding && request.is_forwarding {
                existing.is_forwarding = true;
            }
            return Ok(&self.bindings[idx]);
        }

        if self.bindings.last().is_some_and(|last| !last.is_forwarding) {
            return Err(SessionBindError::NotForwarding);
        }

        if self.bindings.len() >= MAX_SESSION_BINDINGS {
            return Err(SessionBindError::TooManyBindings);
        }

        self.bindings.push(SessionBinding {
            host_key: request.host_key,
            session_id: request.session_id,
            is_forwarding: request.is_forwarding,
        });
        // Safe: we just pushed an element above.
        Ok(&self.bindings[self.bindings.len() - 1])
    }

    /// All bindings recorded on this connection in order of attachment.
    pub(crate) fn bindings(&self) -> &[SessionBinding] {
        &self.bindings
    }

    /// Whether this connection has at least one bound session.
    #[cfg(test)]
    pub(crate) fn is_bound(&self) -> bool {
        !self.bindings.is_empty()
    }

    /// Whether any binding on this connection is marked for forwarding.
    pub(crate) fn is_forwarding(&self) -> bool {
        self.bindings.iter().any(|b| b.is_forwarding)
    }

    /// The most recently bound session on this connection, if any.
    pub(crate) fn last(&self) -> Option<&SessionBinding> {
        self.bindings.last()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_SESSION_BINDINGS, SessionBind, SessionBindError, SessionBindings, decode_session_bind,
    };
    use signature::Signer;
    use ssh_agent_lib::{
        ssh_encoding::Encode,
        ssh_key::{
            Algorithm, Signature,
            private::{EcdsaKeypair, Ed25519Keypair},
            public::KeyData,
        },
    };

    fn ed25519_keypair(seed_byte: u8) -> Ed25519Keypair {
        Ed25519Keypair::from_seed(&[seed_byte; 32])
    }

    fn make_ed25519_bind(
        keypair: &Ed25519Keypair,
        session_id: &[u8],
        is_forwarding: bool,
    ) -> SessionBind {
        let signature = keypair.sign(session_id);
        SessionBind {
            host_key: KeyData::Ed25519(keypair.public),
            session_id: session_id.to_vec(),
            signature,
            is_forwarding,
        }
    }

    fn encode_bind(bind: &SessionBind) -> Vec<u8> {
        let mut buf = Vec::new();
        bind.encode(&mut buf).unwrap();
        buf
    }

    #[test]
    fn valid_ed25519_auth_bind_succeeds() {
        let keypair = ed25519_keypair(0x11);
        let req = make_ed25519_bind(&keypair, b"session-id-1", false);

        let mut bindings = SessionBindings::default();
        assert!(!bindings.is_bound());
        assert!(!bindings.is_forwarding());

        let bound = bindings.bind(req).unwrap();
        assert_eq!(bound.host_key, KeyData::Ed25519(keypair.public));
        assert_eq!(bound.session_id, b"session-id-1");
        assert!(!bound.is_forwarding);
        assert!(bound.host_key_summary().starts_with("ssh-ed25519 SHA256:"));

        assert!(bindings.is_bound());
        assert!(!bindings.is_forwarding());
        assert_eq!(bindings.bindings().len(), 1);
    }

    #[test]
    fn valid_ecdsa_p256_bind_succeeds() {
        use ssh_agent_lib::ssh_key::public::EcdsaPublicKey;

        let secret = p256::SecretKey::from_bytes(&[0x22; 32].into()).unwrap();
        let signing = p256::ecdsa::SigningKey::from(&secret);
        let public = signing.verifying_key().to_encoded_point(false);
        let keypair = EcdsaKeypair::NistP256 {
            public,
            private: secret.into(),
        };
        let session_id = b"p256-session-id";
        let signature = keypair.sign(session_id);
        let req = SessionBind {
            host_key: KeyData::Ecdsa(EcdsaPublicKey::NistP256(public)),
            session_id: session_id.to_vec(),
            signature,
            is_forwarding: true,
        };

        let mut bindings = SessionBindings::default();
        let bound = bindings.bind(req).unwrap();
        assert!(bound.is_forwarding);
        assert!(bindings.is_forwarding());
    }

    #[test]
    fn rejects_invalid_signature() {
        let keypair = ed25519_keypair(0x33);
        let mut req = make_ed25519_bind(&keypair, b"session-id", false);
        let mut bad_sig = req.signature.as_bytes().to_vec();
        bad_sig[0] ^= 0xff;
        req.signature = Signature::new(Algorithm::Ed25519, bad_sig).unwrap();

        let mut bindings = SessionBindings::default();
        assert_eq!(bindings.bind(req), Err(SessionBindError::InvalidSignature));
        assert!(!bindings.is_bound());
    }

    #[test]
    fn rejects_signature_from_wrong_key() {
        let signer = ed25519_keypair(0x41);
        let claimed = ed25519_keypair(0x42);
        let req = SessionBind {
            host_key: KeyData::Ed25519(claimed.public),
            session_id: b"session-id".to_vec(),
            signature: signer.sign(b"session-id"),
            is_forwarding: false,
        };

        let mut bindings = SessionBindings::default();
        assert_eq!(bindings.bind(req), Err(SessionBindError::InvalidSignature));
    }

    #[test]
    fn rejects_empty_session_id() {
        let keypair = ed25519_keypair(0x55);
        let req = make_ed25519_bind(&keypair, b"", false);

        let mut bindings = SessionBindings::default();
        assert_eq!(bindings.bind(req), Err(SessionBindError::EmptySessionId));
    }

    #[test]
    fn decode_rejects_trailing_bytes_and_truncated_payload() {
        let keypair = ed25519_keypair(0x66);
        let req = make_ed25519_bind(&keypair, b"sid", false);
        let mut encoded = encode_bind(&req);

        assert_eq!(decode_session_bind(&encoded).unwrap(), req);

        // Truncated payload
        assert!(matches!(
            decode_session_bind(&encoded[..encoded.len() - 1]),
            Err(SessionBindError::InvalidPayload(_))
        ));

        // Trailing garbage byte
        encoded.push(0x00);
        assert!(matches!(
            decode_session_bind(&encoded),
            Err(SessionBindError::InvalidPayload(_))
        ));
    }

    #[test]
    fn idempotent_rebind_and_forwarding_upgrade() {
        let keypair = ed25519_keypair(0x77);
        let mut bindings = SessionBindings::default();

        // Initial auth bind
        bindings
            .bind(make_ed25519_bind(&keypair, b"sid-1", false))
            .unwrap();
        assert!(!bindings.is_forwarding());
        assert_eq!(bindings.bindings().len(), 1);

        // Identical rebind is a no-op
        bindings
            .bind(make_ed25519_bind(&keypair, b"sid-1", false))
            .unwrap();
        assert_eq!(bindings.bindings().len(), 1);

        // Upgrade auth -> forwarding
        bindings
            .bind(make_ed25519_bind(&keypair, b"sid-1", true))
            .unwrap();
        assert!(bindings.is_forwarding());
        assert_eq!(bindings.bindings().len(), 1);

        // Downgrade forwarding -> auth is rejected
        assert_eq!(
            bindings.bind(make_ed25519_bind(&keypair, b"sid-1", false)),
            Err(SessionBindError::ForwardingDowngrade)
        );
        assert!(bindings.is_forwarding());
    }

    #[test]
    fn rejects_hostkey_mismatch_on_same_session_id() {
        let kp_a = ed25519_keypair(0x81);
        let kp_b = ed25519_keypair(0x82);
        let mut bindings = SessionBindings::default();

        bindings
            .bind(make_ed25519_bind(&kp_a, b"shared-sid", true))
            .unwrap();

        assert_eq!(
            bindings.bind(make_ed25519_bind(&kp_b, b"shared-sid", true)),
            Err(SessionBindError::HostKeyMismatch)
        );
        assert_eq!(bindings.bindings().len(), 1);
    }

    #[test]
    fn chained_forwarding_hops_and_auth_termination() {
        let kp_a = ed25519_keypair(0x91);
        let kp_b = ed25519_keypair(0x92);
        let kp_c = ed25519_keypair(0x93);
        let kp_d = ed25519_keypair(0x94);
        let mut bindings = SessionBindings::default();

        // Hop 1 (forwarding) -> Hop 2 (forwarding) -> Hop 3 (auth)
        bindings
            .bind(make_ed25519_bind(&kp_a, b"sid-a", true))
            .unwrap();
        bindings
            .bind(make_ed25519_bind(&kp_b, b"sid-b", true))
            .unwrap();
        bindings
            .bind(make_ed25519_bind(&kp_c, b"sid-c", false))
            .unwrap();

        assert_eq!(bindings.bindings().len(), 3);
        assert!(bindings.is_forwarding());
        assert_eq!(bindings.last().unwrap().session_id, b"sid-c");

        // Cannot bind another session after a non-forwarding binding
        assert_eq!(
            bindings.bind(make_ed25519_bind(&kp_d, b"sid-d", false)),
            Err(SessionBindError::NotForwarding)
        );
        assert_eq!(bindings.bindings().len(), 3);
    }

    #[test]
    fn enforces_max_session_bindings_limit() {
        let mut bindings = SessionBindings::default();

        for i in 0..MAX_SESSION_BINDINGS {
            let kp = ed25519_keypair(u8::try_from(i + 1).unwrap());
            let sid = format!("sid-{i}");
            bindings
                .bind(make_ed25519_bind(&kp, sid.as_bytes(), true))
                .unwrap();
        }
        assert_eq!(bindings.bindings().len(), MAX_SESSION_BINDINGS);

        let extra_kp = ed25519_keypair(0xfe);
        assert_eq!(
            bindings.bind(make_ed25519_bind(&extra_kp, b"sid-overflow", true)),
            Err(SessionBindError::TooManyBindings)
        );
        assert_eq!(bindings.bindings().len(), MAX_SESSION_BINDINGS);
    }
}

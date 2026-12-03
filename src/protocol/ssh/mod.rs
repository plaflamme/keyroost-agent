pub(crate) mod backend;
pub(crate) mod openpgp;
pub(crate) mod piv;
pub(crate) mod session_bind;

use std::sync::Arc;

use ssh_agent_lib::{
    error::AgentError,
    proto::{
        Extension, Identity, PublicCredential, SignRequest,
        extension::{MessageExtension, QueryResponse, SessionBind},
    },
    ssh_key::{HashAlg, Signature},
};
use tokio::net::UnixListener;
use tracing::{debug, trace, warn};

use crate::{
    idle::IdleTracker,
    pinentry::PinProvider,
    protocol::{
        BoxFuture, ProtocolAgent,
        ssh::{
            backend::{SignOutcome, SshBackend},
            session_bind::{SessionBindings, decode_session_bind},
        },
    },
};

pub(crate) struct SshAgent {
    backends: Arc<[Arc<dyn SshBackend>]>,
    idle_tracker: IdleTracker,
    pin_provider: Arc<dyn PinProvider>,
    session_bindings: SessionBindings,
}

impl Clone for SshAgent {
    /// Clones shared agent state for a new client connection with a fresh,
    /// unbound [`SessionBindings`] state.
    fn clone(&self) -> Self {
        Self {
            backends: Arc::clone(&self.backends),
            idle_tracker: self.idle_tracker.clone(),
            pin_provider: Arc::clone(&self.pin_provider),
            session_bindings: SessionBindings::default(),
        }
    }
}

impl SshAgent {
    pub(crate) fn new(
        backends: Vec<Arc<dyn SshBackend>>,
        idle_tracker: IdleTracker,
        pin_provider: Arc<dyn PinProvider>,
    ) -> Self {
        Self {
            backends: backends.into(),
            idle_tracker,
            pin_provider,
            session_bindings: SessionBindings::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn session_bindings(&self) -> &SessionBindings {
        &self.session_bindings
    }

    pub(crate) async fn disconnect(&self) {
        for backend in self.backends.iter() {
            backend.disconnect().await;
        }
    }

    pub(crate) fn clear_pin_cache(&self) {
        self.pin_provider.clear_cache();
    }

    pub(crate) fn clear_identity_cache(&self) {
        for backend in self.backends.iter() {
            backend.clear_cache();
        }
    }
}

impl ProtocolAgent for SshAgent {
    fn serve(&self, listener: UnixListener) -> BoxFuture<'static, Result<(), std::io::Error>> {
        let agent = self.clone();
        Box::pin(serve(listener, agent))
    }

    fn reset_on_idle(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.disconnect().await;
            self.clear_identity_cache();
        })
    }
}

#[ssh_agent_lib::async_trait]
impl ssh_agent_lib::agent::Session for SshAgent {
    async fn request_identities(&mut self) -> Result<Vec<Identity>, AgentError> {
        debug!("request_identities");
        self.idle_tracker.record_activity();
        let mut identities = Vec::new();
        for backend in self.backends.iter() {
            identities.extend(backend.request_identities().await?);
        }
        self.idle_tracker.record_activity();
        Ok(identities)
    }

    async fn sign(&mut self, request: SignRequest) -> Result<Signature, AgentError> {
        if let Some(last) = self.session_bindings.last() {
            debug!(
                credential = %format_credential(&request.credential),
                host_key = %last.host_key_summary(),
                forwarding = self.session_bindings.is_forwarding(),
                hops = self.session_bindings.bindings().len(),
                "sign"
            );
        } else {
            debug!("sign({})", format_credential(&request.credential));
        }
        self.idle_tracker.record_activity();

        let rsa_sig_hash = if request.flags & 0x02 != 0 {
            Some(HashAlg::Sha256)
        } else if request.flags & 0x04 != 0 {
            Some(HashAlg::Sha512)
        } else {
            None
        };

        let cached_idx = self
            .backends
            .iter()
            .position(|backend| backend.has_cached_identity(&request.credential));

        let order = cached_idx
            .into_iter()
            .chain((0..self.backends.len()).filter(|&idx| Some(idx) != cached_idx));

        for idx in order {
            match self.backends[idx]
                .sign(&request.credential, &request.data, rsa_sig_hash)
                .await?
            {
                SignOutcome::Signed(signature) => {
                    self.idle_tracker.record_activity();
                    return Ok(signature);
                }
                SignOutcome::UserCancelled => {
                    self.idle_tracker.record_activity();
                    return Err(AgentError::Failure);
                }
                SignOutcome::NotFound => {}
            }
        }

        self.idle_tracker.record_activity();
        Err(AgentError::Failure)
    }

    async fn remove_all_identities(&mut self) -> Result<(), AgentError> {
        debug!("remove_all_identities");
        self.disconnect().await;
        self.clear_pin_cache();
        self.clear_identity_cache();
        Ok(())
    }

    async fn lock(&mut self, _key: String) -> Result<(), AgentError> {
        debug!("lock");
        self.disconnect().await;
        self.clear_pin_cache();
        self.clear_identity_cache();
        Ok(())
    }

    async fn extension(&mut self, extension: Extension) -> Result<Option<Extension>, AgentError> {
        let details = extension.details.as_ref();
        debug!(
            name = %extension.name,
            details_len = details.len(),
            "extension"
        );
        trace!(
            name = %extension.name,
            ?details,
            "extension details"
        );
        self.idle_tracker.record_activity();

        match extension.name.as_str() {
            SessionBind::NAME => {
                let bind = decode_session_bind(details).map_err(|err| {
                    warn!(%err, "rejected session-bind@openssh.com request");
                    AgentError::Failure
                })?;
                let bound = self.session_bindings.bind(bind).map_err(|err| {
                    warn!(%err, "rejected session-bind@openssh.com request");
                    AgentError::Failure
                })?;
                let host_key = bound.host_key_summary();
                let is_forwarding = bound.is_forwarding;
                debug!(
                    %host_key,
                    is_forwarding,
                    hops = self.session_bindings.bindings().len(),
                    "bound SSH session"
                );
                Ok(None)
            }
            QueryResponse::NAME => {
                if !details.is_empty() {
                    warn!(
                        details_len = details.len(),
                        "rejected query extension with non-empty payload"
                    );
                    return Err(AgentError::Failure);
                }
                let response = QueryResponse {
                    extensions: vec![QueryResponse::NAME.to_owned(), SessionBind::NAME.to_owned()],
                };
                Ok(Some(Extension::new_message(response)?))
            }
            _ => Err(AgentError::ExtensionFailure),
        }
    }
}

pub(crate) async fn serve(listener: UnixListener, agent: SshAgent) -> Result<(), std::io::Error> {
    match ssh_agent_lib::agent::listen(listener, agent).await {
        Ok(()) => Ok(()),
        Err(AgentError::IO(e)) => Err(e),
        Err(other) => Err(std::io::Error::other(other.to_string())),
    }
}

fn format_credential(credential: &PublicCredential) -> String {
    let key = credential.key_data();
    format!("{} {}", key.algorithm(), key.fingerprint(HashAlg::Sha256))
}

#[cfg(test)]
mod tests {
    use super::{
        AgentError, Extension, Identity, MessageExtension, PublicCredential, QueryResponse,
        SessionBind, SignOutcome, SignRequest, SshAgent, SshBackend, format_credential,
    };
    use crate::{
        ConnectionMode,
        card::{OpenPgpCard, PivCard, Serial},
        idle::IdleTracker,
        pin_cache::MemoryCachedPinProvider,
        pinentry::{Applet, DirectPinProvider, PinProvider, SystemPinentry},
    };
    use ssh_agent_lib::{
        agent::Session,
        secrecy::SecretBox,
        ssh_key::{
            Algorithm, HashAlg, Signature,
            public::{Ed25519PublicKey, KeyData},
        },
    };
    use std::{
        sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };

    #[derive(Clone)]
    enum MockSignBehavior {
        Signed(Signature),
        UserCancelled,
        NotFound,
    }

    struct MockSshBackend {
        name: &'static str,
        identities: Vec<Identity>,
        cached: Mutex<Vec<PublicCredential>>,
        sign_behavior: MockSignBehavior,
        sign_calls: Arc<Mutex<Vec<&'static str>>>,
        disconnect_calls: AtomicUsize,
        clear_cache_calls: AtomicUsize,
    }

    impl MockSshBackend {
        fn new(
            name: &'static str,
            sign_behavior: MockSignBehavior,
            sign_calls: Arc<Mutex<Vec<&'static str>>>,
        ) -> Self {
            Self {
                name,
                identities: Vec::new(),
                cached: Mutex::new(Vec::new()),
                sign_behavior,
                sign_calls,
                disconnect_calls: AtomicUsize::new(0),
                clear_cache_calls: AtomicUsize::new(0),
            }
        }

        fn with_identities(mut self, identities: Vec<Identity>) -> Self {
            self.identities = identities;
            self
        }

        fn with_cached(self, cached: Vec<PublicCredential>) -> Self {
            *self.cached.lock().unwrap() = cached;
            self
        }

        fn disconnect_count(&self) -> usize {
            self.disconnect_calls.load(Ordering::SeqCst)
        }

        fn clear_cache_count(&self) -> usize {
            self.clear_cache_calls.load(Ordering::SeqCst)
        }
    }

    #[ssh_agent_lib::async_trait]
    impl SshBackend for MockSshBackend {
        async fn disconnect(&self) {
            self.disconnect_calls.fetch_add(1, Ordering::SeqCst);
        }

        fn clear_cache(&self) {
            self.clear_cache_calls.fetch_add(1, Ordering::SeqCst);
            self.cached.lock().unwrap().clear();
        }

        fn has_cached_identity(&self, credential: &PublicCredential) -> bool {
            self.cached.lock().unwrap().contains(credential)
        }

        async fn request_identities(&self) -> Result<Vec<Identity>, crate::Error> {
            Ok(self.identities.clone())
        }

        async fn sign(
            &self,
            _credential: &PublicCredential,
            _data: &[u8],
            _rsa_sig_hash: Option<HashAlg>,
        ) -> Result<SignOutcome, crate::Error> {
            self.sign_calls.lock().unwrap().push(self.name);
            Ok(match &self.sign_behavior {
                MockSignBehavior::Signed(sig) => SignOutcome::Signed(sig.clone()),
                MockSignBehavior::UserCancelled => SignOutcome::UserCancelled,
                MockSignBehavior::NotFound => SignOutcome::NotFound,
            })
        }
    }

    fn test_credential(byte: u8) -> PublicCredential {
        PublicCredential::Key(KeyData::Ed25519(Ed25519PublicKey([byte; 32])))
    }

    fn test_identity(byte: u8, comment: &str) -> Identity {
        Identity {
            credential: test_credential(byte),
            comment: comment.to_owned(),
        }
    }

    fn test_signature(byte: u8) -> Signature {
        Signature::new(Algorithm::Ed25519, vec![byte; 64]).unwrap()
    }

    fn default_pin_provider() -> Arc<dyn PinProvider> {
        Arc::new(DirectPinProvider::new(SystemPinentry::default()))
    }

    fn mock_piv_applet() -> Arc<dyn SshBackend> {
        Arc::new(super::backend::CachedSshBackend::new(PivCard::new(
            crate::card::CardFilter::new(Some("mock-reader".to_owned()), None),
            None,
            default_pin_provider(),
            ConnectionMode::Persistent,
        )))
    }

    fn mock_openpgp_applet() -> Arc<dyn SshBackend> {
        Arc::new(super::backend::CachedSshBackend::new(OpenPgpCard::new(
            crate::card::CardFilter::new(Some("mock-reader".to_owned()), None),
            default_pin_provider(),
            ConnectionMode::Persistent,
        )))
    }

    #[test]
    fn format_credential_shows_algorithm_and_fingerprint() {
        let cred = test_credential(0x11);
        let formatted = format_credential(&cred);
        assert!(formatted.starts_with("ssh-ed25519 SHA256:"));
    }

    #[tokio::test]
    async fn request_identities_aggregates_across_backends_in_order() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let first = Arc::new(
            MockSshBackend::new("first", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_identities(vec![test_identity(1, "a"), test_identity(2, "b")]),
        );
        let second = Arc::new(
            MockSshBackend::new("second", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_identities(vec![test_identity(3, "c")]),
        );

        let mut agent = SshAgent::new(
            vec![first, second],
            IdleTracker::new(),
            default_pin_provider(),
        );
        let identities = agent.request_identities().await.unwrap();

        let comments: Vec<&str> = identities.iter().map(|id| id.comment.as_str()).collect();
        assert_eq!(comments, vec!["a", "b", "c"]);
    }

    #[tokio::test]
    async fn sign_prioritizes_backend_with_cached_identity() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let cred = test_credential(0x10);
        let expected_sig = test_signature(0xBB);

        let first = Arc::new(MockSshBackend::new(
            "first",
            MockSignBehavior::Signed(test_signature(0xAA)),
            Arc::clone(&calls),
        ));
        let second = Arc::new(
            MockSshBackend::new(
                "second",
                MockSignBehavior::Signed(expected_sig.clone()),
                Arc::clone(&calls),
            )
            .with_cached(vec![cred.clone()]),
        );

        let mut agent = SshAgent::new(
            vec![first, second],
            IdleTracker::new(),
            default_pin_provider(),
        );
        let sig = agent
            .sign(SignRequest {
                credential: cred,
                data: b"payload".to_vec(),
                flags: 0,
            })
            .await
            .unwrap();

        assert_eq!(sig, expected_sig);
        assert_eq!(*calls.lock().unwrap(), vec!["second"]);
    }

    #[tokio::test]
    async fn sign_falls_back_to_remaining_backends_when_cached_returns_not_found() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let cred = test_credential(0x20);
        let expected_sig = test_signature(0xCC);

        let first = Arc::new(MockSshBackend::new(
            "first",
            MockSignBehavior::NotFound,
            Arc::clone(&calls),
        ));
        let second = Arc::new(
            MockSshBackend::new("second", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_cached(vec![cred.clone()]),
        );
        let third = Arc::new(MockSshBackend::new(
            "third",
            MockSignBehavior::Signed(expected_sig.clone()),
            Arc::clone(&calls),
        ));

        let mut agent = SshAgent::new(
            vec![first, second, third],
            IdleTracker::new(),
            default_pin_provider(),
        );
        let sig = agent
            .sign(SignRequest {
                credential: cred,
                data: b"payload".to_vec(),
                flags: 0,
            })
            .await
            .unwrap();

        assert_eq!(sig, expected_sig);
        assert_eq!(*calls.lock().unwrap(), vec!["second", "first", "third"]);
    }

    #[tokio::test]
    async fn sign_stops_immediately_on_user_cancelled() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let cred = test_credential(0x30);

        let first = Arc::new(MockSshBackend::new(
            "first",
            MockSignBehavior::UserCancelled,
            Arc::clone(&calls),
        ));
        let second = Arc::new(MockSshBackend::new(
            "second",
            MockSignBehavior::Signed(test_signature(0xDD)),
            Arc::clone(&calls),
        ));

        let mut agent = SshAgent::new(
            vec![first, second],
            IdleTracker::new(),
            default_pin_provider(),
        );
        let err = agent
            .sign(SignRequest {
                credential: cred,
                data: b"payload".to_vec(),
                flags: 0,
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AgentError::Failure));
        assert_eq!(*calls.lock().unwrap(), vec!["first"]);
    }

    #[tokio::test]
    async fn remove_all_identities_and_lock_disconnect_cleanly() {
        let mut agent = SshAgent::new(
            vec![mock_piv_applet(), mock_openpgp_applet()],
            IdleTracker::new(),
            default_pin_provider(),
        );

        agent.remove_all_identities().await.unwrap();
        agent.lock("passphrase".to_owned()).await.unwrap();
    }

    #[tokio::test]
    async fn remove_all_identities_disconnects_and_clears_all_caches() {
        let (pin_provider, _sweeper) =
            MemoryCachedPinProvider::new(SystemPinentry::default(), Duration::from_secs(60), None);
        let pin_provider = Arc::new(pin_provider);
        pin_provider.seed_pin(
            Applet::Piv,
            Serial::new(1).unwrap(),
            SecretBox::from(Box::<str>::from("123456")),
        );
        pin_provider.seed_pin(
            Applet::OpenPgp,
            Serial::new(2).unwrap(),
            SecretBox::from(Box::<str>::from("654321")),
        );

        let calls = Arc::new(Mutex::new(Vec::new()));
        let cred_a = test_credential(0x42);
        let cred_b = test_credential(0x43);
        let first = Arc::new(
            MockSshBackend::new("first", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_cached(vec![cred_a.clone()]),
        );
        let second = Arc::new(
            MockSshBackend::new("second", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_cached(vec![cred_b.clone()]),
        );

        let mut agent = SshAgent::new(
            vec![
                Arc::clone(&first) as Arc<dyn SshBackend>,
                Arc::clone(&second) as Arc<dyn SshBackend>,
            ],
            IdleTracker::new(),
            Arc::clone(&pin_provider) as Arc<dyn PinProvider>,
        );
        let cloned_agent = agent.clone();
        assert!(cloned_agent.backends[0].has_cached_identity(&cred_a));
        assert!(cloned_agent.backends[1].has_cached_identity(&cred_b));

        agent.remove_all_identities().await.unwrap();

        assert!(
            pin_provider
                .cached_pin(Applet::Piv, Serial::new(1).unwrap())
                .is_none()
        );
        assert!(
            pin_provider
                .cached_pin(Applet::OpenPgp, Serial::new(2).unwrap())
                .is_none()
        );
        assert_eq!(first.disconnect_count(), 1);
        assert_eq!(second.disconnect_count(), 1);
        assert_eq!(first.clear_cache_count(), 1);
        assert_eq!(second.clear_cache_count(), 1);
        assert!(!first.has_cached_identity(&cred_a));
        assert!(!second.has_cached_identity(&cred_b));
        assert!(!cloned_agent.backends[0].has_cached_identity(&cred_a));
        assert!(!cloned_agent.backends[1].has_cached_identity(&cred_b));
    }

    #[tokio::test]
    async fn lock_disconnects_and_clears_all_caches() {
        let (pin_provider, _sweeper) =
            MemoryCachedPinProvider::new(SystemPinentry::default(), Duration::from_secs(60), None);
        let pin_provider = Arc::new(pin_provider);
        pin_provider.seed_pin(
            Applet::Piv,
            Serial::new(1).unwrap(),
            SecretBox::from(Box::<str>::from("123456")),
        );

        let calls = Arc::new(Mutex::new(Vec::new()));
        let cred_a = test_credential(0x24);
        let cred_b = test_credential(0x25);
        let first = Arc::new(
            MockSshBackend::new("first", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_cached(vec![cred_a.clone()]),
        );
        let second = Arc::new(
            MockSshBackend::new("second", MockSignBehavior::NotFound, Arc::clone(&calls))
                .with_cached(vec![cred_b.clone()]),
        );

        let mut agent = SshAgent::new(
            vec![
                Arc::clone(&first) as Arc<dyn SshBackend>,
                Arc::clone(&second) as Arc<dyn SshBackend>,
            ],
            IdleTracker::new(),
            Arc::clone(&pin_provider) as Arc<dyn PinProvider>,
        );

        agent.lock("passphrase".to_owned()).await.unwrap();

        assert!(
            pin_provider
                .cached_pin(Applet::Piv, Serial::new(1).unwrap())
                .is_none()
        );
        assert_eq!(first.disconnect_count(), 1);
        assert_eq!(second.disconnect_count(), 1);
        assert_eq!(first.clear_cache_count(), 1);
        assert_eq!(second.clear_cache_count(), 1);
        assert!(!first.has_cached_identity(&cred_a));
        assert!(!second.has_cached_identity(&cred_b));
    }

    #[tokio::test]
    async fn unknown_extension_returns_extension_failure() {
        let mut agent = SshAgent::new(Vec::new(), IdleTracker::new(), default_pin_provider());

        let err = agent
            .extension(Extension {
                name: "unknown@example.com".to_owned(),
                details: vec![1, 2, 3].into(),
            })
            .await
            .unwrap_err();

        assert!(matches!(err, AgentError::ExtensionFailure));
    }

    #[tokio::test]
    async fn query_extension_lists_supported_extensions() {
        let mut agent = SshAgent::new(Vec::new(), IdleTracker::new(), default_pin_provider());

        let resp = agent
            .extension(Extension {
                name: QueryResponse::NAME.to_owned(),
                details: Vec::new().into(),
            })
            .await
            .unwrap()
            .expect("query must return an extension response");

        let parsed: QueryResponse = resp
            .parse_message()
            .unwrap()
            .expect("response must have query name");
        assert_eq!(
            parsed.extensions,
            vec![QueryResponse::NAME, SessionBind::NAME]
        );

        let err = agent
            .extension(Extension {
                name: QueryResponse::NAME.to_owned(),
                details: vec![0x01].into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(err, AgentError::Failure));
    }

    #[tokio::test]
    async fn session_bind_extension_binds_per_connection_only() {
        use signature::Signer;
        use ssh_agent_lib::ssh_key::private::Ed25519Keypair;

        let mut agent = SshAgent::new(Vec::new(), IdleTracker::new(), default_pin_provider());
        let keypair = Ed25519Keypair::from_seed(&[0x42; 32]);
        let session_id = b"transport-session-id";
        let bind = SessionBind {
            host_key: KeyData::Ed25519(keypair.public),
            session_id: session_id.to_vec(),
            signature: keypair.sign(session_id),
            is_forwarding: false,
        };
        let ext = Extension::new_message(bind).unwrap();

        let resp = agent.extension(ext).await.unwrap();
        assert!(resp.is_none(), "session-bind must return SSH_AGENT_SUCCESS");
        assert!(agent.session_bindings().is_bound());
        assert!(!agent.session_bindings().is_forwarding());
        assert_eq!(agent.session_bindings().bindings().len(), 1);

        // Cloning for a new connection must not inherit bindings.
        let fresh_conn = agent.clone();
        assert!(!fresh_conn.session_bindings().is_bound());

        // Invalid signature returns SSH_AGENT_FAILURE.
        let wrong_keypair = Ed25519Keypair::from_seed(&[0x99; 32]);
        let bad_bind = SessionBind {
            host_key: KeyData::Ed25519(wrong_keypair.public),
            session_id: b"other-session".to_vec(),
            signature: keypair.sign(b"other-session"),
            is_forwarding: false,
        };
        let err = agent
            .extension(Extension::new_message(bad_bind).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(err, AgentError::Failure));
    }
}

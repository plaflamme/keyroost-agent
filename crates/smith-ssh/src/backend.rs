use ssh_agent_lib::{
    proto::{Identity, PublicCredential},
    ssh_key::{HashAlg, Signature},
};

use smith_core::{Cache, card::CardOperationOutcome};

use super::error::SshError;

#[derive(Debug)]
pub enum SignOutcome {
    /// Successfully produced an SSH signature.
    Signed(Signature),
    /// Matching key was found, but the user cancelled the PIN prompt.
    UserCancelled,
    /// No matching key was found on this backend.
    NotFound,
}

#[ssh_agent_lib::async_trait]
pub trait SshBackend: Send + Sync {
    async fn disconnect(&self);
    fn clear_cache(&self);
    fn has_cached_identity(&self, credential: &PublicCredential) -> bool;
    async fn request_identities(&self) -> Result<Vec<Identity>, SshError>;
    async fn sign(
        &self,
        credential: &PublicCredential,
        data: &[u8],
        rsa_sig_hash: Option<HashAlg>,
    ) -> Result<SignOutcome, SshError>;
}

#[ssh_agent_lib::async_trait]
pub trait SshApplet: Send + Sync {
    type Meta: Copy + Send + Sync + 'static;

    fn name(&self) -> &'static str;
    async fn disconnect(&self);
    async fn list_identities(&self, refresh: bool)
    -> Result<Vec<(Identity, Self::Meta)>, SshError>;
    async fn sign_with_meta(
        &self,
        meta: &Self::Meta,
        check_serial: bool,
        data: &[u8],
        rsa_sig_hash: Option<HashAlg>,
    ) -> Result<CardOperationOutcome<Signature>, SshError>;
}

pub struct CachedSshBackend<A: SshApplet> {
    applet: A,
    cache: Cache<PublicCredential, A::Meta>,
}

impl<A: SshApplet> CachedSshBackend<A> {
    #[must_use]
    pub fn new(applet: A) -> Self {
        Self {
            applet,
            cache: Cache::new(),
        }
    }
}

#[ssh_agent_lib::async_trait]
impl<A: SshApplet> SshBackend for CachedSshBackend<A> {
    async fn disconnect(&self) {
        self.applet.disconnect().await;
    }

    fn clear_cache(&self) {
        self.cache.clear();
    }

    fn has_cached_identity(&self, credential: &PublicCredential) -> bool {
        self.cache.get(credential).is_some()
    }

    async fn request_identities(&self) -> Result<Vec<Identity>, SshError> {
        let discovered = self.applet.list_identities(false).await?;
        self.cache.replace(
            discovered
                .iter()
                .map(|(id, meta)| (id.credential.clone(), *meta)),
        );
        Ok(discovered.into_iter().map(|(id, _)| id).collect())
    }

    async fn sign(
        &self,
        credential: &PublicCredential,
        data: &[u8],
        rsa_sig_hash: Option<HashAlg>,
    ) -> Result<SignOutcome, SshError> {
        if let Some(meta) = self.cache.get(credential) {
            match self
                .applet
                .sign_with_meta(&meta, true, data, rsa_sig_hash)
                .await
            {
                Ok(CardOperationOutcome::Completed(sig)) => return Ok(SignOutcome::Signed(sig)),
                Ok(CardOperationOutcome::UserCancelled) => return Ok(SignOutcome::UserCancelled),
                Ok(CardOperationOutcome::NotFound) => {
                    tracing::debug!(
                        backend = self.applet.name(),
                        "cached slot sign reported stale card/slot; re-scanning"
                    );
                }
                Err(err) if err.is_transport_error() => {
                    tracing::debug!(
                        backend = self.applet.name(),
                        "cached sign hit transport error, retrying with fresh scan: {err}"
                    );
                }
                Err(err) => return Err(err),
            }
        }

        let identities = self.applet.list_identities(true).await?;
        self.cache.replace(
            identities
                .iter()
                .map(|(id, meta)| (id.credential.clone(), *meta)),
        );

        let matched = identities
            .into_iter()
            .find(|(id, _)| &id.credential == credential);

        let Some((_, meta)) = matched else {
            tracing::debug!(
                backend = self.applet.name(),
                "no matching identity for requested public key"
            );
            return Ok(SignOutcome::NotFound);
        };

        let outcome = match self
            .applet
            .sign_with_meta(&meta, false, data, rsa_sig_hash)
            .await?
        {
            CardOperationOutcome::Completed(sig) => SignOutcome::Signed(sig),
            CardOperationOutcome::UserCancelled => SignOutcome::UserCancelled,
            CardOperationOutcome::NotFound => SignOutcome::NotFound,
        };

        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use keyroost_transport::TransportError;
    use ssh_agent_lib::{
        proto::{Identity, PublicCredential},
        ssh_key::{
            Algorithm, HashAlg, Signature,
            public::{Ed25519PublicKey, KeyData},
        },
    };

    use super::{CachedSshBackend, SignOutcome, SshApplet, SshBackend, SshError};
    use smith_core::card::CardOperationOutcome;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct TestMeta(u32);

    type ListResult = Result<Vec<(Identity, TestMeta)>, SshError>;
    type SignResult = Result<CardOperationOutcome<Signature>, SshError>;

    struct MockState {
        list_responses: VecDeque<ListResult>,
        sign_responses: VecDeque<SignResult>,
        list_calls: Vec<bool>,
        sign_calls: Vec<(TestMeta, bool)>,
    }

    #[derive(Clone)]
    struct MockApplet {
        state: Arc<Mutex<MockState>>,
    }

    impl MockApplet {
        fn new(list_responses: Vec<ListResult>, sign_responses: Vec<SignResult>) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockState {
                    list_responses: list_responses.into(),
                    sign_responses: sign_responses.into(),
                    list_calls: Vec::new(),
                    sign_calls: Vec::new(),
                })),
            }
        }

        fn list_calls(&self) -> Vec<bool> {
            self.state.lock().unwrap().list_calls.clone()
        }

        fn sign_calls(&self) -> Vec<(TestMeta, bool)> {
            self.state.lock().unwrap().sign_calls.clone()
        }
    }

    #[ssh_agent_lib::async_trait]
    impl SshApplet for MockApplet {
        type Meta = TestMeta;

        fn name(&self) -> &'static str {
            "mock"
        }

        async fn disconnect(&self) {}

        async fn list_identities(
            &self,
            refresh: bool,
        ) -> Result<Vec<(Identity, Self::Meta)>, SshError> {
            let mut state = self.state.lock().unwrap();
            state.list_calls.push(refresh);
            state
                .list_responses
                .pop_front()
                .expect("unexpected list_identities call")
        }

        async fn sign_with_meta(
            &self,
            meta: &Self::Meta,
            check_serial: bool,
            _data: &[u8],
            _rsa_sig_hash: Option<HashAlg>,
        ) -> Result<CardOperationOutcome<Signature>, SshError> {
            let mut state = self.state.lock().unwrap();
            state.sign_calls.push((*meta, check_serial));
            state
                .sign_responses
                .pop_front()
                .expect("unexpected sign_with_meta call")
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

    #[tokio::test]
    async fn cache_hit_skips_list_identities_and_checks_serial() {
        let cred = test_credential(0x11);
        let sig = test_signature(0xAA);
        let applet = MockApplet::new(
            vec![Ok(vec![(test_identity(0x11, "k1"), TestMeta(1))])],
            vec![Ok(CardOperationOutcome::Completed(sig.clone()))],
        );
        let backend = CachedSshBackend::new(applet.clone());

        backend.request_identities().await.unwrap();
        let outcome = backend.sign(&cred, b"msg", None).await.unwrap();

        assert!(matches!(outcome, SignOutcome::Signed(actual) if actual == sig));
        assert_eq!(applet.list_calls(), vec![false]);
        assert_eq!(applet.sign_calls(), vec![(TestMeta(1), true)]);
    }

    #[tokio::test]
    async fn stale_not_found_rescans_refreshes_cache_and_retries_without_serial_check() {
        let cred = test_credential(0x22);
        let sig1 = test_signature(0xBB);
        let sig2 = test_signature(0xCC);
        let applet = MockApplet::new(
            vec![
                Ok(vec![(test_identity(0x22, "old"), TestMeta(1))]),
                Ok(vec![(test_identity(0x22, "new"), TestMeta(2))]),
            ],
            vec![
                Ok(CardOperationOutcome::NotFound),
                Ok(CardOperationOutcome::Completed(sig1.clone())),
                Ok(CardOperationOutcome::Completed(sig2.clone())),
            ],
        );
        let backend = CachedSshBackend::new(applet.clone());

        backend.request_identities().await.unwrap();
        let outcome = backend.sign(&cred, b"msg", None).await.unwrap();
        assert!(matches!(outcome, SignOutcome::Signed(actual) if actual == sig1));
        assert_eq!(applet.list_calls(), vec![false, true]);
        assert_eq!(
            applet.sign_calls(),
            vec![(TestMeta(1), true), (TestMeta(2), false)]
        );

        // Cache was refreshed to TestMeta(2), so a subsequent sign hits cache with the new meta.
        let outcome2 = backend.sign(&cred, b"msg2", None).await.unwrap();
        assert!(matches!(outcome2, SignOutcome::Signed(actual) if actual == sig2));
        assert_eq!(applet.list_calls(), vec![false, true]);
        assert_eq!(
            applet.sign_calls(),
            vec![
                (TestMeta(1), true),
                (TestMeta(2), false),
                (TestMeta(2), true),
            ]
        );
    }

    #[tokio::test]
    async fn transport_error_on_cached_sign_triggers_rescan_and_retry() {
        let cred = test_credential(0x33);
        let sig = test_signature(0xDD);
        let applet = MockApplet::new(
            vec![
                Ok(vec![(test_identity(0x33, "old"), TestMeta(10))]),
                Ok(vec![(test_identity(0x33, "new"), TestMeta(20))]),
            ],
            vec![
                Err(SshError::from(smith_core::Error::Transport(
                    keyroost_transport::TransportError::Pcsc(pcsc::Error::RemovedCard),
                ))),
                Ok(CardOperationOutcome::Completed(sig.clone())),
            ],
        );
        let backend = CachedSshBackend::new(applet.clone());

        backend.request_identities().await.unwrap();
        let outcome = backend.sign(&cred, b"msg", None).await.unwrap();

        assert!(matches!(outcome, SignOutcome::Signed(actual) if actual == sig));
        assert_eq!(applet.list_calls(), vec![false, true]);
        assert_eq!(
            applet.sign_calls(),
            vec![(TestMeta(10), true), (TestMeta(20), false)]
        );
    }

    #[tokio::test]
    async fn non_transport_error_propagates_without_rescan() {
        let cred = test_credential(0x44);
        let applet = MockApplet::new(
            vec![Ok(vec![(test_identity(0x44, "k"), TestMeta(1))])],
            vec![Err(SshError::from(smith_core::Error::from(
                TransportError::PivSecurityNotSatisfied,
            )))],
        );
        let backend = CachedSshBackend::new(applet.clone());

        backend.request_identities().await.unwrap();
        let err = backend.sign(&cred, b"msg", None).await.unwrap_err();

        assert!(!err.is_transport_error());
        assert_eq!(applet.list_calls(), vec![false]);
        assert_eq!(applet.sign_calls(), vec![(TestMeta(1), true)]);
    }

    #[tokio::test]
    async fn user_cancelled_returns_without_rescan() {
        let cred = test_credential(0x55);
        let applet = MockApplet::new(
            vec![Ok(vec![(test_identity(0x55, "k"), TestMeta(1))])],
            vec![Ok(CardOperationOutcome::UserCancelled)],
        );
        let backend = CachedSshBackend::new(applet.clone());

        backend.request_identities().await.unwrap();
        let outcome = backend.sign(&cred, b"msg", None).await.unwrap();

        assert!(matches!(outcome, SignOutcome::UserCancelled));
        assert_eq!(applet.list_calls(), vec![false]);
        assert_eq!(applet.sign_calls(), vec![(TestMeta(1), true)]);
    }

    #[tokio::test]
    async fn request_identities_populates_and_refreshes_cache_and_clear_cache_clears_it() {
        let cred1 = test_credential(0x61);
        let cred2 = test_credential(0x62);
        let applet = MockApplet::new(
            vec![
                Ok(vec![(test_identity(0x61, "k1"), TestMeta(1))]),
                Ok(vec![(test_identity(0x62, "k2"), TestMeta(2))]),
            ],
            vec![],
        );
        let backend = CachedSshBackend::new(applet.clone());

        assert!(!backend.has_cached_identity(&cred1));
        assert!(!backend.has_cached_identity(&cred2));

        let ids1 = backend.request_identities().await.unwrap();
        assert_eq!(ids1.len(), 1);
        assert_eq!(ids1[0].credential, cred1);
        assert!(backend.has_cached_identity(&cred1));
        assert!(!backend.has_cached_identity(&cred2));

        let ids2 = backend.request_identities().await.unwrap();
        assert_eq!(ids2.len(), 1);
        assert_eq!(ids2[0].credential, cred2);
        assert!(!backend.has_cached_identity(&cred1));
        assert!(backend.has_cached_identity(&cred2));

        backend.clear_cache();
        assert!(!backend.has_cached_identity(&cred1));
        assert!(!backend.has_cached_identity(&cred2));
        assert_eq!(applet.list_calls(), vec![false, false]);
    }
}

use keyroost_piv::{KeyAlg, PinPolicy, Slot};
use keyroost_transport::TransportError;

use crate::{
    card::{CardOperationOutcome, piv::PivKeyInfo},
    pinentry::{Applet, PinProvider, PinRequest, PinVerifyResult, PinentryEnv},
};

pub(super) trait PivSigner {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, slot: Slot, alg: KeyAlg, prepared: &[u8])
    -> Result<Vec<u8>, TransportError>;
}

pub(super) trait PivSlotSession: PivSigner {
    fn refresh(&mut self) -> Result<u128, crate::Error>;
    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError>;
    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)>;
}

pub(super) fn list_keys_in_session(
    slots: &[Slot],
    session: &mut (impl PivSlotSession + ?Sized),
    serial: u128,
) -> Result<Vec<PivKeyInfo>, crate::Error> {
    let mut keys = Vec::new();
    for &slot in slots {
        match read_slot_key(session, slot, serial) {
            Ok(Some(key)) => keys.push(key),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read PIV slot {slot:?}: {err}");
            }
        }
    }
    Ok(keys)
}

fn read_slot_key(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    serial: u128,
) -> Result<Option<PivKeyInfo>, crate::Error> {
    let Some(cert) = session.read_certificate(slot)? else {
        return Ok(None);
    };

    let (key_alg, public_key) = keyroost_piv::x509_parse::parse_certificate_public_key(&cert)?;

    Ok(Some(PivKeyInfo {
        slot,
        key_alg,
        public_key,
        serial,
    }))
}

fn is_piv_stale_apdu_error(err: &crate::Error) -> bool {
    let crate::Error::Other(inner) = err else {
        return false;
    };
    matches!(
        inner.downcast_ref::<TransportError>(),
        Some(
            TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x80 | 0x88,
                ..
            } | TransportError::Apdu {
                sw1: 0x69,
                sw2: 0x85,
                ..
            }
        )
    )
}

#[expect(clippy::too_many_arguments)]
pub(super) fn sign_raw_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: u128,
    expected_serial: Option<u128>,
    prepared: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    if let Some(expected) = expected_serial
        && current_serial != expected
    {
        tracing::debug!(
            expected_serial = expected,
            current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    let pin_policy = session.slot_policy(slot).map(|(pin, _touch)| pin);
    tracing::debug!("slot {:?} PIN policy: {:?}", slot, pin_policy);

    match sign_with_policy(
        session,
        slot,
        key_alg,
        prepared,
        pin_policy,
        current_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
    ) {
        Ok(Some(signature)) => Ok(CardOperationOutcome::Completed(signature)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_piv_stale_apdu_error(&err) => {
            tracing::debug!(
                slot = ?slot,
                "PIV slot sign failed with stale APDU error: {err}"
            );
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

fn is_piv_wrong_pin(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::PivPinRejected {
            tries_remaining: Some(1..),
        } | TransportError::PivBadPinLength
    )
}

fn classify_piv_verify(res: Result<(), TransportError>) -> Result<PinVerifyResult, crate::Error> {
    match res {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_piv_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) => Err(err.into()),
    }
}

#[expect(clippy::too_many_arguments)]
fn sign_with_policy(
    signer: &mut (impl PivSigner + ?Sized),
    slot: Slot,
    alg: KeyAlg,
    prepared: &[u8],
    pin_policy: Option<PinPolicy>,
    serial: u128,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<Option<Vec<u8>>, crate::Error> {
    match pin_policy {
        Some(PinPolicy::Never) => Ok(Some(signer.sign(slot, alg, prepared)?)),
        Some(PinPolicy::Always) => {
            let default_desc = prompt_desc.is_none().then(|| {
                format!(
                    "Please unlock PIV slot {:02x} on card {serial}",
                    slot.key_ref()
                )
            });
            if !pin_provider.verify_pin(
                PinRequest {
                    applet: Applet::Piv,
                    serial,
                    allow_cache: false,
                    description: prompt_desc.or(default_desc.as_deref()),
                    env: prompt_env,
                },
                &mut |pin| classify_piv_verify(signer.verify_pin(pin)),
            )? {
                return Ok(None);
            }
            Ok(Some(signer.sign(slot, alg, prepared)?))
        }
        Some(PinPolicy::Once | PinPolicy::Default) | None => match signer.sign(slot, alg, prepared)
        {
            Ok(signature) => Ok(Some(signature)),
            Err(TransportError::PivSecurityNotSatisfied) => {
                if !pin_provider.verify_pin(
                    PinRequest {
                        applet: Applet::Piv,
                        serial,
                        allow_cache: true,
                        description: prompt_desc,
                        env: prompt_env,
                    },
                    &mut |pin| classify_piv_verify(signer.verify_pin(pin)),
                )? {
                    return Ok(None);
                }
                Ok(Some(signer.sign(slot, alg, prepared)?))
            }
            Err(err) => Err(err.into()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{PivSigner, PivSlotSession, sign_raw_in_session, sign_with_policy};
    use crate::{
        card::{
            CardOperationOutcome,
            test_support::{MockPinentry, secret},
        },
        pin_cache::MemoryCachedPinProvider,
        pinentry::{Applet, DirectPinProvider, ExternalCachedPinProvider},
    };
    use keyroost_piv::{KeyAlg, PinPolicy, Slot};
    use keyroost_transport::TransportError;
    use ssh_agent_lib::secrecy::ExposeSecret;
    use std::time::Duration;

    type VerifyHandler = fn(&[u8]) -> Result<(), TransportError>;

    struct MockSigner {
        verified: bool,
        verifies: usize,
        verified_pins: Vec<Vec<u8>>,
        signs: usize,
        sign_result: Vec<u8>,
        sign_error: Option<fn() -> TransportError>,
        verify_handler: VerifyHandler,
    }

    impl MockSigner {
        fn new(verified: bool, sign_result: Vec<u8>) -> Self {
            Self {
                verified,
                verifies: 0,
                verified_pins: Vec::new(),
                signs: 0,
                sign_result,
                sign_error: None,
                verify_handler: |pin| {
                    if pin == b"123456" {
                        Ok(())
                    } else {
                        Err(TransportError::PivPinRejected {
                            tries_remaining: Some(2),
                        })
                    }
                },
            }
        }
    }

    impl PivSigner for MockSigner {
        fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
            self.verifies += 1;
            self.verified_pins.push(pin.to_vec());
            (self.verify_handler)(pin)?;
            self.verified = true;
            Ok(())
        }

        fn sign(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _prepared: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signs += 1;
            if let Some(err) = self.sign_error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::PivSecurityNotSatisfied);
            }
            Ok(self.sign_result.clone())
        }
    }

    #[test]
    fn never_policy_signs_without_prompting_or_verifying() {
        let mut signer = MockSigner::new(false, vec![1, 2, 3]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::CardAuthentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Never),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(res, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 1);

        let mut verified_signer = MockSigner::new(true, vec![1, 2, 3]);
        let res = sign_with_policy(
            &mut verified_signer,
            Slot::CardAuthentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Never),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(verified_signer.verifies, 0);
        assert_eq!(verified_signer.signs, 1);
    }

    #[test]
    fn always_policy_always_prompts_and_verifies_before_signing() {
        let mut signer = MockSigner::new(true, vec![4, 5, 6]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, Some(vec![4, 5, 6]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(
            provider.pinentry().descriptions(),
            vec![Some("Please unlock PIV slot 9c on card 1234".to_owned())]
        );
        assert_eq!(signer.verifies, 1);
        assert_eq!(signer.signs, 1);

        // Explicit prompt_desc still takes precedence over default description.
        sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            1234,
            &provider,
            Some("Custom prompt"),
            None,
        )
        .unwrap();
        assert_eq!(
            provider.pinentry().descriptions(),
            vec![
                Some("Please unlock PIV slot 9c on card 1234".to_owned()),
                Some("Custom prompt".to_owned()),
            ]
        );
    }

    #[test]
    fn always_policy_returns_none_when_prompt_cancelled() {
        let mut signer = MockSigner::new(false, vec![4, 5, 6]);
        let provider = DirectPinProvider::new(MockPinentry::new(None));

        let res = sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, None);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 0);
    }

    #[test]
    fn once_policy_skips_prompt_when_already_verified() {
        let mut signer = MockSigner::new(true, vec![7, 8, 9]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, Some(vec![7, 8, 9]));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 1);
    }

    #[test]
    fn once_policy_prompts_and_verifies_when_security_not_satisfied() {
        let mut signer = MockSigner::new(false, vec![10, 11, 12]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, Some(vec![10, 11, 12]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verifies, 1);
        assert_eq!(signer.signs, 2);
    }

    #[test]
    fn once_policy_returns_none_when_prompt_cancelled() {
        let mut signer = MockSigner::new(false, vec![10, 11, 12]);
        let provider = DirectPinProvider::new(MockPinentry::new(None));

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, None);
        assert_eq!(signer.verifies, 0);
        assert_eq!(signer.signs, 1);
    }

    #[test]
    fn missing_and_default_policy_fall_back_safely() {
        for policy in [None, Some(PinPolicy::Default)] {
            let mut signer = MockSigner::new(false, vec![42]);
            let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

            let res = sign_with_policy(
                &mut signer,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                policy,
                1234,
                &provider,
                None,
                None,
            )
            .unwrap();
            assert_eq!(res, Some(vec![42]));
            assert_eq!(provider.pinentry().prompts(), 1);
            assert_eq!(signer.verifies, 1);
            assert_eq!(signer.signs, 2);

            let mut signer_cached = MockSigner::new(true, vec![43]);
            let provider_cached = DirectPinProvider::new(MockPinentry::new(Some("123456")));
            let res_cached = sign_with_policy(
                &mut signer_cached,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                policy,
                1234,
                &provider_cached,
                None,
                None,
            )
            .unwrap();
            assert_eq!(res_cached, Some(vec![43]));
            assert_eq!(provider_cached.pinentry().prompts(), 0);
            assert_eq!(signer_cached.verifies, 0);
            assert_eq!(signer_cached.signs, 1);
        }
    }

    #[test]
    fn once_policy_propagates_non_security_sign_errors_without_prompting() {
        let mut signer = MockSigner::new(false, vec![]);
        signer.sign_error = Some(|| TransportError::PivBadPinLength);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let err = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap_err();

        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
    }

    #[tokio::test]
    async fn cache_miss_inserts_pin_and_second_sign_hits_cache_and_refreshes_ttl() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let mut signer1 = MockSigner::new(false, vec![1, 2, 3]);
        let res1 = sign_with_policy(
            &mut signer1,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res1, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer1.verifies, 1);
        assert_eq!(
            provider
                .cached_pin(Applet::Piv, 1234)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("123456")
        );
        let expires_before = provider.expires_at(Applet::Piv, 1234).unwrap();

        std::thread::sleep(Duration::from_millis(2));

        let mut signer2 = MockSigner::new(false, vec![4, 5, 6]);
        let res2 = sign_with_policy(
            &mut signer2,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res2, Some(vec![4, 5, 6]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer2.verifies, 1);
        assert_eq!(signer2.verified_pins, vec![b"123456".to_vec()]);
        let expires_after = provider.expires_at(Applet::Piv, 1234).unwrap();
        assert!(expires_after > expires_before);
    }

    #[tokio::test]
    async fn fresh_prompt_verify_failure_does_not_cache_wrong_pin() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("000000")),
            Duration::from_secs(60),
            None,
        );
        let mut signer = MockSigner::new(false, vec![1, 2, 3]);

        let err = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap_err();

        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verifies, 1);
        assert!(provider.cached_pin(Applet::Piv, 1234).is_none());
    }

    #[tokio::test]
    async fn wrong_cached_pin_evicts_reprompts_and_caches_new_pin() {
        let wrong_pin_handlers: [VerifyHandler; 2] = [
            |pin| {
                if pin == b"123456" {
                    Ok(())
                } else {
                    Err(TransportError::PivPinRejected {
                        tries_remaining: Some(2),
                    })
                }
            },
            |pin| {
                if pin == b"123456" {
                    Ok(())
                } else {
                    Err(TransportError::PivBadPinLength)
                }
            },
        ];

        for handler in wrong_pin_handlers {
            let (provider, _sweeper) = MemoryCachedPinProvider::new(
                MockPinentry::new(Some("123456")),
                Duration::from_secs(60),
                None,
            );
            provider.seed_pin(Applet::Piv, 1234, secret("stale1"));

            let mut signer = MockSigner::new(false, vec![9, 8, 7]);
            signer.verify_handler = handler;

            let res = sign_with_policy(
                &mut signer,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Once),
                1234,
                &provider,
                None,
                None,
            )
            .unwrap();

            assert_eq!(res, Some(vec![9, 8, 7]));
            assert_eq!(provider.pinentry().prompts(), 1);
            assert_eq!(signer.verifies, 2);
            assert_eq!(
                signer.verified_pins,
                vec![b"stale1".to_vec(), b"123456".to_vec()]
            );
            assert_eq!(
                provider
                    .cached_pin(Applet::Piv, 1234)
                    .as_ref()
                    .map(ExposeSecret::expose_secret),
                Some("123456")
            );
        }
    }

    #[tokio::test]
    async fn wrong_cached_pin_with_cancelled_reprompt_evicts_and_returns_none() {
        let (provider, _sweeper) =
            MemoryCachedPinProvider::new(MockPinentry::new(None), Duration::from_secs(60), None);
        provider.seed_pin(Applet::Piv, 1234, secret("stale1"));

        let mut signer = MockSigner::new(false, vec![9, 8, 7]);

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, None);
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verifies, 1);
        assert!(provider.cached_pin(Applet::Piv, 1234).is_none());
    }

    #[tokio::test]
    async fn non_wrong_pin_error_on_cache_hit_evicts_without_reprompting() {
        let fatal_handlers: [VerifyHandler; 3] = [
            |_| {
                Err(TransportError::PivPinRejected {
                    tries_remaining: Some(0),
                })
            },
            |_| {
                Err(TransportError::PivPinRejected {
                    tries_remaining: None,
                })
            },
            |_| Err(TransportError::NoPivApplet),
        ];

        for handler in fatal_handlers {
            let (provider, _sweeper) = MemoryCachedPinProvider::new(
                MockPinentry::new(Some("123456")),
                Duration::from_secs(60),
                None,
            );
            provider.seed_pin(Applet::Piv, 1234, secret("123456"));

            let mut signer = MockSigner::new(false, vec![9, 8, 7]);
            signer.verify_handler = handler;

            let err = sign_with_policy(
                &mut signer,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Once),
                1234,
                &provider,
                None,
                None,
            )
            .unwrap_err();

            assert!(matches!(err, crate::Error::Other(_)));
            assert_eq!(provider.pinentry().prompts(), 0);
            assert_eq!(signer.verifies, 1);
            assert!(provider.cached_pin(Applet::Piv, 1234).is_none());
        }
    }

    #[tokio::test]
    async fn always_policy_bypasses_cache_for_reads_and_writes() {
        // With an empty cache, Always prompts and does not insert the entered PIN.
        let (empty_provider, _empty_sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );
        let mut signer = MockSigner::new(false, vec![1, 2, 3]);

        let res = sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            1234,
            &empty_provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(empty_provider.pinentry().prompts(), 1);
        assert_eq!(signer.verifies, 1);
        assert!(empty_provider.cached_pin(Applet::Piv, 1234).is_none());

        // Even when a PIN is already cached, Always prompts and uses the prompted PIN.
        let (populated_provider, _populated_sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );
        populated_provider.seed_pin(Applet::Piv, 1234, secret("cached"));
        let mut signer2 = MockSigner::new(false, vec![4, 5, 6]);

        let res2 = sign_with_policy(
            &mut signer2,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            1234,
            &populated_provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res2, Some(vec![4, 5, 6]));
        assert_eq!(populated_provider.pinentry().prompts(), 1);
        assert_eq!(signer2.verified_pins, vec![b"123456".to_vec()]);
        assert_eq!(
            populated_provider
                .cached_pin(Applet::Piv, 1234)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("cached")
        );
    }

    #[test]
    fn external_cache_wrong_pin_retries_once_without_external_cache_and_with_error() {
        let provider = ExternalCachedPinProvider::new(MockPinentry::with_responses([
            Some("stale1"),
            Some("123456"),
        ]));
        let mut signer = MockSigner::new(false, vec![1, 2, 3]);

        let res = sign_with_policy(
            &mut signer,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(
            provider.pinentry().calls(),
            vec![(true, None), (false, Some("Incorrect PIN".to_owned()))]
        );
        assert_eq!(
            signer.verified_pins,
            vec![b"stale1".to_vec(), b"123456".to_vec()]
        );

        // If retry also fails with wrong PIN, it propagates the error without looping.
        let provider2 = ExternalCachedPinProvider::new(MockPinentry::with_responses([
            Some("stale1"),
            Some("wrong2"),
        ]));
        let mut signer2 = MockSigner::new(false, vec![1, 2, 3]);
        let err = sign_with_policy(
            &mut signer2,
            Slot::Authentication,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Once),
            1234,
            &provider2,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(
            provider2.pinentry().calls(),
            vec![(true, None), (false, Some("Incorrect PIN".to_owned()))]
        );
        assert_eq!(signer2.verifies, 2);
    }

    #[test]
    fn external_cache_always_policy_never_enables_external_cache_or_retries() {
        let provider = ExternalCachedPinProvider::new(MockPinentry::with_responses([
            Some("wrong1"),
            Some("123456"),
        ]));
        let mut signer = MockSigner::new(false, vec![1, 2, 3]);

        let err = sign_with_policy(
            &mut signer,
            Slot::Signature,
            KeyAlg::EccP256,
            b"msg",
            Some(PinPolicy::Always),
            1234,
            &provider,
            None,
            None,
        )
        .unwrap_err();

        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().calls(), vec![(false, None)]);
        assert_eq!(signer.verifies, 1);
    }

    struct MockSlotSession {
        signer: MockSigner,
        refreshes: usize,
        cert_reads: usize,
        refreshed_serial: u128,
        policy: Option<(PinPolicy, keyroost_piv::TouchPolicy)>,
    }

    impl MockSlotSession {
        fn new(verified: bool, sign_result: Vec<u8>) -> Self {
            Self {
                signer: MockSigner::new(verified, sign_result),
                refreshes: 0,
                cert_reads: 0,
                refreshed_serial: 42,
                policy: Some((PinPolicy::Once, keyroost_piv::TouchPolicy::Never)),
            }
        }
    }

    impl PivSigner for MockSlotSession {
        fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
            self.signer.verify_pin(pin)
        }

        fn sign(
            &mut self,
            slot: Slot,
            alg: KeyAlg,
            prepared: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signer.sign(slot, alg, prepared)
        }
    }

    impl PivSlotSession for MockSlotSession {
        fn refresh(&mut self) -> Result<u128, crate::Error> {
            self.refreshes += 1;
            Ok(self.refreshed_serial)
        }

        fn read_certificate(&mut self, _slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
            self.cert_reads += 1;
            Ok(None)
        }

        fn slot_policy(&mut self, _slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)> {
            self.policy
        }
    }

    #[test]
    fn sign_raw_signs_directly_when_serial_matches() {
        let mut session = MockSlotSession::new(true, vec![0xAA; 64]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = sign_raw_in_session(
            &mut session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            42,
            Some(42),
            b"challenge",
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(outcome, CardOperationOutcome::Completed(vec![0xAA; 64]));
        assert_eq!(session.refreshes, 0);
        assert_eq!(session.cert_reads, 0);
        assert_eq!(session.signer.signs, 1);
    }

    #[test]
    fn sign_raw_returns_not_found_on_serial_mismatch_without_signing() {
        let mut session = MockSlotSession::new(true, vec![0xAA; 64]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = sign_raw_in_session(
            &mut session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            99,
            Some(42),
            b"challenge",
            &provider,
            None,
            None,
        )
        .unwrap();

        assert_eq!(outcome, CardOperationOutcome::NotFound);
        assert_eq!(session.signer.signs, 0);
        assert_eq!(provider.pinentry().prompts(), 0);
    }

    #[test]
    fn sign_raw_returns_not_found_on_stale_apdu_and_user_cancelled_on_cancel() {
        let mut stale_session = MockSlotSession::new(true, vec![]);
        stale_session.signer.sign_error = Some(|| TransportError::Apdu {
            label: "GENERAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x88,
        });
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let outcome = sign_raw_in_session(
            &mut stale_session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            42,
            Some(42),
            b"challenge",
            &provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(outcome, CardOperationOutcome::NotFound);

        let mut cancel_session = MockSlotSession::new(false, vec![0xAA; 64]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let cancel_outcome = sign_raw_in_session(
            &mut cancel_session,
            Slot::Authentication,
            KeyAlg::Ed25519,
            42,
            Some(42),
            b"challenge",
            &cancel_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(cancel_outcome, CardOperationOutcome::UserCancelled);
        assert_eq!(cancel_provider.pinentry().prompts(), 1);
    }
}

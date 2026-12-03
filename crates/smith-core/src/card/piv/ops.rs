use keyroost_piv::{KeyAlg, PinPolicy, Slot};
use keyroost_transport::TransportError;
use zeroize::Zeroizing;

use crate::{
    card::{
        CardOperationOutcome, Serial,
        piv::{PivCertificateInfo, PivKeyInfo},
    },
    pinentry::{Applet, PinProvider, PinRequest, PinVerifyResult, PinentryEnv},
};

pub(super) trait PivSigner {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, slot: Slot, alg: KeyAlg, prepared: &[u8])
    -> Result<Vec<u8>, TransportError>;
    fn key_agree(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        peer_public_key: &[u8],
    ) -> Result<Vec<u8>, TransportError>;
}

pub(super) trait PivSlotSession: PivSigner {
    fn refresh(&mut self) -> Result<Serial, crate::Error>;
    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError>;
    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)>;
}

fn collect_slot_entries<T, S: PivSlotSession + ?Sized>(
    slots: &[Slot],
    session: &mut S,
    mut read_slot: impl FnMut(&mut S, Slot) -> Result<Option<T>, crate::Error>,
) -> Result<Vec<T>, crate::Error> {
    let mut entries = Vec::new();
    for &slot in slots {
        match read_slot(session, slot) {
            Ok(Some(entry)) => entries.push(entry),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read PIV slot {slot:?}: {err}");
            }
        }
    }
    Ok(entries)
}

pub(super) fn list_keys_in_session(
    slots: &[Slot],
    session: &mut (impl PivSlotSession + ?Sized),
    serial: Serial,
) -> Result<Vec<PivKeyInfo>, crate::Error> {
    collect_slot_entries(slots, session, |s, slot| read_slot_key(s, slot, serial))
}

pub(super) fn read_certificates_in_session(
    slots: &[Slot],
    session: &mut (impl PivSlotSession + ?Sized),
    serial: Serial,
) -> Result<Vec<PivCertificateInfo>, crate::Error> {
    collect_slot_entries(slots, session, |s, slot| {
        read_slot_certificate(s, slot, serial)
    })
}

pub(super) fn read_certificate_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    current_serial: Serial,
    expected_serial: Serial,
) -> Result<CardOperationOutcome<PivCertificateInfo>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    match read_slot_certificate(session, slot, current_serial)? {
        Some(cert) => Ok(CardOperationOutcome::Completed(cert)),
        None => Ok(CardOperationOutcome::NotFound),
    }
}

fn read_slot_certificate(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    serial: Serial,
) -> Result<Option<PivCertificateInfo>, crate::Error> {
    let Some(cert_der) = session.read_certificate(slot)? else {
        return Ok(None);
    };
    let (pin_policy, touch_policy) = match session.slot_policy(slot) {
        Some((pin, touch)) => (Some(pin), Some(touch)),
        None => (None, None),
    };
    Ok(Some(PivCertificateInfo {
        slot,
        serial,
        cert_der,
        pin_policy,
        touch_policy,
    }))
}

fn read_slot_key(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    serial: Serial,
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
fn run_slot_op_in_session<T, S: PivSlotSession + ?Sized>(
    session: &mut S,
    slot: Slot,
    current_serial: Serial,
    expected_serial: Serial,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
    op_name: &'static str,
    op: impl FnMut(&mut S) -> Result<T, TransportError>,
) -> Result<CardOperationOutcome<T>, crate::Error> {
    if current_serial != expected_serial {
        tracing::debug!(
            %expected_serial,
            %current_serial,
            "PIV card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    let pin_policy = session.slot_policy(slot).map(|(pin, _touch)| pin);
    tracing::debug!("slot {:?} PIN policy: {:?}", slot, pin_policy);

    match run_with_pin_policy(
        session,
        slot,
        pin_policy,
        current_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        op,
    ) {
        Ok(Some(value)) => Ok(CardOperationOutcome::Completed(value)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_piv_stale_apdu_error(&err) => {
            tracing::debug!(
                slot = ?slot,
                op = op_name,
                "PIV slot operation failed with stale APDU error: {err}"
            );
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

#[expect(clippy::too_many_arguments)]
pub(super) fn sign_raw_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: Serial,
    expected_serial: Serial,
    prepared: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    run_slot_op_in_session(
        session,
        slot,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        "sign",
        |s| s.sign(slot, key_alg, prepared),
    )
}

#[expect(clippy::too_many_arguments)]
pub(super) fn key_agree_in_session(
    session: &mut (impl PivSlotSession + ?Sized),
    slot: Slot,
    key_alg: KeyAlg,
    current_serial: Serial,
    expected_serial: Serial,
    peer_public_key: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, crate::Error> {
    run_slot_op_in_session(
        session,
        slot,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        "key_agree",
        |s| {
            s.key_agree(slot, key_alg, peer_public_key)
                .map(Zeroizing::new)
        },
    )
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
fn run_with_pin_policy<T, S: PivSigner + ?Sized>(
    signer: &mut S,
    slot: Slot,
    pin_policy: Option<PinPolicy>,
    serial: Serial,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
    mut op: impl FnMut(&mut S) -> Result<T, TransportError>,
) -> Result<Option<T>, crate::Error> {
    match pin_policy {
        Some(PinPolicy::Never) => Ok(Some(op(signer)?)),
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
            Ok(Some(op(signer)?))
        }
        Some(PinPolicy::Once | PinPolicy::Default) | None => match op(signer) {
            Ok(result) => Ok(Some(result)),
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
                Ok(Some(op(signer)?))
            }
            Err(err) => Err(err.into()),
        },
    }
}

#[cfg(test)]
#[expect(clippy::too_many_arguments)]
fn sign_with_policy(
    signer: &mut (impl PivSigner + ?Sized),
    slot: Slot,
    alg: KeyAlg,
    prepared: &[u8],
    pin_policy: Option<PinPolicy>,
    serial: Serial,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<Option<Vec<u8>>, crate::Error> {
    run_with_pin_policy(
        signer,
        slot,
        pin_policy,
        serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| s.sign(slot, alg, prepared),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        PivSigner, PivSlotSession, key_agree_in_session, read_certificate_in_session,
        read_certificates_in_session, sign_raw_in_session, sign_with_policy,
    };
    use crate::{
        card::{
            CardOperationOutcome, Serial,
            piv::PivCertificateInfo,
            test_support::{MockPinentry, secret, serial},
        },
        pin_cache::MemoryCachedPinProvider,
        pinentry::{
            Applet, DirectPinProvider, ExternalCachedPinProvider, PinPromptOptions, Pinentry,
        },
    };
    use keyroost_piv::{KeyAlg, PinPolicy, Slot, TouchPolicy};
    use keyroost_transport::TransportError;
    use secrecy::SecretBox;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;
    use std::time::Duration;
    use zeroize::Zeroizing;

    struct SequencePinentry {
        responses: Mutex<VecDeque<Option<&'static str>>>,
        prompts: Mutex<usize>,
    }

    impl SequencePinentry {
        fn new(responses: Vec<Option<&'static str>>) -> Self {
            Self {
                responses: Mutex::new(responses.into()),
                prompts: Mutex::new(0),
            }
        }

        fn prompts(&self) -> usize {
            *self.prompts.lock().unwrap()
        }
    }

    impl Pinentry for SequencePinentry {
        fn prompt_pin(
            &self,
            _applet: Applet,
            _serial: Serial,
            _options: PinPromptOptions<'_>,
        ) -> Result<Option<SecretBox<str>>, crate::Error> {
            *self.prompts.lock().unwrap() += 1;
            Ok(self
                .responses
                .lock()
                .unwrap()
                .pop_front()
                .flatten()
                .map(secret))
        }
    }

    type VerifyHandler = fn(&[u8]) -> Result<(), TransportError>;

    struct MockSigner {
        verified: bool,
        verifies: usize,
        verified_pins: Vec<Vec<u8>>,
        signs: usize,
        key_agrees: usize,
        sign_result: Vec<u8>,
        key_agree_result: Vec<u8>,
        sign_error: Option<fn() -> TransportError>,
        key_agree_error: Option<fn() -> TransportError>,
        verify_handler: VerifyHandler,
    }

    impl MockSigner {
        fn new(verified: bool, sign_result: Vec<u8>) -> Self {
            Self {
                verified,
                verifies: 0,
                verified_pins: Vec::new(),
                signs: 0,
                key_agrees: 0,
                sign_result,
                key_agree_result: vec![0xCC; 32],
                sign_error: None,
                key_agree_error: None,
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

        fn key_agree(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _peer_public_key: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.key_agrees += 1;
            if let Some(err) = self.key_agree_error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::PivSecurityNotSatisfied);
            }
            Ok(self.key_agree_result.clone())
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
            serial(1234),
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
            serial(1234),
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
            serial(1234),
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
            serial(1234),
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
            serial(1234),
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
            serial(1234),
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
            serial(1234),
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
            serial(1234),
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
                serial(1234),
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
                serial(1234),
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
            serial(1234),
            &provider,
            None,
            None,
        )
        .unwrap_err();

        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verifies, 0);
    }

    #[test]
    fn classify_piv_verify_maps_wrong_pin_to_rejected_and_other_errors_to_fatal() {
        assert!(matches!(
            super::classify_piv_verify(Ok(())),
            Ok(crate::pinentry::PinVerifyResult::Accepted)
        ));
        for err in [
            TransportError::PivPinRejected {
                tries_remaining: Some(2),
            },
            TransportError::PivBadPinLength,
        ] {
            assert!(matches!(
                super::classify_piv_verify(Err(err)),
                Ok(crate::pinentry::PinVerifyResult::Rejected(_))
            ));
        }
        for err in [
            TransportError::PivPinRejected {
                tries_remaining: Some(0),
            },
            TransportError::PivPinRejected {
                tries_remaining: None,
            },
            TransportError::Apdu {
                label: "VERIFY",
                sw1: 0x69,
                sw2: 0x83,
            },
        ] {
            assert!(super::classify_piv_verify(Err(err)).is_err());
        }
    }

    #[tokio::test]
    async fn always_policy_disallows_pin_cache_while_once_policy_allows_it() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let mut once1 = MockSigner::new(false, vec![1, 2, 3]);
        assert_eq!(
            sign_with_policy(
                &mut once1,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Once),
                serial(1234),
                &provider,
                None,
                None,
            )
            .unwrap(),
            Some(vec![1, 2, 3])
        );
        let mut once2 = MockSigner::new(false, vec![4, 5, 6]);
        assert_eq!(
            sign_with_policy(
                &mut once2,
                Slot::Authentication,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Once),
                serial(1234),
                &provider,
                None,
                None,
            )
            .unwrap(),
            Some(vec![4, 5, 6])
        );
        assert_eq!(provider.pinentry().prompts(), 1);

        // PinPolicy::Always must bypass both cache reads and writes.
        let mut always = MockSigner::new(true, vec![7, 8, 9]);
        assert_eq!(
            sign_with_policy(
                &mut always,
                Slot::Signature,
                KeyAlg::EccP256,
                b"msg",
                Some(PinPolicy::Always),
                serial(1234),
                &provider,
                None,
                None,
            )
            .unwrap(),
            Some(vec![7, 8, 9])
        );
        assert_eq!(provider.pinentry().prompts(), 2);
        assert_eq!(always.verifies, 1);
    }

    struct MockSlotSession {
        signer: MockSigner,
        refreshes: usize,
        cert_reads: usize,
        refreshed_serial: Serial,
        certs: HashMap<u8, Vec<u8>>,
        policy: Option<(PinPolicy, TouchPolicy)>,
        slot_policies: HashMap<u8, (PinPolicy, TouchPolicy)>,
    }

    impl MockSlotSession {
        fn new(verified: bool, sign_result: Vec<u8>) -> Self {
            Self {
                signer: MockSigner::new(verified, sign_result),
                refreshes: 0,
                cert_reads: 0,
                refreshed_serial: serial(42),
                certs: HashMap::new(),
                policy: Some((PinPolicy::Once, TouchPolicy::Never)),
                slot_policies: HashMap::new(),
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

        fn key_agree(
            &mut self,
            slot: Slot,
            alg: KeyAlg,
            peer_public_key: &[u8],
        ) -> Result<Vec<u8>, TransportError> {
            self.signer.key_agree(slot, alg, peer_public_key)
        }
    }

    impl PivSlotSession for MockSlotSession {
        fn refresh(&mut self) -> Result<Serial, crate::Error> {
            self.refreshes += 1;
            Ok(self.refreshed_serial)
        }

        fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
            self.cert_reads += 1;
            Ok(self.certs.get(&slot.key_ref()).cloned())
        }

        fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, TouchPolicy)> {
            self.slot_policies
                .get(&slot.key_ref())
                .copied()
                .or(self.policy)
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
            serial(42),
            serial(42),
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
            serial(99),
            serial(42),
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
            serial(42),
            serial(42),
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
            serial(42),
            serial(42),
            b"challenge",
            &cancel_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(cancel_outcome, CardOperationOutcome::UserCancelled);
        assert_eq!(cancel_provider.pinentry().prompts(), 1);
    }

    #[tokio::test]
    async fn key_agree_enforces_never_once_and_always_pin_policies() {
        let peer_point = [0x04u8; 65];
        let expected_secret = Zeroizing::new(vec![0xCC; 32]);

        // PinPolicy::Never: calls key_agree directly without prompting or verifying.
        let mut never_session = MockSlotSession::new(true, vec![]);
        never_session.policy = Some((PinPolicy::Never, TouchPolicy::Never));
        let never_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = key_agree_in_session(
            &mut never_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &never_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            res,
            CardOperationOutcome::Completed(expected_secret.clone())
        );
        assert_eq!(never_provider.pinentry().prompts(), 0);
        assert_eq!(never_session.signer.verifies, 0);
        assert_eq!(never_session.signer.key_agrees, 1);

        // PinPolicy::Once: prompts and verifies on PivSecurityNotSatisfied, then retries.
        let mut once_session = MockSlotSession::new(false, vec![]);
        once_session.policy = Some((PinPolicy::Once, TouchPolicy::Never));
        let once_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = key_agree_in_session(
            &mut once_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &once_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            res,
            CardOperationOutcome::Completed(expected_secret.clone())
        );
        assert_eq!(once_provider.pinentry().prompts(), 1);
        assert_eq!(once_session.signer.verifies, 1);
        assert_eq!(once_session.signer.key_agrees, 2);

        // PinPolicy::Always: always prompts with allow_cache=false even if already verified.
        let (cached_provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );
        let mut prime_session = MockSlotSession::new(false, vec![]);
        prime_session.policy = Some((PinPolicy::Once, TouchPolicy::Never));
        let _ = key_agree_in_session(
            &mut prime_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &cached_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(cached_provider.pinentry().prompts(), 1);

        let mut always_session = MockSlotSession::new(true, vec![]);
        always_session.policy = Some((PinPolicy::Always, TouchPolicy::Cached));
        let res = key_agree_in_session(
            &mut always_session,
            Slot::Retired(1),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &cached_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::Completed(expected_secret));
        assert_eq!(cached_provider.pinentry().prompts(), 2);
        assert_eq!(always_session.signer.verifies, 1);
        assert_eq!(always_session.signer.key_agrees, 1);
    }

    #[test]
    fn key_agree_handles_wrong_pin_retry_cancel_stale_apdu_and_serial_mismatch() {
        let peer_point = [0x04u8; 65];

        // Wrong PIN first (from external cache), then correct PIN on retry.
        let mut retry_session = MockSlotSession::new(false, vec![]);
        let retry_provider = ExternalCachedPinProvider::new(SequencePinentry::new(vec![
            Some("000000"),
            Some("123456"),
        ]));
        let res = key_agree_in_session(
            &mut retry_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &retry_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(
            res,
            CardOperationOutcome::Completed(Zeroizing::new(vec![0xCC; 32]))
        );
        assert_eq!(retry_provider.pinentry().prompts(), 2);
        assert_eq!(retry_session.signer.verifies, 2);
        assert_eq!(retry_session.signer.key_agrees, 2);

        // Wrong PIN with DirectPinProvider propagates PivPinRejected.
        let mut wrong_session = MockSlotSession::new(false, vec![]);
        let wrong_provider = DirectPinProvider::new(MockPinentry::new(Some("000000")));
        let wrong_err = key_agree_in_session(
            &mut wrong_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &wrong_provider,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(wrong_err, crate::Error::Other(_)));

        // User cancellation.
        let mut cancel_session = MockSlotSession::new(false, vec![]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let res = key_agree_in_session(
            &mut cancel_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(42),
            serial(42),
            &peer_point,
            &cancel_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::UserCancelled);
    }

    #[test]
    fn key_agree_handles_stale_apdu_and_serial_mismatch() {
        let peer_point = [0x04u8; 65];

        // Stale APDU errors map to NotFound.
        for (sw1, sw2) in [(0x6A, 0x80), (0x6A, 0x88), (0x69, 0x85)] {
            let mut stale_session = MockSlotSession::new(true, vec![]);
            stale_session.signer.key_agree_error = match (sw1, sw2) {
                (0x6A, 0x80) => Some(|| TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x6A,
                    sw2: 0x80,
                }),
                (0x6A, 0x88) => Some(|| TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x6A,
                    sw2: 0x88,
                }),
                _ => Some(|| TransportError::Apdu {
                    label: "GENERAL AUTHENTICATE",
                    sw1: 0x69,
                    sw2: 0x85,
                }),
            };
            let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
            let res = key_agree_in_session(
                &mut stale_session,
                Slot::Retired(2),
                KeyAlg::EccP256,
                serial(42),
                serial(42),
                &peer_point,
                &provider,
                None,
                None,
            )
            .unwrap();
            assert_eq!(res, CardOperationOutcome::NotFound);
        }

        // Serial mismatch returns NotFound without touching key_agree or pinentry.
        let mut mismatch_session = MockSlotSession::new(true, vec![]);
        let mismatch_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res = key_agree_in_session(
            &mut mismatch_session,
            Slot::Retired(2),
            KeyAlg::EccP256,
            serial(99),
            serial(42),
            &peer_point,
            &mismatch_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res, CardOperationOutcome::NotFound);
        assert_eq!(mismatch_session.signer.key_agrees, 0);
        assert_eq!(mismatch_provider.pinentry().prompts(), 0);
    }

    #[test]
    fn read_certificates_skips_empty_slots_and_returns_der_and_policies() {
        let mut session = MockSlotSession::new(true, vec![]);
        session
            .certs
            .insert(Slot::Retired(1).key_ref(), vec![0x30, 0x82, 0x01]);
        session
            .certs
            .insert(Slot::Retired(3).key_ref(), vec![0x30, 0x82, 0x02]);
        session.slot_policies.insert(
            Slot::Retired(1).key_ref(),
            (PinPolicy::Once, TouchPolicy::Never),
        );
        session.slot_policies.insert(
            Slot::Retired(3).key_ref(),
            (PinPolicy::Always, TouchPolicy::Always),
        );

        let certs = read_certificates_in_session(
            &[Slot::Retired(1), Slot::Retired(2), Slot::Retired(3)],
            &mut session,
            serial(42),
        )
        .unwrap();

        assert_eq!(
            certs,
            vec![
                PivCertificateInfo {
                    slot: Slot::Retired(1),
                    serial: serial(42),
                    cert_der: vec![0x30, 0x82, 0x01],
                    pin_policy: Some(PinPolicy::Once),
                    touch_policy: Some(TouchPolicy::Never),
                },
                PivCertificateInfo {
                    slot: Slot::Retired(3),
                    serial: serial(42),
                    cert_der: vec![0x30, 0x82, 0x02],
                    pin_policy: Some(PinPolicy::Always),
                    touch_policy: Some(TouchPolicy::Always),
                },
            ]
        );

        assert_eq!(
            read_certificate_in_session(&mut session, Slot::Retired(2), serial(42), serial(42))
                .unwrap(),
            CardOperationOutcome::NotFound
        );
        assert_eq!(
            read_certificate_in_session(&mut session, Slot::Retired(1), serial(99), serial(42))
                .unwrap(),
            CardOperationOutcome::NotFound
        );
        assert_eq!(
            read_certificate_in_session(&mut session, Slot::Retired(1), serial(42), serial(42))
                .unwrap(),
            CardOperationOutcome::Completed(PivCertificateInfo {
                slot: Slot::Retired(1),
                serial: serial(42),
                cert_der: vec![0x30, 0x82, 0x01],
                pin_policy: Some(PinPolicy::Once),
                touch_policy: Some(TouchPolicy::Never),
            })
        );
    }
}

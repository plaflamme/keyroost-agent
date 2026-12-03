use super::{
    CardOperationOutcome, PivCard, default_slots,
    ops::{PivSigner, PivSlotSession, sign_raw_in_session, sign_with_policy},
    parse_slot,
    session::{parse_yubikey_serial_str, resolve_piv_serial},
};
use crate::{
    ConnectionMode,
    pin_cache::MemoryCachedPinProvider,
    pinentry::{
        Applet, DirectPinProvider, ExternalCachedPinProvider, PinPromptOptions, Pinentry,
        SystemPinentry,
    },
};
use keyroost_piv::{KeyAlg, PinPolicy, Slot, fingerprint::AppletFingerprint};
use keyroost_transport::{PivStatus, TransportError};
use ssh_agent_lib::secrecy::{ExposeSecret, SecretBox};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};

#[test]
fn parse_slot_accepts_hex_and_named_identifiers() {
    assert_eq!(parse_slot("9a"), Ok(Slot::Authentication));
    assert_eq!(parse_slot("9A"), Ok(Slot::Authentication));
    assert_eq!(parse_slot("0x9a"), Ok(Slot::Authentication));
    assert_eq!(parse_slot(" 0X9C "), Ok(Slot::Signature));
    assert_eq!(parse_slot("9d"), Ok(Slot::KeyManagement));
    assert_eq!(parse_slot("9e"), Ok(Slot::CardAuthentication));
    assert_eq!(parse_slot("82"), Ok(Slot::Retired(1)));
    assert_eq!(parse_slot("0x82"), Ok(Slot::Retired(1)));
    assert_eq!(parse_slot("95"), Ok(Slot::Retired(20)));
    assert_eq!(parse_slot("0x95"), Ok(Slot::Retired(20)));

    assert_eq!(parse_slot("authentication"), Ok(Slot::Authentication));
    assert_eq!(parse_slot("auth"), Ok(Slot::Authentication));
    assert_eq!(parse_slot("signature"), Ok(Slot::Signature));
    assert_eq!(parse_slot("sig"), Ok(Slot::Signature));
    assert_eq!(parse_slot("key-management"), Ok(Slot::KeyManagement));
    assert_eq!(parse_slot("keymgmt"), Ok(Slot::KeyManagement));
    assert_eq!(parse_slot("km"), Ok(Slot::KeyManagement));
    assert_eq!(
        parse_slot("card-authentication"),
        Ok(Slot::CardAuthentication)
    );
    assert_eq!(parse_slot("card-auth"), Ok(Slot::CardAuthentication));

    assert_eq!(parse_slot("retired1"), Ok(Slot::Retired(1)));
    assert_eq!(parse_slot("retired-5"), Ok(Slot::Retired(5)));
    assert_eq!(parse_slot("retired_10"), Ok(Slot::Retired(10)));
    assert_eq!(parse_slot("retired20"), Ok(Slot::Retired(20)));
    assert_eq!(parse_slot("r1"), Ok(Slot::Retired(1)));
    assert_eq!(parse_slot("R20"), Ok(Slot::Retired(20)));
}

#[test]
fn parse_slot_rejects_invalid_identifiers() {
    for invalid in [
        "",
        "   ",
        "9b",
        "81",
        "96",
        "0x9f",
        "9a9c",
        "retired",
        "retired0",
        "retired21",
        "retired-0",
        "retired-21",
        "r0",
        "r21",
        "bogus",
    ] {
        assert!(
            parse_slot(invalid).is_err(),
            "expected '{invalid}' to fail parsing"
        );
    }
}

#[test]
fn piv_card_new_defaults_and_deduplicates_explicit_slots() {
    let default_card = PivCard::new(
        super::CardFilter::new(Some("reader".to_owned()), None),
        None,
        Arc::new(DirectPinProvider::new(SystemPinentry::default())),
        ConnectionMode::Ephemeral,
    );
    assert_eq!(default_card.executor.driver().config.slots, default_slots());
    assert!(
        !default_card
            .executor
            .driver()
            .config
            .slots
            .contains(&Slot::KeyManagement)
    );
    assert_eq!(default_card.executor.driver().config.slots.len(), 23);

    let custom_card = PivCard::new(
        super::CardFilter::new(Some("reader".to_owned()), None),
        Some(vec![
            Slot::Signature,
            Slot::KeyManagement,
            Slot::Signature,
            Slot::Authentication,
            Slot::KeyManagement,
        ]),
        Arc::new(DirectPinProvider::new(SystemPinentry::default())),
        ConnectionMode::Ephemeral,
    );
    assert_eq!(
        custom_card.executor.driver().config.slots,
        vec![Slot::Signature, Slot::KeyManagement, Slot::Authentication]
    );
}

fn secret(pin: &str) -> SecretBox<str> {
    SecretBox::from(Box::<str>::from(pin))
}

struct MockPinentry {
    default_pin: Option<&'static str>,
    responses: Mutex<VecDeque<Option<&'static str>>>,
    calls: Mutex<Vec<(bool, Option<String>)>>,
    descriptions: Mutex<Vec<Option<String>>>,
}

impl MockPinentry {
    fn new(pin: Option<&'static str>) -> Self {
        Self {
            default_pin: pin,
            responses: Mutex::new(VecDeque::new()),
            calls: Mutex::new(Vec::new()),
            descriptions: Mutex::new(Vec::new()),
        }
    }

    fn with_responses(responses: impl IntoIterator<Item = Option<&'static str>>) -> Self {
        Self {
            default_pin: None,
            responses: Mutex::new(responses.into_iter().collect()),
            calls: Mutex::new(Vec::new()),
            descriptions: Mutex::new(Vec::new()),
        }
    }

    fn prompts(&self) -> usize {
        self.calls.lock().unwrap().len()
    }

    fn calls(&self) -> Vec<(bool, Option<String>)> {
        self.calls.lock().unwrap().clone()
    }

    fn descriptions(&self) -> Vec<Option<String>> {
        self.descriptions.lock().unwrap().clone()
    }
}

impl Pinentry for MockPinentry {
    fn prompt_pin(
        &self,
        _applet: Applet,
        _serial: u128,
        options: PinPromptOptions<'_>,
    ) -> Result<Option<SecretBox<str>>, crate::Error> {
        self.calls.lock().unwrap().push((
            options.allow_external_cache,
            options.error.map(ToOwned::to_owned),
        ));
        self.descriptions
            .lock()
            .unwrap()
            .push(options.description.map(ToOwned::to_owned));
        let pin = self
            .responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(self.default_pin);
        Ok(pin.map(|value| SecretBox::new(value.to_owned().into_boxed_str())))
    }
}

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

#[test]
fn parse_yubikey_serial_str_parses_non_zero_and_rejects_invalid() {
    assert_eq!(parse_yubikey_serial_str("12345678"), Some(12_345_678));
    assert_eq!(parse_yubikey_serial_str(" 42 \n"), Some(42));
    assert_eq!(parse_yubikey_serial_str("0"), None);
    assert_eq!(parse_yubikey_serial_str(""), None);
    assert_eq!(parse_yubikey_serial_str("not-a-number"), None);
}

#[test]
fn resolve_piv_serial_prefers_status_serial_over_otp_fallback() {
    let mut status = PivStatus::default();
    status.applet_fingerprint = AppletFingerprint::YubiKey;
    status.serial = Some(0xDEAD_BEEF);

    assert_eq!(
        resolve_piv_serial(&status, Some(99_999)).unwrap(),
        0xDEAD_BEEF
    );
}

#[test]
fn resolve_piv_serial_uses_otp_fallback_for_yubikey() {
    let mut status = PivStatus::default();
    status.applet_fingerprint = AppletFingerprint::YubiKey;

    assert_eq!(
        resolve_piv_serial(&status, Some(16_909_060)).unwrap(),
        16_909_060
    );
}

#[test]
fn resolve_piv_serial_uses_otp_fallback_for_generic_yubikey4() {
    let mut status = PivStatus::default();
    status.applet_fingerprint = AppletFingerprint::Generic;
    status.version = Some(vec![4, 3, 7]);

    assert_eq!(
        resolve_piv_serial(&status, Some(16_909_060)).unwrap(),
        16_909_060
    );
}

#[test]
fn resolve_piv_serial_rejects_otp_fallback_for_non_yubikey() {
    let mut status = PivStatus::default();
    status.applet_fingerprint = AppletFingerprint::Token2;
    let err = resolve_piv_serial(&status, Some(16_909_060)).unwrap_err();
    assert!(
        err.to_string().contains("did not report a serial number"),
        "unexpected error: {err}"
    );
}

#[test]
fn resolve_piv_serial_errors_when_no_serial_even_with_chuid() {
    let mut status = PivStatus::default();
    status.applet_fingerprint = AppletFingerprint::YubiKey;
    status.chuid = Some(keyroost_piv::Chuid {
        fasc_n: vec![0x99; 25],
        guid: vec![0x11; 16],
        expiration: Vec::new(),
        signature: Vec::new(),
        lrc: Vec::new(),
    });

    let err = super::resolve_piv_serial(&status, None).unwrap_err();
    assert!(
        err.to_string().contains("did not report a serial number"),
        "unexpected error: {err}"
    );
}

fn test_ed25519_cert(pubkey_byte: u8) -> Vec<u8> {
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend_from_slice(&[pubkey_byte; 32]);
    let subject = keyroost_piv::x509::SubjectName::parse("CN=Test").unwrap();
    let tbs = keyroost_piv::x509::tbs_certificate(
        &[0x01],
        KeyAlg::Ed25519,
        &subject,
        1_700_000_000,
        1_800_000_000,
        &spki,
        None,
    )
    .unwrap();
    keyroost_piv::x509::assemble(&tbs, KeyAlg::Ed25519, &[0x42; 64]).unwrap()
}

#[derive(Clone)]
struct MockPivReaderEntry {
    serial: u128,
    cert_9a: Option<Vec<u8>>,
    signature: Vec<u8>,
    pin_policy: PinPolicy,
    expected_pin: Option<&'static str>,
    no_piv_applet: bool,
}

struct MockPivOpenerState {
    readers: Vec<(String, MockPivReaderEntry)>,
    open_counts: std::collections::HashMap<String, usize>,
    sign_calls: Vec<(String, u128)>,
    verify_calls: Vec<(String, u128)>,
}

struct MockPivOpener {
    state: Arc<Mutex<MockPivOpenerState>>,
}

impl MockPivOpener {
    fn new(readers: Vec<(String, MockPivReaderEntry)>) -> Self {
        Self {
            state: Arc::new(Mutex::new(MockPivOpenerState {
                readers,
                open_counts: std::collections::HashMap::new(),
                sign_calls: Vec::new(),
                verify_calls: Vec::new(),
            })),
        }
    }

    fn set_readers(&self, readers: Vec<(String, MockPivReaderEntry)>) {
        self.state.lock().unwrap().readers = readers;
    }

    fn open_count(&self, reader: &str) -> usize {
        *self
            .state
            .lock()
            .unwrap()
            .open_counts
            .get(reader)
            .unwrap_or(&0)
    }

    fn sign_calls(&self) -> Vec<(String, u128)> {
        self.state.lock().unwrap().sign_calls.clone()
    }

    fn verify_calls(&self) -> Vec<(String, u128)> {
        self.state.lock().unwrap().verify_calls.clone()
    }
}

struct MockOpenPivSession {
    reader: String,
    entry: MockPivReaderEntry,
    verified: bool,
    state: Arc<Mutex<MockPivOpenerState>>,
}

impl PivSigner for MockOpenPivSession {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
        self.state
            .lock()
            .unwrap()
            .verify_calls
            .push((self.reader.clone(), self.entry.serial));
        if let Some(expected) = self.entry.expected_pin
            && pin != expected.as_bytes()
        {
            return Err(TransportError::PivPinRejected {
                tries_remaining: Some(2),
            });
        }
        self.verified = true;
        Ok(())
    }

    fn sign(
        &mut self,
        _slot: Slot,
        _alg: KeyAlg,
        _prepared: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        if self.entry.pin_policy == PinPolicy::Once && !self.verified {
            return Err(TransportError::PivSecurityNotSatisfied);
        }
        self.state
            .lock()
            .unwrap()
            .sign_calls
            .push((self.reader.clone(), self.entry.serial));
        Ok(self.entry.signature.clone())
    }
}

impl PivSlotSession for MockOpenPivSession {
    fn refresh(&mut self) -> Result<u128, crate::Error> {
        Ok(self.entry.serial)
    }

    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
        if slot == Slot::Authentication {
            Ok(self.entry.cert_9a.clone())
        } else {
            Ok(None)
        }
    }

    fn slot_policy(&mut self, _slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)> {
        Some((self.entry.pin_policy, keyroost_piv::TouchPolicy::Never))
    }
}

impl super::PivSessionOpener for MockPivOpener {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .readers
            .iter()
            .map(|(name, _)| name.clone())
            .collect())
    }

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(
            &mut dyn PivSlotSession,
            u128,
        ) -> Result<super::TransactionExit, crate::Error>,
    ) -> Result<super::TransactionExit, crate::Error> {
        let entry = {
            let mut st = self.state.lock().unwrap();
            *st.open_counts.entry(reader.to_owned()).or_insert(0) += 1;
            st.readers
                .iter()
                .find(|(name, _)| name == reader)
                .map(|(_, entry)| entry.clone())
        };
        let Some(entry) = entry else {
            return Err(crate::Error::MockTransport);
        };
        if entry.no_piv_applet {
            return Err(TransportError::NoPivApplet.into());
        }
        let serial = entry.serial;
        let mut session = MockOpenPivSession {
            reader: reader.to_owned(),
            entry,
            verified: false,
            state: Arc::clone(&self.state),
        };
        f(&mut session, serial)
    }
}

fn mock_piv_entry(serial: u128, pubkey_byte: u8, sig_byte: u8) -> MockPivReaderEntry {
    MockPivReaderEntry {
        serial,
        cert_9a: Some(test_ed25519_cert(pubkey_byte)),
        signature: vec![sig_byte; 64],
        pin_policy: PinPolicy::Once,
        expected_pin: Some("123456"),
        no_piv_applet: false,
    }
}

#[tokio::test]
async fn multi_card_list_keys_aggregates_across_matching_readers_and_skips_non_piv() {
    let opener = Arc::new(MockPivOpener::new(vec![
        (
            "Yubico YubiKey CCID 00 00".to_owned(),
            mock_piv_entry(1001, 0x11, 0xAA),
        ),
        (
            "Other Reader 01 00".to_owned(),
            mock_piv_entry(9999, 0x99, 0xFF),
        ),
        (
            "Yubico YubiKey FIDO Only 02 00".to_owned(),
            MockPivReaderEntry {
                no_piv_applet: true,
                ..mock_piv_entry(3003, 0x33, 0xCC)
            },
        ),
        (
            "Yubico YubiKey CCID 03 00".to_owned(),
            mock_piv_entry(2002, 0x22, 0xBB),
        ),
    ]));

    let card = PivCard::with_opener(
        super::CardFilter::new(Some("yubikey".to_owned()), None),
        Some(vec![Slot::Authentication]),
        Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
        ConnectionMode::Ephemeral,
        Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
    );

    let keys = card.list_keys().await.unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0].serial, 1001);
    assert_eq!(keys[1].serial, 2002);
    assert_eq!(opener.open_count("Other Reader 01 00"), 0);
}

#[tokio::test]
async fn multi_card_sign_routes_by_expected_serial_and_recovers_from_reader_drift() {
    let entry_a = mock_piv_entry(1001, 0x11, 0xAA);
    let entry_b = mock_piv_entry(2002, 0x22, 0xBB);
    let opener = Arc::new(MockPivOpener::new(vec![
        ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
        ("Yubico YubiKey CCID 01 00".to_owned(), entry_b.clone()),
    ]));

    let card = PivCard::with_opener(
        super::CardFilter::default(),
        Some(vec![Slot::Authentication]),
        Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
        ConnectionMode::Ephemeral,
        Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
    );

    // Initial scan caches 1001 -> 00 00 and 2002 -> 01 00.
    let keys = card.list_keys().await.unwrap();
    assert_eq!(keys.len(), 2);

    // Sign targeting 2002 goes directly to 01 00.
    let outcome = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            Some(2002),
            b"msg1",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome, CardOperationOutcome::Completed(vec![0xBB; 64]));
    assert_eq!(
        opener.sign_calls(),
        vec![("Yubico YubiKey CCID 01 00".to_owned(), 2002)]
    );

    // Simulate reader index drift: card 2002 moves from 01 00 to 02 00.
    opener.set_readers(vec![
        ("Yubico YubiKey CCID 00 00".to_owned(), entry_a),
        ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
    ]);

    let outcome = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            Some(2002),
            b"msg2",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome, CardOperationOutcome::Completed(vec![0xBB; 64]));
    assert_eq!(
        opener.sign_calls().last().unwrap(),
        &("Yubico YubiKey CCID 02 00".to_owned(), 2002)
    );
    assert_eq!(
        card.executor.serial_map().get(2002).as_deref(),
        Some("Yubico YubiKey CCID 02 00")
    );
}

#[tokio::test]
async fn multi_card_unplugged_expected_serial_returns_not_found_without_pin_prompt_or_leak() {
    let entry_a = mock_piv_entry(1001, 0x11, 0xAA);
    let entry_b = mock_piv_entry(2002, 0x22, 0xBB);
    let opener = Arc::new(MockPivOpener::new(vec![
        ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
        ("Yubico YubiKey CCID 01 00".to_owned(), entry_b),
    ]));

    let (pin_provider, _sweeper) = MemoryCachedPinProvider::new(
        MockPinentry::new(Some("123456")),
        Duration::from_secs(60),
        None,
    );
    let pin_provider = Arc::new(pin_provider);
    // Seed Card B's PIN in cache so we can verify it is never tried against Card A.
    pin_provider.seed_pin(Applet::Piv, 2002, secret("222222"));

    let card = PivCard::with_opener(
        super::CardFilter::default(),
        Some(vec![Slot::Authentication]),
        Arc::clone(&pin_provider) as Arc<dyn crate::pinentry::PinProvider>,
        ConnectionMode::Ephemeral,
        Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
    );

    let _ = card.list_keys().await.unwrap();

    // Card B is unplugged; Card A is now in reader 01 00 (slot swap).
    opener.set_readers(vec![("Yubico YubiKey CCID 01 00".to_owned(), entry_a)]);

    let outcome = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            Some(2002),
            b"msg",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(outcome, CardOperationOutcome::NotFound);
    assert_eq!(opener.verify_calls(), Vec::<(String, u128)>::new());
    assert_eq!(opener.sign_calls(), Vec::<(String, u128)>::new());
    assert_eq!(pin_provider.pinentry().prompts(), 0);
}

#[tokio::test]
async fn persistent_multi_card_reuses_per_reader_sessions_and_disconnect_clears_all() {
    let opener = Arc::new(MockPivOpener::new(vec![
        (
            "Yubico YubiKey CCID 00 00".to_owned(),
            mock_piv_entry(1001, 0x11, 0xAA),
        ),
        (
            "Yubico YubiKey CCID 01 00".to_owned(),
            mock_piv_entry(2002, 0x22, 0xBB),
        ),
    ]));

    let card = PivCard::with_opener(
        super::CardFilter::default(),
        Some(vec![Slot::Authentication]),
        Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
        ConnectionMode::Persistent,
        Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
    );

    // First list_keys opens one persistent transaction per reader.
    let keys = card.list_keys().await.unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 1);
    assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 1);

    // Signing on both cards reuses their already-open persistent sessions without reopening.
    let sig_a = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            Some(1001),
            b"msg-a",
            None,
            None,
        )
        .await
        .unwrap();
    let sig_b = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            Some(2002),
            b"msg-b",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(sig_a, CardOperationOutcome::Completed(vec![0xAA; 64]));
    assert_eq!(sig_b, CardOperationOutcome::Completed(vec![0xBB; 64]));
    assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 1);
    assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 1);

    // Disconnect tears down both persistent sessions and clears the serial map.
    card.disconnect().await;
    assert_eq!(card.executor.serial_map().get(1001), None);
    assert_eq!(card.executor.serial_map().get(2002), None);

    // Next list_keys opens fresh persistent transactions on both readers.
    let _ = card.list_keys().await.unwrap();
    assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 2);
    assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 2);
}

#[tokio::test]
async fn pinned_serial_filters_keys_rejects_other_cards_and_follows_drift() {
    let entry_a = mock_piv_entry(1001, 0x11, 0xAA);
    let entry_b = mock_piv_entry(2002, 0x22, 0xBB);
    let opener = Arc::new(MockPivOpener::new(vec![
        ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
        ("Yubico YubiKey CCID 01 00".to_owned(), entry_b.clone()),
    ]));

    let pin_provider = Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456"))));
    let card = PivCard::with_opener(
        super::CardFilter::new(None, Some(2002)),
        Some(vec![Slot::Authentication]),
        Arc::clone(&pin_provider) as Arc<dyn crate::pinentry::PinProvider>,
        ConnectionMode::Ephemeral,
        Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
    );

    // Only keys from pinned serial 2002 are exposed.
    let keys = card.list_keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].serial, 2002);

    // Explicitly targeting non-pinned serial 1001 returns NotFound without touching pinentry.
    let mismatch = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            Some(1001),
            b"msg",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(mismatch, CardOperationOutcome::NotFound);
    assert_eq!(pin_provider.pinentry().prompts(), 0);
    assert_eq!(opener.verify_calls(), Vec::<(String, u128)>::new());

    // Moving pinned card 2002 to reader 02 00 still works (even with expected_serial = None).
    opener.set_readers(vec![
        ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
        ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
    ]);
    let signed = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            None,
            b"msg",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(signed, CardOperationOutcome::Completed(vec![0xBB; 64]));
    assert_eq!(
        opener.sign_calls(),
        vec![("Yubico YubiKey CCID 02 00".to_owned(), 2002)]
    );

    // Unplugging pinned card 2002 leaves only 1001: list_keys is empty and sign_raw(None)
    // returns NotFound without prompting or verifying PIN on 1001.
    opener.set_readers(vec![("Yubico YubiKey CCID 00 00".to_owned(), entry_a)]);
    let prompts_before = pin_provider.pinentry().prompts();
    let verifies_before = opener.verify_calls().len();
    assert!(card.list_keys().await.unwrap().is_empty());
    let missing = card
        .sign_raw(
            Slot::Authentication,
            KeyAlg::Ed25519,
            None,
            b"msg2",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(missing, CardOperationOutcome::NotFound);
    assert_eq!(pin_provider.pinentry().prompts(), prompts_before);
    assert_eq!(opener.verify_calls().len(), verifies_before);
}

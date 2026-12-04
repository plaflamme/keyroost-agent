mod ops;
mod session;
mod slots;

use std::sync::{Arc, mpsc};

pub use keyroost_piv::{
    KeyAlg as PivKeyAlg, PinPolicy as PivPinPolicy, PublicKey as PivPublicKey, Slot as PivSlot,
    TouchPolicy as PivTouchPolicy,
};
use keyroost_piv::{KeyAlg, PinPolicy, PublicKey, Slot, TouchPolicy};
use keyroost_transport::{PivSession, TransportError};
use zeroize::Zeroizing;

use crate::{
    ConnectionMode,
    card::{
        CardFilter, CardOperationOutcome, Serial,
        discovery::{ReaderDiscovery, SystemReaderDiscovery},
        executor::{CardDriver, CardExecutor},
        worker::{
            TransactionExit, WorkerMessage, WorkerReply, WorkerRequest, reply_and_check_fatal,
            serve_in_transaction,
        },
    },
    pinentry::{PinProvider, PinentryEnv},
};

use ops::{
    PivSlotSession, key_agree_in_session, list_keys_in_session, read_certificate_in_session,
    read_certificates_in_session, sign_raw_in_session,
};
use session::{
    BoundPivSession, PivSessionOpener, SystemPivOpener, probe_yubikey_otp_serial,
    resolve_piv_serial,
};
pub use slots::parse_slot;
use slots::{dedup_slots, default_slots};

#[derive(Clone, Debug)]
pub struct PivKeyInfo {
    pub slot: Slot,
    pub key_alg: KeyAlg,
    pub public_key: PublicKey,
    pub serial: Serial,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PivCertificateInfo {
    pub slot: Slot,
    pub serial: Serial,
    pub cert_der: Vec<u8>,
    pub pin_policy: Option<PinPolicy>,
    pub touch_policy: Option<TouchPolicy>,
}

#[derive(Clone)]
struct PivConfig {
    slots: Vec<Slot>,
    pin_provider: Arc<dyn PinProvider>,
}

enum PivRequest {
    ListKeys {
        refresh: bool,
        reply: WorkerReply<(Serial, Vec<PivKeyInfo>)>,
    },
    ReadCertificates {
        slots: Vec<Slot>,
        reply: WorkerReply<(Serial, Vec<PivCertificateInfo>)>,
    },
    ReadCertificate {
        slot: Slot,
        expected_serial: Serial,
        reply: WorkerReply<(Serial, CardOperationOutcome<PivCertificateInfo>)>,
    },
    SignRaw {
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Serial,
        prepared: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(Serial, CardOperationOutcome<Vec<u8>>)>,
    },
    KeyAgree {
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Serial,
        peer_public_key: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(Serial, CardOperationOutcome<Zeroizing<Vec<u8>>>)>,
    },
}

impl WorkerRequest<crate::Error> for PivRequest {
    fn fail(self, err: crate::Error) {
        match self {
            Self::ListKeys { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::ReadCertificates { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::ReadCertificate { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::SignRaw { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::KeyAgree { reply, .. } => {
                let _ = reply.send(Err(err));
            }
        }
    }
}

fn is_piv_skippable_error(err: &crate::Error) -> bool {
    if err.is_transport_error() {
        return true;
    }
    let crate::Error::Other(inner) = err else {
        return false;
    };
    matches!(
        inner.downcast_ref::<TransportError>(),
        Some(TransportError::NoPivApplet)
    )
}

fn execute_piv_request(
    session: &mut dyn PivSlotSession,
    serial: &mut Serial,
    config: &PivConfig,
    req: PivRequest,
) -> bool {
    match req {
        PivRequest::ListKeys { refresh, reply } => {
            let result = (|| {
                if refresh {
                    *serial = session.refresh()?;
                }
                let keys = list_keys_in_session(&config.slots, session, *serial)?;
                Ok((*serial, keys))
            })();
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        PivRequest::ReadCertificates { slots, reply } => {
            let result = read_certificates_in_session(&slots, session, *serial)
                .map(|certs| (*serial, certs));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        PivRequest::ReadCertificate {
            slot,
            expected_serial,
            reply,
        } => {
            let result = read_certificate_in_session(session, slot, *serial, expected_serial)
                .map(|outcome| (*serial, outcome));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        PivRequest::SignRaw {
            slot,
            key_alg,
            expected_serial,
            prepared,
            prompt_desc,
            prompt_env,
            reply,
        } => {
            let result = sign_raw_in_session(
                session,
                slot,
                key_alg,
                *serial,
                expected_serial,
                &prepared,
                config.pin_provider.as_ref(),
                prompt_desc.as_deref(),
                prompt_env.as_deref(),
            )
            .map(|outcome| (*serial, outcome));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        PivRequest::KeyAgree {
            slot,
            key_alg,
            expected_serial,
            peer_public_key,
            prompt_desc,
            prompt_env,
            reply,
        } => {
            let result = key_agree_in_session(
                session,
                slot,
                key_alg,
                *serial,
                expected_serial,
                &peer_public_key,
                config.pin_provider.as_ref(),
                prompt_desc.as_deref(),
                prompt_env.as_deref(),
            )
            .map(|outcome| (*serial, outcome));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
    }
}

struct PivDriver {
    config: PivConfig,
    opener: Arc<dyn PivSessionOpener>,
}

impl CardDriver for PivDriver {
    type Request = PivRequest;

    const LABEL: &'static str = "PIV";
    const WORKER_THREAD_NAME: &'static str = "smithd-piv-worker";

    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        self.opener.list_readers()
    }

    fn is_skippable_error(&self, err: &crate::Error) -> bool {
        is_piv_skippable_error(err)
    }

    fn run_ephemeral(&self, reader: &str, req: Self::Request) {
        let mut req = Some(req);
        if let Err(err) =
            self.opener
                .with_session_transaction(reader, &mut |session, mut serial| {
                    let req = req.take().expect("ephemeral request executed once");
                    let _ = execute_piv_request(session, &mut serial, &self.config, req);
                    Ok(TransactionExit::Closed)
                })
            && let Some(req) = req.take()
        {
            req.fail(err);
        }
    }

    fn run_persistent_transaction(
        &self,
        reader: &str,
        pending: &mut Option<Self::Request>,
        rx: &mpsc::Receiver<WorkerMessage<Self::Request>>,
    ) -> Result<TransactionExit, crate::Error> {
        self.opener
            .with_session_transaction(reader, &mut |session, mut serial| {
                let first_req = pending
                    .take()
                    .expect("pending request present when entering transaction");
                Ok(serve_in_transaction(
                    first_req,
                    rx,
                    |req| execute_piv_request(session, &mut serial, &self.config, req),
                    Self::LABEL,
                ))
            })
    }

    fn on_disconnect_all(&self) {
        self.opener.clear_session_states();
    }
}

#[derive(Clone)]
pub struct PivCard {
    executor: CardExecutor<PivDriver>,
}

impl PivCard {
    #[must_use]
    pub fn new(
        filter: CardFilter,
        slots: Option<Vec<Slot>>,
        pin_provider: Arc<dyn PinProvider>,
        connection_mode: ConnectionMode,
    ) -> Self {
        Self::with_opener(
            filter,
            slots,
            pin_provider,
            connection_mode,
            Arc::new(SystemPivOpener::default()),
        )
    }

    fn with_opener(
        filter: CardFilter,
        slots: Option<Vec<Slot>>,
        pin_provider: Arc<dyn PinProvider>,
        connection_mode: ConnectionMode,
        opener: Arc<dyn PivSessionOpener>,
    ) -> Self {
        let slots = match slots {
            Some(slots) => dedup_slots(slots),
            None => default_slots(),
        };

        let driver = PivDriver {
            config: PivConfig {
                slots,
                pin_provider,
            },
            opener,
        };

        Self {
            executor: CardExecutor::new(filter, driver, connection_mode),
        }
    }

    pub async fn disconnect(&self) {
        self.executor.disconnect().await;
    }

    fn list_keys_ephemeral_on_reader(
        reader: &str,
        filter: &CardFilter,
        slots: &[Slot],
    ) -> Result<Vec<PivKeyInfo>, crate::Error> {
        let otp_serial = probe_yubikey_otp_serial(reader);
        PivSession::with_transaction(reader, |session| {
            let serial = resolve_piv_serial(&session.status()?, otp_serial)?;
            if !filter.matches_serial(serial) {
                return Ok(Vec::new());
            }
            let mut bound = BoundPivSession {
                session,
                otp_fallback: otp_serial,
            };
            list_keys_in_session(slots, &mut bound, serial)
        })
    }

    /// List PIV keys across matching readers using ephemeral PC/SC transactions.
    ///
    /// # Errors
    ///
    /// Returns an error if listing PC/SC readers fails.
    pub fn list_keys_ephemeral(
        filter: &CardFilter,
        slots: Option<&[Slot]>,
    ) -> Result<Vec<PivKeyInfo>, crate::Error> {
        let slots = match slots {
            Some(slots) => dedup_slots(slots.to_vec()),
            None => default_slots(),
        };
        let readers = SystemReaderDiscovery.matching_readers(filter.reader_filter.as_deref())?;
        let mut all_keys = Vec::new();
        for reader in readers {
            match Self::list_keys_ephemeral_on_reader(&reader, filter, &slots) {
                Ok(keys) => all_keys.extend(keys),
                Err(err) if is_piv_skippable_error(&err) => {
                    tracing::debug!(reader = %reader, "skipping reader during PIV probe: {err}");
                }
                Err(err) => {
                    tracing::warn!(reader = %reader, "failed to probe PIV reader: {err}");
                }
            }
        }
        Ok(all_keys)
    }

    /// Check whether any PIV applet matching `filter` is present.
    ///
    /// # Errors
    ///
    /// Returns an error if listing PC/SC readers fails.
    pub fn probe_card_matching(filter: &CardFilter) -> Result<bool, crate::Error> {
        let readers = SystemReaderDiscovery.matching_readers(filter.reader_filter.as_deref())?;
        for reader in readers {
            let otp_serial = probe_yubikey_otp_serial(&reader);
            match PivSession::with_transaction(&reader, |session| {
                resolve_piv_serial(&session.status()?, otp_serial)
            }) {
                Ok(serial) => {
                    if filter.matches_serial(serial) {
                        return Ok(true);
                    }
                }
                Err(err) if is_piv_skippable_error(&err) => {
                    tracing::debug!(reader = %reader, "skipping reader during PIV presence probe: {err}");
                }
                Err(err) => {
                    tracing::warn!(reader = %reader, "failed to probe PIV reader: {err}");
                }
            }
        }
        Ok(false)
    }

    /// List PIV keys across matching readers.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC fails.
    pub async fn list_keys(&self) -> Result<Vec<PivKeyInfo>, crate::Error> {
        self.list_keys_with_refresh(false).await
    }

    /// Refresh card state and list PIV keys across matching readers.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC fails.
    pub async fn refresh_and_list_keys(&self) -> Result<Vec<PivKeyInfo>, crate::Error> {
        self.list_keys_with_refresh(true).await
    }

    async fn list_keys_with_refresh(&self, refresh: bool) -> Result<Vec<PivKeyInfo>, crate::Error> {
        tracing::debug!(
            connection_mode = ?self.executor.connection_mode(),
            refresh,
            "requesting PIV keys"
        );
        self.executor
            .scan_readers(|reply| PivRequest::ListKeys { refresh, reply })
            .await
    }

    /// Read raw DER certificates and slot policies for `slots` across matching readers.
    ///
    /// Empty slots and non-PIV readers are skipped.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC fails.
    pub async fn read_certificates(
        &self,
        slots: &[Slot],
    ) -> Result<Vec<PivCertificateInfo>, crate::Error> {
        let slots = dedup_slots(slots.to_vec());
        if slots.is_empty() {
            return Ok(Vec::new());
        }
        self.executor
            .scan_readers(|reply| PivRequest::ReadCertificates {
                slots: slots.clone(),
                reply,
            })
            .await
    }

    /// Read the raw DER certificate and slot policy for `slot` on card `expected_serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC fails.
    pub async fn read_certificate(
        &self,
        expected_serial: Serial,
        slot: Slot,
    ) -> Result<CardOperationOutcome<PivCertificateInfo>, crate::Error> {
        self.executor
            .route_operation(expected_serial, |expected, reply| {
                PivRequest::ReadCertificate {
                    slot,
                    expected_serial: expected,
                    reply,
                }
            })
            .await
    }

    /// Sign `prepared` input using the PIV key in `slot` on card `expected_serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC or verifying the PIN fails.
    pub async fn sign_raw(
        &self,
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Serial,
        prepared: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        self.executor
            .route_operation(expected_serial, |expected, reply| PivRequest::SignRaw {
                slot,
                key_alg,
                expected_serial: expected,
                prepared: prepared.to_vec(),
                prompt_desc: prompt_desc.map(ToOwned::to_owned),
                prompt_env: prompt_env.cloned().map(Box::new),
                reply,
            })
            .await
    }

    /// Perform ECDH key agreement with `peer_public_key` using the PIV key in `slot` on card
    /// `expected_serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC or verifying the PIN fails.
    pub async fn key_agree(
        &self,
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Serial,
        peer_public_key: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Zeroizing<Vec<u8>>>, crate::Error> {
        self.executor
            .route_operation(expected_serial, |expected, reply| PivRequest::KeyAgree {
                slot,
                key_alg,
                expected_serial: expected,
                peer_public_key: peer_public_key.to_vec(),
                prompt_desc: prompt_desc.map(ToOwned::to_owned),
                prompt_env: prompt_env.cloned().map(Box::new),
                reply,
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CardOperationOutcome, PivCard, default_slots,
        ops::{PivSigner, PivSlotSession},
    };
    use crate::{
        ConnectionMode,
        card::{
            Serial,
            test_support::{MockPinentry, secret, serial},
        },
        pin_cache::MemoryCachedPinProvider,
        pinentry::{Applet, DirectPinProvider, SystemPinentry},
    };
    use keyroost_piv::{KeyAlg, PinPolicy, Slot};
    use keyroost_transport::TransportError;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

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
        serial: Serial,
        cert_9a: Option<Vec<u8>>,
        signature: Vec<u8>,
        pin_policy: PinPolicy,
        expected_pin: Option<&'static str>,
        no_piv_applet: bool,
    }

    struct MockPivOpenerState {
        readers: Vec<(String, MockPivReaderEntry)>,
        open_counts: std::collections::HashMap<String, usize>,
        sign_calls: Vec<(String, Serial)>,
        verify_calls: Vec<(String, Serial)>,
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

        fn sign_calls(&self) -> Vec<(String, Serial)> {
            self.state.lock().unwrap().sign_calls.clone()
        }

        fn verify_calls(&self) -> Vec<(String, Serial)> {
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

        fn key_agree(
            &mut self,
            _slot: Slot,
            _alg: KeyAlg,
            _peer_public_key: &[u8],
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
        fn refresh(&mut self) -> Result<Serial, crate::Error> {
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
                Serial,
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

    fn mock_piv_entry(s: u128, pubkey_byte: u8, sig_byte: u8) -> MockPivReaderEntry {
        MockPivReaderEntry {
            serial: serial(s),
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
        assert_eq!(keys[0].serial, serial(1001));
        assert_eq!(keys[1].serial, serial(2002));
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
                serial(2002),
                b"msg1",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(outcome, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(
            opener.sign_calls(),
            vec![("Yubico YubiKey CCID 01 00".to_owned(), serial(2002))]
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
                serial(2002),
                b"msg2",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(outcome, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(
            opener.sign_calls().last().unwrap(),
            &("Yubico YubiKey CCID 02 00".to_owned(), serial(2002))
        );
        assert_eq!(
            card.executor.serial_map().get(serial(2002)).as_deref(),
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
        pin_provider.seed_pin(Applet::Piv, serial(2002), secret("222222"));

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
                serial(2002),
                b"msg",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(outcome, CardOperationOutcome::NotFound);
        assert_eq!(opener.verify_calls(), Vec::<(String, Serial)>::new());
        assert_eq!(opener.sign_calls(), Vec::<(String, Serial)>::new());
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
                serial(1001),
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
                serial(2002),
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
        assert_eq!(card.executor.serial_map().get(serial(1001)), None);
        assert_eq!(card.executor.serial_map().get(serial(2002)), None);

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
            super::CardFilter::new(None, Some(serial(2002))),
            Some(vec![Slot::Authentication]),
            Arc::clone(&pin_provider) as Arc<dyn crate::pinentry::PinProvider>,
            ConnectionMode::Ephemeral,
            Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
        );

        // Only keys from pinned serial 2002 are exposed.
        let keys = card.list_keys().await.unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].serial, serial(2002));

        // Explicitly targeting non-pinned serial 1001 returns NotFound without touching pinentry.
        let mismatch = card
            .sign_raw(
                Slot::Authentication,
                KeyAlg::Ed25519,
                serial(1001),
                b"msg",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(mismatch, CardOperationOutcome::NotFound);
        assert_eq!(pin_provider.pinentry().prompts(), 0);
        assert_eq!(opener.verify_calls(), Vec::<(String, Serial)>::new());

        // Moving pinned card 2002 to reader 02 00 still works.
        opener.set_readers(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
            ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
        ]);
        let signed = card
            .sign_raw(
                Slot::Authentication,
                KeyAlg::Ed25519,
                serial(2002),
                b"msg",
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(signed, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(
            opener.sign_calls(),
            vec![("Yubico YubiKey CCID 02 00".to_owned(), serial(2002))]
        );

        // Unplugging pinned card 2002 leaves only 1001: list_keys is empty and sign_raw(2002)
        // returns NotFound without prompting or verifying PIN on 1001.
        opener.set_readers(vec![("Yubico YubiKey CCID 00 00".to_owned(), entry_a)]);
        let prompts_before = pin_provider.pinentry().prompts();
        let verifies_before = opener.verify_calls().len();
        assert!(card.list_keys().await.unwrap().is_empty());
        let missing = card
            .sign_raw(
                Slot::Authentication,
                KeyAlg::Ed25519,
                serial(2002),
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

    #[tokio::test]
    async fn read_certificates_and_key_agree_route_across_cards() {
        let cert_a = test_ed25519_cert(0x11);
        let cert_b = test_ed25519_cert(0x22);
        let opener = Arc::new(MockPivOpener::new(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), {
                let mut e = mock_piv_entry(1001, 0x11, 0xAA);
                e.cert_9a = Some(cert_a.clone());
                e
            }),
            (
                "Yubico YubiKey FIDO Only 01 00".to_owned(),
                MockPivReaderEntry {
                    no_piv_applet: true,
                    ..mock_piv_entry(3003, 0x33, 0xCC)
                },
            ),
            ("Yubico YubiKey CCID 02 00".to_owned(), {
                let mut e = mock_piv_entry(2002, 0x22, 0xBB);
                e.cert_9a = Some(cert_b.clone());
                e
            }),
        ]));

        let card = PivCard::with_opener(
            super::CardFilter::default(),
            Some(vec![Slot::Authentication]),
            Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
            ConnectionMode::Ephemeral,
            Arc::clone(&opener) as Arc<dyn super::PivSessionOpener>,
        );

        let certs = card
            .read_certificates(&[Slot::Authentication, Slot::Retired(1)])
            .await
            .unwrap();
        assert_eq!(
            certs,
            vec![
                super::PivCertificateInfo {
                    slot: Slot::Authentication,
                    serial: serial(1001),
                    cert_der: cert_a.clone(),
                    pin_policy: Some(PinPolicy::Once),
                    touch_policy: Some(keyroost_piv::TouchPolicy::Never),
                },
                super::PivCertificateInfo {
                    slot: Slot::Authentication,
                    serial: serial(2002),
                    cert_der: cert_b,
                    pin_policy: Some(PinPolicy::Once),
                    touch_policy: Some(keyroost_piv::TouchPolicy::Never),
                },
            ]
        );

        assert_eq!(
            card.read_certificate(serial(1001), Slot::Authentication)
                .await
                .unwrap(),
            CardOperationOutcome::Completed(super::PivCertificateInfo {
                slot: Slot::Authentication,
                serial: serial(1001),
                cert_der: cert_a,
                pin_policy: Some(PinPolicy::Once),
                touch_policy: Some(keyroost_piv::TouchPolicy::Never),
            })
        );
        assert_eq!(
            card.read_certificate(serial(1001), Slot::Retired(1))
                .await
                .unwrap(),
            CardOperationOutcome::NotFound
        );

        let shared = card
            .key_agree(
                Slot::Authentication,
                KeyAlg::EccP256,
                serial(2002),
                &[0x04; 65],
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            shared,
            CardOperationOutcome::Completed(zeroize::Zeroizing::new(vec![0xBB; 64]))
        );
    }
}

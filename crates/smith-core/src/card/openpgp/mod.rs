mod ops;
mod session;

use std::sync::{Arc, mpsc};

use keyroost_openpgp::{AlgorithmAttributes, KeyCrt, PublicKey};
use keyroost_transport::{OpenPgpSession, OpenPgpStatus, TransportError};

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
    OpenPgpSlotSession, decrypt_ecdh_in_session, decrypt_rsa_in_session, list_keys_in_session,
    sign_raw_in_session,
};
use session::{
    OpenPgpSessionOpener, OpenPgpStatusView, SystemOpenPgpOpener, resolve_openpgp_serial,
};

#[derive(Clone, Debug)]
pub struct OpenPgpKeyInfo {
    pub slot: KeyCrt,
    pub attrs: AlgorithmAttributes,
    pub public_key: PublicKey,
    pub fingerprint: [u8; 20],
    pub aid: Vec<u8>,
    pub serial: Option<u32>,
    pub full_serial: Serial,
}

/// Read-only snapshot of an `OpenPGP` card's status metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPgpCardStatus {
    pub reader: String,
    pub aid: Vec<u8>,
    pub sig_attrs: Vec<u8>,
    pub dec_attrs: Vec<u8>,
    pub aut_attrs: Vec<u8>,
    pub fingerprint_sig: [u8; 20],
    pub fingerprint_dec: [u8; 20],
    pub fingerprint_aut: [u8; 20],
    pub tries_pw1: u8,
    pub tries_rc: u8,
    pub tries_pw3: u8,
    pub signature_count: Option<u32>,
    pub serial: Option<u32>,
    pub full_serial: Serial,
}

impl OpenPgpCardStatus {
    fn from_status(reader: String, status: &OpenPgpStatus) -> Result<Self, crate::Error> {
        let full_serial = resolve_openpgp_serial(status)?;
        Ok(Self {
            reader,
            aid: status.aid.clone(),
            sig_attrs: status.sig_attrs.clone(),
            dec_attrs: status.dec_attrs.clone(),
            aut_attrs: status.aut_attrs.clone(),
            fingerprint_sig: status.fingerprint_sig,
            fingerprint_dec: status.fingerprint_dec,
            fingerprint_aut: status.fingerprint_aut,
            tries_pw1: status.tries_pw1,
            tries_rc: status.tries_rc,
            tries_pw3: status.tries_pw3,
            signature_count: status.signature_count,
            serial: status.serial(),
            full_serial,
        })
    }
}

enum OpenPgpRequest {
    CardStatus {
        reply: WorkerReply<OpenPgpCardStatus>,
    },
    ListKeys {
        slots: Vec<KeyCrt>,
        reply: WorkerReply<(Serial, Vec<OpenPgpKeyInfo>)>,
    },
    SignRaw {
        slot: KeyCrt,
        expected_serial: Serial,
        data: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(Serial, CardOperationOutcome<Vec<u8>>)>,
    },
    DecryptRsa {
        expected_serial: Serial,
        cryptogram: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(Serial, CardOperationOutcome<Vec<u8>>)>,
    },
    DecryptEcdh {
        expected_serial: Serial,
        ephemeral_point: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(Serial, CardOperationOutcome<Vec<u8>>)>,
    },
}

impl WorkerRequest<crate::Error> for OpenPgpRequest {
    fn fail(self, err: crate::Error) {
        match self {
            Self::CardStatus { reply } => {
                let _ = reply.send(Err(err));
            }
            Self::ListKeys { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::SignRaw { reply, .. }
            | Self::DecryptRsa { reply, .. }
            | Self::DecryptEcdh { reply, .. } => {
                let _ = reply.send(Err(err));
            }
        }
    }
}

fn execute_openpgp_request(
    session: &mut dyn OpenPgpSlotSession,
    status: &OpenPgpCardStatus,
    pin_provider: &dyn PinProvider,
    req: OpenPgpRequest,
) -> bool {
    match req {
        OpenPgpRequest::CardStatus { reply } => {
            reply_and_check_fatal(reply, Ok(status.clone()), crate::Error::is_transport_error)
        }
        OpenPgpRequest::ListKeys { slots, reply } => {
            let status_view = OpenPgpStatusView::from(status);
            let result = list_keys_in_session(session, &status_view, &slots)
                .map(|keys| (status.full_serial, keys));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        OpenPgpRequest::SignRaw {
            slot,
            expected_serial,
            data,
            prompt_desc,
            prompt_env,
            reply,
        } => {
            let result = sign_raw_in_session(
                session,
                slot,
                status.full_serial,
                expected_serial,
                &data,
                pin_provider,
                prompt_desc.as_deref(),
                prompt_env.as_deref(),
            )
            .map(|outcome| (status.full_serial, outcome));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        OpenPgpRequest::DecryptRsa {
            expected_serial,
            cryptogram,
            prompt_desc,
            prompt_env,
            reply,
        } => {
            let result = decrypt_rsa_in_session(
                session,
                status.full_serial,
                expected_serial,
                &cryptogram,
                pin_provider,
                prompt_desc.as_deref(),
                prompt_env.as_deref(),
            )
            .map(|outcome| (status.full_serial, outcome));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
        OpenPgpRequest::DecryptEcdh {
            expected_serial,
            ephemeral_point,
            prompt_desc,
            prompt_env,
            reply,
        } => {
            let result = decrypt_ecdh_in_session(
                session,
                status.full_serial,
                expected_serial,
                &ephemeral_point,
                pin_provider,
                prompt_desc.as_deref(),
                prompt_env.as_deref(),
            )
            .map(|outcome| (status.full_serial, outcome));
            reply_and_check_fatal(reply, result, crate::Error::is_transport_error)
        }
    }
}

fn is_openpgp_skippable_error(err: &crate::Error) -> bool {
    if err.is_transport_error() {
        return true;
    }
    let crate::Error::Other(inner) = err else {
        return false;
    };
    matches!(
        inner.downcast_ref::<TransportError>(),
        Some(TransportError::NoOpenPgpApplet)
    )
}

struct OpenPgpDriver {
    pin_provider: Arc<dyn PinProvider>,
    opener: Arc<dyn OpenPgpSessionOpener>,
}

impl CardDriver for OpenPgpDriver {
    type Request = OpenPgpRequest;

    const LABEL: &'static str = "OpenPGP";
    const WORKER_THREAD_NAME: &'static str = "smithd-openpgp-worker";

    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        self.opener.list_readers()
    }

    fn is_skippable_error(&self, err: &crate::Error) -> bool {
        is_openpgp_skippable_error(err)
    }

    fn run_ephemeral(&self, reader: &str, req: Self::Request) {
        match self.opener.open(reader) {
            Ok((mut session, status)) => {
                let _ = execute_openpgp_request(
                    session.as_mut(),
                    &status,
                    self.pin_provider.as_ref(),
                    req,
                );
            }
            Err(err) => req.fail(err),
        }
    }

    fn run_persistent_transaction(
        &self,
        reader: &str,
        pending: &mut Option<Self::Request>,
        rx: &mpsc::Receiver<WorkerMessage<Self::Request>>,
    ) -> Result<TransactionExit, crate::Error> {
        let (mut session, status) = self.opener.open(reader)?;
        let first_req = pending
            .take()
            .expect("pending request present when entering transaction");
        Ok(serve_in_transaction(
            first_req,
            rx,
            |req| {
                execute_openpgp_request(session.as_mut(), &status, self.pin_provider.as_ref(), req)
            },
            Self::LABEL,
        ))
    }
}

#[derive(Clone)]
pub struct OpenPgpCard {
    executor: CardExecutor<OpenPgpDriver>,
}

impl OpenPgpCard {
    #[must_use]
    pub fn new(
        filter: CardFilter,
        pin_provider: Arc<dyn PinProvider>,
        connection_mode: ConnectionMode,
    ) -> Self {
        Self::with_opener(
            filter,
            pin_provider,
            connection_mode,
            Arc::new(SystemOpenPgpOpener),
        )
    }

    fn with_opener(
        filter: CardFilter,
        pin_provider: Arc<dyn PinProvider>,
        connection_mode: ConnectionMode,
        opener: Arc<dyn OpenPgpSessionOpener>,
    ) -> Self {
        let driver = OpenPgpDriver {
            pin_provider,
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
        slots: &[KeyCrt],
    ) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
        let mut session = OpenPgpSession::open(reader)?;
        let status = session.status()?;
        let status_view = OpenPgpStatusView::try_from(&status)?;
        if !filter.matches_serial(status_view.full_serial) {
            return Ok(Vec::new());
        }
        list_keys_in_session(&mut session, &status_view, slots)
    }

    /// List `OpenPGP` keys across matching readers using ephemeral PC/SC sessions.
    ///
    /// # Errors
    ///
    /// Returns an error if listing PC/SC readers fails.
    pub fn list_keys_ephemeral(
        filter: &CardFilter,
        slots: &[KeyCrt],
    ) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
        let readers = SystemReaderDiscovery.matching_readers(filter.reader_filter.as_deref())?;
        let mut all_keys = Vec::new();
        for reader in readers {
            match Self::list_keys_ephemeral_on_reader(&reader, filter, slots) {
                Ok(keys) => all_keys.extend(keys),
                Err(err) if is_openpgp_skippable_error(&err) => {
                    tracing::debug!(
                        reader = %reader,
                        "skipping reader during OpenPGP probe: {err}"
                    );
                }
                Err(err) => {
                    tracing::warn!(reader = %reader, "failed to probe OpenPGP reader: {err}");
                }
            }
        }
        Ok(all_keys)
    }

    /// Check whether any `OpenPGP` applet matching `filter` is present.
    ///
    /// # Errors
    ///
    /// Returns an error if listing PC/SC readers fails.
    pub fn probe_card_matching(filter: &CardFilter) -> Result<bool, crate::Error> {
        let readers = SystemReaderDiscovery.matching_readers(filter.reader_filter.as_deref())?;
        for reader in readers {
            match OpenPgpSession::open(&reader)
                .map_err(crate::Error::from)
                .and_then(|mut session| {
                    let status = session.status()?;
                    resolve_openpgp_serial(&status)
                }) {
                Ok(serial) => {
                    if filter.matches_serial(serial) {
                        return Ok(true);
                    }
                }
                Err(err) if is_openpgp_skippable_error(&err) => {
                    tracing::debug!(
                        reader = %reader,
                        "skipping reader during OpenPGP presence probe: {err}"
                    );
                }
                Err(err) => {
                    tracing::warn!(reader = %reader, "failed to probe OpenPGP reader: {err}");
                }
            }
        }
        Ok(false)
    }

    /// Check whether any `OpenPGP` applet matching `filter` has a key in `slots`.
    ///
    /// # Errors
    ///
    /// Returns an error if listing PC/SC readers fails.
    pub fn probe_keys(filter: &CardFilter, slots: &[KeyCrt]) -> Result<bool, crate::Error> {
        Self::list_keys_ephemeral(filter, slots).map(|keys| !keys.is_empty())
    }

    /// Read status metadata from the first matching `OpenPGP` card.
    ///
    /// # Errors
    ///
    /// Returns an error if no matching `OpenPGP` card is found or PC/SC communication fails.
    pub async fn card_status(&self) -> Result<OpenPgpCardStatus, crate::Error> {
        let readers = self.executor.matching_readers().await?;
        for reader in readers {
            match self
                .executor
                .execute_on_reader(&reader, |reply| OpenPgpRequest::CardStatus { reply })
                .await
            {
                Ok(status) => {
                    self.executor.record_serial(status.full_serial, &reader);
                    if self.executor.filter().matches_serial(status.full_serial) {
                        return Ok(status);
                    }
                }
                Err(err) if is_openpgp_skippable_error(&err) => {
                    tracing::debug!(
                        reader = %reader,
                        "skipping reader during OpenPGP status lookup: {err}"
                    );
                    if err.is_transport_error() {
                        self.executor.disconnect_reader(&reader).await;
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Err(TransportError::NoOpenPgpApplet.into())
    }

    /// List `OpenPGP` keys in `slots` across matching readers.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC fails.
    pub async fn list_keys(&self, slots: &[KeyCrt]) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
        tracing::debug!(
            connection_mode = ?self.executor.connection_mode(),
            "requesting OpenPGP keys"
        );
        self.executor
            .scan_readers(|reply| OpenPgpRequest::ListKeys {
                slots: slots.to_vec(),
                reply,
            })
            .await
    }

    /// Sign `data` using `slot` on the `OpenPGP` card identified by `expected_serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC or verifying the PIN fails.
    pub async fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Serial,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        self.executor
            .route_operation(expected_serial, |expected, reply| OpenPgpRequest::SignRaw {
                slot,
                expected_serial: expected,
                data: data.to_vec(),
                prompt_desc: prompt_desc.map(ToOwned::to_owned),
                prompt_env: prompt_env.cloned().map(Box::new),
                reply,
            })
            .await
    }

    /// Decrypt an RSA `cryptogram` on the `OpenPGP` card identified by `expected_serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC or verifying the PIN fails.
    pub async fn decrypt_rsa(
        &self,
        expected_serial: Serial,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        self.executor
            .route_operation(expected_serial, |expected, reply| {
                OpenPgpRequest::DecryptRsa {
                    expected_serial: expected,
                    cryptogram: cryptogram.to_vec(),
                    prompt_desc: prompt_desc.map(ToOwned::to_owned),
                    prompt_env: prompt_env.cloned().map(Box::new),
                    reply,
                }
            })
            .await
    }

    /// Perform ECDH decryption with `ephemeral_point` on the `OpenPGP` card identified by `expected_serial`.
    ///
    /// # Errors
    ///
    /// Returns an error if communicating with PC/SC or verifying the PIN fails.
    pub async fn decrypt_ecdh(
        &self,
        expected_serial: Serial,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        self.executor
            .route_operation(expected_serial, |expected, reply| {
                OpenPgpRequest::DecryptEcdh {
                    expected_serial: expected,
                    ephemeral_point: ephemeral_point.to_vec(),
                    prompt_desc: prompt_desc.map(ToOwned::to_owned),
                    prompt_env: prompt_env.cloned().map(Box::new),
                    reply,
                }
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CardOperationOutcome,
        ops::{OpenPgpOps, OpenPgpSlotSession},
        session::BoxedOpenPgpSession,
    };
    use crate::{
        card::{
            Serial,
            test_support::{MockPinentry, secret, serial},
        },
        pin_cache::MemoryCachedPinProvider,
        pinentry::{Applet, DirectPinProvider},
    };
    use keyroost_openpgp::{KeyCrt, PW1_SIGN, PublicKey};
    use keyroost_transport::TransportError;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    const ED25519_ATTRS: &[u8] = &[0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
    // X25519 OpenPGP algorithm attributes: alg_id 0x12 + cv25519 OID (10 bytes).
    const X25519_ATTRS: &[u8] = &[
        0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
    ];

    #[derive(Clone)]
    struct MockOpenPgpReaderEntry {
        serial: Serial,
        pubkey_byte: u8,
        sig_byte: u8,
        dec_byte: u8,
        expected_pin: Option<&'static str>,
        no_openpgp_applet: bool,
    }

    struct MockOpenPgpOpenerState {
        readers: Vec<(String, MockOpenPgpReaderEntry)>,
        open_counts: std::collections::HashMap<String, usize>,
        sign_calls: Vec<(String, Serial)>,
        decrypt_calls: Vec<(String, Serial)>,
        verify_calls: Vec<(String, Serial)>,
    }

    struct MockOpenPgpOpener {
        state: Arc<Mutex<MockOpenPgpOpenerState>>,
    }

    impl MockOpenPgpOpener {
        fn new(readers: Vec<(String, MockOpenPgpReaderEntry)>) -> Self {
            Self {
                state: Arc::new(Mutex::new(MockOpenPgpOpenerState {
                    readers,
                    open_counts: std::collections::HashMap::new(),
                    sign_calls: Vec::new(),
                    decrypt_calls: Vec::new(),
                    verify_calls: Vec::new(),
                })),
            }
        }

        fn set_readers(&self, readers: Vec<(String, MockOpenPgpReaderEntry)>) {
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

        fn decrypt_calls(&self) -> Vec<(String, Serial)> {
            self.state.lock().unwrap().decrypt_calls.clone()
        }

        fn verify_calls(&self) -> Vec<(String, Serial)> {
            self.state.lock().unwrap().verify_calls.clone()
        }
    }

    struct MockOpenOpenPgpSession {
        reader: String,
        entry: MockOpenPgpReaderEntry,
        verified_sign: bool,
        verified_other: bool,
        state: Arc<Mutex<MockOpenPgpOpenerState>>,
    }

    impl OpenPgpOps for MockOpenOpenPgpSession {
        fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
            self.state
                .lock()
                .unwrap()
                .verify_calls
                .push((self.reader.clone(), self.entry.serial));
            if let Some(expected) = self.entry.expected_pin
                && pin != expected.as_bytes()
            {
                return Err(TransportError::OpenPgpPinRejected {
                    tries_remaining: Some(2),
                });
            }
            if pw_ref == PW1_SIGN {
                self.verified_sign = true;
            } else {
                self.verified_other = true;
            }
            Ok(())
        }

        fn sign(&mut self, _digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
            if !self.verified_sign {
                return Err(TransportError::Apdu {
                    label: "PSO:CDS",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            self.state
                .lock()
                .unwrap()
                .sign_calls
                .push((self.reader.clone(), self.entry.serial));
            Ok(vec![self.entry.sig_byte; 64])
        }

        fn internal_authenticate(&mut self, _auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
            if !self.verified_other {
                return Err(TransportError::Apdu {
                    label: "INTERNAL AUTHENTICATE",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            self.state
                .lock()
                .unwrap()
                .sign_calls
                .push((self.reader.clone(), self.entry.serial));
            Ok(vec![self.entry.sig_byte; 64])
        }

        fn decrypt(&mut self, _cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
            if !self.verified_other {
                return Err(TransportError::Apdu {
                    label: "PSO:DECIPHER",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            self.state
                .lock()
                .unwrap()
                .decrypt_calls
                .push((self.reader.clone(), self.entry.serial));
            Ok(vec![self.entry.dec_byte; 32])
        }

        fn decrypt_ecdh(&mut self, _ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
            if !self.verified_other {
                return Err(TransportError::Apdu {
                    label: "PSO:DECIPHER",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            self.state
                .lock()
                .unwrap()
                .decrypt_calls
                .push((self.reader.clone(), self.entry.serial));
            Ok(vec![self.entry.dec_byte; 32])
        }
    }

    impl OpenPgpSlotSession for MockOpenOpenPgpSession {
        fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError> {
            let offset = match crt {
                KeyCrt::Sign => 0,
                KeyCrt::Decrypt => 1,
                KeyCrt::Auth => 2,
            };
            Ok(PublicKey::Ecc {
                point: vec![self.entry.pubkey_byte.wrapping_add(offset); 32],
            })
        }
    }

    impl super::OpenPgpSessionOpener for MockOpenPgpOpener {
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

        fn open(
            &self,
            reader: &str,
        ) -> Result<(BoxedOpenPgpSession, super::OpenPgpCardStatus), crate::Error> {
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
            if entry.no_openpgp_applet {
                return Err(TransportError::NoOpenPgpApplet.into());
            }
            let status = super::OpenPgpCardStatus {
                reader: reader.to_owned(),
                aid: vec![0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06],
                sig_attrs: ED25519_ATTRS.to_vec(),
                dec_attrs: X25519_ATTRS.to_vec(),
                aut_attrs: ED25519_ATTRS.to_vec(),
                fingerprint_sig: [entry.pubkey_byte; 20],
                fingerprint_dec: [entry.pubkey_byte.wrapping_add(1); 20],
                fingerprint_aut: [entry.pubkey_byte.wrapping_add(2); 20],
                tries_pw1: 3,
                tries_rc: 0,
                tries_pw3: 3,
                signature_count: Some(1),
                serial: u32::try_from(entry.serial.get()).ok(),
                full_serial: entry.serial,
            };
            let session = MockOpenOpenPgpSession {
                reader: reader.to_owned(),
                entry,
                verified_sign: false,
                verified_other: false,
                state: Arc::clone(&self.state),
            };
            Ok((Box::new(session), status))
        }
    }

    fn mock_openpgp_entry(
        s: u128,
        pubkey_byte: u8,
        sig_byte: u8,
        dec_byte: u8,
    ) -> MockOpenPgpReaderEntry {
        MockOpenPgpReaderEntry {
            serial: serial(s),
            pubkey_byte,
            sig_byte,
            dec_byte,
            expected_pin: Some("123456"),
            no_openpgp_applet: false,
        }
    }

    #[tokio::test]
    async fn multi_card_list_keys_aggregates_across_matching_readers_and_skips_non_openpgp() {
        let opener = Arc::new(MockOpenPgpOpener::new(vec![
            (
                "Yubico YubiKey CCID 00 00".to_owned(),
                mock_openpgp_entry(0x1001, 0x10, 0xAA, 0x1A),
            ),
            (
                "Other Reader 01 00".to_owned(),
                mock_openpgp_entry(0x9999, 0x90, 0xFF, 0x9F),
            ),
            (
                "Yubico YubiKey PIV Only 02 00".to_owned(),
                MockOpenPgpReaderEntry {
                    no_openpgp_applet: true,
                    ..mock_openpgp_entry(0x3003, 0x30, 0xCC, 0x3C)
                },
            ),
            (
                "Yubico YubiKey CCID 03 00".to_owned(),
                mock_openpgp_entry(0x2002, 0x20, 0xBB, 0x2B),
            ),
        ]));

        let card = super::OpenPgpCard::with_opener(
            super::CardFilter::new(Some("yubikey".to_owned()), None),
            Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
            crate::ConnectionMode::Ephemeral,
            Arc::clone(&opener) as Arc<dyn super::OpenPgpSessionOpener>,
        );

        let keys = card
            .list_keys(&[KeyCrt::Auth, KeyCrt::Decrypt])
            .await
            .unwrap();
        assert_eq!(keys.len(), 4);
        assert_eq!(keys[0].full_serial, serial(0x1001));
        assert_eq!(keys[1].full_serial, serial(0x1001));
        assert_eq!(keys[2].full_serial, serial(0x2002));
        assert_eq!(keys[3].full_serial, serial(0x2002));
        assert_eq!(opener.open_count("Other Reader 01 00"), 0);

        // card_status deterministically selects the first matching OpenPGP reader.
        let status = card.card_status().await.unwrap();
        assert_eq!(status.reader, "Yubico YubiKey CCID 00 00");
        assert_eq!(status.full_serial, serial(0x1001));
    }

    #[tokio::test]
    async fn multi_card_sign_and_decrypt_route_by_serial_and_recover_from_reader_drift() {
        let entry_a = mock_openpgp_entry(0x1001, 0x10, 0xAA, 0x1A);
        let entry_b = mock_openpgp_entry(0x2002, 0x20, 0xBB, 0x2B);
        let opener = Arc::new(MockOpenPgpOpener::new(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
            ("Yubico YubiKey CCID 01 00".to_owned(), entry_b.clone()),
        ]));

        let card = super::OpenPgpCard::with_opener(
            super::CardFilter::default(),
            Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
            crate::ConnectionMode::Ephemeral,
            Arc::clone(&opener) as Arc<dyn super::OpenPgpSessionOpener>,
        );

        let _ = card
            .list_keys(&[KeyCrt::Auth, KeyCrt::Decrypt])
            .await
            .unwrap();

        let sig = card
            .sign_raw(KeyCrt::Auth, serial(0x2002), b"msg", None, None)
            .await
            .unwrap();
        assert_eq!(sig, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(
            opener.sign_calls(),
            vec![("Yubico YubiKey CCID 01 00".to_owned(), serial(0x2002))]
        );

        // Simulate reader index drift: card 0x2002 moves from 01 00 to 02 00.
        opener.set_readers(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a),
            ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
        ]);

        let dec = card
            .decrypt_ecdh(serial(0x2002), &[0x40; 32], None, None)
            .await
            .unwrap();
        assert_eq!(dec, CardOperationOutcome::Completed(vec![0x2B; 32]));
        assert_eq!(
            opener.decrypt_calls(),
            vec![("Yubico YubiKey CCID 02 00".to_owned(), serial(0x2002))]
        );
        assert_eq!(
            card.executor.serial_map().get(serial(0x2002)).as_deref(),
            Some("Yubico YubiKey CCID 02 00")
        );
    }

    #[tokio::test]
    async fn multi_card_unplugged_expected_serial_returns_not_found_without_pin_prompt_or_leak() {
        let entry_a = mock_openpgp_entry(0x1001, 0x10, 0xAA, 0x1A);
        let entry_b = mock_openpgp_entry(0x2002, 0x20, 0xBB, 0x2B);
        let opener = Arc::new(MockOpenPgpOpener::new(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
            ("Yubico YubiKey CCID 01 00".to_owned(), entry_b),
        ]));

        let (pin_provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );
        let pin_provider = Arc::new(pin_provider);
        pin_provider.seed_pin(Applet::OpenPgp, serial(0x2002), secret("222222"));

        let card = super::OpenPgpCard::with_opener(
            super::CardFilter::default(),
            Arc::clone(&pin_provider) as Arc<dyn crate::pinentry::PinProvider>,
            crate::ConnectionMode::Ephemeral,
            Arc::clone(&opener) as Arc<dyn super::OpenPgpSessionOpener>,
        );

        let _ = card.list_keys(&[KeyCrt::Auth]).await.unwrap();

        // Card B is unplugged; Card A is now in reader 01 00.
        opener.set_readers(vec![("Yubico YubiKey CCID 01 00".to_owned(), entry_a)]);

        let outcome = card
            .sign_raw(KeyCrt::Auth, serial(0x2002), b"msg", None, None)
            .await
            .unwrap();
        assert_eq!(outcome, CardOperationOutcome::NotFound);
        assert_eq!(opener.verify_calls(), Vec::<(String, Serial)>::new());
        assert_eq!(opener.sign_calls(), Vec::<(String, Serial)>::new());
        assert_eq!(pin_provider.pinentry().prompts(), 0);
    }

    #[tokio::test]
    async fn persistent_multi_card_reuses_per_reader_sessions_and_disconnect_clears_all() {
        let opener = Arc::new(MockOpenPgpOpener::new(vec![
            (
                "Yubico YubiKey CCID 00 00".to_owned(),
                mock_openpgp_entry(0x1001, 0x10, 0xAA, 0x1A),
            ),
            (
                "Yubico YubiKey CCID 01 00".to_owned(),
                mock_openpgp_entry(0x2002, 0x20, 0xBB, 0x2B),
            ),
        ]));

        let card = super::OpenPgpCard::with_opener(
            super::CardFilter::default(),
            Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456")))),
            crate::ConnectionMode::Persistent,
            Arc::clone(&opener) as Arc<dyn super::OpenPgpSessionOpener>,
        );

        let keys = card.list_keys(&[KeyCrt::Auth]).await.unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 1);
        assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 1);

        // Signing on both cards reuses their already-open persistent sessions.
        let sig_a = card
            .sign_raw(KeyCrt::Auth, serial(0x1001), b"msg-a", None, None)
            .await
            .unwrap();
        let sig_b = card
            .sign_raw(KeyCrt::Auth, serial(0x2002), b"msg-b", None, None)
            .await
            .unwrap();
        assert_eq!(sig_a, CardOperationOutcome::Completed(vec![0xAA; 64]));
        assert_eq!(sig_b, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 1);
        assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 1);

        // Disconnect tears down both persistent sessions and clears the serial map.
        card.disconnect().await;
        assert_eq!(card.executor.serial_map().get(serial(0x1001)), None);
        assert_eq!(card.executor.serial_map().get(serial(0x2002)), None);

        // Next list_keys opens fresh persistent sessions on both readers.
        let _ = card.list_keys(&[KeyCrt::Auth]).await.unwrap();
        assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 2);
        assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 2);
    }

    #[tokio::test]
    async fn pinned_serial_filters_keys_status_and_operations_and_follows_drift() {
        let entry_a = mock_openpgp_entry(0x1001, 0x10, 0xAA, 0x1A);
        let entry_b = mock_openpgp_entry(0x2002, 0x20, 0xBB, 0x2B);
        let opener = Arc::new(MockOpenPgpOpener::new(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
            ("Yubico YubiKey CCID 01 00".to_owned(), entry_b.clone()),
        ]));

        let pin_provider = Arc::new(DirectPinProvider::new(MockPinentry::new(Some("123456"))));
        let card = super::OpenPgpCard::with_opener(
            super::CardFilter::new(None, Some(serial(0x2002))),
            Arc::clone(&pin_provider) as Arc<dyn crate::pinentry::PinProvider>,
            crate::ConnectionMode::Ephemeral,
            Arc::clone(&opener) as Arc<dyn super::OpenPgpSessionOpener>,
        );

        // Only keys and status from pinned serial 0x2002 are exposed.
        let keys = card
            .list_keys(&[KeyCrt::Auth, KeyCrt::Decrypt])
            .await
            .unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|key| key.full_serial == serial(0x2002)));
        let status = card.card_status().await.unwrap();
        assert_eq!(status.full_serial, serial(0x2002));
        assert_eq!(status.reader, "Yubico YubiKey CCID 01 00");

        // Targeting non-pinned serial 0x1001 returns NotFound without touching pinentry.
        let mismatch = card
            .sign_raw(KeyCrt::Auth, serial(0x1001), b"msg", None, None)
            .await
            .unwrap();
        assert_eq!(mismatch, CardOperationOutcome::NotFound);
        assert_eq!(pin_provider.pinentry().prompts(), 0);
        assert_eq!(opener.verify_calls(), Vec::<(String, Serial)>::new());

        // Moving pinned card 0x2002 to reader 02 00 still works.
        opener.set_readers(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
            ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
        ]);
        let dec = card
            .decrypt_ecdh(serial(0x2002), &[0x40; 32], None, None)
            .await
            .unwrap();
        assert_eq!(dec, CardOperationOutcome::Completed(vec![0x2B; 32]));
        assert_eq!(
            opener.decrypt_calls(),
            vec![("Yubico YubiKey CCID 02 00".to_owned(), serial(0x2002))]
        );

        // Unplugging pinned card 0x2002 leaves only 0x1001: list_keys is empty, card_status fails,
        // and sign_raw(0x2002) returns NotFound without prompting or verifying PIN on 0x1001.
        opener.set_readers(vec![("Yubico YubiKey CCID 00 00".to_owned(), entry_a)]);
        let prompts_before = pin_provider.pinentry().prompts();
        let verifies_before = opener.verify_calls().len();
        assert!(card.list_keys(&[KeyCrt::Auth]).await.unwrap().is_empty());
        assert!(card.card_status().await.is_err());
        let missing = card
            .sign_raw(KeyCrt::Auth, serial(0x2002), b"msg2", None, None)
            .await
            .unwrap();
        assert_eq!(missing, CardOperationOutcome::NotFound);
        assert_eq!(pin_provider.pinentry().prompts(), prompts_before);
        assert_eq!(opener.verify_calls().len(), verifies_before);
    }
}

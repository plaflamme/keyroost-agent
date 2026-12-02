use std::sync::{Arc, Mutex};

use keyroost_openpgp::{self as pgp, AlgorithmAttributes, KeyCrt, PW1_OTHER, PW1_SIGN, PublicKey};
use keyroost_transport::{OpenPgpSession, OpenPgpStatus, TransportError};

use crate::{
    ConnectionMode,
    card::{
        CardFilter, CardOperationOutcome,
        discovery::{ReaderDiscovery, SerialReaderMap, SystemReaderDiscovery},
        pool::{ReaderPool, route_by_serial},
    },
    pinentry::{Applet, PinProvider, PinRequest, PinVerifyResult, PinentryEnv},
};

fn resolve_openpgp_serial(status: &OpenPgpStatus) -> Result<u128, crate::Error> {
    status.full_serial().ok_or_else(|| {
        crate::Error::Other("OpenPGP card did not report a valid serial number".into())
    })
}

#[derive(Clone, Debug)]
pub(crate) struct OpenPgpKeyInfo {
    pub(crate) slot: KeyCrt,
    pub(crate) attrs: AlgorithmAttributes,
    pub(crate) public_key: PublicKey,
    #[allow(dead_code)]
    pub(crate) fingerprint: [u8; 20],
    pub(crate) aid: Vec<u8>,
    #[allow(dead_code)]
    pub(crate) serial: Option<u32>,
    pub(crate) full_serial: u128,
}

/// Read-only snapshot of an `OpenPGP` card's status metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OpenPgpCardStatus {
    pub(crate) reader: String,
    pub(crate) aid: Vec<u8>,
    pub(crate) sig_attrs: Vec<u8>,
    pub(crate) dec_attrs: Vec<u8>,
    pub(crate) aut_attrs: Vec<u8>,
    pub(crate) fingerprint_sig: [u8; 20],
    pub(crate) fingerprint_dec: [u8; 20],
    pub(crate) fingerprint_aut: [u8; 20],
    pub(crate) tries_pw1: u8,
    pub(crate) tries_rc: u8,
    pub(crate) tries_pw3: u8,
    pub(crate) signature_count: Option<u32>,
    #[allow(dead_code)]
    pub(crate) serial: Option<u32>,
    #[allow(dead_code)]
    pub(crate) full_serial: u128,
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

struct OpenPgpStatusView<'a> {
    aid: &'a [u8],
    sig_attrs: &'a [u8],
    dec_attrs: &'a [u8],
    aut_attrs: &'a [u8],
    fingerprint_sig: [u8; 20],
    fingerprint_dec: [u8; 20],
    fingerprint_aut: [u8; 20],
    serial: Option<u32>,
    full_serial: u128,
}

impl<'a> TryFrom<&'a OpenPgpStatus> for OpenPgpStatusView<'a> {
    type Error = crate::Error;

    fn try_from(status: &'a OpenPgpStatus) -> Result<Self, Self::Error> {
        let full_serial = resolve_openpgp_serial(status)?;
        Ok(Self {
            aid: &status.aid,
            sig_attrs: &status.sig_attrs,
            dec_attrs: &status.dec_attrs,
            aut_attrs: &status.aut_attrs,
            fingerprint_sig: status.fingerprint_sig,
            fingerprint_dec: status.fingerprint_dec,
            fingerprint_aut: status.fingerprint_aut,
            serial: status.serial(),
            full_serial,
        })
    }
}

impl<'a> From<&'a OpenPgpCardStatus> for OpenPgpStatusView<'a> {
    fn from(status: &'a OpenPgpCardStatus) -> Self {
        Self {
            aid: &status.aid,
            sig_attrs: &status.sig_attrs,
            dec_attrs: &status.dec_attrs,
            aut_attrs: &status.aut_attrs,
            fingerprint_sig: status.fingerprint_sig,
            fingerprint_dec: status.fingerprint_dec,
            fingerprint_aut: status.fingerprint_aut,
            serial: status.serial,
            full_serial: status.full_serial,
        }
    }
}

struct PersistentOpenPgp<S = OpenPgpSession, St = OpenPgpStatus> {
    session: S,
    status: St,
}

struct PersistentSlot<S = OpenPgpSession, St = OpenPgpStatus> {
    state: Arc<Mutex<Option<PersistentOpenPgp<S, St>>>>,
}

impl<S, St> Clone for PersistentSlot<S, St> {
    fn clone(&self) -> Self {
        Self {
            state: Arc::clone(&self.state),
        }
    }
}

impl<S, St> PersistentSlot<S, St> {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(None)),
        }
    }

    fn with_session<T, E>(
        &self,
        open: impl FnOnce() -> Result<(S, St), E>,
        is_fatal: impl Fn(&E) -> bool,
        f: impl FnOnce(&mut S, &St) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_none() {
            let (session, status) = open()?;
            *guard = Some(PersistentOpenPgp { session, status });
        }
        let persistent = guard
            .as_mut()
            .expect("persistent session initialized above");
        let result = f(&mut persistent.session, &persistent.status);
        if result.as_ref().err().is_some_and(is_fatal) {
            tracing::debug!("dropping persistent OpenPGP session after transport error");
            *guard = None;
        }
        result
    }

    fn disconnect(&self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.take().is_some() {
            tracing::debug!("disconnected persistent OpenPGP session");
        }
    }
}

type BoxedOpenPgpSession = Box<dyn OpenPgpSlotSession + Send>;

trait OpenPgpSessionOpener: Send + Sync {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;
    fn open(&self, reader: &str) -> Result<(BoxedOpenPgpSession, OpenPgpCardStatus), crate::Error>;
}

#[derive(Clone, Copy, Default)]
struct SystemOpenPgpOpener;

impl OpenPgpSessionOpener for SystemOpenPgpOpener {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        SystemReaderDiscovery.list_readers()
    }

    fn open(&self, reader: &str) -> Result<(BoxedOpenPgpSession, OpenPgpCardStatus), crate::Error> {
        let mut session = OpenPgpSession::open(reader)?;
        // Read status ONCE when opening: on Token2 cards, `status()` performs a
        // cross-applet OTP read which resets OpenPGP PIN state.
        let status = session.status()?;
        let card_status = OpenPgpCardStatus::from_status(reader.to_owned(), &status)?;
        Ok((Box::new(session), card_status))
    }
}

type OpenPgpPersistentSlot = PersistentSlot<BoxedOpenPgpSession, OpenPgpCardStatus>;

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

#[derive(Clone)]
enum OpenPgpBackend {
    Ephemeral,
    Persistent(ReaderPool<OpenPgpPersistentSlot>),
}

#[derive(Clone)]
pub(crate) struct OpenPgpCard {
    filter: CardFilter,
    pin_provider: Arc<dyn PinProvider>,
    backend: OpenPgpBackend,
    serial_map: SerialReaderMap,
    opener: Arc<dyn OpenPgpSessionOpener>,
}

impl OpenPgpCard {
    pub(crate) fn new(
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
        let backend = match connection_mode {
            ConnectionMode::Ephemeral => OpenPgpBackend::Ephemeral,
            ConnectionMode::Persistent => OpenPgpBackend::Persistent(ReaderPool::new()),
        };

        Self {
            filter,
            pin_provider,
            backend,
            serial_map: SerialReaderMap::new(),
            opener,
        }
    }

    pub(crate) async fn disconnect(&self) {
        self.serial_map.clear();
        if let OpenPgpBackend::Persistent(pool) = &self.backend {
            let pool = pool.clone();
            let _ = tokio::task::spawn_blocking(move || {
                for slot in pool.take_all() {
                    slot.disconnect();
                }
            })
            .await;
        }
    }

    fn disconnect_reader_sync(&self, reader: &str) {
        self.serial_map.invalidate_reader(reader);
        if let OpenPgpBackend::Persistent(pool) = &self.backend
            && let Some(slot) = pool.take(reader)
        {
            slot.disconnect();
        }
    }

    async fn disconnect_reader(&self, reader: String) {
        let card = self.clone();
        let _ = tokio::task::spawn_blocking(move || card.disconnect_reader_sync(&reader)).await;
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

    pub(crate) fn list_keys_ephemeral(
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

    pub(crate) fn probe_card_matching(filter: &CardFilter) -> Result<bool, crate::Error> {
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

    pub(crate) fn probe_keys(filter: &CardFilter, slots: &[KeyCrt]) -> Result<bool, crate::Error> {
        Self::list_keys_ephemeral(filter, slots).map(|keys| !keys.is_empty())
    }

    fn matching_readers_sync(&self) -> Result<Vec<String>, crate::Error> {
        Ok(self
            .opener
            .list_readers()?
            .into_iter()
            .filter(|name| self.filter.matches_reader(name))
            .collect())
    }

    async fn matching_readers(&self) -> Result<Vec<String>, crate::Error> {
        let card = self.clone();
        tokio::task::spawn_blocking(move || card.matching_readers_sync())
            .await
            .map_err(|err| crate::Error::Other(Box::new(err)))?
    }

    fn with_reader_session<T>(
        &self,
        reader: &str,
        f: impl FnOnce(&mut dyn OpenPgpSlotSession, &OpenPgpCardStatus) -> Result<T, crate::Error>,
    ) -> Result<T, crate::Error> {
        match &self.backend {
            OpenPgpBackend::Ephemeral => {
                let (mut session, status) = self.opener.open(reader)?;
                f(session.as_mut(), &status)
            }
            OpenPgpBackend::Persistent(pool) => {
                let slot = pool.get_or_insert_with(reader, PersistentSlot::new);
                slot.with_session(
                    || self.opener.open(reader),
                    crate::Error::is_transport_error,
                    |session, status| f(session.as_mut(), status),
                )
            }
        }
    }

    async fn run_card_op<F>(
        &self,
        expected_serial: Option<u128>,
        op: F,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error>
    where
        F: Fn(
                &mut dyn OpenPgpSlotSession,
                u128,
                Option<u128>,
            ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error>
            + Send
            + Sync
            + 'static,
    {
        let Ok(effective_serial) = self.filter.resolve_expected_serial(expected_serial) else {
            return Ok(CardOperationOutcome::NotFound);
        };
        let op = Arc::new(op);
        route_by_serial(
            &self.serial_map,
            effective_serial,
            is_openpgp_skippable_error,
            || self.matching_readers(),
            |reader| {
                let card = self.clone();
                let op = Arc::clone(&op);
                async move {
                    tokio::task::spawn_blocking(move || {
                        card.with_reader_session(&reader, |session, status| {
                            let outcome = op(session, status.full_serial, effective_serial)?;
                            Ok((status.full_serial, outcome))
                        })
                    })
                    .await
                    .map_err(|err| crate::Error::Other(Box::new(err)))?
                }
            },
            |reader| async move {
                self.disconnect_reader(reader).await;
            },
        )
        .await
    }

    pub(crate) async fn card_status(&self) -> Result<OpenPgpCardStatus, crate::Error> {
        let card = self.clone();
        tokio::task::spawn_blocking(move || {
            let readers = card.matching_readers_sync()?;
            for reader in readers {
                match card.with_reader_session(&reader, |_session, status| Ok(status.clone())) {
                    Ok(status) => {
                        card.serial_map.record(status.full_serial, &reader);
                        if card.filter.matches_serial(status.full_serial) {
                            return Ok(status);
                        }
                    }
                    Err(err) if is_openpgp_skippable_error(&err) => {
                        tracing::debug!(
                            reader = %reader,
                            "skipping reader during OpenPGP status lookup: {err}"
                        );
                        if err.is_transport_error() {
                            card.disconnect_reader_sync(&reader);
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(TransportError::NoOpenPgpApplet.into())
        })
        .await
        .map_err(|err| crate::Error::Other(Box::new(err)))?
    }

    pub(crate) async fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
        let mode = match self.backend {
            OpenPgpBackend::Ephemeral => ConnectionMode::Ephemeral,
            OpenPgpBackend::Persistent(_) => ConnectionMode::Persistent,
        };
        tracing::debug!(connection_mode = ?mode, "requesting OpenPGP keys");
        let card = self.clone();
        let slots = slots.to_vec();
        tokio::task::spawn_blocking(move || {
            let readers = card.matching_readers_sync()?;
            let mut all_keys = Vec::new();
            for reader in readers {
                match card.with_reader_session(&reader, |session, status| {
                    let status_view = OpenPgpStatusView::from(status);
                    let keys = list_keys_in_session(session, &status_view, &slots)?;
                    Ok((status.full_serial, keys))
                }) {
                    Ok((serial, keys)) => {
                        card.serial_map.record(serial, &reader);
                        if card.filter.matches_serial(serial) {
                            all_keys.extend(keys);
                        }
                    }
                    Err(err) if is_openpgp_skippable_error(&err) => {
                        tracing::debug!(
                            reader = %reader,
                            "skipping reader during OpenPGP key scan: {err}"
                        );
                        if err.is_transport_error() {
                            card.disconnect_reader_sync(&reader);
                        }
                    }
                    Err(err) => {
                        tracing::warn!(
                            reader = %reader,
                            "failed to list OpenPGP keys on reader: {err}"
                        );
                    }
                }
            }
            Ok(all_keys)
        })
        .await
        .map_err(|err| crate::Error::Other(Box::new(err)))?
    }

    pub(crate) async fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Option<u128>,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        let pin_provider = Arc::clone(&self.pin_provider);
        let data = data.to_vec();
        let prompt_desc = prompt_desc.map(ToOwned::to_owned);
        let prompt_env = prompt_env.cloned();
        self.run_card_op(expected_serial, move |session, current_serial, expected| {
            sign_raw_in_session(
                session,
                slot,
                current_serial,
                expected,
                &data,
                pin_provider.as_ref(),
                prompt_desc.as_deref(),
                prompt_env.as_ref(),
            )
        })
        .await
    }

    pub(crate) async fn decrypt_rsa(
        &self,
        expected_serial: Option<u128>,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        let pin_provider = Arc::clone(&self.pin_provider);
        let cryptogram = cryptogram.to_vec();
        let prompt_desc = prompt_desc.map(ToOwned::to_owned);
        let prompt_env = prompt_env.cloned();
        self.run_card_op(expected_serial, move |session, current_serial, expected| {
            decrypt_rsa_in_session(
                session,
                current_serial,
                expected,
                &cryptogram,
                pin_provider.as_ref(),
                prompt_desc.as_deref(),
                prompt_env.as_ref(),
            )
        })
        .await
    }

    pub(crate) async fn decrypt_ecdh(
        &self,
        expected_serial: Option<u128>,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        let pin_provider = Arc::clone(&self.pin_provider);
        let ephemeral_point = ephemeral_point.to_vec();
        let prompt_desc = prompt_desc.map(ToOwned::to_owned);
        let prompt_env = prompt_env.cloned();
        self.run_card_op(expected_serial, move |session, current_serial, expected| {
            decrypt_ecdh_in_session(
                session,
                current_serial,
                expected,
                &ephemeral_point,
                pin_provider.as_ref(),
                prompt_desc.as_deref(),
                prompt_env.as_ref(),
            )
        })
        .await
    }
}

fn is_openpgp_stale_apdu_error(err: &crate::Error) -> bool {
    let crate::Error::Other(inner) = err else {
        return false;
    };
    matches!(
        inner.downcast_ref::<TransportError>(),
        Some(TransportError::Apdu {
            sw1: 0x6A,
            sw2: 0x88,
            ..
        })
    )
}

fn list_keys_in_session(
    session: &mut (impl OpenPgpSlotSession + ?Sized),
    status: &OpenPgpStatusView<'_>,
    slots: &[KeyCrt],
) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
    let mut keys = Vec::new();
    for &slot in slots {
        match read_slot_key(session, status, slot) {
            Ok(Some(key)) => keys.push(key),
            Ok(None) => {}
            Err(err) if err.is_transport_error() => return Err(err),
            Err(err) => {
                tracing::warn!("failed to read OpenPGP slot {slot:?}: {err}");
            }
        }
    }
    Ok(keys)
}

fn read_slot_key(
    session: &mut (impl OpenPgpSlotSession + ?Sized),
    status: &OpenPgpStatusView<'_>,
    slot: KeyCrt,
) -> Result<Option<OpenPgpKeyInfo>, crate::Error> {
    let (raw_attrs, fingerprint) = match slot {
        KeyCrt::Sign => (status.sig_attrs, status.fingerprint_sig),
        KeyCrt::Decrypt => (status.dec_attrs, status.fingerprint_dec),
        KeyCrt::Auth => (status.aut_attrs, status.fingerprint_aut),
    };

    if raw_attrs.is_empty() {
        return Ok(None);
    }

    let attrs = match pgp::parse_algorithm_attributes(raw_attrs) {
        Ok(attrs) => attrs,
        Err(pgp::ParseError::UnsupportedAlgorithm) => return Ok(None),
        Err(err) => return Err(crate::Error::Other(Box::new(err))),
    };

    let public_key = match session.read_public_key(slot) {
        Ok(key) => key,
        Err(
            TransportError::OpenPgpParse(_)
            | TransportError::Apdu {
                sw1: 0x6A,
                sw2: 0x88,
                ..
            },
        ) => return Ok(None),
        Err(err) => return Err(err.into()),
    };

    Ok(Some(OpenPgpKeyInfo {
        slot,
        attrs,
        public_key,
        fingerprint,
        aid: status.aid.to_vec(),
        serial: status.serial,
        full_serial: status.full_serial,
    }))
}

trait OpenPgpOps {
    fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError>;
    fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError>;
}

trait OpenPgpSlotSession: OpenPgpOps {
    fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError>;
}

impl OpenPgpOps for OpenPgpSession {
    fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
        Self::verify_pin(self, pw_ref, pin)
    }

    fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::sign(self, digest_info)
    }

    fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::internal_authenticate(self, auth_input)
    }

    fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::decrypt(self, cryptogram)
    }

    fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
        Self::decrypt_ecdh(self, ephemeral_point)
    }
}

impl OpenPgpSlotSession for OpenPgpSession {
    fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError> {
        Self::read_public_key(self, crt)
    }
}

fn is_openpgp_wrong_pin(err: &TransportError) -> bool {
    matches!(
        err,
        TransportError::OpenPgpPinRejected {
            tries_remaining: Some(1..),
        } | TransportError::Apdu {
            sw1: 0x63,
            sw2: 0xC1..=0xCF,
            ..
        }
    )
}

fn classify_openpgp_verify(
    res: Result<(), TransportError>,
) -> Result<PinVerifyResult, crate::Error> {
    match res {
        Ok(()) => Ok(PinVerifyResult::Accepted),
        Err(err) if is_openpgp_wrong_pin(&err) => Ok(PinVerifyResult::Rejected(err.into())),
        Err(err) => Err(err.into()),
    }
}

fn execute_with_pin<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    serial: u128,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
    mut op: impl FnMut(&mut S) -> Result<Vec<u8>, TransportError>,
) -> Result<Option<Vec<u8>>, crate::Error> {
    match op(ops) {
        Ok(out) => Ok(Some(out)),
        Err(TransportError::Apdu {
            sw1: 0x69,
            sw2: 0x82,
            ..
        }) => {
            if !pin_provider.verify_pin(
                PinRequest {
                    applet: Applet::OpenPgp,
                    serial,
                    allow_cache: true,
                    description: prompt_desc,
                    env: prompt_env,
                },
                &mut |pin| classify_openpgp_verify(ops.verify_pin(pw_ref, pin)),
            )? {
                return Ok(None);
            }
            Ok(Some(op(ops)?))
        }
        Err(err) => Err(err.into()),
    }
}

#[expect(clippy::too_many_arguments)]
fn execute_checked<S: OpenPgpOps + ?Sized>(
    ops: &mut S,
    pw_ref: u8,
    current_serial: u128,
    expected_serial: Option<u128>,
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
    op: impl FnMut(&mut S) -> Result<Vec<u8>, TransportError>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    if let Some(expected) = expected_serial
        && current_serial != expected
    {
        tracing::debug!(
            expected_serial = expected,
            current_serial,
            "OpenPGP card serial changed"
        );
        return Ok(CardOperationOutcome::NotFound);
    }

    match execute_with_pin(
        ops,
        pw_ref,
        current_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        op,
    ) {
        Ok(Some(output)) => Ok(CardOperationOutcome::Completed(output)),
        Ok(None) => Ok(CardOperationOutcome::UserCancelled),
        Err(err) if is_openpgp_stale_apdu_error(&err) => {
            tracing::debug!("OpenPGP card operation failed with stale APDU error: {err}");
            Ok(CardOperationOutcome::NotFound)
        }
        Err(err) => Err(err),
    }
}

#[expect(clippy::too_many_arguments)]
fn sign_raw_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    slot: KeyCrt,
    current_serial: u128,
    expected_serial: Option<u128>,
    data: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    let pw_ref = match slot {
        KeyCrt::Sign => PW1_SIGN,
        KeyCrt::Auth => PW1_OTHER,
        KeyCrt::Decrypt => {
            return Err(crate::Error::Other(
                "OpenPGP decrypt slot cannot be used for signing".into(),
            ));
        }
    };

    execute_checked(
        ops,
        pw_ref,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| match slot {
            KeyCrt::Sign => s.sign(data),
            KeyCrt::Auth => s.internal_authenticate(data),
            KeyCrt::Decrypt => unreachable!(),
        },
    )
}

fn decrypt_rsa_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    current_serial: u128,
    expected_serial: Option<u128>,
    cryptogram: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    execute_checked(
        ops,
        PW1_OTHER,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| s.decrypt(cryptogram),
    )
}

fn decrypt_ecdh_in_session(
    ops: &mut (impl OpenPgpOps + ?Sized),
    current_serial: u128,
    expected_serial: Option<u128>,
    ephemeral_point: &[u8],
    pin_provider: &dyn PinProvider,
    prompt_desc: Option<&str>,
    prompt_env: Option<&PinentryEnv>,
) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
    execute_checked(
        ops,
        PW1_OTHER,
        current_serial,
        expected_serial,
        pin_provider,
        prompt_desc,
        prompt_env,
        |s| s.decrypt_ecdh(ephemeral_point),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        CardOperationOutcome, OpenPgpOps, OpenPgpSlotSession, OpenPgpStatusView,
        decrypt_ecdh_in_session, decrypt_rsa_in_session, execute_with_pin, list_keys_in_session,
        sign_raw_in_session,
    };
    use crate::{
        pin_cache::MemoryCachedPinProvider,
        pinentry::{
            Applet, DirectPinProvider, ExternalCachedPinProvider, PinPromptOptions, PinProvider,
            Pinentry, PinentryEnv,
        },
    };
    use keyroost_openpgp::{
        AlgorithmAttributes, Curve, EccKind, KeyCrt, PW1_OTHER, PW1_SIGN, PublicKey,
    };
    use keyroost_transport::TransportError;
    use ssh_agent_lib::secrecy::{ExposeSecret, SecretBox};
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
        time::Duration,
    };

    fn secret(pin: &str) -> SecretBox<str> {
        SecretBox::from(Box::<str>::from(pin))
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct PromptCall {
        allow_external_cache: bool,
        error: Option<String>,
        description: Option<String>,
        env: Option<PinentryEnv>,
    }

    struct MockPinentry {
        default_pin: Option<&'static str>,
        responses: Mutex<VecDeque<Option<&'static str>>>,
        calls: Mutex<Vec<PromptCall>>,
    }

    impl MockPinentry {
        fn new(pin: Option<&'static str>) -> Self {
            Self {
                default_pin: pin,
                responses: Mutex::new(VecDeque::new()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn with_responses(responses: impl IntoIterator<Item = Option<&'static str>>) -> Self {
            Self {
                default_pin: None,
                responses: Mutex::new(responses.into_iter().collect()),
                calls: Mutex::new(Vec::new()),
            }
        }

        fn prompts(&self) -> usize {
            self.calls.lock().unwrap().len()
        }

        fn calls(&self) -> Vec<(bool, Option<String>)> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| (c.allow_external_cache, c.error.clone()))
                .collect()
        }

        fn full_calls(&self) -> Vec<PromptCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Pinentry for MockPinentry {
        fn prompt_pin(
            &self,
            _applet: Applet,
            _serial: u128,
            options: PinPromptOptions<'_>,
        ) -> Result<Option<SecretBox<str>>, crate::Error> {
            self.calls.lock().unwrap().push(PromptCall {
                allow_external_cache: options.allow_external_cache,
                error: options.error.map(ToOwned::to_owned),
                description: options.description.map(ToOwned::to_owned),
                env: options.env.cloned(),
            });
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

    struct MockOps {
        verified: bool,
        verified_refs: Vec<u8>,
        verified_pins: Vec<Vec<u8>>,
        signs: usize,
        authenticates: usize,
        rsa_decrypts: usize,
        ecdh_decrypts: usize,
        last_input: Vec<u8>,
        result: Vec<u8>,
        error: Option<fn() -> TransportError>,
        verify_handler: VerifyHandler,
    }

    impl MockOps {
        fn new(verified: bool, result: Vec<u8>) -> Self {
            Self {
                verified,
                verified_refs: Vec::new(),
                verified_pins: Vec::new(),
                signs: 0,
                authenticates: 0,
                rsa_decrypts: 0,
                ecdh_decrypts: 0,
                last_input: Vec::new(),
                result,
                error: None,
                verify_handler: |pin| {
                    if pin == b"123456" {
                        Ok(())
                    } else {
                        Err(TransportError::OpenPgpPinRejected {
                            tries_remaining: Some(2),
                        })
                    }
                },
            }
        }
    }

    impl OpenPgpOps for MockOps {
        fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
            self.verified_refs.push(pw_ref);
            self.verified_pins.push(pin.to_vec());
            (self.verify_handler)(pin)?;
            self.verified = true;
            Ok(())
        }

        fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.signs += 1;
            self.last_input = digest_info.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:CDS",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }

        fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.authenticates += 1;
            self.last_input = auth_input.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "INTERNAL AUTHENTICATE",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }

        fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.rsa_decrypts += 1;
            self.last_input = cryptogram.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:DECIPHER",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }

        fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ecdh_decrypts += 1;
            self.last_input = ephemeral_point.to_vec();
            if let Some(err) = self.error {
                return Err(err());
            }
            if !self.verified {
                return Err(TransportError::Apdu {
                    label: "PSO:DECIPHER",
                    sw1: 0x69,
                    sw2: 0x82,
                });
            }
            Ok(self.result.clone())
        }
    }

    fn sign_with_pin_helper(
        ops: &mut impl OpenPgpOps,
        slot: KeyCrt,
        prepared: &[u8],
        serial: u128,
        pin_provider: &dyn PinProvider,
    ) -> Result<Option<Vec<u8>>, crate::Error> {
        let pw_ref = match slot {
            KeyCrt::Sign => PW1_SIGN,
            KeyCrt::Auth => PW1_OTHER,
            KeyCrt::Decrypt => {
                return Err(crate::Error::Other(
                    "OpenPGP decrypt slot cannot be used for signing".into(),
                ));
            }
        };
        execute_with_pin(
            ops,
            pw_ref,
            serial,
            pin_provider,
            None,
            None,
            |s| match slot {
                KeyCrt::Sign => s.sign(prepared),
                KeyCrt::Auth => s.internal_authenticate(prepared),
                KeyCrt::Decrypt => unreachable!(),
            },
        )
    }

    #[test]
    fn already_verified_card_signs_without_prompting() {
        let mut signer = MockOps::new(true, vec![1, 2, 3]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res =
            sign_with_pin_helper(&mut signer, KeyCrt::Sign, b"digest", 1234, &provider).unwrap();

        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verified_refs, [] as [u8; 0]);
        assert_eq!(signer.signs, 1);
        assert_eq!(signer.authenticates, 0);

        let mut auth_signer = MockOps::new(true, vec![4, 5, 6]);
        let auth_provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let auth_res = sign_with_pin_helper(
            &mut auth_signer,
            KeyCrt::Auth,
            b"digest",
            1234,
            &auth_provider,
        )
        .unwrap();

        assert_eq!(auth_res, Some(vec![4, 5, 6]));
        assert_eq!(auth_provider.pinentry().prompts(), 0);
        assert_eq!(auth_signer.verified_refs, [] as [u8; 0]);
        assert_eq!(auth_signer.signs, 0);
        assert_eq!(auth_signer.authenticates, 1);
    }

    #[test]
    fn sign_slot_verifies_pw1_sign_and_retries_pso_sign() {
        let mut signer = MockOps::new(false, vec![1, 2, 3]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res =
            sign_with_pin_helper(&mut signer, KeyCrt::Sign, b"digest", 1234, &provider).unwrap();

        assert_eq!(res, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, vec![PW1_SIGN]);
        assert_eq!(signer.signs, 2);
        assert_eq!(signer.authenticates, 0);
    }

    #[test]
    fn auth_slot_verifies_pw1_other_and_retries_internal_authenticate() {
        let mut signer = MockOps::new(false, vec![4, 5, 6]);
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let res =
            sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider).unwrap();

        assert_eq!(res, Some(vec![4, 5, 6]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, vec![PW1_OTHER]);
        assert_eq!(signer.signs, 0);
        assert_eq!(signer.authenticates, 2);
    }

    #[test]
    fn cancelled_pin_returns_none_without_verifying() {
        let mut signer = MockOps::new(false, vec![7, 8, 9]);
        let provider = DirectPinProvider::new(MockPinentry::new(None));
        let res =
            sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider).unwrap();

        assert_eq!(res, None);
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, [] as [u8; 0]);
        assert_eq!(signer.signs, 0);
        assert_eq!(signer.authenticates, 1);
    }

    #[test]
    fn non_security_error_propagates_without_prompting() {
        let mut signer = MockOps::new(false, vec![]);
        signer.error = Some(|| TransportError::Apdu {
            label: "INTERNAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x88,
        });
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));

        let err = sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider)
            .unwrap_err();

        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().prompts(), 0);
        assert_eq!(signer.verified_refs, [] as [u8; 0]);
        assert_eq!(signer.signs, 0);
        assert_eq!(signer.authenticates, 1);
    }

    #[tokio::test]
    async fn cache_miss_inserts_pin_and_second_sign_hits_cache_and_refreshes_ttl() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let mut signer1 = MockOps::new(false, vec![1, 2, 3]);
        let res1 =
            sign_with_pin_helper(&mut signer1, KeyCrt::Sign, b"digest", 1234, &provider).unwrap();

        assert_eq!(res1, Some(vec![1, 2, 3]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer1.verified_refs, vec![PW1_SIGN]);
        assert_eq!(
            provider
                .cached_pin(Applet::OpenPgp, 1234)
                .as_ref()
                .map(ExposeSecret::expose_secret),
            Some("123456")
        );
        let expires_before = provider.expires_at(Applet::OpenPgp, 1234).unwrap();

        std::thread::sleep(Duration::from_millis(2));

        let mut signer2 = MockOps::new(false, vec![4, 5, 6]);
        let res2 =
            sign_with_pin_helper(&mut signer2, KeyCrt::Auth, b"digest", 1234, &provider).unwrap();

        assert_eq!(res2, Some(vec![4, 5, 6]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer2.verified_refs, vec![PW1_OTHER]);
        assert_eq!(signer2.verified_pins, vec![b"123456".to_vec()]);
        let expires_after = provider.expires_at(Applet::OpenPgp, 1234).unwrap();
        assert!(expires_after > expires_before);
    }

    #[tokio::test]
    async fn fresh_prompt_verify_failure_does_not_cache_wrong_pin() {
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("000000")),
            Duration::from_secs(60),
            None,
        );
        let mut signer = MockOps::new(false, vec![1, 2, 3]);

        let err = sign_with_pin_helper(&mut signer, KeyCrt::Sign, b"digest", 1234, &provider)
            .unwrap_err();

        assert!(matches!(err, crate::Error::Other(_)));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, vec![PW1_SIGN]);
        assert!(provider.cached_pin(Applet::OpenPgp, 1234).is_none());
    }

    #[tokio::test]
    async fn wrong_cached_pin_evicts_reprompts_and_caches_new_pin() {
        let wrong_pin_handlers: [VerifyHandler; 2] = [
            |pin| {
                if pin == b"123456" {
                    Ok(())
                } else {
                    Err(TransportError::OpenPgpPinRejected {
                        tries_remaining: Some(2),
                    })
                }
            },
            |pin| {
                if pin == b"123456" {
                    Ok(())
                } else {
                    Err(TransportError::Apdu {
                        label: "openpgp verify",
                        sw1: 0x63,
                        sw2: 0xC2,
                    })
                }
            },
        ];

        for handler in wrong_pin_handlers {
            let (provider, _sweeper) = MemoryCachedPinProvider::new(
                MockPinentry::new(Some("123456")),
                Duration::from_secs(60),
                None,
            );
            provider.seed_pin(Applet::OpenPgp, 1234, secret("stale1"));

            let mut signer = MockOps::new(false, vec![9, 8, 7]);
            signer.verify_handler = handler;

            let res = sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider)
                .unwrap();

            assert_eq!(res, Some(vec![9, 8, 7]));
            assert_eq!(provider.pinentry().prompts(), 1);
            assert_eq!(signer.verified_refs, vec![PW1_OTHER, PW1_OTHER]);
            assert_eq!(
                signer.verified_pins,
                vec![b"stale1".to_vec(), b"123456".to_vec()]
            );
            assert_eq!(
                provider
                    .cached_pin(Applet::OpenPgp, 1234)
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
        provider.seed_pin(Applet::OpenPgp, 1234, secret("stale1"));

        let mut signer = MockOps::new(false, vec![9, 8, 7]);

        let res =
            sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider).unwrap();

        assert_eq!(res, None);
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(signer.verified_refs, vec![PW1_OTHER]);
        assert!(provider.cached_pin(Applet::OpenPgp, 1234).is_none());
    }

    #[tokio::test]
    async fn non_wrong_pin_error_on_cache_hit_evicts_without_reprompting() {
        let fatal_handlers: [VerifyHandler; 5] = [
            |_| {
                Err(TransportError::OpenPgpPinRejected {
                    tries_remaining: Some(0),
                })
            },
            |_| {
                Err(TransportError::OpenPgpPinRejected {
                    tries_remaining: None,
                })
            },
            |_| {
                Err(TransportError::Apdu {
                    label: "openpgp verify",
                    sw1: 0x69,
                    sw2: 0x83,
                })
            },
            |_| {
                Err(TransportError::Apdu {
                    label: "openpgp verify",
                    sw1: 0x63,
                    sw2: 0xC0,
                })
            },
            |_| Err(TransportError::NoOpenPgpApplet),
        ];

        for handler in fatal_handlers {
            let (provider, _sweeper) = MemoryCachedPinProvider::new(
                MockPinentry::new(Some("123456")),
                Duration::from_secs(60),
                None,
            );
            provider.seed_pin(Applet::OpenPgp, 1234, secret("123456"));

            let mut signer = MockOps::new(false, vec![9, 8, 7]);
            signer.verify_handler = handler;

            let err = sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider)
                .unwrap_err();

            assert!(matches!(err, crate::Error::Other(_)));
            assert_eq!(provider.pinentry().prompts(), 0);
            assert_eq!(signer.verified_refs, vec![PW1_OTHER]);
            assert!(provider.cached_pin(Applet::OpenPgp, 1234).is_none());
        }
    }

    #[test]
    fn external_cache_wrong_pin_retries_once_without_external_cache_and_with_error() {
        let provider = ExternalCachedPinProvider::new(MockPinentry::with_responses([
            Some("stale1"),
            Some("123456"),
        ]));
        let mut signer = MockOps::new(false, vec![4, 5, 6]);

        let res =
            sign_with_pin_helper(&mut signer, KeyCrt::Auth, b"digest", 1234, &provider).unwrap();

        assert_eq!(res, Some(vec![4, 5, 6]));
        assert_eq!(
            provider.pinentry().calls(),
            vec![(true, None), (false, Some("Incorrect PIN".to_owned()))]
        );
        assert_eq!(signer.verified_refs, vec![PW1_OTHER, PW1_OTHER]);
        assert_eq!(
            signer.verified_pins,
            vec![b"stale1".to_vec(), b"123456".to_vec()]
        );
    }

    #[derive(Debug, PartialEq, Eq)]
    enum MockErr {
        App,
        Transport,
    }

    impl MockErr {
        fn is_transport(&self) -> bool {
            matches!(self, Self::Transport)
        }
    }

    struct MockSession {
        id: usize,
        active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Drop for MockSession {
        fn drop(&mut self) {
            self.active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    #[test]
    fn persistent_slot_lazily_opens_and_reads_status_once() {
        let slot = super::PersistentSlot::<MockSession, usize>::new();
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut opens = 0usize;

        let open = |opens: &mut usize| {
            *opens += 1;
            active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, MockErr>((
                MockSession {
                    id: *opens,
                    active: std::sync::Arc::clone(&active),
                },
                *opens * 100,
            ))
        };

        let first = slot
            .with_session(
                || open(&mut opens),
                MockErr::is_transport,
                |sess, &status| Ok((sess.id, status)),
            )
            .unwrap();
        let second = slot
            .with_session(
                || open(&mut opens),
                MockErr::is_transport,
                |sess, &status| Ok((sess.id, status)),
            )
            .unwrap();

        assert_eq!(first, (1, 100));
        assert_eq!(second, (1, 100));
        assert_eq!(opens, 1);
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn persistent_slot_keeps_session_on_non_transport_error() {
        let slot = super::PersistentSlot::<MockSession, usize>::new();
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut opens = 0usize;

        let mut open_fn = || {
            opens += 1;
            active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, MockErr>((
                MockSession {
                    id: opens,
                    active: std::sync::Arc::clone(&active),
                },
                opens,
            ))
        };

        assert_eq!(
            slot.with_session(&mut open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(1)
        );
        assert_eq!(
            slot.with_session(&mut open_fn, MockErr::is_transport, |_, _| Err::<usize, _>(
                MockErr::App
            )),
            Err(MockErr::App)
        );
        assert_eq!(
            slot.with_session(&mut open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(1)
        );
        assert_eq!(opens, 1);
    }

    #[test]
    fn persistent_slot_drops_and_reopens_session_on_transport_error() {
        let slot = super::PersistentSlot::<MockSession, usize>::new();
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut opens = 0usize;

        let mut open_fn = || {
            opens += 1;
            active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, MockErr>((
                MockSession {
                    id: opens,
                    active: std::sync::Arc::clone(&active),
                },
                opens,
            ))
        };

        assert_eq!(
            slot.with_session(&mut open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(1)
        );
        assert_eq!(
            slot.with_session(&mut open_fn, MockErr::is_transport, |_, _| Err::<usize, _>(
                MockErr::Transport
            )),
            Err(MockErr::Transport)
        );
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            slot.with_session(&mut open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(2)
        );
        assert_eq!(opens, 2);
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn persistent_slot_disconnect_and_clone_share_state() {
        let slot_a = super::PersistentSlot::<MockSession, usize>::new();
        let slot_b = slot_a.clone();
        let active = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let opens = std::cell::Cell::new(0usize);

        let open_fn = || {
            let next = opens.get() + 1;
            opens.set(next);
            active.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok::<_, MockErr>((
                MockSession {
                    id: next,
                    active: std::sync::Arc::clone(&active),
                },
                next,
            ))
        };

        assert_eq!(
            slot_a.with_session(open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(1)
        );
        assert_eq!(
            slot_b.with_session(open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(1)
        );
        assert_eq!(opens.get(), 1);

        slot_b.disconnect();
        assert_eq!(active.load(std::sync::atomic::Ordering::SeqCst), 0);

        assert_eq!(
            slot_a.with_session(open_fn, MockErr::is_transport, |s, _| Ok(s.id)),
            Ok(2)
        );
        assert_eq!(opens.get(), 2);
    }

    struct MockSlotSession {
        ops: MockOps,
        pubkey_reads: Vec<KeyCrt>,
        sign_key: Option<PublicKey>,
        decrypt_key: Option<PublicKey>,
        auth_key: Option<PublicKey>,
    }

    impl MockSlotSession {
        fn new(verified: bool, result: Vec<u8>) -> Self {
            Self {
                ops: MockOps::new(verified, result),
                pubkey_reads: Vec::new(),
                sign_key: None,
                decrypt_key: None,
                auth_key: None,
            }
        }
    }

    impl OpenPgpOps for MockSlotSession {
        fn verify_pin(&mut self, pw_ref: u8, pin: &[u8]) -> Result<(), TransportError> {
            self.ops.verify_pin(pw_ref, pin)
        }

        fn sign(&mut self, digest_info: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.sign(digest_info)
        }

        fn internal_authenticate(&mut self, auth_input: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.internal_authenticate(auth_input)
        }

        fn decrypt(&mut self, cryptogram: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.decrypt(cryptogram)
        }

        fn decrypt_ecdh(&mut self, ephemeral_point: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.ops.decrypt_ecdh(ephemeral_point)
        }
    }

    impl OpenPgpSlotSession for MockSlotSession {
        fn read_public_key(&mut self, crt: KeyCrt) -> Result<PublicKey, TransportError> {
            self.pubkey_reads.push(crt);
            let key = match crt {
                KeyCrt::Sign => self.sign_key.clone(),
                KeyCrt::Decrypt => self.decrypt_key.clone(),
                KeyCrt::Auth => self.auth_key.clone(),
            };
            key.ok_or(TransportError::Apdu {
                label: "GET PUBLIC KEY",
                sw1: 0x6A,
                sw2: 0x88,
            })
        }
    }

    #[test]
    fn list_keys_discovers_all_three_slots_including_decrypt() {
        // EdDSA (0x16) + Ed25519 OID (1.3.6.1.4.1.11591.15.1)
        let ed25519_raw = [0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
        // ECDH (0x12) + X25519 OID (1.3.6.1.4.1.3029.1.5.1)
        let x25519_raw = [
            0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
        ];

        let aid = [
            0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0x01, 0x02, 0x03, 0x04,
            0x00, 0x00,
        ];
        let status = OpenPgpStatusView {
            aid: &aid,
            sig_attrs: &ed25519_raw,
            dec_attrs: &x25519_raw,
            aut_attrs: &ed25519_raw,
            fingerprint_sig: [0x11; 20],
            fingerprint_dec: [0x22; 20],
            fingerprint_aut: [0x33; 20],
            serial: Some(0x0102_0304),
            full_serial: 0x0102_0304,
        };

        let mut session = MockSlotSession::new(true, vec![]);
        session.sign_key = Some(PublicKey::Ecc {
            point: vec![0xA1; 32],
        });
        session.decrypt_key = Some(PublicKey::Ecc {
            point: vec![0xB2; 32],
        });
        session.auth_key = Some(PublicKey::Ecc {
            point: vec![0xC3; 32],
        });

        let keys = list_keys_in_session(
            &mut session,
            &status,
            &[KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth],
        )
        .unwrap();

        assert_eq!(
            session.pubkey_reads,
            vec![KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth]
        );
        assert_eq!(keys.len(), 3);

        assert_eq!(keys[0].slot, KeyCrt::Sign);
        assert_eq!(keys[0].fingerprint, [0x11; 20]);
        assert_eq!(keys[0].aid, aid);
        assert_eq!(keys[0].serial, Some(0x0102_0304));
        assert_eq!(keys[0].full_serial, 0x0102_0304);
        assert_eq!(
            keys[0].attrs,
            AlgorithmAttributes::Ecc {
                kind: EccKind::EdDsa,
                curve: Curve::Ed25519,
                import_with_public_key: false,
            }
        );

        assert_eq!(keys[1].slot, KeyCrt::Decrypt);
        assert_eq!(keys[1].fingerprint, [0x22; 20]);
        assert_eq!(
            keys[1].attrs,
            AlgorithmAttributes::Ecc {
                kind: EccKind::Ecdh,
                curve: Curve::X25519,
                import_with_public_key: false,
            }
        );

        assert_eq!(keys[2].slot, KeyCrt::Auth);
        assert_eq!(keys[2].fingerprint, [0x33; 20]);
    }

    #[test]
    fn sign_raw_handles_serial_mismatch_stale_apdu_and_cancel() {
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let mut ops = MockOps::new(true, vec![0xBB; 64]);

        // Serial mismatch -> NotFound without signing
        let mismatch = sign_raw_in_session(
            &mut ops,
            KeyCrt::Auth,
            88,
            Some(77),
            b"challenge",
            &provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(mismatch, CardOperationOutcome::NotFound);
        assert_eq!(ops.authenticates, 0);

        // Stale APDU (6A88) -> NotFound
        let mut stale_ops = MockOps::new(true, vec![]);
        stale_ops.error = Some(|| TransportError::Apdu {
            label: "INTERNAL AUTHENTICATE",
            sw1: 0x6A,
            sw2: 0x88,
        });
        let stale = sign_raw_in_session(
            &mut stale_ops,
            KeyCrt::Auth,
            77,
            Some(77),
            b"challenge",
            &provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(stale, CardOperationOutcome::NotFound);

        // User cancel -> UserCancelled
        let mut cancel_ops = MockOps::new(false, vec![0xBB; 64]);
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        let cancelled = sign_raw_in_session(
            &mut cancel_ops,
            KeyCrt::Auth,
            77,
            Some(77),
            b"challenge",
            &cancel_provider,
            None,
            None,
        )
        .unwrap();
        assert_eq!(cancelled, CardOperationOutcome::UserCancelled);
        assert_eq!(cancel_provider.pinentry().prompts(), 1);
    }

    #[test]
    fn decrypt_rsa_verifies_pw1_other_forwards_prompt_context_and_returns_plaintext() {
        let mut ops = MockOps::new(false, b"recovered-session-key".to_vec());
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let env = PinentryEnv {
            ttyname: Some("/dev/pts/1".to_owned()),
            ..Default::default()
        };

        let outcome = decrypt_rsa_in_session(
            &mut ops,
            42,
            Some(42),
            b"rsa-cryptogram",
            &provider,
            Some("Decrypt message"),
            Some(&env),
        )
        .unwrap();

        assert_eq!(
            outcome,
            CardOperationOutcome::Completed(b"recovered-session-key".to_vec())
        );
        assert_eq!(ops.rsa_decrypts, 2);
        assert_eq!(ops.ecdh_decrypts, 0);
        assert_eq!(ops.last_input, b"rsa-cryptogram");
        assert_eq!(ops.verified_refs, vec![PW1_OTHER]);
        assert_eq!(
            provider.pinentry().full_calls(),
            vec![PromptCall {
                allow_external_cache: false,
                error: None,
                description: Some("Decrypt message".to_owned()),
                env: Some(env),
            }]
        );
    }

    #[test]
    fn decrypt_rsa_handles_serial_mismatch_stale_apdu_and_cancel() {
        let provider = DirectPinProvider::new(MockPinentry::new(Some("123456")));
        let mut ops = MockOps::new(true, b"plain".to_vec());

        assert_eq!(
            decrypt_rsa_in_session(&mut ops, 99, Some(42), b"ct", &provider, None, None).unwrap(),
            CardOperationOutcome::NotFound
        );
        assert_eq!(ops.rsa_decrypts, 0);

        let mut stale_ops = MockOps::new(true, vec![]);
        stale_ops.error = Some(|| TransportError::Apdu {
            label: "PSO:DECIPHER",
            sw1: 0x6A,
            sw2: 0x88,
        });
        assert_eq!(
            decrypt_rsa_in_session(&mut stale_ops, 42, Some(42), b"ct", &provider, None, None)
                .unwrap(),
            CardOperationOutcome::NotFound
        );

        let mut cancel_ops = MockOps::new(false, b"plain".to_vec());
        let cancel_provider = DirectPinProvider::new(MockPinentry::new(None));
        assert_eq!(
            decrypt_rsa_in_session(
                &mut cancel_ops,
                42,
                Some(42),
                b"ct",
                &cancel_provider,
                None,
                None,
            )
            .unwrap(),
            CardOperationOutcome::UserCancelled
        );
    }

    #[tokio::test]
    async fn decrypt_ecdh_verifies_pw1_other_and_returns_shared_secret() {
        let mut ops = MockOps::new(false, vec![0x55; 32]);
        let (provider, _sweeper) = MemoryCachedPinProvider::new(
            MockPinentry::new(Some("123456")),
            Duration::from_secs(60),
            None,
        );

        let outcome = decrypt_ecdh_in_session(
            &mut ops,
            77,
            Some(77),
            &[0x40; 33],
            &provider,
            Some("Decrypt ECDH"),
            None,
        )
        .unwrap();

        assert_eq!(outcome, CardOperationOutcome::Completed(vec![0x55; 32]));
        assert_eq!(ops.ecdh_decrypts, 2);
        assert_eq!(ops.rsa_decrypts, 0);
        assert_eq!(ops.last_input, vec![0x40; 33]);
        assert_eq!(ops.verified_refs, vec![PW1_OTHER]);
        assert_eq!(
            provider.pinentry().full_calls(),
            vec![PromptCall {
                allow_external_cache: false,
                error: None,
                description: Some("Decrypt ECDH".to_owned()),
                env: None,
            }]
        );

        // Second call hits PIN cache without re-prompting.
        let mut ops2 = MockOps::new(false, vec![0x66; 32]);
        let outcome2 = decrypt_ecdh_in_session(
            &mut ops2,
            77,
            Some(77),
            &[0x41; 33],
            &provider,
            Some("Decrypt ECDH"),
            None,
        )
        .unwrap();
        assert_eq!(outcome2, CardOperationOutcome::Completed(vec![0x66; 32]));
        assert_eq!(provider.pinentry().prompts(), 1);
        assert_eq!(ops2.verified_refs, vec![PW1_OTHER]);
    }

    // Ed25519 OpenPGP algorithm attributes: alg_id 0x16 + Ed25519 OID (9 bytes).
    const ED25519_ATTRS: &[u8] = &[0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
    // X25519 OpenPGP algorithm attributes: alg_id 0x12 + cv25519 OID (10 bytes).
    const X25519_ATTRS: &[u8] = &[
        0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
    ];

    #[derive(Clone)]
    struct MockOpenPgpReaderEntry {
        serial: u128,
        pubkey_byte: u8,
        sig_byte: u8,
        dec_byte: u8,
        expected_pin: Option<&'static str>,
        no_openpgp_applet: bool,
    }

    struct MockOpenPgpOpenerState {
        readers: Vec<(String, MockOpenPgpReaderEntry)>,
        open_counts: std::collections::HashMap<String, usize>,
        sign_calls: Vec<(String, u128)>,
        decrypt_calls: Vec<(String, u128)>,
        verify_calls: Vec<(String, u128)>,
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

        fn sign_calls(&self) -> Vec<(String, u128)> {
            self.state.lock().unwrap().sign_calls.clone()
        }

        fn decrypt_calls(&self) -> Vec<(String, u128)> {
            self.state.lock().unwrap().decrypt_calls.clone()
        }

        fn verify_calls(&self) -> Vec<(String, u128)> {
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
        ) -> Result<(super::BoxedOpenPgpSession, super::OpenPgpCardStatus), crate::Error> {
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
                serial: u32::try_from(entry.serial).ok(),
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
        serial: u128,
        pubkey_byte: u8,
        sig_byte: u8,
        dec_byte: u8,
    ) -> MockOpenPgpReaderEntry {
        MockOpenPgpReaderEntry {
            serial,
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
        assert_eq!(keys[0].full_serial, 0x1001);
        assert_eq!(keys[1].full_serial, 0x1001);
        assert_eq!(keys[2].full_serial, 0x2002);
        assert_eq!(keys[3].full_serial, 0x2002);
        assert_eq!(opener.open_count("Other Reader 01 00"), 0);

        // card_status deterministically selects the first matching OpenPGP reader.
        let status = card.card_status().await.unwrap();
        assert_eq!(status.reader, "Yubico YubiKey CCID 00 00");
        assert_eq!(status.full_serial, 0x1001);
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
            .sign_raw(KeyCrt::Auth, Some(0x2002), b"msg", None, None)
            .await
            .unwrap();
        assert_eq!(sig, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(
            opener.sign_calls(),
            vec![("Yubico YubiKey CCID 01 00".to_owned(), 0x2002)]
        );

        // Simulate reader index drift: card 0x2002 moves from 01 00 to 02 00.
        opener.set_readers(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a),
            ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
        ]);

        let dec = card
            .decrypt_ecdh(Some(0x2002), &[0x40; 32], None, None)
            .await
            .unwrap();
        assert_eq!(dec, CardOperationOutcome::Completed(vec![0x2B; 32]));
        assert_eq!(
            opener.decrypt_calls(),
            vec![("Yubico YubiKey CCID 02 00".to_owned(), 0x2002)]
        );
        assert_eq!(
            card.serial_map.get(0x2002).as_deref(),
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
        pin_provider.seed_pin(Applet::OpenPgp, 0x2002, secret("222222"));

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
            .sign_raw(KeyCrt::Auth, Some(0x2002), b"msg", None, None)
            .await
            .unwrap();
        assert_eq!(outcome, CardOperationOutcome::NotFound);
        assert_eq!(opener.verify_calls(), Vec::<(String, u128)>::new());
        assert_eq!(opener.sign_calls(), Vec::<(String, u128)>::new());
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
            .sign_raw(KeyCrt::Auth, Some(0x1001), b"msg-a", None, None)
            .await
            .unwrap();
        let sig_b = card
            .sign_raw(KeyCrt::Auth, Some(0x2002), b"msg-b", None, None)
            .await
            .unwrap();
        assert_eq!(sig_a, CardOperationOutcome::Completed(vec![0xAA; 64]));
        assert_eq!(sig_b, CardOperationOutcome::Completed(vec![0xBB; 64]));
        assert_eq!(opener.open_count("Yubico YubiKey CCID 00 00"), 1);
        assert_eq!(opener.open_count("Yubico YubiKey CCID 01 00"), 1);

        // Disconnect tears down both persistent sessions and clears the serial map.
        card.disconnect().await;
        assert_eq!(card.serial_map.get(0x1001), None);
        assert_eq!(card.serial_map.get(0x2002), None);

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
            super::CardFilter::new(None, Some(0x2002)),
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
        assert!(keys.iter().all(|key| key.full_serial == 0x2002));
        let status = card.card_status().await.unwrap();
        assert_eq!(status.full_serial, 0x2002);
        assert_eq!(status.reader, "Yubico YubiKey CCID 01 00");

        // Targeting non-pinned serial 0x1001 returns NotFound without touching pinentry.
        let mismatch = card
            .sign_raw(KeyCrt::Auth, Some(0x1001), b"msg", None, None)
            .await
            .unwrap();
        assert_eq!(mismatch, CardOperationOutcome::NotFound);
        assert_eq!(pin_provider.pinentry().prompts(), 0);
        assert_eq!(opener.verify_calls(), Vec::<(String, u128)>::new());

        // Moving pinned card 0x2002 to reader 02 00 still works (even with expected_serial = None).
        opener.set_readers(vec![
            ("Yubico YubiKey CCID 00 00".to_owned(), entry_a.clone()),
            ("Yubico YubiKey CCID 02 00".to_owned(), entry_b),
        ]);
        let dec = card
            .decrypt_ecdh(None, &[0x40; 32], None, None)
            .await
            .unwrap();
        assert_eq!(dec, CardOperationOutcome::Completed(vec![0x2B; 32]));
        assert_eq!(
            opener.decrypt_calls(),
            vec![("Yubico YubiKey CCID 02 00".to_owned(), 0x2002)]
        );

        // Unplugging pinned card 0x2002 leaves only 0x1001: list_keys is empty, card_status fails,
        // and sign_raw(None) returns NotFound without prompting or verifying PIN on 0x1001.
        opener.set_readers(vec![("Yubico YubiKey CCID 00 00".to_owned(), entry_a)]);
        let prompts_before = pin_provider.pinentry().prompts();
        let verifies_before = opener.verify_calls().len();
        assert!(card.list_keys(&[KeyCrt::Auth]).await.unwrap().is_empty());
        assert!(card.card_status().await.is_err());
        let missing = card
            .sign_raw(KeyCrt::Auth, None, b"msg2", None, None)
            .await
            .unwrap();
        assert_eq!(missing, CardOperationOutcome::NotFound);
        assert_eq!(pin_provider.pinentry().prompts(), prompts_before);
        assert_eq!(opener.verify_calls().len(), verifies_before);
    }
}

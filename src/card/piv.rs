use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};

use keyroost_piv::{KeyAlg, PinPolicy, PublicKey, Slot, fingerprint::AppletFingerprint};
use keyroost_transport::{PivSession, PivSessionState, PivStatus, TransportError};
use tokio::sync::oneshot;

use crate::{
    ConnectionMode,
    card::{
        CardFilter, CardOperationOutcome,
        discovery::{ReaderDiscovery, SerialReaderMap, SystemReaderDiscovery},
        pool::{ReaderPool, route_by_serial},
    },
    pinentry::{Applet, PinProvider, PinRequest, PinVerifyResult, PinentryEnv},
};

fn parse_yubikey_serial_str(serial: &str) -> Option<u128> {
    let parsed = serial.trim().parse::<u128>().ok()?;
    (parsed != 0).then_some(parsed)
}

/// Probe the `YubiKey` OTP applet for the hardware serial number outside of any
/// active PC/SC transaction.
///
/// `YubiKey` 4 (firmware 4.x) and NEO do not support PIV `GET SERIAL` (`INS 0xF8`),
/// so `keyroost-transport` <= 0.17 returns `PivStatus::serial == None` for them.
/// This manual probe can be removed once `smith-agent` bumps to a
/// `keyroost-transport` version containing
/// <https://github.com/framefilter/keyroost/pull/306>.
fn probe_yubikey_otp_serial(reader: &str) -> Option<u128> {
    if !reader.to_ascii_lowercase().contains("yubikey") {
        return None;
    }
    keyroost_transport::yubikey_ccid_serials()
        .ok()?
        .into_iter()
        .find(|entry| entry.reader_name == reader)
        .and_then(|entry| entry.serial)
        .and_then(|serial| parse_yubikey_serial_str(&serial))
}

fn resolve_piv_serial(
    status: &PivStatus,
    otp_fallback: Option<u128>,
) -> Result<u128, crate::Error> {
    if let Some(serial) = status.serial {
        return Ok(serial);
    }

    // `keyroost-piv` 0.14 classifies YubiKey 4 (firmware 4.x) as `Generic`
    // because its ATR historical bytes do not match `"yubikey"`. Since
    // `otp_fallback` is already gated on a YubiKey reader name and a
    // successful YubiKey OTP applet query, accept it for both `YubiKey` and
    // `Generic` fingerprints while still rejecting known non-YubiKey cards.
    if matches!(
        status.applet_fingerprint,
        AppletFingerprint::YubiKey | AppletFingerprint::Generic
    ) && let Some(serial) = otp_fallback
    {
        tracing::debug!(
            serial,
            fingerprint = ?status.applet_fingerprint,
            "resolved PIV card serial from YubiKey OTP applet fallback"
        );
        return Ok(serial);
    }

    Err(crate::Error::Other(
        "PIV card did not report a serial number".into(),
    ))
}

#[derive(Clone, Debug)]
pub(crate) struct PivKeyInfo {
    pub(crate) slot: Slot,
    pub(crate) key_alg: KeyAlg,
    pub(crate) public_key: PublicKey,
    pub(crate) serial: u128,
}

#[derive(Clone)]
struct PivConfig {
    slots: Vec<Slot>,
    pin_provider: Arc<dyn PinProvider>,
}

enum PivRequest {
    ListKeys {
        refresh: bool,
    },
    SignRaw {
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Option<u128>,
        prepared: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
    },
}

enum PivResponse {
    Keys(Vec<PivKeyInfo>),
    Signed(CardOperationOutcome<Vec<u8>>),
}

enum WorkerMessage<Req, Res, E> {
    Request {
        request: Req,
        reply: oneshot::Sender<Result<Res, E>>,
    },
    Disconnect {
        reply: oneshot::Sender<()>,
    },
}

type WorkerSender<Req, Res, E> = mpsc::Sender<WorkerMessage<Req, Res, E>>;

struct PersistentWorker<Req, Res, E> {
    sender: Arc<Mutex<Option<WorkerSender<Req, Res, E>>>>,
}

impl<Req, Res, E> Clone for PersistentWorker<Req, Res, E> {
    fn clone(&self) -> Self {
        Self {
            sender: Arc::clone(&self.sender),
        }
    }
}

impl<Req, Res, E> PersistentWorker<Req, Res, E> {
    fn new() -> Self {
        Self {
            sender: Arc::new(Mutex::new(None)),
        }
    }

    async fn send_request(
        &self,
        request: Req,
        spawn_worker: impl FnOnce(mpsc::Receiver<WorkerMessage<Req, Res, E>>),
        on_worker_gone: impl Fn(&'static str) -> E,
    ) -> Result<Res, E> {
        let tx = {
            let mut guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get_or_insert_with(|| {
                    let (tx, rx) = mpsc::channel();
                    spawn_worker(rx);
                    tx
                })
                .clone()
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(WorkerMessage::Request {
                request,
                reply: reply_tx,
            })
            .is_err()
        {
            *self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            return Err(on_worker_gone("PIV worker thread disconnected"));
        }

        reply_rx
            .await
            .map_err(|_| on_worker_gone("PIV worker thread dropped reply"))?
    }

    async fn disconnect(&self) {
        let tx = {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let Some(tx) = tx else {
            return;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(WorkerMessage::Disconnect { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }
}

enum TransactionExit {
    Disconnect(oneshot::Sender<()>),
    Closed,
    TransportError,
}

fn serve_in_transaction<Req, Res, E>(
    first_req: Req,
    first_reply: oneshot::Sender<Result<Res, E>>,
    rx: &mpsc::Receiver<WorkerMessage<Req, Res, E>>,
    mut handle: impl FnMut(Req) -> Result<Res, E>,
    is_fatal: impl Fn(&E) -> bool,
) -> TransactionExit {
    let mut pending = Some((first_req, first_reply));
    loop {
        let (req, reply) = match pending.take() {
            Some(pair) => pair,
            None => match rx.recv() {
                Ok(WorkerMessage::Request { request, reply }) => (request, reply),
                Ok(WorkerMessage::Disconnect { reply }) => {
                    return TransactionExit::Disconnect(reply);
                }
                Err(_) => return TransactionExit::Closed,
            },
        };
        let result = handle(req);
        let broken = result.as_ref().err().is_some_and(&is_fatal);
        let _ = reply.send(result);
        if broken {
            tracing::debug!("dropping persistent PIV session after transport error");
            return TransactionExit::TransportError;
        }
    }
}

fn run_worker<Req, Res, E>(
    rx: &mpsc::Receiver<WorkerMessage<Req, Res, E>>,
    mut open_and_serve: impl FnMut(
        &mut Option<(Req, oneshot::Sender<Result<Res, E>>)>,
        &mpsc::Receiver<WorkerMessage<Req, Res, E>>,
    ) -> Result<TransactionExit, E>,
) {
    while let Ok(msg) = rx.recv() {
        match msg {
            WorkerMessage::Disconnect { reply } => {
                let _ = reply.send(());
            }
            WorkerMessage::Request { request, reply } => {
                let mut pending = Some((request, reply));
                match open_and_serve(&mut pending, rx) {
                    Ok(TransactionExit::Disconnect(disconnect_reply)) => {
                        tracing::debug!("disconnected persistent PIV session");
                        let _ = disconnect_reply.send(());
                    }
                    Ok(TransactionExit::Closed | TransactionExit::TransportError) => {}
                    Err(err) => {
                        if let Some((_, reply)) = pending.take() {
                            let _ = reply.send(Err(err));
                        }
                    }
                }
            }
        }
    }
}

type PivWorkerResult = (u128, PivResponse);
type PivWorker = PersistentWorker<PivRequest, PivWorkerResult, crate::Error>;

#[derive(Clone)]
enum PivBackend {
    Ephemeral,
    Persistent(ReaderPool<PivWorker>),
}

trait PivSessionOpener: Send + Sync {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(&mut dyn PivSlotSession, u128) -> Result<TransactionExit, crate::Error>,
    ) -> Result<TransactionExit, crate::Error>;

    fn clear_session_states(&self) {}
}

struct BoundPivSession<'a, 'b> {
    session: &'a mut PivSession<'b>,
    otp_fallback: Option<u128>,
}

impl PivSigner for BoundPivSession<'_, '_> {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError> {
        self.session.verify_pin(pin)
    }

    fn sign(
        &mut self,
        slot: Slot,
        alg: KeyAlg,
        prepared: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        self.session.sign(slot, alg, prepared)
    }
}

impl PivSlotSession for BoundPivSession<'_, '_> {
    fn refresh(&mut self) -> Result<u128, crate::Error> {
        self.session.refresh()?;
        let status = self.session.status()?;
        resolve_piv_serial(&status, self.otp_fallback)
    }

    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError> {
        self.session.read_certificate(slot)
    }

    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)> {
        self.session.slot_policy(slot)
    }
}

#[derive(Default)]
struct SystemPivOpener {
    session_states: Mutex<HashMap<String, Arc<Mutex<PivSessionState>>>>,
}

impl SystemPivOpener {
    fn session_state_for(&self, reader: &str) -> Arc<Mutex<PivSessionState>> {
        let mut guard = self
            .session_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(
            guard
                .entry(reader.to_owned())
                .or_insert_with(|| Arc::new(Mutex::new(PivSessionState::default()))),
        )
    }
}

impl PivSessionOpener for SystemPivOpener {
    fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
        SystemReaderDiscovery.list_readers()
    }

    fn with_session_transaction(
        &self,
        reader: &str,
        f: &mut dyn FnMut(&mut dyn PivSlotSession, u128) -> Result<TransactionExit, crate::Error>,
    ) -> Result<TransactionExit, crate::Error> {
        let session_state = self.session_state_for(reader);
        let otp_serial = probe_yubikey_otp_serial(reader);
        let exit = with_piv_transaction(reader, &session_state, |session| {
            // Read serial ONCE when the transaction opens: on Token2 cards,
            // `status()` performs a cross-applet OTP read which resets PIV PIN state.
            let serial = resolve_piv_serial(&session.status()?, otp_serial)?;
            let mut bound = BoundPivSession {
                session,
                otp_fallback: otp_serial,
            };
            f(&mut bound, serial)
        })?;
        if matches!(exit, TransactionExit::TransportError) {
            *session_state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = PivSessionState::default();
        }
        Ok(exit)
    }

    fn clear_session_states(&self) {
        self.session_states
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }
}

#[derive(Clone)]
pub(crate) struct PivCard {
    filter: CardFilter,
    config: PivConfig,
    backend: PivBackend,
    serial_map: SerialReaderMap,
    opener: Arc<dyn PivSessionOpener>,
}

fn with_piv_transaction<R>(
    reader: &str,
    cached_state: &Mutex<PivSessionState>,
    f: impl FnOnce(&mut PivSession<'_>) -> Result<R, crate::Error>,
) -> Result<R, crate::Error> {
    let snapshot = cached_state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let result = PivSession::with_cached_transaction(reader, snapshot, |session| {
        let res = f(session);
        let next_state = if res
            .as_ref()
            .err()
            .is_some_and(crate::Error::is_transport_error)
        {
            PivSessionState::default()
        } else {
            session.state()
        };
        *cached_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_state;
        res
    });
    if result
        .as_ref()
        .err()
        .is_some_and(crate::Error::is_transport_error)
    {
        *cached_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = PivSessionState::default();
    }
    result
}

pub(crate) fn default_slots() -> Vec<Slot> {
    let mut slots = vec![
        Slot::Authentication,
        Slot::CardAuthentication,
        Slot::Signature,
    ];
    slots.extend(Slot::retired_all());
    slots
}

pub(crate) fn dedup_slots(slots: Vec<Slot>) -> Vec<Slot> {
    let mut deduped = Vec::with_capacity(slots.len());
    for slot in slots {
        if !deduped.contains(&slot) {
            deduped.push(slot);
        }
    }
    deduped
}

pub(crate) fn parse_slot(s: &str) -> Result<Slot, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("PIV slot cannot be empty".to_owned());
    }

    let normalized = trimmed.to_ascii_lowercase();
    let hex = normalized.strip_prefix("0x").unwrap_or(&normalized);
    if hex.len() == 2
        && hex.bytes().all(|b| b.is_ascii_hexdigit())
        && let Ok(key_ref) = u8::from_str_radix(hex, 16)
    {
        return match key_ref {
            0x9A => Ok(Slot::Authentication),
            0x9C => Ok(Slot::Signature),
            0x9D => Ok(Slot::KeyManagement),
            0x9E => Ok(Slot::CardAuthentication),
            0x82..=0x95 => Ok(Slot::retired(key_ref - 0x81).expect("0x82..=0x95 maps to 1..=20")),
            _ => Err(format!(
                "invalid PIV slot '{s}': unknown hex slot ID 0x{key_ref:02x} (expected 9a, 9c, 9d, 9e, or 82-95)"
            )),
        };
    }

    match normalized.as_str() {
        "authentication" | "auth" => return Ok(Slot::Authentication),
        "signature" | "sig" => return Ok(Slot::Signature),
        "key-management" | "key_management" | "keymanagement" | "key-mgmt" | "keymgmt" | "km" => {
            return Ok(Slot::KeyManagement);
        }
        "card-authentication"
        | "card_authentication"
        | "cardauthentication"
        | "card-auth"
        | "card_auth"
        | "cardauth" => return Ok(Slot::CardAuthentication),
        _ => {}
    }

    if let Some(rest) = normalized
        .strip_prefix("retired-")
        .or_else(|| normalized.strip_prefix("retired_"))
        .or_else(|| normalized.strip_prefix("retired"))
        .or_else(|| normalized.strip_prefix('r'))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return rest
            .parse::<u8>()
            .ok()
            .and_then(Slot::retired)
            .ok_or_else(|| {
                format!("invalid PIV retired slot '{s}': expected retired1-retired20 (82-95)")
            });
    }

    Err(format!(
        "invalid PIV slot '{s}': expected a slot hex ID (9a, 9c, 9d, 9e, 82-95) or name (authentication, signature, key-management, card-authentication, retired1-retired20)"
    ))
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
    serial: &mut u128,
    config: &PivConfig,
    req: PivRequest,
) -> Result<PivWorkerResult, crate::Error> {
    match req {
        PivRequest::ListKeys { refresh } => {
            if refresh {
                *serial = session.refresh()?;
            }
            let keys = list_keys_in_session(&config.slots, session, *serial)?;
            Ok((*serial, PivResponse::Keys(keys)))
        }
        PivRequest::SignRaw {
            slot,
            key_alg,
            expected_serial,
            prepared,
            prompt_desc,
            prompt_env,
        } => {
            let outcome = sign_raw_in_session(
                session,
                slot,
                key_alg,
                *serial,
                expected_serial,
                &prepared,
                config.pin_provider.as_ref(),
                prompt_desc.as_deref(),
                prompt_env.as_deref(),
            )?;
            Ok((*serial, PivResponse::Signed(outcome)))
        }
    }
}

impl PivCard {
    pub(crate) fn new(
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

        let backend = match connection_mode {
            ConnectionMode::Ephemeral => PivBackend::Ephemeral,
            ConnectionMode::Persistent => PivBackend::Persistent(ReaderPool::new()),
        };

        Self {
            filter,
            config: PivConfig {
                slots,
                pin_provider,
            },
            backend,
            serial_map: SerialReaderMap::new(),
            opener,
        }
    }

    pub(crate) async fn disconnect(&self) {
        self.serial_map.clear();
        if let PivBackend::Persistent(pool) = &self.backend {
            for worker in pool.take_all() {
                worker.disconnect().await;
            }
        }
        self.opener.clear_session_states();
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

    pub(crate) fn list_keys_ephemeral(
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

    pub(crate) fn probe_card_matching(filter: &CardFilter) -> Result<bool, crate::Error> {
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

    async fn matching_readers(&self) -> Result<Vec<String>, crate::Error> {
        let opener = Arc::clone(&self.opener);
        let filter = self.filter.clone();
        tokio::task::spawn_blocking(move || {
            let readers = opener.list_readers()?;
            Ok(readers
                .into_iter()
                .filter(|name| filter.matches_reader(name))
                .collect())
        })
        .await
        .map_err(|err| crate::Error::Other(Box::new(err)))?
    }

    async fn execute_on_reader(
        &self,
        reader: &str,
        request: PivRequest,
    ) -> Result<PivWorkerResult, crate::Error> {
        match &self.backend {
            PivBackend::Ephemeral => {
                let opener = Arc::clone(&self.opener);
                let config = self.config.clone();
                let reader = reader.to_owned();
                tokio::task::spawn_blocking(move || {
                    let mut req = Some(request);
                    let mut out: Option<Result<PivWorkerResult, crate::Error>> = None;
                    opener.with_session_transaction(&reader, &mut |session, mut serial| {
                        let req = req.take().expect("ephemeral request executed once");
                        out = Some(execute_piv_request(session, &mut serial, &config, req));
                        Ok(TransactionExit::Closed)
                    })?;
                    out.expect("ephemeral transaction produced a result")
                })
                .await
                .map_err(|err| crate::Error::Other(Box::new(err)))?
            }
            PivBackend::Persistent(pool) => {
                let worker = pool.get_or_insert_with(reader, PersistentWorker::new);
                self.send_persistent(reader, &worker, request).await
            }
        }
    }

    async fn disconnect_reader(&self, reader: &str) {
        self.serial_map.invalidate_reader(reader);
        if let PivBackend::Persistent(pool) = &self.backend
            && let Some(worker) = pool.take(reader)
        {
            worker.disconnect().await;
        }
    }

    pub(crate) async fn list_keys(&self) -> Result<Vec<PivKeyInfo>, crate::Error> {
        self.list_keys_with_refresh(false).await
    }

    pub(crate) async fn refresh_and_list_keys(&self) -> Result<Vec<PivKeyInfo>, crate::Error> {
        self.list_keys_with_refresh(true).await
    }

    async fn list_keys_with_refresh(&self, refresh: bool) -> Result<Vec<PivKeyInfo>, crate::Error> {
        let mode = match self.backend {
            PivBackend::Ephemeral => ConnectionMode::Ephemeral,
            PivBackend::Persistent(_) => ConnectionMode::Persistent,
        };
        tracing::debug!(connection_mode = ?mode, refresh, "requesting PIV keys");

        let readers = self.matching_readers().await?;
        let mut all_keys = Vec::new();
        for reader in readers {
            match self
                .execute_on_reader(&reader, PivRequest::ListKeys { refresh })
                .await
            {
                Ok((serial, PivResponse::Keys(keys))) => {
                    self.serial_map.record(serial, &reader);
                    if self.filter.matches_serial(serial) {
                        all_keys.extend(keys);
                    }
                }
                Ok((_, PivResponse::Signed(_))) => {
                    return Err(crate::Error::Other("unexpected PIV worker response".into()));
                }
                Err(err) if is_piv_skippable_error(&err) => {
                    tracing::debug!(reader = %reader, "skipping reader during PIV key scan: {err}");
                    if err.is_transport_error() {
                        self.disconnect_reader(&reader).await;
                    }
                }
                Err(err) => {
                    tracing::warn!(reader = %reader, "failed to list PIV keys on reader: {err}");
                }
            }
        }
        Ok(all_keys)
    }

    #[expect(clippy::too_many_arguments)]
    async fn sign_raw_on_reader(
        &self,
        reader: &str,
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Option<u128>,
        prepared: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<(u128, CardOperationOutcome<Vec<u8>>), crate::Error> {
        let (serial, response) = self
            .execute_on_reader(
                reader,
                PivRequest::SignRaw {
                    slot,
                    key_alg,
                    expected_serial,
                    prepared: prepared.to_vec(),
                    prompt_desc: prompt_desc.map(ToOwned::to_owned),
                    prompt_env: prompt_env.cloned().map(Box::new),
                },
            )
            .await?;
        match response {
            PivResponse::Signed(outcome) => Ok((serial, outcome)),
            PivResponse::Keys(_) => {
                Err(crate::Error::Other("unexpected PIV worker response".into()))
            }
        }
    }

    pub(crate) async fn sign_raw(
        &self,
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Option<u128>,
        prepared: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> Result<CardOperationOutcome<Vec<u8>>, crate::Error> {
        let Ok(effective_serial) = self.filter.resolve_expected_serial(expected_serial) else {
            return Ok(CardOperationOutcome::NotFound);
        };
        route_by_serial(
            &self.serial_map,
            effective_serial,
            is_piv_skippable_error,
            || self.matching_readers(),
            |reader| async move {
                self.sign_raw_on_reader(
                    &reader,
                    slot,
                    key_alg,
                    effective_serial,
                    prepared,
                    prompt_desc,
                    prompt_env,
                )
                .await
            },
            |reader| async move {
                self.disconnect_reader(&reader).await;
            },
        )
        .await
    }

    async fn send_persistent(
        &self,
        reader: &str,
        worker: &PersistentWorker<PivRequest, PivWorkerResult, crate::Error>,
        request: PivRequest,
    ) -> Result<PivWorkerResult, crate::Error> {
        let reader = reader.to_owned();
        let config = self.config.clone();
        let opener = Arc::clone(&self.opener);
        worker
            .send_request(
                request,
                move |rx| {
                    std::thread::spawn(move || {
                        run_worker(&rx, |pending, rx| {
                            opener.with_session_transaction(&reader, &mut |session, mut serial| {
                                let (first_req, first_reply) = pending
                                    .take()
                                    .expect("pending request present when entering transaction");
                                Ok(serve_in_transaction(
                                    first_req,
                                    first_reply,
                                    rx,
                                    |req| execute_piv_request(session, &mut serial, &config, req),
                                    crate::Error::is_transport_error,
                                ))
                            })
                        });
                    });
                },
                |msg| crate::Error::Other(msg.into()),
            )
            .await
    }
}

fn list_keys_in_session(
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
fn sign_raw_in_session(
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

trait PivSigner {
    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), TransportError>;
    fn sign(&mut self, slot: Slot, alg: KeyAlg, prepared: &[u8])
    -> Result<Vec<u8>, TransportError>;
}

trait PivSlotSession: PivSigner {
    fn refresh(&mut self) -> Result<u128, crate::Error>;
    fn read_certificate(&mut self, slot: Slot) -> Result<Option<Vec<u8>>, TransportError>;
    fn slot_policy(&mut self, slot: Slot) -> Option<(PinPolicy, keyroost_piv::TouchPolicy)>;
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
    use super::{
        CardOperationOutcome, PivCard, PivSigner, PivSlotSession, default_slots, parse_slot,
        sign_raw_in_session, sign_with_policy,
    };
    use crate::{
        ConnectionMode,
        pin_cache::MemoryCachedPinProvider,
        pinentry::{
            Applet, DirectPinProvider, ExternalCachedPinProvider, PinPromptOptions, Pinentry,
            SystemPinentry,
        },
    };
    use keyroost_piv::{KeyAlg, PinPolicy, Slot};
    use keyroost_transport::TransportError;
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
        assert_eq!(default_card.config.slots, default_slots());
        assert!(!default_card.config.slots.contains(&Slot::KeyManagement));
        assert_eq!(default_card.config.slots.len(), 23);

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
            custom_card.config.slots,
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

    #[derive(Debug, PartialEq, Eq)]
    enum MockErr {
        App,
        Transport,
        WorkerGone(&'static str),
    }

    impl MockErr {
        fn is_transport(&self) -> bool {
            matches!(self, Self::Transport)
        }
    }

    #[derive(Clone, Copy)]
    enum MockReq {
        Ping,
        AppErr,
        TransportErr,
    }

    struct MockCounters {
        opens: std::sync::atomic::AtomicUsize,
        active: std::sync::atomic::AtomicUsize,
        status_reads: std::sync::atomic::AtomicUsize,
        fail_next_open: std::sync::atomic::AtomicBool,
    }

    impl MockCounters {
        fn new() -> std::sync::Arc<Self> {
            std::sync::Arc::new(Self {
                opens: std::sync::atomic::AtomicUsize::new(0),
                active: std::sync::atomic::AtomicUsize::new(0),
                status_reads: std::sync::atomic::AtomicUsize::new(0),
                fail_next_open: std::sync::atomic::AtomicBool::new(false),
            })
        }
    }

    struct ActiveGuard(std::sync::Arc<MockCounters>);

    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0
                .active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }

    async fn send_mock(
        worker: &super::PersistentWorker<MockReq, usize, MockErr>,
        counters: &std::sync::Arc<MockCounters>,
        req: MockReq,
    ) -> Result<usize, MockErr> {
        let counters = std::sync::Arc::clone(counters);
        worker
            .send_request(
                req,
                move |rx| {
                    std::thread::spawn(move || {
                        super::run_worker(&rx, |pending, rx| {
                            if counters
                                .fail_next_open
                                .swap(false, std::sync::atomic::Ordering::SeqCst)
                            {
                                return Err(MockErr::Transport);
                            }
                            let session_id = counters
                                .opens
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                                + 1;
                            counters
                                .active
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let _guard = ActiveGuard(std::sync::Arc::clone(&counters));
                            counters
                                .status_reads
                                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                            let (first_req, first_reply) = pending.take().unwrap();
                            Ok(super::serve_in_transaction(
                                first_req,
                                first_reply,
                                rx,
                                |req| match req {
                                    MockReq::Ping => Ok(session_id),
                                    MockReq::AppErr => Err(MockErr::App),
                                    MockReq::TransportErr => Err(MockErr::Transport),
                                },
                                MockErr::is_transport,
                            ))
                        });
                    });
                },
                MockErr::WorkerGone,
            )
            .await
    }

    #[tokio::test]
    async fn persistent_worker_lazily_opens_and_reuses_transaction_reading_status_once() {
        let counters = MockCounters::new();
        let worker = super::PersistentWorker::new();

        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(
            counters
                .status_reads
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(
            counters
                .status_reads
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_keeps_session_on_non_transport_error() {
        let counters = MockCounters::new();
        let worker = super::PersistentWorker::new();

        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(
            send_mock(&worker, &counters, MockReq::AppErr).await,
            Err(MockErr::App)
        );
        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_drops_and_reopens_session_on_transport_error() {
        let counters = MockCounters::new();
        let worker = super::PersistentWorker::new();

        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(
            send_mock(&worker, &counters, MockReq::TransportErr).await,
            Err(MockErr::Transport)
        );
        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(2));
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(
            counters
                .status_reads
                .load(std::sync::atomic::Ordering::SeqCst),
            2
        );
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_disconnect_drops_session_synchronously_and_reopens_next() {
        let counters = MockCounters::new();
        let worker = super::PersistentWorker::new();

        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 1);

        worker.disconnect().await;
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Disconnecting while already disconnected is a no-op.
        worker.disconnect().await;
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 0);

        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(2));
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_clone_shares_active_transaction() {
        let counters = MockCounters::new();
        let worker_a = super::PersistentWorker::new();
        let worker_b = worker_a.clone();

        assert_eq!(send_mock(&worker_a, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(send_mock(&worker_b, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 1);

        worker_b.disconnect().await;
        assert_eq!(counters.active.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(send_mock(&worker_a, &counters, MockReq::Ping).await, Ok(2));
    }

    #[tokio::test]
    async fn persistent_worker_propagates_open_failure_and_retries_next_request() {
        let counters = MockCounters::new();
        let worker = super::PersistentWorker::new();
        counters
            .fail_next_open
            .store(true, std::sync::atomic::Ordering::SeqCst);

        assert_eq!(
            send_mock(&worker, &counters, MockReq::Ping).await,
            Err(MockErr::Transport)
        );
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(send_mock(&worker, &counters, MockReq::Ping).await, Ok(1));
        assert_eq!(counters.opens.load(std::sync::atomic::Ordering::SeqCst), 1);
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
        assert_eq!(
            super::parse_yubikey_serial_str("12345678"),
            Some(12_345_678)
        );
        assert_eq!(super::parse_yubikey_serial_str(" 42 \n"), Some(42));
        assert_eq!(super::parse_yubikey_serial_str("0"), None);
        assert_eq!(super::parse_yubikey_serial_str(""), None);
        assert_eq!(super::parse_yubikey_serial_str("not-a-number"), None);
    }

    #[test]
    fn resolve_piv_serial_prefers_status_serial_over_otp_fallback() {
        let mut status = super::PivStatus::default();
        status.applet_fingerprint = super::AppletFingerprint::YubiKey;
        status.serial = Some(0xDEAD_BEEF);

        assert_eq!(
            super::resolve_piv_serial(&status, Some(99_999)).unwrap(),
            0xDEAD_BEEF
        );
    }

    #[test]
    fn resolve_piv_serial_uses_otp_fallback_for_yubikey() {
        let mut status = super::PivStatus::default();
        status.applet_fingerprint = super::AppletFingerprint::YubiKey;

        assert_eq!(
            super::resolve_piv_serial(&status, Some(16_909_060)).unwrap(),
            16_909_060
        );
    }

    #[test]
    fn resolve_piv_serial_uses_otp_fallback_for_generic_yubikey4() {
        let mut status = super::PivStatus::default();
        status.applet_fingerprint = super::AppletFingerprint::Generic;
        status.version = Some(vec![4, 3, 7]);

        assert_eq!(
            super::resolve_piv_serial(&status, Some(16_909_060)).unwrap(),
            16_909_060
        );
    }

    #[test]
    fn resolve_piv_serial_rejects_otp_fallback_for_non_yubikey() {
        let mut status = super::PivStatus::default();
        status.applet_fingerprint = super::AppletFingerprint::Token2;
        let err = super::resolve_piv_serial(&status, Some(16_909_060)).unwrap_err();
        assert!(
            err.to_string().contains("did not report a serial number"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn resolve_piv_serial_errors_when_no_serial_even_with_chuid() {
        let mut status = super::PivStatus::default();
        status.applet_fingerprint = super::AppletFingerprint::YubiKey;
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
            card.serial_map.get(2002).as_deref(),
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
        assert_eq!(card.serial_map.get(1001), None);
        assert_eq!(card.serial_map.get(2002), None);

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
}

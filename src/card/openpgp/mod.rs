mod ops;
mod session;
#[cfg(test)]
mod tests;

use std::sync::{Arc, mpsc};

use keyroost_openpgp::{AlgorithmAttributes, KeyCrt, PublicKey};
use keyroost_transport::{OpenPgpSession, OpenPgpStatus, TransportError};

use crate::{
    ConnectionMode,
    card::{
        CardFilter, CardOperationOutcome,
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

enum OpenPgpRequest {
    CardStatus {
        reply: WorkerReply<OpenPgpCardStatus>,
    },
    ListKeys {
        slots: Vec<KeyCrt>,
        reply: WorkerReply<(u128, Vec<OpenPgpKeyInfo>)>,
    },
    SignRaw {
        slot: KeyCrt,
        expected_serial: Option<u128>,
        data: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(u128, CardOperationOutcome<Vec<u8>>)>,
    },
    DecryptRsa {
        expected_serial: Option<u128>,
        cryptogram: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(u128, CardOperationOutcome<Vec<u8>>)>,
    },
    DecryptEcdh {
        expected_serial: Option<u128>,
        ephemeral_point: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(u128, CardOperationOutcome<Vec<u8>>)>,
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
pub(crate) struct OpenPgpCard {
    executor: CardExecutor<OpenPgpDriver>,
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
        let driver = OpenPgpDriver {
            pin_provider,
            opener,
        };
        Self {
            executor: CardExecutor::new(filter, driver, connection_mode),
        }
    }

    pub(crate) async fn disconnect(&self) {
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

    pub(crate) async fn card_status(&self) -> Result<OpenPgpCardStatus, crate::Error> {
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

    pub(crate) async fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> Result<Vec<OpenPgpKeyInfo>, crate::Error> {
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

    pub(crate) async fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Option<u128>,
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

    pub(crate) async fn decrypt_rsa(
        &self,
        expected_serial: Option<u128>,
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

    pub(crate) async fn decrypt_ecdh(
        &self,
        expected_serial: Option<u128>,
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

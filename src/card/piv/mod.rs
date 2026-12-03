mod ops;
mod session;
mod slots;
#[cfg(test)]
mod tests;

use std::sync::{Arc, mpsc};

use keyroost_piv::{KeyAlg, PublicKey, Slot};
use keyroost_transport::{PivSession, TransportError};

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

use ops::{PivSlotSession, list_keys_in_session, sign_raw_in_session};
use session::{
    BoundPivSession, PivSessionOpener, SystemPivOpener, probe_yubikey_otp_serial,
    resolve_piv_serial,
};
pub(crate) use slots::{dedup_slots, default_slots, parse_slot};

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
        reply: WorkerReply<(u128, Vec<PivKeyInfo>)>,
    },
    SignRaw {
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Option<u128>,
        prepared: Vec<u8>,
        prompt_desc: Option<String>,
        prompt_env: Option<Box<PinentryEnv>>,
        reply: WorkerReply<(u128, CardOperationOutcome<Vec<u8>>)>,
    },
}

impl WorkerRequest<crate::Error> for PivRequest {
    fn fail(self, err: crate::Error) {
        match self {
            Self::ListKeys { reply, .. } => {
                let _ = reply.send(Err(err));
            }
            Self::SignRaw { reply, .. } => {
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
    serial: &mut u128,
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
pub(crate) struct PivCard {
    executor: CardExecutor<PivDriver>,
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

    pub(crate) async fn disconnect(&self) {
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

    pub(crate) async fn list_keys(&self) -> Result<Vec<PivKeyInfo>, crate::Error> {
        self.list_keys_with_refresh(false).await
    }

    pub(crate) async fn refresh_and_list_keys(&self) -> Result<Vec<PivKeyInfo>, crate::Error> {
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

    pub(crate) async fn sign_raw(
        &self,
        slot: Slot,
        key_alg: KeyAlg,
        expected_serial: Option<u128>,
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
}

pub(crate) mod keygrip;
pub(crate) mod scd;
pub(crate) mod server;
pub(crate) mod sexp;

use std::{future::Future, sync::Arc};

use keyroost_openpgp::{AlgorithmAttributes, KeyCrt};
use tokio::net::UnixListener;
use tracing::{debug, warn};

use crate::{
    card::{
        CardOperationOutcome,
        openpgp::{OpenPgpCard, OpenPgpCardStatus, OpenPgpKeyInfo},
    },
    idle::IdleTracker,
    pinentry::{PinProvider, PinentryEnv},
    protocol::{BoxFuture, Cache, ProtocolAgent, gpg::keygrip::Keygrip},
};

#[derive(Clone, Debug, PartialEq, Eq)]
struct GpgCachedKey {
    slot: KeyCrt,
    attrs: AlgorithmAttributes,
    aid: Vec<u8>,
    serial: Option<u128>,
}

type GpgKeyCache = Cache<Keygrip, GpgCachedKey>;

/// Internal card backend abstraction allowing the Assuan server loop to be
/// unit-tested with a mock card.
pub(crate) trait GpgCardBackend: Clone + Send + Sync + 'static {
    fn card_status(
        &self,
    ) -> impl Future<Output = Result<OpenPgpCardStatus, crate::Error>> + Send;

    fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> impl Future<Output = Result<Vec<OpenPgpKeyInfo>, crate::Error>> + Send;

    fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Option<u128>,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send;

    fn decrypt_rsa(
        &self,
        expected_serial: Option<u128>,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send;

    fn decrypt_ecdh(
        &self,
        expected_serial: Option<u128>,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send;

    fn disconnect(&self) -> impl Future<Output = ()> + Send;
}

impl GpgCardBackend for OpenPgpCard {
    fn card_status(
        &self,
    ) -> impl Future<Output = Result<OpenPgpCardStatus, crate::Error>> + Send {
        OpenPgpCard::card_status(self)
    }

    fn list_keys(
        &self,
        slots: &[KeyCrt],
    ) -> impl Future<Output = Result<Vec<OpenPgpKeyInfo>, crate::Error>> + Send {
        OpenPgpCard::list_keys(self, slots)
    }

    fn sign_raw(
        &self,
        slot: KeyCrt,
        expected_serial: Option<u128>,
        data: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send {
        OpenPgpCard::sign_raw(self, slot, expected_serial, data, prompt_desc, prompt_env)
    }

    fn decrypt_rsa(
        &self,
        expected_serial: Option<u128>,
        cryptogram: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send {
        OpenPgpCard::decrypt_rsa(self, expected_serial, cryptogram, prompt_desc, prompt_env)
    }

    fn decrypt_ecdh(
        &self,
        expected_serial: Option<u128>,
        ephemeral_point: &[u8],
        prompt_desc: Option<&str>,
        prompt_env: Option<&PinentryEnv>,
    ) -> impl Future<Output = Result<CardOperationOutcome<Vec<u8>>, crate::Error>> + Send {
        OpenPgpCard::decrypt_ecdh(
            self,
            expected_serial,
            ephemeral_point,
            prompt_desc,
            prompt_env,
        )
    }

    fn disconnect(&self) -> impl Future<Output = ()> + Send {
        OpenPgpCard::disconnect(self)
    }
}

pub(crate) use server::{DEFAULT_AGENT_VERSION, GPG_OPENPGP_SLOTS};

#[derive(Clone)]
pub(crate) struct GpgAgent {
    openpgp: OpenPgpCard,
    idle_tracker: IdleTracker,
    pin_provider: Arc<dyn PinProvider>,
    key_cache: GpgKeyCache,
    socket_name: Option<String>,
    version: String,
}

impl GpgAgent {
    pub(crate) fn new(
        openpgp: OpenPgpCard,
        idle_tracker: IdleTracker,
        pin_provider: Arc<dyn PinProvider>,
        socket_name: Option<String>,
        version: String,
    ) -> Self {
        Self {
            openpgp,
            idle_tracker,
            pin_provider,
            key_cache: GpgKeyCache::new(),
            socket_name,
            version,
        }
    }

    pub(crate) async fn disconnect(&self) {
        self.openpgp.disconnect().await;
    }

    pub(crate) fn clear_key_cache(&self) {
        self.key_cache.clear();
    }
}

impl ProtocolAgent for GpgAgent {
    fn serve(&self, listener: UnixListener) -> BoxFuture<'static, Result<(), std::io::Error>> {
        let agent = self.clone();
        Box::pin(serve(listener, agent))
    }

    fn reset_on_idle(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.disconnect().await;
            self.clear_key_cache();
        })
    }
}

pub(crate) async fn serve(listener: UnixListener, agent: GpgAgent) -> Result<(), std::io::Error> {
    loop {
        let (stream, _addr) = listener.accept().await?;
        let conn_agent = agent.clone();
        tokio::spawn(async move {
            if let Err(err) = server::serve_connection(
                stream,
                conn_agent.openpgp,
                conn_agent.idle_tracker,
                conn_agent.pin_provider,
                conn_agent.key_cache,
                conn_agent.socket_name,
                conn_agent.version,
            )
            .await
            {
                match err.kind() {
                    std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::UnexpectedEof => {
                        debug!("GPG client disconnected: {err}");
                    }
                    _ => {
                        warn!("GPG connection error: {err}");
                    }
                }
            }
        });
    }
}

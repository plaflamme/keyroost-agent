mod cache;
pub(crate) mod gpg;
pub(crate) mod ssh;

use std::{future::Future, pin::Pin, sync::Arc};

use tokio::net::UnixListener;

use crate::{
    card::{openpgp::OpenPgpCard, piv::PivCard},
    idle::IdleTracker,
    pinentry::PinProvider,
};

use cache::Cache;

pub(crate) type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub(crate) struct AgentContext {
    pub(crate) piv: Option<PivCard>,
    pub(crate) openpgp: Option<OpenPgpCard>,
    pub(crate) pin_provider: Arc<dyn PinProvider>,
    pub(crate) idle_tracker: IdleTracker,
    pub(crate) gpg_version: String,
}

pub(crate) trait ProtocolAgent: Send + Sync + 'static {
    fn serve(&self, listener: UnixListener) -> BoxFuture<'static, Result<(), std::io::Error>>;

    fn reset_on_idle(&self) -> BoxFuture<'_, ()>;
}

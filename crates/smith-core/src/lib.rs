//! Core smart-card session management, PIN caching, pinentry integration, Assuan helpers,
//! and protocol runtime primitives shared across `smith-agent` protocol frontends.

pub mod assuan;
pub mod cache;
pub mod card;
pub mod error;
pub mod idle;
pub mod pin_cache;
pub mod pinentry;
pub mod protocol;

pub use cache::Cache;
pub use error::Error;
pub use pin_cache::PinCacheStrategy;
pub use protocol::{AgentContext, BoxFuture, ProtocolAgent};
pub use secrecy;

/// Strategy for managing PC/SC connections to a smart-card applet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectionMode {
    /// Keep a persistent connection open to a single applet so on-card PIN verification persists.
    Persistent,
    /// Open a fresh connection per operation.
    #[default]
    Ephemeral,
}

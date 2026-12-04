//! Smart-card session management for PIV and `OpenPGP` applets.
//!
//! Callers outside this module use only the types re-exported here.
//! Both [`PivCard`] and [`OpenPgpCard`] delegate reader discovery, session
//! lifecycle, and serial routing to the same internal layers.
//!
//! # Internal Modules
//!
//! - `discovery`: Lists PC/SC readers and does not send `SELECT` APDUs.
//!   Filters readers and cards with [`CardFilter`].
//!   Maps card serial numbers to reader names with `SerialReaderMap`.
//! - `pool`: Stores per-reader handles in `ReaderPool`.
//!   Routes operations by card serial with `route_by_serial` and retries across
//!   readers if a card moves or swaps.
//! - `worker`: Runs one dedicated OS thread per reader (`PersistentWorker`).
//!   Each request embeds its own typed `oneshot` reply channel.
//!   The worker keeps one card session open across requests until a disconnect
//!   or a transport error occurs.
//! - `executor`: Connects `discovery`, `pool`, and `worker` through the
//!   `CardDriver` trait and `CardExecutor`.
//!   `CardExecutor` implements reader scanning, serial-routed operations, and
//!   ephemeral or persistent dispatch for both applets.
//! - `piv` and `openpgp`: Implement applet-specific logic.
//!   Each folder contains `mod.rs` (card type and driver), `session.rs`
//!   (PC/SC opener), and `ops.rs` (APDU operations and PIN checks).
//!   The `piv` folder also includes `slots.rs` for PIV slot parsing and
//!   defaults.
//!
//! # Request Lifecycle
//!
//! 1. A protocol handler calls an async method on [`PivCard`] or
//!    [`OpenPgpCard`].
//! 2. The card builds a typed request and passes it to `CardExecutor`.
//! 3. `CardExecutor` finds the reader in `SerialReaderMap` or lists matching
//!    readers through `discovery`.
//! 4. In ephemeral mode, `CardExecutor` runs the request on a blocking thread.
//!    The driver opens a session, runs the operation, and closes the session.
//! 5. In persistent mode, `CardExecutor` sends the request to the
//!    `PersistentWorker` for that reader over an `mpsc` channel.
//!    The worker opens the session on the first request and reuses it for later
//!    requests.
//! 6. If a transport error occurs, the worker drops the session and
//!    `CardExecutor` removes the reader from `ReaderPool`.
//!    The next request opens a new session.

mod discovery;
mod executor;
mod openpgp;
mod piv;
mod pool;
mod serial;
#[cfg(test)]
mod test_support;
mod worker;

pub use discovery::CardFilter;
pub use openpgp::{OpenPgpCard, OpenPgpCardStatus, OpenPgpKeyInfo};
pub use piv::{
    PivCard, PivCertificateInfo, PivKeyAlg, PivKeyInfo, PivPinPolicy, PivPublicKey, PivSlot,
    PivTouchPolicy, parse_slot as parse_piv_slot,
};
pub use serial::Serial;

#[derive(Debug, PartialEq, Eq)]
pub enum CardOperationOutcome<T> {
    /// Operation completed and produced a value (e.g. raw signature or decrypted bytes).
    Completed(T),
    /// User cancelled the PIN prompt.
    UserCancelled,
    /// Expected card or slot was not found (e.g. serial mismatch or stale APDU);
    /// callers may trigger a fresh key scan.
    NotFound,
}

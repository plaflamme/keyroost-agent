mod discovery;
mod executor;
mod openpgp;
mod piv;
mod pool;
#[cfg(test)]
mod test_support;
mod worker;

pub use discovery::CardFilter;
pub use openpgp::{OpenPgpCard, OpenPgpCardStatus, OpenPgpKeyInfo};
pub use piv::{PivCard, PivKeyInfo, parse_slot as parse_piv_slot};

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

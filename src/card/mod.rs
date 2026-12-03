mod discovery;
mod executor;
pub(crate) mod openpgp;
pub(crate) mod piv;
mod pool;
mod worker;

pub(crate) use discovery::CardFilter;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CardOperationOutcome<T> {
    /// Operation completed and produced a value (e.g. raw signature or decrypted bytes).
    Completed(T),
    /// User cancelled the PIN prompt.
    UserCancelled,
    /// Expected card or slot was not found (e.g. serial mismatch or stale APDU);
    /// callers may trigger a fresh key scan.
    NotFound,
}

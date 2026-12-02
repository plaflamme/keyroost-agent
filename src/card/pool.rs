use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use crate::card::{CardOperationOutcome, discovery::SerialReaderMap};

/// Per-reader pool of persistent session handles (workers or session slots).
pub(super) struct ReaderPool<T> {
    entries: Arc<Mutex<HashMap<String, T>>>,
}

// Manual `Clone` avoids an unnecessary `T: Clone` bound on the pool itself;
// cloning only bumps the `Arc` reference count.
impl<T> Clone for ReaderPool<T> {
    fn clone(&self) -> Self {
        Self {
            entries: Arc::clone(&self.entries),
        }
    }
}

impl<T> Default for ReaderPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> ReaderPool<T> {
    pub(super) fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(super) fn get_or_insert_with(&self, reader: &str, init: impl FnOnce() -> T) -> T
    where
        T: Clone,
    {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.entry(reader.to_owned()).or_insert_with(init).clone()
    }

    pub(super) fn take(&self, reader: &str) -> Option<T> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(reader)
    }

    pub(super) fn take_all(&self) -> Vec<T> {
        let mut guard = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::take(&mut *guard).into_values().collect()
    }
}

/// Routes a card operation to the reader holding `expected_serial`, falling back to
/// re-enumerating readers when the cached reader misses, swaps cards, or hits a
/// skippable transport/applet error.
pub(super) async fn route_by_serial<
    T,
    ListReaders,
    ListFut,
    ExecOnReader,
    ExecFut,
    OnDisconnect,
    DiscFut,
>(
    serial_map: &SerialReaderMap,
    expected_serial: Option<u128>,
    is_skippable: impl Fn(&crate::Error) -> bool,
    list_readers: ListReaders,
    mut exec_on_reader: ExecOnReader,
    mut disconnect_reader: OnDisconnect,
) -> Result<CardOperationOutcome<T>, crate::Error>
where
    ListReaders: FnOnce() -> ListFut,
    ListFut: Future<Output = Result<Vec<String>, crate::Error>>,
    ExecOnReader: FnMut(String) -> ExecFut,
    ExecFut: Future<Output = Result<(u128, CardOperationOutcome<T>), crate::Error>>,
    OnDisconnect: FnMut(String) -> DiscFut,
    DiscFut: Future<Output = ()>,
{
    let mut skip_reader: Option<String> = None;

    if let Some(serial) = expected_serial
        && let Some(cached_reader) = serial_map.get(serial)
    {
        match exec_on_reader(cached_reader.clone()).await {
            Ok((actual_serial, CardOperationOutcome::Completed(val))) => {
                serial_map.record(actual_serial, &cached_reader);
                return Ok(CardOperationOutcome::Completed(val));
            }
            Ok((actual_serial, CardOperationOutcome::UserCancelled)) => {
                serial_map.record(actual_serial, &cached_reader);
                return Ok(CardOperationOutcome::UserCancelled);
            }
            Ok((actual_serial, CardOperationOutcome::NotFound)) => {
                serial_map.record(actual_serial, &cached_reader);
                if actual_serial == serial {
                    return Ok(CardOperationOutcome::NotFound);
                }
                serial_map.invalidate_serial(serial);
                skip_reader = Some(cached_reader);
            }
            Err(err) if is_skippable(&err) => {
                tracing::debug!(
                    reader = %cached_reader,
                    serial,
                    "cached reader failed, re-discovering readers: {err}"
                );
                disconnect_reader(cached_reader).await;
            }
            Err(err) => return Err(err),
        }
    }

    let readers = list_readers().await?;
    for reader in readers {
        if skip_reader.as_deref() == Some(reader.as_str()) {
            continue;
        }
        match exec_on_reader(reader.clone()).await {
            Ok((actual_serial, CardOperationOutcome::Completed(val))) => {
                serial_map.record(actual_serial, &reader);
                return Ok(CardOperationOutcome::Completed(val));
            }
            Ok((actual_serial, CardOperationOutcome::UserCancelled)) => {
                serial_map.record(actual_serial, &reader);
                return Ok(CardOperationOutcome::UserCancelled);
            }
            Ok((actual_serial, CardOperationOutcome::NotFound)) => {
                serial_map.record(actual_serial, &reader);
                if expected_serial.is_some_and(|expected| expected == actual_serial) {
                    return Ok(CardOperationOutcome::NotFound);
                }
            }
            Err(err) if is_skippable(&err) => {
                tracing::debug!(reader = %reader, "skipping reader during card operation: {err}");
                if err.is_transport_error() {
                    disconnect_reader(reader).await;
                }
            }
            Err(err) => return Err(err),
        }
    }

    Ok(CardOperationOutcome::NotFound)
}

#[cfg(test)]
mod tests {
    use super::ReaderPool;

    #[test]
    fn reader_pool_inserts_reuses_and_drains_entries() {
        let pool = ReaderPool::new();
        let cloned = pool.clone();

        let mut init_calls = 0;
        let first = pool.get_or_insert_with("Reader 00 00", || {
            init_calls += 1;
            10_u32
        });
        let second = cloned.get_or_insert_with("Reader 00 00", || {
            init_calls += 1;
            99_u32
        });
        assert_eq!(first, 10);
        assert_eq!(second, 10);
        assert_eq!(init_calls, 1);

        let _ = pool.get_or_insert_with("Reader 01 00", || 20_u32);
        assert_eq!(pool.take("Reader 00 00"), Some(10));
        assert_eq!(pool.take("Reader 00 00"), None);

        let drained = cloned.take_all();
        assert_eq!(drained, vec![20]);
        assert_eq!(pool.take_all(), Vec::<u32>::new());
    }
}

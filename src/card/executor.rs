use std::sync::{Arc, mpsc};

use tokio::sync::oneshot;

use crate::{
    ConnectionMode,
    card::{
        CardFilter, CardOperationOutcome,
        discovery::SerialReaderMap,
        pool::{ReaderPool, route_by_serial},
        worker::{
            PersistentWorker, TransactionExit, WorkerMessage, WorkerReply, WorkerRequest,
            run_worker,
        },
    },
};

/// Applet-specific session driver plugged into [`CardExecutor`].
pub(super) trait CardDriver: Send + Sync + 'static {
    type Request: WorkerRequest<crate::Error>;

    /// Human-readable applet label for logs (e.g. `"PIV"`, `"OpenPGP"`).
    const LABEL: &'static str;

    /// Thread name for persistent per-reader worker threads.
    const WORKER_THREAD_NAME: &'static str;

    fn list_readers(&self) -> Result<Vec<String>, crate::Error>;

    fn is_skippable_error(&self, err: &crate::Error) -> bool;

    /// Execute a single ephemeral request against `reader`, resolving its reply channel.
    fn run_ephemeral(&self, reader: &str, req: Self::Request);

    /// Open a persistent session/transaction on `reader` and serve `pending` followed by
    /// subsequent messages from `rx`.
    fn run_persistent_transaction(
        &self,
        reader: &str,
        pending: &mut Option<Self::Request>,
        rx: &mpsc::Receiver<WorkerMessage<Self::Request>>,
    ) -> Result<TransactionExit, crate::Error>;

    /// Optional cleanup hook invoked by [`CardExecutor::disconnect`].
    fn on_disconnect_all(&self) {}
}

enum ExecutorBackend<Req> {
    Ephemeral,
    Persistent(ReaderPool<PersistentWorker<Req>>),
}

impl<Req> Clone for ExecutorBackend<Req> {
    fn clone(&self) -> Self {
        match self {
            Self::Ephemeral => Self::Ephemeral,
            Self::Persistent(pool) => Self::Persistent(pool.clone()),
        }
    }
}

/// Shared ephemeral/persistent smart-card executor managing reader discovery,
/// per-reader persistent workers, serial-to-reader routing, and disconnects.
pub(super) struct CardExecutor<D: CardDriver> {
    filter: CardFilter,
    driver: Arc<D>,
    backend: ExecutorBackend<D::Request>,
    serial_map: SerialReaderMap,
}

impl<D: CardDriver> Clone for CardExecutor<D> {
    fn clone(&self) -> Self {
        Self {
            filter: self.filter.clone(),
            driver: Arc::clone(&self.driver),
            backend: self.backend.clone(),
            serial_map: self.serial_map.clone(),
        }
    }
}

impl<D: CardDriver> CardExecutor<D> {
    pub(super) fn new(filter: CardFilter, driver: D, connection_mode: ConnectionMode) -> Self {
        let backend = match connection_mode {
            ConnectionMode::Ephemeral => ExecutorBackend::Ephemeral,
            ConnectionMode::Persistent => ExecutorBackend::Persistent(ReaderPool::new()),
        };
        Self {
            filter,
            driver: Arc::new(driver),
            backend,
            serial_map: SerialReaderMap::new(),
        }
    }

    pub(super) const fn connection_mode(&self) -> ConnectionMode {
        match self.backend {
            ExecutorBackend::Ephemeral => ConnectionMode::Ephemeral,
            ExecutorBackend::Persistent(_) => ConnectionMode::Persistent,
        }
    }

    pub(super) fn filter(&self) -> &CardFilter {
        &self.filter
    }

    pub(super) fn record_serial(&self, serial: u128, reader: &str) {
        self.serial_map.record(serial, reader);
    }

    #[cfg(test)]
    pub(super) fn driver(&self) -> &D {
        &self.driver
    }

    #[cfg(test)]
    pub(super) fn serial_map(&self) -> &SerialReaderMap {
        &self.serial_map
    }

    pub(super) async fn disconnect(&self) {
        self.serial_map.clear();
        if let ExecutorBackend::Persistent(pool) = &self.backend {
            for worker in pool.take_all() {
                worker.disconnect().await;
            }
        }
        self.driver.on_disconnect_all();
    }

    pub(super) async fn disconnect_reader(&self, reader: &str) {
        self.serial_map.invalidate_reader(reader);
        if let ExecutorBackend::Persistent(pool) = &self.backend
            && let Some(worker) = pool.take(reader)
        {
            worker.disconnect().await;
        }
    }

    pub(super) async fn matching_readers(&self) -> Result<Vec<String>, crate::Error> {
        let driver = Arc::clone(&self.driver);
        let filter = self.filter.clone();
        tokio::task::spawn_blocking(move || {
            let readers = driver.list_readers()?;
            Ok(readers
                .into_iter()
                .filter(|name| filter.matches_reader(name))
                .collect())
        })
        .await
        .map_err(|err| crate::Error::Other(Box::new(err)))?
    }

    pub(super) async fn execute_on_reader<R>(
        &self,
        reader: &str,
        build_req: impl FnOnce(WorkerReply<R>) -> D::Request,
    ) -> Result<R, crate::Error>
    where
        R: Send + 'static,
    {
        match &self.backend {
            ExecutorBackend::Ephemeral => {
                let (reply_tx, reply_rx) = oneshot::channel();
                let req = build_req(reply_tx);
                let driver = Arc::clone(&self.driver);
                let reader = reader.to_owned();
                tokio::task::spawn_blocking(move || {
                    driver.run_ephemeral(&reader, req);
                })
                .await
                .map_err(|err| crate::Error::Other(Box::new(err)))?;
                reply_rx.await.map_err(|_| {
                    crate::Error::Other(format!("{} ephemeral task dropped reply", D::LABEL).into())
                })?
            }
            ExecutorBackend::Persistent(pool) => {
                let worker = pool.get_or_insert_with(reader, PersistentWorker::new);
                let reader = reader.to_owned();
                let driver = Arc::clone(&self.driver);
                worker
                    .call(
                        build_req,
                        move |rx| {
                            if let Err(err) = std::thread::Builder::new()
                                .name(D::WORKER_THREAD_NAME.to_owned())
                                .spawn(move || {
                                    run_worker(&rx, D::LABEL, |pending, rx| {
                                        driver.run_persistent_transaction(&reader, pending, rx)
                                    });
                                })
                            {
                                tracing::error!(
                                    %err,
                                    applet = D::LABEL,
                                    "failed to spawn card worker thread"
                                );
                            }
                        },
                        |msg| crate::Error::Other(msg.into()),
                    )
                    .await
            }
        }
    }

    /// Scans all matching readers, aggregating items from cards that match `filter.serial`.
    pub(super) async fn scan_readers<T>(
        &self,
        build_req: impl Fn(WorkerReply<(u128, Vec<T>)>) -> D::Request,
    ) -> Result<Vec<T>, crate::Error>
    where
        T: Send + 'static,
    {
        let readers = self.matching_readers().await?;
        let mut all_items = Vec::new();
        for reader in readers {
            match self.execute_on_reader(&reader, &build_req).await {
                Ok((serial, items)) => {
                    self.serial_map.record(serial, &reader);
                    if self.filter.matches_serial(serial) {
                        all_items.extend(items);
                    }
                }
                Err(err) if self.driver.is_skippable_error(&err) => {
                    tracing::debug!(
                        reader = %reader,
                        applet = D::LABEL,
                        "skipping reader during key scan: {err}"
                    );
                    if err.is_transport_error() {
                        self.disconnect_reader(&reader).await;
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        reader = %reader,
                        applet = D::LABEL,
                        "failed to list keys on reader: {err}"
                    );
                }
            }
        }
        Ok(all_items)
    }

    /// Routes a card operation to the reader holding `expected_serial` (combined with any
    /// pinned serial in `filter`), falling back to reader re-discovery on miss/drift/error.
    pub(super) async fn route_operation<T>(
        &self,
        expected_serial: u128,
        build_req: impl Fn(Option<u128>, WorkerReply<(u128, CardOperationOutcome<T>)>) -> D::Request,
    ) -> Result<CardOperationOutcome<T>, crate::Error>
    where
        T: Send + 'static,
    {
        let Ok(effective_serial) = self.filter.resolve_expected_serial(Some(expected_serial))
        else {
            return Ok(CardOperationOutcome::NotFound);
        };
        route_by_serial(
            &self.serial_map,
            effective_serial,
            |err| self.driver.is_skippable_error(err),
            || self.matching_readers(),
            |reader| {
                let build_req = &build_req;
                async move {
                    self.execute_on_reader(&reader, |reply| build_req(effective_serial, reply))
                        .await
                }
            },
            |reader| async move {
                self.disconnect_reader(&reader).await;
            },
        )
        .await
    }
}

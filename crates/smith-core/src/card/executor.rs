use std::sync::{Arc, mpsc};

use tokio::sync::oneshot;

use crate::{
    ConnectionMode,
    card::{
        CardFilter, CardOperationOutcome, Serial,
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

#[derive(Clone, Default)]
struct ReaderLock(Arc<tokio::sync::Mutex<()>>);

impl ReaderLock {
    async fn run_blocking<F, R>(&self, f: F) -> Result<R, tokio::task::JoinError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let _guard = self.0.lock().await;
        tokio::task::spawn_blocking(f).await
    }
}

enum ExecutorBackend<Req> {
    Ephemeral(ReaderPool<ReaderLock>),
    Persistent(ReaderPool<PersistentWorker<Req>>),
}

impl<Req> Clone for ExecutorBackend<Req> {
    fn clone(&self) -> Self {
        match self {
            Self::Ephemeral(pool) => Self::Ephemeral(pool.clone()),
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
            ConnectionMode::Ephemeral => ExecutorBackend::Ephemeral(ReaderPool::new()),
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
            ExecutorBackend::Ephemeral(_) => ConnectionMode::Ephemeral,
            ExecutorBackend::Persistent(_) => ConnectionMode::Persistent,
        }
    }

    pub(super) fn filter(&self) -> &CardFilter {
        &self.filter
    }

    pub(super) fn record_serial(&self, serial: Serial, reader: &str) {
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
        .map_err(|err| {
            crate::Error::Card(format!("{} reader discovery task failed: {err}", D::LABEL))
        })?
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
            ExecutorBackend::Ephemeral(pool) => {
                let (reply_tx, reply_rx) = oneshot::channel();
                let req = build_req(reply_tx);
                let driver = Arc::clone(&self.driver);
                let lock = pool.get_or_insert_with(reader, ReaderLock::default);
                let reader = reader.to_owned();
                lock.run_blocking(move || {
                    driver.run_ephemeral(&reader, req);
                })
                .await
                .map_err(|err| {
                    crate::Error::Card(format!("{} ephemeral task failed: {err}", D::LABEL))
                })?;
                reply_rx.await.map_err(|_| {
                    crate::Error::Card(format!("{} ephemeral task dropped reply", D::LABEL))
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
                        |msg| crate::Error::Card(msg.into()),
                    )
                    .await
            }
        }
    }

    /// Scans all matching readers, aggregating items from cards that match `filter.serial`.
    pub(super) async fn scan_readers<T>(
        &self,
        build_req: impl Fn(WorkerReply<(Serial, Vec<T>)>) -> D::Request,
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

    /// Routes a card operation to the reader holding `expected_serial` (checked against any
    /// pinned serial in `filter`), falling back to reader re-discovery on miss/drift/error.
    pub(super) async fn route_operation<T>(
        &self,
        expected_serial: Serial,
        build_req: impl Fn(Serial, WorkerReply<(Serial, CardOperationOutcome<T>)>) -> D::Request,
    ) -> Result<CardOperationOutcome<T>, crate::Error>
    where
        T: Send + 'static,
    {
        if !self.filter.matches_serial(expected_serial) {
            return Ok(CardOperationOutcome::NotFound);
        }
        route_by_serial(
            &self.serial_map,
            expected_serial,
            |err| self.driver.is_skippable_error(err),
            || self.matching_readers(),
            |reader| {
                let build_req = &build_req;
                async move {
                    self.execute_on_reader(&reader, |reply| build_req(expected_serial, reply))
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

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc, Barrier,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use super::*;

    struct TestRequest {
        reply: WorkerReply<usize>,
    }

    impl WorkerRequest<crate::Error> for TestRequest {
        fn fail(self, err: crate::Error) {
            let _ = self.reply.send(Err(err));
        }
    }

    struct ConcurrencyDriver {
        active: AtomicUsize,
        max_active: AtomicUsize,
        completed: AtomicUsize,
        delay: Duration,
        barrier: Option<Arc<Barrier>>,
    }

    impl CardDriver for ConcurrencyDriver {
        type Request = TestRequest;

        const LABEL: &'static str = "Test";
        const WORKER_THREAD_NAME: &'static str = "test-worker";

        fn list_readers(&self) -> Result<Vec<String>, crate::Error> {
            Ok(vec!["reader-a".to_owned(), "reader-b".to_owned()])
        }

        fn is_skippable_error(&self, _err: &crate::Error) -> bool {
            false
        }

        fn run_ephemeral(&self, _reader: &str, req: Self::Request) {
            let current = self.active.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active.fetch_max(current, Ordering::SeqCst);
            if let Some(barrier) = &self.barrier {
                barrier.wait();
            }
            if !self.delay.is_zero() {
                std::thread::sleep(self.delay);
            }
            let seq = self.completed.fetch_add(1, Ordering::SeqCst) + 1;
            self.active.fetch_sub(1, Ordering::SeqCst);
            let _ = req.reply.send(Ok(seq));
        }

        fn run_persistent_transaction(
            &self,
            _reader: &str,
            _pending: &mut Option<Self::Request>,
            _rx: &mpsc::Receiver<WorkerMessage<Self::Request>>,
        ) -> Result<TransactionExit, crate::Error> {
            unreachable!("not used in ephemeral concurrency tests")
        }
    }

    #[tokio::test]
    async fn ephemeral_serializes_concurrent_requests_on_same_reader() {
        let executor = CardExecutor::new(
            CardFilter::default(),
            ConcurrencyDriver {
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                completed: AtomicUsize::new(0),
                delay: Duration::from_millis(15),
                barrier: None,
            },
            ConnectionMode::Ephemeral,
        );

        let mut handles = Vec::new();
        for _ in 0..6 {
            let exec = executor.clone();
            handles.push(tokio::spawn(async move {
                exec.execute_on_reader("reader-a", |reply| TestRequest { reply })
                    .await
            }));
        }

        let mut results = Vec::new();
        for handle in handles {
            results.push(handle.await.unwrap().unwrap());
        }
        results.sort_unstable();

        assert_eq!(results, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(
            executor.driver().max_active.load(Ordering::SeqCst),
            1,
            "ephemeral requests on the same reader must not overlap"
        );
    }

    #[tokio::test]
    async fn ephemeral_allows_parallel_requests_on_different_readers() {
        let executor = CardExecutor::new(
            CardFilter::default(),
            ConcurrencyDriver {
                active: AtomicUsize::new(0),
                max_active: AtomicUsize::new(0),
                completed: AtomicUsize::new(0),
                delay: Duration::ZERO,
                barrier: Some(Arc::new(Barrier::new(2))),
            },
            ConnectionMode::Ephemeral,
        );

        let exec_a = executor.clone();
        let exec_b = executor.clone();
        let (res_a, res_b) = tokio::join!(
            exec_a.execute_on_reader("reader-a", |reply| TestRequest { reply }),
            exec_b.execute_on_reader("reader-b", |reply| TestRequest { reply }),
        );

        res_a.unwrap();
        res_b.unwrap();
        assert_eq!(executor.driver().max_active.load(Ordering::SeqCst), 2);
    }
}

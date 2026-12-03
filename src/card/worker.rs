use std::sync::{Arc, Mutex, mpsc};

use tokio::sync::oneshot;

pub(super) type WorkerReply<T, E = crate::Error> = oneshot::Sender<Result<T, E>>;

/// A typed request dispatched to a [`PersistentWorker`].
///
/// Each request variant embeds its own `oneshot::Sender<Result<R, E>>` so callers
/// receive strongly typed responses without a wrapper response enum or unreachable
/// match arms.
pub(super) trait WorkerRequest<E>: Send + 'static {
    /// Deliver an error that occurred before the request could run (e.g. session open failed).
    fn fail(self, err: E);
}

pub(super) enum WorkerMessage<Req> {
    Request(Req),
    Disconnect { reply: oneshot::Sender<()> },
}

pub(super) enum TransactionExit {
    Disconnect(oneshot::Sender<()>),
    Closed,
    TransportError,
}

type WorkerSender<Req> = mpsc::Sender<WorkerMessage<Req>>;

/// Handle to a lazily spawned per-reader worker thread that owns a persistent
/// smart-card session/transaction across requests.
pub(super) struct PersistentWorker<Req> {
    sender: Arc<Mutex<Option<WorkerSender<Req>>>>,
}

impl<Req> Clone for PersistentWorker<Req> {
    fn clone(&self) -> Self {
        Self {
            sender: Arc::clone(&self.sender),
        }
    }
}

impl<Req> Default for PersistentWorker<Req> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Req> PersistentWorker<Req> {
    pub(super) fn new() -> Self {
        Self {
            sender: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) async fn call<R, E>(
        &self,
        build_req: impl FnOnce(oneshot::Sender<Result<R, E>>) -> Req,
        spawn_worker: impl FnOnce(mpsc::Receiver<WorkerMessage<Req>>),
        on_worker_gone: impl Fn(&'static str) -> E,
    ) -> Result<R, E> {
        let tx = {
            let mut guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard
                .get_or_insert_with(|| {
                    let (tx, rx) = mpsc::channel();
                    spawn_worker(rx);
                    tx
                })
                .clone()
        };

        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(WorkerMessage::Request(build_req(reply_tx)))
            .is_err()
        {
            *self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            return Err(on_worker_gone("card worker thread disconnected"));
        }

        reply_rx
            .await
            .map_err(|_| on_worker_gone("card worker thread dropped reply"))?
    }

    pub(super) async fn disconnect(&self) {
        let tx = {
            let guard = self
                .sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.clone()
        };
        let Some(tx) = tx else {
            return;
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        if tx
            .send(WorkerMessage::Disconnect { reply: reply_tx })
            .is_ok()
        {
            let _ = reply_rx.await;
        }
    }
}

/// Sends `result` on `reply` and returns `true` when `result` is a fatal error
/// that requires tearing down the active persistent session.
pub(super) fn reply_and_check_fatal<R, E>(
    reply: oneshot::Sender<Result<R, E>>,
    result: Result<R, E>,
    is_fatal: impl FnOnce(&E) -> bool,
) -> bool {
    let broken = result.as_ref().err().is_some_and(is_fatal);
    let _ = reply.send(result);
    broken
}

pub(super) fn serve_in_transaction<Req>(
    first_req: Req,
    rx: &mpsc::Receiver<WorkerMessage<Req>>,
    mut handle: impl FnMut(Req) -> bool,
    label: &'static str,
) -> TransactionExit {
    let mut pending = Some(first_req);
    loop {
        let req = match pending.take() {
            Some(req) => req,
            None => match rx.recv() {
                Ok(WorkerMessage::Request(request)) => request,
                Ok(WorkerMessage::Disconnect { reply }) => {
                    return TransactionExit::Disconnect(reply);
                }
                Err(_) => return TransactionExit::Closed,
            },
        };
        if handle(req) {
            tracing::debug!("dropping persistent {label} session after transport error");
            return TransactionExit::TransportError;
        }
    }
}

pub(super) fn run_worker<Req, E>(
    rx: &mpsc::Receiver<WorkerMessage<Req>>,
    label: &'static str,
    mut open_and_serve: impl FnMut(
        &mut Option<Req>,
        &mpsc::Receiver<WorkerMessage<Req>>,
    ) -> Result<TransactionExit, E>,
) where
    Req: WorkerRequest<E>,
{
    while let Ok(msg) = rx.recv() {
        match msg {
            WorkerMessage::Disconnect { reply } => {
                let _ = reply.send(());
            }
            WorkerMessage::Request(request) => {
                let mut pending = Some(request);
                match open_and_serve(&mut pending, rx) {
                    Ok(TransactionExit::Disconnect(disconnect_reply)) => {
                        tracing::debug!("disconnected persistent {label} session");
                        let _ = disconnect_reply.send(());
                    }
                    Ok(TransactionExit::Closed | TransactionExit::TransportError) => {}
                    Err(err) => {
                        if let Some(req) = pending.take() {
                            req.fail(err);
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };

    use tokio::sync::oneshot;

    use super::{
        PersistentWorker, WorkerRequest, reply_and_check_fatal, run_worker, serve_in_transaction,
    };

    #[derive(Debug, PartialEq, Eq)]
    enum MockErr {
        App,
        Transport,
        WorkerGone(&'static str),
    }

    impl MockErr {
        fn is_transport(&self) -> bool {
            matches!(self, Self::Transport)
        }
    }

    enum MockReq {
        Ping {
            reply: oneshot::Sender<Result<usize, MockErr>>,
        },
        AppErr {
            reply: oneshot::Sender<Result<usize, MockErr>>,
        },
        TransportErr {
            reply: oneshot::Sender<Result<usize, MockErr>>,
        },
        Label {
            reply: oneshot::Sender<Result<&'static str, MockErr>>,
        },
    }

    impl WorkerRequest<MockErr> for MockReq {
        fn fail(self, err: MockErr) {
            match self {
                Self::Ping { reply } | Self::AppErr { reply } | Self::TransportErr { reply } => {
                    let _ = reply.send(Err(err));
                }
                Self::Label { reply } => {
                    let _ = reply.send(Err(err));
                }
            }
        }
    }

    struct MockCounters {
        opens: AtomicUsize,
        active: AtomicUsize,
        status_reads: AtomicUsize,
        fail_next_open: AtomicBool,
    }

    impl MockCounters {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                opens: AtomicUsize::new(0),
                active: AtomicUsize::new(0),
                status_reads: AtomicUsize::new(0),
                fail_next_open: AtomicBool::new(false),
            })
        }
    }

    struct ActiveGuard(Arc<MockCounters>);

    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.active.fetch_sub(1, Ordering::SeqCst);
        }
    }

    async fn call_mock<R>(
        worker: &PersistentWorker<MockReq>,
        counters: &Arc<MockCounters>,
        build_req: impl FnOnce(oneshot::Sender<Result<R, MockErr>>) -> MockReq,
    ) -> Result<R, MockErr> {
        let counters = Arc::clone(counters);
        worker
            .call(
                build_req,
                move |rx| {
                    std::thread::spawn(move || {
                        run_worker(&rx, "mock", |pending, rx| {
                            if counters.fail_next_open.swap(false, Ordering::SeqCst) {
                                return Err(MockErr::Transport);
                            }
                            let session_id = counters.opens.fetch_add(1, Ordering::SeqCst) + 1;
                            counters.active.fetch_add(1, Ordering::SeqCst);
                            let _guard = ActiveGuard(Arc::clone(&counters));
                            counters.status_reads.fetch_add(1, Ordering::SeqCst);
                            let first_req = pending.take().unwrap();
                            Ok(serve_in_transaction(
                                first_req,
                                rx,
                                |req| match req {
                                    MockReq::Ping { reply } => reply_and_check_fatal(
                                        reply,
                                        Ok(session_id),
                                        MockErr::is_transport,
                                    ),
                                    MockReq::AppErr { reply } => reply_and_check_fatal(
                                        reply,
                                        Err(MockErr::App),
                                        MockErr::is_transport,
                                    ),
                                    MockReq::TransportErr { reply } => reply_and_check_fatal(
                                        reply,
                                        Err(MockErr::Transport),
                                        MockErr::is_transport,
                                    ),
                                    MockReq::Label { reply } => reply_and_check_fatal(
                                        reply,
                                        Ok("mock-ok"),
                                        MockErr::is_transport,
                                    ),
                                },
                                "mock",
                            ))
                        });
                    });
                },
                MockErr::WorkerGone,
            )
            .await
    }

    #[tokio::test]
    async fn persistent_worker_lazily_opens_and_reuses_transaction_reading_status_once() {
        let counters = MockCounters::new();
        let worker = PersistentWorker::new();

        assert_eq!(counters.opens.load(Ordering::SeqCst), 0);
        assert_eq!(counters.status_reads.load(Ordering::SeqCst), 0);

        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Label { reply }).await,
            Ok("mock-ok")
        );
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 1);
        assert_eq!(counters.status_reads.load(Ordering::SeqCst), 1);
        assert_eq!(counters.active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_keeps_session_on_non_transport_error() {
        let counters = MockCounters::new();
        let worker = PersistentWorker::new();

        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::AppErr { reply }).await,
            Err(MockErr::App)
        );
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_drops_and_reopens_session_on_transport_error() {
        let counters = MockCounters::new();
        let worker = PersistentWorker::new();

        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::TransportErr { reply }).await,
            Err(MockErr::Transport)
        );
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(2)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 2);
        assert_eq!(counters.status_reads.load(Ordering::SeqCst), 2);
        assert_eq!(counters.active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_disconnect_drops_session_synchronously_and_reopens_next() {
        let counters = MockCounters::new();
        let worker = PersistentWorker::new();

        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(counters.active.load(Ordering::SeqCst), 1);

        worker.disconnect().await;
        assert_eq!(counters.active.load(Ordering::SeqCst), 0);

        // Disconnecting while already disconnected is a no-op.
        worker.disconnect().await;
        assert_eq!(counters.active.load(Ordering::SeqCst), 0);

        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(2)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 2);
        assert_eq!(counters.active.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn persistent_worker_clone_shares_active_transaction() {
        let counters = MockCounters::new();
        let worker_a = PersistentWorker::new();
        let worker_b = worker_a.clone();

        assert_eq!(
            call_mock(&worker_a, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(
            call_mock(&worker_b, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 1);

        worker_b.disconnect().await;
        assert_eq!(counters.active.load(Ordering::SeqCst), 0);
        assert_eq!(
            call_mock(&worker_a, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(2)
        );
    }

    #[tokio::test]
    async fn persistent_worker_propagates_open_failure_and_retries_next_request() {
        let counters = MockCounters::new();
        let worker = PersistentWorker::new();
        counters.fail_next_open.store(true, Ordering::SeqCst);

        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Err(MockErr::Transport)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 0);
        assert_eq!(
            call_mock(&worker, &counters, |reply| MockReq::Ping { reply }).await,
            Ok(1)
        );
        assert_eq!(counters.opens.load(Ordering::SeqCst), 1);
    }
}

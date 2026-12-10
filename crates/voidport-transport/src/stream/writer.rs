// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Notify, mpsc, oneshot, watch};

use super::Socket;
use crate::subscribe::NoticeSink;
use crate::wire::{End, Out, write_all_vectored};

struct BorrowRequest<W> {
    grant: oneshot::Sender<W>,
    returned: oneshot::Receiver<Option<W>>,
}

pub(crate) struct WriterHandle<W> {
    tx: mpsc::UnboundedSender<BorrowRequest<W>>,
    waiting: Arc<WaitingGate>,
}

impl<W> Clone for WriterHandle<W> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
            waiting: Arc::clone(&self.waiting),
        }
    }
}

impl<W: Socket> WriterHandle<W> {
    pub(crate) fn spawn(writer: W) -> (Self, Arc<WaitingGate>, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = mpsc::unbounded_channel::<BorrowRequest<W>>();
        let waiting = Arc::new(WaitingGate::default());
        let task = tokio::spawn(async move {
            let mut current = writer;
            while let Some(req) = rx.recv().await {
                match req.grant.send(current) {
                    Ok(()) => match req.returned.await {
                        Ok(Some(returned)) => current = returned,
                        Ok(None) | Err(_) => break,
                    },
                    Err(returned) => {
                        current = returned;
                    }
                }
            }
        });
        (
            Self {
                tx,
                waiting: Arc::clone(&waiting),
            },
            waiting,
            task,
        )
    }

    pub(crate) async fn acquire(
        &self,
        mut stopped: watch::Receiver<bool>,
    ) -> Result<WriterLease<W>, End> {
        let _counted = self.waiting.enter();
        let (grant_tx, grant_rx) = oneshot::channel();
        let (ret_tx, ret_rx) = oneshot::channel();
        self.tx
            .send(BorrowRequest {
                grant: grant_tx,
                returned: ret_rx,
            })
            .map_err(|_| End::stopping())?;
        let lease_stopped = stopped.clone();
        tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => Err(End::stopping()),
            writer = grant_rx => {
                let writer = writer.map_err(|_| End::stopping())?;
                Ok(WriterLease {
                    writer: Some(writer),
                    return_tx: Some(ret_tx),
                    stopped: lease_stopped,
                    failed: false,
                })
            }
        }
    }
}

pub(crate) struct WriterLease<W: Socket> {
    writer: Option<W>,
    return_tx: Option<oneshot::Sender<Option<W>>>,
    stopped: watch::Receiver<bool>,
    failed: bool,
}

impl<W: Socket> WriterLease<W> {
    pub(crate) async fn room_ready(&mut self) -> io::Result<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("writer unavailable"))?;
        writer.poll_writable().await
    }

    pub(crate) fn mark_failed(&mut self) {
        self.failed = true;
    }
}

impl<W: Socket> Out for WriterLease<W> {
    async fn put_vectored(&mut self, parts: &mut [IoSlice<'_>]) -> io::Result<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("writer unavailable"))?;
        let mut stopped = self.stopped.clone();
        let res = tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection stopping")),
            res = write_all_vectored(writer, parts) => res,
        };
        if res.is_err() {
            self.failed = true;
        }
        res
    }

    async fn flush(&mut self) -> io::Result<()> {
        let writer = self
            .writer
            .as_mut()
            .ok_or_else(|| io::Error::other("writer unavailable"))?;
        let res = writer.flush().await;
        if res.is_err() {
            self.failed = true;
        }
        res
    }
}

impl<W: Socket> Drop for WriterLease<W> {
    fn drop(&mut self) {
        let Some(tx) = self.return_tx.take() else {
            return;
        };
        let returned = if self.failed {
            None
        } else {
            self.writer.take()
        };
        if tx.send(returned).is_err() {
            tracing::trace!("writer owner dropped before lease returned");
        }
    }
}

pub(crate) struct StreamNoticeSink<W> {
    pub(crate) writer: WriterHandle<W>,
    pub(crate) stopped: watch::Receiver<bool>,
}

impl<W: Socket> NoticeSink for StreamNoticeSink<W> {
    type Writer<'a>
        = WriterLease<W>
    where
        Self: 'a;

    async fn acquire(&self) -> Option<(Self::Writer<'_>, Option<usize>)> {
        let lease = self.writer.acquire(self.stopped.clone()).await.ok()?;
        Some((lease, None))
    }
}

#[derive(Default)]
pub(crate) struct WaitingGate {
    waiting: AtomicUsize,
    cleared: Notify,
    arrived: Notify,
}

impl WaitingGate {
    fn enter(self: &Arc<Self>) -> WaitingGuard {
        let _prev = self.waiting.fetch_add(1, Ordering::AcqRel);
        self.arrived.notify_waiters();
        WaitingGuard {
            gate: Arc::clone(self),
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.waiting.load(Ordering::Acquire)
    }

    pub(crate) async fn wait_clear(&self, mut stopped: watch::Receiver<bool>) {
        loop {
            let mut notified = std::pin::pin!(self.cleared.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if self.count() == 0 {
                return;
            }
            tokio::select! {
                biased;
                _ = stopped.wait_for(|flag| *flag) => return,
                () = notified => {}
            }
        }
    }

    pub(crate) async fn wait_for_waiter(&self) {
        loop {
            let mut notified = std::pin::pin!(self.arrived.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if self.count() > 0 {
                return;
            }
            notified.await;
        }
    }
}

struct WaitingGuard {
    gate: Arc<WaitingGate>,
}

impl Drop for WaitingGuard {
    fn drop(&mut self) {
        if self.gate.waiting.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.gate.cleared.notify_waiters();
        }
    }
}

#[derive(Default)]
pub(crate) struct ActiveHandlers {
    active: AtomicUsize,
    idle: Notify,
}

impl ActiveHandlers {
    pub(crate) fn enter(self: &Arc<Self>) -> HandlerGuard {
        let _prev = self.active.fetch_add(1, Ordering::AcqRel);
        HandlerGuard {
            tracker: Arc::clone(self),
        }
    }

    pub(crate) async fn wait_idle(&self) {
        loop {
            let mut notified = std::pin::pin!(self.idle.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

pub(crate) struct HandlerGuard {
    tracker: Arc<ActiveHandlers>,
}

impl Drop for HandlerGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.idle.notify_waiters();
        }
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::AsyncWriteExt as _;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use voidport_actor::{try_reserve_vec, try_vec_with_capacity};

use super::Socket;
use crate::subscribe::NoticeSink;
use crate::wire::{End, Out, WRITE_CALL_PIECES, write_all_vectored};

struct BorrowRequest<W> {
    grant: oneshot::Sender<W>,
    returned: oneshot::Receiver<Option<W>>,
}

struct FrameWrite {
    bytes: Vec<u8>,
    done: oneshot::Sender<io::Result<()>>,
    queued_guard: FrameWaitGuard,
}

enum WriteCommand<W> {
    Frame(FrameWrite),
    Borrow(BorrowRequest<W>),
}

pub(crate) struct WriterHandle<W> {
    tx: mpsc::UnboundedSender<WriteCommand<W>>,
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

fn default_send_buffer_budget() -> usize {
    WRITE_CALL_PIECES.saturating_mul(rustix::param::page_size())
}

impl<W: Socket> WriterHandle<W> {
    pub(crate) fn spawn(
        writer: W,
        stopped: watch::Receiver<bool>,
    ) -> (Self, Arc<WaitingGate>, tokio::task::JoinHandle<()>) {
        let budget = writer
            .send_buffer_budget()
            .unwrap_or_else(default_send_buffer_budget);
        let (tx, rx) = mpsc::unbounded_channel::<WriteCommand<W>>();
        let waiting = Arc::new(WaitingGate::new(budget));
        let task = tokio::spawn(run_writer_task(writer, rx, stopped));
        (
            Self {
                tx,
                waiting: Arc::clone(&waiting),
            },
            waiting,
            task,
        )
    }

    pub(crate) async fn send_frame(
        &self,
        bytes: Vec<u8>,
        mut stopped: watch::Receiver<bool>,
    ) -> Result<(), End> {
        if *stopped.borrow() {
            return Err(End::stopping());
        }
        let (done_tx, done_rx) = oneshot::channel();
        let queued_guard = self.waiting.enter_frame(bytes.len());
        self.tx
            .send(WriteCommand::Frame(FrameWrite {
                bytes,
                done: done_tx,
                queued_guard,
            }))
            .map_err(|_| End::stopping())?;
        tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => Err(End::stopping()),
            res = done_rx => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(err)) => Err(End::Socket(err)),
                Err(_) => Err(End::stopping()),
            },
        }
    }

    pub(crate) async fn acquire(
        &self,
        mut stopped: watch::Receiver<bool>,
    ) -> Result<WriterLease<W>, End> {
        let borrow_guard = self.waiting.enter_borrow();
        let (grant_tx, grant_rx) = oneshot::channel();
        let (ret_tx, ret_rx) = oneshot::channel();
        let send_res = self.tx.send(WriteCommand::Borrow(BorrowRequest {
            grant: grant_tx,
            returned: ret_rx,
        }));
        if send_res.is_err() {
            drop(borrow_guard);
            return Err(End::stopping());
        }
        let lease_stopped = stopped.clone();
        let outcome = tokio::select! {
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
        };
        drop(borrow_guard);
        outcome
    }
}

async fn run_writer_task<W: Socket>(
    mut current: W,
    mut rx: mpsc::UnboundedReceiver<WriteCommand<W>>,
    mut stopped: watch::Receiver<bool>,
) {
    let mut frames: Vec<FrameWrite> = Vec::new();
    let mut next_cmd: Option<WriteCommand<W>> = None;
    loop {
        if *stopped.borrow() {
            break;
        }
        let cmd = if let Some(cmd) = next_cmd.take() {
            cmd
        } else {
            tokio::select! {
                biased;
                _ = stopped.wait_for(|flag| *flag) => break,
                maybe = rx.recv() => match maybe {
                    Some(cmd) => cmd,
                    None => break,
                },
            }
        };
        match cmd {
            WriteCommand::Frame(first) => {
                frames.clear();
                if try_reserve_vec(&mut frames, 1).is_err() {
                    if first
                        .done
                        .send(Err(io::Error::from(io::ErrorKind::OutOfMemory)))
                        .is_err()
                    {
                        tracing::trace!("frame write waiter dropped before OOM delivery");
                    }
                    break;
                }
                frames.push(first);
                while try_reserve_vec(&mut frames, 1).is_ok() {
                    match rx.try_recv() {
                        Ok(WriteCommand::Frame(more)) => frames.push(more),
                        Ok(borrow @ WriteCommand::Borrow(_)) => {
                            next_cmd = Some(borrow);
                            break;
                        }
                        Err(
                            mpsc::error::TryRecvError::Empty
                            | mpsc::error::TryRecvError::Disconnected,
                        ) => break,
                    }
                }
                let write_res = write_frame_batch(&mut current, &frames, &mut stopped).await;
                let failed = write_res.is_err();
                notify_batch_done(&mut frames, write_res);
                if failed {
                    break;
                }
            }
            WriteCommand::Borrow(req) => match req.grant.send(current) {
                Ok(()) => match req.returned.await {
                    Ok(Some(returned)) => current = returned,
                    Ok(None) | Err(_) => break,
                },
                Err(returned) => {
                    current = returned;
                }
            },
        }
    }
}

async fn write_frame_batch<W: Socket>(
    writer: &mut W,
    frames: &[FrameWrite],
    stopped: &mut watch::Receiver<bool>,
) -> io::Result<()> {
    for chunk in frames.chunks(WRITE_CALL_PIECES) {
        let mut slices = try_vec_with_capacity::<IoSlice<'_>>(chunk.len())
            .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        for frame in chunk {
            slices.push(IoSlice::new(&frame.bytes));
        }
        tokio::select! {
            biased;
            _ = stopped.wait_for(|flag| *flag) => {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection stopping"));
            }
            res = write_all_vectored(writer, &mut slices) => res?,
        }
    }
    tokio::select! {
        biased;
        _ = stopped.wait_for(|flag| *flag) => {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "connection stopping"))
        }
        res = writer.flush() => res,
    }
}

fn notify_batch_done(frames: &mut Vec<FrameWrite>, result: io::Result<()>) {
    match result {
        Ok(()) => {
            for frame in frames.drain(..) {
                drop(frame.queued_guard);
                if frame.done.send(Ok(())).is_err() {
                    tracing::trace!("frame write waiter dropped before completion");
                }
            }
        }
        Err(err) => {
            let kind = err.kind();
            let mut first_err = Some(err);
            for frame in frames.drain(..) {
                drop(frame.queued_guard);
                let frame_err = first_err
                    .take()
                    .unwrap_or_else(|| io::Error::new(kind, "batched stream write failed"));
                if frame.done.send(Err(frame_err)).is_err() {
                    tracing::trace!("frame write waiter dropped before error delivery");
                }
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

pub(crate) struct WaitingGate {
    borrows: AtomicUsize,
    any: AtomicUsize,
    queued_bytes: AtomicUsize,
    budget: usize,
    cleared: Notify,
    arrived: Notify,
}

impl WaitingGate {
    fn new(budget: usize) -> Self {
        Self {
            borrows: AtomicUsize::new(0),
            any: AtomicUsize::new(0),
            queued_bytes: AtomicUsize::new(0),
            budget: budget.max(1),
            cleared: Notify::new(),
            arrived: Notify::new(),
        }
    }

    fn enter_borrow(self: &Arc<Self>) -> BorrowWaitGuard {
        let prev_borrows = self.borrows.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev_borrows < usize::MAX);
        let prev_any = self.any.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev_any < usize::MAX);
        self.arrived.notify_waiters();
        BorrowWaitGuard {
            gate: Arc::clone(self),
        }
    }

    fn enter_frame(self: &Arc<Self>, bytes: usize) -> FrameWaitGuard {
        let prev_any = self.any.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev_any < usize::MAX);
        let prev_bytes = self.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        debug_assert!(prev_bytes <= usize::MAX - bytes);
        self.arrived.notify_waiters();
        FrameWaitGuard {
            gate: Arc::clone(self),
            bytes,
        }
    }

    pub(crate) fn enter_payload(self: &Arc<Self>, bytes: usize) -> PayloadBudgetGuard {
        let prev_bytes = self.queued_bytes.fetch_add(bytes, Ordering::AcqRel);
        debug_assert!(prev_bytes <= usize::MAX - bytes);
        PayloadBudgetGuard {
            gate: Arc::clone(self),
            bytes,
        }
    }

    fn release_bytes(&self, bytes: usize) {
        let prev = self.queued_bytes.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(prev >= bytes);
        if prev > self.budget && prev - bytes <= self.budget {
            self.cleared.notify_waiters();
        }
    }

    pub(crate) fn count(&self) -> usize {
        self.any.load(Ordering::Acquire)
    }

    fn is_congested(&self) -> bool {
        self.borrows.load(Ordering::Acquire) > 0
            || self.queued_bytes.load(Ordering::Acquire) > self.budget
    }

    pub(crate) async fn wait_clear(&self, mut stopped: watch::Receiver<bool>) {
        loop {
            let mut notified = std::pin::pin!(self.cleared.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if !self.is_congested() {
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
        self.wait_for_count(1).await;
    }

    pub(crate) async fn wait_for_count(&self, target: usize) {
        loop {
            let mut notified = std::pin::pin!(self.arrived.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if self.count() >= target {
                return;
            }
            notified.await;
        }
    }
}

struct BorrowWaitGuard {
    gate: Arc<WaitingGate>,
}

impl Drop for BorrowWaitGuard {
    fn drop(&mut self) {
        let prev_any = self.gate.any.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev_any > 0);
        if self.gate.borrows.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.gate.cleared.notify_waiters();
        }
    }
}

struct FrameWaitGuard {
    gate: Arc<WaitingGate>,
    bytes: usize,
}

impl Drop for FrameWaitGuard {
    fn drop(&mut self) {
        let prev_any = self.gate.any.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev_any > 0);
        self.gate.release_bytes(self.bytes);
    }
}

pub(crate) struct PayloadBudgetGuard {
    gate: Arc<WaitingGate>,
    bytes: usize,
}

impl Drop for PayloadBudgetGuard {
    fn drop(&mut self) {
        self.gate.release_bytes(self.bytes);
    }
}

#[derive(Default)]
pub(crate) struct ActiveHandlers {
    active: AtomicUsize,
    idle: Notify,
}

impl ActiveHandlers {
    pub(crate) fn enter(self: &Arc<Self>) -> HandlerGuard {
        let prev = self.active.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev < usize::MAX);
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

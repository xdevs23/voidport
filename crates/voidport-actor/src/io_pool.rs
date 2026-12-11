// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, ThreadId};

use thiserror::Error;
use tokio::sync::{Notify, oneshot};

use crate::actor::Reply;
use crate::oom::OomError;

type BoxedJob = Box<dyn FnOnce() + Send + 'static>;

struct QueuedJob {
    epoch: u64,
    job: BoxedJob,
}

#[derive(Debug, Default)]
struct Epochs {
    current: u64,
    engaged: VecDeque<(u64, usize)>,
}

impl Epochs {
    fn earliest(&self) -> u64 {
        self.engaged
            .front()
            .map_or(self.current, |&(epoch, _)| epoch)
    }

    fn try_reserve_for_engage(&mut self) -> Result<(), OomError> {
        if matches!(self.engaged.back(), Some(&(epoch, _)) if epoch == self.current) {
            return Ok(());
        }
        self.engaged.try_reserve(1).map_err(|_| OomError::new())
    }

    fn engage(&mut self) -> u64 {
        match self.engaged.back_mut() {
            Some((epoch, count)) if *epoch == self.current => *count += 1,
            _ => self.engaged.push_back((self.current, 1)),
        }
        self.current
    }

    fn release(&mut self, epoch: u64) -> bool {
        let index = self.engaged.partition_point(|&(e, _)| e < epoch);
        match self.engaged.get_mut(index) {
            Some((e, count)) if *e == epoch && *count > 1 => {
                *count -= 1;
                false
            }
            Some((e, _)) if *e == epoch => self.engaged.remove(index).is_some() && index == 0,
            _ => false,
        }
    }

    fn end(&mut self) -> Option<u64> {
        if self.engaged.is_empty() {
            return None;
        }
        let ended = self.current;
        self.current = self.current.wrapping_add(1);
        Some(ended)
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum IoPoolError {
    #[error("I/O pool is closed")]
    Closed,
    #[error("I/O pool worker job panicked")]
    Panicked,
    #[error(transparent)]
    Oom(#[from] OomError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PoolState {
    Open,
    Closing,
    Joined,
}

struct PoolInner {
    queue: VecDeque<QueuedJob>,
    epochs: Epochs,
    busy_threads: usize,
    total_threads: usize,
    waiting_threads: usize,
    spawning: usize,
    retire_budget: usize,
    exiting_threads: usize,
    state: PoolState,
    workers: Vec<JoinHandle<()>>,
    exited_ids: Vec<ThreadId>,
}

struct CloseQueue {
    fds: VecDeque<OwnedFd>,
    submitted_seq: u64,
    closed_seq: u64,
    waiters: Vec<(u64, Reply<()>)>,
    scheduled: bool,
}

struct PoolShared {
    inner: Mutex<PoolInner>,
    cv: Condvar,
    earliest_ended: Notify,
    shrink_notify: Notify,
    close_queue: Mutex<CloseQueue>,
}

impl PoolShared {
    fn lock_inner(&self) -> MutexGuard<'_, PoolInner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_close_queue(&self) -> MutexGuard<'_, CloseQueue> {
        self.close_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

struct PoolHandle {
    shared: Arc<PoolShared>,
}

impl Drop for PoolHandle {
    fn drop(&mut self) {
        let mut inner = self.shared.lock_inner();
        if inner.state == PoolState::Open {
            inner.state = PoolState::Closing;
            inner.retire_budget = 0;
            self.shared.cv.notify_all();
            drop(inner);
            self.shared.shrink_notify.notify_waiters();
        }
    }
}

#[derive(Clone)]
pub struct IoPool {
    handle: Arc<PoolHandle>,
}

impl fmt::Debug for IoPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let inner = self.handle.shared.lock_inner();
        f.debug_struct("IoPool")
            .field("total_threads", &inner.total_threads)
            .field("busy_threads", &inner.busy_threads)
            .field("queued", &inner.queue.len())
            .field("state", &inner.state)
            .finish()
    }
}

impl IoPool {
    /// # Errors
    /// Returns an `io::Error` if the operating system fails to spawn the initial worker thread.
    pub fn new() -> io::Result<Self> {
        let shared = Arc::new(PoolShared {
            inner: Mutex::new(PoolInner {
                queue: VecDeque::new(),
                epochs: Epochs::default(),
                busy_threads: 0,
                total_threads: 1,
                waiting_threads: 0,
                spawning: 0,
                retire_budget: 0,
                exiting_threads: 0,
                state: PoolState::Open,
                workers: Vec::new(),
                exited_ids: Vec::new(),
            }),
            cv: Condvar::new(),
            earliest_ended: Notify::new(),
            shrink_notify: Notify::new(),
            close_queue: Mutex::new(CloseQueue {
                fds: VecDeque::new(),
                submitted_seq: 0,
                closed_seq: 0,
                waiters: Vec::new(),
                scheduled: false,
            }),
        });

        let worker = spawn_worker_thread(Arc::clone(&shared))?;
        shared.lock_inner().workers.push(worker);

        Ok(Self {
            handle: Arc::new(PoolHandle { shared }),
        })
    }

    /// # Errors
    /// Returns [`IoPoolError::Closed`] if the pool has been closed, [`IoPoolError::Panicked`]
    /// if `f` panics, or [`IoPoolError::Oom`] if queuing cannot reserve memory.
    pub async fn spawn<F, R>(&self, f: F) -> Result<R, IoPoolError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let reply = Reply::new(tx);
        self.submit_raw(Box::new(move || reply.send(f())))?;
        rx.await.map_err(|_| IoPoolError::Panicked)
    }

    /// # Errors
    /// Returns [`IoPoolError::Closed`] if the pool is closed or [`IoPoolError::Oom`]
    /// if the internal queue cannot grow.
    pub fn submit_detached<F>(&self, f: F) -> Result<(), IoPoolError>
    where
        F: FnOnce() + Send + 'static,
    {
        self.submit_raw(Box::new(f))
    }

    pub async fn wait_epoch_drained(&self) {
        let Some(ended) = self.handle.shared.lock_inner().epochs.end() else {
            return;
        };
        loop {
            let mut notified = std::pin::pin!(self.handle.shared.earliest_ended.notified());
            let notified_already = notified.as_mut().enable();
            if self.handle.shared.lock_inner().epochs.earliest() > ended {
                return;
            }
            if !notified_already {
                notified.await;
            }
        }
    }

    pub async fn shrink_idle(&self) {
        let reaped = {
            let mut inner = self.handle.shared.lock_inner();
            let reaped = take_exited_handles(&mut inner);
            if inner.state == PoolState::Open {
                let idle = inner
                    .total_threads
                    .saturating_sub(inner.busy_threads)
                    .saturating_sub(inner.spawning);
                let excess = inner.total_threads.saturating_sub(1).min(idle);
                if excess > 0 {
                    inner.retire_budget = inner.retire_budget.max(excess);
                    self.handle.shared.cv.notify_all();
                }
            }
            reaped
        };
        join_handles(reaped);

        loop {
            let mut notified = std::pin::pin!(self.handle.shared.shrink_notify.notified());
            let notified_already = notified.as_mut().enable();
            let done = {
                let inner = self.handle.shared.lock_inner();
                inner.state != PoolState::Open
                    || (inner.retire_budget == 0
                        && inner.exiting_threads == 0
                        && (inner.exited_ids.is_empty() || inner.spawning == 0))
            };
            if done {
                break;
            }
            if !notified_already {
                notified.await;
            }
        }

        let reaped = {
            let mut inner = self.handle.shared.lock_inner();
            take_exited_handles(&mut inner)
        };
        join_handles(reaped);
    }

    pub fn defer_close(&self, fd: OwnedFd) {
        let need_schedule = {
            let mut cq = self.handle.shared.lock_close_queue();
            if cq.fds.try_reserve(1).is_err() {
                drop(cq);
                self.submit_close_fallback(Box::new(move || drop(fd)));
                return;
            }
            cq.fds.push_back(fd);
            cq.submitted_seq = cq.submitted_seq.saturating_add(1);
            if cq.scheduled {
                false
            } else {
                cq.scheduled = true;
                true
            }
        };
        if need_schedule {
            self.schedule_closer();
        }
    }

    pub fn defer_close_batch(&self, fds: Vec<OwnedFd>) {
        if fds.is_empty() {
            return;
        }
        let need_schedule = {
            let mut cq = self.handle.shared.lock_close_queue();
            if cq.fds.try_reserve(fds.len()).is_err() {
                drop(cq);
                self.submit_close_fallback(Box::new(move || drop(fds)));
                return;
            }
            cq.fds.extend(fds);
            cq.submitted_seq = cq.submitted_seq.saturating_add(1);
            if cq.scheduled {
                false
            } else {
                cq.scheduled = true;
                true
            }
        };
        if need_schedule {
            self.schedule_closer();
        }
    }

    pub async fn flush_closes(&self) {
        let rx = {
            let mut cq = self.handle.shared.lock_close_queue();
            let target = cq.submitted_seq;
            if cq.closed_seq >= target {
                return;
            }
            let (tx, rx) = oneshot::channel();
            cq.waiters.push((target, Reply::new(tx)));
            rx
        };
        drop(rx.await);
    }

    #[must_use]
    pub fn close_batcher(&self) -> CloseBatcher {
        CloseBatcher { pool: self.clone() }
    }

    #[must_use]
    pub fn worker_count(&self) -> usize {
        self.handle.shared.lock_inner().total_threads
    }

    pub async fn close(&self) {
        let shared = Arc::clone(&self.handle.shared);
        let res = tokio::task::spawn_blocking(move || close_blocking(&shared)).await;
        if let Err(err) = res {
            tracing::error!(error = %err, "io_pool close helper task failed");
        }
    }

    fn schedule_closer(&self) {
        let shared = Arc::clone(&self.handle.shared);
        if self
            .submit_raw(Box::new(move || drain_close_queue(&shared)))
            .is_err()
        {
            let fallback = Arc::clone(&self.handle.shared);
            let spawned = thread::Builder::new()
                .name("voidport-close".to_owned())
                .spawn(move || drain_close_queue(&fallback));
            if let Err(err) = spawned {
                tracing::error!(error = %err, "failed to spawn fallback closer thread");
            }
        }
    }

    fn submit_close_fallback(&self, job: BoxedJob) {
        if self.submit_raw(job).is_err() {
            tracing::warn!("io_pool rejected fallback close job");
        }
    }

    fn submit_raw(&self, job: BoxedJob) -> Result<(), IoPoolError> {
        let (should_spawn, notify_waiter, notify_shrink) = {
            let mut inner = self.handle.shared.lock_inner();
            if inner.state != PoolState::Open {
                return Err(IoPoolError::Closed);
            }
            inner.queue.try_reserve(1).map_err(|_| OomError::new())?;
            inner.epochs.try_reserve_for_engage()?;
            let epoch = inner.epochs.engage();
            inner.queue.push_back(QueuedJob { epoch, job });

            let notify_shrink = if inner.retire_budget > 0 {
                inner.retire_budget = 0;
                inner.exiting_threads == 0
            } else {
                false
            };

            let needed = inner.busy_threads.saturating_add(inner.queue.len());
            let should_spawn = if needed > inner.total_threads {
                inner.total_threads += 1;
                inner.spawning += 1;
                true
            } else {
                false
            };
            let notify_waiter = inner.waiting_threads > 0;
            (should_spawn, notify_waiter, notify_shrink)
        };

        if notify_waiter {
            self.handle.shared.cv.notify_one();
        }
        if notify_shrink {
            self.handle.shared.shrink_notify.notify_waiters();
        }

        if should_spawn {
            match spawn_worker_thread(Arc::clone(&self.handle.shared)) {
                Ok(handle) => {
                    let notify_shrink = {
                        let mut inner = self.handle.shared.lock_inner();
                        inner.workers.push(handle);
                        inner.spawning -= 1;
                        if inner.spawning == 0 {
                            if inner.state != PoolState::Open {
                                self.handle.shared.cv.notify_all();
                            }
                            !inner.exited_ids.is_empty()
                        } else {
                            false
                        }
                    };
                    if notify_shrink {
                        self.handle.shared.shrink_notify.notify_waiters();
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "failed to spawn additional io_pool thread");
                    let notify_shrink = {
                        let mut inner = self.handle.shared.lock_inner();
                        inner.total_threads -= 1;
                        inner.spawning -= 1;
                        let spawned_zero_with_exited = if inner.spawning == 0 {
                            if inner.state != PoolState::Open {
                                self.handle.shared.cv.notify_all();
                            }
                            !inner.exited_ids.is_empty()
                        } else {
                            false
                        };
                        let max_retire = inner.total_threads.saturating_sub(1);
                        let budget_cleared = if inner.retire_budget > max_retire {
                            inner.retire_budget = max_retire;
                            inner.retire_budget == 0 && inner.exiting_threads == 0
                        } else {
                            false
                        };
                        spawned_zero_with_exited || budget_cleared
                    };
                    if notify_shrink {
                        self.handle.shared.shrink_notify.notify_waiters();
                    }
                }
            }
        }

        Ok(())
    }
}

fn take_exited_handles(inner: &mut PoolInner) -> Vec<JoinHandle<()>> {
    if inner.exited_ids.is_empty() {
        return Vec::new();
    }
    let mut reaped = Vec::new();
    let mut i = 0;
    while i < inner.workers.len() {
        let tid = inner.workers[i].thread().id();
        if let Some(pos) = inner.exited_ids.iter().position(|&id| id == tid) {
            let removed = inner.exited_ids.swap_remove(pos);
            debug_assert_eq!(removed, tid);
            reaped.push(inner.workers.swap_remove(i));
        } else {
            i += 1;
        }
    }
    reaped
}

fn join_handles(handles: Vec<JoinHandle<()>>) {
    for handle in handles {
        if handle.join().is_err() {
            tracing::error!("io_pool worker thread panicked");
        }
    }
}

#[derive(Clone, Debug)]
pub struct CloseBatcher {
    pool: IoPool,
}

impl CloseBatcher {
    pub fn defer_close(&self, fd: OwnedFd) {
        self.pool.defer_close(fd);
    }

    pub fn defer_close_batch(&self, fds: Vec<OwnedFd>) {
        self.pool.defer_close_batch(fds);
    }

    pub async fn flush(&self) {
        self.pool.flush_closes().await;
    }
}

fn spawn_worker_thread(shared: Arc<PoolShared>) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("voidport-io".to_owned())
        .spawn(move || worker_loop(&shared))
}

enum LoopAction {
    Run(QueuedJob),
    ExitClosing,
    ExitRetiring,
}

fn worker_loop(shared: &PoolShared) {
    let mut completed_epoch: Option<u64> = None;
    loop {
        let action = {
            let mut inner = shared.lock_inner();
            if let Some(epoch) = completed_epoch.take() {
                inner.busy_threads -= 1;
                if inner.epochs.release(epoch) {
                    drop(inner);
                    shared.earliest_ended.notify_waiters();
                    inner = shared.lock_inner();
                }
            }
            loop {
                if let Some(queued) = inner.queue.pop_front() {
                    inner.busy_threads += 1;
                    break LoopAction::Run(queued);
                }
                if inner.state != PoolState::Open {
                    inner.total_threads = inner.total_threads.saturating_sub(1);
                    break LoopAction::ExitClosing;
                }
                if inner.retire_budget > 0 && inner.total_threads > 1 {
                    inner.retire_budget -= 1;
                    inner.total_threads -= 1;
                    inner.exiting_threads += 1;
                    break LoopAction::ExitRetiring;
                }
                inner.waiting_threads += 1;
                inner = shared
                    .cv
                    .wait(inner)
                    .unwrap_or_else(PoisonError::into_inner);
                inner.waiting_threads -= 1;
            }
        };

        match action {
            LoopAction::Run(queued) => {
                if panic::catch_unwind(AssertUnwindSafe(queued.job)).is_err() {
                    tracing::error!("io_pool worker job panicked");
                }
                completed_epoch = Some(queued.epoch);
            }
            LoopAction::ExitClosing => break,
            LoopAction::ExitRetiring => {
                let notify_shrink = {
                    let mut inner = shared.lock_inner();
                    inner.exited_ids.push(thread::current().id());
                    inner.exiting_threads = inner.exiting_threads.saturating_sub(1);
                    inner.retire_budget == 0 && inner.exiting_threads == 0
                };
                if notify_shrink {
                    shared.shrink_notify.notify_waiters();
                }
                break;
            }
        }
    }
}

fn close_blocking(shared: &PoolShared) {
    let handles = {
        let mut inner = shared.lock_inner();
        match inner.state {
            PoolState::Joined => return,
            PoolState::Closing => {
                while inner.state != PoolState::Joined {
                    inner = shared
                        .cv
                        .wait(inner)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                return;
            }
            PoolState::Open => {
                inner.state = PoolState::Closing;
                inner.retire_budget = 0;
                shared.cv.notify_all();
            }
        }

        while inner.spawning > 0 {
            inner = shared
                .cv
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
        inner.exited_ids.clear();
        std::mem::take(&mut inner.workers)
    };
    shared.shrink_notify.notify_waiters();

    join_handles(handles);

    drain_close_queue(shared);

    let mut inner = shared.lock_inner();
    inner.state = PoolState::Joined;
    shared.cv.notify_all();
}

fn drain_close_queue(shared: &PoolShared) {
    loop {
        let (batch, end_seq) = {
            let mut cq = shared.lock_close_queue();
            if cq.fds.is_empty() {
                cq.scheduled = false;
                return;
            }
            (std::mem::take(&mut cq.fds), cq.submitted_seq)
        };

        drop(batch);

        let ready = {
            let mut cq = shared.lock_close_queue();
            cq.closed_seq = end_seq;
            let mut ready = Vec::new();
            let mut i = 0;
            while i < cq.waiters.len() {
                if cq.waiters[i].0 <= cq.closed_seq {
                    let (_, reply) = cq.waiters.swap_remove(i);
                    ready.push(reply);
                } else {
                    i += 1;
                }
            }
            ready
        };

        for reply in ready {
            reply.send(());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::future::Future;
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Barrier as OsBarrier, mpsc as std_mpsc};
    use std::task::{Context, Poll, Waker};
    use std::thread;

    use tokio::sync::oneshot;

    use super::{IoPool, Reply};

    fn is_pending<F: Future<Output = ()>>(fut: Pin<&mut F>) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        matches!(fut.poll(&mut cx), Poll::Pending)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn excess_workers_shrink_to_baseline_and_reap_handles() -> io::Result<()> {
        const BURST: usize = 8;
        let pool = IoPool::new()?;
        let barrier = Arc::new(OsBarrier::new(BURST));

        let mut tasks = Vec::with_capacity(BURST);
        for _ in 0..BURST {
            let p = pool.clone();
            let b = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                p.spawn(move || b.wait().is_leader()).await
            }));
        }
        let mut leaders = 0usize;
        for task in tasks {
            let joined = task.await;
            assert!(joined.is_ok());
            if let Ok(res) = joined {
                assert!(res.is_ok());
                if let Ok(true) = res {
                    leaders += 1;
                }
            }
        }
        assert_eq!(leaders, 1);
        assert!(pool.worker_count() >= BURST);

        pool.wait_epoch_drained().await;
        pool.shrink_idle().await;
        assert_eq!(pool.worker_count(), 1);
        assert_eq!(pool.handle.shared.lock_inner().workers.len(), 1);
        assert_eq!(pool.spawn(|| 77usize).await, Ok(77));

        pool.close().await;
        assert_eq!(pool.worker_count(), 0);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn idle_workers_are_reused_without_churn_across_bursts() -> io::Result<()> {
        const BURST: usize = 6;
        let pool = IoPool::new()?;

        let run_burst = |pool: &IoPool| {
            let barrier = Arc::new(OsBarrier::new(BURST));
            let mut tasks = Vec::with_capacity(BURST);
            for _ in 0..BURST {
                let p = pool.clone();
                let b = Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    p.spawn(move || (b.wait().is_leader(), thread::current().id()))
                        .await
                }));
            }
            async move {
                let mut ids = HashSet::with_capacity(BURST);
                let mut leaders = 0usize;
                for task in tasks {
                    let joined = task.await;
                    assert!(joined.is_ok());
                    if let Ok(Ok((is_leader, tid))) = joined {
                        if is_leader {
                            leaders += 1;
                        }
                        assert!(ids.insert(tid));
                    }
                }
                assert_eq!(leaders, 1);
                ids
            }
        };

        let first_ids = run_burst(&pool).await;
        assert_eq!(first_ids.len(), BURST);
        pool.wait_epoch_drained().await;
        assert_eq!(pool.worker_count(), BURST);
        assert_eq!(pool.handle.shared.lock_inner().exited_ids, []);

        let second_ids = run_burst(&pool).await;
        assert_eq!(second_ids, first_ids);
        assert_eq!(pool.worker_count(), BURST);
        assert_eq!(pool.handle.shared.lock_inner().exited_ids, []);

        pool.close().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn wait_epoch_drained_waits_for_earlier_jobs_only() -> io::Result<()> {
        let pool = IoPool::new()?;
        assert!(!is_pending(std::pin::pin!(pool.wait_epoch_drained())));

        let (entered1_tx, entered1_rx) = oneshot::channel();
        let (release1_tx, release1_rx) = std_mpsc::channel::<()>();
        assert!(
            pool.submit_detached(move || {
                Reply::new(entered1_tx).send(());
                assert_eq!(release1_rx.recv(), Ok(()));
            })
            .is_ok()
        );
        assert_eq!(entered1_rx.await, Ok(()));

        let mut first_wait = std::pin::pin!(pool.wait_epoch_drained());
        assert!(is_pending(first_wait.as_mut()));

        let (entered2_tx, entered2_rx) = oneshot::channel();
        let (release2_tx, release2_rx) = std_mpsc::channel::<()>();
        assert!(
            pool.submit_detached(move || {
                Reply::new(entered2_tx).send(());
                assert_eq!(release2_rx.recv(), Ok(()));
            })
            .is_ok()
        );
        assert_eq!(entered2_rx.await, Ok(()));

        let mut second_wait = std::pin::pin!(pool.wait_epoch_drained());
        assert!(is_pending(second_wait.as_mut()));

        // Releasing the earlier job completes first_wait even while the later job still runs.
        assert!(release1_tx.send(()).is_ok());
        first_wait.await;
        assert!(is_pending(second_wait.as_mut()));

        // Dropped waits behind a running job leave only the running job's epoch entry.
        for _ in 0..32 {
            let mut dropped_wait = std::pin::pin!(pool.wait_epoch_drained());
            assert!(is_pending(dropped_wait.as_mut()));
        }
        assert_eq!(pool.handle.shared.lock_inner().epochs.engaged.len(), 1);

        assert!(release2_tx.send(()).is_ok());
        second_wait.await;
        assert!(pool.handle.shared.lock_inner().epochs.engaged.is_empty());

        pool.close().await;
        Ok(())
    }
}

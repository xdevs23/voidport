// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::os::fd::OwnedFd;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};

use thiserror::Error;
use tokio::sync::oneshot;

use crate::actor::Reply;
use crate::oom::OomError;

type BoxedJob = Box<dyn FnOnce() + Send + 'static>;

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
    queue: VecDeque<BoxedJob>,
    busy_threads: usize,
    total_threads: usize,
    spawning: usize,
    state: PoolState,
    workers: Vec<JoinHandle<()>>,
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
            self.shared.cv.notify_all();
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
                busy_threads: 0,
                total_threads: 1,
                spawning: 0,
                state: PoolState::Open,
                workers: Vec::new(),
            }),
            cv: Condvar::new(),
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
        let should_spawn = {
            let mut inner = self.handle.shared.lock_inner();
            if inner.state != PoolState::Open {
                return Err(IoPoolError::Closed);
            }
            inner.queue.try_reserve(1).map_err(|_| OomError::new())?;
            inner.queue.push_back(job);

            let needed = inner.busy_threads.saturating_add(inner.queue.len());
            if needed > inner.total_threads {
                inner.total_threads += 1;
                inner.spawning += 1;
                true
            } else {
                false
            }
        };

        self.handle.shared.cv.notify_one();

        if should_spawn {
            match spawn_worker_thread(Arc::clone(&self.handle.shared)) {
                Ok(handle) => {
                    let mut inner = self.handle.shared.lock_inner();
                    inner.workers.push(handle);
                    inner.spawning -= 1;
                    if inner.spawning == 0 {
                        self.handle.shared.cv.notify_all();
                    }
                }
                Err(err) => {
                    tracing::debug!(error = %err, "failed to spawn additional io_pool thread");
                    let mut inner = self.handle.shared.lock_inner();
                    inner.total_threads -= 1;
                    inner.spawning -= 1;
                    if inner.spawning == 0 {
                        self.handle.shared.cv.notify_all();
                    }
                }
            }
        }

        Ok(())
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

fn worker_loop(shared: &PoolShared) {
    loop {
        let job = {
            let mut inner = shared.lock_inner();
            loop {
                if let Some(job) = inner.queue.pop_front() {
                    inner.busy_threads += 1;
                    break Some(job);
                }
                if inner.state != PoolState::Open {
                    inner.total_threads = inner.total_threads.saturating_sub(1);
                    break None;
                }
                inner = shared
                    .cv
                    .wait(inner)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };

        let Some(job) = job else {
            break;
        };

        if panic::catch_unwind(AssertUnwindSafe(job)).is_err() {
            tracing::error!("io_pool worker job panicked");
        }

        shared.lock_inner().busy_threads -= 1;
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
                shared.cv.notify_all();
            }
        }

        while inner.spawning > 0 {
            inner = shared
                .cv
                .wait(inner)
                .unwrap_or_else(PoisonError::into_inner);
        }
        std::mem::take(&mut inner.workers)
    };

    for handle in handles {
        if handle.join().is_err() {
            tracing::error!("io_pool worker thread panicked");
        }
    }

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

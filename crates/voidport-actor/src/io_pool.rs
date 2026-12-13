// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle, ThreadId};

use thiserror::Error;
use tokio::sync::{Notify, oneshot};

use crate::actor::Reply;
use crate::oom::OomError;

type BoxedJob = Box<dyn FnOnce() + Send + 'static>;

struct QueuedJob {
    epoch: u64,
    origin_shard: usize,
    job: BoxedJob,
}

#[derive(Debug, Default)]
struct ShardEpochs {
    engaged: VecDeque<(u64, usize)>,
}

impl ShardEpochs {
    fn earliest(&self, current: u64) -> u64 {
        self.engaged.front().map_or(current, |&(epoch, _)| epoch)
    }

    fn try_reserve_for_engage(&mut self, current: u64) -> Result<(), OomError> {
        if matches!(self.engaged.back(), Some(&(epoch, _)) if epoch == current) {
            return Ok(());
        }
        self.engaged.try_reserve(1).map_err(|_| OomError::new())
    }

    fn engage(&mut self, current: u64) {
        match self.engaged.back_mut() {
            Some((epoch, count)) if *epoch == current => *count += 1,
            _ => self.engaged.push_back((current, 1)),
        }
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
#[repr(u8)]
enum PoolState {
    Open = 0,
    Closing = 1,
    Joined = 2,
}

impl PoolState {
    fn from_u8(raw: u8) -> Self {
        match raw {
            0 => Self::Open,
            1 => Self::Closing,
            _ => Self::Joined,
        }
    }
}

#[derive(Default)]
struct ShardQueue {
    jobs: VecDeque<QueuedJob>,
    epochs: ShardEpochs,
    waiting: usize,
    pending_wakeups: usize,
    closed: bool,
}

struct Shard {
    inner: Mutex<ShardQueue>,
    cv: Condvar,
    unnotified: AtomicUsize,
}

impl Shard {
    fn new() -> Self {
        Self {
            inner: Mutex::new(ShardQueue::default()),
            cv: Condvar::new(),
            unnotified: AtomicUsize::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ShardQueue> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Lifecycle {
    state: PoolState,
    pending_spawns: usize,
    spawning_now: usize,
    exiting_threads: usize,
    workers: Vec<JoinHandle<()>>,
    exited_ids: Vec<ThreadId>,
    spawner: Option<JoinHandle<()>>,
}

struct CloseQueue {
    fds: VecDeque<OwnedFd>,
    notifies: Vec<Arc<Notify>>,
    submitted_seq: u64,
    closed_seq: u64,
    waiters: Vec<(u64, Reply<()>)>,
    scheduled: bool,
}

fn push_close_notify(notifies: &mut Vec<Arc<Notify>>, notify: &Arc<Notify>) {
    if !notifies
        .iter()
        .any(|existing| Arc::ptr_eq(existing, notify))
        && notifies.try_reserve(1).is_ok()
    {
        notifies.push(Arc::clone(notify));
    }
}

struct PoolShared {
    shards: Box<[Shard]>,
    next_shard: AtomicUsize,
    next_worker_home: AtomicUsize,
    active_jobs: AtomicUsize,
    busy_threads: AtomicUsize,
    total_queued: AtomicUsize,
    total_threads: AtomicUsize,
    total_unnotified: AtomicUsize,
    retire_budget: AtomicUsize,
    state: AtomicU8,
    shards_closed: AtomicBool,
    current_epoch: AtomicU64,
    epoch_end_lock: Mutex<()>,
    lifecycle: Mutex<Lifecycle>,
    spawner_cv: Condvar,
    close_cv: Condvar,
    earliest_ended: Notify,
    shrink_notify: Notify,
    close_queue: Mutex<CloseQueue>,
}

impl PoolShared {
    fn state(&self) -> PoolState {
        PoolState::from_u8(self.state.load(Ordering::Acquire))
    }

    fn lock_lifecycle(&self) -> MutexGuard<'_, Lifecycle> {
        self.lifecycle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_epoch_end(&self) -> MutexGuard<'_, ()> {
        self.epoch_end_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_close_queue(&self) -> MutexGuard<'_, CloseQueue> {
        self.close_queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn notify_all_shards(&self) {
        for shard in &self.shards {
            let guard = shard.lock();
            shard.cv.notify_all();
            drop(guard);
        }
    }

    fn close_all_shards(&self) {
        for shard in &self.shards {
            shard.lock().closed = true;
        }
        self.shards_closed.store(true, Ordering::SeqCst);
        self.notify_all_shards();
    }

    fn wake_one_other_shard(&self, start_shard: usize) {
        let len = self.shards.len();
        for offset in 1..len {
            let idx = (start_shard + offset) % len;
            let shard = &self.shards[idx];
            if shard.unnotified.load(Ordering::Acquire) == 0 {
                continue;
            }
            let mut sq = shard.lock();
            if sq.waiting > sq.pending_wakeups {
                sq.pending_wakeups += 1;
                let prev_shard = shard.unnotified.fetch_sub(1, Ordering::SeqCst);
                let prev_total = self.total_unnotified.fetch_sub(1, Ordering::SeqCst);
                debug_assert!(prev_shard > 0 && prev_total > 0);
                shard.cv.notify_one();
                drop(sq);
                return;
            }
        }
    }

    fn all_epochs_past(&self, ended: u64) -> bool {
        let current = self.current_epoch.load(Ordering::Acquire);
        self.shards
            .iter()
            .all(|shard| shard.lock().epochs.earliest(current) > ended)
    }

    fn begin_shutdown(&self) -> Option<JoinHandle<()>> {
        let spawner = {
            let mut lc = self.lock_lifecycle();
            if lc.state != PoolState::Open {
                return None;
            }
            lc.state = PoolState::Closing;
            self.state.store(PoolState::Closing as u8, Ordering::SeqCst);
            let cancelled = lc.pending_spawns;
            lc.pending_spawns = 0;
            if cancelled > 0 {
                let prev = self.total_threads.fetch_sub(cancelled, Ordering::AcqRel);
                debug_assert!(prev >= cancelled);
            }
            self.retire_budget.store(0, Ordering::Release);
            self.spawner_cv.notify_all();
            lc.spawner.take()
        };
        self.close_all_shards();
        self.shrink_notify.notify_waiters();
        spawner
    }
}

struct PoolHandle {
    shared: Arc<PoolShared>,
}

impl Drop for PoolHandle {
    fn drop(&mut self) {
        let spawner = self.shared.begin_shutdown();
        drop(spawner);
    }
}

#[derive(Clone)]
pub struct IoPool {
    handle: Arc<PoolHandle>,
}

impl fmt::Debug for IoPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IoPool")
            .field("shards", &self.handle.shared.shards.len())
            .field(
                "total_threads",
                &self.handle.shared.total_threads.load(Ordering::Relaxed),
            )
            .field(
                "busy_threads",
                &self.handle.shared.busy_threads.load(Ordering::Relaxed),
            )
            .field(
                "queued",
                &self.handle.shared.total_queued.load(Ordering::Relaxed),
            )
            .field("state", &self.handle.shared.state())
            .finish()
    }
}

impl IoPool {
    pub fn new() -> io::Result<Self> {
        let shard_count = thread::available_parallelism().map_or(1, NonZeroUsize::get);
        let shards: Box<[Shard]> = (0..shard_count).map(|_| Shard::new()).collect();

        let shared = Arc::new(PoolShared {
            shards,
            next_shard: AtomicUsize::new(0),
            next_worker_home: AtomicUsize::new(1),
            active_jobs: AtomicUsize::new(0),
            busy_threads: AtomicUsize::new(0),
            total_queued: AtomicUsize::new(0),
            total_threads: AtomicUsize::new(1),
            total_unnotified: AtomicUsize::new(0),
            retire_budget: AtomicUsize::new(0),
            state: AtomicU8::new(PoolState::Open as u8),
            shards_closed: AtomicBool::new(false),
            current_epoch: AtomicU64::new(0),
            epoch_end_lock: Mutex::new(()),
            lifecycle: Mutex::new(Lifecycle {
                state: PoolState::Open,
                pending_spawns: 0,
                spawning_now: 0,
                exiting_threads: 0,
                workers: Vec::new(),
                exited_ids: Vec::new(),
                spawner: None,
            }),
            spawner_cv: Condvar::new(),
            close_cv: Condvar::new(),
            earliest_ended: Notify::new(),
            shrink_notify: Notify::new(),
            close_queue: Mutex::new(CloseQueue {
                fds: VecDeque::new(),
                notifies: Vec::new(),
                submitted_seq: 0,
                closed_seq: 0,
                waiters: Vec::new(),
                scheduled: false,
            }),
        });

        let initial_worker = spawn_worker_thread(Arc::clone(&shared), 0)?;
        shared.lock_lifecycle().workers.push(initial_worker);

        match spawn_spawner_thread(Arc::clone(&shared)) {
            Ok(spawner) => {
                shared.lock_lifecycle().spawner = Some(spawner);
            }
            Err(err) => {
                close_blocking(&shared);
                return Err(err);
            }
        }

        Ok(Self {
            handle: Arc::new(PoolHandle { shared }),
        })
    }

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

    pub fn submit_detached<F>(&self, f: F) -> Result<(), IoPoolError>
    where
        F: FnOnce() + Send + 'static,
    {
        self.submit_raw(Box::new(f))
    }

    pub async fn wait_epoch_drained(&self) {
        let ended = {
            let guard = self.handle.shared.lock_epoch_end();
            let any_engaged = self
                .handle
                .shared
                .shards
                .iter()
                .any(|shard| !shard.lock().epochs.engaged.is_empty());
            if !any_engaged {
                drop(guard);
                return;
            }
            let ended = self
                .handle
                .shared
                .current_epoch
                .fetch_add(1, Ordering::SeqCst);
            drop(guard);
            ended
        };

        loop {
            let mut notified = std::pin::pin!(self.handle.shared.earliest_ended.notified());
            let notified_already = notified.as_mut().enable();
            if self.handle.shared.all_epochs_past(ended) {
                return;
            }
            if !notified_already {
                notified.await;
            }
        }
    }

    pub async fn shrink_idle(&self) {
        let shared = &self.handle.shared;
        let (reaped, should_notify_shards) = {
            let mut lc = shared.lock_lifecycle();
            let reaped = take_exited_handles(&mut lc);
            let mut should_notify = false;
            if lc.state == PoolState::Open {
                let active = shared.active_jobs.load(Ordering::Acquire);
                if lc.pending_spawns > 0 {
                    let total = shared.total_threads.load(Ordering::Acquire);
                    let cancelable = total.saturating_sub(active.max(1)).min(lc.pending_spawns);
                    if cancelable > 0 {
                        lc.pending_spawns -= cancelable;
                        let prev = shared.total_threads.fetch_sub(cancelable, Ordering::AcqRel);
                        debug_assert!(prev >= cancelable);
                    }
                }
                let total = shared.total_threads.load(Ordering::Acquire);
                let idle = total.saturating_sub(active);
                let excess = total.saturating_sub(1).min(idle);
                if excess > 0 {
                    let cur = shared.retire_budget.load(Ordering::Acquire);
                    if excess > cur {
                        shared.retire_budget.store(excess, Ordering::Release);
                    }
                    should_notify = true;
                }
            }
            (reaped, should_notify)
        };
        if should_notify_shards {
            shared.notify_all_shards();
        }
        join_handles(reaped);

        loop {
            let mut notified = std::pin::pin!(shared.shrink_notify.notified());
            let notified_already = notified.as_mut().enable();
            let done = {
                let lc = shared.lock_lifecycle();
                lc.state != PoolState::Open
                    || (shared.retire_budget.load(Ordering::Acquire) == 0
                        && lc.exiting_threads == 0
                        && lc.pending_spawns == 0
                        && lc.spawning_now == 0)
            };
            if done {
                break;
            }
            if !notified_already {
                notified.await;
            }
        }

        let reaped = {
            let mut lc = shared.lock_lifecycle();
            take_exited_handles(&mut lc)
        };
        join_handles(reaped);
    }

    pub fn defer_close(&self, fd: OwnedFd) {
        self.defer_close_inner(fd, None);
    }

    pub fn defer_close_notify(&self, fd: OwnedFd, notify: &Arc<Notify>) {
        self.defer_close_inner(fd, Some(notify));
    }

    fn defer_close_inner(&self, fd: OwnedFd, notify: Option<&Arc<Notify>>) {
        let need_schedule = {
            let mut cq = self.handle.shared.lock_close_queue();
            if cq.fds.try_reserve(1).is_err() {
                drop(cq);
                self.submit_close_fallback(fd, notify);
                return;
            }
            cq.fds.push_back(fd);
            if let Some(notify) = notify {
                push_close_notify(&mut cq.notifies, notify);
            }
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
        self.defer_close_batch_inner(fds, None);
    }

    pub fn defer_close_batch_notify(&self, fds: Vec<OwnedFd>, notify: &Arc<Notify>) {
        self.defer_close_batch_inner(fds, Some(notify));
    }

    fn defer_close_batch_inner(&self, fds: Vec<OwnedFd>, notify: Option<&Arc<Notify>>) {
        if fds.is_empty() {
            return;
        }
        let need_schedule = {
            let mut cq = self.handle.shared.lock_close_queue();
            if cq.fds.try_reserve(fds.len()).is_err() {
                drop(cq);
                self.submit_close_fallback(fds, notify);
                return;
            }
            cq.fds.extend(fds);
            if let Some(notify) = notify {
                push_close_notify(&mut cq.notifies, notify);
            }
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
        self.handle.shared.total_threads.load(Ordering::Acquire)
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

    fn submit_close_fallback<T: Send + 'static>(&self, owned: T, notify: Option<&Arc<Notify>>) {
        let notify_in_job = notify.cloned();
        let notify_on_err = notify.cloned();
        if self
            .submit_raw(Box::new(move || {
                drop(owned);
                if let Some(notify) = notify_in_job {
                    notify.notify_waiters();
                }
            }))
            .is_err()
        {
            tracing::warn!("io_pool rejected fallback close job");
            if let Some(notify) = notify_on_err {
                notify.notify_waiters();
            }
        }
    }

    fn submit_raw(&self, job: BoxedJob) -> Result<(), IoPoolError> {
        let shared = &self.handle.shared;
        if shared.state() != PoolState::Open {
            return Err(IoPoolError::Closed);
        }

        let shard_idx = shared.next_shard.fetch_add(1, Ordering::Relaxed) % shared.shards.len();
        let target = &shared.shards[shard_idx];

        let (needed, woke_local) = {
            let mut sq = target.lock();
            if sq.closed {
                return Err(IoPoolError::Closed);
            }
            sq.jobs.try_reserve(1).map_err(|_| OomError::new())?;
            let epoch = shared.current_epoch.load(Ordering::Acquire);
            sq.epochs.try_reserve_for_engage(epoch)?;
            sq.epochs.engage(epoch);
            sq.jobs.push_back(QueuedJob {
                epoch,
                origin_shard: shard_idx,
                job,
            });
            let prev_queued = shared.total_queued.fetch_add(1, Ordering::SeqCst);
            debug_assert!(prev_queued < usize::MAX);
            let needed = shared.active_jobs.fetch_add(1, Ordering::AcqRel) + 1;

            let woke = if sq.waiting > sq.pending_wakeups {
                sq.pending_wakeups += 1;
                let prev_shard = target.unnotified.fetch_sub(1, Ordering::SeqCst);
                let prev_total = shared.total_unnotified.fetch_sub(1, Ordering::SeqCst);
                debug_assert!(prev_shard > 0 && prev_total > 0);
                target.cv.notify_one();
                true
            } else {
                false
            };
            (needed, woke)
        };

        if !woke_local && shared.total_unnotified.load(Ordering::SeqCst) > 0 {
            shared.wake_one_other_shard(shard_idx);
        }

        if shared.retire_budget.swap(0, Ordering::AcqRel) > 0 {
            let notify_shrink = {
                let lc = shared.lock_lifecycle();
                lc.exiting_threads == 0 && lc.pending_spawns == 0 && lc.spawning_now == 0
            };
            if notify_shrink {
                shared.shrink_notify.notify_waiters();
            }
        }

        if needed > shared.total_threads.load(Ordering::Acquire) {
            let mut lc = shared.lock_lifecycle();
            if lc.state == PoolState::Open {
                let live_needed = shared.active_jobs.load(Ordering::Acquire);
                let cur_total = shared.total_threads.load(Ordering::Acquire);
                if live_needed > cur_total {
                    let add = live_needed - cur_total;
                    let prev = shared.total_threads.fetch_add(add, Ordering::AcqRel);
                    debug_assert!(prev < usize::MAX);
                    lc.pending_spawns += add;
                    shared.spawner_cv.notify_one();
                }
            }
        }

        Ok(())
    }
}

fn take_exited_handles(lc: &mut Lifecycle) -> Vec<JoinHandle<()>> {
    if lc.exited_ids.is_empty() {
        return Vec::new();
    }
    let mut reaped = Vec::new();
    let mut i = 0;
    while i < lc.workers.len() {
        let tid = lc.workers[i].thread().id();
        if let Some(pos) = lc.exited_ids.iter().position(|&id| id == tid) {
            let removed = lc.exited_ids.swap_remove(pos);
            debug_assert_eq!(removed, tid);
            reaped.push(lc.workers.swap_remove(i));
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

fn spawn_worker_thread(shared: Arc<PoolShared>, home_shard: usize) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("voidport-io".to_owned())
        .spawn(move || worker_loop(&shared, home_shard))
}

fn spawn_spawner_thread(shared: Arc<PoolShared>) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("voidport-io-spawner".to_owned())
        .spawn(move || spawner_loop(&shared))
}

fn spawner_loop(shared: &Arc<PoolShared>) {
    loop {
        let should_spawn = {
            let mut lc = shared.lock_lifecycle();
            loop {
                if lc.state != PoolState::Open {
                    return;
                }
                if lc.pending_spawns > 0 {
                    lc.pending_spawns -= 1;
                    lc.spawning_now += 1;
                    break true;
                }
                lc = shared
                    .spawner_cv
                    .wait(lc)
                    .unwrap_or_else(PoisonError::into_inner);
            }
        };
        if !should_spawn {
            return;
        }

        let home_shard =
            shared.next_worker_home.fetch_add(1, Ordering::Relaxed) % shared.shards.len();
        match spawn_worker_thread(Arc::clone(shared), home_shard) {
            Ok(handle) => {
                let notify_shrink = {
                    let mut lc = shared.lock_lifecycle();
                    lc.workers.push(handle);
                    lc.spawning_now -= 1;
                    lc.pending_spawns == 0
                        && lc.spawning_now == 0
                        && lc.exiting_threads == 0
                        && shared.retire_budget.load(Ordering::Acquire) == 0
                };
                if notify_shrink {
                    shared.shrink_notify.notify_waiters();
                }
            }
            Err(err) => {
                tracing::debug!(error = %err, "failed to spawn additional io_pool thread");
                let (notify_shrink, retry_yield) = {
                    let mut lc = shared.lock_lifecycle();
                    let prev_total = shared.total_threads.fetch_sub(1, Ordering::AcqRel);
                    debug_assert!(prev_total > 0);
                    let new_total = prev_total.saturating_sub(1);
                    lc.spawning_now -= 1;

                    let active = shared.active_jobs.load(Ordering::Acquire);
                    let in_flight_spawns = lc.pending_spawns.saturating_add(lc.spawning_now);
                    let live_threads = new_total.saturating_sub(in_flight_spawns);
                    let need_retry = lc.state == PoolState::Open
                        && active > 0
                        && (live_threads == 0 || (active > new_total && lc.pending_spawns == 0));
                    let effective_total = if need_retry {
                        let prev = shared.total_threads.fetch_add(1, Ordering::AcqRel);
                        debug_assert!(prev < usize::MAX);
                        lc.pending_spawns += 1;
                        new_total.saturating_add(1)
                    } else {
                        new_total
                    };

                    let effective_live = effective_total
                        .saturating_sub(lc.pending_spawns.saturating_add(lc.spawning_now));
                    let max_retire = effective_live.saturating_sub(1);
                    let cur_budget = shared.retire_budget.load(Ordering::Acquire);
                    if cur_budget > max_retire {
                        shared.retire_budget.store(max_retire, Ordering::Release);
                    }
                    let done_shrinking = lc.pending_spawns == 0
                        && lc.spawning_now == 0
                        && lc.exiting_threads == 0
                        && shared.retire_budget.load(Ordering::Acquire) == 0;
                    (done_shrinking, need_retry)
                };
                if notify_shrink {
                    shared.shrink_notify.notify_waiters();
                }
                if retry_yield {
                    thread::yield_now();
                }
            }
        }
    }
}

enum LoopAction {
    Run(QueuedJob),
    ExitClosing,
    ExitRetiring,
}

fn pop_from_shard(shared: &PoolShared, target: &Shard) -> Option<QueuedJob> {
    let mut sq = target.lock();
    let job = sq.jobs.pop_front()?;
    let prev_queued = shared.total_queued.fetch_sub(1, Ordering::SeqCst);
    debug_assert!(prev_queued > 0);
    let prev_busy = shared.busy_threads.fetch_add(1, Ordering::AcqRel);
    debug_assert!(prev_busy < usize::MAX);
    Some(job)
}

fn try_steal_other_shards(shared: &PoolShared, home_shard: usize) -> Option<QueuedJob> {
    let len = shared.shards.len();
    for offset in 1..len {
        let idx = (home_shard + offset) % len;
        if let Some(job) = pop_from_shard(shared, &shared.shards[idx]) {
            return Some(job);
        }
    }
    None
}

fn try_claim_retire(shared: &PoolShared) -> bool {
    if shared.retire_budget.load(Ordering::Acquire) == 0 {
        return false;
    }
    let mut lc = shared.lock_lifecycle();
    if lc.state != PoolState::Open || shared.total_queued.load(Ordering::SeqCst) > 0 {
        return false;
    }
    let budget = shared.retire_budget.load(Ordering::Acquire);
    let in_flight_spawns = lc.spawning_now.saturating_add(lc.pending_spawns);
    let live_threads = shared
        .total_threads
        .load(Ordering::Acquire)
        .saturating_sub(in_flight_spawns);
    if budget > 0 && live_threads > 1 {
        shared.retire_budget.store(budget - 1, Ordering::Release);
        let prev = shared.total_threads.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 1);
        lc.exiting_threads += 1;
        true
    } else {
        false
    }
}

fn worker_loop(shared: &PoolShared, home_shard: usize) {
    let home = &shared.shards[home_shard];
    let mut completed: Option<(u64, usize)> = None;

    loop {
        if let Some((epoch, origin_shard)) = completed.take() {
            let prev_busy = shared.busy_threads.fetch_sub(1, Ordering::AcqRel);
            let prev_active = shared.active_jobs.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev_busy > 0 && prev_active > 0);
            let removed_earliest = shared.shards[origin_shard].lock().epochs.release(epoch);
            if removed_earliest {
                shared.earliest_ended.notify_waiters();
            }
        }

        let action = loop {
            if let Some(queued) = pop_from_shard(shared, home) {
                break LoopAction::Run(queued);
            }
            if let Some(queued) = try_steal_other_shards(shared, home_shard) {
                break LoopAction::Run(queued);
            }

            if shared.shards_closed.load(Ordering::SeqCst)
                && shared.total_queued.load(Ordering::SeqCst) == 0
            {
                let prev = shared.total_threads.fetch_sub(1, Ordering::AcqRel);
                debug_assert!(prev > 0);
                break LoopAction::ExitClosing;
            }

            if try_claim_retire(shared) {
                break LoopAction::ExitRetiring;
            }

            let mut sq = home.lock();
            if let Some(queued) = sq.jobs.pop_front() {
                let prev_queued = shared.total_queued.fetch_sub(1, Ordering::SeqCst);
                debug_assert!(prev_queued > 0);
                let prev_busy = shared.busy_threads.fetch_add(1, Ordering::AcqRel);
                debug_assert!(prev_busy < usize::MAX);
                break LoopAction::Run(queued);
            }

            sq.waiting += 1;
            let prev_shard = home.unnotified.fetch_add(1, Ordering::SeqCst);
            let prev_total = shared.total_unnotified.fetch_add(1, Ordering::SeqCst);
            debug_assert!(prev_shard < usize::MAX && prev_total < usize::MAX);

            let abort_sleep = shared.total_queued.load(Ordering::SeqCst) > 0
                || shared.shards_closed.load(Ordering::SeqCst)
                || shared.retire_budget.load(Ordering::Acquire) > 0;
            if abort_sleep {
                sq.waiting -= 1;
                let prev_s = home.unnotified.fetch_sub(1, Ordering::SeqCst);
                let prev_t = shared.total_unnotified.fetch_sub(1, Ordering::SeqCst);
                debug_assert!(prev_s > 0 && prev_t > 0);
                continue;
            }

            sq = home.cv.wait(sq).unwrap_or_else(PoisonError::into_inner);
            sq.waiting -= 1;
            if sq.pending_wakeups > 0 {
                sq.pending_wakeups -= 1;
            } else {
                let prev_s = home.unnotified.fetch_sub(1, Ordering::SeqCst);
                let prev_t = shared.total_unnotified.fetch_sub(1, Ordering::SeqCst);
                debug_assert!(prev_s > 0 && prev_t > 0);
            }
        };

        match action {
            LoopAction::Run(queued) => {
                if panic::catch_unwind(AssertUnwindSafe(queued.job)).is_err() {
                    tracing::error!("io_pool worker job panicked");
                }
                completed = Some((queued.epoch, queued.origin_shard));
            }
            LoopAction::ExitClosing => break,
            LoopAction::ExitRetiring => {
                let notify_shrink = {
                    let mut lc = shared.lock_lifecycle();
                    lc.exited_ids.push(thread::current().id());
                    lc.exiting_threads = lc.exiting_threads.saturating_sub(1);
                    shared.retire_budget.load(Ordering::Acquire) == 0
                        && lc.exiting_threads == 0
                        && lc.pending_spawns == 0
                        && lc.spawning_now == 0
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
    let spawner = {
        let mut lc = shared.lock_lifecycle();
        match lc.state {
            PoolState::Joined => return,
            PoolState::Closing => {
                while lc.state != PoolState::Joined {
                    lc = shared
                        .close_cv
                        .wait(lc)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                return;
            }
            PoolState::Open => {
                lc.state = PoolState::Closing;
                shared
                    .state
                    .store(PoolState::Closing as u8, Ordering::SeqCst);
                let cancelled = lc.pending_spawns;
                lc.pending_spawns = 0;
                if cancelled > 0 {
                    let prev = shared.total_threads.fetch_sub(cancelled, Ordering::AcqRel);
                    debug_assert!(prev >= cancelled);
                }
                shared.retire_budget.store(0, Ordering::Release);
                shared.spawner_cv.notify_all();
                lc.spawner.take()
            }
        }
    };

    shared.close_all_shards();
    shared.shrink_notify.notify_waiters();

    if let Some(spawner_handle) = spawner
        && spawner_handle.join().is_err()
    {
        tracing::error!("io_pool spawner thread panicked");
    }

    let handles = {
        let mut lc = shared.lock_lifecycle();
        lc.exited_ids.clear();
        std::mem::take(&mut lc.workers)
    };

    join_handles(handles);

    drain_close_queue(shared);

    let mut lc = shared.lock_lifecycle();
    lc.state = PoolState::Joined;
    shared
        .state
        .store(PoolState::Joined as u8, Ordering::SeqCst);
    shared.close_cv.notify_all();
}

fn drain_close_queue(shared: &PoolShared) {
    loop {
        let (batch, notifies, end_seq) = {
            let mut cq = shared.lock_close_queue();
            if cq.fds.is_empty() {
                cq.scheduled = false;
                let leftover = std::mem::take(&mut cq.notifies);
                drop(cq);
                for notify in leftover {
                    notify.notify_waiters();
                }
                return;
            }
            (
                std::mem::take(&mut cq.fds),
                std::mem::take(&mut cq.notifies),
                cq.submitted_seq,
            )
        };

        drop(batch);

        for notify in notifies {
            notify.notify_waiters();
        }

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

    fn engaged_epoch_entries(pool: &IoPool) -> usize {
        pool.handle
            .shared
            .shards
            .iter()
            .map(|shard| shard.lock().epochs.engaged.len())
            .sum()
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
        assert_eq!(pool.handle.shared.lock_lifecycle().workers.len(), 1);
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
        assert_eq!(pool.handle.shared.lock_lifecycle().exited_ids, []);

        let second_ids = run_burst(&pool).await;
        assert_eq!(second_ids, first_ids);
        assert_eq!(pool.worker_count(), BURST);
        assert_eq!(pool.handle.shared.lock_lifecycle().exited_ids, []);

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

        assert!(release1_tx.send(()).is_ok());
        first_wait.await;
        assert!(is_pending(second_wait.as_mut()));

        for _ in 0..32 {
            let mut dropped_wait = std::pin::pin!(pool.wait_epoch_drained());
            assert!(is_pending(dropped_wait.as_mut()));
        }
        assert_eq!(engaged_epoch_entries(&pool), 1);

        assert!(release2_tx.send(()).is_ok());
        second_wait.await;
        assert_eq!(engaged_epoch_entries(&pool), 0);

        pool.close().await;
        Ok(())
    }
}

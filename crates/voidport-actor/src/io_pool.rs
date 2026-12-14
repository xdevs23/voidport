// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle, ThreadId};

use thiserror::Error;
use tokio::sync::{Notify, oneshot};

use crate::actor::Reply;
use crate::fair::{FairKey, FairQueue, current_fair_key};
use crate::health::{HealthListener, HealthSnapshot, HostHealthHandle};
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
    jobs: FairQueue<QueuedJob>,
    epochs: ShardEpochs,
    waiting: usize,
    pending_wakeups: usize,
    closed: bool,
}

struct Shard {
    inner: Mutex<ShardQueue>,
    cv: Condvar,
    unnotified: AtomicUsize,
    homed_workers: AtomicUsize,
}

impl Shard {
    fn new() -> Self {
        Self {
            inner: Mutex::new(ShardQueue::default()),
            cv: Condvar::new(),
            unnotified: AtomicUsize::new(0),
            homed_workers: AtomicUsize::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, ShardQueue> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Lifecycle {
    state: PoolState,
    spawn_wake: bool,
    spawn_deferred: bool,
    health_dirty: bool,
    spawning_now: usize,
    exiting_threads: usize,
    os_spawn_ceiling: Option<usize>,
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
    spawn_deferred_flag: AtomicBool,
    close_pending: AtomicBool,
    blocking_waits: bool,
    current_epoch: AtomicU64,
    epoch_end_lock: Mutex<()>,
    lifecycle: Mutex<Lifecycle>,
    spawner_cv: Condvar,
    close_cv: Condvar,
    earliest_ended: Notify,
    shrink_notify: Notify,
    close_queue: Mutex<CloseQueue>,
    health: HostHealthHandle,
}

impl PoolShared {
    fn state(&self) -> PoolState {
        PoolState::from_u8(self.state.load(Ordering::Acquire))
    }

    fn may_grow(&self, snapshot: HealthSnapshot, live: usize) -> bool {
        if self.blocking_waits {
            snapshot.may_grow_blocking_waiters(live)
        } else {
            snapshot.may_grow_threads(live)
        }
    }

    fn clear_spawn_deferred_if_set(&self) {
        if self.spawn_deferred_flag.load(Ordering::Acquire)
            && self.spawn_deferred_flag.swap(false, Ordering::AcqRel)
        {
            self.lock_lifecycle().spawn_deferred = false;
        }
    }

    fn shrink_settled(&self, lc: &Lifecycle) -> bool {
        if lc.exiting_threads != 0 || lc.spawning_now != 0 {
            return false;
        }
        let total = self.total_threads.load(Ordering::Acquire);
        let busy = self.busy_threads.load(Ordering::Acquire);
        self.retire_budget.load(Ordering::Acquire) == 0 || total <= 1 || total <= busy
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

    fn wake_for_retire(&self, count: usize) {
        let mut remaining = count;
        if remaining == 0 || self.total_unnotified.load(Ordering::SeqCst) == 0 {
            return;
        }
        let len = self.shards.len();
        let start = self.next_shard.load(Ordering::Relaxed) % len;
        for offset in 0..len {
            if remaining == 0 {
                break;
            }
            let shard = &self.shards[(start + offset) % len];
            if shard.unnotified.load(Ordering::SeqCst) == 0 {
                continue;
            }
            let mut sq = shard.lock();
            while remaining > 0 && sq.waiting > sq.pending_wakeups {
                sq.pending_wakeups += 1;
                let prev_shard = shard.unnotified.fetch_sub(1, Ordering::SeqCst);
                let prev_total = self.total_unnotified.fetch_sub(1, Ordering::SeqCst);
                debug_assert!(prev_shard > 0 && prev_total > 0);
                shard.cv.notify_one();
                remaining -= 1;
            }
        }
    }

    fn select_shard(&self) -> usize {
        let len = self.shards.len();
        let start = self.next_shard.fetch_add(1, Ordering::Relaxed) % len;
        for offset in 0..len {
            let idx = (start + offset) % len;
            if self.shards[idx].homed_workers.load(Ordering::Acquire) > 0 {
                return idx;
            }
        }
        start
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
            lc.spawn_wake = false;
            lc.spawn_deferred = false;
            self.spawn_deferred_flag.store(false, Ordering::Release);
            self.retire_budget.store(0, Ordering::SeqCst);
            self.spawner_cv.notify_all();
            lc.spawner.take()
        };
        self.close_all_shards();
        self.shrink_notify.notify_waiters();
        spawner
    }
}

struct PoolHealthListener {
    shared: Weak<PoolShared>,
}

impl HealthListener for PoolHealthListener {
    fn on_health_change(&self) {
        if let Some(shared) = self.shared.upgrade() {
            let mut lc = shared.lock_lifecycle();
            if lc.state == PoolState::Open {
                lc.health_dirty = true;
                lc.spawn_deferred = false;
                shared.spawn_deferred_flag.store(false, Ordering::Release);
                shared.spawner_cv.notify_one();
            }
        }
    }
}

struct PoolHandle {
    shared: Arc<PoolShared>,
    health_listener: Option<Arc<dyn HealthListener>>,
}

impl Drop for PoolHandle {
    fn drop(&mut self) {
        drop(self.health_listener.take());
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
        Self::with_health(HostHealthHandle::local_host())
    }

    pub fn with_health(health: HostHealthHandle) -> io::Result<Self> {
        Self::with_health_mode(health, false)
    }

    pub fn with_health_blocking(health: HostHealthHandle) -> io::Result<Self> {
        Self::with_health_mode(health, true)
    }

    fn with_health_mode(health: HostHealthHandle, blocking_waits: bool) -> io::Result<Self> {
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
            spawn_deferred_flag: AtomicBool::new(false),
            close_pending: AtomicBool::new(false),
            blocking_waits,
            current_epoch: AtomicU64::new(0),
            epoch_end_lock: Mutex::new(()),
            lifecycle: Mutex::new(Lifecycle {
                state: PoolState::Open,
                spawn_wake: false,
                spawn_deferred: false,
                health_dirty: false,
                spawning_now: 0,
                exiting_threads: 0,
                os_spawn_ceiling: None,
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
            health,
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

        let health_listener: Arc<dyn HealthListener> = Arc::new(PoolHealthListener {
            shared: Arc::downgrade(&shared),
        });
        shared
            .health
            .register_listener(Arc::downgrade(&health_listener));

        Ok(Self {
            handle: Arc::new(PoolHandle {
                shared,
                health_listener: Some(health_listener),
            }),
        })
    }

    pub async fn spawn<F, R>(&self, f: F) -> Result<R, IoPoolError>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let (tx, rx) = oneshot::channel();
        let reply = Reply::new(tx);
        self.submit_raw(current_fair_key(), Box::new(move || reply.send(f())))?;
        rx.await.map_err(|_| IoPoolError::Panicked)
    }

    pub fn submit_detached<F>(&self, f: F) -> Result<(), IoPoolError>
    where
        F: FnOnce() + Send + 'static,
    {
        self.submit_detached_with_key(current_fair_key(), f)
    }

    fn submit_detached_with_key<F>(&self, key: FairKey, f: F) -> Result<(), IoPoolError>
    where
        F: FnOnce() + Send + 'static,
    {
        self.submit_raw(key, Box::new(f))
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
        let (reaped, wake_count) = {
            let mut lc = shared.lock_lifecycle();
            let reaped = take_exited_handles(&mut lc);
            let mut wake_count = 0usize;
            if lc.state == PoolState::Open {
                let active = shared.active_jobs.load(Ordering::Acquire);
                let live = shared
                    .total_threads
                    .load(Ordering::Acquire)
                    .saturating_sub(lc.spawning_now);
                let idle = live.saturating_sub(active);
                let excess = live.saturating_sub(1).min(idle);
                if excess > 0 {
                    let cur = shared.retire_budget.load(Ordering::Acquire);
                    if excess > cur {
                        shared.retire_budget.store(excess, Ordering::SeqCst);
                    }
                    wake_count = excess;
                }
            }
            (reaped, wake_count)
        };
        if wake_count > 0 {
            shared.wake_for_retire(wake_count);
        }
        reap_handles_async(reaped).await;

        loop {
            let mut notified = std::pin::pin!(shared.shrink_notify.notified());
            let notified_already = notified.as_mut().enable();
            let done = {
                let lc = shared.lock_lifecycle();
                if lc.state != PoolState::Open {
                    true
                } else if shared.shrink_settled(&lc) {
                    shared.retire_budget.store(0, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            };
            if done {
                break;
            }
            if !notified_already {
                notified.await;
            }
        }

        let (reaped, wake_spawner) = {
            let mut lc = shared.lock_lifecycle();
            lc.os_spawn_ceiling = None;
            lc.spawn_deferred = false;
            shared.spawn_deferred_flag.store(false, Ordering::Release);
            let wake =
                lc.state == PoolState::Open && shared.total_queued.load(Ordering::SeqCst) > 0;
            (take_exited_handles(&mut lc), wake)
        };
        if wake_spawner {
            shared.spawner_cv.notify_one();
        }
        reap_handles_async(reaped).await;
    }

    pub fn apply_health(&self, snapshot: HealthSnapshot) {
        let shared = &self.handle.shared;
        let wake_retire = {
            let mut lc = shared.lock_lifecycle();
            let wake_retire = apply_health_locked(shared, &mut lc, snapshot);
            if lc.state == PoolState::Open {
                lc.health_dirty = true;
                lc.spawn_deferred = false;
                shared.spawn_deferred_flag.store(false, Ordering::Release);
                let queued = shared.total_queued.load(Ordering::SeqCst);
                let active = shared.active_jobs.load(Ordering::Acquire);
                let live = shared.total_threads.load(Ordering::Acquire);
                if queued > 0
                    && active > live
                    && lc.os_spawn_ceiling.is_none_or(|cap| live < cap)
                    && shared.may_grow(snapshot, live)
                {
                    lc.spawn_wake = true;
                }
                shared.spawner_cv.notify_one();
            }
            wake_retire
        };
        if wake_retire > 0 {
            shared.wake_for_retire(wake_retire);
        }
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
            self.handle
                .shared
                .close_pending
                .store(true, Ordering::SeqCst);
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
            self.handle
                .shared
                .close_pending
                .store(true, Ordering::SeqCst);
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
        self.handle
            .shared
            .close_pending
            .store(true, Ordering::SeqCst);
        let shared = Arc::clone(&self.handle.shared);
        if self
            .submit_raw(
                FairKey::Global,
                Box::new(move || drain_close_queue(&shared)),
            )
            .is_err()
        {
            let fallback = Arc::clone(&self.handle.shared);
            let spawned = thread::Builder::new()
                .name("voidport-close".to_owned())
                .spawn(move || drain_close_queue(&fallback));
            if let Err(err) = spawned {
                tracing::warn!(
                    error = %err,
                    "failed to spawn fallback closer thread, draining close queue inline"
                );
                drain_close_queue(&self.handle.shared);
            }
        }
    }

    fn submit_close_fallback<T: Send + 'static>(&self, owned: T, notify: Option<&Arc<Notify>>) {
        let notify_in_job = notify.cloned();
        let notify_on_err = notify.cloned();
        if self
            .submit_raw(
                FairKey::Global,
                Box::new(move || {
                    drop(owned);
                    if let Some(notify) = notify_in_job {
                        notify.notify_waiters();
                    }
                }),
            )
            .is_err()
        {
            tracing::warn!("io_pool rejected fallback close job");
            if let Some(notify) = notify_on_err {
                notify.notify_waiters();
            }
        }
    }

    fn submit_raw(&self, key: FairKey, job: BoxedJob) -> Result<(), IoPoolError> {
        let shared = &self.handle.shared;
        if shared.state() != PoolState::Open {
            return Err(IoPoolError::Closed);
        }

        let shard_idx = shared.select_shard();
        let target = &shared.shards[shard_idx];

        let (needed, woke_local) = {
            let mut sq = target.lock();
            if sq.closed {
                return Err(IoPoolError::Closed);
            }
            let reservation = sq.jobs.try_reserve_one(key)?;
            let epoch = shared.current_epoch.load(Ordering::Acquire);
            sq.epochs.try_reserve_for_engage(epoch)?;
            sq.epochs.engage(epoch);
            sq.jobs.push_reserved(
                reservation,
                QueuedJob {
                    epoch,
                    origin_shard: shard_idx,
                    job,
                },
            );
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

        let cur_total = shared.total_threads.load(Ordering::Acquire);
        if shared.retire_budget.load(Ordering::Acquire) > 0
            && needed >= cur_total
            && shared.may_grow(shared.health.latest(), cur_total)
            && shared.retire_budget.swap(0, Ordering::SeqCst) > 0
        {
            let notify_shrink = {
                let lc = shared.lock_lifecycle();
                shared.shrink_settled(&lc)
            };
            if notify_shrink {
                shared.shrink_notify.notify_waiters();
            }
        }

        if needed > shared.total_threads.load(Ordering::Acquire) {
            let mut lc = shared.lock_lifecycle();
            if lc.state == PoolState::Open && !lc.spawn_wake && !lc.spawn_deferred {
                let cur_total = shared.total_threads.load(Ordering::Acquire);
                let live_needed = shared.active_jobs.load(Ordering::Acquire);
                if live_needed > cur_total && lc.os_spawn_ceiling.is_none_or(|cap| cur_total < cap)
                {
                    lc.spawn_wake = true;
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

async fn reap_handles_async(handles: Vec<JoinHandle<()>>) {
    if handles.is_empty() {
        return;
    }
    if let Err(err) = tokio::task::spawn_blocking(move || join_handles(handles)).await {
        tracing::error!(error = %err, "io_pool handle reaper task failed");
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

struct HomedWorkerGuard {
    shared: Arc<PoolShared>,
    home_shard: usize,
    active: bool,
}

impl HomedWorkerGuard {
    fn new(shared: Arc<PoolShared>, home_shard: usize) -> Self {
        let prev = shared.shards[home_shard]
            .homed_workers
            .fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev < usize::MAX);
        Self {
            shared,
            home_shard,
            active: true,
        }
    }

    fn release(&mut self) {
        if self.active {
            self.active = false;
            let prev = self.shared.shards[self.home_shard]
                .homed_workers
                .fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev > 0);
        }
    }
}

impl Drop for HomedWorkerGuard {
    fn drop(&mut self) {
        self.release();
    }
}

fn spawn_worker_thread(shared: Arc<PoolShared>, home_shard: usize) -> io::Result<JoinHandle<()>> {
    let home_guard = HomedWorkerGuard::new(shared, home_shard);
    thread::Builder::new()
        .name("voidport-io".to_owned())
        .spawn(move || worker_loop(home_guard))
}

fn spawn_spawner_thread(shared: Arc<PoolShared>) -> io::Result<JoinHandle<()>> {
    thread::Builder::new()
        .name("voidport-io-spawner".to_owned())
        .spawn(move || spawner_loop(&shared))
}

fn apply_health_locked(shared: &PoolShared, lc: &mut Lifecycle, snapshot: HealthSnapshot) -> usize {
    if lc.state != PoolState::Open {
        return 0;
    }
    if !snapshot.is_pressured() {
        lc.os_spawn_ceiling = None;
    }
    let live = shared
        .total_threads
        .load(Ordering::Acquire)
        .saturating_sub(lc.spawning_now);
    let target = snapshot.target_idle_threads(live);
    let excess = live.saturating_sub(target);
    if excess > 0 {
        let cur = shared.retire_budget.load(Ordering::Acquire);
        if excess > cur {
            shared.retire_budget.store(excess, Ordering::SeqCst);
        }
        return excess;
    }
    0
}

enum SpawnerStep {
    Exit,
    Reap(Vec<JoinHandle<()>>),
    WakeRetire(usize),
    CheckHealth { observed_live: usize },
}

fn next_spawner_step(shared: &PoolShared) -> SpawnerStep {
    let mut lc = shared.lock_lifecycle();
    loop {
        if lc.state != PoolState::Open {
            return SpawnerStep::Exit;
        }
        if !lc.exited_ids.is_empty() {
            return SpawnerStep::Reap(take_exited_handles(&mut lc));
        }
        if lc.health_dirty {
            lc.health_dirty = false;
            let snapshot = shared.health.latest();
            let wake_retire = apply_health_locked(shared, &mut lc, snapshot);
            if wake_retire > 0 {
                return SpawnerStep::WakeRetire(wake_retire);
            }
        }

        let queued = shared.total_queued.load(Ordering::SeqCst);
        let active = shared.active_jobs.load(Ordering::Acquire);
        let live = shared.total_threads.load(Ordering::Acquire);
        let under_os_cap = lc.os_spawn_ceiling.is_none_or(|cap| live < cap);

        lc.spawn_wake = false;
        if queued > 0 && active > live && under_os_cap {
            return SpawnerStep::CheckHealth {
                observed_live: live,
            };
        }

        lc = shared
            .spawner_cv
            .wait(lc)
            .unwrap_or_else(PoisonError::into_inner);
    }
}

fn reserve_spawn_slot(shared: &PoolShared, observed_live: usize) -> Option<bool> {
    let snapshot = shared.health.sample_now();
    let mut lc = shared.lock_lifecycle();
    if lc.state != PoolState::Open {
        return None;
    }
    let queued = shared.total_queued.load(Ordering::SeqCst);
    let active = shared.active_jobs.load(Ordering::Acquire);
    let live = shared.total_threads.load(Ordering::Acquire);
    let under_os_cap = lc.os_spawn_ceiling.is_none_or(|cap| live < cap);

    if queued > 0 && active > live && under_os_cap && shared.may_grow(snapshot, live) {
        let prev = shared.total_threads.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev < usize::MAX);
        lc.spawning_now += 1;
        return Some(true);
    }

    if !lc.health_dirty
        && lc.exited_ids.is_empty()
        && live == observed_live
        && queued > 0
        && active > live
        && under_os_cap
    {
        lc.spawn_wake = false;
        lc.spawn_deferred = true;
        shared.spawn_deferred_flag.store(true, Ordering::Release);
        let mut guard = shared
            .spawner_cv
            .wait(lc)
            .unwrap_or_else(PoisonError::into_inner);
        guard.spawn_deferred = false;
        shared.spawn_deferred_flag.store(false, Ordering::Release);
    }
    Some(false)
}

fn finish_worker_spawn(shared: &Arc<PoolShared>) {
    let home_shard = shared.next_worker_home.fetch_add(1, Ordering::Relaxed) % shared.shards.len();
    let notify_shrink = match spawn_worker_thread(Arc::clone(shared), home_shard) {
        Ok(handle) => {
            let mut lc = shared.lock_lifecycle();
            lc.workers.push(handle);
            lc.spawning_now -= 1;
            shared.shrink_settled(&lc)
        }
        Err(err) => {
            let mut lc = shared.lock_lifecycle();
            let prev_total = shared.total_threads.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev_total > 0);
            let live = prev_total.saturating_sub(1);
            lc.spawning_now -= 1;
            if lc.os_spawn_ceiling != Some(live) {
                tracing::warn!(
                    error = %err,
                    live_threads = live,
                    "OS refused additional io_pool worker thread; holding ceiling until pool shrinks or health recovers"
                );
                lc.os_spawn_ceiling = Some(live);
            }
            let max_retire = live.saturating_sub(1);
            let cur_budget = shared.retire_budget.load(Ordering::Acquire);
            if cur_budget > max_retire {
                shared.retire_budget.store(max_retire, Ordering::SeqCst);
            }
            shared.shrink_settled(&lc)
        }
    };
    if notify_shrink {
        shared.shrink_notify.notify_waiters();
    }
}

fn spawner_loop(shared: &Arc<PoolShared>) {
    loop {
        match next_spawner_step(shared) {
            SpawnerStep::Exit => return,
            SpawnerStep::Reap(handles) => join_handles(handles),
            SpawnerStep::WakeRetire(count) => shared.wake_for_retire(count),
            SpawnerStep::CheckHealth { observed_live } => {
                match reserve_spawn_slot(shared, observed_live) {
                    Some(true) => finish_worker_spawn(shared),
                    Some(false) => {}
                    None => return,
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
    let (job, drained) = {
        let mut sq = target.lock();
        let job = sq.jobs.pop_front()?;
        let prev_queued = shared.total_queued.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(prev_queued > 0);
        let prev_busy = shared.busy_threads.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev_busy < usize::MAX);
        (job, prev_queued == 1)
    };
    if drained {
        shared.clear_spawn_deferred_if_set();
    }
    Some(job)
}

fn try_steal_other_shards(
    shared: &PoolShared,
    home_shard: usize,
    steal_cursor: &mut usize,
) -> Option<QueuedJob> {
    let len = shared.shards.len();
    if len <= 1 {
        return None;
    }
    let start = *steal_cursor % len;
    for offset in 0..len {
        let idx = (start + offset) % len;
        if idx == home_shard {
            continue;
        }
        if let Some(job) = pop_from_shard(shared, &shared.shards[idx]) {
            *steal_cursor = (idx + 1) % len;
            return Some(job);
        }
    }
    None
}

fn try_claim_retire(shared: &PoolShared, home_guard: &mut HomedWorkerGuard) -> bool {
    let has_budget = shared.retire_budget.load(Ordering::Acquire) > 0;
    if !has_budget {
        let live = shared.total_threads.load(Ordering::Acquire);
        if live <= 1 || shared.health.latest().target_idle_threads(live) >= live {
            return false;
        }
    }
    let mut lc = shared.lock_lifecycle();
    if lc.state != PoolState::Open || shared.total_queued.load(Ordering::SeqCst) > 0 {
        return false;
    }
    let budget = shared.retire_budget.load(Ordering::Acquire);
    let live_threads = shared
        .total_threads
        .load(Ordering::Acquire)
        .saturating_sub(lc.spawning_now);
    let over_health_target =
        live_threads > shared.health.latest().target_idle_threads(live_threads);
    if live_threads > 1 && (budget > 0 || over_health_target) {
        if budget > 0 {
            shared.retire_budget.store(budget - 1, Ordering::SeqCst);
        }
        home_guard.release();
        let prev = shared.total_threads.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 1);
        lc.exiting_threads += 1;
        true
    } else {
        if budget > 0 && live_threads <= 1 {
            shared.retire_budget.store(0, Ordering::SeqCst);
            if shared.shrink_settled(&lc) {
                drop(lc);
                shared.shrink_notify.notify_waiters();
            }
        }
        false
    }
}

fn next_worker_action(
    shared: &PoolShared,
    home: &Shard,
    home_shard: usize,
    steal_cursor: &mut usize,
    home_guard: &mut HomedWorkerGuard,
) -> LoopAction {
    loop {
        if shared.close_pending.swap(false, Ordering::AcqRel) {
            drain_close_queue(shared);
        }

        if shared.total_queued.load(Ordering::Acquire) > 0 {
            if let Some(queued) = pop_from_shard(shared, home) {
                return LoopAction::Run(queued);
            }
            if let Some(queued) = try_steal_other_shards(shared, home_shard, steal_cursor) {
                return LoopAction::Run(queued);
            }
        }

        if shared.shards_closed.load(Ordering::SeqCst)
            && shared.total_queued.load(Ordering::SeqCst) == 0
        {
            home_guard.release();
            let prev = shared.total_threads.fetch_sub(1, Ordering::AcqRel);
            debug_assert!(prev > 0);
            return LoopAction::ExitClosing;
        }

        if try_claim_retire(shared, home_guard) {
            return LoopAction::ExitRetiring;
        }

        let mut sq = home.lock();
        if let Some(queued) = sq.jobs.pop_front() {
            let prev_queued = shared.total_queued.fetch_sub(1, Ordering::SeqCst);
            debug_assert!(prev_queued > 0);
            let prev_busy = shared.busy_threads.fetch_add(1, Ordering::AcqRel);
            debug_assert!(prev_busy < usize::MAX);
            drop(sq);
            if prev_queued == 1 {
                shared.clear_spawn_deferred_if_set();
            }
            return LoopAction::Run(queued);
        }

        sq.waiting += 1;
        let prev_shard = home.unnotified.fetch_add(1, Ordering::SeqCst);
        let prev_total = shared.total_unnotified.fetch_add(1, Ordering::SeqCst);
        debug_assert!(prev_shard < usize::MAX && prev_total < usize::MAX);

        let abort_sleep = shared.close_pending.load(Ordering::SeqCst)
            || shared.total_queued.load(Ordering::SeqCst) > 0
            || shared.shards_closed.load(Ordering::SeqCst)
            || shared.retire_budget.load(Ordering::SeqCst) > 0;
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
    }
}

fn adjust_retire_budget_on_job_start(shared: &PoolShared) {
    if shared.retire_budget.load(Ordering::Acquire) == 0 {
        return;
    }
    let decremented =
        shared
            .retire_budget
            .try_update(Ordering::SeqCst, Ordering::Acquire, |budget| {
                budget.checked_sub(1)
            });
    if decremented == Ok(1)
        || shared.total_threads.load(Ordering::Acquire)
            <= shared.busy_threads.load(Ordering::Acquire)
    {
        let notify_shrink = {
            let lc = shared.lock_lifecycle();
            shared.shrink_settled(&lc)
        };
        if notify_shrink {
            shared.shrink_notify.notify_waiters();
        }
    }
}

fn finish_worker_retire(shared: &PoolShared) {
    let (notify_shrink, wake_spawner) = {
        let mut lc = shared.lock_lifecycle();
        lc.exited_ids.push(thread::current().id());
        lc.exiting_threads = lc.exiting_threads.saturating_sub(1);
        lc.os_spawn_ceiling = None;
        lc.spawn_deferred = false;
        shared.spawn_deferred_flag.store(false, Ordering::Release);
        let done = shared.shrink_settled(&lc);
        let open = lc.state == PoolState::Open;
        (done, open)
    };
    if wake_spawner {
        shared.spawner_cv.notify_one();
    }
    if notify_shrink {
        shared.shrink_notify.notify_waiters();
    }
}

fn worker_loop(mut home_guard: HomedWorkerGuard) {
    let shared = Arc::clone(&home_guard.shared);
    let home_shard = home_guard.home_shard;
    let home = &shared.shards[home_shard];
    let mut steal_cursor = (home_shard + 1) % shared.shards.len();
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

        match next_worker_action(
            &shared,
            home,
            home_shard,
            &mut steal_cursor,
            &mut home_guard,
        ) {
            LoopAction::Run(queued) => {
                adjust_retire_budget_on_job_start(&shared);
                if panic::catch_unwind(AssertUnwindSafe(queued.job)).is_err() {
                    tracing::error!("io_pool worker job panicked");
                }
                completed = Some((queued.epoch, queued.origin_shard));
            }
            LoopAction::ExitClosing => break,
            LoopAction::ExitRetiring => {
                finish_worker_retire(&shared);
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
                lc.spawn_wake = false;
                lc.spawn_deferred = false;
                shared.spawn_deferred_flag.store(false, Ordering::Release);
                shared.retire_budget.store(0, Ordering::SeqCst);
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
                shared.close_pending.store(false, Ordering::Release);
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier as OsBarrier, mpsc as std_mpsc};
    use std::task::{Context, Poll, Waker};
    use std::thread;
    use std::time::Duration;

    use tokio::sync::oneshot;
    use tokio::time::timeout;

    use super::{IoPool, Reply};
    use crate::{FairKey, HealthSnapshot, ManualHealth, PressureLevel, with_fair_key};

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

    async fn start_blocked_job(pool: &IoPool, key: FairKey) -> std_mpsc::Sender<()> {
        const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
        let (entered_tx, entered_rx) = oneshot::channel();
        let (release_tx, release_rx) = std_mpsc::channel::<()>();
        let submitted = with_fair_key(key, async {
            pool.submit_detached(move || {
                Reply::new(entered_tx).send(());
                assert_eq!(release_rx.recv(), Ok(()));
            })
        })
        .await;
        assert_eq!(submitted, Ok(()));
        assert_eq!(timeout(WAIT_TIMEOUT, entered_rx).await, Ok(Ok(())));
        release_tx
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shard_selection_targets_surviving_non_zero_home_shard_for_fair_queue() -> io::Result<()>
    {
        const BACKLOG: usize = 32;
        const WAIT_TIMEOUT: Duration = Duration::from_secs(5);
        let healthy = HealthSnapshot {
            online_cpus: 2,
            cpu_pressure: PressureLevel::Normal,
            memory_pressure: PressureLevel::Normal,
            io_pressure: PressureLevel::Normal,
            runnable_tasks: Some(1),
            system_threads: Some(64),
            process_threads: Some(4),
            task_headroom: Some(100),
        };
        let (health, manual) = ManualHealth::new(healthy);
        let pool = IoPool::with_health(health)?;
        let shard_count = pool.handle.shared.shards.len();
        let expected_survivor = 1 % shard_count;

        let release0 = start_blocked_job(&pool, FairKey::Global).await;
        let release1 = start_blocked_job(&pool, FairKey::Session(1)).await;
        assert_eq!(pool.worker_count(), 2);

        let critical = HealthSnapshot {
            memory_pressure: PressureLevel::Critical,
            ..healthy
        };
        manual.set(critical);
        pool.apply_health(critical);
        assert!(release0.send(()).is_ok());

        assert!(
            timeout(WAIT_TIMEOUT, async {
                while pool.worker_count() != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .is_ok()
        );

        let homed_counts: Vec<usize> = pool
            .handle
            .shared
            .shards
            .iter()
            .map(|shard| shard.homed_workers.load(Ordering::Acquire))
            .collect();
        let mut expected_counts = vec![0usize; shard_count];
        expected_counts[expected_survivor] = 1;
        assert_eq!(homed_counts, expected_counts);

        for _ in 0..(shard_count * 4) {
            assert_eq!(pool.handle.shared.select_shard(), expected_survivor);
        }

        assert!(release1.send(()).is_ok());
        pool.wait_epoch_drained().await;

        let release_running = start_blocked_job(&pool, FairKey::Session(1)).await;

        let backlog_done = Arc::new(AtomicUsize::new(0));
        let mut backlog_gates = Vec::with_capacity(BACKLOG);
        with_fair_key(FairKey::Session(1), async {
            for _ in 0..BACKLOG {
                let (tx, rx) = std_mpsc::channel::<()>();
                backlog_gates.push(tx);
                let done = Arc::clone(&backlog_done);
                assert_eq!(
                    pool.submit_detached(move || {
                        assert_eq!(rx.recv(), Ok(()));
                        let prev = done.fetch_add(1, Ordering::AcqRel);
                        assert!(prev < BACKLOG);
                    }),
                    Ok(())
                );
            }
        })
        .await;

        let mut fast_fut =
            std::pin::pin!(with_fair_key(FairKey::Session(2), pool.spawn(|| 99usize)));
        let mut noop_cx = Context::from_waker(Waker::noop());
        assert!(matches!(
            fast_fut.as_mut().poll(&mut noop_cx),
            Poll::Pending
        ));

        for (idx, shard) in pool.handle.shared.shards.iter().enumerate() {
            let expected_queued = if idx == expected_survivor {
                BACKLOG + 1
            } else {
                0
            };
            assert_eq!(shard.lock().jobs.len(), expected_queued);
        }

        assert!(release_running.send(()).is_ok());
        assert_eq!(timeout(WAIT_TIMEOUT, fast_fut).await, Ok(Ok(99)));
        assert_eq!(backlog_done.load(Ordering::Acquire), 0);

        for tx in backlog_gates {
            assert!(tx.send(()).is_ok());
        }
        pool.wait_epoch_drained().await;
        assert_eq!(backlog_done.load(Ordering::Acquire), BACKLOG);

        drop(manual);
        pool.close().await;
        for shard in &pool.handle.shared.shards {
            assert_eq!(shard.homed_workers.load(Ordering::Acquire), 0);
        }
        Ok(())
    }
}

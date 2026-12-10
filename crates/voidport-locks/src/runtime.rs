// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{ActorContext, IoPool, IoPoolError, OomError, try_reserve_map};

use crate::actor::LockMsg;
use crate::release::Released;
use crate::types::{
    FileKey, FlockMode, HostLockBackend, HostLockFd, LockError, LockKind, LockRange, SessionId,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileCtx {
    pub(crate) session: SessionId,
    pub(crate) file: FileKey,
    pub(crate) entry_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitTarget {
    Record(SessionId, FileKey),
    Flock(SessionId, FileKey),
    Synthesized(u64),
    Draining(u64),
}

pub(crate) struct ActorRuntime<B> {
    pub(crate) backend: Arc<B>,
    pub(crate) op_pool: IoPool,
    pub(crate) owns_op_pool: bool,
    pub(crate) waiter_pool: IoPool,
    pub(crate) wait_locations: HashMap<u64, WaitTarget>,
    next_wait_id: u64,
}

impl<B: HostLockBackend> ActorRuntime<B> {
    pub(crate) fn new(
        backend: Arc<B>,
        op_pool: IoPool,
        owns_op_pool: bool,
        waiter_pool: IoPool,
    ) -> Self {
        Self {
            backend,
            op_pool,
            owns_op_pool,
            waiter_pool,
            wait_locations: HashMap::new(),
            next_wait_id: 1,
        }
    }

    pub(crate) fn services<'a>(
        &'a mut self,
        ctx: &'a mut ActorContext<LockMsg>,
    ) -> LockServices<'a, B> {
        LockServices {
            backend: &self.backend,
            op_pool: &self.op_pool,
            waiter_pool: &self.waiter_pool,
            ctx,
            wait_locations: &mut self.wait_locations,
            next_wait_id: &mut self.next_wait_id,
        }
    }
}

pub(crate) struct LockServices<'a, B> {
    pub(crate) backend: &'a Arc<B>,
    pub(crate) op_pool: &'a IoPool,
    pub(crate) waiter_pool: &'a IoPool,
    pub(crate) ctx: &'a mut ActorContext<LockMsg>,
    pub(crate) wait_locations: &'a mut HashMap<u64, WaitTarget>,
    pub(crate) next_wait_id: &'a mut u64,
}

impl<B: HostLockBackend> LockServices<'_, B> {
    pub(crate) fn reserve_waiter_slot(&mut self) -> Result<(), OomError> {
        try_reserve_map(self.wait_locations, 1)
    }

    pub(crate) fn register_waiter(
        &mut self,
        target: WaitTarget,
        released: &Released,
    ) -> Result<(u64, oneshot::Sender<()>), OomError> {
        try_reserve_map(self.wait_locations, 1)?;
        let wait_id = *self.next_wait_id;
        *self.next_wait_id = self.next_wait_id.wrapping_add(1);
        let previous = self.wait_locations.insert(wait_id, target);
        debug_assert!(previous.is_none());

        let (done_tx, mut done_rx) = oneshot::channel();
        let released = released.clone();
        let weak_self = self.ctx.weak_self();
        self.ctx.spawn(async move {
            tokio::select! {
                biased;
                done = &mut done_rx => {
                    tracing::trace!(wait_id, cancelled = done.is_err(), "waiter release watcher done");
                }
                () = released.cancelled() => {
                    if let Some(actor) = weak_self.upgrade()
                        && actor.send(LockMsg::WaiterReleased { wait_id }).is_err()
                    {
                        tracing::trace!(wait_id, "actor stopped before waiter release delivered");
                    }
                }
            }
        });
        Ok((wait_id, done_tx))
    }

    pub(crate) fn retarget_waiter(&mut self, wait_id: u64, target: WaitTarget) {
        if let Some(slot) = self.wait_locations.get_mut(&wait_id) {
            *slot = target;
        }
    }

    pub(crate) fn unregister_waiter(&mut self, wait_id: u64) {
        remove_entry(self.wait_locations, &wait_id);
    }

    pub(crate) fn spawn_op<F, R, M>(&mut self, work: F, build_msg: M)
    where
        F: FnOnce(&B) -> R + Send + 'static,
        R: Send + 'static,
        M: FnOnce(Result<R, IoPoolError>) -> LockMsg + Send + 'static,
    {
        let pool = self.op_pool.clone();
        let backend = Arc::clone(self.backend);
        let weak_self = self.ctx.weak_self();
        self.ctx.spawn(async move {
            let outcome = pool.spawn(move || work(backend.as_ref())).await;
            if let Some(actor) = weak_self.upgrade()
                && actor.send(build_msg(outcome)).is_err()
            {
                tracing::trace!("actor stopped before host op result delivered");
            }
        });
    }

    pub(crate) fn spawn_host_record_wait(
        &mut self,
        wait_id: u64,
        fd: HostLockFd,
        kind: LockKind,
        range: LockRange,
        interrupt: Arc<B::Interrupt>,
    ) {
        let pool = self.waiter_pool.clone();
        let backend = Arc::clone(self.backend);
        let weak_self = self.ctx.weak_self();
        let (fd_work, backend_work) = (fd.clone(), Arc::clone(&backend));
        self.ctx.spawn(async move {
            let result = pool
                .spawn(move || {
                    backend_work.ofd_set_waiting(&fd_work, kind, range, interrupt.as_ref())
                })
                .await;
            let delivered = weak_self.upgrade().is_some_and(|actor| {
                actor
                    .send(LockMsg::HostRecordWaitFinished {
                        wait_id,
                        fd: fd.clone(),
                        result,
                    })
                    .is_ok()
            });
            if !delivered && matches!(result, Ok(Ok(()))) {
                unlock_record_on_host(backend.as_ref(), &fd, range);
            }
        });
    }

    pub(crate) fn spawn_host_flock_wait(
        &mut self,
        wait_id: u64,
        fd: HostLockFd,
        mode: FlockMode,
        interrupt: Arc<B::Interrupt>,
    ) {
        let pool = self.waiter_pool.clone();
        let backend = Arc::clone(self.backend);
        let weak_self = self.ctx.weak_self();
        let (fd_work, backend_work) = (fd.clone(), Arc::clone(&backend));
        self.ctx.spawn(async move {
            let result = pool
                .spawn(move || backend_work.flock_set_waiting(&fd_work, mode, interrupt.as_ref()))
                .await;
            let delivered = weak_self.upgrade().is_some_and(|actor| {
                actor
                    .send(LockMsg::HostFlockWaitFinished {
                        wait_id,
                        fd: fd.clone(),
                        result,
                    })
                    .is_ok()
            });
            if !delivered && matches!(result, Ok(Ok(()))) {
                unlock_flock_on_host(backend.as_ref(), &fd);
            }
        });
    }
}

pub(crate) fn map_pool_error(err: IoPoolError) -> LockError {
    match err {
        IoPoolError::Closed => LockError::Stopped,
        IoPoolError::Panicked => LockError::Os(Errno::IO),
        IoPoolError::Oom(oom) => LockError::Oom(oom),
    }
}

pub(crate) fn unlock_record_on_host<B: HostLockBackend>(
    backend: &B,
    fd: &HostLockFd,
    range: LockRange,
) {
    if let Err(errno) = backend.ofd_set(fd, LockKind::Unlock, range) {
        tracing::warn!(%errno, "failed to release host record lock");
    }
}

pub(crate) fn unlock_flock_on_host<B: HostLockBackend>(backend: &B, fd: &HostLockFd) {
    if let Err(errno) = backend.flock_unlock(fd) {
        tracing::warn!(%errno, "failed to release host flock");
    }
}

pub(crate) fn put_entry<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: K, val: V) {
    let previous = map.insert(key, val);
    if previous.is_some() {
        tracing::trace!("replaced existing lock table entry");
    }
}

pub(crate) fn remove_entry<K: Eq + Hash, V>(map: &mut HashMap<K, V>, key: &K) {
    let removed = map.remove(key);
    if removed.is_some() {
        tracing::trace!("removed lock table entry");
    }
}

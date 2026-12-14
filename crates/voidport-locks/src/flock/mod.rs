// SPDX-License-Identifier: AGPL-3.0-only

mod drive;
mod finish;

use std::collections::HashMap;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{OomError, Reply};

use crate::release::Released;
use crate::runtime::{
    CountedOp, LockServices, PendingOpQueue, ReleaseReply, WaitTarget, unlock_flock_on_host,
};
use crate::types::{
    FileKey, FlockMode, HandleId, HostLockBackend, HostLockFd, LockError, LockInterrupt, SessionId,
    WaitMode,
};

pub(crate) struct FlockWaiter {
    pub(crate) wait_id: Option<u64>,
    pub(crate) done_tx: Option<oneshot::Sender<()>>,
    pub(crate) handle: HandleId,
    pub(crate) mode: FlockMode,
    pub(crate) wait: WaitMode,
    pub(crate) req_fd: HostLockFd,
    pub(crate) released: Released,
    pub(crate) reply: Reply<Result<(), LockError>>,
}

impl FlockWaiter {
    pub(super) fn is_dead(&self) -> bool {
        self.released.is_released() || self.reply.is_closed()
    }

    pub(super) fn ensure_registered<B: HostLockBackend>(
        &mut self,
        session: SessionId,
        file: FileKey,
        svc: &mut LockServices<'_, B>,
    ) -> Result<u64, OomError> {
        if let Some(id) = self.wait_id {
            return Ok(id);
        }
        let (id, done_tx) =
            svc.register_waiter(WaitTarget::Flock(session, file), &self.released)?;
        self.wait_id = Some(id);
        self.done_tx = Some(done_tx);
        Ok(id)
    }

    pub(super) fn finish<B: HostLockBackend>(
        self,
        outcome: Result<(), LockError>,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Some(id) = self.wait_id {
            svc.unregister_waiter(id);
        }
        drop(self.done_tx);
        self.reply.send(outcome);
    }
}

pub(crate) struct FlockSleeper<I> {
    pub(crate) waiter: FlockWaiter,
    pub(crate) fd: HostLockFd,
    pub(crate) interrupt: Arc<I>,
    pub(crate) cancel_reason: Option<Errno>,
}

pub(crate) enum FlockGiveBack {
    Reply(FlockWaiter, Result<(), LockError>),
    Retry(FlockWaiter),
    Park(FlockWaiter),
}

pub(crate) enum FlockOp {
    GiveBack {
        grant_fd: HostLockFd,
        action: FlockGiveBack,
    },
    Place(FlockWaiter),
    Unlock {
        handle: HandleId,
        released: Released,
        reply: Reply<Result<(), LockError>>,
    },
    ReleaseHandle {
        handle: HandleId,
        reply: ReleaseReply,
    },
}

impl CountedOp for FlockOp {
    fn is_place(&self) -> bool {
        matches!(self, Self::Place(_))
    }
}

pub(super) enum InFlightFlockOp {
    Place {
        waiter: FlockWaiter,
        target_fd: HostLockFd,
        had_prior: bool,
    },
    Unlock {
        handle: HandleId,
        reply: ReleaseReply,
    },
    GiveBack {
        action: FlockGiveBack,
    },
}

pub(crate) struct FlockState<I> {
    pub(crate) fd: Option<HostLockFd>,
    pub(super) holders: HashMap<HandleId, FlockMode>,
    pub(super) parked_server: Vec<FlockWaiter>,
    pub(crate) active_sleepers: Vec<FlockSleeper<I>>,
    pub(super) pending_ops: PendingOpQueue<FlockOp>,
    pub(super) in_flight: Option<InFlightFlockOp>,
}

impl<I> Default for FlockState<I> {
    fn default() -> Self {
        Self {
            fd: None,
            holders: HashMap::new(),
            parked_server: Vec::new(),
            active_sleepers: Vec::new(),
            pending_ops: PendingOpQueue::default(),
            in_flight: None,
        }
    }
}

impl<I: LockInterrupt> FlockState<I> {
    pub(crate) fn strongest(&self) -> Option<FlockMode> {
        if self.holders.values().any(|&m| m == FlockMode::Exclusive) {
            Some(FlockMode::Exclusive)
        } else {
            self.holders.values().next().copied()
        }
    }

    pub(crate) fn preempt_all_sleepers(&self) {
        for sleeper in &self.active_sleepers {
            sleeper.interrupt.preempt();
        }
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.holders.is_empty()
            && self.parked_server.is_empty()
            && self.active_sleepers.is_empty()
            && self.pending_ops.is_empty()
            && self.in_flight.is_none()
            && self.fd.is_none()
    }

    pub(crate) fn needs_release(&self, handle: HandleId) -> bool {
        self.holders.contains_key(&handle)
            || self.in_flight.is_some()
            || !self.pending_ops.is_empty()
    }

    pub(crate) fn reserve_op(&mut self) -> Result<(), OomError> {
        self.pending_ops.try_reserve(1)
    }

    pub(crate) fn push_op(&mut self, op: FlockOp) {
        self.pending_ops.push_back(op);
    }

    pub(crate) fn drop_handle_on_oom<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        handle: HandleId,
        svc: &mut LockServices<'_, B>,
    ) {
        if self.holders.remove(&handle).is_some()
            && self.holders.is_empty()
            && self.in_flight.is_none()
        {
            self.preempt_all_sleepers();
            if let Some(fd) = self.fd.take() {
                svc.spawn_fire_and_forget(session, move |b| unlock_flock_on_host(b, &fd));
            }
        }
    }

    pub(crate) fn waiting_count(&self) -> usize {
        self.parked_server.len() + self.active_sleepers.len() + self.pending_ops.place_count()
    }

    pub(crate) fn on_waiter_released<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        wait_id: u64,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Some(pos) = self
            .parked_server
            .iter()
            .position(|w| w.wait_id == Some(wait_id))
        {
            let waiter = self.parked_server.remove(pos);
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
            return;
        }
        if let Some(pos) = self
            .pending_ops
            .iter()
            .position(|op| matches!(op, FlockOp::Place(w) if w.wait_id == Some(wait_id)))
            && let Some(FlockOp::Place(waiter)) = self.pending_ops.remove(pos)
        {
            let was_excl = waiter.mode == FlockMode::Exclusive;
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
            if was_excl {
                self.requeue_parked();
            }
            return;
        }
        if let Some(sleeper) = self
            .active_sleepers
            .iter_mut()
            .find(|s| s.waiter.wait_id == Some(wait_id))
        {
            sleeper.cancel_reason = Some(Errno::BADF);
            sleeper.interrupt.cancel();
        }
    }

    pub(crate) fn cancel_handle_waiters<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        handle: HandleId,
        svc: &mut LockServices<'_, B>,
    ) {
        let mut i = 0;
        while i < self.parked_server.len() {
            if self.parked_server[i].handle == handle {
                let w = self.parked_server.remove(i);
                w.finish(Err(LockError::Os(Errno::BADF)), svc);
            } else {
                i += 1;
            }
        }
        let mut removed_excl = false;
        let mut i = 0;
        while i < self.pending_ops.len() {
            let matches_handle = self
                .pending_ops
                .get(i)
                .is_some_and(|op| matches!(op, FlockOp::Place(w) if w.handle == handle));
            if matches_handle && let Some(FlockOp::Place(w)) = self.pending_ops.remove(i) {
                if w.mode == FlockMode::Exclusive {
                    removed_excl = true;
                }
                w.finish(Err(LockError::Os(Errno::BADF)), svc);
            } else {
                i += 1;
            }
        }
        if removed_excl {
            self.requeue_parked();
        }
        for sleeper in &mut self.active_sleepers {
            if sleeper.waiter.handle == handle {
                sleeper.cancel_reason = Some(Errno::BADF);
                sleeper.interrupt.cancel();
            }
        }
    }

    pub(super) fn enter_sleeper<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        fd: HostLockFd,
        mut waiter: FlockWaiter,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Err(oom) = self.active_sleepers.try_reserve(1) {
            waiter.finish(Err(LockError::Oom(OomError::from(oom))), svc);
            return;
        }
        let wait_id = match waiter.ensure_registered(session, file, svc) {
            Ok(id) => id,
            Err(oom) => {
                waiter.finish(Err(LockError::Oom(oom)), svc);
                return;
            }
        };
        let interrupt = svc.backend.new_interrupt();
        let mode = waiter.mode;
        self.active_sleepers.push(FlockSleeper {
            waiter,
            fd: fd.clone(),
            interrupt: Arc::clone(&interrupt),
            cancel_reason: None,
        });
        svc.spawn_host_flock_wait(session, wait_id, fd, mode, interrupt);
    }

    pub(super) fn park_waiter<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        mut waiter: FlockWaiter,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Err(oom) = self.parked_server.try_reserve(1) {
            waiter.finish(Err(LockError::Oom(OomError::from(oom))), svc);
            return;
        }
        if let Err(oom) = waiter.ensure_registered(session, file, svc) {
            waiter.finish(Err(LockError::Oom(oom)), svc);
            return;
        }
        self.parked_server.push(waiter);
    }

    pub(super) fn requeue_parked(&mut self) {
        for waiter in self.parked_server.drain(..) {
            self.pending_ops.push_back(FlockOp::Place(waiter));
        }
    }

    pub(super) fn in_the_way(&self, handle: HandleId, mode: FlockMode) -> bool {
        self.holders
            .iter()
            .any(|(&other, &held)| other != handle && mode.conflicts_with(held))
    }

    pub(super) fn strongest_without(&self, handle: HandleId) -> Option<FlockMode> {
        let mut iter = self
            .holders
            .iter()
            .filter(|&(&other, _)| other != handle)
            .map(|(_, &m)| m);
        let first = iter.next()?;
        if first == FlockMode::Exclusive || iter.any(|m| m == FlockMode::Exclusive) {
            Some(FlockMode::Exclusive)
        } else {
            Some(FlockMode::Shared)
        }
    }

    pub(super) fn has_waiting_exclusive(&self) -> bool {
        let in_sleepers = self
            .active_sleepers
            .iter()
            .any(|s| s.waiter.mode == FlockMode::Exclusive);
        let in_pending = self
            .pending_ops
            .iter()
            .any(|op| matches!(op, FlockOp::Place(w) if w.mode == FlockMode::Exclusive));
        in_sleepers || in_pending
    }

    pub(super) fn clear_fd_if_idle(&mut self) {
        if self.holders.is_empty()
            && self.parked_server.is_empty()
            && self.active_sleepers.is_empty()
            && self.pending_ops.is_empty()
            && self.in_flight.is_none()
        {
            self.fd = None;
        }
    }
}

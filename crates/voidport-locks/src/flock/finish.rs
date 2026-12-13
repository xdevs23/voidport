// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;
use voidport_actor::{IoPoolError, Reply, try_reserve_map};

use crate::actor::FlockOpResult;
use crate::runtime::{LockServices, WaitTarget, map_pool_error, put_entry, remove_entry};
use crate::types::{
    FileKey, FlockMode, HostLockBackend, HostLockFd, LockError, LockInterrupt, SessionId, WaitMode,
    is_conflict,
};

use super::{FlockGiveBack, FlockOp, FlockSleeper, FlockState, FlockWaiter, InFlightFlockOp};

impl<I: LockInterrupt> FlockState<I> {
    pub(crate) fn on_op_finished<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        result: Result<FlockOpResult, IoPoolError>,
        svc: &mut LockServices<'_, B>,
    ) {
        let Some(op) = self.in_flight.take() else {
            return;
        };
        match (op, result) {
            (
                InFlightFlockOp::Place {
                    waiter,
                    target_fd,
                    had_prior,
                },
                Ok(FlockOpResult::Set(res)),
            ) => {
                if self.fd.is_none() {
                    self.fd = Some(target_fd.clone());
                }
                match res {
                    Ok(()) => {
                        if waiter.is_dead() {
                            self.pending_ops.push_front(FlockOp::GiveBack {
                                grant_fd: target_fd,
                                action: FlockGiveBack::Reply(
                                    waiter,
                                    Err(LockError::Os(Errno::BADF)),
                                ),
                            });
                        } else {
                            put_entry(&mut self.holders, waiter.handle, waiter.mode);
                            waiter.finish(Ok(()), svc);
                            self.requeue_parked();
                        }
                    }
                    Err(errno) if is_conflict(errno) => {
                        if had_prior {
                            remove_entry(&mut self.holders, &waiter.handle);
                            self.requeue_parked();
                        }
                        if waiter.is_dead() {
                            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
                        } else if waiter.wait == WaitMode::Try {
                            waiter.finish(Err(LockError::Os(Errno::AGAIN)), svc);
                        } else if waiter.mode == FlockMode::Shared && self.has_waiting_exclusive() {
                            self.park_waiter(session, file, waiter, svc);
                        } else {
                            self.enter_sleeper(session, file, target_fd, waiter, svc);
                        }
                    }
                    Err(errno) => {
                        if had_prior {
                            remove_entry(&mut self.holders, &waiter.handle);
                            self.requeue_parked();
                        }
                        waiter.finish(Err(LockError::Os(errno)), svc);
                    }
                }
            }
            (InFlightFlockOp::Unlock { handle, reply }, Ok(FlockOpResult::Unlock)) => {
                remove_entry(&mut self.holders, &handle);
                self.requeue_parked();
                reply.send(Ok(()), svc);
            }
            (InFlightFlockOp::GiveBack { action }, Ok(FlockOpResult::GiveBack)) => {
                match action {
                    FlockGiveBack::Reply(w, outcome) => w.finish(outcome, svc),
                    FlockGiveBack::Retry(w) => self.pending_ops.push_back(FlockOp::Place(w)),
                    FlockGiveBack::Park(w) => self.park_waiter(session, file, w, svc),
                }
                self.requeue_parked();
            }
            (op, Err(pool_err)) => Self::fail_in_flight(op, map_pool_error(pool_err), svc),
            (op, Ok(_)) => Self::fail_in_flight(op, LockError::Os(Errno::IO), svc),
        }
        self.clear_fd_if_idle();
    }

    pub(crate) fn on_host_wait_finished<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        wait_id: u64,
        grant_fd: HostLockFd,
        result: Result<Result<(), Errno>, IoPoolError>,
        svc: &mut LockServices<'_, B>,
    ) {
        let Some(pos) = self
            .active_sleepers
            .iter()
            .position(|s| s.waiter.wait_id == Some(wait_id))
        else {
            return;
        };
        let sleeper = self.active_sleepers.remove(pos);
        let waiter = sleeper.waiter;
        if sleeper.cancel_reason.is_some() || waiter.is_dead() {
            let err = LockError::Os(sleeper.cancel_reason.unwrap_or(Errno::BADF));
            if matches!(result, Ok(Ok(()))) {
                self.pending_ops.push_front(FlockOp::GiveBack {
                    grant_fd,
                    action: FlockGiveBack::Reply(waiter, Err(err)),
                });
            } else {
                waiter.finish(Err(err), svc);
                self.requeue_parked();
            }
            self.clear_fd_if_idle();
            return;
        }
        match result {
            Ok(Ok(())) => self.handle_host_grant(waiter, grant_fd, svc),
            Ok(Err(errno)) if errno == Errno::INTR && !sleeper.interrupt.is_cancelled() => {
                self.park_waiter(session, file, waiter, svc);
                self.requeue_parked();
            }
            Ok(Err(errno)) => {
                waiter.finish(Err(LockError::Os(errno)), svc);
                self.requeue_parked();
            }
            Err(pool_err) => {
                waiter.finish(Err(map_pool_error(pool_err)), svc);
                self.requeue_parked();
            }
        }
        self.clear_fd_if_idle();
    }

    fn handle_host_grant<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        waiter: FlockWaiter,
        grant_fd: HostLockFd,
        svc: &mut LockServices<'_, B>,
    ) {
        if !self
            .fd
            .as_ref()
            .is_some_and(|cur| cur.same_description(&grant_fd))
        {
            self.pending_ops.push_front(FlockOp::GiveBack {
                grant_fd,
                action: FlockGiveBack::Retry(waiter),
            });
            return;
        }
        if self.in_the_way(waiter.handle, waiter.mode) {
            let action = if waiter.wait == WaitMode::Wait {
                FlockGiveBack::Park(waiter)
            } else {
                FlockGiveBack::Reply(waiter, Err(LockError::Os(Errno::AGAIN)))
            };
            self.pending_ops
                .push_front(FlockOp::GiveBack { grant_fd, action });
            return;
        }
        if !self.holders.contains_key(&waiter.handle)
            && let Err(oom) = try_reserve_map(&mut self.holders, 1)
        {
            self.pending_ops.push_front(FlockOp::GiveBack {
                grant_fd,
                action: FlockGiveBack::Reply(waiter, Err(LockError::Oom(oom))),
            });
            return;
        }
        put_entry(&mut self.holders, waiter.handle, waiter.mode);
        waiter.finish(Ok(()), svc);
        self.requeue_parked();
    }

    pub(crate) fn drain_into<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        drain_id: u64,
        fds_to_unlock: &mut Vec<HostLockFd>,
        sleepers_out: &mut Vec<FlockSleeper<I>>,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        self.holders.clear();
        if let Some(fd) = self.fd.take() {
            fds_to_unlock.push(fd);
        }
        for waiter in self.parked_server.drain(..) {
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
        }
        for op in self.pending_ops.drain_all() {
            Self::fail_pending_op(op, LockError::Os(Errno::BADF), svc);
        }
        for sleeper in self.active_sleepers.drain(..) {
            sleeper.interrupt.cancel();
            if let Some(id) = sleeper.waiter.wait_id {
                svc.retarget_waiter(id, WaitTarget::Draining(drain_id));
            }
            sleepers_out.push(sleeper);
        }
        if let Some(op) = self.in_flight.take() {
            Self::fail_in_flight(op, LockError::Os(Errno::BADF), svc);
            true
        } else {
            false
        }
    }

    pub(crate) fn collect_stop(
        &mut self,
        fds_to_unlock: &mut Vec<HostLockFd>,
        pending: &mut Vec<Reply<Result<(), LockError>>>,
    ) {
        self.holders.clear();
        if let Some(fd) = self.fd.take() {
            fds_to_unlock.push(fd);
        }
        for waiter in self.parked_server.drain(..) {
            drop(waiter.done_tx);
            pending.push(waiter.reply);
        }
        for sleeper in self.active_sleepers.drain(..) {
            sleeper.interrupt.cancel();
            fds_to_unlock.push(sleeper.fd);
            drop(sleeper.waiter.done_tx);
            pending.push(sleeper.waiter.reply);
        }
        for op in self.pending_ops.drain_all() {
            match op {
                FlockOp::Place(w) => {
                    drop(w.done_tx);
                    pending.push(w.reply);
                }
                FlockOp::Unlock { reply, .. } => pending.push(reply),
                FlockOp::ReleaseHandle { reply, .. } => reply.push_into_stop(pending),
                FlockOp::GiveBack { grant_fd, action } => {
                    fds_to_unlock.push(grant_fd);
                    push_give_back_reply(action, pending);
                }
            }
        }
        if let Some(op) = self.in_flight.take() {
            match op {
                InFlightFlockOp::Place {
                    waiter, target_fd, ..
                } => {
                    fds_to_unlock.push(target_fd);
                    drop(waiter.done_tx);
                    pending.push(waiter.reply);
                }
                InFlightFlockOp::Unlock { reply, .. } => reply.push_into_stop(pending),
                InFlightFlockOp::GiveBack { action } => push_give_back_reply(action, pending),
            }
        }
    }

    fn fail_pending_op<B: HostLockBackend>(
        op: FlockOp,
        err: LockError,
        svc: &mut LockServices<'_, B>,
    ) {
        match op {
            FlockOp::Place(w) => w.finish(Err(err), svc),
            FlockOp::Unlock { reply, .. } => reply.send(Err(err)),
            FlockOp::ReleaseHandle { reply, .. } => reply.send(Err(err), svc),
            FlockOp::GiveBack { action, .. } => finish_give_back_err(action, err, svc),
        }
    }

    fn fail_in_flight<B: HostLockBackend>(
        op: InFlightFlockOp,
        err: LockError,
        svc: &mut LockServices<'_, B>,
    ) {
        match op {
            InFlightFlockOp::Place { waiter, .. } => waiter.finish(Err(err), svc),
            InFlightFlockOp::Unlock { reply, .. } => reply.send(Err(err), svc),
            InFlightFlockOp::GiveBack { action } => finish_give_back_err(action, err, svc),
        }
    }
}

fn finish_give_back_err<B: HostLockBackend>(
    action: FlockGiveBack,
    err: LockError,
    svc: &mut LockServices<'_, B>,
) {
    match action {
        FlockGiveBack::Reply(w, _) | FlockGiveBack::Retry(w) | FlockGiveBack::Park(w) => {
            w.finish(Err(err), svc);
        }
    }
}

fn push_give_back_reply(action: FlockGiveBack, pending: &mut Vec<Reply<Result<(), LockError>>>) {
    match action {
        FlockGiveBack::Reply(w, _) | FlockGiveBack::Retry(w) | FlockGiveBack::Park(w) => {
            drop(w.done_tx);
            pending.push(w.reply);
        }
    }
}

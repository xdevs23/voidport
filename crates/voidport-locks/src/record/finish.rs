// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;
use voidport_actor::{IoPoolError, Reply, try_reserve_map};

use crate::actor::RecordOpResult;
use crate::runtime::{LockServices, WaitTarget, map_pool_error, put_entry, remove_entry};
use crate::types::{
    FileKey, HostLockBackend, HostLockFd, LockError, LockInterrupt, LockKind, LockRange, SessionId,
    WaitMode, is_conflict,
};

use super::{
    GiveBackAction, HeldRanges, InFlightRecordOp, RecordOp, RecordSleeper, RecordState,
    RecordWaiter,
};

struct PlacedRecord {
    waiter: RecordWaiter,
    applied: Vec<(LockKind, LockRange)>,
    target_fd: HostLockFd,
}

impl<I: LockInterrupt> RecordState<I> {
    pub(crate) fn on_op_finished<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        result: Result<RecordOpResult, IoPoolError>,
        svc: &mut LockServices<'_, B>,
    ) {
        let Some(op) = self.in_flight.take() else {
            return;
        };
        match (op, result) {
            (
                InFlightRecordOp::Place {
                    waiter,
                    applied,
                    target_fd,
                },
                Ok(RecordOpResult::Place {
                    upgraded_fd,
                    result,
                }),
            ) => self.finish_place(
                (session, file),
                PlacedRecord {
                    waiter,
                    applied,
                    target_fd,
                },
                upgraded_fd,
                result,
                svc,
            ),
            (
                InFlightRecordOp::Unlock {
                    owner,
                    remaining,
                    reply,
                },
                Ok(RecordOpResult::Unlock(res)),
            ) => {
                if res.is_ok() {
                    if remaining.is_empty() {
                        remove_entry(&mut self.holders, &owner);
                    } else {
                        put_entry(&mut self.holders, owner, HeldRanges { ranges: remaining });
                    }
                    self.requeue_parked();
                }
                reply.send(res.map_err(LockError::Os));
            }
            (InFlightRecordOp::ReleaseOwner { owner, reply }, Ok(RecordOpResult::ReleaseOwner)) => {
                remove_entry(&mut self.holders, &owner);
                self.requeue_parked();
                reply.send(Ok(()), svc);
            }
            (InFlightRecordOp::Test { reply }, Ok(RecordOpResult::Test(res))) => {
                reply.send(res.map_err(LockError::Os));
            }
            (InFlightRecordOp::GiveBack { action }, Ok(RecordOpResult::GiveBack)) => {
                match action {
                    GiveBackAction::Reply(waiter, outcome) => waiter.finish(outcome, svc),
                    GiveBackAction::Retry(waiter) => {
                        self.pending_ops.push_back(RecordOp::Place(waiter));
                    }
                    GiveBackAction::Park(waiter) => self.park_waiter(session, file, waiter, svc),
                }
                self.requeue_parked();
            }
            (op, Err(pool_err)) => Self::fail_in_flight(op, map_pool_error(pool_err), svc),
            (op, Ok(_)) => Self::fail_in_flight(op, LockError::Os(Errno::IO), svc),
        }
        self.clear_fd_if_idle();
    }

    fn finish_place<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        (session, file): (SessionId, FileKey),
        placed: PlacedRecord,
        upgraded_fd: Option<HostLockFd>,
        result: Result<(), Errno>,
        svc: &mut LockServices<'_, B>,
    ) {
        let PlacedRecord {
            waiter,
            applied,
            target_fd,
        } = placed;
        if let Some(new_fd) = upgraded_fd {
            self.fd = Some(new_fd);
        } else if self.fd.is_none() {
            self.fd = Some(target_fd.clone());
        }
        match result {
            Ok(()) => {
                if waiter.is_dead() {
                    let range = waiter.held_range;
                    self.push_give_back(
                        target_fd,
                        range,
                        GiveBackAction::Reply(waiter, Err(LockError::Os(Errno::BADF))),
                    );
                } else {
                    if applied.is_empty() {
                        remove_entry(&mut self.holders, &waiter.owner);
                    } else {
                        put_entry(
                            &mut self.holders,
                            waiter.owner,
                            HeldRanges { ranges: applied },
                        );
                    }
                    waiter.finish(Ok(()), svc);
                    self.requeue_parked();
                }
            }
            Err(errno) if is_conflict(errno) => {
                if waiter.is_dead() {
                    waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
                } else if waiter.mode == WaitMode::Try {
                    waiter.finish(Err(LockError::Os(Errno::AGAIN)), svc);
                } else if waiter.kind == LockKind::Read
                    && self.has_overlapping_writer(waiter.held_range)
                {
                    self.park_waiter(session, file, waiter, svc);
                } else {
                    self.enter_sleeper(session, file, target_fd, waiter, svc);
                }
            }
            Err(errno) => waiter.finish(Err(LockError::Os(errno)), svc),
        }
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
                let range = waiter.held_range;
                self.push_give_back(grant_fd, range, GiveBackAction::Reply(waiter, Err(err)));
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
        waiter: RecordWaiter,
        grant_fd: HostLockFd,
        svc: &mut LockServices<'_, B>,
    ) {
        let range = waiter.held_range;
        if !self
            .fd
            .as_ref()
            .is_some_and(|cur| cur.same_description(&grant_fd))
        {
            self.push_give_back(grant_fd, range, GiveBackAction::Retry(waiter));
            return;
        }
        if self.conflict(waiter.owner, waiter.kind, range).is_some() {
            let action = if waiter.mode == WaitMode::Wait {
                GiveBackAction::Park(waiter)
            } else {
                GiveBackAction::Reply(waiter, Err(LockError::Os(Errno::AGAIN)))
            };
            self.push_give_back(grant_fd, range, action);
            return;
        }
        let applied = match self.holders.get(&waiter.owner).map_or_else(
            || HeldRanges::default().applied(waiter.kind, range),
            |h| h.applied(waiter.kind, range),
        ) {
            Ok(a) => a,
            Err(oom) => {
                self.push_give_back(
                    grant_fd,
                    range,
                    GiveBackAction::Reply(waiter, Err(LockError::Oom(oom))),
                );
                return;
            }
        };
        if !self.holders.contains_key(&waiter.owner)
            && let Err(oom) = try_reserve_map(&mut self.holders, 1)
        {
            self.push_give_back(
                grant_fd,
                range,
                GiveBackAction::Reply(waiter, Err(LockError::Oom(oom))),
            );
            return;
        }
        if applied.is_empty() {
            remove_entry(&mut self.holders, &waiter.owner);
        } else {
            put_entry(
                &mut self.holders,
                waiter.owner,
                HeldRanges { ranges: applied },
            );
        }
        waiter.finish(Ok(()), svc);
        self.requeue_parked();
    }

    pub(crate) fn drain_into<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        drain_id: u64,
        fds_to_unlock: &mut Vec<HostLockFd>,
        sleepers_out: &mut Vec<RecordSleeper<I>>,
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
                RecordOp::Place(w) => {
                    drop(w.done_tx);
                    pending.push(w.reply);
                }
                RecordOp::Unlock { reply, .. } => pending.push(reply),
                RecordOp::ReleaseOwner { reply, .. } => reply.push_into_stop(pending),
                RecordOp::Test { reply, .. } => reply.send(Err(LockError::Stopped)),
                RecordOp::GiveBack {
                    grant_fd, action, ..
                } => {
                    fds_to_unlock.push(grant_fd);
                    push_give_back_reply(action, pending);
                }
            }
        }
        if let Some(op) = self.in_flight.take() {
            match op {
                InFlightRecordOp::Place {
                    waiter, target_fd, ..
                } => {
                    fds_to_unlock.push(target_fd);
                    drop(waiter.done_tx);
                    pending.push(waiter.reply);
                }
                InFlightRecordOp::Unlock { reply, .. } => pending.push(reply),
                InFlightRecordOp::ReleaseOwner { reply, .. } => reply.push_into_stop(pending),
                InFlightRecordOp::Test { reply } => reply.send(Err(LockError::Stopped)),
                InFlightRecordOp::GiveBack { action } => push_give_back_reply(action, pending),
            }
        }
    }

    fn fail_pending_op<B: HostLockBackend>(
        op: RecordOp,
        err: LockError,
        svc: &mut LockServices<'_, B>,
    ) {
        match op {
            RecordOp::Place(w) => w.finish(Err(err), svc),
            RecordOp::Unlock { reply, .. } => reply.send(Err(err)),
            RecordOp::ReleaseOwner { reply, .. } => reply.send(Err(err), svc),
            RecordOp::Test { reply, .. } => reply.send(Err(err)),
            RecordOp::GiveBack { action, .. } => finish_give_back_err(action, err, svc),
        }
    }

    fn fail_in_flight<B: HostLockBackend>(
        op: InFlightRecordOp,
        err: LockError,
        svc: &mut LockServices<'_, B>,
    ) {
        match op {
            InFlightRecordOp::Place { waiter, .. } => waiter.finish(Err(err), svc),
            InFlightRecordOp::Unlock { reply, .. } => reply.send(Err(err)),
            InFlightRecordOp::ReleaseOwner { reply, .. } => reply.send(Err(err), svc),
            InFlightRecordOp::Test { reply } => reply.send(Err(err)),
            InFlightRecordOp::GiveBack { action } => finish_give_back_err(action, err, svc),
        }
    }
}

fn finish_give_back_err<B: HostLockBackend>(
    action: GiveBackAction,
    err: LockError,
    svc: &mut LockServices<'_, B>,
) {
    match action {
        GiveBackAction::Reply(w, _) | GiveBackAction::Retry(w) | GiveBackAction::Park(w) => {
            w.finish(Err(err), svc);
        }
    }
}

fn push_give_back_reply(action: GiveBackAction, pending: &mut Vec<Reply<Result<(), LockError>>>) {
    match action {
        GiveBackAction::Reply(w, _) | GiveBackAction::Retry(w) | GiveBackAction::Park(w) => {
            drop(w.done_tx);
            pending.push(w.reply);
        }
    }
}

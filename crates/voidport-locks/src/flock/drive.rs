// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;
use voidport_actor::{OomError, Reply, try_reserve_map};

use crate::actor::{FlockOpResult, LockMsg};
use crate::release::Released;
use crate::runtime::{FileCtx, LockServices, put_entry, remove_entry, unlock_flock_on_host};
use crate::types::{FlockMode, HandleId, HostLockBackend, LockError, LockInterrupt, WaitMode};

use super::{FlockOp, FlockState, FlockWaiter, InFlightFlockOp};

impl<I: LockInterrupt> FlockState<I> {
    pub(crate) fn drive<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        svc: &mut LockServices<'_, B>,
    ) {
        if self.in_flight.is_some() {
            return;
        }
        while let Some(op) = self.pending_ops.pop_front() {
            match op {
                FlockOp::GiveBack { grant_fd, action } => {
                    if !self.active_sleepers.is_empty() {
                        self.preempt_all_sleepers();
                        self.pending_ops
                            .push_front(FlockOp::GiveBack { grant_fd, action });
                        return;
                    }
                    let same_fd = self
                        .fd
                        .as_ref()
                        .is_some_and(|c| c.same_description(&grant_fd));
                    let restore_mode = same_fd.then(|| self.strongest()).flatten();
                    self.in_flight = Some(InFlightFlockOp::GiveBack { action });
                    svc.spawn_op(
                        move |b| {
                            match restore_mode {
                                Some(mode) => {
                                    if let Err(errno) = b.flock_set(&grant_fd, mode) {
                                        tracing::warn!(%errno, "failed to restore host flock");
                                    }
                                }
                                None => unlock_flock_on_host(b, &grant_fd),
                            }
                            FlockOpResult::GiveBack
                        },
                        move |res| LockMsg::FlockOpFinished {
                            session: fctx.session,
                            file: fctx.file,
                            entry_id: fctx.entry_id,
                            result: res,
                        },
                    );
                    return;
                }
                FlockOp::Unlock {
                    handle,
                    released,
                    reply,
                } => {
                    if released.is_released() {
                        reply.send(Err(LockError::Os(Errno::BADF)));
                        continue;
                    }
                    if self.launch_unlock(fctx, handle, Some(released), reply, svc) {
                        return;
                    }
                }
                FlockOp::ReleaseHandle { handle, reply } => {
                    self.cancel_handle_waiters(handle, svc);
                    if self.launch_unlock(fctx, handle, None, reply, svc) {
                        return;
                    }
                }
                FlockOp::Place(waiter) => {
                    if self.drive_place(fctx, waiter, svc) {
                        return;
                    }
                }
            }
        }
        self.clear_fd_if_idle();
    }

    fn reserve_place_slots<B: HostLockBackend>(
        &mut self,
        handle: HandleId,
        wait: WaitMode,
        svc: &mut LockServices<'_, B>,
    ) -> Result<(), OomError> {
        if !self.holders.contains_key(&handle) {
            try_reserve_map(&mut self.holders, 1)?;
        }
        if wait.is_blocking() {
            svc.reserve_waiter_slot()?;
            self.parked_server.try_reserve(1)?;
            self.active_sleepers.try_reserve(1)?;
        }
        Ok(())
    }

    fn drive_place<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        mut waiter: FlockWaiter,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        if waiter.is_dead() {
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
            return false;
        }
        if self.holders.get(&waiter.handle) == Some(&waiter.mode) {
            waiter.finish(Ok(()), svc);
            return false;
        }
        if let Err(oom) = self.reserve_place_slots(waiter.handle, waiter.wait, svc) {
            waiter.finish(Err(LockError::Oom(oom)), svc);
            return false;
        }
        if self.in_the_way(waiter.handle, waiter.mode) {
            let dropped = self.holders.remove(&waiter.handle).is_some();
            if waiter.wait == WaitMode::Try {
                waiter.finish(Err(LockError::Os(Errno::AGAIN)), svc);
            } else {
                self.park_waiter(fctx.session, fctx.file, waiter, svc);
            }
            if dropped {
                self.requeue_parked();
            }
            return false;
        }
        if waiter.mode == FlockMode::Shared && self.has_waiting_exclusive() {
            if waiter.wait == WaitMode::Try {
                waiter.finish(Err(LockError::Os(Errno::AGAIN)), svc);
            } else {
                self.park_waiter(fctx.session, fctx.file, waiter, svc);
            }
            return false;
        }
        if waiter.wait == WaitMode::Wait
            && self
                .active_sleepers
                .iter()
                .any(|s| s.waiter.mode == FlockMode::Exclusive || waiter.mode == FlockMode::Shared)
        {
            self.park_waiter(fctx.session, fctx.file, waiter, svc);
            return false;
        }
        if !self.active_sleepers.is_empty() {
            self.preempt_all_sleepers();
            if let Err(oom) = waiter.ensure_registered(fctx.session, fctx.file, svc) {
                waiter.finish(Err(LockError::Oom(oom)), svc);
                return false;
            }
            self.pending_ops.push_front(FlockOp::Place(waiter));
            return true;
        }
        if self.strongest_without(waiter.handle) == Some(waiter.mode) {
            put_entry(&mut self.holders, waiter.handle, waiter.mode);
            waiter.finish(Ok(()), svc);
            self.requeue_parked();
            return false;
        }
        let had_prior = self.holders.contains_key(&waiter.handle);
        let target_fd = self.fd.clone().unwrap_or_else(|| waiter.req_fd.clone());
        let (mode, fd_work) = (waiter.mode, target_fd.clone());
        self.in_flight = Some(InFlightFlockOp::Place {
            waiter,
            target_fd,
            had_prior,
        });
        svc.spawn_op(
            move |b| FlockOpResult::Set(b.flock_set(&fd_work, mode)),
            move |res| LockMsg::FlockOpFinished {
                session: fctx.session,
                file: fctx.file,
                entry_id: fctx.entry_id,
                result: res,
            },
        );
        true
    }

    fn launch_unlock<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        handle: HandleId,
        released: Option<Released>,
        reply: Reply<Result<(), LockError>>,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        if !self.holders.contains_key(&handle) {
            reply.send(Ok(()));
            return false;
        }
        if self.strongest_without(handle).is_some() || self.fd.is_none() {
            remove_entry(&mut self.holders, &handle);
            reply.send(Ok(()));
            self.requeue_parked();
            return false;
        }
        if !self.active_sleepers.is_empty() {
            self.preempt_all_sleepers();
            let op = match released {
                Some(released) => FlockOp::Unlock {
                    handle,
                    released,
                    reply,
                },
                None => FlockOp::ReleaseHandle { handle, reply },
            };
            self.pending_ops.push_front(op);
            return true;
        }
        if let Some(fd) = self.fd.clone() {
            self.in_flight = Some(InFlightFlockOp::Unlock { handle, reply });
            svc.spawn_op(
                move |b| {
                    unlock_flock_on_host(b, &fd);
                    FlockOpResult::Unlock
                },
                move |res| LockMsg::FlockOpFinished {
                    session: fctx.session,
                    file: fctx.file,
                    entry_id: fctx.entry_id,
                    result: res,
                },
            );
            return true;
        }
        false
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;
use voidport_actor::{OomError, Reply, try_reserve_map};

use crate::actor::{LockMsg, RecordOpResult};
use crate::release::Released;
use crate::runtime::{FileCtx, LockServices, put_entry, remove_entry, unlock_record_on_host};
use crate::types::{
    HostLockBackend, HostLockFd, LockError, LockInterrupt, LockKind, LockRange, OwnerId, WaitMode,
    ranges_overlap, uncovered,
};

use super::{GiveBackAction, HeldRanges, InFlightRecordOp, RecordOp, RecordState, RecordWaiter};

struct FdUpgrade {
    old_fd: Option<HostLockFd>,
    union: Vec<(LockKind, LockRange)>,
}

struct PreparedPlace {
    applied: Vec<(LockKind, LockRange)>,
    upgrade: Option<FdUpgrade>,
}

impl<I: LockInterrupt> RecordState<I> {
    pub(crate) fn drive<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        mut deadlock: Option<Result<bool, OomError>>,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        if self.in_flight.is_some() {
            return false;
        }
        while let Some(op) = self.pending_ops.pop_front() {
            match op {
                RecordOp::GiveBack {
                    grant_fd,
                    held_range,
                    action,
                } => {
                    if self.preempt_overlapping(held_range) {
                        self.pending_ops.push_front(RecordOp::GiveBack {
                            grant_fd,
                            held_range,
                            action,
                        });
                        return false;
                    }
                    self.launch_give_back(fctx, grant_fd, held_range, action, svc);
                    return false;
                }
                RecordOp::Unlock {
                    owner,
                    held_range,
                    released,
                    reply,
                } => {
                    if self.drive_unlock(fctx, owner, held_range, &released, reply, svc) {
                        return false;
                    }
                }
                RecordOp::ReleaseOwner { owner, reply } => {
                    if self.drive_release_owner(fctx, owner, reply, svc) {
                        return false;
                    }
                }
                RecordOp::Test {
                    owner,
                    kind,
                    range,
                    held_range,
                    probe_fd,
                    reply,
                } => {
                    if let Some(conflict) = self.conflict(owner, kind, held_range) {
                        reply.send(Ok(Some(conflict)));
                        continue;
                    }
                    let target = self.fd.clone().unwrap_or(probe_fd);
                    self.in_flight = Some(InFlightRecordOp::Test { reply });
                    svc.spawn_op(
                        move |b| b.ofd_get(&target, kind, range),
                        move |res| LockMsg::RecordOpFinished {
                            session: fctx.session,
                            file: fctx.file,
                            entry_id: fctx.entry_id,
                            result: res.map(RecordOpResult::Test),
                        },
                    );
                    return false;
                }
                RecordOp::Place(waiter) => {
                    if !waiter.is_dead()
                        && waiter.mode == WaitMode::Wait
                        && self
                            .conflict(waiter.owner, waiter.kind, waiter.held_range)
                            .is_some()
                    {
                        let Some(dl) = deadlock.take() else {
                            self.pending_ops.push_front(RecordOp::Place(waiter));
                            return true;
                        };
                        match dl {
                            Ok(true) => {
                                waiter.finish(Err(LockError::Os(Errno::DEADLK)), svc);
                                continue;
                            }
                            Ok(false) => {
                                self.park_waiter(fctx.session, fctx.file, waiter, svc);
                                continue;
                            }
                            Err(oom) => {
                                waiter.finish(Err(LockError::Oom(oom)), svc);
                                continue;
                            }
                        }
                    }
                    if self.drive_place(fctx, waiter, svc) {
                        return false;
                    }
                }
            }
        }
        self.clear_fd_if_idle();
        false
    }

    fn drive_unlock<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        owner: OwnerId,
        held_range: LockRange,
        released: &Released,
        reply: Reply<Result<(), LockError>>,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        if released.is_released() {
            reply.send(Err(LockError::Os(Errno::BADF)));
            return false;
        }
        let Some(existing) = self.holders.get(&owner) else {
            reply.send(Ok(()));
            return false;
        };
        if self.preempt_overlapping(held_range) {
            self.pending_ops.push_front(RecordOp::Unlock {
                owner,
                held_range,
                released: released.clone(),
                reply,
            });
            return true;
        }
        let remaining = match existing.applied(LockKind::Unlock, held_range) {
            Ok(r) => r,
            Err(oom) => {
                reply.send(Err(LockError::Oom(oom)));
                return false;
            }
        };
        let unlock_ranges = match self.collect_uncovered(owner, held_range) {
            Ok(r) => r,
            Err(oom) => {
                reply.send(Err(LockError::Oom(oom)));
                return false;
            }
        };
        if unlock_ranges.is_empty() || self.fd.is_none() {
            if remaining.is_empty() {
                remove_entry(&mut self.holders, &owner);
            } else {
                put_entry(&mut self.holders, owner, HeldRanges { ranges: remaining });
            }
            reply.send(Ok(()));
            self.requeue_parked();
            return false;
        }
        if let Some(fd) = self.fd.clone() {
            self.in_flight = Some(InFlightRecordOp::Unlock {
                owner,
                remaining,
                reply,
            });
            svc.spawn_op(
                move |b| {
                    for range in unlock_ranges {
                        b.ofd_set(&fd, LockKind::Unlock, range)?;
                    }
                    Ok(())
                },
                move |res| LockMsg::RecordOpFinished {
                    session: fctx.session,
                    file: fctx.file,
                    entry_id: fctx.entry_id,
                    result: res.map(RecordOpResult::Unlock),
                },
            );
            return true;
        }
        false
    }

    fn drive_release_owner<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        owner: OwnerId,
        reply: Reply<Result<(), LockError>>,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        let Some(existing) = self.holders.get(&owner) else {
            reply.send(Ok(()));
            return false;
        };
        let any_preempted = existing.ranges.iter().fold(false, |acc, &(_, span)| {
            self.preempt_overlapping(span) || acc
        });
        if any_preempted {
            self.pending_ops
                .push_front(RecordOp::ReleaseOwner { owner, reply });
            return true;
        }
        let unlock_ranges = match self.collect_uncovered(owner, LockRange::whole_file()) {
            Ok(r) => r,
            Err(oom) => {
                reply.send(Err(LockError::Oom(oom)));
                return false;
            }
        };
        if unlock_ranges.is_empty() || self.fd.is_none() {
            remove_entry(&mut self.holders, &owner);
            reply.send(Ok(()));
            self.requeue_parked();
            return false;
        }
        if let Some(fd) = self.fd.clone() {
            self.in_flight = Some(InFlightRecordOp::ReleaseOwner { owner, reply });
            svc.spawn_op(
                move |b| {
                    for range in unlock_ranges {
                        unlock_record_on_host(b, &fd, range);
                    }
                    RecordOpResult::ReleaseOwner
                },
                move |res| LockMsg::RecordOpFinished {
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

    fn prepare_place(
        &mut self,
        waiter: &RecordWaiter,
        needs_upgrade: bool,
    ) -> Result<PreparedPlace, OomError> {
        let applied = self.holders.get(&waiter.owner).map_or_else(
            || HeldRanges::default().applied(waiter.kind, waiter.held_range),
            |h| h.applied(waiter.kind, waiter.held_range),
        )?;
        if !self.holders.contains_key(&waiter.owner) {
            try_reserve_map(&mut self.holders, 1)?;
        }
        let upgrade = if needs_upgrade {
            Some(FdUpgrade {
                old_fd: self.fd.clone(),
                union: self.union_ranges()?,
            })
        } else {
            None
        };
        Ok(PreparedPlace { applied, upgrade })
    }

    fn drive_place<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        mut waiter: RecordWaiter,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        if waiter.is_dead() {
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
            return false;
        }
        if self
            .conflict(waiter.owner, waiter.kind, waiter.held_range)
            .is_some()
        {
            waiter.finish(Err(LockError::Os(Errno::AGAIN)), svc);
            return false;
        }
        if waiter.kind == LockKind::Read && self.has_overlapping_writer(waiter.held_range) {
            if waiter.mode == WaitMode::Try {
                waiter.finish(Err(LockError::Os(Errno::AGAIN)), svc);
            } else {
                self.park_waiter(fctx.session, fctx.file, waiter, svc);
            }
            return false;
        }
        if waiter.mode == WaitMode::Wait
            && self.active_sleepers.iter().any(|s| {
                ranges_overlap(s.waiter.held_range, waiter.held_range)
                    && (s.waiter.kind == LockKind::Write || waiter.kind == LockKind::Read)
            })
        {
            self.park_waiter(fctx.session, fctx.file, waiter, svc);
            return false;
        }
        let needs_upgrade = waiter.kind == LockKind::Write
            && self
                .fd
                .as_ref()
                .is_some_and(|cur| !cur.is_writable() && !cur.same_description(&waiter.req_fd));
        let must_wait_sleepers = if needs_upgrade {
            self.preempt_all_sleepers();
            !self.active_sleepers.is_empty()
        } else {
            self.preempt_overlapping(waiter.held_range)
        };
        if must_wait_sleepers {
            if let Err(oom) = waiter.ensure_registered(fctx.session, fctx.file, svc) {
                waiter.finish(Err(LockError::Oom(oom)), svc);
                return false;
            }
            self.pending_ops.push_front(RecordOp::Place(waiter));
            return true;
        }
        let PreparedPlace { applied, upgrade } = match self.prepare_place(&waiter, needs_upgrade) {
            Ok(prep) => prep,
            Err(oom) => {
                waiter.finish(Err(LockError::Oom(oom)), svc);
                return false;
            }
        };
        let target_fd = if needs_upgrade {
            waiter.req_fd.clone()
        } else {
            self.fd.clone().unwrap_or_else(|| waiter.req_fd.clone())
        };
        let (kind, range, fd_work) = (waiter.kind, waiter.range, target_fd.clone());
        self.in_flight = Some(InFlightRecordOp::Place {
            waiter,
            applied,
            target_fd,
        });
        svc.spawn_op(
            move |b| {
                let mut upgraded_fd = None;
                if let Some(FdUpgrade { old_fd, union }) = upgrade {
                    for (u_kind, u_range) in union {
                        if let Err(errno) = b.ofd_set(&fd_work, u_kind, u_range) {
                            unlock_record_on_host(b, &fd_work, LockRange::whole_file());
                            return RecordOpResult::Place {
                                upgraded_fd: None,
                                result: Err(errno),
                            };
                        }
                    }
                    if let Some(old) = old_fd {
                        unlock_record_on_host(b, &old, LockRange::whole_file());
                    }
                    upgraded_fd = Some(fd_work.clone());
                }
                let result = b.ofd_set(&fd_work, kind, range);
                RecordOpResult::Place {
                    upgraded_fd,
                    result,
                }
            },
            move |res| LockMsg::RecordOpFinished {
                session: fctx.session,
                file: fctx.file,
                entry_id: fctx.entry_id,
                result: res,
            },
        );
        true
    }

    fn launch_give_back<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        fctx: FileCtx,
        grant_fd: HostLockFd,
        range: LockRange,
        action: GiveBackAction,
        svc: &mut LockServices<'_, B>,
    ) {
        let same_fd = self
            .fd
            .as_ref()
            .is_some_and(|cur| cur.same_description(&grant_fd));
        let mut ops: Vec<(LockKind, LockRange)> = Vec::new();
        if same_fd {
            let recorded = || self.holders.values().flat_map(|h| h.ranges.iter().copied());
            for free in uncovered(range, || recorded().map(|(_, s)| s)) {
                ops.push((LockKind::Unlock, free.from_held()));
            }
            for (kind, span) in recorded().filter(|&(_, span)| ranges_overlap(span, range)) {
                let piece = LockRange::new(span.start.max(range.start), span.end.min(range.end));
                ops.push((kind, piece.from_held()));
            }
        } else {
            ops.push((LockKind::Unlock, range.from_held()));
        }
        self.in_flight = Some(InFlightRecordOp::GiveBack { action });
        svc.spawn_op(
            move |b| {
                for (kind, span) in ops {
                    if let Err(errno) = b.ofd_set(&grant_fd, kind, span) {
                        tracing::warn!(%errno, "failed to restore host record lock");
                    }
                }
                RecordOpResult::GiveBack
            },
            move |res| LockMsg::RecordOpFinished {
                session: fctx.session,
                file: fctx.file,
                entry_id: fctx.entry_id,
                result: res,
            },
        );
    }
}

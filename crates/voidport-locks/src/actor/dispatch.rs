// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;
use voidport_actor::{ActorContext, IoPoolError, Reply};

use crate::flock::{FlockOp, FlockWaiter};
use crate::record::{RecordOp, RecordWaiter};
use crate::release::Released;
use crate::runtime::{WaitTarget, remove_entry};
use crate::types::{
    FileKey, HostLockBackend, HostLockFd, LockError, LockKind, LockRange, SessionId,
};

use super::{LockActor, LockMsg};

impl<B: HostLockBackend> LockActor<B> {
    pub(super) fn handle_record(&mut self, msg: LockMsg, ctx: &mut ActorContext<LockMsg>) {
        match msg {
            LockMsg::TestRecord(req, reply) => {
                let held_range = match req.range.as_held() {
                    Ok(h) => h,
                    Err(errno) => {
                        reply.send(Err(LockError::Os(errno)));
                        return;
                    }
                };
                let Some(entry) = self.files.get_mut(&(req.session, req.file)) else {
                    reply.send(Err(LockError::Os(Errno::BADF)));
                    return;
                };
                if let Err(oom) = entry.records.reserve_op() {
                    reply.send(Err(LockError::Oom(oom)));
                    return;
                }
                entry.records.push_op(RecordOp::Test {
                    owner: req.owner,
                    kind: req.kind,
                    range: req.range,
                    held_range,
                    probe_fd: req.probe_fd,
                    reply,
                });
                self.drive_file(req.session, req.file, ctx);
            }
            LockMsg::LockRecord(req, reply) => {
                let (session, file, range) = (req.session, req.file, req.range);
                self.enqueue_record_op(
                    (session, file),
                    range,
                    req.released,
                    reply,
                    |held_range, released, r| {
                        if req.kind == LockKind::Unlock {
                            RecordOp::Unlock {
                                owner: req.owner,
                                held_range,
                                released,
                                reply: r,
                            }
                        } else {
                            RecordOp::Place(RecordWaiter {
                                wait_id: None,
                                done_tx: None,
                                owner: req.owner,
                                kind: req.kind,
                                range,
                                held_range,
                                mode: req.mode,
                                req_fd: req.fd,
                                released,
                                reply: r,
                            })
                        }
                    },
                    ctx,
                );
            }
            LockMsg::UnlockRecord(req, reply) => {
                self.enqueue_record_op(
                    (req.session, req.file),
                    req.range,
                    req.released,
                    reply,
                    |held_range, released, r| RecordOp::Unlock {
                        owner: req.owner,
                        held_range,
                        released,
                        reply: r,
                    },
                    ctx,
                );
            }
            LockMsg::ReleaseRecordOwner(session, file, owner, reply) => {
                let Some(entry) = self.files.get_mut(&(session, file)) else {
                    reply.send(Ok(()));
                    return;
                };
                if let Err(oom) = entry.records.reserve_op() {
                    reply.send(Err(LockError::Oom(oom)));
                    return;
                }
                entry
                    .records
                    .push_op(RecordOp::ReleaseOwner { owner, reply });
                self.drive_file(session, file, ctx);
            }
            _ => {}
        }
    }

    fn enqueue_record_op(
        &mut self,
        (session, file): (SessionId, FileKey),
        range: LockRange,
        released: Released,
        reply: Reply<Result<(), LockError>>,
        build: impl FnOnce(LockRange, Released, Reply<Result<(), LockError>>) -> RecordOp,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        if released.is_released() {
            reply.send(Err(LockError::Os(Errno::BADF)));
            return;
        }
        let held_range = match range.as_held() {
            Ok(h) => h,
            Err(errno) => {
                reply.send(Err(LockError::Os(errno)));
                return;
            }
        };
        let Some(entry) = self.files.get_mut(&(session, file)) else {
            reply.send(Err(LockError::Os(Errno::BADF)));
            return;
        };
        if let Err(oom) = entry.records.reserve_op() {
            reply.send(Err(LockError::Oom(oom)));
            return;
        }
        entry.records.push_op(build(held_range, released, reply));
        self.drive_file(session, file, ctx);
    }

    pub(super) fn handle_flock(&mut self, msg: LockMsg, ctx: &mut ActorContext<LockMsg>) {
        match msg {
            LockMsg::LockFlock(req, reply) => {
                self.enqueue_flock_op(
                    (req.session, req.file),
                    req.released,
                    reply,
                    |released, r| {
                        FlockOp::Place(FlockWaiter {
                            wait_id: None,
                            done_tx: None,
                            handle: req.handle,
                            mode: req.mode,
                            wait: req.wait,
                            req_fd: req.fd,
                            released,
                            reply: r,
                        })
                    },
                    ctx,
                );
            }
            LockMsg::UnlockFlock(req, reply) => {
                self.enqueue_flock_op(
                    (req.session, req.file),
                    req.released,
                    reply,
                    |released, r| FlockOp::Unlock {
                        handle: req.handle,
                        released,
                        reply: r,
                    },
                    ctx,
                );
            }
            LockMsg::ReleaseFlockHandle(session, file, handle, reply) => {
                let Some(entry) = self.files.get_mut(&(session, file)) else {
                    reply.send(Ok(()));
                    return;
                };
                let mut svc = self.runtime.services(ctx);
                entry.flocks.cancel_handle_waiters(handle, &mut svc);
                if let Err(oom) = entry.flocks.reserve_op() {
                    reply.send(Err(LockError::Oom(oom)));
                    return;
                }
                entry
                    .flocks
                    .push_op(FlockOp::ReleaseHandle { handle, reply });
                self.drive_file(session, file, ctx);
            }
            LockMsg::LockSynthesizedFlock(req, reply) => {
                let mut svc = self.runtime.services(ctx);
                self.synthesized.place(req, reply, &mut svc);
            }
            LockMsg::UnlockSynthesizedFlock(req, reply) => {
                let mut svc = self.runtime.services(ctx);
                reply.send(self.synthesized.unlock(
                    req.ino,
                    req.session,
                    req.handle,
                    &req.released,
                    &mut svc,
                ));
            }
            LockMsg::ReleaseSynthesizedFlock(ino, session, handle, reply) => {
                let mut svc = self.runtime.services(ctx);
                self.synthesized
                    .release_handle(ino, session, handle, &mut svc);
                reply.send(Ok(()));
            }
            _ => {}
        }
    }

    fn enqueue_flock_op(
        &mut self,
        (session, file): (SessionId, FileKey),
        released: Released,
        reply: Reply<Result<(), LockError>>,
        build: impl FnOnce(Released, Reply<Result<(), LockError>>) -> FlockOp,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        if released.is_released() {
            reply.send(Err(LockError::Os(Errno::BADF)));
            return;
        }
        let Some(entry) = self.files.get_mut(&(session, file)) else {
            reply.send(Err(LockError::Os(Errno::BADF)));
            return;
        };
        if let Err(oom) = entry.flocks.reserve_op() {
            reply.send(Err(LockError::Oom(oom)));
            return;
        }
        entry.flocks.push_op(build(released, reply));
        self.drive_file(session, file, ctx);
    }

    pub(super) fn handle_internal(&mut self, msg: LockMsg, ctx: &mut ActorContext<LockMsg>) {
        match msg {
            LockMsg::WaiterReleased { wait_id } => self.handle_waiter_released(wait_id, ctx),
            LockMsg::RecordOpFinished {
                session,
                file,
                entry_id,
                result,
            } => {
                if let Some(entry) = self.files.get_mut(&(session, file))
                    && entry.id == entry_id
                {
                    let mut svc = self.runtime.services(ctx);
                    entry
                        .records
                        .on_op_finished(session, file, result, &mut svc);
                    self.drive_file(session, file, ctx);
                } else if let Some(df) = self.draining.get_mut(&entry_id) {
                    df.in_flight_ops = df.in_flight_ops.saturating_sub(1);
                    self.advance_drain(entry_id, ctx);
                }
            }
            LockMsg::FlockOpFinished {
                session,
                file,
                entry_id,
                result,
            } => {
                if let Some(entry) = self.files.get_mut(&(session, file))
                    && entry.id == entry_id
                {
                    let mut svc = self.runtime.services(ctx);
                    entry.flocks.on_op_finished(session, file, result, &mut svc);
                    self.drive_file(session, file, ctx);
                } else if let Some(df) = self.draining.get_mut(&entry_id) {
                    df.in_flight_ops = df.in_flight_ops.saturating_sub(1);
                    self.advance_drain(entry_id, ctx);
                }
            }
            LockMsg::HostRecordWaitFinished {
                wait_id,
                fd,
                result,
            } => self.handle_host_record_wait_finished(wait_id, fd, result, ctx),
            LockMsg::HostFlockWaitFinished {
                wait_id,
                fd,
                result,
            } => self.handle_host_flock_wait_finished(wait_id, fd, result, ctx),
            LockMsg::DrainingUnlockFinished { drain_id } => self.advance_drain(drain_id, ctx),
            _ => {}
        }
    }

    fn handle_waiter_released(&mut self, wait_id: u64, ctx: &mut ActorContext<LockMsg>) {
        let Some(&target) = self.runtime.wait_locations.get(&wait_id) else {
            return;
        };
        match target {
            WaitTarget::Record(s, f) => {
                if let Some(entry) = self.files.get_mut(&(s, f)) {
                    let mut svc = self.runtime.services(ctx);
                    if entry.records.on_waiter_released(wait_id, &mut svc) {
                        entry.records.requeue_parked();
                    }
                }
                self.drive_file(s, f, ctx);
            }
            WaitTarget::Flock(s, f) => {
                if let Some(entry) = self.files.get_mut(&(s, f)) {
                    let mut svc = self.runtime.services(ctx);
                    entry.flocks.on_waiter_released(wait_id, &mut svc);
                }
                self.drive_file(s, f, ctx);
            }
            WaitTarget::Synthesized(ino) => {
                let mut svc = self.runtime.services(ctx);
                self.synthesized.on_waiter_released(ino, wait_id, &mut svc);
            }
            WaitTarget::Draining(_) => {}
        }
    }

    fn handle_host_record_wait_finished(
        &mut self,
        wait_id: u64,
        fd: HostLockFd,
        result: Result<Result<(), Errno>, IoPoolError>,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        let Some(&target) = self.runtime.wait_locations.get(&wait_id) else {
            return;
        };
        match target {
            WaitTarget::Record(s, f) => {
                if let Some(entry) = self.files.get_mut(&(s, f)) {
                    let mut svc = self.runtime.services(ctx);
                    entry
                        .records
                        .on_host_wait_finished(s, f, wait_id, fd, result, &mut svc);
                }
                self.drive_file(s, f, ctx);
            }
            WaitTarget::Draining(drain_id) => {
                remove_entry(&mut self.runtime.wait_locations, &wait_id);
                if let Some(df) = self.draining.get_mut(&drain_id)
                    && let Some(pos) = df
                        .record_sleepers
                        .iter()
                        .position(|s| s.waiter.wait_id == Some(wait_id))
                {
                    let sleeper = df.record_sleepers.remove(pos);
                    drop(sleeper.waiter.done_tx);
                    if matches!(result, Ok(Ok(())))
                        && !df.record_fds.iter().any(|cur| cur.same_description(&fd))
                    {
                        df.record_fds.push(fd);
                    }
                    df.finished_replies.push(sleeper.waiter.reply);
                    self.advance_drain(drain_id, ctx);
                }
            }
            WaitTarget::Flock(..) | WaitTarget::Synthesized(_) => {}
        }
    }

    fn handle_host_flock_wait_finished(
        &mut self,
        wait_id: u64,
        fd: HostLockFd,
        result: Result<Result<(), Errno>, IoPoolError>,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        let Some(&target) = self.runtime.wait_locations.get(&wait_id) else {
            return;
        };
        match target {
            WaitTarget::Flock(s, f) => {
                if let Some(entry) = self.files.get_mut(&(s, f)) {
                    let mut svc = self.runtime.services(ctx);
                    entry
                        .flocks
                        .on_host_wait_finished(s, f, wait_id, fd, result, &mut svc);
                }
                self.drive_file(s, f, ctx);
            }
            WaitTarget::Draining(drain_id) => {
                remove_entry(&mut self.runtime.wait_locations, &wait_id);
                if let Some(df) = self.draining.get_mut(&drain_id)
                    && let Some(pos) = df
                        .flock_sleepers
                        .iter()
                        .position(|s| s.waiter.wait_id == Some(wait_id))
                {
                    let sleeper = df.flock_sleepers.remove(pos);
                    drop(sleeper.waiter.done_tx);
                    if matches!(result, Ok(Ok(())))
                        && !df.flock_fds.iter().any(|cur| cur.same_description(&fd))
                    {
                        df.flock_fds.push(fd);
                    }
                    df.finished_replies.push(sleeper.waiter.reply);
                    self.advance_drain(drain_id, ctx);
                }
            }
            WaitTarget::Record(..) | WaitTarget::Synthesized(_) => {}
        }
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

mod dispatch;
mod drain;

use std::collections::HashMap;
use std::future::{self, Future};
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{Actor, ActorContext, Control, IoPool, IoPoolError, Reply, try_reserve_map};

use crate::flock::{FlockOp, FlockState};
use crate::record::{RecordOp, RecordState};
use crate::runtime::{ActorRuntime, FileCtx, ReleaseReply, put_entry};
use crate::synthesized::SynthesizedFlocks;
use crate::types::{
    FileKey, FlockRequest, FlockUnlockRequest, HandleId, HostLockBackend, HostLockFd, LockConflict,
    LockError, LockInterrupt, OwnerId, RecordLockRequest, RecordTestRequest, RecordUnlockRequest,
    SessionId, SynthesizedFlockRequest, SynthesizedFlockUnlockRequest,
};

use self::drain::{DrainBarrier, DrainingFile};

pub(crate) enum RecordOpResult {
    Place {
        upgraded_fd: Option<HostLockFd>,
        result: Result<(), Errno>,
    },
    Unlock(Result<(), Errno>),
    ReleaseOwner,
    Test(Result<Option<LockConflict>, Errno>),
    GiveBack,
}

pub(crate) enum FlockOpResult {
    Set(Result<(), Errno>),
    Unlock,
    GiveBack,
}

pub(super) struct FileEntry<I> {
    pub(super) id: u64,
    pub(super) handles: usize,
    pub(super) records: RecordState<I>,
    pub(super) flocks: FlockState<I>,
}

impl<I> FileEntry<I> {
    fn new(id: u64) -> Self {
        Self {
            id,
            handles: 0,
            records: RecordState::default(),
            flocks: FlockState::default(),
        }
    }
}

impl<I: LockInterrupt> FileEntry<I> {
    pub(super) fn waiting_count(&self) -> usize {
        self.records.waiting_count() + self.flocks.waiting_count()
    }
}

pub(crate) enum LockMsg {
    JoinFile(SessionId, FileKey, Reply<Result<(), LockError>>),
    LeaveFile(SessionId, FileKey, Reply<Result<(), LockError>>),
    ReleaseHandle(
        SessionId,
        FileKey,
        HandleId,
        Option<OwnerId>,
        Reply<Result<(), LockError>>,
    ),
    TestRecord(
        RecordTestRequest,
        Reply<Result<Option<LockConflict>, LockError>>,
    ),
    LockRecord(RecordLockRequest, Reply<Result<(), LockError>>),
    UnlockRecord(RecordUnlockRequest, Reply<Result<(), LockError>>),
    ReleaseRecordOwner(SessionId, FileKey, OwnerId, Reply<Result<(), LockError>>),
    LockFlock(FlockRequest, Reply<Result<(), LockError>>),
    UnlockFlock(FlockUnlockRequest, Reply<Result<(), LockError>>),
    LockSynthesizedFlock(SynthesizedFlockRequest, Reply<Result<(), LockError>>),
    UnlockSynthesizedFlock(SynthesizedFlockUnlockRequest, Reply<Result<(), LockError>>),
    ReleaseSynthesizedFlock(u64, SessionId, HandleId, Reply<Result<(), LockError>>),
    DisconnectSession(SessionId, Reply<Result<(), LockError>>),
    WaiterReleased(u64),
    RecordOpFinished(FileCtx, Result<RecordOpResult, IoPoolError>),
    FlockOpFinished(FileCtx, Result<FlockOpResult, IoPoolError>),
    HostRecordWaitFinished(u64, HostLockFd, Result<Result<(), Errno>, IoPoolError>),
    HostFlockWaitFinished(u64, HostLockFd, Result<Result<(), Errno>, IoPoolError>),
    DrainingUnlockFinished(u64),
    BarrierStep(u64, Result<(), LockError>),
}

pub(crate) struct LockActor<B: HostLockBackend> {
    runtime: ActorRuntime<B>,
    files: HashMap<(SessionId, FileKey), FileEntry<B::Interrupt>>,
    file_waiters: usize,
    synthesized: SynthesizedFlocks,
    draining: HashMap<u64, DrainingFile<B::Interrupt>>,
    barriers: HashMap<u64, DrainBarrier>,
    waiting_tx: watch::Sender<usize>,
    next_id: u64,
}

impl<B: HostLockBackend> LockActor<B> {
    #[must_use]
    pub(crate) fn new(
        backend: Arc<B>,
        op_pool: IoPool,
        owns_op_pool: bool,
        waiter_pool: IoPool,
        waiting_tx: watch::Sender<usize>,
    ) -> Self {
        Self {
            runtime: ActorRuntime::new(backend, op_pool, owns_op_pool, waiter_pool),
            files: HashMap::new(),
            file_waiters: 0,
            synthesized: SynthesizedFlocks::default(),
            draining: HashMap::new(),
            barriers: HashMap::new(),
            waiting_tx,
            next_id: 1,
        }
    }

    fn open_barrier(&mut self, remaining: usize, reply: Reply<Result<(), LockError>>) -> u64 {
        let id = self.alloc_id();
        put_entry(
            &mut self.barriers,
            id,
            DrainBarrier {
                remaining,
                error: None,
                reply,
            },
        );
        id
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    pub(super) fn update_file(
        &mut self,
        key: (SessionId, FileKey),
        f: impl FnOnce(&mut FileEntry<B::Interrupt>, &mut ActorRuntime<B>),
    ) {
        if let Some(entry) = self.files.get_mut(&key) {
            let before = entry.waiting_count();
            f(entry, &mut self.runtime);
            let after = entry.waiting_count();
            self.file_waiters = self.file_waiters - before + after;
        }
    }

    pub(super) fn mutate_file<R>(
        &mut self,
        key: (SessionId, FileKey),
        f: impl FnOnce(&mut FileEntry<B::Interrupt>, &mut ActorRuntime<B>) -> R,
    ) -> Option<R> {
        let entry = self.files.get_mut(&key)?;
        let before = entry.waiting_count();
        let out = f(entry, &mut self.runtime);
        let after = entry.waiting_count();
        self.file_waiters = self.file_waiters - before + after;
        Some(out)
    }

    pub(super) fn remove_file(
        &mut self,
        key: &(SessionId, FileKey),
    ) -> Option<FileEntry<B::Interrupt>> {
        let entry = self.files.remove(key)?;
        self.file_waiters -= entry.waiting_count();
        Some(entry)
    }

    fn publish_waiting_count(&self) {
        debug_assert_eq!(
            self.file_waiters,
            self.files
                .values()
                .map(FileEntry::waiting_count)
                .sum::<usize>()
        );
        let total = self.file_waiters + self.synthesized.waiting_count();
        let changed = self.waiting_tx.send_if_modified(|cur| {
            if *cur == total {
                false
            } else {
                *cur = total;
                true
            }
        });
        if changed {
            tracing::trace!(waiting = total, "updated lock waiting count");
        }
    }

    pub(super) fn drive_file(
        &mut self,
        session: SessionId,
        file: FileKey,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        loop {
            let deadlock = self
                .files
                .get(&(session, file))
                .and_then(|e| e.records.peek_blocking_conflict())
                .map(|(owner, kind, range)| self.would_deadlock(session, file, owner, kind, range));
            let Some(checked) = self.mutate_file((session, file), |entry, runtime| {
                let fctx = FileCtx {
                    session,
                    file,
                    entry_id: entry.id,
                };
                let mut svc = runtime.services(ctx);
                let checked = entry.records.drive(fctx, deadlock, &mut svc);
                entry.flocks.drive(fctx, &mut svc);
                checked
            }) else {
                return;
            };
            if !checked {
                break;
            }
        }
    }

    fn handle_lifecycle(&mut self, msg: LockMsg, ctx: &mut ActorContext<LockMsg>) {
        match msg {
            LockMsg::JoinFile(session, file, reply) => {
                if let Some(entry) = self.files.get_mut(&(session, file)) {
                    entry.handles = entry.handles.saturating_add(1);
                    reply.send(Ok(()));
                    return;
                }
                if let Err(oom) = try_reserve_map(&mut self.files, 1) {
                    reply.send(Err(LockError::Oom(oom)));
                    return;
                }
                let id = self.alloc_id();
                let mut entry = FileEntry::new(id);
                entry.handles = 1;
                put_entry(&mut self.files, (session, file), entry);
                reply.send(Ok(()));
            }
            LockMsg::LeaveFile(session, file, reply) => {
                self.leave_entry(session, file, reply, ctx);
            }
            LockMsg::ReleaseHandle(session, file, handle, owner, reply) => {
                self.handle_release_handle(session, file, handle, owner, reply, ctx);
            }
            LockMsg::DisconnectSession(session, reply) => {
                let keys: Vec<(SessionId, FileKey)> = self
                    .files
                    .keys()
                    .copied()
                    .filter(|&(s, _)| s == session)
                    .collect();
                let mut svc = self.runtime.services(ctx);
                self.synthesized.disconnect_session(session, &mut svc);
                if keys.is_empty() {
                    reply.send(Ok(()));
                    return;
                }
                let barrier_id = self.open_barrier(keys.len(), reply);
                for key in keys {
                    if let Some(entry) = self.remove_file(&key) {
                        self.begin_drain_entry(session, entry, barrier_id, ctx);
                    }
                }
            }
            _ => {}
        }
    }

    fn leave_entry(
        &mut self,
        session: SessionId,
        file: FileKey,
        reply: Reply<Result<(), LockError>>,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        let Some(entry) = self
            .files
            .get_mut(&(session, file))
            .filter(|e| e.handles > 0)
        else {
            return reply.send(Err(LockError::Os(Errno::BADF)));
        };
        entry.handles -= 1;
        if entry.handles > 0 {
            return reply.send(Ok(()));
        }
        if let Some(removed) = self.remove_file(&(session, file))
            && (!removed.records.is_idle() || !removed.flocks.is_idle())
        {
            let barrier_id = self.open_barrier(1, reply);
            self.begin_drain_entry(session, removed, barrier_id, ctx);
        } else {
            reply.send(Ok(()));
        }
    }

    fn handle_release_handle(
        &mut self,
        session: SessionId,
        file: FileKey,
        handle: HandleId,
        owner: Option<OwnerId>,
        reply: Reply<Result<(), LockError>>,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        let Some(handles) = self.files.get(&(session, file)).map(|e| e.handles) else {
            return reply.send(Err(LockError::Os(Errno::BADF)));
        };
        if handles <= 1 {
            return self.leave_entry(session, file, reply, ctx);
        }
        let Some((need_flock, need_record)) =
            self.mutate_file((session, file), |entry, runtime| {
                entry.handles -= 1;
                entry
                    .flocks
                    .cancel_handle_waiters(handle, &mut runtime.services(ctx));
                (
                    entry.flocks.needs_release(handle),
                    owner.filter(|&o| entry.records.needs_release(o)),
                )
            })
        else {
            return reply.send(Err(LockError::Os(Errno::BADF)));
        };
        if !need_flock && need_record.is_none() {
            return reply.send(Ok(()));
        }
        let reserve = (|| {
            if let Some(entry) = self.files.get_mut(&(session, file)) {
                if need_flock {
                    entry.flocks.reserve_op()?;
                }
                if need_record.is_some() {
                    entry.records.reserve_op()?;
                }
            }
            if need_flock && need_record.is_some() {
                try_reserve_map(&mut self.barriers, 1)?;
            }
            Ok(())
        })();
        if let Err(oom) = reserve {
            self.update_file((session, file), |entry, runtime| {
                let mut svc = runtime.services(ctx);
                entry.flocks.drop_handle_on_oom(session, handle, &mut svc);
                if let Some(owner) = need_record {
                    entry.records.drop_owner_on_oom(session, owner, &mut svc);
                }
            });
            return reply.send(Err(LockError::Oom(oom)));
        }
        let (flock_reply, record_reply) = match (need_flock, need_record.is_some()) {
            (true, true) => {
                let bid = self.open_barrier(2, reply);
                (
                    Some(ReleaseReply::Barrier(bid)),
                    Some(ReleaseReply::Barrier(bid)),
                )
            }
            (true, false) => (Some(ReleaseReply::Direct(reply)), None),
            _ => (None, Some(ReleaseReply::Direct(reply))),
        };
        self.update_file((session, file), |entry, _| {
            if let Some(reply) = flock_reply {
                entry
                    .flocks
                    .push_op(FlockOp::ReleaseHandle { handle, reply });
            }
            if let (Some(owner), Some(reply)) = (need_record, record_reply) {
                entry
                    .records
                    .push_op(RecordOp::ReleaseOwner { owner, reply });
            }
        });
        self.drive_file(session, file, ctx);
    }
}

impl<B: HostLockBackend> Actor for LockActor<B> {
    type Message = LockMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            LockMsg::JoinFile(..)
            | LockMsg::LeaveFile(..)
            | LockMsg::ReleaseHandle(..)
            | LockMsg::DisconnectSession(..) => {
                self.handle_lifecycle(msg, ctx);
            }
            LockMsg::TestRecord(..)
            | LockMsg::LockRecord(..)
            | LockMsg::UnlockRecord(..)
            | LockMsg::ReleaseRecordOwner(..) => self.handle_record(msg, ctx),
            LockMsg::LockFlock(..)
            | LockMsg::UnlockFlock(..)
            | LockMsg::LockSynthesizedFlock(..)
            | LockMsg::UnlockSynthesizedFlock(..)
            | LockMsg::ReleaseSynthesizedFlock(..) => self.handle_flock(msg, ctx),
            _ => self.handle_internal(msg, ctx),
        }
        self.publish_waiting_count();
        future::ready(Control::Continue)
    }

    async fn on_stop(&mut self, ctx: &mut ActorContext<Self::Message>) {
        self.stop_and_drain(ctx).await;
    }
}

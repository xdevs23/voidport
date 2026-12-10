// SPDX-License-Identifier: AGPL-3.0-only

mod dispatch;
mod drain;

use std::collections::HashMap;
use std::future::{self, Future};
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{Actor, ActorContext, Control, IoPool, IoPoolError, Reply, try_reserve_map};

use crate::flock::FlockState;
use crate::record::RecordState;
use crate::runtime::{ActorRuntime, FileCtx, put_entry};
use crate::synthesized::SynthesizedFlocks;
use crate::types::{
    FileKey, FlockRequest, FlockUnlockRequest, HandleId, HostLockBackend, HostLockFd, LockConflict,
    LockError, OwnerId, RecordLockRequest, RecordTestRequest, RecordUnlockRequest, SessionId,
    SynthesizedFlockRequest, SynthesizedFlockUnlockRequest,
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

pub(crate) enum LockMsg {
    JoinFile(SessionId, FileKey, Reply<Result<(), LockError>>),
    LeaveFile(SessionId, FileKey, Reply<Result<(), LockError>>),
    TestRecord(
        RecordTestRequest,
        Reply<Result<Option<LockConflict>, LockError>>,
    ),
    LockRecord(RecordLockRequest, Reply<Result<(), LockError>>),
    UnlockRecord(RecordUnlockRequest, Reply<Result<(), LockError>>),
    ReleaseRecordOwner(SessionId, FileKey, OwnerId, Reply<Result<(), LockError>>),
    LockFlock(FlockRequest, Reply<Result<(), LockError>>),
    UnlockFlock(FlockUnlockRequest, Reply<Result<(), LockError>>),
    ReleaseFlockHandle(SessionId, FileKey, HandleId, Reply<Result<(), LockError>>),
    LockSynthesizedFlock(SynthesizedFlockRequest, Reply<Result<(), LockError>>),
    UnlockSynthesizedFlock(SynthesizedFlockUnlockRequest, Reply<Result<(), LockError>>),
    ReleaseSynthesizedFlock(u64, SessionId, HandleId, Reply<Result<(), LockError>>),
    DisconnectSession(SessionId, Reply<Result<(), LockError>>),
    WaiterReleased {
        wait_id: u64,
    },
    RecordOpFinished {
        session: SessionId,
        file: FileKey,
        entry_id: u64,
        result: Result<RecordOpResult, IoPoolError>,
    },
    FlockOpFinished {
        session: SessionId,
        file: FileKey,
        entry_id: u64,
        result: Result<FlockOpResult, IoPoolError>,
    },
    HostRecordWaitFinished {
        wait_id: u64,
        fd: HostLockFd,
        result: Result<Result<(), Errno>, IoPoolError>,
    },
    HostFlockWaitFinished {
        wait_id: u64,
        fd: HostLockFd,
        result: Result<Result<(), Errno>, IoPoolError>,
    },
    DrainingUnlockFinished {
        drain_id: u64,
    },
}

pub(crate) struct LockActor<B: HostLockBackend> {
    runtime: ActorRuntime<B>,
    files: HashMap<(SessionId, FileKey), FileEntry<B::Interrupt>>,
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
            synthesized: SynthesizedFlocks::default(),
            draining: HashMap::new(),
            barriers: HashMap::new(),
            waiting_tx,
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    fn publish_waiting_count(&self) {
        let file_waiters: usize = self
            .files
            .values()
            .map(|e| e.records.waiting_count() + e.flocks.waiting_count())
            .sum();
        let total = file_waiters + self.synthesized.waiting_count();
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
            let Some(entry) = self.files.get_mut(&(session, file)) else {
                return;
            };
            let fctx = FileCtx {
                session,
                file,
                entry_id: entry.id,
            };
            let mut svc = self.runtime.services(ctx);
            let checked = entry.records.drive(fctx, deadlock, &mut svc);
            entry.flocks.drive(fctx, &mut svc);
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
                let Some(entry) = self.files.get_mut(&(session, file)) else {
                    reply.send(Err(LockError::Os(Errno::BADF)));
                    return;
                };
                if entry.handles == 0 {
                    reply.send(Err(LockError::Os(Errno::BADF)));
                    return;
                }
                entry.handles -= 1;
                if entry.handles > 0 {
                    reply.send(Ok(()));
                    return;
                }
                let Some(removed) = self.files.remove(&(session, file)) else {
                    reply.send(Err(LockError::Os(Errno::BADF)));
                    return;
                };
                let barrier_id = self.alloc_id();
                put_entry(
                    &mut self.barriers,
                    barrier_id,
                    DrainBarrier {
                        remaining: 1,
                        reply,
                    },
                );
                self.begin_drain_entry(removed, barrier_id, ctx);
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
                let barrier_id = self.alloc_id();
                put_entry(
                    &mut self.barriers,
                    barrier_id,
                    DrainBarrier {
                        remaining: keys.len(),
                        reply,
                    },
                );
                for key in keys {
                    if let Some(entry) = self.files.remove(&key) {
                        self.begin_drain_entry(entry, barrier_id, ctx);
                    }
                }
            }
            _ => {}
        }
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
            LockMsg::JoinFile(..) | LockMsg::LeaveFile(..) | LockMsg::DisconnectSession(..) => {
                self.handle_lifecycle(msg, ctx);
            }
            LockMsg::TestRecord(..)
            | LockMsg::LockRecord(..)
            | LockMsg::UnlockRecord(..)
            | LockMsg::ReleaseRecordOwner(..) => self.handle_record(msg, ctx),
            LockMsg::LockFlock(..)
            | LockMsg::UnlockFlock(..)
            | LockMsg::ReleaseFlockHandle(..)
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

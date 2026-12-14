// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{OwnedFd, RawFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::process::Pid;
use tokio::sync::{mpsc, oneshot};
use voidport_actor::{ActorContext, ActorError, IoPoolError, Reply, WeakActorHandle};
use voidport_host::{Closed, HostIdentity, LeaseError, LeaseKind, Transfer, WatchId};
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::actor::ReleaseNotify;
use crate::actor_lease_watch::WaitingRetry;
use crate::delegation::OwnChangeWait;
use crate::lease::BreakTarget;
use crate::recalls::WindowGrant;
use crate::shard::WatchCmd;
use crate::types::{
    AttrGrantPolicy, ChannelId, CoherenceError, CoherenceStats, Coverage, CutGuard, DaxMapRequest,
    DelegationGrant, Delivery, DirectMode, Holding, IdleLeaseKind, IoGuard, LeaseSnapshot,
    OpenFileRequest, OpenedFile, OwnChangeGuard, PeerCoherence, ServerWriteGuard, SessionId,
};

pub(crate) type Key = (SessionId, HostIdentity);
pub(crate) type SlotKey = (ChannelId, u64);
pub(crate) type Ctx = ActorContext<CoherenceMsg>;

#[derive(Clone)]
pub(crate) struct BridgeReadyInfo {
    pub(crate) signal_tid: Pid,
    pub(crate) watch_tx: mpsc::UnboundedSender<WatchCmd>,
    pub(crate) mounts_watched: bool,
    pub(crate) host_supports_deleg: bool,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct EvictCounts {
    pub(crate) closed: usize,
    pub(crate) recalled: usize,
}

pub(crate) enum DelegationReply {
    Holding(Reply<Option<Holding>>),
    HoldingWithNoAtime(Reply<Option<(Holding, bool)>>),
    Record {
        grant: DelegationGrant,
        require_no_atime: bool,
        reply: Reply<bool>,
    },
    Lookup {
        parent: Option<(HostIdentity, Holding)>,
        child_is_directory: bool,
        child_attributes: AttrGrantPolicy,
        reply: Reply<Grants>,
    },
    LookupChild(Reply<Option<(Holding, bool)>>),
}

impl DelegationReply {
    pub(crate) fn send_none(self) {
        match self {
            Self::Holding(reply) => reply.send(None),
            Self::HoldingWithNoAtime(reply) | Self::LookupChild(reply) => reply.send(None),
            Self::Record { reply, .. } => reply.send(false),
            Self::Lookup { reply, .. } => reply.send(Grants::NONE),
        }
    }

    pub(crate) const fn is_lookup(&self) -> bool {
        matches!(self, Self::Lookup { .. } | Self::LookupChild(_))
    }
}

pub(crate) enum GuardSlot<T> {
    Ready(T),
    Pending(oneshot::Receiver<Result<T, CoherenceError>>),
}

impl<T> GuardSlot<T> {
    pub(crate) async fn resolve(self) -> Result<T, CoherenceError> {
        match self {
            Self::Ready(guard) => Ok(guard),
            Self::Pending(rx) => rx
                .await
                .map_err(|_| CoherenceError::Actor(ActorError::Stopped))?,
        }
    }
}

pub(crate) fn deliver_slot<T>(
    tx: oneshot::Sender<Result<T, CoherenceError>>,
    val: Result<T, CoherenceError>,
) {
    if tx.send(val).is_err() {
        tracing::trace!("coherence guard waiter dropped before delivery");
    }
}

pub(crate) struct DelegOpenDone {
    pub(crate) fd: OwnedFd,
    pub(crate) no_atime: bool,
}

pub(crate) type DirWriteSlots = (
    GuardSlot<OwnChangeGuard>,
    GuardSlot<ServerWriteGuard>,
    Option<GuardSlot<OwnChangeGuard>>,
);

pub(crate) struct AcquireDelegationReq {
    pub(crate) key: Key,
    pub(crate) node_id: u64,
    pub(crate) coverage: Coverage,
    pub(crate) pinned: Arc<OwnedFd>,
    pub(crate) parent_id: Option<HostIdentity>,
    pub(crate) reply: DelegationReply,
}

pub(crate) struct OpenFdDone {
    pub(crate) key: Key,
    pub(crate) op: u64,
    pub(crate) req: OpenFileRequest,
    pub(crate) reply: Reply<Result<OpenedFile, CoherenceError>>,
    pub(crate) result: Result<Result<(OwnedFd, OFlags, Transfer), Errno>, IoPoolError>,
}

pub(crate) struct AcceptDirectDone {
    pub(crate) key: Key,
    pub(crate) op: u64,
    pub(crate) fd_gen: u64,
    pub(crate) set_fd_direct: bool,
    pub(crate) req: OpenFileRequest,
    pub(crate) reply: Reply<Result<OpenedFile, CoherenceError>>,
    pub(crate) result: Result<Result<Transfer, Errno>, IoPoolError>,
}

pub(crate) struct OrphanUnmapGuard {
    slot: SlotKey,
    len: u64,
    tx: Option<mpsc::UnboundedSender<(SlotKey, u64)>>,
}

impl OrphanUnmapGuard {
    pub(crate) const fn new(
        slot: SlotKey,
        len: u64,
        tx: mpsc::UnboundedSender<(SlotKey, u64)>,
    ) -> Self {
        Self {
            slot,
            len,
            tx: Some(tx),
        }
    }

    pub(crate) fn disarm(mut self) {
        self.tx = None;
    }
}

impl Drop for OrphanUnmapGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take()
            && tx.send((self.slot, self.len)).is_err()
        {
            tracing::trace!("orphan DAX unmap channel closed");
        }
    }
}

pub(crate) struct DaxMapDone {
    pub(crate) slot: SlotKey,
    pub(crate) len: u64,
    pub(crate) range_id: u64,
    pub(crate) op_id: u64,
    pub(crate) key: Key,
    pub(crate) handle_cached: bool,
    pub(crate) writable: bool,
    pub(crate) result: Result<(), CoherenceError>,
    pub(crate) coord_reserved: bool,
    pub(crate) reply: Reply<Result<(), CoherenceError>>,
    pub(crate) orphan_guard: Option<OrphanUnmapGuard>,
}

pub(crate) enum CoherenceMsg {
    PrepareSession {
        session: SessionId,
        reject_stopping: bool,
        reply: Reply<Result<(), CoherenceError>>,
    },
    Subscribe {
        session: SessionId,
        lapse_epoch: Option<u64>,
        reply: Reply<Result<(), CoherenceError>>,
    },
    Unsubscribe(SessionId, Reply<()>),
    SessionDisconnected(SessionId, Reply<()>),
    SessionDisconnectedFire(SessionId),
    ChannelDisconnected(ChannelId, Reply<()>),
    GrantWindow(
        SessionId,
        Option<Window>,
        Reply<Result<(Option<Window>, WindowGrant), CoherenceError>>,
    ),
    RestoreWindowGrant(SessionId, WindowGrant, Reply<()>),
    RelinquishSession(SessionId, Reply<Result<(), CoherenceError>>),
    AcknowledgeRecall(SessionId, u64, Reply<()>),
    SyncSessionLapsed {
        session: SessionId,
        epoch: u64,
        lapsed: bool,
        reply: Option<Reply<()>>,
    },
    OpenFile(OpenFileRequest, Reply<Result<OpenedFile, CoherenceError>>),
    MarkOpenUsed(Key, u64),
    AcquireIo(
        Key,
        bool,
        bool,
        DirectMode,
        Reply<Result<IoGuard, CoherenceError>>,
    ),
    TryAcquireIo(
        Key,
        bool,
        bool,
        DirectMode,
        Reply<Result<Option<IoGuard>, CoherenceError>>,
    ),
    AcquireLockFd(Key, Reply<Result<IoGuard, CoherenceError>>),
    ReleaseIo(Key, u64),
    CloseHandle(Key, bool, Reply<()>),
    RetireImmutableLease(Key, Reply<()>),
    RetireDelegation(Key, Reply<()>),
    RecallNode(SessionId, u64, Grants, Reply<()>),
    BeginServerWrite(
        HostIdentity,
        Reply<Result<GuardSlot<ServerWriteGuard>, CoherenceError>>,
    ),
    AcquireDelegation(AcquireDelegationReq),
    BeginParentAcquire {
        parent: HostIdentity,
        lookup_check: Option<(SessionId, Holding)>,
        reply: Reply<Option<(u64, bool)>>,
    },
    EndParentAcquire {
        parent: HostIdentity,
        expected_gen: u64,
        lookup_record: Option<(SessionId, Holding, DelegationGrant)>,
        reply: Reply<(bool, bool)>,
    },
    AbortParentAcquire(HostIdentity),
    RollbackUngrantedDelegation(Key, Holding),
    RecordDelegationGrant(Key, Holding, DelegationGrant, Reply<bool>),
    StartOwnChange(
        Key,
        OwnChangeWait,
        Reply<Result<GuardSlot<OwnChangeGuard>, CoherenceError>>,
    ),
    BeginOwnDirWrite(
        SessionId,
        HostIdentity,
        Option<(HostIdentity, bool)>,
        Reply<Result<DirWriteSlots, CoherenceError>>,
    ),
    MapWindow(DaxMapRequest, Reply<Result<(), CoherenceError>>),
    UnmapWindow(SessionId, SlotKey, u64, Reply<Result<(), CoherenceError>>),
    BeginCut(HostIdentity, u64, Reply<Result<CutGuard, CoherenceError>>),
    IdleCountInTier(IdleLeaseKind, Reply<usize>),
    EvictIdleLeases(usize, IdleLeaseKind, Reply<EvictCounts>),
    RecallAllForStop(Reply<()>),
    DeliveryOf(SessionId, Reply<Delivery>),
    LeaseSnapshot(Key, Reply<LeaseSnapshot>),
    Stats(Reply<CoherenceStats>),
    SetPeerCoherence(Arc<dyn PeerCoherence>),
    GiveWayExternal(HostIdentity, LeaseKind),

    BridgeReady(BridgeReadyInfo),
    BreaksLost,
    EndOwnChange {
        key: Key,
        self_invalidated: bool,
        rollback_recall: Option<(u64, Grants)>,
    },
    EndServerWrite(HostIdentity),
    EndCut(HostIdentity),
    GiveWayClosed(Key),
    DeferredFdClosed(HostIdentity),
    HostBreak(RawFd),
    HostBreakUnknown,
    InotifyEvents(Closed),
    WatchLost(WatchId),
    InotifyLost,
    CloseRetryDue(Key, u64),
    WatchInstalled {
        key: Key,
        kind: LeaseKind,
        retry: WaitingRetry,
        result: Result<WatchId, Errno>,
    },
    MountsChanged,
    MountsWatchLost,
    RecallExpired(SessionId, u64),
    LingerExpired(u64),
    OpenFdFinished(OpenFdDone),
    AcceptDirectFinished(AcceptDirectDone),
    DirectFlipFinished(Key, u64, u64, bool, Result<Result<(), Errno>, IoPoolError>),
    ReopenIoFinished(
        Key,
        u64,
        OFlags,
        Result<Result<OwnedFd, Errno>, IoPoolError>,
    ),
    LeaseTakeFinished(
        Key,
        u64,
        LeaseKind,
        Result<Result<bool, LeaseError>, IoPoolError>,
    ),
    ProbeFinished(Key, u64, Result<(OwnedFd, OFlags), Errno>),
    BreakChecked(BreakTarget, RawFd, bool),
    BreakChecksBatch(Vec<(BreakTarget, RawFd, bool)>),
    DelegationAcquireFinished(
        Key,
        u64,
        Result<Result<DelegOpenDone, LeaseError>, IoPoolError>,
    ),
    HostReleaseDone(Option<ReleaseNotify>, bool, Option<u64>),
    HostReleasesBatchDone(Vec<(Option<ReleaseNotify>, bool, Option<u64>)>),
    EvictFlushed(u64),
    DaxMapFinished(DaxMapDone),
    DaxUnmapFinished(SlotKey, u64, u64, Key, Result<(), Errno>),
    OrphanUnmapDone(Key),
    StopFlushed,
}

pub(crate) fn send_to(weak: &WeakActorHandle<CoherenceMsg>, msg: CoherenceMsg) {
    if weak.upgrade().is_none_or(|h| h.send(msg).is_err()) {
        tracing::trace!("coherence actor inbox closed before internal delivery");
    }
}

pub(crate) fn pool_result<T>(
    res: Result<Result<T, Errno>, IoPoolError>,
) -> Result<T, CoherenceError> {
    match res {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(e)) => Err(CoherenceError::Errno(e)),
        Err(e) => Err(CoherenceError::IoPool(e)),
    }
}

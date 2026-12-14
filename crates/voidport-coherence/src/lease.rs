// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::os::fd::{BorrowedFd, OwnedFd, RawFd};
use std::sync::{Arc, Weak};

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::{mpsc, oneshot};
use voidport_actor::{OomError, Reply, try_reserve_map, try_reserve_vec};
use voidport_host::{HostIdentity, LeaseKind, Transfer, WatchId, open_without_waiting, reopen};
use voidport_session::backoff::Pauses;

use crate::msg::Key;
use crate::shard::FdReg;
use crate::store::{
    DeferredFd, IdentityStore, SessionSet, SharedFd, del_map, put_map, shrink_map_if_sparse,
    shrink_set_if_sparse,
};
use crate::types::{
    Access, CoherenceError, Coverage, DirectMode, IdleLeaseKind, IoGuard, LeaseSnapshot, Need,
    OpenFileRequest, OpenedFile, Pages, Unleased,
};

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub(crate) enum BreakTarget {
    Lease(Key),
    Delegation(Key),
}

pub(crate) type ParkedOpen = (OpenFileRequest, Reply<Result<OpenedFile, CoherenceError>>);
pub(crate) type PendingOpenReply = (Transfer, Reply<Result<OpenedFile, CoherenceError>>);

pub(crate) struct ParkedIo {
    pub(crate) cached: bool,
    pub(crate) for_page_fill: bool,
    pub(crate) for_lock: bool,
    pub(crate) direct: DirectMode,
    pub(crate) reply: Reply<Result<IoGuard, CoherenceError>>,
}

pub(crate) struct HeldLease {
    pub(crate) fd: Option<SharedFd>,
    pub(crate) registered_fd: Option<RawFd>,
    pub(crate) access: OFlags,
    pub(crate) kind: LeaseKind,
}

pub(crate) struct LeaseReleaseParams {
    pub(crate) key: Key,
    pub(crate) kind: LeaseKind,
    pub(crate) fd: SharedFd,
    pub(crate) keep_fd: bool,
    pub(crate) evict_id: Option<u64>,
}

impl LeaseReleaseParams {
    pub(crate) fn drop_now(key: Key, kind: LeaseKind, fd: SharedFd) -> Self {
        Self {
            key,
            kind,
            fd,
            keep_fd: false,
            evict_id: None,
        }
    }
}

pub(crate) enum OpeningPrev {
    Closed,
    Open {
        fd: Option<SharedFd>,
        access: OFlags,
    },
    Waiting {
        fd: Option<SharedFd>,
        access: OFlags,
        failed: Option<Errno>,
        host_blocked: bool,
    },
}

impl OpeningPrev {
    pub(crate) const fn access(&self) -> Option<OFlags> {
        match self {
            Self::Closed => None,
            Self::Open { access, .. } | Self::Waiting { access, .. } => Some(*access),
        }
    }

    pub(crate) fn fd(&self) -> Option<&SharedFd> {
        match self {
            Self::Closed => None,
            Self::Open { fd, .. } | Self::Waiting { fd, .. } => fd.as_ref(),
        }
    }

    pub(crate) fn into_fd(self) -> Option<SharedFd> {
        match self {
            Self::Closed => None,
            Self::Open { fd, .. } | Self::Waiting { fd, .. } => fd,
        }
    }
}

#[derive(Default)]
pub(crate) enum LeaseState {
    #[default]
    Closed,
    Opening {
        op: u64,
        prev: OpeningPrev,
    },
    Open {
        fd: Option<SharedFd>,
        access: OFlags,
    },
    Acquiring {
        op: u64,
        fd: SharedFd,
        registered_fd: Option<RawFd>,
        access: OFlags,
        kind: LeaseKind,
        broken: bool,
        needs_break_check: bool,
        pending_open: Option<PendingOpenReply>,
    },
    Held {
        lease: HeldLease,
        covered: bool,
        idle_deleg_seen: bool,
    },
    Recalling {
        lease: HeldLease,
        recall_id: u64,
        for_delegation: bool,
    },
    Waiting {
        fd: Option<SharedFd>,
        access: OFlags,
        failed: Option<Errno>,
        host_blocked: bool,
    },
}

use LeaseState as Ls;

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(crate) enum FdDirect {
    #[default]
    Buffered,
    Direct,
}

impl FdDirect {
    pub(crate) const fn is_direct(self) -> bool {
        matches!(self, Self::Direct)
    }

    pub(crate) const fn of(direct: bool) -> Self {
        if direct { Self::Direct } else { Self::Buffered }
    }
}

pub(crate) struct PendingCloseRetry {
    pub(crate) op: u64,
    pub(crate) cancel: oneshot::Sender<()>,
}

impl PendingCloseRetry {
    pub(crate) fn cancel(self) {
        drop(self.cancel);
    }
}

pub(crate) struct CloseRetry {
    pub(crate) pauses: Pauses,
    pub(crate) pending: Option<PendingCloseRetry>,
}

impl CloseRetry {
    pub(crate) fn cancel_pending(&mut self) {
        if let Some(pending) = self.pending.take() {
            pending.cancel();
        }
    }
}

#[derive(Default)]
pub(crate) struct FileEntry {
    pub(crate) node_id: u64,
    pub(crate) coverage: Coverage,
    pub(crate) pin: Option<Arc<OwnedFd>>,
    pub(crate) buffered_transfer: Option<Transfer>,
    pub(crate) direct_transfer: Option<Transfer>,
    pub(crate) fd_direct: FdDirect,
    pub(crate) fd_gen: u64,
    pub(crate) active_io: usize,
    pub(crate) direct_flip_op: Option<u64>,
    pub(crate) handles: usize,
    pub(crate) cached: usize,
    pub(crate) widening: usize,
    pub(crate) closing_for_give_way: bool,
    pub(crate) epoch: u64,
    pub(crate) pages_given: bool,
    pub(crate) unleased: Option<Unleased>,
    pub(crate) state: LeaseState,
    pub(crate) retained_fd: Option<(OFlags, Weak<DeferredFd>)>,
    pub(crate) probed_fd: Option<(OwnedFd, OFlags)>,
    pub(crate) probe_op: Option<u64>,
    pub(crate) reopen_op: Option<u64>,
    pub(crate) give_ups_in_flight: usize,
    pub(crate) retry_waiting: bool,
    pub(crate) close_retry: Option<CloseRetry>,
    pub(crate) pending_opens: Vec<ParkedOpen>,
    pub(crate) parked_io: Vec<ParkedIo>,
}

impl FileEntry {
    pub(crate) fn current_access(&self) -> Option<OFlags> {
        match &self.state {
            Ls::Closed => None,
            Ls::Opening { prev, .. } => prev.access(),
            Ls::Open { access: a, .. }
            | Ls::Acquiring { access: a, .. }
            | Ls::Waiting { access: a, .. } => Some(*a),
            Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => Some(lease.access),
        }
    }

    pub(crate) fn complete_open(&mut self, transfer: Transfer, access: OFlags) -> OpenedFile {
        self.handles += 1;
        let pages = match &mut self.state {
            Ls::Held {
                idle_deleg_seen, ..
            } => {
                *idle_deleg_seen = false;
                self.cached += 1;
                if self.coverage == Coverage::Immutable || self.pages_given {
                    Pages::Kept
                } else {
                    Pages::Taken
                }
            }
            _ => Pages::Uncached,
        };
        OpenedFile {
            pages,
            epoch: self.epoch,
            access,
            transfer,
        }
    }

    pub(crate) fn snapshot(&self) -> LeaseSnapshot {
        match &self.state {
            Ls::Closed | Ls::Opening { .. } => LeaseSnapshot::Closed,
            Ls::Open { .. } => LeaseSnapshot::Open,
            Ls::Acquiring { .. } => LeaseSnapshot::Acquiring,
            Ls::Held { lease, covered, .. } => LeaseSnapshot::Held {
                kind: lease.kind,
                covered: *covered,
            },
            Ls::Recalling { lease, .. } => LeaseSnapshot::Recalling { kind: lease.kind },
            Ls::Waiting { .. } => LeaseSnapshot::Waiting,
        }
    }

    pub(crate) fn current_fd(&self) -> Option<&SharedFd> {
        match &self.state {
            Ls::Closed => None,
            Ls::Opening { prev, .. } => prev.fd(),
            Ls::Open { fd, .. } | Ls::Waiting { fd, .. } => fd.as_ref(),
            Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => lease.fd.as_ref(),
            Ls::Acquiring { fd, .. } => Some(fd),
        }
    }

    pub(crate) fn idle_kind(&self) -> Option<IdleLeaseKind> {
        if self.handles > 0 || self.coverage == Coverage::Immutable {
            return None;
        }
        match &self.state {
            Ls::Held { lease, .. } if lease.fd.is_some() => Some(IdleLeaseKind::Pages),
            Ls::Open { fd: Some(_), .. } | Ls::Waiting { fd: Some(_), .. } => {
                Some(IdleLeaseKind::Ungranted)
            }
            _ => None,
        }
    }

    pub(crate) fn blocks_sibling(&self, need: Need, kind: LeaseKind) -> bool {
        let open_hit = |m| need == Need::Lease && (kind == LeaseKind::Write || Access::of(m).write);
        match &self.state {
            Ls::Closed => false,
            Ls::Opening { .. } => true,
            Ls::Open { fd, access } | Ls::Waiting { fd, access, .. } => {
                fd.is_some() && open_hit(*access)
            }
            Ls::Acquiring {
                access, kind: held, ..
            } => open_hit(*access) || held.excludes(kind),
            Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => {
                if self.coverage == Coverage::Immutable {
                    kind == LeaseKind::Write
                } else {
                    (lease.fd.is_some() && open_hit(lease.access)) || lease.kind.excludes(kind)
                }
            }
        }
    }

    pub(crate) fn has_page_fill_waiters(&self) -> bool {
        self.parked_io.iter().any(|io| io.for_page_fill)
    }

    pub(crate) fn record_transfer(&mut self, transfer: Transfer) {
        if transfer.is_direct() {
            self.direct_transfer = Some(transfer);
            if self.buffered_transfer.is_none() {
                self.buffered_transfer = Some(transfer.buffered());
            }
        } else {
            self.buffered_transfer = Some(transfer);
        }
    }

    pub(crate) fn buffered_transfer(&self) -> Option<Transfer> {
        self.buffered_transfer
            .or_else(|| self.direct_transfer.map(Transfer::buffered))
    }

    pub(crate) fn has_opposing_waiter(&self, current_direct: bool) -> bool {
        let want_other = !current_direct;
        self.parked_io
            .iter()
            .any(|io| io.direct.flag() == Some(want_other))
            || (!current_direct
                && self
                    .pending_opens
                    .iter()
                    .any(|(req, _)| req.flags.contains(OFlags::DIRECT)))
    }

    pub(crate) fn arm_close_retry(&mut self) {
        if let Some(retry) = &mut self.close_retry {
            retry.cancel_pending();
            retry.pauses.restart();
        } else {
            self.close_retry = Some(CloseRetry {
                pauses: Pauses::from_entropy(),
                pending: None,
            });
        }
    }

    pub(crate) fn cancel_close_retry(&mut self) {
        if let Some(mut retry) = self.close_retry.take() {
            retry.cancel_pending();
        }
    }

    pub(crate) fn can_prune(&self) -> bool {
        self.handles == 0
            && self.cached == 0
            && self.widening == 0
            && self.active_io == 0
            && self.direct_flip_op.is_none()
            && !self.closing_for_give_way
            && self.pending_opens.is_empty()
            && self.parked_io.is_empty()
            && self.probe_op.is_none()
            && self.reopen_op.is_none()
            && self.give_ups_in_flight == 0
            && self.unleased.is_none()
            && self.close_retry.is_none()
            && matches!(self.state, Ls::Closed)
    }

    pub(crate) fn fail_parked(&mut self, err: CoherenceError) {
        for (_, reply) in self.pending_opens.drain(..) {
            reply.send(Err(err));
        }
        for io in self.parked_io.drain(..) {
            io.reply.send(Err(err));
        }
        if let Ls::Acquiring { pending_open, .. } = &mut self.state
            && let Some((_, reply)) = pending_open.take()
        {
            reply.send(Err(err));
        }
    }

    pub(crate) fn fail_cached_parked_io(&mut self, err: CoherenceError) {
        let mut kept = Vec::new();
        for io in std::mem::take(&mut self.parked_io) {
            if io.cached || io.for_page_fill {
                io.reply.send(Err(err));
            } else {
                kept.push(io);
            }
        }
        self.parked_io = kept;
    }
}

fn open_with(
    pinned: BorrowedFd<'_>,
    access: Access,
    open: fn(BorrowedFd<'_>, OFlags) -> Result<OwnedFd, Errno>,
) -> Result<(OwnedFd, OFlags), Errno> {
    if !access.write {
        return Ok((open(pinned, OFlags::RDONLY)?, OFlags::RDONLY));
    }
    match open(pinned, OFlags::RDWR) {
        Ok(fd) => Ok((fd, OFlags::RDWR)),
        Err(Errno::ACCESS) if !access.read => Ok((open(pinned, OFlags::WRONLY)?, OFlags::WRONLY)),
        Err(err) => Err(err),
    }
}

pub(crate) fn open_nonblocking(
    pinned: BorrowedFd<'_>,
    access: Access,
) -> Result<(OwnedFd, OFlags), Errno> {
    open_with(pinned, access, open_without_waiting)
}

pub(crate) fn open_blocking(
    pinned: BorrowedFd<'_>,
    access: Access,
) -> Result<(OwnedFd, OFlags), Errno> {
    open_with(pinned, access, reopen)
}

pub(crate) struct LeaseStore {
    shard_id: usize,
    fd_reg_tx: mpsc::UnboundedSender<FdReg>,
    pub(crate) inner: IdentityStore<FileEntry>,
    pub(crate) by_fd: HashMap<RawFd, BreakTarget>,
    pub(crate) by_watch: HashMap<WatchId, HostIdentity>,
    pub(crate) watch_of: HashMap<HostIdentity, (WatchId, LeaseKind)>,
    pub(crate) watch_installing: HashSet<HostIdentity>,
    pub(crate) watch_waiters: HashMap<HostIdentity, SessionSet>,
    pub(crate) pending_watch_give_ups: HashMap<HostIdentity, Vec<LeaseReleaseParams>>,
    pub(crate) pending_write_give_ups: HashMap<Key, Vec<SharedFd>>,
}

impl LeaseStore {
    pub(crate) fn new(shard_id: usize, fd_reg_tx: mpsc::UnboundedSender<FdReg>) -> Self {
        Self {
            shard_id,
            fd_reg_tx,
            inner: IdentityStore::default(),
            by_fd: HashMap::new(),
            by_watch: HashMap::new(),
            watch_of: HashMap::new(),
            watch_installing: HashSet::new(),
            watch_waiters: HashMap::new(),
            pending_watch_give_ups: HashMap::new(),
            pending_write_give_ups: HashMap::new(),
        }
    }
    pub(crate) fn get_or_insert(
        &mut self,
        k: Key,
        node_id: u64,
        coverage: Coverage,
    ) -> Result<&mut FileEntry, OomError> {
        let entry = self.inner.get_or_insert_with(k, || FileEntry {
            node_id,
            coverage,
            ..FileEntry::default()
        })?;
        if node_id != 0 {
            entry.node_id = node_id;
        }
        if entry.handles == 0 && matches!(entry.state, Ls::Closed) {
            entry.coverage = coverage;
        }
        Ok(entry)
    }

    pub(crate) fn register_fd(&mut self, fd: RawFd, target: BreakTarget) -> Result<(), OomError> {
        try_reserve_map(&mut self.by_fd, 1)?;
        put_map(&mut self.by_fd, fd, target);
        if self
            .fd_reg_tx
            .send(FdReg::Register(fd, self.shard_id))
            .is_err()
        {
            tracing::trace!("coherence break bridge fd channel closed before register");
        }
        Ok(())
    }

    pub(crate) fn unregister_fd(&mut self, fd: Option<RawFd>) {
        if let Some(raw) = fd {
            del_map(&mut self.by_fd, &raw);
            if self
                .fd_reg_tx
                .send(FdReg::Unregister(raw, self.shard_id))
                .is_err()
            {
                tracing::trace!("coherence break bridge fd channel closed before unregister");
            }
        }
    }

    pub(crate) fn active_lease_count(&self) -> usize {
        self.inner
            .entries
            .values()
            .filter(|e| matches!(e.state, Ls::Held { .. } | Ls::Recalling { .. }))
            .count()
    }

    pub(crate) fn acquiring_count(&self) -> usize {
        self.inner
            .entries
            .values()
            .filter(|e| {
                matches!(e.state, Ls::Opening { .. } | Ls::Acquiring { .. })
                    || e.probe_op.is_some()
                    || e.reopen_op.is_some()
                    || e.direct_flip_op.is_some()
            })
            .count()
    }

    pub(crate) fn push_watch_give_up(
        &mut self,
        id: HostIdentity,
        params: LeaseReleaseParams,
    ) -> Result<(), LeaseReleaseParams> {
        if !self.pending_watch_give_ups.contains_key(&id)
            && try_reserve_map(&mut self.pending_watch_give_ups, 1).is_err()
        {
            return Err(params);
        }
        let slot = self.pending_watch_give_ups.entry(id).or_default();
        if try_reserve_vec(slot, 1).is_err() {
            if slot.is_empty() {
                del_map(&mut self.pending_watch_give_ups, &id);
            }
            return Err(params);
        }
        slot.push(params);
        Ok(())
    }

    pub(crate) fn pop_watch_give_up_on(&mut self, id: HostIdentity) -> Option<LeaseReleaseParams> {
        let list = self.pending_watch_give_ups.get_mut(&id)?;
        let params = list.pop()?;
        if list.is_empty() {
            del_map(&mut self.pending_watch_give_ups, &id);
        }
        Some(params)
    }

    pub(crate) fn pop_watch_give_up_for_key(&mut self, k: Key) -> Option<LeaseReleaseParams> {
        let list = self.pending_watch_give_ups.get_mut(&k.1)?;
        let pos = list.iter().position(|p| p.key == k)?;
        let params = list.swap_remove(pos);
        if list.is_empty() {
            del_map(&mut self.pending_watch_give_ups, &k.1);
        }
        Some(params)
    }

    pub(crate) fn prune(&mut self, k: Key) {
        if !self.pending_write_give_ups.contains_key(&k) {
            self.inner.prune_if(k, FileEntry::can_prune);
        }
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        self.inner.shrink_if_sparse();
        shrink_map_if_sparse(&mut self.by_fd);
        shrink_map_if_sparse(&mut self.by_watch);
        shrink_map_if_sparse(&mut self.watch_of);
        shrink_set_if_sparse(&mut self.watch_installing);
        shrink_map_if_sparse(&mut self.watch_waiters);
        shrink_map_if_sparse(&mut self.pending_watch_give_ups);
        shrink_map_if_sparse(&mut self.pending_write_give_ups);
    }
}

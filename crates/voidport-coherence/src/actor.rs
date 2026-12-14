// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, VecDeque};
use std::future::{Future, ready};
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::process::Pid;
use tokio::sync::{Notify, mpsc, oneshot};
use voidport_actor::{
    Actor, ActorHandle, Control, IoPool, IoPoolError, PressureLevel, Reply, try_push_vec,
    try_reserve_deque,
};
use voidport_host::LeaseKind;

use crate::dax::DaxState;
use crate::delegation::{DelegationEntry, DelegationStore};
use crate::idle::{IdleIndex, IdleKey};
use crate::lease::{FileEntry, LeaseState, LeaseStore};
use crate::msg::{BridgeReadyInfo, CoherenceMsg as M, Ctx, EvictCounts, Key, send_to};
use crate::recalls::RecallsState;
use crate::shard::{CoordMsg, FdReg, WatchCmd};
use crate::store::{DeferredFd, SharedFd, shrink_map_if_sparse};
use crate::types::{
    CoherenceError, CoherenceStats, DaxWindowBackend, IdleLeaseKind, LeaseSnapshot,
    NoopPeerCoherence, NoticeSink, PeerCoherence, Unleased,
};

#[derive(Default)]
pub(crate) enum BridgePhase {
    #[default]
    Starting,
    Ready(BridgeReadyInfo),
    Lost,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(crate) enum StopPhase {
    #[default]
    Running,
    Draining,
    Flushing,
    Done,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum ReleaseOp {
    CloseOnly,
    GiveUpLease,
    GiveUpLeaseKeepFd,
    Undelegate,
}

#[derive(Clone, Copy)]
pub(crate) enum ReleaseNotify {
    Delegation(Key),
    LeaseGiveUp(Key),
}

pub(crate) enum EvictKind {
    Explicit(Reply<EvictCounts>),
    Ack(Reply<()>),
    Relinquish(Reply<Result<(), CoherenceError>>),
}

pub(crate) struct PendingEvict {
    pub(crate) remaining_releases: usize,
    pub(crate) closed_count: usize,
    pub(crate) recalled_count: usize,
    pub(crate) kind: EvictKind,
}

pub(crate) struct LingeringBatch {
    pub(crate) leases: Vec<(Key, LeaseKind, SharedFd)>,
    pub(crate) cancel: oneshot::Sender<()>,
}

pub(crate) struct CoherenceActor<N: NoticeSink, D: DaxWindowBackend> {
    pub(crate) shard_id: usize,
    pub(crate) coord: ActorHandle<CoordMsg>,
    pub(crate) sink: N,
    pub(crate) dax_backend: Arc<D>,
    pub(crate) peer_coherence: Arc<dyn PeerCoherence>,
    pub(crate) pool: IoPool,
    pub(crate) fd_released: Option<Arc<Notify>>,
    pub(crate) bridge: BridgePhase,
    pub(crate) pending_startup: VecDeque<M>,
    pub(crate) recalls: RecallsState,
    pub(crate) leases: LeaseStore,
    pub(crate) delegations: DelegationStore,
    pub(crate) dax: DaxState,
    pub(crate) idle: IdleIndex,
    pub(crate) stop: StopPhase,
    pub(crate) stop_waiters: Vec<Reply<()>>,
    pub(crate) break_opens_in_flight: usize,
    pub(crate) host_releases_in_flight: usize,
    pub(crate) next_evict_id: u64,
    pub(crate) pending_evicts: HashMap<u64, PendingEvict>,
    pub(crate) next_linger_id: u64,
    pub(crate) lingering: HashMap<u64, LingeringBatch>,
}

pub(crate) struct ShardWiring {
    pub(crate) shard_id: usize,
    pub(crate) shard_count: NonZeroUsize,
    pub(crate) coord: ActorHandle<CoordMsg>,
    pub(crate) fd_reg_tx: mpsc::UnboundedSender<FdReg>,
    pub(crate) page_size: u64,
    pub(crate) fd_released: Option<Arc<Notify>>,
}

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn new(wiring: ShardWiring, sink: N, dax_backend: Arc<D>, pool: IoPool) -> Self {
        Self {
            shard_id: wiring.shard_id,
            sink,
            dax_backend,
            peer_coherence: Arc::new(NoopPeerCoherence),
            pool,
            fd_released: wiring.fd_released,
            bridge: BridgePhase::default(),
            pending_startup: VecDeque::new(),
            recalls: RecallsState::for_shard(wiring.shard_id, wiring.shard_count),
            leases: LeaseStore::new(wiring.shard_id, wiring.fd_reg_tx),
            delegations: DelegationStore::default(),
            dax: DaxState::new(wiring.coord.clone(), wiring.page_size),
            coord: wiring.coord,
            idle: IdleIndex::default(),
            stop: StopPhase::default(),
            stop_waiters: Vec::new(),
            break_opens_in_flight: 0,
            host_releases_in_flight: 0,
            next_evict_id: 0,
            pending_evicts: HashMap::new(),
            next_linger_id: 0,
            lingering: HashMap::new(),
        }
    }

    pub(crate) fn is_stopping(&self) -> bool {
        self.stop != StopPhase::Running
    }

    pub(crate) fn shrink_sparse_stores(&mut self) {
        self.leases.shrink_if_sparse();
        self.delegations.shrink_if_sparse();
        self.dax.shrink_if_sparse();
        self.idle.shrink_if_sparse();
        self.recalls.shrink_if_sparse();
        shrink_map_if_sparse(&mut self.pending_evicts);
        shrink_map_if_sparse(&mut self.lingering);
    }

    pub(crate) fn lease(&self, k: Key) -> Option<&FileEntry> {
        self.leases.inner.get(k)
    }

    pub(crate) fn lease_mut(&mut self, k: Key) -> Option<&mut FileEntry> {
        self.leases.inner.get_mut(k)
    }

    pub(crate) fn deleg(&self, k: Key) -> Option<&DelegationEntry> {
        self.delegations.inner.get(k)
    }

    pub(crate) fn deleg_mut(&mut self, k: Key) -> Option<&mut DelegationEntry> {
        self.delegations.inner.get_mut(k)
    }

    fn ready_bridge(&self) -> Option<&BridgeReadyInfo> {
        match &self.bridge {
            BridgePhase::Ready(b) => Some(b),
            BridgePhase::Starting | BridgePhase::Lost => None,
        }
    }

    pub(crate) fn signal_tid(&self) -> Option<Pid> {
        self.ready_bridge().map(|b| b.signal_tid)
    }

    pub(crate) fn watch_tx(&self) -> Option<&mpsc::UnboundedSender<WatchCmd>> {
        self.ready_bridge().map(|b| &b.watch_tx)
    }

    pub(crate) fn mounts_watched(&self) -> bool {
        self.ready_bridge().is_some_and(|b| b.mounts_watched)
    }

    pub(crate) fn host_supports_deleg(&self) -> bool {
        self.ready_bridge().is_some_and(|b| b.host_supports_deleg)
    }

    pub(crate) fn sync_idle(&mut self, key: IdleKey, kind: Option<IdleLeaseKind>) {
        if let Some(kind) = kind {
            if let Err(oom) = self.idle.insert(key, kind) {
                tracing::debug!(error = %oom, "OOM tracking idle coherence fd");
            }
        } else {
            self.idle.remove(key);
        }
    }

    pub(crate) fn defer_close(&self, fd: OwnedFd) {
        match &self.fd_released {
            Some(released) => self.pool.defer_close_notify(fd, released),
            None => self.pool.defer_close(fd),
        }
    }

    pub(crate) fn wrap_fd(&self, fd: OwnedFd, direct: bool, k: Key, ctx: &Ctx) -> SharedFd {
        DeferredFd::new(
            fd,
            direct,
            self.pool.clone(),
            Some((ctx.weak_self(), k)),
            self.fd_released.clone(),
        )
    }

    pub(crate) fn run_in_pool<R, F, IntoMsg>(&self, ctx: &mut Ctx, job: F, into_msg: IntoMsg)
    where
        R: Send + 'static,
        F: FnOnce() -> R + Send + 'static,
        IntoMsg: FnOnce(Result<R, IoPoolError>) -> M + Send + 'static,
    {
        let (pool, weak) = (self.pool.clone(), ctx.weak_self());
        ctx.spawn(async move { send_to(&weak, into_msg(pool.spawn(job).await)) });
    }

    pub(crate) fn release_host_fd(
        &mut self,
        fd: SharedFd,
        op: ReleaseOp,
        notify: Option<ReleaseNotify>,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) {
        self.host_releases_in_flight += 1;
        if let Some(ReleaseNotify::LeaseGiveUp(k)) = notify
            && let Some(e) = self.lease_mut(k)
        {
            e.give_ups_in_flight += 1;
        }
        self.run_in_pool(
            ctx,
            move || {
                if let Some(raw) = fd.borrow() {
                    match op {
                        ReleaseOp::CloseOnly => {}
                        ReleaseOp::GiveUpLease | ReleaseOp::GiveUpLeaseKeepFd => {
                            voidport_host::lease::give_up(raw);
                        }
                        ReleaseOp::Undelegate => voidport_host::lease::undelegate(raw),
                    }
                }
                op != ReleaseOp::GiveUpLeaseKeepFd && DeferredFd::close_now(fd)
            },
            move |res| M::HostReleaseDone(notify, res.unwrap_or(false), evict_id),
        );
    }

    pub(crate) fn dispatch(&mut self, msg: M, ctx: &mut Ctx) {
        if matches!(self.bridge, BridgePhase::Starting)
            && !matches!(
                msg,
                M::BridgeReady(_) | M::BreaksLost | M::RecallAllForStop(_) | M::SetPeerCoherence(_)
            )
        {
            if try_reserve_deque(&mut self.pending_startup, 1).is_ok() {
                self.pending_startup.push_back(msg);
                return;
            }
            tracing::error!("OOM buffering pre-startup coherence message");
        }
        match msg {
            M::BridgeReady(info) => self.handle_bridge_ready(info, ctx),
            M::BreaksLost => self.handle_breaks_lost(ctx),
            M::IdleCountInTier(tier, r) => r.send(self.idle.count_up_to(tier)),
            M::EvictIdleLeases(n, _, r) if n == 0 || self.idle.len() == 0 => {
                r.send(EvictCounts::default());
            }
            M::EvictIdleLeases(n, max_kind, r) => {
                self.start_eviction(n, max_kind, EvictKind::Explicit(r), ctx);
            }
            M::RecallAllForStop(r) => self.handle_recall_all_for_stop(r, ctx),
            M::DeliveryOf(s, r) => r.send(self.recalls.delivery(s)),
            M::LeaseSnapshot(k, r) => {
                r.send(
                    self.lease(k)
                        .map_or(LeaseSnapshot::Closed, FileEntry::snapshot),
                );
            }
            M::Stats(r) => r.send(CoherenceStats {
                active_leases: self.leases.active_lease_count(),
                active_delegations: self.delegations.active_count(),
                idle_fds: self.idle.len(),
                dax_ranges: self.dax.ranges.len(),
                dax_maps_in_flight: self.dax.total_maps_in_flight,
                open_recalls: self.recalls.total_open(),
            }),
            M::SetPeerCoherence(peer) => self.peer_coherence = peer,
            M::GiveWayExternal(file, kind) => self.handle_give_way_external(file, kind, ctx),
            other => self.dispatch_session(other, ctx),
        }
    }

    fn dispatch_session(&mut self, msg: M, ctx: &mut Ctx) {
        match msg {
            M::PrepareSession {
                session,
                reject_stopping,
                reply,
            } => {
                let res = if reject_stopping && self.is_stopping() {
                    Err(CoherenceError::Stopping)
                } else {
                    self.recalls
                        .prepare_session(session)
                        .map_err(CoherenceError::Oom)
                };
                reply.send(res);
            }
            M::Subscribe {
                session,
                lapse_epoch,
                reply,
            } => {
                let res = if self.is_stopping() {
                    Err(CoherenceError::Stopping)
                } else {
                    self.recalls
                        .subscribe(session, lapse_epoch, &self.sink)
                        .map_err(CoherenceError::Oom)
                };
                if res.is_ok() && self.recalls.delivery(session) == crate::types::Delivery::Possible
                {
                    self.wake_session_page_fills(session, ctx);
                }
                reply.send(res);
            }
            M::Unsubscribe(s, r) => {
                self.recalls.unsubscribe(s);
                if self.recalls.delivery(s) == crate::types::Delivery::Impossible {
                    self.fail_session_parked_dax_maps(
                        s,
                        CoherenceError::Errno(rustix::io::Errno::NODEV),
                    );
                }
                r.send(());
            }
            M::SessionDisconnected(s, r) => self.handle_session_disconnected(s, r, ctx),
            M::SessionDisconnectedFire(s) => {
                self.disconnect_session_state(s, ctx);
                self.shrink_sparse_stores();
                self.advance_stop(ctx);
            }
            M::ChannelDisconnected(ch, r) => {
                self.unmap_matching(|s| s.slot.0 == ch, ctx);
                if self.dax.has_channel(ch) {
                    if let Err(oom) = try_push_vec(
                        &mut self.dax.disconnect_waiters,
                        crate::dax::DisconnectWaiter::Channel(ch, r),
                    ) {
                        tracing::error!(error = %oom, "OOM parking channel disconnect waiter");
                    }
                } else {
                    r.send(());
                }
                self.advance_stop(ctx);
            }
            M::GrantWindow(_, _, r) if self.is_stopping() => {
                r.send(Err(CoherenceError::Stopping));
            }
            M::GrantWindow(s, w, r) => match self.recalls.renew(s, w, r) {
                Ok(true) => self.wake_session_page_fills(s, ctx),
                Ok(false) => {
                    if self.recalls.delivery(s) == crate::types::Delivery::Impossible {
                        self.fail_session_parked_dax_maps(
                            s,
                            CoherenceError::Errno(rustix::io::Errno::NODEV),
                        );
                    }
                }
                Err(oom) => tracing::error!(error = %oom, "OOM granting window"),
            },
            M::RestoreWindowGrant(s, prev, r) => {
                self.recalls.restore_grant(s, prev);
                r.send(());
            }
            M::RelinquishSession(s, r) => self.handle_relinquish_session(s, r, ctx),
            M::AcknowledgeRecall(s, id, r) => self.handle_acknowledge_recall(s, id, r, ctx),
            M::SyncSessionLapsed {
                session,
                epoch,
                lapsed,
                reply,
            } => self.handle_sync_session_lapsed(session, epoch, lapsed, reply, ctx),
            other => self.dispatch_data(other, ctx),
        }
    }

    fn dispatch_data(&mut self, msg: M, ctx: &mut Ctx) {
        match msg {
            M::OpenFile(req, r) => self.handle_open_file(req, r, ctx),
            M::MarkOpenUsed(k, epoch) => {
                if let Some(e) = self.lease_mut(k)
                    && e.epoch == epoch
                {
                    e.pages_given = true;
                    if let LeaseState::Held { covered, .. } = &mut e.state {
                        *covered = true;
                    }
                }
            }
            M::AcquireIo(k, c, pf, d, r) => self.handle_acquire_io(k, c, pf, d, r, ctx),
            M::TryAcquireIo(k, c, pf, d, r) => {
                r.send(self.check_immediate_io(k, c, pf, d, ctx));
            }
            M::AcquireLockFd(k, r) => self.handle_acquire_lock_fd(k, r, ctx),
            M::ReleaseIo(k, fd_gen) => self.handle_release_io(k, fd_gen, ctx),
            M::CloseHandle(k, c, r) => self.handle_close_handle(k, c, r, ctx),
            M::RetireImmutableLease(k, r) => {
                if let Some(e) = self.lease_mut(k) {
                    e.unleased = Some(Unleased::Retired);
                }
                self.start_lease_recall(k, ctx);
                r.send(());
            }
            M::RetireDelegation(k, r) => {
                if let Some(e) = self.deleg_mut(k) {
                    e.retired = true;
                }
                self.start_delegation_recall(k, None, ctx);
                r.send(());
            }
            M::RecallNode(session, node_id, covers, r) => {
                self.send_synthesized_recall(session, node_id, covers, ctx);
                r.send(());
            }
            M::BeginServerWrite(id, r) => r.send(self.start_server_write(id, ctx)),
            M::AcquireDelegation(req) => self.handle_acquire_delegation(req, ctx),
            M::BeginParentAcquire {
                parent,
                lookup_check,
                reply,
            } => self.handle_begin_parent_acquire(parent, lookup_check, reply),
            M::EndParentAcquire {
                parent,
                expected_gen,
                lookup_record,
                reply,
            } => self.handle_end_parent_acquire(parent, expected_gen, lookup_record, reply),
            M::AbortParentAcquire(parent) => self.delegations.dec_parent_watcher(parent),
            M::RollbackUngrantedDelegation(k, holding) => {
                self.handle_rollback_ungranted_delegation(k, holding, ctx);
            }
            M::RecordDelegationGrant(k, h, g, r) => self.handle_record_delegation_grant(k, h, g, r),
            M::StartOwnChange(k, wait, r) => r.send(self.start_own_change(k, wait, ctx)),
            M::BeginOwnDirWrite(s, p, v, r) => r.send(self.start_own_dir_write(s, p, v, ctx)),
            M::MapWindow(req, r) => self.handle_map_window(req, r, ctx),
            M::UnmapWindow(s, slot, len, r) => self.handle_unmap_window(s, slot, len, r, ctx),
            M::BeginCut(file, sz, r) => self.handle_begin_cut(file, sz, r, ctx),
            other => self.dispatch_internal(other, ctx),
        }
    }

    fn dispatch_internal(&mut self, msg: M, ctx: &mut Ctx) {
        match msg {
            M::EndOwnChange {
                key,
                self_invalidated,
                rollback_recall,
            } => {
                if let Some(e) = self.deleg_mut(key) {
                    e.own_changes = e.own_changes.saturating_sub(1);
                }
                if self_invalidated {
                    self.delegations.dec_all_own_changes(key.1);
                }
                if let Some((node_id, grants)) = rollback_recall {
                    self.send_synthesized_recall(key.0, node_id, grants, ctx);
                }
                self.delegations.prune(key);
            }
            M::EndServerWrite(id) => {
                self.delegations.dec_server_writer(id);
                self.clear_host_blocked(id);
                self.wake_identity(id, ctx);
            }
            M::EndCut(file) => self.handle_end_cut(file, ctx),
            M::GiveWayClosed(k) => self.handle_give_way_closed(k, ctx),
            M::DeferredFdClosed(id) => {
                self.clear_host_blocked(id);
                self.wake_identity(id, ctx);
                self.advance_stop(ctx);
            }
            M::HostBreak(fd) => {
                if let Some(target) = self.leases.by_fd.get(&fd).copied() {
                    self.trigger_host_break(target, fd, ctx);
                }
            }
            M::HostBreakUnknown => self.handle_host_break_unknown(ctx),
            M::InotifyEvents(closed) => self.handle_inotify_events(&closed, ctx),
            M::WatchLost(watch) => self.handle_watch_lost(watch, ctx),
            M::InotifyLost => self.handle_inotify_lost(ctx),
            M::CloseRetryDue(k, op) => self.handle_close_retry_due(k, op, ctx),
            M::WatchInstalled {
                key,
                kind,
                retry,
                result,
            } => self.handle_watch_installed(key, kind, retry, result, ctx),
            M::MountsChanged => self.handle_mounts_changed(ctx),
            M::MountsWatchLost => {
                if let BridgePhase::Ready(b) = &mut self.bridge {
                    b.mounts_watched = false;
                }
                self.handle_mounts_changed(ctx);
            }
            M::RecallExpired(s, rid) => self.handle_recall_expired(s, rid, ctx),
            M::LingerExpired(id) => self.handle_linger_expired(id, ctx),
            M::OpenFdFinished(done) => self.handle_open_fd_finished(done, ctx),
            M::AcceptDirectFinished(done) => self.handle_accept_direct_finished(done, ctx),
            M::DirectFlipFinished(k, op, fd_gen, target, res) => {
                self.handle_direct_flip_finished(k, op, fd_gen, target, res, ctx);
            }
            M::ReopenIoFinished(k, op, acc, res) => {
                self.handle_reopen_io_finished(k, op, acc, res, ctx);
            }
            M::LeaseTakeFinished(k, op, kind, res) => {
                self.handle_lease_take_finished(k, op, kind, res, ctx);
            }
            M::ProbeFinished(k, op, res) => self.handle_probe_finished(k, op, res, ctx),
            M::BreakChecked(target, fd, true) => self.trigger_host_break(target, fd, ctx),
            M::DelegationAcquireFinished(k, op, res) => {
                self.handle_delegation_acquire_finished(k, op, res, ctx);
            }
            M::HostReleaseDone(dn, cl, ev) => self.handle_host_release_done(dn, cl, ev, ctx),
            M::EvictFlushed(id) => {
                if let Some(ev) = self.pending_evicts.remove(&id) {
                    Self::finish_eviction(ev.closed_count, ev.recalled_count, ev.kind);
                }
            }
            M::DaxMapFinished(done) => self.handle_dax_map_finished(done, ctx),
            M::DaxUnmapFinished(slot, rid, op, k, res) => {
                self.handle_dax_unmap_finished(slot, rid, op, k, res, ctx);
            }
            M::OrphanUnmapDone(key) => {
                self.dax.unmaps_in_flight = self.dax.unmaps_in_flight.saturating_sub(1);
                self.drain_pending_write_give_ups(key, ctx);
                self.advance_stop(ctx);
            }
            M::StopFlushed => {
                self.stop = StopPhase::Done;
                for w in self.stop_waiters.drain(..) {
                    w.send(());
                }
            }
            _ => {}
        }
    }
}

impl<N: NoticeSink, D: DaxWindowBackend> Actor for CoherenceActor<N, D> {
    type Message = M;

    fn handle(&mut self, msg: M, ctx: &mut Ctx) -> impl Future<Output = Control<M>> + Send {
        self.dispatch(msg, ctx);
        ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        level: PressureLevel,
        ctx: &mut Ctx,
    ) -> impl Future<Output = bool> + Send {
        let ok = self.idle.pop_oldest().is_some_and(|(key, _)| {
            let (a, b) = match key {
                IdleKey::Lease(k) => self.evict_idle_lease(k, None, ctx),
                IdleKey::Delegation(k) => self.evict_idle_delegation(k, None, ctx),
            };
            a || b
        });
        if level > PressureLevel::Normal {
            self.shrink_sparse_stores();
        }
        ready(ok)
    }

    fn on_stop(&mut self, ctx: &mut Ctx) -> impl Future<Output = ()> + Send {
        self.recalls.cancel_all_timers();
        self.leases
            .inner
            .for_each_mut(|_, e| e.cancel_close_retry());
        drop(std::mem::take(&mut self.lingering));
        async move {
            ctx.join_children().await;
            while let Ok((slot, len)) = self.dax.orphan_unmap_rx.try_recv() {
                if let Err(e) = self.dax_backend.unmap_region(slot.0, slot.1, len).await {
                    tracing::debug!(error = %e, "orphan DAX unmap on stop failed");
                }
                self.dax.notify_coord_remove(slot);
            }
        }
    }
}

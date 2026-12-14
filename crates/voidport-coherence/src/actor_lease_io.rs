// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::RawFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_actor::{IoPoolError, OomError, Reply, try_reserve_vec};
use voidport_host::{LeaseError, LeaseKind};

use crate::actor::{CoherenceActor, ReleaseNotify, ReleaseOp};
use crate::actor_lease_watch::WaitingRetry;
use crate::lease::{
    BreakTarget, FdDirect, FileEntry, HeldLease, LeaseState as Ls, OpeningPrev, ParkedIo,
    PendingOpenReply,
};
use crate::msg::{CoherenceMsg, Ctx, Key, pool_result};
use crate::recalls::{RecallCovers, RecallSpec, RecallTarget, TrackedItem};
use crate::store::{SharedFd, ignore_bool};
use crate::types::{
    Access, CoherenceError, Coverage, DaxWindowBackend, Delivery, DirectMode, IoGuard, Need,
    NoticeSink, Unleased,
};

enum ParkedIoAction {
    Reopen(OFlags),
    TakeLease(SharedFd, OFlags),
    RecoverWaiting,
    None,
}

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn try_take_lease(
        &mut self,
        k: Key,
        fd: SharedFd,
        access: OFlags,
        pending: Option<PendingOpenReply>,
        ctx: &mut Ctx,
    ) {
        let kind = Access::of(access).kind();
        if self
            .lease(k)
            .is_some_and(|e| e.coverage == Coverage::Immutable)
            && kind == LeaseKind::Read
        {
            if self.recalls.track(k.0, TrackedItem::Lease(k.1)).is_err() {
                if let Some((_, reply)) = pending {
                    reply.send(Err(CoherenceError::Oom(OomError::new())));
                }
                return self.wake_identity(k.1, ctx);
            }
            let lease = HeldLease {
                fd: Some(fd),
                registered_fd: None,
                access,
                kind,
            };
            return self.install_open_state(
                k,
                Ls::Held {
                    lease,
                    covered: true,
                    idle_deleg_seen: false,
                },
                access,
                pending,
                ctx,
            );
        }
        let Some(signal_tid) = self.signal_tid() else {
            return self.finish_unleased_open(k, fd, access, pending, ctx);
        };
        let raw_fd = fd.as_raw_fd();
        if let Err(oom) = self.leases.register_fd(raw_fd, BreakTarget::Lease(k)) {
            return self.abort_lease_oom(k, fd, access, pending, oom, ctx);
        }
        let op = self.leases.inner.next_seq();
        if let Some(e) = self.lease_mut(k) {
            e.retry_waiting = false;
            e.state = Ls::Acquiring {
                op,
                fd: Arc::clone(&fd),
                registered_fd: Some(raw_fd),
                access,
                kind,
                broken: false,
                needs_break_check: false,
                pending_open: pending,
            };
        }
        self.drain_parked_io(k, ctx);
        self.run_in_pool(
            ctx,
            k.0.fair_key(),
            move || {
                let raw = fd.borrow().ok_or(LeaseError::Unavailable(Errno::BADF))?;
                voidport_host::lease::take(raw, kind, signal_tid)?;
                Ok(voidport_host::lease::is_broken(raw, kind).unwrap_or(true))
            },
            move |result| CoherenceMsg::LeaseTakeFinished(k, op, kind, result),
        );
    }

    pub(crate) fn handle_lease_take_finished(
        &mut self,
        k: Key,
        op: u64,
        kind: LeaseKind,
        result: Result<Result<bool, LeaseError>, IoPoolError>,
        ctx: &mut Ctx,
    ) {
        let Some(Ls::Acquiring {
            fd,
            registered_fd,
            access,
            broken,
            needs_break_check,
            pending_open: pending,
            ..
        }) = self
            .lease_mut(k)
            .filter(|e| matches!(e.state, Ls::Acquiring { op: cur, .. } if cur == op))
            .map(|e| std::mem::replace(&mut e.state, Ls::Closed))
        else {
            return self.advance_stop(ctx);
        };
        match result {
            Ok(Ok(broken_in_pool)) => self.finish_lease_take_ok(
                k,
                (fd, registered_fd, access, kind),
                broken || broken_in_pool,
                needs_break_check,
                pending,
                ctx,
            ),
            Ok(Err(err)) => {
                self.leases.unregister_fd(registered_fd);
                if err.refuses_the_inode()
                    && let Some(e) = self.lease_mut(k)
                {
                    e.unleased = Some(Unleased::HostRefused);
                }
                let active_demand =
                    pending.is_some()
                        || self.lease(k).is_some_and(|e| !e.parked_io.is_empty())
                        || self.dax.files.get(&k.1).is_some_and(|f| {
                            f.parked_maps.iter().any(|(req, _)| req.session == k.0)
                        });
                if err == LeaseError::Blocked && active_demand {
                    self.peer_coherence.request_give_way(k.1, kind);
                }
                if err == LeaseError::Blocked
                    && pending.is_none()
                    && self
                        .lease(k)
                        .is_some_and(|e| e.cached > 0 || e.has_page_fill_waiters())
                {
                    let try_again = self
                        .lease_mut(k)
                        .is_some_and(|e| std::mem::take(&mut e.retry_waiting));
                    let retry = if try_again {
                        WaitingRetry::Now
                    } else {
                        WaitingRetry::OnFreshWatch
                    };
                    self.enter_waiting_state(k, Some(fd), access, retry, true, ctx);
                    if !try_again {
                        self.schedule_close_retry(k, ctx);
                    }
                    self.drain_parked_io(k, ctx);
                    self.maybe_start_direct_flip(k, ctx);
                    self.wake_identity_except(k.1, Some(k.0), ctx);
                } else {
                    self.drop_waiting_watch(k);
                    self.finish_unleased_open(k, fd, access, pending, ctx);
                }
            }
            Err(_) => {
                self.leases.unregister_fd(registered_fd);
                self.finish_unleased_open(k, fd, access, pending, ctx);
            }
        }
    }

    fn finish_lease_take_ok(
        &mut self,
        k: Key,
        (fd, registered_fd, access, kind): (SharedFd, Option<RawFd>, OFlags, LeaseKind),
        broken: bool,
        needs_break_check: bool,
        pending: Option<PendingOpenReply>,
        ctx: &mut Ctx,
    ) {
        if self.is_stopping() {
            self.leases.unregister_fd(registered_fd);
            self.release_host_fd(
                k.0,
                fd,
                ReleaseOp::GiveUpLease,
                Some(ReleaseNotify::LeaseGiveUp(k)),
                None,
                ctx,
            );
            if let Some((_, reply)) = pending {
                reply.send(Err(CoherenceError::Stopping));
            }
            self.wake_identity(k.1, ctx);
            self.leases.prune(k);
            return self.advance_stop(ctx);
        }
        let degraded = self.recalls.delivery(k.0) != Delivery::Possible
            || self.delegations.has_server_writers(k.1)
            || self.lease(k).is_some_and(|e| e.unleased.is_some());
        if degraded {
            self.leases.unregister_fd(registered_fd);
            self.release_host_fd(
                k.0,
                Arc::clone(&fd),
                ReleaseOp::GiveUpLease,
                Some(ReleaseNotify::LeaseGiveUp(k)),
                None,
                ctx,
            );
            return self.finish_unleased_open(k, fd, access, pending, ctx);
        }
        if let Err(oom) = self.recalls.track(k.0, TrackedItem::Lease(k.1)) {
            self.leases.unregister_fd(registered_fd);
            self.release_host_fd(
                k.0,
                Arc::clone(&fd),
                ReleaseOp::GiveUpLease,
                Some(ReleaseNotify::LeaseGiveUp(k)),
                None,
                ctx,
            );
            return self.abort_lease_oom(k, fd, access, pending, oom, ctx);
        }
        let lease = HeldLease {
            fd: Some(fd),
            registered_fd,
            access,
            kind,
        };
        self.install_open_state(
            k,
            Ls::Held {
                lease,
                covered: false,
                idle_deleg_seen: false,
            },
            access,
            pending,
            ctx,
        );
        if broken {
            self.start_lease_recall(k, ctx);
        } else if needs_break_check && let Some(raw_fd) = registered_fd {
            self.dispatch_break_check(BreakTarget::Lease(k), raw_fd, ctx);
        }
    }

    fn abort_lease_oom(
        &mut self,
        k: Key,
        fd: SharedFd,
        access: OFlags,
        pending: Option<PendingOpenReply>,
        oom: OomError,
        ctx: &mut Ctx,
    ) {
        self.drop_waiting_watch(k);
        if let Some((_, reply)) = pending {
            reply.send(Err(CoherenceError::Oom(oom)));
        }
        self.restore_opening_prev(
            k,
            OpeningPrev::Open {
                fd: Some(fd),
                access,
            },
            ctx,
        );
        self.wake_identity(k.1, ctx);
    }

    fn install_open_state(
        &mut self,
        k: Key,
        state: Ls,
        access: OFlags,
        pending: Option<PendingOpenReply>,
        ctx: &mut Ctx,
    ) {
        let is_held = matches!(state, Ls::Held { .. });
        let epoch = is_held.then(|| self.leases.inner.next_seq());
        self.drop_waiting_watch(k);
        let stale_node = is_held
            .then(|| self.lease(k).filter(|e| e.cached > 0).map(|e| e.node_id))
            .flatten();
        if let Some(e) = self.lease_mut(k) {
            if let Some(ep) = epoch {
                (e.epoch, e.pages_given, e.retry_waiting) = (ep, false, false);
            }
            e.state = state;
            if let Some((transfer, reply)) = pending {
                reply.send(Ok(e.complete_open(transfer, access)));
            }
            self.drain_parked_io(k, ctx);
            self.maybe_start_direct_flip(k, ctx);
        }
        if let Some(node_id) = stale_node {
            let spec = RecallSpec {
                session: k.0,
                node_id,
                covers: RecallCovers::Grants(voidport_proto::ops::recall::Grants::PAGES),
                target: RecallTarget::StalePages(k),
            };
            if self
                .recalls
                .open_recall(spec, &self.sink, ctx, ctx.weak_self())
                .is_err()
            {
                ignore_bool(self.teardown_lease(k, true, None, ctx));
                return;
            }
        }
        self.sync_lease_idle(k);
        self.wake_identity(k.1, ctx);
        self.advance_stop(ctx);
    }

    pub(crate) fn finish_unleased_open(
        &mut self,
        k: Key,
        fd: SharedFd,
        access: OFlags,
        pending: Option<PendingOpenReply>,
        ctx: &mut Ctx,
    ) {
        self.install_open_state(
            k,
            Ls::Open {
                fd: Some(fd),
                access,
            },
            access,
            pending,
            ctx,
        );
    }

    pub(crate) fn check_immediate_io(
        &mut self,
        k: Key,
        cached: bool,
        for_page_fill: bool,
        direct: DirectMode,
        ctx: &Ctx,
    ) -> Result<Option<IoGuard>, CoherenceError> {
        if self.is_stopping() {
            return Err(CoherenceError::Stopping);
        }
        let wants_lease = self.wants_lease(k);
        let Some(entry) = self.lease_mut(k) else {
            return Err(CoherenceError::Errno(Errno::BADF));
        };
        if let Some(res) = ready_io_fd(entry, cached, for_page_fill) {
            let (fd, access) = res?;
            return Ok(grant_ready_io(entry, k, fd, access, direct, true, ctx));
        }
        if (cached || for_page_fill)
            && matches!(entry.state, Ls::Waiting { failed: None, .. })
            && !wants_lease
        {
            return Err(CoherenceError::Errno(Errno::IO));
        }
        Ok(None)
    }

    pub(crate) fn handle_acquire_io(
        &mut self,
        k: Key,
        cached: bool,
        for_page_fill: bool,
        direct: DirectMode,
        reply: Reply<Result<IoGuard, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        match self.check_immediate_io(k, cached, for_page_fill, direct, ctx) {
            Ok(Some(guard)) => return reply.send(Ok(guard)),
            Err(err) => return reply.send(Err(err)),
            Ok(None) => {}
        }
        let Some(entry) = self.lease(k) else {
            return reply.send(Err(CoherenceError::Errno(Errno::BADF)));
        };
        if for_page_fill
            && matches!(entry.state, Ls::Open { .. })
            && (self.recalls.delivery(k.0) == Delivery::Impossible
                || !self.recalls.is_connected(k.0)
                || entry.unleased.is_some()
                || (entry.coverage == Coverage::HostLease && self.signal_tid().is_none()))
        {
            return reply.send(Err(CoherenceError::Errno(Errno::IO)));
        }
        let action = match &entry.state {
            Ls::Open { fd: None, access }
            | Ls::Waiting {
                fd: None, access, ..
            } if entry.handles > 0 => ParkedIoAction::Reopen(*access),
            Ls::Open {
                fd: Some(fd),
                access,
            } if for_page_fill && self.wants_lease(k) => {
                ParkedIoAction::TakeLease(Arc::clone(fd), *access)
            }
            Ls::Waiting {
                failed: None,
                host_blocked,
                ..
            } if cached || for_page_fill || (!*host_blocked && self.wants_lease(k)) => {
                ParkedIoAction::RecoverWaiting
            }
            _ => ParkedIoAction::None,
        };
        if let Some(e) = self.lease_mut(k) {
            if let Err(oom) = try_reserve_vec(&mut e.parked_io, 1) {
                tracing::error!(error = %oom, "OOM parking acquire_io");
                reply.send(Err(CoherenceError::Oom(oom)));
                return;
            }
            e.parked_io.push(ParkedIo {
                cached,
                for_page_fill,
                for_lock: false,
                direct,
                reply,
            });
        }
        match action {
            ParkedIoAction::Reopen(access) => self.spawn_reopen_io(k, access, ctx),
            ParkedIoAction::TakeLease(fd, access) => {
                if !self.has_pending_give_up(k.1)
                    && !self.need_sibling_give_way(k, Access::of(access).kind(), Need::Lease, ctx)
                {
                    self.try_take_lease(k, fd, access, None, ctx);
                }
            }
            ParkedIoAction::RecoverWaiting => self.try_recover_waiting(k, ctx),
            ParkedIoAction::None => self.maybe_start_direct_flip(k, ctx),
        }
    }

    pub(crate) fn handle_acquire_lock_fd(
        &mut self,
        k: Key,
        reply: Reply<Result<IoGuard, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        if self.is_stopping() {
            return reply.send(Err(CoherenceError::Stopping));
        }
        let Some(entry) = self.lease(k) else {
            return reply.send(Err(CoherenceError::Errno(Errno::BADF)));
        };
        if let Some((fd, access)) = ready_lock_fd(entry) {
            return reply.send(Ok(IoGuard::untracked(fd, access)));
        }
        let reopen = match &entry.state {
            Ls::Open { fd: None, access }
            | Ls::Waiting {
                fd: None, access, ..
            } if entry.handles > 0 => Some(*access),
            _ => None,
        };
        if let Some(e) = self.lease_mut(k) {
            if let Err(oom) = try_reserve_vec(&mut e.parked_io, 1) {
                tracing::error!(error = %oom, "OOM parking acquire_lock_fd");
                reply.send(Err(CoherenceError::Oom(oom)));
                return;
            }
            e.parked_io.push(ParkedIo {
                cached: false,
                for_page_fill: false,
                for_lock: true,
                direct: DirectMode::Any,
                reply,
            });
        }
        if let Some(access) = reopen
            && !self.need_sibling_give_way(k, Access::of(access).kind(), Need::Open, ctx)
        {
            self.spawn_reopen_io(k, access, ctx);
        }
    }

    pub(crate) fn handle_release_io(&mut self, k: Key, fd_gen: u64, ctx: &mut Ctx) {
        let became_zero = self.lease_mut(k).is_some_and(|e| {
            if e.fd_gen != fd_gen {
                return false;
            }
            e.active_io = e.active_io.saturating_sub(1);
            e.active_io == 0
        });
        if !became_zero {
            return;
        }
        if self.lease(k).is_some_and(|e| {
            e.direct_flip_op.is_none()
                && (!e.pending_opens.is_empty()
                    || e.retained_fd
                        .as_ref()
                        .is_some_and(|(_, w)| w.strong_count() > 0))
        }) {
            self.wake_identity(k.1, ctx);
        }
        self.maybe_start_direct_flip(k, ctx);
        if self.lease(k).is_some_and(|e| e.direct_flip_op.is_none()) {
            self.drain_parked_io(k, ctx);
        }
        self.leases.prune(k);
        self.advance_stop(ctx);
    }

    pub(crate) fn maybe_start_direct_flip(&mut self, k: Key, ctx: &mut Ctx) {
        if self.is_stopping() {
            return;
        }
        let Some((fd, fd_gen, target)) = self.lease(k).and_then(|e| {
            if e.active_io > 0 || e.direct_flip_op.is_some() {
                return None;
            }
            let target = !e.fd_direct.is_direct();
            e.parked_io.iter().find_map(|io| {
                if io.direct.flag() != Some(target) {
                    return None;
                }
                let Ok((fd, _)) = ready_io_fd(e, io.cached, io.for_page_fill)? else {
                    return None;
                };
                Some((fd, e.fd_gen, target))
            })
        }) else {
            return;
        };
        let op = self.leases.inner.next_seq();
        if let Some(e) = self.lease_mut(k) {
            e.direct_flip_op = Some(op);
        }
        self.run_in_pool(
            ctx,
            k.0.fair_key(),
            move || {
                let raw = fd.borrow().ok_or(Errno::BADF)?;
                voidport_host::set_direct(raw, target)?;
                fd.set_direct(target);
                Ok(())
            },
            move |res| CoherenceMsg::DirectFlipFinished(k, op, fd_gen, target, res),
        );
    }

    pub(crate) fn handle_direct_flip_finished(
        &mut self,
        k: Key,
        op: u64,
        fd_gen: u64,
        target: bool,
        result: Result<Result<(), Errno>, IoPoolError>,
        ctx: &mut Ctx,
    ) {
        if self.lease(k).is_none_or(|e| e.direct_flip_op != Some(op)) {
            return self.advance_stop(ctx);
        }
        if let Some(e) = self.lease_mut(k) {
            e.direct_flip_op = None;
        }
        match pool_result(result) {
            Ok(()) => {
                if let Some(e) = self.lease_mut(k)
                    && e.fd_gen == fd_gen
                    && e.current_fd().is_some()
                {
                    e.fd_direct = FdDirect::of(target);
                }
            }
            Err(err) => {
                if let Some(e) = self.lease_mut(k) {
                    let mut kept = Vec::new();
                    for io in std::mem::take(&mut e.parked_io) {
                        if io.direct.flag() == Some(target) {
                            io.reply.send(Err(err));
                        } else {
                            kept.push(io);
                        }
                    }
                    e.parked_io = kept;
                }
            }
        }
        self.drain_parked_io(k, ctx);
        self.maybe_start_direct_flip(k, ctx);
        if self
            .lease(k)
            .is_some_and(|e| e.direct_flip_op.is_none() && !e.pending_opens.is_empty())
        {
            self.wake_identity(k.1, ctx);
        }
        self.leases.prune(k);
        self.advance_stop(ctx);
    }

    pub(crate) fn drain_parked_io(&mut self, k: Key, ctx: &Ctx) {
        if let Some(entry) = self.lease_mut(k) {
            drain_entry_parked_io(entry, k, ctx);
        }
    }

    pub(crate) fn sync_lease_idle(&mut self, k: Key) {
        let kind = self.lease(k).and_then(FileEntry::idle_kind);
        self.sync_idle(crate::idle::IdleKey::Lease(k), kind);
    }
}

pub(crate) fn drain_entry_parked_io(entry: &mut FileEntry, k: Key, ctx: &Ctx) {
    let mut i = 0;
    while i < entry.parked_io.len() {
        let outcome = if entry.parked_io[i].for_lock {
            ready_lock_fd(entry).map(|(fd, access)| Ok(IoGuard::untracked(fd, access)))
        } else {
            let (cached, for_page_fill, direct) = (
                entry.parked_io[i].cached,
                entry.parked_io[i].for_page_fill,
                entry.parked_io[i].direct,
            );
            match ready_io_fd(entry, cached, for_page_fill) {
                Some(Err(err)) => Some(Err(err)),
                Some(Ok((fd, access))) => {
                    grant_ready_io(entry, k, fd, access, direct, false, ctx).map(Ok)
                }
                None => None,
            }
        };
        if let Some(res) = outcome {
            entry.parked_io.remove(i).reply.send(res);
        } else {
            i += 1;
        }
    }
}

fn grant_ready_io(
    entry: &mut FileEntry,
    k: Key,
    fd: SharedFd,
    access: OFlags,
    direct: DirectMode,
    respect_opposing: bool,
    ctx: &Ctx,
) -> Option<IoGuard> {
    let Some(want_direct) = direct.flag() else {
        return Some(IoGuard::untracked(fd, access));
    };
    if entry.direct_flip_op.is_some()
        || entry.fd_direct.is_direct() != want_direct
        || (respect_opposing && entry.has_opposing_waiter(want_direct))
    {
        return None;
    }
    entry.active_io += 1;
    Some(IoGuard::tracked(
        fd,
        access,
        k,
        entry.fd_gen,
        ctx.weak_self(),
    ))
}

fn ready_lock_fd(entry: &FileEntry) -> Option<(SharedFd, OFlags)> {
    match &entry.state {
        Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => {
            lease.fd.as_ref().map(|fd| (Arc::clone(fd), lease.access))
        }
        Ls::Open {
            fd: Some(fd),
            access,
        }
        | Ls::Waiting {
            fd: Some(fd),
            access,
            ..
        }
        | Ls::Opening {
            prev:
                OpeningPrev::Open {
                    fd: Some(fd),
                    access,
                }
                | OpeningPrev::Waiting {
                    fd: Some(fd),
                    access,
                    ..
                },
            ..
        }
        | Ls::Acquiring { fd, access, .. } => Some((Arc::clone(fd), *access)),
        _ => None,
    }
}

fn ready_io_fd(
    entry: &FileEntry,
    cached: bool,
    for_page_fill: bool,
) -> Option<Result<(SharedFd, OFlags), CoherenceError>> {
    match &entry.state {
        Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => lease
            .fd
            .as_ref()
            .map(|fd| Ok((Arc::clone(fd), lease.access))),
        Ls::Open {
            fd: Some(fd),
            access,
        } if !cached && !for_page_fill => Some(Ok((Arc::clone(fd), *access))),
        Ls::Waiting {
            fd: Some(fd),
            access,
            host_blocked: true,
            ..
        } if !cached && !for_page_fill => Some(Ok((Arc::clone(fd), *access))),
        Ls::Open { .. } if cached => Some(Err(CoherenceError::Errno(Errno::IO))),
        Ls::Waiting {
            failed: Some(err), ..
        } if cached || for_page_fill => Some(Err(CoherenceError::Errno(*err))),
        _ => None,
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::AsFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_actor::{Reply, try_reserve_vec};
use voidport_host::{HostIdentity, LeaseKind, Transfer, TransferError};

use crate::actor::{CoherenceActor, ReleaseOp};
use crate::idle::IdleKey;
use crate::lease::{FdDirect, LeaseState as Ls, OpeningPrev, open_nonblocking};
use crate::msg::{AcceptDirectDone, CoherenceMsg, Ctx, Key, OpenFdDone, pool_result};
use crate::store::{SharedFd, ignore_bool};
use crate::types::{
    Access, CoherenceError, Coverage, DaxWindowBackend, Delivery, Need, NoticeSink,
    OpenFileRequest, OpenedFile, SessionId,
};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    fn close_created(&self, req: &mut OpenFileRequest) {
        if let Some(fd) = req.created.take() {
            self.defer_close(fd);
        }
    }

    pub(crate) fn handle_open_file(
        &mut self,
        mut req: OpenFileRequest,
        reply: Reply<Result<OpenedFile, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        if self.is_stopping() {
            self.close_created(&mut req);
            return reply.send(Err(CoherenceError::Stopping));
        }
        let k: Key = (req.session, req.identity);
        let wanted = if req.created.is_some() {
            Access {
                read: true,
                write: true,
            }
        } else {
            Access::wanted(req.flags)
        };
        let entry = match self.leases.get_or_insert(k, req.node_id, req.coverage) {
            Ok(e) => e,
            Err(oom) => {
                self.close_created(&mut req);
                return reply.send(Err(CoherenceError::Oom(oom)));
            }
        };
        entry.pin = Some(Arc::clone(&req.pinned));
        let current_access = entry.current_access();
        let widens = current_access.is_some_and(|m| !Access::of(m).covers(wanted));
        let effective = current_access
            .map(Access::of)
            .map_or(wanted, |e| e.and(wanted));
        let need = if self.wants_lease(k) {
            Need::Lease
        } else {
            Need::Open
        };
        if self.must_park_open(k, widens, ctx) {
            if widens {
                ignore_bool(self.need_sibling_give_way(k, effective.kind(), need, ctx));
            }
            return self.park_open(k, req, reply);
        }
        let direct = req.flags.contains(OFlags::DIRECT);
        let mut reply = reply;
        if !widens
            && self
                .lease(k)
                .is_some_and(|e| matches!(e.state, Ls::Recalling { .. } | Ls::Waiting { .. }))
        {
            let Some((next_req, next_reply)) =
                self.try_reuse_open(k, wanted, direct, req, reply, ctx)
            else {
                return;
            };
            req = next_req;
            reply = next_reply;
        }
        if self.need_sibling_give_way(k, effective.kind(), need, ctx) {
            return self.park_open(k, req, reply);
        }
        if !widens
            && self
                .lease(k)
                .is_some_and(|e| matches!(e.state, Ls::Open { fd: None, access } if Access::of(access).covers(wanted)))
            && let Some(fd) = self.adopt_retained_fd(k, wanted)
            && let Some(e) = self.lease_mut(k)
            && let Ls::Open { fd: slot, .. } = &mut e.state
        {
            e.fd_direct = FdDirect::of(fd.is_direct());
            *slot = Some(fd);
        }
        if let Some((req, reply)) = self.try_reuse_open(k, wanted, direct, req, reply, ctx) {
            self.spawn_open_fd(effective, direct, req, reply, ctx);
        }
    }

    pub(crate) fn wants_lease(&self, k: Key) -> bool {
        !self.is_stopping()
            && self.recalls.delivery(k.0) == Delivery::Possible
            && !self.delegations.has_server_writers(k.1)
            && self.lease(k).is_some_and(|e| {
                e.unleased.is_none()
                    && (e.coverage == Coverage::Immutable || self.signal_tid().is_some())
            })
    }

    fn must_park_open(&mut self, k: Key, widens: bool, ctx: &mut Ctx) -> bool {
        let Some(entry) = self.lease_mut(k) else {
            return false;
        };
        match entry.state {
            Ls::Held { .. } if widens => {
                entry.widening += 1;
                self.start_lease_recall(k, ctx);
                true
            }
            Ls::Recalling { for_delegation, .. }
                if widens || (for_delegation && entry.handles == 0) =>
            {
                entry.widening += 1;
                true
            }
            Ls::Waiting { failed: None, .. } if widens => true,
            Ls::Opening { .. } | Ls::Acquiring { .. } => true,
            _ => {
                entry.closing_for_give_way
                    || entry.probe_op.is_some()
                    || entry.reopen_op.is_some()
                    || entry.direct_flip_op.is_some()
            }
        }
    }

    pub(crate) fn need_sibling_give_way(
        &mut self,
        k: Key,
        need_kind: LeaseKind,
        need: Need,
        ctx: &mut Ctx,
    ) -> bool {
        if need_kind == LeaseKind::Write && self.recall_immutable_delegations_on(k.1, ctx) {
            return true;
        }
        self.leases
            .inner
            .siblings(k.1, k.0)
            .into_iter()
            .fold(false, |waiting, sib| {
                waiting | self.sibling_give_way((sib, k.1), need_kind, need, ctx)
            })
    }

    fn try_reuse_open(
        &mut self,
        k: Key,
        wanted: Access,
        direct: bool,
        mut req: OpenFileRequest,
        reply: Reply<Result<OpenedFile, CoherenceError>>,
        ctx: &mut Ctx,
    ) -> Option<(OpenFileRequest, Reply<Result<OpenedFile, CoherenceError>>)> {
        let wants_lease = self.wants_lease(k);
        let entry = self.lease(k)?;
        let reuse = match &entry.state {
            Ls::Held { lease, .. } | Ls::Recalling { lease, .. }
                if Access::of(lease.access).covers(wanted) =>
            {
                Some((lease.access, lease.fd.as_ref().map(Arc::clone), false))
            }
            Ls::Waiting { fd, access, .. } if Access::of(*access).covers(wanted) => {
                Some((*access, fd.as_ref().map(Arc::clone), false))
            }
            Ls::Open {
                fd: Some(fd),
                access,
            } if Access::of(*access).covers(wanted) => {
                Some((*access, Some(Arc::clone(fd)), wants_lease))
            }
            _ => None,
        };
        let Some((access, fd_opt, take_lease)) = reuse else {
            return Some((req, reply));
        };
        let transfer = if !direct {
            let Some(transfer) = entry.buffered_transfer() else {
                return Some((req, reply));
            };
            transfer
        } else if (entry.fd_direct.is_direct() && entry.direct_flip_op.is_none()
            || fd_opt.is_none())
            && let Some(transfer) = entry.direct_transfer
        {
            transfer
        } else {
            if entry.active_io > 0 || entry.direct_flip_op.is_some() {
                self.park_open(k, req, reply);
            } else {
                self.spawn_accept_direct(k, fd_opt, req, reply, ctx);
            }
            return None;
        };
        if take_lease && self.has_pending_give_up(k.1) {
            self.park_open(k, req, reply);
            return None;
        }
        self.close_created(&mut req);
        if take_lease && let Some(fd) = fd_opt {
            self.try_take_lease(k, fd, access, Some((transfer, reply)), ctx);
            return None;
        }
        if let Some(entry) = self.lease_mut(k) {
            let opened = entry.complete_open(transfer, access);
            self.idle.remove(IdleKey::Lease(k));
            reply.send(Ok(opened));
        }
        None
    }

    fn spawn_accept_direct(
        &mut self,
        key: Key,
        fd: Option<SharedFd>,
        req: OpenFileRequest,
        reply: Reply<Result<OpenedFile, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let op = self.leases.inner.next_seq();
        let fd_gen = self.lease(key).map_or(0, |e| e.fd_gen);
        if let Some(entry) = self.lease_mut(key) {
            entry.direct_flip_op = Some(op);
        }
        let pinned = Arc::clone(&req.pinned);
        let set_fd_direct = fd.is_some();
        self.run_in_pool(
            ctx,
            key.0.fair_key(),
            move || match fd {
                Some(fd) => {
                    let raw = fd.borrow().ok_or(Errno::BADF)?;
                    voidport_host::set_direct(raw, true)?;
                    fd.set_direct(true);
                    Transfer::of(raw, true).map_err(TransferError::as_errno)
                }
                None => Transfer::of(pinned.as_fd(), true).map_err(TransferError::as_errno),
            },
            move |result| {
                CoherenceMsg::AcceptDirectFinished(AcceptDirectDone {
                    key,
                    op,
                    fd_gen,
                    set_fd_direct,
                    req,
                    reply,
                    result,
                })
            },
        );
    }

    pub(crate) fn handle_accept_direct_finished(
        &mut self,
        mut done: AcceptDirectDone,
        ctx: &mut Ctx,
    ) {
        let (k, op) = (done.key, done.op);
        if self.lease(k).is_none_or(|e| e.direct_flip_op != Some(op)) {
            self.close_created(&mut done.req);
            done.reply.send(Err(CoherenceError::Stopping));
            return self.advance_stop(ctx);
        }
        if let Some(e) = self.lease_mut(k) {
            e.direct_flip_op = None;
        }
        let transfer = match pool_result(done.result) {
            Ok(transfer) => transfer,
            Err(err) => {
                self.close_created(&mut done.req);
                done.reply.send(Err(err));
                self.drain_parked_io(k, ctx);
                self.maybe_start_direct_flip(k, ctx);
                self.wake_identity(k.1, ctx);
                self.leases.prune(k);
                return self.advance_stop(ctx);
            }
        };
        if self.is_stopping() {
            self.close_created(&mut done.req);
            done.reply.send(Err(CoherenceError::Stopping));
            self.leases.prune(k);
            return self.advance_stop(ctx);
        }
        if let Some(e) = self.lease_mut(k) {
            if done.set_fd_direct && e.fd_gen == done.fd_gen && e.current_fd().is_some() {
                e.fd_direct = FdDirect::Direct;
            }
            e.record_transfer(transfer);
        }
        self.handle_open_file(done.req, done.reply, ctx);
        self.drain_parked_io(k, ctx);
        self.maybe_start_direct_flip(k, ctx);
        self.wake_identity(k.1, ctx);
        self.advance_stop(ctx);
    }

    fn spawn_open_fd(
        &mut self,
        effective: Access,
        direct: bool,
        mut req: OpenFileRequest,
        reply: Reply<Result<OpenedFile, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let key: Key = (req.session, req.identity);
        let op = self.leases.inner.next_seq();
        let (created, pinned) = (req.created.take(), Arc::clone(&req.pinned));
        let pre_transfer = req
            .transfer
            .filter(|t| !direct || t.is_direct())
            .map(|t| if direct { t } else { t.buffered() });
        let preopened = created.map(|fd| (fd, OFlags::RDWR)).or_else(|| {
            self.lease_mut(key).and_then(|e| {
                let matches = e
                    .probed_fd
                    .as_ref()
                    .is_some_and(|(_, acc)| Access::of(*acc).covers(effective));
                matches.then(|| e.probed_fd.take()).flatten()
            })
        });
        if let Some(entry) = self.lease_mut(key) {
            let prev = match std::mem::replace(&mut entry.state, Ls::Closed) {
                Ls::Open { fd, access } => OpeningPrev::Open { fd, access },
                Ls::Waiting {
                    fd,
                    access,
                    failed,
                    host_blocked,
                } => OpeningPrev::Waiting {
                    fd,
                    access,
                    failed,
                    host_blocked,
                },
                _ => OpeningPrev::Closed,
            };
            entry.state = Ls::Opening { op, prev };
        }
        if !direct
            && let Some(transfer) = pre_transfer
            && let Some((fd, access)) = preopened
        {
            return self.handle_open_fd_finished(
                OpenFdDone {
                    key,
                    op,
                    req,
                    reply,
                    result: Ok(Ok((fd, access, transfer))),
                },
                ctx,
            );
        }
        self.run_in_pool(
            ctx,
            key.0.fair_key(),
            move || {
                let (fd, access) = match preopened {
                    Some(pair) => pair,
                    None => open_nonblocking(pinned.as_fd(), effective)?,
                };
                if direct {
                    voidport_host::set_direct(fd.as_fd(), true)?;
                }
                let transfer = match pre_transfer {
                    Some(t) => t,
                    None => Transfer::of(fd.as_fd(), direct).map_err(TransferError::as_errno)?,
                };
                Ok((fd, access, transfer))
            },
            move |result| {
                CoherenceMsg::OpenFdFinished(OpenFdDone {
                    key,
                    op,
                    req,
                    reply,
                    result,
                })
            },
        );
    }

    pub(crate) fn handle_open_fd_finished(&mut self, done: OpenFdDone, ctx: &mut Ctx) {
        let (k, op) = (done.key, done.op);
        let prev = match self.lease_mut(k) {
            Some(e) if matches!(e.state, Ls::Opening { op: cur, .. } if cur == op) => {
                match std::mem::replace(&mut e.state, Ls::Closed) {
                    Ls::Opening { prev, .. } => prev,
                    _ => OpeningPrev::Closed,
                }
            }
            _ => {
                if let Ok(Ok((fd, _, _))) = done.result {
                    self.defer_close(fd);
                }
                done.reply.send(Err(CoherenceError::Stopping));
                return self.advance_stop(ctx);
            }
        };
        let (fd, access, transfer) = match pool_result(done.result) {
            Ok(opened) => opened,
            Err(CoherenceError::Errno(Errno::WOULDBLOCK)) => {
                self.restore_opening_prev(k, prev, ctx);
                let (wanted, pinned) =
                    (Access::wanted(done.req.flags), Arc::clone(&done.req.pinned));
                self.park_open(k, done.req, done.reply);
                self.start_probe_open(k, pinned, wanted, ctx);
                return self.wake_identity(k.1, ctx);
            }
            Err(err) => {
                self.restore_opening_prev(k, prev, ctx);
                return self.abort_open_fd(k, err, done.reply, ctx);
            }
        };
        if self.is_stopping() {
            self.defer_close(fd);
            if matches!(prev, OpeningPrev::Waiting { .. }) {
                self.drop_waiting_watch(k);
            }
            drop(prev);
            return self.abort_open_fd(k, CoherenceError::Stopping, done.reply, ctx);
        }
        drop(prev);
        let fd = self.wrap_fd(fd, transfer.is_direct(), k, ctx);
        let fd_gen = self.leases.inner.next_seq();
        if let Some(e) = self.lease_mut(k) {
            e.fd_gen = fd_gen;
            e.active_io = 0;
            e.fd_direct = FdDirect::of(transfer.is_direct());
            e.retained_fd = None;
            e.record_transfer(transfer);
        }
        let pending = Some((transfer, done.reply));
        if self.wants_lease(k) {
            self.try_take_lease(k, fd, access, pending, ctx);
        } else {
            self.finish_unleased_open(k, fd, access, pending, ctx);
        }
    }

    fn abort_open_fd(
        &mut self,
        k: Key,
        err: CoherenceError,
        reply: Reply<Result<OpenedFile, CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let io_err = match err {
            CoherenceError::IoPool(_) => CoherenceError::Errno(Errno::IO),
            other => other,
        };
        if self.is_stopping() || self.lease(k).is_none_or(|e| e.current_fd().is_none()) {
            if let Some(e) = self.lease_mut(k) {
                for io in e.parked_io.drain(..) {
                    io.reply.send(Err(io_err));
                }
            }
        } else {
            self.drain_parked_io(k, ctx);
            self.maybe_start_direct_flip(k, ctx);
        }
        reply.send(Err(err));
        self.sync_lease_idle(k);
        self.wake_identity(k.1, ctx);
        self.leases.prune(k);
        self.advance_stop(ctx);
    }

    pub(crate) fn restore_opening_prev(&mut self, k: Key, prev: OpeningPrev, ctx: &mut Ctx) {
        let Some((handles, cached, has_pf)) = self
            .lease(k)
            .map(|e| (e.handles, e.cached, e.has_page_fill_waiters()))
        else {
            return;
        };
        let mut drain = false;
        match prev {
            OpeningPrev::Closed => self.drop_waiting_watch(k),
            OpeningPrev::Open { fd, access } => {
                if handles > 0 {
                    drain = fd.is_some();
                    if let Some(e) = self.lease_mut(k) {
                        e.state = Ls::Open { fd, access };
                    }
                } else if let Some(fd) = fd {
                    self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, None, ctx);
                }
            }
            OpeningPrev::Waiting {
                fd,
                access,
                failed,
                host_blocked,
            } => {
                if handles == 0 {
                    self.drop_waiting_watch(k);
                    if let Some(fd) = fd {
                        self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, None, ctx);
                    }
                } else if cached > 0 || has_pf {
                    drain = fd.is_some() || failed.is_some();
                    if let Some(e) = self.lease_mut(k) {
                        e.state = Ls::Waiting {
                            fd,
                            access,
                            failed,
                            host_blocked,
                        };
                    }
                    if failed.is_none() {
                        if let Err(errno) =
                            self.install_watch(k, crate::actor_lease_watch::WaitingRetry::None, ctx)
                        {
                            if let Some(e) = self.lease_mut(k) {
                                e.cancel_close_retry();
                                if let Ls::Waiting { failed, .. } = &mut e.state {
                                    *failed = Some(errno);
                                }
                            }
                            drain = true;
                        }
                    } else {
                        self.drop_waiting_watch(k);
                    }
                } else {
                    self.drop_waiting_watch(k);
                    drain = fd.is_some();
                    if let Some(e) = self.lease_mut(k) {
                        e.state = Ls::Open { fd, access };
                    }
                }
            }
        }
        if drain {
            self.drain_parked_io(k, ctx);
        }
    }

    fn park_open(
        &mut self,
        k: Key,
        mut req: OpenFileRequest,
        reply: Reply<Result<OpenedFile, CoherenceError>>,
    ) {
        if let Some(e) = self.lease_mut(k) {
            match try_reserve_vec(&mut e.pending_opens, 1) {
                Ok(()) => {
                    e.pending_opens.push((req, reply));
                    return;
                }
                Err(oom) => {
                    self.close_created(&mut req);
                    tracing::error!(error = %oom, "OOM parking open request");
                    reply.send(Err(CoherenceError::Oom(oom)));
                    return;
                }
            }
        }
        self.close_created(&mut req);
        reply.send(Err(CoherenceError::Errno(Errno::BADF)));
    }

    pub(crate) fn drain_pending_opens(&mut self, k: Key, ctx: &mut Ctx) {
        let pending = self
            .lease_mut(k)
            .map(|e| std::mem::take(&mut e.pending_opens))
            .unwrap_or_default();
        for (req, reply) in pending {
            self.handle_open_file(req, reply, ctx);
        }
    }

    pub(crate) fn wake_identity(&mut self, identity: HostIdentity, ctx: &mut Ctx) {
        self.wake_identity_except(identity, None, ctx);
    }

    pub(crate) fn wake_identity_except(
        &mut self,
        id: HostIdentity,
        skip: Option<SessionId>,
        ctx: &mut Ctx,
    ) {
        self.try_complete_server_writes(id, ctx);
        let sessions = self.leases.inner.sessions_on(id);
        for &s in &sessions {
            self.drain_pending_opens((s, id), ctx);
        }
        for s in sessions {
            let k = (s, id);
            match self.lease(k).map(|e| {
                (
                    &e.state,
                    !e.parked_io.is_empty(),
                    e.has_page_fill_waiters(),
                    e.parked_io
                        .iter()
                        .any(|io| io.for_lock || (!io.cached && !io.for_page_fill)),
                )
            }) {
                Some(
                    (
                        Ls::Waiting {
                            fd: None, access, ..
                        },
                        _,
                        _,
                        true,
                    )
                    | (Ls::Open { fd: None, access }, true, _, _),
                ) => {
                    let access = *access;
                    if !self.need_sibling_give_way(k, Access::of(access).kind(), Need::Open, ctx) {
                        self.spawn_reopen_io(k, access, ctx);
                    }
                }
                Some((Ls::Acquiring { .. }, _, _, _)) if skip != Some(s) => {
                    if let Some(e) = self.lease_mut(k) {
                        e.retry_waiting = true;
                    }
                }
                Some((Ls::Waiting { .. }, _, _, _)) if skip != Some(s) => {
                    self.try_recover_waiting(k, ctx);
                }
                Some((
                    Ls::Open {
                        fd: Some(fd),
                        access,
                    },
                    _,
                    true,
                    _,
                )) if self.wants_lease(k) && !self.has_pending_give_up(id) => {
                    let (fd, access) = (Arc::clone(fd), *access);
                    if !self.need_sibling_give_way(k, Access::of(access).kind(), Need::Lease, ctx) {
                        self.try_take_lease(k, fd, access, None, ctx);
                    }
                }
                _ => {}
            }
        }
        self.drain_parked_dax_maps(id, ctx);
    }

    pub(crate) fn wake_session_page_fills(&mut self, s: SessionId, ctx: &mut Ctx) {
        for id in self.leases.inner.identities_of(s) {
            if self
                .lease((s, id))
                .is_some_and(crate::lease::FileEntry::has_page_fill_waiters)
            {
                self.wake_identity(id, ctx);
            }
        }
        self.drain_session_parked_dax_maps(s, ctx);
    }
}

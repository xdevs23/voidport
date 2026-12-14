// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_actor::Reply;
use voidport_host::{HostIdentity, LeaseKind};
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::recall::Grants;

use crate::actor::{CoherenceActor, ReleaseNotify, ReleaseOp};
use crate::actor_lease_watch::WaitingRetry;
use crate::idle::IdleKey;
use crate::lease::{LeaseReleaseParams, LeaseState as Ls};
use crate::msg::{Ctx, Key};
use crate::recalls::{RecallCovers, RecallSpec, RecallTarget, TrackedItem};
use crate::store::{SharedFd, ignore_bool, push_map_vec};
use crate::types::{
    Access, CoherenceError, Coverage, DaxWindowBackend, Need, NoticeSink, SessionId,
};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn has_sibling_waiters(&self, identity: HostIdentity, except: SessionId) -> bool {
        self.delegations.has_server_writers(identity)
            || self
                .leases
                .inner
                .sessions_slice(identity)
                .iter()
                .any(|&sib| {
                    sib != except
                        && self.lease((sib, identity)).is_some_and(|e| {
                            !e.pending_opens.is_empty()
                                || (!e.parked_io.is_empty() && e.current_fd().is_none())
                                || matches!(e.state, Ls::Waiting { failed: None, .. })
                        })
                })
    }

    fn arm_close_fd(&mut self, k: Key, fd: SharedFd, ctx: &mut Ctx) {
        fd.arm_give_way();
        if let Some(e) = self.lease_mut(k) {
            e.closing_for_give_way = true;
        }
        self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, None, ctx);
    }

    pub(crate) fn handle_close_handle(
        &mut self,
        k: Key,
        cached: bool,
        reply: Reply<()>,
        ctx: &mut Ctx,
    ) {
        let Some(e) = self.lease_mut(k) else {
            return reply.send(());
        };
        e.handles = e.handles.saturating_sub(1);
        if cached {
            e.cached = e.cached.saturating_sub(1);
        }
        if e.handles == 0 {
            e.pin = None;
            e.retained_fd = None;
        }
        let close_waiting =
            e.cached == 0 && !e.has_page_fill_waiters() && matches!(e.state, Ls::Waiting { .. });
        let release_idle = e.handles == 0 && matches!(e.state, Ls::Open { fd: Some(_), .. });
        if close_waiting {
            self.drop_waiting_watch(k);
            if let Some(e) = self.lease_mut(k)
                && let Ls::Waiting { fd, access, .. } = std::mem::replace(&mut e.state, Ls::Closed)
            {
                if e.handles > 0 {
                    e.state = Ls::Open { fd, access };
                } else if let Some(fd) = fd {
                    self.arm_close_fd(k, fd, ctx);
                }
            }
            self.release_pending_watch_give_ups_for_key(k, false, ctx);
            self.drain_parked_io(k, ctx);
            self.maybe_start_direct_flip(k, ctx);
        } else if release_idle
            && let Some(e) = self.lease_mut(k)
            && let Ls::Open { fd: Some(fd), .. } = std::mem::replace(&mut e.state, Ls::Closed)
        {
            self.arm_close_fd(k, fd, ctx);
        }
        self.sync_lease_idle(k);
        self.wake_identity(k.1, ctx);
        self.leases.prune(k);
        reply.send(());
        self.advance_stop(ctx);
    }

    pub(crate) fn sibling_give_way(
        &mut self,
        k: Key,
        need_kind: LeaseKind,
        need: Need,
        ctx: &mut Ctx,
    ) -> bool {
        let Some(entry) = self.lease(k) else {
            return false;
        };
        if entry.closing_for_give_way
            || (entry.active_io > 0
                && need == Need::Lease
                && entry.retained_fd.as_ref().is_some_and(|(acc, w)| {
                    w.strong_count() > 0
                        && (need_kind == LeaseKind::Write || Access::of(*acc).write)
                }))
        {
            return true;
        }
        if !entry.blocks_sibling(need, need_kind) {
            return false;
        }
        match &entry.state {
            Ls::Opening { .. } | Ls::Acquiring { .. } | Ls::Recalling { .. } => true,
            Ls::Held { .. } => {
                self.start_lease_recall(k, ctx);
                true
            }
            Ls::Open { fd: Some(_), .. } | Ls::Waiting { fd: Some(_), .. } => {
                self.close_unleased_for_give_way(k, ctx);
                true
            }
            _ => false,
        }
    }

    pub(crate) fn close_unleased_for_give_way(&mut self, k: Key, ctx: &mut Ctx) {
        self.idle.remove(IdleKey::Lease(k));
        let stopping = self.is_stopping();
        let Some(entry) = self.lease_mut(k) else {
            return;
        };
        let taken = match &mut entry.state {
            Ls::Open { fd, access } | Ls::Waiting { fd, access, .. } => {
                fd.take().map(|fd| (fd, *access))
            }
            _ => None,
        };
        if entry.handles == 0 && matches!(entry.state, Ls::Open { fd: None, .. }) {
            entry.state = Ls::Closed;
        }
        if let Some((fd, access)) = taken {
            if entry.handles > 0 && !stopping {
                entry.retained_fd = Some((access, Arc::downgrade(&fd)));
            } else {
                entry.retained_fd = None;
            }
            self.arm_close_fd(k, fd, ctx);
        }
    }

    pub(crate) fn handle_give_way_external(
        &mut self,
        file: HostIdentity,
        kind: LeaseKind,
        ctx: &mut Ctx,
    ) {
        let sessions = self.leases.inner.sessions_on(file);
        self.with_bulk_releases(ctx, |actor, ctx| {
            for session in sessions {
                let key = (session, file);
                let should_close = actor.lease(key).is_some_and(|entry| {
                    !entry.closing_for_give_way
                        && matches!(
                            entry.state,
                            Ls::Open {
                                fd: Some(_),
                                access,
                            } | Ls::Waiting {
                                fd: Some(_),
                                access,
                                ..
                            } if kind == LeaseKind::Write
                                || Access::of(access).kind() == LeaseKind::Write
                        )
                });
                if should_close {
                    actor.close_unleased_for_give_way(key, ctx);
                }
            }
        });
    }

    pub(crate) fn handle_give_way_closed(&mut self, k: Key, ctx: &mut Ctx) {
        if let Some(e) = self.lease_mut(k) {
            e.closing_for_give_way = false;
        }
        self.clear_host_blocked(k.1);
        self.wake_identity(k.1, ctx);
        self.leases.prune(k);
        self.advance_stop(ctx);
    }

    pub(crate) fn start_lease_recall(&mut self, k: Key, ctx: &mut Ctx) {
        let Some(node_id) = self
            .lease(k)
            .filter(|e| matches!(e.state, Ls::Held { .. }))
            .map(|e| e.node_id)
        else {
            return;
        };
        self.idle.remove(IdleKey::Lease(k));
        let spec = RecallSpec {
            session: k.0,
            node_id,
            covers: RecallCovers::Grants(Grants::PAGES),
            target: RecallTarget::Lease(k),
        };
        let Ok(recall_id) = self
            .recalls
            .open_recall(spec, &self.sink, ctx, ctx.weak_self())
        else {
            ignore_bool(self.teardown_lease(k, true, None, ctx));
            return;
        };
        if let Some(e) = self.lease_mut(k)
            && let Ls::Held { lease, .. } = std::mem::replace(&mut e.state, Ls::Closed)
        {
            e.state = Ls::Recalling {
                lease,
                recall_id,
                for_delegation: false,
            };
        }
    }

    pub(crate) fn settle_lease_recall(
        &mut self,
        k: Key,
        recall_id: u64,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) -> bool {
        if self.lease(k).is_some_and(
            |e| matches!(e.state, Ls::Recalling { recall_id: cur, .. } if cur == recall_id),
        ) {
            let released = self.teardown_lease(k, false, evict_id, ctx);
            self.advance_stop(ctx);
            released
        } else {
            false
        }
    }

    fn retain_fd_if_active(&mut self, k: Key, active: bool, access: OFlags, fd: &SharedFd) {
        if active && let Some(e) = self.lease_mut(k) {
            e.retained_fd = Some((access, Arc::downgrade(fd)));
        }
    }

    fn set_post_teardown_state(
        &mut self,
        k: Key,
        fd: Option<SharedFd>,
        access: OFlags,
        lapsed_cached: bool,
    ) {
        if let Some(e) = self.lease_mut(k) {
            e.state = if lapsed_cached {
                Ls::Waiting {
                    fd,
                    access,
                    failed: Some(Errno::IO),
                    host_blocked: false,
                }
            } else {
                Ls::Open { fd, access }
            };
        }
    }

    pub(crate) fn teardown_lease(
        &mut self,
        k: Key,
        lapsed: bool,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) -> bool {
        let Some(entry) = self.lease_mut(k) else {
            return false;
        };
        let (lease, cancel_rid) = match std::mem::replace(&mut entry.state, Ls::Closed) {
            Ls::Held { lease, .. } if lapsed => (lease, None),
            Ls::Recalling {
                lease, recall_id, ..
            } => (lease, lapsed.then_some(recall_id)),
            other => {
                entry.state = other;
                return false;
            }
        };
        let (coverage, handles, cached) = (entry.coverage, entry.handles, entry.cached);
        let widening = std::mem::take(&mut entry.widening);
        self.leases.unregister_fd(lease.registered_fd);
        self.recalls.untrack(k.0, TrackedItem::Lease(k.1));
        self.idle.remove(IdleKey::Lease(k));
        if let Some(rid) = cancel_rid
            && self.recalls.cancel_recall(k.0, rid)
        {
            self.wake_session_page_fills(k.0, ctx);
        }
        let active = handles > 0 && !self.is_stopping();
        let arm_gw = lapsed || widening > 0 || !active || self.has_sibling_waiters(k.1, k.0);
        let will_wait =
            !lapsed && active && coverage == Coverage::HostLease && cached > 0 && widening == 0;
        let (mut kept_fd, mut released) = (None, false);
        if let Some(fd) = lease.fd {
            if coverage == Coverage::HostLease {
                let keep_fd = !arm_gw && active;
                if keep_fd {
                    kept_fd = Some(Arc::clone(&fd));
                } else {
                    self.retain_fd_if_active(k, active, lease.access, &fd);
                    if arm_gw {
                        fd.arm_give_way();
                        if let Some(e) = self.lease_mut(k) {
                            e.closing_for_give_way = true;
                        }
                    }
                }
                if will_wait {
                    self.enter_waiting_state(
                        k,
                        kept_fd.take(),
                        lease.access,
                        WaitingRetry::None,
                        false,
                        ctx,
                    );
                }
                released = self.release_or_defer_for_watch(
                    will_wait && keep_fd,
                    LeaseReleaseParams {
                        key: k,
                        kind: lease.kind,
                        fd,
                        keep_fd,
                        evict_id,
                    },
                    ctx,
                );
            } else if !lapsed && active {
                self.set_post_teardown_state(k, Some(fd), lease.access, false);
            } else {
                self.retain_fd_if_active(k, active, lease.access, &fd);
                self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, evict_id, ctx);
                released = true;
            }
        } else if will_wait {
            self.enter_waiting_state(k, None, lease.access, WaitingRetry::None, false, ctx);
        }
        if !will_wait && active && (lapsed || coverage == Coverage::HostLease) {
            self.set_post_teardown_state(k, kept_fd, lease.access, lapsed && cached > 0);
        }
        self.drain_parked_io(k, ctx);
        self.maybe_start_direct_flip(k, ctx);
        self.sync_lease_idle(k);
        self.wake_identity_except(k.1, Some(k.0), ctx);
        self.leases.prune(k);
        released
    }

    pub(crate) fn disconnect_lease(
        &mut self,
        k: Key,
        linger: bool,
        ctx: &mut Ctx,
    ) -> Option<(LeaseKind, SharedFd)> {
        self.drop_waiting_watch(k);
        self.release_pending_watch_give_ups_for_key(k, true, ctx);
        self.idle.remove(IdleKey::Lease(k));
        self.recalls.untrack(k.0, TrackedItem::Lease(k.1));
        let e = self.lease_mut(k)?;
        e.fail_parked(CoherenceError::Stopping);
        (e.handles, e.cached, e.widening) = (0, 0, 0);
        (e.fd_gen, e.active_io, e.direct_flip_op) = (0, 0, None);
        (e.pin, e.unleased, e.probe_op, e.reopen_op) = (None, None, None, None);
        let probed_fd = e.probed_fd.take().map(|(fd, _)| fd);
        e.retained_fd = None;
        let coverage = e.coverage;
        let mut lingering = None;
        let prev_state = std::mem::replace(&mut e.state, Ls::Closed);
        if let Some(fd) = probed_fd {
            self.defer_close(fd);
        }
        match prev_state {
            Ls::Opening { prev, .. } => {
                if let Some(fd) = prev.into_fd() {
                    self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, None, ctx);
                }
            }
            Ls::Open { fd: Some(fd), .. } | Ls::Waiting { fd: Some(fd), .. } => {
                fd.arm_give_way();
                self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, None, ctx);
            }
            Ls::Acquiring {
                fd,
                registered_fd,
                kind,
                ..
            } => {
                self.leases.unregister_fd(registered_fd);
                fd.arm_give_way();
                ignore_bool(self.release_lease_fd_respecting_dax(
                    LeaseReleaseParams::drop_now(k, kind, fd),
                    ctx,
                ));
            }
            Ls::Held { lease, .. } | Ls::Recalling { lease, .. } => {
                self.leases.unregister_fd(lease.registered_fd);
                if let Some(fd) = lease.fd {
                    if coverage == Coverage::HostLease {
                        if linger {
                            lingering = Some((lease.kind, fd));
                        } else {
                            fd.arm_give_way();
                            ignore_bool(self.release_lease_fd_respecting_dax(
                                LeaseReleaseParams::drop_now(k, lease.kind, fd),
                                ctx,
                            ));
                        }
                    } else {
                        fd.arm_give_way();
                        self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, None, ctx);
                    }
                }
            }
            _ => {}
        }
        self.wake_identity(k.1, ctx);
        self.leases.prune(k);
        lingering
    }

    fn release_or_defer_for_watch(
        &mut self,
        defer_for_watch: bool,
        params: LeaseReleaseParams,
        ctx: &mut Ctx,
    ) -> bool {
        if defer_for_watch && self.leases.watch_installing.contains(&params.key.1) {
            match self.leases.push_watch_give_up(params.key.1, params) {
                Ok(()) => true,
                Err(params) => {
                    tracing::error!("OOM deferring lease give_up until inotify watch installs");
                    self.release_lease_fd_respecting_dax(params, ctx)
                }
            }
        } else {
            self.release_lease_fd_respecting_dax(params, ctx)
        }
    }

    fn release_deferred_watch_give_up(
        &mut self,
        mut params: LeaseReleaseParams,
        force_drop: bool,
        ctx: &mut Ctx,
    ) {
        if force_drop {
            params.keep_fd = false;
            params.fd.arm_give_way();
        } else if params.keep_fd
            && !self.lease(params.key).is_some_and(|e| {
                e.current_fd()
                    .is_some_and(|cur| Arc::ptr_eq(cur, &params.fd))
            })
        {
            params.keep_fd = false;
        }
        let evict_id = params.evict_id;
        if !self.release_lease_fd_respecting_dax(params, ctx) {
            self.complete_evict_release(evict_id, false, ctx);
        }
    }

    pub(crate) fn release_pending_watch_give_ups_on(&mut self, id: HostIdentity, ctx: &mut Ctx) {
        while let Some(params) = self.leases.pop_watch_give_up_on(id) {
            self.release_deferred_watch_give_up(params, false, ctx);
        }
    }

    pub(crate) fn release_pending_watch_give_ups_for_key(
        &mut self,
        k: Key,
        force_drop: bool,
        ctx: &mut Ctx,
    ) {
        while let Some(params) = self.leases.pop_watch_give_up_for_key(k) {
            self.release_deferred_watch_give_up(params, force_drop, ctx);
        }
    }

    pub(crate) fn release_all_pending_watch_give_ups(&mut self, force_drop: bool, ctx: &mut Ctx) {
        self.with_bulk_releases(ctx, |actor, ctx| {
            while let Some(id) = actor.leases.pending_watch_give_ups.keys().next().copied() {
                while let Some(params) = actor.leases.pop_watch_give_up_on(id) {
                    actor.release_deferred_watch_give_up(params, force_drop, ctx);
                }
            }
        });
    }

    pub(crate) fn release_lease_fd_respecting_dax(
        &mut self,
        params: LeaseReleaseParams,
        ctx: &mut Ctx,
    ) -> bool {
        let LeaseReleaseParams {
            key: k,
            kind,
            fd,
            keep_fd,
            evict_id,
        } = params;
        if kind == LeaseKind::Write {
            self.unmap_matching(|s| s.key == k && s.access == WindowAccess::ReadWrite, ctx);
            if self.dax.has_slot_matching(k.1, |s| {
                s.key.0 == k.0 && s.access == WindowAccess::ReadWrite
            }) {
                if push_map_vec(&mut self.leases.pending_write_give_ups, k, fd).is_err() {
                    tracing::error!("OOM deferring write lease give_up until writable DAX unmaps");
                }
                return false;
            }
        }
        let op = if keep_fd {
            ReleaseOp::GiveUpLeaseKeepFd
        } else {
            ReleaseOp::GiveUpLease
        };
        self.release_host_fd(
            k.0,
            fd,
            op,
            Some(ReleaseNotify::LeaseGiveUp(k)),
            evict_id,
            ctx,
        );
        true
    }
}

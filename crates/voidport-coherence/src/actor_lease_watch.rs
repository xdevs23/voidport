// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{IoPoolError, try_push_vec, try_reserve_map, try_vec_with_capacity};
use voidport_host::{Closed, HostIdentity, LeaseKind, WatchId};

use crate::actor::{CoherenceActor, ReleaseOp};
use crate::actor_lease_io::drain_entry_parked_io;
use crate::lease::{
    FdDirect, FileEntry, LeaseState as Ls, OpeningPrev, open_blocking, open_nonblocking,
};
use crate::msg::{CoherenceMsg, Ctx, Key, pool_result, send_to};
use crate::shard::WatchCmd;
use crate::store::{
    SessionSet, SharedFd, del_map, del_set, insert_session_map, put_map, put_set,
    remove_session_map, try_reserve_set,
};
use crate::types::{
    Access, CoherenceError, Coverage, DaxWindowBackend, Need, NoticeSink, SessionId,
};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum WaitingRetry {
    None,
    OnFreshWatch,
    Now,
}

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn adopt_retained_fd(&mut self, k: Key, wanted: Access) -> Option<SharedFd> {
        let e = self.lease_mut(k)?;
        let (ret_access, weak) = e.retained_fd.take()?;
        let fd = weak.upgrade()?;
        if !Access::of(ret_access).covers(wanted) {
            e.retained_fd = Some((ret_access, weak));
            return None;
        }
        fd.disarm_wake_only();
        Some(fd)
    }

    pub(crate) fn spawn_reopen_io(&mut self, k: Key, access: OFlags, ctx: &mut Ctx) {
        if self
            .lease(k)
            .is_none_or(|e| e.reopen_op.is_some() || e.closing_for_give_way)
        {
            return;
        }
        if let Some(shared) = self.adopt_retained_fd(k, Access::of(access)) {
            let ret_direct = FdDirect::of(shared.is_direct());
            let is_waiting = self.lease_mut(k).is_some_and(|e| match &mut e.state {
                Ls::Open { fd: slot, .. } => {
                    *slot = Some(shared);
                    e.fd_direct = ret_direct;
                    false
                }
                Ls::Waiting { fd: slot, .. } => {
                    *slot = Some(shared);
                    e.fd_direct = ret_direct;
                    true
                }
                _ => false,
            });
            self.drain_parked_io(k, ctx);
            self.maybe_start_direct_flip(k, ctx);
            self.drain_parked_dax_maps(k.1, ctx);
            if is_waiting {
                self.try_recover_waiting(k, ctx);
            } else if self.lease(k).is_some_and(FileEntry::has_page_fill_waiters)
                && self.wants_lease(k)
                && !self.has_pending_give_up(k.1)
                && let Some((fd, acc)) = self.lease(k).and_then(|e| match &e.state {
                    Ls::Open {
                        fd: Some(fd),
                        access,
                    } => Some((Arc::clone(fd), *access)),
                    _ => None,
                })
                && !self.need_sibling_give_way(k, Access::of(acc).kind(), Need::Lease, ctx)
            {
                self.try_take_lease(k, fd, acc, None, ctx);
            }
            return;
        }
        let acc = Access::of(access);
        let preopened = self.lease_mut(k).and_then(|e| {
            let matches = e
                .probed_fd
                .as_ref()
                .is_some_and(|(_, got)| Access::of(*got).covers(acc));
            matches
                .then(|| e.probed_fd.take())
                .flatten()
                .map(|(fd, _)| fd)
        });
        if let Some(fd) = preopened {
            let op = self.leases.inner.next_seq();
            if let Some(e) = self.lease_mut(k) {
                e.reopen_op = Some(op);
            }
            return self.handle_reopen_io_finished(k, op, access, Ok(Ok(fd)), ctx);
        }
        let Some(pinned) = self.lease_mut(k).and_then(|e| {
            e.pin.as_ref().map(Arc::clone).or_else(|| {
                e.fail_parked(CoherenceError::Errno(Errno::BADF));
                None
            })
        }) else {
            return;
        };
        let op = self.leases.inner.next_seq();
        if let Some(e) = self.lease_mut(k) {
            e.reopen_op = Some(op);
        }
        self.run_in_pool(
            ctx,
            k.0.fair_key(),
            move || open_nonblocking(pinned.as_fd(), acc).map(|(fd, _)| fd),
            move |result| CoherenceMsg::ReopenIoFinished(k, op, access, result),
        );
    }

    pub(crate) fn handle_reopen_io_finished(
        &mut self,
        k: Key,
        op: u64,
        access: OFlags,
        result: Result<Result<OwnedFd, Errno>, IoPoolError>,
        ctx: &mut Ctx,
    ) {
        if self.lease(k).is_none_or(|e| e.reopen_op != Some(op)) {
            if let Ok(Ok(fd)) = result {
                self.defer_close(fd);
            }
            return self.advance_stop(ctx);
        }
        if let Some(e) = self.lease_mut(k) {
            e.reopen_op = None;
        }
        let fd = match pool_result(result) {
            Ok(fd) => fd,
            Err(CoherenceError::Errno(Errno::WOULDBLOCK)) => {
                if let Some(p) = self.lease(k).and_then(|e| e.pin.as_ref().map(Arc::clone)) {
                    self.start_probe_open(k, p, Access::of(access), ctx);
                }
                return;
            }
            Err(err) => {
                if let Some(e) = self.lease_mut(k) {
                    e.fail_parked(err);
                }
                self.wake_identity(k.1, ctx);
                return self.advance_stop(ctx);
            }
        };
        if self.is_stopping() || self.lease(k).is_none_or(|e| e.handles == 0) {
            self.defer_close(fd);
            if let Some(e) = self.lease_mut(k) {
                e.fail_parked(CoherenceError::Stopping);
            }
            self.leases.prune(k);
            return self.advance_stop(ctx);
        }
        let shared = self.wrap_fd(fd, false, k, ctx);
        let fd_gen = self.leases.inner.next_seq();
        let is_waiting = self.lease_mut(k).is_some_and(|e| match &mut e.state {
            Ls::Open { fd: slot, .. } => {
                *slot = Some(shared);
                (e.fd_gen, e.active_io, e.fd_direct, e.retained_fd) =
                    (fd_gen, 0, FdDirect::Buffered, None);
                false
            }
            Ls::Waiting { fd: slot, .. } => {
                *slot = Some(shared);
                (e.fd_gen, e.active_io, e.fd_direct, e.retained_fd) =
                    (fd_gen, 0, FdDirect::Buffered, None);
                true
            }
            _ => false,
        });
        self.drain_parked_io(k, ctx);
        self.maybe_start_direct_flip(k, ctx);
        if is_waiting {
            self.try_recover_waiting(k, ctx);
        }
        self.wake_identity(k.1, ctx);
        self.advance_stop(ctx);
    }

    pub(crate) fn start_probe_open(
        &mut self,
        k: Key,
        pinned: Arc<OwnedFd>,
        access: Access,
        ctx: &mut Ctx,
    ) {
        if self.lease(k).is_none_or(|e| e.probe_op.is_some()) {
            return;
        }
        let op = self.leases.inner.next_seq();
        if let Some(e) = self.lease_mut(k) {
            e.probe_op = Some(op);
        }
        self.break_opens_in_flight += 1;
        self.run_in_pool(
            ctx,
            k.0.fair_key(),
            move || open_blocking(pinned.as_fd(), access),
            move |res| {
                let outcome = match res {
                    Ok(Ok(pair)) => Ok(pair),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(Errno::IO),
                };
                CoherenceMsg::ProbeFinished(k, op, outcome)
            },
        );
    }

    pub(crate) fn handle_probe_finished(
        &mut self,
        k: Key,
        op: u64,
        result: Result<(OwnedFd, OFlags), Errno>,
        ctx: &mut Ctx,
    ) {
        self.break_opens_in_flight = self.break_opens_in_flight.saturating_sub(1);
        let stopping = self.is_stopping();
        let Some(entry) = self.lease_mut(k).filter(|e| e.probe_op == Some(op)) else {
            if let Ok((fd, _)) = result {
                self.defer_close(fd);
            }
            return self.advance_stop(ctx);
        };
        entry.probe_op = None;
        match result {
            Err(errno) => {
                entry.fail_parked(CoherenceError::Errno(errno));
                self.leases.prune(k);
            }
            Ok((fd, access)) => {
                if stopping {
                    self.defer_close(fd);
                } else {
                    let old = entry.probed_fd.replace((fd, access));
                    if let Some((old_fd, _)) = old {
                        self.defer_close(old_fd);
                    }
                    self.wake_identity(k.1, ctx);
                    if let Some(leftover) = self.lease_mut(k).and_then(|e| e.probed_fd.take()) {
                        self.defer_close(leftover.0);
                    }
                }
            }
        }
        self.advance_stop(ctx);
    }

    pub(crate) fn clear_host_blocked(&mut self, identity: HostIdentity) {
        for session in self.leases.inner.sessions_on(identity) {
            if let Some(entry) = self.lease_mut((session, identity))
                && let Ls::Waiting { host_blocked, .. } = &mut entry.state
            {
                *host_blocked = false;
            }
        }
    }

    pub(crate) fn enter_waiting_state(
        &mut self,
        k: Key,
        fd: Option<SharedFd>,
        access: OFlags,
        retry: WaitingRetry,
        host_blocked: bool,
        ctx: &mut Ctx,
    ) {
        if let Some(e) = self.lease_mut(k) {
            e.state = Ls::Waiting {
                fd,
                access,
                failed: None,
                host_blocked,
            };
        }
        if let Err(errno) = self.install_watch(k, retry, ctx) {
            if let Some(e) = self.lease_mut(k) {
                e.cancel_close_retry();
                if let Ls::Waiting { failed, .. } = &mut e.state {
                    *failed = Some(errno);
                }
            }
            self.drain_parked_io(k, ctx);
            return;
        }
        if retry == WaitingRetry::Now && !self.has_sibling_waiters(k.1, k.0) && !self.is_stopping()
        {
            if let Some(e) = self.lease_mut(k)
                && let Ls::Waiting { host_blocked, .. } = &mut e.state
            {
                *host_blocked = false;
            }
            self.try_recover_waiting(k, ctx);
        }
    }

    pub(crate) fn install_watch(
        &mut self,
        k: Key,
        retry: WaitingRetry,
        ctx: &mut Ctx,
    ) -> Result<(), Errno> {
        insert_session_map(&mut self.leases.watch_waiters, k.1, k.0).map_err(|_| Errno::NOMEM)?;
        if self.leases.watch_of.contains_key(&k.1) || self.leases.watch_installing.contains(&k.1) {
            return Ok(());
        }
        let Some((pin, kind)) = self.lease(k).and_then(|e| {
            let kind = e
                .current_access()
                .map_or(LeaseKind::Read, |a| Access::of(a).kind());
            Some((Arc::clone(e.pin.as_ref()?), kind))
        }) else {
            remove_session_map(&mut self.leases.watch_waiters, &k.1, k.0);
            return Err(Errno::BADF);
        };
        let Some(watch_tx) = self.watch_tx().cloned() else {
            remove_session_map(&mut self.leases.watch_waiters, &k.1, k.0);
            return Err(Errno::IO);
        };
        if try_reserve_set(&mut self.leases.watch_installing, 1).is_err() {
            remove_session_map(&mut self.leases.watch_waiters, &k.1, k.0);
            return Err(Errno::NOMEM);
        }
        put_set(&mut self.leases.watch_installing, k.1);
        let (reply_tx, reply_rx) = oneshot::channel();
        if watch_tx
            .send(WatchCmd::Add {
                shard_id: self.shard_id,
                pin,
                kind,
                reply: reply_tx,
            })
            .is_err()
        {
            del_set(&mut self.leases.watch_installing, &k.1);
            remove_session_map(&mut self.leases.watch_waiters, &k.1, k.0);
            return Err(Errno::IO);
        }
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = reply_rx.await.unwrap_or(Err(Errno::IO));
            send_to(
                &weak,
                CoherenceMsg::WatchInstalled {
                    key: k,
                    kind,
                    retry,
                    result,
                },
            );
        });
        Ok(())
    }

    pub(crate) fn handle_watch_installed(
        &mut self,
        k: Key,
        kind: LeaseKind,
        retry: WaitingRetry,
        result: Result<WatchId, Errno>,
        ctx: &mut Ctx,
    ) {
        del_set(&mut self.leases.watch_installing, &k.1);
        self.release_pending_watch_give_ups_on(k.1, ctx);
        let watch = match result {
            Ok(watch) => watch,
            Err(errno) => {
                self.fail_waiting_watch_on(k.1, errno, ctx);
                return;
            }
        };
        if !self.leases.watch_waiters.contains_key(&k.1) {
            self.send_unwatch(watch, kind);
            return;
        }
        if try_reserve_map(&mut self.leases.watch_of, 1).is_err()
            || try_reserve_map(&mut self.leases.by_watch, 1).is_err()
        {
            self.send_unwatch(watch, kind);
            self.fail_waiting_watch_on(k.1, Errno::NOMEM, ctx);
            return;
        }
        put_map(&mut self.leases.watch_of, k.1, (watch, kind));
        put_map(&mut self.leases.by_watch, watch, k.1);
        if retry == WaitingRetry::OnFreshWatch
            && !self.has_sibling_waiters(k.1, k.0)
            && !self.is_stopping()
        {
            if let Some(e) = self.lease_mut(k)
                && let Ls::Waiting {
                    failed,
                    host_blocked,
                    ..
                } = &mut e.state
            {
                *host_blocked = false;
                if failed.is_none() {
                    e.arm_close_retry();
                }
            }
            self.try_recover_waiting(k, ctx);
        }
    }

    fn fail_waiting_watch_on(&mut self, id: HostIdentity, errno: Errno, ctx: &mut Ctx) {
        if let Some(waiters) = self.leases.watch_waiters.remove(&id) {
            for &s in waiters.as_slice() {
                let k = (s, id);
                if let Some(e) = self.lease_mut(k) {
                    e.cancel_close_retry();
                    if let Ls::Waiting { failed, .. } = &mut e.state {
                        *failed = Some(errno);
                    }
                }
                self.drain_parked_io(k, ctx);
            }
        }
        self.drain_parked_dax_maps(id, ctx);
    }

    fn send_unwatch(&self, watch: WatchId, kind: LeaseKind) {
        if let Some(tx) = self.watch_tx()
            && tx.send(WatchCmd::Remove { watch, kind }).is_err()
        {
            tracing::trace!("coherence break bridge watch channel closed before unwatch");
        }
    }

    pub(crate) fn drop_waiting_watch(&mut self, k: Key) {
        if let Some(e) = self.lease_mut(k) {
            e.cancel_close_retry();
        }
        remove_session_map(&mut self.leases.watch_waiters, &k.1, k.0);
        if !self.leases.watch_waiters.contains_key(&k.1)
            && let Some((watch, kind)) = self.leases.watch_of.remove(&k.1)
        {
            del_map(&mut self.leases.by_watch, &watch);
            self.send_unwatch(watch, kind);
        }
    }

    fn has_give_up_in_flight(&self, id: HostIdentity) -> bool {
        self.leases.inner.sessions_slice(id).iter().any(|&s| {
            self.leases.pending_write_give_ups.contains_key(&(s, id))
                || self
                    .lease((s, id))
                    .is_some_and(|e| e.give_ups_in_flight > 0)
        })
    }

    pub(crate) fn has_pending_give_up(&self, id: HostIdentity) -> bool {
        self.leases.pending_watch_give_ups.contains_key(&id) || self.has_give_up_in_flight(id)
    }

    fn wake_retry_waiting(&mut self, id: HostIdentity, ctx: &mut Ctx) {
        if self.is_stopping() {
            return;
        }
        while !self.has_pending_give_up(id) {
            let Some(session) = self
                .leases
                .inner
                .sessions_slice(id)
                .iter()
                .copied()
                .find(|&s| {
                    self.lease((s, id)).is_some_and(|e| {
                        e.retry_waiting && matches!(e.state, Ls::Waiting { failed: None, .. })
                    })
                })
            else {
                break;
            };
            let k = (session, id);
            if let Some(e) = self.lease_mut(k) {
                e.retry_waiting = false;
            }
            self.try_recover_waiting(k, ctx);
        }
    }

    pub(crate) fn wake_give_up_waiters(&mut self, id: HostIdentity, ctx: &mut Ctx) {
        self.wake_retry_waiting(id, ctx);
        let mut after = None;
        while !self.is_stopping() && !self.has_pending_give_up(id) {
            let Some(session) = self
                .leases
                .inner
                .sessions_slice(id)
                .iter()
                .copied()
                .filter(|&s| after.is_none_or(|prev| s > prev))
                .min()
            else {
                break;
            };
            after = Some(session);
            let k = (session, id);
            if self
                .lease(k)
                .is_some_and(|e| matches!(e.state, Ls::Open { .. }) && !e.pending_opens.is_empty())
            {
                self.drain_pending_opens(k, ctx);
            }
            if !self.is_stopping()
                && !self.has_pending_give_up(id)
                && self.wants_lease(k)
                && let Some((fd, access)) = self.lease(k).and_then(|e| {
                    if !e.has_page_fill_waiters() {
                        return None;
                    }
                    match &e.state {
                        Ls::Open {
                            fd: Some(fd),
                            access,
                        } => Some((Arc::clone(fd), *access)),
                        _ => None,
                    }
                })
                && !self.need_sibling_give_way(k, Access::of(access).kind(), Need::Lease, ctx)
            {
                self.try_take_lease(k, fd, access, None, ctx);
            }
        }
    }

    pub(crate) fn try_recover_waiting(&mut self, k: Key, ctx: &mut Ctx) {
        if self.is_stopping() || !self.wants_lease(k) {
            return;
        }
        let Some((fd_opt, access, has_parked_io)) = self.lease(k).and_then(|e| {
            if e.closing_for_give_way || e.reopen_op.is_some() || e.probe_op.is_some() {
                return None;
            }
            let Ls::Waiting {
                fd,
                access,
                failed: None,
                ..
            } = &e.state
            else {
                return None;
            };
            Some((
                fd.as_ref().map(Arc::clone),
                *access,
                !e.parked_io.is_empty(),
            ))
        }) else {
            return;
        };
        let kind = Access::of(access).kind();
        let blocked = if has_parked_io {
            self.need_sibling_give_way(k, kind, Need::Lease, ctx)
        } else {
            self.has_sibling_waiters(k.1, k.0)
                || self.leases.inner.sessions_slice(k.1).iter().any(|&sib| {
                    sib != k.0
                        && self
                            .lease((sib, k.1))
                            .is_some_and(|e| e.blocks_sibling(Need::Lease, kind))
                })
        };
        if blocked {
            if let Some(e) = self.lease_mut(k) {
                e.cancel_close_retry();
            }
            return;
        }
        if self.has_pending_give_up(k.1) {
            if let Some(e) = self.lease_mut(k) {
                e.retry_waiting = true;
            }
            return;
        }
        match fd_opt {
            Some(fd) => {
                if let Some(e) = self.lease_mut(k) {
                    e.retry_waiting = false;
                }
                self.try_take_lease(k, fd, access, None, ctx);
            }
            None => self.spawn_reopen_io(k, access, ctx),
        }
    }

    fn for_each_watch_waiter(
        &mut self,
        id: HostIdentity,
        mut visit: impl FnMut(&mut Self, SessionId, &mut Ctx),
        ctx: &mut Ctx,
    ) {
        let slice = self
            .leases
            .watch_waiters
            .get(&id)
            .map_or(&[][..], SessionSet::as_slice);
        if let Ok(mut sessions) = try_vec_with_capacity::<SessionId>(slice.len()) {
            sessions.extend_from_slice(slice);
            for s in sessions {
                visit(self, s, ctx);
            }
            return;
        }
        let mut after = None;
        while let Some(s) = self
            .leases
            .watch_waiters
            .get(&id)
            .and_then(|set| set.next_after(after))
        {
            after = Some(s);
            visit(self, s, ctx);
        }
    }

    fn reinstall_lost_watch_on(&mut self, id: HostIdentity, ctx: &mut Ctx) {
        self.for_each_watch_waiter(
            id,
            |actor, s, ctx| {
                let k = (s, id);
                if actor
                    .lease(k)
                    .is_some_and(|e| matches!(e.state, Ls::Waiting { failed: None, .. }))
                    && let Err(errno) = actor.install_watch(k, WaitingRetry::OnFreshWatch, ctx)
                {
                    if let Some(e) = actor.lease_mut(k) {
                        e.cancel_close_retry();
                        if let Ls::Waiting { failed, .. } = &mut e.state {
                            *failed = Some(errno);
                        }
                    }
                    actor.drain_parked_io(k, ctx);
                    actor.drain_parked_dax_maps(id, ctx);
                    return;
                }
                if let Some(e) = actor.lease_mut(k) {
                    if matches!(e.state, Ls::Acquiring { .. }) {
                        e.retry_waiting = true;
                    } else if let Ls::Waiting { host_blocked, .. } = &mut e.state {
                        *host_blocked = false;
                    }
                }
                actor.try_recover_waiting(k, ctx);
            },
            ctx,
        );
    }

    fn wake_watch_waiters_on(&mut self, id: HostIdentity, arm_retry: bool, ctx: &mut Ctx) {
        let should_arm = arm_retry && !self.is_stopping();
        self.for_each_watch_waiter(
            id,
            |actor, s, ctx| {
                let k = (s, id);
                if let Some(e) = actor.lease_mut(k) {
                    match &mut e.state {
                        Ls::Acquiring { .. } => {
                            if should_arm {
                                e.arm_close_retry();
                            }
                            e.retry_waiting = true;
                        }
                        Ls::Opening {
                            prev:
                                OpeningPrev::Waiting {
                                    failed: None,
                                    host_blocked,
                                    ..
                                },
                            ..
                        }
                        | Ls::Waiting {
                            failed: None,
                            host_blocked,
                            ..
                        } => {
                            *host_blocked = false;
                            if should_arm {
                                e.arm_close_retry();
                            }
                        }
                        Ls::Waiting { host_blocked, .. } => {
                            *host_blocked = false;
                        }
                        _ => {}
                    }
                }
                actor.try_recover_waiting(k, ctx);
            },
            ctx,
        );
    }

    fn wake_all_watch_waiters(&mut self, skip: &[HostIdentity], arm_retry: bool, ctx: &mut Ctx) {
        self.with_bulk_releases(ctx, |actor, ctx| {
            if let Ok(mut ids) =
                try_vec_with_capacity::<HostIdentity>(actor.leases.watch_waiters.len())
            {
                ids.extend(
                    actor
                        .leases
                        .watch_waiters
                        .keys()
                        .copied()
                        .filter(|id| !skip.contains(id)),
                );
                for id in ids {
                    actor.wake_watch_waiters_on(id, arm_retry, ctx);
                }
                return;
            }
            let mut after = None;
            while let Some(id) = actor
                .leases
                .watch_waiters
                .keys()
                .copied()
                .filter(|id| !skip.contains(id) && after.is_none_or(|prev| *id > prev))
                .min()
            {
                after = Some(id);
                actor.wake_watch_waiters_on(id, arm_retry, ctx);
            }
        });
    }

    fn reinstall_lost_watch(
        &mut self,
        watch: WatchId,
        lost_ids: Option<&mut Vec<HostIdentity>>,
        ctx: &mut Ctx,
    ) {
        let Some(id) = self.leases.by_watch.remove(&watch) else {
            return;
        };
        del_map(&mut self.leases.watch_of, &id);
        if let Some(ids) = lost_ids
            && !ids.contains(&id)
            && try_push_vec(ids, id).is_err()
        {
            tracing::trace!("OOM recording lost watch identity");
        }
        self.reinstall_lost_watch_on(id, ctx);
    }

    pub(crate) fn handle_watch_lost(&mut self, watch: WatchId, ctx: &mut Ctx) {
        self.reinstall_lost_watch(watch, None, ctx);
    }

    pub(crate) fn handle_inotify_events(&mut self, closed: &Closed, ctx: &mut Ctx) {
        let mut lost_ids = Vec::new();
        for &watch in &closed.lost {
            self.reinstall_lost_watch(watch, Some(&mut lost_ids), ctx);
        }
        let mut overflowed = closed.overflowed;
        let mut closed_ids = Vec::new();
        let mut changed_ids = Vec::new();
        if !overflowed {
            for w in &closed.closed {
                if let Some(&id) = self.leases.by_watch.get(w)
                    && !lost_ids.contains(&id)
                    && !closed_ids.contains(&id)
                    && try_push_vec(&mut closed_ids, id).is_err()
                {
                    overflowed = true;
                    break;
                }
            }
        }
        if !overflowed {
            for w in &closed.changed {
                if let Some(&id) = self.leases.by_watch.get(w)
                    && !lost_ids.contains(&id)
                    && !closed_ids.contains(&id)
                    && !changed_ids.contains(&id)
                    && try_push_vec(&mut changed_ids, id).is_err()
                {
                    overflowed = true;
                    break;
                }
            }
        }
        if overflowed {
            drop(closed_ids);
            drop(changed_ids);
            self.wake_all_watch_waiters(&lost_ids, true, ctx);
        } else {
            for id in closed_ids {
                self.wake_watch_waiters_on(id, true, ctx);
            }
            for id in changed_ids {
                self.wake_watch_waiters_on(id, false, ctx);
            }
        }
    }

    pub(crate) fn handle_inotify_lost(&mut self, ctx: &mut Ctx) {
        self.release_all_pending_watch_give_ups(false, ctx);
        self.leases.inner.for_each_mut(|k, e| {
            e.cancel_close_retry();
            if let Ls::Waiting { failed, .. } = &mut e.state {
                *failed = Some(Errno::IO);
                drain_entry_parked_io(e, k, ctx);
            }
        });
    }

    pub(crate) fn evict_idle_lease(
        &mut self,
        k: Key,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) -> (bool, bool) {
        let Some(entry) = self
            .lease(k)
            .filter(|e| e.handles == 0 && e.coverage != Coverage::Immutable)
        else {
            return (false, false);
        };
        match &entry.state {
            Ls::Held { lease, .. } if lease.fd.is_some() => {
                self.start_lease_recall(k, ctx);
                (false, true)
            }
            Ls::Open { fd: Some(_), .. } | Ls::Waiting { fd: Some(_), .. } => {
                self.drop_waiting_watch(k);
                if let Some(e) = self.lease_mut(k)
                    && let Ls::Open { fd: Some(fd), .. } | Ls::Waiting { fd: Some(fd), .. } =
                        std::mem::replace(&mut e.state, Ls::Closed)
                {
                    e.retained_fd = None;
                    self.release_host_fd(k.0, fd, ReleaseOp::CloseOnly, None, evict_id, ctx);
                    self.leases.prune(k);
                    return (true, false);
                }
                (false, false)
            }
            _ => (false, false),
        }
    }
}

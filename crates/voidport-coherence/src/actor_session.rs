// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::RawFd;
use std::sync::Arc;
use std::time::Instant;

use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{IoPoolError, Reply, try_push_vec, try_reserve_map, try_reserve_vec};
use voidport_host::LeaseKind;
use voidport_proto::ops::recall::Grants;

use crate::actor::{
    BridgePhase, CoherenceActor, EvictKind, LingeringBatch, PendingEvict, ReleaseNotify, StopPhase,
};
use crate::delegation::DelegationState;
use crate::idle::IdleKey;
use crate::lease::{BreakTarget, LeaseReleaseParams, LeaseState};
use crate::msg::{BridgeReadyInfo, CoherenceMsg, Ctx, EvictCounts, Key, send_to};
use crate::recalls::{OpenRecallError, RecallCovers, RecallSpec, RecallTarget, TrackedItem};
use crate::shard::CoordMsg;
use crate::store::{SharedFd, ignore_bool, put_map};
use crate::types::{
    CoherenceError, Coverage, DaxWindowBackend, IdleLeaseKind, NoticeSink, SessionId,
};

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    fn next_evict_id(&mut self) -> u64 {
        self.next_evict_id = self.next_evict_id.wrapping_add(1).max(1);
        self.next_evict_id
    }

    fn drain_startup(&mut self, ctx: &mut Ctx) {
        for msg in std::mem::take(&mut self.pending_startup) {
            self.dispatch(msg, ctx);
        }
    }

    fn park_evict(&mut self, evict_id: u64, remaining: usize, recalled: usize, kind: EvictKind) {
        if remaining == 0 || try_reserve_map(&mut self.pending_evicts, 1).is_err() {
            return Self::finish_eviction(0, recalled, kind);
        }
        put_map(
            &mut self.pending_evicts,
            evict_id,
            PendingEvict {
                remaining_releases: remaining,
                closed_count: 0,
                recalled_count: recalled,
                kind,
            },
        );
    }

    pub(crate) fn handle_bridge_ready(&mut self, info: BridgeReadyInfo, ctx: &mut Ctx) {
        self.bridge = BridgePhase::Ready(info);
        self.drain_startup(ctx);
    }

    pub(crate) fn handle_breaks_lost(&mut self, ctx: &mut Ctx) {
        self.bridge = BridgePhase::Lost;
        self.drain_startup(ctx);
        self.release_all_pending_watch_give_ups(false, ctx);
        self.leases
            .inner
            .for_each_mut(|_, e| e.cancel_close_retry());
        for k in self.leases.inner.all_keys().unwrap_or_default() {
            if self.lease(k).is_some_and(|e| {
                e.coverage == Coverage::HostLease && matches!(e.state, LeaseState::Held { .. })
            }) {
                self.start_lease_recall(k, ctx);
            }
        }
        for k in self.delegations.inner.all_keys().unwrap_or_default() {
            if self.deleg(k).is_some_and(|e| {
                e.coverage == Coverage::HostLease && matches!(e.state, DelegationState::Held { .. })
            }) {
                self.start_delegation_recall(k, None, ctx);
            }
        }
    }

    fn teardown_tracked_item(
        &mut self,
        s: SessionId,
        item: TrackedItem,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) -> bool {
        match item {
            TrackedItem::Lease(id) => self.teardown_lease((s, id), true, evict_id, ctx),
            TrackedItem::Delegation(id) => self.clear_delegation((s, id), evict_id, ctx),
            TrackedItem::Dax(file) => {
                self.unmap_matching(|slot| slot.key == (s, file), ctx);
                false
            }
        }
    }

    pub(crate) fn handle_relinquish_session(
        &mut self,
        s: SessionId,
        reply: Reply<Result<(), CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let items = match self.recalls.relinquish(s) {
            Ok(items) => items,
            Err(oom) => return reply.send(Err(CoherenceError::Oom(oom))),
        };
        let evict_id = self.next_evict_id();
        let mut remaining = 0usize;
        for item in items {
            remaining += usize::from(self.teardown_tracked_item(s, item, Some(evict_id), ctx));
        }
        for id in self.leases.inner.identities_of(s) {
            self.release_pending_watch_give_ups_for_key((s, id), false, ctx);
            if let Some(e) = self.lease_mut((s, id)) {
                e.cancel_close_retry();
                if let LeaseState::Waiting { failed, .. } = &mut e.state {
                    *failed = Some(Errno::IO);
                }
                e.fail_cached_parked_io(CoherenceError::Errno(Errno::IO));
            }
            self.drain_parked_io((s, id), ctx);
        }
        self.fail_session_parked_dax_maps(s, CoherenceError::Errno(Errno::NODEV));
        self.park_evict(evict_id, remaining, 0, EvictKind::Relinquish(reply));
        self.advance_stop(ctx);
    }

    fn release_lingering_lease(&mut self, k: Key, kind: LeaseKind, fd: SharedFd, ctx: &mut Ctx) {
        fd.arm_give_way();
        ignore_bool(
            self.release_lease_fd_respecting_dax(LeaseReleaseParams::drop_now(k, kind, fd), ctx),
        );
    }

    fn park_lingering_leases(
        &mut self,
        leases: Vec<(Key, LeaseKind, SharedFd)>,
        deadline: Instant,
        ctx: &mut Ctx,
    ) {
        if try_reserve_map(&mut self.lingering, 1).is_err() {
            for (k, kind, fd) in leases {
                self.release_lingering_lease(k, kind, fd, ctx);
            }
            return;
        }
        self.next_linger_id = self.next_linger_id.wrapping_add(1).max(1);
        let id = self.next_linger_id;
        let (cancel_tx, cancel_rx) = oneshot::channel();
        put_map(
            &mut self.lingering,
            id,
            LingeringBatch {
                leases,
                cancel: cancel_tx,
            },
        );
        let deadline = tokio::time::Instant::from_std(deadline);
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            tokio::select! {
                _ = cancel_rx => {}
                () = tokio::time::sleep_until(deadline) => {
                    send_to(&weak, CoherenceMsg::LingerExpired(id));
                }
            }
        });
    }

    fn flush_linger_batch(&mut self, batch: LingeringBatch, ctx: &mut Ctx) {
        drop(batch.cancel);
        for (k, kind, fd) in batch.leases {
            self.release_lingering_lease(k, kind, fd, ctx);
        }
    }

    pub(crate) fn handle_linger_expired(&mut self, id: u64, ctx: &mut Ctx) {
        if let Some(batch) = self.lingering.remove(&id) {
            self.flush_linger_batch(batch, ctx);
            self.advance_stop(ctx);
        }
    }

    pub(crate) fn send_synthesized_recall(
        &mut self,
        session: SessionId,
        node_id: u64,
        covers: Grants,
        ctx: &mut Ctx,
    ) {
        if covers.is_empty() || !self.recalls.has_active_window(session) {
            return;
        }
        let spec = RecallSpec {
            session,
            node_id,
            covers: RecallCovers::Grants(covers),
            target: RecallTarget::Synthesized,
        };
        match self
            .recalls
            .open_recall(spec, &self.sink, ctx, ctx.weak_self())
        {
            Ok(_) | Err(OpenRecallError::Disconnected) => {}
            Err(OpenRecallError::Oom) => {
                tracing::error!(
                    ?session,
                    node_id,
                    "OOM opening recall; disconnecting session"
                );
                if self
                    .coord
                    .send(CoordMsg::BroadcastSessionDisconnect {
                        origin_shard: self.shard_id,
                        session,
                    })
                    .is_err()
                {
                    tracing::trace!(
                        "coherence coordinator stopped before OOM disconnect broadcast"
                    );
                }
                self.disconnect_session_state(session, ctx);
                self.shrink_sparse_stores();
                self.advance_stop(ctx);
            }
        }
    }

    pub(crate) fn disconnect_session_state(&mut self, s: SessionId, ctx: &mut Ctx) {
        let (open_recalls, linger_until) = self.recalls.disconnect(s);
        for (rid, open) in open_recalls {
            if let RecallTarget::Window(file) = open.target {
                self.settle_window_recall_by_id(file, rid, ctx);
            }
        }
        let linger_deadline = linger_until.filter(|_| !self.is_stopping());
        let mut lingering = Vec::new();
        for id in self.leases.inner.identities_of(s) {
            let k = (s, id);
            if let Some((kind, fd)) = self.disconnect_lease(k, linger_deadline.is_some(), ctx) {
                if try_reserve_vec(&mut lingering, 1).is_ok() {
                    lingering.push((k, kind, fd));
                } else {
                    self.release_lingering_lease(k, kind, fd, ctx);
                }
            }
        }
        if let Some(deadline) = linger_deadline
            && !lingering.is_empty()
        {
            self.park_lingering_leases(lingering, deadline, ctx);
        }
        for id in self.delegations.inner.identities_of(s) {
            self.disconnect_delegation((s, id), ctx);
        }
        self.fail_session_parked_dax_maps(s, CoherenceError::Stopping);
        self.unmap_matching(|slot| slot.key.0 == s, ctx);
    }

    pub(crate) fn handle_session_disconnected(
        &mut self,
        s: SessionId,
        reply: Reply<()>,
        ctx: &mut Ctx,
    ) {
        self.disconnect_session_state(s, ctx);
        if self.dax.has_session(s) {
            if let Err(oom) = try_push_vec(
                &mut self.dax.disconnect_waiters,
                crate::dax::DisconnectWaiter::Session(s, reply),
            ) {
                tracing::error!(error = %oom, "OOM parking session disconnect waiter");
            }
        } else {
            reply.send(());
        }
        self.shrink_sparse_stores();
        self.advance_stop(ctx);
    }

    pub(crate) fn handle_acknowledge_recall(
        &mut self,
        s: SessionId,
        rid: u64,
        reply: Reply<()>,
        ctx: &mut Ctx,
    ) {
        let (target, granted) = self.recalls.acknowledge(s, rid);
        let mut evict = None;
        if let Some(target) = target {
            match target {
                RecallTarget::Lease(k) => {
                    let evict_id = self.next_evict_id();
                    if self.settle_lease_recall(k, rid, Some(evict_id), ctx) {
                        evict = Some(evict_id);
                    }
                }
                RecallTarget::StalePages(k) => {
                    if let Some(e) = self.lease_mut(k)
                        && let LeaseState::Held { covered, .. } = &mut e.state
                    {
                        (e.pages_given, *covered) = (true, true);
                    }
                }
                RecallTarget::Delegation(k) => self.settle_delegation_recall(k, rid, ctx),
                RecallTarget::Window(file) => self.settle_window_recall_by_id(file, rid, ctx),
                RecallTarget::Synthesized => {}
            }
        }
        if granted {
            self.wake_session_page_fills(s, ctx);
        }
        if let Some(evict_id) = evict {
            self.park_evict(evict_id, 1, 0, EvictKind::Ack(reply));
        } else {
            reply.send(());
        }
        self.advance_stop(ctx);
    }

    pub(crate) fn handle_recall_expired(&mut self, s: SessionId, rid: u64, ctx: &mut Ctx) {
        let Some((settled_target, tracked)) = self.recalls.expired(s, rid) else {
            return;
        };
        if self.coord.send(CoordMsg::MarkSessionLapsed(s)).is_err() {
            tracing::trace!("coherence coordinator stopped before lapse broadcast");
        }
        match settled_target {
            RecallTarget::Lease(k) | RecallTarget::StalePages(k) => {
                ignore_bool(self.teardown_lease(k, true, None, ctx));
            }
            RecallTarget::Delegation(k) => self.drop_delegation(k, ctx),
            RecallTarget::Window(file) => self.settle_window_recall_by_id(file, rid, ctx),
            RecallTarget::Synthesized => {}
        }
        for item in tracked {
            ignore_bool(self.teardown_tracked_item(s, item, None, ctx));
        }
        self.fail_session_parked_dax_maps(s, CoherenceError::Errno(Errno::NODEV));
        self.advance_stop(ctx);
    }

    pub(crate) fn handle_sync_session_lapsed(
        &mut self,
        s: SessionId,
        epoch: u64,
        lapsed: bool,
        reply: Option<Reply<()>>,
        ctx: &mut Ctx,
    ) {
        let tracked = self.recalls.apply_lapse(s, epoch, lapsed);
        if lapsed {
            for item in tracked {
                ignore_bool(self.teardown_tracked_item(s, item, None, ctx));
            }
            self.fail_session_parked_dax_maps(s, CoherenceError::Errno(Errno::NODEV));
        }
        if let Some(reply) = reply {
            reply.send(());
        }
        self.advance_stop(ctx);
    }

    pub(crate) fn trigger_host_break(&mut self, target: BreakTarget, fd: RawFd, ctx: &mut Ctx) {
        match target {
            BreakTarget::Lease(k) => match self.lease_mut(k).map(|e| &mut e.state) {
                Some(LeaseState::Held { lease, .. }) if lease.registered_fd == Some(fd) => {
                    self.start_lease_recall(k, ctx);
                }
                Some(LeaseState::Acquiring {
                    registered_fd,
                    broken,
                    ..
                }) if *registered_fd == Some(fd) => {
                    *broken = true;
                }
                _ => {}
            },
            BreakTarget::Delegation(k)
                if self.deleg(k).is_some_and(|e| {
                    matches!(e.state, DelegationState::Held { registered_fd: Some(raw), .. } if raw == fd)
                }) =>
            {
                self.start_delegation_recall(k, None, ctx);
            }
            BreakTarget::Delegation(_) => {}
        }
    }

    pub(crate) fn handle_host_break_unknown(&mut self, ctx: &mut Ctx) {
        let entries: Vec<_> = self.leases.by_fd.iter().map(|(&fd, &t)| (fd, t)).collect();
        for (fd, target) in entries {
            if let BreakTarget::Lease(k) = target
                && let Some(LeaseState::Acquiring {
                    registered_fd,
                    needs_break_check,
                    ..
                }) = self.lease_mut(k).map(|e| &mut e.state)
                && *registered_fd == Some(fd)
            {
                *needs_break_check = true;
                continue;
            }
            self.dispatch_break_check(target, fd, ctx);
        }
    }

    pub(crate) fn dispatch_break_check(&self, target: BreakTarget, fd: RawFd, ctx: &mut Ctx) {
        let Some((shared, lease_kind)) = (match target {
            BreakTarget::Lease(k) => match self.lease(k).map(|e| &e.state) {
                Some(LeaseState::Held { lease, .. }) if lease.registered_fd == Some(fd) => lease
                    .fd
                    .as_ref()
                    .map(|sh| (Arc::clone(sh), Some(lease.kind))),
                _ => None,
            },
            BreakTarget::Delegation(k) => match self.deleg(k).map(|e| &e.state) {
                Some(DelegationState::Held {
                    fd: Some(sh),
                    registered_fd: Some(raw),
                    ..
                }) if *raw == fd => Some((Arc::clone(sh), None)),
                _ => None,
            },
        }) else {
            return;
        };
        self.run_in_pool(
            ctx,
            move || {
                shared.borrow().map_or(Ok(true), |r| match lease_kind {
                    Some(k) => voidport_host::lease::is_broken(r, k),
                    None => voidport_host::lease::is_undelegated(r),
                })
            },
            move |res| {
                let broken = res
                    .and_then(|r| r.map_err(|_| IoPoolError::Closed))
                    .unwrap_or(true);
                CoherenceMsg::BreakChecked(target, fd, broken)
            },
        );
    }

    pub(crate) fn start_eviction(
        &mut self,
        count: usize,
        max_kind: IdleLeaseKind,
        kind: EvictKind,
        ctx: &mut Ctx,
    ) {
        if self.idle.len() == 0 {
            return Self::finish_eviction(0, 0, kind);
        }
        let evict_id = self.next_evict_id();
        let (mut remaining, mut recalled) = (0usize, 0usize);
        for _ in 0..count {
            let Some((key, _)) = self.idle.pop_oldest_up_to(max_kind) else {
                break;
            };
            let (rel, rec) = match key {
                IdleKey::Lease(k) => self.evict_idle_lease(k, Some(evict_id), ctx),
                IdleKey::Delegation(k) => self.evict_idle_delegation(k, Some(evict_id), ctx),
            };
            remaining += usize::from(rel);
            recalled += usize::from(rec);
        }
        self.park_evict(evict_id, remaining, recalled, kind);
    }

    fn spawn_flush(&self, done: CoherenceMsg, ctx: &mut Ctx) {
        let (pool, weak) = (self.pool.clone(), ctx.weak_self());
        ctx.spawn(async move {
            pool.flush_closes().await;
            send_to(&weak, done);
        });
    }

    pub(crate) fn complete_evict_release(
        &mut self,
        evict_id: Option<u64>,
        closed: bool,
        ctx: &mut Ctx,
    ) {
        if let Some(evict_id) = evict_id
            && let Some(ev) = self.pending_evicts.get_mut(&evict_id)
        {
            ev.remaining_releases = ev.remaining_releases.saturating_sub(1);
            ev.closed_count += usize::from(closed);
            if ev.remaining_releases == 0 {
                self.spawn_flush(CoherenceMsg::EvictFlushed(evict_id), ctx);
            }
        }
    }

    pub(crate) fn handle_host_release_done(
        &mut self,
        notify: Option<ReleaseNotify>,
        closed: bool,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) {
        self.host_releases_in_flight = self.host_releases_in_flight.saturating_sub(1);
        match notify {
            Some(ReleaseNotify::Delegation(k)) => {
                if let Some(e) = self.deleg_mut(k) {
                    e.undelegating = e.undelegating.saturating_sub(1);
                }
                self.drain_own_change_waiters_on(k.1, ctx);
                self.delegations.prune(k);
            }
            Some(ReleaseNotify::LeaseGiveUp(k)) => {
                if let Some(e) = self.lease_mut(k) {
                    e.give_ups_in_flight = e.give_ups_in_flight.saturating_sub(1);
                }
                self.leases.prune(k);
                self.wake_give_up_waiters(k.1, ctx);
            }
            None => {}
        }
        self.complete_evict_release(evict_id, closed, ctx);
        self.advance_stop(ctx);
    }

    pub(crate) fn finish_eviction(closed_count: usize, recalled_count: usize, kind: EvictKind) {
        match kind {
            EvictKind::Explicit(reply) => reply.send(EvictCounts {
                closed: closed_count,
                recalled: recalled_count,
            }),
            EvictKind::Ack(reply) => reply.send(()),
            EvictKind::Relinquish(reply) => reply.send(Ok(())),
        }
    }

    pub(crate) fn handle_recall_all_for_stop(&mut self, reply: Reply<()>, ctx: &mut Ctx) {
        if self.stop == StopPhase::Done {
            return reply.send(());
        }
        if let Err(oom) = try_push_vec(&mut self.stop_waiters, reply) {
            tracing::error!(error = %oom, "OOM parking stop waiter");
        }
        if self.stop == StopPhase::Running {
            self.stop = StopPhase::Draining;
            self.recalls.fail_all_on_stop();
            self.dax.fail_all_on_stop();
            for (_, batch) in std::mem::take(&mut self.lingering) {
                self.flush_linger_batch(batch, ctx);
            }
            self.release_all_pending_watch_give_ups(true, ctx);
            for k in self.leases.inner.all_keys().unwrap_or_default() {
                if let Some(e) = self.lease_mut(k) {
                    e.cancel_close_retry();
                    e.fail_parked(CoherenceError::Stopping);
                }
                match self.lease(k).map(|e| &e.state) {
                    Some(LeaseState::Held { .. }) => self.start_lease_recall(k, ctx),
                    Some(
                        LeaseState::Open { fd: Some(_), .. }
                        | LeaseState::Waiting { fd: Some(_), .. },
                    ) => {
                        self.close_unleased_for_give_way(k, ctx);
                    }
                    _ => {}
                }
            }
            self.fail_all_delegations_on_stop();
            for k in self.delegations.inner.all_keys().unwrap_or_default() {
                self.start_delegation_recall(k, None, ctx);
            }
            for ((session, file), node_id) in self.dax.unique_file_sessions() {
                self.open_window_recall(file, session, node_id, 0, ctx);
            }
        }
        self.advance_stop(ctx);
    }

    pub(crate) fn advance_stop(&mut self, ctx: &mut Ctx) {
        if self.stop != StopPhase::Draining {
            return;
        }
        let busy = self.dax.unmaps_in_flight > 0
            || self.break_opens_in_flight > 0
            || self.host_releases_in_flight > 0
            || !self.leases.pending_watch_give_ups.is_empty()
            || !self.lingering.is_empty()
            || self.leases.acquiring_count() > 0
            || self.delegations.acquiring_count() > 0
            || self.recalls.total_open() > 0;
        if busy {
            return;
        }
        if !self.dax.ranges.is_empty() {
            self.unmap_matching(|_| true, ctx);
            if self.dax.unmaps_in_flight > 0 || self.host_releases_in_flight > 0 {
                return;
            }
        }
        self.stop = StopPhase::Flushing;
        self.spawn_flush(CoherenceMsg::StopFlushed, ctx);
    }
}

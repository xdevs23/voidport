// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{
    ActorError, IoPool, Reply, try_reserve_deque, try_reserve_map, with_fair_key,
};
use voidport_host::{HostAttr, HostIdentity, LeaseKind};
use voidport_proto::ops::dax::WindowAccess;

use crate::actor::{CoherenceActor, ReleaseNotify, ReleaseOp};
use crate::dax::{SlotStage, WindowSlot};
use crate::lease::LeaseState;
use crate::msg::{CoherenceMsg, Ctx, DaxMapDone, Key, OrphanUnmapGuard, SlotKey, send_to};
use crate::recalls::TrackedItem;
use crate::shard::CoordMsg;
use crate::store::{SharedFd, ignore_bool, put_map};
use crate::types::{
    Access, CoherenceError, DaxMapRequest, DaxWindowBackend, Delivery, NoticeSink, SessionId,
};

enum DaxFd {
    Shared(SharedFd),
    Fallback(Arc<OwnedFd>),
}

enum MapWait {
    Reopen(OFlags),
    RecoverWaiting,
    None,
}

enum MapAuth {
    Ready(DaxFd),
    Wait(MapWait),
}

impl DaxFd {
    fn borrow(&self) -> Option<BorrowedFd<'_>> {
        match self {
            Self::Shared(s) => s.borrow(),
            Self::Fallback(o) => Some(o.as_fd()),
        }
    }
}

async fn run_dax_map<D: DaxWindowBackend>(
    pool: IoPool,
    backend: Arc<D>,
    fd: DaxFd,
    slot: SlotKey,
    (file, file_offset, len, writable): (HostIdentity, u64, u64, bool),
) -> Result<(), CoherenceError> {
    let checked = pool
        .spawn(move || {
            let raw = fd.borrow().ok_or(Errno::BADF)?;
            let attr = HostAttr::of(raw)?;
            if matches!(fd, DaxFd::Fallback(_)) {
                if attr.host_identity() != file {
                    return Err(Errno::STALE);
                }
                if writable && !fcntl_getfl(raw)?.intersects(OFlags::WRONLY | OFlags::RDWR) {
                    return Err(Errno::ACCESS);
                }
            }
            if file_offset.saturating_add(len) > attr.size() {
                return Err(Errno::INVAL);
            }
            Ok(fd)
        })
        .await;
    let fd = match checked {
        Ok(Ok(fd)) => fd,
        Ok(Err(errno)) => return Err(CoherenceError::Errno(errno)),
        Err(err) => return Err(CoherenceError::IoPool(err)),
    };
    let raw = fd.borrow().ok_or(CoherenceError::Errno(Errno::BADF))?;
    backend
        .map_region(slot.0, slot.1, len, raw, file_offset, writable)
        .await
        .map_err(CoherenceError::Errno)
}

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    fn park_dax_map(
        &mut self,
        file: HostIdentity,
        req: DaxMapRequest,
        reply: Reply<Result<(), CoherenceError>>,
    ) {
        let reserved = self
            .dax
            .file_mut(file)
            .and_then(|f| try_reserve_deque(&mut f.parked_maps, 1).map(|()| f));
        match reserved {
            Ok(f) => f.parked_maps.push_back((req, reply)),
            Err(oom) => {
                tracing::error!(error = %oom, "OOM parking DAX map");
                reply.send(Err(CoherenceError::Oom(oom)));
            }
        }
    }

    pub(crate) fn drain_parked_dax_maps(&mut self, file: HostIdentity, ctx: &mut Ctx) {
        let parked = match self.dax.files.get_mut(&file) {
            Some(f) if f.cuts == 0 && !f.parked_maps.is_empty() => {
                std::mem::take(&mut f.parked_maps)
            }
            _ => return,
        };
        self.dax.prune_file(file);
        for (req, reply) in parked {
            self.handle_map_window(req, reply, ctx);
        }
    }

    pub(crate) fn drain_session_parked_dax_maps(&mut self, session: SessionId, ctx: &mut Ctx) {
        let files: Vec<HostIdentity> = self
            .dax
            .files
            .iter()
            .filter(|(_, f)| f.cuts == 0 && f.parked_maps.iter().any(|(r, _)| r.session == session))
            .map(|(&id, _)| id)
            .collect();
        for file in files {
            self.drain_parked_dax_maps(file, ctx);
        }
    }

    pub(crate) fn fail_session_parked_dax_maps(&mut self, session: SessionId, err: CoherenceError) {
        let files: Vec<HostIdentity> = self.dax.files.keys().copied().collect();
        for file in files {
            if let Some(f) = self.dax.files.get_mut(&file) {
                let mut kept = std::collections::VecDeque::new();
                for (req, reply) in f.parked_maps.drain(..) {
                    if req.session == session {
                        reply.send(Err(err));
                    } else {
                        kept.push_back((req, reply));
                    }
                }
                f.parked_maps = kept;
            }
            self.dax.prune_file(file);
        }
    }

    pub(crate) fn handle_map_window(
        &mut self,
        req: DaxMapRequest,
        reply: Reply<Result<(), CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let (key, slot): (Key, SlotKey) = (
            (req.session, req.identity),
            (req.channel, req.window_offset),
        );
        let fd = match self.validate_and_authorize_map(&req) {
            Ok(MapAuth::Ready(fd)) => fd,
            Ok(MapAuth::Wait(action)) => {
                self.park_dax_map(key.1, req, reply);
                match action {
                    MapWait::Reopen(access) => self.spawn_reopen_io(key, access, ctx),
                    MapWait::RecoverWaiting => self.try_recover_waiting(key, ctx),
                    MapWait::None => {}
                }
                return;
            }
            Err(err) => return reply.send(Err(err)),
        };
        if self.dax.files.get(&key.1).is_some_and(|f| f.cuts > 0) {
            self.park_dax_map(key.1, req, reply);
            return;
        }
        let (range_id, op_id) = (self.dax.next_id(), self.dax.next_id());
        let ws = WindowSlot {
            range_id,
            slot,
            len: req.len,
            key,
            node_id: req.node_id,
            file_range: req.file_offset..(req.file_offset + req.len),
            access: req.access,
            stage: SlotStage::Mapping { op_id },
        };
        let (reserve_tx, reserve_rx) = oneshot::channel();
        if self
            .dax
            .coord
            .send(CoordMsg::ReserveDaxSlot {
                slot,
                len: req.len,
                session: key.0,
                file: key.1,
                reply: reserve_tx,
            })
            .is_err()
        {
            return reply.send(Err(CoherenceError::Actor(ActorError::Stopped)));
        }
        if let Err(oom) = self
            .recalls
            .track(key.0, TrackedItem::Dax(key.1))
            .and_then(|()| self.dax.reserve_slot(ws))
        {
            drop(reserve_rx);
            self.dax.notify_coord_remove(slot);
            self.untrack_if_no_dax(key);
            return reply.send(Err(CoherenceError::Oom(oom)));
        }
        self.spawn_dax_map_task(
            fd,
            reserve_rx,
            (key, slot, range_id, op_id),
            &req,
            reply,
            ctx,
        );
    }

    fn spawn_dax_map_task(
        &self,
        fd: DaxFd,
        reserve_rx: oneshot::Receiver<Result<(), CoherenceError>>,
        (key, slot, range_id, op_id): (Key, SlotKey, u64, u64),
        req: &DaxMapRequest,
        reply: Reply<Result<(), CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let (pool, backend, weak, orphan_tx, coord) = (
            self.pool.clone(),
            Arc::clone(&self.dax_backend),
            ctx.weak_self(),
            self.dax.orphan_unmap_tx.clone(),
            self.dax.coord.clone(),
        );
        let (len, file_offset, writable, handle_cached) = (
            req.len,
            req.file_offset,
            req.access == WindowAccess::ReadWrite,
            req.handle_cached,
        );
        ctx.spawn(with_fair_key(key.0.fair_key(), async move {
            let reserved = reserve_rx
                .await
                .map_err(|_| CoherenceError::Actor(ActorError::Stopped))
                .and_then(|res| res);
            let (result, coord_reserved) = if let Err(err) = reserved {
                (Err(err), false)
            } else {
                let res =
                    run_dax_map(pool, backend, fd, slot, (key.1, file_offset, len, writable)).await;
                if res.is_err() {
                    if let Err(err) = coord
                        .ask(|r| CoordMsg::RemoveDaxSlot { slot, reply: r })
                        .await
                    {
                        tracing::trace!(%err, "coherence coordinator stopped before map rollback");
                    }
                    (res, false)
                } else {
                    (res, true)
                }
            };
            let orphan_guard = result
                .is_ok()
                .then(|| OrphanUnmapGuard::new(slot, len, orphan_tx));
            send_to(
                &weak,
                CoherenceMsg::DaxMapFinished(DaxMapDone {
                    slot,
                    len,
                    range_id,
                    op_id,
                    key,
                    handle_cached,
                    writable,
                    result,
                    coord_reserved,
                    reply,
                    orphan_guard,
                }),
            );
        }));
    }

    fn validate_and_authorize_map(&self, req: &DaxMapRequest) -> Result<MapAuth, CoherenceError> {
        if self.is_stopping() {
            return Err(CoherenceError::Stopping);
        }
        let end = self
            .dax
            .validate_range(req.window_offset, req.len, Some(req.file_offset))?;
        let rw = req.access == WindowAccess::ReadWrite;
        if !req.handle_readable || (rw && !req.handle_writable) {
            return Err(CoherenceError::Errno(Errno::ACCESS));
        }
        if self.dax.has_overlap((req.channel, req.window_offset), end) {
            return Err(CoherenceError::Errno(Errno::BUSY));
        }
        let entry = self.lease((req.session, req.identity));
        let state = entry.map(|e| &e.state);
        match self.recalls.delivery(req.session) {
            Delivery::Impossible => return Err(CoherenceError::Errno(Errno::NODEV)),
            Delivery::Pending => {
                if req.handle_cached && matches!(state, Some(LeaseState::Recalling { .. })) {
                    return Err(CoherenceError::Recalling);
                }
                return Ok(MapAuth::Wait(MapWait::None));
            }
            Delivery::Possible => {}
        }
        if !req.handle_cached {
            return Self::authorize_unleased_map(req, rw, entry);
        }
        match state {
            Some(LeaseState::Held { lease, .. }) => {
                if rw && lease.kind != LeaseKind::Write {
                    return Err(CoherenceError::WriteLeaseRequired);
                }
                lease
                    .fd
                    .as_ref()
                    .map(|fd| MapAuth::Ready(DaxFd::Shared(Arc::clone(fd))))
                    .ok_or(CoherenceError::Errno(Errno::BADF))
            }
            Some(LeaseState::Recalling { .. }) => Err(CoherenceError::Recalling),
            Some(LeaseState::Waiting {
                failed: Some(err), ..
            }) => Err(CoherenceError::Errno(*err)),
            Some(LeaseState::Waiting { failed: None, .. }) => {
                Ok(MapAuth::Wait(MapWait::RecoverWaiting))
            }
            Some(LeaseState::Opening { .. } | LeaseState::Acquiring { .. }) => {
                Ok(MapAuth::Wait(MapWait::None))
            }
            _ => Err(if rw {
                CoherenceError::WriteLeaseRequired
            } else {
                CoherenceError::Errno(Errno::NODEV)
            }),
        }
    }

    fn authorize_unleased_map(
        req: &DaxMapRequest,
        rw: bool,
        entry: Option<&crate::lease::FileEntry>,
    ) -> Result<MapAuth, CoherenceError> {
        if let Some(e) = entry {
            if let Some(fd) = e.current_fd() {
                if rw && !e.current_access().is_some_and(|a| Access::of(a).write) {
                    return Err(CoherenceError::Errno(Errno::ACCESS));
                }
                return Ok(MapAuth::Ready(DaxFd::Shared(Arc::clone(fd))));
            }
            match &e.state {
                LeaseState::Open { fd: None, access }
                | LeaseState::Waiting {
                    fd: None, access, ..
                } if e.handles > 0 => return Ok(MapAuth::Wait(MapWait::Reopen(*access))),
                LeaseState::Opening { .. } => return Ok(MapAuth::Wait(MapWait::None)),
                _ => {}
            }
        }
        req.fallback_fd
            .as_ref()
            .map(|fd| MapAuth::Ready(DaxFd::Fallback(Arc::clone(fd))))
            .ok_or(CoherenceError::Errno(Errno::BADF))
    }

    pub(crate) fn handle_dax_map_finished(&mut self, mut done: DaxMapDone, ctx: &mut Ctx) {
        if let Some(guard) = done.orphan_guard.take() {
            guard.disarm();
        }
        let outcome = match done.result {
            Ok(()) => self.complete_dax_map(&done, ctx),
            Err(err) => {
                ignore_bool(
                    self.dax
                        .finish_map(done.slot, done.range_id, done.op_id, false),
                );
                self.drain_pending_write_give_ups(done.key, ctx);
                Err(err)
            }
        };
        self.untrack_if_no_dax(done.key);
        done.reply.send(outcome);
        self.dax.drain_disconnect_waiters();
        self.advance_cuts(done.key.1, ctx);
        self.advance_stop(ctx);
    }

    fn complete_dax_map(&mut self, done: &DaxMapDone, ctx: &mut Ctx) -> Result<(), CoherenceError> {
        let ok = self
            .dax
            .finish_map(done.slot, done.range_id, done.op_id, true);
        let lease_lost = ok
            && done.handle_cached
            && !self.lease(done.key).is_some_and(|e| {
                matches!(
                    e.state,
                    LeaseState::Held { ref lease, .. }
                        if !done.writable || lease.kind == LeaseKind::Write
                )
            });
        let err = if !ok
            || self.is_stopping()
            || self.recalls.is_disconnected(done.key.0)
            || self.dax.is_channel_disconnecting(done.slot.0)
        {
            CoherenceError::Stopping
        } else if lease_lost {
            CoherenceError::Recalling
        } else {
            return Ok(());
        };
        if ok {
            self.dax.remove_slot(done.slot, done.range_id);
        }
        self.dax.unmaps_in_flight += 1;
        let (backend, weak, coord, slot, len, key, coord_reserved) = (
            Arc::clone(&self.dax_backend),
            ctx.weak_self(),
            self.dax.coord.clone(),
            done.slot,
            done.len,
            done.key,
            done.coord_reserved,
        );
        ctx.spawn(with_fair_key(key.0.fair_key(), async move {
            if let Err(e) = backend.unmap_region(slot.0, slot.1, len).await {
                tracing::debug!(error = %e, "orphan DAX unmap failed");
            }
            if coord_reserved
                && let Err(err) = coord
                    .ask(|r| CoordMsg::RemoveDaxSlot { slot, reply: r })
                    .await
            {
                tracing::trace!(%err, "coherence coordinator stopped before orphan unmap removal");
            }
            send_to(&weak, CoherenceMsg::OrphanUnmapDone(key));
        }));
        Err(err)
    }

    pub(crate) fn handle_unmap_window(
        &mut self,
        session: SessionId,
        slot: SlotKey,
        len: u64,
        reply: Reply<Result<(), CoherenceError>>,
        ctx: &mut Ctx,
    ) {
        let end = match self.dax.validate_range(slot.1, len, None) {
            Ok(end) => end,
            Err(errno) => return reply.send(Err(CoherenceError::Errno(errno))),
        };
        let exact =
            self.dax.ranges.get(&slot).and_then(|s| {
                (s.len == len && s.key.0 == session).then_some((s.range_id, s.stage))
            });
        let Some((range_id, stage)) = exact else {
            return reply.send(
                if self
                    .dax
                    .has_overlap_matching(slot, end, |s| s.key.0 != session)
                {
                    Err(CoherenceError::Errno(Errno::PERM))
                } else if self.dax.has_overlap(slot, end) {
                    Err(CoherenceError::Errno(Errno::INVAL))
                } else {
                    Ok(())
                },
            );
        };
        if stage != SlotStage::Mapped {
            return reply.send(Err(CoherenceError::Recalling));
        }
        if let Err(oom) = try_reserve_map(&mut self.dax.pending_unmaps, 1) {
            tracing::error!(error = %oom, "OOM tracking pending unmap reply");
            return reply.send(Err(CoherenceError::Oom(oom)));
        }
        put_map(&mut self.dax.pending_unmaps, range_id, reply);
        self.unmap_matching(|s| s.range_id == range_id, ctx);
    }

    pub(crate) fn unmap_matching(&mut self, pred: impl Fn(&WindowSlot) -> bool, ctx: &mut Ctx) {
        for item in self.dax.mark_unmapping_matching(pred) {
            self.dax.unmaps_in_flight += 1;
            let (backend, weak, coord) = (
                Arc::clone(&self.dax_backend),
                ctx.weak_self(),
                self.dax.coord.clone(),
            );
            ctx.spawn(with_fair_key(item.key.0.fair_key(), async move {
                let res = backend
                    .unmap_region(item.slot.0, item.slot.1, item.len)
                    .await;
                if res.is_ok()
                    && let Err(err) = coord
                        .ask(|r| CoordMsg::RemoveDaxSlot {
                            slot: item.slot,
                            reply: r,
                        })
                        .await
                {
                    tracing::trace!(%err, "coherence coordinator stopped before unmap removal");
                }
                send_to(
                    &weak,
                    CoherenceMsg::DaxUnmapFinished(
                        item.slot,
                        item.range_id,
                        item.op_id,
                        item.key,
                        res,
                    ),
                );
            }));
        }
    }

    pub(crate) fn handle_dax_unmap_finished(
        &mut self,
        slot: SlotKey,
        range_id: u64,
        op_id: u64,
        key: Key,
        result: Result<(), Errno>,
        ctx: &mut Ctx,
    ) {
        self.dax.unmaps_in_flight = self.dax.unmaps_in_flight.saturating_sub(1);
        let pending_reply = self.dax.pending_unmaps.remove(&range_id);
        if !self
            .dax
            .ranges
            .get(&slot)
            .is_some_and(|s| s.range_id == range_id && s.stage == (SlotStage::Unmapping { op_id }))
        {
            if let Some(r) = pending_reply {
                r.send(Ok(()));
            }
            return self.advance_stop(ctx);
        }
        let outcome = result.map_err(CoherenceError::Errno);
        let forced_drop = self.is_stopping()
            || self.recalls.is_disconnected(key.0)
            || self.dax.is_channel_disconnecting(slot.0)
            || self.leases.pending_write_give_ups.contains_key(&key);
        if let Err(co_err) = outcome
            && !forced_drop
        {
            let slot_end = self.dax.ranges.get_mut(&slot).map_or(0, |s| {
                s.stage = SlotStage::Mapped;
                s.file_range.end
            });
            for (req, reply) in self.dax.fail_cuts_affected(key.1, slot_end, co_err) {
                self.handle_map_window(req, reply, ctx);
            }
        } else {
            self.dax.remove_slot(slot, range_id);
            if outcome.is_err() {
                self.dax.notify_coord_remove(slot);
            }
            self.untrack_if_no_dax(key);
            self.drain_pending_write_give_ups(key, ctx);
            self.advance_cuts(key.1, ctx);
        }
        if let Some(r) = pending_reply {
            r.send(outcome);
        }
        self.dax.drain_disconnect_waiters();
        self.advance_stop(ctx);
    }

    pub(crate) fn drain_pending_write_give_ups(&mut self, key: Key, ctx: &mut Ctx) {
        if !self.dax.has_slot_matching(key.1, |s| {
            s.key.0 == key.0 && s.access == WindowAccess::ReadWrite
        }) {
            for fd in self
                .leases
                .pending_write_give_ups
                .remove(&key)
                .unwrap_or_default()
            {
                self.release_host_fd(
                    key.0,
                    fd,
                    ReleaseOp::GiveUpLease,
                    Some(ReleaseNotify::LeaseGiveUp(key)),
                    None,
                    ctx,
                );
            }
            self.leases.prune(key);
            self.wake_give_up_waiters(key.1, ctx);
        }
    }

    pub(crate) fn untrack_if_no_dax(&mut self, k: Key) {
        if !self.dax.has_slot_matching(k.1, |s| s.key.0 == k.0) {
            self.recalls.untrack(k.0, TrackedItem::Dax(k.1));
        }
    }
}

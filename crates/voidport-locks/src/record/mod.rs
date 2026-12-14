// SPDX-License-Identifier: AGPL-3.0-only

mod drive;
mod finish;

use std::collections::HashMap;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::oneshot;
use voidport_actor::{OomError, Reply, try_vec_with_capacity};

use crate::release::Released;
use crate::runtime::{
    CountedOp, LockServices, PendingOpQueue, ReleaseReply, WaitTarget, unlock_record_on_host,
};
use crate::types::{
    FileKey, HostLockBackend, HostLockFd, LockConflict, LockError, LockInterrupt, LockKind,
    LockRange, OwnerId, SessionId, WaitMode, lock_kind_rank, ranges_overlap, uncovered,
};

#[derive(Debug, Default)]
pub(crate) struct HeldRanges {
    pub(super) ranges: Vec<(LockKind, LockRange)>,
}

impl HeldRanges {
    pub(super) fn applied(
        &self,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Vec<(LockKind, LockRange)>, OomError> {
        let mut out = try_vec_with_capacity(self.ranges.len().saturating_add(2))?;
        for &(held, span) in &self.ranges {
            if span.end < range.start || span.start > range.end {
                out.push((held, span));
                continue;
            }
            if span.start < range.start {
                out.push((held, LockRange::new(span.start, range.start - 1)));
            }
            if span.end > range.end {
                out.push((held, LockRange::new(range.end + 1, span.end)));
            }
        }
        if kind != LockKind::Unlock {
            out.push((kind, range));
        }
        out.sort_unstable_by_key(|&(_, span)| span.start);
        out.dedup_by(|&mut (held, span), (last, joined)| {
            let adjacent = *last == held && joined.end.checked_add(1) == Some(span.start);
            if adjacent {
                joined.end = span.end;
            }
            adjacent
        });
        Ok(out)
    }

    fn conflicts(&self, kind: LockKind, range: LockRange) -> bool {
        self.ranges.iter().any(|&(held, span)| {
            ranges_overlap(span, range) && (kind == LockKind::Write || held == LockKind::Write)
        })
    }

    fn min_conflict(&self, kind: LockKind, range: LockRange) -> Option<(LockKind, LockRange)> {
        self.ranges
            .iter()
            .copied()
            .filter(|&(held, span)| {
                ranges_overlap(span, range) && (kind == LockKind::Write || held == LockKind::Write)
            })
            .min_by_key(|&(held, span)| (span.start, span.end, lock_kind_rank(held)))
    }
}

pub(crate) struct RecordWaiter {
    pub(crate) wait_id: Option<u64>,
    pub(crate) done_tx: Option<oneshot::Sender<()>>,
    pub(crate) owner: OwnerId,
    pub(crate) kind: LockKind,
    pub(crate) range: LockRange,
    pub(crate) held_range: LockRange,
    pub(crate) mode: WaitMode,
    pub(crate) req_fd: HostLockFd,
    pub(crate) released: Released,
    pub(crate) reply: Reply<Result<(), LockError>>,
}

impl RecordWaiter {
    pub(crate) fn is_dead(&self) -> bool {
        self.released.is_released() || self.reply.is_closed()
    }

    pub(super) fn ensure_registered<B: HostLockBackend>(
        &mut self,
        session: SessionId,
        file: FileKey,
        svc: &mut LockServices<'_, B>,
    ) -> Result<u64, OomError> {
        if let Some(id) = self.wait_id {
            return Ok(id);
        }
        let (id, done_tx) =
            svc.register_waiter(WaitTarget::Record(session, file), &self.released)?;
        self.wait_id = Some(id);
        self.done_tx = Some(done_tx);
        Ok(id)
    }

    pub(super) fn finish<B: HostLockBackend>(
        self,
        outcome: Result<(), LockError>,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Some(id) = self.wait_id {
            svc.unregister_waiter(id);
        }
        drop(self.done_tx);
        self.reply.send(outcome);
    }
}

pub(crate) struct RecordSleeper<I> {
    pub(crate) waiter: RecordWaiter,
    pub(crate) fd: HostLockFd,
    pub(crate) interrupt: Arc<I>,
    pub(crate) cancel_reason: Option<Errno>,
}

pub(crate) enum GiveBackAction {
    Reply(RecordWaiter, Result<(), LockError>),
    Retry(RecordWaiter),
    Park(RecordWaiter),
}

pub(crate) enum RecordOp {
    GiveBack {
        grant_fd: HostLockFd,
        held_range: LockRange,
        action: GiveBackAction,
    },
    Place(RecordWaiter),
    Unlock {
        owner: OwnerId,
        held_range: LockRange,
        released: Released,
        reply: Reply<Result<(), LockError>>,
    },
    ReleaseOwner {
        owner: OwnerId,
        reply: ReleaseReply,
    },
    Test {
        owner: OwnerId,
        kind: LockKind,
        range: LockRange,
        held_range: LockRange,
        probe_fd: HostLockFd,
        reply: Reply<Result<Option<LockConflict>, LockError>>,
    },
}

impl CountedOp for RecordOp {
    fn is_place(&self) -> bool {
        matches!(self, Self::Place(_))
    }
}

pub(super) enum InFlightRecordOp {
    Place {
        waiter: RecordWaiter,
        applied: Vec<(LockKind, LockRange)>,
        target_fd: HostLockFd,
    },
    Unlock {
        owner: OwnerId,
        remaining: Vec<(LockKind, LockRange)>,
        reply: Reply<Result<(), LockError>>,
    },
    ReleaseOwner {
        owner: OwnerId,
        reply: ReleaseReply,
    },
    Test {
        reply: Reply<Result<Option<LockConflict>, LockError>>,
    },
    GiveBack {
        action: GiveBackAction,
    },
}

pub(crate) struct RecordState<I> {
    pub(crate) fd: Option<HostLockFd>,
    pub(super) holders: HashMap<OwnerId, HeldRanges>,
    pub(crate) parked_server: Vec<RecordWaiter>,
    pub(crate) active_sleepers: Vec<RecordSleeper<I>>,
    pub(super) pending_ops: PendingOpQueue<RecordOp>,
    pub(super) in_flight: Option<InFlightRecordOp>,
}

impl<I> Default for RecordState<I> {
    fn default() -> Self {
        Self {
            fd: None,
            holders: HashMap::new(),
            parked_server: Vec::new(),
            active_sleepers: Vec::new(),
            pending_ops: PendingOpQueue::default(),
            in_flight: None,
        }
    }
}

impl<I: LockInterrupt> RecordState<I> {
    pub(crate) fn peek_blocking_conflict(&self) -> Option<(OwnerId, LockKind, LockRange)> {
        if self.in_flight.is_some() {
            return None;
        }
        match self.pending_ops.front() {
            Some(RecordOp::Place(w))
                if !w.is_dead()
                    && w.mode == WaitMode::Wait
                    && self.conflict(w.owner, w.kind, w.held_range).is_some() =>
            {
                Some((w.owner, w.kind, w.held_range))
            }
            _ => None,
        }
    }

    pub(crate) fn requeue_parked(&mut self) {
        for waiter in self.parked_server.drain(..) {
            self.pending_ops.push_back(RecordOp::Place(waiter));
        }
    }

    pub(crate) fn union_ranges(&self) -> Result<Vec<(LockKind, LockRange)>, OomError> {
        let total: usize = self.holders.values().map(|h| h.ranges.len()).sum();
        let mut out = try_vec_with_capacity(total)?;
        for held in self.holders.values() {
            for &(kind, span) in &held.ranges {
                out.push((kind, span.from_held()));
            }
        }
        Ok(out)
    }

    pub(crate) fn preempt_all_sleepers(&self) {
        for sleeper in &self.active_sleepers {
            sleeper.interrupt.preempt();
        }
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.holders.is_empty()
            && self.parked_server.is_empty()
            && self.active_sleepers.is_empty()
            && self.pending_ops.is_empty()
            && self.in_flight.is_none()
            && self.fd.is_none()
    }

    pub(crate) fn needs_release(&self, owner: OwnerId) -> bool {
        self.holders.contains_key(&owner)
            || self.in_flight.is_some()
            || !self.pending_ops.is_empty()
    }

    pub(crate) fn reserve_op(&mut self) -> Result<(), OomError> {
        self.pending_ops.try_reserve(1)
    }

    pub(crate) fn push_op(&mut self, op: RecordOp) {
        self.pending_ops.push_back(op);
    }

    pub(crate) fn drop_owner_on_oom<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        owner: OwnerId,
        svc: &mut LockServices<'_, B>,
    ) {
        if self.holders.remove(&owner).is_some()
            && self.holders.is_empty()
            && self.in_flight.is_none()
        {
            self.preempt_all_sleepers();
            if let Some(fd) = self.fd.take() {
                svc.spawn_fire_and_forget(session, move |b| {
                    unlock_record_on_host(b, &fd, LockRange::whole_file());
                });
            }
        }
    }

    pub(crate) fn blockers_of(
        &self,
        owner: OwnerId,
        kind: LockKind,
        range: LockRange,
    ) -> Vec<OwnerId> {
        if kind == LockKind::Unlock {
            return Vec::new();
        }
        self.holders
            .iter()
            .filter(|&(&other, held)| other != owner && held.conflicts(kind, range))
            .map(|(&other, _)| other)
            .collect()
    }

    pub(crate) fn waiting_count(&self) -> usize {
        self.parked_server.len() + self.active_sleepers.len() + self.pending_ops.place_count()
    }

    pub(crate) fn on_waiter_released<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        wait_id: u64,
        svc: &mut LockServices<'_, B>,
    ) -> bool {
        if let Some(pos) = self
            .parked_server
            .iter()
            .position(|w| w.wait_id == Some(wait_id))
        {
            let waiter = self.parked_server.remove(pos);
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
            return false;
        }
        if let Some(pos) = self
            .pending_ops
            .iter()
            .position(|op| matches!(op, RecordOp::Place(w) if w.wait_id == Some(wait_id)))
            && let Some(RecordOp::Place(waiter)) = self.pending_ops.remove(pos)
        {
            let was_writer = waiter.kind == LockKind::Write;
            waiter.finish(Err(LockError::Os(Errno::BADF)), svc);
            return was_writer;
        }
        if let Some(sleeper) = self
            .active_sleepers
            .iter_mut()
            .find(|s| s.waiter.wait_id == Some(wait_id))
        {
            sleeper.cancel_reason = Some(Errno::BADF);
            sleeper.interrupt.cancel();
        }
        false
    }

    pub(super) fn push_give_back(
        &mut self,
        grant_fd: HostLockFd,
        held_range: LockRange,
        action: GiveBackAction,
    ) {
        self.pending_ops.push_front(RecordOp::GiveBack {
            grant_fd,
            held_range,
            action,
        });
    }

    pub(super) fn enter_sleeper<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        fd: HostLockFd,
        mut waiter: RecordWaiter,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Err(oom) = self.active_sleepers.try_reserve(1) {
            waiter.finish(Err(LockError::Oom(OomError::from(oom))), svc);
            return;
        }
        let wait_id = match waiter.ensure_registered(session, file, svc) {
            Ok(id) => id,
            Err(oom) => {
                waiter.finish(Err(LockError::Oom(oom)), svc);
                return;
            }
        };
        let interrupt = svc.backend.new_interrupt();
        let (kind, range) = (waiter.kind, waiter.range);
        self.active_sleepers.push(RecordSleeper {
            waiter,
            fd: fd.clone(),
            interrupt: Arc::clone(&interrupt),
            cancel_reason: None,
        });
        svc.spawn_host_record_wait(session, wait_id, fd, kind, range, interrupt);
    }

    pub(super) fn park_waiter<B: HostLockBackend<Interrupt = I>>(
        &mut self,
        session: SessionId,
        file: FileKey,
        mut waiter: RecordWaiter,
        svc: &mut LockServices<'_, B>,
    ) {
        if let Err(oom) = self.parked_server.try_reserve(1) {
            waiter.finish(Err(LockError::Oom(OomError::from(oom))), svc);
            return;
        }
        if let Err(oom) = waiter.ensure_registered(session, file, svc) {
            waiter.finish(Err(LockError::Oom(oom)), svc);
            return;
        }
        self.parked_server.push(waiter);
    }

    pub(super) fn conflict(
        &self,
        owner: OwnerId,
        kind: LockKind,
        range: LockRange,
    ) -> Option<LockConflict> {
        if kind == LockKind::Unlock {
            return None;
        }
        self.holders
            .iter()
            .filter(|&(&other, _)| other != owner)
            .filter_map(|(&other, held)| {
                held.min_conflict(kind, range)
                    .map(|(k, span)| (other, k, span))
            })
            .min_by_key(|&(other, k, span)| (span.start, span.end, lock_kind_rank(k), other))
            .map(|(_, k, span)| LockConflict {
                kind: k,
                range: span.from_held(),
                pid: -1,
            })
    }

    pub(super) fn has_overlapping_writer(&self, range: LockRange) -> bool {
        let in_sleepers = self.active_sleepers.iter().any(|s| {
            s.waiter.kind == LockKind::Write && ranges_overlap(s.waiter.held_range, range)
        });
        let in_pending = self.pending_ops.iter().any(|op| {
            matches!(op, RecordOp::Place(w) if w.kind == LockKind::Write && ranges_overlap(w.held_range, range))
        });
        in_sleepers || in_pending
    }

    pub(super) fn preempt_overlapping(&self, range: LockRange) -> bool {
        let mut found = false;
        for sleeper in &self.active_sleepers {
            if ranges_overlap(sleeper.waiter.held_range, range) {
                sleeper.interrupt.preempt();
                found = true;
            }
        }
        found
    }

    pub(super) fn collect_uncovered(
        &self,
        owner: OwnerId,
        range: LockRange,
    ) -> Result<Vec<LockRange>, OomError> {
        let Some(released) = self.holders.get(&owner) else {
            return Ok(Vec::new());
        };
        let others = || {
            self.holders
                .iter()
                .filter(|&(&other, _)| other != owner)
                .flat_map(|(_, held)| held.ranges.iter().map(|&(_, span)| span))
        };
        let mut out = Vec::new();
        for &(_, span) in &released.ranges {
            if span.end < range.start || span.start > range.end {
                continue;
            }
            let piece = LockRange::new(span.start.max(range.start), span.end.min(range.end));
            for free in uncovered(piece, others) {
                out.try_reserve(1)?;
                out.push(free.from_held());
            }
        }
        Ok(out)
    }

    pub(super) fn clear_fd_if_idle(&mut self) {
        if self.holders.is_empty()
            && self.parked_server.is_empty()
            && self.active_sleepers.is_empty()
            && self.pending_ops.is_empty()
            && self.in_flight.is_none()
        {
            self.fd = None;
        }
    }
}

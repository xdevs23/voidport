// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::{ActorContext, OomError, Reply};

use crate::flock::FlockSleeper;
use crate::record::RecordSleeper;
use crate::runtime::{put_entry, unlock_flock_on_host, unlock_record_on_host};
use crate::types::{
    FileKey, HostLockBackend, HostLockFd, LockError, LockInterrupt, LockKind, LockRange, OwnerId,
    SessionId,
};

use super::{FileEntry, LockActor, LockMsg};

pub(super) struct DrainBarrier {
    pub(super) remaining: usize,
    pub(super) error: Option<LockError>,
    pub(super) reply: Reply<Result<(), LockError>>,
}

pub(super) struct DrainingFile<I> {
    pub(super) session: SessionId,
    pub(super) barrier_id: u64,
    pub(super) in_flight_ops: u8,
    pub(super) record_sleepers: Vec<RecordSleeper<I>>,
    pub(super) flock_sleepers: Vec<FlockSleeper<I>>,
    pub(super) record_fds: Vec<HostLockFd>,
    pub(super) flock_fds: Vec<HostLockFd>,
    pub(super) finished_replies: Vec<Reply<Result<(), LockError>>>,
    pub(super) final_unlock_started: bool,
}

impl<I> DrainingFile<I> {
    fn is_quiet(&self) -> bool {
        self.in_flight_ops == 0 && self.record_sleepers.is_empty() && self.flock_sleepers.is_empty()
    }
}

impl<B: HostLockBackend> LockActor<B> {
    pub(super) fn would_deadlock(
        &self,
        session: SessionId,
        file: FileKey,
        owner: OwnerId,
        kind: LockKind,
        held_range: LockRange,
    ) -> Result<bool, OomError> {
        let Some(entry) = self.files.get(&(session, file)) else {
            return Ok(false);
        };
        let mut queue = entry.records.blockers_of(owner, kind, held_range);
        let mut visited: Vec<OwnerId> = Vec::new();
        while let Some(curr) = queue.pop() {
            if curr == owner {
                return Ok(true);
            }
            if visited.contains(&curr) {
                continue;
            }
            visited.try_reserve(1)?;
            visited.push(curr);
            for (&(entry_session, _), other_entry) in &self.files {
                if entry_session != session {
                    continue;
                }
                for waiter in &other_entry.records.parked_server {
                    if waiter.owner != curr || waiter.is_dead() {
                        continue;
                    }
                    for blocker in
                        other_entry
                            .records
                            .blockers_of(curr, waiter.kind, waiter.held_range)
                    {
                        if !visited.contains(&blocker) {
                            queue.try_reserve(1)?;
                            queue.push(blocker);
                        }
                    }
                }
            }
        }
        Ok(false)
    }

    pub(super) fn begin_drain_entry(
        &mut self,
        session: SessionId,
        mut entry: FileEntry<B::Interrupt>,
        barrier_id: u64,
        ctx: &mut ActorContext<LockMsg>,
    ) {
        let drain_id = entry.id;
        let mut record_fds = Vec::new();
        let mut flock_fds = Vec::new();
        let mut record_sleepers = Vec::new();
        let mut flock_sleepers = Vec::new();
        let mut svc = self.runtime.services(ctx);
        let records_in_flight =
            entry
                .records
                .drain_into(drain_id, &mut record_fds, &mut record_sleepers, &mut svc);
        let flocks_in_flight =
            entry
                .flocks
                .drain_into(drain_id, &mut flock_fds, &mut flock_sleepers, &mut svc);
        let in_flight_ops = u8::from(records_in_flight) + u8::from(flocks_in_flight);
        put_entry(
            &mut self.draining,
            drain_id,
            DrainingFile {
                session,
                barrier_id,
                in_flight_ops,
                record_sleepers,
                flock_sleepers,
                record_fds,
                flock_fds,
                finished_replies: Vec::new(),
                final_unlock_started: false,
            },
        );
        self.advance_drain(drain_id, ctx);
    }

    pub(super) fn advance_drain(&mut self, drain_id: u64, ctx: &mut ActorContext<LockMsg>) {
        let Some(df) = self.draining.get_mut(&drain_id) else {
            return;
        };
        if !df.is_quiet() {
            return;
        }
        if !df.final_unlock_started && (!df.record_fds.is_empty() || !df.flock_fds.is_empty()) {
            df.final_unlock_started = true;
            let session = df.session;
            let rec_fds = std::mem::take(&mut df.record_fds);
            let fl_fds = std::mem::take(&mut df.flock_fds);
            let mut svc = self.runtime.services(ctx);
            svc.spawn_op(
                session,
                move |b| {
                    for fd in &rec_fds {
                        unlock_record_on_host(b, fd, LockRange::whole_file());
                    }
                    for fd in &fl_fds {
                        unlock_flock_on_host(b, fd);
                    }
                },
                move |_| LockMsg::DrainingUnlockFinished(drain_id),
            );
            return;
        }
        let Some(df) = self.draining.remove(&drain_id) else {
            return;
        };
        for reply in df.finished_replies {
            reply.send(Err(LockError::Os(Errno::BADF)));
        }
        self.step_barrier(df.barrier_id, Ok(()));
    }

    pub(super) fn step_barrier(&mut self, barrier_id: u64, result: Result<(), LockError>) {
        if let Some(barrier) = self.barriers.get_mut(&barrier_id) {
            if let Err(err) = result
                && barrier.error.is_none()
            {
                barrier.error = Some(err);
            }
            barrier.remaining = barrier.remaining.saturating_sub(1);
            if barrier.remaining == 0
                && let Some(done) = self.barriers.remove(&barrier_id)
            {
                done.reply.send(done.error.map_or(Ok(()), Err));
            }
        }
    }

    pub(super) async fn stop_and_drain(&mut self, ctx: &mut ActorContext<LockMsg>) {
        let mut record_fds = Vec::new();
        let mut flock_fds = Vec::new();
        let mut pending = Vec::new();

        for (_, mut entry) in self.files.drain() {
            entry.records.collect_stop(&mut record_fds, &mut pending);
            entry.flocks.collect_stop(&mut flock_fds, &mut pending);
        }
        self.file_waiters = 0;
        for (_, mut df) in self.draining.drain() {
            record_fds.append(&mut df.record_fds);
            flock_fds.append(&mut df.flock_fds);
            for s in df.record_sleepers.drain(..) {
                s.interrupt.cancel();
                record_fds.push(s.fd);
                drop(s.waiter.done_tx);
                pending.push(s.waiter.reply);
            }
            for s in df.flock_sleepers.drain(..) {
                s.interrupt.cancel();
                flock_fds.push(s.fd);
                drop(s.waiter.done_tx);
                pending.push(s.waiter.reply);
            }
            pending.append(&mut df.finished_replies);
        }
        for (_, barrier) in self.barriers.drain() {
            pending.push(barrier.reply);
        }
        self.synthesized.cancel_for_stop(&mut pending);
        self.runtime.wait_locations.clear();

        self.runtime.waiter_pool.close().await;
        ctx.join_children().await;

        if !record_fds.is_empty() || !flock_fds.is_empty() {
            let backend = Arc::clone(&self.runtime.backend);
            if let Err(err) = self
                .runtime
                .op_pool
                .spawn(move || {
                    for fd in &record_fds {
                        unlock_record_on_host(backend.as_ref(), fd, LockRange::whole_file());
                    }
                    for fd in &flock_fds {
                        unlock_flock_on_host(backend.as_ref(), fd);
                    }
                })
                .await
            {
                tracing::warn!(%err, "failed to run final host lock cleanup during stop");
            }
        }
        if self.runtime.owns_op_pool {
            self.runtime.op_pool.close().await;
        }
        for reply in pending {
            reply.send(Err(LockError::Stopped));
        }
    }
}

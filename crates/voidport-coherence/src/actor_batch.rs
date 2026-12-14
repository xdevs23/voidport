// SPDX-License-Identifier: AGPL-3.0-only

use std::num::NonZeroUsize;
use std::os::fd::RawFd;
use std::sync::Arc;

use voidport_actor::{
    FairKey, IoPool, WeakActorHandle, try_reserve_vec, try_vec_with_capacity, with_fair_key,
};
use voidport_host::LeaseKind;

use crate::actor::{CoherenceActor, ReleaseNotify, ReleaseOp};
use crate::delegation::{DelegationState, DelegationStore};
use crate::lease::{BreakTarget, FileEntry, LeaseState};
use crate::msg::{CoherenceMsg, Ctx, send_to};
use crate::store::{DeferredFd, IdentityStore, SharedFd};
use crate::types::{DaxWindowBackend, NoticeSink, SessionId};

fn batch_parallelism_for_shards(cpus: usize, shard_count: NonZeroUsize) -> usize {
    cpus.max(1).div_ceil(shard_count.get())
}

pub(crate) fn batch_parallelism(shard_count: NonZeroUsize) -> usize {
    let cpus = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    batch_parallelism_for_shards(cpus, shard_count)
}

fn take_chunk_from_back<T>(items: &mut Vec<T>, chunk_size: usize) -> Vec<T> {
    let len = items.len();
    if len <= chunk_size {
        return std::mem::take(items);
    }
    let start = len - chunk_size;
    if let Ok(mut chunk) = try_vec_with_capacity::<T>(chunk_size) {
        chunk.extend(items.drain(start..));
        return chunk;
    }
    std::mem::take(items)
}

pub(crate) struct PendingHostRelease {
    session: SessionId,
    fd: Option<SharedFd>,
    op: ReleaseOp,
    notify: Option<ReleaseNotify>,
    evict_id: Option<u64>,
    closed: bool,
}

#[derive(Default)]
pub(crate) struct BulkReleaseBatch {
    depth: usize,
    force_global: bool,
    pending: Vec<PendingHostRelease>,
}

fn batch_fair_key(items: &[PendingHostRelease], force_global: bool) -> FairKey {
    if force_global {
        return FairKey::Global;
    }
    let Some(first) = items.first() else {
        return FairKey::Global;
    };
    if items.iter().all(|item| item.session == first.session) {
        first.session.fair_key()
    } else {
        FairKey::Global
    }
}

const fn break_target_session(target: BreakTarget) -> SessionId {
    match target {
        BreakTarget::Lease(k) | BreakTarget::Delegation(k) => k.0,
    }
}

fn execute_host_release(fd: SharedFd, op: ReleaseOp) -> bool {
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
}

struct BreakCheckItem {
    target: BreakTarget,
    fd: RawFd,
    shared: Option<SharedFd>,
    lease_kind: Option<LeaseKind>,
    broken: bool,
}

fn lookup_break_check(
    leases: &IdentityStore<FileEntry>,
    delegations: &DelegationStore,
    target: BreakTarget,
    fd: RawFd,
) -> Option<BreakCheckItem> {
    let (shared, lease_kind) = match target {
        BreakTarget::Lease(k) => match leases.get(k).map(|e| &e.state) {
            Some(LeaseState::Held { lease, .. }) if lease.registered_fd == Some(fd) => lease
                .fd
                .as_ref()
                .map(|sh| (Arc::clone(sh), Some(lease.kind))),
            _ => None,
        },
        BreakTarget::Delegation(k) => match delegations.inner.get(k).map(|e| &e.state) {
            Some(DelegationState::Held {
                fd: Some(sh),
                registered_fd: Some(raw),
                ..
            }) if *raw == fd => Some((Arc::clone(sh), None)),
            _ => None,
        },
    }?;
    Some(BreakCheckItem {
        target,
        fd,
        shared: Some(shared),
        lease_kind,
        broken: true,
    })
}

fn run_break_check(shared: Option<&SharedFd>, lease_kind: Option<LeaseKind>) -> bool {
    shared
        .map(Arc::as_ref)
        .and_then(DeferredFd::borrow)
        .map_or(Ok(true), |r| match lease_kind {
            Some(k) => voidport_host::lease::is_broken(r, k),
            None => voidport_host::lease::is_undelegated(r),
        })
        .unwrap_or(true)
}

fn dispatch_single_break_check(
    pool: &IoPool,
    fair_key: FairKey,
    item: BreakCheckItem,
    ctx: &mut Ctx,
) {
    let BreakCheckItem {
        target,
        fd,
        shared,
        lease_kind,
        ..
    } = item;
    let (pool, weak) = (pool.clone(), ctx.weak_self());
    ctx.spawn(with_fair_key(fair_key, async move {
        let broken = pool
            .spawn(move || run_break_check(shared.as_ref(), lease_kind))
            .await
            .unwrap_or(true);
        send_to(&weak, CoherenceMsg::BreakChecked(target, fd, broken));
    }));
}

struct BreakCheckChunkGuard {
    items: Vec<BreakCheckItem>,
    weak: WeakActorHandle<CoherenceMsg>,
}

impl Drop for BreakCheckChunkGuard {
    fn drop(&mut self) {
        if self.items.is_empty() {
            return;
        }
        let items = std::mem::take(&mut self.items);
        if let Ok(mut results) = try_vec_with_capacity(items.len()) {
            for item in items {
                results.push((item.target, item.fd, item.broken));
            }
            send_to(&self.weak, CoherenceMsg::BreakChecksBatch(results));
        } else {
            for item in items {
                if item.broken {
                    send_to(
                        &self.weak,
                        CoherenceMsg::BreakChecked(item.target, item.fd, true),
                    );
                }
            }
        }
    }
}

fn dispatch_break_check_chunk(
    pool: &IoPool,
    fair_key: FairKey,
    chunk: Vec<BreakCheckItem>,
    ctx: &mut Ctx,
) {
    let (pool, weak) = (pool.clone(), ctx.weak_self());
    let mut guard = BreakCheckChunkGuard { items: chunk, weak };
    ctx.spawn(with_fair_key(fair_key, async move {
        if let Err(err) = pool
            .spawn(move || {
                for item in &mut guard.items {
                    item.broken = run_break_check(item.shared.as_ref(), item.lease_kind);
                    item.shared = None;
                }
            })
            .await
        {
            tracing::debug!(error = %err, "batched break check job did not complete in pool");
        }
    }));
}

struct HostReleaseChunkGuard {
    items: Vec<PendingHostRelease>,
    weak: WeakActorHandle<CoherenceMsg>,
}

impl Drop for HostReleaseChunkGuard {
    fn drop(&mut self) {
        if self.items.is_empty() {
            return;
        }
        let items = std::mem::take(&mut self.items);
        if let Ok(mut done) = try_vec_with_capacity(items.len()) {
            for item in items {
                done.push((item.notify, item.closed, item.evict_id));
            }
            send_to(&self.weak, CoherenceMsg::HostReleasesBatchDone(done));
        } else {
            for item in items {
                send_to(
                    &self.weak,
                    CoherenceMsg::HostReleaseDone(item.notify, item.closed, item.evict_id),
                );
            }
        }
    }
}

struct BulkReleaseGuard<'a, N: NoticeSink, D: DaxWindowBackend> {
    actor: &'a mut CoherenceActor<N, D>,
    ctx: &'a mut Ctx,
}

impl<'a, N: NoticeSink, D: DaxWindowBackend> BulkReleaseGuard<'a, N, D> {
    fn enter(actor: &'a mut CoherenceActor<N, D>, ctx: &'a mut Ctx, force_global: bool) -> Self {
        actor.bulk_releases.depth += 1;
        actor.bulk_releases.force_global |= force_global;
        Self { actor, ctx }
    }
}

impl<N: NoticeSink, D: DaxWindowBackend> Drop for BulkReleaseGuard<'_, N, D> {
    fn drop(&mut self) {
        self.actor.bulk_releases.depth -= 1;
        if self.actor.bulk_releases.depth == 0 {
            self.actor.flush_bulk_releases(self.ctx);
        }
    }
}

impl<N: NoticeSink, D: DaxWindowBackend> CoherenceActor<N, D> {
    pub(crate) fn with_bulk_releases<R>(
        &mut self,
        ctx: &mut Ctx,
        f: impl FnOnce(&mut Self, &mut Ctx) -> R,
    ) -> R {
        let guard = BulkReleaseGuard::enter(self, ctx, false);
        f(guard.actor, guard.ctx)
    }

    pub(crate) fn with_global_bulk_releases<R>(
        &mut self,
        ctx: &mut Ctx,
        f: impl FnOnce(&mut Self, &mut Ctx) -> R,
    ) -> R {
        let guard = BulkReleaseGuard::enter(self, ctx, true);
        f(guard.actor, guard.ctx)
    }

    pub(crate) fn release_host_fd(
        &mut self,
        session: SessionId,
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
        let item = PendingHostRelease {
            session,
            fd: Some(fd),
            op,
            notify,
            evict_id,
            closed: false,
        };
        if self.bulk_releases.depth > 0
            && try_reserve_vec(&mut self.bulk_releases.pending, 1).is_ok()
        {
            self.bulk_releases.pending.push(item);
            return;
        }
        let fair_key = if self.bulk_releases.force_global {
            FairKey::Global
        } else {
            session.fair_key()
        };
        self.dispatch_single_host_release(item, fair_key, ctx);
    }

    fn flush_bulk_releases(&mut self, ctx: &mut Ctx) {
        let force_global = std::mem::take(&mut self.bulk_releases.force_global);
        let mut pending = std::mem::take(&mut self.bulk_releases.pending);
        if pending.is_empty() {
            return;
        }
        let fair_key = batch_fair_key(&pending, force_global);
        let max_batches = batch_parallelism(self.shard_count);
        let chunk_size = pending.len().div_ceil(max_batches);
        while !pending.is_empty() {
            let mut chunk = take_chunk_from_back(&mut pending, chunk_size);
            if chunk.len() == 1 {
                if let Some(item) = chunk.pop() {
                    self.dispatch_single_host_release(item, fair_key, ctx);
                }
            } else {
                self.dispatch_host_release_chunk(chunk, fair_key, ctx);
            }
        }
    }

    fn dispatch_single_host_release(
        &self,
        item: PendingHostRelease,
        fair_key: FairKey,
        ctx: &mut Ctx,
    ) {
        let PendingHostRelease {
            fd,
            op,
            notify,
            evict_id,
            ..
        } = item;
        self.run_in_pool(
            ctx,
            fair_key,
            move || fd.is_some_and(|shared| execute_host_release(shared, op)),
            move |res| CoherenceMsg::HostReleaseDone(notify, res.unwrap_or(false), evict_id),
        );
    }

    fn dispatch_host_release_chunk(
        &self,
        chunk: Vec<PendingHostRelease>,
        fair_key: FairKey,
        ctx: &mut Ctx,
    ) {
        let (pool, weak) = (self.pool.clone(), ctx.weak_self());
        let mut guard = HostReleaseChunkGuard { items: chunk, weak };
        ctx.spawn(with_fair_key(fair_key, async move {
            if let Err(err) = pool
                .spawn(move || {
                    for item in &mut guard.items {
                        if let Some(fd) = item.fd.take() {
                            item.closed = execute_host_release(fd, item.op);
                        }
                    }
                })
                .await
            {
                tracing::debug!(error = %err, "batched host release job did not complete in pool");
            }
        }));
    }

    fn finish_one_host_release(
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
    }

    pub(crate) fn handle_host_release_done(
        &mut self,
        notify: Option<ReleaseNotify>,
        closed: bool,
        evict_id: Option<u64>,
        ctx: &mut Ctx,
    ) {
        self.finish_one_host_release(notify, closed, evict_id, ctx);
        self.advance_stop(ctx);
    }

    pub(crate) fn handle_host_releases_batch_done(
        &mut self,
        items: Vec<(Option<ReleaseNotify>, bool, Option<u64>)>,
        ctx: &mut Ctx,
    ) {
        self.with_bulk_releases(ctx, |actor, ctx| {
            for (notify, closed, evict_id) in items {
                actor.finish_one_host_release(notify, closed, evict_id, ctx);
            }
        });
        self.advance_stop(ctx);
    }

    pub(crate) fn handle_host_break_unknown(&mut self, ctx: &mut Ctx) {
        let mut checks =
            try_vec_with_capacity::<BreakCheckItem>(self.leases.by_fd.len()).unwrap_or_default();
        for (&fd, &target) in &self.leases.by_fd {
            if let BreakTarget::Lease(k) = target
                && let Some(LeaseState::Acquiring {
                    registered_fd,
                    needs_break_check,
                    ..
                }) = self.leases.inner.get_mut(k).map(|e| &mut e.state)
                && *registered_fd == Some(fd)
            {
                *needs_break_check = true;
                continue;
            }
            let Some(item) = lookup_break_check(&self.leases.inner, &self.delegations, target, fd)
            else {
                continue;
            };
            if try_reserve_vec(&mut checks, 1).is_ok() {
                checks.push(item);
            } else {
                dispatch_single_break_check(&self.pool, FairKey::Global, item, ctx);
            }
        }
        if checks.is_empty() {
            return;
        }
        let max_batches = batch_parallelism(self.shard_count);
        let chunk_size = checks.len().div_ceil(max_batches);
        while !checks.is_empty() {
            let mut chunk = take_chunk_from_back(&mut checks, chunk_size);
            if chunk.len() == 1 {
                if let Some(item) = chunk.pop() {
                    dispatch_single_break_check(&self.pool, FairKey::Global, item, ctx);
                }
            } else {
                dispatch_break_check_chunk(&self.pool, FairKey::Global, chunk, ctx);
            }
        }
    }

    pub(crate) fn dispatch_break_check(&self, target: BreakTarget, fd: RawFd, ctx: &mut Ctx) {
        let Some(item) = lookup_break_check(&self.leases.inner, &self.delegations, target, fd)
        else {
            return;
        };
        dispatch_single_break_check(
            &self.pool,
            break_target_session(target).fair_key(),
            item,
            ctx,
        );
    }

    pub(crate) fn handle_break_checks_batch(
        &mut self,
        results: Vec<(BreakTarget, RawFd, bool)>,
        ctx: &mut Ctx,
    ) {
        self.with_bulk_releases(ctx, |actor, ctx| {
            for (target, fd, broken) in results {
                if broken {
                    actor.trigger_host_break(target, fd, ctx);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::future::{Future, ready};
    use std::num::NonZeroUsize;
    use std::os::fd::AsFd;
    use std::panic::{AssertUnwindSafe, catch_unwind};
    use std::sync::Arc;

    use rustix::fs::OFlags;
    use tempfile::TempDir;
    use tokio::sync::{mpsc, oneshot, watch};
    use voidport_actor::{Actor, Control, FairKey, IoPool, spawn_actor};
    use voidport_host::open_without_waiting;

    use super::{PendingHostRelease, batch_fair_key, batch_parallelism_for_shards};
    use crate::actor::{CoherenceActor, ReleaseOp, ShardWiring};
    use crate::dax::host_page_size;
    use crate::msg::{CoherenceMsg, Ctx};
    use crate::shard::CoherenceCoordActor;
    use crate::tests::{TestDaxBackend, TestSink, create_ext4_file, must, must_some};
    use crate::types::SessionId;

    fn nz(value: usize) -> NonZeroUsize {
        must_some(NonZeroUsize::new(value), "non-zero shard count")
    }

    #[test]
    fn batch_parallelism_scales_down_with_shard_count() {
        assert_eq!(batch_parallelism_for_shards(32, nz(1)), 32);
        assert_eq!(batch_parallelism_for_shards(32, nz(32)), 1);
        assert_eq!(batch_parallelism_for_shards(32, nz(4)), 8);
        assert_eq!(batch_parallelism_for_shards(4, nz(8)), 1);
        assert_eq!(batch_parallelism_for_shards(0, nz(1)), 1);
    }

    #[test]
    fn batch_fair_key_scopes_single_session_and_falls_back_to_global() {
        let item = |session| PendingHostRelease {
            session,
            fd: None,
            op: ReleaseOp::CloseOnly,
            notify: None,
            evict_id: None,
            closed: false,
        };
        assert_eq!(batch_fair_key(&[], false), FairKey::Global);
        assert_eq!(
            batch_fair_key(&[item(SessionId(7)), item(SessionId(7))], false),
            FairKey::Session(7)
        );
        assert_eq!(
            batch_fair_key(&[item(SessionId(7)), item(SessionId(8))], false),
            FairKey::Global
        );
        assert_eq!(
            batch_fair_key(&[item(SessionId(7)), item(SessionId(7))], true),
            FairKey::Global
        );
    }

    struct PanicDuringBulkReleaseActor {
        inner: CoherenceActor<Arc<TestSink>, TestDaxBackend>,
        pinned: Option<(std::os::fd::OwnedFd, voidport_host::HostIdentity)>,
        outcome: Option<oneshot::Sender<(bool, usize, bool)>>,
    }

    impl Actor for PanicDuringBulkReleaseActor {
        type Message = CoherenceMsg;

        fn handle(
            &mut self,
            msg: CoherenceMsg,
            ctx: &mut Ctx,
        ) -> impl Future<Output = Control<CoherenceMsg>> + Send {
            if let Some((fd, identity)) = self.pinned.take() {
                let shared = self.inner.wrap_fd(fd, false, (SessionId(1), identity), ctx);
                let panicked = catch_unwind(AssertUnwindSafe(|| {
                    self.inner.with_bulk_releases(ctx, |actor, ctx| {
                        actor.release_host_fd(
                            SessionId(1),
                            shared,
                            ReleaseOp::CloseOnly,
                            None,
                            None,
                            ctx,
                        );
                        panic!("simulated failure inside with_bulk_releases");
                    });
                }))
                .is_err();
                if let Some(tx) = self.outcome.take() {
                    let result = (
                        panicked,
                        self.inner.bulk_releases.depth,
                        self.inner.bulk_releases.pending.is_empty(),
                    );
                    assert!(tx.send(result).is_ok());
                }
            } else {
                self.inner.dispatch(msg, ctx);
            }
            ready(Control::Continue)
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn with_bulk_releases_restores_depth_and_flushes_on_unwind() {
        let dir = must(TempDir::new(), "tempdir");
        let (pinned, identity) = create_ext4_file(dir.path(), "unwind_release.bin", 4096);
        let fd = must(
            open_without_waiting(pinned.as_fd(), OFlags::RDONLY),
            "open test file",
        );

        let io_pool = must(IoPool::new(), "io pool");
        let (sink, notices) = TestSink::new();
        drop(notices);
        let (dax, dax_events) = TestDaxBackend::new();
        drop(dax_events);
        let (mapped_tx, mapped_rx) = watch::channel(Arc::new(HashSet::new()));
        drop(mapped_rx);
        let (coord, coord_runner) = spawn_actor(CoherenceCoordActor::new(mapped_tx));
        let (fd_reg_tx, fd_reg_rx) = mpsc::unbounded_channel();
        drop(fd_reg_rx);

        let inner = CoherenceActor::new(
            ShardWiring {
                shard_id: 0,
                shard_count: NonZeroUsize::MIN,
                coord,
                fd_reg_tx,
                page_size: must(host_page_size(), "page size"),
                fd_released: None,
            },
            sink,
            dax,
            io_pool.clone(),
        );
        let (outcome_tx, outcome_rx) = oneshot::channel();
        let (handle, runner) = spawn_actor(PanicDuringBulkReleaseActor {
            inner,
            pinned: Some((fd, identity)),
            outcome: Some(outcome_tx),
        });

        must(handle.send(CoherenceMsg::HostBreakUnknown), "trigger test");
        let (panicked, depth_after, pending_empty) = must(outcome_rx.await, "outcome");
        assert!(panicked);
        assert_eq!(depth_after, 0);
        assert!(pending_empty);

        io_pool.wait_epoch_drained().await;
        io_pool.flush_closes().await;
        must(runner.stop().await, "stop actor");
        must(coord_runner.stop().await, "stop coord");
    }
}

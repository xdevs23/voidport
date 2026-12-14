// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::futures::OwnedNotified;
use tokio::sync::{Notify, watch};
use voidport_actor::{
    Actor, ActorContext, Control, FairKey, IoPool, PressureLevel, Reply, try_reserve_map,
    try_reserve_vec, try_vec_with_capacity, with_fair_key,
};
use voidport_coherence::CoherenceHandle;
use voidport_host::open::{ImmutableFingerprint, ReopenPolicy, out_of_descriptors};
use voidport_host::{HostIdentity, IdentityMatch, NodeIdentity};
use voidport_rules::{HostBacking, HostTarget};
use voidport_state::{DescriptorCounts, Namespace};

use super::{
    BudgetMsg, BudgetPressure, DescriptorWaiter, GraftDescriptorReply, PinId, PinSpec, Placement,
    ReopenResult, reopen_pin_blocking,
};
use crate::data::node::PinPathUpdate;
use crate::data::{
    ResultTraceExt as _, SmallSet, del_btree, del_map, put_btree, put_map, shrink_map_if_sparse,
};
use crate::reclaim::ReleaseSignal;

#[derive(Debug)]
enum PinFd {
    Evicted,
    Resident(Arc<OwnedFd>),
    Unnamed(Arc<OwnedFd>),
}

struct PinSlot {
    placement: Placement,
    host_paths: Option<Box<SmallSet<HostBacking>>>,
    identity: NodeIdentity,
    immutable_fingerprint: Option<ImmutableFingerprint>,
    fd: PinFd,
    tick: u64,
}

impl PinSlot {
    fn host_paths_slice(&self) -> &[HostBacking] {
        match &self.host_paths {
            Some(set) => set.as_slice(),
            None => std::slice::from_ref(&self.placement.backing),
        }
    }

    fn host_paths_vec(&self) -> Vec<HostBacking> {
        self.host_paths_slice().to_vec()
    }

    fn find_host_path_for_graft(&self, graft: &HostTarget) -> Option<HostBacking> {
        self.host_paths_slice()
            .iter()
            .find(|p| p.graft() == graft)
            .cloned()
    }

    fn push_host_path(&mut self, host_path: HostBacking) {
        match &mut self.host_paths {
            Some(set) => set.push(host_path),
            None => {
                if host_path != self.placement.backing {
                    let mut set = SmallSet::one(self.placement.backing.clone());
                    set.push(host_path);
                    self.host_paths = Some(Box::new(set));
                }
            }
        }
    }

    fn set_host_paths(&mut self, set: SmallSet<HostBacking>) {
        match &set {
            SmallSet::One(only) if only == &self.placement.backing => {
                self.host_paths = None;
            }
            _ => {
                self.host_paths = Some(Box::new(set));
            }
        }
    }

    fn update_placement(&mut self, place: Placement) {
        if self.host_paths.is_none() && place.backing != self.placement.backing {
            self.host_paths = Some(Box::new(SmallSet::one(self.placement.backing.clone())));
        }
        self.placement = place;
    }
}

struct ReopenSpec {
    namespace: Arc<Namespace>,
    placement: Placement,
    host_paths: Vec<HostBacking>,
    identity: NodeIdentity,
    policy: ReopenPolicy,
    fair_key: FairKey,
}

struct InFlightReopen {
    spec: Arc<ReopenSpec>,
    waiters: Vec<DescriptorWaiter>,
}

enum ReopenStart {
    Direct,
    AfterFlush,
    EvictLease {
        coherence: CoherenceHandle,
        fallback_errno: Errno,
        released: OwnedNotified,
    },
}

async fn prepare_reopen_start(
    start: ReopenStart,
    io_pool: &IoPool,
    fd_released: &Notify,
) -> Result<(), Errno> {
    match start {
        ReopenStart::Direct => {}
        ReopenStart::AfterFlush => {
            io_pool.flush_closes().await;
            fd_released.notify_waiters();
        }
        ReopenStart::EvictLease {
            coherence,
            fallback_errno,
            released,
        } => {
            let mut released = std::pin::pin!(released);
            let already_released = released.as_mut().enable();
            if coherence.evict_idle_leases(1).await.unwrap_or(0) == 0 {
                if !already_released && !released.as_mut().enable() {
                    return Err(fallback_errno);
                }
            } else {
                io_pool.flush_closes().await;
                fd_released.notify_waiters();
            }
        }
    }
    Ok(())
}

pub(super) struct DescriptorBudgetActor {
    configured: Option<usize>,
    next_id: u64,
    tick: u64,
    pins: HashMap<PinId, PinSlot>,
    by_identity: HashMap<HostIdentity, SmallSet<PinId>>,
    lru: BTreeMap<u64, PinId>,
    in_flight: HashMap<PinId, InFlightReopen>,
    resident_count: usize,
    unnamed_count: usize,
    io_pool: IoPool,
    pressure_tx: watch::Sender<BudgetPressure>,
    coherence: watch::Receiver<Option<CoherenceHandle>>,
    emfile: bool,
    releases: ReleaseSignal,
    fd_released: Arc<Notify>,
    close_notify_pending: bool,
    close_notify_dirty: bool,
}

impl DescriptorBudgetActor {
    pub(super) fn new(
        configured: Option<usize>,
        io_pool: IoPool,
        pressure_tx: watch::Sender<BudgetPressure>,
        coherence: watch::Receiver<Option<CoherenceHandle>>,
        releases: ReleaseSignal,
        fd_released: Arc<Notify>,
    ) -> Self {
        Self {
            configured,
            next_id: 0,
            tick: 0,
            pins: HashMap::new(),
            by_identity: HashMap::new(),
            lru: BTreeMap::new(),
            in_flight: HashMap::new(),
            resident_count: 0,
            unnamed_count: 0,
            io_pool,
            pressure_tx,
            coherence,
            emfile: false,
            releases,
            fd_released,
            close_notify_pending: false,
            close_notify_dirty: false,
        }
    }

    fn spawn_close_notify(&mut self, ctx: &mut ActorContext<BudgetMsg>) {
        let io_pool = self.io_pool.clone();
        let fd_released = Arc::clone(&self.fd_released);
        let weak_self = ctx.weak_self();
        ctx.spawn(async move {
            io_pool.flush_closes().await;
            fd_released.notify_waiters();
            if let Some(handle) = weak_self.upgrade() {
                handle
                    .send(BudgetMsg::CloseNotifyDone)
                    .or_trace("descriptor budget stopped before CloseNotifyDone");
            }
        });
    }

    fn schedule_close_notify(&mut self, ctx: &mut ActorContext<BudgetMsg>) {
        if self.close_notify_pending {
            self.close_notify_dirty = true;
            return;
        }
        self.close_notify_pending = true;
        self.close_notify_dirty = false;
        self.spawn_close_notify(ctx);
    }

    fn handle_close_notify_done(&mut self, ctx: &mut ActorContext<BudgetMsg>) {
        if self.close_notify_dirty {
            self.close_notify_dirty = false;
            self.spawn_close_notify(ctx);
        } else {
            self.close_notify_pending = false;
        }
    }

    fn defer_close(&mut self, fd: OwnedFd, ctx: &mut ActorContext<BudgetMsg>) {
        self.io_pool.defer_close(fd);
        self.schedule_close_notify(ctx);
    }

    fn defer_close_batch(&mut self, fds: Vec<OwnedFd>, ctx: &mut ActorContext<BudgetMsg>) {
        if fds.is_empty() {
            return;
        }
        self.io_pool.defer_close_batch(fds);
        self.schedule_close_notify(ctx);
    }

    fn publish_counts(&self) {
        self.pressure_tx.send_modify(|pressure| {
            *pressure = BudgetPressure {
                counts: DescriptorCounts {
                    resident: self.resident_count,
                    unnamed: self.unnamed_count,
                    budget: self.configured,
                },
                emfile: self.emfile,
            };
        });
    }

    fn bump_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    fn index_pin(&mut self, host_id: HostIdentity, pin: PinId) {
        self.by_identity.entry(host_id).or_default().push(pin);
    }

    fn unindex_pin(&mut self, host_id: HostIdentity, pin: PinId) {
        if let Some(ids) = self.by_identity.get_mut(&host_id)
            && ids.remove(&pin)
            && ids.is_empty()
        {
            del_map(&mut self.by_identity, &host_id);
        }
    }

    fn evict_one_lru(&mut self) -> Option<OwnedFd> {
        let limit = self.lru.len();
        for _ in 0..limit {
            let (tick, pin) = self.lru.pop_first()?;
            let Some(slot) = self.pins.get_mut(&pin) else {
                continue;
            };
            if slot.tick != tick || !matches!(slot.fd, PinFd::Resident(_)) {
                continue;
            }
            let PinFd::Resident(arc_fd) = std::mem::replace(&mut slot.fd, PinFd::Evicted) else {
                continue;
            };
            match Arc::try_unwrap(arc_fd) {
                Ok(owned) => {
                    self.resident_count = self.resident_count.saturating_sub(1);
                    return Some(owned);
                }
                Err(arc_fd) => {
                    self.tick = self.tick.wrapping_add(1);
                    let next_tick = self.tick;
                    slot.fd = PinFd::Resident(arc_fd);
                    slot.tick = next_tick;
                    put_btree(&mut self.lru, next_tick, pin);
                }
            }
        }
        None
    }

    fn enforce_budget(&mut self, ctx: &mut ActorContext<BudgetMsg>) {
        if let Some(cap) = self.configured {
            let excess = self.resident_count.saturating_sub(cap);
            if excess > 0 {
                let evicted = self.evict_count(excess, ctx);
                tracing::trace!(evicted, cap, "enforced configured descriptor budget");
                return;
            }
        }
        self.publish_counts();
    }

    fn evict_count(&mut self, want: usize, ctx: &mut ActorContext<BudgetMsg>) -> usize {
        let mut evicted = Vec::new();
        for _ in 0..want {
            let Some(owned) = self.evict_one_lru() else {
                break;
            };
            evicted.push(owned);
        }
        let freed = evicted.len();
        self.defer_close_batch(evicted, ctx);
        self.publish_counts();
        freed
    }

    fn admit_resident(&mut self, pin: PinId, fd: Arc<OwnedFd>, ctx: &mut ActorContext<BudgetMsg>) {
        let tick = self.bump_tick();
        let mut defer = None;
        if let Some(slot) = self.pins.get_mut(&pin) {
            match &slot.fd {
                PinFd::Unnamed(_) => {
                    defer = Some(fd);
                }
                PinFd::Resident(_) => {
                    del_btree(&mut self.lru, &slot.tick);
                    slot.fd = PinFd::Resident(fd);
                    slot.tick = tick;
                    put_btree(&mut self.lru, tick, pin);
                }
                PinFd::Evicted => {
                    self.resident_count += 1;
                    slot.fd = PinFd::Resident(fd);
                    slot.tick = tick;
                    put_btree(&mut self.lru, tick, pin);
                }
            }
        } else {
            defer = Some(fd);
        }
        if let Some(fd) = defer
            && let Ok(owned) = Arc::try_unwrap(fd)
        {
            self.defer_close(owned, ctx);
        }
        self.enforce_budget(ctx);
    }

    fn shrink_if_sparse(&mut self) -> bool {
        let before = self.pins.capacity() + self.by_identity.capacity() + self.in_flight.capacity();
        shrink_map_if_sparse(&mut self.pins);
        shrink_map_if_sparse(&mut self.by_identity);
        shrink_map_if_sparse(&mut self.in_flight);
        let after = self.pins.capacity() + self.by_identity.capacity() + self.in_flight.capacity();
        after < before
    }

    fn insert_pin_slot(&mut self, spec: PinSpec) -> (PinId, Arc<OwnedFd>) {
        let host_id = spec.identity.host_identity();
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let id = PinId(self.next_id);
        let tick = self.bump_tick();
        let host_paths = (spec.host_path != spec.placement.backing)
            .then(|| Box::new(SmallSet::one(spec.host_path)));
        let arc_fd = Arc::new(spec.fd);
        let slot = PinSlot {
            placement: spec.placement,
            host_paths,
            identity: spec.identity,
            immutable_fingerprint: spec.immutable_fingerprint,
            fd: PinFd::Resident(Arc::clone(&arc_fd)),
            tick,
        };
        put_map(&mut self.pins, id, slot);
        self.index_pin(host_id, id);
        put_btree(&mut self.lru, tick, id);
        self.resident_count += 1;
        (id, arc_fd)
    }

    fn try_install_pin(
        &mut self,
        spec: PinSpec,
        ctx: &mut ActorContext<BudgetMsg>,
    ) -> Result<(PinId, Arc<OwnedFd>), Errno> {
        let host_id = spec.identity.host_identity();
        if try_reserve_map(&mut self.pins, 1).is_err()
            || (!self.by_identity.contains_key(&host_id)
                && try_reserve_map(&mut self.by_identity, 1).is_err())
        {
            self.defer_close(spec.fd, ctx);
            return Err(Errno::NOMEM);
        }
        let installed = self.insert_pin_slot(spec);
        self.enforce_budget(ctx);
        Ok(installed)
    }

    fn handle_install_with_fd(
        &mut self,
        spec: PinSpec,
        reply: Reply<Result<(PinId, Arc<OwnedFd>), Errno>>,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        reply.send(self.try_install_pin(spec, ctx));
    }

    fn handle_install_batch(
        &mut self,
        specs: Vec<PinSpec>,
        reply: Reply<Result<Vec<PinId>, Errno>>,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        let count = specs.len();
        if count == 0 {
            return reply.send(Ok(Vec::new()));
        }
        let Ok(mut ids) = try_vec_with_capacity(count) else {
            let fds = specs.into_iter().map(|s| s.fd).collect();
            self.defer_close_batch(fds, ctx);
            return reply.send(Err(Errno::NOMEM));
        };
        if try_reserve_map(&mut self.pins, count).is_err()
            || try_reserve_map(&mut self.by_identity, count).is_err()
        {
            let fds = specs.into_iter().map(|s| s.fd).collect();
            self.defer_close_batch(fds, ctx);
            return reply.send(Err(Errno::NOMEM));
        }
        for spec in specs {
            let (id, _) = self.insert_pin_slot(spec);
            ids.push(id);
        }
        self.enforce_budget(ctx);
        reply.send(Ok(ids));
    }

    fn dispatch_descriptor(
        &mut self,
        pin: PinId,
        namespace: Arc<Namespace>,
        fair_key: FairKey,
        waiter: DescriptorWaiter,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        if waiter.is_closed() {
            return;
        }
        let Some(slot) = self.pins.get_mut(&pin) else {
            return waiter.send_err(Errno::STALE);
        };
        match &slot.fd {
            PinFd::Unnamed(fd) => return waiter.send_ok(Arc::clone(fd)),
            PinFd::Resident(fd) => {
                let cloned = Arc::clone(fd);
                if slot.tick != self.tick {
                    let old_tick = slot.tick;
                    self.tick = self.tick.wrapping_add(1);
                    let next_tick = self.tick;
                    slot.tick = next_tick;
                    del_btree(&mut self.lru, &old_tick);
                    put_btree(&mut self.lru, next_tick, pin);
                }
                return waiter.send_ok(cloned);
            }
            PinFd::Evicted => {}
        }
        if let Some(entry) = self.in_flight.get_mut(&pin) {
            entry.waiters.retain(|existing| !existing.is_closed());
            if try_reserve_vec(&mut entry.waiters, 1).is_err() {
                return waiter.send_err(Errno::NOMEM);
            }
            entry.waiters.push(waiter);
            return;
        }
        let spec = Arc::new(ReopenSpec {
            namespace,
            placement: slot.placement.clone(),
            host_paths: slot.host_paths_vec(),
            identity: slot.identity,
            policy: slot
                .immutable_fingerprint
                .map_or(ReopenPolicy::Strict, ReopenPolicy::ImmutableRebind),
            fair_key,
        });
        drop(self.in_flight.insert(
            pin,
            InFlightReopen {
                spec: Arc::clone(&spec),
                waiters: vec![waiter],
            },
        ));
        self.spawn_reopen(pin, spec, ReopenStart::Direct, ctx);
    }

    fn spawn_reopen(
        &self,
        pin: PinId,
        spec: Arc<ReopenSpec>,
        start: ReopenStart,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        let (io_pool, fd_released, weak_self) = (
            self.io_pool.clone(),
            Arc::clone(&self.fd_released),
            ctx.weak_self(),
        );
        let fair_key = spec.fair_key;
        ctx.spawn(with_fair_key(fair_key, async move {
            if let Err(fallback_errno) = prepare_reopen_start(start, &io_pool, &fd_released).await {
                if let Some(handle) = weak_self.upgrade() {
                    handle
                        .send(BudgetMsg::ReopenFinished {
                            pin,
                            result: Err(fallback_errno),
                            exhausted: true,
                        })
                        .or_trace("descriptor budget stopped before ReopenFinished");
                }
                return;
            }
            let outcome = loop {
                let mut released = std::pin::pin!(fd_released.notified());
                let already_released = released.as_mut().enable();
                let spec_for_io = Arc::clone(&spec);
                let result = io_pool
                    .spawn(move || {
                        reopen_pin_blocking(
                            &spec_for_io.namespace,
                            &spec_for_io.placement,
                            &spec_for_io.host_paths,
                            spec_for_io.identity,
                            spec_for_io.policy,
                        )
                    })
                    .await
                    .unwrap_or(Err(Errno::IO));
                if let Err(errno) = result
                    && out_of_descriptors(errno)
                    && (already_released || released.as_mut().enable())
                {
                    continue;
                }
                break result;
            };
            if let Some(handle) = weak_self.upgrade() {
                handle
                    .send(BudgetMsg::ReopenFinished {
                        pin,
                        result: outcome,
                        exhausted: false,
                    })
                    .or_trace("descriptor budget stopped before ReopenFinished");
            }
        }));
    }

    fn handle_descriptor_for_graft(
        &mut self,
        pin: PinId,
        graft: &HostTarget,
        namespace: Arc<Namespace>,
        fair_key: FairKey,
        reply: GraftDescriptorReply,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        let Some(slot) = self.pins.get(&pin) else {
            return reply.send(Ok(None));
        };
        let Some(host_path) = slot.find_host_path_for_graft(graft) else {
            return reply.send(Ok(None));
        };
        self.dispatch_descriptor(
            pin,
            namespace,
            fair_key,
            DescriptorWaiter::ForGraft { host_path, reply },
            ctx,
        );
    }

    fn handle_reopen_finished(
        &mut self,
        pin: PinId,
        result: Result<ReopenResult, Errno>,
        exhausted: bool,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        let Some(mut entry) = self.in_flight.remove(&pin) else {
            if let Ok(reopened) = result {
                self.defer_close(reopened.fd, ctx);
            }
            return;
        };
        match result {
            Ok(reopened) => {
                let arc_fd = Arc::new(reopened.fd);
                let mut reindex = None;
                if let Some(slot) = self.pins.get_mut(&pin) {
                    let old_host = slot.identity.host_identity();
                    let new_host = reopened.identity.host_identity();
                    if old_host != new_host {
                        reindex = Some((old_host, new_host));
                    }
                    slot.identity = reopened.identity;
                }
                if let Some((old_host, new_host)) = reindex {
                    self.unindex_pin(old_host, pin);
                    self.index_pin(new_host, pin);
                }
                self.admit_resident(pin, Arc::clone(&arc_fd), ctx);
                for waiter in entry.waiters {
                    if !waiter.is_closed() {
                        waiter.send_ok(Arc::clone(&arc_fd));
                    }
                }
                if let Ok(owned) = Arc::try_unwrap(arc_fd) {
                    self.defer_close(owned, ctx);
                }
            }
            Err(errno) => {
                let mut reply_errno = errno;
                if out_of_descriptors(errno) {
                    if self.pins.contains_key(&pin) {
                        self.emfile = true;
                        entry.waiters.retain(|waiter| !waiter.is_closed());
                        if !entry.waiters.is_empty() {
                            if self.evict_count(1, ctx) > 0 {
                                let spec = Arc::clone(&entry.spec);
                                drop(self.in_flight.insert(pin, entry));
                                self.spawn_reopen(pin, spec, ReopenStart::AfterFlush, ctx);
                                return;
                            }
                            if !exhausted && let Some(coherence) = self.coherence.borrow().clone() {
                                self.publish_counts();
                                let spec = Arc::clone(&entry.spec);
                                drop(self.in_flight.insert(pin, entry));
                                self.spawn_reopen(
                                    pin,
                                    spec,
                                    ReopenStart::EvictLease {
                                        coherence,
                                        fallback_errno: errno,
                                        released: Arc::clone(&self.fd_released).notified_owned(),
                                    },
                                    ctx,
                                );
                                return;
                            }
                        }
                        self.publish_counts();
                    } else {
                        reply_errno = Errno::STALE;
                    }
                }
                for waiter in entry.waiters {
                    if !waiter.is_closed() {
                        waiter.send_err(reply_errno);
                    }
                }
            }
        }
    }

    fn remove_pin_slot(&mut self, pin: PinId, mut on_close: impl FnMut(OwnedFd)) -> bool {
        let Some(slot) = self.pins.remove(&pin) else {
            return false;
        };
        self.unindex_pin(slot.identity.host_identity(), pin);
        match slot.fd {
            PinFd::Evicted => {}
            PinFd::Resident(fd) => {
                del_btree(&mut self.lru, &slot.tick);
                self.resident_count = self.resident_count.saturating_sub(1);
                if let Ok(owned) = Arc::try_unwrap(fd) {
                    on_close(owned);
                }
            }
            PinFd::Unnamed(fd) => {
                self.unnamed_count = self.unnamed_count.saturating_sub(1);
                if let Ok(owned) = Arc::try_unwrap(fd) {
                    on_close(owned);
                }
            }
        }
        true
    }

    fn finish_drop_pins(&mut self) {
        if self
            .configured
            .is_none_or(|cap| self.resident_count.saturating_add(self.unnamed_count) < cap)
        {
            self.emfile = false;
        }
        if self.shrink_if_sparse() {
            self.releases.notify();
        }
        self.publish_counts();
    }

    fn handle_drop_pin(&mut self, pin: PinId, ctx: &mut ActorContext<BudgetMsg>) {
        let mut closed = None;
        if self.remove_pin_slot(pin, |fd| closed = Some(fd)) {
            if let Some(fd) = closed {
                self.defer_close(fd, ctx);
            }
            self.finish_drop_pins();
        }
    }

    fn handle_drop_pins(&mut self, pins: Vec<PinId>, ctx: &mut ActorContext<BudgetMsg>) {
        if pins.is_empty() {
            return;
        }
        let mut to_close = Vec::new();
        let mut removed_any = false;
        for pin in pins {
            removed_any |= self.remove_pin_slot(pin, |fd| to_close.push(fd));
        }
        if !removed_any {
            return;
        }
        self.defer_close_batch(to_close, ctx);
        self.finish_drop_pins();
    }

    fn handle_adopt_unnamed(
        &mut self,
        identity: NodeIdentity,
        fd: &Arc<OwnedFd>,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        let Some(pin_ids) = self.by_identity.get(&identity.host_identity()).cloned() else {
            return;
        };
        let mut changed = false;
        let mut to_close = Vec::new();
        for &pin_id in pin_ids.iter() {
            let Some(slot) = self.pins.get_mut(&pin_id) else {
                continue;
            };
            if matches!(slot.fd, PinFd::Unnamed(_)) {
                continue;
            }
            let same = match slot.identity.matching(&identity) {
                IdentityMatch::Different => false,
                IdentityMatch::ProvenByBirth => true,
                IdentityMatch::ByNumbers => matches!(slot.fd, PinFd::Resident(_)),
            };
            if same {
                if let PinFd::Resident(res_fd) =
                    std::mem::replace(&mut slot.fd, PinFd::Unnamed(Arc::clone(fd)))
                {
                    del_btree(&mut self.lru, &slot.tick);
                    self.resident_count = self.resident_count.saturating_sub(1);
                    if let Ok(owned) = Arc::try_unwrap(res_fd) {
                        to_close.push(owned);
                    }
                }
                self.unnamed_count += 1;
                changed = true;
            }
        }
        self.defer_close_batch(to_close, ctx);
        if changed {
            self.publish_counts();
        }
    }

    fn handle_update_paths(&mut self, updates: Vec<PinPathUpdate>) {
        for (pin, placement, old_path, new_path) in updates {
            let Some(slot) = self.pins.get_mut(&pin) else {
                continue;
            };
            if let Some(place) = placement {
                slot.update_placement(place);
            }
            if let (Some(old), Some(new)) = (old_path, new_path.clone()) {
                let mut next = SmallSet::Empty;
                for p in slot.host_paths_vec() {
                    let rewritten = p.strip_prefix(&old).map(|under| new.extend(under));
                    next.push(rewritten.unwrap_or(p));
                }
                slot.set_host_paths(next);
            } else if let Some(new) = new_path {
                slot.push_host_path(new);
            }
        }
    }

    fn handle_rewrite_host_paths(&mut self, swaps: &[(HostBacking, HostBacking)]) {
        let rewrite = |p: &HostBacking| {
            swaps
                .iter()
                .find_map(|(old, new)| p.strip_prefix(old).map(|under| new.extend(under)))
        };
        for slot in self.pins.values_mut() {
            if let Some(next) = rewrite(&slot.placement.backing) {
                slot.placement.backing = next;
            }
            if let Some(paths) = slot.host_paths.as_ref().map(|set| set.to_vec()) {
                let mut next = SmallSet::Empty;
                for p in paths {
                    next.push(rewrite(&p).unwrap_or(p));
                }
                slot.set_host_paths(next);
            }
        }
    }
}

impl Actor for DescriptorBudgetActor {
    type Message = BudgetMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            BudgetMsg::InstallWithFd(spec, reply) => self.handle_install_with_fd(spec, reply, ctx),
            BudgetMsg::InstallBatch(specs, reply) => self.handle_install_batch(specs, reply, ctx),
            BudgetMsg::Descriptor(pin, ns, fair_key, reply) => {
                self.dispatch_descriptor(pin, ns, fair_key, DescriptorWaiter::Fd(reply), ctx);
            }
            BudgetMsg::DescriptorForGraft(pin, graft, ns, fair_key, reply) => {
                self.handle_descriptor_for_graft(pin, &graft, ns, fair_key, reply, ctx);
            }
            BudgetMsg::ReopenFinished {
                pin,
                result,
                exhausted,
            } => self.handle_reopen_finished(pin, result, exhausted, ctx),
            BudgetMsg::DropPin(pin) => self.handle_drop_pin(pin, ctx),
            BudgetMsg::DropPins(pins) => self.handle_drop_pins(pins, ctx),
            BudgetMsg::AdoptUnnamed(id, fd) => self.handle_adopt_unnamed(id, &fd, ctx),
            BudgetMsg::UpdatePaths(updates) => self.handle_update_paths(updates),
            BudgetMsg::RewriteHostPaths(swaps) => self.handle_rewrite_host_paths(&swaps),
            BudgetMsg::AddHostPath(pin, hp) => {
                if let Some(slot) = self.pins.get_mut(&pin) {
                    slot.push_host_path(hp);
                }
            }
            BudgetMsg::EvictForRoom(reply) => {
                reply.send(self.evict_count(1, ctx));
            }
            BudgetMsg::Counts(reply) => reply.send(DescriptorCounts {
                resident: self.resident_count,
                unnamed: self.unnamed_count,
                budget: self.configured,
            }),
            BudgetMsg::NoteEmfile => {
                self.emfile = true;
                self.publish_counts();
            }
            BudgetMsg::ClearEmfile => {
                if self.emfile {
                    self.emfile = false;
                    self.publish_counts();
                }
            }
            BudgetMsg::CloseNotifyDone => self.handle_close_notify_done(ctx),
        }
        std::future::ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        level: PressureLevel,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        for entry in self.in_flight.values_mut() {
            entry.waiters.retain(|waiter| !waiter.is_closed());
        }
        let freed = level > PressureLevel::Normal && self.resident_count > 0 && {
            let evicted = self.evict_count(self.resident_count, ctx) > 0;
            if self.shrink_if_sparse() {
                self.releases.notify();
            }
            evicted
        };
        std::future::ready(freed)
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::future::Future;
    use std::num::NonZeroUsize;
    use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Waker};
    use std::time::Duration;

    use rustix::fs::OFlags;
    use rustix::io::Errno;
    use tokio::sync::{Notify, watch};
    use voidport_actor::{
        ActorError, ActorHandle, FairKey, IoPool, ManualPressure, MemoryCoordinator, PressureLevel,
        spawn_actor_with_memory,
    };
    use voidport_coherence::{
        ChannelId, CoherenceConfig, Coverage, DaxWindowBackend, NoticeSink, OpenFileRequest, Pages,
        SessionId, spawn_coherence_actor_with_pool,
    };
    use voidport_host::HostAttr;
    use voidport_host::open::ReopenPolicy;
    use voidport_proto::ops::recall::Grants;
    use voidport_rules::{NamespacePath, Resolution};
    use voidport_session::Window;
    use voidport_state::{
        DescriptorCounts, Environment, Namespace, StateDocument, build_namespace,
    };

    use super::{
        DescriptorBudgetActor, InFlightReopen, PinSlot, ReopenSpec, ReopenStart,
        prepare_reopen_start,
    };
    use crate::data::descriptor_budget::{
        BudgetMsg, BudgetPressure, DescriptorBudget, PinId, PinSpec, Placement,
    };
    use crate::reclaim::ReleaseSignal;

    struct NoopNoticeSink;

    impl NoticeSink for NoopNoticeSink {
        fn send_recall(&self, _session: SessionId, _recall_id: u64, _node: u64, _covers: Grants) {}

        fn send_window_recall(
            &self,
            _session: SessionId,
            _recall_id: u64,
            _node: u64,
            _from_offset: u64,
        ) {
        }
    }

    struct NoopDaxBackend;

    impl DaxWindowBackend for NoopDaxBackend {
        fn map_region<'a>(
            &'a self,
            _channel: ChannelId,
            _shm_offset: u64,
            _len: u64,
            _fd: BorrowedFd<'a>,
            _file_offset: u64,
            _writable: bool,
        ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>> {
            Box::pin(async { Ok(()) })
        }

        fn unmap_region(
            &self,
            _channel: ChannelId,
            _shm_offset: u64,
            _len: u64,
        ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>> {
            Box::pin(async { Ok(()) })
        }
    }

    type DescriptorFut =
        Pin<Box<dyn Future<Output = Result<Result<Arc<OwnedFd>, Errno>, ActorError>> + Send>>;

    fn enqueue_descriptor(
        handle: &ActorHandle<BudgetMsg>,
        pin: PinId,
        ns: Arc<Namespace>,
    ) -> DescriptorFut {
        let handle = handle.clone();
        let mut fut = Box::pin(async move {
            handle
                .ask(|reply| BudgetMsg::Descriptor(pin, ns, FairKey::Global, reply))
                .await
        });
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        fut
    }

    fn test_namespace(dir: &Path) -> Result<Arc<Namespace>, Box<dyn std::error::Error>> {
        let toml = format!(
            "[[namespaces]]\nname = \"work\"\n\n[[namespaces.rules]]\npath = \"/share\"\ntarget = {:?}\nmode = \"rw\"\n",
            dir.to_string_lossy()
        );
        let doc = StateDocument::from_toml(&toml)?;
        let spec = doc
            .namespaces
            .first()
            .ok_or("missing namespace in test document")?;
        Ok(Arc::new(build_namespace(
            spec,
            &Environment::for_state_file(&dir.join("state.toml")),
        )?))
    }

    fn spec_for_file(
        ns: &Namespace,
        name: &str,
        host_file: &Path,
    ) -> Result<PinSpec, Box<dyn std::error::Error>> {
        let fd: OwnedFd = File::open(host_file)?.into();
        let attr = HostAttr::of(fd.as_fd())?;
        let path = NamespacePath::parse(name)?;
        let Resolution::HostBacked { backing, .. } = ns.rules().resolve_path(&path) else {
            return Err("expected host-backed resolution".into());
        };
        Ok(PinSpec {
            fd,
            placement: Placement {
                path,
                backing: backing.clone(),
            },
            host_path: backing,
            identity: attr.node_identity(),
            immutable_fingerprint: None,
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn eviction_skips_shared_pin_fds_and_only_counts_closed_fds()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-evict");
        let path_a = dir.path().join("a.txt");
        let path_b = dir.path().join("b.txt");
        drop(File::create(&path_a)?);
        drop(File::create(&path_b)?);

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let fd_released = Arc::new(Notify::new());
        let (budget, runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases,
            Arc::clone(&fd_released),
        );

        let pin_a = budget
            .install(spec_for_file(&ns, "/share/a.txt", &path_a)?)
            .await?;
        let pin_b = budget
            .install(spec_for_file(&ns, "/share/b.txt", &path_b)?)
            .await?;

        let held_a = budget.descriptor(pin_a, Arc::clone(&ns)).await?;
        let held_b = budget.descriptor(pin_b, Arc::clone(&ns)).await?;

        assert_eq!(budget.evict_for_room().await, 0);
        assert_eq!(budget.counts().await.resident, 2);

        drop(held_b);
        let evicted_waiter = fd_released.notified();
        tokio::pin!(evicted_waiter);
        assert!(!evicted_waiter.as_mut().enable());
        assert_eq!(budget.evict_for_room().await, 1);
        evicted_waiter.await;
        assert_eq!(budget.counts().await.resident, 1);

        drop(held_a);
        assert_eq!(budget.evict_for_room().await, 1);
        assert_eq!(budget.counts().await.resident, 0);

        budget.drop_pins(vec![pin_a, pin_b]);
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn install_batch_drop_pins_and_held_fd_lru_bump() -> Result<(), Box<dyn std::error::Error>>
    {
        assert!(size_of::<PinSlot>() <= 160);
        assert_eq!(size_of::<crate::data::SmallSet<super::PinId>>(), 16);
        let dir = voidport_test_host::TempDir::new("descriptor-budget-batch");
        let mut files = Vec::new();
        for idx in 0..8 {
            let p = dir.path().join(format!("f{idx}.txt"));
            drop(File::create(&p)?);
            files.push(p);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, runner) = DescriptorBudget::spawn(
            NonZeroUsize::new(4),
            io_pool.clone(),
            &memory,
            releases,
            Arc::new(Notify::new()),
        );

        let initial_specs = vec![
            spec_for_file(&ns, "/share/f0.txt", &files[0])?,
            spec_for_file(&ns, "/share/f1.txt", &files[1])?,
            spec_for_file(&ns, "/share/f2.txt", &files[2])?,
            spec_for_file(&ns, "/share/f3.txt", &files[3])?,
        ];
        let initial_pins = budget.install_batch(initial_specs).await?;
        assert_eq!(initial_pins.len(), 4);
        assert_eq!(budget.counts().await.resident, 4);

        let held_0 = budget.descriptor(initial_pins[0], Arc::clone(&ns)).await?;
        let held_1 = budget.descriptor(initial_pins[1], Arc::clone(&ns)).await?;

        let more_specs = vec![
            spec_for_file(&ns, "/share/f4.txt", &files[4])?,
            spec_for_file(&ns, "/share/f5.txt", &files[5])?,
            spec_for_file(&ns, "/share/f6.txt", &files[6])?,
            spec_for_file(&ns, "/share/f7.txt", &files[7])?,
        ];
        let more_pins = budget.install_batch(more_specs).await?;
        assert_eq!(more_pins.len(), 4);
        assert_eq!(budget.counts().await.resident, 4);

        let Resolution::HostBacked { backing, .. } = ns
            .rules()
            .resolve_path(&NamespacePath::parse("/share/f2.txt")?)
        else {
            return Err("expected host-backed resolution".into());
        };
        let reopened = budget
            .descriptor_for_graft(initial_pins[2], backing.graft().clone(), Arc::clone(&ns))
            .await?;
        assert!(reopened.is_some());

        drop((held_0, held_1, reopened));
        for _ in 0..4 {
            assert_eq!(budget.evict_for_room().await, 1);
        }
        assert_eq!(budget.evict_for_room().await, 0);
        assert_eq!(budget.counts().await.resident, 0);

        let mut all_pins = initial_pins;
        all_pins.extend(more_pins);
        budget.drop_pins(all_pins);
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn install_with_fd_shares_resident_descriptor_with_subsequent_lookups()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-install-with-fd");
        let file = dir.path().join("only.txt");
        drop(File::create(&file)?);

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let fd_released = Arc::new(Notify::new());
        let (budget, runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases,
            Arc::clone(&fd_released),
        );

        let (pin, installed_fd) = budget
            .install_with_fd(spec_for_file(&ns, "/share/only.txt", &file)?)
            .await?;
        let fetched_first = budget.descriptor(pin, Arc::clone(&ns)).await?;
        let fetched_second = budget.descriptor(pin, Arc::clone(&ns)).await?;
        assert!(Arc::ptr_eq(&installed_fd, &fetched_first));
        assert!(Arc::ptr_eq(&installed_fd, &fetched_second));

        drop((installed_fd, fetched_first, fetched_second));
        let dropped_waiter = fd_released.notified();
        tokio::pin!(dropped_waiter);
        assert!(!dropped_waiter.as_mut().enable());
        budget.drop_pin(pin);
        dropped_waiter.await;
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unconfigured_cache_grows_without_artificial_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-unbounded");
        let count = 40usize;
        let mut files = Vec::with_capacity(count);
        for idx in 0..count {
            let p = dir.path().join(format!("u{idx}.txt"));
            drop(File::create(&p)?);
            files.push(p);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases,
            Arc::new(Notify::new()),
        );

        let specs: Vec<_> = files
            .iter()
            .enumerate()
            .map(|(idx, p)| spec_for_file(&ns, &format!("/share/u{idx}.txt"), p))
            .collect::<Result<_, _>>()?;
        let pins = budget.install_batch(specs).await?;
        let counts = budget.counts().await;
        assert_eq!(counts.resident, count);
        assert_eq!(counts.budget, None);

        budget.drop_pins(pins);
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn emfile_eviction_releases_single_lru_descriptor_and_wakes_waiters()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-emfile-one");
        let count = 16usize;
        let mut files = Vec::with_capacity(count);
        for idx in 0..count {
            let p = dir.path().join(format!("e{idx}.txt"));
            drop(File::create(&p)?);
            files.push(p);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let fd_released = Arc::new(Notify::new());
        let (budget, runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases,
            Arc::clone(&fd_released),
        );

        let specs: Vec<_> = files
            .iter()
            .enumerate()
            .map(|(idx, p)| spec_for_file(&ns, &format!("/share/e{idx}.txt"), p))
            .collect::<Result<_, _>>()?;
        let pins = budget.install_batch(specs).await?;
        assert_eq!(budget.counts().await.resident, count);

        let waiter = fd_released.notified();
        tokio::pin!(waiter);
        assert!(!waiter.as_mut().enable());

        let mut attempts = 0usize;
        let recovered = budget
            .retry_emfile(|| {
                attempts += 1;
                let attempt = attempts;
                async move {
                    if attempt == 1 {
                        Err(Errno::MFILE)
                    } else {
                        Ok(attempt)
                    }
                }
            })
            .await?;
        assert_eq!(recovered, 2);
        waiter.await;

        let after_emfile = budget.pressure_snapshot();
        assert_eq!(after_emfile.counts.resident, count - 1);
        assert_eq!(after_emfile.counts.budget, None);
        assert!(after_emfile.emfile);

        budget.clear_emfile();
        assert_eq!(budget.counts().await.resident, count - 1);
        assert!(!budget.pressure_snapshot().emfile);

        budget.drop_pins(pins);
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, rel_rx));
        Ok(())
    }

    struct EvictedReopenFixture {
        handle: ActorHandle<BudgetMsg>,
        runner: voidport_actor::ActorRunner,
        target_pin: PinId,
        idle_pins: Vec<PinId>,
        expected_identity: voidport_host::NodeIdentity,
        pressure_rx: watch::Receiver<BudgetPressure>,
        coherence_tx: watch::Sender<Option<voidport_coherence::CoherenceHandle>>,
        rel_rx: watch::Receiver<u64>,
    }

    fn spawn_evicted_reopen_fixture(
        ns: &Arc<Namespace>,
        target: (&str, &Path),
        idle_files: &[(&str, &Path)],
        io_pool: &IoPool,
        memory: &voidport_actor::MemoryHandle,
        coherence: Option<voidport_coherence::CoherenceHandle>,
        fd_released: Arc<Notify>,
    ) -> Result<EvictedReopenFixture, Box<dyn std::error::Error>> {
        let (releases, rel_rx) = ReleaseSignal::new();
        let (pressure_tx, pressure_rx) = watch::channel(BudgetPressure {
            counts: DescriptorCounts::default(),
            emfile: false,
        });
        let (coherence_tx, coherence_rx) = watch::channel(coherence);
        let mut actor = DescriptorBudgetActor::new(
            None,
            io_pool.clone(),
            pressure_tx,
            coherence_rx,
            releases,
            fd_released,
        );
        let spec = spec_for_file(ns, target.0, target.1)?;
        let expected_identity = spec.identity;
        let reopen_spec = Arc::new(ReopenSpec {
            namespace: Arc::clone(ns),
            placement: spec.placement.clone(),
            host_paths: vec![spec.host_path.clone()],
            identity: spec.identity,
            policy: ReopenPolicy::Strict,
            fair_key: FairKey::Global,
        });
        let (target_pin, target_fd) = actor.insert_pin_slot(spec);
        drop(target_fd);
        let evicted = actor.evict_one_lru();
        assert!(evicted.is_some());
        drop(evicted);

        let mut idle_pins = Vec::with_capacity(idle_files.len());
        for &(name, path) in idle_files {
            let (idle_pin, fd) = actor.insert_pin_slot(spec_for_file(ns, name, path)?);
            drop(fd);
            idle_pins.push(idle_pin);
        }
        drop(actor.in_flight.insert(
            target_pin,
            InFlightReopen {
                spec: reopen_spec,
                waiters: Vec::new(),
            },
        ));
        let (handle, runner) = spawn_actor_with_memory(actor, memory);
        Ok(EvictedReopenFixture {
            handle,
            runner,
            target_pin,
            idle_pins,
            expected_identity,
            pressure_rx,
            coherence_tx,
            rel_rx,
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_waiter_ends_emfile_retry_and_reopen_without_stalling()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-cancel");
        let idle_count = 3usize;
        let mut files = Vec::with_capacity(idle_count + 1);
        for idx in 0..=idle_count {
            let path = dir.path().join(format!("c{idx}.txt"));
            drop(File::create(&path)?);
            files.push(path);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let idle_names: Vec<String> = (1..=idle_count)
            .map(|idx| format!("/share/c{idx}.txt"))
            .collect();
        let idle_specs: Vec<(&str, &Path)> = idle_names
            .iter()
            .zip(files.iter().skip(1))
            .map(|(name, path)| (name.as_str(), path.as_path()))
            .collect();
        let fixture = spawn_evicted_reopen_fixture(
            &ns,
            ("/share/c0.txt", &files[0]),
            &idle_specs,
            &io_pool,
            &memory,
            None,
            Arc::new(Notify::new()),
        )?;

        let cancelled_waiter =
            enqueue_descriptor(&fixture.handle, fixture.target_pin, Arc::clone(&ns));
        assert_eq!(
            fixture.handle.ask(BudgetMsg::Counts).await?.resident,
            idle_count
        );

        drop(cancelled_waiter);
        fixture.handle.send(BudgetMsg::ReopenFinished {
            pin: fixture.target_pin,
            result: Err(Errno::MFILE),
            exhausted: false,
        })?;

        assert_eq!(
            fixture.handle.ask(BudgetMsg::Counts).await?.resident,
            idle_count
        );
        assert!(fixture.pressure_rx.borrow().emfile);

        let reopened_fd = fixture
            .handle
            .ask(|reply| {
                BudgetMsg::Descriptor(fixture.target_pin, Arc::clone(&ns), FairKey::Global, reply)
            })
            .await??;
        assert!(
            fixture
                .expected_identity
                .matches(&HostAttr::of(reopened_fd.as_fd())?.node_identity())
        );
        assert_eq!(
            fixture.handle.ask(BudgetMsg::Counts).await?.resident,
            idle_count + 1
        );
        drop(reopened_fd);

        let mut all_pins = vec![fixture.target_pin];
        all_pins.extend(fixture.idle_pins);
        fixture.handle.send(BudgetMsg::DropPins(all_pins))?;
        assert_eq!(fixture.handle.ask(BudgetMsg::Counts).await?.resident, 0);
        io_pool.flush_closes().await;
        fixture.runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, fixture.coherence_tx, fixture.rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn emfile_on_dropped_pin_returns_stale_without_evicting_live_pins()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-dropped-emfile");
        let idle_count = 3usize;
        let mut files = Vec::with_capacity(idle_count + 1);
        for idx in 0..=idle_count {
            let path = dir.path().join(format!("d{idx}.txt"));
            drop(File::create(&path)?);
            files.push(path);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let idle_names: Vec<String> = (1..=idle_count)
            .map(|idx| format!("/share/d{idx}.txt"))
            .collect();
        let idle_specs: Vec<(&str, &Path)> = idle_names
            .iter()
            .zip(files.iter().skip(1))
            .map(|(name, path)| (name.as_str(), path.as_path()))
            .collect();
        let fixture = spawn_evicted_reopen_fixture(
            &ns,
            ("/share/d0.txt", &files[0]),
            &idle_specs,
            &io_pool,
            &memory,
            None,
            Arc::new(Notify::new()),
        )?;

        let live_waiter = enqueue_descriptor(&fixture.handle, fixture.target_pin, Arc::clone(&ns));
        assert_eq!(
            fixture.handle.ask(BudgetMsg::Counts).await?.resident,
            idle_count
        );

        fixture
            .handle
            .send(BudgetMsg::DropPin(fixture.target_pin))?;
        fixture.handle.send(BudgetMsg::ReopenFinished {
            pin: fixture.target_pin,
            result: Err(Errno::MFILE),
            exhausted: false,
        })?;

        assert_eq!(live_waiter.await?.err(), Some(Errno::STALE));
        assert_eq!(
            fixture.handle.ask(BudgetMsg::Counts).await?.resident,
            idle_count
        );
        assert!(!fixture.pressure_rx.borrow().emfile);
        assert_eq!(
            fixture
                .handle
                .ask(|reply| {
                    BudgetMsg::Descriptor(
                        fixture.target_pin,
                        Arc::clone(&ns),
                        FairKey::Global,
                        reply,
                    )
                })
                .await?
                .err(),
            Some(Errno::STALE)
        );

        fixture
            .handle
            .send(BudgetMsg::DropPins(fixture.idle_pins))?;
        assert_eq!(fixture.handle.ask(BudgetMsg::Counts).await?.resident, 0);
        io_pool.flush_closes().await;
        fixture.runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, fixture.coherence_tx, fixture.rel_rx));
        Ok(())
    }

    async fn stop_evicted_fixture(
        fixture: EvictedReopenFixture,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let mut pins = vec![fixture.target_pin];
        pins.extend(fixture.idle_pins);
        fixture.handle.send(BudgetMsg::DropPins(pins))?;
        assert_eq!(fixture.handle.ask(BudgetMsg::Counts).await?.resident, 0);
        fixture.runner.stop().await?;
        drop((fixture.pressure_rx, fixture.coherence_tx, fixture.rel_rx));
        Ok(())
    }

    async fn seed_idle_lease(
        coherence: &voidport_coherence::CoherenceHandle,
        lease_path: &Path,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let session = SessionId(1);
        coherence.subscribe(session).await?;
        let window = Window::new(Duration::from_secs(10), Duration::from_secs(5))
            .ok_or("valid recall window")?;
        assert_eq!(
            coherence.grant_window(session, Some(window)).await?,
            Some(window)
        );
        let lease_fd: OwnedFd = File::open(lease_path)?.into();
        let leased_identity = HostAttr::of(lease_fd.as_fd())?.host_identity();
        let opened = coherence
            .open_file(OpenFileRequest {
                session,
                identity: leased_identity,
                node_id: 1,
                coverage: Coverage::HostLease,
                pinned: Arc::new(lease_fd),
                flags: OFlags::RDONLY,
                created: None,
                transfer: None,
            })
            .await?;
        assert_eq!(opened.pages, Pages::Taken);
        coherence
            .close_handle(session, leased_identity, true)
            .await?;
        assert_eq!(coherence.stats().await?.idle_fds, 1);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn emfile_evicts_idle_lease_and_retries_on_concurrent_release()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-evict-lease");
        let target_path = dir.path().join("target.txt");
        let lease_path = dir.path().join("lease.txt");
        drop(File::create(&target_path)?);
        drop(File::create(&lease_path)?);

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let fd_released = Arc::new(Notify::new());
        let (coherence, coherence_runner) = spawn_coherence_actor_with_pool(
            io_pool.clone(),
            Arc::new(NoopNoticeSink),
            Arc::new(NoopDaxBackend),
            CoherenceConfig {
                fd_released: Some(Arc::clone(&fd_released)),
                ..CoherenceConfig::default()
            },
            Some(&memory),
        )?;
        seed_idle_lease(&coherence, &lease_path).await?;

        let fixture = spawn_evicted_reopen_fixture(
            &ns,
            ("/share/target.txt", &target_path),
            &[],
            &io_pool,
            &memory,
            Some(coherence.clone()),
            Arc::clone(&fd_released),
        )?;
        let waiter = enqueue_descriptor(&fixture.handle, fixture.target_pin, Arc::clone(&ns));
        assert_eq!(fixture.handle.ask(BudgetMsg::Counts).await?.resident, 0);
        fixture.handle.send(BudgetMsg::ReopenFinished {
            pin: fixture.target_pin,
            result: Err(Errno::MFILE),
            exhausted: false,
        })?;
        let reopened = waiter.await??;
        assert!(
            fixture
                .expected_identity
                .matches(&HostAttr::of(reopened.as_fd())?.node_identity())
        );
        assert_eq!(coherence.stats().await?.idle_fds, 0);
        assert_eq!(fixture.handle.ask(BudgetMsg::Counts).await?.resident, 1);
        drop(reopened);

        let released = Arc::clone(&fd_released).notified_owned();
        fd_released.notify_waiters();
        assert_eq!(
            prepare_reopen_start(
                ReopenStart::EvictLease {
                    coherence: coherence.clone(),
                    fallback_errno: Errno::MFILE,
                    released,
                },
                &io_pool,
                &fd_released,
            )
            .await,
            Ok(())
        );
        let released = Arc::clone(&fd_released).notified_owned();
        assert_eq!(
            prepare_reopen_start(
                ReopenStart::EvictLease {
                    coherence,
                    fallback_errno: Errno::MFILE,
                    released,
                },
                &io_pool,
                &fd_released,
            )
            .await,
            Err(Errno::MFILE)
        );

        stop_evicted_fixture(fixture).await?;
        coherence_runner.stop().await?;
        io_pool.flush_closes().await;
        coord.stop().await;
        io_pool.close().await;
        drop(pressure);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn emfile_exhausted_returns_error_or_evicts_newly_idle_pin()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-exhausted-lease");
        let target_path = dir.path().join("target.txt");
        let idle_path = dir.path().join("idle.txt");
        drop(File::create(&target_path)?);
        drop(File::create(&idle_path)?);

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let fd_released = Arc::new(Notify::new());
        let (coherence, coherence_runner) = spawn_coherence_actor_with_pool(
            io_pool.clone(),
            Arc::new(NoopNoticeSink),
            Arc::new(NoopDaxBackend),
            CoherenceConfig {
                fd_released: Some(Arc::clone(&fd_released)),
                ..CoherenceConfig::default()
            },
            Some(&memory),
        )?;

        let exhausted_fixture = spawn_evicted_reopen_fixture(
            &ns,
            ("/share/target.txt", &target_path),
            &[],
            &io_pool,
            &memory,
            Some(coherence.clone()),
            Arc::clone(&fd_released),
        )?;
        let exhausted_waiter = enqueue_descriptor(
            &exhausted_fixture.handle,
            exhausted_fixture.target_pin,
            Arc::clone(&ns),
        );
        assert_eq!(
            exhausted_fixture
                .handle
                .ask(BudgetMsg::Counts)
                .await?
                .resident,
            0
        );
        exhausted_fixture.handle.send(BudgetMsg::ReopenFinished {
            pin: exhausted_fixture.target_pin,
            result: Err(Errno::MFILE),
            exhausted: false,
        })?;
        assert_eq!(exhausted_waiter.await?.err(), Some(Errno::MFILE));
        stop_evicted_fixture(exhausted_fixture).await?;

        let newly_idle_fixture = spawn_evicted_reopen_fixture(
            &ns,
            ("/share/target.txt", &target_path),
            &[("/share/idle.txt", &idle_path)],
            &io_pool,
            &memory,
            Some(coherence),
            fd_released,
        )?;
        let retry_waiter = enqueue_descriptor(
            &newly_idle_fixture.handle,
            newly_idle_fixture.target_pin,
            Arc::clone(&ns),
        );
        assert_eq!(
            newly_idle_fixture
                .handle
                .ask(BudgetMsg::Counts)
                .await?
                .resident,
            1
        );
        newly_idle_fixture.handle.send(BudgetMsg::ReopenFinished {
            pin: newly_idle_fixture.target_pin,
            result: Err(Errno::MFILE),
            exhausted: true,
        })?;
        let recovered = retry_waiter.await??;
        assert!(
            newly_idle_fixture
                .expected_identity
                .matches(&HostAttr::of(recovered.as_fd())?.node_identity())
        );
        assert_eq!(
            newly_idle_fixture
                .handle
                .ask(BudgetMsg::Counts)
                .await?
                .resident,
            1
        );
        drop(recovered);

        stop_evicted_fixture(newly_idle_fixture).await?;
        coherence_runner.stop().await?;
        io_pool.flush_closes().await;
        coord.stop().await;
        io_pool.close().await;
        drop(pressure);
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_waiters_on_emfile_reopen_trigger_single_eviction()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-coalesce-emfile");
        let idle_count = 5usize;
        let waiter_count = 4usize;
        let mut files = Vec::with_capacity(idle_count + 1);
        for idx in 0..=idle_count {
            let path = dir.path().join(format!("c{idx}.txt"));
            drop(File::create(&path)?);
            files.push(path);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (pressure_tx, pressure_rx) = watch::channel(BudgetPressure {
            counts: DescriptorCounts::default(),
            emfile: false,
        });
        let (coherence_tx, coherence_rx) = watch::channel(None);
        let mut actor = DescriptorBudgetActor::new(
            None,
            io_pool.clone(),
            pressure_tx,
            coherence_rx,
            releases,
            Arc::new(Notify::new()),
        );

        let target_spec = spec_for_file(&ns, "/share/c0.txt", &files[0])?;
        let expected_identity = target_spec.identity;
        let reopen_spec = Arc::new(ReopenSpec {
            namespace: Arc::clone(&ns),
            placement: target_spec.placement.clone(),
            host_paths: vec![target_spec.host_path.clone()],
            identity: target_spec.identity,
            policy: ReopenPolicy::Strict,
            fair_key: FairKey::Global,
        });
        let (target_pin, target_fd) = actor.insert_pin_slot(target_spec);
        drop(target_fd);
        let evicted_target = actor.evict_one_lru();
        assert!(evicted_target.is_some());
        drop(evicted_target);

        let mut all_pins = vec![target_pin];
        for (idx, path) in files.iter().enumerate().skip(1) {
            let (pin, fd) =
                actor.insert_pin_slot(spec_for_file(&ns, &format!("/share/c{idx}.txt"), path)?);
            drop(fd);
            all_pins.push(pin);
        }
        drop(actor.in_flight.insert(
            target_pin,
            InFlightReopen {
                spec: reopen_spec,
                waiters: Vec::new(),
            },
        ));
        let (handle, runner) = spawn_actor_with_memory(actor, &memory);

        let waiters: Vec<_> = (0..waiter_count)
            .map(|_| enqueue_descriptor(&handle, target_pin, Arc::clone(&ns)))
            .collect();

        let before = handle.ask(BudgetMsg::Counts).await?;
        assert_eq!(before.resident, idle_count);
        assert_eq!(before.budget, None);

        handle.send(BudgetMsg::ReopenFinished {
            pin: target_pin,
            result: Err(Errno::MFILE),
            exhausted: false,
        })?;

        let mut received = Vec::with_capacity(waiter_count);
        for waiter in waiters {
            let fd = waiter.await??;
            assert!(expected_identity.matches(&HostAttr::of(fd.as_fd())?.node_identity()));
            received.push(fd);
        }
        for fd in &received[1..] {
            assert!(Arc::ptr_eq(&received[0], fd));
        }

        let after = handle.ask(BudgetMsg::Counts).await?;
        assert_eq!(after.resident, idle_count);
        assert_eq!(after.budget, None);
        assert!(pressure_rx.borrow().emfile);
        drop(received);

        handle.send(BudgetMsg::DropPins(all_pins))?;
        assert_eq!(handle.ask(BudgetMsg::Counts).await?.resident, 0);
        io_pool.flush_closes().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop((pressure, coherence_tx, rel_rx));
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn psi_reclaim_evicts_resident_descriptors_without_adding_a_cap()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("descriptor-budget-psi");
        let mut files = Vec::new();
        for idx in 0..8 {
            let p = dir.path().join(format!("p{idx}.txt"));
            drop(File::create(&p)?);
            files.push(p);
        }

        let ns = test_namespace(dir.path())?;
        let io_pool = IoPool::new()?;
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let (budget, runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases,
            Arc::new(Notify::new()),
        );
        let mut pressure_rx = budget.subscribe_pressure();

        let specs: Vec<_> = files
            .iter()
            .enumerate()
            .map(|(idx, p)| spec_for_file(&ns, &format!("/share/p{idx}.txt"), p))
            .collect::<Result<_, _>>()?;
        let pins = budget.install_batch(specs).await?;
        let held = budget.descriptor(pins[0], Arc::clone(&ns)).await?;
        let initial = budget.counts().await;
        assert_eq!(initial.resident, 8);
        assert_eq!(initial.budget, None);
        assert_eq!(pressure_rx.borrow_and_update().counts, initial);

        pressure.set(PressureLevel::Elevated)?;
        pressure_rx.changed().await?;
        let after_elevated = *pressure_rx.borrow_and_update();
        assert_eq!(after_elevated.counts.resident, 1);
        assert_eq!(after_elevated.counts.budget, None);

        drop(held);
        pressure.set(PressureLevel::Critical)?;
        pressure_rx.changed().await?;
        let after_critical = *pressure_rx.borrow_and_update();
        assert_eq!(after_critical.counts.resident, 0);
        assert_eq!(after_critical.counts.budget, None);

        budget.drop_pins(pins);
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop(rel_rx);
        Ok(())
    }
}

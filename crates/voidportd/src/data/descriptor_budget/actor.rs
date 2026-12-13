// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{Notify, watch};
use voidport_actor::{
    Actor, ActorContext, Control, IoPool, PressureLevel, Reply, try_reserve_map, try_reserve_vec,
    try_vec_with_capacity,
};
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

pub(super) struct DescriptorBudgetActor {
    configured: Option<usize>,
    ceiling: usize,
    budget: usize,
    next_id: u64,
    tick: u64,
    pins: HashMap<PinId, PinSlot>,
    by_identity: HashMap<HostIdentity, SmallSet<PinId>>,
    lru: BTreeMap<u64, PinId>,
    in_flight: HashMap<PinId, Vec<DescriptorWaiter>>,
    resident_count: usize,
    unnamed_count: usize,
    io_pool: IoPool,
    pressure_tx: watch::Sender<BudgetPressure>,
    emfile: bool,
    releases: ReleaseSignal,
    fd_released: Arc<Notify>,
    close_notify_pending: bool,
    close_notify_dirty: bool,
}

impl DescriptorBudgetActor {
    pub(super) fn new(
        configured: Option<usize>,
        ceiling: usize,
        budget: usize,
        io_pool: IoPool,
        pressure_tx: watch::Sender<BudgetPressure>,
        releases: ReleaseSignal,
        fd_released: Arc<Notify>,
    ) -> Self {
        Self {
            configured,
            ceiling,
            budget,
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
                    budget: self.budget,
                },
                emfile: self.emfile,
                lowered: self.configured.is_none() && self.budget < self.ceiling,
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
        let evicted = self.evict_count(self.resident_count.saturating_sub(self.budget), false, ctx);
        if evicted > 0 && self.configured.is_none() && self.budget < self.ceiling {
            self.budget = self.budget.saturating_add(evicted).min(self.ceiling);
            self.publish_counts();
        }
    }

    fn default_evict_batch(&self) -> usize {
        (self.resident_count / 8).max(1)
    }

    fn evict_count(
        &mut self,
        want: usize,
        lower_budget: bool,
        ctx: &mut ActorContext<BudgetMsg>,
    ) -> usize {
        let mut evicted = Vec::new();
        for _ in 0..want {
            let Some(owned) = self.evict_one_lru() else {
                break;
            };
            evicted.push(owned);
        }
        let freed = evicted.len();
        self.defer_close_batch(evicted, ctx);
        if lower_budget && self.configured.is_none() && freed > 0 {
            self.budget = self.resident_count.max(1);
        }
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
        waiter: DescriptorWaiter,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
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
        if let Some(waiters) = self.in_flight.get_mut(&pin) {
            if try_reserve_vec(waiters, 1).is_err() {
                return waiter.send_err(Errno::NOMEM);
            }
            waiters.push(waiter);
            return;
        }
        let placement = slot.placement.clone();
        let host_paths = slot.host_paths_vec();
        let identity = slot.identity;
        let policy = slot
            .immutable_fingerprint
            .map_or(ReopenPolicy::Strict, ReopenPolicy::ImmutableRebind);
        drop(self.in_flight.insert(pin, vec![waiter]));
        let (io_pool, weak_self) = (self.io_pool.clone(), ctx.weak_self());
        ctx.spawn(async move {
            let outcome = io_pool
                .spawn(move || {
                    reopen_pin_blocking(&namespace, &placement, &host_paths, identity, policy)
                })
                .await
                .unwrap_or(Err(Errno::IO));
            if let Some(handle) = weak_self.upgrade() {
                handle
                    .send(BudgetMsg::ReopenFinished(pin, outcome))
                    .or_trace("descriptor budget stopped before ReopenFinished");
            }
        });
    }

    fn handle_descriptor_for_graft(
        &mut self,
        pin: PinId,
        graft: &HostTarget,
        namespace: Arc<Namespace>,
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
            DescriptorWaiter::ForGraft { host_path, reply },
            ctx,
        );
    }

    fn handle_reopen_finished(
        &mut self,
        pin: PinId,
        result: Result<ReopenResult, Errno>,
        ctx: &mut ActorContext<BudgetMsg>,
    ) {
        let waiters = self.in_flight.remove(&pin).unwrap_or_default();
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
                for waiter in waiters {
                    waiter.send_ok(Arc::clone(&arc_fd));
                }
            }
            Err(errno) => {
                if out_of_descriptors(errno) {
                    self.emfile = true;
                    let step = self.default_evict_batch();
                    let evicted = self.evict_count(step, true, ctx);
                    tracing::trace!(evicted, "evicted pins after EMFILE reopen");
                }
                for waiter in waiters {
                    waiter.send_err(errno);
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
        if self.resident_count.saturating_add(self.unnamed_count) < self.budget {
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
            BudgetMsg::Descriptor(pin, ns, reply) => {
                self.dispatch_descriptor(pin, ns, DescriptorWaiter::Fd(reply), ctx);
            }
            BudgetMsg::DescriptorForGraft(pin, graft, ns, reply) => {
                self.handle_descriptor_for_graft(pin, &graft, ns, reply, ctx);
            }
            BudgetMsg::ReopenFinished(pin, result) => self.handle_reopen_finished(pin, result, ctx),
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
            BudgetMsg::EvictForRoom(count, reply) => {
                let want = count.unwrap_or_else(|| self.default_evict_batch()).max(1);
                reply.send(self.evict_count(want, true, ctx));
            }
            BudgetMsg::SnapshotPaths(pin, reply) => reply.send(
                self.pins
                    .get(&pin)
                    .map(|s| (s.placement.clone(), s.host_paths_vec())),
            ),
            BudgetMsg::Counts(reply) => reply.send(DescriptorCounts {
                resident: self.resident_count,
                unnamed: self.unnamed_count,
                budget: self.budget,
            }),
            BudgetMsg::NoteEmfile => {
                self.emfile = true;
                self.publish_counts();
            }
            BudgetMsg::ClearEmfile(open_fds, soft_nofile) => {
                let lowered = self.configured.is_none() && self.budget < self.ceiling;
                let headroom = usize::try_from(soft_nofile)
                    .unwrap_or(usize::MAX)
                    .saturating_sub(open_fds);
                let used = self.resident_count.saturating_add(self.unnamed_count);
                let target = used.saturating_add(headroom / 2).min(self.ceiling);
                let raised = lowered && target > self.budget;
                if raised {
                    self.budget = target;
                }
                let cleared = self.emfile && used < self.budget;
                if cleared {
                    self.emfile = false;
                }
                if raised || cleared {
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
        let freed = level > PressureLevel::Normal && self.resident_count > 0 && {
            let evicted = self.evict_count((self.resident_count / 2).max(1), false, ctx) > 0;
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
    use std::num::NonZeroUsize;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::Path;
    use std::sync::Arc;

    use tokio::sync::Notify;
    use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator, PressureLevel};
    use voidport_host::HostAttr;
    use voidport_rules::{NamespacePath, Resolution};
    use voidport_state::{Environment, Namespace, StateDocument, build_namespace};

    use super::PinSlot;
    use crate::data::descriptor_budget::{DescriptorBudget, DescriptorLimit, PinSpec, Placement};
    use crate::reclaim::ReleaseSignal;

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
            DescriptorLimit::reached(32),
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

        assert_eq!(budget.evict_for_room(Some(2)).await, 0);
        assert_eq!(budget.counts().await.resident, 2);

        drop(held_b);
        let evicted_waiter = fd_released.notified();
        tokio::pin!(evicted_waiter);
        assert!(!evicted_waiter.as_mut().enable());
        assert_eq!(budget.evict_for_room(Some(2)).await, 1);
        evicted_waiter.await;
        assert_eq!(budget.counts().await.resident, 1);

        drop(held_a);
        assert_eq!(budget.evict_for_room(Some(1)).await, 1);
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
            DescriptorLimit::reached(32),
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
        assert_eq!(budget.evict_for_room(Some(4)).await, 4);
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
            DescriptorLimit::reached(32),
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
    async fn psi_reclaim_evicts_resident_without_lowering_budget_and_clear_emfile_restores()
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
            DescriptorLimit::reached(64),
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
        let initial = budget.counts().await;
        assert_eq!(initial.resident, 8);
        assert_eq!(initial.budget, 32);
        assert!(!budget.pressure_snapshot().lowered);
        assert_eq!(pressure_rx.borrow_and_update().counts, initial);

        pressure.set(PressureLevel::Elevated)?;
        pressure_rx.changed().await?;
        let after_elevated = *pressure_rx.borrow_and_update();
        assert_eq!(after_elevated.counts.resident, 4);
        assert_eq!(after_elevated.counts.budget, 32);
        assert!(!after_elevated.lowered);

        pressure.set(PressureLevel::Critical)?;
        pressure_rx.changed().await?;
        let after_critical = *pressure_rx.borrow_and_update();
        assert_eq!(after_critical.counts.resident, 2);
        assert_eq!(after_critical.counts.budget, 32);
        assert!(!after_critical.lowered);

        budget.note_emfile();
        assert_eq!(budget.evict_for_room(Some(1)).await, 1);
        let after_emfile = budget.pressure_snapshot();
        assert_eq!(after_emfile.counts.resident, 1);
        assert_eq!(after_emfile.counts.budget, 1);
        assert!(after_emfile.emfile);
        assert!(after_emfile.lowered);

        budget.clear_emfile(54, 64);
        let partial = budget.counts().await;
        assert_eq!(partial.budget, 6);
        assert!(!budget.pressure_snapshot().emfile);
        assert!(budget.pressure_snapshot().lowered);

        budget.clear_emfile(2, 64);
        let recovered = budget.counts().await;
        let recovered_pressure = budget.pressure_snapshot();
        assert_eq!(recovered.budget, 32);
        assert!(!recovered_pressure.emfile);
        assert!(!recovered_pressure.lowered);

        budget.drop_pins(pins);
        budget.flush_drops().await;
        runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        drop(rel_rx);
        Ok(())
    }
}

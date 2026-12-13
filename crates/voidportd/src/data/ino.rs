// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, MemoryHandle, PressureLevel, Reply,
    WeakActorHandle, spawn_actor_with_memory, try_push_vec, try_reserve_map, try_reserve_vec,
    try_vec_with_capacity,
};
use voidport_control::NamespaceName;
use voidport_host::{HostIdentity, getrandom_bytes};
use voidport_rules::NamespacePath;

use crate::data::node::ROOT_NODE_ID;
use crate::data::{ResultTraceExt as _, del_map, put_map, shrink_map_if_sparse};
use crate::reclaim::ReleaseSignal;

pub type DeviceSlotFuture<'a> = Pin<Box<dyn Future<Output = Result<u64, Errno>> + Send + 'a>>;
pub type CountedInoBatchFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<Result<u64, Errno>>, Errno>> + Send + 'a>>;

pub trait DeviceSlotResolver: Send + Sync + 'static {
    fn resolve_device_slot(&self, device: u64) -> DeviceSlotFuture<'_>;
    fn resolve_counted_ino(&self, numbered: Numbered) -> DeviceSlotFuture<'_>;
    fn resolve_counted_ino_batch(&self, numbered: Vec<Numbered>) -> CountedInoBatchFuture<'_> {
        Box::pin(async move {
            let mut out = try_vec_with_capacity(numbered.len()).map_err(|_| Errno::NOMEM)?;
            for item in numbered {
                out.push(self.resolve_counted_ino(item).await);
            }
            Ok(out)
        })
    }
    fn release_counted_ino(&self, _numbered: Numbered) {}
}

const INODE_BITS: u32 = 48;
const DEVICE_SLOTS: u64 = (1 << (u64::BITS - INODE_BITS)) - 1;
const COUNTED: u64 = 1 << INODE_BITS;
const FIRST_INO: u64 = ROOT_NODE_ID + 1;
const HALF_BITS: u32 = u64::BITS / 2;
const HALF: u64 = (1 << HALF_BITS) - 1;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Numbered {
    Host {
        device: u64,
        inode: u64,
    },
    Synthesized {
        namespace: NamespaceName,
        path: NamespacePath,
    },
}

impl Numbered {
    #[must_use]
    pub const fn host(entry: HostIdentity) -> Self {
        Self::Host {
            device: entry.device,
            inode: entry.inode,
        }
    }

    #[must_use]
    pub fn synthesized(namespace: &NamespaceName, path: &NamespacePath) -> Self {
        Self::Synthesized {
            namespace: namespace.clone(),
            path: path.clone(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Scramble {
    keys: [u64; 4],
}

impl Scramble {
    fn random() -> io::Result<Self> {
        let mut raw = [0u8; 32];
        getrandom_bytes(&mut raw)?;
        let mut keys = [0u64; 4];
        for (idx, chunk) in raw.as_chunks::<8>().0.iter().enumerate() {
            keys[idx] = u64::from_ne_bytes(*chunk);
        }
        Ok(Self { keys })
    }

    fn permute(self, value: u64) -> u64 {
        let (left, right) = self
            .keys
            .iter()
            .fold((value >> HALF_BITS, value & HALF), |(left, right), key| {
                (right, left ^ (mix(right ^ key) & HALF))
            });
        (left << HALF_BITS) | right
    }

    fn number(self, value: u64) -> u64 {
        let mut number = self.permute(value);
        while number < FIRST_INO {
            number = self.permute(number);
        }
        number
    }
}

// SplitMix64 finalizer (https://prng.di.unimi.it/splitmix64.c).
const fn mix(value: u64) -> u64 {
    let value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[derive(Clone, Copy, Debug)]
struct NumberEntry {
    ino: u64,
    holders: usize,
    remote_holders: usize,
}

enum HoldTarget {
    Single(Reply<Result<InoHold, Errno>>),
    Batch { batch_id: u64, index: usize },
}

struct PendingBatch {
    slots: Vec<Option<InoHold>>,
    remaining: usize,
    reply: Reply<Result<Vec<InoHold>, Errno>>,
}

enum DeviceWaiter {
    Hold(Numbered, HoldTarget),
    Slot(Reply<Result<u64, Errno>>),
}

enum InoMsg {
    Hold(Numbered, Reply<Result<InoHold, Errno>>),
    HoldBatch(Vec<Numbered>, Reply<Result<Vec<InoHold>, Errno>>),
    HoldCountedRemote(Numbered, Reply<Result<u64, Errno>>),
    HoldCountedRemoteBatch(Vec<Numbered>, Reply<Result<Vec<Result<u64, Errno>>, Errno>>),
    ReleaseCountedRemote(Vec<Numbered>),
    DeviceSlot(u64, Reply<Result<u64, Errno>>),
    DeviceSlotResolved(u64, Result<u64, Errno>),
    CountedInoResolved(Numbered, Result<u64, Errno>),
    CountedInoBatchResolved(Vec<(Numbered, Result<u64, Errno>)>),
    Release(Numbered),
}

fn park_in_map<K: Eq + std::hash::Hash, W>(
    map: &mut HashMap<K, Vec<W>>,
    key: K,
    waiter: W,
) -> Result<bool, (W, Errno)> {
    if let Some(waiters) = map.get_mut(&key) {
        if try_reserve_vec(waiters, 1).is_err() {
            return Err((waiter, Errno::NOMEM));
        }
        waiters.push(waiter);
        return Ok(false);
    }
    let mut waiters = Vec::new();
    if try_reserve_map(map, 1).is_err() || try_reserve_vec(&mut waiters, 1).is_err() {
        return Err((waiter, Errno::NOMEM));
    }
    waiters.push(waiter);
    put_map(map, key, waiters);
    Ok(true)
}

fn collect_batch_holds(slots: Vec<Option<InoHold>>) -> Result<Vec<InoHold>, Errno> {
    let mut holds = try_vec_with_capacity(slots.len()).map_err(|_| Errno::NOMEM)?;
    for slot in slots {
        let Some(hold) = slot else {
            return Err(Errno::IO);
        };
        holds.push(hold);
    }
    Ok(holds)
}

fn make_kept(actor: WeakActorHandle<InoMsg>, numbered: Numbered, ino: u64) -> InoHold {
    InoHold::Kept(Box::new(KeptNumber {
        actor,
        numbered,
        ino,
    }))
}

struct InoActor {
    scramble: Scramble,
    devices: HashMap<u64, u64>,
    devices_tx: watch::Sender<Arc<HashMap<u64, u64>>>,
    resolver: Option<Arc<dyn DeviceSlotResolver>>,
    pending_devices: HashMap<u64, Vec<DeviceWaiter>>,
    pending_counted: HashMap<Numbered, Vec<HoldTarget>>,
    next_batch_id: u64,
    pending_batches: HashMap<u64, PendingBatch>,
    counted: u64,
    numbers: HashMap<Numbered, NumberEntry>,
    releases: ReleaseSignal,
}

impl InoActor {
    fn slotted_ino(&self, slot: u64, inode: u64) -> u64 {
        self.scramble.number((slot << INODE_BITS) | inode)
    }

    fn allocate_counted(&mut self) -> Result<u64, Errno> {
        let next = self.counted.checked_add(1).ok_or(Errno::NOSPC)?;
        if next >= COUNTED {
            return Err(Errno::NOSPC);
        }
        self.counted = next;
        Ok(self.scramble.number(next))
    }

    fn reserve_numbers(&mut self) -> Result<(), Errno> {
        if try_reserve_map(&mut self.numbers, 1).is_ok() {
            return Ok(());
        }
        if self.reclaim_unheld() {
            tracing::trace!("reclaimed unheld inode entries on numbers nomem");
        }
        try_reserve_map(&mut self.numbers, 1).map_err(|_| Errno::NOMEM)
    }

    fn publish_devices(&self) {
        drop(self.devices_tx.send_replace(Arc::new(self.devices.clone())));
    }

    fn record_device_slot_unpublished(&mut self, device: u64, slot: u64) -> Result<bool, Errno> {
        if self.devices.contains_key(&device) {
            return Ok(false);
        }
        if try_reserve_map(&mut self.devices, 1).is_err() {
            if self.reclaim_unheld() {
                tracing::trace!("reclaimed unheld inode entries on device slot nomem");
            }
            try_reserve_map(&mut self.devices, 1).map_err(|_| Errno::NOMEM)?;
        }
        put_map(&mut self.devices, device, slot);
        Ok(true)
    }

    fn record_device_slot(&mut self, device: u64, slot: u64) -> Result<(), Errno> {
        if self.record_device_slot_unpublished(device, slot)? {
            self.publish_devices();
        }
        Ok(())
    }

    fn allocate_local_device_slot_unpublished(
        &mut self,
        device: u64,
    ) -> Result<(Option<u64>, bool), Errno> {
        if let Some(&slot) = self.devices.get(&device) {
            return Ok((Some(slot), false));
        }
        let next_slot = u64::try_from(self.devices.len() + 1).map_err(|_| Errno::NOSPC)?;
        if next_slot > DEVICE_SLOTS {
            return Ok((None, false));
        }
        let added = self.record_device_slot_unpublished(device, next_slot)?;
        Ok((Some(next_slot), added))
    }

    fn allocate_local_device_slot(&mut self, device: u64) -> Result<Option<u64>, Errno> {
        let (slot, added) = self.allocate_local_device_slot_unpublished(device)?;
        if added {
            self.publish_devices();
        }
        Ok(slot)
    }

    fn take_batch_id(&mut self) -> u64 {
        let id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.wrapping_add(1).max(1);
        id
    }

    fn fail_device_waiter(&mut self, waiter: DeviceWaiter, err: Errno) {
        match waiter {
            DeviceWaiter::Hold(_, target) => self.complete_hold(target, Err(err)),
            DeviceWaiter::Slot(reply) => reply.send(Err(err)),
        }
    }

    fn complete_hold(&mut self, target: HoldTarget, result: Result<InoHold, Errno>) {
        match target {
            HoldTarget::Single(reply) => reply.send(result),
            HoldTarget::Batch { batch_id, index } => {
                let done = match result {
                    Ok(hold) => {
                        let Some(batch) = self.pending_batches.get_mut(&batch_id) else {
                            return;
                        };
                        if let Some(slot) = batch.slots.get_mut(index) {
                            *slot = Some(hold);
                        }
                        batch.remaining = batch.remaining.saturating_sub(1);
                        batch.remaining == 0
                    }
                    Err(err) => {
                        if let Some(batch) = self.pending_batches.remove(&batch_id) {
                            shrink_map_if_sparse(&mut self.pending_batches);
                            batch.reply.send(Err(err));
                        }
                        return;
                    }
                };
                if done && let Some(batch) = self.pending_batches.remove(&batch_id) {
                    shrink_map_if_sparse(&mut self.pending_batches);
                    batch.reply.send(collect_batch_holds(batch.slots));
                }
            }
        }
    }

    fn spawn_device_slot_lookup(&self, device: u64, ctx: &mut ActorContext<InoMsg>) {
        let Some(resolver) = self.resolver.as_ref().map(Arc::clone) else {
            return;
        };
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = resolver.resolve_device_slot(device).await;
            if let Some(actor) = weak.upgrade() {
                actor
                    .send(InoMsg::DeviceSlotResolved(device, result))
                    .or_trace("ino actor stopped before device slot resolved");
            }
        });
    }

    fn spawn_counted_batch_lookup(&self, mut items: Vec<Numbered>, ctx: &mut ActorContext<InoMsg>) {
        let Some(resolver) = self.resolver.as_ref().map(Arc::clone) else {
            return;
        };
        if items.is_empty() {
            return;
        }
        let weak = ctx.weak_self();
        if items.len() == 1
            && let Some(numbered) = items.pop()
        {
            ctx.spawn(async move {
                let result = resolver.resolve_counted_ino(numbered.clone()).await;
                if let Some(actor) = weak.upgrade() {
                    actor
                        .send(InoMsg::CountedInoResolved(numbered, result))
                        .or_trace("ino actor stopped before counted ino resolved");
                }
            });
            return;
        }
        ctx.spawn(async move {
            let pairs: Vec<(Numbered, Result<u64, Errno>)> =
                match resolver.resolve_counted_ino_batch(items.clone()).await {
                    Ok(results) if results.len() == items.len() => {
                        items.into_iter().zip(results).collect()
                    }
                    Ok(results) => {
                        for (item, res) in items.iter().zip(&results) {
                            if res.is_ok() {
                                resolver.release_counted_ino(item.clone());
                            }
                        }
                        items.into_iter().map(|n| (n, Err(Errno::IO))).collect()
                    }
                    Err(err) => items.into_iter().map(|n| (n, Err(err))).collect(),
                };
            if let Some(actor) = weak.upgrade() {
                actor
                    .send(InoMsg::CountedInoBatchResolved(pairs))
                    .or_trace("ino actor stopped before counted ino batch resolved");
            } else {
                for (item, res) in pairs {
                    if res.is_ok() {
                        resolver.release_counted_ino(item);
                    }
                }
            }
        });
    }

    fn park_device_waiter_deferred(
        &mut self,
        device: u64,
        waiter: DeviceWaiter,
    ) -> Result<bool, (DeviceWaiter, Errno)> {
        match park_in_map(&mut self.pending_devices, device, waiter) {
            Ok(first) => Ok(first),
            Err((waiter, Errno::NOMEM)) => {
                if self.reclaim_unheld() {
                    tracing::trace!("reclaimed unheld inode entries on pending device nomem");
                }
                park_in_map(&mut self.pending_devices, device, waiter)
            }
            Err(other) => Err(other),
        }
    }

    fn park_counted_waiter_deferred(
        &mut self,
        numbered: Numbered,
        target: HoldTarget,
    ) -> Result<bool, (HoldTarget, Errno)> {
        match park_in_map(&mut self.pending_counted, numbered.clone(), target) {
            Ok(first) => Ok(first),
            Err((target, Errno::NOMEM)) => {
                if self.reclaim_unheld() {
                    tracing::trace!("reclaimed unheld inode entries on pending counted nomem");
                }
                park_in_map(&mut self.pending_counted, numbered, target)
            }
            Err(other) => Err(other),
        }
    }

    fn park_device_waiter(
        &mut self,
        device: u64,
        waiter: DeviceWaiter,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        if self.resolver.is_none() {
            return self.fail_device_waiter(waiter, Errno::NODEV);
        }
        match self.park_device_waiter_deferred(device, waiter) {
            Ok(true) => self.spawn_device_slot_lookup(device, ctx),
            Ok(false) => {}
            Err((waiter, err)) => self.fail_device_waiter(waiter, err),
        }
    }

    fn rollback_batch_waiters(&mut self, batch_id: u64) {
        self.pending_devices.retain(|_, waiters| {
            waiters.retain(|w| {
                !matches!(
                    w,
                    DeviceWaiter::Hold(_, HoldTarget::Batch { batch_id: id, .. }) if *id == batch_id
                )
            });
            !waiters.is_empty()
        });
        self.pending_counted.retain(|_, waiters| {
            waiters.retain(
                |t| !matches!(t, HoldTarget::Batch { batch_id: id, .. } if *id == batch_id),
            );
            !waiters.is_empty()
        });
    }

    fn hold_counted(
        &mut self,
        numbered: Numbered,
        weak: WeakActorHandle<InoMsg>,
    ) -> Result<InoHold, Errno> {
        let ino = if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.holders = entry.holders.saturating_add(1);
            entry.ino
        } else {
            self.reserve_numbers()?;
            let ino = self.allocate_counted()?;
            put_map(
                &mut self.numbers,
                numbered.clone(),
                NumberEntry {
                    ino,
                    holders: 1,
                    remote_holders: 0,
                },
            );
            ino
        };
        Ok(make_kept(weak, numbered, ino))
    }

    fn hold_counted_remote_entry(&mut self, numbered: Numbered) -> Result<u64, Errno> {
        if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.remote_holders = entry.remote_holders.saturating_add(1);
            return Ok(entry.ino);
        }
        self.reserve_numbers()?;
        let ino = self.allocate_counted()?;
        put_map(
            &mut self.numbers,
            numbered,
            NumberEntry {
                ino,
                holders: 0,
                remote_holders: 1,
            },
        );
        Ok(ino)
    }

    fn handle_release_counted_remote(&mut self, numbered: Vec<Numbered>) {
        for item in numbered {
            if let Some(entry) = self.numbers.get_mut(&item) {
                entry.remote_holders = entry.remote_holders.saturating_sub(1);
            }
        }
    }

    fn handle_release(&mut self, numbered: Numbered) {
        let release_remote = self.numbers.get_mut(&numbered).is_some_and(|e| {
            e.holders = e.holders.saturating_sub(1);
            e.holders == 0 && self.resolver.is_some()
        });
        if release_remote {
            del_map(&mut self.numbers, &numbered);
            shrink_map_if_sparse(&mut self.numbers);
            if let Some(resolver) = &self.resolver {
                resolver.release_counted_ino(numbered);
            }
        }
    }

    fn resolve_or_hold_counted(
        &mut self,
        numbered: Numbered,
        target: HoldTarget,
        new_counted: Option<&mut Vec<Numbered>>,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.holders = entry.holders.saturating_add(1);
            let hold = make_kept(ctx.weak_self(), numbered, entry.ino);
            return self.complete_hold(target, Ok(hold));
        }
        if self.resolver.is_some() {
            match self.park_counted_waiter_deferred(numbered.clone(), target) {
                Ok(true) => match new_counted {
                    Some(batch) => batch.push(numbered),
                    None => self.spawn_counted_batch_lookup(vec![numbered], ctx),
                },
                Ok(false) => {}
                Err((target, err)) => self.complete_hold(target, Err(err)),
            }
            return;
        }
        let weak = ctx.weak_self();
        let res = self.hold_counted(numbered, weak);
        self.complete_hold(target, res);
    }

    fn handle_counted_ino_resolved(
        &mut self,
        numbered: &Numbered,
        result: Result<u64, Errno>,
        ctx: &ActorContext<InoMsg>,
    ) {
        let waiters = self.pending_counted.remove(numbered).unwrap_or_default();
        shrink_map_if_sparse(&mut self.pending_counted);
        if waiters.is_empty() {
            return;
        }
        let ino = match result {
            Ok(ino) => ino,
            Err(err) => {
                for waiter in waiters {
                    self.complete_hold(waiter, Err(err));
                }
                return;
            }
        };
        if let Some(entry) = self.numbers.get_mut(numbered) {
            entry.holders = entry.holders.saturating_add(waiters.len());
        } else {
            if self.reserve_numbers().is_err() {
                for waiter in waiters {
                    self.complete_hold(waiter, Err(Errno::NOMEM));
                }
                if let Some(resolver) = &self.resolver {
                    resolver.release_counted_ino(numbered.clone());
                }
                return;
            }
            put_map(
                &mut self.numbers,
                numbered.clone(),
                NumberEntry {
                    ino,
                    holders: waiters.len(),
                    remote_holders: 0,
                },
            );
        }
        let weak = ctx.weak_self();
        for waiter in waiters {
            self.complete_hold(waiter, Ok(make_kept(weak.clone(), numbered.clone(), ino)));
        }
    }

    fn handle_hold(
        &mut self,
        numbered: Numbered,
        reply: Reply<Result<InoHold, Errno>>,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        if let Numbered::Host { device, inode } = numbered
            && inode < COUNTED
        {
            if let Some(&slot) = self.devices.get(&device) {
                return reply.send(Ok(InoHold::Host(self.slotted_ino(slot, inode))));
            }
            if self.resolver.is_some() {
                return self.park_device_waiter(
                    device,
                    DeviceWaiter::Hold(numbered, HoldTarget::Single(reply)),
                    ctx,
                );
            }
            match self.allocate_local_device_slot(device) {
                Ok(Some(slot)) => {
                    return reply.send(Ok(InoHold::Host(self.slotted_ino(slot, inode))));
                }
                Ok(None) => {}
                Err(err) => return reply.send(Err(err)),
            }
        }
        self.resolve_or_hold_counted(numbered, HoldTarget::Single(reply), None, ctx);
    }

    fn handle_hold_batch_local(
        &mut self,
        keys: Vec<Numbered>,
        reply: Reply<Result<Vec<InoHold>, Errno>>,
        ctx: &ActorContext<InoMsg>,
    ) {
        let Ok(mut holds) = try_vec_with_capacity(keys.len()) else {
            return reply.send(Err(Errno::NOMEM));
        };
        let weak = ctx.weak_self();
        let mut devices_changed = false;
        for numbered in keys {
            if let Numbered::Host { device, inode } = numbered
                && inode < COUNTED
            {
                match self.allocate_local_device_slot_unpublished(device) {
                    Ok((Some(slot), added)) => {
                        devices_changed |= added;
                        holds.push(InoHold::Host(self.slotted_ino(slot, inode)));
                        continue;
                    }
                    Ok((None, _)) => {}
                    Err(err) => {
                        if devices_changed {
                            self.publish_devices();
                        }
                        return reply.send(Err(err));
                    }
                }
            }
            match self.hold_counted(numbered, weak.clone()) {
                Ok(hold) => holds.push(hold),
                Err(err) => {
                    if devices_changed {
                        self.publish_devices();
                    }
                    return reply.send(Err(err));
                }
            }
        }
        if devices_changed {
            self.publish_devices();
        }
        reply.send(Ok(holds));
    }

    fn handle_hold_batch(
        &mut self,
        keys: Vec<Numbered>,
        reply: Reply<Result<Vec<InoHold>, Errno>>,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        if keys.is_empty() {
            return reply.send(Ok(Vec::new()));
        }
        if self.resolver.is_none() {
            return self.handle_hold_batch_local(keys, reply, ctx);
        }
        let Ok(mut slots) = try_vec_with_capacity::<Option<InoHold>>(keys.len()) else {
            return reply.send(Err(Errno::NOMEM));
        };
        slots.resize_with(keys.len(), || None);
        let batch_id = self.take_batch_id();
        let weak = ctx.weak_self();
        let mut remaining = 0usize;
        let mut new_devices = Vec::new();
        let mut new_counted = Vec::new();
        for (index, numbered) in keys.into_iter().enumerate() {
            if let Numbered::Host { device, inode } = numbered
                && inode < COUNTED
            {
                if let Some(&slot) = self.devices.get(&device) {
                    if let Some(slot_cell) = slots.get_mut(index) {
                        *slot_cell = Some(InoHold::Host(self.slotted_ino(slot, inode)));
                    }
                    continue;
                }
                match self.park_device_waiter_deferred(
                    device,
                    DeviceWaiter::Hold(numbered, HoldTarget::Batch { batch_id, index }),
                ) {
                    Ok(first) => {
                        if first && try_push_vec(&mut new_devices, device).is_err() {
                            self.rollback_batch_waiters(batch_id);
                            return reply.send(Err(Errno::NOMEM));
                        }
                        remaining += 1;
                    }
                    Err((_, err)) => {
                        self.rollback_batch_waiters(batch_id);
                        return reply.send(Err(err));
                    }
                }
                continue;
            }
            if let Some(entry) = self.numbers.get_mut(&numbered) {
                entry.holders = entry.holders.saturating_add(1);
                if let Some(slot_cell) = slots.get_mut(index) {
                    *slot_cell = Some(make_kept(weak.clone(), numbered, entry.ino));
                }
                continue;
            }
            match self.park_counted_waiter_deferred(
                numbered.clone(),
                HoldTarget::Batch { batch_id, index },
            ) {
                Ok(first) => {
                    if first && try_push_vec(&mut new_counted, numbered).is_err() {
                        self.rollback_batch_waiters(batch_id);
                        return reply.send(Err(Errno::NOMEM));
                    }
                    remaining += 1;
                }
                Err((_, err)) => {
                    self.rollback_batch_waiters(batch_id);
                    return reply.send(Err(err));
                }
            }
        }
        if remaining == 0 {
            return reply.send(collect_batch_holds(slots));
        }
        if try_reserve_map(&mut self.pending_batches, 1).is_err() {
            if self.reclaim_unheld() {
                tracing::trace!("reclaimed unheld inode entries on pending batch nomem");
            }
            if try_reserve_map(&mut self.pending_batches, 1).is_err() {
                self.rollback_batch_waiters(batch_id);
                return reply.send(Err(Errno::NOMEM));
            }
        }
        put_map(
            &mut self.pending_batches,
            batch_id,
            PendingBatch {
                slots,
                remaining,
                reply,
            },
        );
        for device in new_devices {
            self.spawn_device_slot_lookup(device, ctx);
        }
        self.spawn_counted_batch_lookup(new_counted, ctx);
    }

    fn handle_device_slot(
        &mut self,
        device: u64,
        reply: Reply<Result<u64, Errno>>,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        if let Some(&slot) = self.devices.get(&device) {
            return reply.send(Ok(slot));
        }
        if self.resolver.is_some() {
            return self.park_device_waiter(device, DeviceWaiter::Slot(reply), ctx);
        }
        reply.send(match self.allocate_local_device_slot(device) {
            Ok(Some(slot)) => Ok(slot),
            Ok(None) => Err(Errno::NOSPC),
            Err(err) => Err(err),
        });
    }

    fn handle_device_slot_resolved(
        &mut self,
        device: u64,
        result: Result<u64, Errno>,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        let waiters = self.pending_devices.remove(&device).unwrap_or_default();
        shrink_map_if_sparse(&mut self.pending_devices);
        let outcome = match result {
            Ok(slot) if (1..=DEVICE_SLOTS).contains(&slot) => {
                self.record_device_slot(device, slot).map(|()| slot)
            }
            Ok(_) => Err(Errno::INVAL),
            Err(err) => Err(err),
        };
        let mut new_counted = Vec::new();
        for waiter in waiters {
            match (waiter, outcome) {
                (DeviceWaiter::Hold(Numbered::Host { inode, .. }, target), Ok(slot)) => {
                    self.complete_hold(target, Ok(InoHold::Host(self.slotted_ino(slot, inode))));
                }
                (DeviceWaiter::Hold(numbered, target), Ok(_) | Err(Errno::NOSPC)) => {
                    self.resolve_or_hold_counted(numbered, target, Some(&mut new_counted), ctx);
                }
                (DeviceWaiter::Hold(_, target), Err(err)) => {
                    self.complete_hold(target, Err(err));
                }
                (DeviceWaiter::Slot(reply), res) => reply.send(res),
            }
        }
        self.spawn_counted_batch_lookup(new_counted, ctx);
    }

    fn reclaim_unheld(&mut self) -> bool {
        let before = self.numbers.len();
        let cap_before = self.numbers.capacity();
        self.numbers
            .retain(|_, entry| entry.holders > 0 || entry.remote_holders > 0);
        shrink_map_if_sparse(&mut self.numbers);
        shrink_map_if_sparse(&mut self.pending_devices);
        shrink_map_if_sparse(&mut self.pending_counted);
        shrink_map_if_sparse(&mut self.pending_batches);
        let freed = self.numbers.len() < before;
        if self.numbers.capacity() < cap_before || freed {
            self.releases.notify();
        }
        freed
    }
}

impl Actor for InoActor {
    type Message = InoMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl std::future::Future<Output = Control<Self::Message>> + Send {
        match msg {
            InoMsg::Hold(numbered, reply) => self.handle_hold(numbered, reply, ctx),
            InoMsg::HoldBatch(keys, reply) => self.handle_hold_batch(keys, reply, ctx),
            InoMsg::HoldCountedRemote(numbered, reply) => {
                reply.send(self.hold_counted_remote_entry(numbered));
            }
            InoMsg::HoldCountedRemoteBatch(numbered, reply) => {
                let res = try_vec_with_capacity(numbered.len())
                    .map(|mut out| {
                        for item in numbered {
                            out.push(self.hold_counted_remote_entry(item));
                        }
                        out
                    })
                    .map_err(|_| Errno::NOMEM);
                reply.send(res);
            }
            InoMsg::ReleaseCountedRemote(numbered) => self.handle_release_counted_remote(numbered),
            InoMsg::DeviceSlot(device, reply) => self.handle_device_slot(device, reply, ctx),
            InoMsg::DeviceSlotResolved(device, result) => {
                self.handle_device_slot_resolved(device, result, ctx);
            }
            InoMsg::CountedInoResolved(numbered, result) => {
                self.handle_counted_ino_resolved(&numbered, result, ctx);
            }
            InoMsg::CountedInoBatchResolved(entries) => {
                for (numbered, result) in entries {
                    self.handle_counted_ino_resolved(&numbered, result, ctx);
                }
            }
            InoMsg::Release(numbered) => self.handle_release(numbered),
        }
        std::future::ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        level: PressureLevel,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl std::future::Future<Output = bool> + Send {
        std::future::ready(level > PressureLevel::Normal && self.reclaim_unheld())
    }
}

#[derive(Clone, Debug)]
pub struct InoHandle {
    inner: ActorHandle<InoMsg>,
    scramble: Scramble,
    devices: watch::Receiver<Arc<HashMap<u64, u64>>>,
}

impl InoHandle {
    pub fn spawn(
        memory: &MemoryHandle,
        releases: ReleaseSignal,
    ) -> io::Result<(Self, ActorRunner)> {
        let scramble = Scramble::random()?;
        Ok(Self::spawn_with_keys(scramble.keys, None, memory, releases))
    }

    #[must_use]
    pub fn spawn_with_keys(
        keys: [u64; 4],
        resolver: Option<Arc<dyn DeviceSlotResolver>>,
        memory: &MemoryHandle,
        releases: ReleaseSignal,
    ) -> (Self, ActorRunner) {
        let scramble = Scramble { keys };
        let (devices_tx, devices) = watch::channel(Arc::new(HashMap::new()));
        let actor = InoActor {
            scramble,
            devices: HashMap::new(),
            devices_tx,
            resolver,
            pending_devices: HashMap::new(),
            pending_counted: HashMap::new(),
            next_batch_id: 1,
            pending_batches: HashMap::new(),
            counted: FIRST_INO - 1,
            numbers: HashMap::new(),
            releases,
        };
        let (inner, runner) = spawn_actor_with_memory(actor, memory);
        (
            Self {
                inner,
                scramble,
                devices,
            },
            runner,
        )
    }

    #[must_use]
    pub const fn scramble_keys(&self) -> [u64; 4] {
        self.scramble.keys
    }

    pub async fn device_slot(&self, device: u64) -> Result<u64, Errno> {
        if let Some(&slot) = self.devices.borrow().get(&device) {
            return Ok(slot);
        }
        self.inner
            .ask(|reply| InoMsg::DeviceSlot(device, reply))
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn hold_counted_remote(&self, numbered: Numbered) -> Result<u64, Errno> {
        self.inner
            .ask(|reply| InoMsg::HoldCountedRemote(numbered, reply))
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn hold_counted_remote_batch(
        &self,
        numbered: Vec<Numbered>,
    ) -> Result<Vec<Result<u64, Errno>>, Errno> {
        if numbered.is_empty() {
            return Ok(Vec::new());
        }
        self.inner
            .ask(|reply| InoMsg::HoldCountedRemoteBatch(numbered, reply))
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub fn release_counted_remote(&self, numbered: Vec<Numbered>) {
        if !numbered.is_empty() {
            self.inner
                .send(InoMsg::ReleaseCountedRemote(numbered))
                .or_trace("ino allocator stopped before releasing remote counted inos");
        }
    }

    fn fast_hold(&self, key: &Numbered, devices: &HashMap<u64, u64>) -> Option<InoHold> {
        let Numbered::Host { device, inode } = *key else {
            return None;
        };
        let slot = (inode < COUNTED).then(|| devices.get(&device)).flatten()?;
        Some(InoHold::Host(
            self.scramble.number((*slot << INODE_BITS) | inode),
        ))
    }

    pub async fn hold_batch(&self, keys: Vec<Numbered>) -> Result<Vec<InoHold>, Errno> {
        let len = keys.len();
        let mut hits = try_vec_with_capacity(len).map_err(|_| Errno::NOMEM)?;
        let mut slots: Vec<Option<InoHold>> = Vec::new();
        let mut miss_indices = Vec::new();
        let mut miss_keys = Vec::new();
        {
            let devices = self.devices.borrow();
            for (index, key) in keys.into_iter().enumerate() {
                match self.fast_hold(&key, &devices) {
                    Some(hold) if slots.is_empty() => hits.push(hold),
                    Some(hold) => slots.push(Some(hold)),
                    None => {
                        if slots.is_empty() {
                            slots = try_vec_with_capacity(len).map_err(|_| Errno::NOMEM)?;
                            slots.extend(hits.drain(..).map(Some));
                        }
                        slots.push(None);
                        try_push_vec(&mut miss_indices, index).map_err(|_| Errno::NOMEM)?;
                        try_push_vec(&mut miss_keys, key).map_err(|_| Errno::NOMEM)?;
                    }
                }
            }
        }
        if miss_keys.is_empty() {
            return Ok(hits);
        }
        let resolved = self
            .inner
            .ask(|reply| InoMsg::HoldBatch(miss_keys, reply))
            .await
            .map_err(|_| Errno::NODEV)??;
        if resolved.len() != miss_indices.len() {
            return Err(Errno::IO);
        }
        for (index, hold) in miss_indices.into_iter().zip(resolved) {
            if let Some(slot) = slots.get_mut(index) {
                *slot = Some(hold);
            }
        }
        for slot in slots {
            let Some(hold) = slot else {
                return Err(Errno::IO);
            };
            hits.push(hold);
        }
        Ok(hits)
    }

    pub async fn hold(&self, numbered: Numbered) -> Result<InoHold, Errno> {
        if let Some(hold) = self.fast_hold(&numbered, &self.devices.borrow()) {
            return Ok(hold);
        }
        self.inner
            .ask(|reply| InoMsg::Hold(numbered, reply))
            .await
            .map_err(|_| Errno::NODEV)?
    }
}

pub struct KeptNumber {
    actor: WeakActorHandle<InoMsg>,
    numbered: Numbered,
    ino: u64,
}

impl Drop for KeptNumber {
    fn drop(&mut self) {
        if let Some(actor) = self.actor.upgrade() {
            actor
                .send(InoMsg::Release(self.numbered.clone()))
                .or_trace("ino allocator stopped before releasing kept number");
        }
    }
}

pub enum InoHold {
    Host(u64),
    Kept(Box<KeptNumber>),
}

impl InoHold {
    #[must_use]
    pub fn ino(&self) -> u64 {
        match self {
            Self::Host(ino) => *ino,
            Self::Kept(kept) => kept.ino,
        }
    }
}

impl fmt::Debug for InoHold {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("InoHold").field(&self.ino()).finish()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::sync::{mpsc, oneshot};
    use voidport_actor::{ManualPressure, MemoryCoordinator};
    use voidport_host::{FileKind, HostIdentity};

    use super::*;

    struct PrimaryResolver {
        primary: InoHandle,
        calls: AtomicUsize,
        counted_calls: AtomicUsize,
        counted_batch_calls: AtomicUsize,
        gates: mpsc::UnboundedSender<(u64, oneshot::Sender<()>)>,
    }

    impl DeviceSlotResolver for PrimaryResolver {
        fn resolve_device_slot(&self, device: u64) -> DeviceSlotFuture<'_> {
            Box::pin(async move {
                assert!(self.calls.fetch_add(1, Ordering::SeqCst) < usize::MAX);
                let (tx, rx) = oneshot::channel();
                self.gates.send((device, tx)).map_err(|_| Errno::NODEV)?;
                rx.await.map_err(|_| Errno::CANCELED)?;
                self.primary.device_slot(device).await
            })
        }

        fn resolve_counted_ino(&self, numbered: Numbered) -> DeviceSlotFuture<'_> {
            Box::pin(async move {
                assert!(self.counted_calls.fetch_add(1, Ordering::SeqCst) < usize::MAX);
                self.primary.hold_counted_remote(numbered).await
            })
        }

        fn resolve_counted_ino_batch(&self, numbered: Vec<Numbered>) -> CountedInoBatchFuture<'_> {
            Box::pin(async move {
                assert!(self.counted_batch_calls.fetch_add(1, Ordering::SeqCst) < usize::MAX);
                self.primary.hold_counted_remote_batch(numbered).await
            })
        }

        fn release_counted_ino(&self, numbered: Numbered) {
            self.primary.release_counted_remote(vec![numbered]);
        }
    }

    fn host_numbered(device: u64, inode: u64) -> Numbered {
        Numbered::host(HostIdentity {
            device,
            inode,
            kind: FileKind::Regular,
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn scramble_is_unique_across_restarts_and_collision_free()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_p1, s1) = ManualPressure::new();
        let (mem1, coord1) = MemoryCoordinator::start(s1);
        let (rel1, _rx1) = ReleaseSignal::new();
        let (ino1, run1) = InoHandle::spawn(&mem1, rel1)?;

        let (_p2, s2) = ManualPressure::new();
        let (mem2, coord2) = MemoryCoordinator::start(s2);
        let (rel2, _rx2) = ReleaseSignal::new();
        let (ino2, run2) = InoHandle::spawn(&mem2, rel2)?;

        let ns_a = NamespaceName::new("alpha")?;
        let ns_b = NamespaceName::new("beta")?;
        let path_root = NamespacePath::root();
        let path_sub = NamespacePath::parse("/sub")?;

        let host_a = Numbered::host(HostIdentity {
            device: 1,
            inode: 42,
            kind: FileKind::Regular,
        });
        let h1 = ino1.hold(host_a.clone()).await?;
        let h2 = ino2.hold(host_a.clone()).await?;
        assert_ne!(h1.ino(), h2.ino());
        assert_eq!(h1.ino(), ino1.hold(host_a).await?.ino());

        let mut seen = HashSet::new();
        let mut holds = Vec::new();
        for device in [0u64, 1, 2, 99] {
            for inode in [0u64, 1, 2, 42, COUNTED, COUNTED + 7] {
                let hold = ino1
                    .hold(Numbered::host(HostIdentity {
                        device,
                        inode,
                        kind: FileKind::Regular,
                    }))
                    .await?;
                assert!(hold.ino() >= FIRST_INO);
                assert!(seen.insert(hold.ino()));
                holds.push(hold);
            }
        }
        for (ns, path) in [
            (&ns_a, &path_root),
            (&ns_a, &path_sub),
            (&ns_b, &path_root),
            (&ns_b, &path_sub),
        ] {
            let hold = ino1.hold(Numbered::synthesized(ns, path)).await?;
            assert!(hold.ino() >= FIRST_INO);
            assert!(seen.insert(hold.ino()));
            assert_eq!(
                hold.ino(),
                ino1.hold(Numbered::synthesized(ns, path)).await?.ino()
            );
            holds.push(hold);
        }
        drop(holds);
        drop(h1);
        drop(h2);

        run1.stop().await?;
        run2.stop().await?;
        coord1.stop().await;
        coord2.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shared_keys_and_resolver_match_across_opposite_device_orders()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_p1, s1) = ManualPressure::new();
        let (mem1, coord1) = MemoryCoordinator::start(s1);
        let (rel1, _rx1) = ReleaseSignal::new();
        let (primary, run_primary) = InoHandle::spawn(&mem1, rel1)?;

        let (gates_tx, mut gates_rx) = mpsc::unbounded_channel();
        let resolver = Arc::new(PrimaryResolver {
            primary: primary.clone(),
            calls: AtomicUsize::new(0),
            counted_calls: AtomicUsize::new(0),
            counted_batch_calls: AtomicUsize::new(0),
            gates: gates_tx,
        });

        let (_p2, s2) = ManualPressure::new();
        let (mem2, coord2) = MemoryCoordinator::start(s2);
        let (rel2, _rx2) = ReleaseSignal::new();
        let (worker, run_worker) = InoHandle::spawn_with_keys(
            primary.scramble_keys(),
            Some(Arc::clone(&resolver) as Arc<dyn DeviceSlotResolver>),
            &mem2,
            rel2,
        );

        let primary_first = primary.hold(host_numbered(100, 7)).await?;
        let primary_second = primary.hold(host_numbered(200, 11)).await?;
        let primary_second_alt = primary.hold(host_numbered(200, 12)).await?;

        let worker_second = tokio::spawn({
            let w = worker.clone();
            async move { w.hold(host_numbered(200, 11)).await }
        });
        let worker_second_alt = tokio::spawn({
            let w = worker.clone();
            async move { w.hold(host_numbered(200, 12)).await }
        });
        let worker_slot = tokio::spawn({
            let w = worker.clone();
            async move { w.device_slot(200).await }
        });

        let (dev, release) = gates_rx.recv().await.ok_or("gate 200 closed")?;
        assert_eq!(dev, 200);
        release.send(()).map_err(|()| "release 200 dropped")?;

        assert_eq!(worker_second.await??.ino(), primary_second.ino());
        assert_eq!(worker_second_alt.await??.ino(), primary_second_alt.ino());
        assert_eq!(worker_slot.await??, primary.device_slot(200).await?);

        let worker_first = tokio::spawn({
            let w = worker.clone();
            async move { w.hold(host_numbered(100, 7)).await }
        });
        let (dev, release) = gates_rx.recv().await.ok_or("gate 100 closed")?;
        assert_eq!(dev, 100);
        release.send(()).map_err(|()| "release 100 dropped")?;
        assert_eq!(worker_first.await??.ino(), primary_first.ino());

        let worker_third = tokio::spawn({
            let w = worker.clone();
            async move { w.hold(host_numbered(300, 19)).await }
        });
        let (dev, release) = gates_rx.recv().await.ok_or("gate 300 closed")?;
        assert_eq!(dev, 300);
        release.send(()).map_err(|()| "release 300 dropped")?;
        let resolved_third = worker_third.await??;
        let primary_third = primary.hold(host_numbered(300, 19)).await?;
        assert_eq!(resolved_third.ino(), primary_third.ino());
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 3);

        assert_eq!(
            worker.hold(host_numbered(200, 11)).await?.ino(),
            primary_second.ino()
        );
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 3);

        let ns = NamespaceName::new("synth")?;
        let path_a = NamespacePath::parse("/a")?;
        let path_b = NamespacePath::parse("/b")?;
        let worker_synth_b = worker.hold(Numbered::synthesized(&ns, &path_b)).await?;
        let primary_synth_a = primary.hold(Numbered::synthesized(&ns, &path_a)).await?;
        let primary_synth_b = primary.hold(Numbered::synthesized(&ns, &path_b)).await?;
        let worker_synth_a = worker.hold(Numbered::synthesized(&ns, &path_a)).await?;
        assert_eq!(worker_synth_a.ino(), primary_synth_a.ino());
        assert_eq!(worker_synth_b.ino(), primary_synth_b.ino());
        assert_ne!(worker_synth_a.ino(), worker_synth_b.ino());

        let big_host = host_numbered(100, COUNTED + 55);
        assert_eq!(
            worker.hold(big_host.clone()).await?.ino(),
            primary.hold(big_host).await?.ino()
        );

        run_worker.stop().await?;
        run_primary.stop().await?;
        coord2.stop().await;
        coord1.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn remote_counted_ino_releases_and_reclaims_map_to_empty()
    -> Result<(), Box<dyn std::error::Error>> {
        let (devices_tx, _devices_rx) = watch::channel(Arc::new(HashMap::new()));
        let (releases, _rel_rx) = ReleaseSignal::new();
        let mut actor = InoActor {
            scramble: Scramble {
                keys: [11, 22, 33, 44],
            },
            devices: HashMap::new(),
            devices_tx,
            resolver: None,
            pending_devices: HashMap::new(),
            pending_counted: HashMap::new(),
            next_batch_id: 1,
            pending_batches: HashMap::new(),
            counted: FIRST_INO - 1,
            numbers: HashMap::new(),
            releases,
        };
        let ns = NamespaceName::new("reclaim")?;
        let path_a = NamespacePath::parse("/a")?;
        let path_b = NamespacePath::parse("/b")?;
        let num_a = Numbered::synthesized(&ns, &path_a);
        let num_b = Numbered::synthesized(&ns, &path_b);

        let ino_a1 = actor.hold_counted_remote_entry(num_a.clone())?;
        let ino_a2 = actor.hold_counted_remote_entry(num_a.clone())?;
        assert_eq!(ino_a1, ino_a2);
        let ino_b = actor.hold_counted_remote_entry(num_b.clone())?;
        assert_ne!(ino_b, ino_a1);
        assert_eq!(actor.numbers.len(), 2);
        assert!(!actor.reclaim_unheld());
        assert_eq!(actor.numbers.len(), 2);

        actor.handle_release_counted_remote(vec![num_a.clone()]);
        assert!(!actor.reclaim_unheld());
        assert_eq!(actor.numbers.len(), 2);

        actor.handle_release_counted_remote(vec![num_a, num_b]);
        assert!(actor.reclaim_unheld());
        assert_eq!(actor.numbers.len(), 0);

        let (p1, s1) = ManualPressure::new();
        let (mem1, coord1) = MemoryCoordinator::start(s1);
        let (rel1, mut rel1_rx) = ReleaseSignal::new();
        let (primary, run_primary) = InoHandle::spawn(&mem1, rel1)?;

        let (gates_tx, _gates_rx) = mpsc::unbounded_channel();
        let resolver = Arc::new(PrimaryResolver {
            primary: primary.clone(),
            calls: AtomicUsize::new(0),
            counted_calls: AtomicUsize::new(0),
            counted_batch_calls: AtomicUsize::new(0),
            gates: gates_tx,
        });
        let (_p2, s2) = ManualPressure::new();
        let (mem2, coord2) = MemoryCoordinator::start(s2);
        let (rel2, _rel2_rx) = ReleaseSignal::new();
        let (worker, run_worker) =
            InoHandle::spawn_with_keys(primary.scramble_keys(), Some(resolver), &mem2, rel2);

        let synth = Numbered::synthesized(&ns, &NamespacePath::parse("/worker-only")?);
        let worker_hold = worker.hold(synth.clone()).await?;
        let original_ino = worker_hold.ino();

        p1.set(PressureLevel::Elevated)?;
        let primary_hold = primary.hold(synth.clone()).await?;
        assert_eq!(primary_hold.ino(), original_ino);
        drop(primary_hold);
        drop(worker_hold);

        let sync_worker = worker
            .hold(Numbered::synthesized(&ns, &NamespacePath::parse("/sync")?))
            .await?;
        assert_ne!(sync_worker.ino(), original_ino);
        let sync_primary = primary.device_slot(1).await?;
        assert_eq!(sync_primary, 1);

        p1.set(PressureLevel::Critical)?;
        rel1_rx.changed().await?;

        let fresh_hold = primary.hold(synth).await?;
        assert_ne!(fresh_hold.ino(), original_ino);

        drop(sync_worker);
        drop(fresh_hold);
        run_worker.stop().await?;
        run_primary.stop().await?;
        coord2.stop().await;
        coord1.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hold_batch_deduplicates_devices_and_batches_counted_inos()
    -> Result<(), Box<dyn std::error::Error>> {
        let (p1, s1) = ManualPressure::new();
        let (mem1, coord1) = MemoryCoordinator::start(s1);
        let (rel1, rx1) = ReleaseSignal::new();
        let (primary, run_primary) = InoHandle::spawn(&mem1, rel1)?;

        let (gates_tx, mut gates_rx) = mpsc::unbounded_channel();
        let resolver = Arc::new(PrimaryResolver {
            primary: primary.clone(),
            calls: AtomicUsize::new(0),
            counted_calls: AtomicUsize::new(0),
            counted_batch_calls: AtomicUsize::new(0),
            gates: gates_tx,
        });

        let (p2, s2) = ManualPressure::new();
        let (mem2, coord2) = MemoryCoordinator::start(s2);
        let (rel2, rx2) = ReleaseSignal::new();
        let (worker, run_worker) = InoHandle::spawn_with_keys(
            primary.scramble_keys(),
            Some(Arc::clone(&resolver) as Arc<dyn DeviceSlotResolver>),
            &mem2,
            rel2,
        );

        let warm_gate = tokio::spawn({
            let w = worker.clone();
            async move { w.hold(host_numbered(10, 1)).await }
        });
        let (dev, release) = gates_rx.recv().await.ok_or("warm gate closed")?;
        assert_eq!(dev, 10);
        release.send(()).map_err(|()| "warm release dropped")?;
        let warm_hold = warm_gate.await??;
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);

        let ns = NamespaceName::new("batch")?;
        let synth_a = Numbered::synthesized(&ns, &NamespacePath::parse("/a")?);
        let synth_b = Numbered::synthesized(&ns, &NamespacePath::parse("/b")?);
        let big_c = host_numbered(20, COUNTED + 9);
        let keys = vec![
            host_numbered(10, 2),
            host_numbered(20, 100),
            synth_a.clone(),
            host_numbered(20, 101),
            host_numbered(30, 200),
            synth_b.clone(),
            synth_a.clone(),
            host_numbered(30, 201),
            big_c.clone(),
            host_numbered(10, 3),
        ];

        let primary_holds = primary.hold_batch(keys.clone()).await?;
        assert_eq!(primary_holds.len(), keys.len());

        let worker_task = tokio::spawn({
            let w = worker.clone();
            let k = keys.clone();
            async move { w.hold_batch(k).await }
        });

        let mut released_devs = HashSet::new();
        for _ in 0..2 {
            let (d, tx) = gates_rx.recv().await.ok_or("batch gate closed")?;
            assert!(released_devs.insert(d));
            tx.send(()).map_err(|()| "batch gate dropped")?;
        }
        assert_eq!(released_devs, HashSet::from([20u64, 30u64]));

        let worker_holds = worker_task.await??;
        assert_eq!(worker_holds.len(), keys.len());
        for (w, p) in worker_holds.iter().zip(&primary_holds) {
            assert_eq!(w.ino(), p.ino());
        }
        assert_eq!(worker_holds[2].ino(), worker_holds[6].ino());
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 3);
        assert_eq!(resolver.counted_calls.load(Ordering::SeqCst), 0);
        assert_eq!(resolver.counted_batch_calls.load(Ordering::SeqCst), 1);

        let fast_keys = vec![
            host_numbered(10, 9),
            host_numbered(20, 8),
            host_numbered(30, 7),
        ];
        let fast_holds = worker.hold_batch(fast_keys.clone()).await?;
        let primary_fast = primary.hold_batch(fast_keys).await?;
        for (w, p) in fast_holds.iter().zip(&primary_fast) {
            assert_eq!(w.ino(), p.ino());
        }
        assert_eq!(resolver.calls.load(Ordering::SeqCst), 3);
        assert_eq!(resolver.counted_calls.load(Ordering::SeqCst), 0);
        assert_eq!(resolver.counted_batch_calls.load(Ordering::SeqCst), 1);

        drop((
            p1,
            rx1,
            p2,
            rx2,
            warm_hold,
            worker_holds,
            primary_holds,
            fast_holds,
            primary_fast,
        ));
        run_worker.stop().await?;
        run_primary.stop().await?;
        coord2.stop().await;
        coord1.stop().await;
        Ok(())
    }
}

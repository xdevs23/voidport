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
    WeakActorHandle, spawn_actor_with_memory, try_reserve_map, try_reserve_vec,
};
use voidport_control::NamespaceName;
use voidport_host::{HostIdentity, getrandom_bytes};
use voidport_rules::NamespacePath;

use crate::data::node::ROOT_NODE_ID;
use crate::data::{ResultTraceExt as _, del_map, put_map, shrink_map_if_sparse};
use crate::reclaim::ReleaseSignal;

pub type DeviceSlotFuture<'a> = Pin<Box<dyn Future<Output = Result<u64, Errno>> + Send + 'a>>;

pub trait DeviceSlotResolver: Send + Sync + 'static {
    fn resolve_device_slot(&self, device: u64) -> DeviceSlotFuture<'_>;
    fn resolve_counted_ino(&self, numbered: Numbered) -> DeviceSlotFuture<'_>;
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

enum DeviceWaiter {
    Hold {
        numbered: Numbered,
        reply: Reply<Result<InoHold, Errno>>,
    },
    Slot {
        reply: Reply<Result<u64, Errno>>,
    },
}

enum InoMsg {
    Hold {
        numbered: Numbered,
        reply: Reply<Result<InoHold, Errno>>,
    },
    HoldCountedRemote {
        numbered: Numbered,
        reply: Reply<Result<u64, Errno>>,
    },
    ReleaseCountedRemote {
        numbered: Vec<Numbered>,
    },
    DeviceSlot {
        device: u64,
        reply: Reply<Result<u64, Errno>>,
    },
    DeviceSlotResolved {
        device: u64,
        result: Result<u64, Errno>,
    },
    CountedInoResolved {
        numbered: Numbered,
        result: Result<u64, Errno>,
    },
    Release {
        numbered: Numbered,
    },
}

struct InoActor {
    scramble: Scramble,
    devices: HashMap<u64, u64>,
    devices_tx: watch::Sender<Arc<HashMap<u64, u64>>>,
    resolver: Option<Arc<dyn DeviceSlotResolver>>,
    pending_devices: HashMap<u64, Vec<DeviceWaiter>>,
    pending_counted: HashMap<Numbered, Vec<Reply<Result<InoHold, Errno>>>>,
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

    fn record_device_slot(&mut self, device: u64, slot: u64) -> Result<(), Errno> {
        if self.devices.contains_key(&device) {
            return Ok(());
        }
        if try_reserve_map(&mut self.devices, 1).is_err() {
            if self.reclaim_unheld() {
                tracing::trace!("reclaimed unheld inode entries on device slot nomem");
            }
            try_reserve_map(&mut self.devices, 1).map_err(|_| Errno::NOMEM)?;
        }
        let previous = self.devices.insert(device, slot);
        debug_assert!(previous.is_none());
        drop(self.devices_tx.send_replace(Arc::new(self.devices.clone())));
        Ok(())
    }

    fn allocate_local_device_slot(&mut self, device: u64) -> Result<Option<u64>, Errno> {
        if let Some(&slot) = self.devices.get(&device) {
            return Ok(Some(slot));
        }
        let next_slot = u64::try_from(self.devices.len() + 1).map_err(|_| Errno::NOSPC)?;
        if next_slot > DEVICE_SLOTS {
            return Ok(None);
        }
        self.record_device_slot(device, next_slot)?;
        Ok(Some(next_slot))
    }

    fn park_device_waiter(
        &mut self,
        device: u64,
        waiter: DeviceWaiter,
        ctx: &mut ActorContext<InoMsg>,
    ) -> Result<(), (DeviceWaiter, Errno)> {
        if let Some(waiters) = self.pending_devices.get_mut(&device) {
            if try_reserve_vec(waiters, 1).is_err() {
                return Err((waiter, Errno::NOMEM));
            }
            waiters.push(waiter);
            return Ok(());
        }
        let Some(resolver) = self.resolver.as_ref().map(Arc::clone) else {
            return Err((waiter, Errno::NODEV));
        };
        if try_reserve_map(&mut self.pending_devices, 1).is_err() {
            return Err((waiter, Errno::NOMEM));
        }
        let mut waiters = Vec::new();
        if try_reserve_vec(&mut waiters, 1).is_err() {
            return Err((waiter, Errno::NOMEM));
        }
        waiters.push(waiter);
        put_map(&mut self.pending_devices, device, waiters);
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = resolver.resolve_device_slot(device).await;
            if let Some(actor) = weak.upgrade() {
                actor
                    .send(InoMsg::DeviceSlotResolved { device, result })
                    .or_trace("ino actor stopped before device slot resolved");
            }
        });
        Ok(())
    }

    fn park_device_waiter_with_reclaim(
        &mut self,
        device: u64,
        waiter: DeviceWaiter,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        let Err((waiter, err)) = self.park_device_waiter(device, waiter, ctx) else {
            return;
        };
        let (waiter, final_err) = if err == Errno::NOMEM {
            if self.reclaim_unheld() {
                tracing::trace!("reclaimed unheld inode entries on pending device nomem");
            }
            match self.park_device_waiter(device, waiter, ctx) {
                Ok(()) => return,
                Err(failed) => failed,
            }
        } else {
            (waiter, err)
        };
        match waiter {
            DeviceWaiter::Hold { reply, .. } => reply.send(Err(final_err)),
            DeviceWaiter::Slot { reply } => reply.send(Err(final_err)),
        }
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
            try_reserve_map(&mut self.numbers, 1).map_err(|_| Errno::NOMEM)?;
            let ino = self.allocate_counted()?;
            let previous = self.numbers.insert(
                numbered.clone(),
                NumberEntry {
                    ino,
                    holders: 1,
                    remote_holders: 0,
                },
            );
            debug_assert!(previous.is_none());
            ino
        };
        Ok(InoHold::Kept(Box::new(KeptNumber {
            actor: weak,
            numbered,
            ino,
        })))
    }

    fn hold_counted_remote_entry(&mut self, numbered: Numbered) -> Result<u64, Errno> {
        if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.remote_holders = entry.remote_holders.saturating_add(1);
            return Ok(entry.ino);
        }
        if try_reserve_map(&mut self.numbers, 1).is_err() {
            if self.reclaim_unheld() {
                tracing::trace!("reclaimed unheld inode entries on remote counted nomem");
            }
            try_reserve_map(&mut self.numbers, 1).map_err(|_| Errno::NOMEM)?;
        }
        let ino = self.allocate_counted()?;
        let previous = self.numbers.insert(
            numbered,
            NumberEntry {
                ino,
                holders: 0,
                remote_holders: 1,
            },
        );
        debug_assert!(previous.is_none());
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
        let should_release_remote = if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.holders = entry.holders.saturating_sub(1);
            entry.holders == 0 && self.resolver.is_some()
        } else {
            false
        };
        if should_release_remote {
            del_map(&mut self.numbers, &numbered);
            shrink_map_if_sparse(&mut self.numbers);
            if let Some(resolver) = &self.resolver {
                resolver.release_counted_ino(numbered);
            }
        }
    }

    fn park_counted_waiter(
        &mut self,
        numbered: Numbered,
        reply: Reply<Result<InoHold, Errno>>,
        ctx: &mut ActorContext<InoMsg>,
    ) -> Result<(), (Reply<Result<InoHold, Errno>>, Errno)> {
        if let Some(waiters) = self.pending_counted.get_mut(&numbered) {
            if try_reserve_vec(waiters, 1).is_err() {
                return Err((reply, Errno::NOMEM));
            }
            waiters.push(reply);
            return Ok(());
        }
        let Some(resolver) = self.resolver.as_ref().map(Arc::clone) else {
            return Err((reply, Errno::NODEV));
        };
        if try_reserve_map(&mut self.pending_counted, 1).is_err() {
            return Err((reply, Errno::NOMEM));
        }
        let mut waiters = Vec::new();
        if try_reserve_vec(&mut waiters, 1).is_err() {
            return Err((reply, Errno::NOMEM));
        }
        waiters.push(reply);
        put_map(&mut self.pending_counted, numbered.clone(), waiters);
        let weak = ctx.weak_self();
        ctx.spawn(async move {
            let result = resolver.resolve_counted_ino(numbered.clone()).await;
            if let Some(actor) = weak.upgrade() {
                actor
                    .send(InoMsg::CountedInoResolved { numbered, result })
                    .or_trace("ino actor stopped before counted ino resolved");
            }
        });
        Ok(())
    }

    fn resolve_or_hold_counted(
        &mut self,
        numbered: Numbered,
        reply: Reply<Result<InoHold, Errno>>,
        ctx: &mut ActorContext<InoMsg>,
    ) {
        if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.holders = entry.holders.saturating_add(1);
            let ino = entry.ino;
            return reply.send(Ok(InoHold::Kept(Box::new(KeptNumber {
                actor: ctx.weak_self(),
                numbered,
                ino,
            }))));
        }
        if self.resolver.is_some() {
            let Err((reply, err)) = self.park_counted_waiter(numbered.clone(), reply, ctx) else {
                return;
            };
            if err == Errno::NOMEM {
                if self.reclaim_unheld() {
                    tracing::trace!("reclaimed unheld inode entries on pending counted nomem");
                }
                if let Err((reply, err2)) = self.park_counted_waiter(numbered, reply, ctx) {
                    reply.send(Err(err2));
                }
            } else {
                reply.send(Err(err));
            }
            return;
        }
        let weak = ctx.weak_self();
        reply.send(self.hold_counted_with_reclaim(numbered, weak));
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
                    waiter.send(Err(err));
                }
                return;
            }
        };
        if let Some(entry) = self.numbers.get_mut(numbered) {
            entry.holders = entry.holders.saturating_add(waiters.len());
        } else {
            if try_reserve_map(&mut self.numbers, 1).is_err() {
                if self.reclaim_unheld() {
                    tracing::trace!("reclaimed unheld inode entries on counted resolve nomem");
                }
                if try_reserve_map(&mut self.numbers, 1).is_err() {
                    for waiter in waiters {
                        waiter.send(Err(Errno::NOMEM));
                    }
                    if let Some(resolver) = &self.resolver {
                        resolver.release_counted_ino(numbered.clone());
                    }
                    return;
                }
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
            waiter.send(Ok(InoHold::Kept(Box::new(KeptNumber {
                actor: weak.clone(),
                numbered: numbered.clone(),
                ino,
            }))));
        }
    }

    fn hold_counted_with_reclaim(
        &mut self,
        numbered: Numbered,
        weak: WeakActorHandle<InoMsg>,
    ) -> Result<InoHold, Errno> {
        match self.hold_counted(numbered.clone(), weak.clone()) {
            Ok(hold) => Ok(hold),
            Err(Errno::NOMEM) => {
                if self.reclaim_unheld() {
                    tracing::trace!("reclaimed unheld inode entries on nomem");
                }
                self.hold_counted(numbered, weak)
            }
            Err(err) => Err(err),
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
                self.park_device_waiter_with_reclaim(
                    device,
                    DeviceWaiter::Hold { numbered, reply },
                    ctx,
                );
                return;
            }
            match self.allocate_local_device_slot(device) {
                Ok(Some(slot)) => {
                    return reply.send(Ok(InoHold::Host(self.slotted_ino(slot, inode))));
                }
                Ok(None) => {}
                Err(err) => return reply.send(Err(err)),
            }
        }
        self.resolve_or_hold_counted(numbered, reply, ctx);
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
            self.park_device_waiter_with_reclaim(device, DeviceWaiter::Slot { reply }, ctx);
            return;
        }
        let res = match self.allocate_local_device_slot(device) {
            Ok(Some(slot)) => Ok(slot),
            Ok(None) => Err(Errno::NOSPC),
            Err(err) => Err(err),
        };
        reply.send(res);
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
        for waiter in waiters {
            match (waiter, outcome) {
                (
                    DeviceWaiter::Hold {
                        numbered: Numbered::Host { inode, .. },
                        reply,
                    },
                    Ok(slot),
                ) => reply.send(Ok(InoHold::Host(self.slotted_ino(slot, inode)))),
                (DeviceWaiter::Hold { numbered, reply }, Ok(_) | Err(Errno::NOSPC)) => {
                    self.resolve_or_hold_counted(numbered, reply, ctx);
                }
                (DeviceWaiter::Hold { reply, .. }, Err(err)) => reply.send(Err(err)),
                (DeviceWaiter::Slot { reply }, res) => reply.send(res),
            }
        }
    }

    fn reclaim_unheld(&mut self) -> bool {
        let before = self.numbers.len();
        let cap_before = self.numbers.capacity();
        self.numbers
            .retain(|_, entry| entry.holders > 0 || entry.remote_holders > 0);
        shrink_map_if_sparse(&mut self.numbers);
        shrink_map_if_sparse(&mut self.pending_devices);
        shrink_map_if_sparse(&mut self.pending_counted);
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
            InoMsg::Hold { numbered, reply } => self.handle_hold(numbered, reply, ctx),
            InoMsg::HoldCountedRemote { numbered, reply } => {
                reply.send(self.hold_counted_remote_entry(numbered));
            }
            InoMsg::ReleaseCountedRemote { numbered } => {
                self.handle_release_counted_remote(numbered);
            }
            InoMsg::DeviceSlot { device, reply } => self.handle_device_slot(device, reply, ctx),
            InoMsg::DeviceSlotResolved { device, result } => {
                self.handle_device_slot_resolved(device, result, ctx);
            }
            InoMsg::CountedInoResolved { numbered, result } => {
                self.handle_counted_ino_resolved(&numbered, result, ctx);
            }
            InoMsg::Release { numbered } => self.handle_release(numbered),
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
    /// # Errors
    /// Returns an `io::Error` if kernel randomness cannot be read.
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
            .ask(|reply| InoMsg::DeviceSlot { device, reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn hold_counted_remote(&self, numbered: Numbered) -> Result<u64, Errno> {
        self.inner
            .ask(|reply| InoMsg::HoldCountedRemote { numbered, reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub fn release_counted_remote(&self, numbered: Vec<Numbered>) {
        if numbered.is_empty() {
            return;
        }
        self.inner
            .send(InoMsg::ReleaseCountedRemote { numbered })
            .or_trace("ino allocator stopped before releasing remote counted inos");
    }

    pub async fn hold(&self, numbered: Numbered) -> Result<InoHold, Errno> {
        if let Numbered::Host { device, inode } = numbered
            && inode < COUNTED
            && let Some(&slot) = self.devices.borrow().get(&device)
        {
            return Ok(InoHold::Host(
                self.scramble.number((slot << INODE_BITS) | inode),
            ));
        }
        self.inner
            .ask(|reply| InoMsg::Hold { numbered, reply })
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
                .send(InoMsg::Release {
                    numbered: self.numbered.clone(),
                })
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
            Box::pin(async move { self.primary.hold_counted_remote(numbered).await })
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
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, MemoryHandle, PressureLevel, Reply,
    WeakActorHandle, spawn_actor_with_memory, try_reserve_map,
};
use voidport_control::NamespaceName;
use voidport_host::{HostIdentity, getrandom_bytes};
use voidport_rules::NamespacePath;

use crate::data::node::ROOT_NODE_ID;
use crate::data::{ResultTraceExt as _, shrink_map_if_sparse};
use crate::reclaim::ReleaseSignal;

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
}

enum InoMsg {
    Hold {
        numbered: Numbered,
        reply: Reply<Result<InoHold, Errno>>,
    },
    Release {
        numbered: Numbered,
    },
}

struct InoActor {
    scramble: Scramble,
    devices: HashMap<u64, u64>,
    devices_tx: watch::Sender<Arc<HashMap<u64, u64>>>,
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

    fn hold_inner(
        &mut self,
        numbered: Numbered,
        weak: WeakActorHandle<InoMsg>,
    ) -> Result<InoHold, Errno> {
        if let Numbered::Host { device, inode } = numbered
            && inode < COUNTED
        {
            if let Some(&slot) = self.devices.get(&device) {
                return Ok(InoHold::Host(self.slotted_ino(slot, inode)));
            }
            let next_slot = u64::try_from(self.devices.len() + 1).map_err(|_| Errno::NOSPC)?;
            if next_slot <= DEVICE_SLOTS {
                try_reserve_map(&mut self.devices, 1).map_err(|_| Errno::NOMEM)?;
                let previous = self.devices.insert(device, next_slot);
                debug_assert!(previous.is_none());
                drop(self.devices_tx.send_replace(Arc::new(self.devices.clone())));
                return Ok(InoHold::Host(self.slotted_ino(next_slot, inode)));
            }
        }
        let ino = if let Some(entry) = self.numbers.get_mut(&numbered) {
            entry.holders = entry.holders.saturating_add(1);
            entry.ino
        } else {
            try_reserve_map(&mut self.numbers, 1).map_err(|_| Errno::NOMEM)?;
            let ino = self.allocate_counted()?;
            let previous = self
                .numbers
                .insert(numbered.clone(), NumberEntry { ino, holders: 1 });
            debug_assert!(previous.is_none());
            ino
        };
        Ok(InoHold::Kept(Box::new(KeptNumber {
            actor: weak,
            numbered,
            ino,
        })))
    }

    fn reclaim_unheld(&mut self) -> bool {
        let before = self.numbers.len();
        let cap_before = self.numbers.capacity();
        self.numbers.retain(|_, entry| entry.holders > 0);
        shrink_map_if_sparse(&mut self.numbers);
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
            InoMsg::Hold { numbered, reply } => {
                let weak = ctx.weak_self();
                match self.hold_inner(numbered.clone(), weak.clone()) {
                    Ok(hold) => reply.send(Ok(hold)),
                    Err(Errno::NOMEM) => {
                        if self.reclaim_unheld() {
                            tracing::trace!("reclaimed unheld inode entries on nomem");
                        }
                        reply.send(self.hold_inner(numbered, weak));
                    }
                    Err(err) => reply.send(Err(err)),
                }
            }
            InoMsg::Release { numbered } => {
                if let Some(entry) = self.numbers.get_mut(&numbered) {
                    entry.holders = entry.holders.saturating_sub(1);
                }
            }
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
        let (devices_tx, devices) = watch::channel(Arc::new(HashMap::new()));
        let actor = InoActor {
            scramble,
            devices: HashMap::new(),
            devices_tx,
            counted: FIRST_INO - 1,
            numbers: HashMap::new(),
            releases,
        };
        let (inner, runner) = spawn_actor_with_memory(actor, memory);
        Ok((
            Self {
                inner,
                scramble,
                devices,
            },
            runner,
        ))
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

    use voidport_actor::{ManualPressure, MemoryCoordinator};
    use voidport_host::{FileKind, HostIdentity};

    use super::*;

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
}

// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, Mutex};
use voidport_proto::ops::file::LockDomain;

use crate::cleanup::Cleanup;

trait OwedStore {
    type Key: Copy;
    type Entry;

    fn has(&self, key: Self::Key) -> bool;
    fn prepare(key: Self::Key, cleanup: KBox<Cleanup>) -> Result<Self::Entry>;
    fn insert_if_absent(&mut self, key: Self::Key, entry: Self::Entry);
}

#[pin_data]
struct OwedTable<S> {
    #[pin]
    store: Mutex<S>,
}

impl<S: OwedStore + Unpin> OwedTable<S> {
    fn reserve(
        &self,
        key: S::Key,
        make: impl FnOnce() -> Result<KBox<Cleanup>>,
    ) -> Result {
        if self.store.lock().has(key) {
            return Ok(());
        }
        let entry = S::prepare(key, make()?)?;
        let mut store = self.store.lock();
        if !store.has(key) {
            store.insert_if_absent(key, entry);
        }
        Ok(())
    }
}

struct FlushStore(RBTree<u64, KBox<Cleanup>>);

impl OwedStore for FlushStore {
    type Key = u64;
    type Entry = RBTreeNode<u64, KBox<Cleanup>>;

    fn has(&self, key: u64) -> bool {
        self.0.get(&key).is_some()
    }

    fn prepare(key: u64, cleanup: KBox<Cleanup>) -> Result<Self::Entry> {
        RBTreeNode::new(key, cleanup, GFP_KERNEL)
    }

    fn insert_if_absent(&mut self, _key: u64, entry: Self::Entry) {
        drop(self.0.insert(entry));
    }
}

#[pin_data]
pub(crate) struct OwedFlushes {
    #[pin]
    table: OwedTable<FlushStore>,
}

impl OwedFlushes {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            table <- pin_init!(OwedTable {
                store <- new_mutex!(FlushStore(RBTree::new()), "voidport::flushes"),
            }),
        })
    }

    pub(crate) fn reserve(
        &self,
        lock_owner: u64,
        make: impl FnOnce() -> Result<KBox<Cleanup>>,
    ) -> Result {
        self.table.reserve(lock_owner, make)
    }

    pub(crate) fn contains(&self, lock_owner: u64) -> bool {
        self.table.store.lock().has(lock_owner)
    }

    pub(crate) fn take(&self, lock_owner: u64) -> Option<KBox<Cleanup>> {
        self.table.store.lock().0.remove(&lock_owner)
    }

    pub(crate) fn clear(&self) {
        let dropped = core::mem::take(&mut self.table.store.lock().0);
        drop(dropped);
    }
}

#[derive(Default)]
struct DomainSlots {
    flock: Option<KBox<Cleanup>>,
    record: Option<KBox<Cleanup>>,
}

impl DomainSlots {
    fn slot(&self, domain: LockDomain) -> &Option<KBox<Cleanup>> {
        match domain {
            LockDomain::Flock => &self.flock,
            LockDomain::Record => &self.record,
        }
    }

    fn slot_mut(&mut self, domain: LockDomain) -> &mut Option<KBox<Cleanup>> {
        match domain {
            LockDomain::Flock => &mut self.flock,
            LockDomain::Record => &mut self.record,
        }
    }
}

impl OwedStore for DomainSlots {
    type Key = LockDomain;
    type Entry = KBox<Cleanup>;

    fn has(&self, key: LockDomain) -> bool {
        self.slot(key).is_some()
    }

    fn prepare(_key: LockDomain, cleanup: KBox<Cleanup>) -> Result<Self::Entry> {
        Ok(cleanup)
    }

    fn insert_if_absent(&mut self, key: LockDomain, entry: Self::Entry) {
        let slot = self.slot_mut(key);
        if slot.is_none() {
            *slot = Some(entry);
        }
    }
}

pub(crate) struct TakenUnlocks {
    slots: DomainSlots,
}

impl IntoIterator for TakenUnlocks {
    type Item = KBox<Cleanup>;
    type IntoIter = core::iter::Flatten<core::array::IntoIter<Option<KBox<Cleanup>>, 2>>;

    fn into_iter(self) -> Self::IntoIter {
        [self.slots.flock, self.slots.record].into_iter().flatten()
    }
}

#[pin_data]
pub(crate) struct DescriptionUnlocks {
    #[pin]
    table: OwedTable<DomainSlots>,
}

impl DescriptionUnlocks {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            table <- pin_init!(OwedTable {
                store <- new_mutex!(DomainSlots::default(), "voidport::description_unlocks"),
            }),
        })
    }

    pub(crate) fn reserve(
        &self,
        domain: LockDomain,
        make: impl FnOnce() -> Result<KBox<Cleanup>>,
    ) -> Result {
        self.table.reserve(domain, make)
    }

    pub(crate) fn mark_placed(&self, domain: LockDomain) {
        if let Some(unlock) = self.table.store.lock().slot_mut(domain) {
            unlock.mark_placed();
        }
    }

    pub(crate) fn take_all(&self) -> TakenUnlocks {
        TakenUnlocks {
            slots: core::mem::take(&mut *self.table.store.lock()),
        }
    }
}

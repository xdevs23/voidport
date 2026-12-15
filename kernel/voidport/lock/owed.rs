// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::{new_mutex, Mutex};
use voidport_proto::ops::file::LockDomain;

use crate::cleanup::Cleanup;

#[pin_data]
pub(crate) struct OwedFlushes {
    #[pin]
    store: Mutex<RBTree<u64, KBox<Cleanup>>>,
}

impl OwedFlushes {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            store <- new_mutex!(RBTree::new(), "voidport::flushes"),
        })
    }

    pub(crate) fn reserve(
        &self,
        lock_owner: u64,
        make: impl FnOnce() -> Result<KBox<Cleanup>>,
    ) -> Result {
        if self.store.lock().get(&lock_owner).is_some() {
            return Ok(());
        }
        let entry = RBTreeNode::new(lock_owner, make()?, GFP_KERNEL)?;
        let mut store = self.store.lock();
        if store.get(&lock_owner).is_none() {
            drop(store.insert(entry));
        }
        Ok(())
    }

    pub(crate) fn contains(&self, lock_owner: u64) -> bool {
        self.store.lock().get(&lock_owner).is_some()
    }

    pub(crate) fn take(&self, lock_owner: u64) -> Option<KBox<Cleanup>> {
        self.store.lock().remove(&lock_owner)
    }

    pub(crate) fn clear(&self) {
        let dropped = core::mem::take(&mut *self.store.lock());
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
    store: Mutex<DomainSlots>,
}

impl DescriptionUnlocks {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            store <- new_mutex!(DomainSlots::default(), "voidport::description_unlocks"),
        })
    }

    pub(crate) fn reserve(
        &self,
        domain: LockDomain,
        generation: u64,
        make: impl FnOnce() -> Result<KBox<Cleanup>>,
    ) -> Result {
        if self
            .store
            .lock()
            .slot(domain)
            .as_ref()
            .is_some_and(|unlock| unlock.lock_generation() == Some(generation))
        {
            return Ok(());
        }
        let entry = make()?;
        let mut store = self.store.lock();
        let slot = store.slot_mut(domain);
        if slot
            .as_ref()
            .is_none_or(|unlock| unlock.lock_generation() != Some(generation))
        {
            *slot = Some(entry);
        }
        Ok(())
    }

    pub(crate) fn mark_placed(&self, domain: LockDomain, generation: u64) {
        if let Some(unlock) = self
            .store
            .lock()
            .slot_mut(domain)
            .as_deref_mut()
            .filter(|unlock| unlock.lock_generation() == Some(generation))
        {
            unlock.mark_placed();
        }
    }

    pub(crate) fn take_all(&self) -> TakenUnlocks {
        TakenUnlocks {
            slots: core::mem::take(&mut *self.store.lock()),
        }
    }
}

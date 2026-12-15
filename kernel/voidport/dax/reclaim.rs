// SPDX-License-Identifier: GPL-2.0

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{Arc, MutexGuard};
use kernel::workqueue::{self, impl_has_work, WorkItem};
use voidport_session::dax_admission::FileExtent;
use voidport_transport::task::NoFsScope;

use super::extents::{Extent, ExtentId, Phase, Scope, SlotWaiter, Walk};
use super::{detach_mapping, Cover, DaxMount, InodeMapping, State, Zap};
use crate::mapping::PrivateCopies;
use crate::node::VoidportInode;
use crate::session::window::{Mapped, PendingUnmap};
use crate::stats::{self, Event};

struct ReclaimItem {
    id: ExtentId,
    mapping: Option<InodeMapping>,
    file: FileExtent,
    writable_vma: bool,
    mapped: Option<Mapped>,
}

struct ReclaimBatch {
    single: Option<ExtentId>,
    many: KVec<ExtentId>,
}

impl ReclaimBatch {
    fn new() -> Self {
        Self {
            single: None,
            many: KVec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.single.is_none() && self.many.is_empty()
    }

    fn push(&mut self, id: ExtentId) -> bool {
        if self.single.is_none() && self.many.is_empty() {
            self.single = Some(id);
            return true;
        }
        if let Some(first) = self.single.take() {
            if self.many.push(first, GFP_KERNEL).is_err() {
                self.single = Some(first);
                return false;
            }
        }
        self.many.push(id, GFP_KERNEL).is_ok()
    }
}

fn record_unmap_done(timings: &mut KVec<u64>, nanos: Option<u64>) {
    stats::record(Event::DaxUnmapped);
    if let Some(nanos) = nanos {
        if timings.push(nanos, GFP_KERNEL).is_err() {
            pr_debug!("DAX reclaim: dropped unmap timing under memory pressure\n");
        }
    }
}

impl_has_work! {
    impl HasWork<Self> for DaxMount { self.take_back_idle }
}

impl WorkItem for DaxMount {
    type Pointer = Arc<DaxMount>;

    fn run(mount: Arc<DaxMount>) {
        let _scope = NoFsScope::enter();
        mount.take_back_retired();
        mount.take_back_ahead();
    }
}

impl DaxMount {
    pub(crate) fn queue_take_back_idle(self: &Arc<Self>) {
        drop(workqueue::system_long().enqueue(self.clone()));
    }

    fn take_back_retired(&self) {
        let mut state = self.state.lock();
        loop {
            let revoked = self.is_revoked();
            let mut walk = Walk::new(Scope::Every);
            let mut collected = ReclaimBatch::new();
            while let Some(id) = state.extents.next(&mut walk) {
                let retire = state.extents.get(id).is_some_and(|extent| {
                    extent.phase == Phase::Ready
                        && (revoked
                            || extent.cancelled
                            || !self.lives(extent)
                            || self.unshared(extent))
                        && extent
                            .slot
                            .as_ref()
                            .is_some_and(|slot| slot.try_close_idle())
                });
                if retire && !collected.push(id) {
                    break;
                }
            }
            if collected.is_empty() {
                return;
            }
            state = self.take_back_collected(state, collected, Zap::FilePages);
        }
    }

    pub(super) fn unshared(&self, extent: &Extent) -> bool {
        extent.cover() == Cover::WindowRecall
            && extent.mapping.is_none_or(|mapping| {
                // SAFETY: the extent holds the mapping of a live, initialised
                // inode, whose eviction forgets it under the lock of the
                // mount, which the caller holds.
                !unsafe { mapping.shared_through_window() }
            })
    }

    fn take_back_ahead(&self) {
        let mut state = self.state.lock();
        if state.unmounted || self.is_revoked() {
            return;
        }
        let window = state.window.clone();
        if !window.is_full() {
            return;
        }
        if let Some(id) = state.extents.clock_victim() {
            drop(self.take_back_closed(state, id, Zap::FilePages));
            return;
        }
        drop(state);
        if !window.reclaim_idle() {
            pr_debug!("DAX window: full, and no extent of it is idle\n");
        }
    }

    fn take_back_collected<'a>(
        &'a self,
        state: MutexGuard<'a, State>,
        collected: ReclaimBatch,
        zap: Zap,
    ) -> MutexGuard<'a, State> {
        if !collected.many.is_empty() {
            self.take_back_batch(state, collected.many, zap)
        } else if let Some(id) = collected.single {
            self.take_back_closed(state, id, zap)
        } else {
            state
        }
    }

    pub(super) fn take_back_closed<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        id: ExtentId,
        zap: Zap,
    ) -> MutexGuard<'a, State> {
        let Some(extent) = state
            .extents
            .get_mut(id)
            .filter(|extent| extent.phase == Phase::Ready)
        else {
            return state;
        };
        if let Some(mapping) = extent.mapping {
            // SAFETY: the extent holds the mapping of a live, initialised
            // inode while under `self.state` lock.
            unsafe { mapping.remove_dax_extent(id, extent.file.offset()) };
        }
        extent.phase = Phase::Zapping;
        let (mapping, file, writable_vma) = (extent.mapping, extent.file, extent.is_writable_vma());
        drop(state);
        if let Some(mapping) = mapping {
            self.zap(mapping, file, zap);
            if writable_vma {
                // SAFETY: the extent is zapping, so the eviction of the inode
                // waits until the zap ended, and the inode lives meanwhile.
                unsafe { mapping.invalidate_pages(file.offset()..file.end()) };
            }
        }
        let mut state = self.state.lock();
        let revoked = self.is_revoked();
        let mapped = state.extents.get_mut(id).and_then(|extent| {
            extent.phase = Phase::Unmapping;
            // SAFETY: `extent.phase` was `Phase::Zapping` until now under
            // `self.state`, so eviction waited and any attached mapping belongs
            // to a live, initialised inode.
            unsafe { detach_mapping(extent) };
            extent.slot.as_ref().and_then(|slot| {
                // SAFETY: `CLOSING_BIT` was set with `active_count() == 0`
                // before entering `Phase::Zapping`, and `self.state` is held.
                unsafe { slot.take_mapped() }
            })
        });
        drop(state);
        self.changed.notify_all();
        let unmap_nanos = mapped.and_then(|mapped| self.give_up_one(mapped, revoked));
        let mut state = self.state.lock();
        if let Some(unmap_nanos) = unmap_nanos {
            state.price.record_unmap(unmap_nanos);
        }
        drop(self.remove_extent(&mut state, id));
        self.changed.notify_all();
        state
    }

    fn take_back_batch<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        batch: KVec<ExtentId>,
        zap: Zap,
    ) -> MutexGuard<'a, State> {
        let Ok(mut items) = KVec::<ReclaimItem>::with_capacity(batch.len(), GFP_KERNEL) else {
            for &id in &batch {
                if let Some(extent) = state
                    .extents
                    .get_mut(id)
                    .filter(|extent| extent.phase == Phase::Ready)
                {
                    extent.cancelled = true;
                    if let Some(mapping) = extent.mapping {
                        // SAFETY: the extent holds the mapping of a live,
                        // initialised inode while under `self.state` lock.
                        unsafe { mapping.remove_dax_extent(id, extent.file.offset()) };
                    }
                }
            }
            for id in batch {
                state = self.take_back_closed(state, id, zap);
            }
            return state;
        };
        for id in batch {
            let Some(extent) = state
                .extents
                .get_mut(id)
                .filter(|extent| extent.phase == Phase::Ready)
            else {
                continue;
            };
            let item = ReclaimItem {
                id,
                mapping: extent.mapping,
                file: extent.file,
                writable_vma: extent.is_writable_vma(),
                mapped: None,
            };
            if items.push_within_capacity(item).is_ok() {
                if let Some(mapping) = extent.mapping {
                    // SAFETY: the extent holds the mapping of a live,
                    // initialised inode while under `self.state` lock.
                    unsafe { mapping.remove_dax_extent(id, extent.file.offset()) };
                }
                extent.phase = Phase::Zapping;
            }
        }
        drop(state);
        for item in &items {
            if let Some(mapping) = item.mapping {
                self.zap(mapping, item.file, zap);
                if item.writable_vma {
                    // SAFETY: the extent is zapping, so the eviction of the
                    // inode waits until the zap ended, and the inode lives.
                    unsafe { mapping.invalidate_pages(item.file.offset()..item.file.end()) };
                }
            }
        }
        let mut state = self.state.lock();
        let revoked = self.is_revoked();
        for item in &mut items {
            let Some(extent) = state.extents.get_mut(item.id) else {
                continue;
            };
            extent.phase = Phase::Unmapping;
            // SAFETY: `extent.phase` was `Phase::Zapping` until now under
            // `self.state`, so eviction waited and any attached mapping belongs
            // to a live, initialised inode.
            unsafe { detach_mapping(extent) };
            item.mapped = extent.slot.as_ref().and_then(|slot| {
                // SAFETY: `CLOSING_BIT` was set with `active_count() == 0`
                // before entering `Phase::Zapping`, and `self.state` is held.
                unsafe { slot.take_mapped() }
            });
        }
        drop(state);
        self.changed.notify_all();
        let timings = self.give_up_batch(&mut items, revoked);
        let mut state = self.state.lock();
        for unmap_nanos in timings {
            state.price.record_unmap(unmap_nanos);
        }
        for item in items {
            drop(self.remove_extent(&mut state, item.id));
        }
        self.changed.notify_all();
        state
    }

    fn give_up_one(&self, mapped: Mapped, revoked: bool) -> Option<u64> {
        if revoked || !self.session.window_mapping_lives(&mapped) {
            mapped.abandon();
            return None;
        }
        let nanos = self
            .session
            .submit_unmap(mapped)
            .and_then(PendingUnmap::wait);
        stats::record(Event::DaxUnmapped);
        nanos
    }

    fn give_up_batch(&self, items: &mut [ReclaimItem], revoked: bool) -> KVec<u64> {
        if revoked {
            for item in items {
                if let Some(mapped) = item.mapped.take() {
                    mapped.abandon();
                }
            }
            return KVec::new();
        }
        let mut timings = KVec::new();
        let mut pending = KVec::new();
        for item in items {
            let Some(mapped) = item.mapped.take() else {
                continue;
            };
            if !self.session.window_mapping_lives(&mapped) {
                mapped.abandon();
                continue;
            }
            let Some(unmap) = self.session.submit_unmap(mapped) else {
                stats::record(Event::DaxUnmapped);
                continue;
            };
            let pushed = match pending.reserve(1, GFP_KERNEL) {
                Ok(()) => pending
                    .push_within_capacity(unmap)
                    .map_err(|overflow| overflow.0),
                Err(_) => Err(unmap),
            };
            if let Err(unmap) = pushed {
                record_unmap_done(&mut timings, unmap.wait());
            }
        }
        for unmap in pending {
            record_unmap_done(&mut timings, unmap.wait());
        }
        timings
    }

    fn zap(&self, mapping: InodeMapping, file: FileExtent, zap: Zap) {
        let (start, end) = (file.offset(), file.end());
        let copies_from = match zap {
            Zap::FilePages => end,
            Zap::TruncatedFrom(size) => size
                .checked_next_multiple_of(PAGE_SIZE as u64)
                .unwrap_or(u64::MAX)
                .clamp(start, end),
        };
        // SAFETY: the extent is zapping, so the eviction of the inode waits
        // until the zap ended, and the inode lives meanwhile.
        unsafe {
            mapping.unmap(start..copies_from, PrivateCopies::Keep);
            mapping.unmap(copies_from..end, PrivateCopies::Remove);
        }
    }

    pub(crate) fn invalidate(&self, inode: VoidportInode<'_>, from: u64, zap: Zap) -> Result {
        let _scope = NoFsScope::enter();
        let node_id = inode.id();
        let mut state = self.state.lock();
        inode.bump_dax_truncations();
        loop {
            let Some(first) = state.extents.first_reaching_past(node_id, from) else {
                return Ok(());
            };
            let mut walk = Walk::new(Scope::File(node_id));
            let mut collected = ReclaimBatch::new();
            while let Some(id) = state.extents.next(&mut walk) {
                let take = state.extents.get(id).is_some_and(|extent| {
                    extent.file.end() > from
                        && extent.phase == Phase::Ready
                        && extent
                            .slot
                            .as_ref()
                            .is_some_and(|slot| slot.try_close_idle())
                });
                if take && !collected.push(id) {
                    break;
                }
            }
            if !collected.is_empty() {
                state = self.take_back_collected(state, collected, zap);
                continue;
            }
            let busy_slot = state
                .extents
                .get(first)
                .filter(|extent| extent.phase == Phase::Ready)
                .and_then(|extent| extent.slot.clone());
            state = match busy_slot {
                Some(slot) => {
                    let waiter = SlotWaiter::new(&slot);
                    if slot.try_close_idle() {
                        drop(waiter);
                        self.take_back_closed(state, first, zap)
                    } else {
                        self.wait(state, false)?
                    }
                }
                None => self.wait(state, false)?,
            };
        }
    }

    pub(crate) fn invalidate_all(&self) {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        state.global_truncations = state.global_truncations.wrapping_add(1);
        self.take_back_every(state, Scope::Every, |_| true);
    }

    pub(crate) fn invalidate_for_recall(&self, node_id: u64) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), Scope::File(node_id), |_| true);
    }

    pub(crate) fn invalidate_for_window_recall(&self, node_id: u64, from: u64) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), Scope::File(node_id), |extent| {
            extent.file.end() > from
        });
    }

    pub(super) fn take_back_every<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        scope: Scope,
        taken: impl Fn(&Extent) -> bool,
    ) {
        loop {
            let revoked = self.is_revoked();
            let mut walk = Walk::new(scope);
            let mut left = false;
            let mut collected = ReclaimBatch::new();
            while let Some(id) = state.extents.next(&mut walk) {
                let Some(extent) = state.extents.get_mut(id).filter(|extent| taken(extent)) else {
                    continue;
                };
                if extent.phase == Phase::Mapping {
                    extent.cancelled = true;
                    continue;
                }
                if extent.phase == Phase::Unmapping {
                    extent.cancelled = true;
                    if !revoked {
                        left = true;
                    }
                    continue;
                }
                left = true;
                if extent.phase == Phase::Ready {
                    extent.cancelled = true;
                    if let Some(mapping) = extent.mapping {
                        // SAFETY: the extent holds the mapping of a live,
                        // initialised inode while under `self.state` lock.
                        unsafe { mapping.remove_dax_extent(id, extent.file.offset()) };
                    }
                    if extent
                        .slot
                        .as_ref()
                        .is_some_and(|slot| slot.start_closing())
                        && !collected.push(id)
                    {
                        break;
                    }
                }
            }
            if !left {
                return;
            }
            state = if !collected.is_empty() {
                self.take_back_collected(state, collected, Zap::FilePages)
            } else {
                self.changed.wait(state)
            };
        }
    }

    pub(crate) fn drop_stale(&self) {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        loop {
            let mut walk = Walk::new(Scope::Every);
            let mut collected = ReclaimBatch::new();
            while let Some(id) = state.extents.next(&mut walk) {
                let stale = state.extents.get(id).is_some_and(|extent| {
                    extent.phase == Phase::Ready
                        && !self.lives(extent)
                        && extent
                            .slot
                            .as_ref()
                            .is_some_and(|slot| slot.try_close_idle())
                });
                if stale && !collected.push(id) {
                    break;
                }
            }
            if collected.is_empty() {
                return;
            }
            state = self.take_back_collected(state, collected, Zap::FilePages);
        }
    }

    pub(super) fn forget_file(&self, node_id: u64, mapping: InodeMapping) {
        let mut state = self.state.lock();
        while self.zapping(&mut state, node_id, mapping) {
            state = self.changed.wait(state);
        }
        let mut walk = Walk::new(Scope::File(node_id));
        while let Some(id) = state.extents.next(&mut walk) {
            if let Some(extent) = state.extents.get_mut(id) {
                if extent.mapping == Some(mapping) {
                    // SAFETY: `mapping` belongs to the live, initialised inode
                    // currently being evicted, and `self.state` is held.
                    unsafe { detach_mapping(extent) };
                    if let Some(slot) = &extent.slot {
                        slot.clear_referenced();
                    }
                }
            }
        }
        // SAFETY: `mapping` belongs to the live inode currently being evicted.
        unsafe { mapping.clear_dax_extents() };
        drop(state);
        self.forget_rents(node_id);
    }

    fn zapping(&self, state: &mut State, node_id: u64, mapping: InodeMapping) -> bool {
        let mut walk = Walk::new(Scope::File(node_id));
        while let Some(id) = state.extents.next(&mut walk) {
            let zaps = state.extents.get(id).is_some_and(|extent| {
                extent.mapping == Some(mapping) && extent.phase == Phase::Zapping
            });
            if zaps {
                return true;
            }
        }
        false
    }
}

// SPDX-License-Identifier: GPL-2.0

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{Arc, MutexGuard};
use kernel::workqueue::{self, impl_has_work, WorkItem};
use voidport_session::dax_admission::FileExtent;
use voidport_transport::clock::now;
use voidport_transport::task::NoFsScope;

use super::admission::nanos_since;
use super::extents::{Extent, ExtentId, Phase, Scope, Walk};
use super::{Cover, DaxMount, InodeMapping, State, Zap};
use crate::mapping::PrivateCopies;
use crate::node::VoidportInode;
use crate::session::window::Mapped;
use crate::stats::{self, Event};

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
        let mut walk = Walk::new(Scope::Every);
        while let Some(id) = state.extents.next(&mut walk) {
            let revoked = state.revoked;
            let retire = state.extents.get(id).is_some_and(|extent| {
                extent.idle()
                    && (revoked
                        || extent.cancelled
                        || !self.lives(extent)
                        || self.unshared(extent))
            });
            if retire {
                state = self.take_back(state, id, Zap::FilePages);
            }
        }
    }

    pub(super) fn unshared(&self, extent: &Extent) -> bool {
        extent.cover == Cover::WindowRecall
            && extent.mapping.is_none_or(|mapping| {
                // SAFETY: the extent holds the mapping of a live, initialised
                // inode, whose eviction forgets it under the lock of the
                // mount, which the caller holds.
                !unsafe { mapping.shared_through_window() }
            })
    }

    fn take_back_ahead(&self) {
        let mut state = self.state.lock();
        if state.unmounted || state.revoked {
            return;
        }
        let window = state.window.clone();
        if !window.is_full() {
            return;
        }
        if let Some(id) = state.extents.clock_victim() {
            drop(self.take_back(state, id, Zap::FilePages));
            return;
        }
        drop(state);
        if !window.reclaim_idle() {
            pr_debug!("DAX window: full, and no extent of it is idle\n");
        }
    }

    pub(super) fn take_back<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        id: ExtentId,
        zap: Zap,
    ) -> MutexGuard<'a, State> {
        let Some(extent) = state.extents.get_mut(id) else {
            return state;
        };
        extent.phase = Phase::Zapping;
        let (mapping, file, writable_vma) = (extent.mapping, extent.file, extent.writable_vma);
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
        let revoked = state.revoked;
        let mapped = state.extents.get_mut(id).and_then(|extent| {
            extent.phase = Phase::Unmapping;
            extent.mapping = None;
            extent.mapped.take()
        });
        drop(state);
        self.changed.notify_all();
        let unmap_nanos = mapped.and_then(|mapped| self.give_up(mapped, revoked));
        let mut state = self.state.lock();
        if let Some(unmap_nanos) = unmap_nanos {
            state.price.record_unmap(unmap_nanos);
        }
        drop(self.remove_extent(&mut state, id));
        self.changed.notify_all();
        state
    }

    fn give_up(&self, mapped: Mapped, revoked: bool) -> Option<u64> {
        if revoked || !self.session.window_mapping_lives(&mapped) {
            mapped.abandon();
            return None;
        }
        let started = now();
        self.session.unmap_window(mapped);
        stats::record(Event::DaxUnmapped);
        Some(nanos_since(started))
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
            let Some(id) = state.extents.first_reaching_past(node_id, from) else {
                return Ok(());
            };
            let idle = state.extents.get(id).is_some_and(|extent| extent.idle());
            state = if idle {
                self.take_back(state, id, zap)
            } else {
                self.wait(state, false)?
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
            let revoked = state.revoked;
            let mut walk = Walk::new(scope);
            let (mut left, mut idle) = (false, None);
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
                if idle.is_none() && extent.idle() {
                    idle = Some(id);
                }
            }
            if !left {
                return;
            }
            match idle {
                Some(id) => state = self.take_back(state, id, Zap::FilePages),
                None => state = self.changed.wait(state),
            }
        }
    }

    pub(crate) fn drop_stale(&self) {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        let mut walk = Walk::new(Scope::Every);
        while let Some(id) = state.extents.next(&mut walk) {
            let stale = state
                .extents
                .get(id)
                .is_some_and(|extent| extent.idle() && !self.lives(extent));
            if stale {
                state = self.take_back(state, id, Zap::FilePages);
            }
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
                    extent.mapping = None;
                    extent.referenced = false;
                }
            }
        }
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

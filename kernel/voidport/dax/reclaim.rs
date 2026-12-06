// SPDX-License-Identifier: GPL-2.0

//! Taking extents back: for room in the window, which the clock picks, for a
//! truncation, a recall, a lapse, the removal of the device or the end of a
//! connection, and ahead of the next map once a map left the window full.
//!
//! The clock passes the extents of the mount in the order they were made. A
//! read or a fault marks the extent it pins, and the clock clears the mark of
//! an idle extent it passes and takes back the first idle extent it finds
//! without one. The eviction of an inode clears the marks of the extents of
//! its file, so they go first.

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{Arc, MutexGuard};
use kernel::workqueue::{self, impl_has_work, WorkItem};
use voidport_session::dax_admission::FileExtent;

use super::admission::nanos_since;
use super::extents::{ExtentId, Phase, Scope, Walk};
use super::{DaxMount, InodeMapping, PrivateCopies, State, Zap};
use crate::clock::now;
use crate::session::window::Mapped;
use crate::stats::{self, Event};
use crate::task::NoFsScope;

impl_has_work! {
    impl HasWork<Self> for DaxMount { self.unmap_ahead }
}

/// Takes back one idle extent while the window is full, so the next map
/// finds room without waiting for an unmap.
impl WorkItem for DaxMount {
    type Pointer = Arc<DaxMount>;

    fn run(mount: Arc<DaxMount>) {
        mount.take_back_ahead();
    }
}

impl DaxMount {
    /// Queues the take-back of one idle extent ahead of the next map. The
    /// work takes back no extent of a mount that ended, and the end of the
    /// mount waits for the one under way.
    pub(super) fn queue_unmap_ahead(self: &Arc<Self>) {
        // The work may wait on the server for `UnmapWindow`, so it runs on
        // `system_long_wq`. If work is already pending, that pass already
        // reclaims an extent.
        drop(workqueue::system_long().enqueue(self.clone()));
    }

    fn take_back_ahead(&self) {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        if state.unmounted || state.revoked || !self.window.is_full() {
            return;
        }
        if let Some(id) = state.extents.clock_victim() {
            drop(self.take_back(state, id, Zap::FilePages));
            return;
        }
        drop(state);
        if !self.window.reclaim_idle() {
            pr_debug!("DAX window: full, and no extent of it is idle\n");
        }
    }

    /// Takes back the idle extent `id`: zaps the guest mappings of its range
    /// as `zap` says, then asks the server to unmap the range, unless the
    /// connection that mapped it ended or the device is being removed, and
    /// removes it. Returns the lock, which it releases meanwhile.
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
        let (mapping, file) = (extent.mapping, extent.file);
        drop(state);
        if let Some(mapping) = mapping {
            self.zap(mapping, file, zap);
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
        drop(state.extents.remove(id));
        self.changed.notify_all();
        state
    }

    /// Asks the server to unmap `mapped`, unless the connection that mapped
    /// it ended or the device is being removed, and returns how long the
    /// unmap took, or gives it up without a request.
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

    /// Zaps every guest mapping of `file`, the range of an extent of the file
    /// of `mapping`, as `zap` says.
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

    /// Takes back every extent of the file `node_id` that maps a byte at or
    /// after `from`, waiting until nothing pins it, with its guest mappings
    /// zapped as `zap` says, for a truncation, which it counts first. A
    /// signal ends the waits.
    pub(crate) fn invalidate(&self, node_id: u64, from: u64, zap: Zap) -> Result {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        state.truncations += 1;
        loop {
            let Some(id) = state.extents.first_reaching_past(node_id, from) else {
                return Ok(());
            };
            let idle = state.extents.get(id).is_some_and(|extent| extent.idle());
            state = if idle {
                self.take_back(state, id, zap)
            } else {
                self.wait(state)?
            };
        }
    }

    /// Takes back every extent, with its guest mappings zapped, for a lapse
    /// of the window of the grants of the mount, after which the server may
    /// let a writer change any file of the mount.
    pub(crate) fn invalidate_all(&self) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), Scope::Every);
    }

    /// Takes back every extent of the file `node_id`, with its guest
    /// mappings zapped, for a recall of the file, whose reply lets a writer
    /// of the file go ahead. It returns only once no extent of the file is
    /// left, so the reply never leaves a guest mapping of the file behind.
    pub(crate) fn invalidate_for_recall(&self, node_id: u64) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), Scope::File(node_id));
    }

    /// Takes every extent of `scope` back as each one becomes idle. An
    /// extent the server is mapping is removed at once: nothing uses it yet,
    /// and the server may hold the map back for as long as the lease of the
    /// file waits, so the pin that maps it takes the range back once the
    /// server answers. An extent being unmapped is removed at once too: its
    /// guest mappings are already zapped and nothing reaches its range, while
    /// its unmap may queue behind a map the server holds back, so the
    /// take-back under way only finds the extent gone once the unmap returns.
    /// The pins and zaps under way end without a signal, so the wait for
    /// them is not interruptible.
    pub(super) fn take_back_every<'a>(&'a self, mut state: MutexGuard<'a, State>, scope: Scope) {
        loop {
            let mut walk = Walk::new(scope);
            let (mut left, mut idle, mut removed) = (false, None, false);
            while let Some(id) = state.extents.next(&mut walk) {
                let Some(extent) = state.extents.get(id) else {
                    continue;
                };
                if extent.being_mapped_or_unmapped() {
                    drop(state.extents.remove(id));
                    removed = true;
                    continue;
                }
                left = true;
                if idle.is_none() && extent.idle() {
                    idle = Some(id);
                }
            }
            if removed {
                self.changed.notify_all();
            }
            if !left {
                return;
            }
            match idle {
                Some(id) => state = self.take_back(state, id, Zap::FilePages),
                None => self.changed.wait(&mut state),
            }
        }
    }

    /// Takes back every idle extent whose connection ended, without asking
    /// the server, which took the range back with the channel of the
    /// connection. Never waits for an extent in use, which its last unpin
    /// takes back.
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

    /// Forgets the mapping of the inode of the file `node_id`, which is
    /// being evicted, once no zap uses it, and the rents of the file. The
    /// extents of the file stay mapped for the next inode of the file, and
    /// the clock takes them back first. Neither allocates nor asks the
    /// server.
    pub(super) fn forget_file(&self, node_id: u64, mapping: InodeMapping) {
        let mut state = self.state.lock();
        while self.zapping(&mut state, node_id, mapping) {
            self.changed.wait(&mut state);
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

    /// Whether a zap of an extent of the file `node_id` uses `mapping`.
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

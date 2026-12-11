// SPDX-License-Identifier: GPL-2.0

//! Taking extents back: for room in the window, which the clock picks, for a
//! truncation, a recall, a window recall, a lapse, the removal of the device
//! or the end of a connection, ahead of the next map once a map left the
//! window full, and once no shared mapping needs an extent covered by window
//! recalls.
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
use super::extents::{Extent, ExtentId, Phase, Scope, Walk};
use super::{Cover, DaxMount, InodeMapping, State, Zap};
use crate::clock::now;
use crate::mapping::PrivateCopies;
use crate::session::window::Mapped;
use crate::stats::{self, Event};
use crate::task::NoFsScope;

impl_has_work! {
    impl HasWork<Self> for DaxMount { self.take_back_idle }
}

/// Takes back the idle extents covered by window recalls that no shared
/// mapping needs any more, and one idle extent while the window is full, so
/// the next map finds room without waiting for an unmap.
impl WorkItem for DaxMount {
    type Pointer = Arc<DaxMount>;

    fn run(mount: Arc<DaxMount>) {
        let _scope = NoFsScope::enter();
        mount.take_back_unshared();
        mount.take_back_ahead();
    }
}

impl DaxMount {
    /// Queues the take-back of the idle extents that no shared mapping needs
    /// any more, and of one idle extent ahead of the next map while the
    /// window is full. Once the mount ended, the work takes back no extent
    /// ahead of a map, and the end of the mount waits for the work under way.
    pub(super) fn queue_take_back_idle(self: &Arc<Self>) {
        // The work may wait on the server for `UnmapWindow`, so it runs on
        // `system_long_wq`. If work is already pending, that pass already
        // sees the extents of this call.
        drop(workqueue::system_long().enqueue(self.clone()));
    }

    /// Takes back every idle extent covered by window recalls whose file no
    /// shared mapping maps through the window any more, also for the end of
    /// the mount, which waits for it while the session still serves the
    /// unmaps.
    fn take_back_unshared(&self) {
        let mut state = self.state.lock();
        if state.revoked {
            return;
        }
        let mut walk = Walk::new(Scope::Every);
        while let Some(id) = state.extents.next(&mut walk) {
            let unshared = state
                .extents
                .get(id)
                .is_some_and(|extent| extent.idle() && self.unshared(extent));
            if unshared {
                state = self.take_back(state, id, Zap::FilePages);
            }
        }
    }

    /// Whether `extent` is covered by window recalls, and no shared mapping
    /// of its file maps the extents of the mount. Called with the lock of the
    /// mount held, which keeps the inode of the mapping of the extent from
    /// being evicted ([`Self::forget_file`]).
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
    /// let a writer change any file the mount leases, and takes back the
    /// ranges a session still maps after a window recall.
    pub(crate) fn invalidate_all(&self) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), Scope::Every, |_| true);
    }

    /// Takes back every extent of the file `node_id`, with its guest
    /// mappings zapped, for a recall of the file, whose reply lets a writer
    /// of the file go ahead. It returns only once no extent of the file is
    /// left, so the reply never leaves a guest mapping of the file behind.
    pub(crate) fn invalidate_for_recall(&self, node_id: u64) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), Scope::File(node_id), |_| true);
    }

    /// Takes back every extent of the file `node_id` that maps a byte at or
    /// past `from`, with its guest mappings zapped, for a window recall: the
    /// server cuts the file to `from` bytes once the reply arrived. It counts
    /// as a truncation, so a pin that read the size of the file before it
    /// reads it again, and returns only once no such extent is left.
    pub(crate) fn invalidate_for_window_recall(&self, node_id: u64, from: u64) {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        state.truncations += 1;
        self.take_back_every(state, Scope::File(node_id), |extent| {
            extent.file.end() > from
        });
    }

    /// Takes every extent of `scope` that `taken` picks back as each one
    /// becomes idle. An
    /// extent the server is mapping is removed at once: nothing uses it yet,
    /// and the server may hold the map back for as long as the lease of the
    /// file waits, so the pin that maps it takes the range back once the
    /// server answers. An extent being unmapped is removed at once too: its
    /// guest mappings are already zapped and nothing reaches its range, while
    /// its unmap may queue behind a map the server holds back, so the
    /// take-back under way only finds the extent gone once the unmap returns.
    /// The pins and zaps under way end without a signal, so the wait for
    /// them is not interruptible.
    pub(super) fn take_back_every<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        scope: Scope,
        taken: impl Fn(&Extent) -> bool,
    ) {
        loop {
            let mut walk = Walk::new(scope);
            let (mut left, mut idle, mut removed) = (false, None, false);
            while let Some(id) = state.extents.next(&mut walk) {
                let Some(extent) = state.extents.get(id).filter(|extent| taken(extent)) else {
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

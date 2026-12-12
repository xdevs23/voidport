// SPDX-License-Identifier: GPL-2.0

mod admission;
mod extents;
mod io;
mod pin;
mod reclaim;

pub(crate) use io::{attach_shared_mapping, read_iter, shared_offer, DaxFallback};

use core::ops::Range;
use core::ptr::NonNull;

use kernel::bindings;
use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Release};
use kernel::sync::{new_mutex, Arc, Mutex};
use kernel::workqueue::{new_work, Work};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::{FileExtent, Price, TileGeometry};
use voidport_transport::task::NoFsScope;
use voidport_transport::virtio::{ExtentHolder, ExtentSpan, HolderRegistration, ShmWindow};

use crate::grants::FillGate;
use crate::killable_condvar::KillableCondVar;
use crate::mapping::{Mapping, PrivateCopies};
use crate::mount::MountRef;
use crate::node::{SharedMapMode, VoidportInode};
use crate::rwsem::{Exclusive, InvalidateLock};
use crate::session::window::{WindowWatch, WindowWatcher};
use crate::session::Session;
use crate::vfs::generated::PMD_SHIFT;
use admission::RentLedger;
use extents::{Extent, ExtentId, ExtentTable, Scope, Walk};

const PMD_SIZE: u64 = 1 << PMD_SHIFT;

fn tile_geometry(window: &ShmWindow) -> Result<TileGeometry> {
    TileGeometry::new(PAGE_SIZE as u64, PMD_SIZE, window.length()).map_err(|_| EINVAL)
}

pub(crate) fn truncating(lock: &InvalidateLock<'_, Exclusive>, size: u64) -> Result {
    let inode = lock.inode();
    match inode.mount().dax() {
        Some(dax) => dax.invalidate(inode, size, Zap::TruncatedFrom(size)),
        None => Ok(()),
    }
}

/// # Safety
///
/// `inode` is a live voidport inode being evicted.
pub(crate) unsafe fn evicting(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live inode of a live superblock.
    let (mount, mapping, initialised) = unsafe {
        (
            MountRef::from_sb((*inode).i_sb),
            InodeMapping::of(inode),
            !(*inode).i_private.is_null(),
        )
    };
    let (Some(dax), Some(mapping), true) = (mount.dax(), mapping, initialised) else {
        return;
    };
    // SAFETY: as above, and `i_private` is non-null.
    let node_id = unsafe { VoidportInode::from_raw(inode) }.id();
    dax.forget_file(node_id, mapping);
}

pub(crate) fn writes_bypass_page_cache(inode: VoidportInode<'_>) -> bool {
    inode.mount().dax().is_some_and(|dax| {
        inode.shared_map_mode() == Some(SharedMapMode::Dax) || dax.has_writable_extent(inode.id())
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct InodeMapping(NonNull<bindings::address_space>);

// SAFETY: the pointer is only compared, and passed to `unmap_mapping_range`
// while the inode lives, which `DaxMount::forget_file` ensures.
unsafe impl Send for InodeMapping {}

impl InodeMapping {
    /// # Safety
    ///
    /// `inode` is live.
    pub(crate) unsafe fn of(inode: *mut bindings::inode) -> Option<Self> {
        // SAFETY: the caller promises a live inode.
        NonNull::new(unsafe { (*inode).i_mapping }).map(Self)
    }

    /// # Safety
    ///
    /// The inode of the mapping is live.
    unsafe fn unmap(self, range: Range<u64>, copies: PrivateCopies) {
        // SAFETY: the caller promises that the inode, and so its mapping,
        // lives for this call.
        unsafe { Mapping::from_raw(self.0.as_ptr()) }.unmap_range(range, copies);
    }

    /// # Safety
    ///
    /// The inode of the mapping is live.
    unsafe fn invalidate_pages(self, range: Range<u64>) {
        // SAFETY: the caller promises that the inode, and so its mapping,
        // lives for this call.
        let mapping = unsafe { Mapping::from_raw(self.0.as_ptr()) };
        if !mapping.has_pages() {
            return;
        }
        let Some(last_byte) = range.end.checked_sub(1).filter(|&last| last >= range.start) else {
            return;
        };
        let (Ok(first), Ok(last)) = (
            c_ulong::try_from(range.start >> PAGE_SHIFT),
            c_ulong::try_from(last_byte >> PAGE_SHIFT),
        ) else {
            return;
        };
        // SAFETY: `mapping` lives for this call, and `first..=last` are the
        // page indices of `range`.
        let failed = unsafe {
            bindings::invalidate_inode_pages2_range(mapping.as_ptr(), first, last)
        };
        if failed != 0 && failed != ERESTARTSYS.to_errno() {
            mapping.set_error(EIO);
            crate::diag::warn_limited!(
                Cache,
                "taking back a writable DAX extent left cached pages it could not drop"
            );
        }
    }

    /// # Safety
    ///
    /// The inode of the mapping is live and initialised.
    unsafe fn shared_through_window(self) -> bool {
        // SAFETY: the caller promises a live, initialised inode, which owns
        // the mapping.
        unsafe { VoidportInode::from_raw((*self.0.as_ptr()).host) }.shared_map_mode()
            == Some(SharedMapMode::Dax)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cover {
    Lease,
    WindowRecall,
}

#[derive(Clone, Copy)]
pub(crate) struct DaxFile {
    pub(crate) node_id: u64,
    pub(crate) handle: u64,
    pub(crate) cover: Cover,
    pub(crate) mapping: InodeMapping,
    pub(crate) window_shared: bool,
    pub(crate) writable_vma: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct TruncationEpoch {
    global: u64,
    file: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Zap {
    FilePages,
    TruncatedFrom(u64),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadOnlyMaps {
    Untried,
    Work,
    Unsupported,
}

struct State {
    window: Arc<ShmWindow>,
    geometry: TileGeometry,
    registration: Option<HolderRegistration>,
    extents: ExtentTable,
    read_only_maps: ReadOnlyMaps,
    sessions_ended: u64,
    revoked: bool,
    revoking: usize,
    reattaching: bool,
    unmounted: bool,
    global_truncations: u64,
    price: Price,
    rents: RentLedger,
}

#[pin_data]
pub(crate) struct DaxMount {
    session: Arc<Session>,
    gate: Arc<FillGate>,
    writable_vma_extents: Atomic<usize>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    changed: KillableCondVar,
    #[pin]
    take_back_idle: Work<DaxMount>,
}

#[derive(Clone, Copy)]
struct CopyMeasured {
    bytes: u64,
    nanos: u64,
}

pub(crate) struct Pinned<'a> {
    dax: &'a Arc<DaxMount>,
    id: ExtentId,
    file: FileExtent,
    file_end: u64,
    span: ExtentSpan,
    copy: Option<CopyMeasured>,
    active: bool,
}

impl Pinned<'_> {
    pub(crate) fn pfn_at(&self, offset: u64) -> Option<c_ulong> {
        self.span.pfn_at(self.in_range(offset)?)
    }

    pub(crate) fn bytes_at(&self, offset: u64) -> Option<(*const u8, usize)> {
        let (bytes, in_extent) = self.span.bytes_at(self.in_range(offset)?)?;
        let in_file = usize::try_from(self.file_end.checked_sub(offset)?).unwrap_or(usize::MAX);
        Some((bytes.cast_const(), in_extent.min(in_file)))
    }

    pub(crate) fn record_copy(&mut self, bytes: u64, nanos: u64) {
        self.copy = Some(CopyMeasured { bytes, nanos });
    }

    pub(crate) fn into_pending(mut self) -> Option<PendingExtent> {
        self.active = false;
        self.dax.move_pin_to_pending(self.id, self.copy.take())
    }

    fn in_range(&self, offset: u64) -> Option<u64> {
        let at = offset.checked_sub(self.file.offset())?;
        (at < self.file.length()).then_some(at)
    }
}

impl Drop for Pinned<'_> {
    fn drop(&mut self) {
        if self.active {
            self.dax.unpin(self.id, self.copy.take());
        }
    }
}

pub(crate) struct PendingExtent {
    dax: Arc<DaxMount>,
    id: Option<ExtentId>,
}

impl PendingExtent {
    fn take_id(&mut self) -> Option<ExtentId> {
        self.id.take()
    }
}

impl Drop for PendingExtent {
    fn drop(&mut self) {
        if let Some(id) = self.id.take() {
            self.dax.release_pending(id);
        }
    }
}

pub(crate) struct DaxWindow {
    mount: Arc<DaxMount>,
    _drops_extents_of_ended_carriers: WindowWatch,
}

impl DaxWindow {
    pub(crate) fn new(
        session: Arc<Session>,
        window: Arc<ShmWindow>,
        gate: Arc<FillGate>,
    ) -> Result<Self> {
        let geometry = tile_geometry(&window)?;
        let owned_window = window.clone();
        let mount = Arc::pin_init(
            pin_init!(DaxMount {
                session,
                gate,
                writable_vma_extents: Atomic::new(0),
                state <- new_mutex!(State {
                    window: owned_window,
                    geometry,
                    registration: None,
                    extents: ExtentTable::new(),
                    read_only_maps: ReadOnlyMaps::Untried,
                    sessions_ended: 0,
                    revoked: false,
                    revoking: 0,
                    reattaching: false,
                    unmounted: false,
                    global_truncations: 0,
                    price: Price::default(),
                    rents: RentLedger::new(),
                }, "voidport::dax"),
                changed <- KillableCondVar::new(
                    kernel::optional_name!("voidport::dax_changed"),
                    kernel::static_lock_class!(),
                ),
                take_back_idle <- new_work!("voidport::dax_take_back_idle"),
            }),
            GFP_KERNEL,
        )?;
        let watcher: Arc<dyn WindowWatcher> = mount.clone();
        let watch = mount.session.start_window(watcher)?;
        let holder: Arc<dyn ExtentHolder> = mount.clone();
        let registration = window.register(holder)?;
        mount.state.lock().registration = Some(registration);
        Ok(Self {
            _drops_extents_of_ended_carriers: watch,
            mount,
        })
    }

    pub(crate) fn mount(&self) -> &Arc<DaxMount> {
        &self.mount
    }
}

impl Drop for DaxWindow {
    fn drop(&mut self) {
        self.mount.detach_holder();
    }
}

impl ExtentHolder for DaxMount {
    fn give_back_idle(&self) -> bool {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        let Some(id) = state.extents.clock_victim() else {
            return false;
        };
        drop(self.take_back(state, id, Zap::FilePages));
        true
    }

    fn revoke(&self) {
        let _scope = NoFsScope::enter();
        self.session.wake_waiters();
        let mut state = self.state.lock();
        state.revoked = true;
        state.revoking += 1;
        let old_registration = state.registration.take();
        self.changed.notify_all();
        self.take_back_every(state, Scope::Every, |_| true);
        drop(old_registration);
        let mut state = self.state.lock();
        state.revoking -= 1;
        drop(state);
        self.changed.notify_all();
    }
}

impl WindowWatcher for DaxMount {
    fn carrier_ended(&self) {
        self.drop_stale();
    }
}

impl DaxMount {
    pub(crate) fn maps(&self, offset: u64, file_end: u64) -> bool {
        Self::maps_in(&self.state.lock(), offset, file_end)
    }

    pub(crate) fn maps_or_covers(&self, node_id: u64, offset: u64, file_end: u64) -> bool {
        let mut state = self.state.lock();
        Self::maps_in(&state, offset, file_end)
            || state.extents.covering(node_id, offset).is_some()
    }

    fn maps_in(state: &State, offset: u64, file_end: u64) -> bool {
        offset < state.geometry.layout().round_down_to_page(file_end)
    }

    pub(crate) fn maps_for(&self, access: WindowAccess) -> bool {
        access == WindowAccess::ReadWrite || self.state.lock().read_only_maps == ReadOnlyMaps::Work
    }

    pub(crate) fn has_writable_extent(&self, node_id: u64) -> bool {
        if self.writable_vma_extents.load(Acquire) == 0 {
            return false;
        }
        let mut state = self.state.lock();
        let mut walk = Walk::new(Scope::File(node_id));
        while let Some(id) = state.extents.next(&mut walk) {
            if state
                .extents
                .get(id)
                .is_some_and(|extent| extent.writable_vma)
            {
                return true;
            }
        }
        false
    }

    fn remove_extent(&self, state: &mut State, id: ExtentId) -> Option<Extent> {
        let removed = state.extents.remove(id)?;
        if removed.writable_vma {
            self.writable_vma_extents.fetch_sub(1, Release);
        }
        Some(removed)
    }

    pub(crate) fn try_reattach(self: &Arc<Self>) -> bool {
        let old_window = {
            let mut state = self.state.lock();
            while state.reattaching {
                state = self.changed.wait(state);
            }
            if !state.revoked {
                return true;
            }
            if state.unmounted || state.revoking != 0 || !state.extents.is_empty() {
                return false;
            }
            state.reattaching = true;
            state.window.clone()
        };
        let registered = self
            .session
            .shm_window()
            .filter(|window| !Arc::ptr_eq(&old_window, window) && !window.is_revoked())
            .and_then(|new_window| {
                let geometry = tile_geometry(&new_window).ok()?;
                let holder: Arc<dyn ExtentHolder> = self.clone();
                new_window
                    .register(holder)
                    .ok()
                    .map(|registration| (new_window, geometry, registration))
            });
        let mut state = self.state.lock();
        state.reattaching = false;
        let attached = match registered {
            Some((new_window, geometry, registration))
                if !state.unmounted
                    && state.revoked
                    && state.revoking == 0
                    && state.extents.is_empty()
                    && !new_window.is_revoked() =>
            {
                let old_registration = state.registration.replace(registration);
                state.window = new_window;
                state.geometry = geometry;
                state.revoked = false;
                state.read_only_maps = ReadOnlyMaps::Untried;
                drop(state);
                drop(old_registration);
                true
            }
            other => {
                let live = !state.revoked;
                drop(state);
                drop(other);
                live
            }
        };
        self.changed.notify_all();
        attached
    }

    fn detach_holder(&self) {
        let mut state = self.state.lock();
        state.unmounted = true;
        while state.reattaching {
            state = self.changed.wait(state);
        }
        let registration = state.registration.take();
        drop(state);
        drop(registration);
    }

    pub(crate) fn session_ended(&self) {
        let mut state = self.state.lock();
        state.read_only_maps = ReadOnlyMaps::Untried;
        state.sessions_ended += 1;
        state.global_truncations = state.global_truncations.wrapping_add(1);
        drop(state);
        self.drop_stale();
    }

    pub(crate) fn unmount(&self) {
        self.detach_holder();
        // SAFETY: the work is a field of the mount, which lives for the
        // call. Once it ran, no other is queued: the mount is marked
        // unmounted, and no file of it maps an extent any more.
        unsafe { bindings::flush_work(Work::raw_get(&self.take_back_idle)) };
        let mut extents = core::mem::replace(&mut self.state.lock().extents, ExtentTable::new());
        self.writable_vma_extents.store(0, Release);
        while let Some(extent) = extents.pop_first() {
            if let Some(mapped) = extent.mapped {
                mapped.abandon();
            }
        }
    }
}

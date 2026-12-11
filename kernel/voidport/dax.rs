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
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use kernel::workqueue::{new_work, Work};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::{FileExtent, Price};

use crate::grants::FillGate;
use crate::mapping::{Mapping, PrivateCopies};
use crate::node::{id_of, inode_mount, shared_map_mode, SharedMapMode};
use crate::session::window::{WindowWatch, WindowWatcher};
use crate::session::Session;
use crate::task::NoFsScope;
use crate::virtio::{ExtentHolder, ExtentSpan, HolderRegistration, ShmWindow};
use admission::RentLedger;
use extents::{ExtentId, ExtentTable, Scope, Walk};

/// # Safety
///
/// `inode` is a live, initialised voidport inode, whose invalidate lock the
/// caller holds exclusively.
pub(crate) unsafe fn truncating(inode: *mut bindings::inode, size: u64) -> Result {
    // SAFETY: the caller promises a live, initialised inode.
    let (mount, node_id) = unsafe { (inode_mount(inode), id_of(inode)) };
    match mount.dax() {
        Some(dax) => dax.invalidate(node_id, size, Zap::TruncatedFrom(size)),
        None => Ok(()),
    }
}

/// # Safety
///
/// `inode` is a live voidport inode being evicted.
pub(crate) unsafe fn evicting(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live inode.
    let (mount, mapping, initialised) = unsafe {
        (
            inode_mount(inode),
            InodeMapping::of(inode),
            !(*inode).i_private.is_null(),
        )
    };
    let (Some(dax), Some(mapping), true) = (mount.dax(), mapping, initialised) else {
        return;
    };
    // SAFETY: as above, and the inode is initialised.
    let node_id = unsafe { id_of(inode) };
    dax.forget_file(node_id, mapping);
}

/// # Safety
///
/// `inode` is a live, initialised voidport inode.
pub(crate) unsafe fn writes_bypass_page_cache(inode: *mut bindings::inode) -> bool {
    // SAFETY: the caller promises a live, initialised inode.
    let (mount, node_id) = unsafe { (inode_mount(inode), id_of(inode)) };
    mount.dax().is_some_and(|dax| {
        // SAFETY: as above.
        let mode = unsafe { shared_map_mode(inode) };
        mode == Some(SharedMapMode::Dax) || dax.has_writable_extent(node_id)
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
    /// The inode of the mapping is live and initialised.
    unsafe fn shared_through_window(self) -> bool {
        // SAFETY: the caller promises a live, initialised inode, which owns
        // the mapping.
        unsafe { shared_map_mode((*self.0.as_ptr()).host) == Some(SharedMapMode::Dax) }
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
    extents: ExtentTable,
    read_only_maps: ReadOnlyMaps,
    sessions_ended: u64,
    revoked: bool,
    unmounted: bool,
    truncations: u64,
    price: Price,
    rents: RentLedger,
}

#[pin_data]
pub(crate) struct DaxMount {
    session: Arc<Session>,
    window: Arc<ShmWindow>,
    gate: Arc<FillGate>,
    #[pin]
    state: Mutex<State>,
    #[pin]
    changed: CondVar,
    #[pin]
    take_back_idle: Work<DaxMount>,
}

#[derive(Clone, Copy)]
struct CopyMeasured {
    bytes: u64,
    nanos: u64,
}

pub(crate) struct Pinned<'a> {
    dax: &'a DaxMount,
    id: ExtentId,
    file: FileExtent,
    file_end: u64,
    span: ExtentSpan,
    copy: Option<CopyMeasured>,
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

    fn in_range(&self, offset: u64) -> Option<u64> {
        let at = offset.checked_sub(self.file.offset())?;
        (at < self.file.length()).then_some(at)
    }
}

impl Drop for Pinned<'_> {
    fn drop(&mut self) {
        self.dax.unpin(self.id, self.copy.take());
    }
}

pub(crate) struct DaxWindow {
    mount: Arc<DaxMount>,
    _lends_idle_extents: HolderRegistration,
    _drops_extents_of_ended_carriers: WindowWatch,
}

impl DaxWindow {
    pub(crate) fn new(
        session: Arc<Session>,
        window: Arc<ShmWindow>,
        gate: Arc<FillGate>,
    ) -> Result<Self> {
        let owned_window = window.clone();
        let mount = Arc::pin_init(
            pin_init!(DaxMount {
                session,
                window: owned_window,
                gate,
                state <- new_mutex!(State {
                    extents: ExtentTable::new(),
                    read_only_maps: ReadOnlyMaps::Untried,
                    sessions_ended: 0,
                    revoked: false,
                    unmounted: false,
                    truncations: 0,
                    price: Price::default(),
                    rents: RentLedger::new(),
                }, "voidport::dax"),
                changed <- new_condvar!("voidport::dax_changed"),
                take_back_idle <- new_work!("voidport::dax_take_back_idle"),
            }),
            GFP_KERNEL,
        )?;
        let watcher: Arc<dyn WindowWatcher> = mount.clone();
        let watch = mount.session.start_window(watcher)?;
        let holder: Arc<dyn ExtentHolder> = mount.clone();
        Ok(Self {
            _lends_idle_extents: window.register(holder)?,
            _drops_extents_of_ended_carriers: watch,
            mount,
        })
    }

    pub(crate) fn mount(&self) -> &Arc<DaxMount> {
        &self.mount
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
        self.changed.notify_all();
        self.take_back_every(state, Scope::Every, |_| true);
    }
}

impl WindowWatcher for DaxMount {
    fn carrier_ended(&self) {
        self.drop_stale();
    }
}

impl DaxMount {
    pub(crate) fn maps(&self, offset: u64, file_end: u64) -> bool {
        offset < self.window.geometry().layout().round_down_to_page(file_end)
    }

    pub(crate) fn maps_for(&self, access: WindowAccess) -> bool {
        access == WindowAccess::ReadWrite || self.state.lock().read_only_maps == ReadOnlyMaps::Work
    }

    pub(crate) fn has_writable_extent(&self, node_id: u64) -> bool {
        let mut state = self.state.lock();
        let mut walk = Walk::new(Scope::File(node_id));
        while let Some(id) = state.extents.next(&mut walk) {
            if state
                .extents
                .get(id)
                .is_some_and(|extent| extent.access == WindowAccess::ReadWrite)
            {
                return true;
            }
        }
        false
    }

    pub(crate) fn session_ended(&self) {
        let mut state = self.state.lock();
        state.read_only_maps = ReadOnlyMaps::Untried;
        state.sessions_ended += 1;
        drop(state);
        self.drop_stale();
    }

    pub(crate) fn unmount(&self) {
        self.state.lock().unmounted = true;
        // SAFETY: the work is a field of the mount, which lives for the
        // call. Once it ran, no other is queued: the mount is marked
        // unmounted, and no file of it maps an extent any more.
        unsafe { bindings::flush_work(Work::raw_get(&self.take_back_idle)) };
        let mut extents = core::mem::replace(&mut self.state.lock().extents, ExtentTable::new());
        while let Some(extent) = extents.pop_first() {
            if let Some(mapped) = extent.mapped {
                mapped.abandon();
            }
        }
    }
}

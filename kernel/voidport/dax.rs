// SPDX-License-Identifier: GPL-2.0

//! The DAX window of a mount: the extents of the window of its device into
//! which the server maps ranges of the files of the mount, so that reads and
//! shared mappings reach the pages of the host without a copy.
//!
//! An extent maps one range of whole pages of a file, of any length from a
//! page up to the largest unit of the window ([`voidport_session::dax_admission`]
//! picks it), never a byte past the whole pages of the file, since QEMU 11.1.2
//! (`qemu_ram_alloc_from_fd`) extends a file shorter than the end of the range
//! it maps. A read or a fault pins the extent for as long as it uses the
//! bytes, and an extent is taken back only while nothing pins it. Taking an
//! extent back zaps the guest mappings of its range first and then asks the
//! server to unmap it, so no guest page table points into a range the server
//! no longer maps. No lock of the mount is held across a request, a zap or a
//! copy.
//!
//! A lease of the session covers an extent mapped through a handle of a file
//! the server leases ([`Cover::Lease`]). [`DaxMount::pin`] waits for such an
//! extent, as a fill of the page cache does, while a recall of the file is in
//! progress: the extent is either mapped before the recall takes the extents
//! of the file back, or mapped once the server answered the reply to the
//! recall.
//!
//! The window recalls of the server cover an extent mapped by a fault of a
//! shared mapping through a handle of a file the server does not lease, such
//! as a file another session opens too ([`Cover::WindowRecall`]): before the
//! server cuts the file, the server has every session take back the extents
//! of the file past the new size, and waits for the reply. [`DaxMount::pin`]
//! does not wait for a recall of a lease for such an extent. The frontend
//! maps such a range writable for every session of the file alike, which
//! keeps the host from leasing the file to any session, so the mount takes
//! the extent back as soon as the last shared mapping of the file that maps
//! the extents of the mount closes.
//!
//! [`DaxMount::pin`] waits for an extent of either cover while the window of
//! the grants of the mount lapses: past the window, the server takes back the
//! ranges a session still maps after a window recall. A lapse and the
//! removal of the device take every extent back, and a recall of a file
//! takes every extent of the file back, of either cover, each once the
//! extents are idle.

mod admission;
mod extents;
mod io;
mod pin;
mod reclaim;

pub(crate) use io::{attach_shared_mapping, read_iter, shared_offer};

use core::ops::Range;
use core::ptr::NonNull;

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use kernel::workqueue::{new_work, Work};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::{FileExtent, Price};

use crate::grants::FillGate;
use crate::node::{id_of, inode_mount, shared_map_mode, SharedMapMode};
use crate::session::window::{WindowWatch, WindowWatcher};
use crate::session::Session;
use crate::task::NoFsScope;
use crate::vfs::generated;
use crate::virtio::{ExtentHolder, ExtentSpan, HolderRegistration, ShmWindow};
use admission::RentLedger;
use extents::{ExtentId, ExtentTable, Scope, Walk};

/// Takes back the extents of the file of `inode` that map a byte at or past
/// `size`, the size a truncation is about to give the file, before the
/// server truncates it: the host fails an access past the end of the file.
/// The size the inode shows does not matter: for a file the server does not
/// lease, another session may have grown the file behind it.
///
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

/// Forgets the mapping of `inode`, which is being evicted, in the extents of
/// the DAX window of its mount, and the rents of its file.
///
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

/// Whether the bytes of the file of `inode` on the host may change behind its
/// page cache: a shared mapping of the DAX window of its mount maps the file,
/// or an extent maps it for writing.
///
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

/// The page cache of an inode, whose guest mappings an extent zaps.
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

    /// Zaps every guest mapping of the bytes `range` of the file, and the
    /// copies private mappings made of them as `copies` says.
    ///
    /// # Safety
    ///
    /// The inode of the mapping is live.
    unsafe fn unmap(self, range: Range<u64>, copies: PrivateCopies) {
        if range.is_empty() {
            return;
        }
        let (Ok(start), Ok(len)) = (
            bindings::loff_t::try_from(range.start),
            bindings::loff_t::try_from(range.end - range.start),
        ) else {
            return;
        };
        // SAFETY: the caller promises that the inode, and so its mapping,
        // lives, and the range is not empty, which would zap to the end of
        // the file.
        unsafe { generated::unmap_mapping_range(self.0.as_ptr(), start, len, copies.even_cows()) };
    }

    /// Whether a shared mapping of the file maps the extents of the mount.
    ///
    /// # Safety
    ///
    /// The inode of the mapping is live and initialised.
    unsafe fn shared_through_window(self) -> bool {
        // SAFETY: the caller promises a live, initialised inode, which owns
        // the mapping.
        unsafe { shared_map_mode((*self.0.as_ptr()).host) == Some(SharedMapMode::Dax) }
    }
}

/// What keeps the host from cutting a file below an extent of it while the
/// guest reaches the bytes of the extent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Cover {
    /// The lease of the session on the file, whose recall, or a lapse of the
    /// window of the grants, takes the extent back first.
    Lease,
    /// The server, which sends a window recall of the extents of the file
    /// past the new size before it cuts the file, and waits for the reply.
    WindowRecall,
}

/// The file of a range that an extent maps.
#[derive(Clone, Copy)]
pub(crate) struct DaxFile {
    pub(crate) node_id: u64,
    /// The handle the server maps the range through.
    pub(crate) handle: u64,
    /// The cover of the extents the handle maps.
    pub(crate) cover: Cover,
    pub(crate) mapping: InodeMapping,
    /// Whether the handle maps for reading only while a shared mapping of
    /// the file maps its extents: the server then holds the file open for
    /// writing and maps a range of it on a device that maps none for reading
    /// only, so a map tells nothing of the device.
    pub(crate) window_shared: bool,
}

/// Which guest pages a zap of a range removes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Zap {
    /// The pages that map the file. The copies a private mapping made of its
    /// pages stay: they belong to the process, not to the file.
    FilePages,
    /// The pages that map the file, for a truncation of it to this size, and
    /// the copies private mappings made of the pages wholly past that size,
    /// as `truncate_pagecache` removes them. The copy of a page of which the
    /// file keeps a byte stays.
    TruncatedFrom(u64),
}

/// What a zap does with the copies private mappings made of the pages of a
/// file.
#[derive(Clone, Copy)]
enum PrivateCopies {
    Keep,
    Remove,
}

impl PrivateCopies {
    /// The `even_cows` argument of `unmap_mapping_range`.
    fn even_cows(self) -> c_int {
        match self {
            Self::Keep => 0,
            Self::Remove => 1,
        }
    }
}

/// Whether the device maps a range for reading only. The server answers a
/// map for reading only with `EOPNOTSUPP` on a device that cannot, such as
/// QEMU 11.1.2, which flags such a map `RAM_READONLY_FD` without
/// `RAM_READONLY` and so maps the descriptor writable. The next session may
/// reach another device, so the end of a session forgets what this one
/// learned.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadOnlyMaps {
    Untried,
    Work,
    Unsupported,
}

struct State {
    extents: ExtentTable,
    read_only_maps: ReadOnlyMaps,
    /// Counts the sessions that ended, so a map answered by a session that
    /// ended meanwhile teaches nothing of the device of the next one.
    sessions_ended: u64,
    /// Set once the device is being removed: no extent is pinned or mapped
    /// any more, and an extent is taken back without asking the server.
    revoked: bool,
    /// Set by the end of the mount: no extent is taken back ahead any more.
    unmounted: bool,
    /// Counts the truncations that began to take extents back, so a pin
    /// that read the size of its file before one adds no extent that the
    /// take-back of the truncation may have passed.
    truncations: u64,
    /// What the maps, unmaps and copies of the mount measured.
    price: Price,
    rents: RentLedger,
}

/// The extents of the window of the device of a mount that the mount holds.
#[pin_data]
pub(crate) struct DaxMount {
    session: Arc<Session>,
    window: Arc<ShmWindow>,
    /// The gate of the fills of the page cache of the mount, which the pins
    /// pass too.
    gate: Arc<FillGate>,
    #[pin]
    state: Mutex<State>,
    /// Notified when an extent changes its phase, is removed or is no longer
    /// pinned.
    #[pin]
    changed: CondVar,
    /// Takes back the idle extents covered by window recalls that no shared
    /// mapping needs any more, and an idle extent once the window is full,
    /// so that the next map finds room without waiting for an unmap.
    #[pin]
    take_back_idle: Work<DaxMount>,
}

/// A copy from the window that a pin measured.
#[derive(Clone, Copy)]
struct CopyMeasured {
    bytes: u64,
    nanos: u64,
}

/// An extent pinned for a read or a fault, which keeps the server mapping its
/// range until it is dropped.
pub(crate) struct Pinned<'a> {
    dax: &'a DaxMount,
    id: ExtentId,
    /// The bytes of the file the extent maps.
    file: FileExtent,
    /// The size of the file when the extent was pinned.
    file_end: u64,
    span: ExtentSpan,
    copy: Option<CopyMeasured>,
}

impl Pinned<'_> {
    /// The page frame of the page at `offset` of the file, or `None` for an
    /// offset outside the mapped range.
    pub(crate) fn pfn_at(&self, offset: u64) -> Option<c_ulong> {
        self.span.pfn_at(self.in_range(offset)?)
    }

    /// The kernel address of the byte at `offset` of the file, and how many
    /// bytes of the mapped range and of the file follow it, or `None` for an
    /// offset outside the mapped range or past the end of the file.
    pub(crate) fn bytes_at(&self, offset: u64) -> Option<(*const u8, usize)> {
        let (bytes, in_extent) = self.span.bytes_at(self.in_range(offset)?)?;
        let in_file = usize::try_from(self.file_end.checked_sub(offset)?).unwrap_or(usize::MAX);
        Some((bytes.cast_const(), in_extent.min(in_file)))
    }

    /// Records that `bytes` bytes were copied from the extent in `nanos`.
    pub(crate) fn record_copy(&mut self, bytes: u64, nanos: u64) {
        self.copy = Some(CopyMeasured { bytes, nanos });
    }

    /// The offset in the extent of the byte at `offset` of the file, or
    /// `None` for a byte outside the mapped range.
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

/// The DAX window of a mount, whose idle extents the other mounts on the
/// device can have taken back while it lasts, and whose extents of a carrier
/// that ended are taken back at once.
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

    /// Takes every extent back without asking the server, as each one
    /// becomes idle. A map that waits for the session to reconnect is woken
    /// to see its extent revoked.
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
    /// Whether an extent maps the byte at `offset` of a file whose size is
    /// `file_end`: whether the byte lies in a whole page of the file.
    pub(crate) fn maps(&self, offset: u64, file_end: u64) -> bool {
        offset < self.window.geometry().layout().round_down_to_page(file_end)
    }

    /// Whether the window maps a range for `access`: a range for reading
    /// only once the device mapped one.
    pub(crate) fn maps_for(&self, access: WindowAccess) -> bool {
        access == WindowAccess::ReadWrite || self.state.lock().read_only_maps == ReadOnlyMaps::Work
    }

    /// Whether an extent maps a range of the file `node_id` for writing.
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

    /// Forgets whether the device maps a range for reading only, for a
    /// session that ended, and takes back the idle extents it mapped, as
    /// [`Self::drop_stale`] does.
    pub(crate) fn session_ended(&self) {
        let mut state = self.state.lock();
        state.read_only_maps = ReadOnlyMaps::Untried;
        state.sessions_ended += 1;
        drop(state);
        self.drop_stale();
    }

    /// Gives up every extent for the end of the mount, which no file uses
    /// any more: each is free once the channel of the connection that mapped
    /// it ended, which the close of the session ends. The take-back of idle
    /// extents under way ends before, with the extents covered by window
    /// recalls that the last shared mappings of their files left taken back,
    /// and none starts after it.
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

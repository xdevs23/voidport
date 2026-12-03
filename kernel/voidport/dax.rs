// SPDX-License-Identifier: GPL-2.0

//! The DAX window of a mount: the slots of the window of its device into
//! which the server maps ranges of the files of the mount, so that reads and
//! shared mappings reach the pages of the host without a copy.
//!
//! A slot maps one range of a file, at an offset that is a multiple of the
//! size of a slot: the whole pages of the file in the slot, never a byte past
//! them, since QEMU 11.1.2 (`qemu_ram_alloc_from_fd`) extends a file shorter
//! than the end of the range it maps. A read or a fault pins the slot for as
//! long as it uses the bytes, and a slot is taken back only while nothing
//! pins it. Taking a slot
//! back zaps the guest mappings of its range first and then asks the server
//! to unmap it, so no guest page table points into a range the server no
//! longer maps. No lock of the mount is held across a request, a zap or a
//! copy.

mod io;

pub(crate) use io::{read_iter, shared_mapping};

use core::ptr::NonNull;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex, MutexGuard};
use voidport_proto::ops::dax::WindowAccess;

use crate::node::{id_of, inode_mount};
use crate::session::window::{MapFailed, Mapped};
use crate::session::Session;
use crate::task::NoFsScope;
use crate::vfs::generated;
use crate::virtio::{HolderRegistration, ShmWindow, SlotHolder, SlotSpan};

/// Takes back the slots of the file of `inode` that map a byte at or past
/// `size`, the size a truncation is about to give the file, before the
/// server truncates it: the host fails an access past the end of the file.
///
/// # Safety
///
/// `inode` is a live, initialised voidport inode, whose invalidate lock the
/// caller holds exclusively.
pub(crate) unsafe fn truncating(inode: *mut bindings::inode, size: u64) -> Result {
    // SAFETY: the caller promises a live, initialised inode.
    let (mount, node_id) = unsafe { (inode_mount(inode), id_of(inode)) };
    match mount.dax() {
        Some(dax) => dax.invalidate(node_id, size, Zap::Truncated),
        None => Ok(()),
    }
}

/// Forgets the mapping of `inode`, which is being evicted, in the slots of
/// the DAX window of its mount.
///
/// # Safety
///
/// `inode` is a live voidport inode being evicted.
pub(crate) unsafe fn evicting(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live inode.
    let (mount, mapping) = unsafe { (inode_mount(inode), InodeMapping::of(inode)) };
    if let (Some(dax), Some(mapping)) = (mount.dax(), mapping) {
        dax.forget_mapping(mapping);
    }
}

/// The page cache of an inode, whose guest mappings a slot zaps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct InodeMapping(NonNull<bindings::address_space>);

// SAFETY: the pointer is only compared, and passed to `unmap_mapping_range`
// while the inode lives, which `DaxMount::forget_mapping` ensures.
unsafe impl Send for InodeMapping {}

impl InodeMapping {
    /// # Safety
    ///
    /// `inode` is live.
    pub(crate) unsafe fn of(inode: *mut bindings::inode) -> Option<Self> {
        // SAFETY: the caller promises a live inode.
        NonNull::new(unsafe { (*inode).i_mapping }).map(Self)
    }
}

/// The file of a range that a slot maps.
#[derive(Clone, Copy)]
pub(crate) struct DaxFile {
    pub(crate) node_id: u64,
    /// The handle the server maps the range through.
    pub(crate) handle: u64,
    pub(crate) mapping: InodeMapping,
}

/// Which guest pages a zap of a range removes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Zap {
    /// The pages that map the file. The copies a private mapping made of its
    /// pages stay: they belong to the process, not to the file.
    FilePages,
    /// The copies of private mappings too, as a truncation of the file
    /// removes them.
    Truncated,
}

impl Zap {
    /// The `even_cows` argument of `unmap_mapping_range` for this zap.
    fn even_cows(self) -> c_int {
        match self {
            Self::FilePages => 0,
            Self::Truncated => 1,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// The server is mapping the range into the slot.
    Mapping,
    Ready,
    /// The guest mappings of the range are being zapped, with the mapping of
    /// the inode in use.
    Zapping,
    /// The server is taking the range back.
    Unmapping,
}

struct Slot {
    /// Tells the slot apart from one that took its place while the lock was
    /// released.
    id: u64,
    node_id: u64,
    file_offset: u64,
    /// The mapping of the inode of the file while the inode lives.
    mapping: Option<InodeMapping>,
    access: WindowAccess,
    phase: Phase,
    /// The slot of the window, once the server mapped the range into it.
    mapped: Option<Mapped>,
    /// How many reads and faults use the bytes of the slot.
    active_io: usize,
    used_at: u64,
}

impl Slot {
    fn grants(&self, access: WindowAccess) -> bool {
        self.access == WindowAccess::ReadWrite || access == WindowAccess::Read
    }

    /// Whether the range the server mapped into the slot has the byte at
    /// `offset` of the file.
    fn has(&self, offset: u64) -> bool {
        self.mapped
            .as_ref()
            .is_some_and(|mapped| offset < self.file_offset + mapped.len() as u64)
    }

    fn idle(&self) -> bool {
        self.phase == Phase::Ready && self.active_io == 0
    }
}

/// Whether the device maps a range for reading only. QEMU 11.1.2 flags such
/// a map `RAM_READONLY_FD` without `RAM_READONLY`, so it maps the descriptor
/// writable and fails on one opened for reading only, which the server
/// answers with `EIO`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadOnlyMaps {
    Untried,
    Work,
    Fail,
}

struct State {
    slots: KVec<Slot>,
    /// Counts the ids handed out and the uses of the slots.
    tick: u64,
    read_only_maps: ReadOnlyMaps,
}

impl State {
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn position(&self, id: u64) -> Option<usize> {
        self.slots.iter().position(|slot| slot.id == id)
    }

    fn find(&self, node_id: u64, file_offset: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|slot| slot.node_id == node_id && slot.file_offset == file_offset)
    }

    /// Whether a zap uses `mapping`.
    fn zapping(&self, mapping: InodeMapping) -> bool {
        self.slots
            .iter()
            .any(|slot| slot.mapping == Some(mapping) && slot.phase == Phase::Zapping)
    }

    /// The idle slot taken back first: one whose inode was evicted, and then
    /// the one used longest ago.
    fn victim(&self) -> Option<usize> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.idle())
            .min_by_key(|(_, slot)| (slot.mapping.is_some(), slot.used_at))
            .map(|(index, _)| index)
    }
}

/// The slots of the window of the device of a mount that the mount holds.
#[pin_data]
pub(crate) struct DaxMount {
    session: Arc<Session>,
    window: Arc<ShmWindow>,
    #[pin]
    state: Mutex<State>,
    /// Notified when a slot changes its phase, is removed or is no longer
    /// pinned.
    #[pin]
    changed: CondVar,
}

/// A slot pinned for a read or a fault, which keeps the server mapping its
/// range until it is dropped.
pub(crate) struct Pinned<'a> {
    dax: &'a DaxMount,
    id: u64,
    file_offset: u64,
    /// The size of the file when the slot was pinned.
    file_end: u64,
    span: SlotSpan,
    /// How many bytes from the start of the slot the server mapped.
    mapped_len: usize,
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
        let at = self.in_range(offset)?;
        let (bytes, in_slot) = self.span.bytes_at(at)?;
        let in_file = self.file_end.checked_sub(offset)?;
        let in_file = usize::try_from(in_file).unwrap_or(usize::MAX);
        let readable = in_slot.min(self.mapped_len - at).min(in_file);
        Some((bytes.cast_const(), readable))
    }

    /// The offset in the slot of the byte at `offset` of the file, or `None`
    /// for a byte outside the mapped range.
    fn in_range(&self, offset: u64) -> Option<usize> {
        let at = usize::try_from(offset.checked_sub(self.file_offset)?).ok()?;
        (at < self.mapped_len).then_some(at)
    }
}

/// The range of a file that a slot maps.
#[derive(Clone, Copy)]
struct FileRange {
    start: u64,
    len: usize,
}

impl Drop for Pinned<'_> {
    fn drop(&mut self) {
        self.dax.unpin(self.id);
    }
}

/// The DAX window of a mount, whose idle slots the other mounts on the device
/// can have taken back while it lasts.
pub(crate) struct DaxWindow {
    mount: Arc<DaxMount>,
    _lends_idle_slots: HolderRegistration,
}

impl DaxWindow {
    pub(crate) fn new(session: Arc<Session>, window: Arc<ShmWindow>) -> Result<Self> {
        session.start_window()?;
        let owned_window = window.clone();
        let mount = Arc::pin_init(
            pin_init!(DaxMount {
                session,
                window: owned_window,
                state <- new_mutex!(State {
                    slots: KVec::new(),
                    tick: 0,
                    read_only_maps: ReadOnlyMaps::Untried,
                }, "voidport::dax"),
                changed <- new_condvar!("voidport::dax_changed"),
            }),
            GFP_KERNEL,
        )?;
        let holder: Arc<dyn SlotHolder> = mount.clone();
        Ok(Self {
            _lends_idle_slots: window.register(holder)?,
            mount,
        })
    }

    pub(crate) fn mount(&self) -> &Arc<DaxMount> {
        &self.mount
    }
}

impl SlotHolder for DaxMount {
    fn give_back_idle(&self) -> bool {
        let _scope = NoFsScope::enter();
        let state = self.state.lock();
        let Some(index) = state.victim() else {
            return false;
        };
        drop(self.take_back(state, index, Zap::FilePages));
        true
    }
}

impl DaxMount {
    fn slot_len(&self) -> usize {
        self.window.slot_len()
    }

    /// The offset of the slot that maps the byte at `offset` of a file.
    fn slot_start(&self, offset: u64) -> u64 {
        offset - offset % self.slot_len() as u64
    }

    /// The range of a file whose size is `file_end` that the slot of the
    /// byte at `offset` maps: the whole pages of the file in the slot.
    /// `None` for a byte past the last whole page of the file.
    fn range_of(&self, offset: u64, file_end: u64) -> Option<FileRange> {
        let start = self.slot_start(offset);
        let in_slot = usize::try_from(file_end.saturating_sub(start))
            .map_or(self.slot_len(), |len| len.min(self.slot_len()));
        let len = in_slot - in_slot % PAGE_SIZE;
        (offset < start + len as u64).then_some(FileRange { start, len })
    }

    /// Whether a slot maps the byte at `offset` of a file whose size is
    /// `file_end`: whether the byte lies in a whole page of the file.
    pub(crate) fn maps(&self, offset: u64, file_end: u64) -> bool {
        self.range_of(offset, file_end).is_some()
    }

    /// Whether the window maps a range for `access`: a range for reading
    /// only once the device mapped one.
    pub(crate) fn maps_for(&self, access: WindowAccess) -> bool {
        access == WindowAccess::ReadWrite || self.state.lock().read_only_maps == ReadOnlyMaps::Work
    }

    /// Pins the slot that maps the byte at `offset` of `file`, whose size is
    /// `file_end`, mapped for `access`, only when the mount has it ready.
    /// Never waits.
    pub(crate) fn pin_ready(
        &self,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Option<Pinned<'_>> {
        let range = self.range_of(offset, file_end)?;
        let mut state = self.state.lock();
        let index = state.find(file.node_id, range.start)?;
        let slot = &state.slots[index];
        if slot.phase != Phase::Ready
            || !slot.grants(access)
            || !slot.has(offset)
            || !self.lives(slot)
        {
            return None;
        }
        self.pin_at(&mut state, index, file, file_end)
    }

    /// Pins the slot that maps the byte at `offset` of `file`, whose size is
    /// `file_end`, mapped for `access`: the one the mount has, or one the
    /// server maps now. A slot mapped for reading only, one mapped before
    /// the file grew past the range it has, and one whose connection ended,
    /// is taken back first. While the window has no free slot, an idle slot
    /// is taken back: the one of the mount used longest ago, or else one of
    /// another mount on the device. Without an idle slot, the pin waits
    /// until a slot of the window is free or idle. A signal ends the waits.
    /// `EINVAL` for a byte past the last whole page of the file, and
    /// `EOPNOTSUPP` for `access` for reading only once the device failed to
    /// map a range for reading only.
    pub(crate) fn pin(
        &self,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Result<Pinned<'_>> {
        let _scope = NoFsScope::enter();
        let range = self.range_of(offset, file_end).ok_or(EINVAL)?;
        let mut state = self.state.lock();
        loop {
            if let Some(index) = state.find(file.node_id, range.start) {
                let slot = &state.slots[index];
                if slot.phase != Phase::Ready {
                    state = self.wait(state)?;
                    continue;
                }
                let lives = self.lives(slot);
                if lives && slot.grants(access) && slot.has(offset) {
                    return self.pin_at(&mut state, index, file, file_end).ok_or(EIO);
                }
                if slot.active_io != 0 {
                    state = self.wait(state)?;
                    continue;
                }
                state = self.take_back(state, index, Zap::FilePages);
                continue;
            }
            if access == WindowAccess::Read && state.read_only_maps == ReadOnlyMaps::Fail {
                return Err(crate::errno::eopnotsupp());
            }
            let seen = self.window.changes();
            if let Some(window_slot) = self.window.reserve_slot() {
                state.slots.reserve(1, GFP_KERNEL)?;
                let id = state.next_tick();
                state.slots.push(
                    Slot {
                        id,
                        node_id: file.node_id,
                        file_offset: range.start,
                        mapping: Some(file.mapping),
                        access,
                        phase: Phase::Mapping,
                        mapped: None,
                        active_io: 0,
                        used_at: id,
                    },
                    GFP_KERNEL,
                )?;
                drop(state);
                let (node_id, handle) = (file.node_id, file.handle);
                let mapped = self.session.map_window(
                    node_id,
                    handle,
                    range.start,
                    range.len,
                    window_slot,
                    access,
                );
                state = self.state.lock();
                self.changed.notify_all();
                let Some(index) = state.position(id) else {
                    if let Ok(mapped) = mapped {
                        mapped.abandon();
                    }
                    return Err(EIO);
                };
                return match mapped {
                    Ok(mapped) => {
                        if access == WindowAccess::Read {
                            state.read_only_maps = ReadOnlyMaps::Work;
                        }
                        let slot = &mut state.slots[index];
                        slot.mapped = Some(mapped);
                        slot.phase = Phase::Ready;
                        self.pin_at(&mut state, index, file, file_end).ok_or(EIO)
                    }
                    Err(MapFailed::Refused(error))
                        if error == EIO
                            && access == WindowAccess::Read
                            && state.read_only_maps == ReadOnlyMaps::Untried =>
                    {
                        state.read_only_maps = ReadOnlyMaps::Fail;
                        drop(state.slots.remove(index));
                        Err(crate::errno::eopnotsupp())
                    }
                    Err(failed) => {
                        drop(state.slots.remove(index));
                        Err(failed.into())
                    }
                };
            }
            match state.victim() {
                Some(index) => state = self.take_back(state, index, Zap::FilePages),
                None => {
                    drop(state);
                    if !self.window.reclaim_idle() {
                        self.window.wait_for_change(seen)?;
                    }
                    state = self.state.lock();
                }
            }
        }
    }

    /// Pins the ready slot at `index`, which now maps `file`, whose size is
    /// `file_end`, for the inode of the caller.
    fn pin_at<'a>(
        &'a self,
        state: &mut MutexGuard<'_, State>,
        index: usize,
        file: &DaxFile,
        file_end: u64,
    ) -> Option<Pinned<'a>> {
        let tick = state.next_tick();
        let slot = &mut state.slots[index];
        let mapped = slot.mapped.as_ref()?;
        let pinned = Pinned {
            dax: self,
            id: slot.id,
            file_offset: slot.file_offset,
            file_end,
            span: mapped.span().clone(),
            mapped_len: mapped.len(),
        };
        slot.active_io += 1;
        slot.used_at = tick;
        slot.mapping = Some(file.mapping);
        Some(pinned)
    }

    fn unpin(&self, id: u64) {
        let mut state = self.state.lock();
        let Some(index) = state.position(id) else {
            return;
        };
        let slot = &mut state.slots[index];
        slot.active_io -= 1;
        if slot.active_io == 0 {
            drop(state);
            self.changed.notify_all();
            self.window.report_idle();
        }
    }

    /// Whether the server still maps the range of `slot` for the mount.
    fn lives(&self, slot: &Slot) -> bool {
        slot.mapped
            .as_ref()
            .is_some_and(|mapped| self.session.window_mapping_lives(mapped))
    }

    fn wait<'a>(&self, mut state: MutexGuard<'a, State>) -> Result<MutexGuard<'a, State>> {
        if self.changed.wait_interruptible(&mut state) {
            return Err(ERESTARTSYS);
        }
        Ok(state)
    }

    /// Takes back the idle slot at `index`: zaps the guest mappings of its
    /// range as `zap` says, then asks the server to unmap the range, unless
    /// the connection that mapped it ended, and removes it. Returns the lock,
    /// which it releases meanwhile.
    fn take_back<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        index: usize,
        zap: Zap,
    ) -> MutexGuard<'a, State> {
        let slot = &mut state.slots[index];
        slot.phase = Phase::Zapping;
        let (id, mapping, start) = (slot.id, slot.mapping, slot.file_offset);
        drop(state);
        if let Some(mapping) = mapping {
            self.zap(mapping, start, zap);
        }
        let mut state = self.state.lock();
        let mapped = state.position(id).and_then(|index| {
            let slot = &mut state.slots[index];
            slot.phase = Phase::Unmapping;
            slot.mapping = None;
            slot.mapped.take()
        });
        drop(state);
        self.changed.notify_all();
        if let Some(mapped) = mapped {
            if self.session.window_mapping_lives(&mapped) {
                self.session.unmap_window(mapped);
            } else {
                mapped.abandon();
            }
        }
        let mut state = self.state.lock();
        if let Some(index) = state.position(id) {
            drop(state.slots.remove(index));
        }
        self.changed.notify_all();
        state
    }

    /// Zaps every guest mapping of the slot of the file of `mapping` at
    /// `start`.
    fn zap(&self, mapping: InodeMapping, start: u64, zap: Zap) {
        let (Ok(start), Ok(len)) = (
            bindings::loff_t::try_from(start),
            bindings::loff_t::try_from(self.slot_len()),
        ) else {
            return;
        };
        // SAFETY: the slot is zapping, so the eviction of the inode waits
        // until the zap ended, and the mapping lives meanwhile.
        unsafe { generated::unmap_mapping_range(mapping.0.as_ptr(), start, len, zap.even_cows()) };
    }

    /// Takes back every slot of the file `node_id` that maps a byte at or
    /// after `from`, waiting until nothing pins it, with its guest mappings
    /// zapped as `zap` says. A signal ends the waits.
    pub(crate) fn invalidate(&self, node_id: u64, from: u64, zap: Zap) -> Result {
        let _scope = NoFsScope::enter();
        let len = self.slot_len() as u64;
        let mut state = self.state.lock();
        loop {
            let covered = state
                .slots
                .iter()
                .position(|slot| slot.node_id == node_id && slot.file_offset + len > from);
            let Some(index) = covered else {
                return Ok(());
            };
            if state.slots[index].idle() {
                state = self.take_back(state, index, zap);
            } else {
                state = self.wait(state)?;
            }
        }
    }

    /// Takes back every idle slot whose connection ended, without asking the
    /// server, which took the range back with the channel of the connection.
    /// Never waits for a slot in use, which the next pin of it takes back.
    pub(crate) fn drop_stale(&self) {
        let _scope = NoFsScope::enter();
        let mut state = self.state.lock();
        loop {
            let stale = state
                .slots
                .iter()
                .position(|slot| slot.idle() && !self.lives(slot));
            let Some(index) = stale else {
                return;
            };
            state = self.take_back(state, index, Zap::FilePages);
        }
    }

    /// Forgets the mapping of an inode being evicted, once no zap uses it.
    /// The slots of the inode stay mapped for the next inode of the file, and
    /// are taken back first. Neither allocates nor asks the server.
    pub(crate) fn forget_mapping(&self, mapping: InodeMapping) {
        let mut state = self.state.lock();
        while state.zapping(mapping) {
            self.changed.wait(&mut state);
        }
        for slot in &mut state.slots {
            if slot.mapping == Some(mapping) {
                slot.mapping = None;
            }
        }
    }

    /// Gives up every slot for the end of the mount, which no file uses any
    /// more: each is free once the channel of the connection that mapped it
    /// ended, which the close of the session ends.
    pub(crate) fn unmount(&self) {
        let slots = core::mem::take(&mut self.state.lock().slots);
        for slot in slots {
            if let Some(mapped) = slot.mapped {
                mapped.abandon();
            }
        }
    }
}

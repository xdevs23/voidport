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
//!
//! A pin waits, as a fill of the page cache does, while a recall of its file
//! is in progress and while the window of the grants of the mount lapses: a
//! slot is either mapped before the recall takes the slots of the file back,
//! or it is mapped once the reply to the recall was answered. A lapse of that
//! window, and the removal of the device, take every slot back and wait
//! until none is in use.

mod io;

pub(crate) use io::{attach_shared_mapping, read_iter, shared_offer};

use core::ops::Range;
use core::ptr::NonNull;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex, MutexGuard};
use voidport_proto::ops::dax::WindowAccess;

use crate::grants::FillGate;
use crate::node::{id_of, inode_mount, shared_map_mode, SharedMapMode};
use crate::session::window::{MapFailed, Mapped, WindowWatch, WindowWatcher};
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
        Some(dax) => dax.invalidate(node_id, size, Zap::TruncatedFrom(size)),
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

/// Whether the bytes of the file of `inode` on the host may change behind its
/// page cache: a shared mapping of the DAX window of its mount maps the file,
/// or a slot maps it for writing.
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
        mode == Some(SharedMapMode::Dax) || dax.has_writable_slot(node_id)
    })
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
}

/// The file of a range that a slot maps.
#[derive(Clone, Copy)]
pub(crate) struct DaxFile {
    pub(crate) node_id: u64,
    /// The handle the server maps the range through.
    pub(crate) handle: u64,
    pub(crate) mapping: InodeMapping,
    /// Whether the handle maps for reading only while a shared mapping of
    /// the file maps its slots: the server then holds the file open for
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

    fn being_mapped_or_unmapped(&self) -> bool {
        matches!(self.phase, Phase::Mapping | Phase::Unmapping)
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
    slots: KVec<Slot>,
    /// Counts the ids handed out and the uses of the slots.
    tick: u64,
    read_only_maps: ReadOnlyMaps,
    /// Counts the sessions that ended, so a map answered by a session that
    /// ended meanwhile teaches nothing of the device of the next one.
    sessions_ended: u64,
    /// Set once the device is being removed: no slot is pinned or mapped any
    /// more, and a slot is taken back without asking the server.
    revoked: bool,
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
    /// The gate of the fills of the page cache of the mount, which the pins
    /// pass too.
    gate: Arc<FillGate>,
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
/// can have taken back while it lasts, and whose slots of a carrier that
/// ended are taken back at once.
pub(crate) struct DaxWindow {
    mount: Arc<DaxMount>,
    _lends_idle_slots: HolderRegistration,
    _drops_slots_of_ended_carriers: WindowWatch,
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
                    slots: KVec::new(),
                    tick: 0,
                    read_only_maps: ReadOnlyMaps::Untried,
                    sessions_ended: 0,
                    revoked: false,
                }, "voidport::dax"),
                changed <- new_condvar!("voidport::dax_changed"),
            }),
            GFP_KERNEL,
        )?;
        let watcher: Arc<dyn WindowWatcher> = mount.clone();
        let watch = mount.session.start_window(watcher)?;
        let holder: Arc<dyn SlotHolder> = mount.clone();
        Ok(Self {
            _lends_idle_slots: window.register(holder)?,
            _drops_slots_of_ended_carriers: watch,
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

    /// Takes every slot back without asking the server, as each one becomes
    /// idle. A map that waits for the session to reconnect is woken to see
    /// its slot revoked.
    fn revoke(&self) {
        let _scope = NoFsScope::enter();
        self.session.wake_waiters();
        let mut state = self.state.lock();
        state.revoked = true;
        self.changed.notify_all();
        self.take_back_every(state, |_| true);
    }
}

impl WindowWatcher for DaxMount {
    fn carrier_ended(&self) {
        self.drop_stale();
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

    /// Whether a slot maps a range of the file `node_id` for writing.
    pub(crate) fn has_writable_slot(&self, node_id: u64) -> bool {
        self.state
            .lock()
            .slots
            .iter()
            .any(|slot| slot.node_id == node_id && slot.access == WindowAccess::ReadWrite)
    }

    /// Pins the slot that maps the byte at `offset` of `file`, whose size is
    /// `file_end`, mapped for `access`, only when the mount has it ready and
    /// the fills of the file go ahead. Never waits.
    pub(crate) fn pin_ready(
        &self,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Option<Pinned<'_>> {
        let range = self.range_of(offset, file_end)?;
        let mut state = self.state.lock();
        if state.revoked {
            return None;
        }
        let index = state.find(file.node_id, range.start)?;
        let slot = &state.slots[index];
        if slot.phase != Phase::Ready
            || !slot.grants(access)
            || !slot.has(offset)
            || !self.lives(slot)
            || !self.gate.may_fill(file.node_id)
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
    /// until a slot of the window is free or idle. While the fills of the
    /// file wait, the pin waits with them. A map that the server refuses
    /// with `EAGAIN`, since it recalls the file, waits until the recall it
    /// sent first arrived, and the fills of the file go on. A map whose slot
    /// a lapse took back meanwhile is unmapped, and the pin starts again. A
    /// signal ends the waits. `EINVAL` for a byte past the last whole page of the file,
    /// `EOPNOTSUPP` for `access` for reading only once the server answered a
    /// map for reading only with it, and `ENODEV` once the device is being
    /// removed or the server maps nothing for the session.
    pub(crate) fn pin(
        &self,
        file: &DaxFile,
        offset: u64,
        file_end: u64,
        access: WindowAccess,
    ) -> Result<Pinned<'_>> {
        let _scope = NoFsScope::enter();
        let range = self.range_of(offset, file_end).ok_or(EINVAL)?;
        let probes_read_only_maps = access == WindowAccess::Read && !file.window_shared;
        let mut state = self.state.lock();
        loop {
            if state.revoked {
                return Err(ENODEV);
            }
            if let Some(index) = state.find(file.node_id, range.start) {
                let slot = &state.slots[index];
                if slot.phase != Phase::Ready {
                    state = self.wait(state)?;
                    continue;
                }
                let lives = self.lives(slot);
                if lives && slot.grants(access) && slot.has(offset) {
                    if self.gate.may_fill(file.node_id) {
                        return self.pin_at(&mut state, index, file, file_end).ok_or(EIO);
                    }
                    state = self.wait_to_fill(state, file.node_id)?;
                    continue;
                }
                if slot.active_io != 0 {
                    state = self.wait(state)?;
                    continue;
                }
                state = self.take_back(state, index, Zap::FilePages);
                continue;
            }
            if probes_read_only_maps && state.read_only_maps == ReadOnlyMaps::Unsupported {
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
                let sessions_ended = state.sessions_ended;
                drop(state);
                // The slot is in the mount before the gate is read, so a
                // recall that arrives after the read finds the slot and
                // waits until the server mapped it, and one that arrived
                // before stops the map.
                let epoch = self.gate.epoch();
                if !self.gate.may_fill(file.node_id) {
                    state = self.state.lock();
                    if let Some(index) = state.position(id) {
                        drop(state.slots.remove(index));
                    }
                    drop(window_slot);
                    self.changed.notify_all();
                    state = self.wait_to_fill(state, file.node_id)?;
                    continue;
                }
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
                    // A lapse or the removal of the device took the slot
                    // back while the server mapped it.
                    let revoked = state.revoked;
                    drop(state);
                    if let Ok(mapped) = mapped {
                        if !revoked && self.session.window_mapping_lives(&mapped) {
                            self.session.unmap_window(mapped);
                        } else {
                            mapped.abandon();
                        }
                    }
                    state = self.state.lock();
                    continue;
                };
                if state.revoked {
                    drop(state.slots.remove(index));
                    if let Ok(mapped) = mapped {
                        mapped.abandon();
                    }
                    return Err(ENODEV);
                }
                let same_session = state.sessions_ended == sessions_ended;
                let error = match mapped {
                    Ok(mapped) => {
                        if probes_read_only_maps
                            && same_session
                            && state.read_only_maps == ReadOnlyMaps::Untried
                        {
                            state.read_only_maps = ReadOnlyMaps::Work;
                        }
                        if !self.session.window_mapping_lives(&mapped) {
                            // The carrier ended after the reply, and the
                            // server took the range back with its channel.
                            drop(state.slots.remove(index));
                            drop(state);
                            mapped.abandon();
                            state = self.state.lock();
                            continue;
                        }
                        let slot = &mut state.slots[index];
                        slot.mapped = Some(mapped);
                        slot.phase = Phase::Ready;
                        return self.pin_at(&mut state, index, file, file_end).ok_or(EIO);
                    }
                    Err(MapFailed::Refused(error)) if error == EAGAIN => {
                        drop(state.slots.remove(index));
                        drop(state);
                        self.changed.notify_all();
                        if self.gate.may_fill(file.node_id) {
                            self.gate.wait_for_recall(file.node_id, epoch)?;
                        } else {
                            self.gate.wait_to_fill(&self.session, file.node_id)?;
                        }
                        state = self.state.lock();
                        continue;
                    }
                    Err(MapFailed::Refused(error))
                        if access == WindowAccess::Read && error == crate::errno::eopnotsupp() =>
                    {
                        if same_session {
                            state.read_only_maps = ReadOnlyMaps::Unsupported;
                        }
                        error
                    }
                    Err(failed) => failed.into(),
                };
                drop(state.slots.remove(index));
                return Err(error);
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

    /// Ends a pin of the slot `id`. The last pin of a slot that the server
    /// no longer maps for the mount, since its connection ended or the
    /// device is being removed, takes it back at once.
    fn unpin(&self, id: u64) {
        let mut state = self.state.lock();
        let Some(index) = state.position(id) else {
            return;
        };
        let slot = &mut state.slots[index];
        slot.active_io -= 1;
        if slot.active_io != 0 {
            return;
        }
        let slot = &state.slots[index];
        if slot.phase == Phase::Ready && (state.revoked || !self.lives(slot)) {
            let _scope = NoFsScope::enter();
            state = self.take_back(state, index, Zap::FilePages);
        }
        drop(state);
        self.changed.notify_all();
        self.window.report_idle();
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

    /// Waits, with the lock released, until the fills of the file `node_id`
    /// go ahead, and returns the lock.
    fn wait_to_fill<'a>(
        &'a self,
        state: MutexGuard<'a, State>,
        node_id: u64,
    ) -> Result<MutexGuard<'a, State>> {
        drop(state);
        self.gate.wait_to_fill(&self.session, node_id)?;
        Ok(self.state.lock())
    }

    /// Takes back the idle slot at `index`: zaps the guest mappings of its
    /// range as `zap` says, then asks the server to unmap the range, unless
    /// the connection that mapped it ended or the device is being removed,
    /// and removes it. Returns the lock, which it releases meanwhile.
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
        let revoked = state.revoked;
        let mapped = state.position(id).and_then(|index| {
            let slot = &mut state.slots[index];
            slot.phase = Phase::Unmapping;
            slot.mapping = None;
            slot.mapped.take()
        });
        drop(state);
        self.changed.notify_all();
        if let Some(mapped) = mapped {
            if !revoked && self.session.window_mapping_lives(&mapped) {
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
    /// `start`, as `zap` says.
    fn zap(&self, mapping: InodeMapping, start: u64, zap: Zap) {
        let end = start.saturating_add(self.slot_len() as u64);
        let copies_from = match zap {
            Zap::FilePages => end,
            Zap::TruncatedFrom(size) => size
                .checked_next_multiple_of(PAGE_SIZE as u64)
                .unwrap_or(u64::MAX)
                .clamp(start, end),
        };
        // SAFETY: the slot is zapping, so the eviction of the inode waits
        // until the zap ended, and the inode lives meanwhile.
        unsafe {
            mapping.unmap(start..copies_from, PrivateCopies::Keep);
            mapping.unmap(copies_from..end, PrivateCopies::Remove);
        }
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

    /// Takes back every slot, with its guest mappings zapped, for a lapse of
    /// the window of the grants of the mount, after which the server may let
    /// a writer change any file of the mount.
    pub(crate) fn invalidate_all(&self) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), |_| true);
    }

    /// Takes back every slot of the file `node_id`, with its guest mappings
    /// zapped, for a recall of the file, whose reply lets a writer of the
    /// file go ahead. It returns only once no slot of the file is left, so
    /// the reply never leaves a guest mapping of the file behind.
    pub(crate) fn invalidate_for_recall(&self, node_id: u64) {
        let _scope = NoFsScope::enter();
        self.take_back_every(self.state.lock(), |slot| slot.node_id == node_id);
    }

    /// Takes every slot that `covers` back as each one becomes idle. A slot
    /// the server is mapping is removed at once: nothing uses it yet, and the
    /// server may hold the map back for as long as the lease of the file
    /// waits, so the pin that maps it takes the range back once the server
    /// answers. A slot being unmapped is removed at once too: its guest
    /// mappings are already zapped and nothing reaches its range, while its
    /// unmap may queue behind a map the server holds back, so the take-back
    /// under way only finds the slot gone once the unmap returns. The pins
    /// and zaps under way end without a signal, so the wait for them is not
    /// interruptible.
    fn take_back_every<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        covers: impl Fn(&Slot) -> bool,
    ) {
        let removed_at_once = |slot: &Slot| covers(slot) && slot.being_mapped_or_unmapped();
        let taken_back_now = |slot: &Slot| covers(slot) && slot.idle();
        loop {
            let before = state.slots.len();
            state.slots.retain(|slot| !removed_at_once(slot));
            if state.slots.len() != before {
                self.changed.notify_all();
            }
            if !state.slots.iter().any(&covers) {
                return;
            }
            match state.slots.iter().position(taken_back_now) {
                Some(index) => state = self.take_back(state, index, Zap::FilePages),
                None => self.changed.wait(&mut state),
            }
        }
    }

    /// Forgets whether the device maps a range for reading only, for a
    /// session that ended, and takes back the idle slots it mapped, as
    /// [`Self::drop_stale`] does.
    pub(crate) fn session_ended(&self) {
        let mut state = self.state.lock();
        state.read_only_maps = ReadOnlyMaps::Untried;
        state.sessions_ended += 1;
        drop(state);
        self.drop_stale();
    }

    /// Takes back every idle slot whose connection ended, without asking the
    /// server, which took the range back with the channel of the connection.
    /// Never waits for a slot in use, which its last unpin takes back.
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

// SPDX-License-Identifier: GPL-2.0
//! The shared memory window of a virtio filesystem device: the region of the
//! device into which the server maps ranges of open files, mapped into kernel
//! memory, and the extents of it that the mounts on the device take.
//!
//! A buddy allocator hands out the extents, each a whole number of pages up to
//! the largest block of the window, and records the free blocks in red-black
//! trees, so no reservation and no free walks the window. An extent carries the
//! room that its free and its parking take, so neither allocates.
//!
//! The server lends an extent of the window to the channel that mapped it until
//! that channel unmaps it or ends. An extent whose channel ended without
//! unmapping it is parked until the device returns the close chain of the
//! channel: the server takes the ranges of a channel back before it ends the
//! channel, so a parked extent is free once the close chain returns.

mod free_blocks;

use core::ptr::NonNull;

use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode, RBTreeNodeReservation};
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_bindings as generated;
use voidport_proto::chain::ChannelNumber;
use voidport_session::dax_admission::TileGeometry;
use voidport_session::window_extents::{
    AllocatedExtent, AllocationRefused, BuddyAllocator, WindowLayout,
};

use super::chain::Mailbox;
use free_blocks::{BlockRoom, KernelFreeBlocks};

/// The bytes one entry of the page middle directory maps: the largest unit
/// of a page table, which bounds the tile of a range mapped into the window.
const PMD_SIZE: u64 = 1 << generated::PMD_SHIFT;

/// The window mapped into kernel memory, until it is dropped.
struct Mapping(NonNull<c_void>);

// SAFETY: the mapping is memory of the device, which any task may access, and
// the pointer to it is never changed.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: `memremap` returned the pointer. The mapping drops with the
        // window, or once every holder gave its extents back for the removal
        // of the device, so nothing uses it any more.
        unsafe { generated::memunmap(self.0.as_ptr()) };
    }
}

/// An extent parked for a channel, by the number of the channel and the
/// offset of the extent in the window.
type ParkedKey = (u64, u64);

/// An extent parked for a channel, with the room its free takes.
struct ParkedExtent {
    extent: AllocatedExtent,
    free_room: KVec<BlockRoom>,
}

/// What a [`WindowExtent`] holds of the window: the extent the allocator
/// handed out, and the room that its free and its parking take.
struct HeldExtent {
    extent: AllocatedExtent,
    free_room: KVec<BlockRoom>,
    park_room: RBTreeNodeReservation<ParkedKey, ParkedExtent>,
}

struct Extents {
    free: BuddyAllocator<KernelFreeBlocks>,
    parked: RBTree<ParkedKey, ParkedExtent>,
    /// Counts each extent that became free, and each extent that a holder
    /// reported idle.
    changes: u64,
    /// Set once the device is being removed: no extent is reserved any more.
    revoked: bool,
}

impl Extents {
    fn changed(&mut self) {
        self.changes = self.changes.wrapping_add(1);
    }

    /// Frees `extent`, with `free_room` stocked for the blocks it records.
    /// The room stocked is enough for every block, so the free records each.
    fn free(&mut self, extent: AllocatedExtent, free_room: KVec<BlockRoom>) {
        let left_by_the_last_free = self.free.free_blocks_mut().stock(free_room);
        drop(left_by_the_last_free);
        if let Err(refused) = self.free.free(extent) {
            pr_err!("DAX window: {}\n", core::format_args!("{refused}"));
        }
        self.changed();
    }

    /// The key of an extent parked for the channel `number`, the one at the
    /// lowest offset, or `None` when none is.
    fn first_parked_for(&mut self, number: ChannelNumber) -> Option<ParkedKey> {
        let cursor = self.parked.cursor_lower_bound(&(number.0, 0))?;
        let (&key, _) = cursor.current();
        (key.0 == number.0).then_some(key)
    }
}

/// A holder of extents of a window, such as a mount, which gives an extent it
/// does not use back when another holder finds no room.
pub trait ExtentHolder: Send + Sync {
    /// Takes back one extent that the holder holds and uses for nothing, and
    /// returns whether it did.
    fn give_back_idle(&self) -> bool;

    /// Takes back every extent the holder holds, for the removal of the
    /// device. Returns once every extent the holder mapped or pinned is
    /// zapped from every page table and given up, so no page table and no
    /// access of the holder reaches the window after it.
    ///
    /// An extent whose map request is still with the device is dropped
    /// without waiting for the reply: the device returns that chain only at
    /// its reset, which follows the revocation, and the server may hold the
    /// map back meanwhile. Once the reset returns the chain, the map finds
    /// the holder revoked and its extent gone, and only gives up the extent,
    /// without touching the window.
    ///
    /// An extent being unmapped, whose guest mappings are already zapped, is
    /// dropped without waiting too: its unmap request may queue behind such a
    /// map until the reset. Once it returns, the take-back finds the extent
    /// gone, without touching the window.
    fn revoke(&self);
}

struct Holders {
    /// The id of the last registration.
    last_id: u64,
    /// Each holder by the id of its registration.
    registered: RBTree<u64, Arc<dyn ExtentHolder>>,
    /// The id from which the next reclaim asks, the one after the holder
    /// that gave an extent back last, so each holder gives in turn.
    next_asked: u64,
    /// Set once the device is being removed: no holder registers any more.
    revoked: bool,
}

impl Holders {
    /// The holder with the lowest id from `id` on, or the first one when no
    /// id is that high.
    fn at_or_after(&mut self, id: u64) -> Option<(u64, Arc<dyn ExtentHolder>)> {
        if let Some(cursor) = self.registered.cursor_lower_bound(&id) {
            let (&found, holder) = cursor.current();
            return Some((found, holder.clone()));
        }
        let cursor = self.registered.cursor_front()?;
        let (&first, holder) = cursor.current();
        Some((first, holder.clone()))
    }
}

/// The shared memory window of a device, mapped write-back into kernel
/// memory, and the extents of it, which every mount on the device shares.
#[pin_data]
pub struct ShmWindow {
    /// The mapping, until the removal of the device unmaps it.
    #[pin]
    mapping: Mutex<Option<Mapping>>,
    /// The address of the mapping, which an extent in use reads without the
    /// lock, or zero once the mapping is gone.
    mapping_base: Atomic<usize>,
    phys_addr: u64,
    geometry: TileGeometry,
    #[pin]
    extents: Mutex<Extents>,
    /// Notified when an extent becomes free or a holder reports one idle.
    #[pin]
    changed: CondVar,
    #[pin]
    holders: Mutex<Holders>,
}

impl ShmWindow {
    /// Maps `region`, the shared memory region of a device. `EINVAL` for an
    /// empty region, one not on page boundaries or one that does not fit the
    /// address space, and `ENOMEM` when the kernel cannot map it or record
    /// its free blocks.
    pub(super) fn map(region: &generated::virtio_shm_region) -> Result<Arc<Self>> {
        let len = usize::try_from(region.len).map_err(|_| EINVAL)?;
        let page_size = PAGE_SIZE as u64;
        if !region.addr.is_multiple_of(page_size) || region.addr.checked_add(region.len).is_none() {
            return Err(EINVAL);
        }
        let layout = WindowLayout::new(page_size, region.len).map_err(|_| EINVAL)?;
        let geometry = TileGeometry::new(page_size, PMD_SIZE, region.len).map_err(|_| EINVAL)?;
        let free = BuddyAllocator::new(layout, KernelFreeBlocks::new(layout)?)?;
        // SAFETY: the region is memory of the device that no one else maps
        // into kernel memory, and the mapping is undone when it drops.
        let mapped =
            unsafe { generated::memremap(region.addr, len, generated::MEMREMAP_WB as c_ulong) };
        let kernel_mapping = Mapping(NonNull::new(mapped).ok_or(ENOMEM)?);
        let base = kernel_mapping.0.as_ptr().expose_provenance();
        Arc::pin_init(
            pin_init!(Self {
                mapping <- new_mutex!(Some(kernel_mapping), "voidport::shm_mapping"),
                mapping_base: Atomic::new(base),
                phys_addr: region.addr,
                geometry,
                extents <- new_mutex!(Extents {
                    free,
                    parked: RBTree::new(),
                    changes: 0,
                    revoked: false,
                }, "voidport::shm_extents"),
                changed <- new_condvar!("voidport::shm_extents_changed"),
                holders <- new_mutex!(Holders {
                    last_id: 0,
                    registered: RBTree::new(),
                    next_asked: 0,
                    revoked: false,
                }, "voidport::shm_holders"),
            }),
            GFP_KERNEL,
        )
    }

    /// The tiles the ranges mapped into the window take: the page size, the
    /// largest unit and the length of the window.
    pub fn geometry(&self) -> TileGeometry {
        self.geometry
    }

    /// The length of the largest free block of the window, or `None` while
    /// the window is full.
    pub fn largest_free_block(&self) -> Option<u64> {
        self.extents.lock().free.largest_free_block()
    }

    /// Whether no byte of the window is free.
    pub fn is_full(&self) -> bool {
        self.extents.lock().free.is_full()
    }

    /// An extent of `len` bytes from the lowest free block of the shortest
    /// length that holds them, reserved until the returned extent is dropped
    /// or parked. `None` while no free block holds them. `EINVAL` for a
    /// length that is not a whole, nonzero number of pages, `ENOMEM` when the
    /// room of the extent cannot be allocated, and `ENODEV` once the device
    /// is being removed.
    pub fn reserve(self: &Arc<Self>, len: u64) -> Result<Option<WindowExtent>> {
        let free_room = KernelFreeBlocks::room_for(AllocatedExtent::blocks_when_freed(len))?;
        let park_room = RBTreeNodeReservation::new(GFP_KERNEL)?;
        let mut extents = self.extents.lock();
        if extents.revoked {
            return Err(ENODEV);
        }
        let extent = match extents.free.allocate(len) {
            Ok(extent) => extent,
            Err(AllocationRefused::NoBlockFits { .. }) => return Ok(None),
            Err(AllocationRefused::LengthNotWholePages { .. }) => return Err(EINVAL),
            Err(AllocationRefused::StorageRefused(error)) => return Err(error),
        };
        drop(extents);
        Ok(Some(WindowExtent {
            span: ExtentSpan {
                window: self.clone(),
                offset: extent.offset(),
                len: extent.length(),
            },
            held: Some(HeldExtent {
                extent,
                free_room,
                park_room,
            }),
        }))
    }

    /// Whether the device is being removed, after which no extent is used.
    fn is_revoked(&self) -> bool {
        self.extents.lock().revoked
    }

    /// The count of changes so far, for [`ShmWindow::wait_for_change`].
    pub fn changes(&self) -> u64 {
        self.extents.lock().changes
    }

    /// Waits until an extent became free, or a holder reported an extent
    /// idle, after [`ShmWindow::changes`] returned `seen`. A signal ends the
    /// wait with `ERESTARTSYS`, and the removal of the device with `ENODEV`.
    pub fn wait_for_change(&self, seen: u64) -> Result {
        let mut extents = self.extents.lock();
        loop {
            if extents.revoked {
                return Err(ENODEV);
            }
            if extents.changes != seen {
                return Ok(());
            }
            if self.changed.wait_interruptible(&mut extents) {
                return Err(ERESTARTSYS);
            }
        }
    }

    /// Reports that a holder no longer uses an extent it holds, so a holder
    /// that waits for room asks the holders again for an idle one.
    pub fn report_idle(&self) {
        self.extents.lock().changed();
        self.changed.notify_all();
    }

    /// Registers `holder`, which [`ShmWindow::reclaim_idle`] asks for its
    /// idle extents until the returned registration is dropped. `ENODEV`
    /// once the device is being removed.
    pub fn register(self: &Arc<Self>, holder: Arc<dyn ExtentHolder>) -> Result<HolderRegistration> {
        let mut holders = self.holders.lock();
        if holders.revoked {
            return Err(ENODEV);
        }
        let id = holders.last_id + 1;
        let node = RBTreeNode::new(id, holder, GFP_KERNEL)?;
        let registered_before = holders.registered.insert(node);
        holders.last_id = id;
        drop(holders);
        drop(registered_before);
        Ok(HolderRegistration {
            window: self.clone(),
            id,
        })
    }

    /// Asks the registered holders, each in turn from the one after the
    /// holder that gave an extent back last, to give an idle extent back,
    /// until one did. Returns whether one did. No lock of the window is held
    /// while a holder gives an extent back.
    pub fn reclaim_idle(&self) -> bool {
        let (mut asked_from, registered) = {
            let holders = self.holders.lock();
            (holders.next_asked, holders.registered.iter().count())
        };
        for _ in 0..registered {
            let Some((id, holder)) = self.holders.lock().at_or_after(asked_from) else {
                return false;
            };
            if holder.give_back_idle() {
                self.holders.lock().next_asked = id.wrapping_add(1);
                return true;
            }
            asked_from = id.wrapping_add(1);
        }
        false
    }

    /// Ends the use of the window for the removal of the device: no extent
    /// is reserved and no holder registers any more, every registered holder
    /// takes its extents back, and then the window is unmapped from kernel
    /// memory, before this returns.
    pub(super) fn revoke(&self) {
        let mut extents = self.extents.lock();
        extents.revoked = true;
        extents.changed();
        drop(extents);
        self.changed.notify_all();
        let mut holders = self.holders.lock();
        holders.revoked = true;
        let registered = core::mem::take(&mut holders.registered);
        drop(holders);
        for holder in registered.values() {
            holder.revoke();
        }
        drop(registered);
        self.mapping_base.store(0, Relaxed);
        let mapping = self.mapping.lock().take();
        drop(mapping);
    }

    /// Frees every extent parked for the channel `number`, whose close chain
    /// the device returned.
    pub(super) fn release_parked(&self, number: ChannelNumber) {
        let mut extents = self.extents.lock();
        let mut released = false;
        while let Some(key) = extents.first_parked_for(number) {
            if let Some(parked) = extents.parked.remove(&key) {
                extents.free(parked.extent, parked.free_room);
            }
            released = true;
        }
        drop(extents);
        if released {
            self.changed.notify_all();
        }
    }

    /// Frees the extent `held`, which no channel has a range in.
    fn release(&self, held: HeldExtent) {
        let HeldExtent {
            extent,
            free_room,
            park_room,
        } = held;
        let mut extents = self.extents.lock();
        extents.free(extent, free_room);
        drop(extents);
        drop(park_room);
        self.changed.notify_all();
    }

    /// Parks the extent `held` for the channel `number`, which may have a
    /// range in it until the device returns its close chain.
    fn park(&self, number: ChannelNumber, held: HeldExtent) {
        let HeldExtent {
            extent,
            free_room,
            park_room,
        } = held;
        let key = (number.0, extent.offset());
        let node = park_room.into_node(key, ParkedExtent { extent, free_room });
        let mut extents = self.extents.lock();
        let parked_before = extents.parked.insert(node);
        if let Some(parked_before) = parked_before {
            let (_, parked) = parked_before.to_key_value();
            extents.free(parked.extent, parked.free_room);
        }
    }
}

/// The registration of an [`ExtentHolder`] with a window, until it is
/// dropped.
pub struct HolderRegistration {
    window: Arc<ShmWindow>,
    id: u64,
}

impl Drop for HolderRegistration {
    fn drop(&mut self) {
        let removed = self.window.holders.lock().registered.remove(&self.id);
        drop(removed);
    }
}

/// The bytes of an extent of a window, which a caller reads or writes only
/// while the server maps a range into the extent.
#[derive(Clone)]
pub struct ExtentSpan {
    window: Arc<ShmWindow>,
    offset: u64,
    len: u64,
}

impl ExtentSpan {
    /// The offset of the extent in the window.
    pub fn window_offset(&self) -> u64 {
        self.offset
    }

    /// How many bytes the extent has, a whole, nonzero number of pages.
    pub fn length(&self) -> u64 {
        self.len
    }

    /// Whether the device of the extent is being removed, which no reconnect
    /// of the session undoes.
    pub fn is_revoked(&self) -> bool {
        self.window.is_revoked()
    }

    /// The page frame number of the page at `offset` in the extent, or `None`
    /// for an offset past its end.
    pub fn pfn_at(&self, offset: u64) -> Option<c_ulong> {
        let at = self.in_window(offset)?;
        let phys = self.window.phys_addr.checked_add(at)?;
        c_ulong::try_from(phys >> PAGE_SHIFT).ok()
    }

    /// The kernel address of the byte at `offset` in the extent, and how many
    /// bytes of the extent follow from there, or `None` for an offset past
    /// its end and once the removal of the device unmapped the window. The
    /// address stays valid while the holder of the extent keeps an access to
    /// it, which the removal waits for.
    pub fn bytes_at(&self, offset: u64) -> Option<(*mut u8, usize)> {
        let at = usize::try_from(self.in_window(offset)?).ok()?;
        let following = usize::try_from(self.len - offset).ok()?;
        let base = self.window.mapping_base.load(Relaxed);
        if base == 0 {
            return None;
        }
        let mapping = core::ptr::with_exposed_provenance_mut::<u8>(base);
        // SAFETY: `base` is the address of the mapping, exposed when it was
        // made, and `at` lies inside the mapping, which has every extent of
        // the window.
        let bytes = unsafe { mapping.add(at) };
        Some((bytes, following))
    }

    /// The offset in the window of the byte at `offset` in the extent.
    fn in_window(&self, offset: u64) -> Option<u64> {
        (offset < self.len).then(|| self.offset + offset)
    }
}

/// An extent of a window, reserved until it is dropped or parked.
pub struct WindowExtent {
    span: ExtentSpan,
    /// What the extent holds of the window, until it is freed or parked.
    held: Option<HeldExtent>,
}

impl WindowExtent {
    /// The bytes of the extent.
    pub fn span(&self) -> &ExtentSpan {
        &self.span
    }

    /// Whether the extent belongs to `window`.
    pub(super) fn of(&self, window: &Arc<ShmWindow>) -> bool {
        Arc::ptr_eq(&self.span.window, window)
    }

    /// Parks the extent for the channel `number`, unless the device returned
    /// the close chain of the channel already, which frees it.
    pub(super) fn park(mut self, number: ChannelNumber, closed: bool) {
        let Some(held) = self.held.take() else {
            return;
        };
        if closed {
            self.span.window.release(held);
        } else {
            self.span.window.park(number, held);
        }
    }
}

impl Drop for WindowExtent {
    fn drop(&mut self) {
        if let Some(held) = self.held.take() {
            self.span.window.release(held);
        }
    }
}

/// The window of the device of a channel, as the channel uses it.
pub struct ChannelWindow {
    mailbox: Arc<Mailbox>,
}

impl ChannelWindow {
    pub(super) fn new(mailbox: Arc<Mailbox>) -> Self {
        Self { mailbox }
    }

    /// Lends `extent` to the channel, for a request that maps a range into
    /// it. Gives `extent` back when it is an extent of the window of another
    /// device.
    pub fn lend(&self, extent: WindowExtent) -> core::result::Result<LentExtent, WindowExtent> {
        if self.mailbox.window_has(&extent) {
            Ok(LentExtent {
                extent,
                mailbox: self.mailbox.clone(),
            })
        } else {
            Err(extent)
        }
    }
}

/// An extent of a window lent to a channel of its device, into which the
/// server may map a range for the channel. Dropping it frees the extent,
/// which only a channel that has no range in the extent does.
pub struct LentExtent {
    extent: WindowExtent,
    mailbox: Arc<Mailbox>,
}

impl LentExtent {
    /// The bytes of the extent.
    pub fn span(&self) -> &ExtentSpan {
        self.extent.span()
    }

    /// Takes the extent back from a channel that sent nothing into it.
    pub fn recall(self) -> WindowExtent {
        self.extent
    }

    /// Parks the extent, into which the channel may have mapped a range it
    /// can no longer unmap, until the device returned the close chain of the
    /// channel, or frees it now when the device returned it already.
    pub fn park(self) {
        self.mailbox.park(self.extent);
    }
}

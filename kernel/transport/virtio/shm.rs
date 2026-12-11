// SPDX-License-Identifier: GPL-2.0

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

const PMD_SIZE: u64 = 1 << generated::PMD_SHIFT;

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

type ParkedKey = (u64, u64);

struct ParkedExtent {
    extent: AllocatedExtent,
    free_room: KVec<BlockRoom>,
}

struct HeldExtent {
    extent: AllocatedExtent,
    free_room: KVec<BlockRoom>,
    park_room: RBTreeNodeReservation<ParkedKey, ParkedExtent>,
}

struct Extents {
    free: BuddyAllocator<KernelFreeBlocks>,
    parked: RBTree<ParkedKey, ParkedExtent>,
    changes: u64,
    revoked: bool,
}

impl Extents {
    fn changed(&mut self) {
        self.changes = self.changes.wrapping_add(1);
    }

    fn free(&mut self, extent: AllocatedExtent, free_room: KVec<BlockRoom>) {
        let left_by_the_last_free = self.free.free_blocks_mut().stock(free_room);
        drop(left_by_the_last_free);
        if let Err(refused) = self.free.free(extent) {
            pr_err!("DAX window: {}\n", core::format_args!("{refused}"));
        }
        self.changed();
    }

    fn first_parked_for(&mut self, number: ChannelNumber) -> Option<ParkedKey> {
        let cursor = self.parked.cursor_lower_bound(&(number.0, 0))?;
        let (&key, _) = cursor.current();
        (key.0 == number.0).then_some(key)
    }
}

pub trait ExtentHolder: Send + Sync {
    fn give_back_idle(&self) -> bool;

    fn revoke(&self);
}

struct Holders {
    last_id: u64,
    registered: RBTree<u64, Arc<dyn ExtentHolder>>,
    next_asked: u64,
    revoked: bool,
}

impl Holders {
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

#[pin_data]
pub struct ShmWindow {
    #[pin]
    mapping: Mutex<Option<Mapping>>,
    mapping_base: Atomic<usize>,
    phys_addr: u64,
    geometry: TileGeometry,
    #[pin]
    extents: Mutex<Extents>,
    #[pin]
    changed: CondVar,
    #[pin]
    holders: Mutex<Holders>,
}

impl ShmWindow {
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

    pub fn geometry(&self) -> TileGeometry {
        self.geometry
    }

    pub fn largest_free_block(&self) -> Option<u64> {
        self.extents.lock().free.largest_free_block()
    }

    pub fn is_full(&self) -> bool {
        self.extents.lock().free.is_full()
    }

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

    fn is_revoked(&self) -> bool {
        self.extents.lock().revoked
    }

    pub fn changes(&self) -> u64 {
        self.extents.lock().changes
    }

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

    pub fn report_idle(&self) {
        self.extents.lock().changed();
        self.changed.notify_all();
    }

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

#[derive(Clone)]
pub struct ExtentSpan {
    window: Arc<ShmWindow>,
    offset: u64,
    len: u64,
}

impl ExtentSpan {
    pub fn window_offset(&self) -> u64 {
        self.offset
    }

    pub fn length(&self) -> u64 {
        self.len
    }

    pub fn is_revoked(&self) -> bool {
        self.window.is_revoked()
    }

    pub fn pfn_at(&self, offset: u64) -> Option<c_ulong> {
        let at = self.in_window(offset)?;
        let phys = self.window.phys_addr.checked_add(at)?;
        c_ulong::try_from(phys >> PAGE_SHIFT).ok()
    }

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

    fn in_window(&self, offset: u64) -> Option<u64> {
        (offset < self.len).then(|| self.offset + offset)
    }
}

pub struct WindowExtent {
    span: ExtentSpan,
    held: Option<HeldExtent>,
}

impl WindowExtent {
    pub fn span(&self) -> &ExtentSpan {
        &self.span
    }

    pub(super) fn of(&self, window: &Arc<ShmWindow>) -> bool {
        Arc::ptr_eq(&self.span.window, window)
    }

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

pub struct ChannelWindow {
    mailbox: Arc<Mailbox>,
}

impl ChannelWindow {
    pub(super) fn new(mailbox: Arc<Mailbox>) -> Self {
        Self { mailbox }
    }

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

pub struct LentExtent {
    extent: WindowExtent,
    mailbox: Arc<Mailbox>,
}

impl LentExtent {
    pub fn span(&self) -> &ExtentSpan {
        self.extent.span()
    }

    pub fn recall(self) -> WindowExtent {
        self.extent
    }

    pub fn park(self) {
        self.mailbox.park(self.extent);
    }
}

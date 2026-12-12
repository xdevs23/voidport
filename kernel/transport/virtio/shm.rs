// SPDX-License-Identifier: GPL-2.0

mod free_blocks;

use core::ptr::NonNull;

use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode, RBTreeNodeReservation};
use kernel::revocable::Revocable;
use kernel::sync::atomic::{Acquire, Atomic, Full, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_bindings as generated;
use voidport_proto::chain::ChannelNumber;
use voidport_session::window_extents::{
    AllocatedExtent, AllocationRefused, BuddyAllocator, WindowLayout,
};

use super::chain::Mailbox;
use free_blocks::{BlockRoom, KernelFreeBlocks};

struct Mapping(NonNull<c_void>);

// SAFETY: the mapping is memory of the device, which any task may access, and
// the pointer to it is never changed.
unsafe impl Send for Mapping {}
// SAFETY: as above.
unsafe impl Sync for Mapping {}

impl Mapping {
    fn as_ptr(&self) -> *mut u8 {
        self.0.as_ptr().cast()
    }
}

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
}

impl Extents {
    fn free(&mut self, extent: AllocatedExtent, free_room: KVec<BlockRoom>) {
        let left_by_the_last_free = self.free.free_blocks_mut().stock(free_room);
        drop(left_by_the_last_free);
        if let Err(refused) = self.free.free(extent) {
            pr_err!("DAX window: {}\n", core::format_args!("{refused}"));
        }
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

struct ChangeWaiter<'a>(&'a Atomic<usize>);

impl Drop for ChangeWaiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Release);
    }
}

#[pin_data]
pub struct ShmWindow {
    #[pin]
    mapping: Revocable<Arc<Mapping>>,
    phys_addr: u64,
    length: u64,
    changes: Atomic<u64>,
    waiters: Atomic<usize>,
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
        let free = BuddyAllocator::new(layout, KernelFreeBlocks::new(layout)?)?;
        // SAFETY: the region is memory of the device that no one else maps
        // into kernel memory, and the mapping is undone when it drops.
        let mapped =
            unsafe { generated::memremap(region.addr, len, generated::MEMREMAP_WB as c_ulong) };
        let kernel_mapping = Arc::new(Mapping(NonNull::new(mapped).ok_or(ENOMEM)?), GFP_KERNEL)?;
        Arc::pin_init(
            pin_init!(Self {
                mapping <- Revocable::new(kernel_mapping),
                phys_addr: region.addr,
                length: region.len,
                changes: Atomic::new(0),
                waiters: Atomic::new(0),
                extents <- new_mutex!(Extents {
                    free,
                    parked: RBTree::new(),
                }, "voidport::shm_extents"),
                changed <- new_condvar!("voidport::shm_extents_changed"),
                holders <- new_mutex!(Holders {
                    last_id: 0,
                    registered: RBTree::new(),
                    next_asked: 0,
                }, "voidport::shm_holders"),
            }),
            GFP_KERNEL,
        )
    }

    pub fn base_phys(&self) -> u64 {
        self.phys_addr
    }

    pub fn length(&self) -> u64 {
        self.length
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
        if self.is_revoked() {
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

    pub fn is_revoked(&self) -> bool {
        self.mapping.try_access().is_none()
    }

    pub fn changes(&self) -> u64 {
        self.changes.load(Acquire)
    }

    pub fn wait_for_change(&self, seen: u64) -> Result {
        let mut extents = self.extents.lock();
        self.waiters.fetch_add(1, Release);
        let waiter = ChangeWaiter(&self.waiters);
        smp_mb(Full);
        let result = loop {
            if self.is_revoked() {
                break Err(ENODEV);
            }
            if self.changes.load(Acquire) != seen {
                break Ok(());
            }
            if self.changed.wait_interruptible(&mut extents) {
                break Err(ERESTARTSYS);
            }
        };
        drop(waiter);
        result
    }

    pub fn report_idle(&self) {
        self.changes.fetch_add(1, Release);
        smp_mb(Full);
        if self.waiters.load(Acquire) != 0 {
            drop(self.extents.lock());
            self.changed.notify_all();
        }
    }

    pub fn register(self: &Arc<Self>, holder: Arc<dyn ExtentHolder>) -> Result<HolderRegistration> {
        let mut holders = self.holders.lock();
        if self.is_revoked() {
            return Err(ENODEV);
        }
        let id = holders.last_id.checked_add(1).ok_or(ENOMEM)?;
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
        let Some(kept) = self
            .mapping
            .try_access()
            .map(|mapping| Arc::clone(&mapping))
        else {
            return;
        };
        if !self.mapping.revoke() {
            return;
        }
        let extents = self.extents.lock();
        self.changes.fetch_add(1, Release);
        drop(extents);
        self.changed.notify_all();
        let registered = core::mem::take(&mut self.holders.lock().registered);
        for holder in registered.values() {
            holder.revoke();
        }
        drop(registered);
        drop(kept);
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
        if released {
            self.changes.fetch_add(1, Release);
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
        self.changes.fetch_add(1, Release);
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
        let mut freed = false;
        if let Some(parked_before) = parked_before {
            let (_, parked) = parked_before.to_key_value();
            extents.free(parked.extent, parked.free_room);
            self.changes.fetch_add(1, Release);
            freed = true;
        }
        drop(extents);
        if freed {
            self.changed.notify_all();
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
        let mapping = self.window.mapping.try_access()?;
        // SAFETY: `mapping` keeps the `memremap` allocation live for this
        // pointer arithmetic, and `at` lies inside `self.window.length`.
        // Dereferencing the returned pointer is valid only while a registered
        // `ExtentHolder` pin blocks `ShmWindow::revoke` from dropping `Mapping`.
        let bytes = unsafe { mapping.as_ptr().add(at) };
        Some((bytes, following))
    }

    fn in_window(&self, offset: u64) -> Option<u64> {
        (offset < self.len).then(|| self.offset.checked_add(offset))?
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

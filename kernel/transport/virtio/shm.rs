// SPDX-License-Identifier: GPL-2.0
//! The shared memory window of a virtio filesystem device: the region of the
//! device into which the server maps ranges of open files, mapped into kernel
//! memory, and the slots of it that the mounts on the device take.
//!
//! The server lends a range of the window to the channel that mapped it until
//! that channel unmaps it or ends. A slot whose channel ended without
//! unmapping it is parked until the device returns the close chain of the
//! channel: the server takes the ranges of a channel back before it ends the
//! channel, so a parked slot is free once the close chain returns.

use core::ptr::NonNull;

use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_bindings as generated;
use voidport_proto::chain::ChannelNumber;

use super::chain::Mailbox;

/// The bytes one entry of the page middle directory maps, which is the size of
/// a slot on a window of at least that size.
const PMD_SIZE: usize = 1usize << generated::PMD_SHIFT;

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
        // window, or once every holder gave its slots back for the removal of
        // the device, so nothing uses it any more.
        unsafe { generated::memunmap(self.0.as_ptr()) };
    }
}

/// What a slot of the window is used for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SlotUse {
    Free,
    /// A [`WindowSlot`] has it.
    Reserved,
    /// The channel with this number may still have a range in it on the
    /// server, which the server takes back before the close chain of the
    /// channel returns.
    Parked(ChannelNumber),
}

struct Slots {
    uses: KVec<SlotUse>,
    /// Counts each slot that became free, and each slot that a holder
    /// reported idle.
    changes: u64,
    /// Set once the device is being removed: no slot is reserved any more.
    revoked: bool,
}

impl Slots {
    fn changed(&mut self) {
        self.changes = self.changes.wrapping_add(1);
    }
}

/// A holder of slots of a window, such as a mount, which gives a slot it
/// does not use back when another holder finds no free slot.
pub trait SlotHolder: Send + Sync {
    /// Takes back one slot that the holder holds and uses for nothing, and
    /// returns whether it did.
    fn give_back_idle(&self) -> bool;

    /// Takes back every slot the holder holds, for the removal of the
    /// device. Returns once every slot the holder mapped or pinned is zapped
    /// from every page table and given up, so no page table and no access of
    /// the holder reaches the window after it.
    ///
    /// A slot whose map request is still with the device is dropped without
    /// waiting for the reply: the device returns that chain only at its
    /// reset, which follows the revocation, and the server may hold the map
    /// back meanwhile. Once the reset returns the chain, the map finds the
    /// holder revoked and its slot gone, and only gives up the slot, without
    /// touching the window.
    ///
    /// A slot being unmapped, whose guest mappings are already zapped, is
    /// dropped without waiting too: its unmap request may queue behind such a
    /// map until the reset. Once it returns, the take-back finds the slot
    /// gone, without touching the window.
    fn revoke(&self);
}

struct Holders {
    /// The id of the last registration.
    last_id: u64,
    /// Each holder with the id of its registration, in the order they
    /// registered.
    registered: KVec<(u64, Arc<dyn SlotHolder>)>,
    /// Set once the device is being removed: no holder registers any more.
    revoked: bool,
}

/// The shared memory window of a device, mapped write-back into kernel
/// memory, and the slots of it, which every mount on the device shares.
#[pin_data]
pub struct ShmWindow {
    /// The mapping, until the removal of the device unmaps it.
    #[pin]
    mapping: Mutex<Option<Mapping>>,
    /// The address of the mapping, which a slot in use reads without the
    /// lock, or zero once the mapping is gone.
    mapping_base: Atomic<usize>,
    phys_addr: u64,
    slot_len: usize,
    #[pin]
    slots: Mutex<Slots>,
    /// Notified when a slot becomes free or a holder reports one idle.
    #[pin]
    changed: CondVar,
    #[pin]
    holders: Mutex<Holders>,
}

impl ShmWindow {
    /// Maps `region`, the shared memory region of a device. `EINVAL` for an
    /// empty region, one not on page boundaries or one that does not fit the
    /// address space, and `ENOMEM` when the kernel cannot map it.
    pub(super) fn map(region: &generated::virtio_shm_region) -> Result<Arc<Self>> {
        let len = usize::try_from(region.len).map_err(|_| EINVAL)?;
        let page_aligned = |value: u64| value.is_multiple_of(PAGE_SIZE as u64);
        if len == 0
            || !page_aligned(region.addr)
            || !page_aligned(region.len)
            || region.addr.checked_add(region.len).is_none()
        {
            return Err(EINVAL);
        }
        let slot_len = if len >= PMD_SIZE { PMD_SIZE } else { PAGE_SIZE };
        let uses = KVec::from_elem(SlotUse::Free, len / slot_len, GFP_KERNEL)?;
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
                slot_len,
                slots <- new_mutex!(Slots {
                    uses,
                    changes: 0,
                    revoked: false,
                }, "voidport::shm_slots"),
                changed <- new_condvar!("voidport::shm_slots_changed"),
                holders <- new_mutex!(Holders {
                    last_id: 0,
                    registered: KVec::new(),
                    revoked: false,
                }, "voidport::shm_holders"),
            }),
            GFP_KERNEL,
        )
    }

    /// How many bytes each slot has.
    pub fn slot_len(&self) -> usize {
        self.slot_len
    }

    /// A free slot, reserved until the returned slot is dropped or parked.
    /// `None` while every slot is reserved or parked, and once the device is
    /// being removed.
    pub fn reserve_slot(self: &Arc<Self>) -> Option<WindowSlot> {
        let mut slots = self.slots.lock();
        if slots.revoked {
            return None;
        }
        let index = slots.uses.iter().position(|&used| used == SlotUse::Free)?;
        slots.uses[index] = SlotUse::Reserved;
        Some(WindowSlot(SlotSpan {
            window: self.clone(),
            index,
        }))
    }

    /// Whether the device is being removed, after which no slot is used.
    fn is_revoked(&self) -> bool {
        self.slots.lock().revoked
    }

    /// The count of changes so far, for [`ShmWindow::wait_for_change`].
    pub fn changes(&self) -> u64 {
        self.slots.lock().changes
    }

    /// Waits until a slot became free, or a holder reported a slot idle,
    /// after [`ShmWindow::changes`] returned `seen`. A signal ends the wait
    /// with `ERESTARTSYS`, and the removal of the device with `ENODEV`.
    pub fn wait_for_change(&self, seen: u64) -> Result {
        let mut slots = self.slots.lock();
        loop {
            if slots.revoked {
                return Err(ENODEV);
            }
            if slots.changes != seen {
                return Ok(());
            }
            if self.changed.wait_interruptible(&mut slots) {
                return Err(ERESTARTSYS);
            }
        }
    }

    /// Reports that a holder no longer uses a slot it holds, so a holder
    /// that waits for a slot asks the holders again for an idle one.
    pub fn report_idle(&self) {
        self.slots.lock().changed();
        self.changed.notify_all();
    }

    /// Registers `holder`, which [`ShmWindow::reclaim_idle`] asks for its
    /// idle slots until the returned registration is dropped. `ENODEV` once
    /// the device is being removed.
    pub fn register(self: &Arc<Self>, holder: Arc<dyn SlotHolder>) -> Result<HolderRegistration> {
        let mut holders = self.holders.lock();
        if holders.revoked {
            return Err(ENODEV);
        }
        let id = holders.last_id + 1;
        holders.registered.push((id, holder), GFP_KERNEL)?;
        holders.last_id = id;
        Ok(HolderRegistration {
            window: self.clone(),
            id,
        })
    }

    /// Asks the registered holders, in the order they registered, to give an
    /// idle slot back, until one did. Returns whether one did. No lock of the
    /// window is held while a holder gives a slot back.
    pub fn reclaim_idle(&self) -> bool {
        (0..)
            .map_while(|index| {
                let holders = self.holders.lock();
                let (_, holder) = holders.registered.get(index)?;
                Some(holder.clone())
            })
            .any(|holder| holder.give_back_idle())
    }

    /// Ends the use of the window for the removal of the device: no slot is
    /// reserved and no holder registers any more, every registered holder
    /// takes its slots back, and then the window is unmapped from kernel
    /// memory, before this returns.
    pub(super) fn revoke(&self) {
        let mut slots = self.slots.lock();
        slots.revoked = true;
        slots.changed();
        drop(slots);
        self.changed.notify_all();
        let mut holders = self.holders.lock();
        holders.revoked = true;
        let registered = core::mem::take(&mut holders.registered);
        drop(holders);
        for (_, holder) in &registered {
            holder.revoke();
        }
        drop(registered);
        self.mapping_base.store(0, Relaxed);
        let mapping = self.mapping.lock().take();
        drop(mapping);
    }

    /// Frees every slot parked for the channel `number`, whose close chain
    /// the device returned.
    pub(super) fn release_parked(&self, number: ChannelNumber) {
        let mut slots = self.slots.lock();
        let mut released = false;
        for used in &mut slots.uses {
            if *used == SlotUse::Parked(number) {
                *used = SlotUse::Free;
                released = true;
            }
        }
        if released {
            slots.changed();
            drop(slots);
            self.changed.notify_all();
        }
    }

    fn set_use(&self, index: usize, from: SlotUse, to: SlotUse) {
        let mut slots = self.slots.lock();
        if slots.uses[index] != from {
            return;
        }
        slots.uses[index] = to;
        if to == SlotUse::Free {
            slots.changed();
            drop(slots);
            self.changed.notify_all();
        }
    }
}

/// The registration of a [`SlotHolder`] with a window, until it is dropped.
pub struct HolderRegistration {
    window: Arc<ShmWindow>,
    id: u64,
}

impl Drop for HolderRegistration {
    fn drop(&mut self) {
        let mut holders = self.window.holders.lock();
        let registered = &mut holders.registered;
        let removed = registered
            .iter()
            .position(|(id, _)| *id == self.id)
            .and_then(|index| registered.remove(index).ok());
        drop(holders);
        drop(removed);
    }
}

/// The bytes of a slot of a window, which a caller reads or writes only while
/// the server maps a range into the slot.
#[derive(Clone)]
pub struct SlotSpan {
    window: Arc<ShmWindow>,
    index: usize,
}

impl SlotSpan {
    /// The offset of the slot in the window.
    pub fn window_offset(&self) -> u64 {
        (self.index * self.window.slot_len) as u64
    }

    /// How many bytes the slot has.
    pub fn size(&self) -> usize {
        self.window.slot_len
    }

    /// Whether the device of the slot is being removed, which no reconnect
    /// of the session undoes.
    pub fn is_revoked(&self) -> bool {
        self.window.is_revoked()
    }

    /// The page frame number of the page at `offset` in the slot, or `None`
    /// for an offset past its end.
    pub fn pfn_at(&self, offset: usize) -> Option<c_ulong> {
        let at = self.in_window(offset)?;
        let phys = self.window.phys_addr.checked_add(at as u64)?;
        c_ulong::try_from(phys >> PAGE_SHIFT).ok()
    }

    /// The kernel address of the byte at `offset` in the slot, and how many
    /// bytes of the slot follow from there, or `None` for an offset past its
    /// end and once the removal of the device unmapped the window. The
    /// address stays valid while the holder of the slot keeps an access to
    /// it, which the removal waits for.
    pub fn bytes_at(&self, offset: usize) -> Option<(*mut u8, usize)> {
        let at = self.in_window(offset)?;
        let base = self.window.mapping_base.load(Relaxed);
        if base == 0 {
            return None;
        }
        let mapping = core::ptr::with_exposed_provenance_mut::<u8>(base);
        // SAFETY: `base` is the address of the mapping, exposed when it was
        // made, and `at` lies inside the mapping, which has every slot of the
        // window.
        let bytes = unsafe { mapping.add(at) };
        Some((bytes, self.window.slot_len - offset))
    }

    /// The offset in the window of the byte at `offset` in the slot.
    fn in_window(&self, offset: usize) -> Option<usize> {
        (offset < self.window.slot_len).then(|| self.index * self.window.slot_len + offset)
    }
}

/// A slot of a window, reserved until it is dropped or parked.
pub struct WindowSlot(SlotSpan);

impl WindowSlot {
    /// The bytes of the slot.
    pub fn span(&self) -> &SlotSpan {
        &self.0
    }

    /// Whether the slot belongs to `window`.
    pub(super) fn of(&self, window: &Arc<ShmWindow>) -> bool {
        Arc::ptr_eq(&self.0.window, window)
    }

    /// Parks the slot for the channel `number`, unless the device returned
    /// the close chain of the channel already, which frees it.
    pub(super) fn park(self, number: ChannelNumber, closed: bool) {
        if !closed {
            let SlotSpan { window, index } = &self.0;
            window.set_use(*index, SlotUse::Reserved, SlotUse::Parked(number));
        }
    }
}

impl Drop for WindowSlot {
    fn drop(&mut self) {
        let SlotSpan { window, index } = &self.0;
        window.set_use(*index, SlotUse::Reserved, SlotUse::Free);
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

    /// Lends `slot` to the channel, for a request that maps a range into
    /// it. Gives `slot` back when it is a slot of the window of another
    /// device.
    pub fn lend(&self, slot: WindowSlot) -> core::result::Result<LentSlot, WindowSlot> {
        if self.mailbox.window_has(&slot) {
            Ok(LentSlot {
                slot,
                mailbox: self.mailbox.clone(),
            })
        } else {
            Err(slot)
        }
    }
}

/// A slot of a window lent to a channel of its device, into which the server
/// may map a range for the channel. Dropping it frees the slot, which only a
/// channel that has no range in the slot does.
pub struct LentSlot {
    slot: WindowSlot,
    mailbox: Arc<Mailbox>,
}

impl LentSlot {
    /// The bytes of the slot.
    pub fn span(&self) -> &SlotSpan {
        self.slot.span()
    }

    /// Takes the slot back from a channel that sent nothing into it.
    pub fn recall(self) -> WindowSlot {
        self.slot
    }

    /// Parks the slot, into which the channel may have mapped a range it can
    /// no longer unmap, until the device returned the close chain of the
    /// channel, or frees it now when the device returned it already.
    pub fn park(self) {
        self.mailbox.park(self.slot);
    }
}

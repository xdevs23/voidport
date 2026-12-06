// SPDX-License-Identifier: GPL-2.0

//! A private mapping of a file that the server opened without a lease. The
//! page cache of a file holds only bytes that a lease keeps current, so each
//! page of such a mapping is read from the server as it faults, into a page
//! of its own that no read and no other mapping of the file shares, as
//! [`read_page`] describes. A write to the page copies it, as a write to any
//! page of a private mapping does.
//!
//! A fault that may release the lock of its mapping reads its page with the
//! lock released, and leaves the page to its retry in the [`RetrySlot`] of
//! the mapping, so no read from the server holds up the address space. Only
//! a fault that may not release the lock, and a retry whose page the fault
//! of another thread replaced, read with the lock held.
//!
//! No page of the mapping is in the page cache of the file, so nothing that
//! unmaps the cached pages of the file unmaps it. Collapsing cached pages
//! into a huge page frees the page tables of every mapping of the file that
//! has no anonymous pages, which would leak the pages such a mapping maps
//! (`retract_page_tables` in `mm/khugepaged.c` of 6.18.66, 7.3.7 and
//! 7.4-rc5, checked on 2026-12-06). The kernels from 7.0 on collapse only a
//! page cache that holds folios of the size of a huge page, which no voidport
//! file has. A 6.18 kernel built with `CONFIG_READ_ONLY_THP_FOR_FS` collapses
//! the cache of any regular file that no task has open for writing, so there
//! the private mapping of a file opened without a lease maps the page cache,
//! as [`crate::writeback::mmap`] describes.

use core::mem::ManuallyDrop;

use kernel::bindings;
use kernel::page::Page;
use kernel::prelude::*;
use kernel::sync::{new_mutex, Arc, ArcBorrow, Mutex};

use crate::direct::{read_page, PageUnreadable};
use crate::fault::{offset_of_page, retry_with_lock_released, FaultWait};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::vtable::Table;

/// Whether a private mapping of a file opened without a lease reads its pages
/// past the page cache: no collapse of the cached pages of the file frees
/// the page tables of such a mapping, as the module describes.
pub(crate) const SPARED_BY_COLLAPSE: bool = !cfg!(CONFIG_READ_ONLY_THP_FOR_FS);

static PRIVATE_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        ..pin_init::zeroed()
    });

/// What a read of a page of the file returned.
type PageRead = core::result::Result<Option<Page>, PageUnreadable>;

/// The page that a fault read with the lock of its mapping released, for the
/// retry of that fault. The read of each such fault replaces what the slot
/// holds, and only a retry of a fault of the same page takes it, so a page
/// left by a fault that never retried waits for no later fault. The mapping,
/// and each copy of it that a fork or a split makes, share the slot, as they
/// share the file.
#[pin_data]
struct RetrySlot {
    #[pin]
    read: Mutex<Option<ReadForRetry>>,
}

/// The read of the page at `pgoff` of the file.
struct ReadForRetry {
    pgoff: c_ulong,
    read: PageRead,
}

impl RetrySlot {
    fn fill(&self, pgoff: c_ulong, read: PageRead) {
        let replaced = self.read.lock().replace(ReadForRetry { pgoff, read });
        drop(replaced);
    }

    fn take(&self, pgoff: c_ulong) -> Option<PageRead> {
        let taken = self.read.lock().take_if(|read| read.pgoff == pgoff);
        taken.map(|taken| taken.read)
    }

    /// The slot of `vma`, which lives as long as the mapping.
    ///
    /// # Safety
    ///
    /// `vma` is a live mapping that [`attach`] set up, or a copy of one.
    unsafe fn of<'a>(vma: *const bindings::vm_area_struct) -> ArcBorrow<'a, Self> {
        // SAFETY: the caller promises such a mapping, whose private data is a
        // reference to its slot that `attach` or `open` made, and that
        // `close` gives up only as the mapping ends.
        unsafe { ArcBorrow::from_raw((*vma).vm_private_data.cast::<Self>()) }
    }
}

/// Sets up `vma` to read each of its pages from the server as it faults, and
/// keeps transparent huge pages out of it.
///
/// # Safety
///
/// `vma` is a new private mapping of an open voidport file, which `f_op->mmap`
/// is setting up.
pub(crate) unsafe fn attach(vma: *mut bindings::vm_area_struct) -> Result {
    let slot = Arc::pin_init(
        pin_init!(RetrySlot {
            read <- new_mutex!(None, "voidport::uncached_retry"),
        }),
        GFP_KERNEL,
    )?;
    // SAFETY: the caller promises a mapping being set up, which nothing else
    // reads yet. `close` gives up the reference to the slot.
    unsafe {
        crate::compat::vma_set_nohugepage(vma);
        (*vma).vm_private_data = Arc::into_raw(slot).cast_mut().cast::<c_void>();
        (*vma).vm_ops = PRIVATE_VM_OPS.get();
    }
    Ok(())
}

/// A copy of the mapping, which a fork or a split made with the private data
/// of the mapping, shares its slot.
unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes the new copy of a mapping that `attach`
    // set up, whose private data the copy has.
    let slot = Arc::from(unsafe { RetrySlot::of(vma) });
    // SAFETY: as above. `close` gives up the reference of the copy.
    unsafe { (*vma).vm_private_data = Arc::into_raw(slot).cast_mut().cast::<c_void>() };
}

/// The mapping gives up its reference to the slot, which frees the page in
/// the slot with the last mapping that shares it.
unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, whose reference to
    // its slot `attach` or `open` made.
    drop(unsafe { Arc::from_raw((*vma).vm_private_data.cast::<RetrySlot>()) });
}

/// Hands the fault the page that a read from the server returned. A fault
/// that may release the lock of its mapping reads with the lock released and
/// returns `VM_FAULT_RETRY` with `VM_FAULT_MAJOR`, as a fault that reads from
/// storage does, and its retry takes the page from the slot. A fault that
/// may not release the lock reads while it holds it, as a retry whose page
/// another fault replaced does.
unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping that `attach`
    // set up, of a voidport file that the mapping has open, and holds the
    // lock of the mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above.
    let (file, slot) = unsafe { ((*vma).vm_file, RetrySlot::of(vma)) };
    if flags & bindings::fault_flag_FAULT_FLAG_TRIED != 0 {
        if let Some(read) = slot.take(pgoff) {
            // SAFETY: as above.
            return unsafe { hand_over(vmf, read) };
        }
    }
    let wait = FaultWait::of(flags);
    if wait == FaultWait::Refused {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let Some(offset) = offset_of_page(pgoff) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    let _scope = NoFsScope::enter();
    let _signals = FatalSignalsOnly::enter();
    if wait == FaultWait::LockReleased {
        let slot = Arc::from(slot);
        let read_for_retry = || {
            // SAFETY: the release of the lock keeps the file open while this
            // runs, and the fault holds no folio.
            slot.fill(pgoff, unsafe { read_page(file, offset) });
        };
        // SAFETY: as above, and the fault may release its lock. The read
        // reaches the file and the slot, which the reference keeps, and not
        // the mapping.
        let retry = unsafe { retry_with_lock_released(vmf, file, read_for_retry) };
        return retry | bindings::vm_fault_reason_VM_FAULT_MAJOR;
    }
    // SAFETY: as above. The fault holds no folio.
    let read = unsafe { read_page(file, offset) };
    // SAFETY: as above.
    unsafe { hand_over(vmf, read) }
}

/// Hands `read`, the page of the fault `vmf`, to the fault, which maps or
/// copies the page and gives back its one reference. A fault past the end of
/// the file fails, and so does a fault whose page could not be read, with
/// `VM_FAULT_OOM` when memory for it ran out.
///
/// # Safety
///
/// `vmf` is a live fault that holds the lock of its mapping.
unsafe fn hand_over(vmf: *mut bindings::vm_fault, read: PageRead) -> bindings::vm_fault_t {
    match read {
        Ok(Some(page)) => {
            let page = ManuallyDrop::new(page);
            // SAFETY: the caller promises a live fault, and the reference of
            // the page, which nothing else holds, goes to the fault.
            unsafe { (*vmf).page = page.as_ptr() };
            0
        }
        Ok(None) | Err(PageUnreadable::ReadFailed) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
        Err(PageUnreadable::OutOfMemory) => bindings::vm_fault_reason_VM_FAULT_OOM,
    }
}

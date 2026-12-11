// SPDX-License-Identifier: GPL-2.0

//! A private mapping of a file that the server opened without a lease, or a
//! shared mapping of such a file that can never write. The page cache of a
//! file contains only bytes that a lease confirms, so each page of the mapping
//! comes from a read from the server as the page faults, into a separate page
//! that other reads and mappings of the file do not share, as [`read_page`]
//! describes. A write to a page of a private mapping copies the page, as in
//! any private mapping. A shared mapping shows the bytes that each page had
//! when the page faulted. It does not show later writes, since the server
//! does not send recalls for a file without a lease.
//!
//! A fault that may release the lock of the mapping reads the page with the
//! lock released, and leaves the page to the retry of the fault, as
//! [`crate::fault::pending`] describes, so a read from the server does not
//! block the address space. Only a fault that may not release the lock reads
//! with the lock held.
//!
//! The pages of the mapping are not in the page cache of the file, but
//! `unmap_mapping_range` unmaps them as well, since it unmaps a range of the
//! file in every mapping of the file. A truncation calls it, so a later fault
//! past the new end of the file fails. Collapsing cached pages into a huge
//! page frees the page tables of every mapping of the file without anonymous
//! pages, which would leak the pages of this mapping (`retract_page_tables` in
//! `mm/khugepaged.c` of 7.3.7 and 7.4-rc5, checked on 2026-12-06). Those
//! kernels collapse only the page cache of a file whose address space accepts
//! folios of the size of a huge page (`file_thp_enabled` in
//! `mm/huge_memory.c`), and the address space of a voidport file does not.

use core::mem::ManuallyDrop;

use kernel::bindings;
use kernel::page::Page;
use kernel::prelude::*;

use crate::direct::{read_page, PageUnreadable};
use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
use crate::node::{enter_uncached_mapping, leave_uncached_mapping, uncached_generation};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::vtable::Table;

static UNCACHED_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        ..pin_init::zeroed()
    });

/// What a read of a page of the file returned.
type PageRead = core::result::Result<Option<Page>, PageUnreadable>;

/// A page read paired with the inode's uncached invalidation generation
/// observed before starting the read.
struct StampedRead {
    generation: u64,
    read: PageRead,
}

/// The pages that faults of the mapping read with its lock released.
type ReadPages = Pending<StampedRead>;

/// Sets up `vma` to read each page from the server as the page faults, and
/// excludes `vma` from transparent huge pages.
///
/// # Safety
///
/// `vma` is a new mapping of an open voidport file, which `f_op->mmap` is
/// setting up, private or shared without `VM_MAYWRITE`.
pub(crate) unsafe fn attach(vma: *mut bindings::vm_area_struct) -> Result {
    let pending = ReadPages::new()?;
    // SAFETY: the caller promises a mapping being set up of an open voidport
    // file whose inode is live and initialised, nothing else reads `vma` yet,
    // and nothing fails after counting the mapping (`close` undoes it).
    unsafe {
        enter_uncached_mapping((*(*vma).vm_file).f_inode);
        crate::vfs::vma_set_nohugepage(vma);
        ReadPages::attach(vma, pending);
        (*vma).vm_ops = UNCACHED_VM_OPS.get();
    }
    Ok(())
}

/// A copy of the mapping, made by a fork or a split, shares the pages read by
/// the mapping.
unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes the new copy of a mapping that `attach`
    // set up, of an open voidport file whose inode lives as long.
    unsafe {
        ReadPages::open(vma);
        enter_uncached_mapping((*(*vma).vm_file).f_inode);
    }
}

/// Releases the pages read by a closed mapping. The last mapping that shares
/// them frees the pages that no fault used.
unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, which `attach` set
    // up or `open` copied, of an open voidport file whose inode lives as long.
    unsafe {
        leave_uncached_mapping((*(*vma).vm_file).f_inode);
        ReadPages::close(vma);
    }
}

/// Whether `generation` is still current and no exclusive invalidation of
/// `inode` is in progress.
///
/// # Safety
///
/// `inode` is a live, initialised voidport inode.
unsafe fn is_fresh(inode: *mut bindings::inode, generation: u64) -> bool {
    // SAFETY: the caller promises a live, initialised inode.
    let Some(_invalidate) = (unsafe { Locked::try_invalidate_shared(inode) }) else {
        return false;
    };
    // SAFETY: as above.
    unsafe { uncached_generation(inode) == generation }
}

/// Gives the fault the page that a read from the server returned. The retry
/// of a fault that read the page with the lock released uses that page first
/// if no concurrent invalidation superseded it. Otherwise a fault that may
/// release the lock of the mapping reads with the lock released and leaves the
/// page to the retry, as [`crate::fault::pending`] describes. A fault that may
/// not release the lock reads with the lock held, retrying if invalidated
/// concurrently.
unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping that `attach`
    // set up, of a voidport file that the mapping has open, and holds the
    // lock of the mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above. The inode of an open file lives as long.
    let (file, pending, inode) = unsafe {
        let file = (*vma).vm_file;
        (file, ReadPages::of(vma), (*file).f_inode)
    };
    let fault = Fault::current(pgoff);
    if let Some(stamped) = pending.take(&fault) {
        // SAFETY: as above.
        if stamped.read.is_err() || unsafe { is_fresh(inode, stamped.generation) } {
            // SAFETY: as above.
            return unsafe { hand_over(vmf, stamped.read) };
        }
        drop(stamped);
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
    let read_stamped = || {
        // Wait for any active exclusive invalidation without holding the
        // invalidate lock across network I/O.
        // SAFETY: as above.
        if unsafe { Locked::invalidate(inode, Hold::Shared) }.is_err() {
            return StampedRead {
                generation: 0,
                read: Err(PageUnreadable::ReadFailed),
            };
        }
        // SAFETY: as above.
        let generation = unsafe { uncached_generation(inode) };
        // SAFETY: as above. The fault holds no folio.
        let read = unsafe { read_page(file, offset) };
        StampedRead { generation, read }
    };
    if wait == FaultWait::LockReleased {
        let Ok(room) = ReadPages::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        // SAFETY: as above, and the fault may release its lock. The read
        // uses only the file and its inode.
        return unsafe {
            ReadPages::work_with_lock_released(pending, vmf, file, (fault, room), read_stamped)
        };
    }
    loop {
        let stamped = read_stamped();
        // SAFETY: as above.
        if stamped.read.is_err() || unsafe { is_fresh(inode, stamped.generation) } {
            // SAFETY: as above.
            return unsafe { hand_over(vmf, stamped.read) };
        }
        drop(stamped);
    }
}

/// Gives `read`, the page of the fault `vmf`, to the fault, which maps or
/// copies the page and then drops the one reference to the page. A fault past
/// the end of the file fails with `SIGBUS`, and a fault whose page the read
/// could not return fails as [`FaultFailure`] describes.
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
        Ok(None) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
        Err(unreadable) => FaultFailure::from(unreadable).reason(),
    }
}

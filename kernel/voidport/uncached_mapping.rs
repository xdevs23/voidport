// SPDX-License-Identifier: GPL-2.0

//! A private mapping of a file that the server opened without a lease. The
//! page cache of a file holds only bytes that a lease keeps current, so each
//! page of such a mapping is read from the server as it faults, into a page
//! of its own that no read and no other mapping of the file shares, as
//! [`read_page`] describes. A write to the page copies it, as a write to any
//! page of a private mapping does.
//!
//! A fault that may release the lock of its mapping reads its page with the
//! lock released, and leaves the page to its retry, as
//! [`crate::fault::pending`] describes, so no read from the
//! server holds up the address space. Only a fault that may not release the
//! lock reads with the lock held.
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
//! as [`crate::file_mapping::mmap`] describes.

use core::mem::ManuallyDrop;

use kernel::bindings;
use kernel::page::Page;
use kernel::prelude::*;

use crate::direct::{read_page, PageUnreadable};
use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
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

/// The pages that faults of the mapping read with its lock released.
type ReadPages = Pending<PageRead>;

/// Sets up `vma` to read each of its pages from the server as it faults, and
/// keeps transparent huge pages out of it.
///
/// # Safety
///
/// `vma` is a new private mapping of an open voidport file, which `f_op->mmap`
/// is setting up.
pub(crate) unsafe fn attach(vma: *mut bindings::vm_area_struct) -> Result {
    let pending = ReadPages::new()?;
    // SAFETY: the caller promises a mapping being set up, which nothing else
    // reads yet, and whose operations count its pages for each copy.
    unsafe {
        crate::compat::vma_set_nohugepage(vma);
        ReadPages::attach(vma, pending);
        (*vma).vm_ops = PRIVATE_VM_OPS.get();
    }
    Ok(())
}

/// A copy of the mapping, which a fork or a split made with the private data
/// of the mapping, shares its pages.
unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes the new copy of a mapping that `attach`
    // set up, whose private data the copy has.
    unsafe { ReadPages::open(vma) };
}

/// The mapping gives up its pages, which frees the pages no fault took with
/// the last mapping that shares them.
unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, which `attach` set
    // up or `open` copied.
    unsafe { ReadPages::close(vma) };
}

/// Hands the fault the page that a read from the server returned. The retry
/// of a fault that read its page with the lock released takes that page
/// first, whatever its flags. Otherwise a fault that may release the lock of
/// its mapping reads with the lock released and leaves the page to its
/// retry, as [`crate::fault::pending`] describes. A fault that may not release
/// the lock reads while it holds it.
unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping that `attach`
    // set up, of a voidport file that the mapping has open, and holds the
    // lock of the mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above.
    let (file, pending) = unsafe { ((*vma).vm_file, ReadPages::of(vma)) };
    let fault = Fault::current(pgoff);
    if let Some(read) = pending.take(&fault) {
        // SAFETY: as above.
        return unsafe { hand_over(vmf, read) };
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
    // SAFETY: as above. The fault holds no folio.
    let read = || unsafe { read_page(file, offset) };
    if wait == FaultWait::LockReleased {
        let Ok(room) = ReadPages::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        // SAFETY: as above, and the fault may release its lock. The read
        // reaches only the file.
        return unsafe {
            ReadPages::work_with_lock_released(pending, vmf, file, (fault, room), read)
        };
    }
    // SAFETY: as above.
    unsafe { hand_over(vmf, read()) }
}

/// Hands `read`, the page of the fault `vmf`, to the fault, which maps or
/// copies the page and gives back its one reference. A fault past the end of
/// the file fails, and so does a fault whose page could not be read, as
/// [`FaultFailure`] tells.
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

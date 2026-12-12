// SPDX-License-Identifier: GPL-2.0

use core::mem::ManuallyDrop;

use kernel::bindings;
use kernel::page::Page;
use kernel::prelude::*;
use voidport_transport::pages::page_folio;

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

type PageRead = core::result::Result<Option<Page>, PageUnreadable>;

struct StampedRead {
    generation: u64,
    read: PageRead,
}

type ReadPages = Pending<StampedRead>;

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

unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes the new copy of a mapping that `attach`
    // set up, of an open voidport file whose inode lives as long.
    unsafe {
        ReadPages::open(vma);
        enter_uncached_mapping((*(*vma).vm_file).f_inode);
    }
}

unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, which `attach` set
    // up or `open` copied, of an open voidport file whose inode lives as long.
    unsafe {
        leave_uncached_mapping((*(*vma).vm_file).f_inode);
        ReadPages::close(vma);
    }
}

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
    let wait = FaultWait::of(flags);
    let fault = Fault::current(pgoff);
    if let Some(stamped) = pending.take(&fault) {
        if stamped.read.is_err() {
            // SAFETY: as above.
            return unsafe { hand_over(vmf, stamped.read) };
        }
        let invalidate = if wait == FaultWait::Refused {
            // SAFETY: as above.
            unsafe { Locked::try_invalidate_shared(inode) }
        } else {
            // SAFETY: as above.
            unsafe { Locked::invalidate(inode, Hold::Shared) }.ok()
        };
        if let Some(_invalidate) = invalidate {
            // SAFETY: as above.
            if unsafe { uncached_generation(inode) == stamped.generation } {
                // SAFETY: as above.
                return unsafe { hand_over(vmf, stamped.read) };
            }
        }
        drop(stamped);
    }
    if wait == FaultWait::Refused {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let Some(offset) = offset_of_page(pgoff) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    let _scope = NoFsScope::enter();
    let _signals = FatalSignalsOnly::enter();
    if wait == FaultWait::LockReleased {
        let Ok(room) = ReadPages::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        let read_stamped = || {
            // SAFETY: as above.
            let Ok(_invalidate) = (unsafe { Locked::invalidate(inode, Hold::Shared) }) else {
                return StampedRead {
                    generation: 0,
                    read: Err(PageUnreadable::ReadFailed),
                };
            };
            // SAFETY: as above.
            let generation = unsafe { uncached_generation(inode) };
            // SAFETY: as above. The fault holds no folio.
            let read = unsafe { read_page(file, offset) };
            StampedRead { generation, read }
        };
        // SAFETY: as above, and the fault may release its lock. The read
        // uses only the file and its inode.
        return unsafe {
            ReadPages::work_with_lock_released(pending, vmf, file, (fault, room), read_stamped)
        };
    }
    // SAFETY: as above.
    let Ok(_invalidate) = (unsafe { Locked::invalidate(inode, Hold::Shared) }) else {
        return FaultFailure::Unserved.reason();
    };
    // SAFETY: as above. The fault holds no folio.
    let read = unsafe { read_page(file, offset) };
    // SAFETY: as above.
    unsafe { hand_over(vmf, read) }
}

/// # Safety
///
/// `vmf` is a live fault that holds the lock of its mapping.
unsafe fn hand_over(vmf: *mut bindings::vm_fault, read: PageRead) -> bindings::vm_fault_t {
    match read {
        Ok(Some(page)) => {
            let page = ManuallyDrop::new(page);
            let raw = page.as_ptr();
            // SAFETY: the caller promises a live fault, the freshly allocated
            // page is its own folio that nothing else holds, locking it
            // satisfies `VM_FAULT_LOCKED`, and its reference goes to the fault.
            unsafe {
                bindings::__folio_lock(page_folio(raw));
                (*vmf).page = raw;
            }
            bindings::vm_fault_reason_VM_FAULT_LOCKED
        }
        Ok(None) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
        Err(unreadable) => FaultFailure::from(unreadable).reason(),
    }
}

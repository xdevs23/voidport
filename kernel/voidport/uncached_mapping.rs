// SPDX-License-Identifier: GPL-2.0

use core::mem::ManuallyDrop;

use kernel::bindings;
use kernel::page::Page;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Relaxed};
use voidport_transport::pages::{folio_page, page_flags, page_folio};
use voidport_transport::task::NoFsScope;

use crate::direct::{read_page, PageUnreadable};
use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
use crate::node::VoidportInode;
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
        VoidportInode::from_file((*vma).vm_file).enter_uncached_mapping();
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
        VoidportInode::from_file((*vma).vm_file).enter_uncached_mapping();
    }
}

unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, which `attach` set
    // up or `open` copied, of an open voidport file whose inode lives as long.
    unsafe {
        VoidportInode::from_file((*vma).vm_file).leave_uncached_mapping();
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
        (file, ReadPages::of(vma), VoidportInode::from_file(file))
    };
    let wait = FaultWait::of(flags);
    let fault = Fault::current(pgoff);
    if let Some(stamped) = pending.take(&fault) {
        if stamped.read.is_err() {
            // SAFETY: as above.
            return unsafe { hand_over(vmf, stamped.read) };
        }
        let invalidate = if wait == FaultWait::Refused {
            inode.try_invalidate_shared()
        } else {
            inode.invalidate_shared().ok()
        };
        if let Some(_invalidate) = invalidate {
            if inode.uncached_generation() == stamped.generation {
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
    if wait == FaultWait::LockReleased {
        let Ok(room) = ReadPages::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        let read_stamped = || {
            let Ok(_invalidate) = inode.invalidate_shared() else {
                return StampedRead {
                    generation: 0,
                    read: Err(PageUnreadable::ReadFailed),
                };
            };
            let generation = inode.uncached_generation();
            // SAFETY: `file` is live for the fault, and the fault holds no folio.
            let read = unsafe { read_page(inode, file, offset) };
            StampedRead { generation, read }
        };
        // SAFETY: as above, and the fault may release its lock. The read
        // uses only the file and its inode.
        return unsafe {
            ReadPages::work_with_lock_released(pending, vmf, file, (fault, room), read_stamped)
        };
    }
    let Ok(_invalidate) = inode.invalidate_shared() else {
        return FaultFailure::Unserved.reason();
    };
    // SAFETY: `file` is live for the fault, and the fault holds no folio.
    let read = unsafe { read_page(inode, file, offset) };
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
                let folio = page_folio(raw);
                let flags = page_flags(folio_page(folio, 0));
                let locked = 1usize << bindings::pageflags_PG_locked;
                let current = flags.load(Relaxed);
                if current & locked != 0
                    || flags.cmpxchg(current, current | locked, Acquire).is_err()
                {
                    bindings::__folio_lock(folio);
                }
                (*vmf).page = raw;
            }
            bindings::vm_fault_reason_VM_FAULT_LOCKED
        }
        Ok(None) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
        Err(unreadable) => FaultFailure::from(unreadable).reason(),
    }
}

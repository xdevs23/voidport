// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::Caller;

use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
use crate::folio::ReadCached;
use crate::handle::{file_handle, Handle};
use crate::node::{SharedFallback, SharedMapDecision, SharedMapMode, VoidportInode};
use crate::vfs::{status, vma_maps_shared, vma_may_write};
use crate::vtable::Table;

static FILE_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        map_pages: Some(map_pages),
        page_mkwrite: Some(page_mkwrite),
        ..pin_init::zeroed()
    });

type Refreshed = core::result::Result<Option<ReadCached>, FaultFailure>;

type RefreshedPages = Pending<Refreshed>;

pub(crate) unsafe extern "C" fn mmap(
    file: *mut bindings::file,
    vma: *mut bindings::vm_area_struct,
) -> c_int {
    // SAFETY: the mapping code passes an open voidport file and the new
    // mapping of it that it sets up.
    status(unsafe { set_up_mapping(file, vma) })
}

/// # Safety
///
/// `vma` is a new mapping of `file`, an open voidport file, that
/// `f_op->mmap` is setting up.
unsafe fn set_up_mapping(file: *mut bindings::file, vma: *mut bindings::vm_area_struct) -> Result {
    // SAFETY: the caller upholds the contract of this function.
    let (inode, leased) = unsafe {
        (
            VoidportInode::from_file(file),
            file_handle(file).is_none_or(Handle::leased),
        )
    };
    // SAFETY: as above.
    if !unsafe { vma_maps_shared(vma) } {
        if !leased {
            // SAFETY: as above, and the mapping is private.
            return unsafe { crate::uncached_mapping::attach(vma) };
        }
        // SAFETY: as above.
        unsafe { attach(vma, RefreshedPages::new()?) };
        return Ok(());
    }
    // SAFETY: as above.
    let may_write = unsafe { vma_may_write(vma) };
    let fallback = if leased {
        SharedFallback::PageCache(RefreshedPages::new)
    } else if may_write {
        SharedFallback::Unavailable
    } else {
        SharedFallback::UncachedReadOnly
    };
    // SAFETY: as above.
    let offer = unsafe { crate::dax::shared_offer(inode, file) };
    match inode.enter_shared_mapping(offer, fallback)? {
        SharedMapDecision::Dax => {
            // SAFETY: as above, and the mapping is counted as reaching the bytes
            // of the file through the window.
            if let Err(error) = unsafe { crate::dax::attach_shared_mapping(vma) } {
                if inode.leave_shared(SharedMapMode::Dax) {
                    if let Some(dax) = inode.mount().dax() {
                        dax.queue_take_back_idle();
                    }
                }
                return Err(error);
            }
        }
        // SAFETY: as above.
        SharedMapDecision::PageCache(refreshed) => unsafe { attach(vma, refreshed) },
        SharedMapDecision::UncachedReadOnly => {
            // SAFETY: as above, and the mapping can never write.
            return unsafe { crate::uncached_mapping::attach(vma) };
        }
    }
    Ok(())
}

/// # Safety
///
/// `vma` is a new mapping of an open voidport file that `f_op->mmap` is
/// setting up, and nothing fails after this.
unsafe fn attach(vma: *mut bindings::vm_area_struct, refreshed: Arc<RefreshedPages>) {
    // SAFETY: the caller promises a mapping being set up, whose operations
    // count its refreshed pages for each copy.
    unsafe {
        RefreshedPages::attach(vma, refreshed);
        (*vma).vm_ops = FILE_VM_OPS.get();
    }
}

unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes the new copy of a mapping that `attach`
    // set up, of a voidport file whose inode lives as long, and which `mmap`
    // counted when it is shared.
    unsafe {
        RefreshedPages::open(vma);
        if vma_maps_shared(vma) {
            VoidportInode::from_file((*vma).vm_file).copy_shared(SharedMapMode::PageCache);
        }
    }
}

unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, which `attach` set
    // up or `open` copied, of a voidport file whose inode lives as long, and
    // which `mmap` or `open` counted when it is shared.
    unsafe {
        if vma_maps_shared(vma) {
            VoidportInode::from_file((*vma).vm_file).leave_shared(SharedMapMode::PageCache);
        }
        RefreshedPages::close(vma);
    }
}

unsafe extern "C" fn map_pages(
    vmf: *mut bindings::vm_fault,
    start_pgoff: c_ulong,
    end_pgoff: c_ulong,
) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping of a voidport
    // file, which the mapping has open, and holds the lock of the mapping.
    let inode = unsafe { VoidportInode::from_file((*(*vmf).__bindgen_anon_1.vma).vm_file) };
    if !inode.page_cache_ready() {
        return 0;
    }
    // SAFETY: as above.
    unsafe { bindings::filemap_map_pages(vmf, start_pgoff, end_pgoff) }
}

unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping that `attach`
    // set up, of a voidport file, which the mapping has open, and holds the
    // lock of the mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above.
    let (file, pending, inode) = unsafe {
        let file = (*vma).vm_file;
        (file, RefreshedPages::of(vma), VoidportInode::from_file(file))
    };
    let fault = Fault::current(pgoff);
    if let Some(refreshed) = pending.take(&fault) {
        return match refreshed {
            Ok(read) => {
                // SAFETY: as above.
                let mapped = unsafe { bindings::filemap_fault(vmf) };
                drop(read);
                mapped
            }
            Err(failure) => failure.reason(),
        };
    }
    let stale = inode.page_cache_bypasses_writes();
    if !stale && !inode.size_doubted() {
        // SAFETY: as above.
        return unsafe { bindings::filemap_fault(vmf) };
    }
    let wait = FaultWait::of(flags);
    if wait == FaultWait::Refused {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let _scope = NoFsScope::enter();
    let fresh = || -> Result {
        if inode.size_doubted() {
            // SAFETY: `file` is live for the fault.
            inode.refresh_killable(unsafe { Caller::of_file(file) })?;
        }
        if !stale {
            return Ok(());
        }
        drop_folio(inode, pgoff)
    };
    if wait == FaultWait::LockReleased {
        let Ok(room) = RefreshedPages::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        let refresh_for_retry = || -> Refreshed {
            fresh().map_err(|_| FaultFailure::Unserved)?;
            if !stale || !starts_inside(inode, pgoff) {
                return Ok(None);
            }
            // SAFETY: `file` is live for the fault, and the caller holds no
            // folio and no lock of it.
            let read = unsafe { read_cached(inode, file, pgoff) };
            read.map(Some).map_err(|_| FaultFailure::Unserved)
        };
        // SAFETY: as above, and the fault may release its lock. The work
        // reaches only the file and its inode.
        return unsafe {
            RefreshedPages::work_with_lock_released(
                pending,
                vmf,
                file,
                (fault, room),
                refresh_for_retry,
            )
        };
    }
    match fresh() {
        // SAFETY: as above.
        Ok(()) => unsafe { bindings::filemap_fault(vmf) },
        Err(_) => FaultFailure::Unserved.reason(),
    }
}

fn starts_inside(inode: VoidportInode<'_>, pgoff: c_ulong) -> bool {
    offset_of_page(pgoff)
        .zip(u64::try_from(inode.size()).ok())
        .is_some_and(|(offset, size)| offset < size)
}

fn drop_folio(inode: VoidportInode<'_>, pgoff: c_ulong) -> Result {
    let exclusive = inode.invalidate_exclusive()?;
    inode.invalidate_page_range(&exclusive, pgoff, pgoff)
}

/// # Safety
///
/// `file` is a live voidport file of `inode`, and the caller holds no folio
/// and no lock of it.
unsafe fn read_cached(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    pgoff: c_ulong,
) -> Result<ReadCached> {
    let _invalidate = inode.invalidate_shared()?;
    // SAFETY: `file` is live and this task holds the invalidate lock shared.
    unsafe { ReadCached::read(file, pgoff) }
}

pub(crate) unsafe extern "C" fn page_mkwrite(
    vmf: *mut bindings::vm_fault,
) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping of a voidport
    // file, which the mapping has open.
    let (file, inode) = unsafe {
        let file = (*(*vmf).__bindgen_anon_1.vma).vm_file;
        (file, VoidportInode::from_file(file))
    };
    // SAFETY: as above.
    if !unsafe { file_handle(file) }.is_some_and(Handle::writes_in_place) {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    }
    let Ok(_invalidate) = inode.invalidate_shared() else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    // SAFETY: as above.
    unsafe { bindings::filemap_page_mkwrite(vmf) }
}

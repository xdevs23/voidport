// SPDX-License-Identifier: GPL-2.0

//! The mappings of a voidport file: which pages each kind of mapping shows,
//! and how a fault of a mapping that shows the page cache waits for the
//! server.

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::Arc;

use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
use crate::folio::ReadCached;
use crate::handle::{file_handle, Handle};
use crate::inode::Inode;
use crate::node::{
    copy_shared, enter_shared_mapping, inode_mount, invalidate_page_range, leave_shared, refresh,
    size_doubted, SharedFallback, SharedMapDecision, SharedMapMode,
};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::vfs::{status, vma_maps_shared, vma_may_write};
use crate::vtable::Table;
use crate::wire::Caller;

static FILE_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        map_pages: Some(map_pages),
        page_mkwrite: Some(page_mkwrite),
        ..pin_init::zeroed()
    });

/// What a fault that released the lock of its mapping left for its retry:
/// the folio it read into the page cache after it dropped one that the host
/// may have changed behind the cache, nothing when it only asked the server
/// for the size or its page starts past the end of the file, or why it
/// failed. The reference keeps reclaim from evicting the folio until the
/// retry maps it. A truncation or an invalidation still removes it, and the
/// retry then reads the page again.
type Refreshed = core::result::Result<Option<ReadCached>, FaultFailure>;

/// The pages that faults of the mapping refreshed with its lock released.
type RefreshedPages = Pending<Refreshed>;

/// The server stores the access time, so the mapping does not change the
/// times of the file. A shared mapping of a file of a mount with a DAX window
/// maps the pages of the host through the window when
/// [`crate::dax::shared_offer`] offers it. Any other shared mapping of a file
/// that the server leases shows and changes the cached pages of the file, so
/// it fails while a shared mapping of the file maps the pages of the host. A
/// mapping of a file that the server opened without a lease reads each page
/// from the server as the page faults, past the page cache, as
/// [`crate::uncached_mapping`] describes, when the mapping is private or can
/// never write. A shared mapping of such a file through a descriptor that may
/// write fails with `ENODEV`, as [`vma_may_write`] describes.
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
    let leased = unsafe { file_handle(file) }.is_none_or(Handle::leased);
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
    let offer = unsafe { crate::dax::shared_offer(file) };
    // SAFETY: as above. The inode of an open file lives as long. Nothing
    // fails after the count, and the close of the mapping undoes it.
    match unsafe { enter_shared_mapping((*file).f_inode, offer, fallback) }? {
        // SAFETY: as above, and the mapping is counted as reaching the bytes
        // of the file through the window.
        SharedMapDecision::Dax => unsafe { crate::dax::attach_shared_mapping(vma) },
        // SAFETY: as above.
        SharedMapDecision::PageCache(refreshed) => unsafe { attach(vma, refreshed) },
        SharedMapDecision::UncachedReadOnly => {
            // SAFETY: as above, and the mapping can never write.
            return unsafe { crate::uncached_mapping::attach(vma) };
        }
    }
    Ok(())
}

/// Makes `vma` a mapping of the page cache of its file.
///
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

/// A copy of a mapping shares its refreshed pages, and a copy of a shared
/// mapping reaches the bytes of the file through the page cache, as the
/// mapping does.
unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes the new copy of a mapping that `attach`
    // set up, of a voidport file whose inode lives as long, and which `mmap`
    // counted when it is shared.
    unsafe {
        RefreshedPages::open(vma);
        if vma_maps_shared(vma) {
            copy_shared((*(*vma).vm_file).f_inode, SharedMapMode::PageCache);
        }
    }
}

/// A mapping that is closed gives up its refreshed pages, and a shared one no
/// longer reaches the bytes of the file.
unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a mapping that ends, which `attach` set
    // up or `open` copied, of a voidport file whose inode lives as long, and
    // which `mmap` or `open` counted when it is shared.
    unsafe {
        if vma_maps_shared(vma) {
            leave_shared((*(*vma).vm_file).f_inode, SharedMapMode::PageCache);
        }
        RefreshedPages::close(vma);
    }
}

/// Maps the cached folios around a fault, on a mount without a DAX window.
/// On a mount with one, the window may change the bytes of a file on the host
/// behind its folios, which only [`crate::dax::writes_bypass_page_cache`]
/// tells, under a lock that this, which runs under the RCU read lock, cannot
/// take: each page faults, which drops such a folio first.
unsafe extern "C" fn map_pages(
    vmf: *mut bindings::vm_fault,
    start_pgoff: c_ulong,
    end_pgoff: c_ulong,
) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping of a voidport
    // file, which the mapping has open, and holds the lock of the mapping.
    let inode = unsafe { (*(*(*vmf).__bindgen_anon_1.vma).vm_file).f_inode };
    // SAFETY: as above. The inode of an open file lives as long.
    if unsafe { inode_mount(inode) }.dax().is_some() {
        return 0;
    }
    // SAFETY: as above.
    unsafe { bindings::filemap_map_pages(vmf, start_pgoff, end_pgoff) }
}

/// A fault past the end of the file fails, and a fault inside it reads the
/// file up to its end, so a fault asks the server for the size once a recall
/// or a lapse let the host change it. A fault of a file whose bytes on the
/// host may have changed behind its page cache through the DAX window drops
/// the folio of its page first, so it reads the page from the server.
///
/// A fault that may release its lock releases it for the request, reads the
/// page into the page cache after such a drop, and leaves what it did to its
/// retry, which maps the folio it read whatever its flags, as
/// [`crate::fault::pending`] describes. A fault that may not release its lock
/// refreshes and drops while it holds it.
unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping that `attach`
    // set up, of a voidport file, which the mapping has open, and holds the
    // lock of the mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above.
    let (file, pending) = unsafe { ((*vma).vm_file, RefreshedPages::of(vma)) };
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
    // SAFETY: as above. The inode of an open file lives as long.
    let inode = unsafe { (*file).f_inode };
    // SAFETY: as above.
    let stale = unsafe { crate::dax::writes_bypass_page_cache(inode) };
    // SAFETY: as above.
    if !stale && !unsafe { size_doubted(inode) } {
        // SAFETY: as above.
        return unsafe { bindings::filemap_fault(vmf) };
    }
    let wait = FaultWait::of(flags);
    if wait == FaultWait::Refused {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let _scope = NoFsScope::enter();
    // Another signal would fail the fault.
    let _signals = FatalSignalsOnly::enter();
    let fresh = || -> Result {
        // SAFETY: as above.
        if unsafe { size_doubted(inode) } {
            // SAFETY: as above.
            unsafe { refresh(inode, Caller::of_file(file)) }?;
        }
        if !stale {
            return Ok(());
        }
        // SAFETY: as above. The fault holds no folio and no lock of the
        // file.
        unsafe { drop_folio(inode, pgoff) }
    };
    if wait == FaultWait::LockReleased {
        let Ok(room) = RefreshedPages::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        let refresh_for_retry = || -> Refreshed {
            fresh().map_err(|_| FaultFailure::Unserved)?;
            // SAFETY: as above.
            if !stale || !unsafe { starts_inside(inode, pgoff) } {
                return Ok(None);
            }
            // SAFETY: as above.
            let read = unsafe { read_cached(file, pgoff) };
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

/// Whether the page at `pgoff` of the file of `inode` starts before the end
/// of the file.
///
/// # Safety
///
/// `inode` is a live inode.
unsafe fn starts_inside(inode: *mut bindings::inode, pgoff: c_ulong) -> bool {
    // SAFETY: the caller promises a live inode.
    let size = unsafe { Inode::from_raw(inode) }.size();
    offset_of_page(pgoff)
        .zip(u64::try_from(size).ok())
        .is_some_and(|(offset, size)| offset < size)
}

/// Drops the folio of the page at `pgoff` of the file of `inode` from its
/// page cache, after it sent the folio to the server when it is dirty. The
/// invalidate lock is held exclusively, before the lock of the folio and the
/// send lock that the drop takes, so no fill or store of the file runs
/// meanwhile.
///
/// # Safety
///
/// `inode` is a live voidport inode, and the caller holds no folio and no
/// lock of its file.
unsafe fn drop_folio(inode: *mut bindings::inode, pgoff: c_ulong) -> Result {
    // SAFETY: the caller promises a live inode, of which it holds no lock.
    let _invalidate = unsafe { Locked::invalidate(inode, Hold::Exclusive) }?;
    // SAFETY: as above, with the invalidate lock held exclusively.
    unsafe { invalidate_page_range(inode, pgoff, pgoff) }
}

/// The folio of the page at `pgoff` of `file`, read from the server into the
/// page cache under the invalidate lock held shared, as a fault fills it.
///
/// # Safety
///
/// `file` is a live voidport file, and the caller holds no folio and no lock
/// of it.
unsafe fn read_cached(file: *mut bindings::file, pgoff: c_ulong) -> Result<ReadCached> {
    // SAFETY: the caller promises a live file, whose inode lives as long, of
    // which it holds no lock.
    let _invalidate = unsafe { Locked::invalidate((*file).f_inode, Hold::Shared) }?;
    // SAFETY: as above, with the invalidate lock held shared.
    unsafe { ReadCached::read(file, pgoff) }
}

unsafe extern "C" fn page_mkwrite(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping of a voidport
    // file, which the mapping has open.
    let file = unsafe { (*(*vmf).__bindgen_anon_1.vma).vm_file };
    // SAFETY: as above.
    if !unsafe { file_handle(file) }.is_some_and(Handle::writes_in_place) {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    }
    // A fatal signal ends the wait for the lock, and the task with it.
    // SAFETY: as above. The inode of an open file lives as long.
    let Ok(_invalidate) = (unsafe { Locked::invalidate((*file).f_inode, Hold::Shared) }) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    // SAFETY: as above.
    unsafe { bindings::filemap_page_mkwrite(vmf) }
}

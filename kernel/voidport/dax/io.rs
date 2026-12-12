// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::{Page, PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::AdmissionDecision;

use super::admission::{nanos_since, RentedMiss};
use super::pin::PinRequest;
use super::{Cover, DaxFile, DaxMount, InodeMapping, PendingExtent, Pinned};
use crate::clock::now;
use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
use crate::file_ops::refresh_size;
use crate::folio::ReadCached;
use crate::handle::file_handle;
use crate::inode::Inode;
use crate::mapping::{Mapping, Tag};
use crate::node::{
    copy_shared, id_of, inode_mount, invalidate_page_range, leave_shared, shared_map_mode,
    size_doubted, DaxOffer, SharedMapMode,
};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope, PagefaultDisabled};
use crate::vfs::{generated, vma_may_write};
use crate::vtable::Table;

static DAX_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        page_mkwrite: Some(crate::file_mapping::page_mkwrite),
        ..pin_init::zeroed()
    });

enum DaxFault {
    Extent(PendingExtent),
    TailCached(ReadCached),
    TailUncached(Page),
    Retry,
    Failed(FaultFailure),
}

type DaxPending = Pending<DaxFault>;

struct Target {
    dax: &'static Arc<DaxMount>,
    file: DaxFile,
    access: WindowAccess,
}

impl Target {
    /// # Safety
    ///
    /// `file` is a live voidport file, which outlives the value.
    unsafe fn of(file: *mut bindings::file, writable_vma: bool) -> Option<Self> {
        // SAFETY: the caller promises a live voidport file, whose inode lives
        // as long.
        let inode = unsafe { (*file).f_inode };
        // SAFETY: as above.
        let dax = unsafe { inode_mount(inode) }.dax()?;
        // SAFETY: as above.
        let handle = unsafe { file_handle(file) }?;
        // SAFETY: as above.
        let (node_id, mapping) = unsafe { (id_of(inode), InodeMapping::of(inode)?) };
        let access = handle.window_access()?;
        // SAFETY: as above.
        let window_shared = access == WindowAccess::Read
            && unsafe { shared_map_mode(inode) } == Some(SharedMapMode::Dax);
        Some(Self {
            dax,
            file: DaxFile {
                node_id,
                handle: handle.id(),
                cover: if handle.leased() {
                    Cover::Lease
                } else {
                    Cover::WindowRecall
                },
                mapping,
                window_shared,
                writable_vma,
            },
            access,
        })
    }

    fn size_unleased(&self) -> bool {
        self.file.cover == Cover::WindowRecall
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait {
    Never,
    ForLock,
    ForMap,
}

enum Reached {
    Extent(Pinned<'static>),
    PastEnd,
    Tail,
    NotReady,
    MapFailed(Error),
}

fn wire_reads_after_map_failure(error: Error) -> bool {
    [crate::errno::eopnotsupp(), ENODEV, ENOSPC, ENOMEM, EIO].contains(&error)
}

/// # Safety
///
/// `file` is the live file of `target`.
unsafe fn reach(
    file: *mut bindings::file,
    target: &Target,
    offset: u64,
    wait: Wait,
) -> Result<Reached> {
    // SAFETY: the caller promises a live file, whose inode lives as long.
    let inode = unsafe { (*file).f_inode };
    let (dax, dax_file, access) = (target.dax, &target.file, target.access);
    let mut retried_einval = false;
    loop {
        let invalidate = match wait {
            // SAFETY: the caller promises a live inode.
            Wait::Never => unsafe { Locked::try_invalidate_shared(inode) },
            Wait::ForLock | Wait::ForMap => {
                // SAFETY: as above.
                Some(unsafe { Locked::invalidate(inode, Hold::Shared) }?)
            }
        };
        let Some(invalidate) = invalidate else {
            return Ok(Reached::NotReady);
        };
        // SAFETY: as above.
        let end = unsafe { size_of(inode) }?;
        if offset >= end {
            return Ok(Reached::PastEnd);
        }
        if !dax.maps(offset, end) {
            return Ok(Reached::Tail);
        }
        if let Some(pinned) = dax.pin_ready(dax_file, offset, end, access) {
            return Ok(Reached::Extent(pinned));
        }
        if wait != Wait::ForMap {
            return Ok(Reached::NotReady);
        }
        let truncations = dax.truncations(dax_file.node_id);
        drop(invalidate);
        let request = PinRequest {
            file: dax_file,
            offset,
            file_end: end,
            access,
            truncations,
        };
        let error = match dax.pin(
            &request,
            |start, end| {
                // SAFETY: as above.
                unsafe { has_cached_pages(inode, start, end) }
            },
            |start, end| {
                // SAFETY: as above, and this task holds no lock of the page cache.
                unsafe { drop_page_cache_range(inode, start, end) }
            },
        ) {
            Ok(pinned) => return Ok(Reached::Extent(pinned)),
            Err(error) => error,
        };
        let truncated = dax.truncations(dax_file.node_id) != truncations;
        if target.size_unleased() && (truncated || error == EINVAL) {
            // SAFETY: as above.
            unsafe { refresh_size(file, true) }?;
            // SAFETY: as above.
            if truncated || unsafe { size_of(inode) }? != end {
                continue;
            }
            if error == EINVAL && !retried_einval {
                retried_einval = true;
                continue;
            }
        } else if truncated {
            continue;
        }
        return Ok(Reached::MapFailed(error));
    }
}

/// # Safety
///
/// `inode` is a live voidport inode.
unsafe fn size_of(inode: *mut bindings::inode) -> Result<u64> {
    // SAFETY: the caller promises a live inode.
    u64::try_from(unsafe { Inode::from_raw(inode) }.size()).map_err(|_| EIO)
}

/// # Safety
///
/// `inode` is a live voidport inode.
unsafe fn has_cached_pages(inode: *mut bindings::inode, start: u64, end: u64) -> bool {
    // SAFETY: the caller promises a live inode, whose mapping lives as long.
    let mapping = unsafe { Mapping::from_raw((*inode).i_mapping) };
    if !mapping.has_pages() {
        return false;
    }
    let Some(last_byte) = end.checked_sub(1).filter(|&last| last >= start) else {
        return false;
    };
    let (Ok(lstart), Ok(lend)) = (
        bindings::loff_t::try_from(start),
        bindings::loff_t::try_from(last_byte),
    ) else {
        return true;
    };
    // SAFETY: as above; `filemap_range_has_page` only queries the mapping's xarray.
    unsafe { bindings::filemap_range_has_page((*inode).i_mapping, lstart, lend) }
}

/// # Safety
///
/// `inode` is a live voidport inode, and the caller holds no lock of its
/// page cache.
unsafe fn drop_page_cache_range(inode: *mut bindings::inode, start: u64, end: u64) -> Result {
    // SAFETY: the caller promises a live inode.
    if !unsafe { has_cached_pages(inode, start, end) } {
        return Ok(());
    }
    // SAFETY: the caller promises a live inode, whose mapping lives as long.
    let mapping = unsafe { Mapping::from_raw((*inode).i_mapping) };
    let Some(last_byte) = end.checked_sub(1).filter(|&last| last >= start) else {
        return Ok(());
    };
    let (lstart, lend) = (
        bindings::loff_t::try_from(start).map_err(|_| EOVERFLOW)?,
        bindings::loff_t::try_from(last_byte).map_err(|_| EOVERFLOW)?,
    );
    let (first, last) = (
        c_ulong::try_from(start >> PAGE_SHIFT).map_err(|_| EOVERFLOW)?,
        c_ulong::try_from(last_byte >> PAGE_SHIFT).map_err(|_| EOVERFLOW)?,
    );
    // SAFETY: as above.
    let _invalidate = unsafe { Locked::invalidate(inode, Hold::Exclusive) }?;
    if mapping.is_tagged(Tag::Dirty) {
        // SAFETY: as above. No store dirties a folio while the invalidate
        // lock is held exclusively.
        to_result(unsafe {
            bindings::filemap_write_and_wait_range((*inode).i_mapping, lstart, lend)
        })?;
    }
    // SAFETY: as above, with the invalidate lock held exclusively.
    unsafe { invalidate_page_range(inode, first, last) }
}

/// # Safety
///
/// `file` is an open voidport file.
pub(crate) unsafe fn shared_offer(file: *mut bindings::file) -> DaxOffer {
    // SAFETY: the caller promises an open voidport file.
    let Some(target) = (unsafe { Target::of(file, false) }) else {
        return DaxOffer::Never;
    };
    if !target.dax.try_reattach() {
        return DaxOffer::Never;
    }
    if target.size_unleased() {
        // SAFETY: as above. The inode of an open file lives as long.
        let recalled = unsafe { inode_mount((*file).f_inode) }
            .session
            .lease
            .receives_recalls();
        // SAFETY: as above.
        if !recalled || unsafe { refresh_size(file, true) }.is_err() {
            return DaxOffer::Never;
        }
    }
    // SAFETY: as above. The inode of an open file lives as long.
    let size = unsafe { Inode::from_raw((*file).f_inode) }.size();
    let page_aligned = u64::try_from(size).is_ok_and(|end| {
        end > 0 && end.is_multiple_of(PAGE_SIZE as u64) && target.dax.maps(0, end)
    });
    if !page_aligned {
        DaxOffer::Never
    } else if target.dax.maps_for(target.access) {
        DaxOffer::Always
    } else {
        DaxOffer::JoinExisting
    }
}

/// # Safety
///
/// `vma` is a new shared mapping of an open voidport file, that
/// `f_op->mmap` is setting up and counted as reaching the bytes of the file
/// through the DAX window. If this returns `Ok(())`, nothing fails after this,
/// and the close of the mapping undoes the count.
pub(crate) unsafe fn attach_shared_mapping(vma: *mut bindings::vm_area_struct) -> Result {
    let pending = DaxPending::new()?;
    // SAFETY: the caller promises a new shared mapping being set up, which is
    // not yet linked into the address space, so nothing else reads its flags.
    unsafe {
        crate::vfs::vma_set_mixedmap_flags(vma);
        DaxPending::attach(vma, pending);
        (*vma).vm_ops = DAX_VM_OPS.get();
    }
    Ok(())
}

unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a live DAX mapping of a voidport file,
    // whose inode lives as long, and which `mmap` counted.
    unsafe {
        DaxPending::open(vma);
        copy_shared((*(*vma).vm_file).f_inode, SharedMapMode::Dax);
    }
}

unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a live DAX mapping of a voidport file,
    // whose inode lives as long, and which `mmap` or `open`
    // counted.
    let inode = unsafe { (*(*vma).vm_file).f_inode };
    // SAFETY: as above.
    if unsafe { leave_shared(inode, SharedMapMode::Dax) } {
        // SAFETY: as above.
        if let Some(dax) = unsafe { inode_mount(inode) }.dax() {
            dax.queue_take_back_idle();
        }
    }
    // SAFETY: as above.
    unsafe { DaxPending::close(vma) };
}

/// # Safety
///
/// `inode` is the live inode of `target`.
unsafe fn claim_pending(
    inode: *mut bindings::inode,
    target: &Target,
    offset: u64,
    pending: PendingExtent,
) -> Option<Pinned<'static>> {
    // SAFETY: the caller promises a live inode.
    let _invalidate = unsafe { Locked::try_invalidate_shared(inode) }?;
    // SAFETY: as above.
    let end = unsafe { size_of(inode) }.ok()?;
    if offset >= end {
        return None;
    }
    target
        .dax
        .claim_pending(pending, &target.file, offset, end, target.access)
}

/// # Safety
///
/// `inode` is the live inode of `target`.
unsafe fn is_tail(inode: *mut bindings::inode, target: &Target, offset: u64) -> bool {
    // SAFETY: the caller promises a live inode.
    let Some(_invalidate) = (unsafe { Locked::try_invalidate_shared(inode) }) else {
        return false;
    };
    // SAFETY: as above.
    unsafe { size_of(inode) }.is_ok_and(|end| offset < end && !target.dax.maps(offset, end))
}

/// # Safety
///
/// `file` is a live voidport file, and the caller holds no folio and no lock
/// of it.
unsafe fn read_tail_cached(file: *mut bindings::file, pgoff: c_ulong) -> Result<ReadCached> {
    // SAFETY: the caller promises a live file, whose inode lives as long, of
    // which it holds no lock.
    let _invalidate = unsafe { Locked::invalidate((*file).f_inode, Hold::Shared) }?;
    // SAFETY: as above, with the invalidate lock held shared.
    unsafe { ReadCached::read(file, pgoff) }
}

unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a DAX mapping of a
    // voidport file, which the mapping has open, and holds the lock of the
    // mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above.
    let (file, pending, writable_vma) =
        unsafe { ((*vma).vm_file, DaxPending::of(vma), vma_may_write(vma)) };
    // SAFETY: as above.
    let (Some(target), Some(offset)) = (
        unsafe { Target::of(file, writable_vma) },
        offset_of_page(pgoff),
    ) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    // SAFETY: as above. The inode of an open file lives as long.
    let inode = unsafe { (*file).f_inode };
    let fault = Fault::current(pgoff);
    if let Some(prepared) = pending.take(&fault) {
        match prepared {
            DaxFault::Extent(extent) => {
                // SAFETY: as above.
                if let Some(pinned) = unsafe { claim_pending(inode, &target, offset, extent) } {
                    // SAFETY: as above.
                    return unsafe { insert(vmf, &pinned, offset) };
                }
            }
            DaxFault::TailCached(read) => {
                // SAFETY: as above.
                if unsafe { is_tail(inode, &target, offset) } {
                    // SAFETY: as above.
                    let mapped = unsafe { bindings::filemap_fault(vmf) };
                    drop(read);
                    return mapped;
                }
                drop(read);
            }
            DaxFault::TailUncached(page) => {
                // SAFETY: as above.
                if unsafe { is_tail(inode, &target, offset) } {
                    // SAFETY: as above.
                    return unsafe { insert_page(vmf, &page) };
                }
                drop(page);
            }
            DaxFault::Retry => {}
            DaxFault::Failed(failure) => return failure.reason(),
        }
    }
    // SAFETY: as above.
    if !unsafe { size_doubted(inode) } {
        // SAFETY: as above.
        match unsafe { reach(file, &target, offset, Wait::Never) } {
            // SAFETY: as above.
            Ok(Reached::Extent(pinned)) => return unsafe { insert(vmf, &pinned, offset) },
            Ok(Reached::Tail) if !target.size_unleased() => {
                // SAFETY: as above. This page is strictly past all DAX extents
                // and the handle is leased.
                return unsafe { bindings::filemap_fault(vmf) };
            }
            Ok(Reached::NotReady | Reached::Tail) => {}
            Ok(Reached::PastEnd) if target.size_unleased() => {}
            Ok(Reached::PastEnd | Reached::MapFailed(_)) | Err(_) => {
                return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
            }
        }
    }
    let wait = FaultWait::of(flags);
    if wait == FaultWait::Refused {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let _scope = NoFsScope::enter();
    let _signals = FatalSignalsOnly::enter();
    // SAFETY: as above.
    let reached = || unsafe {
        refresh_size(file, target.size_unleased())
            .and_then(|()| reach(file, &target, offset, Wait::ForMap))
    };
    if wait == FaultWait::LockReleased {
        let Ok(room) = DaxPending::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        let prepare = || match reached() {
            Ok(Reached::Extent(pinned)) => match pinned.into_pending() {
                Some(extent) => DaxFault::Extent(extent),
                None => DaxFault::Retry,
            },
            Ok(Reached::Tail) if !target.size_unleased() => {
                // SAFETY: as above, and the fault lock has been released.
                match unsafe { read_tail_cached(file, pgoff) } {
                    Ok(read) => DaxFault::TailCached(read),
                    Err(error) if error == ENOMEM => DaxFault::Failed(FaultFailure::OutOfMemory),
                    Err(_) => DaxFault::Failed(FaultFailure::Unserved),
                }
            }
            Ok(Reached::Tail) if !writable_vma => {
                // SAFETY: as above, and the fault holds no folio.
                match unsafe { crate::direct::read_page(file, offset) } {
                    Ok(Some(page)) => DaxFault::TailUncached(page),
                    Ok(None) => DaxFault::Failed(FaultFailure::Unserved),
                    Err(unreadable) => DaxFault::Failed(FaultFailure::from(unreadable)),
                }
            }
            Ok(Reached::MapFailed(error)) | Err(error) if error == ENOMEM => {
                DaxFault::Failed(FaultFailure::OutOfMemory)
            }
            Ok(Reached::PastEnd | Reached::Tail | Reached::NotReady | Reached::MapFailed(_))
            | Err(_) => DaxFault::Failed(FaultFailure::Unserved),
        };
        // SAFETY: as above, and the fault may release its lock. The work
        // reaches only the file, its inode, and the DAX mount.
        return unsafe {
            DaxPending::work_with_lock_released(pending, vmf, file, (fault, room), prepare)
        };
    }
    match reached() {
        // SAFETY: as above.
        Ok(Reached::Extent(pinned)) => unsafe { insert(vmf, &pinned, offset) },
        Ok(Reached::Tail) if !target.size_unleased() => {
            // SAFETY: as above. This page is strictly past all DAX extents and
            // the handle is leased.
            unsafe { bindings::filemap_fault(vmf) }
        }
        Ok(Reached::Tail) if !writable_vma => {
            // SAFETY: as above, and the fault holds no folio.
            match unsafe { crate::direct::read_page(file, offset) } {
                // SAFETY: as above.
                Ok(Some(page)) => unsafe { insert_page(vmf, &page) },
                Ok(None) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
                Err(unreadable) => FaultFailure::from(unreadable).reason(),
            }
        }
        Ok(Reached::MapFailed(error)) | Err(error) if error == ENOMEM => {
            FaultFailure::OutOfMemory.reason()
        }
        Ok(Reached::PastEnd | Reached::Tail | Reached::NotReady | Reached::MapFailed(_))
        | Err(_) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
    }
}

/// # Safety
///
/// `vmf` is a live fault in a DAX mapping of the file, which holds the lock
/// of the mapping.
unsafe fn insert(
    vmf: *mut bindings::vm_fault,
    pinned: &Pinned<'_>,
    offset: u64,
) -> bindings::vm_fault_t {
    let Some(pfn) = pinned.pfn_at(offset) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    // SAFETY: the caller promises a live fault that holds the lock of its
    // `VM_MIXEDMAP` mapping, and the extent of the page frame stays mapped
    // while it is pinned.
    unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        bindings::vmf_insert_mixed(fault.vma, fault.address, pfn)
    }
}

/// # Safety
///
/// `vmf` is a live fault in a `VM_MIXEDMAP` mapping of the file, which holds
/// the lock of the mapping.
unsafe fn insert_page(vmf: *mut bindings::vm_fault, page: &Page) -> bindings::vm_fault_t {
    // SAFETY: the caller promises a live fault holding the lock of its
    // `VM_MIXEDMAP` mapping, and `page` is a valid allocated page.
    let err = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        bindings::vm_insert_page(fault.vma, fault.address, page.as_ptr())
    };
    if err == ENOMEM.to_errno() {
        bindings::vm_fault_reason_VM_FAULT_OOM
    } else if err < 0 && err != EBUSY.to_errno() {
        bindings::vm_fault_reason_VM_FAULT_SIGBUS
    } else {
        bindings::vm_fault_reason_VM_FAULT_NOPAGE
    }
}

pub(crate) enum DaxFallback {
    Tail,
    Direct,
}

pub(crate) enum DaxRead {
    Ended(usize),
    Tail(usize),
    Stopped(usize),
    Rented { copied: usize, miss: RentedMiss },
}

impl DaxRead {
    pub(crate) fn finish(
        self,
        read_rest: impl FnOnce(DaxFallback) -> Result<isize>,
    ) -> Result<isize> {
        let (copied, rest) = match self {
            Self::Ended(copied) => return isize::try_from(copied).map_err(|_| EOVERFLOW),
            Self::Tail(copied) => (copied, read_rest(DaxFallback::Tail)),
            Self::Stopped(copied) => (copied, read_rest(DaxFallback::Direct)),
            Self::Rented { copied, miss } => {
                let rest = read_rest(DaxFallback::Direct);
                let served = rest
                    .as_ref()
                    .ok()
                    .and_then(|&rest| u64::try_from(rest).ok());
                if let Some(bytes) = served {
                    miss.served(bytes);
                }
                (copied, rest)
            }
        };
        let copied = isize::try_from(copied).map_err(|_| EOVERFLOW)?;
        match rest {
            Ok(rest) => copied.checked_add(rest).ok_or(EOVERFLOW),
            Err(_after_the_bytes_the_read_returns) if copied > 0 => Ok(copied),
            Err(error) => Err(error),
        }
    }
}

enum ExtentRead {
    Copied(usize),
    AtEnd,
    Tail,
    Unmapped,
    Rented(RentedMiss),
    Retry,
}

/// # Safety
///
/// `iocb` is a live request on a voidport file, and `to` its destination.
pub(crate) unsafe fn read_iter(
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
) -> Result<DaxRead> {
    // SAFETY: the caller promises a live request on a voidport file.
    let file = unsafe { (*iocb).ki_filp };
    // SAFETY: as above.
    let Some(target) =
        (unsafe { Target::of(file, false) }).filter(|target| !target.size_unleased())
    else {
        return Ok(DaxRead::Stopped(0));
    };
    let mut done = 0;
    let mut retried = false;
    loop {
        // SAFETY: the caller promises a live destination.
        let wanted = unsafe { crate::direct::count_of(to) };
        if wanted == 0 {
            return Ok(DaxRead::Ended(done));
        }
        // SAFETY: the caller promises a live request.
        match unsafe { read_extent(iocb, to, &target, wanted) } {
            Ok(ExtentRead::Copied(copied)) => {
                done += copied;
                retried = false;
            }
            Ok(ExtentRead::Retry) if retried => return Ok(DaxRead::Stopped(done)),
            Ok(ExtentRead::Retry) => retried = true,
            Ok(ExtentRead::AtEnd) => return Ok(DaxRead::Ended(done)),
            Ok(ExtentRead::Tail) => return Ok(DaxRead::Tail(done)),
            Ok(ExtentRead::Unmapped) => return Ok(DaxRead::Stopped(done)),
            Ok(ExtentRead::Rented(miss)) => {
                return Ok(DaxRead::Rented { copied: done, miss });
            }
            Err(error) if done == 0 => return Err(error),
            Err(_after_the_bytes_the_read_returns) => return Ok(DaxRead::Ended(done)),
        }
    }
}

/// # Safety
///
/// As [`read_iter`].
unsafe fn read_extent(
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
    target: &Target,
    wanted: usize,
) -> Result<ExtentRead> {
    // SAFETY: the caller promises a live request on a voidport file.
    let file = unsafe { (*iocb).ki_filp };
    // SAFETY: the caller promises a live request.
    let position = u64::try_from(unsafe { (*iocb).ki_pos }).map_err(|_| EINVAL)?;
    // SAFETY: as above.
    let reached = match unsafe { reach(file, target, position, Wait::ForLock) }? {
        Reached::NotReady => {
            let node_id = target.file.node_id;
            if target.dax.admit_miss(node_id) == AdmissionDecision::Rent {
                return Ok(ExtentRead::Rented(target.dax.rent(node_id)));
            }
            // SAFETY: as above.
            let bought = unsafe { reach(file, target, position, Wait::ForMap) }?;
            if matches!(bought, Reached::Extent(_)) {
                target.dax.bought(node_id);
            }
            bought
        }
        reached => reached,
    };
    let mut pinned = match reached {
        Reached::Extent(pinned) => pinned,
        Reached::PastEnd => return Ok(ExtentRead::AtEnd),
        Reached::Tail => return Ok(ExtentRead::Tail),
        Reached::NotReady => return Ok(ExtentRead::Unmapped),
        Reached::MapFailed(error) if wire_reads_after_map_failure(error) => {
            target.dax.record_map_fallback(target.file.node_id);
            return Ok(ExtentRead::Unmapped);
        }
        Reached::MapFailed(error) => return Err(error),
    };
    let (bytes, readable) = pinned.bytes_at(position).ok_or(EIO)?;
    let chunk = readable.min(wanted);
    let faults_fail = PagefaultDisabled::enter();
    let started = now();
    // SAFETY: the extent maps `readable` bytes of the file from `bytes` on
    // while it is pinned, and the caller promises a live destination. A
    // fault on the destination fails the copy of the rest at once.
    let copied = unsafe { bindings::_copy_to_iter(bytes.cast(), chunk, to) };
    let copy_nanos = nanos_since(started);
    drop(faults_fail);
    if let Some(copied_bytes) = u64::try_from(copied).ok().filter(|&bytes| bytes > 0) {
        pinned.record_copy(copied_bytes, copy_nanos);
    }
    drop(pinned);
    if copied > 0 {
        // SAFETY: the caller promises a live request. A copy is at most
        // `readable` bytes, which the size of a file bounds.
        unsafe { (*iocb).ki_pos += copied as bindings::loff_t };
        return Ok(ExtentRead::Copied(copied));
    }
    if kernel::current!().signal_pending() {
        return Err(ERESTARTSYS);
    }
    // SAFETY: the caller promises a live destination, and this task holds
    // no pin and no lock that a fault on it could wait for.
    let not_faulted = unsafe { generated::fault_in_iov_iter_writeable(to, chunk) };
    if not_faulted == chunk {
        return Err(EFAULT);
    }
    Ok(ExtentRead::Retry)
}

// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::{Page, PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::AdmissionDecision;
use voidport_transport::clock::now;
use voidport_transport::pages::{page_folio, put_folio};
use voidport_transport::task::{NoFsScope, PagefaultDisabled};

use super::admission::{nanos_since, RentedMiss};
use super::pin::PinRequest;
use super::{Cover, DaxFile, DaxMount, InodeMapping, PendingExtent, Pinned};
use crate::fault::pending::{Fault, Pending};
use crate::fault::{offset_of_page, FaultFailure, FaultWait};
use crate::file_ops::{refresh_size, refresh_size_with};
use crate::folio::ReadCached;
use crate::handle::file_handle;
use crate::mapping::Tag;
use crate::node::{DaxOffer, SharedMapMode, VoidportInode};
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
    TailUncached { generation: u64, page: Page },
    ImmutablePage(Page),
    Retry,
    Failed(FaultFailure),
}

type DaxPending = Pending<DaxFault>;

#[derive(Clone, Copy)]
struct Target<'a> {
    dax: &'a Arc<DaxMount>,
    file: DaxFile,
    access: WindowAccess,
    generation: u64,
}

impl<'a> Target<'a> {
    /// # Safety
    ///
    /// `file` is a live voidport file of `inode` for `'a`.
    unsafe fn of(
        inode: VoidportInode<'a>,
        file: *mut bindings::file,
        writable_vma: bool,
    ) -> Option<Self> {
        let dax = inode.mount().dax()?;
        // SAFETY: the caller promises a live voidport file for `'a`.
        let handle = unsafe { file_handle(file) }?;
        // SAFETY: `inode` is live for `'a`.
        let mapping = unsafe { InodeMapping::of(inode.raw())? };
        let access = handle.window_access()?;
        let window_shared =
            access == WindowAccess::Read && inode.shared_map_mode() == Some(SharedMapMode::Dax);
        let binding = handle.live_binding();
        Some(Self {
            dax,
            file: DaxFile {
                node_id: binding.node_id,
                handle: binding.handle_id,
                cover: if !binding.pages.bypasses_page_cache() {
                    Cover::Lease
                } else {
                    Cover::WindowRecall
                },
                mapping,
                window_shared,
                writable_vma,
            },
            access,
            generation: binding.generation,
        })
    }

    fn dax_eligible(&self, inode: VoidportInode<'_>) -> bool {
        let inode_gen = inode.session_generation();
        if self.file.node_id != inode.id() || self.generation != inode_gen {
            return false;
        }
        !inode.mount().options().immutable
            || inode.session().serving_generation() == Some(inode_gen)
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

enum Reached<'a> {
    Extent(Pinned<'a>),
    PastEnd,
    Tail,
    NotReady,
    MapFailed(Error),
}

fn wire_reads_after_map_failure(error: Error) -> bool {
    [
        voidport_transport::errno::eopnotsupp(),
        ENODEV,
        ENOSPC,
        ENOMEM,
        EIO,
    ]
    .contains(&error)
}

/// # Safety
///
/// `file` is the live file of `inode` and `target`.
unsafe fn reach<'a>(
    inode: VoidportInode<'a>,
    file: *mut bindings::file,
    target: &Target<'a>,
    offset: u64,
    wait: Wait,
    fatal_only: bool,
) -> Result<Reached<'a>> {
    let mut retried_einval = false;
    loop {
        let (dax, access) = (target.dax, target.access);
        let invalidate = match wait {
            Wait::Never => inode.try_invalidate_shared(),
            Wait::ForLock | Wait::ForMap => Some(inode.invalidate_shared()?),
        };
        let Some(invalidate) = invalidate else {
            return Ok(Reached::NotReady);
        };
        let end = size_of(inode)?;
        if offset >= end {
            return Ok(Reached::PastEnd);
        }
        if !dax.maps(offset, end) {
            return Ok(Reached::Tail);
        }
        if let Some(pinned) = dax.pin_ready(inode, &target.file, offset, end, access) {
            return Ok(Reached::Extent(pinned));
        }
        if wait != Wait::ForMap {
            return Ok(Reached::NotReady);
        }
        let truncations = dax.truncations(inode);
        drop(invalidate);
        let request = PinRequest {
            inode,
            file: &target.file,
            offset,
            file_end: end,
            access,
            truncations,
            fatal_only,
        };
        let error = match dax.pin(
            &request,
            |start, end| has_cached_pages(inode, start, end),
            |start, end| drop_page_cache_range(inode, start, end),
        ) {
            Ok(pinned) => return Ok(Reached::Extent(pinned)),
            Err(error) => error,
        };
        let truncated = dax.truncations(inode) != truncations;
        if target.size_unleased() && (truncated || error == EINVAL) {
            // SAFETY: the caller promises `file` is live for `inode`.
            unsafe { refresh_size_with(inode, file, true, fatal_only) }?;
            if truncated || size_of(inode)? != end {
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

fn size_of(inode: VoidportInode<'_>) -> Result<u64> {
    u64::try_from(inode.size()).map_err(|_| EIO)
}

fn has_cached_pages(inode: VoidportInode<'_>, start: u64, end: u64) -> bool {
    let mapping = inode.mapping();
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
    // SAFETY: `mapping` is live for `inode`; `filemap_range_has_page` only
    // queries the mapping's xarray.
    unsafe { bindings::filemap_range_has_page(mapping.as_ptr(), lstart, lend) }
}

fn drop_page_cache_range(inode: VoidportInode<'_>, start: u64, end: u64) -> Result {
    if !has_cached_pages(inode, start, end) {
        return Ok(());
    }
    let mapping = inode.mapping();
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
    let exclusive = inode.invalidate_exclusive()?;
    if mapping.is_tagged(Tag::Dirty) {
        // SAFETY: `mapping` is live and `exclusive` holds `invalidate_lock`,
        // so no store dirties a folio meanwhile.
        to_result(unsafe {
            bindings::filemap_write_and_wait_range(mapping.as_ptr(), lstart, lend)
        })?;
    }
    exclusive.invalidate_page_range(first, last)
}

/// # Safety
///
/// `file` is an open voidport file of `inode`.
pub(crate) unsafe fn shared_offer(inode: VoidportInode<'_>, file: *mut bindings::file) -> DaxOffer {
    // SAFETY: the caller promises an open voidport file of `inode`.
    let Some(target) = (unsafe { Target::of(inode, file, false) }) else {
        return DaxOffer::Never;
    };
    if !target.dax_eligible(inode) {
        return DaxOffer::Never;
    }
    if !target.dax.try_reattach() {
        return DaxOffer::Never;
    }
    if target.size_unleased() {
        let recalled = inode.session().lease.receives_recalls();
        // SAFETY: as above.
        if !recalled || unsafe { refresh_size(inode, file, true) }.is_err() {
            return DaxOffer::Never;
        }
    }
    let page_aligned = u64::try_from(inode.size()).is_ok_and(|end| {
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
/// `vma` is a live DAX mapping of an open voidport file.
unsafe fn tracks_uncached_tail(vma: *const bindings::vm_area_struct) -> bool {
    // SAFETY: the caller promises a live mapping of an open voidport file.
    unsafe {
        !vma_may_write(vma) && file_handle((*vma).vm_file).is_some_and(|handle| !handle.leased())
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
        if tracks_uncached_tail(vma) {
            VoidportInode::from_file((*vma).vm_file).enter_uncached_mapping();
        }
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
        let inode = VoidportInode::from_file((*vma).vm_file);
        inode.copy_shared(SharedMapMode::Dax);
        if tracks_uncached_tail(vma) {
            inode.enter_uncached_mapping();
        }
    }
}

unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a live DAX mapping of a voidport file,
    // whose inode lives as long, and which `mmap` or `open` counted.
    let (inode, uncached_tail) = unsafe {
        (
            VoidportInode::from_file((*vma).vm_file),
            tracks_uncached_tail(vma),
        )
    };
    if uncached_tail {
        inode.leave_uncached_mapping();
    }
    if inode.leave_shared(SharedMapMode::Dax) {
        if let Some(dax) = inode.mount().dax() {
            dax.queue_take_back_idle();
        }
    }
    // SAFETY: as above.
    unsafe { DaxPending::close(vma) };
}

fn claim_pending<'a>(
    inode: VoidportInode<'a>,
    target: &Target<'a>,
    offset: u64,
    pending: PendingExtent,
) -> Option<Pinned<'a>> {
    let _invalidate = inode.try_invalidate_shared()?;
    let end = size_of(inode).ok()?;
    if offset >= end {
        return None;
    }
    target
        .dax
        .claim_pending(inode, pending, &target.file, offset, end, target.access)
}

fn is_tail_locked(inode: VoidportInode<'_>, target: &Target<'_>, offset: u64) -> bool {
    size_of(inode).is_ok_and(|end| {
        offset < end && !target.dax.maps_or_covers(target.file.node_id, offset, end)
    })
}

/// # Safety
///
/// `vmf` is a live fault in a DAX mapping of `inode`, holding the lock of the
/// mapping.
unsafe fn fault_tail_cached(
    vmf: *mut bindings::vm_fault,
    inode: VoidportInode<'_>,
    target: &Target<'_>,
    offset: u64,
) -> bindings::vm_fault_t {
    // SAFETY: the caller upholds the contract of this function.
    let mapped = unsafe { bindings::filemap_fault(vmf) };
    if mapped & bindings::vm_fault_reason_VM_FAULT_LOCKED == 0
        || is_tail_locked(inode, target, offset)
    {
        return mapped;
    }
    // SAFETY: `filemap_fault` returned `VM_FAULT_LOCKED`, so `(*vmf).page` is
    // a locked, referenced page owned by this fault.
    unsafe {
        let page = (*vmf).page;
        (*vmf).page = core::ptr::null_mut();
        if !page.is_null() {
            let folio = page_folio(page);
            bindings::folio_unlock(folio);
            put_folio(folio);
        }
    }
    bindings::vm_fault_reason_VM_FAULT_NOPAGE
}

/// # Safety
///
/// `file` is a live voidport file of `inode`, and the caller holds no folio
/// and no lock of it.
unsafe fn read_tail_cached(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    pgoff: c_ulong,
) -> Result<ReadCached> {
    let _invalidate = inode.invalidate_shared()?;
    // SAFETY: `file` is live and this task holds the invalidate lock shared.
    unsafe { ReadCached::read(file, pgoff) }
}

/// # Safety
///
/// `file` is a live voidport file of `inode`, and the caller may sleep.
unsafe fn reach_fault<'a>(
    inode: VoidportInode<'a>,
    file: *mut bindings::file,
    target: &Target<'a>,
    offset: u64,
) -> Result<Reached<'a>> {
    // SAFETY: the caller promises a live file of `inode`.
    unsafe {
        refresh_size_with(inode, file, target.size_unleased(), true)?;
        reach(inode, file, target, offset, Wait::ForMap, true)
    }
}

/// # Safety
///
/// `file` is a live voidport file of `inode`, and the caller holds no folio of it.
unsafe fn prepare_immutable_page(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    offset: u64,
) -> DaxFault {
    // SAFETY: the caller upholds the contract of this function.
    match unsafe { crate::direct::read_page(inode, file, offset) } {
        Ok(Some(page)) => DaxFault::ImmutablePage(page),
        Ok(None) => DaxFault::Failed(FaultFailure::Unserved),
        Err(unreadable) => DaxFault::Failed(FaultFailure::from(unreadable)),
    }
}

/// # Safety
///
/// `vmf` is a live fault in a `VM_MIXEDMAP` mapping of `file` (a live voidport
/// file of `inode`), holding the mapping lock and no folio of it.
unsafe fn insert_immutable_page(
    vmf: *mut bindings::vm_fault,
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    offset: u64,
) -> bindings::vm_fault_t {
    // SAFETY: the caller promises a live voidport file of `inode` and holds no folio.
    match unsafe { crate::direct::read_page(inode, file, offset) } {
        // SAFETY: the caller promises a live fault holding the mapping lock.
        Ok(Some(page)) => unsafe { insert_page(vmf, &page) },
        Ok(None) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
        Err(unreadable) => FaultFailure::from(unreadable).reason(),
    }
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
    let (file, pending, writable_vma, inode) = unsafe {
        let file = (*vma).vm_file;
        (
            file,
            DaxPending::of(vma),
            vma_may_write(vma),
            VoidportInode::from_file(file),
        )
    };
    // SAFETY: as above.
    let (Some(target), Some(offset)) = (
        unsafe { Target::of(inode, file, writable_vma) },
        offset_of_page(pgoff),
    ) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    let wait = FaultWait::of(flags);
    let fault = Fault::current(pgoff);
    if let Some(prepared) = pending.take(&fault) {
        match prepared {
            DaxFault::Extent(extent) => {
                if target.dax_eligible(inode) {
                    if let Some(pinned) = claim_pending(inode, &target, offset, extent) {
                        // SAFETY: as above.
                        return unsafe { insert(vmf, &pinned, offset) };
                    }
                }
            }
            DaxFault::TailCached(read) => {
                let tail = inode
                    .try_invalidate_shared()
                    .is_some_and(|_invalidate| is_tail_locked(inode, &target, offset));
                if tail {
                    // SAFETY: as above.
                    let mapped = unsafe { fault_tail_cached(vmf, inode, &target, offset) };
                    drop(read);
                    return mapped;
                }
                drop(read);
            }
            DaxFault::TailUncached { generation, page } => {
                let invalidate = if wait == FaultWait::Refused {
                    inode.try_invalidate_shared()
                } else {
                    inode.invalidate_shared().ok()
                };
                if let Some(_invalidate) = invalidate {
                    if inode.uncached_generation() == generation
                        && is_tail_locked(inode, &target, offset)
                    {
                        // SAFETY: as above.
                        return unsafe { insert_page(vmf, &page) };
                    }
                }
                drop(page);
            }
            DaxFault::ImmutablePage(page) => {
                // SAFETY: as above.
                return unsafe { insert_page(vmf, &page) };
            }
            DaxFault::Retry => {}
            DaxFault::Failed(failure) => return failure.reason(),
        }
    }
    if !target.dax_eligible(inode) {
        if !inode.mount().options().immutable || writable_vma {
            return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
        }
        if wait == FaultWait::Refused {
            return bindings::vm_fault_reason_VM_FAULT_RETRY;
        }
        let _scope = NoFsScope::enter();
        if wait == FaultWait::LockReleased {
            let Ok(room) = DaxPending::room() else {
                return FaultFailure::OutOfMemory.reason();
            };
            let prepare = || {
                // SAFETY: as above, and the fault holds no folio.
                unsafe { prepare_immutable_page(inode, file, offset) }
            };
            // SAFETY: as above, and the fault may release its lock. The work
            // reaches only the file and its inode.
            return unsafe {
                DaxPending::work_with_lock_released(pending, vmf, file, (fault, room), prepare)
            };
        }
        // SAFETY: as above, and the fault holds no folio.
        return unsafe { insert_immutable_page(vmf, inode, file, offset) };
    }
    if !inode.size_doubted() {
        // SAFETY: as above.
        match unsafe { reach(inode, file, &target, offset, Wait::Never, true) } {
            // SAFETY: as above.
            Ok(Reached::Extent(pinned)) => return unsafe { insert(vmf, &pinned, offset) },
            Ok(Reached::Tail) if !target.size_unleased() => {
                // SAFETY: as above. This page is strictly past all DAX extents
                // and the handle is leased.
                return unsafe { fault_tail_cached(vmf, inode, &target, offset) };
            }
            Ok(Reached::NotReady | Reached::Tail) => {}
            Ok(Reached::PastEnd) if target.size_unleased() => {}
            Ok(Reached::PastEnd | Reached::MapFailed(_)) | Err(_) => {
                return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
            }
        }
    }
    if wait == FaultWait::Refused {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let _scope = NoFsScope::enter();
    if wait == FaultWait::LockReleased {
        let Ok(room) = DaxPending::room() else {
            return FaultFailure::OutOfMemory.reason();
        };
        let prepare = || {
            // SAFETY: as above.
            match unsafe { reach_fault(inode, file, &target, offset) } {
                Ok(Reached::Extent(pinned)) => match pinned.into_pending() {
                    Some(extent) => DaxFault::Extent(extent),
                    None => DaxFault::Retry,
                },
                Ok(Reached::Tail) if !target.size_unleased() => {
                    // SAFETY: as above, and the fault lock has been released.
                    match unsafe { read_tail_cached(inode, file, pgoff) } {
                        Ok(read) => DaxFault::TailCached(read),
                        Err(error) if error == ENOMEM => {
                            DaxFault::Failed(FaultFailure::OutOfMemory)
                        }
                        Err(_) => DaxFault::Failed(FaultFailure::Unserved),
                    }
                }
                Ok(Reached::Tail) if !writable_vma => match inode.invalidate_shared() {
                    Ok(_invalidate) => {
                        let generation = inode.uncached_generation();
                        // SAFETY: as above, and the fault holds no folio.
                        match unsafe { crate::direct::read_page(inode, file, offset) } {
                            Ok(Some(page)) => DaxFault::TailUncached { generation, page },
                            Ok(None) => DaxFault::Failed(FaultFailure::Unserved),
                            Err(unreadable) => DaxFault::Failed(FaultFailure::from(unreadable)),
                        }
                    }
                    Err(_) => DaxFault::Failed(FaultFailure::Unserved),
                },
                Ok(Reached::MapFailed(_))
                    if inode.mount().options().immutable
                        && !writable_vma
                        && !target.dax_eligible(inode) =>
                {
                    // SAFETY: as above, and the fault holds no folio.
                    unsafe { prepare_immutable_page(inode, file, offset) }
                }
                Ok(Reached::MapFailed(error)) | Err(error) if error == ENOMEM => {
                    DaxFault::Failed(FaultFailure::OutOfMemory)
                }
                Ok(
                    Reached::PastEnd | Reached::Tail | Reached::NotReady | Reached::MapFailed(_),
                )
                | Err(_) => DaxFault::Failed(FaultFailure::Unserved),
            }
        };
        // SAFETY: as above, and the fault may release its lock. The work
        // reaches only the file, its inode, and the DAX mount.
        return unsafe {
            DaxPending::work_with_lock_released(pending, vmf, file, (fault, room), prepare)
        };
    }
    // SAFETY: as above.
    match unsafe { reach_fault(inode, file, &target, offset) } {
        // SAFETY: as above.
        Ok(Reached::Extent(pinned)) => unsafe { insert(vmf, &pinned, offset) },
        Ok(Reached::Tail) if !target.size_unleased() => {
            // SAFETY: as above. This page is strictly past all DAX extents and
            // the handle is leased.
            unsafe { fault_tail_cached(vmf, inode, &target, offset) }
        }
        Ok(Reached::Tail) if !writable_vma => {
            let Ok(_invalidate) = inode.invalidate_shared() else {
                return FaultFailure::Unserved.reason();
            };
            if !is_tail_locked(inode, &target, offset) {
                return bindings::vm_fault_reason_VM_FAULT_NOPAGE;
            }
            // SAFETY: as above, and the fault holds no folio.
            match unsafe { crate::direct::read_page(inode, file, offset) } {
                // SAFETY: as above.
                Ok(Some(page)) => unsafe { insert_page(vmf, &page) },
                Ok(None) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
                Err(unreadable) => FaultFailure::from(unreadable).reason(),
            }
        }
        Ok(Reached::MapFailed(_))
            if inode.mount().options().immutable
                && !writable_vma
                && !target.dax_eligible(inode) =>
        {
            // SAFETY: as above, and the fault holds no folio.
            unsafe { insert_immutable_page(vmf, inode, file, offset) }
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

pub(crate) enum DaxRead<'a> {
    Ended(usize),
    Tail(usize),
    Stopped(usize),
    Rented { copied: usize, miss: RentedMiss<'a> },
}

impl DaxRead<'_> {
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

enum ExtentRead<'a> {
    Copied(usize),
    AtEnd,
    Tail,
    Unmapped,
    Rented(RentedMiss<'a>),
    Retry,
}

/// # Safety
///
/// `iocb` is a live request on a voidport file of `inode`, and `to` its
/// destination.
pub(crate) unsafe fn read_iter<'a>(
    inode: VoidportInode<'a>,
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
) -> Result<DaxRead<'a>> {
    // SAFETY: the caller promises a live request on a voidport file.
    let file = unsafe { (*iocb).ki_filp };
    // SAFETY: as above.
    let Some(target) = (unsafe { Target::of(inode, file, false) })
        .filter(|target| !target.size_unleased() && target.dax_eligible(inode))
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
        match unsafe { read_extent(inode, iocb, to, &target, wanted) } {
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
unsafe fn read_extent<'a>(
    inode: VoidportInode<'a>,
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
    target: &Target<'a>,
    wanted: usize,
) -> Result<ExtentRead<'a>> {
    // SAFETY: the caller promises a live request on a voidport file.
    let file = unsafe { (*iocb).ki_filp };
    // SAFETY: the caller promises a live request.
    let position = u64::try_from(unsafe { (*iocb).ki_pos }).map_err(|_| EINVAL)?;
    // SAFETY: as above.
    let reached = match unsafe { reach(inode, file, target, position, Wait::ForLock, false) }? {
        Reached::NotReady => {
            let node_id = target.file.node_id;
            if target.dax.admit_miss(node_id) == AdmissionDecision::Rent {
                return Ok(ExtentRead::Rented(target.dax.rent(node_id)));
            }
            // SAFETY: as above.
            let bought = unsafe { reach(inode, file, target, position, Wait::ForMap, false) }?;
            if matches!(bought, Reached::Extent(_)) {
                target.dax.bought(target.file.node_id);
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
        Reached::MapFailed(_)
            if inode.mount().options().immutable && !target.dax_eligible(inode) =>
        {
            return Ok(ExtentRead::Unmapped);
        }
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

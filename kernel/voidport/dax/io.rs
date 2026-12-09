// SPDX-License-Identifier: GPL-2.0

//! Reads and shared mappings of the files of a mount through its DAX window.
//!
//! A shared mapping maps the page frames of the extents, which show the pages
//! of the host, so a store on either side shows on the other one at once. A
//! fault that finds its extent ready inserts the page frame under the lock of
//! the mapping and sends no request. One that does not releases that lock,
//! has the server map an extent, and retries, which then finds it ready. A
//! fault always maps the range of its byte into the window.
//!
//! A read copies from an extent that maps its next byte. At a byte no extent
//! maps, the admission of the mount ([`super::admission`]) decides whether
//! the read maps the range of the byte into the window, or the server reads
//! the rest of it. A read whose map fails has the server read the rest of it
//! too, since the window failed and not the file, and the file rents its
//! misses again until it paid the price of another buy. A fault whose map
//! fails fails.
//!
//! The host fails an access past the end of the file, so the guest reaches
//! no byte of an extent past the size of the inode: a fault there fails, a
//! read ends there, and a truncation takes the extents past the new size back
//! before the server truncates the file. An extent maps only whole pages of a
//! file, so the server reads the bytes of a last page that is not whole, and a
//! fault there fails.
//!
//! A read reaches the window only through a handle of a file that the server
//! leases, so a recall takes the extents of the file back before the host
//! changes its size. A shared mapping reaches it through any handle: through
//! one of a file the server does not lease, such as one another session opens
//! too, the server sends a window recall before it cuts the file
//! ([`super::Cover::WindowRecall`]), and since another session may change the
//! size meanwhile, the size is asked from the server before the window is
//! offered and before a fault past the end of the file fails. Before an
//! extent of a file is mapped, the page cache of the file is dropped, so no
//! folio from before a store through the extent is read.

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::AdmissionDecision;

use super::admission::{nanos_since, RentedMiss};
use super::{Cover, DaxFile, DaxMount, InodeMapping, Pinned};
use crate::clock::now;
use crate::fault::{offset_of_page, retry_with_lock_released, FaultWait};
use crate::file_ops::refresh_size;
use crate::handle::file_handle;
use crate::inode::Inode;
use crate::mapping::{Mapping, Tag};
use crate::node::{
    copy_shared, id_of, inode_mount, invalidate_pages, leave_shared, shared_map_mode, size_doubted,
    write_back_all, DaxOffer, SharedMapMode,
};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope, PagefaultDisabled};
use crate::vfs::generated;
use crate::vtable::Table;

static DAX_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        ..pin_init::zeroed()
    });

/// The DAX window of the mount of an open file, and what an extent maps of
/// the file through its handle.
struct Target {
    dax: &'static Arc<DaxMount>,
    file: DaxFile,
    access: WindowAccess,
}

impl Target {
    /// `None` when the mount has no DAX window, and for a handle through
    /// which the server maps nothing.
    ///
    /// # Safety
    ///
    /// `file` is a live voidport file, which outlives the value.
    unsafe fn of(file: *mut bindings::file) -> Option<Self> {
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
            },
            access,
        })
    }

    /// Whether the size of the file may change behind the inode, since the
    /// server does not lease the file to the session.
    fn size_unleased(&self) -> bool {
        self.file.cover == Cover::WindowRecall
    }
}

/// What a read or a fault waits for to reach its extent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// It reaches only an extent that is ready, and none while a task holds
    /// the invalidate lock of the file exclusively or waits to, for a fault
    /// that holds the lock of its mapping.
    Never,
    /// It reaches only an extent that is ready, once it holds the invalidate
    /// lock of the file.
    ForLock,
    /// It has the server map an extent that is not ready.
    ForMap,
}

/// What a read or a fault reaches at a byte of a file.
enum Reached {
    /// The extent of the byte, pinned.
    Extent(Pinned<'static>),
    /// The byte lies at or past the end of the file.
    PastEnd,
    /// The byte lies in the last page of the file, which is not whole, so
    /// no extent maps it.
    Tail,
    /// The extent of the byte is not ready, and the caller does not wait.
    NotReady,
    /// The pin that waited for the extent of the byte to be mapped failed
    /// with this error.
    MapFailed(Error),
}

/// Whether a read whose map failed with `error` reads the rest over the wire,
/// which still works: the device maps nothing for reading only
/// (`EOPNOTSUPP`), is being removed (`ENODEV`), the host had no room for the
/// map (`ENOSPC`, `ENOMEM`), or failed it (`EIO`).
fn wire_reads_after_map_failure(error: Error) -> bool {
    [crate::errno::eopnotsupp(), ENODEV, ENOSPC, ENOMEM, EIO].contains(&error)
}

/// Pins the extent of the byte at `offset` of the file of `target`. The size
/// is read and a ready extent is pinned under the invalidate lock of `inode`
/// held shared, so that no truncation comes between the check of the size
/// and the pin. A truncation then waits until the pin is dropped. One that
/// maps an extent drops the page cache of the file first, and waits for the
/// server with the invalidate lock released, so that a truncation or a write
/// waiting for the lock holds up no other read or fault meanwhile. A
/// truncation that began since the size was read makes it read the size
/// again, since the take-back of that truncation may have passed the extent
/// the map adds. For a file the server does not lease, another session may
/// cut the file behind the inode, so the size is asked from the server again
/// after a truncation began, and after the server refused the map with
/// `EINVAL`, which the server returns for a range past the end of the file.
/// The call then tries the byte again when the size changed, and once also
/// when it did not, since the file may have been cut and grown back to the
/// same size between the map and the read of the size.
///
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
        let truncations = dax.truncations();
        drop(invalidate);
        // SAFETY: as above, and this task holds no lock of the page cache.
        unsafe { drop_page_cache(inode) }?;
        let error = match dax.pin(dax_file, offset, end, access, truncations) {
            Ok(pinned) => return Ok(Reached::Extent(pinned)),
            Err(error) => error,
        };
        let truncated = dax.truncations() != truncations;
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

/// The size `inode` shows.
///
/// # Safety
///
/// `inode` is a live voidport inode.
unsafe fn size_of(inode: *mut bindings::inode) -> Result<u64> {
    // SAFETY: the caller promises a live inode.
    u64::try_from(unsafe { Inode::from_raw(inode) }.size()).map_err(|_| EIO)
}

/// Drops every folio of the file of `inode` from its page cache, after it
/// sent the dirty ones to the server, under the invalidate lock held
/// exclusively, so no folio from before a store through an extent is read
/// after it.
///
/// # Safety
///
/// `inode` is a live voidport inode, and the caller holds no lock of its
/// page cache.
unsafe fn drop_page_cache(inode: *mut bindings::inode) -> Result {
    // SAFETY: the caller promises a live inode, whose mapping lives as long.
    let mapping = unsafe { Mapping::from_raw((*inode).i_mapping) };
    if !mapping.has_pages() {
        return Ok(());
    }
    // SAFETY: as above.
    let _invalidate = unsafe { Locked::invalidate(inode, Hold::Exclusive) }?;
    if mapping.is_tagged(Tag::Dirty) {
        // SAFETY: as above. No store dirties a folio while the invalidate
        // lock is held exclusively.
        unsafe { write_back_all(inode) }?;
    }
    // SAFETY: as above, with the invalidate lock held exclusively.
    unsafe { invalidate_pages(inode) }
}

/// How the DAX window is offered to a new shared mapping of `file`, when the
/// mount has a window, the file is not empty, ends at a page boundary and the
/// window maps the whole file:
///
/// * [`DaxOffer::Always`] when the window maps a range for the access of the
///   handle.
/// * [`DaxOffer::JoinExisting`] otherwise, to join another shared mapping of
///   the file that uses the window. The server then has the file open for
///   writing and maps a range of the file for reading, also on a device that
///   does not map ranges for reading only.
///
/// Any other file gets [`DaxOffer::Never`]. A shared mapping of such a file
/// reaches the bytes through the page cache when the server leases the file,
/// and otherwise through reads from the server as each page faults, as
/// [`crate::file_mapping::mmap`] describes. Neither shows what a mapping of
/// the extents stores. A file that the server does not lease is offered the
/// window only on a mount that receives recalls from the server, since the
/// server revokes the ranges of a session that it cannot recall before it
/// shrinks the file, and only after the server sent the size of the file.
///
/// # Safety
///
/// `file` is an open voidport file.
pub(crate) unsafe fn shared_offer(file: *mut bindings::file) -> DaxOffer {
    // SAFETY: the caller promises an open voidport file.
    let Some(target) = (unsafe { Target::of(file) }) else {
        return DaxOffer::Never;
    };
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

/// Makes a new shared mapping a mapping of page frames of the extents of its
/// file.
///
/// # Safety
///
/// `vma` is a new shared mapping of an open voidport file, that
/// `f_op->mmap` is setting up and counted as reaching the bytes of the file
/// through the DAX window. Nothing fails after this, and the close of the
/// mapping undoes the count.
pub(crate) unsafe fn attach_shared_mapping(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the caller promises a new shared mapping being set up.
    unsafe {
        crate::vfs::vma_set_pfnmap_flags(vma);
        (*vma).vm_ops = DAX_VM_OPS.get();
    }
}

/// A copy of a mapping of page frames of the extents maps them as the
/// mapping does.
unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a live DAX mapping of a voidport file,
    // whose inode lives as long, and which `mmap` counted.
    unsafe { copy_shared((*(*vma).vm_file).f_inode, SharedMapMode::Dax) };
}

/// A mapping of page frames of the extents that is closed no longer maps
/// them. Once no shared mapping of the file maps them, the extents of the
/// file covered by window recalls are taken back, off the path of the close.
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
}

/// A fault past the end of the file fails. The size is asked from the server
/// first when a recall or a lapse let the host change it, or, for a file the
/// server does not lease, when the fault reaches no ready extent; a retry asks
/// again only while it is still doubted. A fault whose extent is not ready, or
/// whose file has its invalidate lock held exclusively or awaited, releases
/// the lock of its mapping before it waits, when it may release it.
unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a DAX mapping of a
    // voidport file, which the mapping has open, and holds the lock of the
    // mapping.
    let (vma, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        (fault.vma, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above.
    let file = unsafe { (*vma).vm_file };
    // SAFETY: as above.
    let (Some(target), Some(offset)) = (unsafe { Target::of(file) }, offset_of_page(pgoff)) else {
        return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
    };
    // SAFETY: as above. The inode of an open file lives as long.
    let inode = unsafe { (*file).f_inode };
    // SAFETY: as above.
    if !unsafe { size_doubted(inode) } {
        // SAFETY: as above.
        match unsafe { reach(file, &target, offset, Wait::Never) } {
            // SAFETY: as above.
            Ok(Reached::Extent(pinned)) => return unsafe { insert(vmf, &pinned, offset) },
            Ok(Reached::NotReady) => {}
            Ok(Reached::PastEnd | Reached::Tail) if target.size_unleased() => {}
            Ok(Reached::PastEnd | Reached::Tail | Reached::MapFailed(_)) | Err(_) => {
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
        // SAFETY: as above, and the fault may release its lock. The retry,
        // which keeps its lock, asks again for what this did not reach.
        return unsafe { retry_with_lock_released(vmf, file, || drop(reached())) };
    }
    match reached() {
        // SAFETY: as above.
        Ok(Reached::Extent(pinned)) => unsafe { insert(vmf, &pinned, offset) },
        Ok(Reached::PastEnd | Reached::Tail | Reached::NotReady | Reached::MapFailed(_))
        | Err(_) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
    }
}

/// Inserts the page frame of the page at `offset` of the file, in `pinned`,
/// into the mapping of `vmf`.
///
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
    // mapping, which is a shared mapping of page frames, and the extent of
    // the page frame stays mapped while it is pinned.
    unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        generated::vmf_insert_pfn(fault.vma, fault.address, pfn)
    }
}

/// How a read through the DAX window ended.
pub(crate) enum DaxRead {
    /// It read this many bytes, which end the read: it reached the end of
    /// the file or of the destination, or failed after them.
    Ended(usize),
    /// It read this many bytes and stopped before a byte that it does not
    /// read through the window, from which the server reads the rest.
    Stopped(usize),
    /// It read this many bytes and stopped before a byte that no extent
    /// maps, whose read the admission rents: the server reads the rest, and
    /// the rent of `miss` is recorded once it did.
    Rented { copied: usize, miss: RentedMiss },
}

impl DaxRead {
    /// The length the whole read returns, with `read_rest` reading the rest
    /// after a read that stopped. An error of `read_rest` after some bytes
    /// returns those bytes.
    pub(crate) fn finish(self, read_rest: impl FnOnce() -> Result<isize>) -> Result<isize> {
        let (copied, rest) = match self {
            Self::Ended(copied) => return isize::try_from(copied).map_err(|_| EOVERFLOW),
            Self::Stopped(copied) => (copied, read_rest()),
            Self::Rented { copied, miss } => {
                let rest = read_rest();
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

/// How far a read through one extent got.
enum ExtentRead {
    Copied(usize),
    /// The position is at or past the end of the file.
    AtEnd,
    /// No extent maps the byte at the position, and none will for this read.
    Unmapped,
    /// No extent maps the byte at the position, and the admission rents it.
    Rented(RentedMiss),
    /// The destination was not mapped, and is now: the copy is tried again.
    Retry,
}

/// Reads into `to` from the position of `iocb` through the DAX window. It
/// stops at once when the mount has no window, the server does not lease the
/// file or maps nothing of it, at a byte no extent maps whose read the admission rents, at a
/// byte whose map failed as `wire_reads_after_map_failure` tells, and
/// when the window cannot hold the source and the destination at once, such
/// as a window whose one extent is read into a mapping of itself, whose fault
/// takes the extent of the source back. It fails only when it read no byte.
///
/// Each extent is pinned under the invalidate lock held shared, and the bytes
/// are copied with the lock released and faults on the destination failing
/// at once, so the copy never waits with an extent pinned. A destination that
/// is not mapped, such as a mapping of the same file, is faulted in with
/// neither the pin nor a lock held, and the extent is pinned again for the
/// next copy: a truncation that waits for the extent, while holding the
/// invalidate lock that the fault needs, takes the extent back meanwhile. A
/// signal ends the read before the destination is faulted in.
///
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
    let Some(target) = (unsafe { Target::of(file) }).filter(|target| !target.size_unleased())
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
            Ok(ExtentRead::Unmapped) => return Ok(DaxRead::Stopped(done)),
            Ok(ExtentRead::Rented(miss)) => {
                return Ok(DaxRead::Rented { copied: done, miss });
            }
            Err(error) if done == 0 => return Err(error),
            Err(_after_the_bytes_the_read_returns) => return Ok(DaxRead::Ended(done)),
        }
    }
}

/// Copies into `to` the bytes of the file from the position of `iocb` on, up
/// to `wanted` bytes, the end of the file and the end of the range of the
/// extent, moves the position past them and tells how many it copied. At a
/// byte no extent maps, the admission decides: a buy maps the range of the
/// byte and copies from it, and a rent tells the caller that the server reads
/// the rest, as a buy whose map failed as `wire_reads_after_map_failure`
/// tells does, which starts the rent of the file over. When it copied none,
/// since the destination is not mapped, it faults the destination in with
/// the extent unpinned and tells the caller to try again: `ERESTARTSYS`
/// when a signal is pending, and `EFAULT` when not a byte of the destination
/// could be faulted in.
///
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
        Reached::Tail | Reached::NotReady => return Ok(ExtentRead::Unmapped),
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

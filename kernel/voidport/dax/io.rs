// SPDX-License-Identifier: GPL-2.0

//! Reads and shared mappings of the files of a mount through its DAX window.
//!
//! A shared mapping maps the page frames of the slots, which show the pages
//! of the host, so a store on either side shows on the other one at once. A
//! fault that finds its slot ready inserts the page frame under the lock of
//! the mapping and sends no request. One that does not releases that lock,
//! has the server map the slot, and retries, which then finds it ready.
//!
//! The host fails an access past the end of the file, so the guest reaches
//! no byte of a slot past the size of the inode: a fault there fails, a read
//! ends there, and a truncation takes the slots past the new size back
//! before the server truncates the file. A slot maps only the whole pages of
//! a file, so the page cache reads the bytes of a last page that is not
//! whole, and a fault there fails.

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use voidport_proto::ops::dax::WindowAccess;

use super::{DaxFile, DaxMount, InodeMapping, Pinned};
use crate::file_ops::refresh_size;
use crate::handle::file_handle;
use crate::inode::Inode;
use crate::node::{id_of, inode_mount, size_doubted};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::vfs::generated;
use crate::vtable::Table;

static DAX_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        fault: Some(fault),
        ..pin_init::zeroed()
    });

/// The DAX window of the mount of an open file, and what a slot maps of the
/// file through its handle.
struct Target {
    dax: &'static DaxMount,
    file: DaxFile,
    access: WindowAccess,
    leased: bool,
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
        Some(Self {
            dax,
            file: DaxFile {
                node_id,
                handle: handle.id(),
                mapping,
            },
            access: handle.window_access()?,
            leased: handle.leased(),
        })
    }
}

/// Whether a read or a fault waits until the server mapped its slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wait {
    /// It reaches only a slot that is ready.
    Never,
    /// It has the server map a slot that is not ready.
    ForMap,
}

/// What a read or a fault reaches at a byte of a file.
enum Reached {
    /// The slot of the byte, pinned.
    Slot(Pinned<'static>),
    /// The byte lies at or past the end of the file.
    PastEnd,
    /// The byte lies in the last page of the file, which is not whole, so
    /// no slot maps it.
    Tail,
    /// The slot of the byte is not ready, and the caller does not wait.
    NotReady,
}

/// Pins the slot of the byte at `offset` of the file of `target`, under the
/// invalidate lock of `inode` held shared, so that no truncation comes
/// between the check of the size and the pin. A truncation then waits until
/// the pin is dropped.
///
/// # Safety
///
/// `inode` is the live inode of the file of `target`.
unsafe fn reach(
    inode: *mut bindings::inode,
    target: &Target,
    offset: u64,
    wait: Wait,
) -> Result<Reached> {
    // SAFETY: the caller promises a live inode.
    let _invalidate = unsafe { Locked::invalidate(inode, Hold::Shared) }?;
    // SAFETY: as above.
    let end = u64::try_from(unsafe { Inode::from_raw(inode) }.size()).map_err(|_| EIO)?;
    if offset >= end {
        return Ok(Reached::PastEnd);
    }
    let (dax, file, access) = (target.dax, &target.file, target.access);
    if !dax.maps(offset, end) {
        return Ok(Reached::Tail);
    }
    Ok(match wait {
        Wait::ForMap => Reached::Slot(dax.pin(file, offset, end, access)?),
        Wait::Never => match dax.pin_ready(file, offset, end, access) {
            Some(pinned) => Reached::Slot(pinned),
            None => Reached::NotReady,
        },
    })
}

/// Makes a new shared mapping of a file of a mount with a DAX window a
/// mapping of page frames of its slots, when the file has a whole page and
/// the window maps a range for the access of the handle. Returns whether it
/// did.
///
/// # Safety
///
/// `desc` is the live description of a new mapping of an open voidport file.
pub(crate) unsafe fn shared_mapping(desc: *mut bindings::vm_area_desc) -> bool {
    // SAFETY: the caller upholds the contract of this function.
    let file = unsafe { (*desc).file };
    // SAFETY: as above.
    let Some(target) = (unsafe { Target::of(file) }) else {
        return false;
    };
    // SAFETY: as above. The inode of an open file lives as long.
    let size = unsafe { Inode::from_raw((*file).f_inode) }.size();
    let page_aligned = u64::try_from(size).is_ok_and(|end| {
        end > 0 && end.is_multiple_of(PAGE_SIZE as u64) && target.dax.maps(0, end)
    });
    // SAFETY: as above.
    let shared = unsafe { crate::compat::maps_shared(desc) };
    if !shared || !page_aligned || !target.dax.maps_for(target.access) {
        return false;
    }
    // SAFETY: as above.
    unsafe {
        crate::compat::set_pfnmap_flags(desc);
        (*desc).vm_ops = DAX_VM_OPS.get();
    }
    true
}

/// The byte offset in the file of the page at `pgoff`.
fn offset_of_page(pgoff: c_ulong) -> Option<u64> {
    u64::try_from(pgoff).ok()?.checked_mul(PAGE_SIZE as u64)
}

/// A fault past the end of the file fails. The size is asked from the server
/// first when a recall or a lapse let the host change it, and for a file the
/// server does not lease, whose size the host changes at any time; a retry
/// does not ask again.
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
    let retried = flags & bindings::fault_flag_FAULT_FLAG_TRIED != 0;
    let unleased_first_try = !target.leased && !retried;
    // SAFETY: as above.
    if !unleased_first_try && !unsafe { size_doubted(inode) } {
        // SAFETY: as above.
        match unsafe { reach(inode, &target, offset, Wait::Never) } {
            // SAFETY: as above.
            Ok(Reached::Slot(pinned)) => return unsafe { insert(vmf, &pinned, offset) },
            Ok(Reached::NotReady) => {}
            Ok(Reached::PastEnd | Reached::Tail) | Err(_) => {
                return bindings::vm_fault_reason_VM_FAULT_SIGBUS;
            }
        }
    }
    if flags & bindings::fault_flag_FAULT_FLAG_RETRY_NOWAIT != 0 {
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    let _scope = NoFsScope::enter();
    let _signals = FatalSignalsOnly::enter();
    // SAFETY: as above.
    let reached = || unsafe {
        refresh_size(file, unleased_first_try)
            .and_then(|()| reach(inode, &target, offset, Wait::ForMap))
    };
    if flags & bindings::fault_flag_FAULT_FLAG_ALLOW_RETRY != 0 && !retried {
        // SAFETY: as above. The reference keeps the file open once the lock,
        // and with it the mapping, is released, and the fault returns
        // `VM_FAULT_RETRY` once it released the lock.
        unsafe {
            bindings::get_file(file);
            crate::vfs::release_fault_lock(vmf);
        }
        let retry_asks_again_on_failure = reached();
        drop(retry_asks_again_on_failure);
        // SAFETY: the reference taken above.
        unsafe { bindings::fput(file) };
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    match reached() {
        // SAFETY: as above.
        Ok(Reached::Slot(pinned)) => unsafe { insert(vmf, &pinned, offset) },
        Ok(Reached::PastEnd | Reached::Tail | Reached::NotReady) | Err(_) => {
            bindings::vm_fault_reason_VM_FAULT_SIGBUS
        }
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
    // mapping, which is a shared mapping of page frames, and the slot of the
    // page frame stays mapped while it is pinned.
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
    /// It read this many bytes and stopped before a byte that the window
    /// does not map, from which the page cache reads the rest.
    Stopped(usize),
}

impl DaxRead {
    /// The length the whole read returns, with `read_rest` reading the rest
    /// through the page cache after a read that stopped, and returning how
    /// many bytes it read or a negative errno. An error of `read_rest` after
    /// some bytes returns those bytes.
    pub(crate) fn finish(self, read_rest: impl FnOnce() -> isize) -> Result<isize> {
        match self {
            Self::Ended(copied) => isize::try_from(copied).map_err(|_| EOVERFLOW),
            Self::Stopped(copied) => {
                let copied = isize::try_from(copied).map_err(|_| EOVERFLOW)?;
                let rest = read_rest();
                if rest < 0 && copied > 0 {
                    Ok(copied)
                } else {
                    copied.checked_add(rest).ok_or(EOVERFLOW)
                }
            }
        }
    }
}

/// How far a read through one slot got.
enum SlotRead {
    Copied(usize),
    /// The position is at or past the end of the file.
    AtEnd,
    /// No slot maps the byte at the position.
    Unmapped,
}

/// Reads into `to` from the position of `iocb` through the DAX window. It
/// stops at once when the mount has no window or the server maps nothing
/// of the file, and it fails only when it read no byte.
///
/// Each slot is pinned under the invalidate lock held shared, and the bytes
/// are copied with the lock released, so a fault of the copy on a mapping of
/// the same file does not wait for the lock behind a truncation.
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
    let Some(target) = (unsafe { Target::of(file) }) else {
        return Ok(DaxRead::Stopped(0));
    };
    // SAFETY: as above. The inode of an open file lives as long.
    let inode = unsafe { (*file).f_inode };
    let mut done = 0;
    loop {
        // SAFETY: the caller promises a live destination.
        let wanted = unsafe { crate::direct::count_of(to) };
        if wanted == 0 {
            return Ok(DaxRead::Ended(done));
        }
        // SAFETY: the caller promises a live request, and its inode is live.
        match unsafe { read_slot(iocb, to, inode, &target, wanted) } {
            Ok(SlotRead::Copied(copied)) => done += copied,
            Ok(SlotRead::AtEnd) => return Ok(DaxRead::Ended(done)),
            Ok(SlotRead::Unmapped) => return Ok(DaxRead::Stopped(done)),
            Err(error) if error == crate::errno::eopnotsupp() => {
                return Ok(DaxRead::Stopped(done));
            }
            Err(error) if done == 0 => return Err(error),
            Err(_after_the_bytes_the_read_returns) => return Ok(DaxRead::Ended(done)),
        }
    }
}

/// Copies into `to` the bytes of the file from the position of `iocb` on, up
/// to `wanted` bytes, the end of the file and the end of the range of the
/// slot, moves the position past them and tells how many it copied. `EFAULT`
/// when it copied none of them.
///
/// # Safety
///
/// As [`read_iter`], with `inode` the inode of the file of the request.
unsafe fn read_slot(
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
    inode: *mut bindings::inode,
    target: &Target,
    wanted: usize,
) -> Result<SlotRead> {
    // SAFETY: the caller promises a live request.
    let position = u64::try_from(unsafe { (*iocb).ki_pos }).map_err(|_| EINVAL)?;
    // SAFETY: the caller promises that `inode` is the live inode of the file.
    let pinned = match unsafe { reach(inode, target, position, Wait::ForMap) }? {
        Reached::Slot(pinned) => pinned,
        Reached::PastEnd => return Ok(SlotRead::AtEnd),
        Reached::Tail | Reached::NotReady => return Ok(SlotRead::Unmapped),
    };
    let (bytes, readable) = pinned.bytes_at(position).ok_or(EIO)?;
    // SAFETY: the slot maps `readable` bytes of the file from `bytes` on
    // while it is pinned, and the caller promises a live destination.
    let copied = unsafe { bindings::_copy_to_iter(bytes.cast(), readable.min(wanted), to) };
    drop(pinned);
    if copied == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the caller promises a live request. A copy is at most
    // `readable` bytes, which the size of a file bounds.
    unsafe { (*iocb).ki_pos += copied as bindings::loff_t };
    Ok(SlotRead::Copied(copied))
}

// SPDX-License-Identifier: GPL-2.0

//! A store marks its folio dirty under the invalidate lock of the file held
//! shared, so no folio turns dirty while a write or an invalidation holds it
//! exclusively. Writeback acquires no invalidate lock: a write sends the dirty
//! folios of its range under it. Writeback does not lock a folio while it
//! waits for the connection, and a folio under writeback remains in the page
//! cache, where the send looks it up.
//!
//! A task that no signal can reach, such as the flusher, never waits for a
//! session: a folio it finds no session for is dirty again, and the wait
//! happens in fsync, msync or close, which a fatal signal ends.

use core::ops::{ControlFlow, Range};

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;

use crate::ahead::Change;
use crate::connection::Data;
use crate::folio::{extent, Folio};
use crate::handle::{file_handle, Handle};
use crate::inode::Inode;
use crate::node::{
    copy_shared, enter_shared_mapping, inode_mount, leave_shared, refresh, session_and_id,
    size_doubted, streams, writers, SessionWrite, SharedMapMode,
};
use crate::ops::Unserved;
use crate::part::{Part, Step};
use crate::rwsem::{Hold, Locked};
use crate::task::{current_killable, FatalSignalsOnly, NoFsScope};
use crate::vfs::status;
use crate::vtable::Table;
use crate::wire::Caller;
use crate::write::send_until_written;

static FILE_VM_OPS: Table<bindings::vm_operations_struct> =
    Table::new(bindings::vm_operations_struct {
        open: Some(open),
        close: Some(close),
        fault: Some(fault),
        map_pages: Some(map_pages),
        page_mkwrite: Some(page_mkwrite),
        ..pin_init::zeroed()
    });

/// The server stores the access time, so the mapping changes no time of the
/// file. A shared mapping of a file of a mount with a DAX window maps the
/// pages of the host through the window when [`crate::dax::shared_offer`]
/// offers it. Any other shared mapping shows and changes the cached pages of
/// its file, so it fails for a file the server opened without a lease, and
/// while a shared mapping of the file maps the pages of the host. A private
/// mapping of such a file starts from the pages cached since the open, which
/// dropped the pages cached before it, since the mapping lock held here
/// leaves no room to wait for the server.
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
    if unsafe { crate::compat::vma_maps_shared(vma) } {
        // SAFETY: as above.
        let (offer, handle) = unsafe { (crate::dax::shared_offer(file), file_handle(file)) };
        let allows_pagecache = handle.is_none_or(|handle| handle.pages().allows_shared_mapping());
        // SAFETY: as above. The inode of an open file lives as long. Nothing
        // fails after the count, and the close of the mapping undoes it.
        let mode = unsafe { enter_shared_mapping((*file).f_inode, offer, allows_pagecache) }?;
        if mode == SharedMapMode::Dax {
            // SAFETY: as above, and the mapping is counted as reaching the
            // bytes of the file through the window.
            unsafe { crate::dax::attach_shared_mapping(vma) };
            return Ok(());
        }
    }
    // SAFETY: as above.
    unsafe { (*vma).vm_ops = FILE_VM_OPS.get() };
    Ok(())
}

/// A copy of a shared mapping reaches the bytes of the file through the page
/// cache, as the mapping does.
unsafe extern "C" fn open(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a live mapping of a voidport file,
    // whose inode lives as long, and which `mmap` counted when it is shared.
    unsafe {
        if crate::compat::vma_maps_shared(vma) {
            copy_shared((*(*vma).vm_file).f_inode, SharedMapMode::PageCache);
        }
    }
}

/// A shared mapping that is closed no longer reaches the bytes of the file.
unsafe extern "C" fn close(vma: *mut bindings::vm_area_struct) {
    // SAFETY: the mapping code passes a live mapping of a voidport file,
    // whose inode lives as long, and which `mmap` or `open` counted when it
    // is shared.
    unsafe {
        if crate::compat::vma_maps_shared(vma) {
            leave_shared((*(*vma).vm_file).f_inode, SharedMapMode::PageCache);
        }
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
/// the folio of its page first, so it reads the page from the server. A
/// fault that may release its lock releases it for the request, as a fault
/// that reads from the server does.
unsafe extern "C" fn fault(vmf: *mut bindings::vm_fault) -> bindings::vm_fault_t {
    // SAFETY: the fault code passes a live fault in a mapping of a voidport
    // file, which the mapping has open, and holds the lock of the mapping.
    let (file, flags, pgoff) = unsafe {
        let fault = &(*vmf).__bindgen_anon_1;
        ((*fault.vma).vm_file, (*vmf).flags, fault.pgoff)
    };
    // SAFETY: as above. The inode of an open file lives as long.
    let inode = unsafe { (*file).f_inode };
    // SAFETY: as above.
    let stale = unsafe { crate::dax::writes_bypass_page_cache(inode) };
    // SAFETY: as above.
    if !stale && !unsafe { size_doubted(inode) } {
        // SAFETY: as above.
        return unsafe { bindings::filemap_fault(vmf) };
    }
    if flags & bindings::fault_flag_FAULT_FLAG_RETRY_NOWAIT != 0 {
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
    let may_release = flags & bindings::fault_flag_FAULT_FLAG_ALLOW_RETRY != 0
        && flags & bindings::fault_flag_FAULT_FLAG_TRIED == 0;
    if may_release {
        // SAFETY: as above. The reference keeps the file open once the lock,
        // and with it the mapping, is released, and the fault returns
        // `VM_FAULT_RETRY` once it released the lock.
        unsafe {
            bindings::get_file(file);
            crate::vfs::release_fault_lock(vmf);
        }
        // The retry, which keeps its lock, refreshes and drops again what
        // this did not, and fails the fault when that fails.
        let _retry_does_it_again_on_failure = fresh();
        // SAFETY: the reference taken above.
        unsafe { bindings::fput(file) };
        return bindings::vm_fault_reason_VM_FAULT_RETRY;
    }
    match fresh() {
        // SAFETY: as above.
        Ok(()) => unsafe { bindings::filemap_fault(vmf) },
        Err(_) => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
    }
}

/// Drops the folio of the page at `pgoff` of the file of `inode` from its
/// page cache, after it sent the folio to the server when it is dirty. The
/// invalidate lock is held exclusively, before the lock of the folio and the
/// send lock that the drop takes, so no fill or store of the file runs
/// meanwhile. The streams of the file end before and after, since a stream
/// that read meanwhile may have read the page from before.
///
/// # Safety
///
/// `inode` is a live voidport inode, and the caller holds no folio and no
/// lock of its file.
unsafe fn drop_folio(inode: *mut bindings::inode, pgoff: c_ulong) -> Result {
    // SAFETY: the caller promises a live inode, of which it holds no lock.
    let _invalidate = unsafe { Locked::invalidate(inode, Hold::Exclusive) }?;
    // SAFETY: as above.
    let streams = unsafe { streams(inode) };
    streams.end(Change::WholeNode);
    // SAFETY: as above, with the invalidate lock held exclusively.
    let dropped = to_result(unsafe {
        bindings::invalidate_inode_pages2_range((*inode).i_mapping, pgoff, pgoff)
    });
    streams.end(Change::WholeNode);
    dropped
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

pub(crate) unsafe extern "C" fn writepages(
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
) -> c_int {
    // SAFETY: writeback passes a live mapping of a voidport inode.
    let inode = unsafe { Inode::from_raw((*mapping).host) };
    let mut run: Option<Range<u64>> = None;
    let mut error = 0;
    let mut folio = core::ptr::null_mut();
    loop {
        // SAFETY: the mapping and the control are live, and `folio` is null
        // or the folio the iteration returned last.
        folio = unsafe { bindings::writeback_iter(mapping, wbc, folio, &mut error) };
        if folio.is_null() {
            break;
        }
        error = 0;
        // The size is read under the lock of the folio, which a store holds
        // while it dirties the folio, so the size covers every byte that the
        // store found inside the file, also after the file grew.
        let Ok(size) = u64::try_from(inode.size()) else {
            // SAFETY: the iteration returns the folio locked and no longer
            // dirty, and it stays dirty for a later writeback.
            unsafe {
                bindings::folio_redirty_for_writepage(wbc, folio);
                bindings::folio_unlock(folio);
            }
            error = EIO.to_errno();
            continue;
        };
        // SAFETY: as above.
        let extent = unsafe { extent(folio) };
        if extent.start >= size {
            // The truncation that moved the end of the file drops it.
            // SAFETY: as above.
            unsafe { bindings::folio_unlock(folio) };
            continue;
        }
        // SAFETY: as above. Writeback leaves the folio in the page cache.
        unsafe {
            bindings::__folio_start_writeback(folio, false);
            bindings::folio_unlock(folio);
        }
        let end = extent.end.min(size);
        match run.take() {
            // The count of bytes of a Write has 32 bits.
            Some(previous)
                if previous.end == extent.start && u32::try_from(end - previous.start).is_ok() =>
            {
                run = Some(previous.start..end);
            }
            previous => {
                if let Some(previous) = previous {
                    // SAFETY: the folios of the run are under writeback.
                    error = unsafe { send_run(mapping, wbc, previous) };
                }
                run = Some(extent.start..end);
            }
        }
    }
    // SAFETY: as above.
    let last = run.map_or(0, |run| unsafe { send_run(mapping, wbc, run) });
    if error == 0 {
        last
    } else {
        error
    }
}

/// Sends the bytes `run` of the folios under writeback, and ends their
/// writeback. A folio that was not sent, as [`unsent`] decides, is dirty
/// again.
///
/// # Safety
///
/// `mapping` is a live mapping of a voidport inode, `wbc` is the control of
/// the writeback, and every folio of `run` is under writeback.
unsafe fn send_run(
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
    run: Range<u64>,
) -> c_int {
    // SAFETY: the promises of the caller hold.
    let sent = unsafe { write_back((*mapping).host, run.clone()) };
    let mut at = run.start;
    while at < run.end {
        // SAFETY: as above. Every folio of the run remains in the page cache
        // under writeback, so each is found.
        let Ok(folio) = (unsafe { Folio::cached(mapping, at) }) else {
            break;
        };
        // SAFETY: the folio is under writeback, which blocks truncation and
        // ends here, once.
        unsafe {
            if sent.is_err_and(unsent) {
                bindings::folio_redirty_for_writepage(wbc, folio.as_ptr());
            }
            bindings::folio_end_writeback(folio.as_ptr());
        }
        at = folio.extent().end;
    }
    match sent {
        Err(error) if error == EAGAIN => 0,
        sent => status(sent),
    }
}

/// Whether a send that failed with `error` left its bytes to a later one: a
/// fatal signal ended it, or it found no session in a task that no signal can
/// reach.
fn unsent(error: Error) -> bool {
    error == ERESTARTSYS || error == EAGAIN
}

/// Sends a dirty folio before an invalidation drops it from the page cache.
/// A folio that was not sent, as [`unsent`] decides, remains, dirty, and fails
/// the invalidation.
///
/// An invalidation locks the folio before it unmaps it and unlocks it once it
/// has dropped it, so no store marks it dirty again before then.
pub(crate) unsafe extern "C" fn launder_folio(folio: *mut bindings::folio) -> c_int {
    // SAFETY: the invalidation passes a locked folio of a voidport mapping.
    // The lock leaves it in the page cache while it is sent.
    unsafe {
        if !bindings::folio_clear_dirty_for_io(folio) {
            return 0;
        }
        let inode = (*bindings::folio_mapping(folio)).host;
        let Ok(size) = u64::try_from(Inode::from_raw(inode).size()) else {
            return EIO.to_errno();
        };
        let extent = extent(folio);
        if extent.start >= size {
            return 0;
        }
        match write_back(inode, extent.start..extent.end.min(size)) {
            Err(error) if unsent(error) => {
                bindings::folio_mark_dirty(folio);
                error.to_errno()
            }
            _ => 0,
        }
    }
}

/// Sends the bytes `range` of the file of `inode` from its folios, through a
/// handle of the file that writes in place, until `write::next` ends the
/// write. An error of a send that [`unsent`] does not leave to a later one
/// goes to the mapping.
///
/// # Safety
///
/// `inode` is a live voidport inode, and every folio of `range` remains in its
/// page cache: it is under writeback, or locked by this task.
unsafe fn write_back(inode: *mut bindings::inode, range: Range<u64>) -> Result {
    let _signals = FatalSignalsOnly::enter();
    let unserved = match current_killable() {
        Some(_) => Unserved::Waits,
        None => Unserved::Fails,
    };
    // SAFETY: `inode` is live, as the caller ensures.
    let (presented_inode, writer) = unsafe { (Inode::from_raw(inode), writers(inode).first()) };
    let sent = match writer {
        // SAFETY: as above.
        Some(writer) => unsafe { send_through(&writer, inode, range, unserved) },
        // A store outlived every handle that writes in place, as one into
        // pages that a program holds with `pin_user_pages` does.
        None => Err(EIO),
    };
    match sent {
        Err(error) if !unsent(error) => presented_inode.mapping().set_error(error),
        _ => {}
    }
    sent
}

/// # Safety
///
/// As [`write_back`].
unsafe fn send_through(
    writer: &Handle,
    inode: *mut bindings::inode,
    range: Range<u64>,
    unserved: Unserved,
) -> Result {
    // SAFETY: the promises of the caller hold.
    let (mapping, (_, node_id)) = unsafe { ((*inode).i_mapping, session_and_id(inode)) };
    let length = range.end - range.start;
    // SAFETY: as above.
    let session_write = unsafe {
        SessionWrite::start(
            inode,
            Change::Bytes {
                offset: range.start,
                len: length,
            },
        )
    };
    // The errno of the last reply that failed, for a write that stops short.
    let mut failure = EIO;
    let sent = send_until_written(length, |from| {
        let rest = Folios {
            mapping,
            range: range.start + from..range.end,
        };
        writer
            .write(node_id, rest.range.start, &rest, unserved)
            .inspect_err(|&error| failure = error)
    });
    session_write.applied();
    match sent {
        Ok(written) if written == length => Ok(()),
        Ok(_) => Err(failure),
        Err(error) => Err(error),
    }
}

struct Folios {
    mapping: *mut bindings::address_space,
    range: Range<u64>,
}

impl Data for Folios {
    fn len(&self) -> usize {
        // A run fits the 32-bit count of a Write.
        (self.range.end - self.range.start) as usize
    }

    fn parts(&self, visit: &mut dyn FnMut(Part) -> Step) -> Result {
        let mut at = self.range.start;
        while at < self.range.end {
            // SAFETY: every folio of the range remains in the page cache under
            // writeback.
            let folio = unsafe { Folio::cached(self.mapping, at) }?;
            let extent = folio.extent();
            let end = extent.end.min(self.range.end);
            let offset = (at - extent.start) as usize;
            if let ControlFlow::Break(result) = folio.parts(offset, (end - at) as usize, visit) {
                return result;
            }
            at = end;
        }
        Ok(())
    }
}

// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use voidport_session::cache::Pages;

use crate::handle::{attach, detach, file_handle, handle_of, shared_handle, ServerHandle};
use crate::listing::Listing;
use crate::mapping::{Mapping, Tag};
use crate::node::{
    doubt_size, inode_mount, invalidate_pages, placed_locks, refresh, session_and_id,
    shared_map_mode, size_doubted, take_flush, write_back_all, SessionWrite, SharedMapMode,
    WriteExtent,
};
use crate::ops::{SyncScope, Through};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::vfs::{length, status};
use crate::vtable::Table;
use crate::wire::Caller;

/// The operations of a regular file. They leave out `FOP_DONTCACHE`, so the
/// VFS rejects an `RWF_DONTCACHE` write, whose writeback
/// [`crate::vfs::write_sync`] does not start.
const FILE_OPERATIONS: bindings::file_operations = bindings::file_operations {
    open: Some(open_file),
    release: Some(release),
    read_iter: Some(read_iter),
    splice_read: Some(splice_read),
    write_iter: Some(crate::write::write_iter),
    splice_write: Some(bindings::iter_file_splice_write),
    flush: Some(flush),
    fsync: Some(fsync),
    lock: Some(crate::lock::lock),
    flock: Some(crate::lock::flock),
    mmap: Some(crate::file_mapping::mmap),
    llseek: Some(llseek),
    ..pin_init::zeroed()
};

kernel::static_assert!(FILE_OPERATIONS.fop_flags & crate::vfs::generated::FOP_DONTCACHE == 0);

pub(crate) static FILE_FILE_OPS: Table<bindings::file_operations> = Table::new(FILE_OPERATIONS);

pub(crate) static DIR_FILE_OPS: Table<bindings::file_operations> =
    Table::new(bindings::file_operations {
        open: Some(open_directory),
        release: Some(release),
        iterate_shared: Some(iterate),
        fsync: Some(fsync),
        flock: Some(crate::lock::flock),
        llseek: Some(bindings::generic_file_llseek),
        ..pin_init::zeroed()
    });

/// The server truncates the file at an open with `O_TRUNC`. That open
/// acquires the inode lock and the invalidate lock of the file exclusively,
/// from the writeback of its dirty folios until the page cache is cut, as a
/// size change does, so no store that a writeback sends after the truncation
/// brings back bytes of the file from before it.
unsafe extern "C" fn open_file(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    // SAFETY: the VFS passes the file being opened, before it checks
    // `O_DIRECT` against the mode of the file.
    unsafe { crate::vfs::allow_direct(file) };
    // SAFETY: as above.
    if unsafe { (*file).f_flags } & bindings::O_TRUNC == 0 {
        // SAFETY: the VFS passes a live inode of this filesystem and its file.
        return unsafe { open(inode, file) };
    }
    let _scope = NoFsScope::enter();
    // SAFETY: as above.
    status(unsafe { open_truncating(inode, file) })
}

/// # Safety
///
/// `inode` is a live, initialised regular file inode of this filesystem, and
/// `file` the file being opened with `O_TRUNC`.
unsafe fn open_truncating(inode: *mut bindings::inode, file: *mut bindings::file) -> Result {
    // SAFETY: the promises of the caller hold.
    let _lock = unsafe { Locked::take(&raw mut (*inode).i_rwsem, Hold::Exclusive) }?;
    // SAFETY: as above.
    let invalidate = unsafe { Locked::invalidate(inode, Hold::Exclusive) }?;
    // SAFETY: as above. No store dirties a folio while the invalidate lock is
    // held.
    unsafe { write_back_all(inode) }?;
    // SAFETY: as above.
    unsafe { crate::dax::truncating(inode, 0) }?;
    // SAFETY: as above.
    let session_write = unsafe { SessionWrite::start(inode, WriteExtent::WholeFile) };
    // SAFETY: as above, with the invalidate lock held exclusively.
    unsafe { open_handle(inode, file, Some(&invalidate), Ok) }?;
    // SAFETY: as above, with both locks held exclusively. The truncation is
    // a write of the mount: the server set the modification time with it.
    unsafe { session_write.resized(0) };
    Ok(())
}

/// A read that does not go past the page cache reads through the DAX window
/// of the mount, when it has one, as [`read_on_dax_mount`] does, and through
/// the page cache otherwise.
unsafe extern "C" fn read_iter(iocb: *mut bindings::kiocb, to: *mut bindings::iov_iter) -> isize {
    // SAFETY: the VFS passes a live request on a voidport file and its
    // destination.
    unsafe {
        let file = (*iocb).ki_filp;
        if crate::direct::bypasses_cache(file, crate::vfs::direct(iocb)) {
            length(crate::direct::read(iocb, to))
        } else if inode_mount((*file).f_inode).dax().is_some() {
            length(read_on_dax_mount(iocb, to))
        } else {
            length(refresh_size(file, false).map(|()| bindings::generic_file_read_iter(iocb, to)))
        }
    }
}

/// Reads a file of a mount with a DAX window the way its shared mappings
/// reach its bytes: through the page cache while they map it, and otherwise
/// through the window, after the dirty folios went to
/// the server, with the bytes the window does not map read from the server,
/// so a read never fills the page cache with bytes a store through the window
/// may change.
///
/// # Safety
///
/// `iocb` is a live request on a voidport file of a mount with a DAX window,
/// and `to` its destination.
unsafe fn read_on_dax_mount(
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
) -> Result<isize> {
    // SAFETY: the caller promises a live request on a voidport file, whose
    // inode lives as long.
    let (file, inode) = unsafe { ((*iocb).ki_filp, (*(*iocb).ki_filp).f_inode) };
    // SAFETY: as above.
    unsafe { refresh_size(file, false) }?;
    // SAFETY: as above.
    if unsafe { shared_map_mode(inode) } == Some(SharedMapMode::PageCache) {
        // SAFETY: as above.
        return Ok(unsafe { bindings::generic_file_read_iter(iocb, to) });
    }
    // SAFETY: as above.
    if unsafe { Mapping::from_raw((*inode).i_mapping) }.is_tagged(Tag::Dirty) {
        // SAFETY: as above.
        unsafe { write_back_all(inode) }?;
    }
    // SAFETY: as above.
    let through_window = unsafe { crate::dax::read_iter(iocb, to) }?;
    // SAFETY: as above.
    through_window.finish(|| unsafe { crate::direct::read(iocb, to) })
}

/// A splice past the page cache, or through the DAX window of the mount,
/// reads through [`read_iter`] into pages that it then adds to the pipe.
unsafe extern "C" fn splice_read(
    file: *mut bindings::file,
    position: *mut bindings::loff_t,
    pipe: *mut bindings::pipe_inode_info,
    len: usize,
    flags: c_uint,
) -> isize {
    // SAFETY: the VFS passes a live voidport file, the position in it and the
    // pipe that the splice fills.
    unsafe {
        let o_direct = (*file).f_flags & bindings::O_DIRECT != 0;
        let dax = inode_mount((*file).f_inode).dax().is_some();
        if dax || crate::direct::bypasses_cache(file, o_direct) {
            bindings::copy_splice_read(file, position, pipe, len, flags)
        } else {
            length(
                refresh_size(file, false)
                    .map(|()| bindings::filemap_splice_read(file, position, pipe, len, flags)),
            )
        }
    }
}

/// A seek from the end, or to the data or a hole, uses the size of the file,
/// which the host can change at any time while the server has no lease on it.
unsafe extern "C" fn llseek(
    file: *mut bindings::file,
    offset: bindings::loff_t,
    whence: c_int,
) -> bindings::loff_t {
    if whence != bindings::SEEK_SET as c_int && whence != bindings::SEEK_CUR as c_int {
        // SAFETY: the VFS passes a live voidport file.
        let unleased = unsafe { file_handle(file) }.is_some_and(|handle| !handle.leased());
        // SAFETY: as above.
        if let Err(error) = unsafe { refresh_size(file, unleased) } {
            return error.to_errno().into();
        }
    }
    // SAFETY: as above.
    unsafe { bindings::generic_file_llseek(file, offset, whence) }
}

/// Asks the server for the attributes of the file when `always` holds, or
/// when a recall or a lapse let the host change its size, so that a read or a
/// seek through the page cache, or an access through the DAX window, ends at
/// the size the file has on the server.
///
/// # Safety
///
/// `file` is a live voidport file.
pub(crate) unsafe fn refresh_size(file: *mut bindings::file, always: bool) -> Result {
    // SAFETY: the caller upholds the contract of this function, and the
    // inode of a live file is live.
    let inode = unsafe { (*file).f_inode };
    // SAFETY: as above.
    if !always && !unsafe { size_doubted(inode) } {
        return Ok(());
    }
    let _scope = NoFsScope::enter();
    // SAFETY: as above.
    unsafe { refresh(inode, Caller::of_file(file)) }
}

/// The reply to the open sets how long the handle caches the pages of the
/// file.
unsafe extern "C" fn open(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live, initialised inode of this filesystem and
    // the file being opened, and holds no lock of its page cache.
    status(unsafe { open_handle(inode, file, None, Ok) })
}

/// The handle of a directory has the table of the positions its listings
/// hand out ([`crate::dir`]).
unsafe extern "C" fn open_directory(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    let scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live, initialised directory inode of this
    // filesystem and the file being opened, and holds no lock of its page
    // cache.
    let opened = status(unsafe { open_handle(inode, file, None, ServerHandle::listing_directory) });
    drop(scope);
    opened
}

/// `prepare` completes the handle before it is attached to the file.
///
/// # Safety
///
/// `inode` is a live, initialised inode of this filesystem, `file` the file
/// being opened, and `invalidate` as [`settle_cache`] needs it.
unsafe fn open_handle(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
    invalidate: Option<&Locked>,
    prepare: impl FnOnce(ServerHandle) -> Result<ServerHandle>,
) -> Result {
    // SAFETY: the promises of the caller hold.
    let ((session, node_id), flags) = unsafe { (session_and_id(inode), (*file).f_flags) };
    let opened = session.open_handle(Caller::current(), node_id, flags)?;
    // The handle goes back when it drops, also when the open fails.
    // SAFETY: as above.
    let handle =
        prepare(unsafe { ServerHandle::of_file(inode_mount(inode), file, flags, opened) })?;
    // SAFETY: as above.
    unsafe {
        settle_cache(inode, handle.pages(), invalidate)?;
        attach(inode, file, handle)
    }
}

/// The pages cached before an open, and the size of the inode, may show the
/// file as it was before the server took the lease for the open, when the
/// handle caches pages only while it is open. They may also show the file as
/// it was before another client changed it, when the server opened the file
/// without a lease and so does not send recalls for it. In both cases the
/// open drops the pages, as [`invalidate_pages`] drops them, and the next read
/// asks the server for the size.
///
/// # Safety
///
/// `inode` is a live, initialised inode of this filesystem. `invalidate` is
/// its invalidate lock, held exclusively by this task, or `None` when this
/// task holds neither that lock nor the lock of a folio of the inode.
unsafe fn settle_cache(
    inode: *mut bindings::inode,
    pages: Pages,
    invalidate: Option<&Locked>,
) -> Result {
    if !pages.drops_cached_pages_at_open() && !pages.bypasses_page_cache() {
        return Ok(());
    }
    let _taken = match invalidate {
        Some(_) => None,
        // SAFETY: the caller upholds the contract of this function.
        None => Some(unsafe { Locked::invalidate(inode, Hold::Exclusive) }?),
    };
    // SAFETY: as above.
    unsafe { doubt_size(inode) };
    // SAFETY: as above, with the invalidate lock held exclusively.
    unsafe { invalidate_pages(inode) }
}

/// Closing the handle is not forgetting the node: the inode has its lookup
/// count, which eviction gives back separately.
///
/// The stores through a shared mapping of the file since its last flush go to
/// the server first, through the handles of the file that write in place, of
/// which this one is still one.
unsafe extern "C" fn release(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    // SAFETY: the VFS passes the file being released, of the live inode.
    unsafe { detach(inode, file) };
    0
}

/// An owner that never placed a record lock on the file through this mount
/// sends nothing.
///
/// The stores through a shared mapping of the file go to the server first,
/// and the first error of their writeback returns here.
unsafe extern "C" fn flush(file: *mut bindings::file, owner: bindings::fl_owner_t) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live file this filesystem opened.
    let (inode, handle) = unsafe { ((*file).f_inode, shared_handle(file)) };
    let Some(handle) = handle else {
        return EIO.to_errno();
    };
    // SAFETY: the inode of a live file is live.
    let written = unsafe { write_back_all(inode) };
    // SAFETY: the inode of a live file is live and initialised.
    let (session, node_id) = unsafe { session_and_id(inode) };
    // SAFETY: as above.
    let lock_owner = unsafe { inode_mount(inode) }.lock_owner(owner);
    // The server releases the record locks also after a failed writeback.
    // SAFETY: as above.
    let flushed = if unsafe { placed_locks(inode, lock_owner) } {
        let through = Through {
            caller: Caller::current(),
            node_id,
            handle: handle.id(),
        };
        // Only a fatal signal ends the Flush. When one does, or the process
        // dies, the cleanup worker sends the Flush the owner reserved.
        let sent = {
            let _signals = FatalSignalsOnly::enter();
            session.flush(through, lock_owner)
        };
        match sent {
            Err(error) if error == ERESTARTSYS => {
                // SAFETY: as above.
                if let Some(reserved) = unsafe { take_flush(inode, lock_owner) } {
                    session.after_close(reserved, &handle);
                }
                Ok(())
            }
            sent => sent,
        }
    } else {
        Ok(())
    };
    status(written.and(flushed))
}

/// The stores through a shared mapping of the range go to the server first,
/// and the first error of a writeback since the file last saw one returns
/// instead.
unsafe extern "C" fn fsync(
    file: *mut bindings::file,
    start: bindings::loff_t,
    end: bindings::loff_t,
    datasync: c_int,
) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live file this filesystem opened.
    let written = unsafe { bindings::file_write_and_wait_range(file, start, end) };
    if written != 0 {
        return written;
    }
    // SAFETY: as above.
    let (inode, handle) = unsafe { ((*file).f_inode, handle_of(file)) };
    let Some(handle) = handle else {
        return EIO.to_errno();
    };
    // SAFETY: the inode of a live file is live and initialised.
    let (session, node_id) = unsafe { session_and_id(inode) };
    let through = Through {
        caller: Caller::current(),
        node_id,
        handle,
    };
    let scope = if datasync != 0 {
        SyncScope::DataOnly
    } else {
        SyncScope::Full
    };
    status(session.fsync(through, scope))
}

unsafe extern "C" fn iterate(file: *mut bindings::file, ctx: *mut bindings::dir_context) -> c_int {
    // SAFETY: the VFS passes a live directory file and context.
    status(unsafe { enumerate(file, ctx) })
}

/// The position of the listing names the cursor it resumes at in the table
/// of the handle ([`crate::dir`]). A position the table never handed out,
/// which only a seek reaches, lists nothing, as a position past the end of
/// the directory does.
///
/// The server picks its cursors, which follow no order, so an entry makes no
/// progress only when it hands back the cursor before it, or the start: such
/// a listing would never end, which `EIO` reports for the whole page before
/// any entry of it is listed.
///
/// # Safety
///
/// `file` is a live directory file this filesystem opened; `ctx` is live.
unsafe fn enumerate(file: *mut bindings::file, ctx: *mut bindings::dir_context) -> Result {
    // SAFETY: `file` and `ctx` are live for the call.
    let mut listing = unsafe { Listing::new(file, ctx) }?;
    // The dots are emitted first, which moves the position past them.
    if !listing.emit_dots()? {
        return Ok(());
    }
    // SAFETY: `file` is live for the call; its inode belongs to a live
    // superblock and its private data holds the handle of the directory.
    let ((session, node_id), handle) = unsafe {
        (
            session_and_id((*file).f_inode),
            file_handle(file).ok_or(EIO)?,
        )
    };
    let cursors = handle.dir_cursors().ok_or(EIO)?;
    let caller = Caller::current();
    let Some(mut cursor) = cursors.cursor_at(listing.position()) else {
        return Ok(());
    };
    loop {
        if kernel::current!().signal_pending() {
            return Err(ERESTARTSYS);
        }
        // The session retains the complete reply for deferred discharge;
        // these copied display entries own no server references.
        let (batch, exhausted) = session.readdirplus(caller, node_id, handle.id(), cursor)?;
        // An empty batch ends the listing only with the exhausted bit, below.
        // Without it the reply made no progress, which EIO reports as it does
        // for an entry that does not move the cursor.
        if batch.is_empty() && !exhausted {
            return Err(EIO);
        }
        let mut before = cursor;
        for item in &batch {
            if item.next_cookie == before || item.next_cookie.is_start() {
                return Err(EIO);
            }
            before = item.next_cookie;
        }
        for item in &batch {
            if kernel::current!().signal_pending() {
                return Err(ERESTARTSYS);
            }
            let position = cursors.position_of(item.next_cookie)?;
            if !listing.emit(&item.name, item.ino, item.entry_type)? {
                return Ok(());
            }
            listing.set_position(position);
            cursor = item.next_cookie;
        }
        // The closing piece says the directory has nothing past this page, so
        // the enumeration ends here and not on a short batch.
        if exhausted {
            return Ok(());
        }
    }
}

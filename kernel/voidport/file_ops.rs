// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use voidport_proto::ops::dir::DirEntryHeader;
use voidport_session::cache::Pages;

use crate::dax::DaxFallback;
use crate::dir::LISTING_START;
use crate::handle::{attach, detach, file_handle, handle_of, shared_handle, ServerHandle};
use crate::listing::Listing;
use crate::mapping::{Mapping, Tag};
use crate::node::{
    clear_pages_leased, doubt_size, id_of, inode_mount, invalidate_pages, mark_pages_leased,
    placed_locks, refresh, session_and_id, shared_map_mode, size_doubted, take_flush,
    write_back_all, SessionWrite, SharedMapMode, WriteExtent,
};
use crate::ops::{SyncScope, Through};
use crate::rwsem::{Hold, Locked};
use crate::task::{FatalSignalsOnly, NoFsScope};
use crate::vfs::{length, status};
use crate::vtable::Table;
use crate::wire::Caller;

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
    through_window.finish(|fallback| match fallback {
        DaxFallback::Tail => {
            // SAFETY: this range is past any DAX-mappable extent and the
            // handle is leased, so the page cache cannot overlap DAX.
            let read = unsafe { bindings::generic_file_read_iter(iocb, to) };
            if read < 0 {
                Err(Error::from_errno(read as c_int))
            } else {
                Ok(read)
            }
        }
        // SAFETY: as above.
        DaxFallback::Direct => unsafe { crate::direct::read(iocb, to) },
    })
}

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

unsafe extern "C" fn open(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live, initialised inode of this filesystem and
    // the file being opened, and holds no lock of its page cache.
    status(unsafe { open_handle(inode, file, None, Ok) })
}

unsafe extern "C" fn open_directory(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    let scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live, initialised directory inode of this
    // filesystem and the file being opened, and holds no lock of its page
    // cache.
    let budget_pages = unsafe { inode_mount(inode) }.dir_budget_pages();
    // SAFETY: as above.
    let opened = status(unsafe {
        open_handle(inode, file, None, |handle| {
            handle.listing_directory(budget_pages)
        })
    });
    drop(scope);
    opened
}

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
    let (mount, node_id, flags) = unsafe { (inode_mount(inode), id_of(inode), (*file).f_flags) };
    let lease_epoch = mount.grants.gate().epoch();
    let opened = mount.session.open_handle(Caller::current(), node_id, flags)?;
    // SAFETY: as above.
    let handle = prepare(unsafe { ServerHandle::of_file(mount, file, flags, opened) })?;
    let leased = handle.leased();
    // SAFETY: as above.
    unsafe {
        settle_cache(inode, handle.pages(), invalidate)?;
        attach(inode, file, handle)?;
        if leased {
            mark_pages_leased(inode, lease_epoch);
        }
    }
    Ok(())
}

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
    unsafe {
        clear_pages_leased(inode);
        doubt_size(inode);
        invalidate_pages(inode)
    }
}

unsafe extern "C" fn release(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    // SAFETY: the VFS passes the file being released, of the live inode.
    unsafe { detach(inode, file) };
    0
}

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
    // SAFETY: as above.
    let flushed = if unsafe { placed_locks(inode, lock_owner) } {
        let through = Through {
            caller: Caller::current(),
            node_id,
            handle: handle.id(),
        };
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

/// # Safety
///
/// `file` is a live directory file this filesystem opened; `ctx` is live.
unsafe fn enumerate(file: *mut bindings::file, ctx: *mut bindings::dir_context) -> Result {
    // SAFETY: `file` and `ctx` are live for the call.
    let mut listing = unsafe { Listing::new(file, ctx) }?;
    let rewound = listing.position() < LISTING_START;
    if !listing.emit_dots()? {
        return Ok(());
    }
    // SAFETY: `file` is live for the call; its inode belongs to a live
    // superblock and its private data holds the handle of the directory.
    let (mount, node_id, handle) = unsafe {
        let inode = (*file).f_inode;
        (inode_mount(inode), id_of(inode), file_handle(file).ok_or(EIO)?)
    };
    let cursors = handle.dir_cursors().ok_or(EIO)?;
    let caller = Caller::current();
    let Some(mut cursor) = cursors.cursor_at(listing.position(), rewound) else {
        return Ok(());
    };
    let from_start = cursor.is_start();
    let mut batches = 0usize;
    let mut emitted_bytes = 0usize;
    loop {
        if kernel::current!().signal_pending() {
            return Err(ERESTARTSYS);
        }
        let requested_pages = cursors.budget_pages();
        let batch = mount.session.readdirplus(
            caller,
            node_id,
            handle.id(),
            cursor,
            requested_pages.saturating_mul(PAGE_SIZE),
        )?;
        batches += 1;
        if batch.items.is_empty() && !batch.exhausted {
            return Err(EIO);
        }
        let mut before = cursor;
        for item in &batch.items {
            if item.next_cookie == before || item.next_cookie.is_start() {
                return Err(EIO);
            }
            before = item.next_cookie;
        }
        for item in &batch.items {
            if kernel::current!().signal_pending() {
                return Err(ERESTARTSYS);
            }
            let position = cursors.position_of(item.next_cookie)?;
            if !listing.emit(&item.name, item.ino, item.entry_type)? {
                let fit_pages = emitted_bytes.div_ceil(PAGE_SIZE).max(1);
                cursors.shrink_budget(fit_pages);
                mount.note_dir_budget(
                    requested_pages.min(batch.limit_pages),
                    false,
                    emitted_bytes,
                );
                return Ok(());
            }
            listing.set_position(position);
            cursor = item.next_cookie;
            emitted_bytes = emitted_bytes
                .saturating_add(size_of::<DirEntryHeader>() + item.name.len());
        }
        if batch.exhausted {
            cursors.mark_exhausted(listing.position());
            if from_start && batches == 1 {
                mount.note_dir_budget(
                    requested_pages.min(batch.limit_pages),
                    batch.limit_pages < requested_pages,
                    batch.bytes,
                );
            }
            return Ok(());
        }
        let next_pages = cursors.grow_budget(batch.limit_pages);
        mount.note_dir_budget(next_pages, true, batch.bytes);
    }
}

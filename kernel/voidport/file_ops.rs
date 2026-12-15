// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use voidport_proto::ops::dir::DirEntryHeader;
use voidport_session::cache::Pages;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::Caller;

use crate::dax::DaxFallback;
use crate::dir::LISTING_START;
use crate::handle::{attach, detach, file_handle, reopen_immutable, shared_handle, ServerHandle};
use crate::listing::Listing;
use crate::mapping::Tag;
use crate::node::{IoPath, SharedMapMode, Truncation, VoidportInode, ROOT_NODE_ID};
use crate::ops::SyncScope;
use crate::rwsem::{Exclusive, InvalidateLock};
use crate::vfs::{length, status};
use crate::vtable::Table;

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
    status(unsafe { open_truncating(VoidportInode::from_raw(inode), file) })
}

/// # Safety
///
/// `file` is the file being opened with `O_TRUNC` on `inode`.
unsafe fn open_truncating(inode: VoidportInode<'_>, file: *mut bindings::file) -> Result {
    let inode_lock = inode.lock_exclusive()?;
    let invalidate = inode.invalidate_exclusive()?;
    let truncation = Truncation::begin(&inode_lock, &invalidate, 0)?;
    // SAFETY: the caller promises `file` is being opened on `inode`.
    unsafe { open_handle(inode, file, Some(&invalidate), Ok) }?;
    truncation.commit();
    Ok(())
}

unsafe extern "C" fn read_iter(iocb: *mut bindings::kiocb, to: *mut bindings::iov_iter) -> isize {
    // SAFETY: the VFS passes a live request on a voidport file and its
    // destination.
    unsafe {
        let file = (*iocb).ki_filp;
        let inode = VoidportInode::from_file(file);
        let handle = file_handle(file);
        match inode.io_path(handle, crate::vfs::direct(iocb)) {
            IoPath::Direct => length(crate::direct::read(iocb, to)),
            IoPath::Dax => length(read_on_dax_mount(inode, file, iocb, to)),
            IoPath::PageCache => length(
                refresh_size(inode, file, false)
                    .map(|()| bindings::generic_file_read_iter(iocb, to)),
            ),
        }
    }
}

/// # Safety
///
/// `iocb` is a live request on `file` (a voidport file of `inode` on a mount
/// with a DAX window), and `to` is its destination.
unsafe fn read_on_dax_mount(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
) -> Result<isize> {
    // SAFETY: the caller promises a live file of `inode`.
    unsafe { refresh_size(inode, file, false) }?;
    if inode.shared_map_mode() == Some(SharedMapMode::PageCache) {
        // SAFETY: the caller promises a live request and destination.
        return Ok(unsafe { bindings::generic_file_read_iter(iocb, to) });
    }
    if inode.mapping().is_tagged(Tag::Dirty) {
        inode.write_back_all()?;
    }
    // SAFETY: the caller promises a live request and destination.
    let through_window = unsafe { crate::dax::read_iter(inode, iocb, to) }?;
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
        let inode = VoidportInode::from_file(file);
        let o_direct = (*file).f_flags & bindings::O_DIRECT != 0;
        let handle = file_handle(file);
        match inode.io_path(handle, o_direct) {
            IoPath::Direct | IoPath::Dax => {
                bindings::copy_splice_read(file, position, pipe, len, flags)
            }
            IoPath::PageCache => length(
                refresh_size(inode, file, false)
                    .map(|()| bindings::filemap_splice_read(file, position, pipe, len, flags)),
            ),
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
        let (inode, unleased) = unsafe {
            (
                VoidportInode::from_file(file),
                file_handle(file).is_some_and(|handle| !handle.leased()),
            )
        };
        // SAFETY: as above.
        if let Err(error) = unsafe { refresh_size(inode, file, unleased) } {
            return error.to_errno().into();
        }
    }
    // SAFETY: as above.
    unsafe { bindings::generic_file_llseek(file, offset, whence) }
}

/// # Safety
///
/// `file` is a live voidport file of `inode`.
pub(crate) unsafe fn refresh_size(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    always: bool,
) -> Result {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { refresh_size_with(inode, file, always, false) }
}

/// # Safety
///
/// `file` is a live voidport file of `inode`.
pub(crate) unsafe fn refresh_size_with(
    inode: VoidportInode<'_>,
    file: *mut bindings::file,
    always: bool,
    fatal_only: bool,
) -> Result {
    if inode.mount().options().immutable || (!always && !inode.size_doubted()) {
        return Ok(());
    }
    let _scope = NoFsScope::enter();
    // SAFETY: the caller promises a live file.
    let caller = unsafe { Caller::of_file(file) };
    if fatal_only {
        inode.refresh_killable(caller)
    } else {
        inode.refresh(caller)
    }
}

unsafe extern "C" fn open(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live, initialised inode of this filesystem and
    // the file being opened, and holds no lock of its page cache.
    status(unsafe { open_handle(VoidportInode::from_raw(inode), file, None, Ok) })
}

unsafe extern "C" fn open_directory(
    inode: *mut bindings::inode,
    file: *mut bindings::file,
) -> c_int {
    let scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live, initialised directory inode of this
    // filesystem and the file being opened, and holds no lock of its page
    // cache.
    let inode = unsafe { VoidportInode::from_raw(inode) };
    let budget_pages = inode.mount().dir_budget_pages();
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
/// `file` is the file being opened on `inode`.
unsafe fn open_handle<'a>(
    inode: VoidportInode<'a>,
    file: *mut bindings::file,
    invalidate: Option<&InvalidateLock<'a, Exclusive>>,
    prepare: impl FnOnce(ServerHandle) -> Result<ServerHandle>,
) -> Result {
    let mount = inode.mount();
    // SAFETY: `file` is live for the open.
    let flags = unsafe { (*file).f_flags };
    let lease_epoch = mount.gate().epoch();
    let caller = Caller::current();
    let (opened, owned_node) = if mount.options().immutable && inode.id() != ROOT_NODE_ID {
        let estale = voidport_transport::errno::estale();
        match mount.session().open_handle_in(
            inode.session_generation(),
            caller,
            inode.id(),
            flags,
            false,
        ) {
            Ok(Some(opened)) => (opened, None),
            Ok(None) => {
                // SAFETY: `file` is live for the open on this immutable mount.
                unsafe { reopen_immutable(inode, file, caller, flags, false)? }
            }
            Err(error) if error == estale || error == ENOENT => {
                // SAFETY: `file` is live for the open on this immutable mount.
                unsafe { reopen_immutable(inode, file, caller, flags, false)? }
            }
            Err(error) => return Err(error),
        }
    } else {
        (
            mount.session().open_handle(caller, inode.id(), flags)?,
            None,
        )
    };
    // SAFETY: as above.
    let handle = prepare(
        unsafe { ServerHandle::of_file(mount, file, inode.id(), flags, opened) }
            .with_owned_node(owned_node),
    )?;
    let leased = handle.leased();
    settle_cache(inode, handle.pages(), invalidate)?;
    // SAFETY: as above.
    unsafe { attach(inode, file, handle) }?;
    if leased {
        inode.mark_pages_leased(lease_epoch);
    }
    Ok(())
}

fn settle_cache<'a>(
    inode: VoidportInode<'a>,
    pages: Pages,
    invalidate: Option<&InvalidateLock<'a, Exclusive>>,
) -> Result {
    if !pages.drops_cached_pages_at_open() && !pages.bypasses_page_cache() {
        return Ok(());
    }
    match invalidate {
        Some(lock) => {
            if !lock.same_inode(inode) {
                return Err(EINVAL);
            }
            lock.invalidate_contents()
        }
        None => inode.invalidate_exclusive()?.invalidate_contents(),
    }
}

unsafe extern "C" fn release(inode: *mut bindings::inode, file: *mut bindings::file) -> c_int {
    // SAFETY: the VFS passes the file being released, of the live, initialised
    // inode.
    unsafe { detach(VoidportInode::from_raw(inode), file) };
    0
}

unsafe extern "C" fn flush(file: *mut bindings::file, owner: bindings::fl_owner_t) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: the VFS passes a live file this filesystem opened.
    let (inode, handle) = unsafe { (VoidportInode::from_file(file), shared_handle(file)) };
    let Some(handle) = handle else {
        return EIO.to_errno();
    };
    let written = inode.write_back_all();
    let session = inode.session();
    let lock_owner = inode.mount().lock_owner(owner);
    let flushed = if inode.placed_locks(lock_owner) {
        let through = handle.live_binding().through(Caller::current());
        match session.flush(through, lock_owner) {
            Err(error) if error == ERESTARTSYS => {
                if let Some(reserved) = inode.take_flush(lock_owner) {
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
    let (inode, handle) = unsafe { (VoidportInode::from_file(file), file_handle(file)) };
    let Some(handle) = handle else {
        return EIO.to_errno();
    };
    // SAFETY: `file` is a live voidport file of `inode`.
    let binding = match unsafe { handle.ensure_live(inode, file, false) } {
        Ok(binding) => binding,
        Err(error) => return error.to_errno(),
    };
    let caller = Caller::current();
    let scope = if datasync != 0 {
        SyncScope::DataOnly
    } else {
        SyncScope::Full
    };
    let synced = match inode.session().fsync(binding.through(caller), scope) {
        Err(error) if error == EBADF && inode.mount().options().immutable => {
            // SAFETY: `file` is a live voidport file of `inode`.
            match unsafe { handle.ensure_live(inode, file, false) } {
                Ok(next) if next.generation != binding.generation => {
                    inode.session().fsync(next.through(caller), scope)
                }
                Ok(_) => Err(error),
                Err(reopen_error) => Err(reopen_error),
            }
        }
        outcome => outcome,
    };
    status(synced)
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
    // SAFETY: `file` is live for the call; its inode is live and initialised,
    // and its private data holds the handle of the directory.
    let (inode, handle) = unsafe {
        (
            VoidportInode::from_file(file),
            file_handle(file).ok_or(EIO)?,
        )
    };
    let mount = inode.mount();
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
        // SAFETY: `file` is a live voidport file of `inode`.
        let binding = unsafe { handle.ensure_live(inode, file, false)? };
        let batch = match mount.session().readdirplus(
            caller,
            binding.node_id,
            binding.handle_id,
            cursor,
            requested_pages.saturating_mul(PAGE_SIZE),
        ) {
            Ok(batch) => batch,
            Err(error) if error == EBADF && mount.options().immutable => {
                // SAFETY: `file` is a live voidport file of `inode`.
                let next = unsafe { handle.ensure_live(inode, file, false)? };
                if next.generation == binding.generation {
                    return Err(error);
                }
                mount.session().readdirplus(
                    caller,
                    next.node_id,
                    next.handle_id,
                    cursor,
                    requested_pages.saturating_mul(PAGE_SIZE),
                )?
            }
            Err(error) => return Err(error),
        };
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
                mount.note_dir_budget(requested_pages.min(batch.limit_pages), false, emitted_bytes);
                return Ok(());
            }
            listing.set_position(position);
            cursor = item.next_cookie;
            emitted_bytes =
                emitted_bytes.saturating_add(size_of::<DirEntryHeader>() + item.name.len());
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

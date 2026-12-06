// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::{Page, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_transport::compat::page_folio;

use crate::ahead::Reader;
use crate::buffer::Buffer;
use crate::compat::flush_dcache_folio;
use crate::connection::{ReadPages, ReadRange};
use crate::handle::{file_handle, handle_of};
use crate::node::inode_mount;
use crate::task::NoFsScope;
use crate::wire::Caller;

/// Whether a request on `file` goes past the page cache: the request asks for
/// it with `o_direct`, the mount that contains the file has `direct_io`, or
/// the server opened the file without a lease.
///
/// # Safety
///
/// `file` is a live voidport file.
pub(crate) unsafe fn bypasses_cache(file: *const bindings::file, o_direct: bool) -> bool {
    // SAFETY: the inode of a live voidport file belongs to a live voidport
    // superblock.
    let mount = unsafe { inode_mount((*file).f_inode) };
    // SAFETY: the file outlives this call.
    let handle = unsafe { file_handle(file) };
    o_direct || mount.direct_io() || handle.is_some_and(|handle| !handle.leased())
}

/// Reads into `to` from the position of `iocb`, and returns the bytes read.
/// An error after some bytes returns those bytes.
///
/// A reply streams into the buffer of the read also after a fatal signal ended
/// the caller, which only pages held in memory allow. A destination whose pages the
/// extraction does not pin, such as the kernel iterator of a splice, or cannot
/// take, such as a mapping of device memory, is read through a buffer of the
/// module of at most one page, reused for each part of the length.
///
/// # Safety
///
/// `iocb` is a live request on a voidport file, and `to` is its destination.
pub(crate) unsafe fn read(
    iocb: *mut bindings::kiocb,
    to: *mut bindings::iov_iter,
) -> Result<isize> {
    let _scope = NoFsScope::enter();
    // SAFETY: the destination is live.
    let length = unsafe { count_of(to) };
    if length == 0 {
        return Ok(0);
    }
    // SAFETY: the request is on a live voidport file, whose inode belongs to a
    // live voidport superblock.
    let reader = unsafe {
        let file = (*iocb).ki_filp;
        Reader::new(
            (*file).f_inode,
            Caller::of_file(file),
            handle_of(file).ok_or(EIO)?,
        )
    };
    // SAFETY: as above.
    let offset = u64::try_from(unsafe { (*iocb).ki_pos }).map_err(|_| EINVAL)?;
    // SAFETY: the request is live.
    to_result(unsafe { bindings::kiocb_write_and_wait(iocb, length) })?;
    // SAFETY: the destination is live.
    let (done, failure) = if unsafe { crate::vfs::user_backed(to) } {
        // SAFETY: the destination is live, and this task holds no lock.
        match unsafe { Buffer::take(to, length) } {
            // SAFETY: the destination is live, and the buffer holds its
            // pages.
            Ok(buffer) => unsafe { read_in_place(&reader, offset, buffer, to)? },
            Err(error) if error == EFAULT => {
                // SAFETY: the destination is live, and this task holds no
                // lock that a fault on it could need.
                if unsafe { crate::vfs::generated::fault_in_iov_iter_writeable(to, 1) } != 0 {
                    return Err(EFAULT);
                }
                // SAFETY: as above.
                unsafe { read_bounced(&reader, offset, length, to)? }
            }
            Err(error) => return Err(error),
        }
    } else {
        // SAFETY: the destination is live, and this task holds no lock.
        unsafe { read_bounced(&reader, offset, length, to)? }
    };
    // SAFETY: the request is live.
    unsafe { (*iocb).ki_pos += done as bindings::loff_t };
    match failure {
        Some(error) if done == 0 => Err(error),
        _ => isize::try_from(done).map_err(|_| EOVERFLOW),
    }
}

/// Reads from `offset` into `buffer`, which holds the pages of `to`, and
/// returns the bytes read and the error that ended the read before the end of
/// the buffer or of the file.
///
/// # Safety
///
/// `to` is a live destination, whose pages `buffer` took.
unsafe fn read_in_place(
    reader: &Reader<'_>,
    offset: u64,
    buffer: Buffer,
    to: *mut bindings::iov_iter,
) -> Result<(usize, Option<Error>)> {
    let buffer = Arc::new(buffer, GFP_KERNEL)?;
    let fill = fill_buffer(reader, &buffer, 0, offset);
    // SAFETY: the destination is live, and still has room for the bytes the
    // read did not fill.
    unsafe { bindings::iov_iter_revert(to, buffer.len() - fill.done) };
    Ok((fill.done, fill.end.failure()))
}

/// Reads `length` bytes from `offset` into `to` through one buffer of at most
/// one page, the block size of the mount, a part of the length at a time, and
/// returns the bytes read and the error that ended the read before the length
/// or the end of the file. A destination that faults before its first byte
/// fails the read with `EFAULT`.
///
/// # Safety
///
/// `to` is a live destination, and the caller holds no lock that a fault on
/// it could need.
unsafe fn read_bounced(
    reader: &Reader<'_>,
    offset: u64,
    length: usize,
    to: *mut bindings::iov_iter,
) -> Result<(usize, Option<Error>)> {
    let buffer = Arc::new(Buffer::bounce(length.min(PAGE_SIZE))?, GFP_KERNEL)?;
    let mut total = 0;
    let mut failure = None;
    while total < length {
        let part = (length - total).min(buffer.len());
        let start = buffer.len() - part;
        let fill = fill_buffer(reader, &buffer, start, offset + total as u64);
        // SAFETY: the destination is live, and the replies that filled the
        // bytes have ended.
        let copied = unsafe { buffer.copy_to_iter(start, fill.done, to) };
        total += copied;
        if copied < fill.done {
            if total == 0 {
                failure = Some(EFAULT);
            }
            break;
        }
        match fill.end {
            FillEnd::Full => {}
            FillEnd::EndOfFile => break,
            FillEnd::Failed(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    Ok((total, failure))
}

/// Why a page of a file could not be read past the page cache.
pub(crate) enum PageUnreadable {
    /// No memory was left for the page or for the buffer of its read.
    OutOfMemory,
    /// The write-back of the dirty cached pages of its bytes, or their read
    /// from the server, failed.
    ReadFailed,
}

/// The page of `file` that starts at `offset`, read from the server past the
/// page cache, with the bytes past the end of the file zero, or `None` when
/// the file ends before the page. The dirty cached pages of its bytes are
/// written back first, so the read returns the bytes written through them, as
/// [`read`] does.
///
/// The page belongs to the caller alone. It is charged to the memory group
/// of the task as kernel memory, it is on no list that reclaim scans, and
/// nothing can move it, so it stays in memory until its last reference is
/// dropped.
///
/// # Safety
///
/// `file` is a live voidport file, and the caller holds no folio of it.
pub(crate) unsafe fn read_page(
    file: *mut bindings::file,
    offset: u64,
) -> core::result::Result<Option<Page>, PageUnreadable> {
    let page = Page::alloc_page(GFP_KERNEL_ACCOUNT | __GFP_ZERO)
        .map_err(|_| PageUnreadable::OutOfMemory)?;
    let buffer = Buffer::bounce(PAGE_SIZE).map_err(|_| PageUnreadable::OutOfMemory)?;
    let buffer = Arc::new(buffer, GFP_KERNEL).map_err(|_| PageUnreadable::OutOfMemory)?;
    let position =
        |offset: u64| bindings::loff_t::try_from(offset).map_err(|_| PageUnreadable::ReadFailed);
    let last = offset
        .checked_add(PAGE_SIZE as u64 - 1)
        .ok_or(PageUnreadable::ReadFailed)?;
    let (start, end) = (position(offset)?, position(last)?);
    // SAFETY: the caller promises a live voidport file, whose mapping lives
    // as long, and holds no folio that the write-back could wait for.
    to_result(unsafe { bindings::filemap_write_and_wait_range((*file).f_mapping, start, end) })
        .map_err(|_| PageUnreadable::ReadFailed)?;
    // SAFETY: as above. The inode of a live voidport file belongs to a live
    // voidport superblock.
    let reader = unsafe {
        Reader::new(
            (*file).f_inode,
            Caller::of_file(file),
            handle_of(file).ok_or(PageUnreadable::ReadFailed)?,
        )
    };
    let fill = fill_buffer(&reader, &buffer, 0, offset);
    match fill.end {
        FillEnd::Failed(_) => return Err(PageUnreadable::ReadFailed),
        FillEnd::EndOfFile if fill.done == 0 => return Ok(None),
        FillEnd::Full | FillEnd::EndOfFile => {}
    }
    buffer
        .copy_to_page(fill.done, &page)
        .map_err(|_| PageUnreadable::ReadFailed)?;
    // SAFETY: the page was just written, which architectures whose
    // instruction and data caches are not unified need flushed, and a page
    // from the allocator is its own folio.
    unsafe { flush_dcache_folio(page_folio(page.as_ptr())) };
    Ok(Some(page))
}

/// The bytes a fill of a buffer read, and what ended it.
struct Fill {
    done: usize,
    end: FillEnd,
}

enum FillEnd {
    Full,
    EndOfFile,
    Failed(Error),
}

impl FillEnd {
    fn failure(self) -> Option<Error> {
        match self {
            Self::Full | Self::EndOfFile => None,
            Self::Failed(error) => Some(error),
        }
    }
}

/// Reads the bytes `start..` of `buffer` from `offset` on, until they are
/// full, the file ends, or a read fails.
fn fill_buffer(reader: &Reader<'_>, buffer: &Arc<Buffer>, start: usize, offset: u64) -> Fill {
    let mut done = 0;
    let end = loop {
        if start + done == buffer.len() {
            break FillEnd::Full;
        }
        let range = ReadRange::new(ReadPages::Buffer(buffer.clone()), start + done);
        let read = match reader.read(offset + done as u64, range) {
            Ok(read) => read,
            Err(error) => break FillEnd::Failed(error),
        };
        done += read.filled;
        if read.exhausted {
            break FillEnd::EndOfFile;
        }
        // A reply that ends short without the end of the file made no
        // progress.
        if read.filled == 0 {
            break FillEnd::Failed(EIO);
        }
    };
    Fill { done, end }
}

/// # Safety
///
/// `iter` is live for this access.
pub(crate) unsafe fn count_of(iter: *const bindings::iov_iter) -> usize {
    // SAFETY: the caller keeps the iterator live, and every kind of iterator
    // has its count in this member.
    unsafe { (*iter).__bindgen_anon_1.__bindgen_anon_1.as_ref().count }
}

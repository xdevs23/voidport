// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::{Page, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_transport::pages::page_folio;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::Caller;

use crate::ahead::Reader;
use crate::buffer::Buffer;
use crate::connection::{ReadPages, ReadRange};
use crate::folio::flush_dcache_folio;
use crate::handle::{file_handle, Handle, LiveBinding};
use crate::node::VoidportInode;
use crate::session::ExchangeError;

struct LiveReader<'a> {
    inode: VoidportInode<'a>,
    file: *const bindings::file,
    handle: &'a Handle,
    caller: Caller,
    fatal_only: bool,
    binding: LiveBinding,
    reader: Reader<'a>,
}

impl<'a> LiveReader<'a> {
    /// # Safety
    ///
    /// `file` is a live voidport file of `inode` for `'a`.
    unsafe fn new(
        inode: VoidportInode<'a>,
        file: *const bindings::file,
        fatal_only: bool,
    ) -> Result<Self> {
        // SAFETY: the caller promises a live voidport file for `'a`.
        let (handle, caller) = unsafe { (file_handle(file).ok_or(EIO)?, Caller::of_file(file)) };
        // SAFETY: as above.
        let binding = unsafe { handle.ensure_live(inode, file, fatal_only)? };
        let reader = Reader::new(inode, binding.through(caller), fatal_only);
        Ok(Self {
            inode,
            file,
            handle,
            caller,
            fatal_only,
            binding,
            reader,
        })
    }

    fn try_rebind(&mut self) -> Result<bool> {
        if !self.inode.mount().options().immutable {
            return Ok(false);
        }
        // SAFETY: `self.file` is live for `'a`, as guaranteed by `Self::new`.
        let next = unsafe {
            self.handle
                .ensure_live(self.inode, self.file, self.fatal_only)?
        };
        if next.generation == self.binding.generation {
            return Ok(false);
        }
        self.binding = next;
        self.reader = Reader::new(self.inode, next.through(self.caller), self.fatal_only);
        Ok(true)
    }
}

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
    // SAFETY: the request is on a live voidport file, whose inode is live and
    // initialised for this call.
    let (inode, mut reader) = unsafe {
        let file = (*iocb).ki_filp;
        let inode = VoidportInode::from_file(file);
        (inode, LiveReader::new(inode, file, false)?)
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
            Ok(buffer) => unsafe { read_in_place(&mut reader, offset, buffer, to)? },
            Err(error) if error == EFAULT => {
                // SAFETY: the destination is live, and this task holds no
                // lock that a fault on it could need.
                if unsafe { crate::vfs::generated::fault_in_iov_iter_writeable(to, 1) } != 0 {
                    return Err(EFAULT);
                }
                // SAFETY: as above.
                unsafe { read_bounced(inode, &mut reader, offset, length, to)? }
            }
            Err(error) => return Err(error),
        }
    } else {
        // SAFETY: the destination is live, and this task holds no lock.
        unsafe { read_bounced(inode, &mut reader, offset, length, to)? }
    };
    // SAFETY: the request is live.
    unsafe { (*iocb).ki_pos += done as bindings::loff_t };
    match failure {
        Some(error) if done == 0 => Err(error),
        _ => isize::try_from(done).map_err(|_| EOVERFLOW),
    }
}

/// # Safety
///
/// `to` is a live destination, whose pages `buffer` took.
unsafe fn read_in_place(
    reader: &mut LiveReader<'_>,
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

/// # Safety
///
/// `to` is a live destination, and the caller holds no lock that a fault on
/// it could need.
unsafe fn read_bounced(
    inode: VoidportInode<'_>,
    reader: &mut LiveReader<'_>,
    offset: u64,
    length: usize,
    to: *mut bindings::iov_iter,
) -> Result<(usize, Option<Error>)> {
    let budget = inode.read_bounce_budget();
    let buffer = Arc::new(Buffer::bounce_fitting(length.min(budget))?, GFP_KERNEL)?;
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

pub(crate) enum PageUnreadable {
    OutOfMemory,
    ReadFailed,
}

/// # Safety
///
/// `file` is a live voidport file of `inode`, and the caller holds no folio of
/// it.
pub(crate) unsafe fn read_page(
    inode: VoidportInode<'_>,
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
    // SAFETY: `file` is a live voidport file of `inode`.
    let mut reader = unsafe { LiveReader::new(inode, file, true) }.map_err(|error| {
        if error == ENOMEM {
            PageUnreadable::OutOfMemory
        } else {
            PageUnreadable::ReadFailed
        }
    })?;
    let fill = fill_buffer(&mut reader, &buffer, 0, offset);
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

fn fill_buffer(
    reader: &mut LiveReader<'_>,
    buffer: &Arc<Buffer>,
    start: usize,
    offset: u64,
) -> Fill {
    let mut done = 0;
    let end = loop {
        if start + done == buffer.len() {
            break FillEnd::Full;
        }
        let range = ReadRange::new(ReadPages::Buffer(buffer.clone()), start + done);
        let read = match reader.reader.read(offset + done as u64, range) {
            Ok(read) => read,
            Err(ExchangeError::Failed(error)) if error == EBADF => match reader.try_rebind() {
                Ok(true) => continue,
                Ok(false) => break FillEnd::Failed(error),
                Err(rebind_error) => break FillEnd::Failed(rebind_error),
            },
            Err(error) => break FillEnd::Failed(error.into_error()),
        };
        done += read.filled;
        if read.exhausted {
            break FillEnd::EndOfFile;
        }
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

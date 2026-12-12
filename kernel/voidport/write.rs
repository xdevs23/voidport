// SPDX-License-Identifier: GPL-2.0

use core::ops::Range;

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use voidport_session::cache::{self, CacheChange, Placement};
use voidport_session::write::{self, Next};
use voidport_transport::part::{ended, Part, Step};
use voidport_transport::task::{fatal_signal_pending, NoFsScope};
use voidport_transport::wire::Caller;

use crate::buffer::Buffer;
use crate::connection::Data;
use crate::diag::warn_limited;
use crate::folio::Folio;
use crate::handle::{file_handle, Handle};
use crate::node::{IoPath, SessionWrite, UncachedInvalidation, VoidportInode, WriteExtent};
use crate::ops::{Privileged, Through, Unserved};
use crate::rwsem::{Exclusive, InodeLock, InvalidateLock, Shared};
use crate::vfs::{length, write_sync};

pub(crate) unsafe extern "C" fn write_iter(
    iocb: *mut bindings::kiocb,
    from: *mut bindings::iov_iter,
) -> isize {
    // SAFETY: the VFS passes a live request on a voidport file and its source.
    match unsafe { write(iocb, from) } {
        // SAFETY: as above.
        Ok(written) if written > 0 => length(unsafe { write_sync(iocb, written) }),
        written => length(written),
    }
}

pub(crate) fn send_until_written(
    length: u64,
    mut send: impl FnMut(u64) -> Result<u32>,
) -> Result<u64> {
    let mut next = write::start(length);
    loop {
        match next {
            Next::Send { from } => next = write::next(length, from, send(from)),
            Next::Return(written) => return Ok(written),
            Next::Fail(error) => return Err(error),
            Next::Overrun => return Err(EIO),
        }
    }
}

enum InodeHold<'i> {
    Shared { _guard: InodeLock<'i, Shared> },
    Exclusive { _guard: InodeLock<'i, Exclusive> },
}

/// # Safety
///
/// `iocb` is a live request on a voidport file, and `from` is its source.
unsafe fn write(iocb: *mut bindings::kiocb, from: *mut bindings::iov_iter) -> Result<isize> {
    let _scope = NoFsScope::enter();
    // SAFETY: the request is on a live file, whose inode is live and
    // initialised for this call.
    let (inode, handle, o_direct) = unsafe {
        let file = (*iocb).ki_filp;
        (
            VoidportInode::from_file(file),
            file_handle(file).ok_or(EIO)?,
            crate::vfs::direct(iocb),
        )
    };
    let bypasses_cache = inode.io_path(Some(handle), o_direct) == IoPath::Direct;
    let mut want_shared = o_direct && !handle.appends();
    loop {
        let hold = if want_shared {
            InodeHold::Shared {
                _guard: inode.lock_shared()?,
            }
        } else {
            InodeHold::Exclusive {
                _guard: inode.lock_exclusive()?,
            }
        };
        // SAFETY: the request and its source are live. The checks move a
        // write with `IOCB_APPEND` to the presented size and cut the source
        // at the limits of the file.
        let count = unsafe { bindings::generic_write_checks(iocb, from) };
        let length = usize::try_from(count).map_err(|_| Error::from_errno(count as c_int))?;
        if length == 0 {
            return Ok(0);
        }
        // SAFETY: the request is live.
        let position = unsafe { (*iocb).ki_pos };
        if matches!(hold, InodeHold::Shared { .. })
            && position + length as bindings::loff_t > inode.size()
        {
            drop(hold);
            want_shared = false;
            continue;
        }
        // SAFETY: the promises of the caller hold, and `hold` keeps the inode
        // lock held for the write.
        return unsafe { write_locked(iocb, from, inode, handle, length, bypasses_cache) };
    }
}

/// # Safety
///
/// As [`write`], `handle` is the handle of the file, the checks of the write
/// have passed `length` bytes, `bypasses_cache` shows whether the write goes
/// past the page cache, and the caller holds `inode`'s lock: shared only for a
/// write with `O_DIRECT` inside the file.
unsafe fn write_locked(
    iocb: *mut bindings::kiocb,
    from: *mut bindings::iov_iter,
    inode: VoidportInode<'_>,
    handle: &Handle,
    length: usize,
    bypasses_cache: bool,
) -> Result<isize> {
    // SAFETY: the request is live.
    let offset = u64::try_from(unsafe { (*iocb).ki_pos }).map_err(|_| EINVAL)?;
    let through = Through {
        caller: Caller::current(),
        node_id: inode.id(),
        handle: handle.id(),
    };
    // SAFETY: a check of the credentials of the current task.
    let privileged = if unsafe { bindings::capable(bindings::CAP_FSETID as c_int) } {
        Privileged::Keep
    } else {
        Privileged::Strip
    };
    let write_at = |offset: u64, source: Buffer| {
        let placement = if handle.appends() {
            Placement::End
        } else if bypasses_cache {
            Placement::Direct { offset }
        } else {
            Placement::At { offset }
        };
        Write {
            inode,
            epoch: inode.mount().gate().epoch(),
            through,
            offset,
            placement,
            direct: placement.is_direct(),
            privileged,
            source,
        }
    };
    // SAFETY: the source is live, and this task holds no lock that a fault on
    // its pages could need.
    let written = match unsafe { Buffer::take(from, length) } {
        // SAFETY: the promises of the caller hold, and the buffer took the
        // bytes of the source from the position of the request on.
        Ok(source) => unsafe { write_part(iocb, from, write_at(offset, source))? },
        // SAFETY: as above. The failed extraction left the source as it was.
        Err(error) if error == EFAULT => unsafe {
            write_bounced(iocb, from, inode, offset, length, write_at)?
        },
        Err(error) => return Err(error),
    };
    isize::try_from(written).map_err(|_| EOVERFLOW)
}

/// # Safety
///
/// As [`write_locked`], and `offset` is the position of the request.
unsafe fn write_bounced<'a>(
    iocb: *mut bindings::kiocb,
    from: *mut bindings::iov_iter,
    inode: VoidportInode<'a>,
    offset: u64,
    length: usize,
    write_at: impl Fn(u64, Buffer) -> Write<'a>,
) -> Result<usize> {
    let budget = inode.write_bounce_budget();
    let mut total = 0;
    while total < length {
        let wanted = (length - total).min(budget);
        // SAFETY: the source is live, and this task holds no lock that a
        // fault on its pages could need.
        let (source, filled_all) = match unsafe { Buffer::bounce_from_iter(from, wanted) } {
            Ok(bounced) => bounced,
            Err(error) if total == 0 => return Err(error),
            Err(_) => break,
        };
        let copied = source.len();
        let write = write_at(offset + total as u64, source);
        // SAFETY: the promises of the caller hold, and the buffer copied the
        // bytes of the source from the position of the request on.
        match unsafe { write_part(iocb, from, write) } {
            Ok(written) => {
                total += written;
                if !filled_all || written < copied {
                    break;
                }
            }
            Err(error) if total == 0 => return Err(error),
            Err(_) => break,
        }
    }
    Ok(total)
}

/// # Safety
///
/// As [`write_locked`], and the source of `write` holds the bytes that `from`
/// advanced past last.
unsafe fn write_part(
    iocb: *mut bindings::kiocb,
    from: *mut bindings::iov_iter,
    write: Write<'_>,
) -> Result<usize> {
    let outcome = if write.direct {
        // SAFETY: the request is live. Stores through a mapping of the range
        // are sent to the server before the write.
        to_result(unsafe { bindings::kiocb_write_and_wait(iocb, write.source.len()) }).and_then(
            |()| {
                if write.inode.has_uncached_mappings() {
                    let exclusive = write.inode.invalidate_exclusive()?;
                    write.perform_direct_exclusive(&exclusive)
                } else {
                    let shared = write.inode.invalidate_shared()?;
                    write.perform_direct_shared(shared)
                }
            },
        )
    } else {
        write
            .inode
            .invalidate_exclusive()
            .and_then(|exclusive| write.perform(&exclusive))
    };
    let written = outcome.as_ref().map_or(0, |&written| written as usize);
    // SAFETY: the request and its source are live. The source still contains
    // the bytes the write did not send.
    unsafe {
        bindings::iov_iter_revert(from, write.source.len() - written);
        (*iocb).ki_pos += written as bindings::loff_t;
    }
    outcome.map(|_| written)
}

struct Write<'a> {
    inode: VoidportInode<'a>,
    epoch: u64,
    through: Through,
    offset: u64,
    placement: Placement,
    direct: bool,
    privileged: Privileged,
    source: Buffer,
}

impl<'a> Write<'a> {
    fn perform(&self, exclusive: &InvalidateLock<'a, Exclusive>) -> Result<u64> {
        if !exclusive.same_inode(self.inode) {
            return Err(EINVAL);
        }
        let size = u64::try_from(self.inode.size()).map_err(|_| EOVERFLOW)?;
        self.write_back_stores(exclusive, size)?;
        let (session_write, outcome, written) = self.send_bytes();
        let mut change = cache::after_write(self.placement, written, size);
        if let Placement::At { offset } = self.placement {
            if !self.fill_cache(exclusive, offset, written) {
                change.drop = offset..offset + written;
            }
        }
        let written_range = self.written_range(size, written);
        let new_size = updated_size(size, change.size);
        apply_cached(exclusive, change, written_range);
        session_write.applied_with_size(new_size);
        outcome
    }

    fn perform_direct_exclusive(&self, exclusive: &InvalidateLock<'a, Exclusive>) -> Result<u64> {
        if !exclusive.same_inode(self.inode) {
            return Err(EINVAL);
        }
        let size = u64::try_from(self.inode.size()).map_err(|_| EOVERFLOW)?;
        let (session_write, outcome, written) = self.send_bytes();
        let change = cache::after_write(self.placement, written, size);
        let written_range = self.written_range(size, written);
        let new_size = updated_size(size, change.size);
        drop_direct_pages(self.inode, change.drop);
        if let Some((start, end)) = whole_pages(written_range) {
            exclusive.invalidate_uncached(UncachedInvalidation::Pages { start, end });
        }
        session_write.applied_with_size(new_size);
        outcome
    }

    fn perform_direct_shared(&self, shared: InvalidateLock<'a, Shared>) -> Result<u64> {
        if !shared.same_inode(self.inode) {
            return Err(EINVAL);
        }
        let size = u64::try_from(self.inode.size()).map_err(|_| EOVERFLOW)?;
        let (session_write, outcome, written) = self.send_bytes();
        let change = cache::after_write(self.placement, written, size);
        let written_range = self.written_range(size, written);
        let new_size = updated_size(size, change.size);
        drop_direct_pages(self.inode, change.drop);
        if self.inode.has_uncached_mappings() {
            drop(shared);
            if let Some((start, end)) = whole_pages(written_range) {
                let exclusive = self.inode.invalidate_exclusive_uninterruptible();
                exclusive.invalidate_uncached(UncachedInvalidation::Pages { start, end });
            }
        }
        session_write.applied_with_size(new_size);
        outcome
    }

    fn send_bytes(&self) -> (SessionWrite<'a>, Result<u64>, u64) {
        let affected = match self.placement {
            Placement::At { offset } | Placement::Direct { offset } => WriteExtent::Bytes {
                offset,
                len: self.source.len() as u64,
            },
            Placement::End => WriteExtent::WholeFile,
        };
        let session_write = SessionWrite::start(self.inode, affected);
        let outcome = send_until_written(self.source.len() as u64, |from| {
            let rest = Rest {
                source: &self.source,
                from: from as usize,
            };
            self.inode.session().write(
                self.through,
                self.offset + from,
                &rest,
                self.privileged,
                Unserved::Waits,
                false,
            )
        });
        let written = *outcome.as_ref().unwrap_or(&0);
        (session_write, outcome, written)
    }

    fn written_range(&self, size: u64, written: u64) -> Range<u64> {
        match self.placement {
            Placement::At { offset } | Placement::Direct { offset } => {
                offset..offset.saturating_add(written)
            }
            Placement::End => size..u64::MAX,
        }
    }

    fn write_back_stores(&self, exclusive: &InvalidateLock<'a, Exclusive>, size: u64) -> Result {
        let (start, end) = match self.placement {
            Placement::End => (size, bindings::loff_t::MAX),
            _ => (
                self.offset,
                (self.offset + self.source.len() as u64 - 1) as bindings::loff_t,
            ),
        };
        let start = bindings::loff_t::try_from(start).map_err(|_| EFBIG)?;
        let mapping = exclusive.inode().mapping().as_ptr();
        // SAFETY: `mapping` is live for `exclusive.inode()`, and `exclusive`
        // holds its invalidate lock exclusively.
        unsafe {
            bindings::filemap_fdatawrite_range(mapping, start, end);
            bindings::filemap_fdatawait_range_keep_errors(mapping, start, end);
        }
        if fatal_signal_pending() {
            return Err(ERESTARTSYS);
        }
        Ok(())
    }

    fn fill_cache(
        &self,
        exclusive: &InvalidateLock<'a, Exclusive>,
        offset: u64,
        written: u64,
    ) -> bool {
        let inode = exclusive.inode();
        if inode.page_cache_bypasses_writes() {
            return false;
        }
        let mapping = inode.mapping().as_ptr();
        let page = PAGE_SIZE as u64;
        let mut at = 0;
        while at < written {
            if inode.page_cache_bypasses_writes() {
                return false;
            }
            let position = offset + at;
            let left = written - at;
            let whole_page = position.is_multiple_of(page) && left >= page;
            // SAFETY: `mapping` is live for `inode`, and `exclusive` holds its
            // invalidate lock exclusively.
            let Ok(folio) = (unsafe { Folio::locked(mapping, position, whole_page) }) else {
                at += (page - position % page).min(left);
                continue;
            };
            let extent = folio.extent();
            let step = (extent.end - position).min(left);
            let whole = position == extent.start && position + step == extent.end;
            if !whole && !folio.uptodate() {
                at += step;
                continue;
            }
            if !inode.may_fill_since(self.epoch) || inode.page_cache_bypasses_writes() {
                return false;
            }
            let mut copied = at as usize;
            let into = (position - extent.start) as usize;
            let filled = folio.each_page(into, step as usize, |bytes, len| {
                // SAFETY: the folio is locked, and `each_page` maps the
                // part for the call.
                unsafe { self.source.copy(copied, bytes, len) };
                copied += len;
                Ok::<(), core::convert::Infallible>(())
            });
            match filled {
                Ok(()) => {}
                Err(never) => match never {},
            }
            folio.flush_dcache();
            if whole {
                folio.mark_uptodate();
            }
            at += step;
        }
        true
    }
}

fn updated_size(old_size: u64, new_size: u64) -> Option<bindings::loff_t> {
    (new_size != old_size)
        .then(|| bindings::loff_t::try_from(new_size).ok())
        .flatten()
}

fn drop_direct_pages(inode: VoidportInode<'_>, drop_range: Range<u64>) {
    let Some((start, end)) = whole_pages(drop_range) else {
        return;
    };
    let mapping = inode.mapping();
    // SAFETY: `mapping` is live for `inode`, and the indices are those of the
    // first and last page (the last one past every page for a range to EOF).
    let failed = unsafe {
        bindings::invalidate_inode_pages2_range(
            mapping.as_ptr(),
            (start >> PAGE_SHIFT) as c_ulong,
            (end >> PAGE_SHIFT) as c_ulong,
        )
    };
    if failed != 0 && failed != ERESTARTSYS.to_errno() {
        mapping.set_error(EIO);
        warn_limited!(Cache, "a direct write left cached pages it could not drop");
    }
}

fn apply_cached(
    exclusive: &InvalidateLock<'_, Exclusive>,
    change: CacheChange,
    written_range: Range<u64>,
) {
    let inode = exclusive.inode();
    let dropped_via_truncate = if let Some((start, end)) = whole_pages(change.drop) {
        // SAFETY: `inode` is live and `exclusive` holds its invalidate lock.
        unsafe { bindings::truncate_pagecache_range(inode.raw(), start, end) };
        true
    } else {
        false
    };
    if let Some((start, end)) = whole_pages(written_range) {
        let kind = if dropped_via_truncate {
            UncachedInvalidation::GenerationOnly
        } else {
            UncachedInvalidation::Pages { start, end }
        };
        exclusive.invalidate_uncached(kind);
    }
}

fn whole_pages(range: Range<u64>) -> Option<(bindings::loff_t, bindings::loff_t)> {
    if range.is_empty() {
        return None;
    }
    let page = PAGE_SIZE as u64;
    let start = bindings::loff_t::try_from(range.start - range.start % page).ok()?;
    let end = range
        .end
        .checked_next_multiple_of(page)
        .and_then(|end| bindings::loff_t::try_from(end - 1).ok())
        .unwrap_or(-1);
    Some((start, end))
}

struct Rest<'a> {
    source: &'a Buffer,
    from: usize,
}

impl Data for Rest<'_> {
    fn len(&self) -> usize {
        self.source.len() - self.from
    }

    fn parts(&self, visit: &mut dyn FnMut(Part) -> Step) -> Result {
        ended(self.source.parts(self.from, self.len(), visit))
    }
}

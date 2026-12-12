// SPDX-License-Identifier: GPL-2.0

use core::ops::{ControlFlow, Range};

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use voidport_transport::part::{Part, Step};
use voidport_transport::task::current_killable;

use crate::connection::Data;
use crate::folio::{extent, Folio};
use crate::handle::Handle;
use crate::node::{SessionWrite, VoidportInode, WriteExtent};
use crate::ops::Unserved;
use crate::vfs::status;
use crate::write::send_until_written;

pub(crate) unsafe extern "C" fn writepages(
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
) -> c_int {
    // SAFETY: writeback passes a live mapping of a live, initialised voidport
    // inode.
    let inode = unsafe { VoidportInode::from_raw((*mapping).host) };
    // SAFETY: the control block is live.
    let limit = unsafe { run_limit(inode, wbc) };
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
            Some(previous) if previous.end == extent.start && end - previous.start <= limit => {
                run = Some(previous.start..end);
            }
            previous => {
                if let Some(previous) = previous {
                    // SAFETY: the folios of the run are under writeback.
                    error = unsafe { send_run(inode, mapping, wbc, previous) };
                }
                run = Some(extent.start..end);
            }
        }
    }
    // SAFETY: as above.
    let last = run.map_or(0, |run| unsafe { send_run(inode, mapping, wbc, run) });
    inode.writers().release_if_clean(inode.mapping());
    if error == 0 {
        last
    } else {
        error
    }
}

/// # Safety
///
/// `wbc` is the live control of the writeback.
unsafe fn run_limit(inode: VoidportInode<'_>, wbc: *const bindings::writeback_control) -> u64 {
    let transport = inode
        .session()
        .write_run_limit()
        .unwrap_or_else(|| inode.bdi_io_bytes());
    // SAFETY: `wbc` is live, as the caller ensures.
    let nr_to_write = unsafe { (*wbc).nr_to_write };
    let budget = u64::try_from(nr_to_write)
        .ok()
        .filter(|&pages| pages > 0)
        .map_or(u64::MAX, |pages| pages.saturating_mul(PAGE_SIZE as u64));
    transport.min(budget).min(u64::from(u32::MAX))
}

/// # Safety
///
/// `mapping` is the live mapping of `inode`, `wbc` is the control of the
/// writeback, and every folio of `run` is under writeback.
unsafe fn send_run(
    inode: VoidportInode<'_>,
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
    run: Range<u64>,
) -> c_int {
    // SAFETY: the promises of the caller hold.
    let sent = unsafe { write_back(inode, run.clone()) };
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

fn unsent(error: Error) -> bool {
    error == ERESTARTSYS || error == EAGAIN
}

pub(crate) unsafe extern "C" fn launder_folio(folio: *mut bindings::folio) -> c_int {
    // SAFETY: the invalidation passes a locked folio of a voidport mapping.
    // The lock leaves it in the page cache while it is sent.
    unsafe {
        if !bindings::folio_clear_dirty_for_io(folio) {
            return 0;
        }
        let inode = VoidportInode::from_raw((*bindings::folio_mapping(folio)).host);
        let Ok(size) = u64::try_from(inode.size()) else {
            return EIO.to_errno();
        };
        let extent = extent(folio);
        if extent.start >= size {
            return 0;
        }
        let laundered = match write_back(inode, extent.start..extent.end.min(size)) {
            Err(error) if unsent(error) => {
                bindings::folio_mark_dirty(folio);
                error.to_errno()
            }
            _ => 0,
        };
        inode.writers().release_if_clean(inode.mapping());
        laundered
    }
}

/// # Safety
///
/// Every folio of `range` remains in `inode`'s page cache: it is under
/// writeback, or locked by this task.
unsafe fn write_back(inode: VoidportInode<'_>, range: Range<u64>) -> Result {
    let unserved = match current_killable() {
        Some(_) => Unserved::Waits,
        None => Unserved::Fails,
    };
    let sent = match inode.writers().first() {
        // SAFETY: the caller promises every folio of `range` stays in cache.
        Some(writer) => unsafe { send_through(&writer, inode, range, unserved) },
        None => Err(EIO),
    };
    match sent {
        Err(error) if !unsent(error) => inode.mapping().set_error(error),
        _ => {}
    }
    sent
}

/// # Safety
///
/// As [`write_back`].
unsafe fn send_through(
    writer: &Handle,
    inode: VoidportInode<'_>,
    range: Range<u64>,
    unserved: Unserved,
) -> Result {
    let mapping = inode.mapping().as_ptr();
    let node_id = inode.id();
    let length = range.end - range.start;
    let session_write = SessionWrite::start(
        inode,
        WriteExtent::Bytes {
            offset: range.start,
            len: length,
        },
    );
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

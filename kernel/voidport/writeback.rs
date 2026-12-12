// SPDX-License-Identifier: GPL-2.0

use core::ops::{ControlFlow, Range};

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::ops::file::WriteRequest;
use voidport_transport::part::{Part, Step};
use voidport_transport::task::{current_killable, fatal_signal_pending, NoFsScope};

use crate::connection::Data;
use crate::folio::{extent, Folio};
use crate::handle::Handle;
use crate::node::{SessionWrite, VoidportInode, WriteExtent};
use crate::ops::Unserved;
use crate::session::{PendingCall, PendingCallError, PipelineSubmit};
use crate::vfs::status;
use crate::write::send_until_written;

struct InFlightWrite<'a> {
    run: Range<u64>,
    writer: Arc<Handle>,
    session_write: SessionWrite<'a>,
    pending: PendingCall<WriteRequest>,
}

pub(crate) unsafe extern "C" fn writepages(
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
) -> c_int {
    let _scope = NoFsScope::enter();
    // SAFETY: writeback passes a live mapping of a live, initialised voidport
    // inode.
    let inode = unsafe { VoidportInode::from_raw((*mapping).host) };
    // SAFETY: the control block is live.
    let limit = unsafe { run_limit(inode, wbc) };
    let mut in_flight: KVec<InFlightWrite<'_>> = KVec::new();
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
                    // SAFETY: the folios of `previous` are under writeback,
                    // and `writepages` drains `in_flight` before returning.
                    error = unsafe { submit_run(inode, mapping, wbc, &mut in_flight, previous) };
                }
                run = Some(extent.start..end);
            }
        }
    }
    if let Some(last) = run {
        let last_error = if in_flight.is_empty() {
            // SAFETY: the folios of the final run are under writeback.
            unsafe { send_run(inode, mapping, wbc, last) }
        } else if fatal_signal_pending() {
            // SAFETY: as above.
            unsafe { finish_run_folios(mapping, last, Err(ERESTARTSYS), wbc) };
            ERESTARTSYS.to_errno()
        } else {
            // SAFETY: as above, and `in_flight` is drained right below.
            unsafe { submit_run(inode, mapping, wbc, &mut in_flight, last) }
        };
        error = first_nonzero(error, last_error);
    }
    // SAFETY: every folio in `in_flight` is under writeback.
    error = first_nonzero(error, unsafe {
        drain_all(&mut in_flight, inode, mapping, wbc)
    });
    inode.writers().release_if_clean(inode.mapping());
    error
}

fn first_nonzero(first: c_int, second: c_int) -> c_int {
    if first == 0 {
        second
    } else {
        first
    }
}

/// # Safety
///
/// `mapping` is the live mapping of `inode`, `wbc` is the live control of the
/// writeback, every folio of `run` is under writeback, and the caller drains
/// `in_flight` before `writepages` returns.
unsafe fn submit_run<'a>(
    inode: VoidportInode<'a>,
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
    in_flight: &mut KVec<InFlightWrite<'a>>,
    run: Range<u64>,
) -> c_int {
    let Some(writer) = inode.writers().first() else {
        // SAFETY: the promises of the caller hold.
        return unsafe { send_run(inode, mapping, wbc, run) };
    };
    let mut error = 0;
    loop {
        let session_write = SessionWrite::start(
            inode,
            WriteExtent::Bytes {
                offset: run.start,
                len: run.end - run.start,
            },
        );
        let folios = Folios {
            mapping,
            range: run.clone(),
        };
        match inode.session().try_submit_write(
            writer.through(inode.id()),
            run.start,
            &folios,
            !in_flight.is_empty(),
        ) {
            PipelineSubmit::Submitted(pending) => {
                let item = InFlightWrite {
                    run,
                    writer,
                    session_write,
                    pending,
                };
                let pushed = match in_flight.reserve(1, GFP_KERNEL) {
                    Ok(()) => in_flight
                        .push_within_capacity(item)
                        .map_err(|overflow| overflow.0),
                    Err(_) => Err(item),
                };
                if let Err(item) = pushed {
                    // SAFETY: the promises of the caller hold.
                    let finished = unsafe { finish_in_flight(item, inode, mapping, wbc) };
                    return first_nonzero(error, finished);
                }
                return error;
            }
            PipelineSubmit::NeedDrain if !in_flight.is_empty() => {
                drop(session_write);
                in_flight.rotate_left(1);
                if let Some(oldest) = in_flight.pop() {
                    // SAFETY: every folio of `oldest.run` is under writeback.
                    let drained = unsafe { finish_in_flight(oldest, inode, mapping, wbc) };
                    error = first_nonzero(error, drained);
                }
                if fatal_signal_pending() {
                    // SAFETY: the promises of the caller hold.
                    unsafe { finish_run_folios(mapping, run, Err(ERESTARTSYS), wbc) };
                    return first_nonzero(error, ERESTARTSYS.to_errno());
                }
            }
            PipelineSubmit::Failed(submit_error) => {
                drop(session_write);
                // SAFETY: every folio in `in_flight` is under writeback.
                error = first_nonzero(error, unsafe {
                    drain_all(in_flight, inode, mapping, wbc)
                });
                record_writeback_error(inode, Err(submit_error));
                // SAFETY: the promises of the caller hold.
                unsafe { finish_run_folios(mapping, run, Err(submit_error), wbc) };
                return first_nonzero(error, run_status(Err(submit_error)));
            }
            PipelineSubmit::Fallback | PipelineSubmit::NeedDrain => {
                drop(session_write);
                // SAFETY: every folio in `in_flight` is under writeback.
                error = first_nonzero(error, unsafe {
                    drain_all(in_flight, inode, mapping, wbc)
                });
                if fatal_signal_pending() {
                    // SAFETY: the promises of the caller hold.
                    unsafe { finish_run_folios(mapping, run, Err(ERESTARTSYS), wbc) };
                    return first_nonzero(error, ERESTARTSYS.to_errno());
                }
                // SAFETY: the promises of the caller hold, and `in_flight` is
                // now empty so `send_run` cannot block on a connection we hold.
                return first_nonzero(error, unsafe { send_run(inode, mapping, wbc, run) });
            }
        }
    }
}

/// # Safety
///
/// `mapping` is the live mapping of `inode`, `wbc` is the live control of the
/// writeback, and every folio of every item in `in_flight` is under writeback.
unsafe fn drain_all(
    in_flight: &mut KVec<InFlightWrite<'_>>,
    inode: VoidportInode<'_>,
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
) -> c_int {
    let mut error = 0;
    for item in core::mem::take(in_flight) {
        // SAFETY: the promises of the caller hold.
        let drained = unsafe { finish_in_flight(item, inode, mapping, wbc) };
        error = first_nonzero(error, drained);
    }
    error
}

/// # Safety
///
/// `mapping` is the live mapping of `inode`, `wbc` is the live control of the
/// writeback, and every folio of `item.run` is under writeback.
unsafe fn finish_in_flight(
    item: InFlightWrite<'_>,
    inode: VoidportInode<'_>,
    mapping: *mut bindings::address_space,
    wbc: *mut bindings::writeback_control,
) -> c_int {
    let InFlightWrite {
        run,
        writer,
        session_write,
        pending,
    } = item;
    let length = run.end - run.start;
    let sent = match pending.wait(inode.session()) {
        Ok(written) if u64::from(written) == length => {
            session_write.applied();
            Ok(())
        }
        Ok(written) if written > 0 && u64::from(written) < length => {
            let rest = run.start + u64::from(written)..run.end;
            // SAFETY: every folio of `rest` remains under writeback.
            let tail = unsafe {
                send_through_in(&writer, inode, rest, writeback_unserved(), session_write)
            };
            record_writeback_error(inode, tail);
            tail
        }
        Ok(_) => {
            session_write.applied();
            record_writeback_error(inode, Err(EIO));
            Err(EIO)
        }
        Err(PendingCallError::Retry) => {
            drop(session_write);
            // SAFETY: every folio of `run` remains under writeback.
            unsafe { write_back(inode, run.clone()) }
        }
        Err(PendingCallError::Failed(error)) => {
            session_write.applied();
            record_writeback_error(inode, Err(error));
            Err(error)
        }
    };
    // SAFETY: every folio of `run` is under writeback, ended once here.
    unsafe { finish_run_folios(mapping, run, sent, wbc) };
    run_status(sent)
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
    // SAFETY: as above.
    unsafe { finish_run_folios(mapping, run, sent, wbc) };
    run_status(sent)
}

/// # Safety
///
/// `mapping` is live, `wbc` is the live control of the current task's
/// writeback, and every folio of `run` is under writeback.
unsafe fn finish_run_folios(
    mapping: *mut bindings::address_space,
    run: Range<u64>,
    sent: Result,
    wbc: *mut bindings::writeback_control,
) {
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
}

fn run_status(sent: Result) -> c_int {
    match sent {
        Err(error) if error == EAGAIN => 0,
        sent => status(sent),
    }
}

fn unsent(error: Error) -> bool {
    error == ERESTARTSYS || error == EAGAIN
}

fn writeback_unserved() -> Unserved {
    match current_killable() {
        Some(_) => Unserved::Waits,
        None => Unserved::Fails,
    }
}

fn record_writeback_error(inode: VoidportInode<'_>, sent: Result) {
    if let Err(error) = sent {
        if !unsent(error) {
            inode.mapping().set_error(error);
        }
    }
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
    let unserved = writeback_unserved();
    let sent = match inode.writers().first() {
        // SAFETY: the caller promises every folio of `range` stays in cache.
        Some(writer) => unsafe { send_through(&writer, inode, range, unserved) },
        None => Err(EIO),
    };
    record_writeback_error(inode, sent);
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
    let session_write = SessionWrite::start(
        inode,
        WriteExtent::Bytes {
            offset: range.start,
            len: range.end - range.start,
        },
    );
    // SAFETY: the promises of the caller hold.
    unsafe { send_through_in(writer, inode, range, unserved, session_write) }
}

/// # Safety
///
/// As [`write_back`].
unsafe fn send_through_in(
    writer: &Handle,
    inode: VoidportInode<'_>,
    range: Range<u64>,
    unserved: Unserved,
    session_write: SessionWrite<'_>,
) -> Result {
    let mapping = inode.mapping().as_ptr();
    let node_id = inode.id();
    let length = range.end - range.start;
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

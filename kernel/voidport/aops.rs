// SPDX-License-Identifier: GPL-2.0

use core::convert::Infallible;
use core::ops::ControlFlow;

use kernel::bindings;
use kernel::prelude::*;

use crate::ahead::Reader;
use crate::connection::{ReadEnd, ReadPages, ReadRange};
use crate::folio::{FolioRun, ReadFolio, ReadFolios, Readahead};
use crate::mount::Mount;
use crate::node::inode_mount;
use crate::part::Part;
use crate::session::handed;
use crate::task::NoFsScope;
use crate::vtable::Table;
use crate::wire::{Behind, Caller, Source};

pub(crate) static DATA_AOPS: Table<bindings::address_space_operations> =
    Table::new(bindings::address_space_operations {
        read_folio: Some(read_folio),
        readahead: Some(readahead),
        dirty_folio: Some(bindings::filemap_dirty_folio),
        writepages: Some(crate::writeback::writepages),
        launder_folio: Some(crate::writeback::launder_folio),
        migrate_folio: Some(bindings::filemap_migrate_folio),
        ..pin_init::zeroed()
    });

enum Unfilled {
    /// The read failed; the folios are still locked and their reads are the
    /// caller's to end.
    Failed(Error),
    /// A recall or a lapse of the window delays the fills of the file of this
    /// node, and the folios are still locked.
    Delayed(&'static Mount, u64),
    /// The caller left while the reply was streaming into the folios; the
    /// reader ends their reads.
    Handed,
}

impl From<Error> for Unfilled {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

unsafe extern "C" fn read_folio(file: *mut bindings::file, folio: *mut bindings::folio) -> c_int {
    // SAFETY: the read path passes a live folio locked for us, whose read we
    // end.
    let folios = ReadFolios::of_folio(unsafe { ReadFolio::from_raw(folio) });
    let mut filled = 0;
    // SAFETY: the read path passes a file that authorizes the read.
    match unsafe { fill(file, &folios, &mut filled) } {
        Ok(()) => {
            folios.end_reads(filled);
            0
        }
        // A handed folio is ended by the reader, as an asynchronous read is.
        Err(Unfilled::Handed) => {
            folios.hand_over();
            0
        }
        // The caller looks the folio up again and reads it once the fill may
        // go ahead.
        Err(Unfilled::Delayed(mount, node_id)) => {
            folios.unlock();
            match mount.grants.gate().wait_to_fill(&mount.session, node_id) {
                Ok(()) => bindings::positive_aop_returns_AOP_TRUNCATED_PAGE as c_int,
                Err(error) => error.to_errno(),
            }
        }
        Err(Unfilled::Failed(error)) => {
            folios.end_reads(filled);
            error.to_errno()
        }
    }
}

/// Reads every folio of the request with the reads of one range, so the
/// request costs the reads its bytes need, not one read for each folio.
unsafe extern "C" fn readahead(rac: *mut bindings::readahead_control) {
    // SAFETY: the readahead path passes a live control block; its file
    // authorizes the reads, and each folio it yields is locked for us.
    let file = unsafe { (*rac).file };
    // SAFETY: as above, and only this call uses the control block.
    let Some(folios) = (unsafe { Readahead::new(rac) }).into_folios() else {
        return;
    };
    let mut filled = 0;
    // No fill error promises that another wire attempt can succeed, so a
    // failed fill ends the reads of the folios it did not fill, and a later
    // synchronous read retries each of them independently.
    // SAFETY: `file` authorizes the read.
    match unsafe { fill(file, &folios, &mut filled) } {
        Ok(()) | Err(Unfilled::Failed(_) | Unfilled::Delayed(..)) => folios.end_reads(filled),
        // The reader ends the reads of handed folios.
        Err(Unfilled::Handed) => folios.hand_over(),
    }
}

/// Fills the folios of `folios` from the start, and counts in `filled` the
/// bytes of them that show the file, all of them once this returns `Ok`.
///
/// # Safety
///
/// The folios are folios of a voidport inode's mapping; `file`, if non-null,
/// must be a live file open on that inode.
unsafe fn fill(
    file: *mut bindings::file,
    folios: &ReadFolios,
    filled: &mut usize,
) -> core::result::Result<(), Unfilled> {
    if file.is_null() {
        return Err(EIO.into());
    }
    // SAFETY: `file` is live; its inode is the folios', and its private data
    // holds the wire handle the read needs.
    let (inode, handle, caller) = unsafe {
        let inode = (*file).f_inode;
        let handle = crate::handle::handle_of(file).ok_or(EIO)?;
        (inode, handle, Caller::of_file(file))
    };
    // SAFETY: the inode belongs to a live voidport superblock.
    let mount = unsafe { inode_mount(inode) };
    // SAFETY: the inode is live for this call.
    let node_id = unsafe { crate::node::id_of(inode) };
    if !mount.grants.gate().may_fill(node_id) {
        return Err(Unfilled::Delayed(mount, node_id));
    }
    // SAFETY: as above.
    let reader = unsafe { Reader::new(inode, caller, handle) };
    let run = folios.run();
    let (pos, size) = (run.position(), run.len());
    let _scope = NoFsScope::enter();
    // SAFETY: the folios are locked by this caller until their reads end.
    let pages = ReadPages::Folio(unsafe { FolioPages::new(run) });
    while *filled < size {
        let offset = pos
            .checked_add(u64::try_from(*filled).map_err(|_| EOVERFLOW)?)
            .ok_or(EOVERFLOW)?;
        let range = ReadRange::new(pages.clone(), *filled);
        let read = match reader.read(offset, range) {
            Ok(read) => read,
            Err(error) if error == handed() => return Err(Unfilled::Handed),
            Err(error) => return Err(error.into()),
        };
        if read.filled == 0 && !read.exhausted {
            return Err(EIO.into());
        }
        *filled += read.filled;
        if read.exhausted {
            // SAFETY: only bytes beyond the end the reply reported are zeroed.
            unsafe { zero_run(run, *filled, size - *filled) };
            *filled = size;
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Read {
    pub(crate) filled: usize,
    pub(crate) exhausted: bool,
}

/// The folios of a run that a read fills.
#[derive(Clone, Copy)]
pub(crate) struct FolioPages(FolioRun);

// SAFETY: the folios are locked for the whole time a range of them is in
// flight, by the caller or, once handed, by the reader that ends their reads;
// only the one that holds the range writes it.
unsafe impl Send for FolioPages {}
// SAFETY: as above; the folios are never written through a shared reference.
unsafe impl Sync for FolioPages {}

impl FolioPages {
    /// # Safety
    ///
    /// The folios of `run` must be locked for as long as a range of them is
    /// in flight.
    pub(crate) unsafe fn new(run: FolioRun) -> Self {
        Self(run)
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// The bytes lie within the run, and `behind` follows them in `source`.
    pub(crate) fn receive(
        &mut self,
        source: &impl Source,
        at: usize,
        len: usize,
        behind: Behind,
    ) -> Result {
        let mut left = len;
        // SAFETY: the folios are locked and handed to this reader, and the
        // caller checked that the bytes lie within them. `each_page` maps
        // each part for the call.
        unsafe {
            self.0.each_page(at, len, |map, step| {
                left -= step;
                let bytes = core::slice::from_raw_parts_mut(map, step);
                source.receive_exact_before(bytes, behind.after_part(left))
            })
        }
    }

    /// The bytes lie within the run.
    pub(crate) fn parts<B>(
        &self,
        at: usize,
        len: usize,
        visit: &mut dyn FnMut(Part) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        // SAFETY: the folios are locked while a range of them is in flight,
        // and a part does not outlive the visit.
        unsafe { self.0.parts(at, len, visit) }
    }

    /// Ends the reads of the folios, of which the first `start` bytes
    /// arrived with earlier replies and the bytes up to `at` with this one. A
    /// folio is uptodate when every byte of it arrived, or when the file
    /// ended before its end and the rest is zero-filled. The bytes of a reply
    /// lost before its closing piece count for nothing, as they do for a read
    /// that waits for that reply.
    pub(crate) fn complete(self, start: usize, at: usize, end: ReadEnd) {
        let filled = match end {
            ReadEnd::EndOfFile => {
                // SAFETY: the folios are locked, handed to this reader, and
                // the range past the end of the file lies within them.
                unsafe { zero_run(self.0, at, self.0.len() - at) };
                self.0.len()
            }
            ReadEnd::Full | ReadEnd::Stopped => at,
            // A refused read got no byte, so `at` is `start` there too.
            ReadEnd::Refused(_) | ReadEnd::Lost => start,
        };
        // SAFETY: the folios are locked and this reader is the one that ends
        // their reads, exactly once.
        unsafe { self.0.end_reads(filled) };
    }
}

/// # Safety
///
/// The folios of `run` must be locked and `offset..offset + size` within it.
unsafe fn zero_run(run: FolioRun, offset: usize, size: usize) {
    // SAFETY: the folios are locked and have the bytes, as the caller
    // ensures, and `each_page` maps each part for the call.
    let Ok(()) = unsafe {
        run.each_page(offset, size, |map, step| {
            core::ptr::write_bytes(map, 0, step);
            Ok::<(), Infallible>(())
        })
    };
}

// SPDX-License-Identifier: GPL-2.0

use core::convert::Infallible;
use core::ops::ControlFlow;

use kernel::bindings;
use kernel::prelude::*;
use voidport_transport::part::Part;
use voidport_transport::task::NoFsScope;
use voidport_transport::wire::{Behind, Caller, Source};

use crate::ahead::Reader;
use crate::connection::{ReadEnd, ReadPages, ReadRange};
use crate::folio::{FolioRun, ReadFolio, ReadFolios, Readahead};
use crate::node::VoidportInode;
use crate::session::ExchangeError;
use crate::vtable::Table;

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

enum Unfilled<'a> {
    Failed(Error),
    Delayed(VoidportInode<'a>),
    Handed,
}

impl From<Error> for Unfilled<'_> {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

unsafe extern "C" fn read_folio(file: *mut bindings::file, folio: *mut bindings::folio) -> c_int {
    // SAFETY: the read path passes a live folio locked for us, whose read we
    // end.
    let folios = ReadFolios::of_folio(unsafe { ReadFolio::from_raw(folio) });
    if file.is_null() {
        folios.end_reads(0);
        return EIO.to_errno();
    }
    // SAFETY: `file` is non-null and live for this callback, so its inode is
    // live and initialised for the callback scope.
    let inode = unsafe { VoidportInode::from_file(file) };
    let mut filled = 0;
    // SAFETY: the read path passes a live file that authorizes the read.
    match unsafe { fill(inode, file, &folios, &mut filled, true) } {
        Ok(()) => {
            folios.end_reads(filled);
            0
        }
        Err(Unfilled::Handed) => {
            folios.hand_over();
            0
        }
        Err(Unfilled::Delayed(delayed)) => {
            folios.unlock();
            match delayed
                .mount()
                .gate()
                .wait_to_fill(delayed.session(), delayed.id())
            {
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

unsafe extern "C" fn readahead(rac: *mut bindings::readahead_control) {
    // SAFETY: the readahead path passes a live control block; its file
    // authorizes the reads, and each folio it yields is locked for us.
    let file = unsafe { (*rac).file };
    // SAFETY: as above, and only this call uses the control block.
    let Some(folios) = (unsafe { Readahead::new(rac) }).into_folios() else {
        return;
    };
    if file.is_null() {
        folios.end_reads(0);
        return;
    }
    // SAFETY: `file` is non-null and live for this callback.
    let inode = unsafe { VoidportInode::from_file(file) };
    let mut filled = 0;
    // SAFETY: `file` authorizes the read.
    match unsafe { fill(inode, file, &folios, &mut filled, false) } {
        Ok(()) | Err(Unfilled::Failed(_) | Unfilled::Delayed(_)) => folios.end_reads(filled),
        Err(Unfilled::Handed) => folios.hand_over(),
    }
}

/// # Safety
///
/// The folios are folios of `inode`'s mapping; `file` must be a live file open
/// on `inode`.
unsafe fn fill<'a>(
    inode: VoidportInode<'a>,
    file: *mut bindings::file,
    folios: &ReadFolios,
    filled: &mut usize,
    fatal_only: bool,
) -> core::result::Result<(), Unfilled<'a>> {
    // SAFETY: `file` is live; its private data holds the wire handle the read
    // needs.
    let (handle, caller) = unsafe {
        let handle = crate::handle::file_handle(file).ok_or(EIO)?;
        (handle, Caller::of_file(file))
    };
    if !inode.mount().gate().may_fill(inode.id()) {
        return Err(Unfilled::Delayed(inode));
    }
    let _scope = NoFsScope::enter();
    // SAFETY: `file` is a live voidport file of `inode`.
    let mut binding = unsafe { handle.ensure_live(inode, file, fatal_only)? };
    let mut reader = Reader::new(inode, binding.through(caller), fatal_only);
    let run = folios.run();
    let (pos, size) = (run.position(), run.len());
    // SAFETY: the folios are locked by this caller until their reads end.
    let pages = ReadPages::Folio(unsafe { FolioPages::new(run) });
    while *filled < size {
        let offset = pos
            .checked_add(u64::try_from(*filled).map_err(|_| EOVERFLOW)?)
            .ok_or(EOVERFLOW)?;
        let range = ReadRange::new(pages.clone(), *filled);
        let read = match reader.read(offset, range) {
            Ok(read) => read,
            Err(ExchangeError::Handed) => return Err(Unfilled::Handed),
            Err(ExchangeError::Failed(error))
                if error == EBADF && inode.mount().options().immutable =>
            {
                // SAFETY: `file` is a live voidport file of `inode`.
                let next = unsafe { handle.ensure_live(inode, file, fatal_only)? };
                if next.generation != binding.generation {
                    binding = next;
                    reader = Reader::new(inode, binding.through(caller), fatal_only);
                    continue;
                }
                return Err(error.into());
            }
            Err(ExchangeError::Failed(error)) => return Err(error.into()),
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

    pub(crate) fn complete(self, start: usize, at: usize, end: ReadEnd) {
        let filled = match end {
            ReadEnd::EndOfFile => {
                // SAFETY: the folios are locked, handed to this reader, and
                // the range past the end of the file lies within them.
                unsafe { zero_run(self.0, at, self.0.len() - at) };
                self.0.len()
            }
            ReadEnd::Full | ReadEnd::Stopped => at,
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

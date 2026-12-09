// SPDX-License-Identifier: GPL-2.0

use core::mem::ManuallyDrop;
use core::ops::{ControlFlow, Range};

use kernel::bindings;
use kernel::error::from_err_ptr;
use kernel::page::{PAGE_SHIFT, PAGE_SIZE};
use kernel::prelude::*;
use kernel::sync::atomic::Acquire;
use kernel::sync::barrier::{smp_mb, Write};
use voidport_transport::pages::{folio_page, page_flags, put_folio, test_flag, vm_bug_on};

use crate::mapping::Mapping;
use crate::part::Part;
use crate::parts::within_pages;
use crate::readahead::Cursor;
use crate::vfs::generated::{FGP_CREAT, FGP_LOCK};

/// The bits of the order in the flags of the second page of a large folio, as
/// `folio_large_order` of `linux/mm.h` reads them.
const FOLIO_ORDER_MASK: c_ulong = 0xff;

/// A folio of a page cache, referenced until the value is dropped, and locked
/// by this task when `locked`.
pub(crate) struct Folio {
    folio: *mut bindings::folio,
    locked: bool,
}

impl Folio {
    /// # Safety
    ///
    /// `mapping` is live, and the folio is under writeback or locked by this
    /// task.
    pub(crate) unsafe fn cached(
        mapping: *mut bindings::address_space,
        position: u64,
    ) -> Result<Self> {
        let index = index_of(position)?;
        // SAFETY: `mapping` is live, as the caller ensures. The lookup only
        // takes a reference.
        let folio = from_err_ptr(unsafe { filemap_get_folio(mapping, index, 0, 0) })?;
        Ok(Self {
            folio,
            locked: false,
        })
    }

    /// The folio is created when it is absent and `create` is set.
    ///
    /// # Safety
    ///
    /// `mapping` is live, and the caller holds its invalidate lock.
    pub(crate) unsafe fn locked(
        mapping: *mut bindings::address_space,
        position: u64,
        create: bool,
    ) -> Result<Self> {
        let index = index_of(position)?;
        let flags = if create {
            FGP_LOCK | FGP_CREAT
        } else {
            FGP_LOCK
        };
        // SAFETY: `mapping` is live, as the caller ensures.
        let gfp = unsafe { Mapping::from_raw(mapping) }.gfp_mask();
        // SAFETY: as above, and the caller holds the invalidate lock, under
        // which a folio may be created.
        let folio = from_err_ptr(unsafe { filemap_get_folio(mapping, index, flags, gfp) })?;
        Ok(Self {
            folio,
            locked: true,
        })
    }

    pub(crate) fn as_ptr(&self) -> *mut bindings::folio {
        self.folio
    }

    pub(crate) fn extent(&self) -> Range<u64> {
        // SAFETY: the folio is locked or under writeback while this value
        // exists.
        unsafe { extent(self.folio) }
    }

    /// Whether every byte of the folio shows the file. The folio is locked.
    pub(crate) fn uptodate(&self) -> bool {
        // SAFETY: the folio is referenced, and starts with its head page.
        let flags = unsafe { page_flags(folio_page(self.folio, 0)) };
        // The acquire orders the reads of the bytes after the read of the
        // flag.
        flags.load(Acquire) & 1 << bindings::pageflags_PG_uptodate != 0
    }

    /// Marks every byte of the folio as showing the file, after this task
    /// wrote all of them into the locked folio.
    pub(crate) fn mark_uptodate(&self) {
        // A task that sees the flag reads the bytes written before it.
        smp_mb(Write);
        // SAFETY: the folio is referenced, and starts with its head page.
        let flags = unsafe { page_flags(folio_page(self.folio, 0)) };
        // SAFETY: the folio is locked by this task, which wrote it whole.
        unsafe { bindings::set_bit(bindings::pageflags_PG_uptodate as usize, flags.as_ptr()) };
    }

    pub(crate) fn each_page<E>(
        &self,
        offset: usize,
        len: usize,
        visit: impl FnMut(*mut u8, usize) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        // SAFETY: the folio remains in the page cache while this value
        // exists, and the parts lie within it.
        unsafe { each_page(self.folio, offset, len, visit) }
    }

    /// Makes the bytes this task wrote into the folio visible to the
    /// instruction cache, on architectures whose caches are not unified.
    pub(crate) fn flush_dcache(&self) {
        // SAFETY: the folio is referenced.
        unsafe { flush_dcache_folio(self.folio) };
    }

    pub(crate) fn parts<B>(
        &self,
        offset: usize,
        len: usize,
        visit: &mut dyn FnMut(Part) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        // SAFETY: the folio remains in the page cache while this value
        // exists, and a part does not outlive the visit.
        unsafe { folio_parts(self.folio, offset, len, visit) }
    }
}

impl Drop for Folio {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: this value has the lock of the folio.
            unsafe { bindings::folio_unlock(self.folio) };
        }
        // SAFETY: this value has a reference to the folio, which it gives
        // back.
        unsafe { put_folio(self.folio) };
    }
}

/// An uptodate folio of a page cache, which the value keeps from being freed
/// until it is dropped.
pub(crate) struct ReadCached(*mut bindings::folio);

// SAFETY: the value holds only a reference to the folio, which any task may
// give back.
unsafe impl Send for ReadCached {}

impl ReadCached {
    /// The folio of the page at `index` of `file`, read into its page cache
    /// when the cache does not hold it.
    ///
    /// # Safety
    ///
    /// `file` is a live voidport file, whose invalidate lock the caller holds
    /// shared, and the caller holds no folio of it.
    pub(crate) unsafe fn read(file: *mut bindings::file, index: c_ulong) -> Result<Self> {
        // SAFETY: the caller promises a live file, whose mapping lives as
        // long, under the invalidate lock that the read expects. The read
        // fills a missing folio with `read_folio` of the mapping.
        let folio = from_err_ptr(unsafe {
            bindings::read_cache_folio((*file).f_mapping, index, None, file)
        })?;
        Ok(Self(folio))
    }
}

impl Drop for ReadCached {
    fn drop(&mut self) {
        // SAFETY: this value has a reference to the folio, which it gives
        // back.
        unsafe { put_folio(self.0) };
    }
}

/// A locked folio whose read the holder of this value ends. A value dropped
/// before its read ends ends the read as failed.
pub(crate) struct ReadFolio(*mut bindings::folio);

impl ReadFolio {
    /// # Safety
    ///
    /// `folio` is a locked folio of a page cache whose read the caller would
    /// end, and the value ends it in its place.
    pub(crate) unsafe fn from_raw(folio: *mut bindings::folio) -> Self {
        Self(folio)
    }

    /// The run of the folio alone, whose read the holder of the run ends in
    /// the place of this value.
    fn into_run(self) -> FolioRun {
        let folio = ManuallyDrop::new(self).0;
        // SAFETY: the folio is locked, so it stays in the page cache of its
        // mapping, at its index, and its size does not change.
        unsafe {
            FolioRun {
                mapping: (*folio).__bindgen_anon_1.__bindgen_anon_1.mapping,
                first: index(folio),
                len: byte_length(folio),
            }
        }
    }
}

impl Drop for ReadFolio {
    fn drop(&mut self) {
        // SAFETY: the folio is locked, and its read ends here, once.
        unsafe { bindings::folio_end_read(self.0, false) };
    }
}

/// Folios of a page cache that follow each other, `len` bytes from the page
/// `first` on, each locked while a value of this type refers to it.
#[derive(Clone, Copy)]
pub(crate) struct FolioRun {
    mapping: *mut bindings::address_space,
    first: c_ulong,
    len: usize,
}

impl FolioRun {
    /// The position of the first byte of the run in its file.
    pub(crate) fn position(&self) -> u64 {
        (self.first as u64) << PAGE_SHIFT
    }

    /// The number of bytes of the run.
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// The folio that holds the byte `at` of the run, and the offset of that
    /// byte in it.
    ///
    /// # Safety
    ///
    /// The folios of the run are locked, and `at` lies within the run.
    unsafe fn folio_at(&self, at: usize) -> (*mut bindings::folio, usize) {
        let page = self.first + (at / PAGE_SIZE) as c_ulong;
        // SAFETY: the mapping has a locked folio at every page of the run, as
        // the caller ensures, and the lock keeps the folio in the page cache.
        let folio = unsafe { bindings::xa_load(&raw mut (*self.mapping).i_pages, page) }
            .cast::<bindings::folio>();
        // SAFETY: the folio is locked.
        let pages_before = (page - unsafe { index(folio) }) as usize;
        (folio, pages_before * PAGE_SIZE + at % PAGE_SIZE)
    }

    /// Calls `visit` with each part of the bytes `at..at + len` of the run
    /// that lies in one page, in order, until it stops.
    ///
    /// # Safety
    ///
    /// The folios of the run are locked while a part that `visit` is given
    /// exists, and the bytes lie within the run.
    pub(crate) unsafe fn parts<B>(
        &self,
        at: usize,
        len: usize,
        visit: &mut dyn FnMut(Part) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        within_pages(at, len, PAGE_SIZE).try_for_each(|(position, len)| {
            // SAFETY: the folios are locked and the byte lies within the run,
            // as the caller ensures.
            let (folio, offset) = unsafe { self.folio_at(position) };
            // SAFETY: the lock stops the folio from being freed while the
            // part exists, and the part lies within one page of it.
            visit(unsafe { Part::folio(folio, offset, len) })
        })
    }

    /// Calls `visit` with the address and the length of each part of the
    /// bytes `at..at + len` of the run that lies in one page, mapped for the
    /// call, and stops at the first error.
    ///
    /// # Safety
    ///
    /// The folios of the run are locked, and the bytes lie within the run.
    pub(crate) unsafe fn each_page<E>(
        &self,
        at: usize,
        len: usize,
        mut visit: impl FnMut(*mut u8, usize) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        for (position, step) in within_pages(at, len, PAGE_SIZE) {
            // SAFETY: the folios are locked and the byte lies within the run,
            // as the caller ensures.
            let (folio, offset) = unsafe { self.folio_at(position) };
            // SAFETY: the folio stays in the page cache while it is locked,
            // and the part lies within one page of it.
            unsafe { each_page(folio, offset, step, &mut visit) }?;
        }
        Ok(())
    }

    /// Ends the read of every folio of the run: a folio all of whose bytes
    /// are among the first `filled` of the run shows the file, and the read
    /// of any other one failed.
    ///
    /// # Safety
    ///
    /// The folios of the run are locked, and the caller ends their reads,
    /// once.
    pub(crate) unsafe fn end_reads(self, filled: usize) {
        let mut at = 0;
        while at < self.len {
            // SAFETY: the folio is locked until its read ends below, and a
            // folio of the run starts at `at`, the end of the one before.
            let (folio, _) = unsafe { self.folio_at(at) };
            // SAFETY: as above. The length is read before the read ends,
            // after which the folio may leave the page cache.
            let end = at + unsafe { byte_length(folio) };
            let whole = end <= filled;
            if whole {
                // SAFETY: the folio's pages were written on architectures
                // whose instruction and data caches are not unified.
                unsafe { flush_dcache_folio(folio) };
            }
            // SAFETY: the folio is locked, and its read ends here, once.
            unsafe { bindings::folio_end_read(folio, whole) };
            at = end;
        }
    }

    /// Unlocks every folio of the run without ending its read.
    ///
    /// # Safety
    ///
    /// The folios of the run are locked by the caller, which unlocks them
    /// once.
    unsafe fn unlock(self) {
        let mut at = 0;
        while at < self.len {
            // SAFETY: as in `end_reads`, for the unlock.
            let (folio, _) = unsafe { self.folio_at(at) };
            // SAFETY: as above.
            let end = at + unsafe { byte_length(folio) };
            // SAFETY: the folio is locked, and it is unlocked here, once.
            unsafe { bindings::folio_unlock(folio) };
            at = end;
        }
    }
}

/// The folios of a [`FolioRun`], whose reads the holder of this value ends.
/// A value dropped before the reads end ends them as failed.
pub(crate) struct ReadFolios(FolioRun);

impl ReadFolios {
    /// The run of the one folio of `folio`, whose read the value ends in its
    /// place.
    pub(crate) fn of_folio(folio: ReadFolio) -> Self {
        Self(folio.into_run())
    }

    pub(crate) fn run(&self) -> FolioRun {
        self.0
    }

    /// Ends the reads, as [`FolioRun::end_reads`] describes.
    pub(crate) fn end_reads(self, filled: usize) {
        let run = ManuallyDrop::new(self).0;
        // SAFETY: the folios are locked, and this value ends their reads once.
        unsafe { run.end_reads(filled) };
    }

    /// Unlocks the folios without ending their reads, which later reads of
    /// the folios end.
    pub(crate) fn unlock(self) {
        let run = ManuallyDrop::new(self).0;
        // SAFETY: the folios are locked, and this value unlocks them once.
        unsafe { run.unlock() };
    }

    /// Leaves the end of the reads to the reader the folios were handed to.
    pub(crate) fn hand_over(self) {
        core::mem::forget(self);
    }
}

impl Drop for ReadFolios {
    fn drop(&mut self) {
        // SAFETY: the folios are locked, and their reads end here, once.
        unsafe { self.0.end_reads(0) };
    }
}

/// Calls `visit` with each part of the bytes `offset..offset + len` of
/// `folio` that lies in one page, in order, until it stops.
///
/// # Safety
///
/// `folio` is not freed while a part that `visit` is given exists, and the
/// bytes lie within it.
pub(crate) unsafe fn folio_parts<B>(
    folio: *mut bindings::folio,
    offset: usize,
    len: usize,
    visit: &mut dyn FnMut(Part) -> ControlFlow<B>,
) -> ControlFlow<B> {
    within_pages(offset, len, PAGE_SIZE).try_for_each(|(position, len)| {
        // SAFETY: the caller promises that the folio is not freed while a
        // part exists and that the bytes lie within it, and the part lies
        // within one page of the folio.
        visit(unsafe { Part::folio(folio, position, len) })
    })
}

/// Calls `visit` with the address and the length of each part of the bytes
/// `offset..offset + len` of `folio` that lies in one page, mapped for the
/// call, and stops at the first error.
///
/// # Safety
///
/// `folio` remains in the page cache during the call, and the bytes lie
/// within it.
pub(crate) unsafe fn each_page<E>(
    folio: *mut bindings::folio,
    offset: usize,
    len: usize,
    mut visit: impl FnMut(*mut u8, usize) -> core::result::Result<(), E>,
) -> core::result::Result<(), E> {
    for (position, step) in within_pages(offset, len, PAGE_SIZE) {
        // SAFETY: the folio remains in the page cache and has the byte at
        // `position`, as the caller ensures.
        let page = unsafe { folio_page(folio, position / PAGE_SIZE) };
        // SAFETY: the page is in memory. A local mapping belongs to this task
        // and remains valid while it sleeps.
        let mapped = unsafe { bindings::kmap_local_page(page) }.cast::<u8>();
        // SAFETY: the offset lies within the mapped page.
        let map = unsafe { mapped.add(position % PAGE_SIZE) };
        let visited = visit(map, step);
        // SAFETY: `map` lies in the page that this task mapped last.
        unsafe { bindings::kunmap_local(map.cast::<c_void>()) };
        visited?;
    }
    Ok(())
}

/// # Safety
///
/// `folio` is a folio of a page cache that is locked or under writeback, so
/// its geometry is stable.
pub(crate) unsafe fn extent(folio: *mut bindings::folio) -> Range<u64> {
    // SAFETY: the folio is locked or under writeback, as the caller ensures.
    let (start, length) = unsafe { (file_position(folio), byte_length(folio)) };
    start..start + length as u64
}

/// The position of the first byte of `folio` in its file.
///
/// # Safety
///
/// `folio` is a folio of a page cache that is locked or under writeback.
unsafe fn file_position(folio: *mut bindings::folio) -> u64 {
    // SAFETY: the caller upholds the contract of `index`.
    (unsafe { index(folio) } as u64) << PAGE_SHIFT
}

/// The index of the first page of `folio` in its file.
///
/// # Safety
///
/// `folio` is a folio of a page cache that is locked or under writeback.
unsafe fn index(folio: *mut bindings::folio) -> c_ulong {
    // SAFETY: the folio is locked or under writeback, as the caller ensures,
    // so its index is stable.
    unsafe {
        (*folio)
            .__bindgen_anon_1
            .__bindgen_anon_1
            .__bindgen_anon_2
            .index
    }
}

/// The number of bytes of `folio`.
///
/// # Safety
///
/// `folio` is a folio of a page cache that is locked or under writeback.
unsafe fn byte_length(folio: *mut bindings::folio) -> usize {
    // SAFETY: the folio is locked or under writeback, as the caller ensures.
    PAGE_SIZE << unsafe { order(folio) }
}

/// The folio has 2 to the power of the order pages.
///
/// # Safety
///
/// `folio` is live.
unsafe fn order(folio: *mut bindings::folio) -> usize {
    // SAFETY: `folio` is live, as the caller ensures, and starts with its
    // head page.
    if !unsafe { test_flag(folio_page(folio, 0), bindings::pageflags_PG_head) } {
        return 0;
    }
    // SAFETY: `folio` is live, and the flags of the second page of a large
    // folio contain its order.
    let flags = unsafe { (*folio).__bindgen_anon_2.__bindgen_anon_1._flags_1 };
    flags & FOLIO_ORDER_MASK
}

/// The folios a readahead request asks to read, each locked for the caller.
pub(crate) struct Readahead<'a>(&'a mut bindings::readahead_control);

impl Readahead<'_> {
    /// # Safety
    ///
    /// `rac` is the live request that the readahead operation is handed, and
    /// nothing else uses it while the value exists.
    pub(crate) unsafe fn new<'a>(rac: *mut bindings::readahead_control) -> Readahead<'a> {
        // SAFETY: `rac` is live and used only through this value, as the
        // caller ensures.
        Readahead(unsafe { &mut *rac })
    }

    /// Takes every folio the request asks to read as one run, whose reads
    /// the run ends, or `None` for a request without a folio. The request
    /// covers pages that follow each other, and each folio starts at the page
    /// after the last one of the folio before it.
    pub(crate) fn into_folios(self) -> Option<ReadFolios> {
        self.map(ReadFolio::into_run)
            .reduce(|run, next| FolioRun {
                len: run.len + next.len,
                ..run
            })
            .map(ReadFolios)
    }
}

impl Iterator for Readahead<'_> {
    type Item = ReadFolio;

    fn next(&mut self) -> Option<Self::Item> {
        let rac = &mut *self.0;
        let mut cursor = Cursor {
            index: rac._index,
            remaining: rac._nr_pages,
            batch: rac._batch_count,
        };
        let index = cursor.advance();
        let folio = index.map(|index| {
            // SAFETY: the page cache of the request has a locked folio at
            // each index the request covers.
            let folio = unsafe { bindings::xa_load(&raw mut (*rac.mapping).i_pages, index) }
                .cast::<bindings::folio>();
            // SAFETY: the lock stops the folio from leaving the page cache.
            let head = unsafe { folio_page(folio, 0) };
            // SAFETY: as above.
            unsafe {
                vm_bug_on(
                    head,
                    || !test_flag(head, bindings::pageflags_PG_locked),
                    c"VM_BUG_ON_FOLIO(!folio_test_locked(folio))",
                );
            }
            // SAFETY: as above.
            cursor.set_order(unsafe { order(folio) });
            // SAFETY: the request took a reference to the folio, which it
            // gives back here. The lock stops the folio from being freed.
            unsafe { put_folio(folio) };
            // SAFETY: the folio is locked for the caller, which ends its
            // read.
            unsafe { ReadFolio::from_raw(folio) }
        });
        (rac._index, rac._nr_pages, rac._batch_count) =
            (cursor.index, cursor.remaining, cursor.batch);
        folio
    }
}

fn index_of(position: u64) -> Result<c_ulong> {
    c_ulong::try_from(position >> PAGE_SHIFT).map_err(|_| EFBIG)
}

/// The folio at `index` of `mapping`, or an error pointer where the lookup
/// that `flags` ask for fails, allocated with `gfp` and the empty memory
/// policy, as `__filemap_get_folio` allocates it.
///
/// # Safety
///
/// `mapping` is live.
unsafe fn filemap_get_folio(
    mapping: *mut bindings::address_space,
    index: c_ulong,
    flags: bindings::fgf_t,
    gfp: bindings::gfp_t,
) -> *mut bindings::folio {
    let policy = core::ptr::null_mut();
    // SAFETY: the caller upholds the contract of this function.
    unsafe { bindings::__filemap_get_folio_mpol(mapping, index, flags, gfp, policy) }
}

/// Makes the bytes this task wrote into `folio` visible to the instruction
/// cache. The headers of x86 leave `ARCH_IMPLEMENTS_FLUSH_DCACHE_PAGE` unset,
/// so `flush_dcache_folio` on x86 is the empty generic function.
///
/// # Safety
///
/// `folio` is live.
#[cfg(CONFIG_X86)]
pub(crate) unsafe fn flush_dcache_folio(_folio: *mut bindings::folio) {}

/// Makes the bytes this task wrote into `folio` visible to the instruction
/// cache.
///
/// # Safety
///
/// `folio` is live.
#[cfg(not(CONFIG_X86))]
pub(crate) unsafe fn flush_dcache_folio(folio: *mut bindings::folio) {
    // SAFETY: `folio` is live, as the caller ensures.
    unsafe { bindings::flush_dcache_folio(folio) };
}

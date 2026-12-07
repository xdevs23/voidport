// SPDX-License-Identifier: GPL-2.0

use core::convert::Infallible;
use core::ops::ControlFlow;

use kernel::bindings;
use kernel::page::{Page, PAGE_SIZE};
use kernel::prelude::*;

use crate::part::{ended, step, Part};
use crate::parts::within_pages;
use crate::wire::{Behind, Source};

/// The extraction holds the pages of a program, and the buffer owns the pages
/// allocated for it, until the buffer is dropped, so any task can map them,
/// such as the reader of the connection that receives the reply to a direct
/// read.
pub(crate) struct Buffer {
    runs: KVec<Run>,
    len: usize,
}

// SAFETY: the pages of every run remain valid until the buffer is dropped, and
// any task may map them.
unsafe impl Send for Buffer {}
// SAFETY: as above. The bytes are written only by the one reader that a reply
// streams through.
unsafe impl Sync for Buffer {}

/// Pages of the buffer that follow each other: `len` bytes from `offset` in
/// the first page, which are the bytes from `start` on in the buffer.
struct Run {
    pages: Pages,
    offset: usize,
    len: usize,
    start: usize,
}

/// The pages of a run, and what keeps them from being freed.
enum Pages {
    /// The `count` pages of a program that the extraction pinned.
    Pinned {
        extracted: Extracted,
        count: usize,
        /// Whether the pages receive the bytes of a read, which marks them
        /// dirty as they are released.
        dirty: bool,
    },
    /// Pages of kernel memory that the extraction listed without taking a
    /// reference, which may have no count of references.
    Listed(Extracted),
    /// Pages allocated for the buffer.
    Allocated(KVec<Page>),
}

impl Pages {
    /// The `len` bytes from `offset` on in the page `index` of the run.
    ///
    /// # Safety
    ///
    /// The run has a page `index`, and `offset + len` is at most the size of
    /// a page.
    unsafe fn part(&self, index: usize, offset: usize, len: usize) -> Part {
        // SAFETY: the pages remain valid until the buffer is dropped, the run
        // has the page, and the part stops at the end of it, as the caller
        // promises. The kernel counts the references of the pages of a
        // program and of the pages allocated for the buffer, and may not
        // count those of a kernel iterator.
        unsafe {
            match self {
                Self::Pinned { extracted, .. } => Part::page(extracted.page(index), offset, len),
                Self::Listed(extracted) => Part::kernel(extracted.page(index), offset, len),
                Self::Allocated(pages) => Part::page(pages[index].as_ptr(), offset, len),
            }
        }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        if let Self::Pinned {
            extracted,
            count,
            dirty,
        } = self
        {
            // SAFETY: the extraction pinned the `count` pages of the array,
            // which the array frees only after this.
            unsafe {
                bindings::unpin_user_pages_dirty_lock(extracted.0, *count as c_ulong, *dirty)
            };
        }
    }
}

/// The page array that the extraction allocated, or null.
struct Extracted(*mut *mut bindings::page);

impl Extracted {
    /// # Safety
    ///
    /// The array has a page `index`.
    unsafe fn page(&self, index: usize) -> *mut bindings::page {
        // SAFETY: the array has the page, as the caller promises.
        unsafe { *self.0.add(index) }
    }
}

impl Drop for Extracted {
    fn drop(&mut self) {
        // SAFETY: the array is the one the extraction allocated, or null.
        unsafe { bindings::kvfree(self.0.cast::<c_void>()) };
    }
}

impl Buffer {
    /// A fault after the first byte ends the buffer there, so the buffer is
    /// shorter than `length`.
    ///
    /// # Safety
    ///
    /// `iter` is the live iterator of a read or a write, and the caller holds
    /// no lock that a fault on its pages could need.
    pub(crate) unsafe fn take(iter: *mut bindings::iov_iter, length: usize) -> Result<Self> {
        // SAFETY: the iterator is live.
        let (pinned, dirty) = unsafe { (crate::vfs::user_backed(iter), !(*iter).data_source) };
        let mut buffer = Self {
            runs: KVec::new(),
            len: 0,
        };
        while buffer.len < length {
            let mut pages = core::ptr::null_mut();
            let mut offset = 0;
            // SAFETY: the iterator is live, and the extraction allocates the
            // page array, which the run frees.
            let taken = unsafe {
                bindings::iov_iter_extract_pages(
                    iter,
                    &mut pages,
                    length - buffer.len,
                    c_uint::MAX,
                    0,
                    &mut offset,
                )
            };
            // The extraction may allocate the array even when it extracts
            // nothing.
            let extracted = Extracted(pages);
            match usize::try_from(taken) {
                Ok(0) => break,
                Ok(len) => {
                    let pages = if pinned {
                        Pages::Pinned {
                            extracted,
                            count: (offset + len).div_ceil(PAGE_SIZE),
                            dirty,
                        }
                    } else {
                        Pages::Listed(extracted)
                    };
                    let run = Run {
                        pages,
                        offset,
                        len,
                        start: buffer.len,
                    };
                    buffer.runs.push(run, GFP_KERNEL)?;
                    buffer.len += len;
                }
                Err(_) if buffer.len > 0 => break,
                Err(_) => return Err(Error::from_errno(taken as c_int)),
            }
        }
        Ok(buffer)
    }

    /// `length` bytes in zeroed pages allocated for the buffer, which the
    /// reply to a read can fill after a fatal signal ended the caller of the
    /// read, as it can fill the pages of a program, and which a chain holds
    /// as it holds those.
    pub(crate) fn bounce(length: usize) -> Result<Self> {
        let count = length.div_ceil(PAGE_SIZE);
        let mut pages = KVec::with_capacity(count, GFP_KERNEL)?;
        for _ in 0..count {
            pages.push(Page::alloc_page(GFP_KERNEL | __GFP_ZERO)?, GFP_KERNEL)?;
        }
        Self::allocated(pages, length)
    }

    /// The bytes of `from`, up to `length` and at most one page, the block
    /// size of the mount, copied into a page allocated for the buffer, for a
    /// source whose pages the extraction cannot take, such as a mapping of
    /// device memory. The buffer is allocated whole before `from` advances,
    /// so no allocation fails once bytes were taken from it. A fault after
    /// the first byte ends the buffer there, so the buffer is shorter than
    /// `length`.
    ///
    /// # Safety
    ///
    /// `from` is the live iterator of a write, and the caller holds no lock
    /// that a fault on its pages could need.
    pub(crate) unsafe fn bounce_from_iter(
        from: *mut bindings::iov_iter,
        length: usize,
    ) -> Result<Self> {
        let length = length.min(PAGE_SIZE);
        let mut buffer = Self::bounce(length)?;
        let copied = buffer.copy_pages(0, length, &mut |page, offset, part_len| {
            // SAFETY: the page was allocated for the buffer, nothing else
            // refers to it yet, the part lies inside it, and the caller
            // promises a live iterator.
            unsafe { bindings::copy_page_from_iter(page, offset, part_len, from) }
        });
        if copied == 0 && length > 0 {
            return Err(EFAULT);
        }
        buffer.len = copied;
        if let Some(run) = buffer.runs.first_mut() {
            run.len = copied;
        }
        Ok(buffer)
    }

    /// The buffer of the first `len` bytes of `pages`, allocated for it.
    fn allocated(pages: KVec<Page>, len: usize) -> Result<Self> {
        let mut runs = KVec::with_capacity(1, GFP_KERNEL)?;
        runs.push(
            Run {
                pages: Pages::Allocated(pages),
                offset: 0,
                len,
                start: 0,
            },
            GFP_KERNEL,
        )?;
        Ok(Self { runs, len })
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// Calls `visit` with each part of the bytes `at..at + len` that lies
    /// in one page, in order, until it stops.
    pub(crate) fn parts<B>(
        &self,
        at: usize,
        len: usize,
        visit: &mut dyn FnMut(Part) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        let first = self.runs.partition_point(|run| run.start + run.len <= at);
        let mut skip = self.runs.get(first).map_or(0, |run| at - run.start);
        let mut left = len;
        for run in &self.runs[first..] {
            if left == 0 {
                break;
            }
            let from = run.offset + core::mem::take(&mut skip);
            let taken = (run.offset + run.len - from).min(left);
            for (position, len) in within_pages(from, taken, PAGE_SIZE) {
                let (index, offset) = (position / PAGE_SIZE, position % PAGE_SIZE);
                // SAFETY: `position` lies in the run, which has a page for
                // every page it spans, and the part stops at the end of its
                // page.
                let part = unsafe { run.pages.part(index, offset, len) };
                visit(part)?;
            }
            left -= taken;
        }
        ControlFlow::Continue(())
    }

    /// `behind` follows the bytes in `source`.
    pub(crate) fn receive(
        &self,
        source: &impl Source,
        at: usize,
        len: usize,
        behind: Behind,
    ) -> Result {
        let mut left = len;
        ended(self.parts(at, len, &mut |part| {
            left -= part.len();
            step(part.map(|bytes| {
                // SAFETY: `map` maps the part for the call, and only the
                // reader that the reply streams through writes it.
                let bytes = unsafe { core::slice::from_raw_parts_mut(bytes, part.len()) };
                source.receive_exact_before(bytes, behind.after_part(left))
            }))
        }))
    }

    /// Copies the first `len` bytes into the start of `page`. The bytes fit a
    /// page, and no reply streams into them.
    pub(crate) fn copy_to_page(&self, len: usize, page: &Page) -> Result {
        let mut at = 0;
        ended(self.parts(0, len, &mut |part| {
            // SAFETY: `map` maps the part for the call, the write checks that
            // the bytes fit the page, and only the caller holds the page.
            let copied = part.map(|bytes| unsafe { page.write_raw(bytes, at, part.len()) });
            at += part.len();
            step(copied)
        }))
    }

    /// Copies the bytes `at..at + len` into `to`, and returns how many it
    /// copied.
    ///
    /// # Safety
    ///
    /// `to` is a live iterator, and no reply streams into the bytes.
    pub(crate) unsafe fn copy_to_iter(
        &self,
        at: usize,
        len: usize,
        to: *mut bindings::iov_iter,
    ) -> usize {
        self.copy_pages(at, len, &mut |page, offset, part_len| {
            // SAFETY: the page remains valid until the buffer is dropped, the
            // part lies inside it, and the caller promises a live iterator.
            unsafe { bindings::copy_page_to_iter(page, offset, part_len, to) }
        })
    }

    /// Calls `copy` with the page, offset and length of each part of the
    /// bytes `at..at + len`, in order, until it copies less than the whole
    /// part, and returns how many bytes it copied.
    fn copy_pages(
        &self,
        at: usize,
        len: usize,
        copy: &mut dyn FnMut(*mut bindings::page, usize, usize) -> usize,
    ) -> usize {
        let mut copied = 0;
        let visited = self.parts(at, len, &mut |part| {
            let (page, offset) = part.page_of();
            let done = copy(page, offset, part.len());
            copied += done;
            if done == part.len() {
                ControlFlow::Continue(())
            } else {
                ControlFlow::Break(())
            }
        });
        match visited {
            ControlFlow::Continue(()) | ControlFlow::Break(()) => copied,
        }
    }

    /// `destination` may lie in a page of the buffer itself.
    ///
    /// # Safety
    ///
    /// `destination` is valid for writes of `len` bytes.
    pub(crate) unsafe fn copy(&self, at: usize, destination: *mut u8, len: usize) {
        let mut done = 0;
        let copied = self.parts(at, len, &mut |part| {
            part.map(|bytes| {
                // SAFETY: `map` maps the part, and the caller promises the
                // room.
                unsafe { core::ptr::copy(bytes, destination.add(done), part.len()) }
            });
            done += part.len();
            ControlFlow::<Infallible>::Continue(())
        });
        match copied {
            ControlFlow::Continue(()) => {}
            ControlFlow::Break(never) => match never {},
        }
    }
}

//! Two arenas of private anonymous mappings, whose pages go back to the kernel
//! with `MADV_FREE`: the kernel takes such a page only once it needs the
//! memory, and a mapping used again before that costs no fault.
//!
//! Arena 1, a [`Discardable`], holds bytes that can be read again. The kernel
//! may drop its pages at any moment, and taking the bytes back finds out
//! whether it did.
//!
//! Arena 2 holds bytes a client sent, which cannot go before they are written:
//! a [`Buffer`] from [`Attempt::drained`]. A pressure closes it while bytes of
//! it are on their way out, which a [`Draining`] marks, and the arena opens
//! again once the last of them has drained. Only work that drains without a
//! reader marks itself so: a reader parked at the closed arena reads nothing
//! that such work could wait for.
//!
//! A mapping given back is kept, lazily freed, for the next buffer of either
//! arena. The next pressure unmaps every kept mapping, and a trim unmaps the
//! mappings kept since before the previous trim
//! ([`Memory::release_unused_mappings`]).

mod discardable;

use std::alloc::Layout;
use std::ffi::c_void;
use std::mem::ManuallyDrop;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::mm::{Advice, MapFlags, ProtFlags, madvise, mmap_anonymous, munmap};
use rustix::param::page_size;

use crate::{Attempt, Buffer, Memory, Refused, Release, Storage};

pub use discardable::Discardable;

/// One private anonymous mapping of whole pages, the only owner of it.
struct Region {
    /// The address the kernel mapped at, which starts a page.
    start: NonNull<c_void>,
    len: usize,
}

// SAFETY: a region owns its mapping alone, as a `Vec` owns its allocation, so
// moving the region to another thread moves that ownership with it.
unsafe impl Send for Region {}

// SAFETY: through `&self` a shared region hands out only shared slices of its
// bytes; every write, the atomic swap of a word included, and giving the
// pages back take `&mut self`.
unsafe impl Sync for Region {}

/// The length of the mapping that holds `len` bytes: whole pages, at least
/// one.
///
/// # Errors
///
/// [`Refused`] when `len` rounded up to whole pages passes the address space.
fn mapped_len(len: usize) -> Result<usize, Refused> {
    len.max(1)
        .checked_next_multiple_of(page_size())
        .ok_or(Refused)
}

impl Region {
    /// `len` is a [`mapped_len`].
    ///
    /// # Errors
    ///
    /// [`Refused`] when the kernel refuses the mapping.
    fn map(len: usize) -> Result<Self, Refused> {
        // SAFETY: without a fixed address the kernel places the new mapping
        // where no other mapping of the process is, so no memory the process
        // already uses changes.
        let start = unsafe {
            mmap_anonymous(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::PRIVATE,
            )
        }
        .map_err(|_| Refused)?;
        let start = NonNull::new(start).ok_or(Refused)?;
        Ok(Self { start, len })
    }

    fn address(&self) -> usize {
        self.start.as_ptr().addr()
    }

    /// The address of the byte at `offset`, once the range of `len` bytes
    /// there lies within the mapping.
    fn at(&self, offset: usize, len: usize) -> *mut c_void {
        assert!(
            offset.checked_add(len).is_some_and(|end| end <= self.len),
            "a range within the mapping"
        );
        self.start.as_ptr().wrapping_byte_add(offset)
    }

    /// Bytes the caller wrote since the pages were last given back, which
    /// the kernel therefore keeps.
    fn bytes(&self, offset: usize, len: usize) -> &[u8] {
        let start = self.at(offset, len).cast::<u8>();
        // SAFETY: the range lies within the mapping, which lives as long as
        // `self`; every page of it was written since it was last given back,
        // so the kernel no longer replaces it.
        unsafe { std::slice::from_raw_parts(start, len) }
    }

    /// [`Self::bytes`], to change.
    fn bytes_mut(&mut self, offset: usize, len: usize) -> &mut [u8] {
        let start = self.at(offset, len).cast::<u8>();
        // SAFETY: as in `bytes`, and `&mut self` makes the slice the only
        // access of the range.
        unsafe { std::slice::from_raw_parts_mut(start, len) }
    }

    /// Takes the pages of the range back from the kernel: a page it dropped
    /// meanwhile comes back as zeros, as a kept one does after the write.
    fn zero(&mut self, offset: usize, len: usize) {
        let start = self.at(offset, len).cast::<u8>();
        // SAFETY: the range lies within the mapping, and `&mut self` makes
        // this write the only access of it.
        unsafe { start.write_bytes(0, len) };
    }

    /// Takes the pages of the range back from the kernel with `bytes`.
    fn write(&mut self, offset: usize, bytes: &[u8]) {
        let start = self.at(offset, bytes.len()).cast::<u8>();
        // SAFETY: the range lies within the mapping, which `bytes`, a slice
        // of other memory, cannot overlap, and `&mut self` makes this write
        // the only access of it.
        unsafe { start.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
    }

    /// Swaps the word at `offset`, which starts a page, in one step the kernel
    /// cannot split: a page it dropped reads as zero first, and a page it kept
    /// is taken back by the write.
    fn swap_word(&mut self, offset: usize, word: u64) -> u64 {
        let start = self.at(offset, size_of::<u64>()).cast::<u64>();
        assert!(start.is_aligned(), "a word that starts a page");
        // SAFETY: the word lies within the mapping and is aligned, and
        // `&mut self` makes this swap the only access of it. It is atomic so
        // that the kernel, which may drop the page while it is given back,
        // cannot split it.
        let word_at = unsafe { AtomicU64::from_ptr(start) };
        word_at.swap(word, Ordering::SeqCst)
    }

    /// Lets the kernel take every page of the mapping once it needs memory.
    fn give_back(&mut self) {
        // SAFETY: the whole mapping, of which `&mut self` leaves no slice
        // alive, so no reader sees a page the kernel drops.
        let given = unsafe { madvise(self.start.as_ptr(), self.len, Advice::LinuxFree) };
        if let Err(errno) = given {
            tracing::warn!(%errno, "madvise(MADV_FREE) failed on arena mapping");
        }
    }
}

impl Drop for Region {
    fn drop(&mut self) {
        // SAFETY: the mapping is this region's alone, and nothing refers to
        // it once the region drops.
        if let Err(errno) = unsafe { munmap(self.start.as_ptr(), self.len) } {
            tracing::warn!(%errno, "munmap failed on arena mapping");
        }
    }
}

/// A region lent to a buffer of either arena, which goes back to the arena
/// once the buffer drops.
pub(crate) struct Lent {
    region: ManuallyDrop<Region>,
    memory: Arc<Memory>,
}

impl Lent {
    fn new(region: Region, memory: &Arc<Memory>) -> Self {
        Self {
            region: ManuallyDrop::new(region),
            memory: Arc::clone(memory),
        }
    }

    pub(crate) fn bytes(&self, offset: usize, len: usize) -> &[u8] {
        self.region.bytes(offset, len)
    }

    pub(crate) fn bytes_mut(&mut self, offset: usize, len: usize) -> &mut [u8] {
        self.region.bytes_mut(offset, len)
    }

    pub(crate) fn mapped_len(&self) -> usize {
        self.region.len
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        // SAFETY: the region is taken here, once, and `self.region` is never
        // used again.
        let region = unsafe { ManuallyDrop::take(&mut self.region) };
        self.memory.arena.keep(region);
    }
}

/// The mappings kept for the next buffer, and the gate of Arena 2.
#[derive(Default)]
pub(crate) struct Arena {
    state: Mutex<ArenaState>,
}

#[derive(Default)]
struct ArenaState {
    /// Given back, by their length, shortest first.
    kept: Vec<Kept>,
    /// How many trims ran.
    trims: u64,
    /// The [`Draining`] marks alive.
    draining: usize,
    /// Arena 2 takes no bytes while set, which only a pressure sets while a
    /// mark is alive, and the drop of the last mark clears.
    closed: bool,
}

/// A mapping given back, with the number of trims that had run by then.
struct Kept {
    region: Region,
    trims: u64,
}

impl Arena {
    /// Ignores poisoning: no change of the state can be left half done.
    fn state(&self) -> MutexGuard<'_, ArenaState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes Arena 2 while bytes drain, and unmaps every kept mapping.
    pub(crate) fn press(&self) {
        let unmapped = {
            let mut state = self.state();
            state.closed = state.draining > 0;
            std::mem::take(&mut state.kept)
        };
        drop(unmapped);
    }

    /// A kept mapping of the length that holds `len` bytes, or else a new one.
    /// A longer kept mapping is left for a buffer of its own length, so a
    /// small buffer never holds a large mapping.
    fn region(&self, len: usize) -> Result<Region, Refused> {
        let len = mapped_len(len)?;
        let reused = {
            let mut state = self.state();
            let kept = state
                .kept
                .binary_search_by_key(&len, |kept| kept.region.len);
            kept.ok().map(|at| state.kept.remove(at).region)
        };
        reused.map_or_else(|| Region::map(len), Ok)
    }

    /// A mapping the list has no room for is unmapped at once.
    fn keep(&self, mut region: Region) {
        region.give_back();
        let mut state = self.state();
        if state.kept.try_reserve(1).is_ok() {
            let at = state
                .kept
                .partition_point(|kept| kept.region.len < region.len);
            let trims = state.trims;
            state.kept.insert(at, Kept { region, trims });
        }
    }

    /// Unmaps every mapping kept since before the previous trim: a whole trim
    /// cycle passed without a buffer of that length. The mappings are unmapped
    /// after the lock is released, as in [`Self::press`]. Where the host
    /// refuses the memory for the list they are moved to, they are unmapped
    /// under the lock instead. An empty list of kept mappings is replaced by
    /// one without an allocation, before the server trims the allocator.
    fn trim(&self) {
        let outdated = {
            let mut state = self.state();
            let before = state.trims;
            state.trims += 1;
            let mut outdated = Vec::new();
            if outdated.try_reserve(state.kept.len()).is_ok() {
                outdated.extend(state.kept.extract_if(.., |kept| kept.trims < before));
            } else {
                state.kept.retain(|kept| kept.trims >= before);
            }
            if state.kept.is_empty() {
                state.kept = Vec::new();
            }
            outdated
        };
        drop(outdated);
    }
}

/// Marks bytes of Arena 2 on their way to the host, which no reader has to
/// come first for. While a mark is alive a pressure closes Arena 2, and the
/// drop of the last mark opens it.
#[derive(Debug)]
#[must_use]
pub struct Draining(Arc<Memory>);

impl Drop for Draining {
    fn drop(&mut self) {
        let opened = {
            let mut state = self.0.arena.state();
            let draining = state.draining - 1;
            state.draining = draining;
            let opened = draining == 0 && state.closed;
            if opened {
                state.closed = false;
            }
            opened
        };
        if opened {
            self.0.wake();
        }
    }
}

impl Memory {
    /// Unmaps the mappings kept since before the previous call. A server calls
    /// this each time it trims the allocator.
    pub fn release_unused_mappings(&self) {
        self.arena.trim();
    }

    /// Arena 2 bytes the caller has collected now drain without a reader.
    pub fn draining(self: &Arc<Self>) -> Draining {
        self.arena.state().draining += 1;
        Draining(Arc::clone(self))
    }

    /// [`Attempt::drained`], parked while Arena 2 is closed or the host
    /// refuses the memory.
    pub async fn drained(self: &Arc<Self>, len: usize, alignment: usize) -> Buffer {
        self.obtain(|attempt| attempt.drained(len, alignment)).await
    }

    /// [`Attempt::discardable`], skipped when the host refuses the memory.
    #[must_use]
    pub fn discardable(self: &Arc<Self>, bytes: &[u8]) -> Option<Discardable> {
        self.optional(|attempt| attempt.discardable(bytes))
    }
}

impl Attempt<'_> {
    /// `len` zeroed bytes in Arena 2, for bytes a client sends that cannot go
    /// before they are written, aligned to `alignment`.
    ///
    /// # Errors
    ///
    /// [`Refused`] while Arena 2 is closed, when the host refuses the memory,
    /// or when `len` and the room for the alignment pass the address space.
    pub fn drained(&self, len: usize, alignment: usize) -> Result<Buffer, Refused> {
        let arena = &self.memory.arena;
        if arena.state().closed {
            return Err(Refused);
        }
        let alignment = alignment.max(1);
        let total = len.checked_add(alignment - 1).ok_or(Refused)?;
        let fitted = Layout::array::<u8>(total).map_err(|_| Refused)?;
        let mut region = arena.region(fitted.size())?;
        let offset = region.address().next_multiple_of(alignment) - region.address();
        region.zero(offset, len);
        Ok(Buffer {
            storage: Storage::Mapped(Lent::new(region, self.memory)),
            offset,
            len,
            release: Some(Release(Arc::clone(self.memory))),
        })
    }
}

#[cfg(test)]
mod tests;

//! Which extents of a DAX window are free. A buddy allocator hands out
//! extents of whole pages, each starting at a block aligned to its own length,
//! a power of two from one page up to the largest power of two within the
//! window. A window of any length in whole pages starts as its natural blocks:
//! from offset zero, each block is the largest power of two that is aligned
//! where it starts and fits before the end, so 384 MiB is 256 MiB and then
//! 128 MiB.
//!
//! The caller stores the free blocks, through [`FreeBlocks`], so the kernel
//! can keep them in storage whose insert fails without a panic. Every change
//! inserts the blocks that replace others before it removes those, and a
//! refused insert removes what the change inserted before it, so no page is
//! lost from the record.

use core::fmt;
use core::iter;

/// The page size of a window and its length in bytes. The page size is a
/// power of two, and the length is a whole, nonzero number of pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowLayout {
    page_size: u64,
    window_len: u64,
}

/// Why a page size and a window length make no window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowLayoutError {
    PageSizeNotPowerOfTwo { page_size: u64 },
    WindowEmpty,
    WindowNotWholePages { window_len: u64, page_size: u64 },
}

impl fmt::Display for WindowLayoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PageSizeNotPowerOfTwo { page_size } => {
                write!(f, "the page size {page_size} is not a power of two")
            }
            Self::WindowEmpty => f.write_str("the window is empty"),
            Self::WindowNotWholePages {
                window_len,
                page_size,
            } => write!(
                f,
                "the window of {window_len} bytes is not a whole number of {page_size}-byte pages"
            ),
        }
    }
}

impl core::error::Error for WindowLayoutError {}

impl WindowLayout {
    /// # Errors
    ///
    /// When `page_size` is not a power of two, or `window_len` is zero or not
    /// a whole number of pages.
    pub fn new(page_size: u64, window_len: u64) -> Result<Self, WindowLayoutError> {
        if !page_size.is_power_of_two() {
            return Err(WindowLayoutError::PageSizeNotPowerOfTwo { page_size });
        }
        if window_len == 0 {
            return Err(WindowLayoutError::WindowEmpty);
        }
        if !window_len.is_multiple_of(page_size) {
            return Err(WindowLayoutError::WindowNotWholePages {
                window_len,
                page_size,
            });
        }
        Ok(Self {
            page_size,
            window_len,
        })
    }

    #[must_use]
    pub fn page_size(self) -> u64 {
        self.page_size
    }

    #[must_use]
    pub fn window_len(self) -> u64 {
        self.window_len
    }

    /// The largest power of two within the window, the length of its largest
    /// block.
    #[must_use]
    pub fn largest_block(self) -> u64 {
        1 << self.window_len.ilog2()
    }

    /// The whole pages of `len` bytes, in bytes.
    #[must_use]
    pub fn round_down_to_page(self, len: u64) -> u64 {
        len - len % self.page_size
    }
}

/// A free block: `len` is a power of two of at least one page, and `offset`
/// is a multiple of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FreeBlock {
    pub offset: u64,
    pub len: u64,
}

impl FreeBlock {
    #[must_use]
    pub fn end(self) -> u64 {
        self.offset + self.len
    }

    /// The block of the same length that this one merges with into the block
    /// of twice its length.
    fn buddy(self) -> Self {
        Self {
            offset: self.offset ^ self.len,
            len: self.len,
        }
    }

    /// The block of twice the length that holds this one and its buddy.
    fn parent(self) -> Option<Self> {
        let len = self.len.checked_mul(2)?;
        Some(Self {
            offset: self.offset - self.offset % len,
            len,
        })
    }
}

/// The record of the free blocks of one window, which the caller provides.
/// A block is identified by its offset and its length together: while the
/// allocator replaces blocks by others, the record holds both for a moment,
/// and blocks of different lengths at one offset among them.
pub trait FreeBlocks {
    type Error;

    /// Records `block` as free.
    ///
    /// # Errors
    ///
    /// When the storage cannot record one more block, such as when it gets
    /// no memory for it.
    fn insert(&mut self, block: FreeBlock) -> Result<(), Self::Error>;

    /// Forgets `block`, which is recorded.
    fn remove(&mut self, block: FreeBlock);

    #[must_use]
    fn contains(&self, block: FreeBlock) -> bool;

    /// The lowest offset of a recorded block of `len` bytes, or `None` when no
    /// block of that length is recorded.
    #[must_use]
    fn lowest_offset(&self, len: u64) -> Option<u64>;
}

/// An extent of the window that the allocator handed out and that is not
/// freed. Only [`BuddyAllocator::free`] takes it back, for the allocator that
/// handed it out.
#[derive(Debug, PartialEq, Eq)]
pub struct AllocatedExtent {
    offset: u64,
    len: u64,
}

impl AllocatedExtent {
    #[must_use]
    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// The length in bytes, a whole, nonzero number of pages.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub fn end(&self) -> u64 {
        self.offset + self.len
    }

    /// The most blocks that [`BuddyAllocator::free`] records for an extent of
    /// `len` bytes that the allocator handed out: one for each natural block
    /// of its pages, when none merges. Such an extent starts at a block
    /// aligned to the power of two at or above `len`, so its natural blocks
    /// are the powers of two that sum to `len`.
    #[must_use]
    pub fn blocks_when_freed(len: u64) -> u32 {
        len.count_ones()
    }
}

/// Why an extent was not allocated. The record of the free blocks is as it
/// was before the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocationRefused<E> {
    LengthNotWholePages { len: u64 },
    NoBlockFits { len: u64 },
    StorageRefused(E),
}

impl<E> fmt::Display for AllocationRefused<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LengthNotWholePages { len } => {
                write!(f, "{len} bytes are not a whole, nonzero number of pages")
            }
            Self::NoBlockFits { len } => write!(f, "no free block holds {len} bytes"),
            Self::StorageRefused(_) => f.write_str("the record of the free blocks refused a block"),
        }
    }
}

impl<E: core::error::Error + 'static> core::error::Error for AllocationRefused<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::StorageRefused(error) => Some(error),
            Self::LengthNotWholePages { .. } | Self::NoBlockFits { .. } => None,
        }
    }
}

/// A free that the record of the free blocks refused part way. The pages
/// before `still_allocated` are free, and `still_allocated` is the rest of
/// the extent, which stays allocated until it is freed again.
#[derive(Debug, PartialEq, Eq)]
pub struct FreeRefused<E> {
    pub still_allocated: AllocatedExtent,
    pub error: E,
}

impl<E> fmt::Display for FreeRefused<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let AllocatedExtent { offset, len } = &self.still_allocated;
        write!(
            f,
            "the record of the free blocks refused a block, and {len} bytes at offset {offset} stay allocated"
        )
    }
}

impl<E: core::error::Error + 'static> core::error::Error for FreeRefused<E> {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.error)
    }
}

/// The free blocks of one window, recorded in `S`.
#[derive(Debug)]
pub struct BuddyAllocator<S> {
    layout: WindowLayout,
    blocks: S,
    free_bytes: u64,
}

impl<S: FreeBlocks> BuddyAllocator<S> {
    /// An allocator with the whole window free, recorded into `blocks`, which
    /// records nothing yet.
    ///
    /// # Errors
    ///
    /// When `blocks` refuses one of the natural blocks of the window. The
    /// blocks recorded before are removed again.
    pub fn new(layout: WindowLayout, mut blocks: S) -> Result<Self, S::Error> {
        insert_all(&mut blocks, NaturalBlocks::new(0, layout.window_len))?;
        Ok(Self {
            layout,
            blocks,
            free_bytes: layout.window_len,
        })
    }

    #[must_use]
    pub fn layout(&self) -> WindowLayout {
        self.layout
    }

    #[must_use]
    pub fn free_bytes(&self) -> u64 {
        self.free_bytes
    }

    /// The record of the free blocks, for upkeep of its storage that leaves
    /// every recorded block as it is, such as stocking room for the inserts
    /// of a free.
    pub fn free_blocks_mut(&mut self) -> &mut S {
        &mut self.blocks
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.free_bytes == 0
    }

    /// The length of the largest free block, or `None` when the window is
    /// full.
    #[must_use]
    pub fn largest_free_block(&self) -> Option<u64> {
        let page_size = self.layout.page_size;
        iter::successors(Some(self.layout.largest_block()), |&len| {
            (len > page_size).then_some(len / 2)
        })
        .find(|&len| self.blocks.lowest_offset(len).is_some())
    }

    /// Allocates `len` bytes from the lowest free block of the shortest length
    /// that holds them. The pages of that block after the extent are free
    /// again at once.
    ///
    /// # Errors
    ///
    /// When `len` is not a whole, nonzero number of pages, when no free block
    /// holds it, or when the record of the free blocks refuses a block. The
    /// record is as it was before the call.
    pub fn allocate(&mut self, len: u64) -> Result<AllocatedExtent, AllocationRefused<S::Error>> {
        if len == 0 || !len.is_multiple_of(self.layout.page_size) {
            return Err(AllocationRefused::LengthNotWholePages { len });
        }
        let block = self
            .lowest_block_holding(len)
            .ok_or(AllocationRefused::NoBlockFits { len })?;
        let extent = AllocatedExtent {
            offset: block.offset,
            len,
        };
        insert_all(
            &mut self.blocks,
            NaturalBlocks::new(extent.end(), block.end()),
        )
        .map_err(AllocationRefused::StorageRefused)?;
        self.blocks.remove(block);
        self.free_bytes -= len;
        Ok(extent)
    }

    /// Allocates the most whole pages up to `max_len` bytes that one free
    /// block holds.
    ///
    /// # Errors
    ///
    /// When `max_len` is shorter than a page, when the window is full, or
    /// when the record of the free blocks refuses a block. The record is as
    /// it was before the call.
    pub fn allocate_up_to(
        &mut self,
        max_len: u64,
    ) -> Result<AllocatedExtent, AllocationRefused<S::Error>> {
        let whole_pages = self.layout.round_down_to_page(max_len);
        if whole_pages == 0 {
            return Err(AllocationRefused::LengthNotWholePages { len: max_len });
        }
        let largest = self
            .largest_free_block()
            .ok_or(AllocationRefused::NoBlockFits { len: whole_pages })?;
        self.allocate(whole_pages.min(largest))
    }

    /// Frees `extent`, merging each of its blocks with every free buddy.
    ///
    /// # Errors
    ///
    /// When the record of the free blocks refuses a block. The pages freed
    /// before stay free, and the rest of the extent comes back allocated.
    pub fn free(&mut self, mut extent: AllocatedExtent) -> Result<(), FreeRefused<S::Error>> {
        let end = extent.end();
        for block in NaturalBlocks::new(extent.offset, end) {
            if let Err(error) = self.free_block(block) {
                extent.offset = block.offset;
                extent.len = end - block.offset;
                return Err(FreeRefused {
                    still_allocated: extent,
                    error,
                });
            }
            self.free_bytes += block.len;
        }
        Ok(())
    }

    fn lowest_block_holding(&self, len: u64) -> Option<FreeBlock> {
        let shortest = len.checked_next_power_of_two()?;
        let lengths = iter::successors(Some(shortest), |&block_len| block_len.checked_mul(2));
        lengths
            .take_while(|&block_len| block_len <= self.layout.window_len)
            .find_map(|block_len| self.lowest_block_of(block_len))
    }

    fn lowest_block_of(&self, len: u64) -> Option<FreeBlock> {
        let offset = self.blocks.lowest_offset(len)?;
        Some(FreeBlock { offset, len })
    }

    /// Records `block` merged with every free buddy, and then removes those
    /// buddies.
    fn free_block(&mut self, block: FreeBlock) -> Result<(), S::Error> {
        let merged = self.merged_from(block);
        self.blocks.insert(merged)?;
        let merging = iter::successors(Some(block), |&part| part.parent())
            .take_while(|part| part.len < merged.len);
        for part in merging {
            self.blocks.remove(part.buddy());
        }
        Ok(())
    }

    /// The block that `block` merges into: its parent while the buddy at each
    /// length is free.
    fn merged_from(&self, block: FreeBlock) -> FreeBlock {
        let mut merged = block;
        while let Some(parent) = merged
            .parent()
            .filter(|_| self.blocks.contains(merged.buddy()))
        {
            merged = parent;
        }
        merged
    }
}

/// Records every block of `blocks`, or none of them: when one is refused,
/// the ones before it are removed.
fn insert_all<S: FreeBlocks>(record: &mut S, blocks: NaturalBlocks) -> Result<(), S::Error> {
    for (inserted, block) in blocks.clone().enumerate() {
        if let Err(error) = record.insert(block) {
            for recorded in blocks.take(inserted) {
                record.remove(recorded);
            }
            return Err(error);
        }
    }
    Ok(())
}

/// The natural blocks of the pages from `next` to `end`: from `next`, each is
/// the largest power of two that is aligned where it starts and fits before
/// `end`.
#[derive(Clone, Debug)]
struct NaturalBlocks {
    next: u64,
    end: u64,
}

impl NaturalBlocks {
    fn new(start: u64, end: u64) -> Self {
        Self { next: start, end }
    }
}

impl Iterator for NaturalBlocks {
    type Item = FreeBlock;

    fn next(&mut self) -> Option<FreeBlock> {
        let room = self.end.checked_sub(self.next).filter(|&room| room != 0)?;
        let fitting: u64 = 1 << room.ilog2();
        let len = match self.next {
            0 => fitting,
            offset => fitting.min(1 << offset.trailing_zeros()),
        };
        let block = FreeBlock {
            offset: self.next,
            len,
        };
        self.next += len;
        Some(block)
    }
}

#[cfg(test)]
mod tests;

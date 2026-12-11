use core::fmt;
use core::iter;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowLayout {
    page_size: u64,
    window_len: u64,
}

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
    pub fn largest_block(self) -> u64 {
        1 << self.window_len.ilog2()
    }

    #[must_use]
    pub fn round_down_to_page(self, len: u64) -> u64 {
        len - len % self.page_size
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FreeBlock {
    pub offset: u64,
    pub len: u64,
}

impl FreeBlock {
    #[must_use]
    pub(crate) fn end(self) -> u64 {
        self.offset + self.len
    }

    fn buddy(self) -> Self {
        Self {
            offset: self.offset ^ self.len,
            len: self.len,
        }
    }

    fn parent(self) -> Option<Self> {
        let len = self.len.checked_mul(2)?;
        Some(Self {
            offset: self.offset - self.offset % len,
            len,
        })
    }
}

pub trait FreeBlocks {
    type Error;

    fn insert(&mut self, block: FreeBlock) -> Result<(), Self::Error>;

    fn remove(&mut self, block: FreeBlock);

    #[must_use]
    fn contains(&self, block: FreeBlock) -> bool;

    #[must_use]
    fn lowest_offset(&self, len: u64) -> Option<u64>;
}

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

    #[must_use]
    pub fn length(&self) -> u64 {
        self.len
    }

    #[must_use]
    pub(crate) fn end(&self) -> u64 {
        self.offset + self.len
    }

    #[must_use]
    pub fn blocks_when_freed(len: u64) -> u32 {
        len.count_ones()
    }
}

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

#[derive(Debug)]
pub struct BuddyAllocator<S> {
    layout: WindowLayout,
    blocks: S,
    free_bytes: u64,
}

impl<S: FreeBlocks> BuddyAllocator<S> {
    pub fn new(layout: WindowLayout, mut blocks: S) -> Result<Self, S::Error> {
        insert_all(&mut blocks, NaturalBlocks::new(0, layout.window_len))?;
        Ok(Self {
            layout,
            blocks,
            free_bytes: layout.window_len,
        })
    }

    pub fn free_blocks_mut(&mut self) -> &mut S {
        &mut self.blocks
    }

    #[must_use]
    pub fn is_full(&self) -> bool {
        self.free_bytes == 0
    }

    #[must_use]
    pub fn largest_free_block(&self) -> Option<u64> {
        let page_size = self.layout.page_size;
        iter::successors(Some(self.layout.largest_block()), |&len| {
            (len > page_size).then_some(len / 2)
        })
        .find(|&len| self.blocks.lowest_offset(len).is_some())
    }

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

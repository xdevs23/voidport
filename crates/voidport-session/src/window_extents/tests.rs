use core::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;
use std::vec::Vec;

use super::*;

impl WindowLayout {
    fn window_len(self) -> u64 {
        self.window_len
    }
}

impl<S: FreeBlocks> BuddyAllocator<S> {
    fn layout(&self) -> WindowLayout {
        self.layout
    }

    fn free_bytes(&self) -> u64 {
        self.free_bytes
    }
}

const PAGE: u64 = 4096;
const MIB: u64 = 1 << 20;

#[derive(Debug, PartialEq, Eq)]
struct StorageFull;

/// Free blocks keyed by length and then offset, so the lowest offset of a
/// length is the first key of that length.
#[derive(Debug, Default)]
struct Record {
    blocks: RefCell<BTreeSet<(u64, u64)>>,
    inserts_left: Cell<Option<u64>>,
}

/// A record that the test reads while the allocator owns a handle to it.
#[derive(Clone, Debug, Default)]
struct SharedRecord(Rc<Record>);

impl SharedRecord {
    /// The free blocks, from the lowest offset.
    fn snapshot(&self) -> Vec<FreeBlock> {
        let mut blocks: Vec<FreeBlock> = self
            .0
            .blocks
            .borrow()
            .iter()
            .map(|&(len, offset)| FreeBlock { offset, len })
            .collect();
        blocks.sort_unstable();
        blocks
    }

    fn refuse_after(&self, inserts: u64) {
        self.0.inserts_left.set(Some(inserts));
    }

    fn accept_all(&self) {
        self.0.inserts_left.set(None);
    }
}

impl FreeBlocks for SharedRecord {
    type Error = StorageFull;

    fn insert(&mut self, block: FreeBlock) -> Result<(), StorageFull> {
        match self.0.inserts_left.get() {
            Some(0) => return Err(StorageFull),
            Some(left) => self.0.inserts_left.set(Some(left - 1)),
            None => {}
        }
        let inserted = self.0.blocks.borrow_mut().insert(key(block));
        assert!(inserted, "{block:?} is recorded twice");
        Ok(())
    }

    fn remove(&mut self, block: FreeBlock) {
        let removed = self.0.blocks.borrow_mut().remove(&key(block));
        assert!(removed, "{block:?} is not recorded");
    }

    fn contains(&self, block: FreeBlock) -> bool {
        self.0.blocks.borrow().contains(&key(block))
    }

    fn lowest_offset(&self, len: u64) -> Option<u64> {
        self.0
            .blocks
            .borrow()
            .range((len, 0)..=(len, u64::MAX))
            .next()
            .map(|&(_, offset)| offset)
    }
}

fn key(block: FreeBlock) -> (u64, u64) {
    (block.len, block.offset)
}

fn layout(window_len: u64) -> WindowLayout {
    WindowLayout::new(PAGE, window_len).expect("a layout")
}

fn window_of(window_len: u64) -> (BuddyAllocator<SharedRecord>, SharedRecord) {
    let record = SharedRecord::default();
    let allocator = BuddyAllocator::new(layout(window_len), record.clone());
    (allocator.expect("an allocator"), record)
}

fn block(offset: u64, len: u64) -> FreeBlock {
    FreeBlock { offset, len }
}

fn pages(count: u64) -> u64 {
    count * PAGE
}

#[test]
fn a_layout_needs_a_power_of_two_page_and_whole_pages() {
    let not_power_of_two = WindowLayoutError::PageSizeNotPowerOfTwo { page_size: 3000 };
    assert_eq!(WindowLayout::new(3000, 6000), Err(not_power_of_two));
    assert_eq!(
        WindowLayout::new(PAGE, 0),
        Err(WindowLayoutError::WindowEmpty)
    );
    assert_eq!(
        WindowLayout::new(PAGE, 6 * 1024),
        Err(WindowLayoutError::WindowNotWholePages {
            window_len: 6 * 1024,
            page_size: PAGE,
        })
    );
    assert_eq!(layout(384 * MIB).largest_block(), 256 * MIB);
    assert_eq!(layout(pages(3)).round_down_to_page(pages(2) + 1), pages(2));
}

#[test]
fn a_window_starts_as_its_natural_blocks() {
    let (allocator, record) = window_of(384 * MIB);
    assert_eq!(
        record.snapshot(),
        [block(0, 256 * MIB), block(256 * MIB, 128 * MIB)]
    );
    assert_eq!(allocator.free_bytes(), 384 * MIB);
    assert_eq!(allocator.largest_free_block(), Some(256 * MIB));
    assert!(!allocator.is_full());

    let (seven_pages, record) = window_of(pages(7));
    assert_eq!(
        record.snapshot(),
        [
            block(0, pages(4)),
            block(pages(4), pages(2)),
            block(pages(6), pages(1)),
        ]
    );
    assert_eq!(seven_pages.largest_free_block(), Some(pages(4)));
}

#[test]
fn a_refused_window_records_no_block() {
    let record = SharedRecord::default();
    record.refuse_after(1);
    let refused = BuddyAllocator::new(layout(384 * MIB), record.clone());
    assert!(matches!(refused, Err(StorageFull)));
    assert_eq!(record.snapshot(), Vec::new());
}

#[test]
fn an_allocation_splits_the_lowest_block_of_the_shortest_length() {
    let (mut allocator, record) = window_of(pages(16));
    let first = allocator.allocate(PAGE).expect("a page");
    assert_eq!((first.offset(), first.length()), (0, PAGE));
    assert_eq!(
        record.snapshot(),
        [
            block(pages(1), pages(1)),
            block(pages(2), pages(2)),
            block(pages(4), pages(4)),
            block(pages(8), pages(8)),
        ]
    );
    let second = allocator.allocate(pages(2)).expect("two pages");
    assert_eq!(second.offset(), pages(2));
    assert_eq!(allocator.free_bytes(), pages(13));
    assert_eq!(allocator.largest_free_block(), Some(pages(8)));
}

#[test]
fn the_tail_of_a_split_block_is_free_at_once() {
    let (mut allocator, record) = window_of(pages(16));
    let extent = allocator.allocate(pages(3)).expect("three pages");
    assert_eq!((extent.offset(), extent.end()), (0, pages(3)));
    assert_eq!(
        record.snapshot(),
        [
            block(pages(3), pages(1)),
            block(pages(4), pages(4)),
            block(pages(8), pages(8)),
        ]
    );
    allocator.free(extent).expect("freed");
    assert_eq!(record.snapshot(), [block(0, pages(16))]);
    assert_eq!(allocator.free_bytes(), pages(16));
}

#[test]
fn the_tail_returns_as_natural_blocks_in_a_window_of_no_power_of_two() {
    let (mut allocator, record) = window_of(384 * MIB);
    let extent = allocator.allocate(100 * MIB).expect("100 MiB");
    assert_eq!(extent.offset(), 256 * MIB);
    assert_eq!(
        record.snapshot(),
        [
            block(0, 256 * MIB),
            block(356 * MIB, 4 * MIB),
            block(360 * MIB, 8 * MIB),
            block(368 * MIB, 16 * MIB),
        ]
    );
    allocator.free(extent).expect("freed");
    assert_eq!(
        record.snapshot(),
        [block(0, 256 * MIB), block(256 * MIB, 128 * MIB)]
    );
}

#[test]
fn freeing_merges_with_every_free_buddy() {
    let (mut allocator, record) = window_of(pages(4));
    let first = allocator.allocate(PAGE).expect("a page");
    let second = allocator.allocate(PAGE).expect("a page");
    allocator.free(first).expect("freed");
    assert_eq!(
        record.snapshot(),
        [block(0, pages(1)), block(pages(2), pages(2))]
    );
    allocator.free(second).expect("freed");
    assert_eq!(record.snapshot(), [block(0, pages(4))]);
}

#[test]
fn an_allocation_needs_whole_pages_and_a_block_that_holds_them() {
    let (mut allocator, record) = window_of(384 * MIB);
    for len in [0, PAGE - 1, PAGE + 1] {
        assert_eq!(
            allocator.allocate(len),
            Err(AllocationRefused::LengthNotWholePages { len })
        );
    }
    assert_eq!(
        allocator.allocate(257 * MIB),
        Err(AllocationRefused::NoBlockFits { len: 257 * MIB })
    );
    assert_eq!(
        record.snapshot(),
        [block(0, 256 * MIB), block(256 * MIB, 128 * MIB)]
    );
}

#[test]
fn the_largest_free_block_shrinks_as_allocations_take_it() {
    let (mut allocator, record) = window_of(384 * MIB);
    assert_eq!(allocator.largest_free_block(), Some(256 * MIB));
    let first = allocator.allocate(256 * MIB).expect("a block");
    assert_eq!((first.offset(), first.length()), (0, 256 * MIB));
    assert_eq!(allocator.largest_free_block(), Some(128 * MIB));
    let second = allocator.allocate(128 * MIB).expect("a block");
    assert_eq!((second.offset(), second.length()), (256 * MIB, 128 * MIB));
    assert!(allocator.is_full());
    assert_eq!(record.snapshot(), Vec::new());
    assert_eq!(allocator.largest_free_block(), None);
    assert_eq!(
        allocator.allocate(PAGE),
        Err(AllocationRefused::NoBlockFits { len: PAGE })
    );

    allocator.free(second).expect("freed");
    assert_eq!(allocator.largest_free_block(), Some(128 * MIB));
    let part = allocator.allocate(40 * MIB).expect("a part of a block");
    assert_eq!((part.offset(), part.length()), (256 * MIB, 40 * MIB));
    assert_eq!(allocator.largest_free_block(), Some(64 * MIB));
    assert_eq!(
        record.snapshot(),
        [
            block(296 * MIB, 8 * MIB),
            block(304 * MIB, 16 * MIB),
            block(320 * MIB, 64 * MIB),
        ]
    );
}

#[test]
fn a_refused_split_leaves_every_block_as_it_was() {
    let (mut allocator, record) = window_of(pages(16));
    let before = record.snapshot();
    for inserts in 0..4 {
        record.refuse_after(inserts);
        assert_eq!(
            allocator.allocate(PAGE),
            Err(AllocationRefused::StorageRefused(StorageFull)),
            "refused after {inserts} inserts"
        );
        assert_eq!(record.snapshot(), before, "{inserts} inserts");
        assert_eq!(allocator.free_bytes(), pages(16));
    }
    record.refuse_after(4);
    let extent = allocator.allocate(PAGE).expect("a page");
    assert_eq!(extent.offset(), 0);
}

#[test]
fn a_refused_merge_returns_the_extent_still_allocated() {
    let (mut allocator, record) = window_of(pages(16));
    let extent = allocator.allocate(PAGE).expect("a page");
    let before = record.snapshot();
    record.refuse_after(0);
    let refused = allocator.free(extent).expect_err("refused");
    assert_eq!(
        refused.still_allocated,
        AllocatedExtent {
            offset: 0,
            len: PAGE,
        }
    );
    assert_eq!(record.snapshot(), before);
    assert_eq!(allocator.free_bytes(), pages(15));

    assert_eq!(refused.error, StorageFull);

    record.accept_all();
    allocator.free(refused.still_allocated).expect("freed");
    assert_eq!(record.snapshot(), [block(0, pages(16))]);
}

#[test]
fn a_free_refused_part_way_keeps_the_pages_it_freed() {
    let (mut allocator, record) = window_of(pages(16));
    let extent = allocator.allocate(pages(3)).expect("three pages");
    record.refuse_after(1);
    let refused = allocator.free(extent).expect_err("refused");
    assert_eq!(
        refused.still_allocated,
        AllocatedExtent {
            offset: pages(2),
            len: PAGE,
        }
    );
    assert_eq!(
        record.snapshot(),
        [
            block(0, pages(2)),
            block(pages(3), pages(1)),
            block(pages(4), pages(4)),
            block(pages(8), pages(8)),
        ]
    );
    assert_eq!(allocator.free_bytes(), pages(15));

    assert_eq!(refused.error, StorageFull);

    record.accept_all();
    allocator.free(refused.still_allocated).expect("freed");
    assert_eq!(record.snapshot(), [block(0, pages(16))]);
}

#[test]
fn a_free_records_at_most_one_block_per_natural_block_of_the_extent() {
    let (mut allocator, record) = window_of(384 * MIB);
    let first = allocator.allocate(pages(3)).expect("three pages");
    let second = allocator.allocate(100 * MIB).expect("100 MiB");
    let third = allocator.allocate(PAGE).expect("a page");
    assert_eq!(
        [&first, &second, &third].map(|extent| AllocatedExtent::blocks_when_freed(extent.length())),
        [2, 3, 1],
        "three pages are two pages and one, and 100 MiB are 64, 32 and 4 MiB"
    );
    for extent in [second, first, third] {
        let natural_blocks = NaturalBlocks::new(extent.offset(), extent.end()).count();
        let most = AllocatedExtent::blocks_when_freed(extent.length());
        assert_eq!(
            u32::try_from(natural_blocks).expect("a count"),
            most,
            "{extent:?} starts where its natural blocks are the powers of two of its length"
        );
        record.refuse_after(u64::from(most));
        allocator.free(extent).expect("freed within its blocks");
    }
    record.accept_all();
    assert_eq!(
        record.snapshot(),
        [block(0, 256 * MIB), block(256 * MIB, 128 * MIB)]
    );
}

/// A xorshift sequence, so every run takes the same steps.
struct Steps(u64);

impl Steps {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// Every free block is a natural block whose buddy is not free, and the free
/// blocks and the live extents cover the window once each.
fn assert_consistent(
    allocator: &BuddyAllocator<SharedRecord>,
    record: &SharedRecord,
    live: &[AllocatedExtent],
) {
    let window_len = allocator.layout().window_len();
    let free = record.snapshot();
    for &free_block in &free {
        assert!(
            free_block.len.is_power_of_two()
                && free_block.len >= PAGE
                && free_block.offset.is_multiple_of(free_block.len)
                && free_block.end() <= window_len,
            "{free_block:?}"
        );
        assert!(!record.contains(free_block.buddy()), "{free_block:?}");
    }
    let mut spans: Vec<(u64, u64)> = free
        .iter()
        .map(|free_block| (free_block.offset, free_block.end()))
        .chain(live.iter().map(|extent| (extent.offset(), extent.end())))
        .collect();
    spans.sort_unstable();
    let covered = spans.into_iter().fold(0, |covered, (start, end)| {
        assert_eq!(start, covered, "a gap or an overlap at {start}");
        end
    });
    assert_eq!(covered, window_len);
    assert_eq!(
        allocator.free_bytes(),
        free.iter().map(|free_block| free_block.len).sum::<u64>()
    );
}

#[test]
fn interleaved_allocations_and_frees_neither_overlap_nor_lose_a_page() {
    let window_len = pages(1000);
    let (mut allocator, record) = window_of(window_len);
    let mut steps = Steps(0x9e37_79b9_7f4a_7c15);
    let mut live: Vec<AllocatedExtent> = Vec::new();
    let mut refusals = 0_u32;
    for _ in 0..4000 {
        if steps.below(8) == 0 {
            record.refuse_after(steps.below(3));
        } else {
            record.accept_all();
        }
        if live.is_empty() || steps.below(2) == 0 {
            let before = record.snapshot();
            let free_before = allocator.free_bytes();
            let len = if steps.below(4) == 0 {
                allocator.largest_free_block().unwrap_or(PAGE)
            } else {
                pages(steps.below(48) + 1)
            };
            match allocator.allocate(len) {
                Ok(extent) => live.push(extent),
                Err(refusal) => {
                    if matches!(refusal, AllocationRefused::StorageRefused(StorageFull)) {
                        refusals += 1;
                    }
                    assert_eq!(record.snapshot(), before);
                    assert_eq!(allocator.free_bytes(), free_before);
                }
            }
        } else {
            let count = u64::try_from(live.len()).expect("a count");
            let index = usize::try_from(steps.below(count)).expect("an index");
            if let Err(refused) = allocator.free(live.swap_remove(index)) {
                assert_eq!(refused.error, StorageFull);
                refusals += 1;
                live.push(refused.still_allocated);
            }
        }
        assert_consistent(&allocator, &record, &live);
    }
    assert!(refusals > 0, "the record refused no insert");

    record.accept_all();
    for extent in live {
        allocator.free(extent).expect("freed");
    }
    assert_eq!(
        record.snapshot(),
        NaturalBlocks::new(0, window_len).collect::<Vec<_>>()
    );
    assert_eq!(allocator.free_bytes(), window_len);
}

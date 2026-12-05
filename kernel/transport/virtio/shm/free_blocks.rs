// SPDX-License-Identifier: GPL-2.0
//! The free blocks of a window in red-black trees, one for each length a block
//! of the window can have, so the lowest offset of a length is the first key
//! of its tree, and every insert, removal and lookup takes logarithmic time.
//!
//! An insert takes its node from the room stocked before a free, and
//! allocates one only when none is stocked, so a free given room for every
//! block it records never allocates.

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNodeReservation};
use voidport_session::window_extents::{FreeBlock, FreeBlocks, WindowLayout};

/// Room for the record of one free block.
pub(super) type BlockRoom = RBTreeNodeReservation<u64, ()>;

pub(super) struct KernelFreeBlocks {
    /// The offsets of the free blocks of each length: one page first, and
    /// then each twice the one before, up to the largest block of the window.
    by_length: KVec<RBTree<u64, ()>>,
    page_shift: u32,
    /// Room taken for a free, which its inserts use first.
    stocked: KVec<BlockRoom>,
}

impl KernelFreeBlocks {
    /// A record of no free block for a window of `layout`.
    pub(super) fn new(layout: WindowLayout) -> Result<Self> {
        let page_shift = layout.page_size().ilog2();
        let lengths = layout.largest_block().ilog2() - page_shift + 1;
        let mut by_length = KVec::with_capacity(lengths as usize, GFP_KERNEL)?;
        for _ in 0..lengths {
            by_length.push(RBTree::new(), GFP_KERNEL)?;
        }
        Ok(Self {
            by_length,
            page_shift,
            stocked: KVec::new(),
        })
    }

    /// Room for `count` free blocks, taken before the lock of the window.
    pub(super) fn room_for(count: u32) -> Result<KVec<BlockRoom>> {
        let mut room = KVec::with_capacity(count as usize, GFP_KERNEL)?;
        for _ in 0..count {
            room.push(BlockRoom::new(GFP_KERNEL)?, GFP_KERNEL)?;
        }
        Ok(room)
    }

    /// Stocks `room` for the inserts of the next free, and gives back what
    /// the free before left.
    pub(super) fn stock(&mut self, room: KVec<BlockRoom>) -> KVec<BlockRoom> {
        core::mem::replace(&mut self.stocked, room)
    }

    /// The index of the tree of the blocks of `len` bytes, or `None` for a
    /// length no block of the window has.
    fn index_of(&self, len: u64) -> Option<usize> {
        if !len.is_power_of_two() {
            return None;
        }
        let order = len.ilog2().checked_sub(self.page_shift)?;
        usize::try_from(order).ok()
    }

    fn tree(&self, len: u64) -> Option<&RBTree<u64, ()>> {
        self.by_length.get(self.index_of(len)?)
    }

    fn tree_mut(&mut self, len: u64) -> Option<&mut RBTree<u64, ()>> {
        let index = self.index_of(len)?;
        self.by_length.get_mut(index)
    }
}

impl FreeBlocks for KernelFreeBlocks {
    /// `ENOMEM` when no room is stocked and none can be allocated, and
    /// `EINVAL` for a block of a length no block of the window has.
    type Error = Error;

    fn insert(&mut self, block: FreeBlock) -> Result {
        let room = match self.stocked.pop() {
            Some(room) => room,
            None => BlockRoom::new(GFP_KERNEL)?,
        };
        let tree = self.tree_mut(block.len).ok_or(EINVAL)?;
        let recorded_before = tree.insert(room.into_node(block.offset, ()));
        drop(recorded_before);
        Ok(())
    }

    fn remove(&mut self, block: FreeBlock) {
        if let Some(tree) = self.tree_mut(block.len) {
            drop(tree.remove_node(&block.offset));
        }
    }

    fn contains(&self, block: FreeBlock) -> bool {
        self.tree(block.len)
            .is_some_and(|tree| tree.get(&block.offset).is_some())
    }

    fn lowest_offset(&self, len: u64) -> Option<u64> {
        self.tree(len)?.keys().next().copied()
    }
}

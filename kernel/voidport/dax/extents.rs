// SPDX-License-Identifier: GPL-2.0

//! The extents of the window of a mount, each a range of whole pages of one
//! file mapped into an extent of the window of the same length. They are kept
//! twice: by id, in the order they were made, which the clock of the reclaim
//! sweeps, and by file and end, so the extent that holds a byte of a file and
//! the extents around it are found in logarithmic time.

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::{FileExtent, Neighbors};

use super::{Cover, InodeMapping};
use crate::session::window::Mapped;

/// Tells an extent apart from one that took its place while the lock of the
/// mount was released. Ids grow in the order the extents were made.
pub(super) type ExtentId = u64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    /// The server is mapping the range into the extent.
    Mapping,
    Ready,
    /// The guest mappings of the range are being zapped, with the mapping of
    /// the inode in use.
    Zapping,
    /// The server is taking the range back.
    Unmapping,
}

pub(super) struct Extent {
    pub(super) node_id: u64,
    /// The bytes of the file the extent maps.
    pub(super) file: FileExtent,
    /// The mapping of the inode of the file while the inode lives.
    pub(super) mapping: Option<InodeMapping>,
    pub(super) access: WindowAccess,
    /// A pin through a handle whose extents a lease covers covers the extent
    /// by the lease from then on.
    pub(super) cover: Cover,
    pub(super) phase: Phase,
    /// The extent of the window, once the server mapped the range into it.
    pub(super) mapped: Option<Mapped>,
    /// How many reads and faults use the bytes of the extent.
    pub(super) active_io: usize,
    /// Whether a read or a fault used the extent since the clock last passed
    /// it, which spares it from that pass.
    pub(super) referenced: bool,
}

impl Extent {
    pub(super) fn grants(&self, access: WindowAccess) -> bool {
        self.access == WindowAccess::ReadWrite || access == WindowAccess::Read
    }

    pub(super) fn idle(&self) -> bool {
        self.phase == Phase::Ready && self.active_io == 0
    }

    pub(super) fn being_mapped_or_unmapped(&self) -> bool {
        matches!(self.phase, Phase::Mapping | Phase::Unmapping)
    }
}

/// Which extents a walk visits.
#[derive(Clone, Copy)]
pub(super) enum Scope {
    /// The extents of the file with this node id, from its start.
    File(u64),
    /// Every extent, in the order they were made.
    Every,
}

/// A walk over the extents of a scope, which goes on from the key after the
/// last extent it visited, so an extent removed meanwhile is skipped.
pub(super) struct Walk {
    scope: Scope,
    /// The least key part the next extent has, or `None` once the walk
    /// passed the greatest key.
    from: Option<u64>,
}

impl Walk {
    pub(super) fn new(scope: Scope) -> Self {
        Self {
            scope,
            from: Some(0),
        }
    }
}

pub(super) struct ExtentTable {
    by_id: RBTree<ExtentId, Extent>,
    /// The id of each extent by its node id and the end of its range in the
    /// file. The extents of a file are disjoint, so no two share an end.
    by_file: RBTree<(u64, u64), ExtentId>,
    count: usize,
    last_id: ExtentId,
    /// The id from which the clock goes on.
    hand: ExtentId,
}

impl ExtentTable {
    pub(super) fn new() -> Self {
        Self {
            by_id: RBTree::new(),
            by_file: RBTree::new(),
            count: 0,
            last_id: 0,
            hand: 0,
        }
    }

    pub(super) fn get(&self, id: ExtentId) -> Option<&Extent> {
        self.by_id.get(&id)
    }

    pub(super) fn get_mut(&mut self, id: ExtentId) -> Option<&mut Extent> {
        self.by_id.get_mut(&id)
    }

    /// Adds `extent`, and returns its id. `ENOMEM` when its records cannot
    /// be allocated.
    pub(super) fn insert(&mut self, extent: Extent) -> Result<ExtentId> {
        let id = self.last_id + 1;
        let file_key = (extent.node_id, extent.file.end());
        let by_file = RBTreeNode::new(file_key, id, GFP_KERNEL)?;
        let by_id = RBTreeNode::new(id, extent, GFP_KERNEL)?;
        let filed_before = self.by_file.insert(by_file);
        let made_before = self.by_id.insert(by_id);
        drop((filed_before, made_before));
        self.last_id = id;
        self.count += 1;
        Ok(id)
    }

    /// Removes the extent `id`, and returns it.
    pub(super) fn remove(&mut self, id: ExtentId) -> Option<Extent> {
        let extent = self.by_id.remove(&id)?;
        let indexed = self.by_file.remove(&(extent.node_id, extent.file.end()));
        if indexed != Some(id) {
            pr_err!("DAX extent index mismatch for id {id}\n");
        }
        self.count -= 1;
        Some(extent)
    }

    /// The first extent of the file `node_id` that ends past `offset`, with
    /// the end of its range, or `None` when no extent of the file does.
    fn first_ending_past(&mut self, node_id: u64, offset: u64) -> Option<(u64, ExtentId)> {
        let cursor = self
            .by_file
            .cursor_lower_bound(&(node_id, offset.checked_add(1)?))?;
        let (&(found, end), &id) = cursor.current();
        (found == node_id).then_some((end, id))
    }

    /// The extent of the file `node_id` that maps the byte at `offset`.
    pub(super) fn covering(&mut self, node_id: u64, offset: u64) -> Option<ExtentId> {
        let (_, id) = self.first_ending_past(node_id, offset)?;
        let extent = self.get(id)?;
        (extent.file.offset() <= offset).then_some(id)
    }

    /// The first extent of the file `node_id` that maps a byte at or past
    /// `offset`.
    pub(super) fn first_reaching_past(&mut self, node_id: u64, offset: u64) -> Option<ExtentId> {
        self.first_ending_past(node_id, offset).map(|(_, id)| id)
    }

    /// The mapped ranges of the file `node_id` closest to `offset` on each
    /// side, when no extent maps the byte at `offset`.
    pub(super) fn neighbors(&mut self, node_id: u64, offset: u64) -> Neighbors {
        let (left, right) = self.ids_around(node_id, offset);
        let range_of = |id: Option<ExtentId>| Some(self.get(id?)?.file);
        Neighbors {
            left: range_of(left),
            right: range_of(right).filter(|right| right.offset() > offset),
        }
    }

    /// The ids of the extents of the file `node_id` on each side of the end
    /// key past `offset`: the last one that ends at or before it, and the
    /// first one that ends past it.
    fn ids_around(&mut self, node_id: u64, offset: u64) -> (Option<ExtentId>, Option<ExtentId>) {
        let of_file = |key: &(u64, u64), id: &ExtentId| (key.0 == node_id).then_some(*id);
        if let Some(cursor) = self
            .by_file
            .cursor_lower_bound(&(node_id, offset.saturating_add(1)))
        {
            let (key, id) = cursor.current();
            let left = cursor.peek_prev().and_then(|(key, id)| of_file(key, id));
            return (left, of_file(key, id));
        }
        let left = self.by_file.cursor_back().and_then(|cursor| {
            let (key, id) = cursor.current();
            of_file(key, id)
        });
        (left, None)
    }

    /// The next extent of `walk`.
    pub(super) fn next(&mut self, walk: &mut Walk) -> Option<ExtentId> {
        let from = walk.from?;
        let (key_part, id) = match walk.scope {
            Scope::File(node_id) => {
                let cursor = self.by_file.cursor_lower_bound(&(node_id, from))?;
                let (&(found, end), &id) = cursor.current();
                if found != node_id {
                    walk.from = None;
                    return None;
                }
                (end, id)
            }
            Scope::Every => {
                let cursor = self.by_id.cursor_lower_bound(&from)?;
                let (&id, _) = cursor.current();
                (id, id)
            }
        };
        walk.from = key_part.checked_add(1);
        Some(id)
    }

    /// The idle extent the clock takes back next. From its hand on, and
    /// round to the first extent after the last one, the clock clears the
    /// mark of each idle extent that a read or a fault used since it last
    /// passed, and stops at the first idle extent without one. Two rounds
    /// clear every mark, so it stops within them, unless no extent is idle.
    pub(super) fn clock_victim(&mut self) -> Option<ExtentId> {
        let mut from = self.hand;
        for _ in 0..self.count.saturating_mul(2) {
            let id = self.at_or_after(from)?;
            from = id.wrapping_add(1);
            let Some(extent) = self.by_id.get_mut(&id) else {
                continue;
            };
            if !extent.idle() {
                continue;
            }
            if extent.referenced {
                extent.referenced = false;
                continue;
            }
            self.hand = from;
            return Some(id);
        }
        None
    }

    /// The id of the first extent from `id` on, or of the first extent when
    /// none is.
    fn at_or_after(&mut self, id: ExtentId) -> Option<ExtentId> {
        if let Some(cursor) = self.by_id.cursor_lower_bound(&id) {
            let (&found, _) = cursor.current();
            return Some(found);
        }
        self.by_id.keys().next().copied()
    }

    /// Removes the first extent made of those left, and returns it.
    pub(super) fn pop_first(&mut self) -> Option<Extent> {
        let first = self.by_id.cursor_front_mut()?.remove_current().1;
        let (id, extent) = first.to_key_value();
        let indexed = self.by_file.remove(&(extent.node_id, extent.file.end()));
        if indexed != Some(id) {
            pr_err!("DAX extent index mismatch for id {id}\n");
        }
        self.count -= 1;
        Some(extent)
    }
}

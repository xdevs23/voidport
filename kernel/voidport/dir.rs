// SPDX-License-Identifier: GPL-2.0

//! The VFS resumes a listing at a 64-bit position, which `telldir` hands to a
//! program, and the server at a 128-bit cursor it alone reads, so each open
//! directory maps the one to the other. The positions it hands out follow
//! each other from the first, whatever the cursors are, so a position never
//! runs out and never goes negative. The table grows with the cursors a
//! listing of the open directory meets since it last started from the
//! beginning, and goes with its handle. Its memory is charged to the memory
//! cgroup of the task that lists.

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{Entry, RBTree, RBTreeNodeReservation};
use kernel::sync::{new_mutex, Mutex};
use voidport_proto::ops::dir::DirCursor;

/// Positions 0 and 1 are `.` and `..`, which the VFS lists itself, so the
/// listing of the server starts at 2.
pub(crate) const LISTING_START: bindings::loff_t = 2;

/// The cursors a listing through one open directory met, by position.
#[pin_data]
pub(crate) struct DirCursors {
    #[pin]
    table: Mutex<CursorTable>,
}

struct CursorTable {
    /// The cursor of position `LISTING_START + 1 + index`.
    by_position: KVec<DirCursor>,
    /// The position of each cursor met, so a cursor met again keeps the
    /// position it was given.
    positions: RBTree<DirCursor, bindings::loff_t>,
}

impl CursorTable {
    fn empty() -> Self {
        Self {
            by_position: KVec::new(),
            positions: RBTree::new(),
        }
    }
}

impl DirCursors {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            table <- new_mutex!(CursorTable::empty(), "voidport::dir_cursors"),
        })
    }

    /// The cursor the listing resumes at from `position`. `None` for a
    /// position no listing through the directory handed out, which only a
    /// seek reaches.
    ///
    /// A listing from the start, as after `rewinddir`, frees the cursors of
    /// the listings before it: POSIX leaves a position `telldir` gave before
    /// a rewind unspecified, and a long-lived descriptor that rewinds over a
    /// changing directory would otherwise keep every cursor it ever met.
    pub(crate) fn cursor_at(&self, position: bindings::loff_t) -> Option<DirCursor> {
        let mut table = self.table.lock();
        if position == LISTING_START {
            *table = CursorTable::empty();
            return Some(DirCursor::START);
        }
        let index = position.checked_sub(LISTING_START + 1)?;
        let index = usize::try_from(index).ok()?;
        table.by_position.get(index).copied()
    }

    /// The position the listing resumes at `cursor` from, given the first
    /// time the cursor is met. Both allocations come before the table
    /// changes, so a failed one leaves the table as it was.
    pub(crate) fn position_of(&self, cursor: DirCursor) -> Result<bindings::loff_t> {
        let mut table = self.table.lock();
        let CursorTable {
            by_position,
            positions,
        } = &mut *table;
        let met = by_position.len();
        match positions.entry(cursor) {
            Entry::Occupied(given) => Ok(*given.get()),
            Entry::Vacant(unmet) => {
                let position = bindings::loff_t::try_from(met)
                    .ok()
                    .and_then(|met| met.checked_add(LISTING_START + 1))
                    .ok_or(EOVERFLOW)?;
                let node = RBTreeNodeReservation::new(GFP_KERNEL_ACCOUNT)?;
                by_position.push(cursor, GFP_KERNEL_ACCOUNT)?;
                Ok(*unmet.insert(position, node))
            }
        }
    }
}

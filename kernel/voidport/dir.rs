// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{Entry, RBTree, RBTreeNodeReservation};
use kernel::sync::{new_mutex, Mutex};
use voidport_proto::ops::dir::DirCursor;

pub(crate) const LISTING_START: bindings::loff_t = 2;

#[pin_data]
pub(crate) struct DirCursors {
    #[pin]
    table: Mutex<CursorTable>,
}

struct CursorTable {
    by_position: KVec<DirCursor>,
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

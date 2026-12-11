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
    budget_pages: usize,
    max_pages: Option<usize>,
    exhausted_at: Option<bindings::loff_t>,
}

impl CursorTable {
    fn empty(budget_pages: usize, max_pages: Option<usize>) -> Self {
        Self {
            by_position: KVec::new(),
            positions: RBTree::new(),
            budget_pages: budget_pages.max(1),
            max_pages,
            exhausted_at: None,
        }
    }
}

impl DirCursors {
    pub(crate) fn with_budget_pages(pages: usize) -> impl PinInit<Self> {
        pin_init!(Self {
            table <- new_mutex!(CursorTable::empty(pages, None), "voidport::dir_cursors"),
        })
    }

    pub(crate) fn cursor_at(
        &self,
        position: bindings::loff_t,
        rewound: bool,
    ) -> Option<DirCursor> {
        let mut table = self.table.lock();
        if !rewound && table.exhausted_at == Some(position) {
            return None;
        }
        if position == LISTING_START {
            *table = CursorTable::empty(table.budget_pages, table.max_pages);
            return Some(DirCursor::START);
        }
        let index = position.checked_sub(LISTING_START + 1)?;
        let index = usize::try_from(index).ok()?;
        table.by_position.get(index).copied()
    }

    pub(crate) fn mark_exhausted(&self, position: bindings::loff_t) {
        self.table.lock().exhausted_at = Some(position);
    }

    pub(crate) fn position_of(&self, cursor: DirCursor) -> Result<bindings::loff_t> {
        let mut table = self.table.lock();
        let CursorTable {
            by_position,
            positions,
            ..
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

    pub(crate) fn budget_pages(&self) -> usize {
        self.table.lock().budget_pages
    }

    pub(crate) fn grow_budget(&self, limit_pages: usize) -> usize {
        let mut table = self.table.lock();
        if limit_pages < table.budget_pages {
            let cap = limit_pages.max(1);
            table.max_pages = Some(cap);
            table.budget_pages = cap;
        } else {
            let grown = table.budget_pages.saturating_mul(2);
            table.budget_pages = table.max_pages.map_or(grown, |cap| grown.min(cap));
        }
        table.budget_pages
    }

    pub(crate) fn shrink_budget(&self, pages: usize) {
        let mut table = self.table.lock();
        table.budget_pages = pages.max(1).min(table.budget_pages);
    }
}

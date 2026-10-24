// SPDX-License-Identifier: GPL-2.0

//! Reads no kernel object: the host tests compile this file on its own.

/// The progress of a readahead request through the pages it asks to read, as
/// `__readahead_folio` moves it on: `index` is the first page of the current
/// folio, `remaining` the number of pages from there on, and `batch` the
/// number of pages of the current folio.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub(crate) index: usize,
    pub(crate) remaining: u32,
    pub(crate) batch: u32,
}

impl Cursor {
    /// Moves past the current folio, and returns the index of the next one,
    /// or `None` once the request has no page left.
    pub(crate) fn advance(&mut self) -> Option<usize> {
        assert!(self.batch <= self.remaining);
        self.remaining -= self.batch;
        self.index += self.batch as usize;
        if self.remaining == 0 {
            self.batch = 0;
            return None;
        }
        Some(self.index)
    }

    /// Records that the folio at the current index has 2 to the power of
    /// `order` pages.
    pub(crate) fn set_order(&mut self, order: usize) {
        self.batch = 1 << order;
    }
}

// SPDX-License-Identifier: GPL-2.0

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Cursor {
    pub(crate) index: usize,
    pub(crate) remaining: u32,
    pub(crate) batch: u32,
}

impl Cursor {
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

    pub(crate) fn set_order(&mut self, order: usize) {
        self.batch = 1 << order;
    }
}

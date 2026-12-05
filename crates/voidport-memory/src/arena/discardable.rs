//! Arena 1: bytes that can be read again, whose pages the kernel may drop
//! whenever it needs memory. While the pages are given back, the first word
//! of each holds a mark and the word it stands in for is kept aside. A dropped
//! page reads back as zeros, so a page whose mark is gone was dropped.

use std::sync::Arc;

use rustix::param::page_size;

use super::{Lent, Region};
use crate::{Attempt, Buffer, Refused, Release, Storage};

/// Any word but zero, which a dropped page reads back as.
const MARK: u64 = u64::MAX;

/// Bytes the kernel may drop until they are taken back.
pub struct Discardable {
    lent: Lent,
    len: usize,
    /// The first word of each page, which the mark stands in for.
    first_words: Vec<u64>,
    _release: Release,
}

impl std::fmt::Debug for Discardable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Discardable")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl Discardable {
    /// The bytes, the process's alone once more, or `None` when the kernel
    /// dropped a page of them.
    #[must_use]
    pub fn take(self) -> Option<Buffer> {
        let Self {
            mut lent,
            len,
            first_words,
            _release: release,
        } = self;
        let region: &mut Region = &mut lent.region;
        let kept = (0..)
            .step_by(page_size())
            .zip(first_words)
            .fold(true, |kept, (offset, word)| {
                region.swap_word(offset, word) == MARK && kept
            });
        kept.then(|| Buffer {
            storage: Storage::Mapped(lent),
            offset: 0,
            len,
            _release: Some(release),
        })
    }
}

impl Attempt<'_> {
    /// A copy of `bytes` in Arena 1, whose pages are given back at once.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the memory.
    pub fn discardable(&self, bytes: &[u8]) -> Result<Discardable, Refused> {
        let pages = bytes.len().div_ceil(page_size()).max(1);
        self.admit::<u8>(bytes.len())?;
        let mut first_words = self.room::<u64>(pages)?;
        let mut region = self.memory.arena.region(bytes.len())?;
        region.write(0, bytes);
        first_words.extend(
            (0..)
                .step_by(page_size())
                .take(pages)
                .map(|offset| region.swap_word(offset, MARK)),
        );
        region.give_back();
        Ok(Discardable {
            lent: Lent::new(region, self.memory),
            len: bytes.len(),
            first_words,
            _release: Release(Arc::clone(self.memory)),
        })
    }
}

#[cfg(test)]
mod tests;

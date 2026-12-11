use std::sync::Arc;

use rustix::param::page_size;

use super::{Lent, Region};
use crate::{Attempt, Buffer, Refused, Release, Storage, vec_with_room};

const MARK: u64 = u64::MAX;

pub struct Discardable {
    lent: Lent,
    len: usize,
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
            release: Some(release),
        })
    }
}

impl Attempt<'_> {
    pub fn discardable(&self, bytes: &[u8]) -> Result<Discardable, Refused> {
        let pages = bytes.len().div_ceil(page_size()).max(1);
        let mut first_words = vec_with_room::<u64>(pages)?;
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

// SPDX-License-Identifier: GPL-2.0

//! Reads no kernel object: the host tests compile this file on its own.

/// The address of the head page that `word` of a tail page leads to, or
/// `None` for a page that is not a tail. Bit 0 of the word marks a tail page,
/// and the rest of the word is the address of its head page.
pub(crate) fn tail_head(word: usize) -> Option<usize> {
    (word & 1 != 0).then(|| word - 1)
}

/// The address of the head page of the page at `address`, where bit 0 of
/// `word` marks a tail page and the rest of the word is a mask that clears
/// the bits of the address that lie below the head page.
#[cfg(not(voidport_legacy_kernel))]
pub(crate) fn masked_head(address: usize, word: usize) -> usize {
    // All ones for a page that is not a tail, so the page is its own head.
    let mask = (word & 1).wrapping_sub(1) | word;
    address & mask
}

// SPDX-License-Identifier: GPL-2.0

pub(crate) fn tail_head(word: usize) -> Option<usize> {
    (word & 1 != 0).then(|| word - 1)
}

pub(crate) fn masked_head(address: usize, word: usize) -> usize {
    let mask = (word & 1).wrapping_sub(1) | word;
    address & mask
}

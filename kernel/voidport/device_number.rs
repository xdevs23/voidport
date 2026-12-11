// SPDX-License-Identifier: GPL-2.0

const MINOR_BITS: u32 = 20;

const LOW_MINOR_MASK: u32 = 0xff;
const MAJOR_MASK: u32 = 0xfff00;
const MAJOR_SHIFT: u32 = 8;
const HIGH_MINOR_SHIFT: u32 = 12;

pub(crate) fn decode(encoded: u32) -> u32 {
    let major = (encoded & MAJOR_MASK) >> MAJOR_SHIFT;
    let minor = (encoded & LOW_MINOR_MASK) | ((encoded >> HIGH_MINOR_SHIFT) & !LOW_MINOR_MASK);
    (major << MINOR_BITS) | minor
}

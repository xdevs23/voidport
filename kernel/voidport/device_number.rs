// SPDX-License-Identifier: GPL-2.0

//! Reads no kernel object: the host tests compile this file on its own.

/// The bits of the minor number in a device number of the kernel,
/// `MINORBITS` of `linux/kdev_t.h`.
const MINOR_BITS: u32 = 20;

/// The parts of a device number in the encoding of a stat, as
/// `new_encode_dev` of `linux/kdev_t.h` lays them out: the low byte of the
/// minor number in bits 0 to 7, the major number in bits 8 to 19, and the
/// other bits of the minor number from bit 20 on.
const LOW_MINOR_MASK: u32 = 0xff;
const MAJOR_MASK: u32 = 0xfff00;
const MAJOR_SHIFT: u32 = 8;
/// How far the encoding moves the minor number up from its place next to its
/// low byte.
const HIGH_MINOR_SHIFT: u32 = 12;

/// The device number of the kernel for `encoded`, a device number in the
/// encoding of a stat, as `new_decode_dev` decodes it.
pub(crate) fn decode(encoded: u32) -> u32 {
    let major = (encoded & MAJOR_MASK) >> MAJOR_SHIFT;
    let minor = (encoded & LOW_MINOR_MASK) | ((encoded >> HIGH_MINOR_SHIFT) & !LOW_MINOR_MASK);
    (major << MINOR_BITS) | minor
}

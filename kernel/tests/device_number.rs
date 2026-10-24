// SPDX-License-Identifier: GPL-2.0

#[path = "../voidport/device_number.rs"]
mod device_number;

use device_number::decode;

/// `new_encode_dev` of the kernel.
fn encode(major: u32, minor: u32) -> u32 {
    (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12)
}

#[test]
fn decoding_reverses_the_stat_encoding() {
    for (major, minor) in [(0, 0), (8, 1), (259, 0x12345), (0xfff, 0xfffff)] {
        assert_eq!(decode(encode(major, minor)), (major << 20) | minor);
    }
}

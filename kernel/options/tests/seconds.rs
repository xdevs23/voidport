// SPDX-License-Identifier: GPL-2.0
//! The parsing of mount option seconds, through the public function of the
//! options crate.

use core::time::Duration;
use voidport_kernel_options::seconds;

#[test]
fn seconds_domain() {
    for (text, expected) in [
        ("0", Duration::ZERO),
        ("1", Duration::from_secs(1)),
        ("5", Duration::from_secs(5)),
        ("0.125", Duration::from_millis(125)),
        ("1.000000001", Duration::new(1, 1)),
        (
            "0.123456789123456789123456789",
            Duration::from_nanos(123456789),
        ),
        ("1e-100", Duration::ZERO),
        ("1e10", Duration::from_secs(10_000_000_000)),
        ("18446744073709551615", Duration::from_secs(u64::MAX)),
    ] {
        assert_eq!(seconds(text), Ok(expected), "{text}");
    }
    for text in ["", "NaN", "inf", "-1", "1.2.3", "1_000", "1e"] {
        assert!(seconds(text).is_err(), "{text}");
    }
    assert!(seconds("18446744073709551616").is_err());
}

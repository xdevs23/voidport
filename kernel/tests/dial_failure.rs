// SPDX-License-Identifier: GPL-2.0

#[path = "../transport/dial_failure.rs"]
mod dial_failure;

use dial_failure::DialErrnos;
use voidport_session::handshake::{Failure, Refusal, RefusalErrnos};

/// The errno numbers of Linux, from `include/uapi/asm-generic/errno-base.h`
/// and `include/uapi/asm-generic/errno.h` (checked 2026-12-05).
const LINUX: DialErrnos<i32> = DialErrnos {
    refusals: RefusalErrnos {
        intr: 4,
        again: 11,
        busy: 16,
        nomem: 12,
        mfile: 24,
        nfile: 23,
    },
    econnrefused: 111,
    enoent: 2,
};

/// The errno numbers a kernel reports, 1 to `MAX_ERRNO` of
/// `include/linux/err.h` (checked 2026-12-05).
const ERRNOS: core::ops::RangeInclusive<i32> = 1..=4095;

/// Numbers outside [`ERRNOS`].
const NOT_ERRNOS: [i32; 5] = [i32::MIN, -111, 0, 4096, i32::MAX];

#[test]
fn only_a_refusal_the_server_may_lift_later_has_a_class_of_its_own() {
    let retryable = [
        (4, Refusal::Interrupted),
        (11, Refusal::Unavailable),
        (16, Refusal::Busy),
        (12, Refusal::Memory),
        (24, Refusal::ProcessFiles),
        (23, Refusal::SystemFiles),
    ];
    for errno in ERRNOS {
        let expected = retryable
            .iter()
            .find_map(|&(number, class)| (number == errno).then_some(class))
            .unwrap_or(Refusal::Other);
        assert_eq!(LINUX.refusal(errno), expected, "errno {errno}");
    }
    for number in NOT_ERRNOS {
        assert_eq!(LINUX.refusal(number), Refusal::Other, "number {number}");
    }
}

#[test]
fn a_connect_finds_nothing_listening_only_when_refused_or_missing() {
    let nothing_listens = [111, 2];
    for errno in ERRNOS {
        let expected = if nothing_listens.contains(&errno) {
            Failure::NothingListens
        } else {
            Failure::Transport
        };
        assert_eq!(LINUX.connect_failure(errno), expected, "errno {errno}");
    }
    for number in NOT_ERRNOS {
        assert_eq!(
            LINUX.connect_failure(number),
            Failure::Transport,
            "number {number}"
        );
    }
}

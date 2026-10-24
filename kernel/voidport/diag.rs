// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};

macro_rules! warn_limited {
    ($class:ident, $($arg:tt)*) => {
        if $crate::diag::ratelimited($crate::diag::DiagClass::$class) {
            ::kernel::pr_warn!("voidport: {}\n", ::kernel::prelude::fmt!($($arg)*));
        }
    };
}

macro_rules! info_limited {
    ($class:ident, $($arg:tt)*) => {
        if $crate::diag::ratelimited($crate::diag::DiagClass::$class) {
            ::kernel::pr_info!("voidport: {}\n", ::kernel::prelude::fmt!($($arg)*));
        }
    };
}

pub(crate) use {info_limited, warn_limited};

/// The classes of diagnostic line, each rate limited on its own so that one
/// noisy class cannot silence another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiagClass {
    /// Connection loss, recovery and refusal.
    Transport,
    /// A frame the protocol does not allow.
    Protocol,
    Cleanup,
    /// Cached pages that may show bytes the file does not have.
    Cache,
}

pub(crate) fn ratelimited(class: DiagClass) -> bool {
    static TRANSPORT: RateLimit = RateLimit::new();
    static PROTOCOL: RateLimit = RateLimit::new();
    static CLEANUP: RateLimit = RateLimit::new();
    static CACHE: RateLimit = RateLimit::new();
    match class {
        DiagClass::Transport => &TRANSPORT,
        DiagClass::Protocol => &PROTOCOL,
        DiagClass::Cleanup => &CLEANUP,
        DiagClass::Cache => &CACHE,
    }
    .allows()
}

/// The interval of the default rate limit of the kernel, in jiffies.
const INTERVAL: c_ulong = bindings::DEFAULT_RATELIMIT_INTERVAL as c_ulong;
/// How many lines the default rate limit of the kernel lets through in an
/// interval.
const BURST: u32 = bindings::DEFAULT_RATELIMIT_BURST;

/// The default rate limit of the kernel, as `___ratelimit` applies it. Lines
/// that arrive together at the end of an interval may start the next interval
/// twice, which lets a few more lines through.
struct RateLimit {
    /// The jiffies at the start of the current interval.
    start: Atomic<c_ulong>,
    /// The lines that arrived in the current interval.
    lines: Atomic<u32>,
}

impl RateLimit {
    const fn new() -> Self {
        Self {
            start: Atomic::new(0),
            lines: Atomic::new(0),
        }
    }

    /// Whether the limit lets another line through. The first line of an
    /// interval reports how many lines the previous one held back.
    fn allows(&self) -> bool {
        let now = jiffies();
        let start = self.start.load(Relaxed);
        if now.wrapping_sub(start) >= INTERVAL && self.start.cmpxchg(start, now, Relaxed).is_ok() {
            let held_back = self.lines.xchg(0, Relaxed).saturating_sub(BURST);
            if held_back > 0 {
                pr_warn!("voidport: {held_back} callbacks suppressed\n");
            }
        }
        self.lines.fetch_add(1, Relaxed) < BURST
    }
}

fn jiffies() -> c_ulong {
    // SAFETY: the counter is a static of the kernel, which the timer
    // interrupt changes with single stores.
    unsafe { Atomic::from_ptr(&raw mut bindings::jiffies) }.load(Relaxed)
}

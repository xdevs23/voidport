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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiagClass {
    Transport,
    Protocol,
    Cleanup,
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

const INTERVAL: c_ulong = bindings::DEFAULT_RATELIMIT_INTERVAL as c_ulong;
const BURST: u32 = bindings::DEFAULT_RATELIMIT_BURST;

struct RateLimit {
    start: Atomic<c_ulong>,
    lines: Atomic<u32>,
}

impl RateLimit {
    const fn new() -> Self {
        Self {
            start: Atomic::new(0),
            lines: Atomic::new(0),
        }
    }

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

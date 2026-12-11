// SPDX-License-Identifier: GPL-2.0

use core::time::Duration;

use kernel::sync::lock::{Backend, Guard};
use kernel::sync::CondVar;
#[cfg(voidport_clock_id)]
use kernel::time::ClockId;
#[cfg(not(voidport_clock_id))]
use kernel::time::ClockSource;
use kernel::time::{BootTime, Jiffies, Monotonic};
use voidport_session::time::{deadline_verdict, DeadlineVerdict};
use voidport_session::Instant;

pub fn now() -> Instant {
    Instant::from_nanos(Monotonic::ktime_get().unsigned_abs())
}

pub fn boottime_now() -> Instant {
    Instant::from_nanos(BootTime::ktime_get().unsigned_abs())
}

pub fn wait_until<T: ?Sized, B: Backend>(
    changed: &CondVar,
    guard: &mut Guard<'_, T, B>,
    at: Instant,
    now: Instant,
) -> DeadlineVerdict {
    let verdict = deadline_verdict(at, now);
    if let DeadlineVerdict::Wait(remaining) = verdict {
        let _woken = changed.wait_interruptible_timeout(guard, timeout_of(remaining));
    }
    verdict
}

pub fn timeout_of(duration: Duration) -> Jiffies {
    let nanos = i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX);
    crate::wire::jiffies_of(kernel::time::Delta::from_nanos(nanos))
}

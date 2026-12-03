// SPDX-License-Identifier: GPL-2.0
//! The kernel clocks as the session core sees them: one reading of the
//! monotonic clock and one of the boot-time clock, one conversion of a core
//! duration into a kernel timeout, and one wait for a deadline. The core owns
//! every comparison, so nothing here compares two instants.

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

/// The instant the core reasons about, read from the kernel monotonic clock.
/// Only differences between two readings are meaningful.
/// The monotonic clock counts up from zero at boot and is never negative, so
/// the magnitude is the reading itself.
pub fn now() -> Instant {
    Instant::from_nanos(Monotonic::ktime_get().unsigned_abs())
}

/// The instant read from the boot-time clock, which also counts the time the
/// system was suspended, as the clock of the host does.
pub fn boottime_now() -> Instant {
    Instant::from_nanos(BootTime::ktime_get().unsigned_abs())
}

/// Waits on `changed` until it is notified or `at` passes, with `guard`
/// released meanwhile, and returns what `at` was at `now`. A caller that gets
/// [`DeadlineVerdict::Proceed`] did not wait.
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

/// The kernel timeout that carries out a wait the core asked for.
///
/// A duration beyond the signed nanosecond range of the kernel becomes the
/// longest `Delta`, and a `Delta` beyond the millisecond range of the jiffies
/// conversion becomes the longest timeout. A wait cut short by either step
/// returns to the core, which hands out the rest, so an oversized duration
/// waits in several pieces and never wraps into a short one.
pub fn timeout_of(duration: Duration) -> Jiffies {
    let nanos = i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX);
    crate::wire::jiffies_of(crate::compat::delta_from_nanos(nanos))
}

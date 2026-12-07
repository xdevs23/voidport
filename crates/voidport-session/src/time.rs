//! Only differences and orderings of an [`Instant`] are meaningful.

use core::time::Duration;

/// Ordered and subtractable; both operations saturate, so an adapter whose
/// clock is coarse or whose origin is far in the past cannot produce a wrapped
/// deadline.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl Instant {
    pub(crate) const ORIGIN: Self = Self(0);

    #[must_use]
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    #[must_use]
    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    #[must_use]
    pub fn from_duration(since: Duration) -> Self {
        Self(nanos_of(since))
    }

    #[must_use]
    pub const fn as_duration(self) -> Duration {
        Duration::from_nanos(self.0)
    }

    #[must_use]
    pub fn saturating_add(self, later: Duration) -> Self {
        Self(self.0.saturating_add(nanos_of(later)))
    }

    #[must_use]
    pub(crate) fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadlineVerdict {
    Proceed,
    Wait(Duration),
}

/// The deadline itself proceeds, so a wait never runs past it by the clock's
/// resolution. A reading from before the deadline was computed waits the whole
/// distance, and a deadline saturated at the clock's end stays ahead of every
/// reading but the last one. The adapter converts the duration to its own
/// timeout and compares nothing.
#[must_use]
pub fn deadline_verdict(deadline: Instant, now: Instant) -> DeadlineVerdict {
    let remaining = deadline.saturating_duration_since(now);
    if remaining.is_zero() {
        DeadlineVerdict::Proceed
    } else {
        DeadlineVerdict::Wait(remaining)
    }
}

fn nanos_of(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_deadline_waits_until_its_own_instant_and_proceeds_on_it() {
        let deadline = Instant::from_nanos(1_000);
        assert_eq!(
            deadline_verdict(deadline, Instant::from_nanos(999)),
            DeadlineVerdict::Wait(Duration::from_nanos(1)),
            "one nanosecond before the deadline waits one nanosecond"
        );
        assert_eq!(
            deadline_verdict(deadline, deadline),
            DeadlineVerdict::Proceed,
            "the deadline itself proceeds"
        );
        assert_eq!(
            deadline_verdict(deadline, Instant::from_nanos(1_001)),
            DeadlineVerdict::Proceed
        );
    }

    #[test]
    fn a_reading_before_the_origin_of_a_deadline_saturates() {
        // The deadline was computed from a reading of 900. An earlier reading
        // waits the whole distance, and the subtraction the other way round
        // is no time at all instead of a wrapped span.
        let origin = Instant::from_nanos(900);
        let deadline = origin.saturating_add(Duration::from_nanos(100));
        assert_eq!(
            deadline_verdict(deadline, Instant::ORIGIN),
            DeadlineVerdict::Wait(Duration::from_nanos(1_000))
        );
        assert_eq!(
            deadline_verdict(Instant::ORIGIN, origin),
            DeadlineVerdict::Proceed
        );
    }

    #[test]
    fn the_largest_deadline_and_reading_do_not_wrap() {
        let end = Instant::from_nanos(u64::MAX);
        assert_eq!(
            deadline_verdict(end, Instant::ORIGIN),
            DeadlineVerdict::Wait(Duration::from_nanos(u64::MAX))
        );
        assert_eq!(
            deadline_verdict(end, Instant::from_nanos(u64::MAX - 1)),
            DeadlineVerdict::Wait(Duration::from_nanos(1))
        );
        assert_eq!(deadline_verdict(end, end), DeadlineVerdict::Proceed);
        assert_eq!(
            deadline_verdict(Instant::ORIGIN, end),
            DeadlineVerdict::Proceed
        );
        // The largest window a mount can ask for saturates at the clock's end
        // and is still a wait from any reading a running clock can produce.
        let never = Instant::from_nanos(1).saturating_add(Duration::MAX);
        assert_eq!(never, end);
        assert_eq!(
            deadline_verdict(never, Instant::from_nanos(u64::MAX - 1)),
            DeadlineVerdict::Wait(Duration::from_nanos(1))
        );
    }

    #[test]
    fn an_instant_converts_to_and_from_its_duration_after_the_origin() {
        let instant = Instant::from_duration(Duration::from_secs(2));
        assert_eq!(instant, Instant::from_nanos(2_000_000_000));
        assert_eq!(instant.as_duration(), Duration::from_secs(2));
        assert_eq!(
            Instant::from_duration(Duration::MAX),
            Instant::from_nanos(u64::MAX),
            "a duration past the end of the clock saturates"
        );
    }

    #[test]
    fn instants_order_and_subtract_without_wrapping() {
        let base = Instant::from_nanos(1_000);
        assert!(base.saturating_add(Duration::from_nanos(1)) > base);
        assert_eq!(
            base.saturating_add(Duration::from_secs(1))
                .saturating_duration_since(base),
            Duration::from_secs(1)
        );
        assert_eq!(
            base.saturating_duration_since(Instant::from_nanos(2_000)),
            Duration::ZERO,
            "an instant before the other is no time at all, never a wrap"
        );
        assert_eq!(
            Instant::from_nanos(u64::MAX).saturating_add(Duration::from_secs(1)),
            Instant::from_nanos(u64::MAX)
        );
    }
}

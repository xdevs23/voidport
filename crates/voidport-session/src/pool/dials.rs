use crate::backoff::Pauses;
use crate::time::{DeadlineVerdict, Instant, deadline_verdict};

/// What a request without an idle connection does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Dial,
    /// Waits for a connection of the pool.
    Wait,
    /// Waits for a connection of the pool until the instant, and dials then.
    WaitForThePoolUntil(Instant),
    /// The pool has no connection to wait for: waits until the instant, and
    /// dials then.
    WaitUntil(Instant),
    Ended,
}

#[derive(Clone, Debug, Default)]
pub struct Taking(Dials);

#[derive(Clone, Debug, Default)]
enum Dials {
    #[default]
    Undialed,
    Failed,
    /// A dial could not reach the server while only the subscribed
    /// connection was left.
    Spaced(Spacing),
    /// The kernel refused a dial a thread or memory.
    Refused(Spacing),
}

#[derive(Clone, Debug)]
struct Spacing {
    pauses: Pauses,
    at: Instant,
}

impl Spacing {
    /// The next pause of the dials in `dials`, drawn at `now`: after the
    /// pauses they had, or the first one of pauses seeded with `seed`.
    fn after(dials: Dials, now: Instant, seed: u64) -> Self {
        let mut pauses = match dials {
            Dials::Spaced(spacing) | Dials::Refused(spacing) => spacing.pauses,
            Dials::Undialed | Dials::Failed => Pauses::seeded(seed),
        };
        let pause = pauses.draw().pause.duration();
        Self {
            pauses,
            at: now.saturating_add(pause),
        }
    }

    /// Dials once the pause ended, and waits with `wait` until then.
    fn next(&self, now: Instant, wait: fn(Instant) -> Next) -> Next {
        match deadline_verdict(self.at, now) {
            DeadlineVerdict::Wait(_) => wait(self.at),
            DeadlineVerdict::Proceed => Next::Dial,
        }
    }
}

impl Taking {
    /// A request that has not dialed dials. One whose dial failed waits for a
    /// connection of the pool while the pool has any, and dials nothing
    /// meanwhile. Once the pool has none, it dials, after the pause its
    /// dials were given when they have one. One whose dial the kernel refused
    /// waits out the pause of that refusal whatever the pool has, for a
    /// connection of the pool while it has any, and then dials again.
    pub(super) fn next(&self, pooled: usize, now: Instant) -> Next {
        match &self.0 {
            Dials::Undialed => Next::Dial,
            Dials::Refused(spacing) if pooled != 0 => spacing.next(now, Next::WaitForThePoolUntil),
            Dials::Refused(spacing) => spacing.next(now, Next::WaitUntil),
            _ if pooled != 0 => Next::Wait,
            Dials::Failed => Next::Dial,
            Dials::Spaced(spacing) => spacing.next(now, Next::WaitUntil),
        }
    }

    pub(super) fn wait_for_the_pool(&mut self) {
        self.0 = Dials::Failed;
    }

    pub(super) fn space(&mut self, now: Instant, seed: u64) {
        self.0 = Dials::Spaced(Spacing::after(core::mem::take(&mut self.0), now, seed));
    }

    /// The kernel refused the dial of the request, at `now`, a thread or
    /// memory. The request takes a connection that the pool gets back during
    /// the next pause of its dials, and dials again once the pause ended. A
    /// busy connection may carry a request that waits for this one, so the
    /// request does not wait for a busy connection alone.
    pub fn dial_refused(&mut self, now: Instant, seed: u64) {
        self.0 = Dials::Refused(Spacing::after(core::mem::take(&mut self.0), now, seed));
    }
}

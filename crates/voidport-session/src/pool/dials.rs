use crate::backoff::Pauses;
use crate::table::InvariantError;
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

/// A request that takes a connection of the pool: how its dials went so far,
/// and whether the pool counts it among the requests that wait for a
/// connection ([`Demand`]).
#[derive(Debug, Default)]
pub struct Taking {
    dials: Dials,
    waiting: bool,
}

/// The requests of a pool without a connection: those that wait for one
/// without dialing, and the dials in progress. A request dials only while the
/// waiting ones, itself included, outnumber the dials in progress, so a burst
/// of requests does not dial a connection for each of them: a connection given
/// back or dialed serves the requests that wait meanwhile.
#[derive(Debug, Default)]
pub(super) struct Demand {
    waiting: usize,
    dialing: usize,
}

impl Demand {
    /// What `taking`, which found no idle connection, does once the pool
    /// counts it as waiting, when its dials so far call for `next`. A dial
    /// the waiting requests do not outnumber the dials in progress for waits
    /// for the pool instead, until a dial ends or a connection comes back.
    pub(super) fn next(&mut self, taking: &mut Taking, next: Next) -> Next {
        if !taking.waiting {
            taking.waiting = true;
            self.waiting += 1;
        }
        if next != Next::Dial {
            return next;
        }
        if self.waiting <= self.dialing {
            return Next::Wait;
        }
        taking.waiting = false;
        self.waiting -= 1;
        self.dialing += 1;
        Next::Dial
    }

    /// `taking` no longer waits for a connection: it took one, or left.
    pub(super) fn stopped(&mut self, taking: &mut Taking) -> Result<(), InvariantError> {
        if core::mem::take(&mut taking.waiting) {
            self.waiting = self.waiting.checked_sub(1).ok_or(InvariantError)?;
        }
        Ok(())
    }

    pub(super) fn dial_ended(&mut self) -> Result<(), InvariantError> {
        self.dialing = self.dialing.checked_sub(1).ok_or(InvariantError)?;
        Ok(())
    }
}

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
        match &self.dials {
            Dials::Undialed => Next::Dial,
            Dials::Refused(spacing) if pooled != 0 => spacing.next(now, Next::WaitForThePoolUntil),
            Dials::Refused(spacing) => spacing.next(now, Next::WaitUntil),
            _ if pooled != 0 => Next::Wait,
            Dials::Failed => Next::Dial,
            Dials::Spaced(spacing) => spacing.next(now, Next::WaitUntil),
        }
    }

    pub(super) fn wait_for_the_pool(&mut self) {
        self.dials = Dials::Failed;
    }

    pub(super) fn space(&mut self, now: Instant, seed: u64) {
        self.dials = Dials::Spaced(Spacing::after(core::mem::take(&mut self.dials), now, seed));
    }

    /// The kernel refused the dial of the request, at `now`, a thread or
    /// memory. The request takes a connection that the pool gets back during
    /// the next pause of its dials, and dials again once the pause ended. A
    /// busy connection may carry a request that waits for this one, so the
    /// request does not wait for a busy connection alone.
    pub fn dial_refused(&mut self, now: Instant, seed: u64) {
        self.dials = Dials::Refused(Spacing::after(core::mem::take(&mut self.dials), now, seed));
    }
}

use crate::backoff::Pauses;
use crate::table::InvariantError;
use crate::time::{DeadlineVerdict, Instant, deadline_verdict};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next {
    Dial,
    Wait,
    WaitForThePoolUntil(Instant),
    WaitUntil(Instant),
    Ended,
}

#[derive(Debug, Default)]
pub struct Taking {
    dials: Dials,
    waiting: bool,
}

#[derive(Debug, Default)]
pub(super) struct Demand {
    waiting: usize,
    dialing: usize,
}

impl Demand {
    pub(super) fn next(
        &mut self,
        taking: &mut Taking,
        next: Next,
        pooled: usize,
        max_connections: Option<usize>,
    ) -> Next {
        if !taking.waiting {
            taking.waiting = true;
            self.waiting += 1;
        }
        if next != Next::Dial {
            return next;
        }
        if max_connections.is_some_and(|cap| pooled.saturating_add(self.dialing) >= cap.max(1)) {
            return Next::Wait;
        }
        if self.waiting <= self.dialing {
            return Next::Wait;
        }
        taking.waiting = false;
        self.waiting -= 1;
        self.dialing += 1;
        Next::Dial
    }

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
    Spaced(Spacing),
    Refused(Spacing),
}

#[derive(Clone, Debug)]
struct Spacing {
    pauses: Pauses,
    at: Instant,
}

impl Spacing {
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

    fn next(&self, now: Instant, wait: fn(Instant) -> Next) -> Next {
        match deadline_verdict(self.at, now) {
            DeadlineVerdict::Wait(_) => wait(self.at),
            DeadlineVerdict::Proceed => Next::Dial,
        }
    }
}

impl Taking {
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

    pub fn dial_refused(&mut self, now: Instant, seed: u64) {
        self.dials = Dials::Refused(Spacing::after(core::mem::take(&mut self.dials), now, seed));
    }
}

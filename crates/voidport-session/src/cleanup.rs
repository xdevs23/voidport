//! A reply that resolves a name admits a lookup of a node on the server, and a
//! reply to an open admits a handle. The server counts both per session and
//! drops every reference of a session when that session ends. Once the client
//! retires a reference, it owes the server a FORGET or a RELEASE, sent within
//! the session that admitted the reference
//! ([`Machine::serving`](crate::reconnect::Machine::serving)).

mod pass;

pub use pass::{Pass, PassList};

use crate::backoff::Pauses;
use crate::time::{DeadlineVerdict, Instant, deadline_verdict};

/// What became of the write of a cleanup frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Written {
    /// It was written, or left to the thread of its connection to settle.
    Sent,
    /// The session ended, which ended the references with it.
    Ended,
    Later,
}

/// How the server learnt that a reference was given back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discharge {
    /// The server was told: a FORGET was sent, or a RELEASE was answered.
    Sent,
    /// The connection ended first, so no message was sent. The server clears
    /// what a connection granted when it ends.
    Teardown,
}

/// What became of a forget that its connection accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Forgot {
    /// Its sender confirmed the write, and counts the lookups it owes.
    Written,
    /// A loss of the connection took it from the record first, and the
    /// settling of that loss counts the lookups it owes.
    Settling,
}

/// How the sender of a forget counts the lookups it gives back. It counts
/// none for a forget left to a later pass or to the settling of a loss.
#[must_use]
pub fn forget_discharge(written: Written, forgot: Forgot) -> Option<Discharge> {
    match (written, forgot) {
        (Written::Sent, Forgot::Written) => Some(Discharge::Sent),
        (Written::Ended, _) => Some(Discharge::Teardown),
        (Written::Sent, Forgot::Settling) | (Written::Later, _) => None,
    }
}

/// The server drops every reference of a session when the session ends, so
/// what a lasting session admitted is owed to the server, and what an ended
/// session admitted is owed to nobody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    Lasting,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Retain,
    /// The references go back at once: the request failed, or its caller left
    /// before the reply arrived.
    GiveBack,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// The lookups of a node: retired in any number, and given back together
    /// by one FORGET.
    Lookups { owed: u64, refused: bool },
    /// The opens of a handle: retired one at a time, each given back by a
    /// separate RELEASE.
    Opens,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReferenceCount {
    shape: Shape,
    live: u64,
    session: SessionState,
}

impl ReferenceCount {
    #[must_use]
    pub const fn lookups() -> Self {
        Self {
            shape: Shape::Lookups {
                owed: 0,
                refused: false,
            },
            live: 0,
            session: SessionState::Lasting,
        }
    }

    #[must_use]
    pub const fn opens() -> Self {
        Self {
            shape: Shape::Opens,
            live: 0,
            session: SessionState::Lasting,
        }
    }

    #[must_use]
    pub fn aggregates(&self) -> bool {
        matches!(self.shape, Shape::Lookups { .. })
    }

    #[must_use]
    pub fn session(&self) -> SessionState {
        self.session
    }

    /// Counts one more admission. Returns the state of the session: an
    /// admission into an ended session ends with it at once.
    #[must_use]
    pub fn admit(&mut self) -> SessionState {
        self.live += 1;
        self.session
    }

    /// Records that the session ended. Returns how many live references ended
    /// with it, or `None` when it had ended already.
    pub fn end(&mut self) -> Option<u64> {
        if self.session == SessionState::Ended {
            return None;
        }
        self.session = SessionState::Ended;
        Some(self.live)
    }

    /// The mount closes: every live reference of a lasting session is owed
    /// now, the lookups of a node as one count and each open of a handle as a
    /// separate RELEASE. Returns the state of the session, which owes nothing
    /// once it ended.
    pub fn mount_closed(&mut self) -> SessionState {
        if self.session == SessionState::Lasting {
            let live = core::mem::take(&mut self.live);
            if let Shape::Lookups { owed, .. } = &mut self.shape {
                *owed += live;
            }
        }
        self.session
    }

    /// Removes everything owed and returns it, which one FORGET gives back as
    /// its lookup count. For the opens of a handle it returns zero: a separate
    /// RELEASE gives back each retired open.
    pub fn take_owed(&mut self) -> u64 {
        match &mut self.shape {
            Shape::Lookups { owed, refused } => {
                *refused = false;
                core::mem::take(owed)
            }
            Shape::Opens => 0,
        }
    }

    /// The pass could not send the `count` lookups it took: they are owed
    /// again.
    pub fn refused(&mut self, count: u64) {
        if let Shape::Lookups { owed, refused } = &mut self.shape {
            *owed += count;
            *refused = true;
        }
    }

    #[must_use]
    pub fn after_pass(&self) -> AfterPass {
        match self.shape {
            Shape::Lookups { refused: true, .. } => AfterPass::Refused,
            Shape::Lookups { owed, .. } if owed != 0 => AfterPass::Again,
            Shape::Lookups { .. } | Shape::Opens => AfterPass::Settled,
        }
    }

    fn retire(&mut self, requested: u64) -> Retired {
        let count = requested.min(self.live);
        self.live -= count;
        if let Shape::Lookups { owed, .. } = &mut self.shape
            && self.session == SessionState::Lasting
        {
            *owed += count;
        }
        Retired {
            count,
            emptied: self.live == 0,
            session: self.session,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retired {
    count: u64,
    pub emptied: bool,
    pub session: SessionState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterPass {
    /// Nothing is owed: the record returns to the count it came from until the
    /// next retirement.
    Settled,
    /// Lookups retired while the pass was sending are owed: the record goes to
    /// the worker again.
    Again,
    /// The pass could not send what was owed: the record waits with the
    /// records whose attempt was refused.
    Refused,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retirement {
    left: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charge {
    Session(u64),
    Done,
    /// References are left, and the identity is not live in any session: the
    /// client retires more references than the server admitted.
    Unmatched,
}

impl Retirement {
    #[must_use]
    pub const fn new(count: u64) -> Self {
        Self { left: count }
    }

    /// Where the rest of the retirement goes, among the `generations` of the
    /// sessions in which the identity is live: the oldest session, the one with
    /// the lowest generation, whose references were admitted first.
    #[must_use]
    pub fn next_charge(&self, generations: impl IntoIterator<Item = u64>) -> Charge {
        if self.left == 0 {
            return Charge::Done;
        }
        generations
            .into_iter()
            .min()
            .map_or(Charge::Unmatched, Charge::Session)
    }

    /// Charges the rest of the retirement to `count`, the references of the
    /// session that [`Retirement::next_charge`] returned. A charge to the lookups
    /// of a node retires as many as are live, up to the rest. A charge to a
    /// handle retires one open, so each retired open owes a separate RELEASE.
    pub fn charge(&mut self, count: &mut ReferenceCount) -> Retired {
        let requested = if count.aggregates() { self.left } else { 1 };
        let retired = count.retire(requested);
        self.left -= retired.count;
        retired
    }
}

/// How far the worker got through the forgets of the entries of one
/// directory listing, each of which admitted one lookup. A pass resumes after
/// the entries sent, and the end of the session ends only the rest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    sent: usize,
}

impl Listing {
    #[must_use]
    pub const fn owes(&self, index: usize) -> bool {
        index >= self.sent
    }

    pub fn sent_one(&mut self) {
        self.sent += 1;
    }
}

pub trait List: Default {
    type Record;
    /// The records that a pass attempts before the others, in the form that
    /// [`List::take_ahead`] returns.
    type Ahead;
    fn push(&mut self, record: Self::Record);
    fn is_empty(&self) -> bool;

    /// Takes the records that a pass attempts before the others, and leaves
    /// the others.
    #[must_use]
    fn take_ahead(&mut self) -> Self::Ahead;
}

/// A refused attempt leaves the references owed, and no event tells when an
/// attempt would succeed again, except the end and the start of a session and
/// a connection that joins one. The refused records wait out the pauses of
/// `pauses`, which grow while each pass leaves a record refused, and restart
/// once a pass leaves none or one of those events makes the refused records
/// due.
#[derive(Debug)]
pub struct Backlog<L> {
    arrived: L,
    refused: L,
    pauses: Pauses,
    retry: RetryPass,
    closed: bool,
}

/// When the next pass attempts the refused records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetryPass {
    /// No pause is drawn: refused records found alone draw one.
    Undrawn,
    At(Instant),
    /// At the next step.
    Due,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WorkerStep<L> {
    Pass { refused: L, arrived: L },
    Retry { deadline: Instant },
    Sleep,
    Exit,
}

impl<L: List> Backlog<L> {
    /// `seed` sets the jitter of the pauses, which only needs to differ
    /// between two mounts.
    #[must_use]
    pub fn seeded(seed: u64) -> Self {
        Self {
            arrived: L::default(),
            refused: L::default(),
            pauses: Pauses::seeded(seed),
            retry: RetryPass::Undrawn,
            closed: false,
        }
    }

    pub fn arrive(&mut self, record: L::Record) {
        self.arrived.push(record);
    }

    /// The records that arrived during the pass in progress and join that
    /// pass ([`List::take_ahead`]) between the forgets of the pass
    /// ([`Pass::next`]). The other records wait for the next pass.
    #[must_use]
    pub fn take_ahead(&mut self) -> L::Ahead {
        self.arrived.take_ahead()
    }

    /// Whether the record of admitted references waits in the records until
    /// the client retires them. Otherwise it arrives in the backlog at once.
    /// Once the mount closed, nothing retires a reference any more.
    #[must_use]
    pub fn retains(&self, disposition: Disposition) -> bool {
        disposition == Disposition::Retain && !self.closed
    }

    /// The mount closed. Every wait of the worker ends, and the records left
    /// get one more pass.
    pub fn close(&mut self) {
        self.closed = true;
    }

    /// The refused records are due at the next step: a session ended, which
    /// ended the references of its records, or a session started or a
    /// connection joined one, so an attempt may succeed again. Their pauses
    /// start again from the shortest.
    pub fn retry_refused_now(&mut self) {
        if !self.refused.is_empty() {
            self.retry = RetryPass::Due;
            self.pauses.restart();
        }
    }

    /// What the worker does next, on the instant `now`.
    ///
    /// Records that arrive run a pass at once, which attempts the refused
    /// records too. Refused records alone wait out the next pause, drawn when
    /// they are first found alone, and records that arrive meanwhile wait for
    /// that pass as well, so arrivals never cut the pause short. Once the
    /// mount closed, the worker runs a pass over what is left, and ends when
    /// nothing is.
    pub fn step(&mut self, now: Instant) -> WorkerStep<L> {
        if self.closed {
            if self.arrived.is_empty() && self.refused.is_empty() {
                return WorkerStep::Exit;
            }
        } else {
            match self.retry {
                RetryPass::At(deadline)
                    if deadline_verdict(deadline, now) != DeadlineVerdict::Proceed =>
                {
                    return WorkerStep::Retry { deadline };
                }
                RetryPass::Undrawn if self.arrived.is_empty() => {
                    if self.refused.is_empty() {
                        self.pauses.restart();
                        return WorkerStep::Sleep;
                    }
                    let deadline = now.saturating_add(self.pauses.draw().pause.duration());
                    self.retry = RetryPass::At(deadline);
                    return WorkerStep::Retry { deadline };
                }
                RetryPass::Undrawn | RetryPass::At(_) | RetryPass::Due => {}
            }
        }
        self.retry = RetryPass::Undrawn;
        WorkerStep::Pass {
            refused: core::mem::take(&mut self.refused),
            arrived: core::mem::take(&mut self.arrived),
        }
    }

    /// Where a record goes after its attempt was refused: back to the backlog,
    /// for a later pass. Once the mount closed, the record is returned instead,
    /// and the adapter ends the references of the record with the session,
    /// unsent. The close ended the session, which gave them back, and a refusal
    /// that repeats does not make the worker run forever.
    pub fn refuse(&mut self, record: L::Record) -> Option<L::Record> {
        if self.closed {
            return Some(record);
        }
        self.refused.push(record);
        None
    }
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn a_forget_is_counted_by_its_sender_only_when_its_write_decided_its_fate() {
        assert_eq!(
            forget_discharge(Written::Sent, Forgot::Written),
            Some(Discharge::Sent)
        );
        for forgot in [Forgot::Written, Forgot::Settling] {
            assert_eq!(
                forget_discharge(Written::Ended, forgot),
                Some(Discharge::Teardown)
            );
            assert_eq!(forget_discharge(Written::Later, forgot), None);
        }
        assert_eq!(forget_discharge(Written::Sent, Forgot::Settling), None);
    }

    impl List for Vec<u32> {
        type Record = u32;
        type Ahead = Vec<u32>;

        fn push(&mut self, record: u32) {
            Vec::push(self, record);
        }

        fn is_empty(&self) -> bool {
            <[u32]>::is_empty(self)
        }

        /// The records below 100 go ahead.
        fn take_ahead(&mut self) -> Self {
            let (ahead, others) = core::mem::take(self)
                .into_iter()
                .partition(|&record| record < 100);
            *self = others;
            ahead
        }
    }

    fn node(live: u64) -> ReferenceCount {
        let mut count = ReferenceCount::lookups();
        for _ in 0..live {
            assert_eq!(count.admit(), SessionState::Lasting);
        }
        count
    }

    #[test]
    fn retired_lookups_are_owed_and_go_out_as_one_count() {
        let mut count = node(257);
        assert_eq!(
            Retirement::new(2).charge(&mut count),
            Retired {
                count: 2,
                emptied: false,
                session: SessionState::Lasting,
            }
        );
        let _retired = Retirement::new(254).charge(&mut count);
        assert_eq!(count.take_owed(), 256, "both, in one FORGET");
        assert_eq!(count.after_pass(), AfterPass::Settled);
        assert!(Retirement::new(1).charge(&mut count).emptied);
        assert_eq!(count.take_owed(), 1);
    }

    #[test]
    fn lookups_retired_during_a_pass_go_out_on_the_next_one() {
        let mut count = node(3);
        let _retired = Retirement::new(1).charge(&mut count);
        assert_eq!(count.take_owed(), 1, "the first pass");
        assert_eq!(
            Retirement::new(2).charge(&mut count).session,
            SessionState::Lasting
        );
        assert_eq!(count.after_pass(), AfterPass::Again);
        assert_eq!(count.take_owed(), 2, "the second pass");
        assert_eq!(count.after_pass(), AfterPass::Settled);
        assert_eq!(count.take_owed(), 0, "nothing is sent twice");
    }

    #[test]
    fn a_refused_count_waits_for_the_retry_pass_and_goes_out_with_later_ones() {
        let mut count = node(3);
        let _retired = Retirement::new(1).charge(&mut count);
        let taken = count.take_owed();
        let _retired = Retirement::new(1).charge(&mut count);
        count.refused(taken);
        assert_eq!(count.after_pass(), AfterPass::Refused);
        assert_eq!(count.take_owed(), 2, "the retry pass");
        assert_eq!(count.after_pass(), AfterPass::Settled);
    }

    #[test]
    fn each_retired_open_of_a_handle_owes_a_separate_release() {
        let mut count = ReferenceCount::opens();
        assert!(!count.aggregates());
        assert_eq!(count.admit(), SessionState::Lasting);
        assert_eq!(count.admit(), SessionState::Lasting);
        let mut retirement = Retirement::new(2);
        let first = retirement.charge(&mut count);
        assert_eq!(
            (first.emptied, first.session),
            (false, SessionState::Lasting)
        );
        assert_eq!(
            retirement.next_charge([1]),
            Charge::Session(1),
            "one is left"
        );
        let second = retirement.charge(&mut count);
        assert_eq!(
            (second.emptied, second.session),
            (true, SessionState::Lasting)
        );
        assert_eq!(retirement.next_charge([1]), Charge::Done);
        assert_eq!(count.take_owed(), 0, "a RELEASE gives back each open");
    }

    #[test]
    fn an_ended_session_ends_its_references_once_and_owes_nothing() {
        let mut count = node(2);
        assert_eq!(count.end(), Some(2));
        assert_eq!(count.end(), None, "a second end ends nothing");
        assert_eq!(count.admit(), SessionState::Ended, "a late admission ends");
        assert_eq!(
            Retirement::new(3).charge(&mut count),
            Retired {
                count: 3,
                emptied: true,
                session: SessionState::Ended,
            }
        );
        assert_eq!(count.take_owed(), 0);
        assert_eq!(count.mount_closed(), SessionState::Ended, "nothing to send");
    }

    #[test]
    fn what_was_owed_before_the_end_still_runs_a_pass() {
        let mut count = node(1);
        let _retired = Retirement::new(1).charge(&mut count);
        assert_eq!(count.end(), Some(0));
        assert_eq!(count.after_pass(), AfterPass::Again);
        assert_eq!(count.take_owed(), 1);
        assert_eq!(count.after_pass(), AfterPass::Settled);
        assert_eq!(count.session(), SessionState::Ended);
    }

    #[test]
    fn a_closing_mount_owes_every_live_reference_of_a_lasting_session() {
        let mut count = node(3);
        let _retired = Retirement::new(1).charge(&mut count);
        assert_eq!(count.mount_closed(), SessionState::Lasting);
        assert_eq!(count.take_owed(), 3);
        assert!(Retirement::new(1).charge(&mut count).emptied);

        let mut opens = ReferenceCount::opens();
        assert_eq!(opens.admit(), SessionState::Lasting);
        assert_eq!(opens.mount_closed(), SessionState::Lasting);
        assert!(Retirement::new(1).charge(&mut opens).emptied);
    }

    #[test]
    fn a_retirement_is_charged_to_the_oldest_session_first() {
        let (mut older, mut newer) = (node(3), node(2));
        assert_eq!(older.end(), Some(3));
        assert_eq!(newer.session(), SessionState::Lasting);

        let mut retirement = Retirement::new(4);
        assert_eq!(retirement.next_charge([8, 5]), Charge::Session(5));
        let retired = retirement.charge(&mut older);
        assert_eq!(
            (retired.emptied, retired.session),
            (true, SessionState::Ended)
        );
        assert_eq!(retirement.next_charge([8]), Charge::Session(8));
        let retired = retirement.charge(&mut newer);
        assert_eq!(
            (retired.emptied, retired.session),
            (false, SessionState::Lasting)
        );
        assert_eq!(retirement.next_charge([8]), Charge::Done);
        assert_eq!(newer.take_owed(), 1, "only the newer one owes");

        assert_eq!(Retirement::new(1).next_charge([]), Charge::Unmatched);
        assert_eq!(Retirement::new(0).next_charge([]), Charge::Done);
    }

    #[test]
    fn a_listing_whose_session_ends_midway_ends_only_its_unsent_entries() {
        let mut listing = Listing::default();
        listing.sent_one();
        let owed = (0..3).filter(|&index| listing.owes(index)).count();
        assert_eq!(owed, 2, "the first entry was sent");
        listing.sent_one();
        assert!(!listing.owes(1), "a later pass resumes after the second");
        assert!(listing.owes(2));
    }

    const SEED: u64 = 0x5EED;

    fn backlog() -> Backlog<Vec<u32>> {
        Backlog::seeded(SEED)
    }

    #[test]
    fn only_a_kept_reference_on_an_open_mount_is_retained() {
        let mut backlog = backlog();
        assert!(backlog.retains(Disposition::Retain));
        assert!(!backlog.retains(Disposition::GiveBack));
        backlog.close();
        assert!(!backlog.retains(Disposition::Retain));
    }

    #[test]
    fn an_idle_worker_sleeps_and_an_arrival_runs_a_pass_with_the_refused_ones() {
        let now = Instant::from_nanos(7);
        let mut backlog = backlog();
        assert_eq!(backlog.step(now), WorkerStep::Sleep);
        assert_eq!(backlog.refuse(1), None);
        backlog.arrive(2);
        assert_eq!(
            backlog.step(now),
            WorkerStep::Pass {
                refused: vec![1],
                arrived: vec![2],
            }
        );
        assert_eq!(backlog.step(now), WorkerStep::Sleep);
    }

    #[test]
    fn records_that_go_ahead_join_the_pass_in_progress_and_the_others_wait_for_the_next() {
        let now = Instant::from_nanos(7);
        let mut backlog = backlog();
        backlog.arrive(100);
        let WorkerStep::Pass { arrived, .. } = backlog.step(now) else {
            panic!("an arrival runs a pass");
        };
        assert_eq!(arrived, [100]);
        for record in [101, 1, 102, 2] {
            backlog.arrive(record);
        }
        assert_eq!(backlog.take_ahead(), [1, 2], "in the order they arrived");
        assert_eq!(backlog.take_ahead(), [], "each record is taken once");
        assert_eq!(
            backlog.step(now),
            WorkerStep::Pass {
                refused: vec![],
                arrived: vec![101, 102],
            }
        );
    }

    #[test]
    fn a_pass_attempts_each_refused_record_once_and_keeps_those_refused_again() {
        let start = Instant::from_nanos(7);
        let mut schedule = Pauses::seeded(SEED);
        let deadline = start.saturating_add(schedule.draw().pause.duration());
        let mut backlog = backlog();
        for record in 0..8 {
            assert_eq!(backlog.refuse(record), None);
        }
        assert_eq!(backlog.step(start), WorkerStep::Retry { deadline });
        backlog.arrive(8);
        assert_eq!(backlog.step(start), WorkerStep::Retry { deadline });

        let WorkerStep::Pass { refused, arrived } = backlog.step(deadline) else {
            panic!("the pause ended");
        };
        assert_eq!(refused, (0..8).collect::<Vec<_>>());
        assert_eq!(arrived, [8]);
        for record in refused.into_iter().filter(|record| record % 2 == 0) {
            assert_eq!(backlog.refuse(record), None);
        }

        let next = deadline.saturating_add(schedule.draw().pause.duration());
        assert_eq!(
            backlog.step(deadline),
            WorkerStep::Retry { deadline: next },
            "a pass that left records refused grows the pause"
        );
        assert_eq!(
            backlog.step(next),
            WorkerStep::Pass {
                refused: vec![0, 2, 4, 6],
                arrived: vec![],
            }
        );

        assert_eq!(
            backlog.step(next),
            WorkerStep::Sleep,
            "the pass left none refused"
        );
        assert_eq!(backlog.refuse(9), None);
        schedule.restart();
        let restarted = next.saturating_add(schedule.draw().pause.duration());
        assert_eq!(
            backlog.step(next),
            WorkerStep::Retry {
                deadline: restarted
            },
            "the pauses start again from the shortest"
        );
    }

    #[test]
    fn refused_records_made_due_run_a_pass_at_once_and_their_pauses_start_again() {
        let start = Instant::from_nanos(7);
        let mut schedule = Pauses::seeded(SEED);
        let mut backlog = backlog();
        backlog.retry_refused_now();
        assert_eq!(
            backlog.step(start),
            WorkerStep::Sleep,
            "nothing was refused"
        );

        assert_eq!(backlog.refuse(1), None);
        let first = start.saturating_add(schedule.draw().pause.duration());
        assert_eq!(backlog.step(start), WorkerStep::Retry { deadline: first });
        let WorkerStep::Pass { refused, arrived } = backlog.step(first) else {
            panic!("the pause ended");
        };
        assert_eq!((refused, arrived), (vec![1], vec![]));
        assert_eq!(backlog.refuse(1), None);
        let grown = first.saturating_add(schedule.draw().pause.duration());
        assert_eq!(backlog.step(first), WorkerStep::Retry { deadline: grown });

        backlog.retry_refused_now();
        assert_eq!(
            backlog.step(first),
            WorkerStep::Pass {
                refused: vec![1],
                arrived: vec![],
            },
            "before the pause ended"
        );
        assert_eq!(backlog.refuse(1), None);
        schedule.restart();
        let restarted = first.saturating_add(schedule.draw().pause.duration());
        assert_eq!(
            backlog.step(first),
            WorkerStep::Retry {
                deadline: restarted
            },
            "the pauses start again from the shortest"
        );
    }

    #[test]
    fn a_closed_mount_attempts_its_refused_records_once_more_and_ends() {
        let now = Instant::ORIGIN;
        let mut backlog = backlog();
        assert_eq!(backlog.refuse(1), None);
        assert!(matches!(backlog.step(now), WorkerStep::Retry { .. }));
        backlog.close();
        assert_eq!(
            backlog.step(now),
            WorkerStep::Pass {
                refused: vec![1],
                arrived: vec![],
            }
        );
        assert_eq!(backlog.refuse(1), Some(1));
        assert_eq!(backlog.step(now), WorkerStep::Exit);
    }
}

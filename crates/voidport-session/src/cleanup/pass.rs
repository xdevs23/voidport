//! The order in which one pass of the cleanup worker attempts records.
//! Records that give back a handle, a lock or the locks of a process go ahead
//! of the forgets of lookups, so that any number of forgets delays them by at
//! most one forget record. Once the pass arrives at the forgets, at least every
//! other attempt is a forget record, so that records arriving to go ahead
//! delay the forgets by at most one record each.

/// The records of one pass, each kind in the order the pass attempts it.
pub trait PassList {
    type Record;
    /// The records that arrive to go ahead during a pass, in the order the
    /// pass attempts them.
    type Ahead: Default + Iterator<Item = Self::Record>;

    /// Takes the first record that goes ahead.
    fn next_ahead(&mut self) -> Option<Self::Record>;

    /// Takes the first record that does not go ahead: a forget of lookups.
    fn next_forget(&mut self) -> Option<Self::Record>;
}

/// The kind of record that a pass attempted last.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attempted {
    Ahead,
    Forget,
}

/// One pass over the records that a step of the worker detached.
#[derive(Debug)]
pub struct Pass<P: PassList> {
    records: P,
    /// The records that arrived to go ahead during the pass, taken from the
    /// backlog together, and attempted one after each forget.
    arrived: P::Ahead,
    last: Attempted,
}

impl<P: PassList> Pass<P> {
    #[must_use]
    pub fn new(records: P) -> Self {
        Self {
            records,
            arrived: P::Ahead::default(),
            last: Attempted::Ahead,
        }
    }

    /// The next record to attempt, `None` once the pass ended.
    ///
    /// Every record of the pass that goes ahead comes first. Then the forgets
    /// of the pass alternate with the records that arrived to go ahead since
    /// the pass started: right after each forget, one of those, oldest first.
    /// `take_arrived` moves them out of the backlog once the ones moved before
    /// ran out. So a record arriving to go ahead waits for at most one forget
    /// record beyond the arrivals before it, where the record of the forgets
    /// of a directory listing counts as one, and at least every other attempt
    /// is a forget record of the pass until none is left. Records taken that
    /// are left once the forgets ran out end the pass, and the others wait in
    /// the backlog for the next pass.
    pub fn next(&mut self, take_arrived: impl FnOnce() -> P::Ahead) -> Option<P::Record> {
        if let Some(record) = self.records.next_ahead() {
            self.last = Attempted::Ahead;
            return Some(record);
        }
        if self.last == Attempted::Forget
            && let Some(record) = self.next_arrived(take_arrived)
        {
            self.last = Attempted::Ahead;
            return Some(record);
        }
        match self.records.next_forget() {
            Some(record) => {
                self.last = Attempted::Forget;
                Some(record)
            }
            None => self.arrived.next(),
        }
    }

    fn next_arrived(&mut self, take_arrived: impl FnOnce() -> P::Ahead) -> Option<P::Record> {
        self.arrived.next().or_else(|| {
            self.arrived = take_arrived();
            self.arrived.next()
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::vec;
    use std::vec::{IntoIter, Vec};

    use super::*;

    #[derive(Debug)]
    struct Queued {
        ahead: VecDeque<u32>,
        forgets: VecDeque<u32>,
    }

    impl Queued {
        fn of(
            ahead: impl IntoIterator<Item = u32>,
            forgets: impl IntoIterator<Item = u32>,
        ) -> Self {
            Self {
                ahead: ahead.into_iter().collect(),
                forgets: forgets.into_iter().collect(),
            }
        }
    }

    impl PassList for Queued {
        type Record = u32;
        type Ahead = IntoIter<u32>;

        fn next_ahead(&mut self) -> Option<u32> {
            self.ahead.pop_front()
        }

        fn next_forget(&mut self) -> Option<u32> {
            self.forgets.pop_front()
        }
    }

    /// The backlog of the records that arrive to go ahead during a pass,
    /// oldest first.
    #[derive(Default)]
    struct Arrivals(Vec<u32>);

    impl Arrivals {
        fn take(&mut self) -> IntoIter<u32> {
            core::mem::take(&mut self.0).into_iter()
        }
    }

    #[test]
    fn a_record_arriving_to_go_ahead_follows_the_forget_in_flight() {
        let mut pass = Pass::new(Queued::of([1, 2], 100..20_100));
        let mut arrivals = Arrivals::default();
        let mut attempted = Vec::new();
        for _ in 0..3 {
            attempted.extend(pass.next(|| arrivals.take()));
        }
        assert_eq!(attempted, [1, 2, 100], "the pass reached its forgets");
        arrivals.0.push(3);
        attempted.extend(pass.next(|| arrivals.take()));
        attempted.extend(pass.next(|| arrivals.take()));
        assert_eq!(
            attempted,
            [1, 2, 100, 3, 101],
            "the arrival went right after the forget in flight, ahead of the forgets left"
        );
    }

    #[test]
    fn records_arriving_to_go_ahead_at_every_attempt_leave_every_other_attempt_to_a_forget() {
        let forgets = 100..105;
        let mut pass = Pass::new(Queued::of([1], forgets.clone()));
        let mut arrivals = Arrivals::default();
        let mut attempted = Vec::new();
        for arrival in 10.. {
            arrivals.0.push(arrival);
            let Some(record) = pass.next(|| arrivals.take()) else {
                break;
            };
            attempted.push(record);
        }
        assert_eq!(
            attempted,
            [
                1, 100, 10, 101, 11, 102, 12, 103, 13, 104, 14, 15, 16, 17, 18
            ],
            "after the record ahead, each forget is followed by one arrival, \
             and the arrivals taken before the forgets ran out end the pass"
        );
        assert_eq!(
            arrivals.0,
            (19..=25).collect::<Vec<_>>(),
            "the arrivals not taken wait for the next pass"
        );
    }

    #[test]
    fn a_pass_without_forgets_leaves_every_arrival_to_the_next_pass() {
        let mut pass = Pass::new(Queued::of([1, 2], []));
        let mut arrivals = Arrivals(vec![3]);
        let attempted: Vec<_> = core::iter::from_fn(|| pass.next(|| arrivals.take())).collect();
        assert_eq!(attempted, [1, 2]);
        assert_eq!(arrivals.0, [3]);
    }
}

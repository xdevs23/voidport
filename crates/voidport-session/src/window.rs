//! The host kernel delays a writer for the holder of a lease only for the
//! lease break time of the system, so the pages that a guest caches are valid
//! only within a window that it renews. The window and one renewal period
//! after it must fit into the break time. Half the break time for the window
//! and a quarter for the period leave a quarter between the server letting the
//! writer go and the kernel doing so.

use core::ops::Add;
use core::time::Duration;

use crate::pool::Renewal;
use crate::time::{DeadlineVerdict, Instant, deadline_verdict};

/// A validity window, and how often it is renewed. The period is never zero
/// and always shorter than the window, so a renewal is sent before the window
/// it renews ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    length: Duration,
    period: Duration,
}

impl Window {
    #[must_use]
    pub fn new(length: Duration, period: Duration) -> Option<Self> {
        (!period.is_zero() && period < length).then_some(Self { length, period })
    }

    /// The window for a host whose lease break time is `break_time`. `None`
    /// when that leaves no window, as a break time of zero does, which the
    /// kernel reads as delaying a writer for as long as the lease is held.
    #[must_use]
    pub fn of(break_time: Duration) -> Option<Self> {
        Self::new(break_time / 2, break_time / 4)
    }

    #[must_use]
    pub fn to_nanos(window: Option<Self>) -> (u64, u64) {
        let nanos = |duration: Duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        window.map_or((0, 0), |window| {
            (nanos(window.length), nanos(window.period))
        })
    }

    #[must_use]
    pub fn from_nanos(length_ns: u64, period_ns: u64) -> Option<Self> {
        Self::new(
            Duration::from_nanos(length_ns),
            Duration::from_nanos(period_ns),
        )
    }

    #[must_use]
    pub fn length(self) -> Duration {
        self.length
    }

    #[must_use]
    pub fn surely_passed(self) -> Duration {
        self.length + self.period
    }

    /// The instant by which this window has surely passed, for a server that
    /// replied to the renewal that granted it at `replied`, on any clock.
    #[must_use]
    pub fn surely_passed_from<I: Add<Duration, Output = I>>(self, replied: I) -> I {
        replied + self.surely_passed()
    }

    /// When to send the renewal after the one sent at `sent`.
    #[must_use]
    pub fn next_renewal(self, sent: Instant) -> Instant {
        sent.saturating_add(self.period)
    }
}

/// The reply to a renewal: the window it grants, `None` when the server does
/// not grant one, and the generation of the session that sent the reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granted {
    pub window: Option<Window>,
    pub generation: u64,
}

impl Granted {
    /// The renewal as the pool of the session counts it ([`Renewal`]).
    #[must_use]
    pub fn renewal(&self) -> Renewal {
        if self.window.is_some() {
            Renewal::Window
        } else {
            Renewal::NoWindow
        }
    }
}

/// Records the replies to the renewals of the window of a guest, and returns
/// whether the guest may fill its page cache. Four events start a lapse:
///
/// * the window ends;
/// * the session that granted the window ends, since its leases end with it;
/// * a session other than the one before replies to a renewal;
/// * the server does not grant a window.
///
/// During a lapse, a fill waits until every page cached before is dropped,
/// and then until a session that has not ended grants a window that has not
/// ended, or the server does not grant one. The generations of the sessions
/// grow, so a session ends after every session before it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Validity {
    state: State,
    /// The session that replied to the last renewal.
    generation: Option<u64>,
    /// The latest session known to have ended.
    ended: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    /// No renewal has been replied to.
    #[default]
    Ungranted,
    /// The window ends at this instant.
    Valid(Instant),
    /// Every page cached before is to be dropped, and then `Next` applies.
    Due(Next),
    /// Every page cached before is dropped, and `Next` applies once it holds.
    Dropped(Next),
    /// The server does not grant a window, and every page cached before is
    /// dropped.
    Withdrawn,
}

/// The last reply to a renewal during a lapse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    Until(Instant),
    Withdrawn,
    /// The session that sent the last reply ended.
    Ended,
}

impl Validity {
    /// Whether a fill waits at `now`.
    #[must_use]
    pub fn delays_fills(&self, now: Instant) -> bool {
        self.fills_until().is_some_and(|until| ended(until, now))
    }

    /// The instant from which a fill waits, or `None` while fills do not wait
    /// for a window. During a lapse it is [`Instant::ORIGIN`], which has passed.
    #[must_use]
    pub fn fills_until(&self) -> Option<Instant> {
        match self.state {
            State::Ungranted | State::Withdrawn => None,
            State::Valid(ends) => Some(ends),
            State::Due(_) | State::Dropped(_) => Some(Instant::ORIGIN),
        }
    }

    /// Whether every cached page is to be dropped at `now`. A window that
    /// ended by `now` starts the lapse here.
    #[must_use]
    pub fn drop_due(&mut self, now: Instant) -> bool {
        self.end_if_due(now);
        matches!(self.state, State::Due(_))
    }

    /// When the window ends, while it is valid.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        match self.state {
            State::Valid(ends) => Some(ends),
            _ => None,
        }
    }

    /// Records `granted`, the reply to the renewal sent at `sent`, at `now`. A
    /// window granted by a session that ended is not recorded.
    pub fn granted(&mut self, granted: Granted, sent: Instant, now: Instant) {
        if granted.window.is_some() && self.ended_by(granted.generation) {
            return;
        }
        let next = granted.window.map_or(Next::Withdrawn, |window| {
            Next::Until(sent.saturating_add(window.length()))
        });
        let moved = self
            .generation
            .is_some_and(|earlier| earlier != granted.generation);
        self.generation = Some(granted.generation);
        self.state = match (self.state, next) {
            (State::Due(_), next) => State::Due(next),
            (State::Dropped(_), next) => State::Dropped(next),
            (_, Next::Until(ends)) if !moved => State::Valid(ends),
            (_, next) => State::Due(next),
        };
        self.end_if_due(now);
        self.resume(now);
    }

    /// Records that the session of `generation` ended, which ends every grant
    /// of that session and of the sessions before it.
    pub fn session_ended(&mut self, generation: u64) {
        self.ended = self.ended.max(Some(generation));
        if !self
            .generation
            .is_some_and(|granted_by| self.ended_by(granted_by))
        {
            return;
        }
        self.state = match self.state {
            State::Valid(_) | State::Due(Next::Until(_)) => State::Due(Next::Ended),
            State::Dropped(Next::Until(_)) => State::Dropped(Next::Ended),
            state => state,
        };
    }

    /// Records that the session of `serving` serves the guest now, or none
    /// when it is `None`, so the session that replied to the last renewal
    /// ended unless it is that one.
    pub fn serving(&mut self, serving: Option<u64>) {
        if let Some(granted_by) = self.generation.filter(|&last| serving != Some(last)) {
            self.session_ended(granted_by);
        }
    }

    /// Records that every page cached before the lapse is dropped.
    pub fn dropped(&mut self, now: Instant) {
        if let State::Due(next) = self.state {
            self.state = State::Dropped(next);
        }
        self.resume(now);
    }

    fn ended_by(&self, generation: u64) -> bool {
        self.ended.is_some_and(|ended| generation <= ended)
    }

    fn end_if_due(&mut self, now: Instant) {
        self.state = match self.state {
            State::Valid(ends) if ended(ends, now) => State::Due(Next::Until(ends)),
            state => state,
        };
    }

    fn resume(&mut self, now: Instant) {
        self.state = match self.state {
            State::Dropped(Next::Withdrawn) => State::Withdrawn,
            State::Dropped(Next::Until(ends)) if !ended(ends, now) => State::Valid(ends),
            state => state,
        };
    }
}

fn ended(ends: Instant, now: Instant) -> bool {
    deadline_verdict(ends, now) == DeadlineVerdict::Proceed
}

#[cfg(test)]
mod tests {
    use super::*;

    impl Window {
        fn period(self) -> Duration {
            self.period
        }
    }

    #[test]
    fn the_window_and_its_period_end_before_the_lease_break_time() {
        for seconds in [1, 45, 300] {
            let break_time = Duration::from_secs(seconds);
            let window = Window::of(break_time).expect("a window");
            assert!(
                Some(window.length) < break_time.checked_sub(window.period),
                "{seconds} s"
            );
            assert!(window.surely_passed() < break_time, "{seconds} s");
        }
    }

    #[test]
    fn a_window_surely_passes_between_the_guest_drop_and_the_kernel_break() {
        let break_time = Duration::from_secs(45);
        let window = Window::of(break_time).expect("a window");
        let sent = std::time::Instant::now();
        let replied = sent + Duration::from_millis(3);

        let passed = window.surely_passed_from(replied);
        // The guest counts the window from the moment it sent the renewal, and
        // drops every page within one period after it ends.
        assert!(passed >= sent + window.length() + window.period());
        // A writer that breaks the lease after the reply waits in the host
        // kernel for the break time.
        assert!(passed < replied + break_time);
    }

    #[test]
    fn a_break_time_of_zero_leaves_no_window() {
        assert_eq!(Window::of(Duration::ZERO), None);
        assert_eq!(Window::of(Duration::from_nanos(3)), None);
    }

    #[test]
    fn only_a_period_shorter_than_its_window_makes_one() {
        let second = Duration::from_secs(1);
        assert_eq!(Window::new(second, Duration::ZERO), None);
        assert_eq!(Window::new(second, second), None);
        assert!(Window::new(second * 2, second).is_some());
    }

    #[test]
    fn a_window_crosses_the_wire_as_two_counts_of_nanoseconds() {
        let window = Window::of(Duration::from_secs(45));
        let (length_ns, period_ns) = Window::to_nanos(window);
        assert_eq!(Window::from_nanos(length_ns, period_ns), window);
        assert_eq!(Window::to_nanos(None), (0, 0));
        assert_eq!(Window::from_nanos(0, 0), None);
    }

    fn window() -> Option<Window> {
        Window::new(Duration::from_secs(10), Duration::from_secs(5))
    }

    fn at(seconds: u64) -> Instant {
        Instant::from_duration(Duration::from_secs(seconds))
    }

    fn by(generation: u64) -> Granted {
        Granted {
            window: window(),
            generation,
        }
    }

    fn granted_at_origin() -> Validity {
        let mut validity = Validity::default();
        validity.granted(by(1), at(0), at(1));
        validity
    }

    #[test]
    fn a_window_delays_no_fill_until_it_ends() {
        let mut validity = granted_at_origin();
        assert_eq!(validity.deadline(), Some(at(10)));
        assert!(!validity.delays_fills(at(9)));
        assert!(validity.delays_fills(at(10)));
        assert!(validity.drop_due(at(10)));
        assert_eq!(validity.deadline(), None);
        assert_eq!(validity.fills_until(), Some(Instant::ORIGIN));
    }

    #[test]
    fn a_lapse_delays_the_fills_until_its_drop_and_a_current_window() {
        let mut validity = granted_at_origin();
        assert!(validity.drop_due(at(10)));
        validity.dropped(at(11));
        assert!(validity.delays_fills(at(11)) && !validity.drop_due(at(11)));
        validity.granted(by(1), at(11), at(12));
        assert!(!validity.delays_fills(at(12)));
        assert_eq!(validity.deadline(), Some(at(21)));
    }

    #[test]
    fn a_grant_waits_for_the_drop_of_the_lapse_before_it() {
        let mut validity = granted_at_origin();
        assert!(validity.drop_due(at(10)));
        validity.granted(by(1), at(11), at(12));
        assert!(validity.drop_due(at(12)));
        validity.dropped(at(13));
        assert!(!validity.delays_fills(at(13)));
    }

    #[test]
    fn a_renewal_replied_to_by_another_session_drops_the_pages_first() {
        let mut validity = granted_at_origin();
        validity.granted(by(2), at(2), at(3));
        assert!(validity.drop_due(at(3)));
        validity.dropped(at(4));
        assert!(!validity.delays_fills(at(4)));
    }

    #[test]
    fn a_window_that_ended_before_its_grant_arrived_lapses_at_once() {
        let mut validity = Validity::default();
        validity.granted(by(1), at(0), at(10));
        assert!(validity.drop_due(at(10)));
    }

    #[test]
    fn a_withdrawn_window_drops_the_pages_once() {
        let mut validity = granted_at_origin();
        let withdrawn = Granted {
            window: None,
            generation: 1,
        };
        validity.granted(withdrawn, at(2), at(3));
        assert!(validity.drop_due(at(3)));
        validity.dropped(at(4));
        assert!(!validity.delays_fills(at(4)) && !validity.drop_due(at(100)));
        assert_eq!(validity.deadline(), None);
    }

    #[test]
    fn a_guest_never_granted_a_window_delays_no_fill() {
        let mut validity = Validity::default();
        assert!(!validity.delays_fills(at(100)) && !validity.drop_due(at(100)));
        assert_eq!(validity.fills_until(), None);
    }

    #[test]
    fn the_end_of_the_granting_session_lapses_its_window_at_once() {
        let mut validity = granted_at_origin();
        validity.session_ended(1);
        assert!(validity.delays_fills(at(2)) && validity.drop_due(at(2)));
        validity.granted(by(1), at(1), at(3));
        validity.dropped(at(3));
        assert!(
            validity.delays_fills(at(3)),
            "neither the window from before the end nor a late one counts"
        );
        validity.granted(by(2), at(3), at(4));
        assert!(!validity.delays_fills(at(4)));
        assert_eq!(validity.deadline(), Some(at(13)));
    }

    #[test]
    fn a_session_that_no_longer_serves_ends_its_grants() {
        let mut validity = granted_at_origin();
        validity.serving(Some(1));
        assert!(!validity.drop_due(at(2)));
        validity.serving(None);
        assert!(validity.drop_due(at(2)));
    }

    #[test]
    fn the_end_of_a_session_leaves_a_withdrawn_window_withdrawn() {
        let mut validity = granted_at_origin();
        let withdrawn = Granted {
            window: None,
            generation: 1,
        };
        validity.granted(withdrawn, at(2), at(3));
        validity.session_ended(1);
        assert!(validity.drop_due(at(3)));
        validity.dropped(at(4));
        assert!(!validity.delays_fills(at(4)) && !validity.drop_due(at(4)));
    }

    #[test]
    fn the_next_renewal_is_one_period_after_the_last() {
        let window = window().expect("a window");
        assert_eq!(window.next_renewal(at(3)), at(8));
    }
}

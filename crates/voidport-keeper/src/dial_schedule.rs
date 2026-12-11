use std::time::Instant;

use rustix::event::Timespec;
use voidport_session::backoff::Pause;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NextDial {
    OnLoss,
    At(Instant),
}

impl NextDial {
    pub(crate) fn after(pause: Pause, now: Instant) -> Self {
        Self::At(now + pause.duration())
    }

    pub(crate) fn timeout(self, now: Instant) -> Option<Timespec> {
        match self {
            Self::At(at) => Timespec::try_from(at.saturating_duration_since(now)).ok(),
            Self::OnLoss => None,
        }
    }

    fn due(self, now: Instant) -> bool {
        matches!(self, Self::At(at) if at <= now)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Dialed {
    Connected,
    Failed,
}

pub(crate) struct DialSchedule<W> {
    next: NextDial,
    appearing: Option<W>,
}

impl<W> DialSchedule<W> {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            next: NextDial::At(now),
            appearing: None,
        }
    }

    pub(crate) fn next_dial(&self) -> NextDial {
        self.next
    }

    pub(crate) fn appearing(&self) -> Option<&W> {
        self.appearing.as_ref()
    }

    pub(crate) fn read_watch<E>(
        &mut self,
        appeared: Result<bool, E>,
        now: Instant,
    ) -> Result<(), E> {
        match appeared {
            Ok(true) => {
                self.next = NextDial::At(now);
                Ok(())
            }
            Ok(false) => Ok(()),
            Err(error) => {
                self.appearing = None;
                Err(error)
            }
        }
    }

    pub(crate) fn dial_after_loss(&mut self, now: Instant) -> bool {
        let waited = matches!(self.next, NextDial::OnLoss);
        if waited {
            self.next = NextDial::At(now);
        }
        waited
    }

    pub(crate) fn dial_if_due(
        &mut self,
        now: Instant,
        watch: impl FnOnce() -> Option<W>,
        dial: impl FnOnce() -> bool,
        pause: impl FnOnce() -> NextDial,
    ) -> Option<Dialed> {
        if !self.next.due(now) {
            return None;
        }
        let watch = watch();
        if dial() {
            self.next = NextDial::OnLoss;
            self.appearing = None;
            Some(Dialed::Connected)
        } else {
            self.next = pause();
            self.appearing = watch;
            Some(Dialed::Failed)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::time::Duration;

    use super::*;

    #[derive(Debug, Eq, PartialEq)]
    struct Watch;

    #[derive(Debug, Eq, PartialEq)]
    enum Step {
        Watch,
        Dial,
    }

    fn paused(now: Instant, until: Instant) -> DialSchedule<Watch> {
        let mut schedule = DialSchedule::new(now);
        let dialed = schedule.dial_if_due(now, || Some(Watch), || false, || NextDial::At(until));
        assert_eq!(dialed, Some(Dialed::Failed));
        schedule
    }

    #[test]
    fn the_watch_of_the_socket_file_is_made_before_the_dial() {
        let now = Instant::now();
        let until = now + Duration::from_secs(1);
        let steps = RefCell::new(Vec::new());
        let mut schedule = DialSchedule::new(now);

        let dialed = schedule.dial_if_due(
            now,
            || {
                steps.borrow_mut().push(Step::Watch);
                Some(Watch)
            },
            || {
                steps.borrow_mut().push(Step::Dial);
                false
            },
            || NextDial::At(until),
        );
        assert_eq!(dialed, Some(Dialed::Failed));
        assert_eq!(steps.into_inner(), [Step::Watch, Step::Dial]);
        assert_eq!(
            schedule.appearing(),
            Some(&Watch),
            "the watch ends the pause"
        );
        assert_eq!(schedule.next_dial(), NextDial::At(until));
    }

    #[test]
    fn a_dial_is_not_made_during_a_pause() {
        let now = Instant::now();
        let mut schedule = paused(now, now + Duration::from_secs(1));
        let dialed = schedule.dial_if_due(
            now,
            || panic!("no watch is made during a pause"),
            || panic!("no dial is made during a pause"),
            || panic!("no pause follows"),
        );
        assert_eq!(dialed, None);
    }

    #[test]
    fn a_socket_file_that_may_have_appeared_ends_the_pause_and_dials_now() {
        let now = Instant::now();
        let mut schedule = paused(now, now + Duration::from_secs(1));

        schedule
            .read_watch(Ok::<bool, ()>(true), now)
            .expect("the watch is read");
        assert_eq!(schedule.next_dial(), NextDial::At(now));
        let dialed = schedule.dial_if_due(now, || None, || true, || panic!("the dial connects"));
        assert_eq!(dialed, Some(Dialed::Connected));
    }

    #[test]
    fn a_socket_file_not_there_yet_keeps_the_pause() {
        let now = Instant::now();
        let until = now + Duration::from_secs(1);
        let mut schedule = paused(now, until);

        schedule
            .read_watch(Ok::<bool, ()>(false), now)
            .expect("the watch is read");
        assert_eq!(schedule.next_dial(), NextDial::At(until));
        assert_eq!(schedule.appearing(), Some(&Watch));
    }

    #[test]
    fn a_watch_that_cannot_be_read_is_dropped_and_the_pause_runs_out() {
        let now = Instant::now();
        let until = now + Duration::from_secs(1);
        let mut schedule = paused(now, until);

        assert_eq!(
            schedule.read_watch(Err("unreadable"), now),
            Err("unreadable")
        );
        assert_eq!(schedule.appearing(), None);
        assert_eq!(schedule.next_dial(), NextDial::At(until));
    }

    #[test]
    fn a_connected_dial_drops_the_watch_and_the_loss_makes_the_next_dial_due() {
        let now = Instant::now();
        let mut schedule = paused(now, now);
        let dialed = schedule.dial_if_due(now, || Some(Watch), || true, || panic!("connected"));
        assert_eq!(dialed, Some(Dialed::Connected));
        assert_eq!(schedule.appearing(), None);
        assert_eq!(schedule.next_dial(), NextDial::OnLoss);
        assert_eq!(
            schedule.next_dial().timeout(now),
            None,
            "the wait is for the loss"
        );

        assert!(
            schedule.dial_after_loss(now),
            "the dial waited for the loss"
        );
        assert_eq!(schedule.next_dial(), NextDial::At(now));
        assert!(!schedule.dial_after_loss(now), "the pauses start over once");
    }
}

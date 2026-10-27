//! Whether a new probe starts its schedule over is set by the adapter before
//! the probe runs.

use core::time::Duration;

use crate::backoff::{Backoff, RECONNECT_ATTEMPT_BOUND};
use crate::handshake::Disposition;
use crate::reconnect::Machine;

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Continue,
    Dialed(Result<(), Disposition>),
    Prepared(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Dial {
        generation: u64,
        bound: Duration,
    },
    /// The server refused the session, and the requests waiting for one get
    /// the refusal.
    Refused,
    Prepare,
    Install,
    Sleep(Duration),
    Stop,
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Attempt,
    Dialing,
    Preparing,
    Install,
    Failed(Disposition),
    Backoff,
    Done,
}

#[derive(Debug)]
pub struct Driver {
    token: u64,
    step: Step,
}

impl Driver {
    #[must_use]
    pub fn new(token: u64) -> Self {
        Self {
            token,
            step: Step::Attempt,
        }
    }

    /// Connection construction can fail after a successful handshake. That is
    /// still an attempt failure and must reach backoff without abandoning the
    /// probe token. Installation itself still requires the current probe token.
    pub fn advance<C>(
        &mut self,
        event: Event,
        machine: &mut Machine<C>,
        backoff: &mut Backoff,
    ) -> Action {
        self.step = match (self.step, event) {
            (Step::Dialing, Event::Dialed(Ok(()))) => Step::Preparing,
            (Step::Dialing, Event::Dialed(Err(disposition))) => Step::Failed(disposition),
            (Step::Preparing, Event::Prepared(true)) => Step::Install,
            (Step::Preparing, Event::Prepared(false)) => Step::Backoff,
            (step, Event::Continue) => step,
            _ => Step::Done,
        };
        loop {
            match self.step {
                Step::Attempt => {
                    if !machine.owns(self.token) {
                        self.step = Step::Done;
                        return Action::Stop;
                    }
                    let generation = machine.take_generation();
                    self.step = Step::Dialing;
                    return Action::Dial {
                        generation,
                        bound: RECONNECT_ATTEMPT_BOUND,
                    };
                }
                Step::Preparing => return Action::Prepare,
                Step::Install => {
                    self.step = Step::Done;
                    return Action::Install;
                }
                Step::Failed(disposition) => {
                    self.step = Step::Backoff;
                    if disposition == Disposition::Refused && machine.refuse(self.token) {
                        return Action::Refused;
                    }
                }
                Step::Backoff => {
                    self.step = Step::Attempt;
                    return Action::Sleep(backoff.next_delay());
                }
                Step::Dialing | Step::Done => return Action::Stop,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconnect::{Lost, Serve, Woke};

    fn setup() -> (Machine<()>, Backoff, Driver) {
        let mut machine = Machine::connected(());
        assert_eq!(machine.lost(1), Lost::Reconnecting);
        let token = machine.start_probe().unwrap();
        (machine, Backoff::seeded(1), Driver::new(token))
    }

    #[test]
    fn an_installed_attempt_ends_the_probe() {
        let (mut machine, mut backoff, mut driver) = setup();
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Dial {
                generation: 2,
                bound: RECONNECT_ATTEMPT_BOUND
            }
        );
        assert_eq!(
            driver.advance(Event::Dialed(Ok(())), &mut machine, &mut backoff),
            Action::Prepare
        );
        assert_eq!(
            driver.advance(Event::Prepared(true), &mut machine, &mut backoff),
            Action::Install
        );
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Stop
        );
    }

    #[test]
    fn a_refusal_reaches_the_waiting_requests_before_the_backoff() {
        let (mut machine, mut backoff, mut driver) = setup();
        let Serve::Wait { since } = machine.serve() else {
            panic!("the mount waits for a session");
        };
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Dial { generation: 2, .. }
        ));
        assert_eq!(
            driver.advance(
                Event::Dialed(Err(Disposition::Refused)),
                &mut machine,
                &mut backoff,
            ),
            Action::Refused
        );
        assert_eq!(machine.woke(since), Woke::Refused);
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Sleep(_)
        ));
        assert!(
            matches!(
                driver.advance(Event::Continue, &mut machine, &mut backoff),
                Action::Dial { generation: 3, .. }
            ),
            "the server may serve the mount again, so the probe goes on"
        );
    }

    #[test]
    fn an_unreachable_server_is_dialed_again_and_answers_nobody() {
        let (mut machine, mut backoff, mut driver) = setup();
        let Serve::Wait { since } = machine.serve() else {
            panic!("the mount waits for a session");
        };
        for generation in 2..6 {
            assert!(matches!(
                driver.advance(Event::Continue, &mut machine, &mut backoff),
                Action::Dial { generation: dialed, .. } if dialed == generation
            ));
            assert!(matches!(
                driver.advance(
                    Event::Dialed(Err(Disposition::Retry)),
                    &mut machine,
                    &mut backoff,
                ),
                Action::Sleep(_)
            ));
        }
        assert_eq!(machine.woke(since), Woke::Retry);
    }

    #[test]
    fn a_failed_preparation_keeps_the_probe_and_dials_again() {
        let (mut machine, mut backoff, mut driver) = setup();
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Dial { generation: 2, .. }
        ));
        assert_eq!(
            driver.advance(Event::Dialed(Ok(())), &mut machine, &mut backoff),
            Action::Prepare
        );
        assert!(matches!(
            driver.advance(Event::Prepared(false), &mut machine, &mut backoff),
            Action::Sleep(_)
        ));
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Dial { generation: 3, .. }
        ));
    }

    #[test]
    fn a_retired_probe_stops_after_its_attempt() {
        let (mut machine, mut backoff, mut driver) = setup();
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Dial { generation: 2, .. }
        ));
        assert_eq!(machine.close(), None);
        assert!(matches!(
            driver.advance(
                Event::Dialed(Err(Disposition::Refused)),
                &mut machine,
                &mut backoff,
            ),
            Action::Sleep(_)
        ));
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Stop
        );
    }
}

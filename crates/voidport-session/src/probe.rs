use core::time::Duration;

use crate::backoff::{DrawnPause, Pause, Pauses, RECONNECT_ATTEMPT_BOUND};
use crate::handshake::{Disposition, Failure};
use crate::reconnect::Machine;

#[derive(Clone, Copy, Debug)]
pub enum Event {
    Continue,
    Dialed(Result<(), Failure>),
    Prepared(bool),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Dial {
        generation: u64,
        bound: Duration,
    },
    /// The server refused the session, and the requests that wait for one
    /// fail. `repeated` when the attempt before was refused as well.
    Refused {
        repeated: bool,
    },
    Prepare,
    Install,
    /// After `attempt` failed attempts of this probe.
    Pause {
        pause: Pause,
        attempt: u32,
        report: Report,
    },
    /// The session installed last ended before it replied to a request, so
    /// the probe waits the next pause of the outage before its first dial.
    RepliedToNothing {
        pause: Pause,
    },
    Stop,
}

/// What the adapter reports of a failed attempt before its pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Report {
    /// Nothing listens at the endpoint, and the pause grew.
    NothingListens,
    /// Nothing listens at the endpoint, and the pause is at its widest.
    StillNothingListens,
    Failed,
}

impl Report {
    fn of(failure: Failure, grew: bool) -> Self {
        match failure {
            Failure::NothingListens if grew => Self::NothingListens,
            Failure::NothingListens => Self::StillNothingListens,
            Failure::Transport
            | Failure::Local
            | Failure::InvalidHandshake
            | Failure::Refused(_) => Self::Failed,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Start,
    Attempt,
    Dialing,
    Preparing,
    Install,
    Failed(Failure),
    Pause(Failure),
    Done,
}

#[derive(Debug)]
pub struct Driver {
    token: u64,
    step: Step,
    failed: u32,
    refused: bool,
}

impl Driver {
    #[must_use]
    pub fn new(token: u64) -> Self {
        Self {
            token,
            step: Step::Start,
            failed: 0,
            refused: false,
        }
    }

    /// Connection construction can fail after a successful handshake. That is
    /// still an attempt failure and must reach its pause without abandoning the
    /// probe token. Installation itself still requires the current probe token.
    pub fn advance<C>(
        &mut self,
        event: Event,
        machine: &mut Machine<C>,
        pauses: &mut Pauses,
    ) -> Action {
        self.step = match (self.step, event) {
            (Step::Dialing, Event::Dialed(Ok(()))) => Step::Preparing,
            (Step::Dialing, Event::Dialed(Err(failure))) => Step::Failed(failure),
            (Step::Preparing, Event::Prepared(true)) => Step::Install,
            (Step::Preparing, Event::Prepared(false)) => Step::Failed(Failure::Local),
            (step, Event::Continue) => step,
            _ => Step::Done,
        };
        loop {
            match self.step {
                // A session that served the mount ended the outage before it. One
                // that replied to nothing did not, and a request that ends the
                // server each time is then sent at most once per growing pause.
                Step::Start => {
                    self.step = Step::Attempt;
                    if !machine.last_session_replied() {
                        return Action::RepliedToNothing {
                            pause: pauses.draw().pause,
                        };
                    }
                    pauses.restart();
                }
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
                Step::Failed(failure) => {
                    self.step = Step::Pause(failure);
                    self.failed = self.failed.saturating_add(1);
                    let refused = failure.disposition() == Disposition::Unservable
                        && machine.refuse(self.token);
                    let repeated = core::mem::replace(&mut self.refused, refused);
                    if refused {
                        return Action::Refused { repeated };
                    }
                }
                Step::Pause(failure) => {
                    self.step = Step::Attempt;
                    let DrawnPause { pause, grew } = pauses.draw();
                    return Action::Pause {
                        pause,
                        attempt: self.failed,
                        report: Report::of(failure, grew),
                    };
                }
                Step::Dialing | Step::Done => return Action::Stop,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::Refusal;
    use crate::reconnect::{Cause, FIRST_GENERATION, Lost, Serve};

    const UNSERVABLE: Failure = Failure::Refused(Refusal::Other);

    /// A probe after the loss of a session that replied.
    fn setup() -> (Machine<()>, Pauses, Driver) {
        let mut machine = Machine::connected(());
        machine.record_reply(FIRST_GENERATION);
        assert_eq!(machine.lost(1, Cause::Connection), Lost::Reconnecting);
        let token = machine.start_probe().unwrap();
        (machine, Pauses::seeded(1), Driver::new(token))
    }

    fn dial(driver: &mut Driver, machine: &mut Machine<()>, pauses: &mut Pauses) -> u64 {
        let Action::Dial { generation, .. } = driver.advance(Event::Continue, machine, pauses)
        else {
            panic!("the probe dials");
        };
        generation
    }

    fn fail(
        driver: &mut Driver,
        machine: &mut Machine<()>,
        pauses: &mut Pauses,
        failure: Failure,
    ) -> Action {
        driver.advance(Event::Dialed(Err(failure)), machine, pauses)
    }

    #[test]
    fn an_installed_attempt_ends_the_probe() {
        let (mut machine, mut pauses, mut driver) = setup();
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut pauses),
            Action::Dial {
                generation: 2,
                bound: RECONNECT_ATTEMPT_BOUND
            }
        );
        assert_eq!(
            driver.advance(Event::Dialed(Ok(())), &mut machine, &mut pauses),
            Action::Prepare
        );
        assert_eq!(
            driver.advance(Event::Prepared(true), &mut machine, &mut pauses),
            Action::Install
        );
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut pauses),
            Action::Stop
        );
    }

    #[test]
    fn a_refusal_reaches_the_waiting_requests_before_the_pause() {
        let (mut machine, mut pauses, mut driver) = setup();
        let since = machine.refusals();
        assert_eq!(dial(&mut driver, &mut machine, &mut pauses), 2);
        assert_eq!(
            fail(&mut driver, &mut machine, &mut pauses, UNSERVABLE),
            Action::Refused { repeated: false }
        );
        assert_eq!(machine.serve(since), Serve::Fail);
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut pauses),
            Action::Pause {
                attempt: 1,
                report: Report::Failed,
                ..
            }
        ));
        assert_eq!(
            dial(&mut driver, &mut machine, &mut pauses),
            3,
            "the server may serve the mount again, so the probe goes on"
        );
    }

    #[test]
    fn a_refusal_after_a_refusal_is_repeated_and_one_after_another_failure_is_not() {
        let (mut machine, mut pauses, mut driver) = setup();
        let mut attempt = |failure| {
            let _generation = dial(&mut driver, &mut machine, &mut pauses);
            let action = fail(&mut driver, &mut machine, &mut pauses, failure);
            if let Action::Refused { .. } = action {
                assert!(matches!(
                    driver.advance(Event::Continue, &mut machine, &mut pauses),
                    Action::Pause { .. }
                ));
            }
            action
        };
        assert_eq!(attempt(UNSERVABLE), Action::Refused { repeated: false });
        assert_eq!(attempt(UNSERVABLE), Action::Refused { repeated: true });
        assert!(matches!(
            attempt(Failure::Transport),
            Action::Pause { attempt: 3, .. }
        ));
        assert_eq!(attempt(UNSERVABLE), Action::Refused { repeated: false });
    }

    #[test]
    fn an_unreachable_server_is_dialed_again_and_fails_nobody() {
        let (mut machine, mut pauses, mut driver) = setup();
        let since = machine.refusals();
        for (failed, generation) in (2..6).enumerate() {
            assert_eq!(dial(&mut driver, &mut machine, &mut pauses), generation);
            assert!(matches!(
                fail(&mut driver, &mut machine, &mut pauses, Failure::Transport),
                Action::Pause { attempt, .. } if attempt as usize == failed + 1
            ));
        }
        assert_eq!(machine.serve(since), Serve::Wait);
    }

    #[test]
    fn nothing_listening_is_reported_while_the_pause_grows_and_again_at_its_widest() {
        let (mut machine, mut pauses, mut driver) = setup();
        for failed in 1..=u16::BITS + 2 {
            let _generation = dial(&mut driver, &mut machine, &mut pauses);
            let Action::Pause {
                attempt, report, ..
            } = fail(
                &mut driver,
                &mut machine,
                &mut pauses,
                Failure::NothingListens,
            )
            else {
                panic!("the failed attempt pauses");
            };
            assert_eq!(attempt, failed);
            let expected = if failed <= u16::BITS {
                Report::NothingListens
            } else {
                Report::StillNothingListens
            };
            assert_eq!(report, expected, "attempt {failed}");
        }
        let _generation = dial(&mut driver, &mut machine, &mut pauses);
        assert!(matches!(
            fail(&mut driver, &mut machine, &mut pauses, Failure::Transport),
            Action::Pause {
                report: Report::Failed,
                ..
            }
        ));
    }

    #[test]
    fn a_new_probe_starts_the_pauses_over() {
        let (mut machine, mut pauses, mut driver) = setup();
        for _ in 0..6 {
            let _generation = dial(&mut driver, &mut machine, &mut pauses);
            let _pause = fail(&mut driver, &mut machine, &mut pauses, Failure::Transport);
        }
        let probe = machine.start_probe();
        assert_eq!(probe, None, "one probe at a time");
        machine.pause_recovery();
        let mut next = Driver::new(machine.resume_recovery().expect("the next probe"));
        let _generation = dial(&mut next, &mut machine, &mut pauses);
        let Action::Pause { pause, attempt, .. } =
            fail(&mut next, &mut machine, &mut pauses, Failure::Transport)
        else {
            panic!("the failed attempt pauses");
        };
        assert_eq!(attempt, 1);
        assert_eq!(pause.duration(), Duration::from_millis(1));
    }

    /// Fails `failed` attempts, installs the session of the next one and
    /// returns its generation.
    fn install_after(
        failed: u32,
        driver: &mut Driver,
        machine: &mut Machine<()>,
        pauses: &mut Pauses,
    ) -> u64 {
        for _ in 0..failed {
            let _generation = dial(driver, machine, pauses);
            let _pause = fail(driver, machine, pauses, Failure::NothingListens);
        }
        let generation = dial(driver, machine, pauses);
        assert_eq!(
            driver.advance(Event::Dialed(Ok(())), machine, pauses),
            Action::Prepare
        );
        assert_eq!(
            driver.advance(Event::Prepared(true), machine, pauses),
            Action::Install
        );
        assert_eq!(machine.install(driver.token, generation, ()), Ok(()));
        generation
    }

    #[test]
    fn a_session_that_replied_to_nothing_widens_the_pause_before_the_next_dial() {
        let (mut machine, mut pauses, mut driver) = setup();
        let installed = install_after(3, &mut driver, &mut machine, &mut pauses);
        assert_eq!(
            machine.lost(installed, Cause::Connection),
            Lost::Reconnecting
        );
        let mut next = Driver::new(machine.start_probe().expect("the next probe"));
        let Action::RepliedToNothing { pause } =
            next.advance(Event::Continue, &mut machine, &mut pauses)
        else {
            panic!("the probe pauses before it dials");
        };
        assert!(
            (8..=15).contains(&pause.duration().as_millis()),
            "one bit wider than the third pause: {pause:?}"
        );
        assert!(matches!(
            next.advance(Event::Continue, &mut machine, &mut pauses),
            Action::Dial { .. }
        ));
    }

    #[test]
    fn a_session_that_replied_lets_the_next_probe_dial_at_once_and_pause_from_the_start() {
        let (mut machine, mut pauses, mut driver) = setup();
        let installed = install_after(3, &mut driver, &mut machine, &mut pauses);
        machine.record_reply(installed);
        assert_eq!(
            machine.lost(installed, Cause::Connection),
            Lost::Reconnecting
        );
        let mut next = Driver::new(machine.start_probe().expect("the next probe"));
        let _generation = dial(&mut next, &mut machine, &mut pauses);
        let Action::Pause { pause, .. } = fail(
            &mut next,
            &mut machine,
            &mut pauses,
            Failure::NothingListens,
        ) else {
            panic!("the failed attempt pauses");
        };
        assert_eq!(pause.duration(), Duration::from_millis(1));
    }

    #[test]
    fn a_failed_preparation_keeps_the_probe_and_dials_again() {
        let (mut machine, mut pauses, mut driver) = setup();
        assert_eq!(dial(&mut driver, &mut machine, &mut pauses), 2);
        assert_eq!(
            driver.advance(Event::Dialed(Ok(())), &mut machine, &mut pauses),
            Action::Prepare
        );
        assert!(matches!(
            driver.advance(Event::Prepared(false), &mut machine, &mut pauses),
            Action::Pause { attempt: 1, .. }
        ));
        assert_eq!(dial(&mut driver, &mut machine, &mut pauses), 3);
    }

    #[test]
    fn a_retired_probe_stops_after_its_attempt() {
        let (mut machine, mut pauses, mut driver) = setup();
        assert_eq!(dial(&mut driver, &mut machine, &mut pauses), 2);
        assert_eq!(machine.close(), None);
        assert!(matches!(
            fail(&mut driver, &mut machine, &mut pauses, UNSERVABLE),
            Action::Pause { .. }
        ));
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut pauses),
            Action::Stop
        );
    }
}

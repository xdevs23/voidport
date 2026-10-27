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
    /// The server refused the session, and the requests that wait for one
    /// fail. `repeated` when the attempt before was refused as well.
    Refused {
        repeated: bool,
    },
    Prepare,
    Install,
    /// After the attempt that made it `failed` failed attempts of this probe.
    Sleep {
        delay: Duration,
        failed: u32,
    },
    Stop,
}

#[derive(Clone, Copy, Debug)]
enum Step {
    Start,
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
            (Step::Preparing, Event::Prepared(false)) => Step::Failed(Disposition::Retry),
            (step, Event::Continue) => step,
            _ => Step::Done,
        };
        loop {
            match self.step {
                // Each probe is an outage of its own, and the delay a past one
                // reached is no guide to it.
                Step::Start => {
                    backoff.restart();
                    self.step = Step::Attempt;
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
                Step::Failed(disposition) => {
                    self.step = Step::Backoff;
                    self.failed = self.failed.saturating_add(1);
                    let refused =
                        disposition == Disposition::Unservable && machine.refuse(self.token);
                    let repeated = core::mem::replace(&mut self.refused, refused);
                    if refused {
                        return Action::Refused { repeated };
                    }
                }
                Step::Backoff => {
                    self.step = Step::Attempt;
                    return Action::Sleep {
                        delay: backoff.next_delay(),
                        failed: self.failed,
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
    use crate::backoff::INITIAL_DELAY;
    use crate::reconnect::{Cause, Lost, Serve};

    fn setup() -> (Machine<()>, Backoff, Driver) {
        let mut machine = Machine::connected(());
        assert_eq!(machine.lost(1, Cause::Connection), Lost::Reconnecting);
        let token = machine.start_probe().unwrap();
        (machine, Backoff::seeded(1), Driver::new(token))
    }

    fn dial(driver: &mut Driver, machine: &mut Machine<()>, backoff: &mut Backoff) -> u64 {
        let Action::Dial { generation, .. } = driver.advance(Event::Continue, machine, backoff)
        else {
            panic!("the probe dials");
        };
        generation
    }

    fn fail(
        driver: &mut Driver,
        machine: &mut Machine<()>,
        backoff: &mut Backoff,
        disposition: Disposition,
    ) -> Action {
        driver.advance(Event::Dialed(Err(disposition)), machine, backoff)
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
        let since = machine.refusals();
        assert_eq!(dial(&mut driver, &mut machine, &mut backoff), 2);
        assert_eq!(
            fail(
                &mut driver,
                &mut machine,
                &mut backoff,
                Disposition::Unservable
            ),
            Action::Refused { repeated: false }
        );
        assert_eq!(machine.serve(since), Serve::Fail);
        assert!(matches!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Sleep { failed: 1, .. }
        ));
        assert_eq!(
            dial(&mut driver, &mut machine, &mut backoff),
            3,
            "the server may serve the mount again, so the probe goes on"
        );
    }

    #[test]
    fn a_refusal_after_a_refusal_is_repeated_and_one_after_another_failure_is_not() {
        let (mut machine, mut backoff, mut driver) = setup();
        let mut attempt = |disposition| {
            let _generation = dial(&mut driver, &mut machine, &mut backoff);
            let action = fail(&mut driver, &mut machine, &mut backoff, disposition);
            if let Action::Refused { .. } = action {
                assert!(matches!(
                    driver.advance(Event::Continue, &mut machine, &mut backoff),
                    Action::Sleep { .. }
                ));
            }
            action
        };
        assert_eq!(
            attempt(Disposition::Unservable),
            Action::Refused { repeated: false }
        );
        assert_eq!(
            attempt(Disposition::Unservable),
            Action::Refused { repeated: true }
        );
        assert!(matches!(
            attempt(Disposition::Retry),
            Action::Sleep { failed: 3, .. }
        ));
        assert_eq!(
            attempt(Disposition::Unservable),
            Action::Refused { repeated: false }
        );
    }

    #[test]
    fn an_unreachable_server_is_dialed_again_and_fails_nobody() {
        let (mut machine, mut backoff, mut driver) = setup();
        let since = machine.refusals();
        for (failed, generation) in (2..6).enumerate() {
            assert_eq!(dial(&mut driver, &mut machine, &mut backoff), generation);
            assert!(matches!(
                fail(&mut driver, &mut machine, &mut backoff, Disposition::Retry),
                Action::Sleep { failed: counted, .. } if counted as usize == failed + 1
            ));
        }
        assert_eq!(machine.serve(since), Serve::Wait);
    }

    #[test]
    fn a_new_probe_starts_the_schedule_over() {
        let (mut machine, mut backoff, mut driver) = setup();
        for _ in 0..6 {
            let _generation = dial(&mut driver, &mut machine, &mut backoff);
            let _sleep = fail(&mut driver, &mut machine, &mut backoff, Disposition::Retry);
        }
        let probe = machine.start_probe();
        assert_eq!(probe, None, "one probe at a time");
        machine.pause_recovery();
        let mut next = Driver::new(machine.resume_recovery().expect("the next probe"));
        let _generation = dial(&mut next, &mut machine, &mut backoff);
        let Action::Sleep { delay, failed } =
            fail(&mut next, &mut machine, &mut backoff, Disposition::Retry)
        else {
            panic!("the failed attempt sleeps");
        };
        assert_eq!(failed, 1);
        assert!(delay <= INITIAL_DELAY, "{delay:?}");
    }

    #[test]
    fn a_failed_preparation_keeps_the_probe_and_dials_again() {
        let (mut machine, mut backoff, mut driver) = setup();
        assert_eq!(dial(&mut driver, &mut machine, &mut backoff), 2);
        assert_eq!(
            driver.advance(Event::Dialed(Ok(())), &mut machine, &mut backoff),
            Action::Prepare
        );
        assert!(matches!(
            driver.advance(Event::Prepared(false), &mut machine, &mut backoff),
            Action::Sleep { failed: 1, .. }
        ));
        assert_eq!(dial(&mut driver, &mut machine, &mut backoff), 3);
    }

    #[test]
    fn a_retired_probe_stops_after_its_attempt() {
        let (mut machine, mut backoff, mut driver) = setup();
        assert_eq!(dial(&mut driver, &mut machine, &mut backoff), 2);
        assert_eq!(machine.close(), None);
        assert!(matches!(
            fail(
                &mut driver,
                &mut machine,
                &mut backoff,
                Disposition::Unservable
            ),
            Action::Sleep { .. }
        ));
        assert_eq!(
            driver.advance(Event::Continue, &mut machine, &mut backoff),
            Action::Stop
        );
    }
}

use crate::time::Instant;

pub const FIRST_GENERATION: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Connected,
    Reconnecting,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recovery {
    Running,
    Paused,
    Ended,
}

#[derive(Debug)]
enum State<C> {
    Connected { generation: u64, connection: C },
    Reconnecting,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Serve<'a, C> {
    Now { connection: &'a C },
    Wait,
    Fail,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusals(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    Now,
    At(Instant),
    OnceServed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    Protocol,
    Connection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    Ignored,
    Reconnecting,
    Closed,
}

#[derive(Debug)]
pub struct Machine<C> {
    state: State<C>,
    recovery: Recovery,
    next_generation: u64,
    next_probe: u64,
    probe: Option<u64>,
    refusals: u64,
    replied: bool,
}

impl<C> Machine<C> {
    #[must_use]
    pub fn connected(connection: C) -> Self {
        Self {
            state: State::Connected {
                generation: FIRST_GENERATION,
                connection,
            },
            recovery: Recovery::Running,
            next_generation: FIRST_GENERATION + 1,
            next_probe: 1,
            probe: None,
            refusals: 0,
            replied: false,
        }
    }

    #[must_use]
    pub fn phase(&self) -> Phase {
        match &self.state {
            State::Connected { .. } => Phase::Connected,
            State::Reconnecting => Phase::Reconnecting,
            State::Closed => Phase::Closed,
        }
    }

    #[must_use]
    pub fn connected_generation(&self) -> Option<u64> {
        match self.state {
            State::Connected { generation, .. } => Some(generation),
            _ => None,
        }
    }

    #[must_use]
    pub fn serving(&self, generation: u64) -> Option<&C> {
        match &self.state {
            State::Connected {
                generation: installed,
                connection,
            } if *installed == generation => Some(connection),
            _ => None,
        }
    }

    #[must_use]
    pub fn installed(&self) -> Option<&C> {
        match &self.state {
            State::Connected { connection, .. } => Some(connection),
            State::Reconnecting | State::Closed => None,
        }
    }

    #[must_use]
    pub fn refusals(&self) -> Refusals {
        Refusals(self.refusals)
    }

    #[must_use]
    pub fn serve(&self, since: Refusals) -> Serve<'_, C> {
        if since.0 != self.refusals {
            return Serve::Fail;
        }
        match &self.state {
            State::Connected { connection, .. } => Serve::Now { connection },
            State::Reconnecting => Serve::Wait,
            State::Closed => Serve::Fail,
        }
    }

    #[must_use]
    pub fn due(&self, sent_in: Option<u64>, at: Instant) -> Due {
        match self.connected_generation() {
            None => Due::OnceServed,
            Some(serving) if Some(serving) != sent_in => Due::Now,
            Some(_) => Due::At(at),
        }
    }

    pub fn lost(&mut self, generation: u64, cause: Cause) -> Lost {
        if self.connected_generation() != Some(generation) {
            return Lost::Ignored;
        }
        if cause == Cause::Protocol {
            self.refusals += 1;
        }
        if self.recovery == Recovery::Ended {
            self.state = State::Closed;
            return Lost::Closed;
        }
        self.state = State::Reconnecting;
        Lost::Reconnecting
    }

    pub(crate) fn refuse(&mut self, probe: u64) -> bool {
        if !self.owns(probe) {
            return false;
        }
        self.refusals += 1;
        true
    }

    pub fn install(&mut self, probe: u64, generation: u64, connection: C) -> Result<(), C> {
        if self.recovery != Recovery::Running || !self.waits_for_connection() || !self.owns(probe) {
            return Err(connection);
        }
        self.state = State::Connected {
            generation,
            connection,
        };
        self.probe = None;
        self.replied = false;
        Ok(())
    }

    pub fn record_reply(&mut self, generation: u64) {
        if self.connected_generation() == Some(generation) {
            self.replied = true;
        }
    }

    #[must_use]
    pub(crate) fn last_session_replied(&self) -> bool {
        self.replied
    }

    pub(crate) fn take_generation(&mut self) -> u64 {
        let generation = self.next_generation;
        self.next_generation += 1;
        generation
    }

    pub fn start_probe(&mut self) -> Option<u64> {
        if self.recovery != Recovery::Running
            || self.probe.is_some()
            || !self.waits_for_connection()
        {
            return None;
        }
        let token = self.next_probe;
        self.next_probe += 1;
        self.probe = Some(token);
        Some(token)
    }

    #[must_use]
    pub fn owns(&self, probe: u64) -> bool {
        self.probe == Some(probe)
    }

    pub fn close(&mut self) -> Option<C> {
        self.recovery = Recovery::Ended;
        self.probe = None;
        match core::mem::replace(&mut self.state, State::Closed) {
            State::Connected { connection, .. } => Some(connection),
            State::Reconnecting | State::Closed => None,
        }
    }

    pub fn stop_reconnecting(&mut self) -> bool {
        self.recovery = Recovery::Ended;
        self.probe = None;
        let closed = self.waits_for_connection();
        if closed {
            self.state = State::Closed;
        }
        closed
    }

    pub fn pause_recovery(&mut self) {
        if self.recovery == Recovery::Running {
            self.recovery = Recovery::Paused;
        }
        self.probe = None;
    }

    pub fn resume_recovery(&mut self) -> Option<u64> {
        if self.recovery != Recovery::Paused {
            return None;
        }
        self.recovery = Recovery::Running;
        self.start_probe()
    }

    fn waits_for_connection(&self) -> bool {
        matches!(self.state, State::Reconnecting)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl<C> Machine<C> {
        fn recovery(&self) -> Recovery {
            self.recovery
        }
    }

    const FIRST: &str = "the first connection";
    const NEXT: &str = "the replacement connection";

    fn at(secs: u64) -> Instant {
        Instant::from_nanos(secs * 1_000_000_000)
    }

    fn machine() -> Machine<&'static str> {
        Machine::connected(FIRST)
    }

    fn lose(machine: &mut Machine<&'static str>, generation: u64) -> Lost {
        machine.lost(generation, Cause::Connection)
    }

    #[test]
    fn a_mount_starts_connected_over_the_first_generation() {
        let machine = machine();
        assert_eq!(machine.phase(), Phase::Connected);
        assert_eq!(machine.connected_generation(), Some(FIRST_GENERATION));
        assert_eq!(
            machine.serve(machine.refusals()),
            Serve::Now { connection: &FIRST },
            "and the request it serves goes over the connection it was given"
        );
    }

    #[test]
    fn cleanup_for_a_reference_goes_out_only_within_its_session() {
        let mut machine = machine();
        assert_eq!(machine.serving(FIRST_GENERATION), Some(&FIRST));
        assert_eq!(machine.serving(2), None, "a session the mount never had");

        assert_eq!(lose(&mut machine, FIRST_GENERATION), Lost::Reconnecting);
        assert_eq!(machine.serving(FIRST_GENERATION), None);
        let probe = machine.start_probe().expect("a probe");
        let next = machine.take_generation();
        assert!(machine.install(probe, next, NEXT).is_ok());
        assert_eq!(machine.serving(next), Some(&NEXT));
        assert_eq!(
            machine.serving(FIRST_GENERATION),
            None,
            "the next session never counted a reference of the first"
        );

        assert_eq!(machine.close(), Some(NEXT));
        assert_eq!(machine.serving(next), None);
    }

    #[test]
    fn only_the_generation_the_mount_holds_can_lose_it() {
        let mut machine = machine();
        assert_eq!(lose(&mut machine, 7), Lost::Ignored);
        assert_eq!(machine.phase(), Phase::Connected);
        assert_eq!(lose(&mut machine, 1), Lost::Reconnecting);
        assert_eq!(lose(&mut machine, 1), Lost::Ignored);
    }

    #[test]
    fn a_request_of_a_session_waits_for_a_session_to_serve_the_mount() {
        let mut machine = machine();
        assert_eq!(machine.due(Some(FIRST_GENERATION), at(3)), Due::At(at(3)));
        assert_eq!(machine.due(None, at(3)), Due::Now, "it never went out");
        assert_eq!(lose(&mut machine, FIRST_GENERATION), Lost::Reconnecting);
        assert_eq!(machine.due(Some(FIRST_GENERATION), at(3)), Due::OnceServed);
        let probe = machine.start_probe().expect("a probe");
        let next = machine.take_generation();
        assert!(machine.install(probe, next, NEXT).is_ok());
        assert_eq!(
            machine.due(Some(FIRST_GENERATION), at(3)),
            Due::Now,
            "the next session never had it"
        );
    }

    #[test]
    fn a_request_waits_until_a_session_serves_the_mount_again() {
        let mut machine = machine();
        let since = machine.refusals();
        assert_eq!(lose(&mut machine, FIRST_GENERATION), Lost::Reconnecting);
        let probe = machine.start_probe().expect("a probe");
        assert_eq!(machine.serve(since), Serve::Wait);
        let next = machine.take_generation();
        assert!(machine.install(probe, next, NEXT).is_ok());
        assert_eq!(machine.serve(since), Serve::Now { connection: &NEXT });
    }

    #[test]
    fn a_connected_mount_starts_no_probe_so_a_later_loss_still_gets_one() {
        let mut machine = machine();
        assert_eq!(
            machine.start_probe(),
            None,
            "the end of a connection while the session goes on does not start a probe"
        );
        assert_eq!(lose(&mut machine, FIRST_GENERATION), Lost::Reconnecting);
        let probe = machine
            .start_probe()
            .expect("the loss of the session starts one");
        let next = machine.take_generation();
        assert!(machine.install(probe, next, NEXT).is_ok());
        assert_eq!(
            machine.start_probe(),
            None,
            "nor does it in the next session"
        );
        assert_eq!(lose(&mut machine, next), Lost::Reconnecting);
        assert!(
            machine.start_probe().is_some(),
            "and the loss of the next session starts one again"
        );
    }

    #[test]
    fn resume_recovery_of_a_connected_mount_starts_no_probe() {
        let mut machine = machine();
        machine.pause_recovery();
        assert_eq!(
            machine.resume_recovery(),
            None,
            "a refused unmount of a connected mount has nothing to recover"
        );
        assert_eq!(lose(&mut machine, FIRST_GENERATION), Lost::Reconnecting);
        assert!(
            machine.start_probe().is_some(),
            "so the loss that follows starts one"
        );
    }

    #[test]
    fn only_the_current_probe_owns_the_recovery() {
        let mut machine = machine();
        assert!(!machine.owns(1), "a mount with no probe running owns none");
        assert_eq!(lose(&mut machine, 1), Lost::Reconnecting);
        let first = machine.start_probe().expect("a probe");
        assert!(machine.owns(first));
        assert_eq!(machine.start_probe(), None, "one attempt at a time");

        machine.pause_recovery();
        assert!(!machine.owns(first), "the cancelled attempt is retired");
        assert_eq!(machine.recovery(), Recovery::Paused);
        assert_eq!(
            machine.install(first, 2, NEXT),
            Err(NEXT),
            "a paused mount installs nothing, and hands the connection back"
        );
        let second = machine.resume_recovery().expect("the replacement attempt");
        assert_ne!(second, first);
        assert!(!machine.owns(first));
        assert!(!machine.refuse(first));
        assert_eq!(machine.install(first, 2, NEXT), Err(NEXT));
        assert!(machine.install(second, 2, NEXT).is_ok());
        assert_eq!(machine.connected_generation(), Some(2));
        assert_eq!(
            machine.serve(machine.refusals()),
            Serve::Now { connection: &NEXT }
        );
    }

    #[test]
    fn a_refusal_fails_the_requests_pending_then_and_the_probe_continues() {
        let mut machine = machine();
        let before = machine.refusals();
        assert_eq!(lose(&mut machine, 1), Lost::Reconnecting);
        let probe = machine.start_probe().expect("a probe");
        assert!(machine.refuse(probe));
        assert_eq!(machine.serve(before), Serve::Fail);
        assert_eq!(machine.phase(), Phase::Reconnecting);

        let after = machine.refusals();
        assert_eq!(
            machine.serve(after),
            Serve::Wait,
            "a request made after the refusal waits for the next answer"
        );
        assert!(machine.refuse(probe), "and the next refusal fails it");
        assert_eq!(machine.serve(after), Serve::Fail);
        assert!(
            machine.install(probe, 2, NEXT).is_ok(),
            "the configuration may come back, so the probe continues"
        );
        assert_eq!(
            machine.serve(after),
            Serve::Fail,
            "a request pending at a refusal fails though a session serves the mount now"
        );
        assert_eq!(
            machine.serve(machine.refusals()),
            Serve::Now { connection: &NEXT }
        );
    }

    #[test]
    fn a_session_that_breaks_the_protocol_fails_the_requests_pending_then() {
        let mut machine = machine();
        let pending = machine.refusals();
        assert_eq!(
            machine.lost(FIRST_GENERATION, Cause::Protocol),
            Lost::Reconnecting
        );
        assert_eq!(machine.serve(pending), Serve::Fail);
        assert_eq!(
            machine.serve(machine.refusals()),
            Serve::Wait,
            "a later request waits for the next session"
        );
        assert!(
            machine.start_probe().is_some(),
            "the server may serve the mount again, so a probe starts"
        );
    }

    #[test]
    fn a_teardown_that_never_comes_back_stops_everything() {
        let mut machine = machine();
        assert_eq!(lose(&mut machine, 1), Lost::Reconnecting);
        let probe = machine.start_probe().expect("a probe");
        assert!(
            machine.stop_reconnecting(),
            "the mount closed here and its phase change is owed an announcement"
        );
        assert!(!machine.owns(probe), "the attempt in flight is retired");
        assert_eq!(machine.phase(), Phase::Closed);
        assert_eq!(machine.recovery(), Recovery::Ended);
        assert_eq!(machine.start_probe(), None);
        assert_eq!(
            machine.resume_recovery(),
            None,
            "an ended recovery is final"
        );
        assert_eq!(machine.serve(machine.refusals()), Serve::Fail);
    }

    #[test]
    fn a_death_behind_a_teardown_ends_the_mount_instead_of_waiting() {
        let mut machine = machine();
        assert!(
            !machine.stop_reconnecting(),
            "a connected mount unmounts the ordinary way"
        );
        assert_eq!(machine.phase(), Phase::Connected);
        assert_eq!(
            machine.serve(machine.refusals()),
            Serve::Now { connection: &FIRST },
            "and it serves over the connection it has"
        );
        assert_eq!(lose(&mut machine, 1), Lost::Closed);
        assert_eq!(machine.phase(), Phase::Closed);
    }

    #[test]
    fn closing_retires_the_probe_and_nothing_reconnects() {
        let mut machine = machine();
        assert_eq!(lose(&mut machine, 1), Lost::Reconnecting);
        let probe = machine.start_probe().expect("a probe");
        assert_eq!(
            machine.close(),
            None,
            "a mount that lost its connection has none to bury"
        );
        assert!(!machine.owns(probe), "the attempt in flight is retired");
        assert_eq!(machine.phase(), Phase::Closed);
        assert_eq!(machine.install(probe, 2, NEXT), Err(NEXT));
        assert_eq!(machine.close(), None);
    }

    #[test]
    fn closing_a_connected_mount_hands_its_connection_back_to_be_buried() {
        let mut machine = machine();
        assert_eq!(machine.close(), Some(FIRST));
        assert_eq!(machine.phase(), Phase::Closed);
        assert_eq!(
            machine.close(),
            None,
            "a connection is handed back once, and only to whoever closed the mount"
        );
        assert_eq!(machine.serve(machine.refusals()), Serve::Fail);
    }

    #[test]
    fn a_reply_counts_for_the_installed_session_until_the_next_is_installed() {
        let mut machine = machine();
        assert!(!machine.last_session_replied());
        machine.record_reply(FIRST_GENERATION);
        assert!(machine.last_session_replied());
        assert_eq!(lose(&mut machine, FIRST_GENERATION), Lost::Reconnecting);
        assert!(
            machine.last_session_replied(),
            "the loss keeps what the session did for the next probe"
        );
        let probe = machine.start_probe().expect("a probe");
        let next = machine.take_generation();
        assert!(machine.install(probe, next, NEXT).is_ok());
        assert!(!machine.last_session_replied(), "the next session has not");
        machine.record_reply(FIRST_GENERATION);
        assert!(
            !machine.last_session_replied(),
            "a late report of the ended session counts for nothing"
        );
        machine.record_reply(next);
        assert!(machine.last_session_replied());
    }

    #[test]
    fn generations_are_monotonic_across_every_attempt() {
        let mut machine = machine();
        assert_eq!(machine.take_generation(), 2);
        assert_eq!(machine.take_generation(), 3);
        assert_eq!(machine.take_generation(), 4);
    }
}

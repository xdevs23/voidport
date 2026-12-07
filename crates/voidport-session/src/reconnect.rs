//! The adapter has the sockets and tasks, and the decisions about them are
//! made here, never by an adapter. The connection is the opaque value `C` of
//! the adapter, so whether a connection is installed and which one it is are
//! one fact under one lock.

use crate::time::Instant;

pub const FIRST_GENERATION: u64 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Connected,
    Reconnecting,
    Closed,
}

/// The barrier of a teardown: aborting a task is not synchronous, and a
/// connection dying during a teardown would otherwise start a fresh one behind
/// it. Anything but [`Recovery::Running`] means nothing dials and nothing is
/// installed, whatever the phase is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Recovery {
    Running,
    /// A teardown is under way and may yet be refused. Nothing dials, but a
    /// death still leaves the mount reconnecting, for the probe that
    /// [`Machine::resume_recovery`] hands back to a refused teardown.
    Paused,
    /// A teardown that never comes back. Nothing dials, and a death arriving
    /// now ends the mount instead of leaving requests to wait for a probe that
    /// never runs.
    Ended,
}

#[derive(Debug)]
enum State<C> {
    Connected { generation: u64, connection: C },
    Reconnecting,
    Closed,
}

/// The connection is lent and stays installed, so a caller takes a reference of
/// its own while it holds the lock that the machine changes under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Serve<'a, C> {
    Now {
        connection: &'a C,
    },
    /// Until a session serves the mount, the server refuses the session, or
    /// the mount closes.
    Wait,
    Fail,
}

/// How many refusals the mount had when a request started. A session that
/// ends over a frame the protocol does not allow counts as one, since that
/// server has answered as well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusals(u64);

/// When a request that only a session answers goes out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Due {
    Now,
    At(Instant),
    /// Once a session serves the mount, which none does.
    OnceServed,
}

/// What ended a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    /// The server sent a frame the protocol does not allow.
    Protocol,
    /// Any other end, after which the requests wait for the next session.
    Connection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lost {
    /// An older generation, or a recovery already under way.
    Ignored,
    Reconnecting,
    /// A teardown that never comes back was already under way.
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
    /// Whether the session installed last replied to a request after its
    /// handshake.
    replied: bool,
}

impl<C> Machine<C> {
    /// Starts Connected over `connection` as generation 1, because a mount that
    /// could not be established is a mount error, never one that starts
    /// reconnecting.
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

    /// The phase alone cannot tell "never left Connected" from "died and came
    /// back", and the monotonic generation can.
    #[must_use]
    pub fn connected_generation(&self) -> Option<u64> {
        match self.state {
            State::Connected { generation, .. } => Some(generation),
            _ => None,
        }
    }

    /// A FORGET or a RELEASE goes out only within the session that admitted the
    /// reference: once that session ended, the server has dropped it, and a newer
    /// session never counted it.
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

    /// `since` is [`Self::refusals`] when the request started. A refusal while
    /// it was pending fails it even when a session serves the mount by the
    /// time it asks again, so an answer of the server ends every request that
    /// was pending then, whatever the order it runs in.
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

    /// When a request goes out that is due at `at` in the session of
    /// `sent_in`, the one it last went out in. A later session never had it,
    /// so there it is due at once.
    #[must_use]
    pub fn due(&self, sent_in: Option<u64>, at: Instant) -> Due {
        match self.connected_generation() {
            None => Due::OnceServed,
            Some(serving) if Some(serving) != sent_in => Due::Now,
            Some(_) => Due::At(at),
        }
    }

    /// Death observations coalesce here, and only the one for the generation
    /// installed in the mount has an effect.
    ///
    /// The dead connection is not handed back, because whoever reports a death
    /// has it and buries it next.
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

    /// A server that rejects the handshake is reachable and has answered, so
    /// the requests waiting for a session fail. The probe continues.
    ///
    /// Only the current probe may fail them this way. The outcome of an old
    /// attempt is discarded like the frames of an old connection.
    pub(crate) fn refuse(&mut self, probe: u64) -> bool {
        if !self.owns(probe) {
            return false;
        }
        self.refusals += 1;
        true
    }

    /// Only a mount that waits for a connection, and only its current probe,
    /// may install one. Cancelling an attempt is not synchronous, so a
    /// handshake can arrive after the mount was torn down, after a teardown
    /// paused the recovery, or after a replacement attempt took the place.
    /// `Err(connection)` hands the connection back for the adapter to bury, so
    /// a mount never has two live sessions.
    ///
    /// # Errors
    ///
    /// The connection itself when the mount does not wait for one under
    /// `probe`.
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

    /// A report of a session that is no longer installed is dropped.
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

    /// A probe starts only while the recovery runs and the mount is
    /// reconnecting. A probe started for a connected mount would stop at once
    /// without releasing the probe token, so the next loss would not start a
    /// probe. `Some(token)` is the token under which the adapter spawns the
    /// attempt.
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

    /// A cancellation takes effect at the next suspension, so a task already past
    /// its last one runs to its end. A refused teardown leaves such a task behind
    /// ([`Machine::pause_recovery`] retires it and [`Machine::resume_recovery`]
    /// starts its replacement), and the survivor must not install a connection,
    /// fail the waiting requests, or clear the handle of its replacement.
    /// Every transition of a probe checks this first.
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

    /// Cancels the reconnect attempt and ends the waits of requests, as the
    /// first step of a teardown that finds the mount Reconnecting. Recovery
    /// ends from here on from every phase, because this teardown never comes
    /// back: a server breaking away afterwards must neither start a probe
    /// behind it nor leave requests waiting for one. A Connected mount keeps
    /// its connection, which the required teardown order closes after the
    /// kernel unmount. Returns whether the mount closed here.
    pub fn stop_reconnecting(&mut self) -> bool {
        self.recovery = Recovery::Ended;
        self.probe = None;
        let closed = self.waits_for_connection();
        if closed {
            self.state = State::Closed;
        }
        closed
    }

    /// Cancels the reconnect attempt and its backoff without ending the mount, as
    /// the first step of an ordinary unmount. The bar is up until the pause is
    /// lifted, so a connection dying mid-unmount cannot start a probe and an
    /// attempt past its last suspension cannot install itself. The phase is left as
    /// it was, because the teardown may yet be refused.
    pub fn pause_recovery(&mut self) {
        // An ended recovery is never handed back, so it is never taken away either.
        if self.recovery == Recovery::Running {
            self.recovery = Recovery::Paused;
        }
        self.probe = None;
    }

    /// Starts the recovery again after a refused teardown. Only a pause is lifted:
    /// a Connected or Closed mount has nothing to recover, and an ended recovery is
    /// never resumed. `Some(token)` is the replacement attempt to spawn.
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

        // A refused teardown leaves a cancelled attempt that may still be running.
        // Only the replacement may transition the mount.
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

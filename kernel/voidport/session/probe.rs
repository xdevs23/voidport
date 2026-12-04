// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_session::probe::{Action as ProbeAction, Driver, Event};

use super::{serve, Session, State};
use crate::connection::Death;
use crate::diag::{info_limited, warn_limited};
use crate::pool::{Member, Pool};
use crate::stats;
use crate::thread::Thread;

impl Session {
    fn start_probe(&self) -> Option<u64> {
        self.state.lock().machine.start_probe()
    }

    fn network_changes(&self) -> u64 {
        self.state.lock().network_changes
    }

    fn network_changed(&self) {
        let mut state = self.state.lock();
        state.network_changes = state.network_changes.wrapping_add(1);
        drop(state);
        self.pause_ends.notify_all();
    }

    fn probe_action(&self, driver: &mut Driver, event: Event) -> ProbeAction {
        let mut state = self.state.lock();
        let State {
            machine, pauses, ..
        } = &mut *state;
        let action = driver.advance(event, machine, pauses);
        if let ProbeAction::Refused { repeated } = action {
            if !repeated {
                warn_limited!(
                    Transport,
                    "the server refuses to serve this mount; the waiting requests fail"
                );
            }
            state.bump();
            drop(state);
            self.changes.notify_all();
        }
        action
    }

    /// `Err` hands the pool back to be closed.
    fn install(&self, probe: u64, pool: Arc<Pool>) -> core::result::Result<(), Arc<Pool>> {
        let mut state = self.state.lock();
        let generation = pool.generation();
        state.machine.install(probe, generation, pool)?;
        state.bump();
        drop(state);
        self.changes.notify_all();
        self.retry_refused_cleanup();
        Ok(())
    }

    /// Installation either transfers ownership to the core or explicitly
    /// closes the rejected session, and returns whether it installed. It
    /// never changes the accepted generation's loss accounting when the probe
    /// was superseded.
    fn install_or_bury(&self, probe: u64, pool: Arc<Pool>) -> bool {
        match self.install(probe, pool) {
            Ok(()) => {
                info_limited!(Transport, "the connection is back");
                true
            }
            Err(pool) => {
                pool.end(|connection| connection.bury(Death::Closed));
                false
            }
        }
    }

    /// A thread that cannot be started is tried again after the next pause of
    /// the mount, until the probe is no longer wanted.
    pub(super) fn start_probe_thread(self: &Arc<Self>) {
        let Some(probe) = self.start_probe() else {
            return;
        };
        loop {
            match self.spawn(
                c"voidport-probe",
                move |session| probe_thread(session, probe),
                || {},
            ) {
                Ok(()) => return,
                Err(error) => {
                    warn_limited!(
                        Transport,
                        "cannot start the reconnect thread ({error:?}); trying again"
                    )
                }
            }
            let pause = {
                let mut state = self.state.lock();
                if !state.machine.owns(probe) {
                    return;
                }
                state.pauses.draw().pause
            };
            self.wait_backoff(pause.duration());
        }
    }
}

fn probe_thread(session: Arc<Session>, probe: u64) {
    let _scope = crate::task::NoFsScope::enter();
    if let Some((pool, member)) = reconnect(&session, probe) {
        serve(session, pool, member);
    }
}

/// A change of the network can end the pause after a dial that failed on its
/// way to the server. Where nothing is watched, or the watch fails, the pause
/// alone ends the wait.
fn reconnect(session: &Arc<Session>, probe: u64) -> Option<(Arc<Pool>, Member)> {
    let watching = session.clone();
    let _network = session
        .dialer
        .watch_network(move || watching.network_changed())
        .unwrap_or_else(|error| {
            warn_limited!(
                Transport,
                "The reconnect probe cannot detect network changes that may make voidportd reachable ({error:?}). It will try again after each full pause. Fix the reported error so the next attempt can start as soon as the network changes."
            );
            None
        });
    let mut changes_at_dial = session.network_changes();
    let mut network_may_help = false;
    let mut driver = Driver::new(probe);
    let mut event = Event::Continue;
    let mut failure = None;
    let mut handshake = None;
    let mut opened = None;
    let mut generation = 0;
    loop {
        if Thread::should_stop() {
            return None;
        }
        match session.probe_action(&mut driver, event) {
            ProbeAction::Dial { generation: next } => {
                generation = next;
                changes_at_dial = session.network_changes();
                event = match session.dialer.dial() {
                    Ok(result) => {
                        handshake = Some(result);
                        network_may_help = false;
                        Event::Dialed(Ok(()))
                    }
                    Err(error) => {
                        failure = Some(error.errno());
                        let class = error.failure();
                        network_may_help = class.network_change_may_help();
                        Event::Dialed(Err(class))
                    }
                };
            }
            ProbeAction::Refused { .. } => event = Event::Continue,
            ProbeAction::Prepare => {
                opened = handshake
                    .take()
                    .and_then(|dialed| Pool::open(generation, dialed).ok());
                if opened.is_none() {
                    failure = Some(ENOMEM);
                }
                event = Event::Prepared(opened.is_some());
            }
            ProbeAction::Install => {
                let (pool, member) = opened.take()?;
                return session
                    .install_or_bury(probe, pool.clone())
                    .then_some((pool, member));
            }
            ProbeAction::Pause { pause, attempt, .. } => {
                match failure.take() {
                    Some(error) => warn_limited!(
                        Transport,
                        "reconnect attempt {attempt} failed ({error:?}); requests wait until the server is back"
                    ),
                    None => warn_limited!(
                        Transport,
                        "reconnect attempt {attempt} failed; requests wait until the server is back"
                    ),
                }
                if !network_may_help {
                    session.wait_backoff(pause.duration());
                } else if session.wait_backoff_unless(pause.duration(), |state| {
                    state.network_changes != changes_at_dial
                }) {
                    stats::record(stats::Event::PauseEndedByNetwork);
                }
                event = Event::Continue;
            }
            ProbeAction::RepliedToNothing { pause } => {
                session.wait_backoff(pause.duration());
                event = Event::Continue;
            }
            ProbeAction::Stop => return None,
        }
    }
}

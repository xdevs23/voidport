// SPDX-License-Identifier: GPL-2.0

use core::time::Duration;

use kernel::prelude::*;
use kernel::sync::Arc;
use voidport_proto::ops::connection::PingRequest;
use voidport_session::cleanup::Disposition;
use voidport_session::reconnect::{Cause, Lost, Phase, Refusals, Serve};
use voidport_session::time::{deadline_verdict, DeadlineVerdict};
use voidport_transport::clock::{now, timeout_of};
use voidport_transport::handshake::{Dial, Dialed, Token};
use voidport_transport::task::Killable;
use voidport_transport::thread::Thread;
use voidport_transport::wire::Caller;

use super::{Attempt, Session, State};
use crate::connection::{ClosedConnection, Connection, Death, Received};
use crate::diag::warn_limited;
use crate::killable_condvar::TimeoutWait;
use crate::ops::Request;
use crate::pool::{Joiner, Member, Pool};
use crate::stats;

impl Session {
    pub(crate) fn start_reading(&self) -> Result {
        let pool = self.current().ok_or(EIO)?;
        let member = self.first.lock().take().ok_or(EIO)?;
        self.spawn(
            c"voidport-conn",
            move |session| serve(session, pool, member),
            || {},
        )
    }

    pub(crate) fn spawn(
        &self,
        name: &'static core::ffi::CStr,
        f: impl FnOnce(Arc<Self>) + Send + 'static,
        cancel: impl Fn() + Send + 'static,
    ) -> Result {
        let mut threads = self.threads.lock();
        let Some(threads) = &mut *threads else {
            return Err(EIO);
        };
        threads.retain(|thread| !thread.exited());
        threads.reserve(1, GFP_KERNEL)?;
        let session = self.shared();
        threads.push(Thread::spawn(name, move || f(session), cancel)?, GFP_KERNEL)?;
        Ok(())
    }

    pub(crate) fn refusals(&self) -> Refusals {
        self.state.lock().machine.refusals()
    }

    pub(crate) fn connected(&self, since: Refusals) -> Result<Arc<Pool>> {
        self.connected_unless(since, || Ok(()))
    }

    pub(crate) fn connected_killable(&self, since: Refusals) -> Result<Arc<Pool>> {
        self.connected_killable_unless(since, || Ok(()))
    }

    pub(crate) fn connected_unless(
        &self,
        since: Refusals,
        stop: impl Fn() -> Result,
    ) -> Result<Arc<Pool>> {
        self.connected_with(since, false, stop)
    }

    pub(super) fn connected_killable_unless(
        &self,
        since: Refusals,
        stop: impl Fn() -> Result,
    ) -> Result<Arc<Pool>> {
        self.connected_with(since, true, stop)
    }

    fn connected_with(
        &self,
        since: Refusals,
        fatal_only: bool,
        stop: impl Fn() -> Result,
    ) -> Result<Arc<Pool>> {
        let mut state = self.state.lock();
        let mut signalled = false;
        loop {
            stop()?;
            match state.machine.serve(since) {
                Serve::Now { connection: pool } => return Ok(pool.clone()),
                Serve::Fail => return Err(EIO),
                Serve::Wait if signalled => return Err(ERESTARTSYS),
                Serve::Wait => {}
            }
            (state, signalled) = self.changes.wait_signalled(state, fatal_only);
        }
    }

    pub(crate) fn wake_waiters(&self) {
        let mut state = self.state.lock();
        state.bump();
        drop(state);
        self.changes.notify_all();
    }

    pub(super) fn connected_now(&self, since: Refusals) -> Result<Arc<Pool>> {
        match self.state.lock().machine.serve(since) {
            Serve::Now { connection: pool } => Ok(pool.clone()),
            Serve::Wait => Err(EAGAIN),
            Serve::Fail => Err(EIO),
        }
    }

    pub(super) fn current(&self) -> Option<Arc<Pool>> {
        self.state.lock().machine.installed().cloned()
    }

    pub(super) fn serving(&self, generation: u64) -> Option<Arc<Pool>> {
        self.state.lock().machine.serving(generation).cloned()
    }

    pub(super) fn replaced(&self, pool: &Arc<Pool>) -> Result {
        self.replaced_with(pool, false)
    }

    pub(super) fn replaced_killable(&self, pool: &Arc<Pool>) -> Result {
        self.replaced_with(pool, true)
    }

    fn replaced_with(&self, pool: &Arc<Pool>, fatal_only: bool) -> Result {
        let mut state = self.state.lock();
        while state
            .machine
            .installed()
            .is_some_and(|installed| Arc::ptr_eq(installed, pool))
        {
            state = if fatal_only {
                self.changes.wait_killable(state)?
            } else {
                self.changes.wait_interruptible(state)?
            };
        }
        Ok(())
    }

    fn record_reply(&self, pool: &Pool) {
        if pool.record_reply() {
            self.state.lock().machine.record_reply(pool.generation());
        }
    }

    pub(crate) fn session_ended(&self, pool: &Pool, reason: Death) {
        let cause = match reason {
            Death::Protocol(_) => Cause::Protocol,
            Death::Closed | Death::Transport(_) | Death::Local(_) => Cause::Connection,
        };
        let generation = pool.generation();
        let mut state = self.state.lock();
        let lost = state.machine.lost(generation, cause);
        if lost == Lost::Ignored {
            return;
        }
        state.bump();
        drop(state);
        stats::record(stats::Event::ConnectionLost);
        match reason {
            Death::Protocol(_) => {
                warn_limited!(
                    Protocol,
                    "the server sent a frame the protocol does not allow; the pending requests fail"
                );
            }
            Death::Local(message) => {
                warn_limited!(Transport, "the client failed: {message}");
            }
            _ => warn_limited!(
                Transport,
                "the server connection ended; requests wait until it is back"
            ),
        }
        self.lease.session_ended(generation);
        let ended = self.records.lock().session_ended(generation);
        self.changes.notify_all();
        ended.complete();
        self.retry_refused_cleanup();
    }

    pub(crate) fn stop_reconnecting(&self) {
        let mut state = self.state.lock();
        if state.machine.stop_reconnecting() {
            state.bump();
            drop(state);
            self.changes.notify_all();
        }
    }

    pub(crate) fn begin_close(&self) {
        self.shut(|connection| connection.bury(Death::Closed));
    }

    fn close_cleanly(&self) -> KVec<ClosedConnection> {
        let mut closed = KVec::new();
        self.shut(|connection| {
            let Some(end) = connection.close() else {
                return;
            };
            if closed.push(end.clone(), GFP_KERNEL).is_err() {
                end.abort();
            }
        });
        closed
    }

    fn shut(&self, end: impl FnMut(Arc<Connection>)) {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let mut state = self.state.lock();
        let installed = state.machine.close();
        state.bump();
        drop(state);
        self.changes.notify_all();
        self.pause_ends.notify_all();
        if let Some(pool) = installed {
            pool.end(end);
            let ended = self.records.lock().session_ended(pool.generation());
            ended.complete();
            self.retry_refused_cleanup();
        }
        self.dialer.close();
    }

    pub(crate) fn close(&self) {
        let _scope = voidport_transport::task::NoFsScope::enter();
        self.lease.close();
        self.window.close();
        let threaded = self
            .threads
            .lock()
            .as_ref()
            .is_some_and(|threads| !threads.is_empty());
        match voidport_transport::task::current_killable() {
            Some(killable) if threaded => {
                let closed = self.close_cleanly();
                self.join_threads(Some((&closed, &killable)));
            }
            Some(_) => {
                for closed in self.close_cleanly() {
                    closed.drain();
                }
                self.join_threads(None);
            }
            None => {
                self.begin_close();
                self.join_threads(None);
            }
        }
        self.end_cleanup();
    }

    fn join_threads(&self, draining: Option<(&KVec<ClosedConnection>, &Killable)>) {
        loop {
            let threads = {
                let mut threads = self.threads.lock();
                match &mut *threads {
                    Some(started) if !started.is_empty() => core::mem::take(started),
                    _ => {
                        *threads = None;
                        return;
                    }
                }
            };
            for thread in &threads {
                thread.cancel();
            }
            for thread in threads {
                if let Some((closed, killable)) = draining {
                    if thread.wait_exited_killable(killable).is_err() {
                        for closed in closed.iter() {
                            closed.abort();
                        }
                    }
                }
                thread.stop();
            }
        }
    }

    pub(crate) fn wait_backoff(&self, duration: Duration) -> bool {
        let deadline = now().saturating_add(duration);
        let mut state = self.state.lock();
        loop {
            if matches!(state.machine.phase(), Phase::Closed) || Thread::should_stop() {
                return false;
            }
            match deadline_verdict(deadline, now()) {
                DeadlineVerdict::Proceed => return true,
                DeadlineVerdict::Wait(remaining) => {
                    match self
                        .pause_ends
                        .wait_idle_timeout(state, timeout_of(remaining))
                    {
                        TimeoutWait::Woken(guard) | TimeoutWait::TimedOut(guard) => state = guard,
                        TimeoutWait::Signalled => return false,
                    }
                }
            }
        }
    }

    pub(super) fn wait_backoff_unless(
        &self,
        duration: Duration,
        ended: impl Fn(&State) -> bool,
    ) -> bool {
        let deadline = now().saturating_add(duration);
        let mut state = self.state.lock();
        loop {
            if ended(&state) {
                return true;
            }
            if matches!(state.machine.phase(), Phase::Closed) || Thread::should_stop() {
                return false;
            }
            match deadline_verdict(deadline, now()) {
                DeadlineVerdict::Proceed => return false,
                DeadlineVerdict::Wait(remaining) => {
                    match self
                        .pause_ends
                        .wait_idle_timeout(state, timeout_of(remaining))
                    {
                        TimeoutWait::Woken(guard) | TimeoutWait::TimedOut(guard) => state = guard,
                        TimeoutWait::Signalled => return false,
                    }
                }
            }
        }
    }

    pub(crate) fn pause(&self, duration: Duration) -> bool {
        self.wait_backoff(duration)
    }
}

pub(super) fn serve(session: Arc<Session>, pool: Arc<Pool>, member: Member) {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let mut replied = false;
    let death = loop {
        let received = member.connection.receive();
        if !replied && matches!(received, Ok(Received::Taken | Received::Callerless(_))) {
            replied = true;
            session.record_reply(&pool);
        }
        match received {
            Ok(Received::Taken | Received::Dropped) => {}
            Ok(Received::Notification(notification)) => {
                if session.notified(&notification).is_err() {
                    break Death::Local("a notification could not be handled");
                }
            }
            Ok(Received::Callerless(cleanup)) => {
                if let Some(cleanup) = cleanup {
                    session.record(member.connection.clone(), cleanup, Disposition::GiveBack);
                }
                if !session.window.is_carrier(&member.connection) {
                    pool.give_back(&member);
                }
            }
            Err(death) => break death,
        }
    };
    member.connection.bury(death);
    session.connection_ended(member.connection.identity());
    session.settle_loss(&pool, &member, death);
    if member.connection.death() == Some(Death::Closed) {
        member.connection.drain();
    }
    drop(member);
    drop(pool);
    session.start_probe_thread();
}

impl Joiner for Session {
    fn spawn_dial(
        &self,
        body: impl FnOnce(Arc<Self>) + Send + 'static,
        cancel: impl Fn() + Send + 'static,
    ) -> Result {
        self.spawn(c"voidport-conn", body, cancel)
    }

    fn dial_joining(&self, token: &Token) -> core::result::Result<Dialed<()>, Dial> {
        self.dialer.join(token)
    }

    fn serve(this: Arc<Self>, pool: Arc<Pool>, member: Member) {
        serve(this, pool, member);
    }

    fn joined(&self) {
        self.retry_refused_cleanup();
    }

    fn ping(&self, member: &Member) {
        let request = Request::new(Caller::default(), 0, PingRequest::new());
        match self.attempt(&member.connection, &request) {
            Attempt::Answered(owned, body) => {
                if let Err(error) = self.interpret(&owned, &body) {
                    warn_limited!(
                        Transport,
                        "kernel received an error reply to ping: {error:?}"
                    );
                }
            }
            Attempt::Failed(error) => {
                warn_limited!(
                    Transport,
                    "kernel ping attempt failed before an answer: {error:?}"
                );
            }
            Attempt::Left(error) => {
                warn_limited!(
                    Transport,
                    "kernel ping attempt was interrupted before an answer: {error:?}"
                );
            }
            Attempt::Handed => {
                warn_limited!(Transport, "kernel ping attempt was handed over");
            }
            Attempt::Dead => {}
            Attempt::Lost(_loss_is_reported_by_the_connection_thread) => {}
        }
    }
}

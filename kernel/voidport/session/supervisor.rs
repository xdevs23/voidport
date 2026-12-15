// SPDX-License-Identifier: GPL-2.0

use core::time::Duration;

use kernel::prelude::*;
use kernel::sync::{new_spinlock, Arc, SpinLock};
use kernel::workqueue::{impl_has_work, new_work, Work, WorkItem};
use voidport_proto::ops::connection::PingRequest;
use voidport_session::cleanup::Disposition;
use voidport_session::reconnect::{Cause, Lost, Phase, Refusals, Serve};
use voidport_session::time::{deadline_verdict, DeadlineVerdict};
use voidport_transport::clock::{now, timeout_of};
use voidport_transport::handshake::{Dial, Dialed, Token};
use voidport_transport::task::Killable;
use voidport_transport::thread::Thread;
use voidport_transport::wire::Caller;

use super::{Attempt, FastPhase, Session, State};
use crate::connection::{
    ChannelDriver, ClosedConnection, Connection, ConnectionDriver, Death, DeferredWake, Received,
    StreamDriver,
};
use crate::diag::warn_limited;
use crate::killable_condvar::IdleWait;
use crate::ops::Request;
use crate::pool::{Joiner, Member, Pool};
use crate::stats;

impl Session {
    pub(crate) fn start_reading(&self) -> Result {
        let pool = self.current().ok_or(EIO)?;
        let member = self.first.lock().take().ok_or(EIO)?;
        match member.connection.driver() {
            ConnectionDriver::Channel(driver) => self.shared().start_channel(pool, member, driver),
            ConnectionDriver::Stream(driver) => self.spawn(
                c"voidport-conn",
                move |session| serve_stream(session, pool, member, driver),
                || {},
            ),
        }
    }

    fn start_channel(
        self: &Arc<Self>,
        pool: Arc<Pool>,
        member: Member,
        driver: ChannelDriver,
    ) -> Result {
        {
            let mut runners = self.runners.lock();
            if runners.closed {
                return Err(EIO);
            }
            runners.active += 1;
        }
        let runner = match ChannelRunner::new(self.clone(), pool, member, driver) {
            Ok(runner) => runner,
            Err(error) => {
                self.runner_finished();
                return Err(error);
            }
        };
        let wake: Arc<dyn DeferredWake> = runner.clone();
        if let Err(error) = runner.driver.install_deferred(wake) {
            drop(runner.finish());
            self.runner_finished();
            return Err(error);
        }
        runner.wake();
        Ok(())
    }

    fn runner_finished(&self) {
        let mut runners = self.runners.lock();
        runners.active -= 1;
        let empty = runners.active == 0;
        drop(runners);
        if empty {
            self.runners_done.notify_all();
        }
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
        self.fast.lock().refusals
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
        stop()?;
        {
            let fast = self.fast.lock();
            if fast.refusals == since {
                if let FastPhase::Serving { pool, .. } = &fast.phase {
                    return Ok(pool.clone());
                }
            }
        }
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
        let fast = self.fast.lock();
        if fast.refusals != since {
            return Err(EIO);
        }
        match &fast.phase {
            FastPhase::Serving { pool, .. } => Ok(pool.clone()),
            FastPhase::Waiting => Err(EAGAIN),
            FastPhase::Closed => Err(EIO),
        }
    }

    pub(super) fn current(&self) -> Option<Arc<Pool>> {
        match &self.fast.lock().phase {
            FastPhase::Serving { pool, .. } => Some(pool.clone()),
            FastPhase::Waiting | FastPhase::Closed => None,
        }
    }

    pub(super) fn serving(&self, generation: u64) -> Option<Arc<Pool>> {
        match &self.fast.lock().phase {
            FastPhase::Serving {
                generation: current,
                pool,
            } if *current == generation => Some(pool.clone()),
            _ => None,
        }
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
        self.sync_fast(&state);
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
            Death::Transport(error) => warn_limited!(
                Transport,
                "the server connection ended ({error:?}); requests wait until it is back"
            ),
            Death::Closed => warn_limited!(
                Transport,
                "the server connection closed; requests wait until it is back"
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
            self.sync_fast(&state);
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
        self.sync_fast(&state);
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
        let has_runners = self.runners.lock().active > 0;
        match voidport_transport::task::current_killable() {
            Some(killable) if threaded || has_runners => {
                let closed = self.close_cleanly();
                self.join_threads(Some((&closed, &killable)));
                self.wait_runners(Some(&closed));
            }
            Some(_) => {
                for closed in self.close_cleanly() {
                    closed.drain();
                }
                self.join_threads(None);
                self.wait_runners(None);
            }
            None => {
                self.begin_close();
                self.join_threads(None);
                self.wait_runners(None);
            }
        }
        self.channel_wq.drain();
        self.end_cleanup();
    }

    fn wait_runners(&self, draining: Option<&KVec<ClosedConnection>>) {
        let mut runners = self.runners.lock();
        runners.closed = true;
        while runners.active > 0 {
            if let Some(closed) = draining {
                match self.runners_done.wait_killable(runners) {
                    Ok(guard) => runners = guard,
                    Err(_) => {
                        for closed in closed.iter() {
                            closed.abort();
                        }
                        runners = self.runners.lock();
                        while runners.active > 0 {
                            runners = self.runners_done.wait(runners);
                        }
                        break;
                    }
                }
            } else {
                runners = self.runners_done.wait(runners);
            }
        }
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
                    state = match self
                        .pause_ends
                        .wait_idle_timeout(state, timeout_of(remaining))
                    {
                        IdleWait::Woken(guard) | IdleWait::TimedOut(guard) => guard,
                    };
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
                    state = match self
                        .pause_ends
                        .wait_idle_timeout(state, timeout_of(remaining))
                    {
                        IdleWait::Woken(guard) | IdleWait::TimedOut(guard) => guard,
                    };
                }
            }
        }
    }

    pub(crate) fn pause(&self, duration: Duration) -> bool {
        self.wait_backoff(duration)
    }
}

struct LiveChannel {
    pool: Arc<Pool>,
    member: Member,
    replied: bool,
}

enum RunnerPhase {
    Idle(LiveChannel),
    Running(LiveChannel),
    Pending(LiveChannel),
    Finished,
}

impl RunnerPhase {
    fn take_live(&mut self) -> Option<LiveChannel> {
        match core::mem::replace(self, Self::Finished) {
            Self::Idle(live) | Self::Running(live) | Self::Pending(live) => Some(live),
            Self::Finished => None,
        }
    }
}

#[pin_data]
struct ChannelRunner {
    session: Arc<Session>,
    driver: ChannelDriver,
    #[pin]
    work: Work<ChannelRunner>,
    #[pin]
    state: SpinLock<RunnerPhase>,
}

impl_has_work! {
    impl HasWork<Self> for ChannelRunner { self.work }
}

impl ChannelRunner {
    fn new(
        session: Arc<Session>,
        pool: Arc<Pool>,
        member: Member,
        driver: ChannelDriver,
    ) -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                session,
                driver,
                work <- new_work!("voidport::channel_runner"),
                state <- new_spinlock!(
                    RunnerPhase::Idle(LiveChannel {
                        pool,
                        member,
                        replied: false,
                    }),
                    "voidport::channel_runner"
                ),
            }),
            GFP_KERNEL,
        )
    }

    fn finish(&self) -> Option<LiveChannel> {
        self.state.lock().take_live()
    }
}

impl DeferredWake for ChannelRunner {
    fn wake(self: Arc<Self>) {
        let enqueue = {
            let mut phase = self.state.lock();
            match core::mem::replace(&mut *phase, RunnerPhase::Finished) {
                RunnerPhase::Idle(live) => {
                    *phase = RunnerPhase::Running(live);
                    true
                }
                RunnerPhase::Running(live) | RunnerPhase::Pending(live) => {
                    *phase = RunnerPhase::Pending(live);
                    false
                }
                RunnerPhase::Finished => false,
            }
        };
        if enqueue {
            let session = self.session.clone();
            if let Err(unscheduled) = session.channel_wq.queue().enqueue(self) {
                warn_limited!(Transport, "channel runner was already queued");
                drop(unscheduled);
            }
        }
    }
}

impl WorkItem for ChannelRunner {
    type Pointer = Arc<ChannelRunner>;

    fn run(runner: Arc<ChannelRunner>) {
        let _scope = voidport_transport::task::NoFsScope::enter();
        let Some((pool, member, mut replied)) = ({
            let phase = runner.state.lock();
            match &*phase {
                RunnerPhase::Running(live) | RunnerPhase::Pending(live) => {
                    Some((live.pool.clone(), live.member.clone(), live.replied))
                }
                RunnerPhase::Idle(_) | RunnerPhase::Finished => None,
            }
        }) else {
            return;
        };
        loop {
            let death = loop {
                match runner.driver.try_receive() {
                    Ok(Some(received)) => {
                        if let Err(death) =
                            handle_received(&runner.session, &pool, &member, &mut replied, received)
                        {
                            break Some(death);
                        }
                    }
                    Ok(None) => break None,
                    Err(death) => break Some(death),
                }
            };
            if let Some(death) = death {
                let live = runner.finish();
                drop(member);
                drop(pool);
                if let Some(live) = live {
                    runner.driver.clear_deferred();
                    finish_member(&runner.session, live.pool, live.member, death);
                }
                runner.session.runner_finished();
                return;
            }
            let mut phase = runner.state.lock();
            match core::mem::replace(&mut *phase, RunnerPhase::Finished) {
                RunnerPhase::Pending(mut live) => {
                    live.replied = replied;
                    *phase = RunnerPhase::Running(live);
                }
                RunnerPhase::Running(mut live) => {
                    live.replied = replied;
                    *phase = RunnerPhase::Idle(live);
                    return;
                }
                other => {
                    *phase = other;
                    return;
                }
            }
        }
    }
}

fn handle_received(
    session: &Session,
    pool: &Pool,
    member: &Member,
    replied: &mut bool,
    received: Received,
) -> core::result::Result<(), Death> {
    if !*replied && matches!(received, Received::Taken | Received::Callerless(_)) {
        *replied = true;
        session.record_reply(pool);
    }
    match received {
        Received::Taken | Received::Dropped => Ok(()),
        Received::Notification(notification) => session
            .notified(&notification)
            .map_err(|_| Death::Local("a notification could not be handled")),
        Received::Callerless(cleanup) => {
            if let Some(cleanup) = cleanup {
                session.record(member.connection.clone(), cleanup, Disposition::GiveBack);
            }
            if !session.window.is_carrier(&member.connection) {
                pool.give_back(member);
            }
            Ok(())
        }
    }
}

fn finish_member(session: &Arc<Session>, pool: Arc<Pool>, member: Member, death: Death) {
    member.connection.bury(death);
    pool.note_dead(&member.connection);
    session.connection_ended(member.connection.identity());
    session.settle_loss(&pool, &member, death);
    if member.connection.death() == Some(Death::Closed) {
        member.connection.drain();
    }
    drop(member);
    drop(pool);
    session.start_probe_thread();
}

pub(super) fn serve(session: Arc<Session>, pool: Arc<Pool>, member: Member) {
    match member.connection.driver() {
        ConnectionDriver::Channel(driver) => {
            if session
                .start_channel(pool.clone(), member.clone(), driver)
                .is_err()
            {
                finish_member(
                    &session,
                    pool,
                    member,
                    Death::Local("cannot start virtio channel runner"),
                );
            }
        }
        ConnectionDriver::Stream(driver) => serve_stream(session, pool, member, driver),
    }
}

fn serve_stream(session: Arc<Session>, pool: Arc<Pool>, member: Member, driver: StreamDriver) {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let mut replied = false;
    let death = loop {
        match driver.receive() {
            Ok(received) => {
                if let Err(death) =
                    handle_received(&session, &pool, &member, &mut replied, received)
                {
                    break death;
                }
            }
            Err(death) => break death,
        }
    };
    drop(driver);
    finish_member(&session, pool, member, death);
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
            Attempt::Lost(_) => {
                warn_limited!(Transport, "kernel ping lost before an answer");
            }
        }
    }
}

// SPDX-License-Identifier: GPL-2.0

use core::time::Duration;

use kernel::prelude::*;
use kernel::sync::lock::{Backend, Guard};
use kernel::sync::{Arc, CondVar, CondVarTimeoutResult};
use voidport_session::cleanup::{Pass, WorkerStep, Written};
use voidport_session::time::{deadline_verdict, DeadlineVerdict};

use super::Session;
use crate::cleanup::{Batch, Connections};
use crate::clock::{now, timeout_of};
use crate::connection::{Connection, Death};
use crate::thread::Thread;

impl Session {
    pub(crate) fn start_cleanup(self: &Arc<Self>) -> Result {
        let session = self.clone();
        let cancellation = self.clone();
        *self.cleanup.lock() = Some(Thread::spawn(
            c"voidport-cleanup",
            move || cleanup(&session),
            move || {
                cancellation.begin_close();
                cancellation.records.lock().close();
                cancellation.cleanup_ready.notify_all();
            },
        )?);
        Ok(())
    }

    /// Has the cleanup worker attempt the refused records now, instead of
    /// after their pause: a session ended, started, or a connection joined
    /// one ([`crate::cleanup::Records::retry_refused_now`]).
    pub(crate) fn retry_refused_cleanup(&self) {
        self.records.lock().retry_refused_now();
        self.cleanup_ready.notify_one();
    }

    /// Ends the cleanup worker once the mount closed: closes the records,
    /// which has the worker run a last pass over them and return, and joins
    /// it. A stop can end the worker before it ever ran, so this task runs the
    /// last pass too, which finds nothing left after a worker that ran it.
    /// The closed mount sends nothing, so the pass does not wait.
    pub(super) fn end_cleanup(&self) {
        self.records.lock().close();
        self.cleanup_ready.notify_all();
        let thread = self.cleanup.lock().take();
        if let Some(thread) = thread {
            thread.stop();
        }
        cleanup(self);
    }
}

/// The one teardown-owned cleanup worker. A detached batch is reversed to
/// process oldest first, with Releases, unlocks and Flushes ahead of forgets.
/// Once the pass arrives at the forgets, each forget record is followed by one
/// Release, unlock or Flush that arrived during the pass, oldest first. Such
/// an arrival waits for at most one forget record beyond the arrivals before
/// it, where the record of the forgets of a directory listing counts as one,
/// and at least every other attempt is a forget record of the pass, so
/// arrivals at any rate leave every other attempt to the forgets. Forgets that
/// arrive wait for the next pass, and so do the Releases, unlocks and Flushes
/// that arrive once the forgets of the pass ran out.
fn cleanup(session: &Session) {
    let _scope = crate::task::NoFsScope::enter();
    let mut sleeps = Sleeps::Interruptible;
    loop {
        let mut records = session.records.lock();
        let (refused, arrived) = match records.step(now()) {
            WorkerStep::Pass { refused, arrived } => (refused, arrived),
            WorkerStep::Retry { deadline } => {
                if let DeadlineVerdict::Wait(remaining) = deadline_verdict(deadline, now()) {
                    sleeps = sleeps.until(&session.cleanup_ready, &mut records, remaining);
                }
                continue;
            }
            WorkerStep::Sleep => {
                sleeps = sleeps.until_notified(&session.cleanup_ready, &mut records);
                continue;
            }
            WorkerStep::Exit => return,
        };
        drop(records);
        let mut pass = Pass::new(Batch::into_pass(refused, arrived));
        let take_arrived = || {
            let arrived = session.records.lock().take_ahead();
            arrived.into_oldest_first()
        };
        while let Some(cleanup) = pass.next(take_arrived) {
            if let Some(cleanup) = crate::cleanup::discharge(cleanup, session) {
                session.records.lock().finish_cleanup(cleanup);
            }
        }
    }
}

/// How the worker sleeps. An idle worker sleeps interruptibly: an
/// uninterruptible sleep counts toward the load average and trips the hung
/// task check on a mount that is idle for a long time. This thread does not
/// receive signals, but one that reached it would stay pending and end every
/// later interruptible sleep at once. From then on the worker sleeps until an
/// arrival or the close of the records notifies it, also through the delay of
/// a retry.
#[derive(Clone, Copy)]
enum Sleeps {
    Interruptible,
    /// A signal ended a sleep of the worker.
    Uninterruptible,
}

impl Sleeps {
    /// Sleeps on `ready` until it is notified, and returns how the next sleep
    /// sleeps.
    fn until_notified<T: ?Sized, B: Backend>(
        self,
        ready: &CondVar,
        guard: &mut Guard<'_, T, B>,
    ) -> Self {
        match self {
            Self::Interruptible if ready.wait_interruptible(guard) => Self::Uninterruptible,
            Self::Interruptible => Self::Interruptible,
            Self::Uninterruptible => {
                ready.wait(guard);
                Self::Uninterruptible
            }
        }
    }

    /// Sleeps on `ready` until it is notified or `remaining` passed, and
    /// returns how the next sleep sleeps.
    fn until<T: ?Sized, B: Backend>(
        self,
        ready: &CondVar,
        guard: &mut Guard<'_, T, B>,
        remaining: Duration,
    ) -> Self {
        match self {
            Self::Interruptible => {
                match ready.wait_interruptible_timeout(guard, timeout_of(remaining)) {
                    CondVarTimeoutResult::Signal { .. } => Self::Uninterruptible,
                    CondVarTimeoutResult::Timeout | CondVarTimeoutResult::Woken { .. } => {
                        Self::Interruptible
                    }
                }
            }
            Self::Uninterruptible => self.until_notified(ready, guard),
        }
    }
}

impl Connections for Session {
    fn lasts(&self, generation: u64) -> bool {
        self.serving(generation).is_some()
    }

    /// Uses a connection of the pool of that session for the frame, and
    /// another one while a connection died before it took the frame or the
    /// write of the frame ended it. A refusal of memory or a signal leaves the
    /// frame to a later pass. Teardown ends the session of the frame.
    fn write_cleanup(
        &self,
        generation: u64,
        write: &mut dyn FnMut(&Arc<Connection>) -> Result<bool>,
    ) -> Written {
        let Some(pool) = self.serving(generation) else {
            return Written::Ended;
        };
        loop {
            let lent = match pool.take(self) {
                Ok(Some(lent)) => lent,
                Ok(None) => return Written::Ended,
                Err(error) if error == EIO => return Written::Ended,
                Err(_) => return Written::Later,
            };
            match write(lent.connection()) {
                Ok(owed) => {
                    // A reply owed on the connection leaves it to its
                    // thread, which gives it back after that reply.
                    if owed {
                        lent.leave_to_thread();
                    }
                    return Written::Sent;
                }
                Err(error) if error == EIO => {}
                // A signal ended the wait for the connection, or memory was
                // refused, and the connection lives on.
                Err(error) if error == ERESTARTSYS || error == ENOMEM => return Written::Later,
                // A frame that cannot be written ends its connection.
                Err(error) => lent.connection().bury(Death::Transport(error)),
            }
        }
    }
}

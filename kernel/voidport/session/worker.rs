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

    pub(crate) fn retry_refused_cleanup(&self) {
        self.records.lock().retry_refused_now();
        self.cleanup_ready.notify_one();
    }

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

#[derive(Clone, Copy)]
enum Sleeps {
    Interruptible,
    Uninterruptible,
}

impl Sleeps {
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
                    if owed {
                        lent.leave_to_thread();
                    }
                    return Written::Sent;
                }
                Err(error) if error == EIO => {}
                Err(error) if error == ERESTARTSYS || error == ENOMEM => return Written::Later,
                Err(error) => lent.connection().bury(Death::Transport(error)),
            }
        }
    }
}

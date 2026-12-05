//! The waiting requests of a set that sleep in host calls, and the requests
//! that wait for some of them to leave the kernel before they place a lock
//! the grant of those calls would weaken.
//!
//! Such a request ends the calls in its way and waits on [`Leaving`], holding
//! no thread. While it is queued so, a request that would sleep in a call it
//! ends waits behind it instead, so the calls it ends cannot enter the kernel
//! again before it is tried.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::watch;
use voidport_memory::{Attempt, Memory, Promise, Refused, Room as _, Spare, Spent};

use super::{LockRoom, overlap};
use crate::host::lock::{Interrupt, LockRange};

/// A waiting request in a host call.
#[derive(Debug)]
pub(super) struct Sleeper<M> {
    asked: M,
    interrupt: Arc<Interrupt>,
}

/// The sleepers of one set, with what each asked the host for.
#[derive(Debug)]
pub(super) struct Sleepers<M> {
    list: Vec<Sleeper<M>>,
    /// The room the list has for sleepers not entered yet, which a
    /// [`LockRoom`] is promised.
    spare: Spare,
    /// Sends whenever a sleeper leaves.
    left: watch::Sender<()>,
}

impl<M: 'static> Sleepers<M> {
    pub(super) fn new(memory: &Arc<Memory>) -> Self {
        Self {
            list: Vec::new(),
            spare: Spare::new(memory),
            left: watch::Sender::new(()),
        }
    }

    /// A place for one more sleeper: the one `room` was given, or one the host
    /// gives without waiting.
    pub(super) fn place(&mut self, room: &mut LockRoom) -> Option<Promise> {
        room.sleeper.take().or_else(|| {
            let memory = Arc::clone(self.spare.memory());
            memory.optional(|attempt| self.promise(attempt))
        })
    }

    /// A free place in the list, or one with room reserved for it now.
    pub(super) fn promise(&mut self, attempt: &Attempt<'_>) -> Result<Promise, Refused> {
        if let Some(free) = self.spare.places().take(1) {
            return Ok(free);
        }
        let Self { list, spare, .. } = self;
        spare.promise(attempt, 1, |attempt, places| {
            attempt.reserve(list, places)?;
            Ok(list.spare())
        })
    }

    /// Records the request of `interrupt` on `place`, renewed after a call of
    /// it that was ended to let another change go first.
    pub(super) fn enter(
        &mut self,
        asked: M,
        interrupt: &Arc<Interrupt>,
        place: &mut Promise,
    ) -> Result<(), Spent> {
        self.spare.spend(place)?;
        interrupt.renew();
        self.list.push(Sleeper {
            asked,
            interrupt: Arc::clone(interrupt),
        });
        Ok(())
    }

    pub(super) fn leave(&mut self, interrupt: &Arc<Interrupt>) {
        self.list
            .retain(|sleeper| !Arc::ptr_eq(&sleeper.interrupt, interrupt));
        self.spare.credit(self.list.spare());
        self.left.send_modify(|()| {});
    }

    /// Ends the calls of the sleepers `weakens` picks. The receiver sees the
    /// next sleeper leave; `None` when no such sleeper is in the set.
    pub(super) fn end_weakening(
        &self,
        weakens: impl Fn(&M) -> bool,
    ) -> Option<watch::Receiver<()>> {
        let mut ended = false;
        for sleeper in self.list.iter().filter(|sleeper| weakens(&sleeper.asked)) {
            sleeper.interrupt.preempt();
            ended = true;
        }
        ended.then(|| self.left.subscribe())
    }

    /// The set is gone: every call ends, and its grant is given back.
    pub(super) fn cancel_all(&self) {
        for sleeper in &self.list {
            sleeper.interrupt.cancel();
        }
    }
}

/// The requests of one set that wait for the sleepers in their way to leave,
/// with the span their ranges cover together in the coordinates of the
/// kernel. A `flock(2)` request covers the whole file.
#[derive(Debug, Default)]
pub(super) struct WriterQueue(Mutex<Queued>);

#[derive(Debug, Default)]
struct Queued {
    requests: usize,
    span: Option<LockRange>,
}

impl WriterQueue {
    pub(super) fn enter(&self, range: LockRange) {
        let mut queued = self.queued();
        queued.requests += 1;
        queued.span = Some(queued.span.map_or(range, |span| {
            LockRange::new(span.start.min(range.start), span.end.max(range.end))
        }));
    }

    pub(super) fn leave(&self) {
        let mut queued = self.queued();
        queued.requests = queued.requests.saturating_sub(1);
        if queued.requests == 0 {
            queued.span = None;
        }
    }

    /// Whether a queued request covers part of `range`.
    pub(super) fn ahead_of(&self, range: LockRange) -> bool {
        self.queued().span.is_some_and(|span| overlap(span, range))
    }

    /// Ignores poisoning: the count and the span are plain values.
    fn queued(&self) -> MutexGuard<'_, Queued> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A set that queues the requests waiting for sleepers to leave.
pub(super) trait QueuesWriters: Send + Sync {
    /// A queued request leaves the queue, and the requests waiting behind
    /// it are told.
    fn leave_queue(&self);
}

/// Sleepers whose grant would weaken the lock a request asks for: their calls
/// are ended, and the request waits until the next one has left. The request
/// stays queued ahead of new such sleepers until this drops, which is after
/// its next try.
#[derive(Debug)]
pub struct Leaving {
    left: watch::Receiver<()>,
    /// Weak, because the set lives as long as the handles of the session on
    /// the file.
    set: Weak<dyn QueuesWriters>,
}

impl Leaving {
    /// Enters the request into the queue of `set`, for `range`.
    pub(super) fn queued(
        left: watch::Receiver<()>,
        set: Weak<dyn QueuesWriters>,
        queue: &WriterQueue,
        range: LockRange,
    ) -> Self {
        queue.enter(range);
        Self { left, set }
    }

    /// Completes once the next sleeper has left the set.
    ///
    /// # Errors
    ///
    /// [`watch::error::RecvError`] once the set is gone.
    pub async fn left(&mut self) -> Result<(), watch::error::RecvError> {
        self.left.changed().await
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        if let Some(set) = self.set.upgrade() {
            set.leave_queue();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Sleepers;

    impl<M> Sleepers<M> {
        pub(in crate::data::locks) fn len(&self) -> usize {
            self.list.len()
        }
    }
}

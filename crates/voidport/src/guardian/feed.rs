//! The messages the guardian is owed wait here, one entry per node, until the
//! writer sends them. A node forgotten before the guardian was sent that it is
//! cached costs the guardian neither message, so the entries grow with the
//! nodes whose messages are unsent, never with the messages.
//!
//! The room of the entries comes from the memory of the mount. A node to be
//! told cached reserves its place before it takes the lock ([`Feed::place`]),
//! and that place stays reserved for the forget of the node once the guardian
//! has it, so a forget never allocates.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::{Notify, watch};
use voidport_memory::{Attempt, Memory, Places, Promise, Refused, Reserved, Room as _, Spare};

use super::{Event, Wire};

/// What the guardian has not been sent of one node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unsent {
    Cached,
    Forgot,
    /// Forgotten once the guardian had it, and cached again since.
    ForgotThenCached,
}

impl Unsent {
    fn events(self, node_id: u64) -> impl Iterator<Item = Event> {
        let (first, then) = match self {
            Self::Cached => (Event::Cached(node_id), None),
            Self::Forgot => (Event::Forgot(node_id), None),
            Self::ForgotThenCached => (Event::Forgot(node_id), Some(Event::Cached(node_id))),
        };
        std::iter::once(first).chain(then)
    }

    fn leaves_cached(self) -> bool {
        matches!(self, Self::Cached | Self::ForgotThenCached)
    }
}

/// `unsent` keeps spare room for every place `spare` accounts, and for the
/// forget of every node in `kept`, whenever the lock is free.
#[derive(Debug)]
struct Pending {
    unsent: HashMap<u64, Unsent>,
    spare: Spare,
    /// The nodes the guardian has and the feed holds no entry of.
    kept: usize,
    /// The round the next drain ends.
    round: u64,
    end: bool,
    closed: bool,
}

impl Pending {
    /// Frees the room beyond the accounted places and the kept forgets.
    fn credit(&mut self) {
        let spare = self.unsent.spare().saturating_sub(self.kept);
        self.spare.credit(spare);
    }

    /// Room for one more node, kept apart from the forgets.
    fn promise(&mut self, attempt: &Attempt<'_>) -> Result<Promise, Refused> {
        let Self {
            unsent,
            spare,
            kept,
            ..
        } = self;
        spare.promise(attempt, 1, |attempt, wanted| {
            attempt.reserve(unsent, wanted.checked_add(*kept).ok_or(Refused)?)?;
            Ok(unsent.spare().saturating_sub(*kept))
        })
    }

    /// The forget of a node the guardian has takes the room kept for it. A
    /// forget the kept room does not count, which only a fault of that count
    /// leaves, reserves room of its own without waiting, so that the
    /// guardian still hears of it.
    fn queue_forgot(&mut self, node_id: u64, memory: &Arc<Memory>) {
        if let Some(left) = self.kept.checked_sub(1) {
            self.kept = left;
        } else {
            tracing::error!(node_id, "forgetting guardian node without a reserved slot");
            if self.reserve_unaccounted(memory).is_err() {
                tracing::error!(
                    node_id,
                    "unable to reserve guardian forget slot; guardian may still drop this node on disconnect"
                );
                return;
            }
        }
        let earlier = self.unsent.insert(node_id, Unsent::Forgot);
        debug_assert!(earlier.is_none(), "a node has one entry");
    }

    /// Room for one more entry beyond the accounted places and the kept
    /// forgets, which only a fault of their count needs, reserved without
    /// waiting.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the room.
    fn reserve_unaccounted(&mut self, memory: &Arc<Memory>) -> Result<(), Refused> {
        let room = self
            .spare
            .accounted()
            .saturating_add(self.kept)
            .saturating_add(1);
        let unsent = &mut self.unsent;
        memory
            .optional(|attempt| attempt.reserve(unsent, room))
            .ok_or(Refused)
    }

    /// Gives back the room of the entries a drain took, beyond the accounted
    /// places and the kept forgets.
    fn shrink(&mut self) {
        let keep = self.spare.kept().saturating_add(self.kept);
        self.unsent.shrink_to(keep);
        self.credit();
    }
}

#[derive(Debug)]
pub(crate) struct Feed {
    pending: Mutex<Pending>,
    places: Places,
    queued: Notify,
    written: watch::Receiver<u64>,
    memory: Arc<Memory>,
}

/// Room for one node in the feed, reserved by [`Feed::place`] and spent by
/// [`Feed::cached`].
#[derive(Debug)]
pub(crate) struct Place(Promise);

/// The messages one pass of the writer sends.
#[derive(Debug)]
pub(super) struct Round {
    pub(super) wires: Reserved<Wire>,
    pub(super) number: u64,
    /// The feed closed, so nothing follows.
    pub(super) last: bool,
}

impl Feed {
    pub(super) fn new(memory: &Arc<Memory>, written: watch::Receiver<u64>) -> Self {
        let spare = Spare::new(memory);
        Self {
            places: spare.places(),
            pending: Mutex::new(Pending {
                unsent: HashMap::new(),
                spare,
                kept: 0,
                round: 1,
                end: false,
                closed: false,
            }),
            queued: Notify::new(),
            written,
            memory: Arc::clone(memory),
        }
    }

    /// Parks while the host refuses the room, and holds no lock meanwhile.
    pub(crate) async fn place(&self) -> Place {
        let promise = self
            .places
            .promise(1, |attempt| self.lock().promise(attempt))
            .await;
        Place(promise)
    }

    /// Queues that node `node_id` is cached, and returns the round
    /// [`Self::written`] waits for until the guardian has the node: 0 once
    /// the feed is closed.
    pub(crate) fn cached(&self, node_id: u64, place: Place) -> u64 {
        let Place(mut promise) = place;
        let mut pending = self.lock();
        if pending.closed {
            return 0;
        }
        if pending.spare.spend(&mut promise).is_err() {
            tracing::error!(
                node_id,
                "queuing cached node for guardian with an already spent place"
            );
            if pending.reserve_unaccounted(&self.memory).is_err() {
                tracing::error!(
                    node_id,
                    "unable to reserve guardian cache slot; node may remain cached if client exits"
                );
                return 0;
            }
        }
        let unsent = &mut pending.unsent;
        match unsent.get_mut(&node_id) {
            None => {
                let earlier = unsent.insert(node_id, Unsent::Cached);
                debug_assert!(earlier.is_none(), "a node has one entry");
            }
            Some(forgot @ Unsent::Forgot) => *forgot = Unsent::ForgotThenCached,
            Some(Unsent::Cached | Unsent::ForgotThenCached) => {}
        }
        let round = pending.round;
        drop(pending);
        self.queued.notify_one();
        round
    }

    /// Queues that node `node_id` is forgotten. A cached message of the node
    /// still unsent is taken back instead, and its room freed.
    pub(crate) fn forgot(&self, node_id: u64) {
        let mut pending = self.lock();
        if pending.closed {
            return;
        }
        match pending.unsent.get_mut(&node_id) {
            Some(Unsent::Cached) => {
                let taken_back = pending.unsent.remove(&node_id);
                debug_assert_eq!(taken_back, Some(Unsent::Cached));
                pending.credit();
            }
            Some(cached_again @ Unsent::ForgotThenCached) => *cached_again = Unsent::Forgot,
            Some(Unsent::Forgot) => {}
            None => pending.queue_forgot(node_id, &self.memory),
        }
        drop(pending);
        self.queued.notify_one();
    }

    /// Closes the feed with [`Event::End`] after every message queued.
    pub(crate) fn end(&self) {
        let mut pending = self.lock();
        pending.end = !pending.closed;
        pending.closed = true;
        drop(pending);
        self.queued.notify_one();
    }

    /// The writer sends what was queued before, and then closes the socket.
    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.queued.notify_one();
    }

    pub(crate) async fn written(&self, round: u64) {
        let mut written = self.written.clone();
        if written.wait_for(|written| *written >= round).await.is_err() {
            tracing::debug!("the writer of the feed stopped before the message was sent");
        }
    }

    /// Takes every message queued, which parks while the host refuses the
    /// room of their wires, and holds no lock meanwhile.
    pub(super) async fn drain(&self) -> Round {
        self.memory
            .obtain(|attempt| {
                let mut pending = self.lock();
                let count = pending
                    .unsent
                    .iter()
                    .map(|(&node_id, unsent)| unsent.events(node_id).count())
                    .sum::<usize>()
                    + usize::from(pending.end);
                let mut wires = attempt.reserved::<Wire>(count)?;
                let Pending {
                    unsent,
                    kept,
                    round,
                    end,
                    closed,
                    ..
                } = &mut *pending;
                for (node_id, unsent) in unsent.drain() {
                    *kept += usize::from(unsent.leaves_cached());
                    wires.extend(unsent.events(node_id).map(Wire::from));
                }
                if std::mem::take(end) {
                    wires.push(Wire::from(Event::End));
                }
                let number = *round;
                *round += 1;
                let last = *closed;
                pending.shrink();
                Ok(Round {
                    wires,
                    number,
                    last,
                })
            })
            .await
    }

    pub(super) async fn queued(&self) {
        self.queued.notified().await;
    }

    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use tokio::runtime::Handle;
    use voidport_tasks::Tasks;

    use super::*;
    use crate::guardian::{Unstarted, receive};

    #[tokio::test]
    async fn a_node_forgotten_before_its_cached_message_went_out_is_sent_neither() {
        let Unstarted {
            feed,
            writer,
            theirs,
        } = Unstarted::new(&Memory::host()).expect("a feed");
        let (seven, eight) = (feed.place().await, feed.place().await);
        let round = feed.cached(7, seven);
        feed.forgot(7);
        assert_eq!(feed.cached(8, eight), round, "one round carries both nodes");
        assert_eq!(
            feed.lock().unsent.len(),
            1,
            "the forget took the cached message back"
        );
        let writing = Tasks::new("the test");
        writer.start(&writing, &Handle::current());
        feed.written(round).await;
        assert!(feed.lock().unsent.is_empty(), "the round took every entry");
        feed.close();
        feed.written(u64::MAX).await;
        let told: Vec<Event> =
            std::iter::from_fn(|| receive(&theirs).expect("a message")).collect();
        assert_eq!(told, [Event::Cached(8)]);
        writing.join().await;
    }

    #[tokio::test]
    async fn a_node_forgotten_and_cached_again_before_the_round_is_sent_both_in_order() {
        let Unstarted {
            feed,
            writer,
            theirs,
        } = Unstarted::new(&Memory::host()).expect("a feed");
        let writing = Tasks::new("the test");
        writer.start(&writing, &Handle::current());
        let first = feed.cached(7, feed.place().await);
        feed.written(first).await;
        feed.forgot(7);
        let again = feed.cached(7, feed.place().await);
        feed.forgot(7);
        feed.end();
        feed.written(again).await;
        feed.written(u64::MAX).await;
        let told: Vec<Event> =
            std::iter::from_fn(|| receive(&theirs).expect("a message")).collect();
        assert_eq!(told, [Event::Cached(7), Event::Forgot(7), Event::End]);
        writing.join().await;
    }
}

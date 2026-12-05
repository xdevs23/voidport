//! A forget is bound to the session that was serving when it was queued, since
//! only that session counted the lookups it gives back. The forgets wait in
//! one table per session, one entry per node, so a node forgotten again before
//! its forget went out adds its lookups to the entry, and the table grows with
//! the nodes forgotten, never with the forgets. The table of a session that
//! ended is dropped as soon as a forget of a later session comes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::Notify;
use voidport_memory::{Attempt, Memory, Refused};

use super::connection::Forget;
use super::{Caller, Client};

#[derive(Debug)]
pub(super) struct PendingForgets {
    table: Mutex<Table>,
    queued: Notify,
    memory: Arc<Memory>,
}

/// The forgets of one session, in the order their nodes were first forgotten.
#[derive(Debug, Default)]
struct Table {
    generation: u64,
    forgets: Vec<Forget>,
    /// Where the entry of each node is in `forgets`.
    at: HashMap<u64, usize>,
}

impl Table {
    fn of(generation: u64) -> Self {
        Self {
            generation,
            ..Self::default()
        }
    }

    /// `false` for a forget of another session, which is dropped.
    fn add(
        &mut self,
        attempt: &Attempt<'_>,
        generation: u64,
        forget: Forget,
    ) -> Result<bool, Refused> {
        if generation != self.generation {
            return Ok(false);
        }
        let Self { forgets, at, .. } = self;
        if let Some(held) = at
            .get(&forget.node_id)
            .and_then(|&place| forgets.get_mut(place))
        {
            held.nlookup = held.nlookup.saturating_add(forget.nlookup);
            return Ok(true);
        }
        attempt.reserve(forgets, 1)?;
        attempt.reserve(at, 1)?;
        let earlier = at.insert(forget.node_id, forgets.len());
        debug_assert!(earlier.is_none(), "a node has one entry");
        forgets.push(forget);
        Ok(true)
    }
}

impl PendingForgets {
    pub(super) fn new(memory: &Arc<Memory>) -> Self {
        Self {
            table: Mutex::default(),
            queued: Notify::new(),
            memory: Arc::clone(memory),
        }
    }

    /// Parks the calling thread while the memory refuses room for a node that
    /// has no entry yet, and holds no lock while it is parked.
    pub(super) fn queue(&self, generation: u64, forget: Forget) {
        let ended = {
            let mut table = self.lock();
            (generation > table.generation)
                .then(|| std::mem::replace(&mut *table, Table::of(generation)))
        };
        if let Some(ended) = ended {
            drop(ended);
            self.memory.wake();
        }
        let added = self
            .memory
            .obtain_blocking(|attempt| self.lock().add(attempt, generation, forget));
        if added {
            self.queued.notify_one();
        }
    }

    /// Every forget queued so far, in a table of its own: the memory it holds
    /// goes back once the caller drops it.
    fn take(&self) -> Option<Table> {
        let mut table = self.lock();
        if table.forgets.is_empty() {
            return None;
        }
        let generation = table.generation;
        Some(std::mem::replace(&mut *table, Table::of(generation)))
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Client {
    /// A mount with no session installed drops the forget, since it names a
    /// node that died with the session. Parks the calling thread as
    /// [`PendingForgets::queue`] does.
    pub fn queue_forget(&self, caller: Caller, node_id: u64, nlookup: u64) {
        let Some(generation) = self.current().map(|pool| pool.generation()) else {
            return;
        };
        self.forgets.queue(
            generation,
            Forget {
                caller,
                node_id,
                nlookup,
            },
        );
    }
}

/// Each pass sends every forget queued since the last one, so the rate grows
/// with the backlog, and the forgets of one session go out in order over one
/// connection at a time.
pub(super) async fn send_queued(client: Weak<Client>, pending: Arc<PendingForgets>) {
    loop {
        pending.queued.notified().await;
        let Some(client) = client.upgrade() else {
            return;
        };
        while let Some(sent) = pending.take() {
            client.forget_within(sent.generation, &sent.forgets).await;
            drop(sent);
            pending.memory.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use voidport_test_alloc::Scope;
    use voidport_test_host::alone_on_a_runtime;

    use super::*;
    use crate::client::tests::RefusingMemory;

    fn forget(node_id: u64, nlookup: u64) -> Forget {
        Forget {
            caller: Caller::default(),
            node_id,
            nlookup,
        }
    }

    fn lookups(table: &Table) -> Vec<(u64, u64)> {
        table
            .forgets
            .iter()
            .map(|forget| (forget.node_id, forget.nlookup))
            .collect()
    }

    #[test]
    fn a_node_forgotten_twice_before_its_forget_went_out_is_sent_once_with_both_counts() {
        let pending = PendingForgets::new(&Memory::host());
        pending.queue(1, forget(5, 1));
        pending.queue(1, forget(6, 2));
        pending.queue(1, forget(5, 3));
        let sent = pending.take().expect("queued forgets");
        assert_eq!(sent.generation, 1);
        assert_eq!(lookups(&sent), [(5, 4), (6, 2)]);
        assert!(pending.take().is_none(), "the take emptied the table");
        pending.queue(1, forget(5, 1));
        let again = pending.take().expect("a forget queued after the take");
        assert_eq!(lookups(&again), [(5, 1)]);
    }

    #[test]
    fn a_forget_of_a_later_session_drops_the_forgets_of_the_ended_one() {
        let pending = PendingForgets::new(&Memory::host());
        pending.queue(1, forget(5, 1));
        pending.queue(2, forget(6, 1));
        pending.queue(1, forget(7, 1));
        let sent = pending.take().expect("queued forgets");
        assert_eq!(sent.generation, 2);
        assert_eq!(lookups(&sent), [(6, 1)]);
        assert!(pending.take().is_none());
    }

    #[test]
    fn a_refused_entry_parks_the_queueing_thread_until_a_wake() {
        alone_on_a_runtime(async || {
            let refusing = RefusingMemory::first_growth_of_vec::<Forget>();
            let pending = Arc::new(PendingForgets::new(&refusing.memory));
            pending.queue(1, forget(5, 1));
            let sent = pending.take().expect("queued while nothing was refused");
            Scope::leave_current_thread();
            refusing.refuse();
            let queueing = tokio::task::spawn_blocking({
                let pending = Arc::clone(&pending);
                let scope = refusing.scope();
                move || {
                    scope.enlist_current_thread();
                    pending.queue(1, forget(6, 1));
                }
            });
            let parked = refusing.until_parked().await;
            let queued_while_parked = pending.take();
            let unlocked_while_parked = pending.table.try_lock().is_ok();
            drop(sent);
            refusing.lift();
            assert_eq!(parked, 1, "the forget parks");
            assert!(
                queued_while_parked.is_none(),
                "the parked forget is not queued"
            );
            assert!(unlocked_while_parked, "no lock is held while parked");
            queueing.await.expect("the queueing thread returns");
            let queued = pending.take().expect("the forget queued after the wake");
            assert_eq!(lookups(&queued), [(6, 1)]);
        });
    }
}

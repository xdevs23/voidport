use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::io::Errno;
use voidport_control::SessionSummary;
use voidport_memory::Memory;
use voidport_proto::ops::handshake::RemovedNames;

use super::node::Removal;
use super::session::Session;
use super::unnamed::{HandedOver, Unnamed};

#[derive(Debug)]
pub struct Sessions {
    state: Mutex<State>,
    asking: Asking,
}

/// The sessions whose guest asked for removed names, read by every removal
/// without the registry lock: the count first, and the list, replaced whole on
/// every change, only where it is not zero.
#[derive(Debug, Default)]
struct Asking {
    count: AtomicUsize,
    list: Mutex<Arc<[Arc<Session>]>>,
}

impl Asking {
    fn add(&self, session: &Arc<Session>) {
        let mut list = self.locked();
        *list = list.iter().cloned().chain([Arc::clone(session)]).collect();
        self.count.store(list.len(), Ordering::Release);
    }

    /// The caller drops what comes back outside every lock.
    fn remove(&self, id: u64) -> Arc<[Arc<Session>]> {
        let mut list = self.locked();
        let kept: Arc<[Arc<Session>]> = list
            .iter()
            .filter(|session| session.id() != id)
            .cloned()
            .collect();
        self.count.store(kept.len(), Ordering::Release);
        std::mem::replace(&mut *list, kept)
    }

    fn locked(&self) -> MutexGuard<'_, Arc<[Arc<Session>]>> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug, Default)]
struct State {
    next_id: u64,
    live: HashMap<u64, Arc<Session>>,
}

impl Sessions {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            asking: Asking::default(),
        })
    }

    pub fn next_id(&self) -> Result<u64, Errno> {
        let mut state = self.locked();
        state.next_id = id_after(state.next_id)?;
        Ok(state.next_id)
    }

    /// Room for it in the map is reserved under the registry lock with a
    /// reservation that fails instead of aborting, through `memory`, which
    /// parks a refused attempt outside the lock and tries again whenever this
    /// process releases memory. A caller that stops waiting drops what was
    /// registered so far with the registration it never received.
    pub async fn register(
        self: &Arc<Self>,
        session: Arc<Session>,
        memory: &Arc<Memory>,
    ) -> Registered {
        let id = session.id();
        let removed_names = session.removed_names();
        let registered = Registered {
            sessions: Arc::clone(self),
            id,
            removed_names,
        };
        if removed_names == RemovedNames::Asked {
            self.asking.add(&session);
        }
        memory
            .obtain(|attempt| {
                let mut state = self.locked();
                attempt.reserve(&mut state.live, 1)?;
                match state.live.entry(id) {
                    Entry::Vacant(vacant) => {
                        let _registered = vacant.insert(Arc::clone(&session));
                    }
                    Entry::Occupied(_) => tracing::error!(id, "a session id was registered twice"),
                }
                Ok(())
            })
            .await;
        registered
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<Arc<Session>> {
        self.locked().live.get(&id).map(Arc::clone)
    }

    /// A snapshot in the order of the session ids: a session that ends while
    /// the caller walks is kept alive by the reference in the snapshot instead
    /// of disappearing mid-walk.
    #[must_use]
    pub fn live(&self) -> Vec<Arc<Session>> {
        let mut live: Vec<Arc<Session>> = self.locked().live.values().map(Arc::clone).collect();
        live.sort_unstable_by_key(|session| session.id());
        live
    }

    /// `None` while no session asked, without taking a lock.
    #[must_use]
    pub fn asking(&self) -> Option<Arc<[Arc<Session>]>> {
        if self.asking.count.load(Ordering::Acquire) == 0 {
            return None;
        }
        Some(Arc::clone(&self.asking.locked()))
    }

    /// For a file whose last holder let go of its descriptor without a name
    /// left.
    pub fn tell_unnamed(&self, unnamed: Arc<Unnamed>) {
        let Some(asking) = self.asking() else {
            return;
        };
        let removal = Removal::Unnamed(unnamed);
        for session in asking.iter() {
            session.record_removal(&removal, None);
        }
    }

    /// In the order of the session ids.
    #[must_use]
    pub fn list(&self) -> Vec<SessionSummary> {
        let mut list: Vec<SessionSummary> = self
            .locked()
            .live
            .values()
            .map(|session| session.summary())
            .collect();
        list.sort_unstable_by_key(|summary| summary.id);
        list
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.locked().live.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Ignores poisoning: a panicking caller leaves the map and the counter
    /// consistent.
    fn locked(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub struct Registered {
    sessions: Arc<Sessions>,
    id: u64,
    removed_names: RemovedNames,
}

impl Registered {
    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for Registered {
    fn drop(&mut self) {
        let asked = (self.removed_names == RemovedNames::Asked)
            .then(|| self.sessions.asking.remove(self.id));
        let removed = self.sessions.locked().live.remove(&self.id);
        // Dropped with the locks released: the last reference tears the whole
        // session down, and every handshake and session list waits on the lock.
        drop((asked, removed));
    }
}

/// Runs on the lease thread, woken by each descriptor handed over.
pub async fn tell_handed_over(mut handed_over: HandedOver, sessions: Weak<Sessions>) {
    while let Some(unnamed) = handed_over.recv().await {
        let Some(sessions) = sessions.upgrade() else {
            return;
        };
        sessions.tell_unnamed(unnamed);
    }
}

pub(super) fn id_after(last: u64) -> Result<u64, Errno> {
    last.checked_add(1).ok_or(Errno::OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_start_at_one() {
        let sessions = Sessions::new();
        assert_eq!(sessions.next_id(), Ok(1));
        assert_eq!(sessions.next_id(), Ok(2));
    }

    #[test]
    fn the_session_counter_at_its_last_value_fails_with_eoverflow_and_stays_there() {
        let sessions = Sessions::new();
        sessions.locked().next_id = u64::MAX;
        assert_eq!(sessions.next_id(), Err(Errno::OVERFLOW));
        assert_eq!(sessions.locked().next_id, u64::MAX);
    }
}

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::io::Errno;
use voidport_control::SessionSummary;
use voidport_memory::Memory;
use voidport_proto::ops::handshake::RemovedNames;

use super::node::Removal;
use super::session::{RebindQueue, Session};
use super::unnamed::{HandedOver, Unnamed};

#[derive(Debug)]
pub struct Sessions {
    state: Mutex<State>,
    asking: Asking,
    pub(crate) rebinds: RebindQueue,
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
    /// Stored in id order so a walk can resume after one session without a
    /// snapshot allocation.
    live: Vec<Arc<Session>>,
}

impl State {
    fn find(&self, id: u64) -> Result<usize, usize> {
        self.live.binary_search_by_key(&id, |session| session.id())
    }

    fn after(&self, previous: Option<u64>) -> Option<Arc<Session>> {
        let at = previous.map_or(0, |id| {
            self.live.partition_point(|session| session.id() <= id)
        });
        self.live.get(at).map(Arc::clone)
    }
}

impl Sessions {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
            asking: Asking::default(),
            rebinds: RebindQueue::default(),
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
                if let Err(at) = state.find(id) {
                    state.live.insert(at, Arc::clone(&session));
                } else {
                    tracing::error!(id, "a session id was registered twice");
                }
                Ok(())
            })
            .await;
        registered
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<Arc<Session>> {
        let state = self.locked();
        let at = state.find(id).ok()?;
        Some(Arc::clone(&state.live[at]))
    }

    /// The highest session id present now, the boundary of one rebind.
    pub(crate) fn rebind_boundary(&self) -> u64 {
        self.locked().live.last().map_or(0, |session| session.id())
    }

    /// The next session in id order through `boundary`.
    pub(crate) fn after_through(
        &self,
        previous: Option<u64>,
        boundary: u64,
    ) -> Option<Arc<Session>> {
        self.locked()
            .after(previous)
            .filter(|session| session.id() <= boundary)
    }

    /// Calls `visit` in id order. Each session is referenced only while it is
    /// being visited. A session registered while the walk is in progress is
    /// visited when its id follows the last one; one removed before its turn is
    /// skipped. `visit` runs without the registry lock.
    pub fn walk(&self, mut visit: impl FnMut(&Arc<Session>)) {
        let mut previous = None;
        loop {
            let next = self.locked().after(previous);
            let Some(session) = next else {
                return;
            };
            previous = Some(session.id());
            visit(&session);
        }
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

    /// In the order of the session ids, in room reserved through `memory`.
    pub async fn list(&self, memory: &Arc<Memory>) -> Vec<SessionSummary> {
        let count = self.len();
        let mut list = Vec::new();
        memory
            .obtain(|attempt| attempt.reserve(&mut list, count))
            .await;
        let mut left = count;
        self.walk(|session| {
            if left > 0 {
                // Within the room reserved above, so this cannot allocate again.
                list.push(session.summary());
                left -= 1;
            }
        });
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
        let mut state = self.sessions.locked();
        let removed = state.find(self.id).ok().map(|at| state.live.remove(at));
        drop(state);
        // Dropped with the locks released: the last reference tears the whole
        // session down, and every handshake and session list waits on the lock.
        drop((asked, removed));
    }
}

/// Runs on the lease thread, woken by each descriptor handed over, until the
/// task is aborted or the sessions are gone.
pub async fn tell_handed_over(handed_over: HandedOver, sessions: Weak<Sessions>) {
    loop {
        let unnamed = handed_over.next().await;
        let Some(sessions) = sessions.upgrade() else {
            return;
        };
        sessions.tell_unnamed(Arc::new(unnamed));
    }
}

pub(super) fn id_after(last: u64) -> Result<u64, Errno> {
    last.checked_add(1).ok_or(Errno::OVERFLOW)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_walk_is_in_id_order_and_skips_a_session_removed_during_it() {
        use crate::data::conn::tests::harness::Plane;
        use crate::data::session::Link;

        let plane = Plane::start("sessions-walk");
        let (first, first_serving) = plane.mount().await;
        let (second, second_serving) = plane.mount().await;
        let (third, third_serving) = plane.mount().await;
        let sessions = plane.plane.sessions();
        let mut visited = Vec::new();
        sessions.walk(|session| visited.push(session.id()));
        assert_eq!(visited, [1, 2, 3]);

        let mut visited = Vec::new();
        sessions.walk(|session| {
            visited.push(session.id());
            if session.id() == 1 {
                let second = sessions.get(2).expect("the second session");
                drop(second.detach(&Link::new(1)));
            }
        });
        assert_eq!(visited, [1, 3]);

        for id in [1, 2, 3] {
            if let Some(session) = sessions.get(id) {
                session.end();
            }
        }
        drop((first, second, third));
        for serving in [first_serving, second_serving, third_serving] {
            serving.await.expect("the connection ended");
        }
    }

    #[tokio::test]
    async fn a_session_list_whose_allocation_fails_parks_until_a_wake() {
        use std::sync::atomic::AtomicBool;

        let refusing = Arc::new(AtomicBool::new(false));
        let memory = Memory::refusing({
            let refusing = Arc::clone(&refusing);
            move |ask| ask.is::<SessionSummary>() && refusing.load(Ordering::SeqCst)
        });
        let plane = crate::data::conn::tests::harness::Plane::start_with(
            "sessions-list-refused",
            Arc::clone(&memory),
        );
        let (client, serving) = plane.mount().await;
        let sessions = plane.plane.sessions();
        refusing.store(true, Ordering::SeqCst);
        let pressure = memory.pressure();
        let listing = tokio::spawn({
            let memory = Arc::clone(&memory);
            async move { sessions.list(&memory).await }
        });
        pressure.await;
        assert_eq!(memory.parked(), 1);

        refusing.store(false, Ordering::SeqCst);
        memory.wake();
        let list = listing.await.expect("joined");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, 1);
        drop(client);
        serving.await.expect("the connection ended");
    }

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

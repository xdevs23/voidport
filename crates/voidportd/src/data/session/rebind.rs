// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::io::Errno;
use voidport_memory::{Memory, Promise};

use super::Session;
use crate::data::node::Moves;
use crate::data::sessions::Sessions;

const PENDING: u8 = 0;
const COMPLETED: u8 = 1;
const CANCELLED: u8 = 2;

/// The host-order queue shared by every session of a registry. The host mutex
/// orders queue positions and host operations together. The queue itself is a
/// linked list, so extending it allocates only the `Arc` of its new record.
#[derive(Debug, Default)]
pub(crate) struct RebindQueue {
    host: Mutex<()>,
    state: Mutex<Queue>,
    position: AtomicU64,
}

#[derive(Debug, Default)]
struct Queue {
    head: Option<Arc<Rebind>>,
    tail: Option<Arc<Rebind>>,
}

impl RebindQueue {
    /// The position a node admitted now must not precede.
    pub(crate) fn position(&self) -> u64 {
        self.position.load(Ordering::SeqCst)
    }

    fn enqueue(&self, rebind: &Arc<Rebind>, boundary: u64) {
        let position = self.position.fetch_add(1, Ordering::SeqCst) + 1;
        rebind.position.store(position, Ordering::SeqCst);
        rebind.boundary.store(boundary, Ordering::SeqCst);
        let mut state = locked(&self.state);
        if let Some(tail) = &state.tail {
            *locked(&tail.next) = Some(Arc::clone(rebind));
        } else {
            state.head = Some(Arc::clone(rebind));
        }
        state.tail = Some(Arc::clone(rebind));
    }

    /// The first record still waiting for completion, after removing finished
    /// and cancelled records from the front.
    fn head(&self) -> Option<Arc<Rebind>> {
        let mut state = locked(&self.state);
        loop {
            let head = Arc::clone(state.head.as_ref()?);
            if head.status.load(Ordering::SeqCst) == PENDING {
                return Some(head);
            }
            let next = locked(&head.next).clone();
            if next.is_none() {
                state.tail = None;
            }
            state.head = next;
        }
    }
}

/// The deferred completion of one successful host operation. It owns the
/// origin even if that session leaves the registry.
#[derive(Debug)]
pub struct Rebind {
    sessions: Weak<Sessions>,
    origin: Arc<Session>,
    memory: Arc<Memory>,
    moves: Moves,
    position: AtomicU64,
    boundary: AtomicU64,
    status: AtomicU8,
    next: Mutex<Option<Arc<Rebind>>>,
    completion: tokio::sync::Mutex<Completion>,
}

impl Rebind {
    pub(super) fn new(origin: Arc<Session>, moves: Moves, rekey: Option<Promise>) -> Self {
        let sessions = origin.peers.clone();
        let memory = Arc::clone(origin.nodes().memory());
        Self {
            sessions,
            origin,
            memory,
            moves,
            position: AtomicU64::new(0),
            boundary: AtomicU64::new(0),
            status: AtomicU8::new(PENDING),
            next: Mutex::new(None),
            completion: tokio::sync::Mutex::new(Completion {
                rekey,
                ..Completion::default()
            }),
        }
    }

    /// Assigns the queue position and runs `host` in the same critical section.
    /// A failed host operation cancels the position; a successful one is never
    /// repeated for allocation retries.
    pub fn run_host(self, host: impl FnOnce() -> Result<(), Errno>) -> Result<Arc<Self>, Errno> {
        // `Arc::new` cannot return an allocation error, so a refusal of the
        // record aborts the process.
        let this = Arc::new(self);
        let result = if let Some(registry) = this.sessions.upgrade() {
            let _ordered = locked(&registry.rebinds.host);
            registry.rebinds.enqueue(&this, registry.rebind_boundary());
            host()
        } else {
            this.position.store(u64::MAX, Ordering::SeqCst);
            host()
        };
        if let Err(error) = result {
            this.cancel();
            return Err(error);
        }
        Ok(this)
    }

    fn cancel(&self) {
        self.status.store(CANCELLED, Ordering::SeqCst);
        if let Some(registry) = self.sessions.upgrade() {
            let _next = registry.rebinds.head();
        }
    }

    fn position(&self) -> u64 {
        self.position.load(Ordering::SeqCst)
    }

    /// Completes earlier records before this one. Any finisher can resume a
    /// record whose earlier finisher was cancelled.
    pub async fn finish(self: Arc<Self>) {
        let Some(registry) = self.sessions.upgrade() else {
            self.complete().await;
            return;
        };
        loop {
            let Some(head) = registry.rebinds.head() else {
                return;
            };
            let position = head.position();
            if position > self.position() {
                return;
            }
            head.complete().await;
            if position == self.position() {
                let _next = registry.rebinds.head();
                return;
            }
        }
    }

    async fn complete(&self) {
        if self.status.load(Ordering::SeqCst) != PENDING {
            return;
        }
        let mut completion = self.completion.lock().await;
        if self.status.load(Ordering::SeqCst) != PENDING {
            return;
        }
        if !completion.records_done {
            self.memory
                .obtain(|attempt| {
                    self.origin
                        .records
                        .relocate(attempt, self.moves.as_slice())?;
                    completion.records_done = true;
                    Ok(())
                })
                .await;
        }
        if !completion.origin_done {
            self.rebind_session(&mut completion, &self.origin).await;
        }
        if let Some(registry) = self.sessions.upgrade() {
            let boundary = self.boundary.load(Ordering::SeqCst);
            while let Some(session) = registry.after_through(completion.last_peer, boundary) {
                if session.id() == self.origin.id() {
                    completion.last_peer = Some(session.id());
                    continue;
                }
                self.rebind_session(&mut completion, &session).await;
            }
        }
        self.status.store(COMPLETED, Ordering::SeqCst);
    }

    async fn rebind_session(&self, completion: &mut Completion, session: &Arc<Session>) {
        let position = self.position();
        if completion.table.is_none() {
            completion.table =
                Some(TableProgress {
                    room: Some(completion.rekey.take().unwrap_or_else(|| {
                        session.node_places.take(0).expect("zero places are free")
                    })),
                    ..TableProgress::default()
                });
        }
        let table = completion.table.as_mut().expect("the current table");
        if session.name == self.origin.name {
            self.place_moved(table, session, position).await;
        }
        self.rebind_paths(table, session, position).await;
        completion.table = None;
        if Arc::ptr_eq(session, &self.origin) {
            completion.origin_done = true;
        } else {
            completion.last_peer = Some(session.id());
        }
    }

    async fn place_moved(&self, table: &mut TableProgress, session: &Arc<Session>, position: u64) {
        if !self.moves.has_placements() {
            table.placed = true;
            return;
        }
        let memory = Arc::clone(&self.memory);
        memory
            .obtain(|attempt| {
                let mut nodes = session.nodes();
                loop {
                    let needed = if table.placed {
                        nodes.moving_keys(position)
                    } else {
                        nodes.rekeys_needed(&self.moves, position)
                    };
                    let room = table.room.get_or_insert_with(|| {
                        session.node_places.take(0).expect("zero places are free")
                    });
                    nodes.top_up(attempt, needed, room)?;
                    let room = table.room.take().expect("the table has its promise");
                    if table.placed {
                        nodes.finish_moved_keys(room);
                    } else {
                        nodes.place_moved(&self.moves, position, room);
                        table.placed = true;
                    }
                    if nodes.moving_keys(position) == 0 {
                        return Ok(());
                    }
                }
            })
            .await;
    }

    async fn rebind_paths(&self, table: &mut TableProgress, session: &Arc<Session>, position: u64) {
        if !table.listed {
            self.memory
                .obtain(|attempt| {
                    session
                        .nodes()
                        .rebind_ids(&self.moves, position, attempt, &mut table.ids)?;
                    table.listed = true;
                    Ok(())
                })
                .await;
        }
        while let Some(&id) = table.ids.get(table.next) {
            self.memory
                .obtain(|attempt| {
                    session
                        .nodes()
                        .rebind_node(id, &self.moves, position, attempt)?;
                    table.next += 1;
                    Ok(())
                })
                .await;
        }
    }
}

#[derive(Debug, Default)]
struct Completion {
    records_done: bool,
    origin_done: bool,
    last_peer: Option<u64>,
    rekey: Option<Promise>,
    table: Option<TableProgress>,
}

#[derive(Debug, Default)]
struct TableProgress {
    room: Option<Promise>,
    placed: bool,
    listed: bool,
    ids: Vec<u64>,
    next: usize,
}

/// Rekey room a rename could not reserve on its pool thread.
#[derive(Debug)]
pub struct RekeyWanted {
    sessions: Weak<Sessions>,
    session: u64,
    room: Mutex<Option<Promise>>,
    places: usize,
}

impl RekeyWanted {
    pub(super) fn new(
        sessions: Weak<Sessions>,
        session: u64,
        room: Promise,
        places: usize,
    ) -> Self {
        Self {
            sessions,
            session,
            room: Mutex::new(Some(room)),
            places,
        }
    }

    pub async fn obtain(&self) -> Option<Promise> {
        let mut room = locked(&self.room).take()?;
        let sessions = self.sessions.upgrade()?;
        let session = sessions.get(self.session)?;
        let more = session.promise_nodes(self.places).await;
        room.join(more);
        Some(room)
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

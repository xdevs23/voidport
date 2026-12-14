use std::future::Future;
use std::ops::Deref;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use tokio::sync::Notify;
use voidport_memory::{Attempt, Buffer, Memory, Refused};
use voidport_session::Instant;
use voidport_session::handshake::Failure;
use voidport_session::pool::{
    Cell, Cells, DialFailed, Install, Joined, Loss, Next, Open, Place, Remaining, Renewal, Retire,
    Subscription, Take, Taking, Unsubscribed,
};
use voidport_session::settling::AfterLoss;
use voidport_session::table::{AllocationRefused, InvariantError};
use voidport_tasks::Tasks;

use super::connection::parked::{Release, StreamEnd};
use super::connection::{Connection, Established, Forgotten, Replies, read_replies};
use super::storage::{Grown, retry_with_room};
use super::{Client, Death, Target};

mod requests;
pub(crate) use requests::{Acknowledged, Counted};
#[cfg(test)]
pub(crate) mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ended;

type Core = voidport_session::pool::Pool<Arc<Connection>, Storage>;

#[derive(Debug)]
struct Storage(Grown<Cell<Arc<Connection>>>);

impl Cells<Arc<Connection>> for Storage {
    fn cells(&self) -> &[Cell<Arc<Connection>>] {
        self.0.cells()
    }

    fn cells_mut(&mut self) -> &mut [Cell<Arc<Connection>>] {
        self.0.cells_mut()
    }
}

impl Storage {
    fn grow(&mut self, attempt: &Attempt<'_>, len: usize) -> Result<(), AllocationRefused> {
        self.0.grow(attempt, len, Cell::vacant)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connections {
    pub pooled: usize,
    pub subscribed: bool,
}

#[derive(Debug)]
pub struct Pool {
    generation: u64,
    token: Buffer,
    target: Arc<Target>,
    client: Weak<Client>,
    runtime: tokio::runtime::Handle,
    memory: Arc<Memory>,
    origin: tokio::time::Instant,
    state: Mutex<Core>,
    changed: Notify,
    tasks: Tasks,
    replied: AtomicBool,
}

#[derive(Clone, Debug)]
pub struct Placed {
    connection: Arc<Connection>,
    place: Place,
}

impl From<Open<'_, Arc<Connection>>> for Placed {
    fn from(open: Open<'_, Arc<Connection>>) -> Self {
        Self {
            connection: Arc::clone(open.connection),
            place: open.place,
        }
    }
}

impl Placed {
    pub(crate) fn connection(&self) -> &Arc<Connection> {
        &self.connection
    }
}

impl Deref for Placed {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.connection
    }
}

#[derive(Debug)]
pub struct Checkout {
    pool: Arc<Pool>,
    placed: Placed,
    reported: bool,
}

impl Checkout {
    pub fn give_back(mut self) -> Arc<Connection> {
        self.reported = true;
        self.pool.returned(&self.placed);
        Arc::clone(&self.placed.connection)
    }

    pub fn lost(&self) {
        self.pool.lost(&self.placed);
    }

    fn into_subscribed(mut self) -> Placed {
        self.reported = true;
        self.placed.clone()
    }
}

impl Release for Checkout {
    fn release(self: Box<Self>, ended: StreamEnd) {
        if ended == StreamEnd::Lost {
            self.lost();
        }
        self.pool.memory.wake();
        drop(self.give_back());
    }
}

impl Deref for Checkout {
    type Target = Placed;

    fn deref(&self) -> &Placed {
        &self.placed
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        if !self.reported {
            self.pool.departed(&self.placed);
        }
    }
}

#[derive(Debug)]
pub(crate) struct First {
    placed: Placed,
    reader: Replies,
    core: Core,
}

impl First {
    pub(crate) async fn new(established: Established, memory: &Arc<Memory>) -> Self {
        let Established { connection, reader } = established;
        let connection = Arc::new(connection);
        let (core, place) = memory
            .obtain(|attempt| {
                let storage = Storage(Grown::new(attempt.reserved(1)?, attempt.memory()));
                Core::first_with(
                    storage,
                    connection.id(),
                    Arc::clone(&connection),
                    |storage, len| storage.grow(attempt, len),
                )
                .map_err(|AllocationRefused| Refused)
            })
            .await;
        Self {
            placed: Placed { connection, place },
            reader,
            core,
        }
    }
}

#[derive(Debug)]
#[must_use = "nothing reads the first connection until it is watched"]
pub(crate) struct Unwatched {
    pool: Arc<Pool>,
    placed: Placed,
    reader: Replies,
}

impl Unwatched {
    pub(crate) fn watch(self) {
        self.pool.watch(self.placed, self.reader);
    }
}

impl Pool {
    pub(crate) fn open(
        client: Weak<Client>,
        target: Arc<Target>,
        generation: u64,
        token: Buffer,
        memory: Arc<Memory>,
        runtime: tokio::runtime::Handle,
        first: First,
    ) -> (Arc<Self>, Unwatched) {
        let First {
            placed,
            reader,
            core,
        } = first;
        let pool = Arc::new(Self {
            generation,
            token,
            target,
            client,
            runtime,
            memory,
            origin: tokio::time::Instant::now(),
            state: Mutex::new(core),
            changed: Notify::new(),
            tasks: Tasks::new("a session"),
            replied: AtomicBool::new(false),
        });
        let unwatched = Unwatched {
            pool: Arc::clone(&pool),
            placed,
            reader,
        };
        (pool, unwatched)
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn memory(&self) -> &Arc<Memory> {
        &self.memory
    }

    #[must_use]
    pub fn connections(&self) -> Connections {
        let state = self.lock();
        Connections {
            pooled: state.connections(),
            subscribed: state.subscribed().is_some(),
        }
    }

    #[must_use]
    pub fn subscribed_id(&self) -> Option<u64> {
        self.lock().subscribed().map(|open| open.connection.id())
    }

    pub async fn take(self: &Arc<Self>) -> Result<Checkout, Ended> {
        let mut taker = Taker {
            pool: self,
            taking: Taking::default(),
        };
        loop {
            let changed = self.changed.notified();
            let now = self.now();
            let next = match self.lock().take(&mut taker.taking, now) {
                Ok(Take::Idle(open)) => return Ok(self.checkout(open.into())),
                Ok(Take::Next(next)) => Ok(next),
                Err(broken) => Err(broken),
            };
            match next {
                Ok(Next::Dial) => {
                    let dial = DialInProgress { pool: self };
                    let (failure, reason) = match self.dial().await {
                        Ok(checkout) => return Ok(checkout),
                        Err(Dialed::Ended) => return Err(Ended),
                        Err(Dialed::Failed(failure, reason)) => (failure, reason),
                    };
                    let (now, seed) = (self.now(), voidport_session::backoff::entropy_seed());
                    let mut core = self.lock();
                    let ping = match core.dial_failed(&mut taker.taking, failure, now, seed) {
                        Ok(DialFailed::TakeAgain) => None,
                        Ok(DialFailed::Ping(subscribed)) => Some(Placed::from(subscribed)),
                        Ok(DialFailed::SessionEnds) => {
                            drop(core);
                            self.end(reason);
                            return Err(Ended);
                        }
                        Err(InvariantError) => {
                            drop(core);
                            self.inconsistent();
                            return Err(Ended);
                        }
                    };
                    drop(core);
                    drop(dial);
                    if let Some(subscribed) = ping {
                        self.spawn_ping(subscribed);
                    }
                }
                Ok(Next::Wait) => changed.await,
                Ok(Next::WaitForThePoolUntil(at) | Next::WaitUntil(at)) => {
                    let at = self.origin + at.as_duration();
                    tokio::select! {
                        () = changed => {}
                        () = tokio::time::sleep_until(at) => {}
                    }
                }
                Ok(Next::Ended) => return Err(Ended),
                Err(InvariantError) => {
                    self.inconsistent();
                    return Err(Ended);
                }
            }
        }
    }

    async fn join(&self, connection: &Arc<Connection>) -> Option<Place> {
        let joined = retry_with_room(&self.memory, |attempt| {
            let mut state = self.lock();
            match state.join_with(connection.id(), Arc::clone(connection), |storage, len| {
                storage.grow(attempt, len)
            }) {
                Ok(Joined::Added(place)) => Ok(Ok(Some(place))),
                Ok(Joined::Ended) => Ok(Ok(None)),
                Ok(Joined::NoRoom { .. }) => Err(AllocationRefused),
                Err(error) => Ok(Err(error)),
            }
        })
        .await;
        joined.unwrap_or_else(|InvariantError| {
            self.inconsistent();
            None
        })
    }

    async fn dial(self: &Arc<Self>) -> Result<Checkout, Dialed> {
        let joined = Connection::join(&self.target, &self.token, self.generation, &self.memory);
        let established = match joined.await {
            Ok(established) => established,
            Err(error) => {
                tracing::debug!(%error, "a connection could not join the session");
                let (failure, reason) = super::connect_failure(&error);
                return Err(Dialed::Failed(failure, reason));
            }
        };
        let Established { connection, reader } = established;
        let connection = Arc::new(connection);
        let Some(place) = self.join(&connection).await else {
            connection.bury(Death::Closed);
            return Err(Dialed::Ended);
        };
        let placed = Placed { connection, place };
        self.watch(placed.clone(), reader);
        self.changed.notify_waiters();
        Ok(self.checkout(placed))
    }

    pub(crate) fn renewed(&self, renewal: Renewal) {
        self.lock().renewed(renewal);
        self.close_idle();
    }

    fn close_idle(&self) {
        loop {
            let idle = self
                .lock()
                .idle_to_close()
                .map(|open| open.map(|open| Arc::clone(open.connection)));
            match idle {
                Ok(Some(connection)) => connection.bury(Death::Closed),
                Ok(None) => return,
                Err(InvariantError) => return self.inconsistent(),
            }
        }
    }

    fn checkout(self: &Arc<Self>, placed: Placed) -> Checkout {
        Checkout {
            pool: Arc::clone(self),
            placed,
            reported: false,
        }
    }

    fn returned(self: &Arc<Self>, placed: &Placed) {
        let given = {
            let mut state = self.lock();
            state
                .give_back(placed.place)
                .and_then(|()| state.take_retire())
        };
        self.retire_if(given);
        self.changed.notify_waiters();
        self.close_idle();
    }

    fn departed(self: &Arc<Self>, placed: &Placed) {
        let departed = {
            let mut state = self.lock();
            state
                .departed(placed.place)
                .and_then(|()| state.take_retire())
        };
        self.retire_if(departed);
    }

    fn retire_if(self: &Arc<Self>, verdict: Result<Option<Retire>, InvariantError>) {
        match verdict {
            Ok(Some(retire)) => self.spawn_retire(retire),
            Ok(None) => {}
            Err(InvariantError) => self.inconsistent(),
        }
    }

    pub fn lost(self: &Arc<Self>, placed: &Placed) {
        let connection = &placed.connection;
        let reason = connection
            .death()
            .unwrap_or_else(|| Death::Transport("the connection ended".to_owned()));
        connection.bury(reason.clone());
        let (forgets, loss, retire) = {
            let mut state = self.lock();
            let forgets = connection.take_forgets();
            let loss = state.lost(placed.place, forgets.len());
            let retire = match loss {
                Ok(
                    Loss::Left {
                        remaining: Remaining::Retire,
                    }
                    | Loss::SubscriptionEnded {
                        remaining: Remaining::Retire,
                    },
                ) => state.take_retire(),
                _ => Ok(None),
            };
            (forgets, loss, retire)
        };
        let remaining = match loss {
            Ok(Loss::Handled) => return,
            Ok(Loss::SessionEnds) => return self.end(reason),
            Ok(Loss::Left { remaining }) => remaining,
            Ok(Loss::SubscriptionEnded { remaining }) => {
                if let Some(client) = self.client.upgrade() {
                    client.touch();
                }
                remaining
            }
            Err(InvariantError) => return self.inconsistent(),
        };
        self.changed.notify_waiters();
        match remaining {
            Remaining::Nothing => {}
            Remaining::Forgets => self.spawn_settle_forgets(placed, forgets),
            Remaining::Retire => self.retire_if(retire),
        }
    }

    fn spawn_settle_forgets(self: &Arc<Self>, placed: &Placed, forgets: Vec<Forgotten>) {
        let pool = Arc::clone(self);
        let place = placed.place;
        let lost_id = placed.id();
        self.spawn(async move {
            pool.settle_forgets(lost_id, forgets).await;
            let settled = {
                let mut state = pool.lock();
                state
                    .forgets_settled(place)
                    .and_then(|()| state.take_retire())
            };
            pool.retire_if(settled);
        });
    }

    fn end(&self, reason: Death) {
        self.close(&reason);
        if let Some(client) = self.client.upgrade() {
            client.session_lost(self.generation, reason);
        }
    }

    pub(crate) fn spawn(&self, work: impl Future<Output = ()> + Send + 'static) {
        self.tasks.spawn_on(work, &self.runtime);
    }

    pub(crate) fn close(&self, death: &Death) {
        self.tasks.abort_all();
        self.lock().end();
        self.changed.notify_waiters();
        loop {
            let next = self.lock().next_to_close();
            let Some(connection) = next else {
                return;
            };
            connection.bury(death.clone());
        }
    }

    fn inconsistent(&self) {
        tracing::error!("the records of the connection pool are inconsistent");
        self.end(Death::Local("inconsistent connection pool".to_owned()));
    }

    pub fn after_loss(&self, opcode: voidport_proto::opcode::Opcode) -> AfterLoss {
        self.lock().after_loss(opcode)
    }

    pub async fn subscription(self: &Arc<Self>) -> Result<Placed, Ended> {
        loop {
            let dead = match self.lock().subscription() {
                Subscription::Held(subscribed) => return Ok(subscribed.into()),
                Subscription::Dead(subscribed) => Some(Placed::from(subscribed)),
                Subscription::Vacant => None,
            };
            if let Some(dead) = dead {
                self.lost(&dead);
            }
            let connection = self.take().await?;
            let installed = self.lock().install(connection.place);
            match installed {
                Ok(Install::Installed) => return Ok(connection.into_subscribed()),
                Ok(Install::Again) => {
                    drop(connection.give_back());
                }
                Ok(Install::Ended) => return Err(Ended),
                Err(InvariantError) => {
                    self.inconsistent();
                    return Err(Ended);
                }
            }
        }
    }

    pub fn unsubscribed(&self, placed: &Placed) {
        let unsubscribed = self.lock().unsubscribed(placed.place);
        match unsubscribed {
            Ok(Unsubscribed::Returned | Unsubscribed::Leaving) => self.changed.notify_waiters(),
            Ok(Unsubscribed::Unchanged) => {}
            Err(InvariantError) => self.inconsistent(),
        }
    }

    #[must_use]
    pub fn subscribed(&self) -> Option<Placed> {
        self.lock().subscribed().map(Placed::from)
    }

    fn watch(self: &Arc<Self>, placed: Placed, reader: Replies) {
        let pool = Arc::downgrade(self);
        let session = Weak::clone(&pool);
        self.spawn(async move {
            let first_reply = move || {
                if let Some(pool) = session.upgrade() {
                    pool.record_reply();
                }
            };
            drop(read_replies(Arc::clone(&placed.connection), reader, first_reply).await);
            if let Some(pool) = pool.upgrade() {
                pool.lost(&placed);
            }
        });
    }

    fn record_reply(&self) {
        if !self.replied.swap(true, Ordering::Relaxed)
            && let Some(client) = self.client.upgrade()
        {
            client.session_replied(self.generation);
        }
    }

    fn now(&self) -> Instant {
        Instant::from_duration(self.origin.elapsed())
    }

    fn lock(&self) -> MutexGuard<'_, Core> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

enum Dialed {
    Failed(Failure, Death),
    Ended,
}

struct Taker<'a> {
    pool: &'a Pool,
    taking: Taking,
}

impl Drop for Taker<'_> {
    fn drop(&mut self) {
        let stopped = self.pool.lock().stop_taking(&mut self.taking);
        if stopped.is_err() {
            self.pool.inconsistent();
        }
    }
}

struct DialInProgress<'a> {
    pool: &'a Pool,
}

impl Drop for DialInProgress<'_> {
    fn drop(&mut self) {
        let ended = self.pool.lock().dial_ended();
        if ended.is_err() {
            self.pool.inconsistent();
        }
        self.pool.changed.notify_waiters();
    }
}

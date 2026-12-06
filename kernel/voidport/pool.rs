// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::aref::ARef;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, CondVarTimeoutResult, Mutex, MutexGuard};
use kernel::task::Task;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::handshake::Pings;
use voidport_session::handshake::Failure;
use voidport_session::pool::{
    self, Cell, DialFailed, GrowCells, Install, Joined, Loss, Next, Open, Place, Pooled, Remaining,
    Renewal, Retire, Subscription, Take, Taking, Unsubscribed,
};
use voidport_session::settling::AfterLoss;
use voidport_session::table::{AllocationRefused, InvariantError};
use voidport_session::time::{deadline_verdict, DeadlineVerdict};

use crate::clock::{now, timeout_of};
use crate::connection::{Connection, Death};
use crate::diag::warn_limited;
use crate::handshake::{Dial, Dialed, Token};
use crate::thread::Thread;

struct Cells(KVec<Cell<Arc<Connection>>>);

impl pool::Cells<Arc<Connection>> for Cells {
    fn cells(&self) -> &[Cell<Arc<Connection>>] {
        &self.0
    }

    fn cells_mut(&mut self) -> &mut [Cell<Arc<Connection>>] {
        &mut self.0
    }
}

impl GrowCells<Arc<Connection>> for Cells {
    fn grow(&mut self, len: usize) -> core::result::Result<(), AllocationRefused> {
        let more = len.saturating_sub(self.0.len());
        self.0
            .reserve(more, GFP_KERNEL)
            .map_err(|_| AllocationRefused)?;
        while self.0.len() < len {
            // The room was reserved above, so the push does not allocate.
            self.0
                .push(Cell::vacant(), GFP_KERNEL)
                .map_err(|_| AllocationRefused)?;
        }
        Ok(())
    }
}

impl Pooled for Connection {
    fn lives(&self) -> bool {
        self.death().is_none()
    }

    fn carried(&self) -> bool {
        Connection::carried(self)
    }

    fn pings(&self) -> Pings {
        Connection::pings(self)
    }
}

type Core = pool::Pool<Arc<Connection>, Cells>;

struct Shared {
    core: Core,
    /// The retires the core returned for lost connections, until the thread
    /// of the lost connection sends the retire of it. It has room for the
    /// retire of every connection in `unretired`, so the loss of a
    /// connection never allocates.
    retires: KVec<Retire>,
    /// How many connections joined the session whose thread has not taken
    /// their retire yet.
    unretired: usize,
    /// The connections that joined the session and were not lost yet, with
    /// room for the one that joins next, so a join never allocates.
    members: KVec<Arc<Connection>>,
    /// How many requests wait for a connection of the pool. While one does,
    /// every stream of a reply on a connection of the pool ends, so the
    /// connection comes back.
    reclaiming: usize,
    /// The protocol fault that ended the session. The threads of the other
    /// connections, which that end closed, may report their losses first.
    fault: Option<Death>,
    replied: bool,
    /// The death of the connections that an end of the session under the
    /// lock leaves open, which are buried once the lock is released.
    closing: Option<Death>,
}

impl Shared {
    fn make_room(&mut self) -> Result {
        let room = (self.unretired + 1).saturating_sub(self.retires.len());
        self.retires.reserve(room, GFP_KERNEL)?;
        Ok(self.members.reserve(1, GFP_KERNEL)?)
    }

    /// Records `connection`, which joined the session, in the room made
    /// before it joined.
    fn add_member(
        &mut self,
        connection: Arc<Connection>,
    ) -> core::result::Result<(), InvariantError> {
        self.members
            .push_within_capacity(connection)
            .map_err(|_| InvariantError)
    }

    /// Stores `retire` for the thread of its connection, in the room made
    /// when that connection joined.
    fn store(&mut self, retire: Retire) -> core::result::Result<(), InvariantError> {
        self.retires
            .push_within_capacity(retire)
            .map_err(|_| InvariantError)
    }
}

/// The lock of the record of a pool. The connections that an end of the
/// session under the lock leaves open are buried once the lock is released:
/// a burial may wait until the queue of the channel of its connection has
/// room for the close chain, while a request that ends on another connection
/// waits for this lock to give that connection back.
struct PoolGuard<'a> {
    guard: MutexGuard<'a, Shared>,
    /// Dropped after `guard`, so it buries with the lock released.
    burial: Burial<'a>,
}

impl core::ops::Deref for PoolGuard<'_> {
    type Target = Shared;

    fn deref(&self) -> &Shared {
        &self.guard
    }
}

impl core::ops::DerefMut for PoolGuard<'_> {
    fn deref_mut(&mut self) -> &mut Shared {
        &mut self.guard
    }
}

impl Drop for PoolGuard<'_> {
    fn drop(&mut self) {
        self.burial.death = self.guard.closing.take();
    }
}

/// Buries every connection that the end of the session left open with
/// `death`, once it is set, when it is dropped.
struct Burial<'a> {
    pool: &'a Pool,
    death: Option<Death>,
}

impl Drop for Burial<'_> {
    fn drop(&mut self) {
        if let Some(death) = self.death {
            self.pool
                .end_open_connections(|connection| connection.bury(death));
        }
    }
}

/// What a pool needs of the session whose connections it lends: a thread for
/// each dial, the dial of a connection that joins the session, and the reads
/// of that connection once it joined.
pub(crate) trait Joiner: Send + Sync + Sized + 'static {
    /// Runs `body` on a new thread of the session, which teardown cancels
    /// with `cancel` and joins.
    fn spawn_dial(
        &self,
        body: impl FnOnce(Arc<Self>) + Send + 'static,
        cancel: impl Fn() + Send + 'static,
    ) -> Result;

    fn dial_joining(&self, token: &Token) -> core::result::Result<Dialed<()>, Dial>;

    fn serve(this: Arc<Self>, pool: Arc<Pool>, member: Member);

    /// A connection joined the session, before its thread serves it.
    fn joined(&self);

    /// Writes a ping on `member`, and returns once it is answered or the
    /// connection ended.
    fn ping(&self, member: &Member);
}

#[derive(Clone)]
pub(crate) struct Member {
    pub(crate) connection: Arc<Connection>,
    pub(crate) place: Place,
}

impl From<Open<'_, Arc<Connection>>> for Member {
    fn from(open: Open<'_, Arc<Connection>>) -> Self {
        Self {
            connection: open.connection.clone(),
            place: open.place,
        }
    }
}

pub(crate) struct Lent<'a> {
    pool: &'a Pool,
    member: Member,
    left: bool,
}

impl Lent<'_> {
    pub(crate) fn connection(&self) -> &Arc<Connection> {
        &self.member.connection
    }

    /// Leaves the connection to its thread, which gives it back after the
    /// reply still owed on it.
    pub(crate) fn leave_to_thread(mut self) {
        self.left = true;
    }

    /// Leaves the connection to its thread, which feeds the stream of the
    /// reply on it and gives it back once the stream ended.
    pub(crate) fn leave_to_stream(mut self) -> StreamConnection {
        self.left = true;
        if self.pool.shared.lock().reclaiming == 0 {
            StreamConnection::Kept
        } else {
            StreamConnection::Reclaimed
        }
    }

    /// Keeps the connection lent until [`Pool::give_back`] gives `Member`
    /// back.
    pub(crate) fn into_member(mut self) -> Member {
        self.left = true;
        self.member.clone()
    }
}

impl Drop for Lent<'_> {
    fn drop(&mut self) {
        if !self.left {
            self.pool.give_back(&self.member);
        }
    }
}

/// A request that takes a connection of the pool. Once it ends, with a
/// connection or without, the core no longer counts it among the requests
/// that wait for one.
struct Taker<'a> {
    pool: &'a Pool,
    taking: Taking,
}

impl Drop for Taker<'_> {
    fn drop(&mut self) {
        let mut shared = self.pool.lock();
        let stopped = shared.core.stop_taking(&mut self.taking);
        self.pool.sound(&mut shared, stopped);
    }
}

/// What becomes of the connection that the stream of a reply holds.
#[must_use]
pub(crate) enum StreamConnection {
    /// The stream keeps it until the stream ends.
    Kept,
    /// A request waits for a connection of the pool, so the stream is to end
    /// at once and give the connection back.
    Reclaimed,
}

/// The wait of a request for a connection of the pool. Every stream that
/// holds a connection of the pool ends when the wait starts, and every stream
/// that a reply starts while it lasts ends at once
/// ([`Lent::leave_to_stream`]), so their connections come back.
struct Reclaim<'a> {
    pool: &'a Pool,
}

impl<'a> Reclaim<'a> {
    fn start(pool: &'a Pool, shared: &mut Shared) -> Self {
        shared.reclaiming += 1;
        for member in shared.members.iter() {
            member.reclaim_stream();
        }
        Self { pool }
    }
}

impl Drop for Reclaim<'_> {
    fn drop(&mut self) {
        self.pool.shared.lock().reclaiming -= 1;
    }
}

#[pin_data]
pub(crate) struct Pool {
    generation: u64,
    token: Token,
    #[pin]
    shared: Mutex<Shared>,
    /// Notified whenever the pool changes: a connection given back, lost or
    /// joined, and the end of the session.
    #[pin]
    changed: CondVar,
}

/// What became of a connection that joined the session.
enum Added {
    Lent(Place),
    /// The pool could not store it.
    NoRoom,
    Ended,
}

/// What became of a dial. The dials of the request so far go back to it in
/// each case.
enum Outcome {
    Joined(Member),
    /// None joined: the request tries again.
    Again,
    /// None joined: the kernel refused the dial a thread or memory, or the
    /// pool could not store the connection that joined.
    Refused,
}

enum Afterwards {
    Serve(Member),
    Ping(Member),
    Done,
}

/// One dial, shared by the request that waits for it and the thread that
/// makes it.
#[pin_data]
struct Dialing {
    #[pin]
    state: Mutex<DialState>,
    #[pin]
    done: CondVar,
}

struct DialState {
    taking: Taking,
    /// The thread that dials, while a signal can end its dial.
    task: Option<ARef<Task>>,
    outcome: Option<Outcome>,
    /// Whether the request stopped waiting, or teardown cancelled the dial.
    left: bool,
}

impl Dialing {
    fn cancel(&self) {
        let mut state = self.state.lock();
        state.left = true;
        if let Some(task) = &state.task {
            Thread::signal(task);
        }
        drop(state);
        self.done.notify_all();
    }
}

impl Pool {
    pub(crate) fn open(generation: u64, dialed: Dialed) -> Result<(Arc<Self>, Member)> {
        let connection = Connection::new(dialed.link, dialed.negotiated, generation)?;
        let (core, place) = Core::first(Cells(KVec::new()), connection.id(), connection.clone())
            .map_err(|_| ENOMEM)?;
        let retires = KVec::with_capacity(1, GFP_KERNEL)?;
        let mut members = KVec::new();
        members.push(connection.clone(), GFP_KERNEL)?;
        let pool = Arc::pin_init(
            pin_init!(Self {
                generation,
                token: dialed.token,
                shared <- new_mutex!(Shared {
                    core,
                    retires,
                    unretired: 1,
                    members,
                    reclaiming: 0,
                    fault: None,
                    replied: false,
                    closing: None,
                }, "voidport::pool"),
                changed <- new_condvar!("voidport::pool_changed"),
            }),
            GFP_KERNEL,
        )?;
        Ok((pool, Member { connection, place }))
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether the reply recorded is the first of the session.
    pub(crate) fn record_reply(&self) -> bool {
        !core::mem::replace(&mut self.shared.lock().replied, true)
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.shared.lock().core.is_ended()
    }

    /// What ended the session, as the loss of a connection with `death`
    /// reports it.
    pub(crate) fn ended_by(&self, death: Death) -> Death {
        self.shared.lock().fault.unwrap_or(death)
    }

    /// Lends a connection to a request: the one given back last, or one
    /// dialed for it, after waiting while the core returns wait. A dial the
    /// kernel refused a thread or memory holds the request back without
    /// failing it ([`Taking::dial_refused`]). From its first wait for a
    /// connection of the pool on, the request reclaims the connections that
    /// the streams of replies hold. `None` once the session ended.
    pub(crate) fn take<J: Joiner>(self: &Arc<Self>, joiner: &J) -> Result<Option<Lent<'_>>> {
        let mut taker = Taker {
            pool: self,
            taking: Taking::default(),
        };
        let mut reclaim = None;
        loop {
            let mut shared = self.lock();
            let taken = shared
                .core
                .take(&mut taker.taking, now())
                .map(|take| match take {
                    Take::Idle(open) => Ok(open.into()),
                    Take::Next(next) => Err(next),
                });
            let next = match self.sound(&mut shared, taken) {
                Some(Ok(member)) => return Ok(Some(self.lend(member))),
                Some(Err(next)) => next,
                None => return Ok(None),
            };
            match next {
                Next::Dial => {
                    drop(shared);
                    match self.dial(joiner, &mut taker.taking)? {
                        Outcome::Joined(member) => return Ok(Some(self.lend(member))),
                        Outcome::Again => {}
                        Outcome::Refused => {
                            taker.taking.dial_refused(now(), crate::random::seed());
                        }
                    }
                }
                Next::Wait | Next::WaitForThePoolUntil(_) if reclaim.is_none() => {
                    reclaim = Some(Reclaim::start(self, &mut shared));
                }
                Next::Wait => {
                    if self.changed.wait_interruptible(&mut shared.guard) {
                        return Err(ERESTARTSYS);
                    }
                }
                Next::WaitForThePoolUntil(at) | Next::WaitUntil(at) => {
                    if let DeadlineVerdict::Wait(remaining) = deadline_verdict(at, now()) {
                        let woke = self
                            .changed
                            .wait_interruptible_timeout(&mut shared.guard, timeout_of(remaining));
                        if matches!(woke, CondVarTimeoutResult::Signal { .. }) {
                            return Err(ERESTARTSYS);
                        }
                    }
                }
                Next::Ended => return Ok(None),
            }
        }
    }

    fn lend(&self, member: Member) -> Lent<'_> {
        Lent {
            pool: self,
            member,
            left: false,
        }
    }

    /// Starts the thread that dials a connection for the request `taking`,
    /// and waits until it joined, a signal ends the wait, or teardown
    /// cancels the dial. A dial that cannot start ends here and is returned
    /// as [`unstarted`] decides. A dial that started ends in its thread
    /// ([`join`]), also when the request no longer waits for it.
    ///
    /// `taking` moves to the thread while the request waits for it, and back
    /// on every way out, so the pool counts the request as waiting once.
    fn dial<J: Joiner>(self: &Arc<Self>, joiner: &J, taking: &mut Taking) -> Result<Outcome> {
        let dialing = Arc::pin_init(
            pin_init!(Dialing {
                state <- new_mutex!(DialState {
                    taking: Taking::default(),
                    task: None,
                    outcome: None,
                    left: false,
                }, "voidport::dialing"),
                done <- new_condvar!("voidport::dialed"),
            }),
            GFP_KERNEL,
        );
        let dialing = match dialing {
            Ok(dialing) => dialing,
            Err(error) => {
                self.dial_ended();
                return unstarted(error);
            }
        };
        dialing.state.lock().taking = core::mem::take(taking);
        let (pool, joining, cancelling) = (self.clone(), dialing.clone(), dialing.clone());
        let started = joiner.spawn_dial(
            move |joiner| join(joiner, pool, joining),
            move || cancelling.cancel(),
        );
        if let Err(error) = started {
            *taking = core::mem::take(&mut dialing.state.lock().taking);
            self.dial_ended();
            return unstarted(error);
        }
        let mut state = dialing.state.lock();
        loop {
            if let Some(outcome) = state.outcome.take() {
                *taking = core::mem::take(&mut state.taking);
                return Ok(outcome);
            }
            // Teardown ended the session before it cancelled the dial, which
            // the next take returns.
            if state.left {
                *taking = core::mem::take(&mut state.taking);
                return Ok(Outcome::Again);
            }
            if dialing.done.wait_interruptible(&mut state) && state.outcome.is_none() {
                state.left = true;
                *taking = core::mem::take(&mut state.taking);
                return Err(ERESTARTSYS);
            }
        }
    }

    /// Adds `connection`, which joined the session, lent to the request that
    /// dialed it. A connection the pool does not store is closed.
    fn add(&self, connection: &Arc<Connection>) -> Added {
        let mut shared = self.lock();
        let added = match shared.make_room() {
            Ok(()) => {
                let joined = shared.core.join(connection.id(), connection.clone());
                match self.sound(&mut shared, joined) {
                    Some(Joined::Added(place)) => Added::Lent(place),
                    Some(Joined::NoRoom { .. }) => Added::NoRoom,
                    Some(Joined::Ended) | None => Added::Ended,
                }
            }
            Err(_) => Added::NoRoom,
        };
        match added {
            Added::Lent(_) => {
                shared.unretired += 1;
                let recorded = shared.add_member(connection.clone());
                self.sound(&mut shared, recorded);
                drop(shared);
            }
            Added::NoRoom | Added::Ended => {
                drop(shared);
                connection.bury(Death::Closed);
            }
        }
        added
    }

    /// A dial of the request `taking` did not join, for `failure`. A failed
    /// join ends the session when the core returns that it does. Returns the
    /// subscribed connection to ping when the core returns one.
    fn dial_failed(&self, taking: &mut Taking, failure: Failure) -> Option<Member> {
        let mut shared = self.lock();
        let failed = shared
            .core
            .dial_failed(taking, failure, now(), crate::random::seed());
        let failed = match failed {
            Ok(DialFailed::TakeAgain) => Ok(None),
            Ok(DialFailed::Ping(open)) => Ok(Some(Member::from(open))),
            Ok(DialFailed::SessionEnds) => {
                self.close(&mut shared, Death::Closed);
                Ok(None)
            }
            Err(broken) => Err(broken),
        };
        self.sound(&mut shared, failed).flatten()
    }

    /// A dial that [`Pool::take`] started ended, whatever became of it, so a
    /// request that waits for the pool may dial now.
    fn dial_ended(&self) {
        let mut shared = self.lock();
        let ended = shared.core.dial_ended();
        self.sound(&mut shared, ended);
        drop(shared);
        self.changed.notify_all();
    }

    /// The window of the leases of the session was renewed as `renewal`
    /// answered, which may end the period that an idle connection stayed
    /// idle for.
    pub(crate) fn renewed(&self, renewal: Renewal) {
        self.lock().core.renewed(renewal);
        self.close_idle();
    }

    /// Closes every connection that the core finds no request needed for a
    /// while, with the lock of the pool released, and its thread reports its
    /// loss as that of any other.
    fn close_idle(&self) {
        loop {
            let mut shared = self.lock();
            let idle = shared
                .core
                .idle_to_close()
                .map(|open| open.map(|open| open.connection.clone()));
            let Some(Some(connection)) = self.sound(&mut shared, idle) else {
                return;
            };
            drop(shared);
            connection.bury(Death::Closed);
        }
    }

    /// The ping written on `member` ended, with an answer or without one.
    fn pinged(&self, member: &Member) {
        let mut shared = self.lock();
        let pinged = shared.core.pinged(member.place);
        if let Some(retire) = self.sound(&mut shared, pinged).flatten() {
            let stored = shared.store(retire);
            self.sound(&mut shared, stored);
        }
        drop(shared);
        self.changed.notify_all();
    }

    /// The connection of the subscription, which the pool does not lend to a
    /// request: the one installed, or one that the pool lends for it and
    /// installs. A connection whose subscription died is waited on until its
    /// thread reports the loss, which ends the subscription. `None` once the
    /// session ended.
    pub(crate) fn subscription<J: Joiner>(self: &Arc<Self>, joiner: &J) -> Result<Option<Member>> {
        loop {
            let mut shared = self.lock();
            loop {
                match shared.core.subscription() {
                    Subscription::Held(open) => return Ok(Some(open.into())),
                    Subscription::Dead(_) => {
                        if self.changed.wait_interruptible(&mut shared.guard) {
                            return Err(ERESTARTSYS);
                        }
                    }
                    Subscription::Vacant => break,
                }
            }
            drop(shared);
            let Some(lent) = self.take(joiner)? else {
                return Ok(None);
            };
            let mut shared = self.lock();
            let installed = shared.core.install(lent.member.place);
            let installed = self.sound(&mut shared, installed);
            drop(shared);
            match installed {
                Some(Install::Installed) => return Ok(Some(lent.into_member())),
                Some(Install::Again) => {}
                Some(Install::Ended) | None => return Ok(None),
            }
        }
    }

    /// The subscription was not made on `member`, which goes back to the
    /// pool.
    pub(crate) fn unsubscribed(&self, member: &Member) {
        let mut shared = self.lock();
        let unsubscribed = shared.core.unsubscribed(member.place);
        if let Some(Unsubscribed::Returned | Unsubscribed::Leaving) =
            self.sound(&mut shared, unsubscribed)
        {
            drop(shared);
            self.changed.notify_all();
        }
    }

    pub(crate) fn give_back(&self, member: &Member) {
        let mut shared = self.lock();
        let retire = shared.core.give_back(member.place);
        if let Some(retire) = self.sound(&mut shared, retire).flatten() {
            let stored = shared.store(retire);
            self.sound(&mut shared, stored);
        }
        drop(shared);
        self.changed.notify_all();
        self.close_idle();
    }

    /// Reports the loss of `member`, with `forgets` forgets written on it
    /// left for its thread to settle. A loss that ends the session closes every
    /// connection left. A protocol fault of the server ends the session, since
    /// a request sent again on another connection would meet the same fault,
    /// and the connection of the subscription would keep the session alive.
    pub(crate) fn lost(&self, member: &Member, forgets: usize) -> Loss {
        let death = member.connection.death();
        let mut shared = self.lock();
        shared
            .members
            .retain(|joined| !Arc::ptr_eq(joined, &member.connection));
        let loss = if let Some(fault @ Death::Protocol(_)) = death {
            if !shared.core.is_ended() {
                shared.fault.get_or_insert(fault);
            }
            Loss::SessionEnds
        } else {
            let loss = shared.core.lost(member.place, forgets);
            self.sound(&mut shared, loss).unwrap_or(Loss::Handled)
        };
        match loss {
            Loss::SessionEnds => self.close(&mut shared, Death::Closed),
            Loss::Left { remaining } | Loss::SubscriptionEnded { remaining } => {
                if let Remaining::Retire(retire) = remaining {
                    let stored = shared.store(retire);
                    self.sound(&mut shared, stored);
                }
                self.changed.notify_all();
            }
            Loss::Handled => {}
        }
        loss
    }

    pub(crate) fn forgets_settled(&self, member: &Member) {
        let mut shared = self.lock();
        let retire = shared.core.forgets_settled(member.place);
        if let Some(retire) = self.sound(&mut shared, retire).flatten() {
            let stored = shared.store(retire);
            self.sound(&mut shared, stored);
        }
    }

    /// How a request of `opcode` whose connection was lost is settled before
    /// anything is asked about it.
    pub(crate) fn after_loss(&self, opcode: Opcode) -> AfterLoss {
        self.shared.lock().core.after_loss(opcode)
    }

    /// The retire of the lost `member`, once nothing of it is settling:
    /// `None` when it is not to be retired, or the session ended.
    pub(crate) fn retire_of(&self, member: &Member) -> Option<Retire> {
        let mut shared = self.shared.lock();
        while shared.core.settling(member.place) {
            // The request settling what it had on the connection gives it
            // back.
            let _signalled = self.changed.wait_interruptible(&mut shared);
        }
        // The thread takes the retire of its connection now, and the room for
        // it is the room of the connection that joins next.
        shared.unretired = shared.unretired.saturating_sub(1);
        if shared.core.is_ended() {
            return None;
        }
        let id = member.connection.id();
        let retire = shared
            .retires
            .iter()
            .find(|retire| retire.connection_id == id)
            .copied();
        shared.retires.retain(|retire| retire.connection_id != id);
        retire
    }

    /// Ends the session, unless it ended already, and hands every open
    /// connection left to `end`, with the lock of the pool released.
    pub(crate) fn end(&self, end: impl FnMut(Arc<Connection>)) {
        self.stop(&mut self.shared.lock());
        self.end_open_connections(end);
    }

    /// Ends the session, unless it ended already, and buries every open
    /// connection left with `death` once the lock of the pool is released.
    fn close(&self, shared: &mut Shared, death: Death) {
        self.stop(shared);
        shared.closing.get_or_insert(death);
    }

    /// Ends the session, unless it ended already, and wakes every wait for
    /// the pool.
    fn stop(&self, shared: &mut Shared) {
        shared.core.end();
        shared.members.truncate(0);
        self.changed.notify_all();
    }

    /// Hands every open connection left of the ended session to `end`, each
    /// once, and each with the lock of the pool released.
    fn end_open_connections(&self, mut end: impl FnMut(Arc<Connection>)) {
        loop {
            let next = self.shared.lock().core.next_to_close();
            let Some(connection) = next else {
                return;
            };
            end(connection);
        }
    }

    /// The lock of the record of the pool.
    fn lock(&self) -> PoolGuard<'_> {
        PoolGuard {
            guard: self.shared.lock(),
            burial: Burial {
                pool: self,
                death: None,
            },
        }
    }

    /// The value of `result`, a call into the core. A record of the pool
    /// that no report produces ends the session, and is `None`.
    fn sound<T>(
        &self,
        shared: &mut Shared,
        result: core::result::Result<T, InvariantError>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(InvariantError) => {
                self.close(shared, Death::Local("inconsistent connection pool"));
                None
            }
        }
    }
}

/// What a dial that could not start, for `error`, is to its request. A thread
/// or memory the kernel refuses is [`Outcome::Refused`]: the request waits
/// for a connection of the pool and dials again after a pause. A signal
/// returns to the request, and so does `EIO` from teardown, which joined
/// every thread of the session. Any other error returns to the request too.
fn unstarted(error: Error) -> Result<Outcome> {
    if error == ENOMEM || error == EAGAIN {
        warn_limited!(
            Transport,
            "dial thread start refused ({error:?}); waiting for a pooled connection before retrying"
        );
        return Ok(Outcome::Refused);
    }
    if error != ERESTARTSYS && error != EINTR && error != EIO {
        warn_limited!(
            Transport,
            "dial thread start failed ({error:?}); failing request"
        );
    }
    Err(error)
}

/// The thread that dials a connection for one request: joins it to the
/// session, lends it to the request or leaves it idle, and is then the
/// thread of that connection. A dial that fails to connect to the server may
/// ping the subscribed connection, when the core returns one.
fn join<J: Joiner>(joiner: Arc<J>, pool: Arc<Pool>, dialing: Arc<Dialing>) {
    let _scope = crate::task::NoFsScope::enter();
    Thread::allow_cancel();
    {
        let mut state = dialing.state.lock();
        if state.left {
            drop(state);
            pool.dial_ended();
            return;
        }
        state.task = Some(ARef::from(&**kernel::current!()));
    }
    let joined = joiner.dial_joining(&pool.token).and_then(|dialed| {
        Connection::new(dialed.link, dialed.negotiated, pool.generation).map_err(Dial::Transport)
    });
    let mut state = dialing.state.lock();
    state.task = None;
    let (outcome, afterwards) = match joined {
        Ok(connection) => match pool.add(&connection) {
            Added::Lent(place) => {
                let member = Member { connection, place };
                (Outcome::Joined(member.clone()), Afterwards::Serve(member))
            }
            Added::NoRoom => (Outcome::Refused, Afterwards::Done),
            Added::Ended => (Outcome::Again, Afterwards::Done),
        },
        Err(dial) => {
            let afterwards = pool
                .dial_failed(&mut state.taking, dial.failure())
                .map_or(Afterwards::Done, Afterwards::Ping);
            (Outcome::Again, afterwards)
        }
    };
    if !state.left {
        state.outcome = Some(outcome);
    } else if let Afterwards::Serve(member) = &afterwards {
        pool.give_back(member);
    }
    drop(state);
    pool.dial_ended();
    dialing.done.notify_all();
    match afterwards {
        Afterwards::Serve(member) => {
            joiner.joined();
            J::serve(joiner, pool, member);
        }
        Afterwards::Ping(subscribed) => {
            joiner.ping(&subscribed);
            pool.pinged(&subscribed);
        }
        Afterwards::Done => {}
    }
}

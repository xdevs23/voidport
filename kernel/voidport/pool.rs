// SPDX-License-Identifier: GPL-2.0

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{new_mutex, new_spinlock, Arc, Mutex, SpinLock};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::handshake::Pings;
use voidport_session::handshake::Failure;
use voidport_session::pool::{
    self, Cell, DialFailed, Install, Joined, Loss, Next, Open, Place, Pooled, Renewal, Retire,
    Subscription, Take, Taking, Unsubscribed,
};
use voidport_session::settling::AfterLoss;
use voidport_session::table::InvariantError;
use voidport_session::time::{deadline_verdict, DeadlineVerdict};
use voidport_transport::clock::{now, timeout_of};
use voidport_transport::handshake::{Dial, Dialed, Link, Token};
use voidport_transport::thread::{CancelRun, CancelSlot, Thread};

use crate::connection::{Connection, Death};
use crate::diag::warn_limited;
use crate::grow_vec::GrowVec;
use crate::killable_condvar::{KillableCondVar, TimeoutWait};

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

type Core = pool::Pool<Arc<Connection>, GrowVec<Cell<Arc<Connection>>>>;

struct Shared {
    core: Core,
    reclaiming: usize,
    waiters: usize,
    fault: Option<Death>,
    replied: bool,
}

struct PoolWaiter<'a>(&'a Pool);

impl Drop for PoolWaiter<'_> {
    fn drop(&mut self) {
        self.0.shared.lock().waiters -= 1;
    }
}

struct Burial<'a> {
    pool: &'a Pool,
    death: Option<Death>,
}

impl<'a> Burial<'a> {
    fn new(pool: &'a Pool) -> Self {
        Self { pool, death: None }
    }
}

impl Drop for Burial<'_> {
    fn drop(&mut self) {
        if let Some(death) = self.death {
            self.pool
                .end_open_connections(|connection| connection.bury(death));
        }
    }
}

pub(crate) trait Joiner: Send + Sync + Sized + 'static {
    fn spawn_dial(
        &self,
        body: impl FnOnce(Arc<Self>) + Send + 'static,
        cancel: impl Fn() + Send + 'static,
    ) -> Result;

    fn dial_joining(&self, token: &Token) -> core::result::Result<Dialed<()>, Dial>;

    fn serve(this: Arc<Self>, pool: Arc<Pool>, member: Member);

    fn joined(&self);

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

struct ReturnOnDrop<'a> {
    pool: &'a Pool,
    place: Place,
}

impl Drop for ReturnOnDrop<'_> {
    fn drop(&mut self) {
        self.pool.give_back_place(self.place);
    }
}

pub(crate) struct Lent<'a> {
    member: Member,
    return_on_drop: Option<ReturnOnDrop<'a>>,
}

impl Lent<'_> {
    fn multiplexed(member: Member) -> Self {
        Self {
            member,
            return_on_drop: None,
        }
    }

    pub(crate) fn connection(&self) -> &Arc<Connection> {
        &self.member.connection
    }

    pub(crate) fn leave_to_thread(self) {
        let Self {
            member,
            return_on_drop,
        } = self;
        if let Some(return_on_drop) = return_on_drop {
            core::mem::forget(return_on_drop);
        }
        drop(member);
    }

    pub(crate) fn leave_to_stream(self) -> StreamConnection {
        let Self {
            member,
            return_on_drop,
        } = self;
        let Some(return_on_drop) = return_on_drop else {
            drop(member);
            return StreamConnection::Kept;
        };
        let reclaiming = return_on_drop.pool.shared.lock().reclaiming;
        core::mem::forget(return_on_drop);
        drop(member);
        if reclaiming == 0 {
            StreamConnection::Kept
        } else {
            StreamConnection::Reclaimed
        }
    }

    pub(crate) fn into_member(self) -> Member {
        let Self {
            member,
            return_on_drop,
        } = self;
        if let Some(return_on_drop) = return_on_drop {
            core::mem::forget(return_on_drop);
        }
        member
    }
}

pub(crate) struct OwnedLent {
    pool: Arc<Pool>,
    connection: Arc<Connection>,
    place: Option<Place>,
}

impl OwnedLent {
    fn new(pool: Arc<Pool>, member: Member) -> Self {
        Self {
            pool,
            connection: member.connection,
            place: Some(member.place),
        }
    }

    fn multiplexed(pool: Arc<Pool>, member: Member) -> Self {
        Self {
            pool,
            connection: member.connection,
            place: None,
        }
    }

    pub(crate) fn pool(&self) -> &Arc<Pool> {
        &self.pool
    }

    pub(crate) fn connection(&self) -> &Arc<Connection> {
        &self.connection
    }

    pub(crate) fn leave_to_thread(mut self) {
        self.place = None;
    }
}

impl Drop for OwnedLent {
    fn drop(&mut self) {
        if let Some(place) = self.place.take() {
            self.pool.give_back_place(place);
        }
    }
}

pub(crate) enum PipelineTake {
    Lent(OwnedLent),
    Wait,
    Ended,
}

struct Taker<'a> {
    pool: &'a Pool,
    taking: Taking,
}

impl Drop for Taker<'_> {
    fn drop(&mut self) {
        let mut burial = Burial::new(self.pool);
        let mut shared = self.pool.shared.lock();
        let stopped = shared.core.stop_taking(&mut self.taking);
        self.pool.sound(&mut burial, &mut shared, stopped);
    }
}

#[must_use]
pub(crate) enum StreamConnection {
    Kept,
    Reclaimed,
}

struct Reclaim<'a> {
    pool: &'a Pool,
}

impl<'a> Reclaim<'a> {
    fn start(pool: &'a Pool, shared: &mut Shared) -> Self {
        shared.reclaiming += 1;
        for open in shared.core.open_connections() {
            open.connection.reclaim_stream();
        }
        Self { pool }
    }
}

impl Drop for Reclaim<'_> {
    fn drop(&mut self) {
        self.pool.shared.lock().reclaiming -= 1;
    }
}

#[derive(Clone, Copy)]
enum TakeWait {
    Interruptible,
    Killable,
}

struct Multiplexed(Pin<KBox<SpinLock<Option<Member>>>>);

impl Multiplexed {
    fn new(member: Member) -> Result<Self> {
        Ok(Self(KBox::pin_init(
            new_spinlock!(Some(member), "voidport::pool_multiplexed"),
            GFP_KERNEL,
        )?))
    }

    fn take(&self) -> Option<Member> {
        let member = self.0.lock().clone()?;
        if member.connection.death().is_some() {
            self.clear_matching(&member.connection);
            return None;
        }
        Some(member)
    }

    fn clear_matching(&self, connection: &Arc<Connection>) {
        let removed = {
            let mut slot = self.0.lock();
            if slot
                .as_ref()
                .is_some_and(|member| Arc::ptr_eq(&member.connection, connection))
            {
                slot.take()
            } else {
                None
            }
        };
        drop(removed);
    }

    fn clear(&self) {
        let removed = self.0.lock().take();
        drop(removed);
    }
}

enum Lending {
    Exclusive,
    Multiplexed(Multiplexed),
}

#[pin_data]
pub(crate) struct Pool {
    generation: u64,
    token: Token,
    lending: Lending,
    #[pin]
    shared: Mutex<Shared>,
    #[pin]
    changed: KillableCondVar,
}

enum Added {
    Lent(Place),
    NoRoom,
    Ended,
}

enum Outcome {
    Joined(Member),
    Again,
    LocallyRefused,
}

enum Afterwards {
    Serve(Member),
    Ping(Member),
    Done,
}

#[pin_data]
struct Dialing {
    #[pin]
    cancel: CancelSlot,
    #[pin]
    state: Mutex<DialState>,
    #[pin]
    done: KillableCondVar,
}

struct DialState {
    taking: Taking,
    outcome: Option<Outcome>,
    caller_left: bool,
}

impl Dialing {
    fn cancel(&self) {
        self.cancel.cancel();
        let mut state = self.state.lock();
        state.caller_left = true;
        drop(state);
        self.done.notify_all();
    }
}

impl Pool {
    pub(crate) fn open(generation: u64, dialed: Dialed) -> Result<(Arc<Self>, Member)> {
        let is_channel = matches!(&dialed.link, Link::Channel(_));
        let connection = Connection::new(dialed.link, dialed.negotiated, generation)?;
        let (core, place) =
            Core::first(GrowVec::new(), connection.id(), connection.clone()).map_err(|_| ENOMEM)?;
        let lending = if is_channel {
            Lending::Multiplexed(Multiplexed::new(Member {
                connection: connection.clone(),
                place,
            })?)
        } else {
            Lending::Exclusive
        };
        let pool = Arc::pin_init(
            pin_init!(Self {
                generation,
                token: dialed.token,
                lending,
                shared <- new_mutex!(Shared {
                    core,
                    reclaiming: 0,
                    waiters: 0,
                    fault: None,
                    replied: false,
                }, "voidport::pool"),
                changed <- KillableCondVar::new(
                    kernel::optional_name!("voidport::pool_changed"),
                    kernel::static_lock_class!(),
                ),
            }),
            GFP_KERNEL,
        )?;
        Ok((pool, Member { connection, place }))
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn note_dead(&self, connection: &Arc<Connection>) {
        if let Lending::Multiplexed(multiplexed) = &self.lending {
            multiplexed.clear_matching(connection);
        }
    }

    pub(crate) fn write_run_limit(&self, frame_len: usize, reply_len: usize) -> Option<u64> {
        let connection = match &self.lending {
            Lending::Multiplexed(multiplexed) => multiplexed.take()?.connection,
            Lending::Exclusive => self
                .shared
                .lock()
                .core
                .open_connections()
                .next()?
                .connection
                .clone(),
        };
        let pages = match connection.data_room(frame_len, reply_len) {
            Ok(Some(pages)) => pages,
            Ok(None) => return None,
            Err(error) => {
                warn_limited!(
                    Transport,
                    "connection has no descriptor room for a {frame_len}-byte frame and {reply_len}-byte reply: {error:?}"
                );
                return None;
            }
        };
        let bytes = pages.max(1).saturating_mul(PAGE_SIZE);
        Some(u64::try_from(bytes).unwrap_or(u64::MAX))
    }

    pub(crate) fn record_reply(&self) -> bool {
        !core::mem::replace(&mut self.shared.lock().replied, true)
    }

    pub(crate) fn is_ended(&self) -> bool {
        self.shared.lock().core.is_ended()
    }

    pub(crate) fn keeps_lending(&self) -> bool {
        match &self.lending {
            Lending::Multiplexed(multiplexed) => multiplexed.take().is_some(),
            Lending::Exclusive => {
                let shared = self.shared.lock();
                !shared.core.is_ended() && shared.reclaiming == 0
            }
        }
    }

    pub(crate) fn ended_by(&self, death: Death) -> Death {
        self.shared.lock().fault.unwrap_or(death)
    }

    pub(crate) fn take<J: Joiner>(self: &Arc<Self>, joiner: &J) -> Result<Option<Lent<'_>>> {
        self.take_with(joiner, TakeWait::Interruptible)
    }

    pub(crate) fn take_killable<J: Joiner>(
        self: &Arc<Self>,
        joiner: &J,
    ) -> Result<Option<Lent<'_>>> {
        self.take_with(joiner, TakeWait::Killable)
    }

    pub(crate) fn take_for_pipeline<J: Joiner>(
        self: &Arc<Self>,
        joiner: &J,
        has_in_flight: bool,
    ) -> Result<PipelineTake> {
        if let Lending::Multiplexed(multiplexed) = &self.lending {
            return Ok(match multiplexed.take() {
                Some(member) => PipelineTake::Lent(OwnedLent::multiplexed(self.clone(), member)),
                None => PipelineTake::Ended,
            });
        }
        if !has_in_flight {
            return Ok(match self.take_killable(joiner)? {
                Some(lent) => PipelineTake::Lent(OwnedLent::new(self.clone(), lent.into_member())),
                None => PipelineTake::Ended,
            });
        }
        let mut taker = Taker {
            pool: self,
            taking: Taking::default(),
        };
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        if shared.core.is_ended() {
            return Ok(PipelineTake::Ended);
        }
        if shared.waiters > 0 {
            return Ok(PipelineTake::Wait);
        }
        match self.try_take_locked(&mut burial, &mut shared, &mut taker.taking) {
            Some(Ok(member)) => Ok(PipelineTake::Lent(OwnedLent::new(self.clone(), member))),
            Some(Err(Next::Dial)) => {
                drop(shared);
                drop(burial);
                self.dial_ended();
                Ok(PipelineTake::Wait)
            }
            Some(Err(Next::Ended)) | None => Ok(PipelineTake::Ended),
            Some(Err(_)) => Ok(PipelineTake::Wait),
        }
    }

    fn try_take_locked(
        &self,
        burial: &mut Burial<'_>,
        shared: &mut Shared,
        taking: &mut Taking,
    ) -> Option<core::result::Result<Member, Next>> {
        let taken = shared.core.take(taking, now()).map(|take| match take {
            Take::Idle(open) => Ok(Member::from(open)),
            Take::Next(next) => Err(next),
        });
        self.sound(burial, shared, taken)
    }

    fn take_with<J: Joiner>(
        self: &Arc<Self>,
        joiner: &J,
        wait: TakeWait,
    ) -> Result<Option<Lent<'_>>> {
        if let Lending::Multiplexed(multiplexed) = &self.lending {
            return Ok(multiplexed.take().map(Lent::multiplexed));
        }
        let mut taker = Taker {
            pool: self,
            taking: Taking::default(),
        };
        let mut reclaim = None;
        let mut waiter = None;
        loop {
            let mut burial = Burial::new(self);
            let mut shared = self.shared.lock();
            let next = match self.try_take_locked(&mut burial, &mut shared, &mut taker.taking) {
                Some(Ok(member)) => return Ok(Some(self.lend(member))),
                Some(Err(next)) => next,
                None => return Ok(None),
            };
            if next != Next::Ended && waiter.is_none() {
                shared.waiters += 1;
                waiter = Some(PoolWaiter(self));
            }
            match next {
                Next::Dial => {
                    drop(shared);
                    drop(burial);
                    match self.dial(joiner, &mut taker.taking, wait)? {
                        Outcome::Joined(member) => return Ok(Some(self.lend(member))),
                        Outcome::Again => {}
                        Outcome::LocallyRefused => {
                            taker
                                .taking
                                .dial_locally_refused(now(), crate::random::seed());
                        }
                    }
                }
                Next::Wait | Next::WaitForThePoolUntil(_) if reclaim.is_none() => {
                    reclaim = Some(Reclaim::start(self, &mut shared));
                }
                Next::Wait => {
                    shared = match wait {
                        TakeWait::Interruptible => self.changed.wait_interruptible(shared)?,
                        TakeWait::Killable => self.changed.wait_killable(shared)?,
                    };
                    drop(shared);
                }
                Next::WaitForThePoolUntil(at) | Next::WaitUntil(at) => {
                    if let DeadlineVerdict::Wait(remaining) = deadline_verdict(at, now()) {
                        let woke = match wait {
                            TakeWait::Interruptible => self
                                .changed
                                .wait_interruptible_timeout(shared, timeout_of(remaining)),
                            TakeWait::Killable => self
                                .changed
                                .wait_killable_timeout(shared, timeout_of(remaining)),
                        };
                        match woke {
                            TimeoutWait::Woken(guard) | TimeoutWait::TimedOut(guard) => {
                                drop(guard);
                            }
                            TimeoutWait::Signalled => return Err(ERESTARTSYS),
                        }
                    }
                }
                Next::Ended => return Ok(None),
            }
        }
    }

    pub(crate) fn lend(&self, member: Member) -> Lent<'_> {
        match &self.lending {
            Lending::Multiplexed(_) => Lent::multiplexed(member),
            Lending::Exclusive => {
                let place = member.place;
                Lent {
                    member,
                    return_on_drop: Some(ReturnOnDrop { pool: self, place }),
                }
            }
        }
    }

    fn dial<J: Joiner>(
        self: &Arc<Self>,
        joiner: &J,
        taking: &mut Taking,
        wait: TakeWait,
    ) -> Result<Outcome> {
        let dialing = Arc::pin_init(
            pin_init!(Dialing {
                cancel <- CancelSlot::init(),
                state <- new_mutex!(DialState {
                    taking: Taking::default(),
                    outcome: None,
                    caller_left: false,
                }, "voidport::dialing"),
                done <- KillableCondVar::new(
                    kernel::optional_name!("voidport::dialed"),
                    kernel::static_lock_class!(),
                ),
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
        let fatal_only = matches!(wait, TakeWait::Killable);
        let mut state = dialing.state.lock();
        loop {
            if let Some(outcome) = state.outcome.take() {
                *taking = core::mem::take(&mut state.taking);
                return Ok(outcome);
            }
            if state.caller_left {
                *taking = core::mem::take(&mut state.taking);
                return Ok(Outcome::Again);
            }
            let signalled;
            (state, signalled) = dialing.done.wait_signalled(state, fatal_only);
            if signalled && state.outcome.is_none() {
                state.caller_left = true;
                *taking = core::mem::take(&mut state.taking);
                return Err(ERESTARTSYS);
            }
        }
    }

    fn add(&self, connection: &Arc<Connection>) -> Added {
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        let joined = shared.core.join(connection.id(), connection.clone());
        let added = match self.sound(&mut burial, &mut shared, joined) {
            Some(Joined::Added(place)) => Added::Lent(place),
            Some(Joined::NoRoom { .. }) => Added::NoRoom,
            Some(Joined::Ended) | None => Added::Ended,
        };
        drop(shared);
        drop(burial);
        if matches!(added, Added::NoRoom | Added::Ended) {
            connection.bury(Death::Closed);
        }
        added
    }

    fn dial_failed(&self, taking: &mut Taking, failure: Failure) -> Option<Member> {
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        let failed = shared
            .core
            .dial_failed(taking, failure, now(), crate::random::seed());
        let failed = match failed {
            Ok(DialFailed::TakeAgain) => Ok(None),
            Ok(DialFailed::Ping(open)) => Ok(Some(Member::from(open))),
            Ok(DialFailed::SessionEnds) => {
                self.close(&mut burial, &mut shared, Death::Closed);
                Ok(None)
            }
            Err(broken) => Err(broken),
        };
        self.sound(&mut burial, &mut shared, failed).flatten()
    }

    fn dial_ended(&self) {
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        let ended = shared.core.dial_ended();
        self.sound(&mut burial, &mut shared, ended);
        drop(shared);
        drop(burial);
        self.changed.notify_all();
    }

    pub(crate) fn renewed(&self, renewal: Renewal) {
        self.shared.lock().core.renewed(renewal);
        self.close_idle();
    }

    fn close_idle(&self) {
        loop {
            let mut burial = Burial::new(self);
            let mut shared = self.shared.lock();
            let idle = shared
                .core
                .idle_to_close()
                .map(|open| open.map(|open| open.connection.clone()));
            let Some(Some(connection)) = self.sound(&mut burial, &mut shared, idle) else {
                return;
            };
            drop(shared);
            drop(burial);
            connection.bury(Death::Closed);
        }
    }

    fn pinged(&self, member: &Member) {
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        let pinged = shared.core.pinged(member.place);
        self.sound(&mut burial, &mut shared, pinged);
        drop(shared);
        drop(burial);
        self.changed.notify_all();
    }

    pub(crate) fn subscription<J: Joiner>(self: &Arc<Self>, joiner: &J) -> Result<Option<Member>> {
        if let Lending::Multiplexed(multiplexed) = &self.lending {
            return Ok(multiplexed.take());
        }
        loop {
            {
                let mut shared = self.shared.lock();
                loop {
                    match shared.core.subscription() {
                        Subscription::Held(open) => return Ok(Some(open.into())),
                        Subscription::Dead(_) => {
                            shared = self.changed.wait_interruptible(shared)?;
                        }
                        Subscription::Vacant => break,
                    }
                }
            }
            let Some(lent) = self.take(joiner)? else {
                return Ok(None);
            };
            let installed = {
                let mut burial = Burial::new(self);
                let mut shared = self.shared.lock();
                let installed = shared.core.install(lent.member.place);
                self.sound(&mut burial, &mut shared, installed)
            };
            match installed {
                Some(Install::Installed) => return Ok(Some(lent.into_member())),
                Some(Install::Again) => {}
                Some(Install::Ended) | None => return Ok(None),
            }
        }
    }

    pub(crate) fn unsubscribed(&self, member: &Member) {
        if matches!(self.lending, Lending::Multiplexed(_)) {
            return;
        }
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        let unsubscribed = shared.core.unsubscribed(member.place);
        if let Some(Unsubscribed::Returned | Unsubscribed::Leaving) =
            self.sound(&mut burial, &mut shared, unsubscribed)
        {
            drop(shared);
            drop(burial);
            self.changed.notify_all();
        }
    }

    pub(crate) fn give_back(&self, member: &Member) {
        if matches!(self.lending, Lending::Multiplexed(_)) {
            return;
        }
        self.give_back_place(member.place);
    }

    fn give_back_place(&self, place: Place) {
        {
            let mut burial = Burial::new(self);
            let mut shared = self.shared.lock();
            let gave = shared.core.give_back(place);
            self.sound(&mut burial, &mut shared, gave);
        }
        self.changed.notify_all();
        self.close_idle();
    }

    pub(crate) fn lost(&self, member: &Member, forgets: usize) -> Loss {
        self.note_dead(&member.connection);
        let death = member.connection.death();
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        let loss = if let Some(fault @ Death::Protocol(_)) = death {
            if !shared.core.is_ended() {
                shared.fault.get_or_insert(fault);
            }
            Loss::SessionEnds
        } else {
            let loss = shared.core.lost(member.place, forgets);
            self.sound(&mut burial, &mut shared, loss)
                .unwrap_or(Loss::Handled)
        };
        match loss {
            Loss::SessionEnds => self.close(&mut burial, &mut shared, Death::Closed),
            Loss::Left { .. } | Loss::SubscriptionEnded { .. } => {
                self.changed.notify_all();
            }
            Loss::Handled => {}
        }
        loss
    }

    pub(crate) fn forgets_settled(&self, member: &Member) {
        {
            let mut burial = Burial::new(self);
            let mut shared = self.shared.lock();
            let settled = shared.core.forgets_settled(member.place);
            self.sound(&mut burial, &mut shared, settled);
        }
        self.changed.notify_all();
    }

    pub(crate) fn after_loss(&self, opcode: Opcode) -> AfterLoss {
        self.shared.lock().core.after_loss(opcode)
    }

    pub(crate) fn retire_of(&self, member: &Member) -> Option<Retire> {
        let mut burial = Burial::new(self);
        let mut shared = self.shared.lock();
        while shared.core.settling(member.place)
            && !shared.core.is_ended()
            && !Thread::should_stop()
        {
            match self.changed.wait_killable(shared) {
                Ok(guard) => shared = guard,
                Err(_) => return None,
            }
        }
        if shared.core.is_ended() || Thread::should_stop() {
            return None;
        }
        let retire = shared.core.take_retire_at(member.place);
        self.sound(&mut burial, &mut shared, retire).flatten()
    }

    pub(crate) fn end(&self, end: impl FnMut(Arc<Connection>)) {
        self.stop(&mut self.shared.lock());
        self.end_open_connections(end);
    }

    fn close(&self, burial: &mut Burial<'_>, shared: &mut Shared, death: Death) {
        self.stop(shared);
        burial.death.get_or_insert(death);
    }

    fn stop(&self, shared: &mut Shared) {
        shared.core.end();
        if let Lending::Multiplexed(multiplexed) = &self.lending {
            multiplexed.clear();
        }
        self.changed.notify_all();
    }

    fn end_open_connections(&self, mut end: impl FnMut(Arc<Connection>)) {
        loop {
            let next = self.shared.lock().core.next_to_close();
            let Some(connection) = next else {
                return;
            };
            end(connection);
        }
    }

    fn sound<T>(
        &self,
        burial: &mut Burial<'_>,
        shared: &mut Shared,
        result: core::result::Result<T, InvariantError>,
    ) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(InvariantError) => {
                self.close(burial, shared, Death::Local("inconsistent connection pool"));
                None
            }
        }
    }
}

fn unstarted(error: Error) -> Result<Outcome> {
    if error == ENOMEM || error == EAGAIN {
        warn_limited!(
            Transport,
            "dial thread start refused ({error:?}); waiting for a pooled connection before retrying"
        );
        return Ok(Outcome::LocallyRefused);
    }
    if error != ERESTARTSYS && error != EINTR && error != EIO {
        warn_limited!(
            Transport,
            "dial thread start failed ({error:?}); failing request"
        );
    }
    Err(error)
}

fn join<J: Joiner>(joiner: Arc<J>, pool: Arc<Pool>, dialing: Arc<Dialing>) {
    let _scope = voidport_transport::task::NoFsScope::enter();
    let dialed = match dialing.cancel.run_current(|| joiner.dial_joining(&pool.token)) {
        CancelRun::Completed(dialed) => dialed,
        CancelRun::Cancelled => {
            pool.dial_ended();
            dialing.done.notify_all();
            return;
        }
    };
    let joined = dialed.and_then(|dialed| {
        Connection::new(dialed.link, dialed.negotiated, pool.generation).map_err(Dial::Transport)
    });
    let mut taking = core::mem::take(&mut dialing.state.lock().taking);
    let (outcome, afterwards) = match joined {
        Ok(connection) => match pool.add(&connection) {
            Added::Lent(place) => {
                let member = Member { connection, place };
                (Outcome::Joined(member.clone()), Afterwards::Serve(member))
            }
            Added::NoRoom => (Outcome::LocallyRefused, Afterwards::Done),
            Added::Ended => (Outcome::Again, Afterwards::Done),
        },
        Err(dial) => {
            let afterwards = pool
                .dial_failed(&mut taking, dial.failure())
                .map_or(Afterwards::Done, Afterwards::Ping);
            (Outcome::Again, afterwards)
        }
    };
    let give_back = {
        let mut state = dialing.state.lock();
        if state.caller_left {
            match &afterwards {
                Afterwards::Serve(member) => Some(member.clone()),
                Afterwards::Ping(_) | Afterwards::Done => None,
            }
        } else {
            state.taking = taking;
            state.outcome = Some(outcome);
            None
        }
    };
    if let Some(member) = give_back {
        pool.give_back(&member);
    }
    pool.dial_ended();
    dialing.done.notify_all();
    match afterwards {
        Afterwards::Serve(member) => {
            joiner.joined();
            J::serve(joiner, pool, member);
        }
        Afterwards::Ping(member) => {
            joiner.ping(&member);
            pool.pinged(&member);
        }
        Afterwards::Done => {}
    }
}

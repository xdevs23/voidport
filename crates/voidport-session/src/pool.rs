use core::ops::Deref;

use voidport_proto::opcode::Opcode;
use voidport_proto::ops::handshake::Pings;

use crate::handshake::{Failure, Join};
use crate::replay::{self, Settle};
use crate::settling::{AfterLoss, Unasked};
use crate::table::{AllocationRefused, InvariantError};
use crate::time::Instant;

mod cells;
mod dials;
mod pings;
mod retire;

pub use cells::{Cell, Cells, GrowCells, Open, Place};
pub use dials::{Next, Taking};
pub use retire::Renewal;

use cells::{Content, Counted, Idle, Outstanding, Retires, Role, Storage, Unplaced};
use dials::Demand;
use pings::Subscribed;

pub trait Pooled {
    fn lives(&self) -> bool;

    fn carried(&self) -> bool;

    fn pings(&self) -> Pings;
}

#[derive(Debug)]
pub struct Pool<C, S> {
    storage: Storage<C, S>,
    state: State,
}

#[derive(Debug)]
enum State {
    Live(Live),
    Ended { next: usize },
}

#[derive(Debug)]
struct Live {
    idle: Idle,
    retires: Retires,
    pooled: usize,
    max_connections: Option<usize>,
    subscribed: Option<Subscribed>,
    demand: Demand,
    counted: Counted,
    renewal: Option<Renewal>,
}

impl Live {
    fn has_connection(&self) -> bool {
        self.pooled != 0 || self.subscribed.is_some()
    }

    fn leave(&mut self) -> Result<(), InvariantError> {
        self.pooled = self.pooled.checked_sub(1).ok_or(InvariantError)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub struct Retire {
    pub connection_id: u64,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Take<'a, C> {
    Idle(Open<'a, C>),
    Next(Next),
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum DialFailed<'a, C> {
    TakeAgain,
    Ping(Open<'a, C>),
    SessionEnds,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Joined {
    Added(Place),
    NoRoom { wanted: usize },
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Loss {
    Handled,
    SessionEnds,
    Left { remaining: Remaining },
    SubscriptionEnded { remaining: Remaining },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Remaining {
    Nothing,
    Forgets,
    Retire,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Subscription<'a, C> {
    Held(Open<'a, C>),
    Dead(Open<'a, C>),
    Vacant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Install {
    Installed,
    Again,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Unsubscribed {
    Returned,
    Leaving,
    Unchanged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    GaveBack,
    Departed,
}

impl<C, S> Pool<C, S>
where
    C: Deref,
    C::Target: Pooled,
    S: Cells<C>,
{
    pub fn first_with(
        storage: S,
        id: u64,
        connection: C,
        grow: impl FnMut(&mut S, usize) -> Result<(), AllocationRefused>,
    ) -> Result<(Self, Place), AllocationRefused> {
        let mut storage = Storage::new(storage);
        let idle = Role::Idle {
            above: None,
            below: None,
            since: Counted::default(),
        };
        let place = storage
            .put_with(id, connection, idle, grow)
            .map_err(|_| AllocationRefused)?;
        let live = Live {
            idle: Idle::only(place.index),
            retires: Retires::default(),
            pooled: 1,
            max_connections: None,
            subscribed: None,
            demand: Demand::default(),
            counted: Counted::default(),
            renewal: None,
        };
        let pool = Self {
            storage,
            state: State::Live(live),
        };
        Ok((pool, place))
    }

    #[must_use]
    pub fn is_ended(&self) -> bool {
        matches!(self.state, State::Ended { .. })
    }

    #[must_use]
    pub fn connections(&self) -> usize {
        match &self.state {
            State::Live(live) => live.pooled,
            State::Ended { .. } => 0,
        }
    }

    pub fn open_connections(&self) -> impl Iterator<Item = Open<'_, C>> {
        matches!(self.state, State::Live(_))
            .then(|| self.storage.open_entries())
            .into_iter()
            .flatten()
    }

    pub fn set_max_connections(&mut self, max_connections: Option<usize>) {
        if let State::Live(live) = &mut self.state {
            live.max_connections = max_connections;
        }
    }

    #[must_use]
    pub fn subscribed(&self) -> Option<Open<'_, C>> {
        let State::Live(live) = &self.state else {
            return None;
        };
        self.storage.open(live.subscribed.as_ref()?.index)
    }

    pub fn subscription(&self) -> Subscription<'_, C> {
        match self.subscribed() {
            None => Subscription::Vacant,
            Some(open) if open.connection.lives() => Subscription::Held(open),
            Some(open) => Subscription::Dead(open),
        }
    }

    pub fn take(
        &mut self,
        taking: &mut Taking,
        now: Instant,
    ) -> Result<Take<'_, C>, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(Take::Next(Next::Ended));
        };
        let Some(index) = live.idle.pop(&mut self.storage)? else {
            let next = taking.next(live.pooled, now);
            return Ok(Take::Next(live.demand.next(
                taking,
                next,
                live.pooled,
                live.max_connections,
            )));
        };
        live.demand.stopped(taking)?;
        live.counted.idle_takes = live.counted.idle_takes.saturating_add(1);
        let open = self.storage.open(index).ok_or(InvariantError)?;
        Ok(Take::Idle(open))
    }

    pub fn stop_taking(&mut self, taking: &mut Taking) -> Result<(), InvariantError> {
        match &mut self.state {
            State::Live(live) => live.demand.stopped(taking),
            State::Ended { .. } => Ok(()),
        }
    }

    pub fn dial_ended(&mut self) -> Result<(), InvariantError> {
        match &mut self.state {
            State::Live(live) => live.demand.dial_ended(),
            State::Ended { .. } => Ok(()),
        }
    }

    pub fn dial_failed(
        &mut self,
        taking: &mut Taking,
        failure: Failure,
        now: Instant,
        seed: u64,
    ) -> Result<DialFailed<'_, C>, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(DialFailed::TakeAgain);
        };
        match (failure.join(), &live.subscribed) {
            (Join::Unreachable, _) if live.pooled != 0 => {
                taking.wait_for_the_pool();
                return match &live.subscribed {
                    Some(subscribed) => pings::after_failed_dial(&mut self.storage, subscribed),
                    None => Ok(DialFailed::TakeAgain),
                };
            }
            (Join::Unreachable, Some(subscribed)) => {
                taking.space(now, seed);
                return pings::after_failed_dial(&mut self.storage, subscribed);
            }
            (Join::Unreachable, None) | (Join::Refused, _) => {}
        }
        self.stop();
        Ok(DialFailed::SessionEnds)
    }

    pub fn join_with(
        &mut self,
        id: u64,
        connection: C,
        grow: impl FnMut(&mut S, usize) -> Result<(), AllocationRefused>,
    ) -> Result<Joined, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(Joined::Ended);
        };
        match self.storage.put_with(id, connection, Role::Busy, grow) {
            Ok(place) => {
                live.pooled += 1;
                Ok(Joined::Added(place))
            }
            Err(Unplaced::Refused { wanted }) => Ok(Joined::NoRoom { wanted }),
            Err(Unplaced::Broken) => Err(InvariantError),
        }
    }

    pub fn give_back(&mut self, place: Place) -> Result<(), InvariantError> {
        self.ended(place, Ended::GaveBack)
    }

    pub fn departed(&mut self, place: Place) -> Result<(), InvariantError> {
        self.ended(place, Ended::Departed)
    }

    pub fn take_retire(&mut self) -> Result<Option<Retire>, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(None);
        };
        Ok(live
            .retires
            .pop(&mut self.storage)?
            .map(|connection_id| Retire { connection_id }))
    }

    pub fn take_retire_at(&mut self, place: Place) -> Result<Option<Retire>, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(None);
        };
        Ok(live
            .retires
            .take_at(&mut self.storage, place)?
            .map(|connection_id| Retire { connection_id }))
    }

    pub fn lost(&mut self, place: Place, forgets: usize) -> Result<Loss, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(Loss::Handled);
        };
        let Some(index) = self.storage.index(place) else {
            return Ok(Loss::Handled);
        };
        let (id, role, carried) = match self.storage.content(index) {
            Some(Content::Open {
                id,
                role,
                connection,
                ..
            }) => (*id, *role, connection.carried()),
            _ => return Ok(Loss::Handled),
        };
        match role {
            Role::Idle { above, below, .. } => {
                live.idle.unlink(&mut self.storage, index, above, below)?;
                live.leave()?;
            }
            Role::Busy | Role::Resting => live.leave()?,
            Role::Subscribed => live.subscribed = None,
            Role::Leaving => {}
        }
        if !live.has_connection() {
            self.storage.vacate(index)?;
            self.stop();
            return Ok(Loss::SessionEnds);
        }
        let outstanding = Outstanding::of(role, forgets).filter(|_| carried);
        let remaining = match outstanding {
            Some(outstanding) => {
                *self.storage.content_mut(index).ok_or(InvariantError)? = Content::Settling {
                    id,
                    stamp: place.stamp,
                    outstanding,
                };
                if forgets != 0 {
                    Remaining::Forgets
                } else {
                    Remaining::Nothing
                }
            }
            None if carried => {
                live.retires
                    .push(&mut self.storage, index, id, place.stamp)?;
                Remaining::Retire
            }
            None => {
                self.storage.vacate(index)?;
                if forgets != 0 {
                    Remaining::Forgets
                } else {
                    Remaining::Nothing
                }
            }
        };
        Ok(if role == Role::Subscribed {
            Loss::SubscriptionEnded { remaining }
        } else {
            Loss::Left { remaining }
        })
    }

    pub fn forgets_settled(&mut self, place: Place) -> Result<(), InvariantError> {
        if self.is_ended() {
            return Ok(());
        }
        self.settled(place, Outstanding::Forgets)
    }

    #[must_use]
    pub fn settling(&self, place: Place) -> bool {
        !self.is_ended()
            && self.storage.index(place).is_some_and(|index| {
                matches!(self.storage.content(index), Some(Content::Settling { .. }))
            })
    }

    pub fn after_loss(&self, opcode: Opcode) -> AfterLoss {
        if self.is_ended() {
            return AfterLoss::Settled(Unasked::Ended);
        }
        match replay::settle(opcode) {
            Settle::Resend => AfterLoss::Settled(Unasked::Again),
            Settle::Ask => AfterLoss::Ask,
        }
    }

    pub fn install(&mut self, place: Place) -> Result<Install, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(Install::Ended);
        };
        if live.subscribed.is_some() {
            return Ok(Install::Again);
        }
        let Some(index) = self.storage.index(place) else {
            return Ok(Install::Again);
        };
        let Some(Content::Open {
            role, connection, ..
        }) = self.storage.content_mut(index)
        else {
            return Ok(Install::Again);
        };
        if *role != Role::Busy || !connection.lives() {
            return Ok(Install::Again);
        }
        *role = Role::Subscribed;
        live.leave()?;
        live.subscribed = Some(Subscribed { index });
        Ok(Install::Installed)
    }

    pub fn unsubscribed(&mut self, place: Place) -> Result<Unsubscribed, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(Unsubscribed::Unchanged);
        };
        let Some(index) = self.storage.index(place) else {
            return Ok(Unsubscribed::Unchanged);
        };
        if live.subscribed.as_ref().map(|subscribed| subscribed.index) != Some(index) {
            return Ok(Unsubscribed::Unchanged);
        }
        live.subscribed = None;
        let Some(Content::Open {
            role,
            connection,
            pinging,
            ..
        }) = self.storage.content_mut(index)
        else {
            return Err(InvariantError);
        };
        if !connection.lives() {
            *role = Role::Leaving;
            return Ok(Unsubscribed::Leaving);
        }
        live.pooled += 1;
        if *pinging {
            *role = Role::Busy;
        } else {
            live.idle.push(&mut self.storage, index, live.counted)?;
        }
        Ok(Unsubscribed::Returned)
    }

    pub fn end(&mut self) {
        if !self.is_ended() {
            self.stop();
        }
    }

    #[must_use]
    pub fn next_to_close(&mut self) -> Option<C> {
        let State::Ended { next } = &mut self.state else {
            return None;
        };
        self.storage.take_open(next)
    }

    fn stop(&mut self) {
        self.state = State::Ended { next: 0 };
    }

    fn ended(&mut self, place: Place, ended: Ended) -> Result<(), InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(());
        };
        let Some(index) = self.storage.index(place) else {
            return Ok(());
        };
        match self.storage.content_mut(index) {
            Some(Content::Settling { .. }) => return self.settled(place, Outstanding::Request),
            Some(Content::Open {
                role: role @ Role::Busy,
                connection,
                ..
            }) => {
                if ended == Ended::Departed || !connection.lives() {
                    *role = Role::Resting;
                    return Ok(());
                }
            }
            _ => return Ok(()),
        }
        live.idle.push(&mut self.storage, index, live.counted)?;
        Ok(())
    }

    fn settled(&mut self, place: Place, settled: Outstanding) -> Result<(), InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(());
        };
        let Some(index) = self.storage.index(place) else {
            return Ok(());
        };
        let Some(Content::Settling {
            id, outstanding, ..
        }) = self.storage.content_mut(index)
        else {
            return Ok(());
        };
        let id = *id;
        if let Some(left) = outstanding.without(settled) {
            *outstanding = left;
        } else {
            live.retires
                .push(&mut self.storage, index, id, place.stamp)?;
        }
        Ok(())
    }
}

impl<C, S> Pool<C, S>
where
    C: Deref,
    C::Target: Pooled,
    S: GrowCells<C>,
{
    pub fn first(storage: S, id: u64, connection: C) -> Result<(Self, Place), AllocationRefused> {
        Self::first_with(storage, id, connection, S::grow)
    }

    pub fn join(&mut self, id: u64, connection: C) -> Result<Joined, InvariantError> {
        self.join_with(id, connection, S::grow)
    }
}

#[cfg(test)]
mod tests;

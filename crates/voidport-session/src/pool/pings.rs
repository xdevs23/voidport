// SPDX-License-Identifier: MIT

use core::ops::Deref;

use voidport_proto::ops::handshake::Pings;

use super::{
    Cells, Content, DialFailed, Ended, InvariantError, Place, Pool, Pooled, Retire, Role, State,
    Storage,
};

#[derive(Debug)]
pub(super) struct Subscribed {
    pub(super) index: usize,
}

pub(super) fn after_failed_dial<'a, C, S>(
    storage: &'a mut Storage<C, S>,
    subscribed: &Subscribed,
) -> Result<DialFailed<'a, C>, InvariantError>
where
    C: Deref,
    C::Target: Pooled,
    S: Cells<C>,
{
    let Some(Content::Open {
        pinging,
        connection,
        ..
    }) = storage.content_mut(subscribed.index)
    else {
        return Err(InvariantError);
    };
    if *pinging || connection.pings() != Pings::Answered {
        return Ok(DialFailed::TakeAgain);
    }
    *pinging = true;
    let open = storage.open(subscribed.index).ok_or(InvariantError)?;
    Ok(DialFailed::Ping(open))
}

impl<C, S> Pool<C, S>
where
    C: Deref,
    C::Target: Pooled,
    S: Cells<C>,
{
    /// The ping written at `place` ended, with an answer or without one. The
    /// next failed dial may ping a subscribed connection again. A connection
    /// whose subscription ended while the ping ran goes back to the pool.
    ///
    /// # Errors
    ///
    /// [`InvariantError`] when the record of the pool is damaged.
    pub fn pinged(&mut self, place: Place) -> Result<Option<Retire>, InvariantError> {
        if matches!(self.state, State::Ended { .. }) {
            return Ok(None);
        }
        let Some(index) = self.storage.index(place) else {
            return Ok(None);
        };
        let role = {
            let Some(Content::Open { role, pinging, .. }) = self.storage.content_mut(index) else {
                return Ok(None);
            };
            if !*pinging {
                return Ok(None);
            }
            *pinging = false;
            *role
        };
        match role {
            Role::Subscribed | Role::Leaving => Ok(None),
            Role::Busy => self.ended(place, Ended::GaveBack),
            Role::Idle { .. } | Role::Resting => Err(InvariantError),
        }
    }
}

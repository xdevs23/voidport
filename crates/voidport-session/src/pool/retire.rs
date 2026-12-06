// SPDX-License-Identifier: MIT

use core::ops::Deref;

use super::{Cells, Content, InvariantError, Open, Pool, Pooled, Role, State};

/// What the server answered to a renewal of the window of the leases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renewal {
    /// It granted a window, whose renewal begins another renewal period.
    Window,
    /// It granted none, so no renewal period follows.
    NoWindow,
}

impl<C, S> Pool<C, S>
where
    C: Deref,
    C::Target: Pooled,
    S: Cells<C>,
{
    /// The window of the leases was renewed as `renewal` answered.
    pub fn renewed(&mut self, renewal: Renewal) {
        if let State::Live(live) = &mut self.state {
            if renewal == Renewal::Window {
                live.counted.renewals = live.counted.renewals.saturating_add(1);
            }
            live.renewal = Some(renewal);
        }
    }

    /// The idle connection given back first, when no request needed it for a
    /// while and another idle connection stays, on which the retire of this
    /// one is sent once its loss is reported. It rests, so no request takes
    /// it again, and the adapter closes it and reports its loss as that of
    /// any other. `None` when no such connection is left. The subscribed
    /// connection is never idle.
    ///
    /// A request takes the idle connection given back last, so the one given
    /// back first is taken only when every other connection of the pool is
    /// busy. It was not needed for a while when it stayed idle for the whole
    /// renewal period that ended at the last renewal ([`Pool::renewed`]).
    /// A pool whose server renewed no window of leases has no renewal period.
    /// There, it was not needed once connections given back after it served
    /// as many requests as the pool has connections. A pool whose window is
    /// renewed waits for the period instead, so the next burst of requests
    /// finds every connection the last one used. The adapter asks after each
    /// give-back and each renewal.
    ///
    /// # Errors
    ///
    /// [`InvariantError`] when the record of the pool is damaged.
    pub fn idle_to_close(&mut self) -> Result<Option<Open<'_, C>>, InvariantError> {
        let State::Live(live) = &mut self.state else {
            return Ok(None);
        };
        let Some(bottom) = live.idle.bottom else {
            return Ok(None);
        };
        let Some(Content::Open { role, .. }) = self.storage.content_mut(bottom) else {
            return Err(InvariantError);
        };
        let Role::Idle {
            above,
            below: None,
            since,
        } = *role
        else {
            return Err(InvariantError);
        };
        // Idle since before the previous renewal, which began the period that
        // the last renewal ended.
        let whole_period = since.renewals.saturating_add(2) <= live.counted.renewals;
        let pool_turned_over = live.renewal != Some(Renewal::Window)
            && u64::try_from(live.pooled).is_ok_and(|pooled| {
                since.idle_takes.saturating_add(pooled) <= live.counted.idle_takes
            });
        let Some(above) = above.filter(|_| whole_period || pool_turned_over) else {
            return Ok(None);
        };
        *role = Role::Resting;
        live.idle
            .unlink(&mut self.storage, bottom, Some(above), None)?;
        self.storage.open(bottom).ok_or(InvariantError).map(Some)
    }
}

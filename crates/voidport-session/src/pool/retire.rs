// SPDX-License-Identifier: MIT

use core::ops::Deref;

use super::{Cells, Content, InvariantError, Open, Pool, Pooled, Role, State};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Renewal {
    Window,
    NoWindow,
}

impl<C, S> Pool<C, S>
where
    C: Deref,
    C::Target: Pooled,
    S: Cells<C>,
{
    pub fn renewed(&mut self, renewal: Renewal) {
        if let State::Live(live) = &mut self.state {
            if renewal == Renewal::Window {
                live.counted.renewals = live.counted.renewals.saturating_add(1);
            }
            live.renewal = Some(renewal);
        }
    }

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

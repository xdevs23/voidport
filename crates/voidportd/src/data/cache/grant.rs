use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::Notify;

use super::fill::FillLease;
use super::lease::{Lease, Pages, Then};
use super::{FileCache, Locked, State};
use crate::data::descriptor_budget::{IdleLease, give_back};
use crate::data::recall::Delivery;
use crate::host::{Description, Io, Transfer};

#[derive(Debug)]
pub struct Grant {
    cache: Arc<FileCache>,
    pages: Pages,
    epoch: u64,
    transfer: Transfer,
}

#[derive(Debug)]
pub struct Postponed {
    cache: Arc<FileCache>,
    until: Until,
    counted: Counted,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Until {
    Settled,
    Usable {
        through: Pages,
    },
    /// No open waits to read or write the file in a way the description of
    /// the session does not.
    Widened,
    /// The lease is taken, or [`Lease::Wanted`] ends otherwise.
    Leased,
    /// The guest renews its window, or can no longer be recalled.
    Renewed,
    /// The descriptor budget has room for the lease.
    Freed,
}

/// What a waiting request counts in the state of the cache.
#[derive(Clone, Copy, Debug)]
enum Counted {
    Nothing,
    /// An open that waits to read or write the file in a way the description
    /// of the session does not.
    Widening,
    /// A read that waits for [`Lease::Wanted`] to end.
    Fill,
}

#[derive(Debug)]
pub enum Unserved {
    Failed(Errno),
    Postponed(Postponed),
}

impl From<Errno> for Unserved {
    fn from(errno: Errno) -> Self {
        Self::Failed(errno)
    }
}

impl FileCache {
    pub(super) fn grant(self: &Arc<Self>, state: &mut State, transfer: Transfer) -> Grant {
        let pages = state.lease.pages(state.cached, state.widening > 0);
        state.handles += 1;
        if pages != Pages::Uncached {
            state.cached += 1;
            if let Lease::Held { file, .. } = &state.lease {
                file.slot().busy();
            }
        }
        Grant {
            cache: Arc::clone(self),
            pages,
            epoch: state.epoch,
            transfer,
        }
    }

    pub(super) fn postponed(self: &Arc<Self>, until: Until) -> Unserved {
        Unserved::Postponed(Postponed {
            cache: Arc::clone(self),
            until,
            counted: Counted::Nothing,
        })
    }

    pub(super) fn widening(self: &Arc<Self>, state: &mut State) -> Unserved {
        state.widening += 1;
        Unserved::Postponed(Postponed {
            cache: Arc::clone(self),
            until: Until::Settled,
            counted: Counted::Widening,
        })
    }

    /// [`Lease::Wanted`] ends once no read waits for it.
    pub(super) fn waiting_for_lease(self: &Arc<Self>, state: &mut State) -> Unserved {
        state.fills += 1;
        Unserved::Postponed(Postponed {
            cache: Arc::clone(self),
            until: Until::Leased,
            counted: Counted::Fill,
        })
    }
}

impl Grant {
    #[must_use]
    pub fn pages(&self) -> Pages {
        self.pages
    }

    #[must_use]
    pub fn transfer(&self) -> Transfer {
        self.transfer
    }

    #[must_use]
    pub fn reads_ahead(&self) -> bool {
        self.pages != Pages::Uncached && self.cache.locked().lease.reads_ahead()
    }

    pub async fn stops_reading_ahead(&self) {
        loop {
            let changed = self.cache.changed.notified();
            tokio::pin!(changed);
            let _notified = changed.as_mut().enable();
            if !self.reads_ahead() {
                return;
            }
            changed.await;
        }
    }

    pub fn used(&self) {
        self.cache.requested(self.pages == Pages::Taken, self.epoch);
    }

    pub fn io(&self) -> Result<Io, Unserved> {
        let (_, description) = self.usable()?;
        Ok(Io::measured(description, self.transfer))
    }

    /// [`Self::io`] for a read that fills the page cache of the guest. Through
    /// an uncached handle, the read gets the lease first.
    pub fn filling(&self) -> Result<Io, Unserved> {
        let (mut state, description) = self.usable()?;
        if self.pages == Pages::Uncached {
            match self.cache.lease_for_fill(&mut state, &description) {
                FillLease::Go => {}
                FillLease::Waits(postponed, asked) => {
                    drop(state);
                    give_back(asked);
                    return Err(postponed);
                }
                FillLease::Never => return Err(Errno::IO.into()),
            }
        }
        Ok(Io::measured(description, self.transfer))
    }

    /// The state, locked once the lease lets a request through this grant read
    /// or write the file, and the description the request uses.
    fn usable(&self) -> Result<(Locked<'_>, Arc<Description>), Unserved> {
        let reopened = self.cache.locked().reopens();
        if let Some(access) = reopened {
            self.cache.make_way(access.kind())?;
        }
        let mut state = self.cache.locked();
        state.resume()?;
        if let Lease::Waiting { .. } = state.lease {
            return Err(self.cache.postponed(Until::Usable {
                through: self.pages,
            }));
        }
        let description = Arc::clone(state.lease.description().ok_or(Errno::BADF)?);
        Ok((state, description))
    }
}

impl Drop for Grant {
    /// When the last handle caching the pages is released, the waiting requests
    /// of uncached handles go on. When the last handle of the node is released,
    /// the description is closed unless a lease needs it, and that lease is
    /// recalled when another cache of the file waits.
    fn drop(&mut self) {
        let cache = &self.cache;
        let mut state = cache.locked();
        state.handles -= 1;
        if self.pages != Pages::Uncached {
            state.cached -= 1;
        }
        if state.cached == 0 {
            match &state.lease {
                Lease::Held { file, .. } | Lease::Recalling { file, .. } => {
                    file.slot().idle(IdleLease::Pages);
                }
                Lease::Waiting { kept, .. } => {
                    if let Some(description) = kept.description() {
                        state.lease = Lease::Open(description);
                    }
                    cache.changed.notify_waiters();
                }
                Lease::Open(_) | Lease::Wanted { .. } | Lease::Closed => {}
            }
        }
        state.close_if_unused();
        if state.handles == 0 && cache.others_wait() {
            cache.recall(&mut state, Then::Release);
        }
    }
}

impl Postponed {
    /// A request through a handle that caches the pages fails with `EIO` once
    /// nothing would report that the opener it waits for is done. A request
    /// through an uncached handle then waits until no handle caches the pages,
    /// since a page it fills would reach those handles without a lease to recall
    /// it.
    pub async fn ended(&self) -> Result<(), Errno> {
        loop {
            let changed = self.changes().notified();
            tokio::pin!(changed);
            let _notified = changed.as_mut().enable();
            if let Some(ended) = self.ended_now() {
                return ended;
            }
            changed.await;
        }
    }

    fn changes(&self) -> &Notify {
        match self.until {
            Until::Settled | Until::Usable { .. } | Until::Widened | Until::Leased => {
                &self.cache.changed
            }
            Until::Renewed => self.cache.recalls.delivery_changes(),
            Until::Freed => self.cache.leases.room(),
        }
    }

    /// `None` while the request waits.
    fn ended_now(&self) -> Option<Result<(), Errno>> {
        let state = self.cache.locked();
        let waits = match (self.until, &state.lease) {
            (Until::Settled, lease) => matches!(lease, Lease::Recalling { .. }),
            (Until::Usable { through }, Lease::Waiting { watch, .. }) if state.cached > 0 => {
                if watch.is_none() && through != Pages::Uncached {
                    return Some(Err(Errno::IO));
                }
                true
            }
            (Until::Usable { .. }, _) => false,
            (Until::Widened, _) => state.widening > 0,
            (Until::Leased, lease) => matches!(lease, Lease::Wanted { .. }),
            (Until::Renewed, _) => self.cache.recalls.delivery() == Delivery::Pending,
            (Until::Freed, _) => !self.cache.leases.has_room(),
        };
        (!waits).then_some(Ok(()))
    }
}

impl Drop for Postponed {
    fn drop(&mut self) {
        match self.counted {
            Counted::Nothing => {}
            Counted::Widening => {
                let mut state = self.cache.locked();
                state.widening -= 1;
                self.cache.retake(&mut state);
                drop(state);
                self.cache.changed.notify_waiters();
            }
            Counted::Fill => {
                let mut state = self.cache.locked();
                state.fills -= 1;
                if state.fills == 0 {
                    state.lease.unwant();
                }
            }
        }
    }
}

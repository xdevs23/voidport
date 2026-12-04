use std::os::fd::AsFd;
use std::panic::resume_unwind;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::Notify;

use super::contend::{Claim, Need, Presence};
use super::fill::FillLease;
use super::lease::{Lease, Pages, Then};
use super::{Access, FileCache, Locked, State, open_with};
use crate::data::recall::Delivery;
use crate::data::unnamed::NodeFd;
use crate::host::lease::Kind;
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
    wait: Wait,
    counted: Counted,
}

#[derive(Debug)]
enum Wait {
    Until(Until),
    /// An open of the session for `access` found the file leased by another
    /// opener, and started the break of that lease. The kernel lets an open
    /// wait until the lease is given up, and the request waits in one.
    Break {
        pinned: NodeFd,
        access: Access,
    },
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
    /// The lease is taken, or [`Lease::Wanted`] ends otherwise or fails.
    Leased,
    /// The session no longer claims a lease of a kind that excludes `kind` for
    /// its waiting requests.
    Unclaimed {
        kind: Kind,
    },
    /// The guest renews its window, or can no longer be recalled.
    Renewed,
}

/// What a waiting request counts in the state of the cache.
#[derive(Clone, Copy, Debug)]
enum Counted {
    Nothing,
    /// An open that waits to read or write the file in a way the description
    /// of the session does not.
    Widening,
    /// A request that waits for the lease.
    Lease,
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

impl From<Postponed> for Unserved {
    fn from(postponed: Postponed) -> Self {
        Self::Postponed(postponed)
    }
}

impl FileCache {
    pub(super) fn grant(self: &Arc<Self>, state: &mut State, transfer: Transfer) -> Grant {
        let pages = state.lease.pages(state.cached, state.widening > 0);
        state.handles += 1;
        // The description of the lease stays open for the handle, so the lease
        // needs no slot of the budget meanwhile.
        if let Lease::Held { file, .. } | Lease::Recalling { file, .. } = &mut state.lease {
            file.set_slot(None);
        }
        if pages != Pages::Uncached {
            state.cached += 1;
        }
        Grant {
            cache: Arc::clone(self),
            pages,
            epoch: state.epoch,
            transfer,
        }
    }

    pub(super) fn wait_until(self: &Arc<Self>, until: Until) -> Postponed {
        Postponed {
            cache: Arc::clone(self),
            wait: Wait::Until(until),
            counted: Counted::Nothing,
        }
    }

    pub(super) fn wait_for_break(self: &Arc<Self>, pinned: &NodeFd, access: Access) -> Postponed {
        Postponed {
            cache: Arc::clone(self),
            wait: Wait::Break {
                pinned: pinned.clone(),
                access,
            },
            counted: Counted::Nothing,
        }
    }

    pub(super) fn widening(self: &Arc<Self>, state: &mut State) -> Unserved {
        state.widening += 1;
        Unserved::Postponed(Postponed {
            cache: Arc::clone(self),
            wait: Wait::Until(Until::Settled),
            counted: Counted::Widening,
        })
    }

    /// The request makes the session try for the lease. [`Lease::Wanted`] ends
    /// once no read waits for it.
    pub(super) fn wait_for_lease(self: &Arc<Self>, state: &mut State, until: Until) -> Postponed {
        state.waiters += 1;
        self.try_for_waiting(state);
        Postponed {
            cache: Arc::clone(self),
            wait: Wait::Until(until),
            counted: Counted::Lease,
        }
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
                FillLease::Waits(postponed) => return Err(postponed.into()),
                FillLease::Never => return Err(Errno::IO.into()),
            }
        }
        Ok(Io::measured(description, self.transfer))
    }

    /// [`Self::io`] for a range of the file the frontend maps into the window
    /// of the guest, which only a lease covers: the guest reads and writes the
    /// range without asking, and a host change of the file under it, such as
    /// a truncation, would fault the guest. So it is mapped only while the
    /// lease is held, and waits while the lease is gained again. While the
    /// lease is recalled it fails with `EAGAIN` at once: the guest answers the
    /// recall only once its maps in flight end.
    pub fn window(&self) -> Result<Io, Unserved> {
        if self.pages == Pages::Uncached {
            return Err(Errno::NODEV.into());
        }
        let mut state = self.cache.locked();
        match state.lease {
            Lease::Held { ref file, .. } => {
                Ok(Io::measured(Arc::clone(file.description()), self.transfer))
            }
            Lease::Recalling { .. } => Err(Errno::AGAIN.into()),
            Lease::Waiting { .. } => Err(self
                .cache
                .wait_for_lease(
                    &mut state,
                    Until::Usable {
                        through: self.pages,
                    },
                )
                .into()),
            Lease::Closed | Lease::Open(_) | Lease::Wanted { .. } => Err(Errno::NODEV.into()),
        }
    }

    /// The description the locks of the session on the file are placed on. A
    /// lock neither reads nor writes the file, so it never waits for the lease,
    /// also while the requests that do wait for it ([`Lease::Waiting`]).
    pub fn lock_description(&self) -> Result<Arc<Description>, Unserved> {
        self.make_way_to_reopen(State::reopens_for_locks)?;
        self.cache.session_description(&mut self.cache.locked())
    }

    /// The other caches of the file give way for the description of the
    /// session that `reopens` opens again.
    fn make_way_to_reopen(&self, reopens: fn(&State) -> Option<Access>) -> Result<(), Postponed> {
        let reopened = reopens(&self.cache.locked());
        match reopened {
            Some(access) => self.cache.make_way(access.kind(), Need::Open),
            None => Ok(()),
        }
    }

    /// The state, locked once the lease lets a request through this grant read
    /// or write the file, and the description the request uses.
    fn usable(&self) -> Result<(Locked<'_>, Arc<Description>), Unserved> {
        self.make_way_to_reopen(State::reopens)?;
        let mut state = self.cache.locked();
        if let Lease::Waiting { .. } = state.lease {
            return Err(self
                .cache
                .wait_for_lease(
                    &mut state,
                    Until::Usable {
                        through: self.pages,
                    },
                )
                .into());
        }
        let description = self.cache.session_description(&mut state)?;
        Ok((state, description))
    }
}

impl Drop for Grant {
    /// When the last handle caching the pages is released, the waiting requests
    /// of uncached handles go on. When the last handle of the node is released,
    /// the description is closed unless a lease needs it, and that lease is
    /// recalled when another cache of the file waits, and otherwise counted in
    /// the budget ([`FileCache::count_lease_without_handles`]).
    fn drop(&mut self) {
        let cache = &self.cache;
        let mut state = cache.locked();
        state.handles -= 1;
        if self.pages != Pages::Uncached {
            state.cached -= 1;
        }
        if state.cached == 0 && matches!(state.lease, Lease::Waiting { .. }) {
            state.lease.stop_waiting();
            cache.changed.notify_waiters();
        }
        state.close_if_unused();
        if state.handles == 0 && cache.others_wait() {
            cache.recall(&mut state, Then::Release);
        }
        let asked = cache.count_lease_without_handles(&mut state);
        drop(state);
        asked.give_back();
    }
}

impl Postponed {
    /// A request through a handle that caches the pages fails with `EIO` once
    /// nothing would report that the opener it waits for is done. A request
    /// through an uncached handle then waits until no handle caches the pages,
    /// since a page it fills would reach those handles without a lease to recall
    /// it.
    pub async fn ended(&self) -> Result<(), Errno> {
        let until = match &self.wait {
            Wait::Until(until) => *until,
            Wait::Break { pinned, access } => return broken(pinned.clone(), *access).await,
        };
        loop {
            let changed = self.changes(until).notified();
            tokio::pin!(changed);
            let _registered = changed.as_mut().enable();
            if let Some(ended) = self.ended_now(until) {
                return ended;
            }
            changed.await;
        }
    }

    fn changes(&self, until: Until) -> &Notify {
        match until {
            Until::Settled
            | Until::Usable { .. }
            | Until::Widened
            | Until::Leased
            | Until::Unclaimed { .. } => &self.cache.changed,
            Until::Renewed => self.cache.recalls.delivery_changes(),
        }
    }

    /// `None` while the request waits.
    fn ended_now(&self, until: Until) -> Option<Result<(), Errno>> {
        let state = self.cache.locked();
        let waits = match (until, &state.lease) {
            (Until::Settled, lease) => matches!(lease, Lease::Recalling { .. }),
            (Until::Usable { through }, Lease::Waiting { watch, .. }) if state.cached > 0 => {
                if let Err(failure) = watch
                    && through != Pages::Uncached
                {
                    return Some(Err(*failure));
                }
                true
            }
            (Until::Usable { .. }, _) => false,
            (Until::Widened, _) => state.widening > 0,
            (
                Until::Leased,
                Lease::Wanted {
                    watch: Err(failure),
                    ..
                },
            ) => return Some(Err(*failure)),
            (Until::Leased, lease) => matches!(lease, Lease::Wanted { .. }),
            (Until::Unclaimed { kind }, _) => Presence::of(&state).stops(kind, Claim::Contending),
            (Until::Renewed, _) => self.cache.recalls.delivery() == Delivery::Pending,
        };
        (!waits).then_some(Ok(()))
    }
}

/// Waits on a thread of its own, which no lock of the server holds. The
/// description it opens only shows that the break is over: kept open while
/// the request runs again, it would block the lease that the open of the
/// request takes on the description of the session.
async fn broken(pinned: NodeFd, access: Access) -> Result<(), Errno> {
    let opened = tokio::task::spawn_blocking(move || {
        open_with(pinned.as_fd(), access, Description::open).map(drop)
    })
    .await;
    match opened {
        Ok(opened) => opened,
        Err(failure) if failure.is_panic() => resume_unwind(failure.into_panic()),
        Err(_runtime_shut_down) => Err(Errno::INTR),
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
            Counted::Lease => {
                let mut state = self.cache.locked();
                state.waiters -= 1;
                if state.waiters == 0 {
                    state.lease.unwant();
                }
            }
        }
    }
}

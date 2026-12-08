use std::sync::{Arc, Mutex, PoisonError};

use rustix::io::Errno;
use tokio::sync::Notify;

use super::breaking::BreakEnded;
use super::contend::{Claim, Need, Presence};
use super::fill::FillLease;
use super::lease::{Lease, Pages, Remains, Then};
use super::{Access, FileCache, Locked, State};
use crate::data::delegation::Delegation;
use crate::data::descriptor_budget::AskedBack;
use crate::data::leases::Writer;
use crate::data::recall::Delivery;
use crate::data::unnamed::NodeFd;
use crate::data::window_files::{SessionNode, WindowWait};
use crate::host::lease::Kind;
use crate::host::{Description, Io, Transfer};

#[derive(Debug)]
pub struct Grant {
    cache: Arc<FileCache>,
    pages: Pages,
    epoch: u64,
    transfer: Transfer,
}

/// What a request waits for before it runs again.
#[derive(Debug)]
pub struct Postponed {
    delay: Delay,
    /// The changes of the server the request counts while it waits, so that
    /// no immutable lease or delegation of their files is placed meanwhile.
    writers: Vec<Writer>,
}

#[derive(Debug)]
enum Delay {
    Cache(CacheWait),
    /// The recalls of the immutable delegations of the files that the request
    /// changes, which end before the change reaches the host.
    Recalls(Vec<Arc<Delegation>>),
    /// The ranges of a file mapped into the windows of the devices, which a
    /// cut of the file and a map of a range of it wait for.
    Window(WindowWait),
}

/// The cache of a file delays the request.
#[derive(Debug)]
struct CacheWait {
    cache: Arc<FileCache>,
    wait: Wait,
    counted: Counted,
}

#[derive(Debug)]
enum Wait {
    Until(Until),
    /// An open of the session for `access` found the file leased by another
    /// opener, and started the break of that lease. The kernel lets an open
    /// wait until the lease is given up, and the request, or the tries for the
    /// lease ([`super::contend`]), wait in the one that every such wait of the
    /// cache shares ([`FileCache::break_ended`]).
    Break {
        pinned: NodeFd,
        access: Access,
    },
    /// An open of the session found the host out of descriptors with no node
    /// slot left to evict, and the budget asks an idle lease back to make room.
    /// The request gives it back outside every lock, since giving a lease back
    /// locks the cache of that lease, and runs again.
    GiveBack(Mutex<AskedBack>),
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
    /// `crate::data::recall::Recalls::delivery` returns `Delivery::Possible`,
    /// or `crate::data::recall::Recalls::delivery_lost` returns true.
    Deliverable,
    /// The server stops and takes no lease any more, so nothing but the drain
    /// of the plane, which cancels the request, ends the wait.
    Drained,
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
        Postponed::of(CacheWait {
            cache: Arc::clone(self),
            wait: Wait::Until(until),
            counted: Counted::Nothing,
        })
    }

    pub(super) fn wait_for_break(self: &Arc<Self>, pinned: &NodeFd, access: Access) -> Postponed {
        Postponed::of(CacheWait {
            cache: Arc::clone(self),
            wait: Wait::Break {
                pinned: pinned.clone(),
                access,
            },
            counted: Counted::Nothing,
        })
    }

    pub(super) fn give_back_first(self: &Arc<Self>, asked: AskedBack) -> Postponed {
        Postponed::of(CacheWait {
            cache: Arc::clone(self),
            wait: Wait::GiveBack(Mutex::new(asked)),
            counted: Counted::Nothing,
        })
    }

    pub(super) fn widening(self: &Arc<Self>, state: &mut State) -> Unserved {
        state.widening += 1;
        Unserved::Postponed(Postponed::of(CacheWait {
            cache: Arc::clone(self),
            wait: Wait::Until(Until::Settled),
            counted: Counted::Widening,
        }))
    }

    /// The request makes the session try for the lease. [`Lease::Wanted`] ends
    /// once no read waits for it.
    pub(super) fn wait_for_lease(self: &Arc<Self>, state: &mut State, until: Until) -> Postponed {
        state.waiters += 1;
        self.try_for_waiting(state);
        Postponed::of(CacheWait {
            cache: Arc::clone(self),
            wait: Wait::Until(until),
            counted: Counted::Lease,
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
    /// of the guest, which the guest reads and writes without asking. Through
    /// a handle that caches the pages, the range is mapped only while the
    /// lease is held, and waits while the lease is gained again: the recall of
    /// the lease takes it back. While the lease is recalled it fails with
    /// `EAGAIN` at once: the guest answers the recall only once its maps in
    /// flight end. Through an uncached handle, the guest maps the range only
    /// while it can be told to take it back before the server cuts the file
    /// ([`crate::data::window_files`]), and through the description of the
    /// session, as any other request of the handle.
    pub fn window(&self) -> Result<Io, Unserved> {
        if self.pages == Pages::Uncached {
            return match self.cache.recalls.delivery() {
                Delivery::Possible => self.io(),
                Delivery::Pending => Err(self.cache.wait_until(Until::Renewed).into()),
                Delivery::Impossible => Err(Errno::NODEV.into()),
            };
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

    /// The node of the file in the session, by which the guest is told to
    /// take back the ranges it maps of the file.
    #[must_use]
    pub fn session_node(&self) -> SessionNode {
        SessionNode {
            recalls: Arc::clone(&self.cache.recalls),
            node_id: self.cache.node_id,
        }
    }

    /// The description the locks of the session on the file are placed on. A
    /// lock neither reads nor writes the file, so it never waits for the lease,
    /// also while the requests that do wait for it ([`Lease::Waiting`]).
    pub fn lock_description(&self) -> Result<Arc<Description>, Unserved> {
        let writer = self.make_way_to_reopen(State::reopens_for_locks)?;
        let description = self.cache.session_description(&mut self.cache.locked());
        drop(writer);
        description
    }

    /// The other caches of the file give way for the description of the
    /// session that `reopens` opens again, as [`FileCache::make_way`]
    /// describes.
    fn make_way_to_reopen(
        &self,
        reopens: fn(&State) -> Option<Access>,
    ) -> Result<Option<Writer>, Postponed> {
        let reopened = reopens(&self.cache.locked());
        match reopened {
            Some(access) => self.cache.make_way(access.kind(), Need::Open),
            None => Ok(None),
        }
    }

    /// The state, locked once the lease lets a request through this grant read
    /// or write the file, and the description the request uses.
    fn usable(&self) -> Result<(Locked<'_>, Arc<Description>), Unserved> {
        let writer = self.make_way_to_reopen(State::reopens)?;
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
        state.publish();
        drop(writer);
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
    fn of(wait: CacheWait) -> Self {
        Self {
            delay: Delay::Cache(wait),
            writers: Vec::new(),
        }
    }

    /// The request waits for the recalls of `delegations` to end before its
    /// change reaches the host, with `writers` counted meanwhile.
    #[must_use]
    pub fn recalls(delegations: Vec<Arc<Delegation>>, writers: Vec<Writer>) -> Self {
        Self {
            delay: Delay::Recalls(delegations),
            writers,
        }
    }

    /// The request counts `writers` too while it waits.
    #[must_use]
    pub fn counting(mut self, writers: Vec<Writer>) -> Self {
        self.writers.extend(writers);
        self
    }

    #[must_use]
    pub fn window(wait: WindowWait) -> Self {
        Self {
            delay: Delay::Window(wait),
            writers: Vec::new(),
        }
    }

    /// See [`CacheWait::ended`] and [`WindowWait::ended`]. A wait for recalls
    /// ends once each ended.
    pub async fn ended(&self) -> Result<(), Errno> {
        match &self.delay {
            Delay::Cache(wait) => wait.ended().await,
            Delay::Recalls(delegations) => {
                for delegation in delegations {
                    delegation.recall_settled().await;
                }
                Ok(())
            }
            Delay::Window(wait) => wait.ended().await,
        }
    }

    /// See [`CacheWait::break_ending`].
    pub(super) fn break_ending(&self) -> Option<impl Future<Output = BreakEnded> + '_> {
        match &self.delay {
            Delay::Cache(wait) => wait.break_ending(),
            Delay::Recalls(_) | Delay::Window(_) => None,
        }
    }
}

impl CacheWait {
    /// A request through a handle that caches the pages fails with `EIO` once
    /// nothing would report that the opener it waits for is done, unless the
    /// server stops: the request then waits until the plane drains and cancels
    /// it, and the guest sends it again after the restart. A request through
    /// an uncached handle waits until no handle caches the pages, since a page
    /// it fills would reach those handles without a lease to recall it. A wait
    /// for the break of a lease that no open shows, as the server stops,
    /// lasts until the drain as well. A request through a cached handle also
    /// fails with `EIO` while `crate::data::recall::Recalls::granted` returns
    /// false, unless the server stops.
    pub async fn ended(&self) -> Result<(), Errno> {
        let until = match &self.wait {
            Wait::Until(until) => *until,
            Wait::Break { pinned, access } => {
                return match self.cache.break_ended(pinned, *access).await {
                    BreakEnded::Opened(opened) => opened,
                    BreakEnded::ServerStops => std::future::pending().await,
                };
            }
            Wait::GiveBack(asked) => {
                let asked = std::mem::replace(
                    &mut *asked.lock().unwrap_or_else(PoisonError::into_inner),
                    AskedBack::NOTHING,
                );
                asked.give_back();
                return Ok(());
            }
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

    /// The end of the wait for the break of a lease, which the kernel ends and
    /// no change of the file ends sooner. Unlike [`Self::ended`], it ends with
    /// [`BreakEnded::ServerStops`] where the server stops and no open shows
    /// the break. `None` for any other wait.
    pub(super) fn break_ending(&self) -> Option<impl Future<Output = BreakEnded> + '_> {
        match &self.wait {
            Wait::Break { pinned, access } => Some(self.cache.break_ended(pinned, *access)),
            Wait::Until(_) | Wait::GiveBack(_) => None,
        }
    }

    fn changes(&self, until: Until) -> &Notify {
        match until {
            Until::Settled
            | Until::Usable { .. }
            | Until::Widened
            | Until::Leased
            | Until::Unclaimed { .. }
            | Until::Drained => &self.cache.changed,
            Until::Renewed | Until::Deliverable => self.cache.recalls.delivery_changes(),
        }
    }

    /// `None` while the request waits.
    fn ended_now(&self, until: Until) -> Option<Result<(), Errno>> {
        let state = self.cache.locked();
        let waits = match (until, &state.lease) {
            (Until::Settled, lease) => {
                matches!(lease, Lease::Recalling { .. })
                    || matches!(state.remains, Some(Remains::Recalling { .. }))
            }
            (Until::Usable { through }, Lease::Waiting { watch, .. }) if state.cached > 0 => {
                let failure = match watch {
                    Err(failure) => Some(*failure),
                    Ok(_) if !self.cache.recalls.granted() => Some(Errno::IO),
                    Ok(_) => None,
                };
                if let Some(failure) = failure
                    && through != Pages::Uncached
                    && !self.cache.leases.is_stopping()
                {
                    return Some(Err(failure));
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
            ) if !self.cache.leases.is_stopping() => return Some(Err(*failure)),
            (Until::Leased, lease) => matches!(lease, Lease::Wanted { .. }),
            (Until::Unclaimed { kind }, _) => Presence::of(&state).stops(kind, Claim::Contending),
            (Until::Renewed, _) => self.cache.recalls.delivery() == Delivery::Pending,
            (Until::Deliverable, _) => {
                self.cache.recalls.delivery() != Delivery::Possible
                    && !self.cache.recalls.delivery_lost()
            }
            (Until::Drained, _) => true,
        };
        (!waits).then_some(Ok(()))
    }
}

impl Drop for CacheWait {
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
                    if self.cache.recalls.delivery() != Delivery::Possible {
                        state.lease.stop_retrying();
                    }
                }
            }
        }
    }
}

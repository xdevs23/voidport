//! A guest may cache the pages of a file across opens only while the server
//! has a lease on the host file ([`crate::host::lease`]): a read lease shows
//! that nobody else writes the file, and a write lease that nobody else has it
//! open.
//!
//! Every handle of the session on a file reads and writes it through one
//! description, cached or not ([`FileCache::open`]), so no handle of the
//! session blocks the lease. It is opened for reading while the session only
//! reads, and again for reading and writing once it writes, and the locks of
//! the session move to it ([`FollowsDescription`]).
//!
//! A lease is given up only once the guest has dropped the pages it caches
//! under it: the server recalls them ([`crate::data::recall`]), and gives the
//! lease up when the guest replies, or once the window granted to the guest has
//! surely passed. A session that ended can no longer be recalled, so its leases
//! remain until that window has passed ([`Leases::linger`]).
//!
//! After a break, every request of the session that reads or writes the file
//! waits in the server until the lease is gained again ([`contend`]), those of
//! its uncached handles included, since a mapping of an uncached handle reads
//! into the page cache shared by the cached handles (`fuse_file_mmap`), and a
//! guest may send those reads as any other. An open meanwhile does not cache
//! pages, so its handle never extends the wait: the opener waited for by the
//! handles may itself wait for a request of that handle. A file whose changes
//! cannot be watched delays nothing: the waiting requests fail with `EIO`
//! instead.
//!
//! A read that fills the page cache of the guest through an uncached handle
//! first gets the lease ([`Grant::filling`]), so no page of the file is cached
//! without one.

mod breaking;
mod contend;
mod fill;
mod grant;
mod lease;
mod pause;
mod recall;
#[cfg(test)]
mod tests;

use std::ops::{Deref, DerefMut};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::Notify;

use breaking::Breaking;
use contend::{Need, Presence};
use grant::Until;
pub use grant::{Grant, Postponed, Unserved};
pub use lease::Pages;
use lease::{Kept, Lease, Remains, Then};

use crate::data::descriptor_budget::{AskedBack, IdleLease, LeaseHolder, OpenFailed};
use crate::data::leases::{Coverage, LeaseFile, LeaseNotPlaced, Leases, Writer};
use crate::data::locks::FollowsDescription;
use crate::data::recall::{Delivery, LapseRegistration, Recalls};
use crate::data::unnamed::NodeFd;
use crate::host::attr::NodeIdentity;
use crate::host::lease::{Kind, LeaseError};
use crate::host::{Description, Transfer};

#[derive(Debug)]
pub struct FileCache {
    node_id: u64,
    identity: NodeIdentity,
    coverage: Coverage,
    recalls: Arc<Recalls>,
    leases: Arc<Leases>,
    state: Mutex<State>,
    /// The [`Presence`] of the session as its cache was last unlocked, or as
    /// it last claimed the lease.
    presence: Mutex<Presence>,
    changed: Notify,
    _lapse: LapseRegistration,
}

#[derive(Debug, Default)]
struct State {
    lease: Lease,
    handles: usize,
    cached: usize,
    epoch: u64,
    /// How many opens wait to read or write the file in a way the description of
    /// the session does not.
    widening: usize,
    /// How many requests wait for the lease: the reads that fill the page
    /// cache for [`Lease::Wanted`] to end, and the requests of every handle for
    /// [`Lease::Waiting`] to end.
    waiters: usize,
    pin: Option<NodeFd>,
    /// The open in flight that waits for the kernel to end the break of a
    /// lease of another process, which every wait of the cache for such a
    /// break shares ([`FileCache::break_ended`]). Boxed because it is rare, so
    /// a cache without a break does not spend memory on it. The box is
    /// allocated infallibly, as the watch channel for the break is, so a
    /// refusal aborts the process.
    breaking: Option<Box<Breaking>>,
    /// The host refused the lease in a way it answers every try alike
    /// ([`crate::host::lease::LeaseError::refuses_the_inode`]), or no rule
    /// keeps the immutable file immutable any more, so an open does not try
    /// again.
    refused: bool,
    /// What the guest keeps of an immutable file after the lease on the
    /// description of the session ended without a recall.
    remains: Option<Remains>,
}

/// The state of a cache, locked. Its presence is published when the lock is
/// released, and a change of it is signalled to the requests and the sessions
/// that wait for this one.
struct Locked<'a> {
    cache: &'a FileCache,
    state: MutexGuard<'a, State>,
}

impl Deref for Locked<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        &self.state
    }
}

impl DerefMut for Locked<'_> {
    fn deref_mut(&mut self) -> &mut State {
        &mut self.state
    }
}

impl Locked<'_> {
    /// Publishes the presence of the session as it is now, before the lock is
    /// released.
    fn publish(&mut self) {
        let presence = Presence::of(&self.state);
        if std::mem::replace(&mut *self.cache.published_presence(), presence) != presence {
            self.cache.changed.notify_waiters();
        }
    }
}

impl Drop for Locked<'_> {
    fn drop(&mut self) {
        self.publish();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Access {
    read: bool,
    write: bool,
}

impl Access {
    fn wanted(flags: OFlags) -> Self {
        Self {
            read: !flags.contains(OFlags::WRONLY),
            write: flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::TRUNC),
        }
    }

    fn of(mode: OFlags) -> Self {
        Self {
            read: !mode.contains(OFlags::WRONLY),
            write: mode.intersects(OFlags::WRONLY | OFlags::RDWR),
        }
    }

    fn covers(self, other: Self) -> bool {
        (self.read || !other.read) && (self.write || !other.write)
    }

    fn and(self, other: Self) -> Self {
        Self {
            read: self.read || other.read,
            write: self.write || other.write,
        }
    }

    fn kind(self) -> Kind {
        if self.write { Kind::Write } else { Kind::Read }
    }
}

/// `None` while the description of `kept` lives, open or used after its close.
fn reopened_access(kept: &Kept) -> Option<Access> {
    kept.description()
        .is_none()
        .then(|| Access::of(kept.access()))
}

/// Opens through `open`, such as [`Description::open`].
fn open_with(
    pinned: BorrowedFd<'_>,
    access: Access,
    open: fn(BorrowedFd<'_>, OFlags) -> Result<Arc<Description>, Errno>,
) -> Result<Arc<Description>, Errno> {
    if !access.write {
        return open(pinned, OFlags::RDONLY);
    }
    match open(pinned, OFlags::RDWR) {
        Err(Errno::ACCESS) if !access.read => open(pinned, OFlags::WRONLY),
        opened => opened,
    }
}

impl FileCache {
    #[must_use]
    pub fn new(
        node_id: u64,
        identity: NodeIdentity,
        coverage: Coverage,
        recalls: &Arc<Recalls>,
        leases: &Arc<Leases>,
    ) -> Arc<Self> {
        let cache = Arc::new_cyclic(|cache: &Weak<Self>| Self {
            node_id,
            identity,
            coverage,
            recalls: Arc::clone(recalls),
            leases: Arc::clone(leases),
            state: Mutex::default(),
            presence: Mutex::default(),
            changed: Notify::new(),
            _lapse: recalls.register(cache.clone()),
        });
        leases.join(identity, &cache);
        cache
    }

    /// Every other cache of the file whose lease excludes the open makes way
    /// first ([`Self::make_way`]). A session with a lease recalls its pages
    /// before it opens the file again, so that its own description does not
    /// break its lease.
    ///
    /// `created` is the descriptor a create made the file with. It is taken
    /// only where the cache describes the file with it, so an open delayed
    /// before that leaves it to the next try: a file made with a mode that
    /// denies its owner cannot be opened again.
    pub fn open(
        self: &Arc<Self>,
        pinned: &NodeFd,
        flags: OFlags,
        locks: &impl FollowsDescription,
        created: &mut Option<OwnedFd>,
    ) -> Result<Grant, Unserved> {
        let transfer = Transfer::of(pinned.as_fd(), flags)?;
        let wanted = Access::wanted(flags);
        let reopened = self.locked().reopens();
        let writer = self.make_way(
            reopened.map_or(wanted, |access| access.and(wanted)).kind(),
            Need::Open,
        )?;
        let mut asked = AskedBack::NOTHING;
        let opened = {
            let mut state = self.locked();
            let opened = self
                .opened(&mut state, pinned, flags, locks, created)
                .and_then(|description| {
                    if self.recalls.delivery() == Delivery::Possible {
                        self.lease(&mut state);
                    }
                    self.truncate(&mut state, flags, description)
                });
            if opened.is_err() {
                state.close_if_unused();
                asked = self.count_lease_without_handles(&mut state);
            }
            opened.map(|()| self.grant(&mut state, transfer))
        };
        // The presence of the description is published once the lock above
        // is released, so the writer may stop counting.
        drop(writer);
        asked.give_back();
        opened
    }

    fn opened(
        self: &Arc<Self>,
        state: &mut State,
        pinned: &NodeFd,
        flags: OFlags,
        locks: &impl FollowsDescription,
        created: &mut Option<OwnedFd>,
    ) -> Result<Option<Arc<Description>>, Unserved> {
        let wanted = Access::wanted(flags);
        let widens = state
            .lease
            .access()
            .is_some_and(|access| !Access::of(access).covers(wanted));
        match state.lease {
            Lease::Held { .. } if widens => {
                self.recall(state, Then::Release);
                return Err(self.widening(state));
            }
            Lease::Recalling { .. } if widens => return Err(self.widening(state)),
            _ => {}
        }
        state.pin = Some(pinned.clone());
        let description = self.describe(state, pinned, wanted, created)?;
        if let Some(description) = &description {
            locks.follow(description)?;
            if flags.contains(OFlags::DIRECT) {
                description.accept(true)?;
            }
        }
        Ok(description)
    }

    /// `description` is the one the open returned, which the session may keep
    /// only while it is used.
    fn truncate(
        self: &Arc<Self>,
        state: &mut State,
        flags: OFlags,
        description: Option<Arc<Description>>,
    ) -> Result<(), Unserved> {
        if !flags.contains(OFlags::TRUNC) {
            return Ok(());
        }
        let description = match description {
            Some(description) if !matches!(state.lease, Lease::Waiting { .. }) => description,
            _ => {
                return Err(self
                    .wait_for_lease(
                        state,
                        Until::Usable {
                            through: Pages::Uncached,
                        },
                    )
                    .into());
            }
        };
        let cut = self.leases.cut_file(description.fd(), 0)?;
        rustix::fs::ftruncate(description.fd(), 0)?;
        drop(cut);
        Ok(())
    }

    /// A description opened while another session claims a lease that it
    /// would block is kept only while it is used ([`Self::keep`]).
    fn describe(
        self: &Arc<Self>,
        state: &mut State,
        pinned: &NodeFd,
        wanted: Access,
        created: &mut Option<OwnedFd>,
    ) -> Result<Option<Arc<Description>>, Unserved> {
        match &mut state.lease {
            Lease::Closed => {
                let description = match created.take() {
                    Some(fd) => Description::of(fd, OFlags::RDWR),
                    None => self.open_for(pinned, wanted)?,
                };
                state.lease = Lease::Open(self.keep(Arc::clone(&description)));
                Ok(Some(description))
            }
            Lease::Open(kept) => self.reopen(kept, pinned, wanted).map(Some),
            Lease::Waiting {
                kept,
                claimed,
                watch,
                ..
            } => {
                let held = Access::of(kept.access());
                if held.covers(wanted) {
                    return Ok(kept.description());
                }
                let description = self.open_for(pinned, held.and(wanted))?;
                let kind = Kind::of(description.access());
                if kind != kept.kind() {
                    if watch.is_ok() {
                        *watch = self
                            .leases
                            .watch(description.fd(), self, kind)
                            .ok_or(Errno::IO);
                    }
                    *claimed = false;
                }
                *kept = self.keep(Arc::clone(&description));
                Ok(Some(description))
            }
            Lease::Wanted { kept, .. } => {
                let held = Access::of(kept.access());
                if held.covers(wanted) {
                    return self.reopen(kept, pinned, wanted).map(Some);
                }
                // The reads that wait for the lease get it on the new
                // description.
                let description = self.open_for(pinned, held.and(wanted))?;
                state.lease = Lease::Open(self.keep(Arc::clone(&description)));
                self.changed.notify_waiters();
                Ok(Some(description))
            }
            // A lease is placed on a description that supports the open: the
            // caller recalled one that does not.
            lease => Ok(lease.description().cloned()),
        }
    }

    /// The description of `kept` that reads and writes as `wanted`, opened
    /// again where it was closed or does not.
    fn reopen(
        self: &Arc<Self>,
        kept: &mut Kept,
        pinned: &NodeFd,
        wanted: Access,
    ) -> Result<Arc<Description>, Unserved> {
        if let Some(description) = kept.open()
            && Access::of(description.access()).covers(wanted)
        {
            return Ok(Arc::clone(description));
        }
        let held = Access::of(kept.access());
        let description = match kept.description() {
            Some(description) if held.covers(wanted) => description,
            _ => self.open_for(pinned, held.and(wanted))?,
        };
        *kept = self.keep(Arc::clone(&description));
        Ok(description)
    }

    /// The description the requests of the session go through, opened again
    /// where it was closed. While the session waits for the lease
    /// ([`Lease::Waiting`]), only a request that neither reads nor writes the
    /// file goes through it ([`Grant::lock_description`]), and the lease is
    /// still tried on it.
    fn session_description(
        self: &Arc<Self>,
        state: &mut State,
    ) -> Result<Arc<Description>, Unserved> {
        let State { lease, pin, .. } = state;
        match lease {
            Lease::Open(kept) | Lease::Wanted { kept, .. } | Lease::Waiting { kept, .. } => {
                let pin = pin.as_ref().ok_or(Errno::BADF)?;
                let access = Access::of(kept.access());
                self.reopen(kept, pin, access)
            }
            lease => Ok(lease.description().cloned().ok_or(Errno::BADF)?),
        }
    }

    /// The open never waits for the lease of another opener to break while it
    /// holds the lock of the cache, since the break of a lease of another
    /// session can need that lock. It starts the break, and the request waits
    /// for it outside the lock. An open that finds no descriptor left evicts
    /// node slots to make room, and where none is left, the request gives the
    /// idle lease the budget asks back outside the lock, and runs again.
    fn open_for(
        self: &Arc<Self>,
        pinned: &NodeFd,
        access: Access,
    ) -> Result<Arc<Description>, Unserved> {
        let opened = self.leases.descriptor_budget().open_closing_node_slots(|| {
            open_with(pinned.as_fd(), access, Description::open_without_waiting)
        });
        match opened {
            Ok(description) => Ok(description),
            Err(OpenFailed {
                errno: Errno::WOULDBLOCK,
                ..
            }) => Err(self.wait_for_break(pinned, access).into()),
            Err(OpenFailed { asked, .. }) if asked.asks_a_lease() => {
                Err(self.give_back_first(asked).into())
            }
            Err(OpenFailed { errno, .. }) => Err(errno.into()),
        }
    }

    /// The lease is placed on the description of the handle being opened, so
    /// it needs no slot of the budget until the last handle is closed
    /// ([`Self::count_lease_without_handles`]).
    fn lease(self: &Arc<Self>, state: &mut State) {
        let Lease::Open(Kept::Open(description)) = &state.lease else {
            self.retake(state);
            return;
        };
        if state.refused || state.widening_replaces(description) {
            return;
        }
        let file = LeaseFile::new(&self.leases, Arc::clone(description), None, self);
        match self.place(&file) {
            Ok(()) => state.lease_taken(file, self.coverage),
            Err(LeaseNotPlaced::Host(refused)) if refused.refuses_the_inode() => {
                state.refused = true;
            }
            Err(LeaseNotPlaced::Host(_) | LeaseNotPlaced::Stopping) => {}
        }
    }

    /// Places the lease of `file` on the host, or nowhere for an immutable
    /// node, whose pages nothing but the server takes back. As the host does
    /// for a read lease, the lease of an immutable node is blocked while
    /// another session of the server writes the file or is about to
    /// ([`Leases::written_except`]), and none is placed once the server
    /// stops. It runs under the lock of this cache, which a writer takes to
    /// recall the lease ([`Self::give_way`]).
    fn place(&self, file: &LeaseFile) -> Result<(), LeaseNotPlaced> {
        match self.coverage {
            Coverage::HostLease => self.leases.take(file.fd(), file.kind()),
            Coverage::Immutable if self.leases.written_except(self.identity, Some(self)) => {
                Err(LeaseNotPlaced::Host(LeaseError::Blocked))
            }
            Coverage::Immutable => self.leases.place_immutable_lease(),
        }
    }

    /// Once no handle of the session has the file open, the description of the
    /// lease stays open for the lease alone, so the lease needs a slot of the
    /// budget. Where the budget refuses it, the lease is given up. A lease that
    /// a recall gives up anyway needs none. Returns the lease that a full budget
    /// asks back, which the caller gives back outside the lock.
    ///
    /// The lease of an immutable node needs no description: its description
    /// is closed without a recall, the pages the guest keeps stay true until a
    /// writer recalls them ([`Remains`]), and the next open takes the lease
    /// again with them kept. One in a recall needs no slot either, since it
    /// is given up once the recall ends.
    fn count_lease_without_handles(self: &Arc<Self>, state: &mut State) -> AskedBack {
        if state.handles > 0 {
            return AskedBack::NOTHING;
        }
        if self.coverage == Coverage::Immutable {
            self.close_immutable_lease(state);
            return AskedBack::NOTHING;
        }
        let file = match &mut state.lease {
            Lease::Held { file, .. }
            | Lease::Recalling {
                file,
                then: Then::Settle,
                ..
            } if file.slot().is_none() => file,
            _ => return AskedBack::NOTHING,
        };
        match self.leases.slot(self) {
            Ok(slot) => {
                slot.idle(IdleLease::Pages);
                file.set_slot(Some(slot));
                AskedBack::NOTHING
            }
            Err(asked) => {
                self.give_up_lease(state);
                asked
            }
        }
    }

    /// A lease in a recall that settles it is given up once the recall ends.
    fn give_up_lease(self: &Arc<Self>, state: &mut State) {
        if let Lease::Recalling { then, .. } = &mut state.lease
            && matches!(then, Then::Settle)
        {
            *then = Then::Release;
        } else {
            self.recall(state, Then::Release);
        }
    }

    /// Keeps the pages the guest cached under the held immutable lease of a
    /// session without handles as [`Remains`], unless the server stops: the
    /// lease is then recalled and given up.
    fn close_immutable_lease(self: &Arc<Self>, state: &mut State) {
        if !matches!(state.lease, Lease::Held { .. }) {
            return;
        }
        let Ok(registered) = self.leases.place_unplaced(self) else {
            self.recall(state, Then::Release);
            return;
        };
        if let Lease::Held { covered, .. } = std::mem::take(&mut state.lease) {
            state.remains = Some(Remains::Pages {
                covered,
                registered,
            });
        }
    }

    /// Every other cache of the file whose lease excludes `kind` makes way.
    /// For a description that writes the file, a writer is counted first,
    /// and the grants under the immutable delegations of the file are
    /// recalled, which the request waits for before it reaches the host: no
    /// change of the host breaks them. The caller drops the writer once the
    /// presence of its description is published.
    fn make_way(&self, kind: Kind, need: Need) -> Result<Option<Writer>, Postponed> {
        let writer = (kind == Kind::Write).then(|| self.leases.count_writer(self.identity));
        let recalling = match &writer {
            Some(_) => self.leases.recall_immutable_delegations(self.identity),
            None => Vec::new(),
        };
        if !recalling.is_empty() {
            return Err(Postponed::recalls(recalling, writer.into_iter().collect()));
        }
        for other in self.leases.others(self.identity, self) {
            if let Err(postponed) = other.give_way(kind, need) {
                return Err(postponed.counting(writer.into_iter().collect()));
            }
        }
        Ok(writer)
    }

    /// Called by another session of the file, never under the lock of its own
    /// cache. A description that the lease of that session excludes is closed
    /// once it takes a lease, and the claim of the session ends. For an open,
    /// only a description that no request uses while the session waits for the
    /// lease is closed, so that the opener may take a lease, and the claim
    /// stays.
    ///
    /// The pages the guest keeps of an immutable file without a lease
    /// ([`Remains`]) are recalled for a writer, which waits for the recall.
    fn give_way(self: &Arc<Self>, kind: Kind, need: Need) -> Result<(), Postponed> {
        let mut state = self.locked();
        if Kind::Read.excludes(kind) {
            match state.remains.take() {
                Some(Remains::Pages { registered, .. }) => {
                    self.recall_remains(&mut state, registered);
                    return Err(self.wait_until(Until::Settled));
                }
                Some(recalling @ Remains::Recalling { .. }) => {
                    state.remains = Some(recalling);
                    return Err(self.wait_until(Until::Settled));
                }
                remains @ (Some(Remains::Unanswered) | None) => state.remains = remains,
            }
        }
        let watch = match &mut state.lease {
            Lease::Held { file, .. } if file.kind().excludes(kind) => {
                self.leases.watch(file.fd(), self, file.kind())
            }
            Lease::Recalling { file, .. } if file.kind().excludes(kind) => {
                return Err(self.wait_until(Until::Settled));
            }
            Lease::Waiting { kept, claimed, .. } if kept.kind().excludes(kind) => {
                kept.close();
                if need == Need::Lease {
                    *claimed = false;
                }
                return Ok(());
            }
            Lease::Wanted { kept, claimed, .. }
                if need == Need::Lease && kept.kind().excludes(kind) =>
            {
                kept.close();
                *claimed = false;
                return Ok(());
            }
            Lease::Open(kept) if need == Need::Lease && kept.kind().excludes(kind) => {
                kept.close();
                return Ok(());
            }
            _ => return Ok(()),
        };
        self.recall(&mut state, Then::Break(watch));
        Err(self.wait_until(Until::Settled))
    }

    fn requested(self: &Arc<Self>, taken: bool, epoch: u64) {
        let mut state = self.locked();
        if taken
            && state.epoch == epoch
            && let Lease::Held { covered, .. } = &mut state.lease
        {
            *covered = true;
        }
        self.retake(&mut state);
    }

    pub(crate) fn holds(&self) -> Option<Kind> {
        self.presence().holds
    }

    fn others_wait(&self) -> bool {
        self.leases.arbitrate(self.identity, self, |others| {
            others.iter().any(|other| other.presence().waits)
        })
    }

    fn locked(&self) -> Locked<'_> {
        Locked {
            cache: self,
            state: self.state.lock().unwrap_or_else(PoisonError::into_inner),
        }
    }
}

impl LeaseHolder for FileCache {
    fn give_back(self: Arc<Self>) {
        let mut state = self.locked();
        if state.handles == 0 {
            self.give_up_lease(&mut state);
        }
    }
}

impl Drop for FileCache {
    fn drop(&mut self) {
        self.leases.leave(self.identity);
    }
}

impl State {
    /// The access a closed description of the session is opened with again.
    fn reopens(&self) -> Option<Access> {
        match &self.lease {
            Lease::Open(kept) | Lease::Wanted { kept, .. } => reopened_access(kept),
            _ => None,
        }
    }

    /// [`Self::reopens`] for a lock, which also opens the description again
    /// while the session waits for the lease ([`Lease::Waiting`]).
    fn reopens_for_locks(&self) -> Option<Access> {
        match &self.lease {
            Lease::Waiting { kept, .. } => reopened_access(kept),
            _ => self.reopens(),
        }
    }

    /// An open that waits to read or write the file in a way the description
    /// does not would recall a lease on it. Such an open replaces the
    /// description by one opened for reading and writing.
    fn widening_replaces(&self, description: &Description) -> bool {
        let both = Access {
            read: true,
            write: true,
        };
        self.widening > 0 && !Access::of(description.access()).covers(both)
    }

    fn close_if_unused(&mut self) {
        if self.handles > 0 {
            return;
        }
        self.pin = None;
        if matches!(
            self.lease,
            Lease::Open(_) | Lease::Waiting { .. } | Lease::Wanted { .. }
        ) {
            self.lease = Lease::Closed;
        }
    }

    /// Before the lease, the guest dropped the pages of the file, or did not
    /// cache any. The pages it caches of an immutable node are true whenever
    /// it read them, so they are covered at once, unless a recall of them may
    /// have gone unanswered: the guest then drops them at the next open. The
    /// lease covers what [`Remains`] kept from here on.
    fn lease_taken(&mut self, file: LeaseFile, coverage: Coverage) {
        self.epoch += 1;
        let covered = match self.remains.take() {
            None => coverage == Coverage::Immutable,
            Some(Remains::Pages { covered, .. }) => covered,
            Some(Remains::Recalling { .. } | Remains::Unanswered) => false,
        };
        self.lease = Lease::Held { file, covered };
    }
}

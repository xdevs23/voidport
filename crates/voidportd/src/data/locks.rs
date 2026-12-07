//! POSIX gives a record lock to its process for the whole file, whichever
//! descriptor placed it, so the server stores its locks per file and lock
//! holder, never per handle. The wire identifies that process by a lock holder
//! id.
//!
//! The server checks the lock holders of one session against each other and
//! places the union of their locks as OFD locks (see [`crate::host::lock`]) on
//! the one description the session reads and writes the file through
//! ([`crate::data::cache`]). The kernel cannot separate the lock holders of one
//! description: their locks coalesce instead of conflicting. The set references
//! the description while a lock holder has a lock through it or a blocking
//! request waits; the description itself belongs to the file of the session,
//! which closes it.
//!
//! A `flock(2)` lock belongs to an open file description of the guest, its
//! holder, and never meets a record lock. The server knows that holder by the
//! handle of the description and not by its lock holder id: the guest derives
//! that id from the address of the description, which a description opened
//! after a close may reuse while the Release of the closed one is still on its
//! way. The server checks the `flock` holders of one session against each
//! other in [`FileFlocks`] and places the strongest of their locks with
//! `flock(2)` on one description of the file, so other sessions and host
//! processes meet them as one lock. A directory the
//! namespace synthesizes has no host directory: each open of it has a set that
//! places its strongest lock on the one lock the server keeps for that
//! directory ([`SynthesizedFlocks`]), which every session of the server meets.
//!
//! A blocking request waits for an event, never for time: a lock of another
//! holder of the set, or of another open of a synthesized directory, wakes it
//! when that lock changes ([`Blocked::ServerLock`]), and a lock on the host is
//! waited for in a host call on a thread of its own ([`HostLockWaiters`],
//! [`FileLocks::wait_on_host`], [`FileFlocks::wait_on_host`]). That call
//! sleeps on the description the other holders lock through, and the host
//! converts what they hold on its range once it grants the lock. A grant of a
//! read lock, or of a shared `flock` lock, weakens a write or exclusive lock
//! there, so a request that places one first ends such a call and waits,
//! holding no thread, until it has left the kernel ([`Blocked::Sleepers`]).
//! New calls it would weaken wait behind it meanwhile, so the calls it ends
//! cannot keep it waiting. A grant the set cannot record is given back as a
//! [`HostGrant`] that restores what the other holders hold.
//!
//! Each request carries a [`LockRequester`], which identifies the handle that
//! carried the request. A set fails the request with `EBADF` when the guest
//! released that handle ([`HandleRelease`]).

mod release;
mod sleepers;
mod synthesized;
mod waiters;

pub use release::{HandleRelease, LockRequester, Released};
pub use sleepers::Leaving;
pub use synthesized::SynthesizedFlocks;
pub use waiters::{HostLockWaiters, WaitingThread};

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::watch;
use voidport_memory::{
    Attempt, Memory, Places, Promise, Refused, Reserved, Room as _, Spare, Spent,
};

use sleepers::{QueuesWriters, Sleepers, WriterQueue};

use crate::host::Description;
use crate::host::attr::NodeIdentity;
use crate::host::lock::{
    Conflict, FlockMode, Interrupt, LockKind, LockRange, is_conflict, remove_flock, set, set_flock,
    set_flock_waiting, set_waiting, test,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockAccess {
    read: bool,
    write: bool,
}

impl LockAccess {
    /// The mode with both access bits set, which Linux opens for neither, has
    /// no access at all.
    #[must_use]
    pub fn of(flags: OFlags) -> Self {
        let (write_only, read_write) =
            (flags.contains(OFlags::WRONLY), flags.contains(OFlags::RDWR));
        match (write_only, read_write) {
            (false, false) => Self {
                read: true,
                write: false,
            },
            (true, false) => Self {
                read: false,
                write: true,
            },
            (false, true) => Self {
                read: true,
                write: true,
            },
            (true, true) => Self {
                read: false,
                write: false,
            },
        }
    }

    #[must_use]
    pub fn permits(self, kind: LockKind) -> bool {
        match kind {
            LockKind::Read => self.read,
            LockKind::Write => self.write,
            LockKind::Unlock => true,
        }
    }
}

/// The lock ranges of one holder.
type Records = Reserved<(LockKind, LockRange)>;

/// The room a lock change was given while it parked: a place for its holder
/// in the set, an empty reservation for its ranges, and a place among the
/// sleepers of the set for a request that waits in a host call. A change runs
/// on a pool thread or in the order of its link, so what it was not given it
/// asks the host for without waiting.
#[derive(Debug, Default)]
pub struct LockRoom {
    place: Option<Promise>,
    ranges: Option<Records>,
    sleeper: Option<Promise>,
}

impl LockRoom {
    /// An empty reservation for `len` ranges.
    fn ranges(&mut self, memory: &Arc<Memory>, len: usize) -> Option<Records> {
        self.ranges
            .take()
            .filter(|reserved| reserved.capacity() >= len)
            .or_else(|| memory.optional(|attempt| attempt.reserved(len)))
    }
}

/// The ranges of a holder with `held` ranges once one range changes. A held
/// span has at most two parts outside the change, and only the one span that
/// contains the change has two. The change adds one span.
pub(crate) fn ranges_after_change(held: usize) -> usize {
    held + 2
}

/// In the coordinates of the kernel (see [`LockRange::as_held`]): sorted,
/// disjoint, never of kind unlock.
#[derive(Debug, Default)]
struct Held {
    ranges: Records,
}

impl Held {
    /// The ranges once `range` is set to `kind`, built in `ranges`, an empty
    /// reservation for [`SetState::ranges_after_change`] ranges.
    fn applied(&self, kind: LockKind, range: LockRange, mut ranges: Records) -> Records {
        for &(held, span) in self.ranges.iter() {
            if span.end < range.start || span.start > range.end {
                ranges.push((held, span));
                continue;
            }
            // The overlapped span retains what lies outside the new range. Each
            // bound is in range: the span starts before the range only when the
            // range does not start at 0, and ends after it only when the range
            // does not end at the last byte.
            if span.start < range.start {
                ranges.push((held, LockRange::new(span.start, range.start - 1)));
            }
            if span.end > range.end {
                ranges.push((held, LockRange::new(range.end + 1, span.end)));
            }
        }
        if kind != LockKind::Unlock {
            ranges.push((kind, range));
        }
        // The spans are disjoint, so no two start at one offset.
        ranges.sort_unstable_by_key(|&(_, span)| span.start);
        // Adjacent ranges of one kind are one lock, as the kernel merges them.
        ranges.dedup_by(|&mut (held, span), (last, joined)| {
            let adjacent = *last == held && joined.end.checked_add(1) == Some(span.start);
            if adjacent {
                joined.end = span.end;
            }
            adjacent
        });
        ranges
    }

    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    fn writes(&self) -> bool {
        self.ranges.iter().any(|&(kind, _)| kind == LockKind::Write)
    }

    fn conflict(&self, kind: LockKind, range: LockRange) -> Option<(LockKind, LockRange)> {
        self.ranges.iter().copied().find(|&(held, span)| {
            span.start <= range.end
                && range.start <= span.end
                && (kind == LockKind::Write || held == LockKind::Write)
        })
    }
}

/// The release is explicit because the description outlives the reference of
/// the set: a copy elsewhere, such as in a child process between its fork and
/// its exec, preserves the locks until that copy closes.
fn unlock_all(description: &Description) {
    unlock_on_host(description, LockRange::whole_file());
}

/// An unlock cannot conflict. Should it fail, closing the description still
/// releases the locks with its last reference.
fn unlock_on_host(description: &Description, range: LockRange) {
    if let Err(errno) = set(description.fd(), LockKind::Unlock, range) {
        tracing::warn!(%errno, "a lock range could not be released on the host");
    }
}

#[derive(Debug, Default)]
struct Holder {
    held: Held,
    waiters: usize,
}

impl Holder {
    fn idle(&self) -> bool {
        self.held.is_empty() && self.waiters == 0
    }
}

#[derive(Debug)]
pub enum Placed {
    Done,
    Waiting(Blocked),
    /// Nothing changed: the host failed to allocate a place for the holder in
    /// the set, room to record the change, or a place among the sleepers for
    /// a request that waits in a host call.
    NeedsRoom(Wanted),
}

/// What a request waits on before it is tried again.
#[derive(Debug)]
pub enum Blocked {
    /// A lock the server keeps: of another holder of the set, or of another
    /// open of a directory the namespace synthesizes. The receiver sees its
    /// next change, which is also when a request queued ahead of the waiting
    /// one leaves the queue.
    ServerLock(watch::Receiver<()>),
    /// A lock on the host, which the request waits for in a host call, with
    /// its place among the sleepers of the set.
    HostLock(Promise),
    /// Requests of the set that sleep in host calls for a lock whose grant
    /// would weaken the one asked for, also of a request that did not ask to
    /// wait.
    Sleepers(Leaving),
}

/// Why a change of the set left it as it was.
#[derive(Clone, Copy, Debug)]
enum Unchanged {
    /// Another holder of the set has a lock in the way.
    Held,
    Host(Errno),
    NeedsRoom,
    /// A request that waits in a host call has no place among the sleepers.
    NeedsSleeperRoom,
}

/// What a request waits on, before the set gives it what that needs.
enum Wait {
    /// A change of the set, or of the lock the server keeps for it.
    Changes(watch::Receiver<()>),
    Host,
    /// The receiver sees the next sleeper leave.
    Sleepers(watch::Receiver<()>),
}

/// What `wait` needs: a place among the sleepers for a wait in a host call,
/// and a place in the queue of the set, which `queue` enters, for a wait for
/// sleepers to leave.
fn blocked<M: 'static>(
    wait: Wait,
    sleepers: &mut Sleepers<M>,
    room: &mut LockRoom,
    queue: impl FnOnce(watch::Receiver<()>) -> Leaving,
) -> Result<Blocked, Unchanged> {
    match wait {
        Wait::Changes(changes) => Ok(Blocked::ServerLock(changes)),
        Wait::Host => sleepers
            .place(room)
            .map(Blocked::HostLock)
            .ok_or(Unchanged::NeedsSleeperRoom),
        Wait::Sleepers(left) => Ok(Blocked::Sleepers(queue(left))),
    }
}

fn announce(changed: &watch::Sender<()>) {
    changed.send_modify(|()| {});
}

/// What the host call of a waiting request came to: the grant, or `None`
/// when another change of the set ended the call or comes first, after which
/// the request is tried again.
fn slept(
    called: Result<(), Errno>,
    released: bool,
    interrupt: &Interrupt,
    grant: impl FnOnce() -> HostGrant,
) -> Result<Option<HostGrant>, Errno> {
    match called {
        Ok(()) if released => {
            drop(grant());
            Err(Errno::BADF)
        }
        Ok(()) => Ok(Some(grant())),
        Err(_) if released => Err(Errno::BADF),
        Err(errno) if errno == Errno::INTR && !interrupt.cancelled() => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// A lock the host granted a waiting request on a description, which its set
/// has not recorded. Dropped unrecorded, the grant is given back: the host
/// lock returns to what the holders of the set hold, so a grant on a
/// description the set no longer locks through is unlocked.
#[derive(Debug)]
pub struct HostGrant {
    set: GrantedIn,
    description: Arc<Description>,
    recorded: bool,
}

#[derive(Debug)]
enum GrantedIn {
    /// `range` in the coordinates of the kernel.
    Records {
        locks: Weak<FileLocks>,
        range: LockRange,
    },
    Flocks(Weak<FileFlocks>),
}

impl HostGrant {
    /// Recorded by a change of the set that placed the lock on `current`.
    fn record_on(&mut self, current: Option<&Arc<Description>>) {
        self.recorded = current.is_some_and(|current| Arc::ptr_eq(current, &self.description));
    }
}

impl Drop for HostGrant {
    fn drop(&mut self) {
        if self.recorded {
            return;
        }
        match &self.set {
            GrantedIn::Records { locks, range } => match locks.upgrade() {
                Some(locks) => locks.give_back(&self.description, *range),
                None => unlock_on_host(&self.description, range.from_held()),
            },
            GrantedIn::Flocks(flocks) => match flocks.upgrade() {
                Some(flocks) => flocks.give_back(&self.description),
                None => remove_flock_on_host(&self.description),
            },
        }
    }
}

impl From<Errno> for Unchanged {
    fn from(errno: Errno) -> Self {
        Self::Host(errno)
    }
}

/// The room a lock change that could not wait for memory needs. Weak, because
/// the set lives as long as the handles of the session on the file: a wait for
/// memory does not preserve its locks.
#[derive(Debug)]
pub struct Wanted {
    set: WantedIn,
    holder: u64,
    /// Whether the change waits in a host call, and needs a place among the
    /// sleepers of the set too.
    sleeps: bool,
    memory: Arc<Memory>,
    /// Reports whether the guest released the handle that carried the lock
    /// change.
    released: Released,
}

#[derive(Debug)]
enum WantedIn {
    Records(Weak<FileLocks>),
    Flocks(Weak<FileFlocks>),
}

impl WantedIn {
    /// A place among the sleepers of the set. `Ok(None)` when the set is gone.
    fn sleeper_place(&self, attempt: &Attempt<'_>) -> Result<Option<Promise>, Refused> {
        match self {
            Self::Records(locks) => locks.upgrade().map_or(Ok(None), |locks| {
                locks.state().sleepers.promise(attempt).map(Some)
            }),
            Self::Flocks(flocks) => flocks.upgrade().map_or(Ok(None), |flocks| {
                flocks.state().sleepers.promise(attempt).map(Some)
            }),
        }
    }
}

impl Wanted {
    /// Parks until the host gives the room, for the next run of the change.
    /// Returns `None` when the set is gone or the guest released the handle
    /// that carried the change. The next run of the change then fails with
    /// `EBADF`.
    pub async fn obtain(&self) -> Option<LockRoom> {
        tokio::select! {
            biased;
            () = self.released.released() => None,
            room = self.room() => room,
        }
    }

    /// Obtains the place before the ranges, and the ranges before the place
    /// among the sleepers: a place given back after the host denies a later
    /// part would wake this park again at once. A `flock` holder does not
    /// record a range.
    async fn room(&self) -> Option<LockRoom> {
        let place = self
            .memory
            .obtain(|attempt| match &self.set {
                WantedIn::Records(locks) => locks.upgrade().map_or(Ok(None), |locks| {
                    locks
                        .state()
                        .holders
                        .place_for(self.holder, attempt)
                        .map(Some)
                }),
                WantedIn::Flocks(flocks) => flocks.upgrade().map_or(Ok(None), |flocks| {
                    flocks
                        .state()
                        .holders
                        .place_for(self.holder, attempt)
                        .map(Some)
                }),
            })
            .await?;
        let ranges = match &self.set {
            WantedIn::Records(locks) => Some(
                self.memory
                    .obtain(|attempt| {
                        locks.upgrade().map_or(Ok(None), |locks| {
                            let len = locks.state().ranges_after_change(self.holder);
                            attempt.reserved(len).map(Some)
                        })
                    })
                    .await?,
            ),
            WantedIn::Flocks(_) => None,
        };
        let sleeper = if self.sleeps {
            Some(
                self.memory
                    .obtain(|attempt| self.set.sleeper_place(attempt))
                    .await?,
            )
        } else {
            None
        };
        Some(LockRoom {
            place,
            ranges,
            sleeper,
        })
    }
}

/// The answer to a change of a set from what the change did. `wanted` is
/// told whether the change waits in a host call.
fn placed_from(
    changed: Result<(), Unchanged>,
    wanted: impl FnOnce(bool) -> Wanted,
) -> Result<Placed, Errno> {
    match changed {
        Ok(()) => Ok(Placed::Done),
        Err(Unchanged::NeedsRoom) => Ok(Placed::NeedsRoom(wanted(false))),
        Err(Unchanged::NeedsSleeperRoom) => Ok(Placed::NeedsRoom(wanted(true))),
        Err(Unchanged::Held) => Err(Errno::AGAIN),
        Err(Unchanged::Host(errno)) => Err(errno),
    }
}

/// The holders of one set, keyed by the id the wire names them with: the lock
/// holder id of a record lock, the handle of a `flock(2)` lock.
#[derive(Debug)]
struct Holders<T> {
    map: HashMap<u64, T>,
    /// The room the map has for holders not entered yet, which a [`LockRoom`]
    /// is promised.
    spare: Spare,
}

impl<T: Default + 'static> Holders<T> {
    fn new(memory: &Arc<Memory>) -> Self {
        Self {
            map: HashMap::new(),
            spare: Spare::new(memory),
        }
    }

    fn memory(&self) -> &Arc<Memory> {
        self.spare.memory()
    }

    /// The place `holder` needs in the map, or `None` when it is in already.
    fn place_for(
        &mut self,
        holder: u64,
        attempt: &Attempt<'_>,
    ) -> Result<Option<Promise>, Refused> {
        if self.map.contains_key(&holder) {
            return Ok(None);
        }
        self.promise(attempt).map(Some)
    }

    /// Whether `holder` is in the map, or `room` has a place for it: the one
    /// it was given, or one the host gives without waiting.
    fn has_place(&mut self, holder: u64, room: &mut LockRoom) -> bool {
        if self.map.contains_key(&holder) || room.place.is_some() {
            return true;
        }
        let memory = Arc::clone(self.memory());
        room.place = memory.optional(|attempt| self.promise(attempt));
        room.place.is_some()
    }

    /// A free place in the map, or one with room reserved for it now.
    fn promise(&mut self, attempt: &Attempt<'_>) -> Result<Promise, Refused> {
        let Self { map, spare } = self;
        spare.promise(attempt, 1, |attempt, places| {
            attempt.reserve(map, places)?;
            Ok(map.spare())
        })
    }

    /// `holder` in the map, which a new holder enters with nothing held on the
    /// place [`Self::has_place`] finds for it. `None` when it is not in the
    /// map and the host has no place for it.
    fn enter(&mut self, holder: u64, room: &mut LockRoom) -> Option<&mut T> {
        if !self.has_place(holder, room) {
            return None;
        }
        let Self { map, spare } = self;
        match map.entry(holder) {
            Slot::Occupied(entered) => Some(entered.into_mut()),
            Slot::Vacant(vacant) => {
                let mut place = room.place.take()?;
                spare.spend(&mut place).ok()?;
                Some(vacant.insert(T::default()))
            }
        }
    }

    fn forget(&mut self, holder: u64) {
        drop(self.map.remove(&holder));
        self.spare.credit(self.map.spare());
    }

    fn clear(&mut self) {
        self.map.clear();
        let spare = self.map.spare();
        self.spare.credit(spare);
    }
}

#[derive(Debug)]
pub struct FileLocks {
    state: Mutex<SetState>,
    /// Sends whenever a holder places, changes or releases a lock, when a
    /// write request leaves the queue, and when the set is released.
    changed: watch::Sender<()>,
    /// The write requests that wait for the read requests in their way to
    /// leave the kernel. Locked after `state`, never before.
    writers: WriterQueue,
}

#[derive(Debug)]
struct SetState {
    description: Option<Arc<Description>>,
    holders: Holders<Holder>,
    released: bool,
    /// What each asked for, in the coordinates of the kernel.
    sleepers: Sleepers<(LockKind, LockRange)>,
}

fn overlap(one: LockRange, other: LockRange) -> bool {
    one.start <= other.end && other.start <= one.end
}

impl FileLocks {
    #[must_use]
    pub fn new(memory: &Arc<Memory>) -> Self {
        Self {
            state: Mutex::new(SetState {
                description: None,
                holders: Holders::new(memory),
                released: false,
                sleepers: Sleepers::new(memory),
            }),
            changed: watch::Sender::new(()),
            writers: WriterQueue::default(),
        }
    }

    pub fn test(
        &self,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        description: &Description,
    ) -> Result<Option<Conflict>, Errno> {
        let state = self.state();
        if let Some((held, span)) = state.conflict(holder, kind, range.as_held()?) {
            return Ok(Some(Conflict {
                kind: held,
                range: span.from_held(),
                pid: -1,
            }));
        }
        let probe = state.description.as_deref().unwrap_or(description);
        test(probe.fd(), kind, range)
    }

    /// Fails with `EBADF` when the guest released the handle that carried the
    /// request.
    pub fn place(
        self: &Arc<Self>,
        requester: LockRequester<'_>,
        kind: LockKind,
        range: LockRange,
        wait: bool,
        description: &Arc<Description>,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let holder = requester.holder;
        if kind == LockKind::Unlock {
            return self.unlock(requester, range, room);
        }
        let held = range.as_held()?;
        let mut state = self.state();
        if requester.released.is_released() {
            return Err(Errno::BADF);
        }
        state.carry(kind, description)?;
        let placed = match self.try_lock(&mut state, holder, kind, range, wait, &mut room) {
            Ok(None) => Ok(()),
            Ok(Some(waits)) => match self.blocked(&mut state, waits, held, &mut room) {
                Ok(blocked) => match state.holders.enter(holder, &mut room) {
                    Some(waiting) => {
                        waiting.waiters += 1;
                        return Ok(Placed::Waiting(blocked));
                    }
                    None => Err(Unchanged::NeedsRoom),
                },
                Err(unchanged) => Err(unchanged),
            },
            Err(unchanged) => Err(unchanged),
        };
        state.forget_if_idle(holder);
        self.placed(&state, requester, placed)
    }

    /// Returns [`Placed::Done`] or [`Placed::NeedsRoom`]. Fails with `EBADF`
    /// when the guest released the handle that carried the request.
    pub fn unlock(
        self: &Arc<Self>,
        requester: LockRequester<'_>,
        range: LockRange,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let holder = requester.holder;
        let mut state = self.state();
        if requester.released.is_released() {
            return Err(Errno::BADF);
        }
        let unlocked = state.unlock(holder, range.as_held()?, &mut room);
        if unlocked.is_ok() {
            announce(&self.changed);
        }
        state.forget_if_idle(holder);
        self.placed(&state, requester, unlocked)
    }

    /// Returns [`Placed::Waiting`] while another holder or a lock on the host
    /// has the range and the request asked to wait, and while read requests
    /// in the way sleep in the host. `grant` is what the host call of the
    /// request was given, which the set records with the lock. Fails with
    /// `EBADF` after the last handle of the session on the file closes or after
    /// the guest released the handle that carried the request.
    pub fn retry(
        self: &Arc<Self>,
        requester: LockRequester<'_>,
        kind: LockKind,
        range: LockRange,
        wait: bool,
        mut room: LockRoom,
        grant: Option<&mut HostGrant>,
    ) -> Result<Placed, Errno> {
        let holder = requester.holder;
        let held = range.as_held()?;
        let mut state = self.state();
        if state.released || requester.released.is_released() {
            return Err(Errno::BADF);
        }
        let changed = match self.try_lock(&mut state, holder, kind, range, wait, &mut room) {
            Ok(None) => {
                if let Some(grant) = grant {
                    grant.record_on(state.description.as_ref());
                }
                if let Some(waiting) = state.holders.map.get_mut(&holder) {
                    waiting.waiters = waiting.waiters.saturating_sub(1);
                }
                Ok(())
            }
            Ok(Some(waits)) => match self.blocked(&mut state, waits, held, &mut room) {
                Ok(blocked) => return Ok(Placed::Waiting(blocked)),
                Err(unchanged) => Err(unchanged),
            },
            Err(unchanged) => Err(unchanged),
        };
        self.placed(&state, requester, changed)
    }

    /// Runs on a thread of [`HostLockWaiters`], and sleeps in the host call
    /// until the host grants the lock or `interrupt` ends the call. `place` is
    /// the place among the sleepers [`Blocked::HostLock`] gave the request.
    /// `None` when the call was ended for another change of the set, another
    /// holder of the set has a lock in the way, or a write request is queued
    /// ahead of a read request, after which the request is tried again.
    ///
    /// # Errors
    ///
    /// `EBADF` once the set is released, `EINTR` once the wait is cancelled,
    /// and otherwise the host errno.
    pub fn wait_on_host(
        self: &Arc<Self>,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        interrupt: &Arc<Interrupt>,
        mut place: Promise,
    ) -> Result<Option<HostGrant>, Errno> {
        let held = range.as_held()?;
        let description = {
            let mut state = self.state();
            if state.released {
                return Err(Errno::BADF);
            }
            if state.conflict(holder, kind, held).is_some()
                || self.behind_writers(kind, held).is_some()
            {
                return Ok(None);
            }
            let description = Arc::clone(state.description.as_ref().ok_or(Errno::BADF)?);
            state
                .sleepers
                .enter((kind, held), interrupt, &mut place)
                .map_err(|Spent| Errno::NOLCK)?;
            description
        };
        let called = set_waiting(description.fd(), kind, range, interrupt);
        let released = {
            let mut state = self.state();
            state.sleepers.leave(interrupt);
            state.released
        };
        slept(called, released, interrupt, || HostGrant {
            set: GrantedIn::Records {
                locks: Arc::downgrade(self),
                range: held,
            },
            description,
            recorded: false,
        })
    }

    /// Places `kind` on `range` for `holder`, `Ok(None)`, or finds what the
    /// request waits on. A grant of a read lock converts the write locks of
    /// other holders on its range, so a write lock first ends the host calls
    /// of the read requests that overlap it and waits until they have left,
    /// also when it did not ask to wait.
    fn try_lock(
        &self,
        state: &mut SetState,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        wait: bool,
        room: &mut LockRoom,
    ) -> Result<Option<Wait>, Unchanged> {
        let held = range.as_held()?;
        if kind == LockKind::Write
            && let Some(left) = state
                .sleepers
                .end_weakening(|&(asked, span)| asked == LockKind::Read && overlap(span, held))
        {
            return Ok(Some(Wait::Sleepers(left)));
        }
        match state.lock(holder, kind, range, room) {
            Ok(()) => {
                announce(&self.changed);
                Ok(None)
            }
            Err(Unchanged::Held) if wait => Ok(Some(Wait::Changes(self.changed.subscribe()))),
            Err(Unchanged::Host(errno)) if wait && is_conflict(errno) => Ok(Some(
                self.behind_writers(kind, held)
                    .map_or(Wait::Host, Wait::Changes),
            )),
            Err(unchanged) => Err(unchanged),
        }
    }

    /// The changes of the set while a write request queued ahead covers part
    /// of `range`, which a read request waits behind instead of sleeping in
    /// the host. Subscribed before the queue is read, so a write request that
    /// leaves it afterwards is seen.
    fn behind_writers(&self, kind: LockKind, range: LockRange) -> Option<watch::Receiver<()>> {
        if kind != LockKind::Read {
            return None;
        }
        let changes = self.changed.subscribe();
        self.writers.ahead_of(range).then_some(changes)
    }

    /// What `waits` needs from the set; `range` in the coordinates of the
    /// kernel.
    fn blocked(
        self: &Arc<Self>,
        state: &mut SetState,
        waits: Wait,
        range: LockRange,
        room: &mut LockRoom,
    ) -> Result<Blocked, Unchanged> {
        let set = Arc::downgrade(self) as Weak<dyn QueuesWriters>;
        blocked(waits, &mut state.sleepers, room, |left| {
            Leaving::queued(left, set, &self.writers, range)
        })
    }

    /// `range` in the coordinates of the kernel.
    fn give_back(&self, description: &Arc<Description>, range: LockRange) {
        let state = self.state();
        let locked_through = state
            .description
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, description));
        if locked_through {
            state.restore_on_host(description, range);
        } else {
            unlock_on_host(description, range.from_held());
        }
    }

    fn placed(
        self: &Arc<Self>,
        state: &SetState,
        requester: LockRequester<'_>,
        changed: Result<(), Unchanged>,
    ) -> Result<Placed, Errno> {
        placed_from(changed, |sleeps| Wanted {
            set: WantedIn::Records(Arc::downgrade(self)),
            holder: requester.holder,
            sleeps,
            memory: Arc::clone(state.holders.memory()),
            released: requester.released.clone(),
        })
    }

    pub fn abandon(&self, holder: u64) {
        let mut state = self.state();
        if state.released {
            return;
        }
        if let Some(waiting) = state.holders.map.get_mut(&holder) {
            waiting.waiters = waiting.waiters.saturating_sub(1);
        }
        state.forget_if_idle(holder);
    }

    #[must_use]
    pub fn waiting_requests(&self) -> usize {
        self.state()
            .holders
            .map
            .values()
            .map(|holder| holder.waiters)
            .sum()
    }

    /// Allocates nothing: the holder does not record a range. Leaves waiting
    /// requests of the holder waiting, as a local file does when a process
    /// closes another descriptor. `Release` of the handle that carried a
    /// waiting request ends that request with `EBADF`.
    pub fn release_holder(&self, holder: u64) {
        let mut state = self.state();
        state.release_on_host(holder, LockRange::whole_file());
        if let Some(released) = state.holders.map.get_mut(&holder) {
            released.held = Held::default();
        }
        state.forget_if_idle(holder);
        announce(&self.changed);
    }

    /// The locks are placed on `description` while the one they are on still has
    /// them, so no other process can lock a range in between. Only read locks
    /// move that way: a write lock conflicts with its own copy on another
    /// description. A set with a write lock remains where it is, on a
    /// description that can be written already.
    pub fn move_to(&self, description: &Arc<Description>) -> Result<(), Errno> {
        self.state().move_to(description)
    }

    /// Ignores poisoning: a panicking caller leaves behind at worst a lock that
    /// outlasts its need.
    fn state(&self) -> MutexGuard<'_, SetState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the host calls of the waiting requests too, whose grants are given
    /// back, since the set is gone.
    fn release_all(&self) {
        let mut state = self.state();
        state.released = true;
        state.holders.clear();
        if let Some(description) = state.description.take() {
            unlock_all(&description);
        }
        state.sleepers.cancel_all();
        announce(&self.changed);
    }
}

impl QueuesWriters for FileLocks {
    fn leave_queue(&self) {
        self.writers.leave();
        announce(&self.changed);
    }
}

impl Drop for FileLocks {
    fn drop(&mut self) {
        self.release_all();
    }
}

impl SetState {
    fn conflict(
        &self,
        holder: u64,
        kind: LockKind,
        range: LockRange,
    ) -> Option<(LockKind, LockRange)> {
        if kind == LockKind::Unlock {
            return None;
        }
        self.holders
            .map
            .iter()
            .filter(|&(&other, _)| other != holder)
            .filter_map(|(_, other)| other.held.conflict(kind, range))
            .min_by_key(|&(_, span)| span.start)
    }

    fn carry(&mut self, kind: LockKind, description: &Arc<Description>) -> Result<(), Errno> {
        match &self.description {
            None => {
                self.description = Some(Arc::clone(description));
                Ok(())
            }
            Some(current) if kind == LockKind::Write && !current.writable() => {
                self.move_to(description)
            }
            Some(_) => Ok(()),
        }
    }

    fn move_to(&mut self, description: &Arc<Description>) -> Result<(), Errno> {
        match &self.description {
            Some(current) if !Arc::ptr_eq(current, description) && !self.writes() => {}
            _ => return Ok(()),
        }
        if let Err(error) = self.place_union(description) {
            unlock_all(description);
            return Err(error);
        }
        if let Some(old) = self.description.replace(Arc::clone(description)) {
            unlock_all(&old);
        }
        Ok(())
    }

    /// The change is recorded before it is sent to the host, so a change
    /// whose record the host refuses room for leaves the host and the set as
    /// they were.
    fn lock(
        &mut self,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        room: &mut LockRoom,
    ) -> Result<(), Unchanged> {
        let held = range.as_held()?;
        if self.conflict(holder, kind, held).is_some() {
            return Err(Unchanged::Held);
        }
        if !self.holders.has_place(holder, room) {
            return Err(Unchanged::NeedsRoom);
        }
        let ranges = room
            .ranges(self.holders.memory(), self.ranges_after_change(holder))
            .ok_or(Unchanged::NeedsRoom)?;
        let none = Held::default();
        let current = self
            .holders
            .map
            .get(&holder)
            .map_or(&none, |holder| &holder.held);
        let applied = current.applied(kind, held, ranges);
        let description = self.description.as_ref().ok_or(Errno::BADF)?;
        let entered = self
            .holders
            .enter(holder, room)
            .ok_or(Unchanged::NeedsRoom)?;
        set(description.fd(), kind, range)?;
        entered.held.ranges = applied;
        Ok(())
    }

    /// A change whose record the host refuses room for is not sent to the
    /// host.
    fn unlock(
        &mut self,
        holder: u64,
        range: LockRange,
        room: &mut LockRoom,
    ) -> Result<(), Unchanged> {
        let Some(released) = self.holders.map.get(&holder) else {
            return Ok(());
        };
        let ranges = room
            .ranges(self.holders.memory(), self.ranges_after_change(holder))
            .ok_or(Unchanged::NeedsRoom)?;
        let remaining = released.held.applied(LockKind::Unlock, range, ranges);
        self.release_on_host(holder, range);
        if let Some(released) = self.holders.map.get_mut(&holder) {
            released.held.ranges = remaining;
        }
        Ok(())
    }

    /// The ranges of `holder` once one range changes.
    fn ranges_after_change(&self, holder: u64) -> usize {
        ranges_after_change(
            self.holders
                .map
                .get(&holder)
                .map_or(0, |holder| holder.held.ranges.len()),
        )
    }

    /// Releases on the host the part of `range` that `holder` has locked and
    /// no other holder of the set has.
    fn release_on_host(&self, holder: u64, range: LockRange) {
        let (Some(released), Some(description)) =
            (self.holders.map.get(&holder), &self.description)
        else {
            return;
        };
        let others = || {
            self.holders
                .map
                .iter()
                .filter(|&(&other, _)| other != holder)
                .flat_map(|(_, other)| other.held.ranges.iter().map(|&(_, span)| span))
        };
        for &(_, span) in released.held.ranges.iter() {
            if span.end < range.start || span.start > range.end {
                continue;
            }
            let piece = LockRange::new(span.start.max(range.start), span.end.min(range.end));
            for free in uncovered(piece, others) {
                unlock_on_host(description, free.from_held());
            }
        }
    }

    /// Returns `range` of `description`, in the coordinates of the kernel, to
    /// what the holders hold there: unlocked where none holds a lock, and
    /// their kind where they do. Their write locks overlap no other lock of
    /// the set, so a piece has one kind.
    fn restore_on_host(&self, description: &Description, range: LockRange) {
        let recorded = || {
            self.holders
                .map
                .values()
                .flat_map(|holder| holder.held.ranges.iter().copied())
        };
        for free in uncovered(range, || recorded().map(|(_, span)| span)) {
            unlock_on_host(description, free.from_held());
        }
        for (kind, span) in recorded().filter(|&(_, span)| overlap(span, range)) {
            let piece = LockRange::new(span.start.max(range.start), span.end.min(range.end));
            if let Err(errno) = set(description.fd(), kind, piece.from_held()) {
                tracing::warn!(%errno, "failed to restore host file lock");
            }
        }
    }

    fn forget_if_idle(&mut self, holder: u64) {
        if self.holders.map.get(&holder).is_some_and(Holder::idle) {
            self.holders.forget(holder);
        }
        if self.holders.map.is_empty()
            && let Some(description) = self.description.take()
        {
            unlock_all(&description);
        }
    }

    fn writes(&self) -> bool {
        self.holders.map.values().any(|holder| holder.held.writes())
    }

    fn place_union(&self, description: &Description) -> Result<(), Errno> {
        for holder in self.holders.map.values() {
            for &(held, span) in holder.held.ranges.iter() {
                set(description.fd(), held, span.from_held())?;
            }
        }
        Ok(())
    }
}

/// The `flock(2)` locks of one session on one file, regular or directory, or
/// of one open of a directory the namespace synthesizes. A holder is the
/// handle of the open file description that holds the lock, which the server
/// never hands out twice.
///
/// The lock the set places for other openers to meet is the strongest its
/// holders hold: the exclusive lock of the one holder that has the file to
/// itself, or a shared lock while every holder shares. On a host file it is
/// placed on one description, which the set references while a holder has a
/// lock or a request waits. A regular file lends the description it is read
/// and written through, since another open of the file would break the lease
/// of the session on it. The set unlocks the description before it lets it
/// go, because another reference, such as the handle it came from, may keep
/// it open.
#[derive(Debug)]
pub struct FileFlocks {
    state: Mutex<FlockState>,
    /// Sends whenever a holder places, converts or releases its lock, when an
    /// exclusive request leaves the queue, and when the set is released.
    changed: watch::Sender<()>,
    /// The exclusive requests that wait for the shared requests in their way
    /// to leave the kernel, each for the whole file. Locked after `state`,
    /// never before.
    writers: WriterQueue,
}

#[derive(Debug)]
struct FlockState {
    target: FlockTarget,
    holders: Holders<FlockHolder>,
    released: bool,
    sleepers: Sleepers<FlockMode>,
}

/// Where a set places the strongest lock of its holders.
#[derive(Debug)]
enum FlockTarget {
    /// A description of the host file, while a holder has a lock or a request
    /// waits.
    Host(Option<Arc<Description>>),
    /// The lock the server keeps for a directory the namespace synthesizes.
    Server(synthesized::Opener),
}

impl FlockTarget {
    fn set(&self, mode: FlockMode) -> Result<(), Errno> {
        match self {
            Self::Host(Some(description)) => set_flock(description.fd(), mode),
            Self::Host(None) => Err(Errno::BADF),
            Self::Server(opener) => opener.set(mode),
        }
    }

    fn remove(&self) {
        match self {
            Self::Host(Some(description)) => remove_flock_on_host(description),
            Self::Host(None) => {}
            Self::Server(opener) => opener.remove(),
        }
    }

    /// The changes of the lock the server keeps, which a request waits on in
    /// place of a host lock.
    fn server_changes(&self) -> Option<watch::Receiver<()>> {
        match self {
            Self::Host(_) => None,
            Self::Server(opener) => Some(opener.changes()),
        }
    }

    fn description(&self) -> Option<&Arc<Description>> {
        match self {
            Self::Host(description) => description.as_ref(),
            Self::Server(_) => None,
        }
    }

    /// Removes the lock and lets the description of a host file go.
    fn let_go(&mut self) {
        self.remove();
        if let Self::Host(description) = self {
            *description = None;
        }
    }
}

#[derive(Debug, Default)]
struct FlockHolder {
    held: Option<FlockMode>,
    waiters: usize,
}

impl FlockHolder {
    fn idle(&self) -> bool {
        self.held.is_none() && self.waiters == 0
    }
}

impl FileFlocks {
    /// The set of a host file.
    #[must_use]
    pub fn new(memory: &Arc<Memory>) -> Self {
        Self::placing_on(FlockTarget::Host(None), memory)
    }

    fn placing_on(target: FlockTarget, memory: &Arc<Memory>) -> Self {
        Self {
            state: Mutex::new(FlockState {
                target,
                holders: Holders::new(memory),
                released: false,
                sleepers: Sleepers::new(memory),
            }),
            changed: watch::Sender::new(()),
            writers: WriterQueue::default(),
        }
    }

    /// `open_description` opens the description of the host file the locks
    /// of the set go on, where the set has none yet. A set of a directory the
    /// namespace synthesizes never calls it.
    ///
    /// As `flock(2)` does, a holder that converts its lock to the other mode
    /// loses the lock it had when the new one cannot be placed. Fails with
    /// `EBADF` when the guest released the handle that carried the request.
    pub fn place(
        self: &Arc<Self>,
        requester: LockRequester<'_>,
        mode: FlockMode,
        wait: bool,
        open_description: impl FnOnce() -> Result<Arc<Description>, Errno>,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let holder = requester.holder;
        let mut state = self.state();
        if requester.released.is_released() {
            return Err(Errno::BADF);
        }
        if let FlockTarget::Host(description) = &mut state.target
            && description.is_none()
        {
            *description = Some(open_description()?);
        }
        let placed = match self.try_lock(&mut state, holder, mode, wait, &mut room) {
            Ok(None) => Ok(()),
            Ok(Some(waits)) => match self.blocked(&mut state, waits, &mut room) {
                Ok(blocked) => match state.holders.enter(holder, &mut room) {
                    Some(waiting) => {
                        waiting.waiters += 1;
                        return Ok(Placed::Waiting(blocked));
                    }
                    None => Err(Unchanged::NeedsRoom),
                },
                Err(unchanged) => Err(unchanged),
            },
            Err(unchanged) => Err(unchanged),
        };
        state.forget_if_idle(holder);
        self.placed(&state, requester, placed)
    }

    /// Returns [`Placed::Waiting`] while another holder or another opener of
    /// the file has a lock in the way and the request asked to wait, and
    /// while shared requests sleep in the host. `grant` is what the host call
    /// of the request was given, which the set records with the lock. Fails
    /// with `EBADF` after the last handle of the session on the file closes or
    /// after the guest released the handle that carried the request.
    pub fn retry(
        self: &Arc<Self>,
        requester: LockRequester<'_>,
        mode: FlockMode,
        wait: bool,
        mut room: LockRoom,
        grant: Option<&mut HostGrant>,
    ) -> Result<Placed, Errno> {
        let holder = requester.holder;
        let mut state = self.state();
        if state.released || requester.released.is_released() {
            return Err(Errno::BADF);
        }
        let changed = match self.try_lock(&mut state, holder, mode, wait, &mut room) {
            Ok(None) => {
                if let Some(grant) = grant {
                    grant.record_on(state.target.description());
                }
                if let Some(waiting) = state.holders.map.get_mut(&holder) {
                    waiting.waiters = waiting.waiters.saturating_sub(1);
                }
                Ok(())
            }
            Ok(Some(waits)) => match self.blocked(&mut state, waits, &mut room) {
                Ok(blocked) => return Ok(Placed::Waiting(blocked)),
                Err(unchanged) => Err(unchanged),
            },
            Err(unchanged) => Err(unchanged),
        };
        self.placed(&state, requester, changed)
    }

    /// [`FileLocks::wait_on_host`] for the lock of a host file. A set of a
    /// directory the namespace synthesizes has no host lock to wait for, and
    /// returns `None` at once.
    ///
    /// # Errors
    ///
    /// `EBADF` once the set is released, `EINTR` once the wait is cancelled,
    /// and otherwise the host errno.
    pub fn wait_on_host(
        self: &Arc<Self>,
        holder: u64,
        mode: FlockMode,
        interrupt: &Arc<Interrupt>,
        mut place: Promise,
    ) -> Result<Option<HostGrant>, Errno> {
        let description = {
            let mut state = self.state();
            if state.released {
                return Err(Errno::BADF);
            }
            let Some(description) = state.target.description().map(Arc::clone) else {
                return Ok(None);
            };
            if state.in_the_way(holder, mode) || self.behind_writers(mode).is_some() {
                return Ok(None);
            }
            state
                .sleepers
                .enter(mode, interrupt, &mut place)
                .map_err(|Spent| Errno::NOLCK)?;
            description
        };
        let called = set_flock_waiting(description.fd(), mode, interrupt);
        let released = {
            let mut state = self.state();
            state.sleepers.leave(interrupt);
            state.released
        };
        slept(called, released, interrupt, || HostGrant {
            set: GrantedIn::Flocks(Arc::downgrade(self)),
            description,
            recorded: false,
        })
    }

    /// [`FileLocks::try_lock`] for `mode`: a grant of a shared lock converts
    /// the exclusive lock of another holder on the description, so an
    /// exclusive lock first ends the host calls of the shared requests and
    /// waits until they have left.
    fn try_lock(
        &self,
        state: &mut FlockState,
        holder: u64,
        mode: FlockMode,
        wait: bool,
        room: &mut LockRoom,
    ) -> Result<Option<Wait>, Unchanged> {
        if mode == FlockMode::Exclusive
            && let Some(left) = state
                .sleepers
                .end_weakening(|&asked| asked == FlockMode::Shared)
        {
            return Ok(Some(Wait::Sleepers(left)));
        }
        let server = state.target.server_changes();
        match state.lock(holder, mode, room) {
            Ok(()) => {
                announce(&self.changed);
                Ok(None)
            }
            Err(Unchanged::Held) if wait => Ok(Some(Wait::Changes(self.changed.subscribe()))),
            Err(Unchanged::Host(errno)) if wait && is_conflict(errno) => Ok(Some(match server {
                Some(changes) => Wait::Changes(changes),
                None => self.behind_writers(mode).map_or(Wait::Host, Wait::Changes),
            })),
            Err(unchanged) => Err(unchanged),
        }
    }

    /// [`FileLocks::behind_writers`] for a shared request, which every
    /// queued exclusive request is ahead of.
    fn behind_writers(&self, mode: FlockMode) -> Option<watch::Receiver<()>> {
        if mode != FlockMode::Shared {
            return None;
        }
        let changes = self.changed.subscribe();
        self.writers
            .ahead_of(LockRange::whole_file())
            .then_some(changes)
    }

    fn blocked(
        self: &Arc<Self>,
        state: &mut FlockState,
        waits: Wait,
        room: &mut LockRoom,
    ) -> Result<Blocked, Unchanged> {
        let set = Arc::downgrade(self) as Weak<dyn QueuesWriters>;
        blocked(waits, &mut state.sleepers, room, |left| {
            Leaving::queued(left, set, &self.writers, LockRange::whole_file())
        })
    }

    fn give_back(&self, description: &Arc<Description>) {
        let state = self.state();
        let locked_through = state
            .target
            .description()
            .is_some_and(|current| Arc::ptr_eq(current, description));
        match state.strongest() {
            Some(mode) if locked_through => {
                if let Err(errno) = set_flock(description.fd(), mode) {
                    tracing::warn!(%errno, "failed to restore host file lock");
                }
            }
            _ => remove_flock_on_host(description),
        }
    }

    fn placed(
        self: &Arc<Self>,
        state: &FlockState,
        requester: LockRequester<'_>,
        changed: Result<(), Unchanged>,
    ) -> Result<Placed, Errno> {
        placed_from(changed, |sleeps| Wanted {
            set: WantedIn::Flocks(Arc::downgrade(self)),
            holder: requester.holder,
            sleeps,
            memory: Arc::clone(state.holders.memory()),
            released: requester.released.clone(),
        })
    }

    pub fn abandon(&self, holder: u64) {
        let mut state = self.state();
        if state.released {
            return;
        }
        if let Some(waiting) = state.holders.map.get_mut(&holder) {
            waiting.waiters = waiting.waiters.saturating_sub(1);
        }
        state.forget_if_idle(holder);
    }

    #[must_use]
    pub fn waiting_requests(&self) -> usize {
        self.state()
            .holders
            .map
            .values()
            .map(|holder| holder.waiters)
            .sum()
    }

    /// Unlocks the `flock(2)` lock of the holder of `requester`, as `LOCK_UN`
    /// does. Allocates nothing. Leaves waiting requests of the holder waiting,
    /// as a local file does when another thread unlocks it. Fails with `EBADF`
    /// when the guest released the handle that carried the request, whose
    /// lock `Release` unlocks.
    pub fn unlock(&self, requester: LockRequester<'_>) -> Result<(), Errno> {
        let state = self.state();
        if requester.released.is_released() {
            return Err(Errno::BADF);
        }
        self.unlock_in(state, requester.holder);
        Ok(())
    }

    /// Unlocks the `flock(2)` lock of `holder`, as a close of the open file
    /// description does. Allocates nothing. Leaves waiting requests of the
    /// holder waiting. `Release` of the handle that carried a waiting request
    /// ends that request with `EBADF`.
    pub fn release_holder(&self, holder: u64) {
        self.unlock_in(self.state(), holder);
    }

    fn unlock_in(&self, mut state: MutexGuard<'_, FlockState>, holder: u64) {
        state.release(holder);
        state.forget_if_idle(holder);
        announce(&self.changed);
    }

    /// The lock moves to `description` while the one it is on still has it,
    /// so no other opener can lock the file in between, and the set lets the
    /// one it was on go. Only a shared lock moves that way: an exclusive lock
    /// conflicts with its own copy on another description, so a set with one
    /// remains where it is.
    pub fn move_to(&self, description: &Arc<Description>) -> Result<(), Errno> {
        self.state().move_to(description)
    }

    /// Ignores poisoning: a panicking caller leaves behind at worst a lock that
    /// outlasts its need.
    fn state(&self) -> MutexGuard<'_, FlockState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ends the host calls of the waiting requests too, whose grants are given
    /// back, since the set is gone.
    fn release_all(&self) {
        let mut state = self.state();
        state.released = true;
        state.holders.clear();
        state.target.let_go();
        state.sleepers.cancel_all();
        announce(&self.changed);
    }
}

impl QueuesWriters for FileFlocks {
    fn leave_queue(&self) {
        self.writers.leave();
        announce(&self.changed);
    }
}

impl Drop for FileFlocks {
    fn drop(&mut self) {
        self.release_all();
    }
}

impl FlockState {
    /// `flock(2)` removes the lock a description converts before it places
    /// the new one, so the set forgets the lock a holder converts first. The
    /// host converts the lock of the description itself, which keeps a
    /// downgrade from letting another opener in between.
    fn lock(&mut self, holder: u64, mode: FlockMode, room: &mut LockRoom) -> Result<(), Unchanged> {
        let current = self.holders.map.get_mut(&holder);
        if current
            .as_ref()
            .is_some_and(|current| current.held == Some(mode))
        {
            return Ok(());
        }
        if let Some(converted) = current {
            converted.held = None;
        }
        if self.in_the_way(holder, mode) {
            return Err(Unchanged::Held);
        }
        let strongest = self.strongest();
        let entered = self
            .holders
            .enter(holder, room)
            .ok_or(Unchanged::NeedsRoom)?;
        if strongest != Some(mode) {
            self.target.set(mode)?;
        }
        entered.held = Some(mode);
        Ok(())
    }

    /// Whether a holder other than `holder` has a lock that `mode` conflicts
    /// with.
    fn in_the_way(&self, holder: u64, mode: FlockMode) -> bool {
        self.holders
            .map
            .iter()
            .filter(|&(&other, _)| other != holder)
            .filter_map(|(_, other)| other.held)
            .any(|held| mode.conflicts_with(held))
    }

    /// The placed lock stays while another holder shares it.
    fn release(&mut self, holder: u64) {
        let released = self
            .holders
            .map
            .get_mut(&holder)
            .and_then(|released| released.held.take());
        if released.is_some() && self.strongest().is_none() {
            self.target.remove();
        }
    }

    fn move_to(&mut self, description: &Arc<Description>) -> Result<(), Errno> {
        let FlockTarget::Host(Some(current)) = &self.target else {
            return Ok(());
        };
        if Arc::ptr_eq(current, description) {
            return Ok(());
        }
        match self.strongest() {
            Some(FlockMode::Exclusive) => return Ok(()),
            Some(FlockMode::Shared) => set_flock(description.fd(), FlockMode::Shared)?,
            None => {}
        }
        self.target.let_go();
        self.target = FlockTarget::Host(Some(Arc::clone(description)));
        Ok(())
    }

    /// The lock the holders of the set hold together on the host.
    fn strongest(&self) -> Option<FlockMode> {
        let held = || self.holders.map.values().filter_map(|holder| holder.held);
        if held().any(|mode| mode == FlockMode::Exclusive) {
            Some(FlockMode::Exclusive)
        } else {
            held().next()
        }
    }

    fn forget_if_idle(&mut self, holder: u64) {
        if self.holders.map.get(&holder).is_some_and(FlockHolder::idle) {
            self.holders.forget(holder);
        }
        if self.holders.map.is_empty() {
            self.target.let_go();
        }
    }
}

/// An unlock cannot conflict. Should it fail, closing the description still
/// releases the lock with its last reference.
fn remove_flock_on_host(description: &Description) {
    if let Err(errno) = remove_flock(description.fd()) {
        tracing::warn!(%errno, "failed to release host flock");
    }
}

/// The parts of `range` that no span of `taken` covers, in order. The spans
/// are scanned again for each part instead of collected and sorted, so the
/// release of every lock of a holder allocates nothing.
fn uncovered<I: Iterator<Item = LockRange>>(
    range: LockRange,
    taken: impl Fn() -> I,
) -> impl Iterator<Item = LockRange> {
    let mut next = Some(range.start);
    std::iter::from_fn(move || {
        while let Some(start) = next.filter(|&start| start <= range.end) {
            let first = taken()
                .filter(|span| span.end >= start && span.start <= range.end)
                .min_by_key(|span| span.start);
            next = first.and_then(|span| span.end.checked_add(1));
            match first {
                Some(span) if span.start <= start => {}
                Some(span) => return Some(LockRange::new(start, span.start - 1)),
                None => return Some(LockRange::new(start, range.end)),
            }
        }
        None
    })
}

/// When the last handle leaves, every lock in the set is released while the
/// registry is still locked, so a process that locks the file again never meets
/// its own released locks.
#[derive(Debug)]
pub struct LockSets {
    files: Mutex<Files>,
    /// The threads the blocking requests of the sets sleep on in the host.
    waiters: Arc<HostLockWaiters>,
}

#[derive(Debug)]
struct Files {
    joined: HashMap<NodeIdentity, Joined>,
    /// The room the map has for files not joined yet, which a handle room is
    /// promised.
    spare: Spare,
}

#[derive(Debug)]
struct Joined {
    locks: Arc<FileLocks>,
    flocks: Arc<FileFlocks>,
    handles: usize,
}

impl LockSets {
    #[must_use]
    pub fn new(memory: &Arc<Memory>) -> Self {
        Self {
            files: Mutex::new(Files {
                joined: HashMap::new(),
                spare: Spare::new(memory),
            }),
            waiters: Arc::default(),
        }
    }

    #[must_use]
    pub fn waiters(&self) -> &Arc<HostLockWaiters> {
        &self.waiters
    }

    /// Hands out the free places of the sets without their lock.
    #[must_use]
    pub fn places(&self) -> Places {
        self.files().spare.places()
    }

    /// A place for a file not joined yet, with room in the map.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the room.
    pub fn promise(&self, attempt: &Attempt<'_>) -> Result<Promise, Refused> {
        let mut files = self.files();
        let Files { joined, spare } = &mut *files;
        spare.promise(attempt, 1, |attempt, places| {
            attempt.reserve(joined, places)?;
            Ok(joined.spare())
        })
    }

    /// Keyed by the host file and not by the node, so two names of one file
    /// share one set, as they do on a local filesystem. A file not joined yet
    /// spends a place of `room`.
    ///
    /// # Errors
    ///
    /// `ENOMEM` when a file not joined yet finds every place of `room` spent,
    /// or `room` was promised by other sets.
    pub fn join(
        self: &Arc<Self>,
        identity: NodeIdentity,
        room: &mut Promise,
    ) -> Result<Membership, Errno> {
        let mut files = self.files();
        let Files { joined, spare } = &mut *files;
        let joined = match joined.entry(identity) {
            Slot::Occupied(occupied) => occupied.into_mut(),
            Slot::Vacant(vacant) => {
                spare.spend(room).map_err(|Spent| Errno::NOMEM)?;
                // `Arc::new` cannot return an error, so a refusal of the sets
                // aborts the process.
                vacant.insert(Joined {
                    locks: Arc::new(FileLocks::new(spare.memory())),
                    flocks: Arc::new(FileFlocks::new(spare.memory())),
                    handles: 0,
                })
            }
        };
        joined.handles += 1;
        Ok(Membership {
            sets: Arc::clone(self),
            identity,
            locks: Arc::clone(&joined.locks),
            flocks: Arc::clone(&joined.flocks),
        })
    }

    #[must_use]
    pub fn waiting_requests(&self) -> usize {
        self.files()
            .joined
            .values()
            .map(|joined| joined.locks.waiting_requests() + joined.flocks.waiting_requests())
            .sum()
    }

    fn leave(&self, identity: NodeIdentity) {
        let mut files = self.files();
        let Some(joined) = files.joined.get_mut(&identity) else {
            return;
        };
        joined.handles = joined.handles.saturating_sub(1);
        if joined.handles == 0
            && let Some(joined) = files.joined.remove(&identity)
        {
            joined.locks.release_all();
            joined.flocks.release_all();
            let spare = files.joined.spare();
            files.spare.credit(spare);
        }
    }

    fn files(&self) -> MutexGuard<'_, Files> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub struct Membership {
    sets: Arc<LockSets>,
    identity: NodeIdentity,
    locks: Arc<FileLocks>,
    flocks: Arc<FileFlocks>,
}

impl Membership {
    #[must_use]
    pub fn locks(&self) -> &Arc<FileLocks> {
        &self.locks
    }

    #[must_use]
    pub fn flocks(&self) -> &Arc<FileFlocks> {
        &self.flocks
    }
}

/// Locks of a session on a file that sit on the description the session reads
/// and writes the file through, and follow it to the description that replaces
/// it, so they keep the one it replaced open no longer than they must. An
/// exclusive `flock(2)` lock stays on the replaced description, because a
/// second exclusive lock on the new one would conflict with the first, and the
/// same holds for a record write lock. The set lets the replaced description go
/// once its holders release those locks.
pub trait FollowsDescription {
    /// # Errors
    ///
    /// The host errno when the locks cannot be placed on `description`.
    fn follow(&self, description: &Arc<Description>) -> Result<(), Errno>;
}

impl FollowsDescription for FileLocks {
    fn follow(&self, description: &Arc<Description>) -> Result<(), Errno> {
        self.move_to(description)
    }
}

impl<T: FollowsDescription> FollowsDescription for Arc<T> {
    fn follow(&self, description: &Arc<Description>) -> Result<(), Errno> {
        T::follow(self, description)
    }
}

/// The record locks and the `flock(2)` lock of the file.
impl FollowsDescription for Membership {
    fn follow(&self, description: &Arc<Description>) -> Result<(), Errno> {
        self.locks.move_to(description)?;
        self.flocks.move_to(description)
    }
}

impl Drop for Membership {
    fn drop(&mut self) {
        self.sets.leave(self.identity);
    }
}

#[cfg(test)]
mod tests;

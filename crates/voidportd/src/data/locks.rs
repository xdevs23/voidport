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

mod synthesized;

pub use synthesized::SynthesizedFlocks;

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_memory::{Attempt, Memory, Places, Promise, Refused, Reserved, Room as _, Spare};

use crate::host::Description;
use crate::host::attr::NodeIdentity;
use crate::host::lock::{
    Conflict, FlockMode, LockKind, LockRange, is_conflict, remove_flock, set, set_flock, test,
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
/// in the set, and an empty reservation for its ranges. A change runs on a
/// pool thread or in the order of its link, so what it was not given it asks
/// the host for without waiting.
#[derive(Debug, Default)]
pub struct LockRoom {
    place: Option<Promise>,
    ranges: Option<Records>,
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
fn ranges_after_change(held: usize) -> usize {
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
    Waiting,
    /// Nothing changed: the host failed to allocate a place for the holder in
    /// the set, or room to record the change.
    NeedsRoom(Wanted),
}

/// Why a change of the set left it as it was.
#[derive(Clone, Copy, Debug)]
enum Unchanged {
    Host(Errno),
    NeedsRoom,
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
    memory: Arc<Memory>,
}

#[derive(Debug)]
enum WantedIn {
    Records(Weak<FileLocks>),
    Flocks(Weak<FileFlocks>),
}

impl Wanted {
    /// Parks until the host gives the room, for the next run of the change.
    /// The place is obtained before the ranges, since a place given back when
    /// the ranges are refused would wake this park again at once. `None` when
    /// the set is gone, which the next run of the change finds too. A `flock`
    /// holder records no range.
    pub async fn obtain(&self) -> Option<LockRoom> {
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
        let WantedIn::Records(locks) = &self.set else {
            return Some(LockRoom {
                place,
                ranges: None,
            });
        };
        let ranges = self
            .memory
            .obtain(|attempt| {
                locks.upgrade().map_or(Ok(None), |locks| {
                    let len = locks.state().ranges_after_change(self.holder);
                    attempt.reserved(len).map(Some)
                })
            })
            .await?;
        Some(LockRoom {
            place,
            ranges: Some(ranges),
        })
    }
}

/// The answer to a change of a set from what the change did.
fn placed_from(
    changed: Result<(), Unchanged>,
    wanted: impl FnOnce() -> Wanted,
) -> Result<Placed, Errno> {
    match changed {
        Ok(()) => Ok(Placed::Done),
        Err(Unchanged::NeedsRoom) => Ok(Placed::NeedsRoom(wanted())),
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
        if let Some(free) = self.spare.places().take(1) {
            return Ok(free);
        }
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
}

#[derive(Debug)]
struct SetState {
    description: Option<Arc<Description>>,
    holders: Holders<Holder>,
    released: bool,
}

impl FileLocks {
    #[must_use]
    pub fn new(memory: &Arc<Memory>) -> Self {
        Self {
            state: Mutex::new(SetState {
                description: None,
                holders: Holders::new(memory),
                released: false,
            }),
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

    pub fn place(
        self: &Arc<Self>,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        wait: bool,
        description: &Arc<Description>,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        if kind == LockKind::Unlock {
            return self.unlock(holder, range, room);
        }
        let mut state = self.state();
        state.carry(kind, description)?;
        let placed = match state.lock(holder, kind, range, &mut room) {
            Err(Unchanged::Host(error)) if is_conflict(error) && wait => {
                if let Some(waiting) = state.holders.enter(holder, &mut room) {
                    waiting.waiters += 1;
                    return Ok(Placed::Waiting);
                }
                Err(Unchanged::NeedsRoom)
            }
            placed => placed,
        };
        state.forget_if_idle(holder);
        self.placed(&state, holder, placed)
    }

    /// Returns [`Placed::Done`] or [`Placed::NeedsRoom`].
    pub fn unlock(
        self: &Arc<Self>,
        holder: u64,
        range: LockRange,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let mut state = self.state();
        let unlocked = state.unlock(holder, range.as_held()?, &mut room);
        state.forget_if_idle(holder);
        self.placed(&state, holder, unlocked)
    }

    /// Returns [`Placed::Waiting`] while another holder has the range.
    pub fn retry(
        self: &Arc<Self>,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let mut state = self.state();
        if state.released {
            return Err(Errno::BADF);
        }
        match state.lock(holder, kind, range, &mut room) {
            Ok(()) => {
                if let Some(waiting) = state.holders.map.get_mut(&holder) {
                    waiting.waiters = waiting.waiters.saturating_sub(1);
                }
                Ok(Placed::Done)
            }
            Err(Unchanged::Host(error)) if is_conflict(error) => Ok(Placed::Waiting),
            retried => self.placed(&state, holder, retried),
        }
    }

    fn placed(
        self: &Arc<Self>,
        state: &SetState,
        holder: u64,
        changed: Result<(), Unchanged>,
    ) -> Result<Placed, Errno> {
        placed_from(changed, || Wanted {
            set: WantedIn::Records(Arc::downgrade(self)),
            holder,
            memory: Arc::clone(state.holders.memory()),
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

    /// Uses no memory: the holder does not record a range.
    pub fn release_holder(&self, holder: u64) {
        let mut state = self.state();
        state.release_on_host(holder, LockRange::whole_file());
        if let Some(released) = state.holders.map.get_mut(&holder) {
            released.held = Held::default();
        }
        state.forget_if_idle(holder);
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

    fn release_all(&self) {
        let mut state = self.state();
        state.released = true;
        state.holders.clear();
        if let Some(description) = state.description.take() {
            unlock_all(&description);
        }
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
            return Err(Errno::AGAIN.into());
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
}

#[derive(Debug)]
struct FlockState {
    target: FlockTarget,
    holders: Holders<FlockHolder>,
    released: bool,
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
            }),
        }
    }

    /// `open_description` opens the description of the host file the locks
    /// of the set go on, where the set has none yet. A set of a directory the
    /// namespace synthesizes never calls it.
    ///
    /// As `flock(2)` does, a holder that converts its lock to the other mode
    /// loses the lock it had when the new one cannot be placed.
    pub fn place(
        self: &Arc<Self>,
        holder: u64,
        mode: FlockMode,
        wait: bool,
        open_description: impl FnOnce() -> Result<Arc<Description>, Errno>,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let mut state = self.state();
        if let FlockTarget::Host(description) = &mut state.target
            && description.is_none()
        {
            *description = Some(open_description()?);
        }
        let placed = match state.lock(holder, mode, &mut room) {
            Err(Unchanged::Host(error)) if is_conflict(error) && wait => {
                if let Some(waiting) = state.holders.enter(holder, &mut room) {
                    waiting.waiters += 1;
                    return Ok(Placed::Waiting);
                }
                Err(Unchanged::NeedsRoom)
            }
            placed => placed,
        };
        state.forget_if_idle(holder);
        self.placed(&state, holder, placed)
    }

    /// Returns [`Placed::Waiting`] while another holder or another opener of
    /// the file has a lock in the way.
    pub fn retry(
        self: &Arc<Self>,
        holder: u64,
        mode: FlockMode,
        mut room: LockRoom,
    ) -> Result<Placed, Errno> {
        let mut state = self.state();
        if state.released {
            return Err(Errno::BADF);
        }
        match state.lock(holder, mode, &mut room) {
            Ok(()) => {
                if let Some(waiting) = state.holders.map.get_mut(&holder) {
                    waiting.waiters = waiting.waiters.saturating_sub(1);
                }
                Ok(Placed::Done)
            }
            Err(Unchanged::Host(error)) if is_conflict(error) => Ok(Placed::Waiting),
            retried => self.placed(&state, holder, retried),
        }
    }

    fn placed(
        self: &Arc<Self>,
        state: &FlockState,
        holder: u64,
        changed: Result<(), Unchanged>,
    ) -> Result<Placed, Errno> {
        placed_from(changed, || Wanted {
            set: WantedIn::Flocks(Arc::downgrade(self)),
            holder,
            memory: Arc::clone(state.holders.memory()),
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

    /// The unlock of a `flock(2)` lock, and the close of the open file
    /// description that holds it. Uses no memory, and leaves the requests of
    /// the holder that wait alone.
    pub fn release_holder(&self, holder: u64) {
        let mut state = self.state();
        state.release(holder);
        state.forget_if_idle(holder);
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

    fn release_all(&self) {
        let mut state = self.state();
        state.released = true;
        state.holders.clear();
        state.target.let_go();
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
        let in_the_way = self
            .holders
            .map
            .values()
            .filter_map(|other| other.held)
            .any(|held| mode.conflicts_with(held));
        if in_the_way {
            return Err(Errno::AGAIN.into());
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
        }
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
    /// # Panics
    ///
    /// When a file not joined yet finds every place of `room` spent, or `room`
    /// was promised by other sets.
    pub fn join(self: &Arc<Self>, identity: NodeIdentity, room: &mut Promise) -> Membership {
        let mut files = self.files();
        let Files { joined, spare } = &mut *files;
        let joined = match joined.entry(identity) {
            Slot::Occupied(occupied) => occupied.into_mut(),
            Slot::Vacant(vacant) => {
                spare
                    .spend(room)
                    .expect("an open reserves the place of its lock set");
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
        Membership {
            sets: Arc::clone(self),
            identity,
            locks: Arc::clone(&joined.locks),
            flocks: Arc::clone(&joined.flocks),
        }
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

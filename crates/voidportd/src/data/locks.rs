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

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_memory::{Memory, Reserved};

use crate::host::Description;
use crate::host::attr::NodeIdentity;
use crate::host::lock::{Conflict, LockKind, LockRange, is_conflict, set, test};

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
pub type Records = Reserved<(LockKind, LockRange)>;

/// Where the record of a lock change gets its room: from `reserved`, an empty
/// reservation, when it has enough, else from `memory` without waiting, since
/// a change runs on a pool thread or in the order of its link.
#[derive(Debug)]
pub struct RecordRoom<'a> {
    pub memory: &'a Arc<Memory>,
    pub reserved: Option<Records>,
}

/// In the coordinates of the kernel (see [`LockRange::as_held`]): sorted,
/// disjoint, never of kind unlock.
#[derive(Debug, Default)]
struct Held {
    ranges: Records,
}

impl Held {
    /// Room for the ranges once one range changes. A held span keeps at most
    /// its parts outside the change: one piece, or two for the one span that
    /// contains the change. The change adds one span. `Err` is the number of
    /// ranges the host failed to allocate room for.
    fn room(&self, room: RecordRoom<'_>) -> Result<Records, usize> {
        let len = self.ranges.len() + 2;
        room.reserved
            .filter(|reserved| reserved.capacity() >= len)
            .or_else(|| room.memory.optional(|attempt| attempt.reserved(len)))
            .ok_or(len)
    }

    /// The ranges once `range` is set to `kind`, built in `ranges`, which is
    /// the empty reservation [`Self::room`] gave.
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
    /// Nothing changed: the host failed to allocate room for this many ranges
    /// to record the change.
    NeedsRoom(usize),
}

#[derive(Debug, Default)]
pub struct FileLocks {
    state: Mutex<SetState>,
}

#[derive(Debug, Default)]
struct SetState {
    description: Option<Arc<Description>>,
    holders: HashMap<u64, Holder>,
    released: bool,
}

impl FileLocks {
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
        &self,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        wait: bool,
        description: &Arc<Description>,
        room: RecordRoom<'_>,
    ) -> Result<Placed, Errno> {
        if kind == LockKind::Unlock {
            return self.unlock(holder, range, room);
        }
        let mut state = self.state();
        state.carry(kind, description)?;
        let placed = match state.lock(holder, kind, range, room) {
            Err(error) if is_conflict(error) && wait => {
                state.holders.entry(holder).or_default().waiters += 1;
                return Ok(Placed::Waiting);
            }
            placed => placed,
        };
        state.forget_if_idle(holder);
        placed
    }

    /// Returns [`Placed::Done`] or [`Placed::NeedsRoom`].
    pub fn unlock(
        &self,
        holder: u64,
        range: LockRange,
        room: RecordRoom<'_>,
    ) -> Result<Placed, Errno> {
        let mut state = self.state();
        let unlocked = state.unlock(holder, range.as_held()?, room);
        state.forget_if_idle(holder);
        Ok(unlocked)
    }

    /// Returns [`Placed::Waiting`] while another holder has the range.
    pub fn retry(
        &self,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        room: RecordRoom<'_>,
    ) -> Result<Placed, Errno> {
        let mut state = self.state();
        if state.released {
            return Err(Errno::BADF);
        }
        match state.lock(holder, kind, range, room) {
            Ok(Placed::Done) => {
                let waiting = state.holders.entry(holder).or_default();
                waiting.waiters = waiting.waiters.saturating_sub(1);
                Ok(Placed::Done)
            }
            Err(error) if is_conflict(error) => Ok(Placed::Waiting),
            retried => retried,
        }
    }

    pub fn abandon(&self, holder: u64) {
        let mut state = self.state();
        if state.released {
            return;
        }
        if let Some(waiting) = state.holders.get_mut(&holder) {
            waiting.waiters = waiting.waiters.saturating_sub(1);
        }
        state.forget_if_idle(holder);
    }

    #[must_use]
    pub fn waiting_requests(&self) -> usize {
        self.state()
            .holders
            .values()
            .map(|holder| holder.waiters)
            .sum()
    }

    /// Uses no memory: the holder does not record a range.
    pub fn release_holder(&self, holder: u64) {
        let mut state = self.state();
        state.release_on_host(holder, LockRange::whole_file());
        if let Some(released) = state.holders.get_mut(&holder) {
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
    /// whose record has no room leaves the host and the set as they were.
    fn lock(
        &mut self,
        holder: u64,
        kind: LockKind,
        range: LockRange,
        room: RecordRoom<'_>,
    ) -> Result<Placed, Errno> {
        let held = range.as_held()?;
        if self.conflict(holder, kind, held).is_some() {
            return Err(Errno::AGAIN);
        }
        let description = self.description.as_ref().ok_or(Errno::BADF)?;
        let none = Held::default();
        let current = self
            .holders
            .get(&holder)
            .map_or(&none, |holder| &holder.held);
        let applied = match current.room(room) {
            Ok(room) => current.applied(kind, held, room),
            Err(len) => return Ok(Placed::NeedsRoom(len)),
        };
        set(description.fd(), kind, range)?;
        self.holders.entry(holder).or_default().held.ranges = applied;
        Ok(Placed::Done)
    }

    /// Returns [`Placed::Done`] or [`Placed::NeedsRoom`]. A change whose
    /// record has no room is not sent to the host.
    fn unlock(&mut self, holder: u64, range: LockRange, room: RecordRoom<'_>) -> Placed {
        let Some(released) = self.holders.get(&holder) else {
            return Placed::Done;
        };
        let remaining = match released.held.room(room) {
            Ok(room) => released.held.applied(LockKind::Unlock, range, room),
            Err(len) => return Placed::NeedsRoom(len),
        };
        self.release_on_host(holder, range);
        if let Some(released) = self.holders.get_mut(&holder) {
            released.held.ranges = remaining;
        }
        Placed::Done
    }

    /// Releases on the host the part of `range` that `holder` has locked and
    /// no other holder of the set has.
    fn release_on_host(&self, holder: u64, range: LockRange) {
        let (Some(released), Some(description)) = (self.holders.get(&holder), &self.description)
        else {
            return;
        };
        let others = || {
            self.holders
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
        if self.holders.get(&holder).is_some_and(Holder::idle) {
            drop(self.holders.remove(&holder));
        }
        if self.holders.is_empty()
            && let Some(description) = self.description.take()
        {
            unlock_all(&description);
        }
    }

    fn writes(&self) -> bool {
        self.holders.values().any(|holder| holder.held.writes())
    }

    fn place_union(&self, description: &Description) -> Result<(), Errno> {
        for holder in self.holders.values() {
            for &(held, span) in holder.held.ranges.iter() {
                set(description.fd(), held, span.from_held())?;
            }
        }
        Ok(())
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
#[derive(Debug, Default)]
pub struct LockSets {
    files: Mutex<HashMap<NodeIdentity, Joined>>,
}

#[derive(Debug)]
struct Joined {
    locks: Arc<FileLocks>,
    handles: usize,
}

impl LockSets {
    /// Keyed by the host file and not by the node, so two names of one file
    /// share one set, as they do on a local filesystem.
    pub fn join(self: &Arc<Self>, identity: NodeIdentity) -> Membership {
        let mut files = self.files();
        let joined = files.entry(identity).or_insert_with(|| Joined {
            locks: Arc::default(),
            handles: 0,
        });
        joined.handles += 1;
        Membership {
            sets: Arc::clone(self),
            identity,
            locks: Arc::clone(&joined.locks),
        }
    }

    #[must_use]
    pub fn waiting_requests(&self) -> usize {
        self.files()
            .values()
            .map(|joined| joined.locks.waiting_requests())
            .sum()
    }

    fn leave(&self, identity: NodeIdentity) {
        let mut files = self.files();
        let Some(joined) = files.get_mut(&identity) else {
            return;
        };
        joined.handles = joined.handles.saturating_sub(1);
        if joined.handles == 0
            && let Some(joined) = files.remove(&identity)
        {
            joined.locks.release_all();
        }
    }

    fn files(&self) -> MutexGuard<'_, HashMap<NodeIdentity, Joined>> {
        self.files.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub struct Membership {
    sets: Arc<LockSets>,
    identity: NodeIdentity,
    locks: Arc<FileLocks>,
}

impl Membership {
    #[must_use]
    pub fn locks(&self) -> &Arc<FileLocks> {
        &self.locks
    }
}

impl Drop for Membership {
    fn drop(&mut self) {
        self.sets.leave(self.identity);
    }
}

#[cfg(test)]
mod tests;

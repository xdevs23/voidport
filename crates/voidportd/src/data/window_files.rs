//! The host files mapped into the windows of the devices, across every device
//! and session of the server.
//!
//! A guest maps ranges of a file it holds no lease on as well, so no lease
//! recall takes such a range back before another session cuts the file. A cut
//! below a mapped range would fault the guest, and QEMU 11.1.2
//! (`qemu_ram_alloc_from_fd`) extends a file shorter than a range it maps. So
//! a change of the server that cuts a file waits for the maps of the file in
//! flight, keeps further maps of it waiting, and has every session take back
//! the ranges it maps past the new size before the file is cut: each is sent a
//! [`Covers::WindowFrom`] recall, and a range the session still maps once the
//! recall was answered, or the window granted to the guest surely passed, is
//! taken back over the channel of the window by the server.
//!
//! A range counts from before the server reads the size of the file until the
//! window lets go of it, so the device never maps the region QEMU hands over
//! for it as guest memory ([`voidport_vhost::window_files`]).

use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::io::Errno;
use tokio::sync::Notify;
use voidport_vhost::window_files::{FileId, WindowFiles as FilesOfWindows};

use crate::data::cache::{Postponed, Unserved};
use crate::data::leases::Leases;
use crate::data::recall::{Covers, OpenRecall, RecallHolder, Recalls};
use crate::data::virtio::dax::{DaxShmem, WindowRange};

#[derive(Debug, Default)]
pub struct WindowFiles {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    files: BTreeMap<FileId, FileState>,
    last_range: u64,
    /// Set once the server stops ([`WindowFiles::recall_all_for_stop`]),
    /// after which [`WindowFiles::start_map`] fails.
    stopping: bool,
    /// The recalls sent as the server stops, one to each session for each
    /// file the session maps a range of.
    stop_recalls: Vec<SessionRecall>,
}

#[derive(Debug, Default)]
struct FileState {
    maps_in_flight: usize,
    cuts: usize,
    ranges: Vec<MappedRange>,
    /// The recalls sent for the cuts under way, kept until the last of them
    /// ends, so a session is recalled once for them.
    recalls: Vec<SessionRecall>,
    /// Counts the changes of the file, each of which ends the waits for one.
    changes: u64,
    /// Signalled with `changes` raised.
    changed: Arc<Notify>,
}

#[derive(Debug)]
struct MappedRange {
    /// The bytes of the file the range maps.
    bytes: Range<u64>,
    holder: RangeHolder,
}

/// The node of a file in a session, by which the guest is told which ranges
/// to take back.
#[derive(Clone, Debug)]
pub struct SessionNode {
    pub recalls: Arc<Recalls>,
    pub node_id: u64,
}

impl SessionNode {
    fn same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.recalls, &other.recalls) && self.node_id == other.node_id
    }
}

/// Who maps a range: the node of the session a recall names, and the window
/// over which the server takes the range back.
#[derive(Clone, Debug)]
struct RangeHolder {
    /// Tells the range apart from every other range of every window, also
    /// from a range mapped later at the same place.
    id: u64,
    node: SessionNode,
    window: Weak<DaxShmem>,
    at: WindowRange,
}

impl RangeHolder {
    /// A window that is gone holds no range. Blocks on the frontend.
    fn take_back(&self) -> Result<(), Errno> {
        self.window
            .upgrade()
            .map_or(Ok(()), |window| window.take_back(self.at, self.id))
    }
}

#[derive(Debug)]
struct SessionRecall {
    node: SessionNode,
    from: u64,
    /// `None` once the guest replied, or the window granted to it surely
    /// passed.
    open: Option<OpenRecall>,
    /// What the recall settles, which the recalls of the session hold only
    /// weakly.
    settles: Arc<WindowRecall>,
}

#[derive(Debug)]
struct WindowRecall {
    files: Weak<WindowFiles>,
    file: FileId,
}

impl RecallHolder for WindowRecall {
    fn settle(self: Arc<Self>, _recall: u64, _replied: bool) {
        if let Some(files) = self.files.upgrade() {
            files.settle(&self);
        }
    }
}

/// A map of a range of a file for a node of a session, counted from before
/// the server reads the size of the file until the frontend answered.
#[derive(Debug)]
pub struct MapInFlight {
    files: Arc<WindowFiles>,
    file: FileId,
    node: SessionNode,
}

/// A range of a file that a window maps, counted until it drops.
#[derive(Debug)]
pub struct FileInWindow {
    files: Arc<WindowFiles>,
    file: FileId,
    id: u64,
}

/// A cut of a file, which keeps the maps of the file waiting until it drops.
#[derive(Debug)]
pub struct Cut {
    files: Arc<WindowFiles>,
    file: FileId,
}

/// What a cut of a file, or a map of a range of it, waits for before the
/// request runs again.
#[derive(Debug)]
pub struct WindowWait {
    until: Until,
    /// Keeps the maps of the file waiting meanwhile.
    _cut: Option<Cut>,
}

#[derive(Debug)]
enum Until {
    /// A change of `file` once the count of changes of the file is past
    /// `seen`, or the record of the file signalled through `changed` is
    /// forgotten.
    ChangedSince {
        files: Arc<WindowFiles>,
        file: FileId,
        changed: Arc<Notify>,
        seen: u64,
    },
    /// The server took back these ranges, whose sessions kept them past their
    /// recall.
    TakenBack(Vec<RangeHolder>),
}

impl WindowWait {
    /// # Errors
    ///
    /// The errno of the frontend, or `EIO`, when it fails to take back a
    /// range: the cut fails, and the file keeps the bytes the guest maps.
    pub async fn ended(&self) -> Result<(), Errno> {
        match &self.until {
            Until::ChangedSince {
                files,
                file,
                changed,
                seen,
            } => {
                files.changed_since(*file, changed, *seen).await;
                Ok(())
            }
            Until::TakenBack(holders) => {
                let holders = holders.clone();
                tokio::task::spawn_blocking(move || {
                    holders.iter().try_for_each(RangeHolder::take_back)
                })
                .await
                .map_err(|error| {
                    tracing::warn!(%error, "the task that takes back the ranges of a file that a guest still maps stopped before it finished, so the request to shrink the file failed with EIO and the file is unchanged");
                    Errno::IO
                })?
            }
        }
    }
}

impl WindowFiles {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::default()
    }

    /// Counts a map of a range of `file` for `node` until the returned value
    /// drops, or waits while a cut of the file is under way.
    ///
    /// # Errors
    ///
    /// `ENODEV` once the server stops, and the wait for the cuts of the file
    /// to end.
    pub fn start_map(
        self: &Arc<Self>,
        file: FileId,
        node: SessionNode,
    ) -> Result<MapInFlight, Unserved> {
        let mut state = self.state();
        if state.stopping {
            return Err(Errno::NODEV.into());
        }
        let entry = state.files.entry(file).or_default();
        if entry.cuts > 0 {
            let changed = self.changed_since_now(file, entry);
            return Err(postpone(changed, None).into());
        }
        entry.maps_in_flight += 1;
        Ok(MapInFlight {
            files: Arc::clone(self),
            file,
            node,
        })
    }

    /// Readies a cut of `file` to `size` bytes, which goes ahead while the
    /// returned value lives. Until no map of the file is in flight and no
    /// session maps a byte of it at or past `size`, the cut waits with the
    /// maps of the file waiting too, and each session that maps such a byte
    /// is recalled through `leases`.
    ///
    /// # Errors
    ///
    /// The wait until the cut can go ahead.
    pub fn cut(
        self: &Arc<Self>,
        file: FileId,
        size: u64,
        leases: &Leases,
    ) -> Result<Cut, Unserved> {
        let mut state = self.state();
        let entry = state.files.entry(file).or_default();
        entry.cuts += 1;
        let cut = Cut {
            files: Arc::clone(self),
            file,
        };
        let changed = self.changed_since_now(file, entry);
        if entry.maps_in_flight > 0 {
            drop(state);
            return Err(postpone(changed, Some(cut)).into());
        }
        let reaching: Vec<&MappedRange> = entry
            .ranges
            .iter()
            .filter(|range| range.bytes.end > size)
            .collect();
        if reaching.is_empty() {
            drop(state);
            return Ok(cut);
        }
        let mut overdue = Vec::new();
        let mut sent: Vec<SessionRecall> = Vec::new();
        for range in reaching {
            let holder = &range.holder;
            let recall = entry
                .recalls
                .iter()
                .chain(&sent)
                .find(|recall| recall.node.same(&holder.node) && recall.from <= size);
            match recall {
                Some(SessionRecall { open: Some(_), .. }) => {}
                Some(SessionRecall { open: None, .. }) => overdue.push(holder.clone()),
                None => sent.push(self.recall(file, &holder.node, size, leases)),
            }
        }
        entry.recalls.append(&mut sent);
        drop(state);
        let until = if overdue.is_empty() {
            changed
        } else {
            Until::TakenBack(overdue)
        };
        Err(postpone(until, Some(cut)).into())
    }

    /// The server stops: [`Self::start_map`] fails from this call on, the
    /// maps in flight are waited for, and then each session that maps a range
    /// of a file is sent a recall of every range of the file. Returns the
    /// recalls of those sessions, whose replies the stop waits for. Each
    /// recall is open until the guest replied, or the window granted to the
    /// guest surely passed.
    pub async fn recall_all_for_stop(self: &Arc<Self>, leases: &Leases) -> Vec<Arc<Recalls>> {
        self.state().stopping = true;
        // No map starts once the server stops, so the wait ends with the maps
        // in flight.
        while let Some((file, changed, seen)) = self.a_map_in_flight() {
            self.changed_since(file, &changed, seen).await;
        }
        let mut state = self.state();
        let mut sent: Vec<SessionRecall> = Vec::new();
        for (&file, entry) in &state.files {
            for range in &entry.ranges {
                let node = &range.holder.node;
                let recalled = sent
                    .iter()
                    .any(|recall| recall.settles.file == file && recall.node.same(node));
                if !recalled {
                    sent.push(self.recall(file, node, 0, leases));
                }
            }
        }
        let sessions = sent
            .iter()
            .map(|recall| Arc::clone(&recall.node.recalls))
            .collect();
        state.stop_recalls.append(&mut sent);
        sessions
    }

    /// A file with a map in flight, and what the wait for its next change
    /// waits on.
    fn a_map_in_flight(&self) -> Option<(FileId, Arc<Notify>, u64)> {
        self.state()
            .files
            .iter()
            .find(|(_, entry)| entry.maps_in_flight > 0)
            .map(|(&file, entry)| (file, Arc::clone(&entry.changed), entry.changes))
    }

    /// The wait for the next change of `file`, whose record is `entry`.
    fn changed_since_now(self: &Arc<Self>, file: FileId, entry: &FileState) -> Until {
        Until::ChangedSince {
            files: Arc::clone(self),
            file,
            changed: Arc::clone(&entry.changed),
            seen: entry.changes,
        }
    }

    fn recall(
        self: &Arc<Self>,
        file: FileId,
        node: &SessionNode,
        from: u64,
        leases: &Leases,
    ) -> SessionRecall {
        let settles = Arc::new(WindowRecall {
            files: Arc::downgrade(self),
            file,
        });
        let open = OpenRecall::send(
            &node.recalls,
            leases,
            &settles,
            node.node_id,
            Covers::WindowFrom(from),
        );
        SessionRecall {
            node: node.clone(),
            from,
            open: Some(open),
            settles,
        }
    }

    /// Ends the recall that `settles` was sent with.
    fn settle(&self, settles: &Arc<WindowRecall>) {
        let mut guard = self.state();
        let state = &mut *guard;
        let mut entry = state.files.get_mut(&settles.file);
        let closed = entry
            .iter_mut()
            .flat_map(|entry| entry.recalls.iter_mut())
            .chain(&mut state.stop_recalls)
            .find(|sent| Arc::ptr_eq(&sent.settles, settles))
            .and_then(|sent| sent.open.take());
        if closed.is_some()
            && let Some(entry) = entry
        {
            entry.raise();
        }
        drop(guard);
        drop(closed);
    }

    /// Returns once the count of changes of `file` is past `seen`, or the
    /// record of the file signalled through `changed` is forgotten.
    async fn changed_since(&self, file: FileId, changed: &Arc<Notify>, seen: u64) {
        loop {
            let notified = changed.notified();
            tokio::pin!(notified);
            if notified.as_mut().enable() {
                // The record changed since the wait was made: look again.
                continue;
            }
            let unchanged =
                self.state().files.get(&file).is_some_and(|entry| {
                    Arc::ptr_eq(&entry.changed, changed) && entry.changes == seen
                });
            if !unchanged {
                return;
            }
            notified.await;
        }
    }

    /// Applies `change` to the record of `file`, which is forgotten once
    /// nothing is left in it, and wakes the waits for a change. The recalls
    /// end with the last cut, outside the lock.
    fn change_file(&self, file: FileId, change: impl FnOnce(&mut FileState)) {
        let mut state = self.state();
        let mut ended = Vec::new();
        let mut forgotten = None;
        if let Some(entry) = state.files.get_mut(&file) {
            change(entry);
            if entry.cuts == 0 {
                ended = std::mem::take(&mut entry.recalls);
            }
            entry.raise();
            if entry.is_empty() {
                forgotten = state.files.remove(&file);
            }
        }
        drop(state);
        drop(ended);
        drop(forgotten);
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl FilesOfWindows for WindowFiles {
    fn maps(&self, file: FileId) -> bool {
        self.state()
            .files
            .get(&file)
            .is_some_and(|entry| entry.maps_in_flight > 0 || !entry.ranges.is_empty())
    }
}

impl FileState {
    /// Ends the waits for a change of the file.
    fn raise(&mut self) {
        self.changes = self.changes.wrapping_add(1);
        self.changed.notify_waiters();
    }

    fn is_empty(&self) -> bool {
        self.maps_in_flight == 0
            && self.cuts == 0
            && self.ranges.is_empty()
            && self.recalls.is_empty()
    }
}

impl MapInFlight {
    /// Counts `bytes` of the file as mapped at `at` of `window` until the
    /// returned value drops.
    pub(in crate::data) fn mapped(
        &self,
        bytes: Range<u64>,
        window: Weak<DaxShmem>,
        at: WindowRange,
    ) -> FileInWindow {
        let mut state = self.files.state();
        state.last_range += 1;
        let id = state.last_range;
        if let Some(entry) = state.files.get_mut(&self.file) {
            let holder = RangeHolder {
                id,
                node: self.node.clone(),
                window,
                at,
            };
            entry.ranges.push(MappedRange { bytes, holder });
            entry.raise();
        }
        FileInWindow {
            files: Arc::clone(&self.files),
            file: self.file,
            id,
        }
    }
}

impl Drop for MapInFlight {
    fn drop(&mut self) {
        self.files
            .change_file(self.file, |entry| entry.maps_in_flight -= 1);
    }
}

impl FileInWindow {
    /// Tells the range apart from every other range of every window
    /// ([`RangeHolder::id`]).
    pub(in crate::data) fn id(&self) -> u64 {
        self.id
    }
}

impl Drop for FileInWindow {
    fn drop(&mut self) {
        let id = self.id;
        self.files.change_file(self.file, |entry| {
            entry.ranges.retain(|range| range.holder.id != id);
        });
    }
}

impl Drop for Cut {
    fn drop(&mut self) {
        self.files.change_file(self.file, |entry| entry.cuts -= 1);
    }
}

fn postpone(until: Until, cut: Option<Cut>) -> Postponed {
    Postponed::window(WindowWait { until, _cut: cut })
}

#[cfg(test)]
mod tests;

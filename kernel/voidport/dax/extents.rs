// SPDX-License-Identifier: GPL-2.0

use core::cell::UnsafeCell;

use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::barrier::smp_mb;
use kernel::sync::{new_spinlock, Arc, SpinLock};
use voidport_proto::ops::dax::WindowAccess;
use voidport_session::dax_admission::{FileExtent, Neighbors};
use voidport_transport::virtio::{ExtentSpan, ShmWindow};

use super::{Cover, InodeMapping};
use crate::session::window::Mapped;

pub(super) type ExtentId = u64;

const CLOSING_BIT: u64 = 1 << 63;

fn grants_access(stored: WindowAccess, requested: WindowAccess) -> bool {
    stored == WindowAccess::ReadWrite || requested == WindowAccess::Read
}

pub(super) struct LiveExtent {
    id: ExtentId,
    file: FileExtent,
    access: WindowAccess,
    window: Arc<ShmWindow>,
    span: ExtentSpan,
    mapped: UnsafeCell<Option<Mapped>>,
    active_io: Atomic<u64>,
    referenced: Atomic<u32>,
    waiters: Atomic<u32>,
    writable_vma: Atomic<u32>,
    lease_covered: Atomic<u32>,
}

// SAFETY: every field except `mapped` is immutable or atomic. `mapped` is only
// read as `&Mapped` while a live pin keeps `active_io > 0` or while the mount
// lock holds `Phase::Ready`, and `Mapped`'s `window_mapping_lives` reads only
// its immutable carrier id; `take_mapped` is called at most once after
// `CLOSING_BIT` is set and `active_io` has drained to zero.
unsafe impl Send for LiveExtent {}
// SAFETY: as above.
unsafe impl Sync for LiveExtent {}

impl LiveExtent {
    pub(super) fn new(
        id: ExtentId,
        extent: &Extent,
        window: Arc<ShmWindow>,
        span: ExtentSpan,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(
            Self {
                id,
                file: extent.file,
                access: extent.access,
                window,
                span,
                mapped: UnsafeCell::new(None),
                active_io: Atomic::new(0),
                referenced: Atomic::new(1),
                waiters: Atomic::new(0),
                writable_vma: Atomic::new(0),
                lease_covered: Atomic::new(u32::from(extent.cover() == Cover::Lease)),
            },
            GFP_KERNEL,
        )?)
    }

    /// # Safety
    ///
    /// Called once on a freshly created `LiveExtent` before it is published to
    /// any other thread.
    pub(super) unsafe fn install_mapped(&self, mapped: Mapped) {
        // SAFETY: the caller holds the sole reference to this unpublished slot.
        unsafe { *self.mapped.get() = Some(mapped) };
    }

    pub(super) fn id(&self) -> ExtentId {
        self.id
    }

    pub(super) fn file(&self) -> FileExtent {
        self.file
    }

    pub(super) fn window(&self) -> &ShmWindow {
        &self.window
    }

    pub(super) fn span(&self) -> &ExtentSpan {
        &self.span
    }

    pub(super) fn grants(&self, access: WindowAccess) -> bool {
        grants_access(self.access, access)
    }

    pub(super) fn is_writable_vma(&self) -> bool {
        self.writable_vma.load(Acquire) != 0
    }

    pub(super) fn mark_writable_vma(&self) {
        self.writable_vma.store(1, Release);
    }

    pub(super) fn is_lease_covered(&self) -> bool {
        self.lease_covered.load(Acquire) != 0
    }

    pub(super) fn mark_lease_covered(&self) {
        self.lease_covered.store(1, Release);
    }

    pub(super) fn mark_referenced(&self) {
        if self.referenced.load(Relaxed) == 0 {
            self.referenced.store(1, Relaxed);
        }
    }

    pub(super) fn clear_referenced(&self) {
        self.referenced.store(0, Relaxed);
    }

    pub(super) fn take_referenced(&self) -> bool {
        self.referenced.xchg(0, Relaxed) != 0
    }

    pub(super) fn active_count(&self) -> u64 {
        self.active_io.load(Acquire) & !CLOSING_BIT
    }

    pub(super) fn has_waiters(&self) -> bool {
        self.waiters.load(Acquire) != 0
    }

    pub(super) fn try_pin(&self) -> bool {
        let mut current = self.active_io.load(Acquire);
        loop {
            if current & CLOSING_BIT != 0 {
                return false;
            }
            let Some(next) = current.checked_add(1) else {
                return false;
            };
            if next & CLOSING_BIT != 0 {
                return false;
            }
            match self.active_io.cmpxchg(current, next, Full) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub(super) fn unpin(&self) -> (u64, bool) {
        let prev = self.active_io.fetch_sub(1, Release);
        ((prev & !CLOSING_BIT) - 1, prev & CLOSING_BIT != 0)
    }

    pub(super) fn try_close_idle(&self) -> bool {
        let mut current = self.active_io.load(Acquire);
        loop {
            if current & !CLOSING_BIT != 0 {
                return false;
            }
            if current == CLOSING_BIT {
                return true;
            }
            match self.active_io.cmpxchg(0, CLOSING_BIT, Full) {
                Ok(_) => return true,
                Err(actual) => current = actual,
            }
        }
    }

    pub(super) fn start_closing(&self) -> bool {
        let mut current = self.active_io.load(Acquire);
        loop {
            if current & CLOSING_BIT != 0 {
                return current == CLOSING_BIT;
            }
            match self.active_io.cmpxchg(current, current | CLOSING_BIT, Full) {
                Ok(_) => return current == 0,
                Err(actual) => current = actual,
            }
        }
    }

    /// # Safety
    ///
    /// Either the caller holds an active pin on `self`, or the caller holds
    /// the mount lock while the extent is in `Phase::Ready` so `take_mapped`
    /// cannot race.
    pub(super) unsafe fn mapped_ref(&self) -> Option<&Mapped> {
        // SAFETY: the caller ensures no mutable access to `self.mapped` can
        // happen concurrently.
        unsafe { (*self.mapped.get()).as_ref() }
    }

    /// # Safety
    ///
    /// Called at most once after `CLOSING_BIT` is set with `active_count() == 0`
    /// observed, while no locked reader can access `mapped_ref`.
    pub(super) unsafe fn take_mapped(&self) -> Option<Mapped> {
        // SAFETY: the caller ensures exclusive access to `self.mapped`.
        unsafe { (*self.mapped.get()).take() }
    }

    /// # Safety
    ///
    /// Called only during mount teardown after all inodes are evicted and
    /// background reclaim has flushed, so no live pin or reclaimer remains.
    pub(super) unsafe fn take_for_unmount(&self) -> Option<Mapped> {
        self.active_io.store(CLOSING_BIT, Release);
        // SAFETY: the caller ensures exclusive access during teardown.
        unsafe { (*self.mapped.get()).take() }
    }
}

pub(super) struct SlotWaiter<'a>(&'a LiveExtent);

impl<'a> SlotWaiter<'a> {
    pub(super) fn new(slot: &'a LiveExtent) -> Self {
        slot.waiters.fetch_add(1, Relaxed);
        smp_mb(Full);
        Self(slot)
    }
}

impl Drop for SlotWaiter<'_> {
    fn drop(&mut self) {
        self.0.waiters.fetch_sub(1, Release);
    }
}

struct NodeExtentEntries {
    last: Option<Arc<LiveExtent>>,
    sorted: KVec<Arc<LiveExtent>>,
}

#[pin_data]
pub(crate) struct DaxExtentCache {
    #[pin]
    entries: SpinLock<NodeExtentEntries>,
}

impl DaxExtentCache {
    pub(crate) fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            entries <- new_spinlock!(
                NodeExtentEntries {
                    last: None,
                    sorted: KVec::new(),
                },
                "voidport::dax_node_extents"
            ),
        })
    }

    pub(super) fn lookup(&self, offset: u64) -> Option<Arc<LiveExtent>> {
        let mut entries = self.entries.lock();
        if let Some(last) = &entries.last {
            let file = last.file();
            if file.offset() <= offset && offset < file.end() {
                return Some(last.clone());
            }
        }
        let pos = entries
            .sorted
            .partition_point(|entry| entry.file().end() <= offset);
        let found = entries.sorted.get(pos)?;
        let file = found.file();
        if file.offset() <= offset && offset < file.end() {
            let slot = found.clone();
            entries.last = Some(slot.clone());
            Some(slot)
        } else {
            None
        }
    }

    pub(super) fn insert(&self, slot: Arc<LiveExtent>) {
        let mut entries = self.entries.lock();
        entries.last = Some(slot.clone());
        let offset = slot.file().offset();
        let pos = entries
            .sorted
            .partition_point(|entry| entry.file().offset() < offset);
        if let Some(existing) = entries.sorted.get_mut(pos) {
            if existing.file().offset() == offset {
                *existing = slot;
                return;
            }
        }
        if entries.sorted.push(slot, GFP_ATOMIC).is_ok() {
            let len = entries.sorted.len();
            entries.sorted[pos..len].rotate_right(1);
        }
    }

    pub(super) fn remove(&self, id: ExtentId, offset: u64) {
        let mut entries = self.entries.lock();
        if entries.last.as_ref().is_some_and(|last| last.id() == id) {
            entries.last = None;
        }
        let pos = entries
            .sorted
            .partition_point(|entry| entry.file().offset() < offset);
        if entries
            .sorted
            .get(pos)
            .is_some_and(|entry| entry.id() == id)
        {
            entries.sorted[pos..].rotate_left(1);
            drop(entries.sorted.pop());
        }
    }

    pub(super) fn clear(&self) {
        let mut entries = self.entries.lock();
        entries.last = None;
        entries.sorted.clear();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Mapping,
    Ready,
    Zapping,
    Unmapping,
}

pub(super) struct Extent {
    pub(super) node_id: u64,
    pub(super) file: FileExtent,
    pub(super) mapping: Option<InodeMapping>,
    pub(super) writable_on_inode: bool,
    pub(super) access: WindowAccess,
    pub(super) initial_cover: Cover,
    pub(super) phase: Phase,
    pub(super) slot: Option<Arc<LiveExtent>>,
    pub(super) pending_faults: usize,
    pub(super) cancelled: bool,
}

impl Extent {
    pub(super) fn grants(&self, access: WindowAccess) -> bool {
        grants_access(self.access, access)
    }

    pub(super) fn is_writable_vma(&self) -> bool {
        self.slot
            .as_ref()
            .is_some_and(|slot| slot.is_writable_vma())
    }

    pub(super) fn cover(&self) -> Cover {
        match &self.slot {
            Some(slot) if slot.is_lease_covered() => Cover::Lease,
            Some(_) => Cover::WindowRecall,
            None => self.initial_cover,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Scope {
    File(u64),
    Every,
}

pub(super) struct Walk {
    scope: Scope,
    from: Option<u64>,
}

impl Walk {
    pub(super) fn new(scope: Scope) -> Self {
        Self {
            scope,
            from: Some(0),
        }
    }
}

pub(super) struct ExtentTable {
    by_id: RBTree<ExtentId, Extent>,
    by_file: RBTree<(u64, u64), ExtentId>,
    count: usize,
    last_id: ExtentId,
    hand: ExtentId,
}

impl ExtentTable {
    pub(super) fn new() -> Self {
        Self {
            by_id: RBTree::new(),
            by_file: RBTree::new(),
            count: 0,
            last_id: 0,
            hand: 0,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub(super) fn get(&self, id: ExtentId) -> Option<&Extent> {
        self.by_id.get(&id)
    }

    pub(super) fn get_mut(&mut self, id: ExtentId) -> Option<&mut Extent> {
        self.by_id.get_mut(&id)
    }

    pub(super) fn insert(&mut self, extent: Extent) -> Result<ExtentId> {
        if extent.file.length() == 0 {
            return Err(EINVAL);
        }
        if let Some((_, existing_id)) = self.first_ending_past(extent.node_id, extent.file.offset())
        {
            if self
                .get(existing_id)
                .is_some_and(|existing| existing.file.offset() < extent.file.end())
            {
                return Err(EEXIST);
            }
        }
        let id = self.last_id.checked_add(1).ok_or(EOVERFLOW)?;
        let file_key = (extent.node_id, extent.file.end());
        if self.by_file.get(&file_key).is_some() || self.by_id.get(&id).is_some() {
            return Err(EEXIST);
        }
        let by_file = RBTreeNode::new(file_key, id, GFP_KERNEL)?;
        let by_id = RBTreeNode::new(id, extent, GFP_KERNEL)?;
        let filed_before = self.by_file.insert(by_file);
        let made_before = self.by_id.insert(by_id);
        drop((filed_before, made_before));
        self.last_id = id;
        self.count += 1;
        Ok(id)
    }

    pub(super) fn remove(&mut self, id: ExtentId) -> Option<Extent> {
        let extent = self.by_id.remove(&id)?;
        let indexed = self.by_file.remove(&(extent.node_id, extent.file.end()));
        if indexed != Some(id) {
            pr_err!("DAX extent index mismatch for id {id}\n");
        }
        self.count -= 1;
        Some(extent)
    }

    fn first_ending_past(&mut self, node_id: u64, offset: u64) -> Option<(u64, ExtentId)> {
        let cursor = self
            .by_file
            .cursor_lower_bound(&(node_id, offset.checked_add(1)?))?;
        let (&(found, end), &id) = cursor.current();
        (found == node_id).then_some((end, id))
    }

    pub(super) fn covering(&mut self, node_id: u64, offset: u64) -> Option<ExtentId> {
        let (_, id) = self.first_ending_past(node_id, offset)?;
        let extent = self.get(id)?;
        (extent.file.offset() <= offset).then_some(id)
    }

    pub(super) fn first_reaching_past(&mut self, node_id: u64, offset: u64) -> Option<ExtentId> {
        self.first_ending_past(node_id, offset).map(|(_, id)| id)
    }

    pub(super) fn neighbors(&mut self, node_id: u64, offset: u64) -> Neighbors {
        let (left, right) = self.ids_around(node_id, offset);
        let range_of = |id: Option<ExtentId>| Some(self.get(id?)?.file);
        Neighbors {
            left: range_of(left),
            right: range_of(right).filter(|right| right.offset() > offset),
        }
    }

    fn ids_around(&mut self, node_id: u64, offset: u64) -> (Option<ExtentId>, Option<ExtentId>) {
        let of_file = |key: &(u64, u64), id: &ExtentId| (key.0 == node_id).then_some(*id);
        if let Some(cursor) = self
            .by_file
            .cursor_lower_bound(&(node_id, offset.saturating_add(1)))
        {
            let (key, id) = cursor.current();
            let left = cursor.peek_prev().and_then(|(key, id)| of_file(key, id));
            return (left, of_file(key, id));
        }
        let left = self.by_file.cursor_back().and_then(|cursor| {
            let (key, id) = cursor.current();
            of_file(key, id)
        });
        (left, None)
    }

    pub(super) fn next(&mut self, walk: &mut Walk) -> Option<ExtentId> {
        let from = walk.from?;
        let (key_part, id) = match walk.scope {
            Scope::File(node_id) => {
                let cursor = self.by_file.cursor_lower_bound(&(node_id, from))?;
                let (&(found, end), &id) = cursor.current();
                if found != node_id {
                    walk.from = None;
                    return None;
                }
                (end, id)
            }
            Scope::Every => {
                let cursor = self.by_id.cursor_lower_bound(&from)?;
                let (&id, _) = cursor.current();
                (id, id)
            }
        };
        walk.from = key_part.checked_add(1);
        Some(id)
    }

    pub(super) fn clock_victim(&mut self) -> Option<ExtentId> {
        self.clock_victim_matching(false)
            .or_else(|| self.clock_victim_matching(true))
    }

    fn clock_victim_matching(&mut self, allow_pending: bool) -> Option<ExtentId> {
        let mut from = self.hand;
        for _ in 0..self.count.saturating_mul(2) {
            let id = self.at_or_after(from)?;
            from = id.wrapping_add(1);
            let Some(extent) = self.by_id.get_mut(&id) else {
                continue;
            };
            if extent.phase != Phase::Ready || (!allow_pending && extent.pending_faults != 0) {
                continue;
            }
            let Some(slot) = &extent.slot else {
                continue;
            };
            if slot.active_count() != 0 || slot.take_referenced() || !slot.try_close_idle() {
                continue;
            }
            self.hand = from;
            return Some(id);
        }
        None
    }

    fn at_or_after(&mut self, id: ExtentId) -> Option<ExtentId> {
        if let Some(cursor) = self.by_id.cursor_lower_bound(&id) {
            let (&found, _) = cursor.current();
            return Some(found);
        }
        self.by_id.keys().next().copied()
    }

    pub(super) fn pop_first(&mut self) -> Option<Extent> {
        let first = self.by_id.cursor_front_mut()?.remove_current().1;
        let (id, extent) = first.to_key_value();
        let indexed = self.by_file.remove(&(extent.node_id, extent.file.end()));
        if indexed != Some(id) {
            pr_err!("DAX extent index mismatch for id {id}\n");
        }
        self.count -= 1;
        Some(extent)
    }
}

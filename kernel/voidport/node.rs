// SPDX-License-Identifier: GPL-2.0

pub(crate) mod attr;
pub(crate) mod lifecycle;
pub(crate) mod mappings;
pub(crate) mod writes;

pub(crate) use lifecycle::{evict, free, iget};
pub(crate) use mappings::{
    DaxOffer, IoPath, SharedFallback, SharedMapDecision, SharedMapMode, UncachedInvalidation,
};
pub(crate) use writes::{SessionWrite, Truncation, WriteExtent};

use core::marker::PhantomData;

use kernel::bindings;
use kernel::error::to_result;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::{new_spinlock, SpinLock};
use voidport_transport::wire::Caller;

use crate::ahead::Streams;
use crate::cleanup::Cleanup;
use crate::dax::DaxExtentCache;
use crate::grants::kept::{KeptAttributes, KeptName};
use crate::handle::Writers;
use crate::inode::Inode;
use crate::inode_kind::SupportedKind;
use crate::inodes::{Inodes, Scope};
use crate::lock::owed::OwedFlushes;
use crate::mapping::Mapping;
use crate::mount::{Mount, MountRef};
use crate::rwsem::{Exclusive, InodeLock, InvalidateLock, Shared};
use crate::session::Session;
use crate::xattr::kept::KeptXattrs;
use mappings::NodeMappings;

pub(crate) const ROOT_NODE_ID: u64 = voidport_session::handshake::ROOT_NODE_ID;

#[derive(Clone, Copy)]
pub(crate) enum Change {
    Contents,
    Size,
    Attributes,
    Name,
    Xattrs,
    Lapse,
}

#[pin_data]
pub(crate) struct Node {
    pub(super) node_id: u64,
    generation: u64,
    session_generation: u64,
    kind: SupportedKind,
    pub(super) lookup: Atomic<u64>,
    pub(super) written_at: Atomic<u64>,
    pub(super) pages_leased_epoch: Atomic<u64>,
    size_doubted_at: Atomic<u64>,
    pub(super) size_confirmed_at: Atomic<u64>,
    dax_truncations: Atomic<u64>,
    #[pin]
    dax_extents: DaxExtentCache,
    #[pin]
    pub(super) mappings: NodeMappings,
    attributes: KeptAttributes,
    #[pin]
    pub(super) attr_lock: SpinLock<()>,
    named: KeptName,
    #[pin]
    pub(super) xattrs: KeptXattrs,
    #[pin]
    pub(super) flushes: OwedFlushes,
    #[pin]
    pub(super) writers: Writers,
    #[pin]
    streams: Streams,
}

impl Node {
    pub(super) fn new(
        node_id: u64,
        generation: u64,
        session_generation: u64,
        kind: SupportedKind,
    ) -> impl PinInit<Self> {
        pin_init!(Self {
            node_id,
            generation,
            session_generation,
            kind,
            lookup: Atomic::new(0),
            written_at: Atomic::new(0),
            pages_leased_epoch: Atomic::new(0),
            size_doubted_at: Atomic::new(0),
            size_confirmed_at: Atomic::new(0),
            dax_truncations: Atomic::new(0),
            dax_extents <- DaxExtentCache::new(),
            mappings <- NodeMappings::new(),
            attributes: KeptAttributes::new(),
            attr_lock <- new_spinlock!((), "voidport::attr_lock"),
            named: KeptName::new(),
            xattrs <- KeptXattrs::new(),
            flushes <- OwedFlushes::new(),
            writers <- Writers::new(),
            streams <- Streams::new(),
        })
    }

    pub(super) fn admit(&self) {
        self.lookup.fetch_add(1, Relaxed);
    }

    pub(crate) fn kept_attributes(&self) -> &KeptAttributes {
        &self.attributes
    }

    pub(crate) fn kept_name(&self) -> &KeptName {
        &self.named
    }

    pub(crate) fn kept_xattrs(&self) -> &KeptXattrs {
        &self.xattrs
    }

    pub(crate) fn clear_pages_leased(&self) {
        self.pages_leased_epoch.store(0, Release);
    }

    pub(crate) fn dax_extents(&self) -> &DaxExtentCache {
        &self.dax_extents
    }
}

#[repr(transparent)]
#[derive(Clone, Copy)]
pub(crate) struct VoidportInode<'a> {
    raw: *mut bindings::inode,
    _lifetime: PhantomData<&'a Node>,
}

impl<'a> VoidportInode<'a> {
    /// # Safety
    ///
    /// `inode` must be a live, initialised voidport inode for `'a`, with its
    /// `i_private` holding a `Node` and its superblock's `s_fs_info` holding
    /// the live `Mount`.
    pub(crate) unsafe fn from_raw(inode: *mut bindings::inode) -> Self {
        Self {
            raw: inode,
            _lifetime: PhantomData,
        }
    }

    /// # Safety
    ///
    /// `file` must be a live voidport file for `'a`, whose `f_inode` is a
    /// live, initialised voidport inode.
    pub(crate) unsafe fn from_file(file: *const bindings::file) -> Self {
        // SAFETY: the caller promises `file` and its inode live for `'a`.
        unsafe { Self::from_raw((*file).f_inode) }
    }

    pub(crate) fn raw(self) -> *mut bindings::inode {
        self.raw
    }

    pub(crate) fn vfs(self) -> &'a Inode {
        // SAFETY: `self.raw` is a live inode for `'a`.
        unsafe { Inode::from_raw(self.raw) }
    }

    pub(crate) fn mapping(self) -> &'a Mapping {
        self.vfs().mapping()
    }

    pub(crate) fn node(self) -> &'a Node {
        // SAFETY: `self.raw` is an initialised voidport inode for `'a`, whose
        // `i_private` is the `Node` box installed by `iget`.
        unsafe { &*((*self.raw).i_private as *const Node) }
    }

    pub(crate) fn mount(self) -> &'a Mount {
        // SAFETY: `self.raw` is a live voidport inode for `'a`, so its
        // superblock and `Mount` live at least for `'a`.
        unsafe { MountRef::from_sb((*self.raw).i_sb) }.as_ref()
    }

    pub(crate) fn session(self) -> &'a Session {
        self.mount().session()
    }

    pub(crate) fn id(self) -> u64 {
        self.node().node_id
    }

    pub(crate) fn session_generation(self) -> u64 {
        self.node().session_generation
    }

    pub(crate) fn kind(self) -> SupportedKind {
        self.node().kind
    }

    pub(crate) fn size(self) -> bindings::loff_t {
        self.vfs().size()
    }

    pub(crate) fn writers(self) -> &'a Writers {
        &self.node().writers
    }

    pub(crate) fn streams(self) -> &'a Streams {
        &self.node().streams
    }

    pub(crate) fn matches_entry(self, id: u64, generation: u64) -> bool {
        let node = self.node();
        node.node_id == id && node.generation == generation
    }

    pub(crate) fn may_fill_since(self, epoch: u64) -> bool {
        self.mount().may_fill_since(self.id(), epoch)
    }

    pub(crate) fn lock_shared(self) -> Result<InodeLock<'a, Shared>> {
        InodeLock::lock(self)
    }

    pub(crate) fn lock_exclusive(self) -> Result<InodeLock<'a, Exclusive>> {
        InodeLock::lock(self)
    }

    pub(crate) fn invalidate_shared(self) -> Result<InvalidateLock<'a, Shared>> {
        InvalidateLock::lock(self)
    }

    pub(crate) fn invalidate_exclusive(self) -> Result<InvalidateLock<'a, Exclusive>> {
        InvalidateLock::lock(self)
    }

    pub(crate) fn invalidate_exclusive_uninterruptible(self) -> InvalidateLock<'a, Exclusive> {
        InvalidateLock::lock_uninterruptible(self)
    }

    pub(crate) fn try_invalidate_shared(self) -> Option<InvalidateLock<'a, Shared>> {
        InvalidateLock::try_shared(self)
    }

    pub(crate) fn dax_truncations(self) -> u64 {
        self.node().dax_truncations.load(Acquire)
    }

    pub(crate) fn bump_dax_truncations(self) {
        self.node().dax_truncations.fetch_add(1, Full);
    }

    pub(crate) fn mark_pages_leased(self, epoch: u64) {
        if self.mount().gate().epoch() == epoch {
            self.node().pages_leased_epoch.store(epoch, Release);
        }
    }

    pub(crate) fn doubt_size(self) {
        let node = self.node();
        if node.kind == SupportedKind::Regular && !self.mount().options().immutable {
            raise(&node.size_doubted_at, self.mount().count_event());
        }
    }

    pub(crate) fn size_doubted(self) -> bool {
        let node = self.node();
        node.size_confirmed_at.load(Relaxed) < node.size_doubted_at.load(Relaxed)
    }

    pub(crate) fn apply_change(self, change: Change) {
        let node = self.node();
        match change {
            Change::Contents => {
                node.clear_pages_leased();
                self.doubt_size();
                node.streams.end();
            }
            Change::Size => {
                self.doubt_size();
            }
            Change::Attributes => {
                node.attributes.invalidate();
            }
            Change::Name => {
                node.named.clear();
            }
            Change::Xattrs => {
                node.xattrs.clear();
            }
            Change::Lapse => {
                node.clear_pages_leased();
                self.doubt_size();
                node.streams.end();
                node.xattrs.clear();
            }
        }
    }

    pub(crate) fn write_back_all(self) -> Result {
        // SAFETY: `self.raw` is a live inode for `'a`, and its mapping lives as long.
        to_result(unsafe {
            bindings::filemap_write_and_wait_range((*self.raw).i_mapping, 0, bindings::loff_t::MAX)
        })
    }

    pub(crate) fn bdi_io_bytes(self) -> u64 {
        // SAFETY: `self.raw` and its superblock live for `'a`.
        let bdi = unsafe { (*(*self.raw).i_sb).s_bdi };
        let pages = if bdi.is_null() {
            1
        } else {
            // SAFETY: `super_setup_bdi` installed `s_bdi` on the superblock.
            let io_pages = unsafe { (*bdi).io_pages };
            if io_pages != 0 {
                io_pages
            } else {
                // SAFETY: `ra_pages` is read without a lock by the kernel.
                unsafe { Atomic::from_ptr(&raw mut (*bdi).ra_pages) }
                    .load(Relaxed)
                    .max(1)
            }
        };
        (pages as u64).saturating_mul(PAGE_SIZE as u64)
    }

    pub(crate) fn read_bounce_budget(self) -> usize {
        let bytes = self
            .session()
            .read_run_limit()
            .unwrap_or_else(|| self.bdi_io_bytes());
        usize::try_from(bytes).unwrap_or(usize::MAX).max(PAGE_SIZE)
    }

    pub(crate) fn write_bounce_budget(self) -> usize {
        let bytes = self
            .session()
            .write_run_limit()
            .unwrap_or_else(|| self.bdi_io_bytes());
        usize::try_from(bytes).unwrap_or(usize::MAX).max(PAGE_SIZE)
    }

    pub(crate) fn reserve_flush(self, caller: Caller, lock_owner: u64) -> Result {
        let node = self.node();
        node.flushes.reserve(lock_owner, || {
            Cleanup::flush(caller, node.node_id, lock_owner)
        })
    }

    pub(crate) fn placed_locks(self, lock_owner: u64) -> bool {
        self.node().flushes.contains(lock_owner)
    }

    pub(crate) fn take_flush(self, lock_owner: u64) -> Option<KBox<Cleanup>> {
        self.node().flushes.take(lock_owner)
    }
}

impl InvalidateLock<'_, Exclusive> {
    pub(crate) fn invalidate_contents(&self) -> Result {
        self.inode().apply_change(Change::Contents);
        self.invalidate_pages()
    }

    pub(crate) fn invalidate_pages(&self) -> Result {
        self.invalidate_page_range(0, c_ulong::MAX)
    }

    pub(crate) fn invalidate_page_range(&self, first: c_ulong, last: c_ulong) -> Result {
        let inode = self.inode();
        let streams = inode.streams();
        streams.end();
        // SAFETY: `self` holds `invalidate_lock` exclusively on this live
        // inode, and its mapping lives as long.
        let dropped = to_result(unsafe {
            bindings::invalidate_inode_pages2_range((*inode.raw()).i_mapping, first, last)
        });
        streams.end();
        dropped
    }
}

pub(crate) fn drop_contents(
    inodes: &Inodes,
    scope: Scope,
    change: Change,
    drop_pages: impl FnOnce(),
) {
    inodes.each(scope, |inode| inode.apply_change(change));
    drop_pages();
    inodes.each(scope, |inode| inode.streams().end());
}

pub(super) fn raise(counter: &Atomic<u64>, count: u64) {
    let mut latest = counter.load(Relaxed);
    while latest < count {
        match counter.cmpxchg(latest, count, Release) {
            Ok(_) => break,
            Err(current) => latest = current,
        }
    }
}

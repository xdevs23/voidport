//! A node has its `O_PATH` descriptor as a cache slot only: a guest kernel
//! without memory pressure never drops a dentry, so a descriptor per lookup it
//! remembers would fill the descriptor table. The budget is server-global,
//! because the descriptor table is process-wide.
//!
//! Every node reopens by itself, from a descriptor the namespace snapshot
//! already has, so no slot depends on another.
//!
//! The budget bounds the descriptors in the cache only. Eviction drops the
//! reference of the cache, and the descriptor closes with its last reference.
//! A descriptor used past eviction by an operation or an open handle is not
//! counted. While one of them still uses it, a reopen is not needed: the slot
//! returns that descriptor to the cache, because it refers to the same file
//! whatever has since happened to the names of that file.
//!
//! A lease or a delegation takes a slot while nothing else has its description
//! open ([`crate::data::leases`]). The descriptors kept open for the cache, the
//! leases and the delegations exceed the budget only by leases in recall: a pin
//! admitted while only leases remain asks the oldest idle one back and stays
//! above the budget until that lease is given up, and a lease refused a slot
//! keeps its descriptor until its recall ends.
//!
//! A descriptor of a file whose last name is gone is not a cache entry, since
//! no reopen could find the file again. The nodes of that file store it outside
//! the budget ([`crate::data::unnamed`]).
//!
//! An operator can configure the budget, which then never moves. Otherwise it
//! starts at the open-file limit of the process and follows what the host has
//! to spare: a host out of descriptors lowers it below what the cache holds,
//! memory pressure halves the cache, and each eviction a full budget makes
//! raises it by one again, never past the limit.
//!
//! The ledger lock is never held across a host syscall and never across the
//! table lock of a session. Eviction takes descriptors out of their slots under
//! the ledger lock and lets go of them after releasing it. A reopen takes only
//! the single-flight lock of its node, so a thousand threads meeting the same
//! evicted node perform one reopen.

mod accept;

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use rustix::io::Errno;
use tokio::sync::Notify;
use tokio::sync::futures::Notified;
use voidport_memory::Refused;
use voidport_proto::ops::handshake::RemovedNames;
use voidport_rules::{HostBacking, NamespacePath};

use crate::data::host_paths::HostPaths;
use crate::data::ino::InoHold;
use crate::data::node::Placement;
use crate::data::unnamed::{EvictedFd, HandOverQueue, HandedOver, NodeFd, Unnamed};
use crate::host::attr::{HostAttr, IdentityMatch, NodeIdentity};
use crate::host::open::{out_of_descriptors, pin_relative};
use crate::namespace::Namespace;
pub use accept::{ConnectionDescriptor, ConnectionRoom};

/// Shared by every clone of the node: a node taken out of the table to be worked
/// on and the entry left behind must agree about whether the descriptor is still
/// there.
#[derive(Debug)]
pub struct NodePin {
    budget: Arc<DescriptorBudget>,
    /// Where the guest sees the node, and the backing the rules gave that
    /// namespace path, never where the entry is now: the re-target check
    /// compares the backing against where the namespace puts the directory now.
    /// The namespace path is the fallback once every recorded host path has been
    /// dropped. A rename through a mount of the namespace moves both.
    placement: Mutex<Placement>,
    identity: NodeIdentity,
    host_paths: Mutex<HostPaths<HostBacking>>,
    state: Mutex<Slot>,
    /// Of the session of the node: an evicted descriptor of a session that
    /// asked is handed over where its file has no name left.
    removed_names: RemovedNames,
    /// Set once the last name of the file is known to be gone.
    unnamed: OnceLock<Arc<Unnamed>>,
    /// Single-flight: one reopen per node, however many threads wait for it.
    repin: Mutex<()>,
    /// The ino of the file, kept while the node lives.
    _number: InoHold,
}

/// One struct, because the five belong together and are easy to transpose: two
/// of them are host locations and two are ways back to the same file.
#[derive(Debug)]
pub struct Pinned {
    pub fd: OwnedFd,
    /// The fallback once every recorded host path has been dropped.
    pub path: NamespacePath,
    pub backing: HostBacking,
    pub identity: NodeIdentity,
    /// Where the entry was opened. Equal to `backing` for everything a fresh
    /// resolution opened; they part company where the server has since moved the
    /// entry, or where the entry was reached through a parent the server had
    /// moved.
    pub host_path: HostBacking,
}

#[derive(Debug)]
struct Slot {
    descriptor: Cached,
    tick: u64,
}

#[derive(Debug)]
enum Cached {
    /// Counted by the budget.
    Resident(NodeFd),
    /// The budget has evicted it. The descriptor lives on for as long as
    /// another reference to it exists.
    Evicted(EvictedFd),
}

impl Slot {
    fn resident(&self) -> Option<&NodeFd> {
        match &self.descriptor {
            Cached::Resident(fd) => Some(fd),
            Cached::Evicted(_) => None,
        }
    }

    /// The caller lets go of the returned reference outside the ledger lock,
    /// since that reads the link count and may close the descriptor, both host
    /// syscalls.
    fn evict(&mut self) -> Option<NodeFd> {
        let fd = self.resident()?.clone();
        self.descriptor = Cached::Evicted(fd.evict());
        Some(fd)
    }

    /// The evicted descriptor, while another reference to it exists.
    fn take_back(&self) -> Option<NodeFd> {
        match &self.descriptor {
            Cached::Resident(_) => None,
            Cached::Evicted(fd) => fd.take_back(),
        }
    }

    fn fill(&mut self, fd: NodeFd) {
        self.descriptor = Cached::Resident(fd);
    }

    fn is_open(&self) -> bool {
        match &self.descriptor {
            Cached::Resident(_) => true,
            Cached::Evicted(fd) => fd.is_open(),
        }
    }
}

impl NodePin {
    /// # Errors
    ///
    /// `ESTALE` for a reopen that finds the same file through none of its
    /// recorded host paths and not through its namespace path. A reopen runs
    /// only once the budget has evicted the descriptor and no open handle or
    /// running operation uses it any more. Every other host errno, such as a
    /// resource or IO error, propagates unchanged.
    pub fn descriptor(self: &Arc<Self>, namespace: &Namespace) -> Result<NodeFd, Errno> {
        if let Some(unnamed) = self.unnamed.get() {
            return Ok(unnamed.descriptor());
        }
        if let Some(fd) = self.resident() {
            self.budget.touch(self);
            return Ok(fd);
        }
        self.repin(namespace)
    }

    #[must_use]
    pub fn resident(&self) -> Option<NodeFd> {
        self.state().resident().cloned()
    }

    #[must_use]
    pub fn has_no_name(&self) -> bool {
        self.unnamed.get().is_some()
    }

    /// `entry` is the file of this node, opened before `remove` takes one of
    /// its names ([`NodeFd::removing`]). Where that was the last name, the node
    /// stores `entry` from then on, since afterwards the file cannot be reached
    /// through any path, and it is returned for the other nodes of the file.
    ///
    /// `remove` runs under the single-flight lock, so a reopen that overlaps it
    /// waits and then returns `entry`. A reopen of its own would walk to a name
    /// that is gone and fail with `ESTALE`.
    ///
    /// # Errors
    ///
    /// The errno of `remove`.
    pub fn remove_name(
        &self,
        entry: NodeFd,
        remove: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<Option<Arc<Unnamed>>, Errno> {
        let _flight = self.repin.lock().unwrap_or_else(PoisonError::into_inner);
        let unnamed = entry.remove_name(remove)?;
        if let Some(unnamed) = &unnamed {
            self.keep(unnamed);
        }
        Ok(unnamed)
    }

    /// Whether the node refers to the file of `unnamed`, which it then stores.
    /// Without a birth time on both sides, only a descriptor that the node has
    /// open shows it: the host gives the inode number of a removed file to a
    /// new file, but not while a descriptor of the removed file is open.
    pub fn adopt(&self, unnamed: &Arc<Unnamed>) -> bool {
        let same = match self.identity.matching(&unnamed.file()) {
            IdentityMatch::Different => false,
            IdentityMatch::ProvenByBirth => true,
            IdentityMatch::ByNumbers => self.has_no_name() || self.state().is_open(),
        };
        if same {
            self.keep(unnamed);
        }
        same
    }

    /// A descriptor stored earlier stays.
    fn keep(&self, unnamed: &Arc<Unnamed>) {
        let _stored_before = self.unnamed.set(Arc::clone(unnamed));
    }

    /// A snapshot, as [`Self::first_host_path`] is.
    #[must_use]
    pub fn placement(&self) -> Placement {
        self.placed().clone()
    }

    /// A rename through a mount of the namespace moved the node.
    pub fn place(&self, placement: Placement) {
        *self.placed() = placement;
    }

    #[must_use]
    pub fn identity(&self) -> NodeIdentity {
        self.identity
    }

    /// A snapshot, because a caller opening a child from it must not hold the
    /// lock across the syscall it is about to make. `None` once a reopen has
    /// dropped every recorded host path.
    #[must_use]
    pub fn first_host_path(&self) -> Option<HostBacking> {
        self.with_host_paths(|paths| paths.first().cloned())
    }

    /// The closure runs under the lock of the paths, so it makes no host call.
    pub(crate) fn with_host_paths<T>(
        &self,
        use_paths: impl FnOnce(&mut HostPaths<HostBacking>) -> T,
    ) -> T {
        use_paths(
            &mut self
                .host_paths
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn repin(self: &Arc<Self>, namespace: &Namespace) -> Result<NodeFd, Errno> {
        // The thread that takes this lock reopens. Every other thread waits and
        // then finds the slot filled by the check below.
        let _flight = self.repin.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(unnamed) = self.unnamed.get() {
            return Ok(unnamed.descriptor());
        }
        if let Some(fd) = self.resident() {
            self.budget.touch(self);
            return Ok(fd);
        }
        // A statement of its own, so the slot lock is released before the
        // reopen.
        let held = self.state().take_back();
        // No ledger lock and no session table lock is held here.
        let fd = match held {
            Some(fd) => fd,
            None => match self.pin_again(namespace) {
                Ok(fd) => NodeFd::cached(fd, &self.budget, self.removed_names),
                // A removal through another mount took the last name and has
                // not passed its descriptor to this node yet.
                Err(Errno::STALE) => self.budget.in_removal(&self.identity).ok_or(Errno::STALE)?,
                Err(error) => return Err(error),
            },
        };
        self.state().fill(fd.clone());
        self.budget.admit(self);
        Ok(fd)
    }

    /// A recorded host path that no longer leads to the file is dropped. Where
    /// none is left, the namespace path of the node is resolved again under the
    /// current rules before the node is given up.
    fn pin_again(&self, namespace: &Namespace) -> Result<OwnedFd, Errno> {
        let recorded: Vec<HostBacking> =
            self.with_host_paths(|paths| paths.iter().cloned().collect());
        for path in recorded {
            if let Some(fd) = self.reopen_through(&path, namespace)? {
                self.with_host_paths(|paths| paths.promote(&path));
                return Ok(fd);
            }
            self.with_host_paths(|paths| paths.remove(&path));
        }
        let path = backing_at(namespace, &self.placement().path).ok_or(Errno::STALE)?;
        let fd = self.reopen_through(&path, namespace)?.ok_or(Errno::STALE)?;
        self.with_host_paths(|paths| paths.put_first(path))
            .unwrap_or_else(|Refused| {
                tracing::debug!(
                    "the host refused the memory to record the host path a node was reopened through, so the next reopen of the node resolves the namespace path again"
                );
            });
        Ok(fd)
    }

    /// `None` where `path` no longer leads to the file: an entry along it is
    /// gone or no longer a directory, the containment flags refuse an escape
    /// that was not there when the node was first opened (`EXDEV`, `ELOOP`), the
    /// namespace no longer grafts it, or another file is there. The identity
    /// check keeps an old node id from ever serving another file.
    fn reopen_through(
        &self,
        path: &HostBacking,
        namespace: &Namespace,
    ) -> Result<Option<OwnedFd>, Errno> {
        let fd = match self.budget.open_making_room(|| walk_to(path, namespace)) {
            Ok(fd) => fd,
            Err(Errno::NOENT | Errno::NOTDIR | Errno::XDEV | Errno::LOOP | Errno::STALE) => {
                return Ok(None);
            }
            Err(error) => return Err(error),
        };
        let found = HostAttr::of(fd.as_fd())?.node_identity();
        Ok(self.identity.matches(&found).then_some(fd))
    }

    /// Ignores poisoning: a panicking holder can leave a descriptor filed, which
    /// the ledger closes on its next eviction.
    fn state(&self) -> MutexGuard<'_, Slot> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn placed(&self) -> MutexGuard<'_, Placement> {
        self.placement
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for NodePin {
    /// A node the guest forgot, or a session torn down, must leave the resident
    /// count where it found it, or an unreturned slot would eventually starve
    /// the cache.
    fn drop(&mut self) {
        let slot = self
            .state
            .get_mut()
            .unwrap_or_else(|poison| poison.into_inner());
        if slot.resident().is_some() {
            let tick = slot.tick;
            self.budget.retire(tick);
        }
    }
}

#[derive(Debug)]
pub struct DescriptorBudget {
    sizing: Sizing,
    ledger: Mutex<Ledger>,
    unnamed: AtomicUsize,
    hand_over: Arc<HandOverQueue>,
    /// Taken once, by the task that passes the descriptors to the sessions.
    unnamed_receiver: Mutex<Option<HandedOver>>,
    /// Sharded by inode, so that removals of different files rarely share a
    /// lock.
    removals: Box<[Mutex<InFlight>]>,
    /// Woken where a descriptor may be had: one closed, or a node slot or an
    /// idle lease appeared where none was, for
    /// [`Self::make_room_for_a_descriptor`] to give up.
    room: Notify,
}

/// The removals through a mount in flight, each with the entry it opened.
type InFlight = Vec<(NodeIdentity, NodeFd)>;

/// The entry a removal through a mount opened, which a reopen of another node
/// of the file takes while the removal runs.
#[must_use]
#[derive(Debug)]
pub struct RemovalInFlight<'a> {
    budget: &'a DescriptorBudget,
    file: NodeIdentity,
    entry: NodeFd,
}

impl Drop for RemovalInFlight<'_> {
    fn drop(&mut self) {
        self.budget
            .removals_of(&self.file)
            .retain(|(_, entry)| !entry.same_as(&self.entry));
    }
}

#[derive(Debug, Default)]
struct Ledger {
    /// A `BTreeMap` gives the oldest in one step and re-files a touched slot in
    /// logarithmic time.
    order: BTreeMap<u64, Weak<NodePin>>,
    tick: u64,
    /// Kept beside `order`, not derived from it, because a slot popped for a node
    /// that has since been dropped still has to be counted out.
    resident: usize,
    idle: BTreeMap<(IdleLease, u64), Weak<dyn LeaseHolder>>,
    /// A lease asked back has its slot until its holder has given it up, so
    /// the total may stand above the budget meanwhile.
    leased: usize,
    /// The descriptors the cache and the leases keep open before the least
    /// recently used node slot goes.
    ceiling: usize,
}

/// How the ceiling of the budget moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sizing {
    /// The number the operator configured, which nothing moves.
    Configured,
    /// Starts at the open-file limit of the process and never passes it.
    Adaptive { limit: usize },
}

impl Sizing {
    /// After an eviction a full budget made: the cache was short of room.
    fn grown(self, ceiling: usize) -> usize {
        match self {
            Self::Configured => ceiling,
            Self::Adaptive { limit } => ceiling.saturating_add(1).min(limit),
        }
    }

    /// After the host ran short of descriptors or memory while the budget
    /// held more than `held`.
    fn lowered(self, ceiling: usize, held: usize) -> usize {
        match self {
            Self::Configured => ceiling,
            Self::Adaptive { .. } => held.min(ceiling),
        }
    }
}

/// What one eviction of the least recently used node slot took.
#[derive(Debug)]
enum Evicted {
    /// No slot was evicted: none is resident, or no more than are kept.
    Nothing,
    /// A slot whose node was dropped already, and its descriptor with it.
    SlotOnly,
    /// The descriptor of the slot, which the caller lets go of outside the
    /// ledger lock.
    Descriptor(NodeFd),
}

impl Ledger {
    fn next(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn held(&self) -> usize {
        self.resident + self.leased
    }

    fn full(&self) -> bool {
        self.held() >= self.ceiling
    }

    /// Where leases fill the budget, the last cached descriptor remains and the
    /// least recently used idle lease is handed back instead, to be asked back
    /// outside the lock; the count stands above the budget by that descriptor
    /// until the lease is given up. With no idle lease, the last cached
    /// descriptor goes too.
    fn trim(&mut self) -> (Vec<NodeFd>, AskedBack) {
        let mut evicted = Vec::new();
        while self.held() > self.ceiling {
            if self.resident <= 1
                && let Some(holder) = self.oldest_idle(IdleLease::Pages)
            {
                return (evicted, AskedBack(Some(holder)));
            }
            match self.evict_pin() {
                Evicted::Descriptor(fd) => evicted.push(fd),
                Evicted::SlotOnly => {}
                Evicted::Nothing => break,
            }
        }
        (evicted, AskedBack::NOTHING)
    }

    fn evict_pin(&mut self) -> Evicted {
        let Some((_, slot)) = self.order.pop_first() else {
            return Evicted::Nothing;
        };
        self.resident -= 1;
        slot.upgrade()
            .and_then(|pin| pin.state().evict())
            .map_or(Evicted::SlotOnly, Evicted::Descriptor)
    }

    /// It returns to the order once it is idle again.
    fn oldest_idle(&mut self, up_to: IdleLease) -> Option<Arc<dyn LeaseHolder>> {
        while let Some(idle) = self.idle.first_entry().filter(|idle| idle.key().0 <= up_to) {
            if let Some(holder) = idle.remove().upgrade() {
                return Some(holder);
            }
        }
        None
    }
}

/// What an idle lease covers, in the order in which a full budget asks idle
/// leases back.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum IdleLease {
    /// A delegation under which nothing was granted, given up without a recall.
    Ungranted,
    Granted,
    Pages,
}

pub trait LeaseHolder: Send + Sync + std::fmt::Debug {
    fn give_back(self: Arc<Self>);
}

/// The lease that a full budget asks back, if any.
#[must_use]
#[derive(Debug)]
pub struct AskedBack(Option<Arc<dyn LeaseHolder>>);

impl AskedBack {
    pub const NOTHING: Self = Self(None);

    /// Whether a lease is asked back, whose return makes room.
    #[must_use]
    pub fn asks_a_lease(&self) -> bool {
        self.0.is_some()
    }

    /// The caller holds no lock of its own here, since giving a lease back
    /// locks the cache of that lease.
    pub fn give_back(self) {
        if let Some(holder) = self.0 {
            holder.give_back();
        }
    }
}

/// An open that failed, with the idle lease a host out of descriptors asks
/// back where the cache has no node slot left to evict.
#[must_use]
#[derive(Debug)]
pub struct OpenFailed {
    pub errno: Errno,
    pub asked: AskedBack,
}

/// Announces the room to an accept waiting for a descriptor as it drops. A
/// descriptor of the cache keeps it after its own descriptor, which has closed
/// by then.
#[must_use]
#[derive(Debug)]
pub(crate) struct AnnounceRoomOnDrop(Weak<DescriptorBudget>);

impl Drop for AnnounceRoomOnDrop {
    fn drop(&mut self) {
        if let Some(budget) = self.0.upgrade() {
            budget.announce_room();
        }
    }
}

#[derive(Debug)]
pub struct LeaseSlot {
    budget: Arc<DescriptorBudget>,
    holder: Weak<dyn LeaseHolder>,
    idle: Mutex<Option<(IdleLease, u64)>>,
}

impl LeaseSlot {
    pub fn idle(&self, covers: IdleLease) {
        let mut ledger = self.budget.ledger();
        let mut idle = self.filed();
        if let Some(filed) = idle.take() {
            drop(ledger.idle.remove(&filed));
        }
        let first_idle = ledger.idle.is_empty();
        let filed = (covers, ledger.next());
        match ledger.idle.entry(filed) {
            Entry::Vacant(vacant) => {
                let _filed = vacant.insert(Weak::clone(&self.holder));
            }
            Entry::Occupied(_) => {
                tracing::error!(tick = filed.1, "an idle lease tick was filed twice");
            }
        }
        *idle = Some(filed);
        if first_idle {
            self.budget.announce_room();
        }
    }

    fn filed(&self) -> MutexGuard<'_, Option<(IdleLease, u64)>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for LeaseSlot {
    fn drop(&mut self) {
        let idle = self
            .idle
            .get_mut()
            .unwrap_or_else(|poison| poison.into_inner())
            .take();
        {
            let mut ledger = self.budget.ledger();
            if let Some(filed) = idle {
                drop(ledger.idle.remove(&filed));
            }
            ledger.leased -= 1;
        }
        self.budget.announce_room();
    }
}

/// A value, not a `getrlimit` call: startup raises the limit towards the OS
/// maximum and reports what it reached, and a budget the operator did not
/// configure starts there and never passes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorLimit(u64);

impl DescriptorLimit {
    #[must_use]
    pub fn reached(soft: u64) -> Self {
        Self(soft)
    }

    #[must_use]
    pub fn soft(self) -> u64 {
        self.0
    }
}

impl DescriptorBudget {
    /// A budget of `budget` descriptors, which never moves.
    #[must_use]
    pub fn new(budget: usize) -> Arc<Self> {
        Self::with_sizing(budget, Sizing::Configured)
    }

    /// A configured number is used as written. Without one, the budget starts
    /// at the limit startup reached, and a limit past the range of a `usize`
    /// is past every count of descriptors as well.
    #[must_use]
    pub fn sized(configured: Option<usize>, limit: DescriptorLimit) -> Arc<Self> {
        if let Some(budget) = configured {
            Self::new(budget)
        } else {
            let limit = usize::try_from(limit.soft()).unwrap_or(usize::MAX);
            Self::with_sizing(limit, Sizing::Adaptive { limit })
        }
    }

    fn with_sizing(ceiling: usize, sizing: Sizing) -> Arc<Self> {
        let hand_over = Arc::new(HandOverQueue::default());
        let shards = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
        Arc::new(Self {
            sizing,
            ledger: Mutex::new(Ledger {
                ceiling,
                ..Ledger::default()
            }),
            unnamed: AtomicUsize::new(0),
            unnamed_receiver: Mutex::new(Some(HandedOver::of(&hand_over))),
            hand_over,
            removals: (0..shards).map(|_| Mutex::default()).collect(),
            room: Notify::new(),
        })
    }

    /// The descriptors the cache and the leases keep open now before the
    /// least recently used node slot goes.
    #[must_use]
    pub fn budget(&self) -> usize {
        self.ledger().ceiling
    }

    /// Runs `open` once more each time the host has no descriptor left, for
    /// the process or for the whole host, and the cache closes its least
    /// recently used descriptor to make room.
    ///
    /// # Errors
    ///
    /// The errno of `open`, once the cache has no node slot left to evict and
    /// no idle lease left to ask back.
    pub fn open_making_room<T>(
        &self,
        mut open: impl FnMut() -> Result<T, Errno>,
    ) -> Result<T, Errno> {
        loop {
            match self.open_closing_node_slots(&mut open) {
                Ok(opened) => return Ok(opened),
                Err(OpenFailed {
                    errno,
                    asked: AskedBack(None),
                }) => return Err(errno),
                Err(OpenFailed { asked, .. }) => asked.give_back(),
            }
        }
    }

    /// Runs `open` once more each time the host has no descriptor left, for
    /// the process or for the whole host, and the cache closes its least
    /// recently used node descriptor to make room. For a caller that holds a
    /// lock, since it gives no idle lease back.
    ///
    /// # Errors
    ///
    /// The errno of `open`. A shortage of descriptors returns it once the
    /// cache has no node slot left to evict, with the least recently used
    /// idle lease, if any, for the caller to give back once it holds no lock.
    pub fn open_closing_node_slots<T>(
        &self,
        mut open: impl FnMut() -> Result<T, Errno>,
    ) -> Result<T, OpenFailed> {
        loop {
            match open() {
                Err(errno) if out_of_descriptors(errno) => {
                    if let Err(asked) = self.close_a_node_descriptor() {
                        return Err(OpenFailed { errno, asked });
                    }
                }
                opened => {
                    return opened.map_err(|errno| OpenFailed {
                        errno,
                        asked: AskedBack::NOTHING,
                    });
                }
            }
        }
    }

    /// Run where the host has no descriptor left, for the process or for the
    /// whole host: evicts the least recently used node slots until one of
    /// them closes its descriptor, or else asks the least recently used idle
    /// lease back. Whether a descriptor closed or a lease was asked back.
    pub fn make_room_for_a_descriptor(&self) -> bool {
        match self.close_a_node_descriptor() {
            Ok(()) => true,
            Err(AskedBack(None)) => false,
            Err(asked) => {
                asked.give_back();
                true
            }
        }
    }

    /// Evicts the least recently used node slots, below which the ceiling
    /// drops, until one of them closes its descriptor. A descriptor an
    /// operation, an open handle or a hand-over still uses stays open, and
    /// the next slot goes too.
    ///
    /// # Errors
    ///
    /// With no node slot left, the least recently used idle lease, or nothing
    /// where no lease is idle. The caller gives it back once it holds no lock.
    fn close_a_node_descriptor(&self) -> Result<(), AskedBack> {
        loop {
            let evicted = {
                let mut ledger = self.ledger();
                let evicted = ledger.evict_pin();
                if matches!(evicted, Evicted::Nothing) {
                    break;
                }
                ledger.ceiling = self.sizing.lowered(ledger.ceiling, ledger.held());
                evicted
            };
            if let Evicted::Descriptor(fd) = evicted
                && Self::close_evicted(fd)
            {
                return Ok(());
            }
        }
        Err(AskedBack(self.ledger().oldest_idle(IdleLease::Pages)))
    }

    /// Lets go of the descriptor of an evicted node slot, outside the ledger
    /// lock. Whether that closed it, which announced the room: an operation,
    /// an open handle or a hand-over may still have it, and announces the
    /// room as the last of them lets go.
    fn close_evicted(fd: NodeFd) -> bool {
        let slot = fd.evict();
        drop(fd);
        !slot.is_open()
    }

    /// Completes at the next descriptor that closes, node slot filed into a
    /// budget that had none resident, or lease that goes idle where none was:
    /// each a room [`Self::make_room_for_a_descriptor`] can find. Created
    /// before the try that finds no descriptor left, it misses none announced
    /// from then on.
    fn wait_for_room(&self) -> Notified<'_> {
        self.room.notified()
    }

    fn announce_room(&self) {
        self.room.notify_waiters();
    }

    /// For a descriptor of the cache, which announces the room as it closes.
    pub(crate) fn announce_room_on_drop(self: &Arc<Self>) -> AnnounceRoomOnDrop {
        AnnounceRoomOnDrop(Arc::downgrade(self))
    }

    /// Run at every memory pressure. The cache evicts its least recently used
    /// half, since the kernel keeps every file and directory a descriptor is
    /// open on in memory it cannot swap, and the ceiling drops to what is
    /// left. A cache without a node slot asks its least recently used idle
    /// lease back instead. The slots go one per hold of the ledger lock, so
    /// operations go on meanwhile and no list of evicted descriptors is
    /// allocated under pressure.
    pub fn shrink_under_pressure(&self) {
        let (kept, asked) = {
            let mut ledger = self.ledger();
            if ledger.resident == 0 && ledger.leased == 0 {
                return;
            }
            let kept = ledger.resident / 2;
            let asked = if ledger.resident == 0 {
                AskedBack(ledger.oldest_idle(IdleLease::Pages))
            } else {
                AskedBack::NOTHING
            };
            ledger.ceiling = self
                .sizing
                .lowered(ledger.ceiling, (kept + ledger.leased).max(1));
            (kept, asked)
        };
        asked.give_back();
        loop {
            match self.evict_above(kept) {
                Evicted::Nothing => return,
                Evicted::SlotOnly => {}
                Evicted::Descriptor(fd) => drop(fd),
            }
        }
    }

    /// The least recently used node slot, while more than `kept` are
    /// resident.
    fn evict_above(&self, kept: usize) -> Evicted {
        let mut ledger = self.ledger();
        if ledger.resident <= kept {
            return Evicted::Nothing;
        }
        ledger.evict_pin()
    }

    /// Published by the control plane: `/proc/self/fd` counts descriptors but
    /// does not tell a cache slot of a node from an open handle.
    #[must_use]
    pub fn resident(&self) -> usize {
        self.ledger().resident
    }

    /// Published beside [`Self::resident`]: the descriptors of files without
    /// a name, outside the budget, also those handed over and not yet stored
    /// by a node.
    #[must_use]
    pub fn unnamed(&self) -> usize {
        self.unnamed.load(Ordering::Relaxed)
    }

    pub(crate) fn count_unnamed_opened(&self) {
        let _before = self.unnamed.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn count_unnamed_closed(&self) {
        let _before = self.unnamed.fetch_sub(1, Ordering::Relaxed);
    }

    pub(crate) fn hand_over_queue(&self) -> &HandOverQueue {
        &self.hand_over
    }

    /// `None` once taken.
    pub fn take_unnamed_receiver(&self) -> Option<HandedOver> {
        self.unnamed_receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Registers `entry`, the file `file` opened before a removal through a
    /// mount, until the returned value is dropped.
    pub fn removing(&self, file: NodeIdentity, entry: &NodeFd) -> RemovalInFlight<'_> {
        self.removals_of(&file).push((file, entry.clone()));
        RemovalInFlight {
            budget: self,
            file,
            entry: entry.clone(),
        }
    }

    fn in_removal(&self, file: &NodeIdentity) -> Option<NodeFd> {
        self.removals_of(file)
            .iter()
            .find(|(removed, _)| removed.matches(file))
            .map(|(_, entry)| entry.clone())
    }

    /// The same file always picks the same shard, the first where the count
    /// of shards or the inode number does not fit the arithmetic.
    fn removals_of(&self, file: &NodeIdentity) -> MutexGuard<'_, InFlight> {
        let shard = u64::try_from(self.removals.len())
            .ok()
            .and_then(|shards| file.inode.checked_rem(shards))
            .and_then(|shard| usize::try_from(shard).ok())
            .unwrap_or_default();
        self.removals[shard]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The node of `entry`, which keeps `number`, the ino of its file, for as
    /// long as it lives. The caller must not hold the node table of a
    /// session: admitting one slot may evict another, and closing the evicted
    /// descriptor is a host syscall.
    #[must_use]
    pub fn pin(
        self: &Arc<Self>,
        entry: Pinned,
        removed_names: RemovedNames,
        number: InoHold,
    ) -> Arc<NodePin> {
        let Pinned {
            fd,
            path,
            backing,
            identity,
            host_path,
        } = entry;
        let pin = Arc::new(NodePin {
            budget: Arc::clone(self),
            placement: Mutex::new(Placement { path, backing }),
            identity,
            host_paths: Mutex::new(HostPaths::new(host_path)),
            state: Mutex::new(Slot {
                descriptor: Cached::Resident(NodeFd::cached(fd, self, removed_names)),
                tick: 0,
            }),
            removed_names,
            unnamed: OnceLock::new(),
            repin: Mutex::new(()),
            _number: number,
        });
        self.admit(&pin);
        pin
    }

    fn admit(&self, pin: &Arc<NodePin>) {
        let (evicted, asked) = {
            let mut ledger = self.ledger();
            if ledger.resident == 0 {
                self.announce_room();
            }
            let tick = ledger.next();
            {
                let mut slot = pin.state();
                slot.tick = tick;
            }
            match ledger.order.entry(tick) {
                Entry::Vacant(vacant) => {
                    let _filed = vacant.insert(Arc::downgrade(pin));
                    ledger.resident += 1;
                }
                Entry::Occupied(_) => tracing::error!(tick, "a pin tick was filed twice"),
            }
            let admitted = ledger.resident;
            let trimmed = ledger.trim();
            if ledger.resident < admitted {
                ledger.ceiling = self.sizing.grown(ledger.ceiling);
            }
            trimmed
        };
        // Outside the ledger lock: letting go of a descriptor reads its link
        // count and may close it, and giving a lease back takes the lock of its
        // holder.
        drop(evicted);
        asked.give_back();
    }

    /// A full budget makes room by evicting its least recently used node slot.
    /// Once it contains only leases, the file gets no slot: the error is the
    /// first idle lease up to `up_to`, least recently used first, or nothing
    /// when every such lease is relied on.
    pub(crate) fn lease_slot(
        self: &Arc<Self>,
        holder: Weak<dyn LeaseHolder>,
        up_to: IdleLease,
    ) -> Result<LeaseSlot, AskedBack> {
        let evicted = {
            let mut ledger = self.ledger();
            let evicted = if ledger.full() {
                let evicted = ledger.evict_pin();
                if matches!(evicted, Evicted::Nothing) {
                    return Err(AskedBack(ledger.oldest_idle(up_to)));
                }
                ledger.ceiling = self.sizing.grown(ledger.ceiling);
                evicted
            } else {
                Evicted::Nothing
            };
            ledger.leased += 1;
            evicted
        };
        drop(evicted);
        Ok(LeaseSlot {
            budget: Arc::clone(self),
            holder,
            idle: Mutex::new(None),
        })
    }

    fn touch(&self, pin: &Arc<NodePin>) {
        let mut ledger = self.ledger();
        let mut slot = pin.state();
        // The slot may have been evicted between the read that found it resident
        // and this line; the ledger is the authority on whether it is still
        // filed.
        if ledger.order.remove(&slot.tick).is_none() {
            return;
        }
        slot.tick = ledger.next();
        match ledger.order.entry(slot.tick) {
            Entry::Vacant(vacant) => {
                let _filed = vacant.insert(Arc::downgrade(pin));
            }
            Entry::Occupied(_) => tracing::error!(tick = slot.tick, "a pin tick was filed twice"),
        }
    }

    fn retire(&self, tick: u64) {
        let mut ledger = self.ledger();
        if ledger.order.remove(&tick).is_some() {
            ledger.resident -= 1;
        }
    }

    /// Ignores poisoning: the worst a panicking holder leaves is a slot to
    /// reclaim.
    fn ledger(&self) -> MutexGuard<'_, Ledger> {
        self.ledger.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The graft descriptor comes from the currently published namespace
/// snapshot, so a rule removed at the control plane leaves nothing to descend
/// from and a reopen beneath it fails with `ESTALE`. A node reopens only once
/// the budget has evicted its descriptor and no open handle or running
/// operation uses it any more, so an open handle has the access it was opened
/// with.
fn walk_to(backing: &HostBacking, namespace: &Namespace) -> Result<OwnedFd, Errno> {
    let graft = namespace.grafts().graft_of(backing).ok_or(Errno::STALE)?;
    pin_relative(graft, backing.relative())
}

/// The namespace root is synthesized, so it never has a host entry to look up
/// again.
fn backing_at(namespace: &Namespace, path: &NamespacePath) -> Option<HostBacking> {
    namespace.rules().resolve_path(path).backing().cloned()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::data::ino::Numbered;
    use crate::data::ino::tests::{allocator as inos, held as number_of};
    use crate::host::attr::Birth;
    use crate::host::{FileKind, Grafts};
    use std::os::fd::AsRawFd as _;
    use std::path::Path;
    use voidport_rules::{
        HostTarget, Name, Ownership, OwnershipMode, RuleSpec, RuleTable, ServerIdentity, ShareMode,
        SquashIds,
    };
    use voidport_test_host::TempDir;

    fn namespace_grafting(root: &Path) -> Namespace {
        let table = RuleTable::build([
            RuleSpec::new("/g", ShareMode::Rw).with_target(root.display().to_string())
        ])
        .expect("valid table");
        let grafts = Grafts::pin(&table).expect("the target exists");
        Namespace::new(
            voidport_control::NamespaceName::new("pin").expect("valid name"),
            crate::namespace::PolicyModes::default(),
            Ownership::new(
                OwnershipMode::Passthrough,
                ServerIdentity::new(1000, 100),
                SquashIds::default(),
            )
            .expect("valid ownership"),
            table,
            voidport_rules::XattrRules::default(),
            true,
            grafts,
        )
    }

    fn open_path(path: &Path) -> OwnedFd {
        rustix::fs::openat(
            rustix::fs::CWD,
            path,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .expect("the entry pins")
    }

    fn identity(path: &Path) -> NodeIdentity {
        let fd = open_path(path);
        HostAttr::of(fd.as_fd()).expect("stattable").node_identity()
    }

    fn backing(root: &Path, name: &str) -> HostBacking {
        HostBacking::graft_root(HostTarget::new(root.display().to_string()))
            .child(&Name::new(name).expect("valid name"))
    }

    pub(crate) fn entry(scratch: &TempDir, name: &str) -> Pinned {
        let path = scratch.join(name);
        Pinned {
            fd: open_path(&path),
            path: NamespacePath::parse(&format!("/g/{name}")).expect("valid namespace path"),
            backing: backing(scratch.path(), name),
            identity: identity(&path),
            host_path: backing(scratch.path(), name),
        }
    }

    /// The node of `entry`, with a number of its own.
    pub(crate) fn numbered_pin(
        budget: &Arc<DescriptorBudget>,
        entry: Pinned,
        removed_names: RemovedNames,
    ) -> Arc<NodePin> {
        let numbered = Numbered::host(entry.identity.host_identity());
        let number = number_of(&inos(), numbered);
        budget.pin(entry, removed_names, number)
    }

    #[test]
    fn a_pin_is_resident_until_the_budget_needs_its_slot() {
        let scratch = TempDir::new("pin");
        let budget = DescriptorBudget::new(2);
        assert_eq!(budget.budget(), 2);
        assert_eq!(budget.resident(), 0);

        let mut pins = Vec::new();
        for index in 0..3 {
            let name = format!("file-{index}");
            drop(scratch.write(&name, b"x"));
            pins.push(numbered_pin(
                &budget,
                entry(&scratch, &name),
                RemovedNames::Ignored,
            ));
        }
        assert_eq!(budget.resident(), 2);
        assert!(pins[0].resident().is_none(), "the oldest slot went first");
        assert!(pins[1].resident().is_some());
        assert!(pins[2].resident().is_some());

        drop(pins.pop());
        assert_eq!(budget.resident(), 1);
        pins.clear();
        assert_eq!(budget.resident(), 0);
    }

    /// The least recently used slot is evicted, not the oldest one.
    #[test]
    fn touching_a_slot_moves_it_out_of_the_way_of_eviction() {
        let scratch = TempDir::new("pin-lru");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(2);
        let names = ["a", "b", "c"];
        let pins: Vec<Arc<NodePin>> = names
            .iter()
            .map(|name| {
                drop(scratch.write(name, b"x"));
                numbered_pin(&budget, entry(&scratch, name), RemovedNames::Ignored)
            })
            .collect();
        assert!(pins[0].resident().is_none());
        assert!(pins[0].descriptor(&namespace).is_ok());
        assert_eq!(budget.resident(), 2);
        assert!(pins[1].resident().is_none(), "b was the oldest use");
        assert!(pins[2].resident().is_some());
    }

    #[derive(Debug, Default)]
    struct Holder {
        asked: std::sync::atomic::AtomicUsize,
    }

    impl LeaseHolder for Holder {
        fn give_back(self: Arc<Self>) {
            let _before = self
                .asked
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    impl Holder {
        fn asked(&self) -> usize {
            self.asked.load(std::sync::atomic::Ordering::Relaxed)
        }
    }

    fn holder() -> Arc<Holder> {
        Arc::default()
    }

    fn weak(holder: &Arc<Holder>) -> Weak<dyn LeaseHolder> {
        let holder: Arc<dyn LeaseHolder> = Arc::clone(holder) as Arc<dyn LeaseHolder>;
        Arc::downgrade(&holder)
    }

    #[test]
    fn a_lease_slot_counts_against_the_budget_and_evicts_a_pin() {
        let scratch = TempDir::new("pin-lease");
        let budget = DescriptorBudget::new(2);
        let pins: Vec<Arc<NodePin>> = ["a", "b"]
            .iter()
            .map(|name| {
                drop(scratch.write(name, b"x"));
                numbered_pin(&budget, entry(&scratch, name), RemovedNames::Ignored)
            })
            .collect();

        let first = holder();
        let slot = budget
            .lease_slot(weak(&first), IdleLease::Pages)
            .expect("a pin makes room");
        assert_eq!(budget.resident(), 1, "the oldest pin made room");
        assert!(pins[0].resident().is_none());

        drop(slot);
        drop(scratch.write("c", b"x"));
        let _third = numbered_pin(&budget, entry(&scratch, "c"), RemovedNames::Ignored);
        assert_eq!(budget.resident(), 2, "the lease gave its slot back");
        assert!(pins[1].resident().is_some());
    }

    #[test]
    fn a_full_budget_asks_the_least_recently_used_idle_lease_back() {
        let budget = DescriptorBudget::new(2);
        let (first, second) = (holder(), holder());
        let first_slot = budget
            .lease_slot(weak(&first), IdleLease::Pages)
            .expect("room");
        let second_slot = budget
            .lease_slot(weak(&second), IdleLease::Pages)
            .expect("room");

        let refused = budget.lease_slot(weak(&holder()), IdleLease::Pages);
        assert!(
            matches!(refused, Err(AskedBack(None))),
            "busy leases are never asked back"
        );

        second_slot.idle(IdleLease::Pages);
        first_slot.idle(IdleLease::Pages);
        let Err(AskedBack(Some(asked))) = budget.lease_slot(weak(&holder()), IdleLease::Pages)
        else {
            panic!("a full budget has no slot");
        };
        asked.give_back();
        assert_eq!((first.asked(), second.asked()), (0, 1));

        let scratch = TempDir::new("pin-lease-full");
        drop(scratch.write("a", b"x"));
        let pin = numbered_pin(&budget, entry(&scratch, "a"), RemovedNames::Ignored);
        assert_eq!(first.asked(), 1);
        assert!(
            pin.resident().is_some(),
            "the pin stays while the lease goes"
        );

        drop((first_slot, second_slot));
        assert!(budget.lease_slot(weak(&holder()), IdleLease::Pages).is_ok());
    }

    #[test]
    fn a_delegation_asks_back_delegations_only_and_the_ungranted_first() {
        let budget = DescriptorBudget::new(3);
        let (pages, granted, ungranted) = (holder(), holder(), holder());
        let _slots = [
            (&pages, IdleLease::Pages),
            (&granted, IdleLease::Granted),
            (&ungranted, IdleLease::Ungranted),
        ]
        .map(|(holder, covers)| {
            let slot = budget
                .lease_slot(weak(holder), IdleLease::Pages)
                .expect("room");
            slot.idle(covers);
            slot
        });

        for asked in [&ungranted, &granted] {
            let Err(AskedBack(Some(given))) =
                budget.lease_slot(weak(&holder()), IdleLease::Granted)
            else {
                panic!("a full budget has no slot");
            };
            given.give_back();
            assert_eq!(asked.asked(), 1);
        }
        assert!(
            matches!(
                budget.lease_slot(weak(&holder()), IdleLease::Granted),
                Err(AskedBack(None))
            ),
            "a delegation never asks a page lease back"
        );
        let Err(AskedBack(Some(given))) = budget.lease_slot(weak(&holder()), IdleLease::Pages)
        else {
            panic!("a full budget has no slot");
        };
        given.give_back();
        assert_eq!(pages.asked(), 1);
    }

    /// After eviction, a file replaced at the same path must not be served
    /// through the old node.
    #[test]
    fn a_replaced_entry_answers_stale_instead_of_serving_the_impostor() {
        let scratch = TempDir::new("pin-identity");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let path = scratch.write("victim", b"original");
        let pin = numbered_pin(&budget, entry(&scratch, "victim"), RemovedNames::Ignored);
        assert!(pin.descriptor(&namespace).is_ok());

        drop(scratch.write("other", b"x"));
        let _filler = numbered_pin(&budget, entry(&scratch, "other"), RemovedNames::Ignored);
        assert!(pin.resident().is_none());
        std::fs::remove_file(&path).expect("removable");
        std::fs::write(&path, b"impostor").expect("writable");
        assert_eq!(
            pin.descriptor(&namespace).expect_err("a different file"),
            Errno::STALE
        );

        std::fs::remove_file(&path).expect("removable");
        assert_eq!(
            pin.descriptor(&namespace).expect_err("nothing there"),
            Errno::STALE
        );
    }

    #[test]
    fn an_evicted_descriptor_still_held_is_taken_back_with_every_host_path_gone() {
        let scratch = TempDir::new("pin-held");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let path = scratch.write("open", b"contents");
        let pin = numbered_pin(&budget, entry(&scratch, "open"), RemovedNames::Ignored);
        let held = pin.descriptor(&namespace).expect("resident");

        drop(scratch.write("filler", b"x"));
        let filler = numbered_pin(&budget, entry(&scratch, "filler"), RemovedNames::Ignored);
        assert!(pin.resident().is_none());
        std::fs::remove_file(&path).expect("removable");
        let taken = pin.descriptor(&namespace).expect("the held descriptor");
        assert!(taken.same_as(&held));
        assert_eq!(budget.resident(), 1, "it is cached and counted again");

        drop((taken, held, filler));
        let _filler = numbered_pin(&budget, entry(&scratch, "filler"), RemovedNames::Ignored);
        assert_eq!(
            pin.descriptor(&namespace)
                .expect_err("the descriptor has no reference left"),
            Errno::STALE
        );
    }

    #[test]
    fn a_node_stores_the_descriptor_of_the_removal_of_its_last_name_until_it_is_dropped() {
        let scratch = TempDir::new("pin-removal");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let first = scratch.write("first", b"contents");
        let second = scratch.join("second");
        std::fs::hard_link(&first, &second).expect("linkable");
        let pin = numbered_pin(&budget, entry(&scratch, "first"), RemovedNames::Ignored);
        pin.with_host_paths(|paths| paths.put_first(backing(scratch.path(), "second")))
            .expect("room for the path");

        let removing = |path: &Path| NodeFd::removing(open_path(path), &budget);
        let unnamed = pin
            .remove_name(removing(&first), || rustix::fs::unlink(&first))
            .expect("removes");
        assert!(unnamed.is_none(), "the file has a second name");
        assert!(!pin.has_no_name());
        assert_eq!(budget.unnamed(), 0);
        let unnamed = pin
            .remove_name(removing(&second), || rustix::fs::unlink(&second))
            .expect("removes");
        assert!(unnamed.is_some());
        assert!(pin.has_no_name());
        assert_eq!(budget.unnamed(), 1);

        let _filler = evict(&budget, &scratch, &pin);
        let stored = pin
            .descriptor(&namespace)
            .expect("the descriptor the removal opened");
        let closed = stored.evict();
        drop((stored, pin, unnamed));
        assert!(!closed.is_open(), "dropping the node closed the descriptor");
        assert_eq!(budget.unnamed(), 0);
    }

    /// The reopen starts once the name is gone and before the node stores the
    /// descriptor the removal opened.
    #[test]
    fn a_reopen_overlapping_the_removal_of_the_last_name_returns_the_descriptor_it_opened() {
        let scratch = TempDir::new("pin-removal-overlap");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let path = scratch.write("removed", b"contents");
        let pin = numbered_pin(&budget, entry(&scratch, "removed"), RemovedNames::Ignored);
        let _filler = evict(&budget, &scratch, &pin);
        let opened = NodeFd::removing(open_path(&path), &budget);
        let opened_number = opened.as_raw_fd();

        std::thread::scope(|threads| {
            let mut overlapping = None;
            let _unnamed = pin
                .remove_name(opened, || {
                    rustix::fs::unlink(&path)?;
                    overlapping = Some(threads.spawn(|| pin.descriptor(&namespace)));
                    assert!(
                        pin.repin.try_lock().is_err(),
                        "the reopen waits for the removal"
                    );
                    Ok(())
                })
                .expect("removes");
            let reopened = overlapping
                .expect("spawned")
                .join()
                .expect("the reopen returns")
                .expect("the descriptor the removal opened");
            assert_eq!(reopened.as_raw_fd(), opened_number);
        });
    }

    #[test]
    fn a_node_whose_host_paths_are_gone_falls_back_to_the_namespace_path() {
        let scratch = TempDir::new("pin-fallback");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let original = scratch.write("original", b"contents");
        std::fs::hard_link(&original, scratch.join("copy")).expect("linkable");

        // The node was reached at `/g/original`, and its only host path is the
        // second link the guest made.
        let mut pinned = entry(&scratch, "original");
        pinned.host_path = backing(scratch.path(), "copy");
        let pin = numbered_pin(&budget, pinned, RemovedNames::Ignored);

        drop(scratch.write("filler", b"x"));
        let filler = numbered_pin(&budget, entry(&scratch, "filler"), RemovedNames::Ignored);
        assert!(pin.resident().is_none());
        std::fs::remove_file(scratch.join("copy")).expect("removable");

        // One live name is enough, and the reopen records the path that led back.
        assert!(pin.descriptor(&namespace).is_ok());
        assert_eq!(
            pin.first_host_path(),
            Some(backing(scratch.path(), "original"))
        );

        drop(filler);
        let _filler = numbered_pin(&budget, entry(&scratch, "filler"), RemovedNames::Ignored);
        std::fs::remove_file(&original).expect("removable");
        assert_eq!(
            pin.descriptor(&namespace).expect_err("both names are gone"),
            Errno::STALE
        );
    }

    /// A node whose namespace path leads nowhere, so only its recorded host
    /// paths can lead back to the file.
    fn pinned_without_fallback(
        budget: &Arc<DescriptorBudget>,
        scratch: &TempDir,
        name: &str,
    ) -> Arc<NodePin> {
        let mut pinned = entry(scratch, name);
        pinned.path = NamespacePath::parse("/g/gone").expect("valid namespace path");
        numbered_pin(budget, pinned, RemovedNames::Ignored)
    }

    fn evict(budget: &Arc<DescriptorBudget>, scratch: &TempDir, pin: &NodePin) -> Arc<NodePin> {
        drop(scratch.write("filler", b"x"));
        let filler = numbered_pin(budget, entry(scratch, "filler"), RemovedNames::Ignored);
        assert!(pin.resident().is_none());
        filler
    }

    #[test]
    fn a_reopen_drops_the_host_paths_that_no_longer_lead_to_the_file() {
        let scratch = TempDir::new("pin-paths-reopen");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let first = scratch.write("first", b"contents");
        std::fs::hard_link(&first, scratch.join("second")).expect("linkable");
        let pin = pinned_without_fallback(&budget, &scratch, "first");
        pin.with_host_paths(|paths| paths.put_first(backing(scratch.path(), "second")))
            .expect("room for the path");

        let _filler = evict(&budget, &scratch, &pin);
        std::fs::remove_file(scratch.join("second")).expect("removable");
        assert!(
            pin.descriptor(&namespace).is_ok(),
            "the first host path still leads to the file"
        );
        assert_eq!(
            pin.first_host_path(),
            Some(backing(scratch.path(), "first"))
        );
    }

    #[test]
    fn a_host_path_through_a_directory_replaced_by_a_file_is_tried_past() {
        let scratch = TempDir::new("pin-paths-notdir");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let first = scratch.write("first", b"contents");
        drop(scratch.directory("parent"));
        std::fs::hard_link(&first, scratch.join("parent/linked")).expect("linkable");
        let pin = pinned_without_fallback(&budget, &scratch, "first");
        let through_parent =
            backing(scratch.path(), "parent").child(&Name::new("linked").expect("valid name"));
        pin.with_host_paths(|paths| paths.put_first(through_parent))
            .expect("room for the path");

        let _filler = evict(&budget, &scratch, &pin);
        std::fs::remove_dir_all(scratch.join("parent")).expect("removable");
        drop(scratch.write("parent", b"not a directory"));
        assert!(
            pin.descriptor(&namespace).is_ok(),
            "the second host path still leads to the file"
        );
        assert_eq!(
            pin.first_host_path(),
            Some(backing(scratch.path(), "first"))
        );
    }

    #[test]
    fn a_reopen_during_a_removal_through_another_mount_returns_the_entry_it_opened() {
        let scratch = TempDir::new("pin-removal-peer");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let path = scratch.write("removed", b"contents");
        let pin = numbered_pin(&budget, entry(&scratch, "removed"), RemovedNames::Ignored);
        let _filler = evict(&budget, &scratch, &pin);
        let opened = NodeFd::removing(open_path(&path), &budget);

        let in_flight = budget.removing(pin.identity(), &opened);
        std::fs::remove_file(&path).expect("removable");
        let reopened = pin
            .descriptor(&namespace)
            .expect("the entry of the removal");
        assert!(reopened.same_as(&opened));

        drop(in_flight);
        assert!(budget.in_removal(&pin.identity()).is_none());
    }

    /// Without a birth time, the numbers of a node match a new file that got
    /// the inode of the removed one, so only a node with its own descriptor
    /// still open is shown to be the removed file.
    #[test]
    fn a_node_adopts_the_descriptor_of_an_unnamed_file_only_while_it_has_its_own_open() {
        let scratch = TempDir::new("pin-adopt");
        let budget = DescriptorBudget::new(2);
        let path = scratch.write("removed", b"contents");
        let without_birth = || {
            let mut pinned = entry(&scratch, "removed");
            pinned.identity.birth = None;
            numbered_pin(&budget, pinned, RemovedNames::Ignored)
        };
        let closed = without_birth();
        let open = without_birth();
        drop(scratch.write("filler", b"x"));
        let _filler = numbered_pin(&budget, entry(&scratch, "filler"), RemovedNames::Ignored);
        assert!(closed.resident().is_none());

        let unnamed = NodeFd::removing(open_path(&path), &budget)
            .remove_name(|| rustix::fs::unlink(&path))
            .expect("removes")
            .expect("the last name is gone");
        assert!(!closed.adopt(&unnamed));
        assert!(open.adopt(&unnamed));
        assert!(open.has_no_name());
    }

    #[test]
    fn a_holder_hands_over_an_evicted_descriptor_only_where_the_file_has_no_name() {
        let scratch = TempDir::new("pin-hand-over");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let handed_over = budget.take_unnamed_receiver().expect("taken once");
        assert!(budget.take_unnamed_receiver().is_none());
        let removed = scratch.write("removed", b"contents");
        drop(scratch.write("named", b"contents"));
        let held_past_eviction = |name: &str| {
            let pin = numbered_pin(&budget, entry(&scratch, name), RemovedNames::Asked);
            let held = pin.descriptor(&namespace).expect("resident");
            drop(evict(&budget, &scratch, &pin));
            (pin, held)
        };

        let (named, held) = held_past_eviction("named");
        drop(held);
        assert!(handed_over.take().is_none());

        let (pin, held) = held_past_eviction("removed");
        std::fs::remove_file(&removed).expect("removable");
        drop(held);
        let unnamed = handed_over.take().expect("handed over");
        assert!(pin.identity().matches(&unnamed.file()));
        assert_eq!(budget.unnamed(), 1);
        drop(unnamed);
        assert_eq!(budget.unnamed(), 0, "no node stored it");
        drop(named);
    }

    /// Each held descriptor of a removed file, evicted and then let go of.
    fn handed_over_in_order(
        budget: &Arc<DescriptorBudget>,
        scratch: &TempDir,
        namespace: &Namespace,
        names: &[&str],
    ) -> Vec<NodeIdentity> {
        let held: Vec<(Arc<NodePin>, NodeFd)> = names
            .iter()
            .map(|name| {
                let path = scratch.write(name, b"contents");
                let pin = numbered_pin(budget, entry(scratch, name), RemovedNames::Asked);
                let held = pin.descriptor(namespace).expect("resident");
                drop(evict(budget, scratch, &pin));
                std::fs::remove_file(path).expect("removable");
                (pin, held)
            })
            .collect();
        held.into_iter()
            .map(|(pin, held)| {
                drop(held);
                pin.identity()
            })
            .collect()
    }

    #[test]
    fn descriptors_are_passed_on_in_the_order_their_holders_let_go_of_them() {
        let scratch = TempDir::new("pin-hand-over-order");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let handed_over = budget.take_unnamed_receiver().expect("taken once");
        let files = handed_over_in_order(&budget, &scratch, &namespace, &["a", "b", "c"]);

        let passed_on: Vec<NodeIdentity> = std::iter::from_fn(|| handed_over.take())
            .map(|unnamed| unnamed.file())
            .collect();
        assert_eq!(passed_on.len(), files.len());
        for (passed, file) in passed_on.iter().zip(&files) {
            assert!(file.matches(passed));
        }
        assert_eq!(budget.unnamed(), 0, "every descriptor passed on closed");
    }

    #[tokio::test]
    async fn the_receiver_waits_for_a_hand_over_and_wakes_at_it() {
        let scratch = TempDir::new("pin-hand-over-wait");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let handed_over = budget.take_unnamed_receiver().expect("taken once");
        let mut next = std::pin::pin!(handed_over.next());
        assert!(
            crate::data::tests::pending(&mut next).await,
            "nothing handed over"
        );

        let files = handed_over_in_order(&budget, &scratch, &namespace, &["waited"]);
        let unnamed = next.await;
        assert!(files[0].matches(&unnamed.file()));
    }

    #[test]
    fn a_queue_dropped_with_descriptors_handed_over_closes_them() {
        let scratch = TempDir::new("pin-hand-over-dropped");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        let handed_over = budget.take_unnamed_receiver().expect("taken once");
        let path = scratch.write("dropped", b"contents");
        let pin = numbered_pin(&budget, entry(&scratch, "dropped"), RemovedNames::Asked);
        let held = pin.descriptor(&namespace).expect("resident");
        drop(evict(&budget, &scratch, &pin));
        std::fs::remove_file(path).expect("removable");
        let watched = held.evict();
        drop(held);
        assert_eq!(budget.unnamed(), 1, "handed over");
        assert!(watched.is_open(), "waiting in the queue");

        drop((pin, handed_over, budget));
        assert!(!watched.is_open());
    }

    #[test]
    fn a_descriptor_handed_over_once_the_receiver_is_gone_closes_at_once() {
        let scratch = TempDir::new("pin-hand-over-closed");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        drop(budget.take_unnamed_receiver().expect("taken once"));
        let path = scratch.write("late", b"contents");
        let pin = numbered_pin(&budget, entry(&scratch, "late"), RemovedNames::Asked);
        let held = pin.descriptor(&namespace).expect("resident");
        drop(evict(&budget, &scratch, &pin));
        std::fs::remove_file(path).expect("removable");
        let watched = held.evict();
        drop(held);
        assert!(!watched.is_open(), "nothing is left to pass it on");
        assert_eq!(budget.unnamed(), 0);
        drop(pin);
    }

    #[test]
    fn a_configured_budget_is_taken_as_written_and_never_moves() {
        let scratch = TempDir::new("pin-configured");
        let budget = DescriptorBudget::sized(Some(2), DescriptorLimit::reached(1_048_576));
        assert_eq!(budget.budget(), 2);
        let pins = pinned(&budget, &scratch, &["a", "b", "c"]);
        assert_eq!(budget.resident(), 2);
        assert_eq!(budget.budget(), 2, "an eviction does not raise it");

        let mut refused = false;
        let opened = budget.open_making_room(|| {
            if refused {
                return Ok(());
            }
            refused = true;
            Err(Errno::MFILE)
        });
        assert_eq!(opened, Ok(()));
        assert_eq!(budget.resident(), 1);
        assert_eq!(budget.budget(), 2, "a shortage does not lower it");
        budget.shrink_under_pressure();
        assert_eq!(budget.resident(), 0);
        assert_eq!(budget.budget(), 2, "memory pressure does not lower it");
        drop(pins);
    }

    fn pinned(
        budget: &Arc<DescriptorBudget>,
        scratch: &TempDir,
        names: &[&str],
    ) -> Vec<Arc<NodePin>> {
        names
            .iter()
            .map(|name| {
                drop(scratch.write(name, b"x"));
                numbered_pin(budget, entry(scratch, name), RemovedNames::Ignored)
            })
            .collect()
    }

    #[test]
    fn an_unconfigured_budget_starts_at_the_limit_startup_reached() {
        let budget = |soft| DescriptorBudget::sized(None, DescriptorLimit::reached(soft)).budget();
        assert_eq!(budget(1024), 1024);
        assert_eq!(
            budget(u64::MAX),
            usize::MAX,
            "past every count of descriptors"
        );
    }

    #[test]
    fn a_host_out_of_descriptors_evicts_the_least_recently_used_slot_and_lowers_the_ceiling() {
        let scratch = TempDir::new("pin-room");
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(8));
        let pins = pinned(&budget, &scratch, &["a", "b", "c"]);
        let mut shortages = [Errno::MFILE, Errno::NFILE].into_iter();
        let opened = budget.open_making_room(|| shortages.next().map_or(Ok(()), Err));
        assert_eq!(opened, Ok(()));
        assert_eq!(budget.resident(), 1);
        assert!(pins[0].resident().is_none());
        assert!(pins[1].resident().is_none());
        assert!(pins[2].resident().is_some());
        assert_eq!(
            budget.budget(),
            1,
            "below what the cache held at the shortage"
        );

        let fourth = pinned(&budget, &scratch, &["d"]);
        assert_eq!(budget.resident(), 1, "the lowered ceiling evicts");
        assert!(pins[2].resident().is_none());
        assert_eq!(budget.budget(), 2, "the eviction raised it by one");
        let fifth = pinned(&budget, &scratch, &["e"]);
        assert_eq!(budget.resident(), 2, "room for one more");
        drop((pins, fourth, fifth));
    }

    #[test]
    fn a_host_out_of_descriptors_with_no_slot_left_fails_with_its_errno() {
        let scratch = TempDir::new("pin-no-room");
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(8));
        assert_eq!(
            budget.open_making_room(|| Err::<(), _>(Errno::MFILE)),
            Err(Errno::MFILE)
        );
        let pins = pinned(&budget, &scratch, &["a"]);
        assert_eq!(
            budget.open_making_room(|| Err::<(), _>(Errno::NOENT)),
            Err(Errno::NOENT)
        );
        assert_eq!(
            budget.resident(),
            1,
            "only a shortage of descriptors evicts"
        );
        assert_eq!(
            budget.open_making_room(|| Err::<(), _>(Errno::NFILE)),
            Err(Errno::NFILE)
        );
        assert_eq!(budget.resident(), 0, "every slot went before the errno");
        drop(pins);
    }

    #[test]
    fn a_host_out_of_descriptors_with_no_slot_left_asks_the_least_recently_used_idle_lease_back() {
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(8));
        let (first, second) = (holder(), holder());
        let slots = [&first, &second].map(|holder| {
            let slot = budget
                .lease_slot(weak(holder), IdleLease::Pages)
                .expect("room");
            slot.idle(IdleLease::Pages);
            slot
        });
        assert!(budget.make_room_for_a_descriptor());
        assert_eq!((first.asked(), second.asked()), (1, 0));
        assert!(budget.make_room_for_a_descriptor());
        assert_eq!((first.asked(), second.asked()), (1, 1));
        assert!(
            !budget.make_room_for_a_descriptor(),
            "every idle lease was asked back"
        );
        drop(slots);
    }

    #[test]
    fn an_eviction_that_closes_no_descriptor_makes_no_room_and_the_next_slot_goes() {
        let scratch = TempDir::new("pin-room-held");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(8));
        let pins = pinned(&budget, &scratch, &["held", "closing"]);
        let held = pins[0].descriptor(&namespace).expect("resident");
        drop(pins[1].descriptor(&namespace).expect("resident"));

        assert!(budget.make_room_for_a_descriptor());
        assert!(
            pins[0].resident().is_none(),
            "the least recently used slot went"
        );
        assert!(
            pins[1].resident().is_none(),
            "its descriptor stayed open, so the next slot went too"
        );

        {
            let mut ledger = budget.ledger();
            let tick = ledger.next();
            drop(ledger.order.insert(tick, Weak::new()));
            ledger.resident += 1;
        }
        assert!(
            !budget.make_room_for_a_descriptor(),
            "a slot whose node is gone closes nothing"
        );
        assert_eq!(budget.resident(), 0);
        drop(held);
    }

    #[tokio::test]
    async fn a_descriptor_evicted_while_held_announces_the_room_once_its_last_holder_lets_go() {
        let scratch = TempDir::new("pin-room-held-closes");
        let namespace = namespace_grafting(scratch.path());
        let budget = DescriptorBudget::new(1);
        drop(scratch.write("held", b"x"));
        let pin = numbered_pin(&budget, entry(&scratch, "held"), RemovedNames::Ignored);
        let held = pin.descriptor(&namespace).expect("resident");
        let filler = evict(&budget, &scratch, &pin);

        let mut room = std::pin::pin!(budget.wait_for_room());
        assert!(
            crate::data::tests::pending(&mut room).await,
            "the evicted descriptor is still held"
        );
        let watched = held.evict();
        drop(held);
        assert!(!watched.is_open(), "the last holder closed it");
        assert!(
            !crate::data::tests::pending(&mut room).await,
            "closing it announced the room"
        );
        drop((pin, filler));
    }

    #[test]
    fn memory_pressure_halves_the_cache_from_its_least_recently_used_end() {
        let scratch = TempDir::new("pin-pressure");
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(64));
        let pins = pinned(&budget, &scratch, &["a", "b", "c", "d"]);
        budget.shrink_under_pressure();
        assert_eq!(budget.resident(), 2);
        assert!(pins[0].resident().is_none());
        assert!(pins[1].resident().is_none());
        assert!(pins[2].resident().is_some());
        assert!(pins[3].resident().is_some());
        assert_eq!(budget.budget(), 2, "the ceiling dropped to what is left");
        budget.shrink_under_pressure();
        budget.shrink_under_pressure();
        assert_eq!(budget.resident(), 0);
        drop(pins);
    }

    #[test]
    fn memory_pressure_on_a_budget_of_leases_asks_the_least_recently_used_idle_one_back() {
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(64));
        let (first, second) = (holder(), holder());
        let slots = [&first, &second].map(|holder| {
            let slot = budget
                .lease_slot(weak(holder), IdleLease::Pages)
                .expect("room");
            slot.idle(IdleLease::Pages);
            slot
        });
        budget.shrink_under_pressure();
        assert_eq!((first.asked(), second.asked()), (1, 0));
        assert_eq!(
            budget.budget(),
            2,
            "the leases keep their slots until given up"
        );
        drop(slots);
    }

    #[test]
    fn memory_pressure_on_an_empty_budget_does_not_collapse_the_ceiling_to_zero() {
        let budget = DescriptorBudget::sized(None, DescriptorLimit::reached(64));
        budget.shrink_under_pressure();
        assert_eq!(budget.budget(), 64);
    }

    /// A filesystem that records no birth time falls back to the triple.
    #[test]
    fn identity_compares_birth_time_where_there_is_one() {
        let base = NodeIdentity {
            device: 1,
            inode: 2,
            kind: FileKind::Regular,
            birth: Birth::new(100, 7),
        };
        assert!(base.matches(&base));
        assert!(!base.matches(&NodeIdentity {
            birth: Birth::new(100, 8),
            ..base
        }));
        assert!(!base.matches(&NodeIdentity { inode: 3, ..base }));
        assert!(!base.matches(&NodeIdentity {
            kind: FileKind::Directory,
            ..base
        }));
        assert!(base.matches(&NodeIdentity {
            birth: None,
            ..base
        }));
        assert_eq!(base.matching(&base), IdentityMatch::ProvenByBirth);
        assert_eq!(
            base.matching(&NodeIdentity {
                birth: None,
                ..base
            }),
            IdentityMatch::ByNumbers
        );
    }
}

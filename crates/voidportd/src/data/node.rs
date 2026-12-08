//! Node ids come from [`IdSpace`] and are never reused, so a stale id is
//! `ESTALE` after a reconnect instead of a different file. The mount root of
//! every session is node id 1.
//!
//! Non-directories are keyed by `(host_dev, host_ino, effective mode)`: one
//! host inode reachable through rules with different share modes is one node id
//! per mode, each with its own enforcement, while all of them share one `ino`.
//! Directories are keyed by namespace path: one host directory grafted at two
//! namespace paths is two nodes, since their children may differ by policy.
//! Directories cannot be hardlinked, so this costs no identity.
//!
//! A node has the mode it was admitted under for its whole life. The policy of
//! its directory is derived again per operation
//! ([`ParentDir::of`](crate::data::session::ParentDir::of)).
//!
//! Every entry reply increments a lookup count, FORGET decrements it, and the
//! node is dropped at zero.

mod file_cache_slot;
mod names;

use std::collections::HashMap;
use std::collections::hash_map::Entry as Slot;
use std::hash::Hash;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_memory::{Attempt, Memory, Places, Promise, Refused, Room as _, Spare, Spent};
use voidport_proto::ops::handshake::RemovedNames;
use voidport_rules::{EffectiveMode, HostBacking, NamespacePath};

use crate::data::cache::FileCache;
use crate::data::delegation::Delegation;
use crate::data::descriptor_budget::NodePin;
use crate::data::ids::IdSpace;
use crate::data::ino::{InoHold, InoRoom};
use crate::data::leases::{Breakable, Coverage, Leases};
use crate::data::recall::Recalls;
use crate::data::unnamed::NodeFd;
use crate::host::attr::NodeIdentity;
use crate::host::{FileKind, HostIdentity};
use crate::namespace::Namespace;
use crate::reclaim::Releases;
use file_cache_slot::FileCacheSlot;
pub use names::{GivenName, GuestName, HostName, Removal};
use names::{Gone, Names};

pub const ROOT_NODE_ID: u64 = 1;

/// Node ids are never reused within a session, so there is nothing for a
/// generation to distinguish.
pub const GENERATION: u64 = 0;

#[derive(Clone, Debug)]
pub enum NodeBacking {
    /// The number of the directory, kept while the node lives.
    Synthesized(Arc<InoHold>),
    Host {
        /// Shared so an operation can take it out of the table and do I/O
        /// without holding the table lock.
        pin: Arc<NodePin>,
        mode: EffectiveMode,
        kind: FileKind,
        /// Of a regular file, for the pages the guest caches from the first
        /// open of the node on.
        cache: Option<Arc<FileCacheSlot>>,
        /// Of a file or a directory, under which the guest caches its
        /// attributes and the names in it.
        delegation: Option<Arc<Delegation>>,
    },
}

impl NodeBacking {
    /// The guest caches the attributes of a file or a directory where the
    /// host delegates, or where the rule that admitted it is immutable. The
    /// page cache of a file is made once first needed
    /// ([`Node::cache_or_make`]).
    #[must_use]
    pub fn host(
        id: u64,
        pin: Arc<NodePin>,
        mode: EffectiveMode,
        recalls: &Arc<Recalls>,
        leases: &Arc<Leases>,
    ) -> Self {
        let identity = pin.identity();
        let kind = identity.kind;
        let coverage = Coverage::of(mode);
        Self::Host {
            cache: (kind == FileKind::Regular).then(Arc::default),
            delegation: (matches!(kind, FileKind::Regular | FileKind::Directory)
                && (coverage == Coverage::Immutable || leases.delegates()))
            .then(|| Delegation::new(id, identity, coverage, recalls, leases)),
            pin,
            mode,
            kind,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Node {
    pub id: u64,
    pub ino: u64,
    pub path: NamespacePath,
    pub backing: NodeBacking,
}

impl Node {
    #[must_use]
    pub fn pin(&self) -> Option<&Arc<NodePin>> {
        match &self.backing {
            NodeBacking::Synthesized(_) => None,
            NodeBacking::Host { pin, .. } => Some(pin),
        }
    }

    /// The descriptor comes back owned: it outlives the table lock and an
    /// eviction that happens while the operation is running, since the budget
    /// bounds what the cache holds, never what a caller is using.
    pub fn descriptor(&self, namespace: &Namespace) -> Result<Option<NodeFd>, Errno> {
        match self.pin() {
            None => Ok(None),
            Some(pin) => pin.descriptor(namespace).map(Some),
        }
    }

    fn cache_slot(&self) -> Option<&FileCacheSlot> {
        match &self.backing {
            NodeBacking::Synthesized(_) => None,
            NodeBacking::Host { cache, .. } => cache.as_deref(),
        }
    }

    /// The page cache of a file, once made.
    #[must_use]
    pub fn cache(&self) -> Option<&Arc<FileCache>> {
        self.cache_slot()?.get()
    }

    /// The guest caches the pages of a file from the first open, which makes
    /// the page cache, for as long as the guest has the node. Every clone of
    /// the node shares the one page cache.
    #[must_use]
    pub fn cache_or_make(
        &self,
        recalls: &Arc<Recalls>,
        leases: &Arc<Leases>,
    ) -> Option<&Arc<FileCache>> {
        let NodeBacking::Host {
            pin,
            mode,
            cache: Some(slot),
            ..
        } = &self.backing
        else {
            return None;
        };
        Some(slot.get_or_make(|| {
            FileCache::new(
                self.id,
                pin.identity(),
                Coverage::of(*mode),
                recalls,
                leases,
            )
        }))
    }

    /// Retires the page cache of a file, or the page cache the next open
    /// makes, without making one.
    pub fn retire_cache(&self) {
        if let Some(slot) = self.cache_slot() {
            slot.retire();
        }
    }

    #[must_use]
    pub fn delegation(&self) -> Option<&Arc<Delegation>> {
        match &self.backing {
            NodeBacking::Synthesized(_) => None,
            NodeBacking::Host { delegation, .. } => delegation.as_ref(),
        }
    }

    #[must_use]
    pub fn identity(&self) -> Option<NodeIdentity> {
        self.pin().map(|pin| pin.identity())
    }

    #[must_use]
    pub fn mode(&self) -> Option<EffectiveMode> {
        match &self.backing {
            NodeBacking::Synthesized(_) => None,
            NodeBacking::Host { mode, .. } => Some(*mode),
        }
    }

    #[must_use]
    pub fn kind(&self) -> FileKind {
        match &self.backing {
            NodeBacking::Synthesized(_) => FileKind::Directory,
            NodeBacking::Host { kind, .. } => *kind,
        }
    }

    #[must_use]
    pub fn is_directory(&self) -> bool {
        self.kind().is_directory()
    }

    /// The shown permission bits are the host bits whatever the share mode, so
    /// this check is what enforces a read-only graft.
    pub fn require_writable(&self) -> Result<(), Errno> {
        match self.mode() {
            Some(mode) if mode.is_writable() => Ok(()),
            _ => Err(Errno::ROFS),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum NodeKey {
    Directory(NamespacePath),
    Inode {
        device: u64,
        inode: u64,
        mode: EffectiveMode,
    },
}

impl NodeKey {
    #[must_use]
    pub fn of(path: &NamespacePath, identity: HostIdentity, mode: EffectiveMode) -> Self {
        if identity.kind.is_directory() {
            Self::Directory(path.clone())
        } else {
            Self::Inode {
                device: identity.device,
                inode: identity.inode,
                mode,
            }
        }
    }

    /// Building the child path for every entry of a listing allocates a new list
    /// of components for a key that, for everything but a directory, contains no
    /// path at all, so this builds one only when the key needs it.
    #[must_use]
    pub fn listed(
        parent: &NamespacePath,
        name: &voidport_rules::Name,
        identity: HostIdentity,
        mode: EffectiveMode,
    ) -> Self {
        if identity.kind.is_directory() {
            Self::Directory(parent.child(name))
        } else {
            Self::Inode {
                device: identity.device,
                inode: identity.inode,
                mode,
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interned {
    Created,
    Existing,
}

/// Where the guest sees an entry, and the backing the rules give that
/// namespace path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Placement {
    pub path: NamespacePath,
    pub backing: HostBacking,
}

impl Placement {
    /// `None` unless this is `from` or lies beneath it. A backing outside
    /// `from`, such as the one a re-targeted rule gives, is left as it is.
    fn moved(&self, from: &Self, to: &Self) -> Option<Self> {
        let below = self
            .path
            .components()
            .strip_prefix(from.path.components())?;
        let backing = self
            .backing
            .strip_prefix(&from.backing)
            .map_or_else(|| self.backing.clone(), |under| to.backing.extend(under));
        Some(Self {
            path: NamespacePath::from_components(to.path.components().iter().chain(below).cloned()),
            backing,
        })
    }
}

/// One move, or the two directions of one exchange. An empty set of moves is
/// not representable.
#[derive(Clone, Debug)]
pub enum Moves {
    One([Move; 1]),
    Exchange([Move; 2]),
}

impl Moves {
    #[must_use]
    pub fn one(moved: Move) -> Self {
        Self::One([moved])
    }

    #[must_use]
    pub fn exchange(first: Move, second: Move) -> Self {
        Self::Exchange([first, second])
    }

    #[must_use]
    pub fn as_slice(&self) -> &[Move] {
        match self {
            Self::One(moves) => moves,
            Self::Exchange(moves) => moves,
        }
    }

    #[must_use]
    pub fn has_placements(&self) -> bool {
        self.as_slice()
            .iter()
            .any(|moved| moved.placements.is_some())
    }

    #[must_use]
    pub fn carries_a_subtree(&self) -> bool {
        self.as_slice().iter().any(Move::carries_a_subtree)
    }
}

/// A link gives an inode a second name and moves nothing. A rename also records
/// the old path, because the recorded paths of the descendants of a directory
/// run through it.
#[derive(Clone, Debug)]
pub struct Move {
    /// Taken before the syscall, because afterwards the old name is gone.
    entry: HostIdentity,
    /// `None` for a link, which adds a name instead of moving one and can carry
    /// no subtree: the host refuses to hard-link a directory.
    from: Option<HostBacking>,
    to: HostBacking,
    /// Where the guest saw a renamed directory and where it sees it now. `None`
    /// for a link and for a file, whose node is keyed by inode.
    placements: Option<(Placement, Placement)>,
}

impl Move {
    #[must_use]
    pub fn renamed(entry: HostIdentity, from: HostBacking, to: HostBacking) -> Self {
        Self {
            entry,
            from: Some(from),
            to,
            placements: None,
        }
    }

    #[must_use]
    pub fn linked(entry: HostIdentity, to: HostBacking) -> Self {
        Self {
            entry,
            from: None,
            to,
            placements: None,
        }
    }

    /// For a directory renamed through the mount, whose nodes are keyed by
    /// namespace path.
    #[must_use]
    pub fn with_placements(self, from: Placement, to: Placement) -> Self {
        Self {
            placements: Some((from, to)),
            ..self
        }
    }

    /// Read by the record store, which needs the same re-pointing: a locator must
    /// follow the entry the server itself moved, or a restart would revalidate
    /// it against a name that is gone.
    #[must_use]
    pub fn entry(&self) -> HostIdentity {
        self.entry
    }

    #[must_use]
    pub fn from(&self) -> Option<&HostBacking> {
        self.from.as_ref()
    }

    #[must_use]
    pub fn to(&self) -> &HostBacking {
        &self.to
    }

    /// Decides between two hash lookups and a scan of the table.
    fn carries_a_subtree(&self) -> bool {
        self.entry.kind.is_directory() && self.from.is_some()
    }

    /// The new path of a host path at or beneath the old one.
    fn rewritten(&self, path: &HostBacking) -> Option<HostBacking> {
        let below = path.strip_prefix(self.from.as_ref()?)?;
        // `HostBacking::extend` allocates an `Arc<[Name]>`, which cannot
        // return an allocation error, so a refusal aborts the process.
        Some(self.to.extend(below))
    }

    fn placement_of(&self, held: &Placement) -> Option<Placement> {
        let (from, to) = self.placements.as_ref()?;
        held.moved(from, to)
    }
}

/// Each host path of the node follows the first move it lies at or beneath. The
/// file of an entry that moved is at the new path whatever path the node
/// recorded for it (an alias under a differently spelled graft), and the other
/// names of a hard link remain recorded.
fn follow_moves(pin: &NodePin, moves: &[Move], attempt: &Attempt<'_>) -> Result<(), Refused> {
    pin.with_host_paths(|paths| {
        let additional = moves
            .iter()
            .filter(|moved| pin.identity().names(moved.entry))
            .count();
        let fresh = paths.followed(
            attempt,
            additional,
            |path| moves.iter().find_map(|moved| moved.rewritten(path)),
            moves
                .iter()
                .filter(|moved| pin.identity().names(moved.entry))
                .map(|moved| moved.to.clone()),
        )?;
        *paths = fresh;
        Ok(())
    })
}

/// What a resolution found under a key, the host path it found it at, and
/// the mode the rules give it there.
#[derive(Clone, Copy, Debug)]
pub struct Found<'a> {
    pub identity: NodeIdentity,
    pub at: &'a HostBacking,
    pub mode: EffectiveMode,
}

#[derive(Debug)]
pub struct NodeTable {
    nodes: HashMap<u64, Entry>,
    index: HashMap<NodeKey, u64>,
    ids: IdSpace,
    /// Only for a session whose guest asked to be sent its removed names.
    names: Option<Names>,
    releases: Arc<Releases>,
    /// The room every map has for nodes not made yet, which a [`NodeRoom`]
    /// is promised.
    spare: Spare,
}

/// The maps of a new table, with room for its root.
#[derive(Debug)]
pub struct TableRoom {
    nodes: HashMap<u64, Entry>,
    index: HashMap<NodeKey, u64>,
    names: Option<Names>,
    spare: Spare,
}

impl TableRoom {
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the room.
    pub fn make(attempt: &Attempt<'_>, removed_names: RemovedNames) -> Result<Self, Refused> {
        let mut room = Self {
            nodes: HashMap::new(),
            index: HashMap::new(),
            names: match removed_names {
                RemovedNames::Ignored => None,
                RemovedNames::Asked => Some(Names::default()),
            },
            spare: Spare::new(attempt.memory()),
        };
        attempt.reserve(&mut room.nodes, 1)?;
        attempt.reserve(&mut room.index, 1)?;
        if let Some(names) = &mut room.names {
            names.reserve(attempt, 1)?;
        }
        Ok(room)
    }

    /// The memory the room was reserved through.
    #[must_use]
    pub fn memory(&self) -> &Arc<Memory> {
        self.spare.memory()
    }
}

/// Places in a node table for nodes not made yet, and the room of their
/// numbers. An admission runs on a pool thread under the table lock, where it
/// cannot wait for memory, and after host calls it cannot undo, so its place
/// is reserved before. A place an admission does not spend becomes free again
/// when the room is dropped.
#[derive(Debug)]
pub struct NodeRoom {
    nodes: Promise,
    inos: InoRoom,
}

impl NodeRoom {
    #[must_use]
    pub fn new(nodes: Promise, inos: InoRoom) -> Self {
        Self { nodes, inos }
    }

    /// Adds the places of `nodes`, promised by the same table, and of `inos`.
    pub fn widen(&mut self, nodes: Promise, inos: InoRoom) {
        self.nodes.join(nodes);
        self.inos.widen(inos);
    }

    /// Whether the next admission may find no place left, for its node or
    /// for its number.
    #[must_use]
    pub fn is_spent(&self) -> bool {
        self.nodes.is_spent() || self.inos.is_spent()
    }

    pub fn inos(&mut self) -> &mut InoRoom {
        &mut self.inos
    }
}

#[derive(Debug)]
struct Entry {
    node: Node,
    key: Keyed,
    lookups: u64,
    /// The rebind position this node was admitted after. A completion whose
    /// position is earlier leaves it alone.
    admitted: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Keyed {
    /// The index names the node under this key.
    Indexed(NodeKey),
    /// The key the node moves to, which the index does not contain yet.
    /// Deferred completion leaves this state in place until index room is
    /// available.
    Moving(NodeKey),
    /// The node gave its key up to a fresh node.
    GivenUp,
}

/// The nodes every map of a table has room for.
fn spare_of(
    nodes: &HashMap<u64, Entry>,
    index: &HashMap<NodeKey, u64>,
    names: Option<&Names>,
) -> usize {
    nodes
        .spare()
        .min(index.spare())
        .min(names.map_or(usize::MAX, Names::spare))
}

/// Removing an entry frees the entry, not the map. Shrinking a map once it is
/// at most a quarter full keeps it amortized, since the map must then double
/// twice before another shrink.
#[must_use]
pub(crate) fn is_drained<K, V>(map: &HashMap<K, V>) -> bool {
    is_drained_holding(map, map.len())
}

/// Whether `map` would be drained ([`is_drained`]) with `entries` in it.
fn is_drained_holding<K, V>(map: &HashMap<K, V>, entries: usize) -> bool {
    entries * 4 <= map.capacity()
}

/// Moves a map outside the accounting of a [`Memory`] into a smaller
/// allocation with room for one more entry, once the map is drained
/// ([`is_drained`]) counting that entry. An emptied map therefore still has
/// the smallest table for the next entry, so one entry added and removed
/// repeatedly does not allocate and free a table each time. Shrinking is
/// optional work, skipped while the host refuses the memory for the smaller
/// map.
pub(crate) fn shrink_if_drained<K: Eq + Hash, V>(map: &mut HashMap<K, V>) {
    let with_the_next = map.len() + 1;
    if !is_drained_holding(map, with_the_next) {
        return;
    }
    let mut smaller = HashMap::new();
    if smaller.try_reserve(with_the_next).is_ok() {
        move_if_smaller(map, smaller);
    }
}

/// Moves the entries of `map` into `smaller`, which has room for them, where
/// `smaller` is the smaller allocation.
fn move_if_smaller<K: Eq + Hash, V>(map: &mut HashMap<K, V>, mut smaller: HashMap<K, V>) {
    if smaller.capacity() < map.capacity() {
        smaller.extend(map.drain());
        *map = smaller;
    }
}

/// `map` with room for its entries and `keep` more, moved into a smaller
/// allocation when the host gives one.
pub(crate) fn shrunk<K: Eq + Hash + 'static, V: 'static>(
    attempt: &Attempt<'_>,
    map: &mut HashMap<K, V>,
    keep: usize,
) -> Result<(), Refused> {
    let mut smaller = HashMap::new();
    attempt.reserve(&mut smaller, map.len().checked_add(keep).ok_or(Refused)?)?;
    move_if_smaller(map, smaller);
    Ok(())
}

impl NodeTable {
    #[must_use]
    pub fn new(room: TableRoom, ids: IdSpace, releases: Arc<Releases>) -> Self {
        Self {
            nodes: room.nodes,
            index: room.index,
            ids,
            names: room.names,
            releases,
            spare: room.spare,
        }
    }

    /// Hands out the free places of the table without its lock.
    #[must_use]
    pub fn places(&self) -> Places {
        self.spare.places()
    }

    #[must_use]
    pub fn memory(&self) -> &Arc<Memory> {
        self.spare.memory()
    }

    /// `count` places for nodes not made yet, with room in every map.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host fails to allocate the room.
    pub fn promise(&mut self, attempt: &Attempt<'_>, count: usize) -> Result<Promise, Refused> {
        let Self {
            nodes,
            index,
            names,
            spare,
            ..
        } = self;
        spare.promise(attempt, count, |attempt, places| {
            attempt.reserve(nodes, places)?;
            attempt.reserve(index, places)?;
            if let Some(names) = names.as_mut() {
                names.reserve(attempt, places)?;
            }
            Ok(spare_of(nodes, index, names.as_ref()))
        })
    }

    /// Adds the places `needed` still lacks to `room`, taking free places
    /// before reserving more through `attempt`.
    pub fn top_up(
        &mut self,
        attempt: &Attempt<'_>,
        needed: usize,
        room: &mut Promise,
    ) -> Result<(), Refused> {
        let missing = needed.saturating_sub(room.places());
        if missing == 0 {
            return Ok(());
        }
        room.join(self.promise(attempt, missing)?);
        Ok(())
    }

    /// Frees the room the maps have beyond the places accounted.
    fn credit(&mut self) {
        let spare = spare_of(&self.nodes, &self.index, self.names.as_ref());
        self.spare.credit(spare);
    }

    pub fn install_root(
        &mut self,
        key: NodeKey,
        ino: u64,
        path: NamespacePath,
        backing: NodeBacking,
    ) {
        assert!(self.nodes.is_empty(), "a session has exactly one root");
        let id = ROOT_NODE_ID;
        self.insert(
            id,
            key,
            Node {
                id,
                ino,
                path,
                backing,
            },
            0,
        );
    }

    /// `build` is only called when the entry is new, so a repeated lookup costs
    /// no descriptor. The flag shows which happened, because the reply of the
    /// caller must describe the node it got back: they differ when the name of
    /// a directory has been replaced on the host since the session opened it.
    /// `found` decides whether the node already under this key is still the
    /// same file; see [`Self::revisit`].
    ///
    /// The table has no size limit: the host limits the memory of the process.
    /// A new node spends a place of `room`, or one taken without waiting once
    /// every place of `room` is spent.
    ///
    /// # Errors
    ///
    /// `ENOMEM` where every place of `room` is spent and the host refuses the
    /// room for one more node.
    ///
    /// # Panics
    ///
    /// When `room` was promised by another table.
    pub fn intern(
        &mut self,
        room: &mut NodeRoom,
        key: NodeKey,
        found: Option<Found<'_>>,
        admitted: u64,
        build: impl FnOnce(u64) -> Node,
    ) -> Result<(Node, Interned), Errno> {
        if let Some(node) = self.revisit(&key, found) {
            return Ok((node, Interned::Existing));
        }
        self.spend_place(&mut room.nodes)?;
        let id = self.ids.take();
        let node = build(id);
        self.insert(id, key, node.clone(), admitted);
        Ok((node, Interned::Created))
    }

    /// A place of `room`, or one taken without waiting once every place of
    /// `room` is spent.
    fn spend_place(&mut self, room: &mut Promise) -> Result<(), Errno> {
        if self.spare.spend(room).is_ok() {
            return Ok(());
        }
        let memory = Arc::clone(self.memory());
        memory
            .optional(|attempt| self.top_up(attempt, 1, room))
            .ok_or(Errno::NOMEM)?;
        self.spare.spend(room).map_err(|Spent| Errno::NOMEM)
    }

    /// A caller that can name the key of an entry without opening it needs no
    /// descriptor for an entry the session has seen before.
    ///
    /// A key is not a file: a directory is keyed by its namespace path, and on a
    /// filesystem that reuses inode numbers a recreated file gets the key of its
    /// predecessor. Where `found` shows that the entry under the key is not the
    /// file the node refers to, the caller creates a fresh node, and the old
    /// node frees the key in one of two ways:
    /// * Where the node still records `found.at` and its file has a name, the
    ///   host replaced the entry there without the server. The node is retired:
    ///   its id fails with `ESTALE`, so the guest kernel walks the path again,
    ///   and a `forget` for it is a no-op.
    /// * Otherwise a rename through a mount moved the file away from there, or
    ///   a removal through this mount took its last name. The node gives the
    ///   key up and remains until its `forget`, so the calls of a guest that
    ///   uses it, such as through an open directory, still apply to the file.
    ///
    /// A directory is keyed by its path alone, so the rules may give the
    /// directory there another mode than the node was admitted under. The
    /// node gives the key up as well, so that the fresh node is changed and
    /// cached as the rules now say.
    pub fn revisit(&mut self, key: &NodeKey, found: Option<Found<'_>>) -> Option<Node> {
        let id = *self.index.get(key)?;
        let entry = self.nodes.get_mut(&id).expect("the index names a node");
        if let Some(found) = found
            && entry.node.mode().is_some_and(|mode| mode != found.mode)
        {
            entry.key = Keyed::GivenUp;
            unindex(&mut self.index, id, key);
            return None;
        }
        if let Some(found) = found
            && !still_the_same(entry.node.identity(), found.identity)
        {
            if entry.node.pin().is_some_and(|pin| {
                !pin.has_no_name() && pin.with_host_paths(|paths| paths.contains(found.at))
            }) {
                self.remove(id);
            } else {
                entry.key = Keyed::GivenUp;
                let _given_up = self.index.remove(key);
            }
            return None;
        }
        entry.lookups += 1;
        Some(entry.node.clone())
    }

    /// Gives up the key of every node admitted under an immutable rule, so
    /// that a lookup under the rules now makes a fresh node, and returns
    /// those nodes. Each remains until its `forget`.
    pub fn give_up_immutable_keys(&mut self) -> Vec<Node> {
        let mut given_up = Vec::new();
        for (id, entry) in &mut self.nodes {
            if !entry.node.mode().is_some_and(EffectiveMode::is_immutable) {
                continue;
            }
            if let Keyed::Indexed(key) = std::mem::replace(&mut entry.key, Keyed::GivenUp) {
                unindex(&mut self.index, *id, &key);
            }
            given_up.push(entry.node.clone());
        }
        given_up
    }

    /// The node under `key`, while it refers to the file `found`.
    #[must_use]
    pub fn pin_at(&self, key: &NodeKey, found: &NodeIdentity) -> Option<Arc<NodePin>> {
        let id = self.index.get(key)?;
        self.nodes
            .get(id)?
            .node
            .pin()
            .filter(|pin| pin.identity().matches(found))
            .cloned()
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<Node> {
        self.nodes.get(&id).map(|entry| entry.node.clone())
    }

    pub fn forget(&mut self, id: u64, count: u64) {
        let Some(entry) = self.nodes.get_mut(&id) else {
            return;
        };
        entry.lookups = entry.lookups.saturating_sub(count);
        if entry.lookups == 0 {
            self.remove(id);
        }
    }

    /// The id is not reused, so nothing the client still holds against it can
    /// refer to another file.
    fn remove(&mut self, id: u64) {
        if let Some(entry) = self.nodes.remove(&id) {
            if let Keyed::Indexed(key) = &entry.key {
                unindex(&mut self.index, id, key);
            }
            if let Some(names) = &mut self.names {
                names.remove(id, entry.node.identity());
            }
            drop(entry);
            self.shrink_if_drained();
            self.credit();
            self.releases.released();
        }
    }

    /// A hash table sized for a walk over a very large tree is tens of
    /// megabytes of spine that a drained session would otherwise hold until it
    /// disconnects ([`is_drained`]). The smaller maps have room for every
    /// promised place. Giving memory back is optional work, skipped while the
    /// host refuses the smaller maps.
    fn shrink_if_drained(&mut self) {
        if is_drained(&self.nodes) {
            let keep = self.spare.kept();
            let Self {
                nodes,
                index,
                names,
                spare,
                ..
            } = self;
            let _shrunk = spare.memory().optional(|attempt| {
                shrunk(attempt, nodes, keep)?;
                shrunk(attempt, index, keep)?;
                names
                    .as_mut()
                    .map_or(Ok(()), |names| names.shrink(attempt, keep))
            });
        }
    }

    pub fn clear(&mut self) {
        let released = !self.nodes.is_empty();
        self.nodes.clear();
        self.index.clear();
        if let Some(names) = &mut self.names {
            names.clear();
        }
        self.credit();
        if released {
            self.releases.released();
        }
    }

    pub fn record_name(&mut self, id: u64, given: GivenName) {
        if let Some(names) = &mut self.names {
            names.record(id, given);
        }
    }

    /// A rename through this mount moved the name of the guest.
    pub fn move_name(&mut self, entry: HostIdentity, from: &GuestName, to: GivenName) {
        if let Some(names) = &mut self.names {
            names.moved((entry.device, entry.inode), from, to);
        }
    }

    /// Records the names of the nodes here that `removal` took, except
    /// `except`, which the guest of the removal dropped itself. A node of an
    /// unnamed file stores its descriptor. Whether a name is owed.
    pub fn record_removal(&mut self, removal: &Removal, except: Option<&GuestName>) -> bool {
        let Self {
            nodes,
            names: Some(names),
            ..
        } = self
        else {
            return false;
        };
        let mut owed = false;
        let mut next = names.first_of(&removal.file());
        while let Some(id) = next {
            next = names.next_of(id);
            let gone = match removal {
                Removal::Named { name, .. } => Gone::One(name),
                Removal::Unnamed(unnamed) => {
                    let pin = nodes.get(&id).and_then(|entry| entry.node.pin());
                    if !pin.is_some_and(|pin| pin.adopt(unnamed)) {
                        continue;
                    }
                    Gone::All
                }
            };
            owed |= names.remove_names(id, gone, except);
        }
        owed
    }

    /// The removed name to send next, in the order of the removals.
    pub fn next_removed_name(&mut self) -> Option<GuestName> {
        self.names.as_mut()?.next_owed()
    }

    #[must_use]
    pub fn owes_removed_names(&self) -> bool {
        self.names.as_ref().is_some_and(Names::owes)
    }

    /// For a new route, which may not have been sent what an earlier one was.
    /// Whether a name is owed.
    pub fn owe_removed_names_again(&mut self) -> bool {
        self.names.as_mut().is_some_and(Names::owe_again)
    }

    #[must_use]
    pub fn caches(&self) -> Vec<Arc<FileCache>> {
        self.nodes
            .values()
            .filter_map(|entry| entry.node.cache().cloned())
            .collect()
    }

    #[must_use]
    pub fn delegations(&self) -> Vec<Arc<Delegation>> {
        self.nodes
            .values()
            .filter_map(|entry| entry.node.delegation().cloned())
            .collect()
    }

    /// Every lease and every delegation of the nodes.
    #[must_use]
    pub fn lease_holders(&self) -> Vec<Arc<dyn Breakable>> {
        let caches = self
            .caches()
            .into_iter()
            .map(|cache| cache as Arc<dyn Breakable>);
        let delegations = self
            .delegations()
            .into_iter()
            .map(|delegation| delegation as Arc<dyn Breakable>);
        caches.chain(delegations).collect()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Lists the node ids whose bindings follow `moves`, excluding nodes
    /// admitted at or after `before`. A directory move makes one table pass;
    /// file moves use the inode index.
    pub fn rebind_ids(
        &self,
        moves: &Moves,
        before: u64,
        attempt: &Attempt<'_>,
        ids: &mut Vec<u64>,
    ) -> Result<(), Refused> {
        let eligible = |id: &u64| {
            self.nodes
                .get(id)
                .is_some_and(|entry| entry.admitted < before && entry.node.pin().is_some())
        };
        ids.clear();
        if moves.carries_a_subtree() {
            attempt.reserve(ids, self.nodes.len())?;
            ids.extend(self.nodes.keys().filter(|id| eligible(id)).copied());
            return Ok(());
        }
        let count = moves
            .as_slice()
            .len()
            .checked_mul(EffectiveMode::ALL.len())
            .ok_or(Refused)?;
        attempt.reserve(ids, count)?;
        for moved in moves.as_slice() {
            ids.extend(self.ids_of(moved.entry).filter(|id| eligible(id)));
        }
        Ok(())
    }

    /// Rewrites the binding of one node without changing it when the host fails
    /// any reservation. A node removed or admitted since the ids were listed is
    /// left alone.
    pub fn rebind_node(
        &mut self,
        id: u64,
        moves: &Moves,
        before: u64,
        attempt: &Attempt<'_>,
    ) -> Result<(), Refused> {
        let Some(pin) = self.nodes.get(&id).and_then(|entry| {
            (entry.admitted < before)
                .then(|| entry.node.pin())
                .flatten()
        }) else {
            return Ok(());
        };
        follow_moves(pin, moves.as_slice(), attempt)
    }

    /// One node per share mode, through the index: a file is keyed by inode.
    fn ids_of(&self, entry: HostIdentity) -> impl Iterator<Item = u64> {
        EffectiveMode::ALL.into_iter().filter_map(move |mode| {
            self.index
                .get(&NodeKey::Inode {
                    device: entry.device,
                    inode: entry.inode,
                    mode,
                })
                .copied()
        })
    }

    /// How many directory keys the first placement and insertion need. File
    /// moves return before touching the table.
    pub fn rekeys_needed(&self, moves: &Moves, before: u64) -> usize {
        if !moves.has_placements() {
            return 0;
        }
        self.nodes
            .values()
            .filter(|entry| {
                if entry.admitted >= before {
                    return false;
                }
                if matches!(entry.key, Keyed::Moving(_)) {
                    return true;
                }
                if !matches!(entry.key, Keyed::Indexed(NodeKey::Directory(_))) {
                    return false;
                }
                let Some(pin) = entry.node.pin() else {
                    return false;
                };
                let held = pin.placement();
                moves
                    .as_slice()
                    .iter()
                    .any(|moved| moved.placement_of(&held).is_some())
            })
            .count()
    }

    /// How many inserted keys an earlier placement left `Moving`.
    pub fn moving_keys(&self, before: u64) -> usize {
        self.nodes
            .values()
            .filter(|entry| entry.admitted < before && matches!(entry.key, Keyed::Moving(_)))
            .count()
    }

    /// Places each directory affected by `moves` exactly once. At most one move
    /// applies to a node, so an exchange cannot swap a subtree back. Only mounts
    /// of the namespace that issued the rename call this; host paths follow the
    /// moves in every mount through [`Self::rebind_node`]. One table is locked at
    /// a time, and nothing here calls the host.
    ///
    /// A node whose insertion lacks room remains `Moving`. Call
    /// [`Self::finish_moved_keys`] with more room; a retry does not place it
    /// again.
    pub fn place_moved(&mut self, moves: &Moves, before: u64, room: Promise) {
        if !moves.has_placements() {
            return;
        }
        let Self { nodes, index, .. } = self;
        for (&id, entry) in nodes.iter_mut() {
            if entry.admitted >= before {
                continue;
            }
            let Some(pin) = entry.node.pin() else {
                continue;
            };
            let held = pin.placement();
            let Some(placement) = moves
                .as_slice()
                .iter()
                .find_map(|moved| moved.placement_of(&held))
            else {
                continue;
            };
            pin.place(placement.clone());
            if let Keyed::Indexed(old @ NodeKey::Directory(_)) = &entry.key {
                // Every old key goes before any new one is taken: an exchange
                // swaps two paths.
                unindex(index, id, old);
                entry.key = Keyed::Moving(NodeKey::Directory(placement.path.clone()));
            }
            entry.node.path = placement.path;
        }
        self.finish_moved_keys(room);
    }

    /// Inserts only keys left `Moving`, then retires keys a moved node replaced.
    pub fn finish_moved_keys(&mut self, mut room: Promise) {
        let Self {
            nodes,
            index,
            spare,
            ..
        } = self;
        for (&id, entry) in nodes.iter_mut() {
            if !matches!(entry.key, Keyed::Moving(_)) {
                continue;
            }
            let Keyed::Moving(key) = std::mem::replace(&mut entry.key, Keyed::GivenUp) else {
                continue;
            };
            if spare.spend(&mut room).is_err() {
                entry.key = Keyed::Moving(key);
                continue;
            }
            // The promised place was reserved in the index, so this does not grow it.
            let _replaced = index.insert(key.clone(), id);
            entry.key = Keyed::Indexed(key);
        }
        // A node keyed at a new path, a directory the rename replaced, gives
        // the key up.
        for (id, entry) in nodes.iter_mut() {
            if let Keyed::Indexed(key) = &entry.key
                && index.get(key) != Some(id)
            {
                entry.key = Keyed::GivenUp;
            }
        }
    }

    fn insert(&mut self, id: u64, key: NodeKey, node: Node, admitted: u64) {
        if let (Slot::Vacant(index), Slot::Vacant(nodes)) =
            (self.index.entry(key.clone()), self.nodes.entry(id))
        {
            let _indexed = index.insert(id);
            if let (Some(names), Some(file)) = (&mut self.names, node.identity()) {
                names.insert(id, file);
            }
            let _inserted = nodes.insert(Entry {
                node,
                key: Keyed::Indexed(key),
                lookups: 1,
                admitted,
            });
        } else {
            tracing::error!(id, "a node key or id was already in the table");
        }
    }
}

impl Drop for NodeTable {
    fn drop(&mut self) {
        self.clear();
    }
}

fn unindex(index: &mut HashMap<NodeKey, u64>, id: u64, key: &NodeKey) {
    let indexed = index.remove(key);
    if indexed != Some(id) {
        tracing::error!(id, ?indexed, "the index did not name the node it keys");
    }
}

/// A synthesized directory has no host entry to disagree with.
fn still_the_same(held: Option<NodeIdentity>, found: NodeIdentity) -> bool {
    held.is_none_or(|held| held.matches(&found))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::data::descriptor_budget::tests::numbered_pin;
    use crate::data::descriptor_budget::{DescriptorBudget, Pinned};
    use crate::data::ino::Numbered;
    use crate::data::ino::tests::{allocator as inos, held};
    use crate::host::attr::HostAttr;
    use crate::tests::ALLOC;
    use std::os::fd::AsFd as _;
    use std::sync::Mutex;
    use voidport_control::NamespaceName;
    use voidport_rules::{HostTarget, Name};
    use voidport_test_alloc::{Allocations, Refusal};

    fn path(raw: &str) -> NamespacePath {
        NamespacePath::parse(raw).expect("valid namespace path")
    }

    /// The number of a synthesized directory at `at`.
    fn number(at: &str) -> Arc<InoHold> {
        let namespace = NamespaceName::new("nodes").expect("valid namespace name");
        let numbered = Numbered::synthesized(&namespace, &path(at));
        Arc::new(held(&inos(), numbered))
    }

    /// A room for nodes, whose numbers the tests take elsewhere.
    fn room_of(nodes: Promise) -> NodeRoom {
        NodeRoom::new(nodes, inos().try_room(0).expect("no place to take"))
    }

    fn backing(name: &str) -> HostBacking {
        HostBacking::graft_root(HostTarget::new("/srv")).child(&Name::new(name).expect("valid"))
    }

    fn table() -> NodeTable {
        table_of(&Memory::host())
    }

    fn table_of(memory: &Arc<Memory>) -> NodeTable {
        let room = memory
            .optional(|attempt| TableRoom::make(attempt, RemovedNames::Ignored))
            .expect("room");
        let mut table = NodeTable::new(
            room,
            crate::data::ids::Generations::seeded().space(),
            Arc::new(Releases::new()),
        );
        table.install_root(
            NodeKey::Directory(path("/")),
            1,
            path("/"),
            NodeBacking::Synthesized(number("/")),
        );
        table
    }

    /// Interns with a place of its own, given back when unspent.
    fn intern_promised(
        table: &mut NodeTable,
        key: NodeKey,
        found: Option<Found<'_>>,
        build: impl FnOnce(u64) -> Node,
    ) -> (Node, Interned) {
        let memory = Arc::clone(table.spare.memory());
        let promised = memory
            .optional(|attempt| table.promise(attempt, 1))
            .expect("a place");
        table
            .intern(&mut room_of(promised), key, found, 0, build)
            .expect("the place of the room")
    }

    /// Reserves the keys through the table, as a production caller does.
    fn rekey_promise(table: &mut NodeTable, moves: &Moves) -> Promise {
        let needed = table.rekeys_needed(moves, u64::MAX);
        let memory = Arc::clone(table.spare.memory());
        memory
            .optional(|attempt| table.promise(attempt, needed))
            .expect("room for the moved keys")
    }

    /// Every place the table promised can be spent without a growth.
    fn keeps_its_promises(table: &NodeTable) -> bool {
        spare_of(&table.nodes, &table.index, table.names.as_ref()) >= table.spare.accounted()
    }

    fn synthesized(id: u64, at: &str) -> Node {
        Node {
            id,
            ino: id,
            path: path(at),
            backing: NodeBacking::Synthesized(number(at)),
        }
    }

    /// The room of the maps of `table` keyed by node and by key, which grows
    /// only for a new place.
    pub(crate) fn capacities(table: &NodeTable) -> (usize, usize) {
        (table.nodes.capacity(), table.index.capacity())
    }

    /// Promises the places that grow the index of `table` to room for
    /// `entries` keys, which is the capacity at one hash table size, so the
    /// next new place grows the index to the next size. The promise includes
    /// every free place, because a free place would otherwise cover part of
    /// the growth and the next new place. `None` when `table` already accounts
    /// for more places, or when the growth fails.
    pub(crate) fn promise_room_for(table: &mut NodeTable, entries: usize) -> Option<Promise> {
        let count = entries
            .checked_sub(table.index.len())?
            .checked_sub(table.spare.accounted())?;
        let places = table.places();
        let mut room = places.take(0).expect("zero places are free");
        while let Some(free) = places.take(1) {
            room.join(free);
        }
        let memory = Arc::clone(table.memory());
        room.join(memory.optional(|attempt| table.promise(attempt, count))?);
        Some(room)
    }

    /// Refuses every growth of the maps of a table without names on the
    /// thread of the test.
    fn refusing_tables() -> Refusal {
        let refusal = ALLOC.refusal();
        refusal.refuse(&[
            Allocations::tables_of::<(u64, Entry)>(),
            Allocations::tables_of::<(NodeKey, u64)>(),
        ]);
        refusal
    }

    #[test]
    fn a_parked_node_room_is_served_by_a_place_given_back() {
        voidport_test_host::alone_on_a_runtime(parked_node_room_is_served_by_a_place_given_back);
    }

    async fn parked_node_room_is_served_by_a_place_given_back() {
        let memory = Memory::host();
        let table = Arc::new(Mutex::new(table_of(&memory)));
        let locked = || table.lock().expect("unpoisoned");
        let places = locked().places();
        let room = || {
            places
                .optional(1, |attempt| locked().promise(attempt, 1))
                .map(room_of)
        };
        let (mut spent, given_back) = (room().expect("a place"), room().expect("a place"));
        let refusal = refusing_tables();
        let _held: Vec<NodeRoom> = std::iter::from_fn(room).collect();

        let parked = tokio::spawn({
            let (table, places) = (Arc::clone(&table), places.clone());
            async move {
                let locked = || table.lock().expect("unpoisoned");
                room_of(
                    places
                        .promise(1, |attempt| locked().promise(attempt, 1))
                        .await,
                )
            }
        });
        let parked_at_first = voidport_test_support::until_parked(&memory).await;
        let key = NodeKey::Directory(path("/held"));
        let interned_promised = locked()
            .intern(&mut spent, key, None, 0, |id| synthesized(id, "/held"))
            .map(|(_, interned)| interned);
        let parked_after_the_spend = memory.parked();

        drop(given_back);
        let mut woken = parked.await;
        let interned_woken = woken.as_mut().ok().map(|room| {
            let key = NodeKey::Directory(path("/woken"));
            let interned = locked()
                .intern(room, key, None, 0, |id| synthesized(id, "/woken"))
                .map(|(_, interned)| interned);
            (interned, room.is_spent())
        });
        let promises_kept = keeps_its_promises(&locked());
        refusal.lift();
        assert_eq!(parked_at_first, 1, "the room parks");
        assert_eq!(
            interned_promised.expect("the promised place"),
            Interned::Created,
            "a promised place is spent"
        );
        assert_eq!(parked_after_the_spend, 1, "a spent place frees nothing");
        let (interned, spent) = interned_woken.expect("the room");
        assert_eq!(
            interned.expect("the place given back"),
            Interned::Created,
            "the place given back is spent"
        );
        assert!(spent);
        assert!(promises_kept);
        assert!(refusal.refused() > 0);
    }

    #[test]
    fn room_for_entries_promises_the_free_places_and_grows_the_index_to_fit_them() {
        let mut table = table();
        let memory = Arc::clone(table.memory());
        drop(
            memory
                .optional(|attempt| table.promise(attempt, 1))
                .expect("a place"),
        );
        assert!(table.spare.accounted() > 0, "the table has free places");
        let entries = HashMap::<NodeKey, u64>::with_capacity(table.index.capacity() + 1).capacity();
        let room = promise_room_for(&mut table, entries).expect("room for the entries");
        assert_eq!(capacities(&table).1, entries);
        assert_eq!(
            room.places(),
            entries - table.index.len(),
            "the free places are part of the room"
        );
        assert!(
            table.places().take(1).is_none(),
            "the next new place grows the index"
        );
    }

    #[test]
    fn a_lookup_of_a_known_node_gives_its_place_back() {
        let mut table = table();
        let key = NodeKey::Directory(path("/known"));
        let _created = intern_promised(&mut table, key.clone(), None, |id| {
            synthesized(id, "/known")
        });
        let places = table.places();
        let memory = Arc::clone(table.spare.memory());
        let mut room = room_of(
            memory
                .optional(|attempt| table.promise(attempt, 1))
                .expect("a place"),
        );
        let _free: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        let (_, interned) = table
            .intern(&mut room, key, None, 0, |_| unreachable!("known"))
            .expect("known");
        assert_eq!(interned, Interned::Existing);
        assert!(places.take(1).is_none(), "every free place is held");
        drop(room);
        assert!(places.take(1).is_some(), "the unspent place is free again");
    }

    #[test]
    fn a_node_past_the_places_of_its_room_takes_one_without_waiting_or_fails_with_enomem() {
        let memory = Memory::host();
        let mut table = table_of(&memory);
        let promised = memory
            .optional(|attempt| table.promise(attempt, 1))
            .expect("a place");
        let mut room = room_of(promised);
        let mut intern = |table: &mut NodeTable, at: &str| {
            table
                .intern(&mut room, NodeKey::Directory(path(at)), None, 0, |id| {
                    synthesized(id, at)
                })
                .map(|(node, _)| node.id)
        };
        assert!(intern(&mut table, "/promised").is_ok());
        assert!(
            intern(&mut table, "/taken").is_ok(),
            "a place taken without waiting"
        );
        let refusal = refusing_tables();
        let places = table.places();
        let free: Vec<Promise> = std::iter::from_fn(|| places.take(1)).collect();
        let refused_node = intern(&mut table, "/refused");
        let promises_kept = keeps_its_promises(&table);
        refusal.lift();
        assert_eq!(refused_node, Err(Errno::NOMEM));
        assert!(refusal.refused() > 0, "the place was asked of the host");
        assert!(promises_kept);
        drop(free);
    }

    #[test]
    fn a_drained_table_keeps_its_maps_while_the_host_refuses_smaller_ones() {
        let mut table = table_of(&Memory::host());
        let ids: Vec<u64> = (0..16)
            .map(|at| {
                let at = format!("/{at}");
                let key = NodeKey::Directory(path(&at));
                intern_promised(&mut table, key, None, |id| synthesized(id, &at))
                    .0
                    .id
            })
            .collect();
        let capacity = table.nodes.capacity();
        let refusal = refusing_tables();
        for id in ids {
            table.forget(id, 1);
        }
        refusal.lift();
        assert!(refusal.refused() > 0, "a smaller map was asked of the host");
        assert_eq!(table.nodes.capacity(), capacity, "the shrink is skipped");
        assert!(keeps_its_promises(&table));
        let key = NodeKey::Directory(path("/again"));
        let _again = intern_promised(&mut table, key, None, |id| synthesized(id, "/again"));
        table.forget(ROOT_NODE_ID, 1);
        assert!(
            table.nodes.capacity() < capacity,
            "a shrink the host allows is made"
        );
        assert!(keeps_its_promises(&table));
    }

    #[test]
    fn a_rename_whose_rekey_reservation_fails_preserves_every_moved_key() {
        let scratch = voidport_test_host::TempDir::new("node-placed-refused");
        let memory = Memory::host();
        let mut table = table_of(&memory);
        let working = directory_at(&mut table, &scratch, "/working");
        let sub = directory_at(&mut table, &scratch, "/working/sub");
        let moves = Moves::one(renamed("/working", "/finished"));
        let refusal = refusing_tables();
        let places = table.places();
        let _promised: Vec<Promise> =
            std::iter::from_fn(|| places.optional(1, |attempt| table.promise(attempt, 1)))
                .collect();
        let empty = places.take(0).expect("zero places are free");

        table.place_moved(&moves, u64::MAX, empty);
        refusal.lift();
        assert!(keeps_its_promises(&table));
        assert_eq!(keyed(&table, "/working"), None);
        for (id, at) in [(working, "/finished"), (sub, "/finished/sub")] {
            assert_eq!(
                table.nodes[&id].key,
                Keyed::Moving(NodeKey::Directory(path(at))),
                "the moved key survives until its insertion has room"
            );
            assert_eq!(table.nodes[&id].node.path, path(at));
        }

        let needed = table.moving_keys(u64::MAX);
        let room = memory
            .optional(|attempt| table.promise(attempt, needed))
            .expect("room to finish the rekey");
        table.finish_moved_keys(room);
        assert_eq!(keyed(&table, "/finished"), Some(working));
        assert_eq!(keyed(&table, "/finished/sub"), Some(sub));
    }

    fn file(id: u64, name: &str, ino: u64, mode: EffectiveMode) -> Node {
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            ".",
            rustix::fs::OFlags::PATH,
            rustix::fs::Mode::empty(),
        )
        .expect("the working directory pins");
        let identity = HostAttr::of(fd.as_fd()).expect("stattable").node_identity();
        let pin = numbered_pin(
            &DescriptorBudget::new(4096),
            Pinned {
                fd,
                path: path(&format!("/{name}")),
                backing: backing(name),
                identity,
                host_path: backing(name),
            },
            RemovedNames::Ignored,
        );
        Node {
            id,
            ino,
            path: path(&format!("/{name}")),
            backing: NodeBacking::Host {
                pin,
                mode,
                kind: FileKind::Regular,
                cache: None,
                delegation: None,
            },
        }
    }

    fn node_of(id: u64, entry: &std::path::Path, mode: EffectiveMode) -> Node {
        let fd = rustix::fs::openat(
            rustix::fs::CWD,
            entry,
            rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW,
            rustix::fs::Mode::empty(),
        )
        .expect("the entry pins");
        let identity = HostAttr::of(fd.as_fd()).expect("stattable").node_identity();
        let pin = numbered_pin(
            &DescriptorBudget::new(4096),
            Pinned {
                fd,
                path: path("/entry"),
                backing: backing("entry"),
                identity,
                host_path: backing("entry"),
            },
            RemovedNames::Ignored,
        );
        Node {
            id,
            ino: 7,
            path: path("/entry"),
            backing: NodeBacking::Host {
                pin,
                mode,
                kind: identity.kind,
                cache: None,
                delegation: None,
            },
        }
    }

    fn identity_of(entry: &std::path::Path) -> Option<NodeIdentity> {
        node_of(0, entry, EffectiveMode::Rw).identity()
    }

    #[test]
    fn the_root_is_node_id_one_and_synthesized_nodes_have_no_descriptor() {
        let table = table();
        let root = table.get(ROOT_NODE_ID).expect("the root is installed");
        assert_eq!(root.id, ROOT_NODE_ID);
        assert!(root.is_directory());
        assert!(root.pin().is_none());
        assert_eq!(root.mode(), None);
        assert_eq!(root.require_writable(), Err(Errno::ROFS));
        assert_eq!(table.len(), 1);
        assert!(!table.is_empty());
    }

    #[test]
    fn a_repeated_lookup_returns_the_same_id_and_counts_again() {
        let mut table = table();
        let key = NodeKey::Inode {
            device: 1,
            inode: 2,
            mode: EffectiveMode::Rw,
        };
        let (first, interned) = intern_promised(&mut table, key.clone(), None, |id| {
            file(id, "a", 10, EffectiveMode::Rw)
        });
        assert_eq!(interned, Interned::Created);
        let (second, interned) = intern_promised(&mut table, key.clone(), None, |_| {
            unreachable!("the node already exists")
        });
        assert_eq!(interned, Interned::Existing);
        assert_eq!(first.id, second.id);
        assert_eq!(table.nodes[&first.id].lookups, 2);
        assert_eq!(table.len(), 2);

        table.forget(first.id, 1);
        assert!(table.get(first.id).is_some());
        table.forget(first.id, 1);
        assert!(table.get(first.id).is_none());
        assert_eq!(table.len(), 1);

        let (third, _) = intern_promised(&mut table, key, None, |id| {
            file(id, "a", 10, EffectiveMode::Rw)
        });
        assert_ne!(third.id, first.id);
    }

    #[test]
    fn one_inode_under_two_modes_is_two_nodes_sharing_an_ino() {
        let mut table = table();
        let (rw, _) = intern_promised(
            &mut table,
            NodeKey::Inode {
                device: 1,
                inode: 2,
                mode: EffectiveMode::Rw,
            },
            None,
            |id| file(id, "a", 10, EffectiveMode::Rw),
        );
        let (ro, _) = intern_promised(
            &mut table,
            NodeKey::Inode {
                device: 1,
                inode: 2,
                mode: EffectiveMode::Ro,
            },
            None,
            |id| file(id, "b", 10, EffectiveMode::Ro),
        );
        assert_ne!(rw.id, ro.id);
        assert_eq!(rw.ino, ro.ino);
        assert_eq!(rw.require_writable(), Ok(()));
        assert_eq!(ro.require_writable(), Err(Errno::ROFS));
    }

    #[test]
    fn teardown_drops_every_node_without_reusing_an_id() {
        let mut table = table();
        let (node, _) = intern_promised(
            &mut table,
            NodeKey::Inode {
                device: 1,
                inode: 2,
                mode: EffectiveMode::Rw,
            },
            None,
            |id| file(id, "a", 10, EffectiveMode::Rw),
        );
        table.clear();
        assert!(table.is_empty());
        assert!(table.get(node.id).is_none());
        let (fresh, interned) = intern_promised(
            &mut table,
            NodeKey::Inode {
                device: 1,
                inode: 2,
                mode: EffectiveMode::Rw,
            },
            None,
            |id| file(id, "a", 10, EffectiveMode::Rw),
        );
        assert_eq!(interned, Interned::Created, "the index went with them");
        assert!(fresh.id > node.id, "ids are not reused");
    }

    fn found<'a>(entry: &std::path::Path, at: &'a HostBacking) -> Found<'a> {
        Found {
            identity: identity_of(entry).expect("host-backed"),
            at,
            mode: EffectiveMode::Rw,
        }
    }

    #[test]
    fn a_replaced_entry_retires_the_node_that_records_its_path() {
        let scratch = voidport_test_host::TempDir::new("node-retire");
        let first = scratch.write("first", b"1");
        let second = scratch.write("second", b"2");
        let mut table = table();
        let key = NodeKey::Directory(path("/entry"));
        let at = backing("entry");

        let (old, interned) =
            intern_promised(&mut table, key.clone(), Some(found(&first, &at)), |id| {
                node_of(id, &first, EffectiveMode::Rw)
            });
        assert_eq!(interned, Interned::Created);

        let (again, interned) =
            intern_promised(&mut table, key.clone(), Some(found(&first, &at)), |_| {
                unreachable!("the node already exists")
            });
        assert_eq!((again.id, interned), (old.id, Interned::Existing));
        assert_eq!(table.nodes[&old.id].lookups, 2);

        let (fresh, interned) = intern_promised(&mut table, key, Some(found(&second, &at)), |id| {
            node_of(id, &second, EffectiveMode::Rw)
        });
        assert_eq!(interned, Interned::Created);
        assert_ne!(fresh.id, old.id, "ids are never reused");
        assert!(
            table.get(old.id).is_none(),
            "a retired id refers to nothing, which is what `ESTALE` means"
        );

        table.forget(old.id, 2);
        assert!(table.get(fresh.id).is_some(), "the fresh node is untouched");
    }

    #[test]
    fn a_node_moved_away_from_its_key_gives_it_up_and_remains() {
        let scratch = voidport_test_host::TempDir::new("node-moved-away");
        let first = scratch.write("first", b"1");
        let second = scratch.write("second", b"2");
        let mut table = table();
        let key = NodeKey::Directory(path("/entry"));
        let (recorded, moved_in) = (backing("entry"), backing("new"));

        let (old, _) = intern_promised(
            &mut table,
            key.clone(),
            Some(found(&first, &recorded)),
            |id| node_of(id, &first, EffectiveMode::Rw),
        );
        // The node records another host path than the one the entry was found at.
        let (fresh, interned) = intern_promised(
            &mut table,
            key.clone(),
            Some(found(&second, &moved_in)),
            |id| node_of(id, &second, EffectiveMode::Rw),
        );
        assert_eq!(interned, Interned::Created);
        assert!(table.get(old.id).is_some());

        table.forget(old.id, 1);
        assert!(table.get(old.id).is_none());
        let (again, interned) =
            intern_promised(&mut table, key, Some(found(&second, &moved_in)), |_| {
                unreachable!("the key still belongs to the fresh node")
            });
        assert_eq!((again.id, interned), (fresh.id, Interned::Existing));
    }

    #[test]
    fn a_directory_the_rules_now_give_another_mode_gives_its_key_up_to_a_fresh_node() {
        let scratch = voidport_test_host::TempDir::new("node-mode-changed");
        let entry = scratch.directory("entry");
        let mut table = table();
        let key = NodeKey::Directory(path("/entry"));
        let at = backing("entry");
        let (old, _) = intern_promised(&mut table, key.clone(), Some(found(&entry, &at)), |id| {
            node_of(id, &entry, EffectiveMode::Rw)
        });

        let immutable = Found {
            mode: EffectiveMode::Immutable,
            ..found(&entry, &at)
        };
        let (fresh, interned) = intern_promised(&mut table, key, Some(immutable), |id| {
            node_of(id, &entry, EffectiveMode::Immutable)
        });
        assert_eq!(interned, Interned::Created);
        assert_eq!(fresh.mode(), Some(EffectiveMode::Immutable));
        assert!(
            table.get(old.id).is_some(),
            "the old node remains until its forget"
        );
    }

    #[test]
    fn replaced_rules_take_the_keys_of_the_immutable_nodes_only() {
        let scratch = voidport_test_host::TempDir::new("node-immutable-keys");
        let (writable, immutable) = (scratch.directory("rw"), scratch.directory("immutable"));
        let mut table = table();
        let keys = [
            NodeKey::Directory(path("/rw")),
            NodeKey::Directory(path("/immutable")),
        ];
        let [kept, given_up] = [
            (&keys[0], &writable, EffectiveMode::Rw),
            (&keys[1], &immutable, EffectiveMode::Immutable),
        ]
        .map(|(key, entry, mode)| {
            intern_promised(&mut table, key.clone(), None, |id| node_of(id, entry, mode)).0
        });

        let retired = table.give_up_immutable_keys();
        assert_eq!(
            retired.iter().map(|node| node.id).collect::<Vec<_>>(),
            [given_up.id]
        );
        let [(again, kept_interned), (_, fresh_interned)] = keys.map(|key| {
            intern_promised(&mut table, key, None, |id| {
                node_of(id, &immutable, EffectiveMode::Immutable)
            })
        });
        assert_eq!((again.id, kept_interned), (kept.id, Interned::Existing));
        assert_eq!(fresh_interned, Interned::Created);
        assert!(
            table.get(given_up.id).is_some(),
            "it remains until its forget"
        );
    }

    fn placement(at: &str) -> Placement {
        let path = path(at);
        Placement {
            backing: HostBacking::graft_root(HostTarget::new("/srv")).extend(path.components()),
            path,
        }
    }

    /// A directory node at `at`, keyed by that namespace path.
    fn directory_at(table: &mut NodeTable, scratch: &voidport_test_host::TempDir, at: &str) -> u64 {
        let entry = scratch.directory(&at.replace('/', "-"));
        let (node, _) = intern_promised(table, NodeKey::Directory(path(at)), None, |id| {
            let mut node = node_of(id, &entry, EffectiveMode::Rw);
            node.path = path(at);
            node.pin().expect("host-backed").place(placement(at));
            node
        });
        node.id
    }

    fn renamed(from: &str, to: &str) -> Move {
        let directory = HostIdentity {
            device: 0,
            inode: 0,
            kind: FileKind::Directory,
        };
        Move::renamed(directory, placement(from).backing, placement(to).backing)
            .with_placements(placement(from), placement(to))
    }

    fn keyed(table: &NodeTable, at: &str) -> Option<u64> {
        table.index.get(&NodeKey::Directory(path(at))).copied()
    }

    #[test]
    fn a_renamed_directory_moves_the_keys_beneath_it_and_an_exchange_retries_only_its_keys() {
        let scratch = voidport_test_host::TempDir::new("node-placed");
        let mut table = table();
        let working = directory_at(&mut table, &scratch, "/working");
        let sub = directory_at(&mut table, &scratch, "/working/sub");
        let other = directory_at(&mut table, &scratch, "/other");

        let first = Moves::one(renamed("/working", "/finished"));
        let room = rekey_promise(&mut table, &first);
        table.place_moved(&first, u64::MAX, room);
        assert_eq!(keyed(&table, "/finished"), Some(working));
        assert_eq!(keyed(&table, "/finished/sub"), Some(sub));
        assert_eq!(keyed(&table, "/working"), None);
        assert_eq!(table.nodes[&sub].node.path, path("/finished/sub"));
        let pin = table.nodes[&sub].node.pin().expect("host-backed").clone();
        assert_eq!(pin.placement(), placement("/finished/sub"));

        let exchange = Moves::exchange(
            renamed("/finished", "/other"),
            renamed("/other", "/finished"),
        );
        let empty = table.places().take(0).expect("zero places are free");
        table.place_moved(&exchange, u64::MAX, empty);
        assert_eq!(table.moving_keys(u64::MAX), 3);
        let needed = table.moving_keys(u64::MAX);
        let memory = Arc::clone(table.spare.memory());
        let room = memory
            .optional(|attempt| table.promise(attempt, needed))
            .expect("room to finish the exchange");
        table.finish_moved_keys(room);
        assert_eq!(keyed(&table, "/other"), Some(working));
        assert_eq!(keyed(&table, "/other/sub"), Some(sub));
        assert_eq!(keyed(&table, "/finished"), Some(other));
    }

    #[test]
    fn a_directory_renamed_over_another_takes_its_key() {
        let scratch = voidport_test_host::TempDir::new("node-placed-over");
        let mut table = table();
        let moved = directory_at(&mut table, &scratch, "/moved");
        let replaced = directory_at(&mut table, &scratch, "/replaced");

        let move_set = Moves::one(renamed("/moved", "/replaced"));
        let room = rekey_promise(&mut table, &move_set);
        table.place_moved(&move_set, u64::MAX, room);
        assert_eq!(keyed(&table, "/replaced"), Some(moved));
        assert_eq!(table.nodes[&replaced].key, Keyed::GivenUp);
        table.forget(replaced, 1);
        assert_eq!(keyed(&table, "/replaced"), Some(moved), "the key stays");
    }

    #[test]
    fn a_node_carries_the_namespace_path_it_was_reached_by() {
        let table = table();
        let root = table.get(ROOT_NODE_ID).expect("installed");
        assert_eq!(root.path, path("/"));
        assert!(root.is_directory());

        let file = file(9, "a", 1, EffectiveMode::Rw);
        assert_eq!(file.path, path("/a"));
        assert!(!file.is_directory());
    }
}

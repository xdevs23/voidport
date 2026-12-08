use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;
use voidport_memory::Refused;
use voidport_proto::attr::Attr;
use voidport_proto::ops::handshake::RemovedNames;
use voidport_rules::{DirContext, EffectiveMode, HostBacking, Name, NamespacePath, Resolution};

use super::{Change, PrivilegedView, Resolved, Session};
use crate::data::cache::Unserved;
use crate::data::delegation::OwnChange;
use crate::data::descriptor_budget::{NodePin, Pinned};
use crate::data::ino::{InoHold, Numbered};
use crate::data::node::{
    Found, GivenName, GuestName, HostName, Interned, Node, NodeBacking, NodeKey, NodeRoom,
    Placement,
};
use crate::data::unnamed::NodeFd;
use crate::host::attr::{HostAttr, NodeIdentity};
use crate::host::open::{pin_child, pin_relative};
use crate::host::{FileKind, synthesized_attr};
use crate::namespace::Namespace;

/// One name to admit, in a directory resolved against the snapshot of one
/// operation, and the room of the node it may create.
#[derive(Debug)]
pub struct Admission<'a> {
    pub namespace: &'a Namespace,
    pub privileged: &'a PrivilegedView,
    pub parent: &'a ParentDir,
    pub name: &'a Name,
    pub room: &'a mut NodeRoom,
}

/// Where the rules put a host-backed name, and under which mode.
#[derive(Debug)]
struct HostBacked {
    backing: HostBacking,
    mode: EffectiveMode,
}

#[derive(Debug)]
struct PinnedEntry {
    path: NamespacePath,
    fd: OwnedFd,
    host_path: HostBacking,
    backing: HostBacking,
    mode: EffectiveMode,
    given: Option<GivenName>,
}

/// What the stat of a host-backed name shows before anything is opened.
#[derive(Debug)]
enum Revisit {
    /// The node the session has for the file found, its lookup counted.
    Known(Resolved),
    /// The session has no node for the file found, so the name is opened and
    /// its entry admitted.
    Unseen(Unseen),
}

/// A host-backed name stat'd and not opened yet.
#[derive(Debug)]
struct Unseen {
    path: NamespacePath,
    host_path: HostBacking,
    given: Option<GivenName>,
    /// The number of the file the stat found, where it is kept, held until
    /// the node is admitted, so a memory pressure in between cannot renumber
    /// the entry.
    kept: Option<InoHold>,
}

impl Session {
    pub(super) fn lookup(
        &self,
        namespace: &Namespace,
        privileged: &PrivilegedView,
        parent: &Node,
        name: &Name,
        room: &mut NodeRoom,
    ) -> Result<Resolved, Errno> {
        let parent = ParentDir::of(namespace, parent)?;
        self.admit(Admission {
            namespace,
            privileged,
            parent: &parent,
            name,
            room,
        })
    }

    /// A lookup and every entry of a `readdirplus` reply bind the name to the
    /// node in the reply, so both resolve the name here, as the rules and the
    /// host have it now.
    ///
    /// The caller passes the snapshot, so one operation cannot resolve a rule
    /// against one snapshot and a graft against the next.
    pub fn admit(&self, admission: Admission<'_>) -> Result<Resolved, Errno> {
        let Admission {
            namespace,
            parent,
            name,
            ..
        } = admission;
        match namespace.rules().resolve(&parent.context, name) {
            Resolution::Nonexistent => Err(Errno::NOENT),
            Resolution::SynthesizedDir => {
                self.admit_synthesized(namespace, parent.context.path().child(name), admission.room)
            }
            Resolution::HostBacked { backing, mode } => {
                self.admit_host(admission, HostBacked { backing, mode })
            }
        }
    }

    /// No host syscall runs under the node table. Every other operation of the
    /// session needs it, so the lock is taken only for the table work and
    /// released before the open. An open that finds no descriptor left evicts
    /// cache slots to make room.
    fn admit_host(&self, admission: Admission<'_>, backed: HostBacked) -> Result<Resolved, Errno> {
        let site =
            admission
                .parent
                .entry_site(admission.namespace, admission.name, &backed.backing)?;
        let unseen = match self.revisit_by_stat(&admission, &site, &backed)? {
            Revisit::Known(resolved) => return Ok(resolved),
            Revisit::Unseen(unseen) => unseen,
        };
        let fd = self.budget.open_making_room(|| site.open(admission.name))?;
        self.admit_opened(admission, fd, unseen, backed)
    }

    /// The name is stat'd before anything is opened. An entry hidden by the
    /// ownership policy does not exist, and a node the session already has for
    /// the file found is used, and its lookup counted, without opening the
    /// file.
    ///
    /// Every node holds the number of its file, so only a file whose number
    /// is kept can have one, and the stat takes no place of the room. The
    /// place goes to the number of the file the open finds, also where the
    /// name was replaced in between.
    fn revisit_by_stat(
        &self,
        admission: &Admission<'_>,
        site: &EntrySite<'_>,
        backed: &HostBacked,
    ) -> Result<Revisit, Errno> {
        let Admission {
            namespace,
            privileged,
            parent,
            name,
            ..
        } = admission;
        let host = self.budget.open_making_room(|| site.stat(name))?;
        let identity = host.host_identity();
        let unseen = Unseen {
            path: parent.context.path().child(name),
            host_path: site.host_path(name, &backed.backing),
            given: self.given_name(|| {
                self.budget
                    .open_making_room(|| parent.given_name(namespace, name, &backed.backing))
            }),
            kept: self.ino.hold_known(Numbered::host(identity)),
        };
        let Some(ino) = unseen.kept.as_ref().map(InoHold::ino) else {
            return Ok(Revisit::Unseen(unseen));
        };
        let found = host.node_identity();
        let fresh = host
            .present(ino, namespace.ownership(), privileged.of(&found))
            .ok_or(Errno::NOENT)?;
        let key = NodeKey::of(&unseen.path, identity, backed.mode);
        let seen = {
            let mut nodes = self.nodes();
            let seen = nodes.revisit(
                &key,
                Some(Found {
                    identity: found,
                    at: &unseen.host_path,
                    mode: backed.mode,
                }),
            );
            if let (Some(node), Some(given)) = (&seen, &unseen.given) {
                nodes.record_name(node.id, given.clone());
            }
            seen
        };
        match seen {
            Some(node) => self
                .admit_existing(namespace, privileged, node, fresh, unseen.host_path)
                .map(Revisit::Known),
            None => Ok(Revisit::Unseen(unseen)),
        }
    }

    /// `fd` is the entry opened at the name `unseen` describes.
    fn admit_opened(
        &self,
        admission: Admission<'_>,
        fd: OwnedFd,
        unseen: Unseen,
        HostBacked { backing, mode }: HostBacked,
    ) -> Result<Resolved, Errno> {
        let Admission {
            namespace,
            privileged,
            room,
            ..
        } = admission;
        let Unseen {
            path,
            host_path,
            given,
            kept,
        } = unseen;
        let entry = PinnedEntry {
            path,
            fd,
            host_path,
            backing,
            mode,
            given,
        };
        let admitted = self.admit_pinned_in(namespace, privileged, entry, room);
        drop(kept);
        admitted
    }

    /// A new number spends the place `room` reserved for it.
    fn admit_synthesized(
        &self,
        namespace: &Namespace,
        path: NamespacePath,
        room: &mut NodeRoom,
    ) -> Result<Resolved, Errno> {
        let number = self
            .ino
            .hold(Numbered::synthesized(&self.name, &path), room.inos())?;
        let admitted = self.rebind_position();
        let (node, _) = self.nodes().intern(
            room,
            NodeKey::Directory(path.clone()),
            None,
            admitted,
            |id| Node {
                id,
                ino: number.ino(),
                path,
                backing: NodeBacking::Synthesized(Arc::new(number)),
            },
        )?;
        Ok(Resolved {
            attr: synthesized_attr(node.ino, namespace.ownership(), self.synthesized_times),
            node,
            kind: FileKind::Directory,
        })
    }

    /// The host path comes from the site, so the node reopens by the name this
    /// operation created it under, and it can still be reopened after a `link`
    /// followed by an unlink of the original name.
    pub fn admit_created(
        &self,
        site: &Site,
        parent: &Node,
        name: &Name,
        fd: OwnedFd,
        room: &mut NodeRoom,
    ) -> Result<Resolved, Errno> {
        let namespace = self.namespace();
        let privileged = self.privileged(&namespace);
        let entry = PinnedEntry {
            path: parent.path.child(name),
            fd,
            host_path: site.host_path.clone(),
            backing: site.backing.clone(),
            mode: site.mode,
            given: self.given_name(|| site.given_name().map(Some)),
        };
        self.admit_pinned_in(&namespace, &privileged, entry, room)
    }

    /// The name an entry reply gives the guest, where the guest asked for
    /// removed names. A name that cannot be read is not recorded, so its
    /// removal is not sent.
    pub(super) fn given_name(
        &self,
        read: impl FnOnce() -> Result<Option<GivenName>, Errno>,
    ) -> Option<GivenName> {
        if self.removed_names == RemovedNames::Ignored {
            return None;
        }
        read().unwrap_or_else(|errno| {
            tracing::warn!(
                %errno,
                "the host directory of a name given to the guest could not be read, so the removal of that name will not be sent"
            );
            None
        })
    }

    /// The stat of the opened entry runs before the node table is locked, and
    /// the stat of an entry the session already knows runs after the lock is
    /// released: naming a node is table work, reading attributes is host work,
    /// and the two never overlap.
    ///
    /// The cache slot is filed before the table is locked too: admitting a slot
    /// may evict another, and closing the evicted descriptor is a host syscall.
    fn admit_pinned_in(
        &self,
        namespace: &Namespace,
        privileged: &PrivilegedView,
        entry: PinnedEntry,
        room: &mut NodeRoom,
    ) -> Result<Resolved, Errno> {
        let PinnedEntry {
            path,
            fd,
            host_path,
            backing,
            mode,
            given,
        } = entry;
        let host = HostAttr::of(fd.as_fd())?;
        let identity = host.host_identity();
        let number = self.ino.hold(Numbered::host(identity), room.inos())?;
        let ino = number.ino();
        // The ownership filter runs on the entry just opened: an entry hidden
        // by the ownership policy does not exist.
        let found = host.node_identity();
        let fresh = host
            .present(ino, namespace.ownership(), privileged.of(&found))
            .ok_or(Errno::NOENT)?;
        let kind = identity.kind;
        let key = NodeKey::of(&path, identity, mode);
        let pin = self.budget.pin(
            Pinned {
                fd,
                path: path.clone(),
                backing,
                identity: found,
                host_path: host_path.clone(),
            },
            self.removed_names,
            number,
        );
        let found = Found {
            identity: found,
            at: &host_path,
            mode,
        };
        let (node, interned) = {
            let admitted = self.rebind_position();
            let mut nodes = self.nodes();
            let interned = nodes.intern(room, key, Some(found), admitted, |id| Node {
                id,
                ino,
                path,
                backing: NodeBacking::host(
                    id,
                    Arc::clone(&pin),
                    mode,
                    self.recalls(),
                    &self.leases,
                ),
            })?;
            if let Some(given) = given {
                nodes.record_name(interned.0.id, given);
            }
            interned
        };
        // An existing node is one the table has just proved refers to this very
        // entry: a key whose node referred to something else was freed, and this
        // resolution created a fresh node in its place.
        match interned {
            Interned::Created => Ok(Resolved {
                node,
                attr: fresh,
                kind,
            }),
            Interned::Existing => {
                self.admit_existing(namespace, privileged, node, fresh, host_path)
            }
        }
    }

    /// `node` is the one the table has just proved refers to the file found at
    /// `host_path`, whose attributes are `fresh`, and its lookup is counted.
    fn admit_existing(
        &self,
        namespace: &Namespace,
        privileged: &PrivilegedView,
        node: Node,
        fresh: Attr,
        host_path: HostBacking,
    ) -> Result<Resolved, Errno> {
        // The session may have had this file under another name, above all the
        // other name of a hard link, so the host path just found is the most
        // recent one of that file.
        if let Some(held) = node.pin() {
            held.with_host_paths(|paths| paths.put_first(host_path))
                .unwrap_or_else(|Refused| {
                    tracing::debug!(
                        node_id = node.id,
                        "the host refused the memory to record the host path a lookup found a node through, so a reopen of the node tries the host paths recorded before and then the namespace path"
                    );
                });
        }
        let attr = if node.is_directory() {
            // A directory is keyed by namespace path alone: the node behind it
            // may be a synthesized directory, so the reply re-stats.
            self.counted_attr(namespace, privileged, &node)?
        } else {
            // Any other node is keyed by the host identity and the effective
            // mode, and the table proved both, so the stat already taken is
            // what the node would return.
            fresh
        };
        Ok(Resolved {
            kind: node.kind(),
            node,
            attr,
        })
    }

    /// Directory-modifying enforcement lives here, so create, mkdir, symlink,
    /// link, unlink, rmdir and rename cannot drift apart:
    ///
    /// * the parent node must be writable, so a read-only graft, or a
    ///   synthesized directory, fails `EROFS`;
    /// * the name must resolve to an admitted host-backed entry, because a name
    ///   the namespace hides cannot be created or removed; that is `EACCES`;
    /// * the effective mode of the entry must be writable, so a read-only literal
    ///   rule inside a read-write graft still protects its entry.
    ///
    /// The site is always a directory descriptor plus a single component, which
    /// confines the entry-modifying syscalls, that take no resolution flags,
    /// contained.
    ///
    /// The session gives up its own delegation of the parent first, where
    /// nothing granted under it turns untrue, so the change does not wait for
    /// a recall to the guest that asked for it. The change breaks no
    /// immutable delegation of the parent or of the entry, so the site waits
    /// for their recalls instead ([`Session::start_change`]). The parent is
    /// counted before the entry at the name is read. While it is counted, no
    /// delegation of the parent is placed, and no lookup in it places one of
    /// the entry it finds
    /// ([`Delegation::acquire`](crate::data::delegation::Delegation::acquire)),
    /// so an entry that another mount or a host process puts at the name
    /// after the read gets none placed through a lookup while the operation
    /// breaks it.
    ///
    /// # Errors
    ///
    /// The refusal of the change, or the wait for the recalls.
    pub fn site(&self, parent: &Node, name: &Name) -> Result<Site, Unserved> {
        let namespace = self.namespace();
        parent.require_writable()?;
        let own_delegation = parent.delegation().cloned();
        let guest_name = GuestName {
            parent: parent.id,
            name: name.clone(),
        };
        let parent_identity = parent.identity();
        let parent = ParentDir::of(&namespace, parent)?;
        let resolution = namespace.rules().resolve(&parent.context, name);
        let Resolution::HostBacked { backing, mode } = resolution else {
            return Err(Errno::ACCESS.into());
        };
        if !mode.is_writable() {
            return Err(Errno::ROFS.into());
        }
        let path = parent.context.path().child(name);
        let (directory, directory_identity, host_path, name) =
            if let Some((directory, fd)) = parent.child_site(name, &backing, &namespace)? {
                let host_path = child_host_path(&directory, &backing, name);
                (fd, parent_identity, host_path, name.clone())
            } else {
                // A re-targeted rule names another graft. Its own root has no
                // parent inside the namespace, so it is not created or removed
                // through the directory that merely shows it.
                let Some((directory, last)) = self
                    .budget
                    .open_making_room(|| grafted_parent(&namespace, &backing))?
                else {
                    return Err(Errno::PERM.into());
                };
                let identity = HostAttr::of(directory.as_fd())?.node_identity();
                let directory = NodeFd::detached(directory);
                (directory, Some(identity), backing.clone(), last.clone())
            };
        let own_change = own_delegation.map(|delegation| delegation.give_way_to_own_change());
        let mut change = self.start_change(directory_identity)?;
        let entry = entry_identity(directory.as_fd(), &name)?;
        match self.start_change(entry) {
            Ok(counted) => change.join(counted),
            Err(postponed) => return Err(change.keep_through(postponed.into())),
        }
        Ok(Site {
            _own_change: own_change,
            change,
            entry,
            path,
            directory,
            host_path,
            name,
            guest_name,
            backing,
            mode,
        })
    }

    /// Counts `entry` into the change of `site`, unless it is the entry the
    /// site counted at its name. The operation of the site found `entry` at
    /// the name after the site read it, or made it there, and breaks a
    /// delegation of it in its syscall, or in the change of ownership and
    /// mode of an entry it made. No delegation of `entry` is placed from now
    /// on while the site lasts, so none is placed while that break waits in
    /// `__break_lease` (`fs/locks.c`), which would never break it and so wait
    /// for it forever. A delegation placed before is broken as any other.
    /// Unlike [`Session::start_change`], it recalls no immutable delegation
    /// of the entry: it only keeps new delegations from being placed.
    pub fn count_entry(&self, site: &mut Site, entry: NodeIdentity) {
        if site.entry != Some(entry) {
            site.change.count(self.leases.count_writer(entry));
        }
    }
}

/// The identity of the entry `name` of `directory`, none where no entry is.
fn entry_identity(directory: BorrowedFd<'_>, name: &Name) -> Result<Option<NodeIdentity>, Errno> {
    match HostAttr::of_child(directory, name) {
        Ok(attr) => Ok(Some(attr.node_identity())),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

#[derive(Debug)]
enum EntrySite<'a> {
    Child {
        directory: HostBacking,
        fd: NodeFd,
    },
    Grafted {
        graft: BorrowedFd<'a>,
        relative: &'a [Name],
    },
}

impl EntrySite<'_> {
    /// A child is stat'd by name, `AT_SYMLINK_NOFOLLOW`, so a name already
    /// known, or hidden with its number kept, costs no descriptor. An entry in
    /// another graft can only be reached by a contained walk, which opens it.
    fn stat(&self, name: &Name) -> Result<HostAttr, Errno> {
        match self {
            Self::Child { fd, .. } => HostAttr::of_child(fd.as_fd(), name),
            Self::Grafted { graft, relative } => {
                pin_relative(*graft, relative).and_then(|fd| HostAttr::of(fd.as_fd()))
            }
        }
        .map_err(missing_when_unreachable)
    }

    fn open(&self, name: &Name) -> Result<OwnedFd, Errno> {
        match self {
            Self::Child { fd, .. } => pin_child(fd.as_fd(), name),
            Self::Grafted { graft, relative } => pin_relative(*graft, relative),
        }
        .map_err(missing_when_unreachable)
    }

    /// A child records the recorded path of the parent plus the component.
    /// That path, not the one in the namespace, is right after a rename
    /// through a mount of another namespace: this namespace still describes
    /// the entry where its guest first found it, and the record of the parent
    /// has followed the move.
    fn host_path(&self, name: &Name, backing: &HostBacking) -> HostBacking {
        match self {
            Self::Child { directory, .. } => child_host_path(directory, backing, name),
            Self::Grafted { .. } => backing.clone(),
        }
    }
}

/// A contained walk that meets a file where a directory was (`ENOTDIR`) or a
/// symlink that leaves the graft (`EXDEV`) does not lead to an entry, the same
/// as a missing name. Any other errno, such as running out of descriptors, is
/// a failure of the server and is passed on.
fn missing_when_unreachable(errno: Errno) -> Errno {
    match errno {
        Errno::NOTDIR | Errno::XDEV => Errno::NOENT,
        other => other,
    }
}

/// Every entry-modifying syscall takes exactly this shape, which limits them to
/// one component of a contained descriptor.
#[derive(Debug)]
pub struct Site {
    /// Shares the cached descriptor of the directory node. Containment belongs
    /// to the description, so a shared descriptor is contained as a duplicate
    /// is, and a `dup` would only add a `dup` and a `close` to every mutation.
    pub directory: NodeFd,
    /// Where the guest sees the entry.
    pub path: NamespacePath,
    /// Not necessarily the name the guest used, since a re-targeted rule renames
    /// as it re-points.
    pub name: Name,
    pub guest_name: GuestName,
    pub backing: HostBacking,
    /// The whole host path of the entry once the operation has run, from which a
    /// node created here reopens. It differs from `backing` where a mount of
    /// another namespace has renamed the parent directory since the guest of
    /// this mount resolved it.
    pub host_path: HostBacking,
    pub mode: EffectiveMode,
    /// The change of the session to the parent directory, during which the
    /// session takes no delegation of it.
    _own_change: Option<OwnChange>,
    /// The change of the server to the parent and the entry, and to the
    /// entries its operation found or made at the name since
    /// ([`Session::count_entry`]), during which no immutable lease or
    /// delegation of theirs is placed.
    change: Change,
    /// The entry at the name when the site was made, which its change counts.
    entry: Option<NodeIdentity>,
}

impl Site {
    /// See [`Change::keep_through`].
    pub fn keep_change_through(self, unserved: Unserved) -> Unserved {
        self.change.keep_through(unserved)
    }

    #[must_use]
    pub fn placement(&self) -> Placement {
        Placement {
            path: self.path.clone(),
            backing: self.backing.clone(),
        }
    }

    /// # Errors
    ///
    /// The host errno of the stat of the directory.
    pub fn host_name(&self) -> Result<HostName, Errno> {
        Ok(HostName {
            directory: HostAttr::of(self.directory.as_fd())?.host_identity(),
            name: self.name.clone(),
        })
    }

    /// # Errors
    ///
    /// As [`Self::host_name`].
    pub fn given_name(&self) -> Result<GivenName, Errno> {
        Ok(GivenName {
            guest: self.guest_name.clone(),
            host: self.host_name()?,
        })
    }
}

/// The directory of an entry that a re-targeted rule puts in another graft,
/// opened from that graft, and the name of the entry in it. `None` for the
/// root of the graft.
fn grafted_parent<'a>(
    namespace: &Namespace,
    backing: &'a HostBacking,
) -> Result<Option<(OwnedFd, &'a Name)>, Errno> {
    let Some((last, leading)) = backing.relative().split_last() else {
        return Ok(None);
    };
    let graft = namespace.grafts().graft_of(backing).ok_or(Errno::NOENT)?;
    Ok(Some((pin_relative(graft, leading)?, last)))
}

/// One component below the recorded path of the directory, because that is where
/// the host really has it: the namespace still describes a directory that a
/// mount of another namespace renamed under its old name.
///
/// Where the two agree, which is almost everywhere, the backing of the
/// resolution already spells that path and is shared, not rebuilt: rebuilding
/// allocates a new list of components for every path the walk resolves.
fn child_host_path(directory: &HostBacking, backing: &HostBacking, name: &Name) -> HostBacking {
    match backing.strip_prefix(directory) {
        Some([below]) if below == name => backing.clone(),
        _ => directory.child(name),
    }
}

type PinnedDir = (HostBacking, NodeFd);

fn opened(pin: &Arc<NodePin>, namespace: &Namespace) -> Result<PinnedDir, Errno> {
    let fd = pin.descriptor(namespace)?;
    Ok((pin.first_host_path().ok_or(Errno::STALE)?, fd))
}

/// The context is derived again per operation by [`Self::of`]. The
/// slot belongs to the node and records the host location it was opened at. A
/// re-pointed graft makes them disagree, so every use of the slot goes through
/// [`Self::pinned_at`], which hands the descriptor out only while it still names
/// the directory the current policy describes. A stale slot is never reopened:
/// the caller opens the current backing from its graft instead.
#[derive(Debug)]
pub struct ParentDir {
    /// The node of the guest.
    pub id: u64,
    pub context: DirContext,
    pinned: Option<Arc<NodePin>>,
}

impl ParentDir {
    /// The context is derived from the snapshot the operation is served against,
    /// so a policy change on a directory (a graft downgraded to read-only,
    /// removed or re-pointed) affects a mounted guest at the next child lookup.
    /// The node does not change its id, its ino or its share mode. Only the
    /// policy its children are resolved under is live.
    pub fn of(namespace: &Namespace, node: &Node) -> Result<Self, Errno> {
        if !node.is_directory() {
            return Err(Errno::NOTDIR);
        }
        let context = namespace.rules().walk(&node.path).ok_or(Errno::NOENT)?;
        // The slot is taken, not the descriptor: a re-target makes the cached
        // descriptor irrelevant, and reopening a directory only to discard it
        // would turn a re-pointed graft into a spurious `ESTALE`.
        Ok(Self {
            id: node.id,
            context,
            pinned: node.pin().map(Arc::clone),
        })
    }

    /// The name of `name` in this directory, which resolved to `backing`, in
    /// the guest and on the host. `None` for the root of a graft.
    fn given_name(
        &self,
        namespace: &Namespace,
        name: &Name,
        backing: &HostBacking,
    ) -> Result<Option<GivenName>, Errno> {
        let host = if let Some(pin) = self.child_slot(name, backing) {
            HostName {
                directory: pin.identity().host_identity(),
                name: name.clone(),
            }
        } else {
            let Some((directory, last)) = grafted_parent(namespace, backing)? else {
                return Ok(None);
            };
            HostName {
                directory: HostAttr::of(directory.as_fd())?.host_identity(),
                name: last.clone(),
            }
        };
        Ok(Some(GivenName {
            guest: GuestName {
                parent: self.id,
                name: name.clone(),
            },
            host,
        }))
    }

    /// The comparison is the whole staleness check: the slot records an inode
    /// the session opened, `backing` is where the namespace puts this directory
    /// now, and a re-target makes them different directories. It runs before
    /// the descriptor is asked for, so a re-pointed graft never costs a reopen
    /// or turns one into a spurious `ESTALE`.
    pub(super) fn pinned_at(
        &self,
        backing: &HostBacking,
        namespace: &Namespace,
    ) -> Result<Option<PinnedDir>, Errno> {
        self.slot_at(backing)
            .map(|pin| opened(pin, namespace))
            .transpose()
    }

    fn slot_at(&self, backing: &HostBacking) -> Option<&Arc<NodePin>> {
        self.pinned
            .as_ref()
            .filter(|pin| pin.placement().backing == *backing)
    }

    /// The slot from which a host child of the directory named by the guest is
    /// opened, or `None` for an entry another graft has.
    fn child_slot(&self, name: &Name, backing: &HostBacking) -> Option<&Arc<NodePin>> {
        let parent_backing = self.context.backing()?;
        if backing != &parent_backing.child(name) {
            return None;
        }
        self.slot_at(parent_backing)
    }

    /// A host child of the directory named by the guest, or an entry put in
    /// another graft by a re-targeted literal rule. The two need different
    /// containment: one component off the parent descriptor, or a contained walk
    /// from the graft descriptor. Deciding it in one place stops the operations
    /// from drifting apart.
    fn entry_site<'a>(
        &self,
        namespace: &'a Namespace,
        name: &Name,
        backing: &'a HostBacking,
    ) -> Result<EntrySite<'a>, Errno> {
        match self.child_site(name, backing, namespace)? {
            Some((directory, fd)) => Ok(EntrySite::Child { directory, fd }),
            None => Ok(EntrySite::Grafted {
                graft: namespace.grafts().graft_of(backing).ok_or(Errno::NOENT)?,
                relative: backing.relative(),
            }),
        }
    }

    fn child_site(
        &self,
        name: &Name,
        backing: &HostBacking,
        namespace: &Namespace,
    ) -> Result<Option<PinnedDir>, Errno> {
        self.child_slot(name, backing)
            .map(|pin| opened(pin, namespace))
            .transpose()
    }
}

#[cfg(test)]
mod tests {
    use voidport_proto::frame::FrameKind;
    use voidport_proto::ops::recall::{
        RelinquishRequest, RelinquishResponse, RenewRequest, RenewResponse,
    };
    use voidport_proto::ops::subscribe::{SubscribeRequest, SubscribeResponse};
    use zerocopy::byteorder::little_endian::U32;

    use super::*;
    use crate::data::conn::tests::harness::{Client, Plane, Reply, parsed};
    use crate::data::ino::InoRoom;
    use crate::data::ino::tests::{NUMBER_TABLES, fill};
    use crate::data::leases::Breakable;
    use crate::data::node::ROOT_NODE_ID;
    use crate::tests::ALLOC;

    fn name(raw: &str) -> Name {
        Name::new(raw).expect("a valid name")
    }

    /// The reply to `body`, sent by `client`, read past the notifications of
    /// a subscribed connection.
    async fn answered<M: voidport_proto::message::RequestBody>(
        client: &mut Client,
        body: &M,
    ) -> Reply {
        let (request_id, request) = client.request(0, body, &[]);
        client.send(&request).await;
        loop {
            let reply = client.reply().await;
            let frame = parsed(&reply.0);
            if frame.kind() == FrameKind::Response && frame.request_id() == request_id {
                return reply;
            }
            assert_eq!(frame.kind(), FrameKind::Notification);
        }
    }

    /// A change in a directory counts a writer on the directory before its
    /// syscall breaks the delegation of the entry at its name, and that entry
    /// may be one that another mount or a host process put there after the
    /// site counted what was at the name. Another mount that held the
    /// delegation of the directory from before then looks the entry up, and
    /// the delegation it would place on it could be placed while the syscall
    /// waits in `__break_lease`, which never breaks it. So no lookup in the
    /// directory places a delegation of its entry while the change runs, and
    /// one does once the change ended.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_lookup_places_no_delegation_of_an_entry_while_a_change_runs_in_its_directory() {
        let harness = Plane::start("site-parent-written");
        // Made before the delegation of the directory is placed, whose
        // break it would be otherwise.
        let entry_path = harness.file("swapped-in", b"data");
        let (changing_client, changing_serving) = harness.mount().await;
        let changing = harness.session();
        let (mut looking_client, looking_serving) = harness.mount().await;
        let mut sessions = Vec::new();
        harness
            .plane
            .sessions()
            .walk(|session| sessions.push(Arc::clone(session)));
        let looking = sessions
            .into_iter()
            .find(|session| !Arc::ptr_eq(session, &changing))
            .expect("the second session");
        let subscribed = answered(
            &mut looking_client,
            &SubscribeRequest {
                reserved: U32::ZERO,
            },
        )
        .await;
        assert_eq!(
            Client::body::<SubscribeResponse>(&subscribed).reserved,
            U32::ZERO
        );
        let renewed = answered(&mut looking_client, &RenewRequest::default()).await;
        assert!(
            Client::body::<RenewResponse>(&renewed).window_ns.get() > 0,
            "the guest is granted a window"
        );
        let looking_tree = harness.tree(&looking).await;
        assert!(looking.granted_attr(&looking_tree).is_ok());
        assert!(
            looking_tree
                .delegation()
                .is_some_and(|delegation| delegation.held()),
            "the second mount holds the delegation of the directory"
        );
        let changing_tree = harness.tree(&changing).await;
        let lookup = async || {
            let mut room = looking.node_room().await;
            looking
                .granted_lookup(&looking_tree, &name("swapped-in"), &mut room)
                .expect("the entry is looked up")
                .value
                .expect("the entry is there")
                .node
        };

        let site = changing
            .site(&changing_tree, &name("removed"))
            .expect("a site");
        let pinned = rustix::fs::open(
            &entry_path,
            rustix::fs::OFlags::PATH,
            rustix::fs::Mode::empty(),
        )
        .expect("the entry opens by path");
        let identity = HostAttr::of(pinned.as_fd())
            .expect("the entry is stat'd")
            .node_identity();
        assert!(
            !harness.plane.leases().written(identity),
            "the site counted no writer on the entry"
        );
        let entry = lookup().await;
        let delegation = entry.delegation().expect("a file has a delegation");
        assert!(
            !delegation.held(),
            "no delegation of the entry is placed while the change runs"
        );
        drop(site);
        assert_eq!(lookup().await.id, entry.id, "the node of the entry");
        assert!(
            delegation.held(),
            "the delegation of the entry is placed once the change ended"
        );
        // The guest drops what it cached, so the stop of the plane recalls
        // nothing and waits for no window to pass.
        let relinquished = answered(
            &mut looking_client,
            &RelinquishRequest {
                reserved: U32::ZERO,
            },
        )
        .await;
        assert_eq!(
            Client::body::<RelinquishResponse>(&relinquished).reserved,
            U32::ZERO
        );
        drop((changing_client, looking_client));
        changing_serving.await.expect("the first connection ends");
        looking_serving.await.expect("the second connection ends");
    }

    /// The room has one place for a number, the map of the numbers none
    /// beyond it, and the host refuses every growth of that map. The stat of
    /// the replaced file must not spend that place, or the number of the file
    /// the open finds would need another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_name_replaced_between_its_stat_and_its_open_takes_the_one_place_of_its_room() {
        let harness = Plane::start("resolve-replaced");
        let (client, serving) = harness.mount().await;
        let session = harness.session();
        let namespace = session.namespace();
        let privileged = session.privileged(&namespace);
        let root = session.node(ROOT_NODE_ID).expect("the mount root");
        let mut graft_room = session.node_room().await;
        let graft = session
            .lookup(
                &namespace,
                &privileged,
                &root,
                &name("tree"),
                &mut graft_room,
            )
            .expect("the graft")
            .node;
        drop(graft_room);
        let parent = ParentDir::of(&namespace, &graft).expect("a directory");
        let victim = name("victim");
        drop(harness.file("victim", b"first"));
        let Resolution::HostBacked { backing, mode } =
            namespace.rules().resolve(&parent.context, &victim)
        else {
            panic!("the name is host-backed");
        };
        let backed = HostBacked { backing, mode };
        let site = parent
            .entry_site(&namespace, &victim, &backed.backing)
            .expect("a site");

        let replacement = harness.file("replacement", b"second");
        let victim_path = harness.scratch.join("tree/victim");
        let numbers = fill(&session.ino);
        let mut node_room = session.node_room().await;
        let refusal = ALLOC.refusal();
        refusal.refuse(&[NUMBER_TABLES]);
        let surplus: Vec<InoRoom> = std::iter::from_fn(|| session.ino.try_room(1)).collect();
        let admission = Admission {
            namespace: &namespace,
            privileged: &privileged,
            parent: &parent,
            name: &victim,
            room: &mut node_room,
        };
        let Revisit::Unseen(unseen) = session
            .revisit_by_stat(&admission, &site, &backed)
            .inspect_err(|_| refusal.lift())
            .expect("the first file is stat'd")
        else {
            refusal.lift();
            panic!("the session has no node for the first file");
        };
        std::fs::rename(&replacement, &victim_path)
            .inspect_err(|_| refusal.lift())
            .expect("replaced");
        let opened = site
            .open(&victim)
            .inspect_err(|_| refusal.lift())
            .expect("the second file opens");
        let resolved = session
            .admit_opened(admission, opened, unseen, backed)
            .inspect_err(|_| refusal.lift())
            .expect("the place of the room numbers the second file");
        let spent = node_room.is_spent();
        refusal.lift();
        assert_eq!(resolved.attr.size.get(), 6, "the second file is admitted");
        assert!(spent);
        assert!(refusal.refused() > 0, "the map of the numbers was full");
        drop((surplus, numbers, resolved));
        drop(client);
        serving.await.expect("the connection ends");
    }
}

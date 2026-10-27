use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;
use voidport_proto::ops::handshake::RemovedNames;
use voidport_rules::{DirContext, EffectiveMode, HostBacking, Name, NamespacePath, Resolution};

use super::{PrivilegedView, Resolved, Session};
use crate::data::descriptor_budget::{NodePin, Pinned};
use crate::data::handle::ListingEntry;
use crate::data::node::{
    Found, GivenName, GuestName, HostName, Interned, Node, NodeBacking, NodeKey, Placement,
};
use crate::data::unnamed::NodeFd;
use crate::host::attr::HostAttr;
use crate::host::open::{pin_child, pin_relative};
use crate::host::{FileKind, synthesized_attr};
use crate::namespace::Namespace;

#[derive(Debug)]
struct PinnedEntry {
    path: NamespacePath,
    fd: OwnedFd,
    host_path: HostBacking,
    backing: HostBacking,
    mode: EffectiveMode,
    given: Option<GivenName>,
}

impl Session {
    pub(super) fn lookup(
        &self,
        namespace: &Namespace,
        privileged: &PrivilegedView,
        parent: &Node,
        name: &Name,
    ) -> Result<Resolved, Errno> {
        let parent = ParentDir::of(namespace, parent)?;
        let resolution = namespace.rules().resolve(&parent.context, name);
        self.admit(namespace, privileged, &parent, name, &resolution)
    }

    /// The caller passes the snapshot, so one operation cannot resolve a rule
    /// against one snapshot and a graft against the next.
    pub fn admit(
        &self,
        namespace: &Namespace,
        privileged: &PrivilegedView,
        parent: &ParentDir,
        name: &Name,
        resolution: &Resolution,
    ) -> Result<Resolved, Errno> {
        let path = parent.context.path().child(name);
        match resolution {
            Resolution::Nonexistent => Err(Errno::NOENT),
            Resolution::SynthesizedDir => Ok(self.admit_synthesized(namespace, path)),
            Resolution::HostBacked { backing, mode } => {
                let (fd, host_path) = parent.pin_entry(namespace, name, backing)?;
                let entry = PinnedEntry {
                    path,
                    fd,
                    host_path,
                    backing: backing.clone(),
                    mode: *mode,
                    given: self.given_name(|| parent.given_name(namespace, name, backing)),
                };
                self.admit_pinned_in(namespace, privileged, entry)
            }
        }
    }

    /// For the one caller that already knows which inode the entry is:
    /// `readdirplus` over a listing stat'd once at `opendir`. A node is keyed by
    /// that identity, so an entry the session has already seen is named, and its
    /// lookup counted, without opening it again.
    ///
    /// Its attributes are read here, not carried from `opendir`: a size that
    /// was already old when the reply was built makes a following read of a
    /// file another writer is extending return a stale length.
    ///
    /// No host syscall runs under the node table. Every other operation of the
    /// session needs it, so the lock is taken for the table work of one entry
    /// and released before the open or the stat around it.
    pub fn admit_listed(
        &self,
        namespace: &Namespace,
        privileged: &PrivilegedView,
        parent: &ParentDir,
        entry: &ListingEntry,
    ) -> Result<Resolved, Errno> {
        let (Resolution::HostBacked { backing, mode }, Some(identity)) =
            (&entry.resolution, entry.identity)
        else {
            return match entry.resolution {
                Resolution::SynthesizedDir => {
                    let path = parent.context.path().child(&entry.name);
                    Ok(self.admit_synthesized(namespace, path))
                }
                _ => Err(Errno::NOENT),
            };
        };

        let key = NodeKey::listed(parent.context.path(), &entry.name, identity, *mode);
        // Bound to a `let` so the lock is released here instead of at the end
        // of the block below, which stats the host and may need the table again
        // to give the lookup back.
        //
        // The stat taken by the listing shows whether the node under that key is
        // still this entry: a directory replaced since the session opened it has
        // the same namespace path as key.
        let listed_at = parent.host_path_of(&entry.name, backing);
        let given = self.given_name(|| parent.given_name(namespace, &entry.name, backing));
        let seen = {
            let mut nodes = self.nodes();
            let seen = nodes.revisit(
                &key,
                Some(Found {
                    identity: crate::host::NodeIdentity::listed(identity),
                    at: &listed_at,
                }),
            );
            if let (Some(node), Some(given)) = (&seen, &given) {
                nodes.record_name(node.id, given.clone());
            }
            seen
        };
        if let Some(node) = seen {
            // The listing has just found the file there, as a lookup would, and
            // the stat below may need to reopen it.
            if let Some(pin) = node.pin() {
                pin.with_host_paths(|paths| paths.put_first(listed_at));
            }
            // The stat runs on the cached descriptor of the node, so the reply
            // describes the inode the session listed even if the host has since
            // put something else under that name. The lookup counted by
            // `revisit` prevents the node from being freed while the stat runs
            // unlocked.
            let attr = self.counted_attr(namespace, privileged, &node)?;
            return Ok(Resolved {
                kind: node.kind(),
                node,
                attr,
            });
        }
        let (fd, host_path) = parent.pin_entry(namespace, &entry.name, backing)?;
        let pinned = PinnedEntry {
            path: parent.context.path().child(&entry.name),
            fd,
            host_path,
            backing: backing.clone(),
            mode: *mode,
            given,
        };
        self.admit_pinned_in(namespace, privileged, pinned)
    }

    fn admit_synthesized(&self, namespace: &Namespace, path: NamespacePath) -> Resolved {
        let ino = self.ino.synthesized(&self.name, &path);
        let (node, _) = self
            .nodes()
            .intern(NodeKey::Directory(path.clone()), None, |id| Node {
                id,
                ino,
                path,
                backing: NodeBacking::Synthesized,
            });
        Resolved {
            attr: synthesized_attr(node.ino, namespace.ownership(), self.synthesized_times),
            node,
            kind: FileKind::Directory,
        }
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
        self.admit_pinned_in(&namespace, &privileged, entry)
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
        let ino = self.ino.host(identity);
        // The ownership filter runs on the entry just opened: an entry hidden
        // by the ownership policy does not exist.
        let found = host.node_identity();
        let fresh = host
            .present(ino, namespace.ownership(), privileged.of(&found))
            .ok_or(Errno::NOENT)?;
        let kind = identity.kind;
        let key = NodeKey::of(&path, identity, mode);
        let keyed_by_inode = matches!(key, NodeKey::Inode { .. });
        let pin = self.budget.pin(
            Pinned {
                fd,
                path: path.clone(),
                backing,
                identity: found,
                host_path: host_path.clone(),
            },
            self.removed_names,
        );
        let found = Found {
            identity: found,
            at: &host_path,
        };
        let (node, interned) = {
            let mut nodes = self.nodes();
            let interned = nodes.intern(key, Some(found), |id| Node {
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
            });
            if let Some(given) = given {
                nodes.record_name(interned.0.id, given);
            }
            interned
        };
        // An existing node is one the table has just proved refers to this very
        // entry: a key whose node referred to something else was freed, and this
        // resolution created a fresh node in its place.
        let (attr, kind) = match interned {
            Interned::Created => (fresh, kind),
            Interned::Existing => {
                // The session already had this entry under another name, above
                // all the other name of a hard link, so the host path just opened
                // is the most recent one of that file.
                if let Some(held) = node.pin() {
                    held.with_host_paths(|paths| paths.put_first(host_path));
                }
                if keyed_by_inode {
                    // An `NodeKey::Inode` key contains the host identity and the
                    // effective mode, and the table proved both against the node
                    // it handed back, so the stat taken above is what the node
                    // would return, one syscall earlier.
                    //
                    // This is true only for that key shape. A directory is
                    // keyed by namespace path alone: the node behind it may be
                    // a synthesized directory, or one admitted under a
                    // different mode, so the reply re-stats.
                    (fresh, kind)
                } else {
                    (
                        self.counted_attr(namespace, privileged, &node)?,
                        node.kind(),
                    )
                }
            }
        };
        Ok(Resolved { node, attr, kind })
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
    pub fn site(&self, parent: &Node, name: &Name) -> Result<Site, Errno> {
        let namespace = self.namespace();
        parent.require_writable()?;
        let guest_name = GuestName {
            parent: parent.id,
            name: name.clone(),
        };
        let parent = ParentDir::of(&namespace, parent)?;
        let resolution = namespace.rules().resolve(&parent.context, name);
        let Resolution::HostBacked { backing, mode } = resolution else {
            return Err(Errno::ACCESS);
        };
        if !mode.is_writable() {
            return Err(Errno::ROFS);
        }
        let path = parent.context.path().child(name);
        if let Some((directory, fd)) = parent.child_site(name, &backing, &namespace)? {
            return Ok(Site {
                path,
                host_path: child_host_path(&directory, &backing, name),
                directory: fd,
                name: name.clone(),
                guest_name,
                backing,
                mode,
            });
        }
        // A re-targeted rule names another graft. Its own root has no parent
        // inside the namespace, so it is not created or removed through the
        // directory that merely shows it.
        let Some((directory, last)) = grafted_parent(&namespace, &backing)? else {
            return Err(Errno::PERM);
        };
        Ok(Site {
            path,
            directory: NodeFd::detached(directory),
            host_path: backing.clone(),
            name: last.clone(),
            guest_name,
            backing,
            mode,
        })
    }
}

#[derive(Debug)]
pub(super) enum EntrySite<'a> {
    Child {
        directory: HostBacking,
        fd: NodeFd,
    },
    Grafted {
        graft: BorrowedFd<'a>,
        relative: &'a [Name],
    },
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
}

impl Site {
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

    /// A child of a host-backed directory is opened from the parent descriptor
    /// and records the recorded path of the parent plus the component. That
    /// path, not the one in the namespace, is right after a rename through a
    /// mount of another namespace: this namespace still describes the entry
    /// where its guest first found it, and the record of the parent has followed
    /// the move.
    ///
    /// A child admitted through a re-targeted literal rule belongs to another
    /// graft, so it is opened, and reopened, from the descriptor of that graft.
    fn pin_entry(
        &self,
        namespace: &Namespace,
        name: &Name,
        backing: &HostBacking,
    ) -> Result<(OwnedFd, HostBacking), Errno> {
        match self.entry_site(namespace, name, backing)? {
            EntrySite::Child { directory, fd } => Ok((
                pin_child(fd.as_fd(), name)?,
                child_host_path(&directory, backing, name),
            )),
            EntrySite::Grafted { graft, relative } => {
                Ok((pin_relative(graft, relative)?, backing.clone()))
            }
        }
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

    /// The host path at which [`Self::pin_entry`] opens the entry, without
    /// opening it.
    pub(super) fn host_path_of(&self, name: &Name, backing: &HostBacking) -> HostBacking {
        self.child_slot(name, backing)
            .and_then(|pin| pin.first_host_path())
            .map_or_else(
                || backing.clone(),
                |directory| child_host_path(&directory, backing, name),
            )
    }

    /// A host child of the directory named by the guest, or an entry put in
    /// another graft by a re-targeted literal rule. The two need different
    /// containment: one component off the parent descriptor, or a contained walk
    /// from the graft descriptor. Deciding it in one place stops the operations
    /// from drifting apart.
    pub(super) fn entry_site<'a>(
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

use std::cell::Cell;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::{Dir, OFlags};
use rustix::io::Errno;
use voidport_rules::{HostBacking, Name, Resolution};

use super::resolve::EntrySite;
use super::{ParentDir, Session, Site};
use crate::data::handle::{DirListing, ListingEntry};
use crate::data::node::{Move, Node, NodeKey};
use crate::host::HostIdentity;
use crate::host::attr::{HostAttr, NodeIdentity};
use crate::host::open::{pin_child, pin_relative, reopen};
use crate::namespace::Namespace;

/// A synthesized directory has no ids to judge.
enum Listed {
    Synthesized,
    Host(HostIdentity),
}

/// The entry at a site, opened before a removal takes its name.
#[derive(Debug)]
pub struct OpenedEntry {
    fd: OwnedFd,
    identity: NodeIdentity,
}

impl OpenedEntry {
    /// `None` for a missing entry, which the removal reports itself.
    ///
    /// # Errors
    ///
    /// The host errno of every other failed open or stat, before anything is
    /// removed.
    pub fn at(site: &Site) -> Result<Option<Self>, Errno> {
        let fd = match pin_child(site.directory.as_fd(), &site.name) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error),
        };
        let identity = HostAttr::of(fd.as_fd())?.node_identity();
        Ok(Some(Self { fd, identity }))
    }

    #[must_use]
    pub fn host_identity(&self) -> HostIdentity {
        self.identity.host_identity()
    }
}

impl Session {
    /// A host-backed directory lists the union of its host children and its
    /// literal-rule children, so a re-targeted graft appears in `ls` as well as
    /// in `stat`. Host names are consumed one at a time and only admitted
    /// entries are retained, so the memory a listing costs is the size of the
    /// listing, not of the host directory.
    ///
    /// The path descriptor of the node comes back with the listing where the
    /// listing was read through it. A synthesized directory and a re-pointed
    /// graft have none.
    pub fn materialize(&self, node: &Node) -> Result<(DirListing, Option<Arc<OwnedFd>>), Errno> {
        let namespace = self.namespace();
        let parent = ParentDir::of(&namespace, node)?;
        let keep =
            |name: &Name, resolution: &Resolution| parent.listed(&namespace, name, resolution);

        let failure = Cell::new(None);
        let mut pinned = None;
        let repinned;
        let entries = match parent.context.backing() {
            None => namespace
                .rules()
                .enumerate(&parent.context, std::iter::empty(), keep),
            Some(backing) => {
                let fd = if let Some((_, fd)) = parent.pinned_at(backing, &namespace)? {
                    let fd: &Arc<OwnedFd> = pinned.insert(fd);
                    fd.as_fd()
                } else {
                    // The cached descriptor of the node no longer names this
                    // directory: the graft was re-pointed.
                    let graft = namespace.grafts().graft_of(backing).ok_or(Errno::NOENT)?;
                    repinned = pin_relative(graft, backing.relative())?;
                    repinned.as_fd()
                };
                namespace
                    .rules()
                    .enumerate(&parent.context, host_names(fd, &failure)?, keep)
            }
        };
        // A directory the server could not finish reading has not been listed,
        // and saying otherwise would report a short listing as the whole truth.
        if let Some(error) = failure.get() {
            return Err(error);
        }
        let entries = entries
            .into_iter()
            .map(|entry| ListingEntry {
                name: entry.name,
                resolution: entry.resolution,
                identity: match entry.kept {
                    Listed::Synthesized => None,
                    Listed::Host(identity) => Some(identity),
                },
            })
            .collect();
        Ok((DirListing::new(entries), pinned))
    }

    /// A program may go on using a file whose last name the guest removes, such
    /// as its working directory, and afterwards the file cannot be reached
    /// through any path. So `entry`, the file at `site` opened before `remove`
    /// runs, goes to the node of this session for that file
    /// ([`NodePin::remove_name`](crate::data::descriptor_budget::NodePin::remove_name)).
    ///
    /// Only the node of this session: its guest kernel drops the removed name
    /// at once, so the descriptor is open only while the guest uses the node.
    pub fn remove_entry(
        &self,
        site: &Site,
        entry: Option<OpenedEntry>,
        remove: impl FnOnce() -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let Some(entry) = entry else {
            return remove();
        };
        let key = NodeKey::of(&site.path, entry.host_identity(), site.mode);
        // A statement of its own, so the table lock is released before the
        // removal.
        let pin = self.nodes().pin_at(&key, &entry.identity);
        match pin {
            Some(pin) => pin.remove_name(entry.fd, remove),
            None => remove(),
        }
    }

    /// A rename or a link through the mount moves a file the server may still
    /// be asked about by node id. Another mount of the same namespace, or
    /// another namespace grafting the same host directory, has nodes for the
    /// entry that moved, so the nodes of every mount are re-pointed, to a whole
    /// host path from a graft root. The mounts of this namespace also move the
    /// namespace paths of a renamed directory: the paths of another namespace
    /// are its own.
    ///
    /// One table at a time: the peers are taken as a snapshot and each table is
    /// locked and released in turn, so no session locks two node tables and no
    /// lock is held across the registry lock.
    ///
    /// The record store of the namespace is re-pointed here once, in one pass,
    /// so an exchange applies at most one of the moves to any record. A locator
    /// left naming the old place would drop recorded truth at the next restart.
    pub fn rebind(&self, moves: &[Move]) {
        self.records.relocate(moves);
        let rebind_in = |mount: &Self| {
            let mut nodes = mount.nodes();
            nodes.rebind_moved(moves);
            if mount.name == self.name {
                nodes.place_moved(moves);
            }
        };
        rebind_in(self);
        let Some(peers) = self.peers.upgrade() else {
            return;
        };
        for peer in peers.live() {
            if !std::ptr::eq(peer.as_ref(), self) {
                rebind_in(&peer);
            }
        }
    }
}

/// The cached descriptor is `O_PATH`, which `getdents` cannot use, so the
/// directory is reopened through `/proc/self/fd`. `.` and `..` are dropped: the
/// client kernel synthesizes them.
///
/// A directory that stops being readable part-way ends the stream and records
/// its errno in `failure`, because an iterator cannot fail, and a quietly short
/// listing would look like lost files.
fn host_names(
    fd: BorrowedFd<'_>,
    failure: &Cell<Option<Errno>>,
) -> Result<impl Iterator<Item = Name>, Errno> {
    let mut directory = Dir::new(reopen(fd, OFlags::RDONLY | OFlags::DIRECTORY)?)?;
    Ok(std::iter::from_fn(move || {
        loop {
            match directory.next()? {
                Ok(entry) => {
                    let raw = entry.file_name().to_bytes();
                    if raw != b"."
                        && raw != b".."
                        && let Ok(name) = Name::new(raw)
                    {
                        return Some(name);
                    }
                }
                Err(error) => {
                    failure.set(Some(error));
                    return None;
                }
            }
        }
    }))
}

impl ParentDir {
    /// `unmapped: hide` is decided per file, so it needs the host uid and gid. An
    /// entry that has vanished since the directory was read is dropped, because
    /// a listing that names entries a lookup cannot find is worse than a
    /// listing that is one entry short.
    ///
    /// A kept host entry carries the identity reported by the stat that judged
    /// it, which names its node when the entry is emitted.
    fn listed(
        &self,
        namespace: &Namespace,
        name: &Name,
        resolution: &Resolution,
    ) -> Option<Listed> {
        let Resolution::HostBacked { backing, .. } = resolution else {
            return Some(Listed::Synthesized);
        };
        let host = self.stat_entry(namespace, name, backing).ok()?;
        // The visibility question only: privileged bits are a presentation merge
        // and can hide nothing, so this asks with the neutral value.
        host.present(
            0,
            namespace.ownership(),
            crate::records::Privileged::Recorded(crate::records::PrivilegedBits::NONE),
        )
        .map(|_| Listed::Host(host.host_identity()))
    }

    /// A child of a host-backed directory is stat'd by name against the cached
    /// descriptor of the parent: one component, `AT_SYMLINK_NOFOLLOW`. That
    /// saves the descriptor a visibility decision would open only to close.
    ///
    /// A child admitted through a re-targeted literal rule belongs to another
    /// graft on the host, so it is stat'd by a contained walk from the
    /// descriptor of that graft.
    fn stat_entry(
        &self,
        namespace: &Namespace,
        name: &Name,
        backing: &HostBacking,
    ) -> Result<HostAttr, Errno> {
        match self.entry_site(namespace, name, backing)? {
            EntrySite::Child { fd, .. } => HostAttr::of_child(fd.as_fd(), name),
            EntrySite::Grafted { graft, relative } => {
                HostAttr::of(pin_relative(graft, relative)?.as_fd())
            }
        }
    }
}

//! The session refers to its namespace by name: every path-resolving operation
//! asks the published registry, so a control-plane change is visible to the
//! next lookup. The snapshot the handshake resolved is kept only as the
//! tombstone: once the namespace is deleted, the session still serves the
//! policy and the grafts it mounted.

mod attr;
mod bookkeeping;
mod connections;
mod dir;
mod grants;
mod rebind;
mod resolve;
mod tables;

use std::os::fd::AsFd;
use std::sync::{Arc, Mutex, Weak};

use rustix::io::Errno;
use voidport_control::NamespaceName;
use voidport_proto::attr::Attr;
use voidport_proto::ops::handshake::{Mutability, RemovedNames};
use voidport_rules::NamespacePath;

use crate::control::service::Published;
use crate::data::descriptor_budget::{DescriptorBudget, Pinned};
use crate::data::handle::HandleTable;
use voidport_memory::Places;

use crate::data::ino::{InoAllocator, InoRoom, Numbered};
use crate::data::leases::Leases;
use crate::data::listener::Transport;
use crate::data::locks::{LockSets, SynthesizedFlocks};
use crate::data::node::{Node, NodeBacking, NodeKey, NodeTable, ROOT_NODE_ID, TableRoom};
use crate::data::recall::Recalls;
use crate::data::server::{Identity, Registries};
use crate::data::sessions::Sessions;
use crate::host::attr::HostAttr;
use crate::host::open::pin_relative_no_symlinks;
use crate::host::{FileKind, SynthesizedTimes};
use crate::namespace::Namespace;
use crate::records::RecordStore;

pub use attr::{PrivilegedView, record_locators};
pub use connections::{Kept, Left, Link, Outcome};
pub use dir::{HostDirectory, OpenedEntry};
pub use grants::Change;
pub(crate) use rebind::RebindQueue;
pub use rebind::{Rebind, RekeyWanted};
pub use resolve::{Admission, ParentDir, Site};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub transport: Transport,
    pub address: String,
}

impl Peer {
    #[must_use]
    pub fn new(transport: Transport, address: impl Into<String>) -> Self {
        Self {
            transport,
            address: address.into(),
        }
    }
}

#[derive(Debug)]
pub struct MountTarget {
    pub namespace: Arc<Namespace>,
    pub records: Arc<RecordStore>,
    pub subpath: NamespacePath,
    pub removed_names: RemovedNames,
    /// Immutable only where every rule at and beneath the subpath is
    /// immutable ([`Session::mount`]).
    pub mutability: Mutability,
}

/// The memory a mount takes, reserved before it so the mount does not fail for
/// want of memory.
#[derive(Debug)]
pub struct MountRoom {
    pub tables: TableRoom,
    /// The place of the number of the mount root.
    pub root_ino: InoRoom,
}

/// Produced together: the stat that decides whether ownership policy hides an
/// entry is the same stat the reply presents.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub node: Node,
    pub attr: Attr,
    pub kind: FileKind,
}

#[derive(Debug)]
pub struct Session {
    id: u64,
    token: String,
    peer: Peer,
    subpath: NamespacePath,
    name: NamespaceName,
    namespaces: Arc<Published>,
    /// A rename through this mount moves a host entry that other mounts may hold
    /// nodes for. Weak because the registry has the strong references.
    peers: Weak<Sessions>,
    tombstone: Arc<Namespace>,
    /// Captured and not looked up per operation: the namespace snapshot is
    /// republished on every control mutation, while the store is one instance
    /// per name. A namespace deleted underneath this mount takes the registry
    /// entry, not the store a session still serving records through.
    records: Arc<RecordStore>,
    ino: Arc<InoAllocator>,
    /// Copied, not re-read, so the skeleton of a namespace never appears to
    /// change under a guest that caches attributes.
    synthesized_times: SynthesizedTimes,
    budget: Arc<DescriptorBudget>,
    removed_names: RemovedNames,
    /// An immutable session ends when the rules of its namespace change, so
    /// that the client opens it again under the new ones.
    mutability: Mutability,
    nodes: Mutex<NodeTable>,
    /// The free places of the node table.
    node_places: Places,
    handles: Mutex<HandleTable>,
    /// The free places of the handle table.
    handle_places: Places,
    connections: Mutex<connections::Connections>,
    locks: Arc<LockSets>,
    /// The free places of the lock sets.
    lock_set_places: Places,
    /// The `flock(2)` locks of the directories the namespace synthesizes,
    /// which every session of the server meets.
    synthesized_flocks: Arc<SynthesizedFlocks>,
    leases: Arc<Leases>,
    recalls: Arc<Recalls>,
}

impl Session {
    /// The subpath walk is followed by a host walk that follows no symlink at
    /// all: a symlink in a mount subpath is a mount error, not a redirection.
    ///
    /// No node or handle id this session hands out was ever used by another
    /// session or by another lifetime of this server (see
    /// [`crate::data::ids`]). The mount root is the one exemption: it is node
    /// id 1 in every session, so the walk of a reconnecting client from the
    /// root heals instead of aliasing.
    ///
    /// The mount root holds its ino as every node does, until the session
    /// ends. A new number for it spends the place reserved in `room`. An open
    /// that finds no descriptor left evicts cache slots to make room.
    ///
    /// A session beneath which nothing changes is opened only where the
    /// subpath exists and every rule that reaches beneath it says so
    /// (`EINVAL` otherwise),
    /// and only while the mount table is watched (`EOPNOTSUPP` otherwise),
    /// since a mount on the host changes what the guest keeps without
    /// breaking anything.
    pub fn mount(
        id: u64,
        token: String,
        peer: Peer,
        registries: Registries,
        target: MountTarget,
        identity: Identity,
        room: MountRoom,
    ) -> Result<Self, Errno> {
        let MountRoom {
            tables,
            mut root_ino,
        } = room;
        let context = target
            .namespace
            .rules()
            .walk(&target.subpath)
            .ok_or(Errno::NOENT)?;
        let recalls = Recalls::new();
        let handles = HandleTable::new(identity.generations.space(), tables.memory());
        let locks = Arc::new(LockSets::new(tables.memory()));
        let mut nodes = NodeTable::new(
            tables,
            identity.generations.space(),
            Arc::clone(&identity.releases),
        );
        install_mount_root(
            &mut nodes,
            &context,
            &target,
            &identity,
            &registries,
            &recalls,
            &mut root_ino,
        )?;
        if target.mutability == Mutability::Immutable {
            if !target.namespace.rules().is_immutable_at(&target.subpath) {
                return Err(Errno::INVAL);
            }
            if !registries.leases.mounts_watched() {
                return Err(Errno::OPNOTSUPP);
            }
        }
        Ok(Self {
            id,
            token,
            peer,
            subpath: target.subpath,
            name: target.namespace.name().clone(),
            namespaces: registries.namespaces,
            peers: registries.peers,
            tombstone: target.namespace,
            records: target.records,
            ino: identity.ino,
            synthesized_times: identity.synthesized_times,
            budget: identity.budget,
            removed_names: target.removed_names,
            mutability: target.mutability,
            node_places: nodes.places(),
            nodes: Mutex::new(nodes),
            handle_places: handles.places(),
            handles: Mutex::new(handles),
            connections: Mutex::default(),
            lock_set_places: locks.places(),
            locks,
            synthesized_flocks: registries.synthesized_flocks,
            leases: registries.leases,
            recalls,
        })
    }
}

fn install_mount_root(
    nodes: &mut NodeTable,
    context: &voidport_rules::DirContext,
    target: &MountTarget,
    identity: &Identity,
    registries: &Registries,
    recalls: &Arc<Recalls>,
    root_ino: &mut InoRoom,
) -> Result<(), Errno> {
    match context.state() {
        voidport_rules::DirState::Synthesized => {
            let numbered = Numbered::synthesized(target.namespace.name(), context.path());
            let number = identity.ino.hold(numbered, root_ino)?;
            nodes.install_root(
                NodeKey::Directory(context.path().clone()),
                number.ino(),
                context.path().clone(),
                NodeBacking::Synthesized(Arc::new(number)),
            );
        }
        voidport_rules::DirState::HostBacked { backing, mode } => {
            let graft = target
                .namespace
                .grafts()
                .graft_of(backing)
                .ok_or(Errno::NOENT)?;
            let fd = identity
                .budget
                .open_making_room(|| pin_relative_no_symlinks(graft, backing.relative()))?;
            let host = HostAttr::of(fd.as_fd())?;
            if !host.kind().is_directory() {
                return Err(Errno::NOTDIR);
            }
            let number = identity
                .ino
                .hold(Numbered::host(host.host_identity()), root_ino)?;
            let ino = number.ino();
            // The mount root must be presentable: a root the ownership
            // policy hides is a namespace the guest cannot see into.
            let privileged = if target.namespace.privileged_bits() {
                crate::records::Privileged::Recorded(
                    target.records.records().bits(&host.node_identity()),
                )
            } else {
                crate::records::Privileged::Masked
            };
            if host
                .present(ino, target.namespace.ownership(), privileged)
                .is_none()
            {
                return Err(Errno::NOENT);
            }
            // The mount root has no ancestor inside the namespace, so it
            // reopens by descending from its graft.
            let pin = identity.budget.pin(
                Pinned {
                    fd,
                    path: context.path().clone(),
                    backing: backing.clone(),
                    identity: host.node_identity(),
                    host_path: backing.clone(),
                },
                target.removed_names,
                number,
            );
            nodes.install_root(
                NodeKey::Directory(context.path().clone()),
                ino,
                context.path().clone(),
                NodeBacking::host(ROOT_NODE_ID, pin, *mode, recalls, &registries.leases),
            );
        }
    }
    Ok(())
}

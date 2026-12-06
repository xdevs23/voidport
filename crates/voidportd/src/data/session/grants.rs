//! A reply grants the guest the attributes of a node, or the name of an entry,
//! only where they were read after the delegations that cover them were taken
//! ([`crate::data::delegation`]), while the namespace they were presented
//! under is still the published one and the mount table has not changed.

use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;

use rustix::fs::StatVfsMountFlags;
use rustix::io::Errno;
use voidport_proto::attr::Attr;
use voidport_proto::ops::recall::{Granted, Grants};
use voidport_rules::Name;

use super::{PrivilegedView, Resolved, Session};
use crate::data::delegation::{Delegation, Grant, Holding, Under, grant_under};
use crate::data::host_paths::HostPaths;
use crate::data::node::{Node, NodeRoom};
use crate::data::unnamed::NodeFd;
use crate::host::attr::{HostAttr, NodeIdentity};
use crate::namespace::Namespace;
use crate::records::{HostLocator, PrivilegedBits};

impl Session {
    /// A host read changes the access time without breaking a delegation, so
    /// attributes are granted only where the host mount updates none.
    pub fn granted_attr(&self, node: &Node) -> Result<Granted<Attr>, Errno> {
        let namespace = self.namespace();
        let held = self.take_delegation(&namespace, node);
        // Read after the delegation is held: a change of the records after
        // this read recalls the grant.
        let privileged = self.privileged(&namespace);
        let attr = self.attr_in(&namespace, &privileged, node)?;
        let grants = match held {
            Some(held) if updates_no_access_times(held.pinned.as_fd()) => self.grant(
                Grants::ATTRIBUTES,
                &namespace,
                held.mounts,
                &[held.under(Grant::Attributes)],
            ),
            _ => Grants::NONE,
        };
        Ok(Granted {
            value: attr,
            grants,
        })
    }

    pub fn granted_lookup(
        &self,
        parent: &Node,
        name: &Name,
        room: &mut NodeRoom,
    ) -> Result<Granted<Resolved>, Errno> {
        let namespace = self.namespace();
        let directory = self.take_delegation(&namespace, parent);
        let privileged = self.privileged(&namespace);
        let resolved = self.lookup(&namespace, &privileged, parent, name, room)?;
        let grants = directory.map_or(Grants::NONE, |directory| {
            self.name_grant(&namespace, &privileged, &directory, name, &resolved.node)
        });
        Ok(Granted {
            value: resolved,
            grants,
        })
    }

    /// The delegation of the entry covers the account that owns it, which the
    /// ownership policy may hide the entry by, so the entry is read again
    /// once its delegation is held.
    fn name_grant(
        &self,
        namespace: &Arc<Namespace>,
        privileged: &PrivilegedView,
        directory: &Held,
        name: &Name,
        entry: &Node,
    ) -> Grants {
        let Some(child) = self.take_delegation(namespace, entry) else {
            return Grants::NONE;
        };
        let named = entry
            .identity()
            .is_some_and(|identity| names(directory.pinned.as_fd(), name, identity));
        let shown = self.attr_in(namespace, privileged, entry).is_ok();
        if !(named && shown) {
            return Grants::NONE;
        }
        let entry_name = Grant::EntryName {
            of_a_directory: entry.is_directory(),
        };
        self.grant(
            Grants::NAMES,
            namespace,
            directory.mounts,
            &[directory.under(entry_name), child.under(Grant::OwnName)],
        )
    }

    /// `grants` as the reply grants them, when every one of `under` is
    /// recorded.
    fn grant(
        &self,
        grants: Grants,
        namespace: &Arc<Namespace>,
        mounts: u64,
        under: &[Under<'_>],
    ) -> Grants {
        let granted = grant_under(under, || {
            self.unchanged(namespace) && self.leases.mounts_settled(mounts)
        });
        if granted { grants } else { Grants::NONE }
    }

    /// A change of the rules, the ownership or the grafts may change what the
    /// guest was shown under a grant.
    pub fn recall_grants(&self) {
        let delegations = self.nodes().delegations();
        for delegation in delegations {
            delegation.recall();
        }
    }

    /// The records contain the privileged bits of the entry, which every
    /// session shows and no delegation covers, so a change of them recalls the
    /// grants of the entry in every session.
    pub(super) fn assign_record(
        &self,
        identity: NodeIdentity,
        locators: HostPaths<HostLocator>,
        bits: PrivilegedBits,
    ) {
        if self.records.assign(identity, locators, bits) {
            self.leases.recall_delegations(identity);
        }
    }

    fn take_delegation(&self, namespace: &Namespace, node: &Node) -> Option<Held> {
        let delegation = node.delegation()?;
        let pinned = node.descriptor(namespace).ok()??;
        let holding = delegation.acquire(pinned.as_fd())?;
        Some(Held {
            delegation: Arc::clone(delegation),
            holding,
            pinned,
            mounts: self.leases.mount_changes(),
        })
    }

    /// Whether `namespace` is still the published one, so that what was
    /// presented under it is what the guest would be shown now.
    fn unchanged(&self, namespace: &Arc<Namespace>) -> bool {
        Arc::ptr_eq(namespace, &self.namespace())
    }
}

/// A delegation held for a request in `holding`, the descriptor it was taken
/// on, and the changes of the mount table seen once it was held.
struct Held {
    delegation: Arc<Delegation>,
    holding: Holding,
    pinned: NodeFd,
    mounts: u64,
}

impl Held {
    fn under(&self, grant: Grant) -> Under<'_> {
        Under {
            delegation: &self.delegation,
            holding: self.holding,
            grant,
        }
    }
}

/// Whether `name` in `directory` is the entry `identity`. An entry that
/// another graft shows under the name never is, and the delegation of
/// `directory` does not cover it.
fn names(directory: BorrowedFd<'_>, name: &Name, identity: NodeIdentity) -> bool {
    HostAttr::of_child(directory, name).is_ok_and(|found| identity.matches(&found.node_identity()))
}

fn updates_no_access_times(pinned: BorrowedFd<'_>) -> bool {
    rustix::fs::fstatvfs(pinned)
        .is_ok_and(|mount| mount.f_flag.contains(StatVfsMountFlags::NOATIME))
}

#[cfg(test)]
mod tests {
    use rustix::fs::{Mode, OFlags};
    use voidport_test_host::TempDir;

    use super::*;

    #[test]
    fn a_name_is_granted_only_for_the_entry_the_directory_has_under_it() {
        let scratch = TempDir::new("grant-names");
        let identity = |name: &str| {
            let pinned =
                rustix::fs::open(scratch.write(name, b"data"), OFlags::PATH, Mode::empty())
                    .expect("the file opens by path");
            HostAttr::of(pinned.as_fd())
                .expect("stattable")
                .node_identity()
        };
        let (shown, grafted) = (identity("shown"), identity("grafted"));
        let directory = rustix::fs::open(scratch.join(""), OFlags::PATH, Mode::empty())
            .expect("the directory opens by path");
        let name = Name::new("shown").expect("a name");

        assert!(names(directory.as_fd(), &name, shown));
        assert!(
            !names(directory.as_fd(), &name, grafted),
            "the entry of another graft is not in this directory"
        );
    }
}

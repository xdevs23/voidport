//! A reply grants the guest the attributes of a node, or the name of an entry,
//! only where they were read after the delegations that cover them were taken
//! ([`crate::data::delegation`]), while the namespace they were presented
//! under is still the published one and the mount table has not changed.

use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;

use rustix::fs::StatVfsMountFlags;
use rustix::io::Errno;
use voidport_proto::attr::Attr;
use voidport_proto::ops::handshake::Mutability;
use voidport_proto::ops::recall::{Granted, Grants};
use voidport_rules::{EffectiveMode, Name};

use super::{PrivilegedView, Resolved, Session};
use crate::data::cache::{Postponed, Unserved};
use crate::data::delegation::{Delegation, Grant, Holding, Under, grant_under};
use crate::data::host_paths::HostPaths;
use crate::data::leases::Writer;
use crate::data::node::{Node, NodeRoom};
use crate::data::unnamed::NodeFd;
use crate::host::attr::{HostAttr, NodeIdentity};
use crate::namespace::Namespace;
use crate::records::{HostLocator, PrivilegedBits};

impl Session {
    /// A host read changes the access time without breaking a delegation, so
    /// attributes are granted only where the host mount updates none, or where
    /// the rule that admitted the node is immutable and the access time the
    /// guest keeps is the one it was shown.
    pub fn granted_attr(&self, node: &Node) -> Result<Granted<Attr>, Errno> {
        let namespace = self.namespace();
        let held = self.take_delegation(&namespace, node, None);
        // Read after the delegation is held: a change of the records after
        // this read recalls the grant.
        let privileged = self.privileged(&namespace);
        let attr = self.attr_in(&namespace, &privileged, node)?;
        let grants = match held {
            Some(held)
                if node.mode().is_some_and(EffectiveMode::is_immutable)
                    || updates_no_access_times(held.pinned.as_fd()) =>
            {
                self.grant(
                    Grants::ATTRIBUTES,
                    &namespace,
                    held.mounts,
                    &[held.under(Grant::Attributes)],
                )
            }
            _ => Grants::NONE,
        };
        Ok(Granted {
            value: attr,
            grants,
        })
    }

    /// The entry of `name` in `parent`, none for a name without one in an
    /// immutable session, which is answered with the grant of the absence
    /// under the delegation of the directory. A session that is not
    /// immutable fails with `ENOENT` for it.
    pub fn granted_lookup(
        &self,
        parent: &Node,
        name: &Name,
        room: &mut NodeRoom,
    ) -> Result<Granted<Option<Resolved>>, Errno> {
        let namespace = self.namespace();
        let directory = self.take_delegation(&namespace, parent, None);
        let privileged = self.privileged(&namespace);
        match self.lookup(&namespace, &privileged, parent, name, room) {
            Ok(resolved) => {
                let grants = directory.map_or(Grants::NONE, |directory| {
                    self.name_grant(
                        &namespace,
                        &privileged,
                        parent,
                        &directory,
                        name,
                        &resolved.node,
                    )
                });
                Ok(Granted {
                    value: Some(resolved),
                    grants,
                })
            }
            Err(Errno::NOENT) if self.mutability() == Mutability::Immutable => {
                let grants = directory.map_or(Grants::NONE, |directory| {
                    self.grant(
                        Grants::NAMES,
                        &namespace,
                        directory.mounts,
                        &[directory.under(Grant::Absence)],
                    )
                });
                Ok(Granted {
                    value: None,
                    grants,
                })
            }
            Err(errno) => Err(errno),
        }
    }

    /// The delegation of the entry covers the account that owns it, which the
    /// ownership policy may hide the entry by, so the entry is read again
    /// once its delegation is held. It is not taken while a change of the
    /// server runs in `parent` ([`Delegation::acquire`]).
    fn name_grant(
        &self,
        namespace: &Arc<Namespace>,
        privileged: &PrivilegedView,
        parent: &Node,
        directory: &Held,
        name: &Name,
        entry: &Node,
    ) -> Grants {
        let Some(child) = self.take_delegation(namespace, entry, parent.identity()) else {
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

    /// The rules of the namespace were replaced, which may change what the
    /// guest was shown under a grant, and which files are immutable. Every
    /// node admitted under an immutable rule gives up its key, so a lookup
    /// makes a node under the rules now, and its pages and grants are
    /// recalled, since nothing on the host would recall them once a rule lets
    /// the file change.
    pub fn rules_replaced(&self) {
        let given_up = self.nodes().give_up_immutable_keys();
        for node in given_up {
            node.retire_cache();
            if let Some(delegation) = node.delegation() {
                delegation.retire();
            }
        }
        self.recall_grants();
    }

    /// A change of the rules, the ownership or the grafts may change what the
    /// guest was shown under a grant.
    pub fn recall_grants(&self) {
        let delegations = self.nodes().delegations();
        for delegation in delegations {
            delegation.recall();
        }
    }

    /// Starts a change of the server to the host files of `identities`. The
    /// change breaks no immutable delegation of theirs, so the grants of every
    /// session under those are recalled first, and the change reaches the host
    /// once the recalls ended. No immutable lease or delegation of the files
    /// is placed until the returned change is dropped.
    ///
    /// # Errors
    ///
    /// The wait for the recalls, which counts the change meanwhile.
    pub fn start_change(
        &self,
        identities: impl IntoIterator<Item = NodeIdentity>,
    ) -> Result<Change, Postponed> {
        let mut writers = Vec::new();
        let mut recalling = Vec::new();
        for identity in identities {
            writers.push(self.leases.count_writer(identity));
            recalling.extend(self.leases.recall_immutable_delegations(identity));
        }
        if recalling.is_empty() {
            Ok(Change { writers })
        } else {
            Err(Postponed::recalls(recalling, writers))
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

    /// The delegation of `node`, looked up in the directory `parent` where
    /// that is known ([`Delegation::acquire`]).
    fn take_delegation(
        &self,
        namespace: &Namespace,
        node: &Node,
        parent: Option<NodeIdentity>,
    ) -> Option<Held> {
        let delegation = node.delegation()?;
        let pinned = node.descriptor(namespace).ok()??;
        let holding = delegation.acquire(pinned.as_fd(), parent)?;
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
    use voidport_control::ShareMode;
    use voidport_test_host::TempDir;

    use super::*;
    use crate::data::conn::tests::harness::Plane;

    /// A file looked up but never opened does not have a page cache, and a
    /// change of the rules retires the file without making one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rule_change_retires_an_unopened_immutable_file_without_making_a_page_cache() {
        let plane = Plane::with_tree_mode("grants-retire-unopened", ShareMode::Immutable);
        drop(plane.file("inner", b"x"));
        let (client, serving) = plane.mount().await;
        let session = plane.session();
        let tree = plane.tree(&session).await;
        let mut node_room = session.node_room().await;
        let inner = session
            .granted_lookup(&tree, &Name::new("inner").expect("a name"), &mut node_room)
            .expect("the file is looked up")
            .value
            .expect("the file is there")
            .node;
        assert!(inner.mode().is_some_and(EffectiveMode::is_immutable));

        session.rules_replaced();

        assert!(inner.cache().is_none(), "no page cache was made");
        let given_up = session
            .node(inner.id)
            .expect("the node remains until its forget");
        assert!(
            given_up.cache().is_none(),
            "no clone has a page cache either"
        );
        drop(client);
        serving.await.expect("the connection ended");
    }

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

/// A change of the server to host files, which no immutable lease or
/// delegation of theirs shows from before while it runs
/// ([`Session::start_change`]).
#[derive(Debug)]
#[must_use = "the change ends once dropped"]
pub struct Change {
    writers: Vec<Writer>,
}

impl Change {
    /// The change goes on to the files of `other` as well.
    pub(super) fn join(&mut self, other: Self) {
        self.writers.extend(other.writers);
    }

    /// The change goes on to the file `writer` counts.
    pub(super) fn count(&mut self, writer: Writer) {
        self.writers.push(writer);
    }

    /// A request that waits keeps the change counted meanwhile, so that it
    /// runs again with no immutable lease or delegation placed since.
    pub fn keep_through(self, unserved: Unserved) -> Unserved {
        match unserved {
            Unserved::Postponed(postponed) => Unserved::Postponed(postponed.counting(self.writers)),
            failed @ Unserved::Failed(_) => failed,
        }
    }
}

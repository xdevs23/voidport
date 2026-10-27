//! A removed name stays recorded until its node is dropped, so a new route of
//! the session sends it again, since a notice taken off for an earlier route
//! may never have reached the guest.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use voidport_rules::Name;

use crate::data::unnamed::Unnamed;
use crate::host::HostIdentity;
use crate::host::attr::NodeIdentity;

/// `name` in the directory node `parent`, as the guest has it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuestName {
    pub parent: u64,
    pub name: Name,
}

/// `name` in the host directory `directory`, where the host has the entry.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct HostName {
    pub directory: HostIdentity,
    pub name: Name,
}

/// A name an entry reply gave the guest.
#[derive(Clone, Debug)]
pub struct GivenName {
    pub guest: GuestName,
    pub host: HostName,
}

/// What a removal left of a file.
#[derive(Debug)]
pub enum Removal {
    /// The file has a name left, and only `name` is gone.
    Named { file: NodeIdentity, name: HostName },
    /// The file has no name left.
    Unnamed(Arc<Unnamed>),
}

impl Removal {
    #[must_use]
    pub fn file(&self) -> NodeIdentity {
        match self {
            Self::Named { file, .. } => *file,
            Self::Unnamed(unnamed) => unnamed.file(),
        }
    }
}

/// Which of the names of a node a removal took.
#[derive(Clone, Copy, Debug)]
pub(super) enum Gone<'a> {
    One(&'a HostName),
    All,
}

impl Gone<'_> {
    fn covers(self, host: &HostName) -> bool {
        match self {
            Self::One(gone) => gone == host,
            Self::All => true,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct Names {
    of_node: HashMap<u64, NodeNames>,
    /// Also a node that gave its key up, by device and inode.
    nodes_of_file: HashMap<(u64, u64), Vec<u64>>,
    /// The removed names not sent on the current route, in the order of
    /// their removal.
    owed: BTreeMap<u64, GuestName>,
    removals: u64,
}

#[derive(Debug, Default)]
struct NodeNames {
    /// Ordered, so that the names one removal takes are owed in one order.
    given: BTreeMap<GuestName, HostName>,
    /// Each with the order of its removal.
    removed: HashMap<GuestName, u64>,
}

impl Names {
    pub(super) fn insert(&mut self, id: u64, file: NodeIdentity) {
        self.nodes_of_file
            .entry((file.device, file.inode))
            .or_default()
            .push(id);
    }

    pub(super) fn remove(&mut self, id: u64, file: Option<NodeIdentity>) {
        if let Some(file) = file
            && let Entry::Occupied(mut nodes) = self.nodes_of_file.entry((file.device, file.inode))
        {
            nodes.get_mut().retain(|node| *node != id);
            if nodes.get().is_empty() {
                let _last = nodes.remove();
            }
        }
        if let Some(names) = self.of_node.remove(&id) {
            for removal in names.removed.values() {
                let _sent_or_owed = self.owed.remove(removal);
            }
        }
    }

    /// A name given again is no longer owed.
    pub(super) fn record(&mut self, id: u64, given: GivenName) {
        let names = self.of_node.entry(id).or_default();
        if let Some(removal) = names.removed.remove(&given.guest) {
            let _sent_or_owed = self.owed.remove(&removal);
        }
        let _given_before = names.given.insert(given.guest, given.host);
    }

    /// The node of `file` that the guest had at `from` it now has at `to`.
    pub(super) fn moved(&mut self, file: (u64, u64), from: &GuestName, to: GivenName) {
        let Some(nodes) = self.nodes_of_file.get(&file) else {
            return;
        };
        for id in nodes {
            if let Some(names) = self.of_node.get_mut(id)
                && names.given.remove(from).is_some()
            {
                let _given_before = names.given.insert(to.guest, to.host);
                return;
            }
        }
    }

    pub(super) fn nodes_of(&self, file: &NodeIdentity) -> Vec<u64> {
        self.nodes_of_file
            .get(&(file.device, file.inode))
            .cloned()
            .unwrap_or_default()
    }

    /// `except` is the name the guest of the removal dropped itself. Whether a
    /// name is owed.
    pub(super) fn remove_names(
        &mut self,
        id: u64,
        gone: Gone<'_>,
        except: Option<&GuestName>,
    ) -> bool {
        let Some(names) = self.of_node.get_mut(&id) else {
            return false;
        };
        let removed: Vec<GuestName> = names
            .given
            .iter()
            .filter(|(_, host)| gone.covers(host))
            .map(|(guest, _)| guest.clone())
            .collect();
        let mut owed = false;
        for guest in removed {
            let _host = names.given.remove(&guest);
            if Some(&guest) == except {
                continue;
            }
            self.removals += 1;
            let _removed_before = names.removed.insert(guest.clone(), self.removals);
            let _new = self.owed.insert(self.removals, guest);
            owed = true;
        }
        owed
    }

    pub(super) fn next_owed(&mut self) -> Option<GuestName> {
        self.owed.pop_first().map(|(_, guest)| guest)
    }

    pub(super) fn owes(&self) -> bool {
        !self.owed.is_empty()
    }

    /// Every removed name is owed again, in the order of its removal.
    pub(super) fn owe_again(&mut self) -> bool {
        self.owed = self
            .of_node
            .values()
            .flat_map(|names| {
                names
                    .removed
                    .iter()
                    .map(|(guest, removal)| (*removal, guest.clone()))
            })
            .collect();
        self.owes()
    }

    pub(super) fn shrink_to_fit(&mut self) {
        self.of_node.shrink_to_fit();
        self.nodes_of_file.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::FileKind;

    const FILE: NodeIdentity = NodeIdentity {
        device: 1,
        inode: 2,
        kind: FileKind::Regular,
        birth: None,
    };

    const DIRECTORY: HostIdentity = HostIdentity {
        device: 1,
        inode: 3,
        kind: FileKind::Directory,
    };

    fn name(raw: &str) -> Name {
        Name::new(raw).expect("valid name")
    }

    fn given(parent: u64, raw: &str) -> GivenName {
        GivenName {
            guest: GuestName {
                parent,
                name: name(raw),
            },
            host: HostName {
                directory: DIRECTORY,
                name: name(raw),
            },
        }
    }

    fn owed(names: &mut Names) -> Vec<GuestName> {
        std::iter::from_fn(|| names.next_owed()).collect()
    }

    #[test]
    fn a_removal_owes_the_names_it_took_except_the_one_its_guest_removed() {
        let mut names = Names::default();
        names.insert(7, FILE);
        for given in [given(1, "kept"), given(1, "removed"), given(4, "removed")] {
            names.record(7, given);
        }
        let removed = given(1, "removed");
        let gone = Gone::One(&removed.host);
        assert!(names.remove_names(7, gone, Some(&removed.guest)));
        assert_eq!(owed(&mut names), [given(4, "removed").guest]);

        assert!(names.remove_names(7, Gone::All, None));
        assert_eq!(owed(&mut names), [given(1, "kept").guest]);
    }

    #[test]
    fn removed_names_are_owed_again_in_their_order_until_the_node_is_dropped() {
        let mut names = Names::default();
        names.insert(7, FILE);
        names.record(7, given(1, "b"));
        names.record(7, given(1, "a"));
        assert!(names.remove_names(7, Gone::All, None));
        let first = owed(&mut names);
        assert_eq!(first, [given(1, "a").guest, given(1, "b").guest]);

        assert!(names.owe_again());
        assert_eq!(owed(&mut names), first);
        names.record(7, given(1, "a"));
        assert!(names.owe_again(), "a name given again is no longer owed");
        assert_eq!(owed(&mut names), [given(1, "b").guest]);

        names.remove(7, Some(FILE));
        assert!(!names.owe_again());
        assert!(names.nodes_of(&FILE).is_empty());
    }

    #[test]
    fn a_moved_name_is_the_one_a_later_removal_takes() {
        let mut names = Names::default();
        names.insert(7, FILE);
        names.record(7, given(1, "old"));
        names.moved(
            (FILE.device, FILE.inode),
            &given(1, "old").guest,
            given(1, "new"),
        );
        let removed = given(1, "new");
        assert!(names.remove_names(7, Gone::One(&removed.host), None));
        assert_eq!(owed(&mut names), [removed.guest]);
    }
}

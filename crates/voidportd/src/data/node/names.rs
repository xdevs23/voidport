//! A removed name stays recorded until its node is dropped, so a new route of
//! the session sends it again, since a notice taken off for an earlier route
//! may never have reached the guest.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use voidport_memory::{Attempt, Refused, Room as _};
use voidport_rules::Name;

use super::shrunk;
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
    /// Every node of a file, also one that gave its key up.
    of_node: HashMap<u64, NodeNames>,
    /// The nodes of each file, by device and inode.
    of_file: HashMap<(u64, u64), FileNodes>,
    /// The removed names not sent on the current route, in the order of
    /// their removal.
    owed: BTreeMap<u64, GuestName>,
    removals: u64,
}

#[derive(Debug, Default)]
struct NodeNames {
    /// A removal marks the name in place, so a removal does not allocate.
    given: GivenNames,
    /// The node of the same file added after this one.
    next_of_file: Option<u64>,
}

/// The names of one node, ordered, so that the names one removal covers are
/// owed in one order. Most files have one name, which the node stores without
/// a separate allocation.
#[derive(Debug, Default)]
enum GivenNames {
    #[default]
    None,
    One(GuestName, Given),
    Many(BTreeMap<GuestName, Given>),
}

impl GivenNames {
    /// The name given before under `guest`, which `given` replaces.
    fn insert(&mut self, guest: GuestName, given: Given) -> Option<Given> {
        let (names, earlier) = match std::mem::take(self) {
            Self::None => (Self::One(guest, given), None),
            Self::One(held, earlier) if held == guest => (Self::One(held, given), Some(earlier)),
            // `BTreeMap::from` allocates infallibly, so a refusal aborts the
            // process.
            Self::One(held, other) => (
                Self::Many(BTreeMap::from([(held, other), (guest, given)])),
                None,
            ),
            Self::Many(mut names) => {
                let earlier = names.insert(guest, given);
                (Self::Many(names), earlier)
            }
        };
        *self = names;
        earlier
    }

    fn get(&self, guest: &GuestName) -> Option<&Given> {
        match self {
            Self::None => None,
            Self::One(held, given) => (held == guest).then_some(given),
            Self::Many(names) => names.get(guest),
        }
    }

    fn remove(&mut self, guest: &GuestName) -> Option<Given> {
        let (names, removed) = match std::mem::take(self) {
            Self::One(held, given) if held == *guest => (Self::None, Some(given)),
            Self::Many(mut names) => {
                let removed = names.remove(guest);
                (Self::fewer(names), removed)
            }
            unchanged => (unchanged, None),
        };
        *self = names;
        removed
    }

    /// Drops the map once at most one name is left.
    fn fewer(mut names: BTreeMap<GuestName, Given>) -> Self {
        if names.len() > 1 {
            return Self::Many(names);
        }
        names
            .pop_first()
            .map_or(Self::None, |(guest, given)| Self::One(guest, given))
    }

    fn iter(&self) -> impl Iterator<Item = (&GuestName, &Given)> {
        let (one, many) = match self {
            Self::None => (None, None),
            Self::One(guest, given) => (Some((guest, given)), None),
            Self::Many(names) => (None, Some(names.iter())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    fn iter_mut(&mut self) -> impl Iterator<Item = (&GuestName, &mut Given)> {
        let (one, many) = match self {
            Self::None => (None, None),
            Self::One(guest, given) => (Some((&*guest, given)), None),
            Self::Many(names) => (None, Some(names.iter_mut())),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }
}

#[derive(Debug)]
enum Given {
    /// Where the host has the entry the guest was given.
    Present(HostName),
    /// Removed, with the order of that removal.
    Removed(u64),
}

impl NodeNames {
    /// A name given again is no longer owed.
    fn give(&mut self, owed: &mut BTreeMap<u64, GuestName>, name: GivenName) {
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        let earlier = self.given.insert(name.guest, Given::Present(name.host));
        if let Some(Given::Removed(removal)) = earlier {
            let _sent_or_owed = owed.remove(&removal);
        }
    }

    fn removals(&self) -> impl Iterator<Item = (u64, &GuestName)> {
        self.given.iter().filter_map(|(guest, given)| match given {
            Given::Removed(removal) => Some((*removal, guest)),
            Given::Present(_) => None,
        })
    }
}

/// The ends of the list of the nodes of one file, in the order they were
/// added, which runs through [`NodeNames::next_of_file`]. A list kept in the
/// maps grows only into the room a promise of the node table reserved.
#[derive(Clone, Copy, Debug)]
struct FileNodes {
    first: u64,
    last: u64,
}

impl Names {
    /// Room in every map for `places` more nodes.
    pub(super) fn reserve(&mut self, attempt: &Attempt<'_>, places: usize) -> Result<(), Refused> {
        attempt.reserve(&mut self.of_node, places)?;
        attempt.reserve(&mut self.of_file, places)
    }

    /// The nodes every map has room for.
    pub(super) fn spare(&self) -> usize {
        self.of_node.spare().min(self.of_file.spare())
    }

    pub(super) fn insert(&mut self, id: u64, file: NodeIdentity) {
        let key = (file.device, file.inode);
        match self.of_file.get_mut(&key) {
            Some(nodes) => {
                if let Some(last) = self.of_node.get_mut(&nodes.last) {
                    last.next_of_file = Some(id);
                }
                nodes.last = id;
            }
            None => {
                let _first = self.of_file.insert(
                    key,
                    FileNodes {
                        first: id,
                        last: id,
                    },
                );
            }
        }
        let _earlier = self.of_node.insert(id, NodeNames::default());
    }

    pub(super) fn remove(&mut self, id: u64, file: Option<NodeIdentity>) {
        let Some(names) = self.of_node.remove(&id) else {
            return;
        };
        for (removal, _guest) in names.removals() {
            let _sent_or_owed = self.owed.remove(&removal);
        }
        let Some(file) = file else {
            return;
        };
        let key = (file.device, file.inode);
        let Some(nodes) = self.of_file.get(&key).copied() else {
            return;
        };
        let mut before = None;
        let mut at = Some(nodes.first);
        while let Some(node) = at.filter(|&node| node != id) {
            before = Some(node);
            at = self.of_node.get(&node).and_then(|names| names.next_of_file);
        }
        if at.is_none() {
            return;
        }
        match (before, names.next_of_file) {
            (None, None) => {
                let _last = self.of_file.remove(&key);
            }
            (None, Some(next)) => {
                if let Some(nodes) = self.of_file.get_mut(&key) {
                    nodes.first = next;
                }
            }
            (Some(before), next) => {
                if let Some(names) = self.of_node.get_mut(&before) {
                    names.next_of_file = next;
                }
                if next.is_none()
                    && let Some(nodes) = self.of_file.get_mut(&key)
                {
                    nodes.last = before;
                }
            }
        }
    }

    /// A name given again is no longer owed.
    pub(super) fn record(&mut self, id: u64, given: GivenName) {
        if let Some(names) = self.of_node.get_mut(&id) {
            names.give(&mut self.owed, given);
        }
    }

    /// The name of `file` given to the guest at `from` moves to `to`, so the
    /// moved name is no longer owed.
    pub(super) fn moved(&mut self, file: (u64, u64), from: &GuestName, to: GivenName) {
        let mut at = self.of_file.get(&file).map(|nodes| nodes.first);
        while let Some(id) = at {
            let Some(names) = self.of_node.get_mut(&id) else {
                return;
            };
            if let Some(Given::Present(_)) = names.given.get(from) {
                let _moved = names.given.remove(from);
                names.give(&mut self.owed, to);
                return;
            }
            at = names.next_of_file;
        }
    }

    /// The first node of `file`, in the order the nodes were added.
    pub(super) fn first_of(&self, file: &NodeIdentity) -> Option<u64> {
        self.of_file
            .get(&(file.device, file.inode))
            .map(|nodes| nodes.first)
    }

    /// The node of the same file added after `id`.
    pub(super) fn next_of(&self, id: u64) -> Option<u64> {
        self.of_node.get(&id)?.next_of_file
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
        let taken = |given: &Given| matches!(given, Given::Present(host) if gone.covers(host));
        if let Some(except) = except
            && names.given.get(except).is_some_and(taken)
        {
            let _dropped_by_its_guest = names.given.remove(except);
        }
        let mut owed = false;
        for (guest, given) in names.given.iter_mut() {
            if !taken(given) {
                continue;
            }
            self.removals += 1;
            *given = Given::Removed(self.removals);
            // A BTreeMap insert cannot return an error, so a refusal of its
            // node aborts the process.
            let _new = self.owed.insert(self.removals, guest.clone());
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
        // A BTreeMap is built without a fallible form, so a refusal of one of
        // its nodes aborts the process.
        self.owed = self
            .of_node
            .values()
            .flat_map(|names| {
                names
                    .removals()
                    .map(|(removal, guest)| (removal, guest.clone()))
            })
            .collect();
        self.owes()
    }

    /// Clearing does not shrink the maps, whose room promised places may need.
    pub(super) fn clear(&mut self) {
        self.of_node.clear();
        self.of_file.clear();
        self.owed.clear();
    }

    /// Maps with room for their nodes and `keep` more.
    pub(super) fn shrink(&mut self, attempt: &Attempt<'_>, keep: usize) -> Result<(), Refused> {
        shrunk(attempt, &mut self.of_node, keep)?;
        shrunk(attempt, &mut self.of_file, keep)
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

    fn listed(names: &GivenNames) -> Vec<GuestName> {
        names.iter().map(|(guest, _)| guest.clone()).collect()
    }

    /// A second name moves the names into an ordered map, and the removal that
    /// leaves one name moves that name back out of the map.
    #[test]
    fn the_names_of_a_node_are_ordered_whether_it_has_one_or_many() {
        let (first, second) = (given(4, "b"), given(1, "a"));
        let mut names = GivenNames::default();
        assert!(
            names
                .insert(first.guest.clone(), Given::Present(first.host.clone()))
                .is_none()
        );
        assert!(matches!(names, GivenNames::One(..)));
        assert!(
            names
                .insert(first.guest.clone(), Given::Removed(3))
                .is_some(),
            "the name given again replaces the one before"
        );
        assert!(matches!(names.get(&first.guest), Some(Given::Removed(3))));
        assert!(
            names
                .insert(second.guest.clone(), Given::Present(second.host))
                .is_none()
        );
        assert!(matches!(names, GivenNames::Many(_)));
        assert_eq!(listed(&names), [second.guest.clone(), first.guest.clone()]);
        for (_, given) in names.iter_mut() {
            *given = Given::Removed(9);
        }
        assert!(matches!(
            names.remove(&second.guest),
            Some(Given::Removed(9))
        ));
        assert!(matches!(names, GivenNames::One(..)));
        assert!(names.remove(&second.guest).is_none());
        assert_eq!(listed(&names), std::slice::from_ref(&first.guest));
        assert!(names.remove(&first.guest).is_some());
        assert!(matches!(names, GivenNames::None));
        assert!(names.get(&first.guest).is_none());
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
        assert_eq!(names.first_of(&FILE), None);
    }

    #[test]
    fn a_removed_node_leaves_the_other_nodes_of_its_file_in_order() {
        let mut names = Names::default();
        for id in [7, 8, 9, 10] {
            names.insert(id, FILE);
        }
        let nodes = |names: &Names| {
            std::iter::successors(names.first_of(&FILE), |&id| names.next_of(id))
                .collect::<Vec<_>>()
        };
        names.remove(8, Some(FILE));
        assert_eq!(nodes(&names), [7, 9, 10]);
        names.remove(7, Some(FILE));
        assert_eq!(nodes(&names), [9, 10]);
        names.remove(10, Some(FILE));
        names.insert(11, FILE);
        assert_eq!(nodes(&names), [9, 11]);
        names.remove(9, Some(FILE));
        names.remove(11, Some(FILE));
        assert_eq!(names.first_of(&FILE), None);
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

    #[test]
    fn a_name_moved_over_a_removed_one_is_no_longer_owed() {
        let mut names = Names::default();
        names.insert(7, FILE);
        names.record(7, given(1, "old"));
        names.record(7, given(1, "new"));
        let removed = given(1, "new");
        assert!(names.remove_names(7, Gone::One(&removed.host), None));
        names.moved((FILE.device, FILE.inode), &given(1, "old").guest, removed);
        assert!(!names.owes(), "the guest has the name again");
        assert!(!names.owe_again());
    }
}

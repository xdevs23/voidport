use std::collections::{HashMap, HashSet};
use std::path::Path;

use procfs::process::MountInfo;

/// The id of a mount in a mount table.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct MountId(i32);

impl MountId {
    fn of(mounted: &MountInfo) -> Self {
        Self(mounted.mnt_id)
    }
}

/// The mounts of a table that a path resolves to. A path lookup crosses a
/// mount at the first directory on the path that has one, so a later mount on
/// a directory hides every mount below that directory, and a mount on the
/// mountpoint of another mount hides that mount. No path resolves to a hidden
/// mount, so `umount` fails on it with ENOENT.
pub(crate) struct ReachableMounts(HashSet<MountId>);

impl ReachableMounts {
    pub(crate) fn of(table: &[MountInfo]) -> Self {
        let tree = MountTree::of(table);
        let mut reachable = Vec::new();
        let mut entered = vec![tree.root];
        while let Some(mounted) = entered.pop() {
            let children = &tree.children[&MountId::of(mounted)];
            if let Some(&hiding) = children.get(mounted.mount_point.as_path()) {
                entered.push(hiding);
            } else {
                reachable.push(MountId::of(mounted));
                // `ancestors` starts at the mountpoint of the child itself.
                entered.extend(children.values().copied().filter(|child| {
                    !child
                        .mount_point
                        .ancestors()
                        .skip(1)
                        .any(|directory| children.contains_key(directory))
                }));
            }
        }
        Self(reachable.into_iter().collect())
    }

    pub(crate) fn contains(&self, mounted: &MountInfo) -> bool {
        self.0.contains(&MountId::of(mounted))
    }
}

/// A mount table with the children of each mount by mountpoint. The parent of
/// a mount is the mount with the id that `MountInfo` gives as `pid`. The root
/// of a namespace is its own parent, and the parent of the root of a process
/// that sees only part of its namespace is missing from the table.
struct MountTree<'table> {
    root: &'table MountInfo,
    children: HashMap<MountId, HashMap<&'table Path, &'table MountInfo>>,
}

impl<'table> MountTree<'table> {
    fn of(table: &'table [MountInfo]) -> Self {
        let mut children: HashMap<MountId, HashMap<&Path, &MountInfo>> = table
            .iter()
            .map(|mounted| (MountId::of(mounted), HashMap::new()))
            .collect();
        let mut roots = Vec::new();
        for mounted in table {
            let parent = MountId(mounted.pid);
            match children.get_mut(&parent) {
                Some(siblings) if parent != MountId::of(mounted) => {
                    if let Some(earlier) = siblings.insert(&mounted.mount_point, mounted) {
                        panic!(
                            "the mounts {} and {} of the mount {} are both on {}",
                            earlier.mnt_id,
                            mounted.mnt_id,
                            mounted.pid,
                            mounted.mount_point.display()
                        );
                    }
                }
                _ => roots.push(mounted),
            }
        }
        let [root] = roots[..] else {
            panic!(
                "the mount table has {} root mounts instead of one: {table:#?}",
                roots.len()
            );
        };
        Self { root, children }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use self::fixture::{Parent, Table, TestMount};
    use super::*;

    pub(crate) mod fixture {
        use std::path::Path;

        use procfs::process::MountInfo;

        use crate::mount_table::MountId;

        #[derive(Clone, Copy)]
        pub(crate) enum Parent {
            Itself,
            Unlisted,
            Mount(MountId),
        }

        pub(crate) struct TestMount<'path> {
            pub(crate) parent: Parent,
            pub(crate) device: &'path str,
            pub(crate) root: &'path Path,
            pub(crate) mount_point: &'path Path,
        }

        /// A mount table in which each mount names its parent by the id
        /// returned when the parent was added.
        #[derive(Default)]
        pub(crate) struct Table(Vec<MountInfo>);

        impl Table {
            pub(crate) fn mount(&mut self, mount: &TestMount<'_>) -> MountId {
                let id = MountId(i32::try_from(self.0.len() + 1).expect("a small table"));
                let parent = match mount.parent {
                    Parent::Itself => id,
                    Parent::Unlisted => MountId(0),
                    Parent::Mount(parent) => parent,
                };
                let line = format!(
                    "{} {} {} {} {} rw shared:1 - fuse.voidport voidport rw",
                    id.0,
                    parent.0,
                    mount.device,
                    mount.root.display(),
                    mount.mount_point.display()
                );
                self.0
                    .push(MountInfo::from_line(&line).expect("a line of a mount table"));
                id
            }

            pub(crate) fn mounts(&self) -> &[MountInfo] {
                &self.0
            }
        }
    }

    fn mount_at(table: &mut Table, parent: Parent, mount_point: &str) -> MountId {
        table.mount(&TestMount {
            parent,
            device: "0:30",
            root: Path::new("/"),
            mount_point: Path::new(mount_point),
        })
    }

    fn reachable_ids(table: &Table) -> Vec<MountId> {
        let reachable = ReachableMounts::of(table.mounts());
        table
            .mounts()
            .iter()
            .filter(|mounted| reachable.contains(mounted))
            .map(MountId::of)
            .collect()
    }

    #[test]
    fn a_path_resolves_to_every_mount_below_a_root_with_an_unlisted_parent() {
        let mut table = Table::default();
        let root = mount_at(&mut table, Parent::Unlisted, "/");
        let outer = mount_at(&mut table, Parent::Mount(root), "/a");
        let inner = mount_at(&mut table, Parent::Mount(outer), "/a/b");
        let beside = mount_at(&mut table, Parent::Mount(root), "/c");
        assert_eq!(reachable_ids(&table), [root, outer, inner, beside]);
    }

    #[test]
    fn a_root_that_is_its_own_parent_is_the_start_of_every_path() {
        let mut table = Table::default();
        let root = mount_at(&mut table, Parent::Itself, "/");
        let child = mount_at(&mut table, Parent::Mount(root), "/a");
        assert_eq!(reachable_ids(&table), [root, child]);
    }

    #[test]
    fn a_mount_on_the_mountpoint_of_another_hides_it() {
        let mut table = Table::default();
        let root = mount_at(&mut table, Parent::Unlisted, "/");
        let hidden = mount_at(&mut table, Parent::Mount(root), "/a");
        let hiding = mount_at(&mut table, Parent::Mount(hidden), "/a");
        assert_eq!(reachable_ids(&table), [root, hiding]);
    }

    #[test]
    fn a_later_mount_on_a_directory_above_a_mount_hides_it() {
        let mut table = Table::default();
        let root = mount_at(&mut table, Parent::Unlisted, "/");
        let _hidden = mount_at(&mut table, Parent::Mount(root), "/a/b");
        let hiding = mount_at(&mut table, Parent::Mount(root), "/a");
        assert_eq!(reachable_ids(&table), [root, hiding]);
    }

    #[test]
    fn the_mounts_below_a_hidden_mount_are_hidden() {
        let mut table = Table::default();
        let root = mount_at(&mut table, Parent::Unlisted, "/");
        let hidden = mount_at(&mut table, Parent::Mount(root), "/s");
        let below = mount_at(&mut table, Parent::Mount(hidden), "/s/x");
        let _below_below = mount_at(&mut table, Parent::Mount(below), "/s/x/y");
        let hiding = mount_at(&mut table, Parent::Mount(hidden), "/s");
        assert_eq!(reachable_ids(&table), [root, hiding]);
    }

    #[test]
    #[should_panic(expected = "root mounts instead of one")]
    fn a_table_with_two_roots_is_refused() {
        let mut table = Table::default();
        let _root = mount_at(&mut table, Parent::Unlisted, "/");
        let _second_root = mount_at(&mut table, Parent::Unlisted, "/a");
        let _reachable = ReachableMounts::of(table.mounts());
    }

    #[test]
    #[should_panic(expected = "are both on")]
    fn two_mounts_of_one_parent_on_one_mountpoint_are_refused() {
        let mut table = Table::default();
        let root = mount_at(&mut table, Parent::Unlisted, "/");
        let _first = mount_at(&mut table, Parent::Mount(root), "/a");
        let _second = mount_at(&mut table, Parent::Mount(root), "/a");
        let _reachable = ReachableMounts::of(table.mounts());
    }
}

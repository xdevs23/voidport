//! The share set is a pure function of the published namespace and the subpath
//! of the session, so it runs under the publish lock without a host syscall. A
//! host-side `chown` or `mkdir` therefore produces no event.
//!
//! A share is a literal rule that admits, or the directory of a child
//! allowlist that nothing else backs: there the allowlist is what makes the
//! directory reachable, so adding or removing it is an event. An allowlist on
//! a directory that a literal rule or an enclosing graft already backs is no
//! share of its own, because it only changes what some children resolve to.
//!
//! A wildcard is never enumerated, because the engine cannot name its children
//! without a host `readdir`. The children an allowlist lists are not entries
//! either: a closure lists thousands, all reached through the share of their
//! directory. A hidden rule is dropped first, so it appears neither as an
//! entry nor as an event. A session mounted inside a share reports the
//! innermost enclosing share as the entry `/`, see [`root_entry`].

use std::collections::BTreeMap;

use voidport_rules::{
    ChildAllowlist, EffectiveMode, HostBacking, LiteralRule, NamespacePath, RuleTable,
};

use crate::host::FileKind;
use crate::namespace::Namespace;

/// `Unknown` for a targetless mode-override island, whose derived path is never
/// opened, so no host I/O is needed to report a kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind {
    Unknown,
    Directory,
    File,
}

impl ShareKind {
    /// A symlink or a device is `Unknown`, because the contract fixes only
    /// directory, file and unknown.
    #[must_use]
    fn of(kind: FileKind) -> Self {
        match kind {
            FileKind::Directory => Self::Directory,
            FileKind::Regular => Self::File,
            FileKind::Symlink | FileKind::Other => Self::Unknown,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareEntry {
    pub mode: EffectiveMode,
    pub kind: ShareKind,
}

/// Ordered, because a snapshot arrives in path order and a diff over two
/// ordered maps is a merge.
pub type ShareSet = BTreeMap<String, ShareEntry>;

/// Each literal rule names its own path, an allowlist share names a path no
/// literal rule does, and only the mount root is `/`, so no two entries name
/// one path.
#[must_use]
pub fn share_set(namespace: &Namespace, subpath: &NamespacePath) -> ShareSet {
    let rules = namespace.rules();
    let literal_entries = literal_shares(rules).map(|(path, mode, rule)| {
        let entry = ShareEntry {
            mode,
            kind: kind_of(namespace, rule.backing.as_ref()),
        };
        (path, entry)
    });
    let allowlist_entries = allowlist_shares(rules).map(|(path, allowlist)| {
        let entry = ShareEntry {
            mode: allowlist.mode(),
            kind: ShareKind::Directory,
        };
        (path, entry)
    });
    let below_root = literal_entries
        .chain(allowlist_entries)
        .filter(|(path, _)| lies_below(path, subpath))
        .map(|(path, entry)| (relative(path, subpath.depth()), entry));
    let root = root_entry(namespace, subpath).map(|entry| ("/".to_owned(), entry));
    below_root.chain(root).collect()
}

/// The path of every share of `rules`, whatever subpath a session mounts.
pub fn shared_paths(rules: &RuleTable) -> impl Iterator<Item = &NamespacePath> {
    let literal_paths = literal_shares(rules).map(|(path, _, _)| path);
    let allowlist_paths = allowlist_shares(rules).map(|(path, _)| path);
    literal_paths.chain(allowlist_paths)
}

/// Every literal rule that admits, with its mode.
fn literal_shares(
    rules: &RuleTable,
) -> impl Iterator<Item = (&NamespacePath, EffectiveMode, &LiteralRule)> {
    rules
        .literal_rules()
        .filter_map(|(path, rule)| Some((path, rule.mode.effective()?, rule)))
}

/// Every allowlist on a directory that only the allowlist makes reachable.
fn allowlist_shares(rules: &RuleTable) -> impl Iterator<Item = (&NamespacePath, &ChildAllowlist)> {
    rules
        .child_allowlists()
        .filter(|(path, _)| is_synthesized(rules, path))
}

/// A share at or above the mount root is the `/` entry of the session, and
/// one outside the subtree is a rule its scope excludes, which a session may
/// not learn about.
fn lies_below(path: &NamespacePath, subpath: &NamespacePath) -> bool {
    path.depth() > subpath.depth() && path.prefix(subpath.depth()) == *subpath
}

/// Resolves the mount root as the data plane does, not through the innermost
/// enclosing literal rule: a wildcard such as `/tree/*` decides the mode of a
/// session mounted at `/tree/sub` although no literal rule names that path. A
/// synthesized mount root that an allowlist lists children of is that
/// allowlist's share, with its mode, the namespace root included.
///
/// `None` for a mount on a synthesized directory no allowlist lists children
/// of, and for a mount root that resolves to nothing. The kind is `Directory`
/// without host I/O, because a session over anything else was refused with
/// `ENOTDIR` at the handshake.
fn root_entry(namespace: &Namespace, subpath: &NamespacePath) -> Option<ShareEntry> {
    let rules = namespace.rules();
    let mode = rules
        .walk(subpath)?
        .mode()
        .or_else(|| rules.child_allowlist(subpath).map(ChildAllowlist::mode))?;
    Some(ShareEntry {
        mode,
        kind: ShareKind::Directory,
    })
}

/// Whether no literal rule, enclosing graft or default backs the directory, so
/// that only the allowlist on it makes it a share.
fn is_synthesized(rules: &RuleTable, directory: &NamespacePath) -> bool {
    rules
        .walk(directory)
        .is_some_and(|context| context.mode().is_none())
}

/// A rule that sets a target is a graft root, whose kind was recorded when it
/// was opened. A mode-override island names a path nothing opened, so its kind
/// is unknown.
fn kind_of(namespace: &Namespace, backing: Option<&HostBacking>) -> ShareKind {
    let Some(backing) = backing.filter(|backing| backing.is_graft_root()) else {
        return ShareKind::Unknown;
    };
    namespace
        .grafts()
        .kind(backing.graft())
        .map_or(ShareKind::Unknown, ShareKind::of)
}

fn relative(path: &NamespacePath, depth: usize) -> String {
    NamespacePath::from_components(path.components()[depth..].iter().cloned()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::namespace::PolicyModes;
    use voidport_control::NamespaceName;
    use voidport_rules::{
        Name, Ownership, OwnershipMode, RuleSpec, ServerIdentity, ShareMode, SquashIds,
    };
    use voidport_test_host::TempDir;

    fn namespace(rules: Vec<RuleSpec>) -> Namespace {
        let table = RuleTable::build(rules).expect("valid table");
        let grafts = crate::host::Grafts::pin(&table).expect("every target exists");
        Namespace::new(
            NamespaceName::new("test").expect("valid name"),
            PolicyModes::default(),
            Ownership::new(
                OwnershipMode::Passthrough,
                ServerIdentity::new(1000, 100),
                SquashIds::default(),
            )
            .expect("valid ownership"),
            table,
            voidport_rules::XattrRules::default(),
            true,
            grafts,
        )
    }

    fn path(raw: &str) -> NamespacePath {
        NamespacePath::parse(raw).expect("valid path")
    }

    fn described(set: &ShareSet) -> Vec<(String, EffectiveMode, ShareKind)> {
        set.iter()
            .map(|(path, entry)| (path.clone(), entry.mode, entry.kind))
            .collect()
    }

    #[test]
    fn literal_rules_are_entries_and_wildcards_and_hidden_are_not() {
        let scratch = TempDir::new("share-set");
        let root = scratch.directory("tree").display().to_string();
        drop(scratch.directory("tree/docs"));
        let file = scratch.write("tree/read.txt", b"x").display().to_string();
        let namespace = namespace(vec![
            RuleSpec::new("/project", ShareMode::Rw).with_target(root.as_str()),
            RuleSpec::new("/project/*", ShareMode::Hidden),
            RuleSpec::new("/project/read", ShareMode::Ro).with_target(file.as_str()),
            RuleSpec::new("/project/docs", ShareMode::Ro),
            RuleSpec::new("/project/secret", ShareMode::Hidden),
        ]);

        assert_eq!(
            described(&share_set(&namespace, &NamespacePath::root())),
            vec![
                (
                    "/project".to_owned(),
                    EffectiveMode::Rw,
                    ShareKind::Directory
                ),
                (
                    "/project/docs".to_owned(),
                    EffectiveMode::Ro,
                    ShareKind::Unknown
                ),
                (
                    "/project/read".to_owned(),
                    EffectiveMode::Ro,
                    ShareKind::File
                ),
            ]
        );
    }

    #[test]
    fn a_session_inside_a_share_sees_the_innermost_enclosing_rule_as_the_root() {
        let scratch = TempDir::new("share-scope");
        let root = scratch.directory("tree").display().to_string();
        drop(scratch.directory("tree/inner"));
        drop(scratch.directory("tree/inner/deep"));
        let namespace = namespace(vec![
            RuleSpec::new("/project", ShareMode::Rw).with_target(root.as_str()),
            RuleSpec::new("/project/inner", ShareMode::Ro),
            RuleSpec::new("/project/inner/deep", ShareMode::Rw),
            RuleSpec::new("/elsewhere", ShareMode::Rw).with_target(root.as_str()),
        ]);

        assert_eq!(
            described(&share_set(&namespace, &path("/project/inner"))),
            vec![
                ("/".to_owned(), EffectiveMode::Ro, ShareKind::Directory),
                ("/deep".to_owned(), EffectiveMode::Rw, ShareKind::Unknown),
            ]
        );

        assert_eq!(
            described(&share_set(&namespace, &path("/project/inner/deep"))),
            vec![("/".to_owned(), EffectiveMode::Rw, ShareKind::Directory)]
        );
    }

    #[test]
    fn a_wildcard_over_the_mount_roots_component_decides_the_root_entry() {
        let scratch = TempDir::new("share-wildcard-root");
        let root = scratch.directory("tree").display().to_string();
        drop(scratch.directory("tree/sub"));
        drop(scratch.directory("tree/sub/deeper"));
        let namespace = namespace(vec![
            RuleSpec::new("/tree", ShareMode::Rw).with_target(root.as_str()),
            // No literal rule names `/tree/sub`, yet the data plane resolves it
            // with this.
            RuleSpec::new("/tree/*", ShareMode::Ro),
        ]);

        assert_eq!(
            described(&share_set(&namespace, &path("/tree/sub"))),
            vec![("/".to_owned(), EffectiveMode::Ro, ShareKind::Directory)]
        );
        assert_eq!(
            described(&share_set(&namespace, &path("/tree/sub/deeper"))),
            vec![("/".to_owned(), EffectiveMode::Ro, ShareKind::Directory)]
        );
        assert_eq!(
            described(&share_set(&namespace, &path("/tree"))),
            vec![("/".to_owned(), EffectiveMode::Rw, ShareKind::Directory)]
        );
    }

    #[test]
    fn a_hidden_mount_root_has_no_root_entry() {
        let scratch = TempDir::new("share-hidden-root");
        let root = scratch.directory("tree").display().to_string();
        drop(scratch.directory("tree/sub"));
        let namespace = namespace(vec![
            RuleSpec::new("/tree", ShareMode::Rw).with_target(root.as_str()),
            RuleSpec::new("/tree/sub", ShareMode::Hidden),
        ]);
        assert!(share_set(&namespace, &path("/tree/sub")).is_empty());
    }

    fn store_allowlist(store: &str) -> RuleSpec {
        RuleSpec::new("/nix/store", ShareMode::Ro)
            .with_target(store)
            .with_names(["bash", "glibc"].map(|raw| Name::new(raw).expect("valid name")))
    }

    #[test]
    fn an_allowlist_that_alone_makes_its_directory_reachable_is_a_share() {
        let scratch = TempDir::new("share-allowlist-only");
        let store = scratch.directory("store").display().to_string();
        drop(scratch.directory("store/bash"));
        let namespace = namespace(vec![store_allowlist(&store)]);

        let directory = vec![("/".to_owned(), EffectiveMode::Ro, ShareKind::Directory)];
        assert_eq!(
            described(&share_set(&namespace, &NamespacePath::root())),
            vec![(
                "/nix/store".to_owned(),
                EffectiveMode::Ro,
                ShareKind::Directory
            )]
        );
        assert_eq!(
            described(&share_set(&namespace, &path("/nix"))),
            vec![("/store".to_owned(), EffectiveMode::Ro, ShareKind::Directory)],
            "a synthesized parent is no share"
        );
        assert_eq!(
            described(&share_set(&namespace, &path("/nix/store"))),
            directory,
            "the allowlist decides its synthesized directory as the mount root"
        );
        assert_eq!(
            described(&share_set(&namespace, &path("/nix/store/bash"))),
            directory,
            "a listed child takes the mode of the allowlist"
        );
    }

    #[test]
    fn an_allowlist_on_a_directory_something_else_backs_is_no_share_of_its_own() {
        let scratch = TempDir::new("share-allowlist-backed");
        let base = scratch.directory("base").display().to_string();
        drop(scratch.directory("base/store"));
        let store = scratch.directory("store").display().to_string();

        let literal = namespace(vec![
            RuleSpec::new("/nix/store", ShareMode::Rw).with_target(base.as_str()),
            store_allowlist(&store),
        ]);
        assert_eq!(
            described(&share_set(&literal, &NamespacePath::root())),
            vec![(
                "/nix/store".to_owned(),
                EffectiveMode::Rw,
                ShareKind::Directory
            )],
            "the literal rule on the directory is its share"
        );
        assert_eq!(
            described(&share_set(&literal, &path("/nix/store"))),
            vec![("/".to_owned(), EffectiveMode::Rw, ShareKind::Directory)]
        );

        let enclosing = namespace(vec![
            RuleSpec::new("/nix", ShareMode::Rw).with_target(base.as_str()),
            store_allowlist(&store),
        ]);
        assert_eq!(
            described(&share_set(&enclosing, &NamespacePath::root())),
            vec![("/nix".to_owned(), EffectiveMode::Rw, ShareKind::Directory)],
            "the enclosing graft backs the directory"
        );
        assert_eq!(
            described(&share_set(&enclosing, &path("/nix/store"))),
            vec![("/".to_owned(), EffectiveMode::Rw, ShareKind::Directory)]
        );
    }

    #[test]
    fn an_allowlist_on_the_namespace_root_is_the_root_entry_of_a_root_mount() {
        let scratch = TempDir::new("share-allowlist-root");
        let store = scratch.directory("store").display().to_string();
        let namespace = namespace(vec![
            RuleSpec::new("/", ShareMode::Ro)
                .with_target(store.as_str())
                .with_names([Name::new("bash").expect("valid name")]),
        ]);
        assert_eq!(
            described(&share_set(&namespace, &NamespacePath::root())),
            vec![("/".to_owned(), EffectiveMode::Ro, ShareKind::Directory)]
        );
    }

    #[test]
    fn a_namespace_root_mount_has_no_root_entry_of_its_own() {
        let scratch = TempDir::new("share-root");
        let root = scratch.directory("tree").display().to_string();
        let namespace = namespace(vec![
            RuleSpec::new("/a/b", ShareMode::Rw).with_target(root.as_str()),
        ]);
        assert_eq!(
            described(&share_set(&namespace, &NamespacePath::root())),
            vec![("/a/b".to_owned(), EffectiveMode::Rw, ShareKind::Directory)]
        );
        assert_eq!(
            described(&share_set(&namespace, &path("/a"))),
            vec![("/b".to_owned(), EffectiveMode::Rw, ShareKind::Directory)]
        );
    }
}

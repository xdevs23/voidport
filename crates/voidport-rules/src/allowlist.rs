//! A child allowlist attaches one host directory at a namespace directory for
//! the children it lists and no other: a listed name resolves to the entry of
//! that name in the host directory, under the mode of the allowlist, and every
//! other name falls through to the defaults of the namespace directory.
//!
//! The engine receives the names already validated and never reads where they
//! came from, so a whole closure of store paths costs one graft and one set.

use alloc::collections::BTreeSet;

use super::mode::EffectiveMode;
use super::name::Name;
use super::resolve::Resolution;
use super::table::{HostBacking, HostTarget};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChildAllowlist {
    root: HostBacking,
    mode: EffectiveMode,
    names: BTreeSet<Name>,
}

impl ChildAllowlist {
    pub(crate) fn new(target: HostTarget, mode: EffectiveMode, names: BTreeSet<Name>) -> Self {
        Self {
            root: HostBacking::graft_root(target),
            mode,
            names,
        }
    }

    #[must_use]
    pub fn mode(&self) -> EffectiveMode {
        self.mode
    }

    /// The host directory the listed children live in, opened once as a graft.
    #[must_use]
    pub fn graft(&self) -> &HostTarget {
        self.root.graft()
    }

    #[must_use]
    pub(crate) fn covers(&self, name: &Name) -> bool {
        self.names.contains(name)
    }

    /// In the order of the set, which is the order a listing appends them in.
    pub fn names(&self) -> impl Iterator<Item = &Name> {
        self.names.iter()
    }

    /// `None` for a name the allowlist does not list, which falls through.
    #[must_use]
    pub(crate) fn resolve(&self, name: &Name) -> Option<Resolution> {
        self.covers(name).then(|| Resolution::HostBacked {
            backing: self.root.child(name),
            mode: self.mode,
        })
    }

    /// The backing of a path whose first component is a listed child, for a
    /// deeper rule that takes its backing from the allowlist.
    #[must_use]
    pub(crate) fn backing_below(&self, components: &[Name]) -> HostBacking {
        self.root.extend(components)
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::mode::ShareMode;
    use crate::path::{PathError, RulePath};
    use crate::resolve::DirContext;
    use crate::table::{RuleSpec, RuleTable, TableError};
    use crate::test_support::{describe, describe_backing, dir, list, listing, name, path, table};

    fn names(raw: &[&str]) -> Vec<crate::name::Name> {
        raw.iter().copied().map(name).collect()
    }

    fn resolve(table: &RuleTable, directory: &str, entry: &str) -> String {
        describe(&table.resolve(&dir(table, directory), &name(entry)))
    }

    fn base() -> RuleSpec {
        RuleSpec::new("/nix/store", ShareMode::Rw).with_target("/srv/vm/nix-store")
    }

    fn closure() -> RuleSpec {
        RuleSpec::new("/nix/store", ShareMode::Ro)
            .with_target("/nix/store")
            .with_names(names(&["glibc", "bash", "shared"]))
    }

    fn store_table() -> RuleTable {
        table([base(), closure()])
    }

    #[test]
    fn a_listed_child_resolves_into_the_allowlist_graft_and_the_rest_into_the_base() {
        let table = store_table();
        assert_eq!(
            resolve(&table, "/nix/store", "glibc"),
            r#"Ro graft="/nix/store" relative="glibc""#
        );
        assert_eq!(
            resolve(&table, "/nix/store", "new-build"),
            r#"Rw graft="/srv/vm/nix-store" relative="new-build""#
        );
        assert_eq!(
            resolve(&table, "/nix/store", ".lock"),
            r#"Rw graft="/srv/vm/nix-store" relative=".lock""#
        );
    }

    #[test]
    fn the_allowlist_and_the_base_rule_on_one_directory_are_two_rules() {
        let table = store_table();
        let base = table
            .literal(&path("/nix/store"))
            .and_then(|rule| rule.backing.as_ref())
            .map(describe_backing);
        assert_eq!(
            base.as_deref(),
            Some(r#"graft="/srv/vm/nix-store" relative="""#)
        );
        let allowlist = table
            .child_allowlist(&path("/nix/store"))
            .expect("the allowlist is kept");
        assert_eq!(allowlist.graft().as_str(), "/nix/store");
        assert_eq!(allowlist.mode(), crate::EffectiveMode::Ro);
        assert!(allowlist.covers(&name("bash")));
        assert!(!allowlist.covers(&name("new-build")));
        assert_eq!(
            allowlist.names().cloned().collect::<Vec<_>>(),
            names(&["bash", "glibc", "shared"])
        );
        assert!(table.child_allowlist(&path("/nix")).is_none());
    }

    #[test]
    fn descending_into_a_listed_child_keeps_its_graft_and_its_mode() {
        let table = store_table();
        let glibc = dir(&table, "/nix/store/glibc");
        assert_eq!(glibc.mode(), Some(crate::EffectiveMode::Ro));
        assert_eq!(
            resolve(&table, "/nix/store/glibc", "lib"),
            r#"Ro graft="/nix/store" relative="glibc/lib""#
        );
        assert_eq!(
            resolve(&table, "/nix/store/new-build", "out"),
            r#"Rw graft="/srv/vm/nix-store" relative="new-build/out""#
        );
    }

    #[test]
    fn the_precedence_runs_literal_allowlist_pattern_wildcard_then_base() {
        let table = table([
            base(),
            RuleSpec::new("/nix/store", ShareMode::Ro)
                .with_target("/nix/store")
                .with_names(names(&["pinned", "keep-listed", "listed"])),
            RuleSpec::new("/nix/store/pinned", ShareMode::Rw).with_target("/srv/pinned"),
            RuleSpec::new("/nix/store", ShareMode::Hidden).with_match("keep-*"),
            RuleSpec::new("/nix/store/*", ShareMode::Ro),
        ]);
        assert_eq!(
            resolve(&table, "/nix/store", "pinned"),
            r#"Rw graft="/srv/pinned" relative="""#,
            "a literal rule beats the allowlist"
        );
        assert_eq!(
            resolve(&table, "/nix/store", "keep-listed"),
            r#"Ro graft="/nix/store" relative="keep-listed""#,
            "the allowlist beats a pattern covering the same name"
        );
        assert_eq!(
            resolve(&table, "/nix/store", "keep-other"),
            "Nonexistent",
            "the pattern decides the names the allowlist does not list"
        );
        assert_eq!(
            resolve(&table, "/nix/store", "listed"),
            r#"Ro graft="/nix/store" relative="listed""#,
            "the allowlist beats the wildcard"
        );
        assert_eq!(
            resolve(&table, "/nix/store", "other"),
            r#"Ro graft="/srv/vm/nix-store" relative="other""#,
            "the wildcard beats the base"
        );
    }

    #[test]
    fn without_a_base_the_parents_are_synthesized_and_unlisted_names_are_absent() {
        let table = table([closure()]);
        assert_eq!(resolve(&table, "/", "nix"), "SynthesizedDir");
        assert_eq!(resolve(&table, "/nix", "store"), "SynthesizedDir");
        assert_eq!(
            resolve(&table, "/nix/store", "bash"),
            r#"Ro graft="/nix/store" relative="bash""#
        );
        assert_eq!(resolve(&table, "/nix/store", "unlisted"), "Nonexistent");
        assert!(table.is_intermediate_child(&path("/"), &name("nix")));
        assert!(table.is_intermediate_child(&path("/nix"), &name("store")));
        assert_eq!(
            table
                .structural_children(&path("/nix/store"))
                .iter()
                .map(|child| child.name().clone())
                .collect::<Vec<_>>(),
            names(&["bash", "glibc", "shared"])
        );
        assert_eq!(
            listing(&list(&table, &dir(&table, "/nix/store"), [name("ignored")])),
            [
                r#"bash Ro graft="/nix/store" relative="bash""#.to_owned(),
                r#"glibc Ro graft="/nix/store" relative="glibc""#.to_owned(),
                r#"shared Ro graft="/nix/store" relative="shared""#.to_owned(),
            ]
        );
        assert_eq!(
            listing(&list(&table, &DirContext::root(), [])),
            ["nix SynthesizedDir".to_owned()]
        );
    }

    /// The host directory of the base has `shared` too, which the allowlist
    /// lists from its own graft, once, among the allowlisted names.
    #[test]
    fn a_listing_keeps_the_host_order_of_unlisted_names_then_lists_every_allowlisted_one() {
        let table = store_table();
        let listed = list(
            &table,
            &dir(&table, "/nix/store"),
            names(&["new-build", "shared", ".lock"]),
        );
        assert_eq!(
            listing(&listed),
            [
                r#"new-build Rw graft="/srv/vm/nix-store" relative="new-build""#.to_owned(),
                r#".lock Rw graft="/srv/vm/nix-store" relative=".lock""#.to_owned(),
                r#"bash Ro graft="/nix/store" relative="bash""#.to_owned(),
                r#"glibc Ro graft="/nix/store" relative="glibc""#.to_owned(),
                r#"shared Ro graft="/nix/store" relative="shared""#.to_owned(),
            ]
        );
    }

    #[test]
    fn a_listing_lists_a_name_a_literal_rule_and_the_allowlist_both_give_once() {
        let table = table([
            base(),
            RuleSpec::new("/nix/store", ShareMode::Ro)
                .with_target("/nix/store")
                .with_names(names(&["also-pinned", "listed"])),
            RuleSpec::new("/nix/store/also-pinned", ShareMode::Rw).with_target("/srv/pinned"),
        ]);
        assert_eq!(
            listing(&list(&table, &dir(&table, "/nix/store"), [])),
            [
                r#"also-pinned Rw graft="/srv/pinned" relative="""#.to_owned(),
                r#"listed Ro graft="/nix/store" relative="listed""#.to_owned(),
            ]
        );
    }

    #[test]
    fn the_allowlist_graft_is_pinned_once_beside_the_base() {
        let table = store_table();
        let targets: Vec<&str> = table
            .graft_targets()
            .into_iter()
            .map(crate::HostTarget::as_str)
            .collect();
        assert_eq!(targets, ["/nix/store", "/srv/vm/nix-store"]);
    }

    #[test]
    fn a_rule_beneath_a_listed_child_takes_its_backing_from_the_allowlist() {
        let table = table([
            closure(),
            RuleSpec::new("/nix/store/glibc/lib", ShareMode::Rw),
        ]);
        assert_eq!(
            table
                .literal(&path("/nix/store/glibc/lib"))
                .and_then(|rule| rule.backing.as_ref())
                .map(describe_backing)
                .as_deref(),
            Some(r#"graft="/nix/store" relative="glibc/lib""#)
        );
        assert_eq!(
            resolve(&table, "/nix/store/glibc", "lib"),
            r#"Rw graft="/nix/store" relative="glibc/lib""#
        );
        assert_eq!(
            table.wildcard(&path("/nix/store/glibc")),
            None,
            "nothing else is implied"
        );

        let wildcard = RuleTable::build([
            closure(),
            RuleSpec::new("/nix/store/glibc/*", ShareMode::Ro),
        ])
        .expect("a listed child is a host-backed directory");
        assert_eq!(
            wildcard.wildcard(&path("/nix/store/glibc")),
            Some(ShareMode::Ro)
        );

        let orphan = RuleTable::build([
            closure(),
            RuleSpec::new("/nix/store/unlisted/lib", ShareMode::Rw),
        ])
        .expect_err("nothing backs an unlisted child");
        assert_eq!(
            orphan,
            TableError::MissingTarget {
                path: RulePath::parse("/nix/store/unlisted/lib").expect("valid rule path"),
            }
        );
    }

    #[test]
    fn a_listed_child_keeps_a_deeper_rule_reachable_under_a_hidden_default() {
        let table = table([
            base(),
            RuleSpec::new("/nix/store/*", ShareMode::Hidden),
            closure(),
            RuleSpec::new("/nix/store/bash/bin", ShareMode::Ro),
        ]);
        assert_eq!(
            resolve(&table, "/nix/store/bash", "bin"),
            r#"Ro graft="/nix/store" relative="bash/bin""#
        );
        assert_eq!(resolve(&table, "/nix/store", "unlisted"), "Nonexistent");
    }

    fn allowlist_path(raw: &str) -> RulePath {
        RulePath::parse_allowlist(raw).expect("valid allowlist path")
    }

    #[test]
    fn a_second_allowlist_on_one_directory_is_refused() {
        let error = RuleTable::build([
            base(),
            closure(),
            RuleSpec::new("//nix/store/", ShareMode::Ro)
                .with_target("/elsewhere")
                .with_names(names(&["other"])),
        ])
        .expect_err("one allowlist per directory");
        assert_eq!(
            error,
            TableError::DuplicatePath {
                path: allowlist_path("/nix/store"),
            }
        );
    }

    fn listing_bash(mode: ShareMode) -> RuleSpec {
        RuleSpec::new("/nix/store", mode).with_names(names(&["bash"]))
    }

    #[test]
    fn an_allowlist_needs_a_target_and_never_hides() {
        let targetless =
            RuleTable::build([listing_bash(ShareMode::Ro)]).expect_err("the names live in it");
        assert_eq!(
            targetless,
            TableError::AllowlistWithoutTarget {
                path: allowlist_path("/nix/store"),
            }
        );

        let hidden = listing_bash(ShareMode::Hidden);
        for (why, rule) in [
            ("without a target", hidden.clone()),
            ("with a target", hidden.with_target("/nix/store")),
        ] {
            let error = RuleTable::build([rule]).expect_err("an allowlist admits what it lists");
            assert_eq!(
                error,
                TableError::HiddenAllowlist {
                    path: allowlist_path("/nix/store"),
                },
                "{why}"
            );
        }
    }

    #[test]
    fn an_allowlist_is_never_combined_with_a_match_or_a_wildcard() {
        let with_match = RuleTable::build([
            base(),
            RuleSpec::new("/nix/store", ShareMode::Ro)
                .with_target("/nix/store")
                .with_match("x-*")
                .with_names(names(&["bash"])),
        ])
        .expect_err("two ways of selecting children");
        assert_eq!(
            with_match,
            TableError::InvalidPath {
                path: "/nix/store".to_owned(),
                source: PathError::MatchWithNames,
            }
        );

        let on_wildcard = RuleSpec::new("/nix/store/*", ShareMode::Ro)
            .with_target("/nix/store")
            .with_names(names(&["bash"]));
        let wildcard = RuleTable::build([on_wildcard]).expect_err("the path names the directory");
        assert_eq!(
            wildcard,
            TableError::InvalidPath {
                path: "/nix/store/*".to_owned(),
                source: PathError::WildcardWithNames,
            }
        );
    }

    #[test]
    fn an_allowlist_beneath_a_hidden_rule_is_dead_configuration() {
        let error = RuleTable::build([
            RuleSpec::new("/nix", ShareMode::Rw).with_target("/srv/nix"),
            RuleSpec::new("/nix/store", ShareMode::Hidden),
            closure(),
        ])
        .expect_err("nothing beneath a hidden entry is reachable");
        assert_eq!(
            error,
            TableError::Unreachable {
                path: allowlist_path("/nix/store"),
                hidden_by: RulePath::parse("/nix/store").expect("valid rule path"),
            }
        );
    }

    #[test]
    fn an_empty_allowlist_admits_nothing_and_still_pins_its_graft() {
        let table = table([
            base(),
            RuleSpec::new("/nix/store", ShareMode::Ro)
                .with_target("/nix/store")
                .with_names([]),
        ]);
        assert_eq!(
            resolve(&table, "/nix/store", "bash"),
            r#"Rw graft="/srv/vm/nix-store" relative="bash""#
        );
        assert_eq!(table.graft_targets().len(), 2);
    }

    #[test]
    fn insertion_order_never_changes_the_table() {
        let rules = [
            base(),
            closure(),
            RuleSpec::new("/nix/store/glibc/lib", ShareMode::Rw),
            RuleSpec::new("/nix/store", ShareMode::Ro).with_match("keep-*"),
        ];
        let reference = table(rules.clone());
        let mut reversed = rules.to_vec();
        reversed.reverse();
        assert_eq!(table(reversed), reference);
        let mut rotated = rules.to_vec();
        rotated.rotate_left(1);
        assert_eq!(table(rotated), reference);
    }
}

//! A pattern or a wildcard is the per-directory default for entries without a
//! literal rule, so it beats subtree inheritance. A child allowlist sits
//! between the two: it names its children like a literal rule, but only within
//! one host directory, so a literal rule beats it and it beats the defaults. A
//! deeper literal rule overrides the subtree it sits in. `hidden` terminates
//! the walk, because a nonexistent directory has no context to resolve children
//! against.
//!
//! Evaluation is live: nothing is precomputed per host entry, so a host
//! directory created after a rule was written is covered at its next lookup.

use alloc::vec::Vec;

use super::children::{RuleChild, RuleChildId, resumed_after};
use super::mode::EffectiveMode;
use super::name::Name;
use super::path::NamespacePath;
use super::table::{HostBacking, RuleTable};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DirState {
    Synthesized,
    HostBacked {
        backing: HostBacking,
        mode: EffectiveMode,
    },
}

/// One host directory grafted at two namespace paths is two distinct
/// directories, because their children may differ by policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirContext {
    path: NamespacePath,
    state: DirState,
}

impl DirContext {
    #[must_use]
    pub fn root() -> Self {
        Self {
            path: NamespacePath::root(),
            state: DirState::Synthesized,
        }
    }

    #[must_use]
    pub fn new(path: NamespacePath, state: DirState) -> Self {
        Self { path, state }
    }

    #[must_use]
    pub fn path(&self) -> &NamespacePath {
        &self.path
    }

    #[must_use]
    pub fn state(&self) -> &DirState {
        &self.state
    }

    #[must_use]
    pub fn backing(&self) -> Option<&HostBacking> {
        match &self.state {
            DirState::Synthesized => None,
            DirState::HostBacked { backing, .. } => Some(backing),
        }
    }

    #[must_use]
    pub fn mode(&self) -> Option<EffectiveMode> {
        match &self.state {
            DirState::Synthesized => None,
            DirState::HostBacked { mode, .. } => Some(*mode),
        }
    }

    /// Returns `None` when the entry does not exist, which is also how a hidden
    /// entry terminates a walk.
    #[must_use]
    pub fn child(&self, name: &Name, resolution: &Resolution) -> Option<Self> {
        Some(Self {
            path: self.path.child(name),
            state: resolution.dir_state()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    HostBacked {
        backing: HostBacking,
        mode: EffectiveMode,
    },
    SynthesizedDir,
    /// `hidden` is indistinguishable from absence: no resolve, no stat, no
    /// listing.
    Nonexistent,
}

impl Resolution {
    #[must_use]
    pub fn is_admitted(&self) -> bool {
        !matches!(self, Self::Nonexistent)
    }

    #[must_use]
    pub fn mode(&self) -> Option<EffectiveMode> {
        match self {
            Self::HostBacked { mode, .. } => Some(*mode),
            Self::SynthesizedDir | Self::Nonexistent => None,
        }
    }

    #[must_use]
    pub fn backing(&self) -> Option<&HostBacking> {
        match self {
            Self::HostBacked { backing, .. } => Some(backing),
            Self::SynthesizedDir | Self::Nonexistent => None,
        }
    }

    #[must_use]
    pub fn dir_state(&self) -> Option<DirState> {
        match self {
            Self::HostBacked { backing, mode } => Some(DirState::HostBacked {
                backing: backing.clone(),
                mode: *mode,
            }),
            Self::SynthesizedDir => Some(DirState::Synthesized),
            Self::Nonexistent => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: Name,
    pub resolution: Resolution,
}

impl RuleTable {
    /// The name must be a single component, which [`Name`] enforces.
    #[must_use]
    pub fn resolve(&self, directory: &DirContext, name: &Name) -> Resolution {
        if let Some(rule) = self.literal_child(directory.path(), name) {
            return match (rule.mode.effective(), &rule.backing) {
                (Some(mode), Some(backing)) => Resolution::HostBacked {
                    backing: backing.clone(),
                    mode,
                },
                // Hidden is the only mode a validated table leaves without a backing.
                _ => Resolution::Nonexistent,
            };
        }

        if let Some(listed) = self
            .child_allowlist(directory.path())
            .and_then(|allowlist| allowlist.resolve(name))
        {
            return listed;
        }

        if let Some(pattern) = self.pattern(directory.path(), name) {
            match (pattern.effective(), directory.backing()) {
                (None, _) => return Resolution::Nonexistent,
                (Some(mode), Some(backing)) => {
                    return Resolution::HostBacked {
                        backing: backing.child(name),
                        mode,
                    };
                }
                // A pattern on a directory with no backing has nothing to match against. The
                // table build rejects that configuration.
                (Some(_), None) => {}
            }
        }

        if let Some(wildcard) = self.wildcard(directory.path()) {
            match (wildcard.effective(), directory.backing()) {
                (None, _) => return Resolution::Nonexistent,
                (Some(mode), Some(backing)) => {
                    return Resolution::HostBacked {
                        backing: backing.child(name),
                        mode,
                    };
                }
                // A wildcard on a directory with no backing has nothing to enumerate. The
                // table build rejects it.
                (Some(_), None) => {}
            }
        }

        if let DirState::HostBacked { backing, mode } = directory.state() {
            return Resolution::HostBacked {
                backing: backing.child(name),
                mode: *mode,
            };
        }

        if self.is_intermediate_child(directory.path(), name) {
            return Resolution::SynthesizedDir;
        }

        Resolution::Nonexistent
    }

    /// A synthesized directory ignores `host_names` and lists its visible
    /// structural children. A host-backed directory lists the host names no
    /// literal or allowlist rule gives it, then every literal and allowlisted
    /// child, so re-targeted grafts agree between lookup and readdir. Which
    /// part lists a name is decided by the rules alone, never by what the host
    /// directory has, so a name the host adds or removes while a listing runs
    /// is never listed twice or dropped. Each name is resolved as a lookup
    /// resolves it.
    ///
    /// The host entries come in the order of `host_names`, the rule children
    /// in the order of their ids ([`Self::rule_children`]). The rules cannot
    /// know whether an allowlisted entry exists on the host, so the caller
    /// drops one whose lookup finds nothing.
    ///
    /// `host_names` is consumed lazily, and only the entries the rules admit are
    /// stored. A listing that cannot hold a whole directory streams the same
    /// entries: each host name [`Self::lists_from_rules`] leaves to the host,
    /// resolved, then [`Self::rule_children`].
    #[must_use]
    pub fn enumerate(
        &self,
        directory: &DirContext,
        host_names: impl IntoIterator<Item = Name>,
    ) -> Vec<DirEntry> {
        let host = directory
            .backing()
            .is_some()
            .then_some(host_names)
            .into_iter()
            .flatten()
            .filter(|name| !self.lists_from_rules(directory, name));
        let rules = self
            .rule_children(directory)
            .iter()
            .map(|child| child.name().clone());
        host.chain(rules)
            .filter_map(|name| {
                let resolution = self.resolve(directory, &name);
                resolution
                    .is_admitted()
                    .then_some(DirEntry { name, resolution })
            })
            .collect()
    }

    /// The children a listing of `directory` takes from the rules, in the
    /// order of their ids, which a listing resumes after: every child of a
    /// synthesized directory, or what a host-backed directory lists after
    /// its host entries, where a literal rule or an allowlist pointing
    /// somewhere else may have no host child and must still be listed. The
    /// caller resolves each name, which filters hidden entries.
    #[must_use]
    pub fn rule_children(&self, directory: &DirContext) -> &[RuleChild] {
        match directory.state() {
            DirState::Synthesized => self.structural_children(directory.path()),
            DirState::HostBacked { .. } => self.children_after_host_entries(directory.path()),
        }
    }

    /// The rule children of `directory` after the one with the id `after`,
    /// all of them where `after` is `None`. The child with that id may be
    /// gone from the rules since: the ones after it are still the ones
    /// after its id.
    #[must_use]
    pub fn rule_children_after(
        &self,
        directory: &DirContext,
        after: Option<RuleChildId>,
    ) -> &[RuleChild] {
        resumed_after(self.rule_children(directory), after)
    }

    /// Whether a host-backed `directory` lists `name` from the rules, among
    /// [`Self::rule_children`], and so not among its host entries.
    #[must_use]
    pub fn lists_from_rules(&self, directory: &DirContext, name: &Name) -> bool {
        match directory.state() {
            DirState::Synthesized => false,
            DirState::HostBacked { .. } => self.lists_after_host_entries(directory.path(), name),
        }
    }

    #[must_use]
    pub fn walk(&self, path: &NamespacePath) -> Option<DirContext> {
        let mut directory = DirContext::root();
        for name in path.components() {
            let resolution = self.resolve(&directory, name);
            directory = directory.child(name, &resolution)?;
        }
        Some(directory)
    }

    /// Combines [`walk`](Self::walk) and [`resolve`](Self::resolve) over a whole
    /// path: the root is the synthesized directory every walk starts from.
    #[must_use]
    pub fn resolve_path(&self, path: &NamespacePath) -> Resolution {
        let (Some(parent), Some(name)) = (path.parent(), path.last()) else {
            return Resolution::SynthesizedDir;
        };
        self.walk(&parent)
            .map_or(Resolution::Nonexistent, |directory| {
                self.resolve(&directory, name)
            })
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;

    use super::*;
    use crate::mode::ShareMode;
    use crate::table::RuleSpec;
    use crate::test_support::{describe, describe_backing, dir, listing, name, path, table};

    fn resolve(table: &RuleTable, directory: &str, entry: &str) -> String {
        describe(&table.resolve(&dir(table, directory), &name(entry)))
    }

    fn project_table() -> RuleTable {
        table([
            RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
            RuleSpec::new("/project/*", ShareMode::Hidden),
            RuleSpec::new("/project/notes.txt", ShareMode::Ro),
        ])
    }

    #[test]
    fn step_1_a_literal_rule_wins() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/ro", ShareMode::Ro),
            RuleSpec::new("/a/secret", ShareMode::Hidden),
        ]);
        assert_eq!(
            resolve(&table, "/", "a"),
            "Rw graft=\"/srv/a\" relative=\"\""
        );
        assert_eq!(
            resolve(&table, "/a", "ro"),
            "Ro graft=\"/srv/a\" relative=\"ro\""
        );
        assert_eq!(resolve(&table, "/a", "secret"), "Nonexistent");
    }

    /// The parent is grafted `rw`, its children are hidden by a bare `*`, and one
    /// family is un-hidden by a pattern. The second directory has no wildcard, the
    /// only place where the enclosing default is observable.
    fn family_table() -> RuleTable {
        table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Hidden),
            RuleSpec::new("/a", ShareMode::Ro).with_match("project-*"),
            RuleSpec::new("/a/project-pinned", ShareMode::Rw),
            RuleSpec::new("/plain", ShareMode::Rw).with_target("/srv/plain"),
            RuleSpec::new("/plain", ShareMode::Ro).with_match("keep-*"),
        ])
    }

    #[test]
    fn step_2_a_pattern_governs_the_names_it_covers() {
        let table = family_table();
        assert_eq!(
            resolve(&table, "/a", "project-one"),
            "Ro graft=\"/srv/a\" relative=\"project-one\""
        );
        assert_eq!(
            resolve(&table, "/a", "project-"),
            "Ro graft=\"/srv/a\" relative=\"project-\""
        );
        assert_eq!(resolve(&table, "/a", "project"), "Nonexistent");
    }

    #[test]
    fn the_specificity_chain_runs_literal_then_pattern_then_wildcard() {
        let table = family_table();
        assert_eq!(
            resolve(&table, "/a", "project-pinned"),
            "Rw graft=\"/srv/a\" relative=\"project-pinned\"",
            "a literal rule beats the pattern covering the same name"
        );
        assert_eq!(
            resolve(&table, "/a", "project-two"),
            "Ro graft=\"/srv/a\" relative=\"project-two\"",
            "a pattern beats the bare `*`"
        );
        assert_eq!(
            resolve(&table, "/a", "unrelated"),
            "Nonexistent",
            "and the bare `*` decides what nothing else claims"
        );

        assert_eq!(
            resolve(&table, "/plain", "keep-one"),
            "Ro graft=\"/srv/plain\" relative=\"keep-one\"",
            "a pattern beats the enclosing default"
        );
        assert_eq!(
            resolve(&table, "/plain", "misc"),
            "Rw graft=\"/srv/plain\" relative=\"misc\"",
            "and the enclosing default is what decides the rest"
        );
    }

    #[test]
    fn a_hidden_pattern_makes_its_matches_nonexistent() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a", ShareMode::Hidden).with_match(".*"),
        ]);
        assert_eq!(resolve(&table, "/a", ".git"), "Nonexistent");
        assert_eq!(table.walk(&path("/a/.git")), None);
        assert_eq!(table.walk(&path("/a/.git/config")), None);
        assert_eq!(
            listing(&table.enumerate(&dir(&table, "/a"), [name(".git"), name("src")])),
            [r#"src Rw graft="/srv/a" relative="src""#.to_owned()]
        );
    }

    #[test]
    fn the_leading_dot_rule_holds_at_resolution() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Hidden),
            RuleSpec::new("/a", ShareMode::Ro).with_match("*-a"),
            RuleSpec::new("/a", ShareMode::Rw).with_match(".b-*"),
        ]);
        assert_eq!(
            resolve(&table, "/a", ".b-a"),
            "Rw graft=\"/srv/a\" relative=\".b-a\""
        );
        assert_eq!(resolve(&table, "/a", ".x-a"), "Nonexistent");
        assert_eq!(
            resolve(&table, "/a", "x-a"),
            "Ro graft=\"/srv/a\" relative=\"x-a\""
        );
    }

    #[test]
    fn descent_into_a_pattern_admitted_directory_inherits_the_pattern_mode() {
        let table = family_table();
        let child = dir(&table, "/a/project-one");
        assert_eq!(child.mode(), Some(EffectiveMode::Ro));
        assert_eq!(
            child.backing().map(describe_backing).as_deref(),
            Some("graft=\"/srv/a\" relative=\"project-one\"")
        );
        assert_eq!(
            resolve(&table, "/a/project-one", "deeper"),
            "Ro graft=\"/srv/a\" relative=\"project-one/deeper\""
        );
    }

    #[test]
    fn step_3_a_wildcard_governs_the_host_children() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Ro),
        ]);
        assert_eq!(
            resolve(&table, "/a", "anything"),
            "Ro graft=\"/srv/a\" relative=\"anything\""
        );
    }

    #[test]
    fn step_4_a_graft_is_a_subtree() {
        let table = table([RuleSpec::new("/a", ShareMode::Ro).with_target("/srv/a")]);
        assert_eq!(
            resolve(&table, "/a", "child"),
            "Ro graft=\"/srv/a\" relative=\"child\""
        );
        assert_eq!(
            resolve(&table, "/a/child", "grandchild"),
            "Ro graft=\"/srv/a\" relative=\"child/grandchild\""
        );
    }

    #[test]
    fn step_5_intermediate_components_are_synthesized_directories() {
        let table =
            table([RuleSpec::new("/deep/inside/graft", ShareMode::Rw).with_target("/srv/graft")]);
        assert_eq!(resolve(&table, "/", "deep"), "SynthesizedDir");
        assert_eq!(resolve(&table, "/deep", "inside"), "SynthesizedDir");
        assert_eq!(
            resolve(&table, "/deep/inside", "graft"),
            "Rw graft=\"/srv/graft\" relative=\"\""
        );
        assert!(dir(&table, "/deep").backing().is_none());
        assert_eq!(dir(&table, "/deep").mode(), None);
    }

    #[test]
    fn step_6_a_namespace_is_empty_by_default() {
        let empty = table([]);
        assert_eq!(resolve(&empty, "/", "anything"), "Nonexistent");

        let table = table([RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a")]);
        assert_eq!(resolve(&table, "/", "b"), "Nonexistent");
    }

    #[test]
    fn a_wildcard_beats_subtree_inheritance() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Hidden),
        ]);
        assert_eq!(resolve(&table, "/a", "child"), "Nonexistent");
    }

    #[test]
    fn a_literal_rule_beats_a_wildcard() {
        let table = project_table();
        assert_eq!(
            resolve(&table, "/project", "notes.txt"),
            "Ro graft=\"/srv/project\" relative=\"notes.txt\""
        );
        assert_eq!(resolve(&table, "/project", "other"), "Nonexistent");
    }

    #[test]
    fn a_deeper_literal_rule_upgrades_the_subtree_it_sits_in() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Ro).with_target("/srv/a"),
            RuleSpec::new("/a/writable", ShareMode::Rw),
        ]);
        assert_eq!(
            resolve(&table, "/a", "writable"),
            "Rw graft=\"/srv/a\" relative=\"writable\""
        );
        assert_eq!(
            resolve(&table, "/a", "other"),
            "Ro graft=\"/srv/a\" relative=\"other\""
        );
        assert_eq!(
            resolve(&table, "/a/writable", "inner"),
            "Rw graft=\"/srv/a\" relative=\"writable/inner\""
        );
    }

    #[test]
    fn a_deeper_literal_rule_hides_inside_the_subtree_it_sits_in() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/secret", ShareMode::Hidden),
        ]);
        assert_eq!(resolve(&table, "/a", "secret"), "Nonexistent");
        assert_eq!(
            resolve(&table, "/a", "public"),
            "Rw graft=\"/srv/a\" relative=\"public\""
        );
    }

    #[test]
    fn hidden_terminates_the_walk() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/secret", ShareMode::Hidden),
        ]);
        let a = dir(&table, "/a");
        let resolution = table.resolve(&a, &name("secret"));
        assert_eq!(a.child(&name("secret"), &resolution), None);
        assert_eq!(table.walk(&path("/a/secret")), None);
        assert_eq!(table.walk(&path("/a/secret/key")), None);
    }

    #[test]
    fn descent_into_a_wildcard_admitted_directory_inherits_the_wildcard_mode() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Ro),
        ]);
        let child = dir(&table, "/a/sub");
        assert_eq!(child.mode(), Some(EffectiveMode::Ro));
        assert_eq!(
            child.backing().map(describe_backing).as_deref(),
            Some("graft=\"/srv/a\" relative=\"sub\"")
        );
        assert_eq!(
            resolve(&table, "/a/sub", "deeper"),
            "Ro graft=\"/srv/a\" relative=\"sub/deeper\""
        );
    }

    #[test]
    fn walking_starts_at_a_synthesized_root() {
        let table = table([]);
        let root = table
            .walk(&NamespacePath::root())
            .expect("the root always exists");
        assert_eq!(root, DirContext::root());
        assert_eq!(root.path(), &NamespacePath::root());
        assert_eq!(root.state(), &DirState::Synthesized);
        assert_eq!(root.backing(), None);
    }

    #[test]
    fn walking_carries_the_namespace_path() {
        let table = table([RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a")]);
        let directory = dir(&table, "/a/b/c");
        assert_eq!(directory.path(), &path("/a/b/c"));
        assert_eq!(
            directory.state(),
            &DirState::HostBacked {
                backing: HostBacking::graft_root("/srv/a".into()).extend(&[name("b"), name("c")]),
                mode: EffectiveMode::Rw,
            }
        );
    }

    #[test]
    fn enumerating_a_synthesized_directory_lists_exactly_its_visible_children() {
        let table = table([
            RuleSpec::new("/deep/graft", ShareMode::Rw).with_target("/srv/graft"),
            RuleSpec::new("/other", ShareMode::Ro).with_target("/srv/other"),
            RuleSpec::new("/nope", ShareMode::Hidden),
        ]);
        let root = DirContext::root();
        assert_eq!(
            listing(&table.enumerate(&root, [])),
            [
                "deep SynthesizedDir".to_owned(),
                r#"other Ro graft="/srv/other" relative="""#.to_owned(),
            ]
        );
        assert_eq!(
            listing(&table.enumerate(&dir(&table, "/deep"), [])),
            [r#"graft Rw graft="/srv/graft" relative="""#.to_owned()]
        );
    }

    #[test]
    fn enumerating_a_host_backed_directory_decides_per_entry() {
        let table = project_table();
        let project = dir(&table, "/project");
        let names = [name("notes.txt"), name("secret"), name("build")];
        assert_eq!(
            listing(&table.enumerate(&project, names)),
            [r#"notes.txt Ro graft="/srv/project" relative="notes.txt""#.to_owned()]
        );
    }

    #[test]
    fn host_backed_enumeration_includes_a_retargeted_literal_absent_from_host() {
        let table = table([
            RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
            RuleSpec::new("/project/*", ShareMode::Hidden),
            RuleSpec::new("/project/external", ShareMode::Ro).with_target("/srv/external"),
        ]);
        let project = dir(&table, "/project");

        assert_eq!(
            listing(&table.enumerate(&project, [name("unlisted-host-child")])),
            [r#"external Ro graft="/srv/external" relative="""#.to_owned()]
        );
    }

    #[test]
    fn entries_the_rules_drop_are_not_listed() {
        let table = project_table();
        let directory = dir(&table, "/project");
        let mut names: Vec<Name> = (0..1000)
            .map(|index| name(&format!("entry-{index:04}")))
            .collect();
        names.push(name("notes.txt"));

        let listed = table.enumerate(&directory, names);
        assert_eq!(
            listing(&listed),
            [r#"notes.txt Ro graft="/srv/project" relative="notes.txt""#.to_owned()]
        );
    }

    /// `ro` is a host child a literal rule names, and `beta` and `zeta` exist
    /// only because a rule does. Every one of them is listed after the host
    /// entries, whatever the host directory has.
    #[test]
    fn a_listing_keeps_the_host_order_of_the_names_no_rule_gives_then_lists_every_rule_child() {
        let table = table([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/ro", ShareMode::Ro),
            RuleSpec::new("/a/zeta", ShareMode::Ro).with_target("/srv/zeta"),
            RuleSpec::new("/a/beta", ShareMode::Ro).with_target("/srv/beta"),
        ]);
        let directory = dir(&table, "/a");
        let names = |listed: &[DirEntry]| -> Vec<String> {
            listed.iter().map(|entry| entry.name.to_string()).collect()
        };
        for (host, expected) in [
            (
                vec!["alpha", "ro", "zulu"],
                ["alpha", "zulu", "beta", "ro", "zeta"],
            ),
            (
                vec!["zulu", "ro", "alpha"],
                ["zulu", "alpha", "beta", "ro", "zeta"],
            ),
        ] {
            let listed = table.enumerate(&directory, host.into_iter().map(name));
            assert_eq!(names(&listed), expected);
        }
        let listed = table.enumerate(&directory, ["zeta", "alpha"].map(name));
        assert_eq!(names(&listed), ["alpha", "beta", "ro", "zeta"]);
        let listed = table.enumerate(&directory, []);
        assert_eq!(
            names(&listed),
            ["beta", "ro", "zeta"],
            "a rule child the host directory lacks is listed all the same"
        );
    }

    #[test]
    fn a_synthesized_directory_lists_in_the_tables_order() {
        let table = table([
            RuleSpec::new("/zulu", ShareMode::Rw).with_target("/srv/zulu"),
            RuleSpec::new("/mid/inner", ShareMode::Rw).with_target("/srv/inner"),
            RuleSpec::new("/alpha", ShareMode::Rw).with_target("/srv/alpha"),
        ]);
        let listed = table.enumerate(&dir(&table, "/"), [name("ignored")]);
        let expected = ["alpha", "mid", "zulu"].map(name);
        assert_eq!(
            listed
                .into_iter()
                .map(|entry| entry.name)
                .collect::<Vec<_>>(),
            expected
        );
    }

    /// The entries a listing that never holds its host directory sends from
    /// the rules, resumed after the rule child with the id `after`: each
    /// one, resolved, whatever the host directory has.
    fn streamed_rule_children(
        table: &RuleTable,
        directory: &DirContext,
        after: Option<RuleChildId>,
    ) -> Vec<DirEntry> {
        table
            .rule_children_after(directory, after)
            .iter()
            .map(|child| DirEntry {
                name: child.name().clone(),
                resolution: table.resolve(directory, child.name()),
            })
            .filter(|entry| entry.resolution.is_admitted())
            .collect()
    }

    /// Each host name the rules admit and leave to the host, as a listing
    /// reads them one at a time.
    fn streamed_host_entries(
        table: &RuleTable,
        directory: &DirContext,
        host: &[Name],
    ) -> Vec<DirEntry> {
        if directory.backing().is_none() {
            return Vec::new();
        }
        host.iter()
            .filter(|name| !table.lists_from_rules(directory, name))
            .map(|name| DirEntry {
                name: name.clone(),
                resolution: table.resolve(directory, name),
            })
            .filter(|entry| entry.resolution.is_admitted())
            .collect()
    }

    fn store_base() -> RuleSpec {
        RuleSpec::new("/nix/store", ShareMode::Rw).with_target("/srv/vm/nix-store")
    }

    fn store_allowlist(names: &[&str]) -> RuleSpec {
        RuleSpec::new("/nix/store", ShareMode::Ro)
            .with_target("/nix/store")
            .with_names(names.iter().copied().map(name))
    }

    /// Tables with literal, intermediate, allowlisted and hidden children, and
    /// each directory with the host names it has.
    fn listed_directories() -> Vec<(RuleTable, &'static str, Vec<&'static str>)> {
        vec![
            (
                project_table(),
                "/project",
                vec!["notes.txt", "secret", "build"],
            ),
            (
                table([
                    RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
                    RuleSpec::new("/a/ro", ShareMode::Ro),
                    RuleSpec::new("/a/zeta", ShareMode::Ro).with_target("/srv/zeta"),
                    RuleSpec::new("/a/beta", ShareMode::Ro).with_target("/srv/beta"),
                ]),
                "/a",
                vec!["zeta", "alpha"],
            ),
            (
                table([store_base(), store_allowlist(&["glibc", "bash", "shared"])]),
                "/nix/store",
                vec!["new-build", "shared", ".lock"],
            ),
            (
                table([
                    store_base(),
                    store_allowlist(&["also-pinned", "listed", "secret"]),
                    RuleSpec::new("/nix/store/also-pinned", ShareMode::Rw)
                        .with_target("/srv/pinned"),
                    RuleSpec::new("/nix/store/secret", ShareMode::Hidden),
                ]),
                "/nix/store",
                vec!["secret", "listed", "other"],
            ),
            (
                table([store_allowlist(&["glibc", "bash"])]),
                "/nix/store",
                vec!["ignored"],
            ),
            (
                table([
                    store_allowlist(&["glibc"]),
                    RuleSpec::new("/deep/graft", ShareMode::Rw).with_target("/srv/graft"),
                    RuleSpec::new("/nope", ShareMode::Hidden),
                ]),
                "/",
                vec!["ignored"],
            ),
        ]
    }

    #[test]
    fn a_streamed_listing_lists_what_enumerate_lists_in_the_same_order() {
        for (table, at, host) in listed_directories() {
            let directory = dir(&table, at);
            let host: Vec<Name> = host.into_iter().map(name).collect();
            let mut streamed = streamed_host_entries(&table, &directory, &host);
            streamed.extend(streamed_rule_children(&table, &directory, None));
            assert_eq!(
                listing(&streamed),
                listing(&table.enumerate(&directory, host.iter().cloned())),
                "{at}"
            );
        }
    }

    #[test]
    fn a_streamed_listing_resumed_after_any_rule_child_lists_the_rest_of_enumerate() {
        for (table, at, host) in listed_directories() {
            let directory = dir(&table, at);
            let host: Vec<Name> = host.into_iter().map(name).collect();
            let whole = table.enumerate(&directory, host.iter().cloned());
            let children = table.rule_children(&directory);
            for (consumed, last) in children.iter().enumerate() {
                let rest: Vec<DirEntry> = whole
                    .iter()
                    .filter(|entry| {
                        children[consumed + 1..]
                            .iter()
                            .any(|child| child.name() == &entry.name)
                    })
                    .cloned()
                    .collect();
                assert_eq!(
                    listing(&streamed_rule_children(&table, &directory, Some(last.id()))),
                    listing(&rest),
                    "{at} after {}",
                    last.name()
                );
            }
        }
    }

    #[test]
    fn a_host_backed_directory_lists_its_literal_and_allowlisted_children_once_each() {
        let rule_children = |table: &RuleTable, at: &str| -> Vec<Name> {
            table
                .rule_children(&dir(table, at))
                .iter()
                .map(|child| child.name().clone())
                .collect()
        };
        let grafted = table([
            store_base(),
            store_allowlist(&["also-pinned", "listed", "alpha"]),
            RuleSpec::new("/nix/store/also-pinned", ShareMode::Rw).with_target("/srv/pinned"),
            RuleSpec::new("/nix/store/zeta", ShareMode::Ro).with_target("/srv/zeta"),
        ]);
        assert_eq!(
            rule_children(&grafted, "/nix/store"),
            ["alpha", "also-pinned", "listed", "zeta"].map(name)
        );
        let store = dir(&grafted, "/nix/store");
        for (child, from_rules) in [("also-pinned", true), ("alpha", true), ("other", false)] {
            assert_eq!(
                grafted.lists_from_rules(&store, &name(child)),
                from_rules,
                "{child}"
            );
        }
        let synthesized = table([store_allowlist(&["listed", "alpha"])]);
        assert_eq!(
            rule_children(&synthesized, "/nix/store"),
            ["alpha", "listed"].map(name)
        );
        assert_eq!(rule_children(&synthesized, "/nix/store/alpha"), []);
    }

    #[test]
    fn resolutions_report_what_they_admitted() {
        let table = project_table();
        let project = dir(&table, "/project");
        let notes = table.resolve(&project, &name("notes.txt"));
        assert!(notes.is_admitted());
        assert_eq!(notes.mode(), Some(EffectiveMode::Ro));
        assert_eq!(
            notes.backing().map(describe_backing).as_deref(),
            Some("graft=\"/srv/project\" relative=\"notes.txt\"")
        );

        let synthesized = Resolution::SynthesizedDir;
        assert!(synthesized.is_admitted());
        assert_eq!(synthesized.mode(), None);
        assert_eq!(synthesized.backing(), None);
        assert_eq!(synthesized.dir_state(), Some(DirState::Synthesized));

        let hidden = table.resolve(&project, &name("secret"));
        assert!(!hidden.is_admitted());
        assert_eq!(hidden.mode(), None);
        assert_eq!(hidden.backing(), None);
        assert_eq!(hidden.dir_state(), None);
    }

    #[test]
    fn a_context_can_be_built_without_walking_to_it() {
        let built = DirContext::new(
            path("/a"),
            DirState::HostBacked {
                backing: HostBacking::graft_root("/srv/a".into()),
                mode: EffectiveMode::Rw,
            },
        );
        let table = table([RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a")]);
        assert_eq!(built, dir(&table, "/a"));
    }
}

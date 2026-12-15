use alloc::collections::BTreeMap;

use super::RuleTable;
use crate::mode::ShareMode;
use crate::path::NamespacePath;
use crate::resolve::DirState;

fn subtree_entries<'a, V>(
    map: &'a BTreeMap<NamespacePath, V>,
    path: &'a NamespacePath,
) -> impl Iterator<Item = (&'a NamespacePath, &'a V)> {
    map.range(path..).take_while(|(key, _)| key.is_within(path))
}

impl RuleTable {
    #[must_use]
    pub fn is_immutable_at(&self, path: &NamespacePath) -> bool {
        let Some(context) = self.walk(path) else {
            return false;
        };
        let resolves_immutable = match context.state() {
            DirState::Synthesized => true,
            DirState::HostBacked { mode, .. } => mode.is_immutable(),
        };
        resolves_immutable
            && self
                .modes_at_or_below(path)
                .all(|mode| matches!(mode, ShareMode::Immutable | ShareMode::Hidden))
    }

    #[must_use]
    pub fn subtree_unchanged(&self, other: &Self, path: &NamespacePath) -> bool {
        self.walk(path) == other.walk(path)
            && subtree_entries(&self.literals, path)
                .filter(|(key, _)| *key != path)
                .eq(subtree_entries(&other.literals, path).filter(|(key, _)| *key != path))
            && subtree_entries(&self.wildcards, path).eq(subtree_entries(&other.wildcards, path))
            && subtree_entries(&self.patterns, path).eq(subtree_entries(&other.patterns, path))
            && subtree_entries(&self.allowlists, path).eq(subtree_entries(&other.allowlists, path))
    }

    fn modes_at_or_below<'a>(
        &'a self,
        path: &'a NamespacePath,
    ) -> impl Iterator<Item = ShareMode> + 'a {
        let literals = subtree_entries(&self.literals, path).map(|(_, rule)| rule.mode);
        let wildcards = subtree_entries(&self.wildcards, path).map(|(_, mode)| *mode);
        let patterns = subtree_entries(&self.patterns, path)
            .flat_map(|(_, at_level)| at_level.values().copied());
        let allowlists = subtree_entries(&self.allowlists, path)
            .map(|(_, allowlist)| ShareMode::from(allowlist.mode()));
        literals.chain(wildcards).chain(patterns).chain(allowlists)
    }
}

#[cfg(test)]
mod tests {
    use crate::mode::ShareMode;
    use crate::table::RuleSpec;
    use crate::test_support::{name, path, table};

    fn store() -> RuleSpec {
        RuleSpec::new("/store", ShareMode::Immutable).with_target("/srv/store")
    }

    #[test]
    fn an_immutable_rule_and_what_inherits_it_are_immutable() {
        let rules = table([store()]);
        assert!(rules.is_immutable_at(&path("/store")));
        assert!(
            rules.is_immutable_at(&path("/store/sub/deeper")),
            "an entry without a rule of its own inherits the mode of its parent"
        );
    }

    #[test]
    fn a_writable_rule_beneath_the_path_makes_it_mutable() {
        let rules = table([
            store(),
            RuleSpec::new("/store/scratch", ShareMode::Rw).with_target("/srv/scratch"),
        ]);
        assert!(!rules.is_immutable_at(&path("/store")));
        assert!(!rules.is_immutable_at(&path("/store/scratch")));
        assert!(
            rules.is_immutable_at(&path("/store/sub")),
            "a sibling beneath the same parent does not reach into this subtree"
        );
    }

    #[test]
    fn every_kind_of_rule_beneath_the_path_counts() {
        let wildcard = table([store(), RuleSpec::new("/store/sub/*", ShareMode::Ro)]);
        assert!(!wildcard.is_immutable_at(&path("/store")));
        assert!(wildcard.is_immutable_at(&path("/store/other")));

        let pattern = table([
            store(),
            RuleSpec::new("/store/sub", ShareMode::Rw).with_match("*.tmp"),
        ]);
        assert!(!pattern.is_immutable_at(&path("/store")));

        let allowlist = |mode| {
            table([RuleSpec::new("/closure", mode)
                .with_target("/srv/store")
                .with_names([name("kept")])])
        };
        assert!(!allowlist(ShareMode::Ro).is_immutable_at(&path("/closure")));
        assert!(allowlist(ShareMode::Immutable).is_immutable_at(&path("/closure")));
    }

    #[test]
    fn a_hidden_rule_beneath_the_path_keeps_it_immutable() {
        let rules = table([store(), RuleSpec::new("/store/secret", ShareMode::Hidden)]);
        assert!(rules.is_immutable_at(&path("/store")));
        assert!(
            !rules.is_immutable_at(&path("/store/secret")),
            "a hidden path does not resolve"
        );
    }

    #[test]
    fn a_synthesized_directory_is_immutable_when_everything_beneath_it_is() {
        let only_immutable = table([store()]);
        assert!(only_immutable.is_immutable_at(&path("/")));

        let mixed = table([
            store(),
            RuleSpec::new("/work", ShareMode::Rw).with_target("/srv/work"),
        ]);
        assert!(!mixed.is_immutable_at(&path("/")));
        assert!(mixed.is_immutable_at(&path("/store")));
    }

    #[test]
    fn a_path_sharing_a_byte_prefix_is_not_beneath_it() {
        let rules = table([
            store(),
            RuleSpec::new("/storefront", ShareMode::Rw).with_target("/srv/front"),
        ]);
        assert!(rules.is_immutable_at(&path("/store")));
    }

    #[test]
    fn a_read_only_or_missing_path_is_not_immutable() {
        let rules = table([RuleSpec::new("/data", ShareMode::Ro).with_target("/srv/data")]);
        assert!(!rules.is_immutable_at(&path("/data")));
        assert!(!rules.is_immutable_at(&path("/elsewhere")));
    }

    #[test]
    fn subtree_unchanged_ignores_unrelated_siblings_and_prefix_matches() {
        let base = table([
            RuleSpec::new("/tree", ShareMode::Rw).with_target("/srv/tree"),
            RuleSpec::new("/tree/sub", ShareMode::Immutable),
        ]);
        let with_siblings = table([
            RuleSpec::new("/tree", ShareMode::Rw).with_target("/srv/tree"),
            RuleSpec::new("/tree/sub", ShareMode::Immutable),
            RuleSpec::new("/tree/sub2", ShareMode::Rw).with_target("/srv/sub2"),
            RuleSpec::new("/other", ShareMode::Rw).with_target("/srv/other"),
        ]);
        assert!(base.subtree_unchanged(&with_siblings, &path("/tree/sub")));
        assert!(with_siblings.subtree_unchanged(&base, &path("/tree/sub")));
        assert!(base.subtree_unchanged(&with_siblings, &path("/tree/sub/deep")));
        assert!(!base.subtree_unchanged(&with_siblings, &path("/tree")));
        assert!(!base.subtree_unchanged(&with_siblings, &path("/")));
    }

    #[test]
    fn subtree_unchanged_detects_ancestor_backing_or_mode_changes_affecting_path() {
        let base = table([
            RuleSpec::new("/tree", ShareMode::Rw).with_target("/srv/tree"),
            RuleSpec::new("/tree/sub", ShareMode::Immutable),
        ]);
        let parent_mode_changed = table([
            RuleSpec::new("/tree", ShareMode::Ro).with_target("/srv/tree"),
            RuleSpec::new("/tree/sub", ShareMode::Immutable),
        ]);
        assert!(
            base.subtree_unchanged(&parent_mode_changed, &path("/tree/sub")),
            "parent mode change does not alter literal child with identical mode and backing"
        );

        let parent_target_changed = table([
            RuleSpec::new("/tree", ShareMode::Rw).with_target("/srv/tree-v2"),
            RuleSpec::new("/tree/sub", ShareMode::Immutable),
        ]);
        assert!(
            !base.subtree_unchanged(&parent_target_changed, &path("/tree/sub")),
            "derived backing of /tree/sub changed when enclosing graft target changed"
        );

        let inherited =
            table([RuleSpec::new("/tree", ShareMode::Immutable).with_target("/srv/tree")]);
        let inherited_mode_changed =
            table([RuleSpec::new("/tree", ShareMode::Ro).with_target("/srv/tree")]);
        assert!(!inherited.subtree_unchanged(&inherited_mode_changed, &path("/tree/sub")));

        let self_hidden = table([
            RuleSpec::new("/tree", ShareMode::Rw).with_target("/srv/tree"),
            RuleSpec::new("/tree/sub", ShareMode::Hidden),
        ]);
        assert!(!base.subtree_unchanged(&self_hidden, &path("/tree/sub")));
    }

    #[test]
    fn subtree_unchanged_detects_every_kind_of_rule_change_at_or_below_path() {
        let base = table([store()]);

        let child_hidden = table([store(), RuleSpec::new("/store/secret", ShareMode::Hidden)]);
        assert!(!base.subtree_unchanged(&child_hidden, &path("/store")));

        let child_retarget = table([
            store(),
            RuleSpec::new("/store/nested", ShareMode::Immutable).with_target("/srv/other"),
        ]);
        assert!(!base.subtree_unchanged(&child_retarget, &path("/store")));

        let with_wildcard = table([store(), RuleSpec::new("/store/*", ShareMode::Immutable)]);
        assert!(!base.subtree_unchanged(&with_wildcard, &path("/store")));

        let deep_wildcard = table([store(), RuleSpec::new("/store/sub/*", ShareMode::Ro)]);
        assert!(!base.subtree_unchanged(&deep_wildcard, &path("/store")));
        assert!(base.subtree_unchanged(&deep_wildcard, &path("/store/other")));

        let with_pattern = table([
            store(),
            RuleSpec::new("/store", ShareMode::Hidden).with_match("*.tmp"),
        ]);
        assert!(!base.subtree_unchanged(&with_pattern, &path("/store")));

        let deep_pattern = table([
            store(),
            RuleSpec::new("/store/sub", ShareMode::Hidden).with_match("*.tmp"),
        ]);
        assert!(!base.subtree_unchanged(&deep_pattern, &path("/store")));
        assert!(base.subtree_unchanged(&deep_pattern, &path("/store/other")));
    }

    #[test]
    fn subtree_unchanged_handles_allowlists_and_synthesized_directories() {
        let allow_one = table([RuleSpec::new("/closure", ShareMode::Immutable)
            .with_target("/srv/store")
            .with_names([name("kept")])]);
        let allow_two = table([RuleSpec::new("/closure", ShareMode::Immutable)
            .with_target("/srv/store")
            .with_names([name("kept"), name("extra")])]);
        let allow_removed = table([RuleSpec::new("/closure", ShareMode::Immutable)
            .with_target("/srv/store")
            .with_names([name("extra")])]);

        assert!(
            !allow_one.subtree_unchanged(&allow_two, &path("/closure")),
            "adding an allowlisted child changes the directory at /closure"
        );
        assert!(
            allow_one.subtree_unchanged(&allow_two, &path("/closure/kept")),
            "an unrelated allowlist sibling leaves /closure/kept unchanged"
        );
        assert!(
            !allow_one.subtree_unchanged(&allow_removed, &path("/closure/kept")),
            "removing /closure/kept from the allowlist changes its resolution"
        );

        let synth_base =
            table([RuleSpec::new("/group/a", ShareMode::Immutable).with_target("/srv/a")]);
        let synth_with_outside = table([
            RuleSpec::new("/group/a", ShareMode::Immutable).with_target("/srv/a"),
            RuleSpec::new("/outside", ShareMode::Rw).with_target("/srv/outside"),
        ]);
        let synth_with_child = table([
            RuleSpec::new("/group/a", ShareMode::Immutable).with_target("/srv/a"),
            RuleSpec::new("/group/b", ShareMode::Immutable).with_target("/srv/b"),
        ]);
        assert!(synth_base.subtree_unchanged(&synth_with_outside, &path("/group")));
        assert!(!synth_base.subtree_unchanged(&synth_with_child, &path("/group")));
    }
}

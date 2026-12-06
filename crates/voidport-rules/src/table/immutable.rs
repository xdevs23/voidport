//! A session mounted at a path beneath which nothing changes may keep every
//! name and attribute it was shown for as long as the rules stay as they are.
//! That holds where the path itself resolves immutable or synthesized, and
//! every rule keyed at or beneath it admits only immutable entries or hides
//! them. Rules keyed above the path decide only the path itself, which the
//! walk to it resolves, and the entries beneath it inherit its mode where no
//! rule of their own sets one.

use super::RuleTable;
use crate::mode::ShareMode;
use crate::path::NamespacePath;
use crate::resolve::DirState;

impl RuleTable {
    /// Whether every entry reachable at and beneath `path` is immutable. A
    /// path that does not resolve, or is hidden, is not.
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

    /// The mode of every rule keyed at `path` or beneath it. The keys beneath
    /// a path sort right after it, so each kind is read from `path` onwards
    /// until the first key outside it.
    fn modes_at_or_below<'a>(
        &'a self,
        path: &'a NamespacePath,
    ) -> impl Iterator<Item = ShareMode> + 'a {
        let literals = self
            .literals
            .range(path..)
            .take_while(|(key, _)| key.is_within(path))
            .map(|(_, rule)| rule.mode);
        let wildcards = self
            .wildcards
            .range(path..)
            .take_while(|(key, _)| key.is_within(path))
            .map(|(_, mode)| *mode);
        let patterns = self
            .patterns
            .range(path..)
            .take_while(|(key, _)| key.is_within(path))
            .flat_map(|(_, at_level)| at_level.values().copied());
        let allowlists = self
            .allowlists
            .range(path..)
            .take_while(|(key, _)| key.is_within(path))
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
}

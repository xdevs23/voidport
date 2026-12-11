use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use super::allowlist::ChildAllowlist;
use super::children::{RuleChild, RuleChildIds, RuleChildren};
use super::mode::ShareMode;
use super::name::Name;
use super::path::{NamespacePath, PathError, RulePath};
use super::pattern::Pattern;

mod immutable;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostTarget(String);

impl HostTarget {
    #[must_use]
    pub fn new(path: impl Into<String>) -> Self {
        Self(path.into())
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for HostTarget {
    fn from(path: &str) -> Self {
        Self::new(path)
    }
}

impl From<String> for HostTarget {
    fn from(path: String) -> Self {
        Self::new(path)
    }
}

impl fmt::Display for HostTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostBacking {
    graft: Arc<HostTarget>,
    relative: Arc<[Name]>,
}

impl HostBacking {
    #[must_use]
    pub fn graft_root(graft: HostTarget) -> Self {
        Self {
            graft: Arc::new(graft),
            relative: Arc::from([]),
        }
    }

    #[must_use]
    pub fn graft(&self) -> &HostTarget {
        &self.graft
    }

    #[must_use]
    pub fn relative(&self) -> &[Name] {
        &self.relative
    }

    #[must_use]
    pub fn is_graft_root(&self) -> bool {
        self.relative.is_empty()
    }

    #[must_use]
    pub fn child(&self, name: &Name) -> Self {
        self.extend(core::slice::from_ref(name))
    }

    #[must_use]
    pub fn strip_prefix(&self, prefix: &Self) -> Option<&[Name]> {
        if self.graft != prefix.graft || !self.relative.starts_with(&prefix.relative) {
            return None;
        }
        Some(&self.relative[prefix.relative.len()..])
    }

    #[must_use]
    pub fn extend(&self, components: &[Name]) -> Self {
        Self {
            graft: self.graft.clone(),
            relative: self.relative.iter().chain(components).cloned().collect(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub path: String,
    pub mode: ShareMode,
    pub matches: Option<String>,
    pub target: Option<HostTarget>,
    pub names: Option<BTreeSet<Name>>,
}

impl RuleSpec {
    #[must_use]
    pub fn new(path: impl Into<String>, mode: ShareMode) -> Self {
        Self {
            path: path.into(),
            mode,
            matches: None,
            target: None,
            names: None,
        }
    }

    #[must_use]
    pub fn with_target(mut self, target: impl Into<HostTarget>) -> Self {
        self.target = Some(target.into());
        self
    }

    #[must_use]
    pub fn with_names(mut self, names: impl IntoIterator<Item = Name>) -> Self {
        self.names = Some(names.into_iter().collect());
        self
    }

    fn inspection_order(&self) -> (&str, Option<&str>, Option<&BTreeSet<Name>>) {
        (&self.path, self.matches.as_deref(), self.names.as_ref())
    }

    fn key(&self) -> Result<RulePath, PathError> {
        match (&self.matches, &self.names) {
            (Some(_), Some(_)) => Err(PathError::MatchWithNames),
            (Some(matches), None) => RulePath::parse_match(&self.path, matches),
            (None, Some(_)) => RulePath::parse_allowlist(&self.path),
            (None, None) => RulePath::parse(&self.path),
        }
    }
}

type KeyedLiterals = BTreeMap<NamespacePath, (ShareMode, Option<HostTarget>)>;

type KeyedWildcards = BTreeMap<NamespacePath, ShareMode>;

type KeyedPatterns = BTreeMap<NamespacePath, BTreeMap<Pattern, ShareMode>>;

type KeyedAllowlists = BTreeMap<NamespacePath, ChildAllowlist>;

#[derive(Default)]
struct KeyedRules {
    literals: KeyedLiterals,
    wildcards: KeyedWildcards,
    patterns: KeyedPatterns,
    allowlists: KeyedAllowlists,
}

type LiteralChildIndex = BTreeMap<NamespacePath, BTreeMap<Name, NamespacePath>>;

type ChildIndex = BTreeMap<NamespacePath, BTreeSet<Name>>;

type RuleChildIndex = BTreeMap<NamespacePath, RuleChildren>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiteralRule {
    pub mode: ShareMode,
    pub backing: Option<HostBacking>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleTable {
    literals: BTreeMap<NamespacePath, LiteralRule>,
    wildcards: KeyedWildcards,
    patterns: KeyedPatterns,
    allowlists: KeyedAllowlists,
    literal_children: LiteralChildIndex,
    intermediate_children: ChildIndex,
    rule_children: RuleChildIndex,
}

impl RuleTable {
    pub fn build(rules: impl IntoIterator<Item = RuleSpec>) -> Result<Self, TableError> {
        let keyed = Self::key_rules(rules)?;
        Self::check_pattern_overlap(&keyed.patterns)?;
        Self::check_reachability(&keyed)?;
        Self::check_default_backing(&keyed)?;
        let KeyedRules {
            literals,
            wildcards,
            patterns,
            allowlists,
        } = keyed;
        let literals = Self::derive_backings(literals, &allowlists)?;
        let (literal_children, intermediate_children) =
            Self::index_children(&literals, &allowlists);
        let rule_children = index_rule_children(
            &literal_children,
            &intermediate_children,
            &allowlists,
            &mut RuleChildIds::default(),
        );
        Ok(Self {
            literals,
            wildcards,
            patterns,
            allowlists,
            literal_children,
            intermediate_children,
            rule_children,
        })
    }

    #[must_use]
    pub fn literal(&self, path: &NamespacePath) -> Option<&LiteralRule> {
        self.literals.get(path)
    }

    pub fn literal_rules(&self) -> impl Iterator<Item = (&NamespacePath, &LiteralRule)> {
        self.literals.iter()
    }

    #[must_use]
    pub(crate) fn literal_child(
        &self,
        directory: &NamespacePath,
        name: &Name,
    ) -> Option<&LiteralRule> {
        let path = self.literal_children.get(directory)?.get(name)?;
        self.literals.get(path)
    }

    #[must_use]
    pub fn wildcard(&self, directory: &NamespacePath) -> Option<ShareMode> {
        self.wildcards.get(directory).copied()
    }

    #[must_use]
    pub fn pattern(&self, directory: &NamespacePath, name: &Name) -> Option<ShareMode> {
        self.patterns_at(directory)
            .find(|(matches, _)| matches.covers(name))
            .map(|(_, mode)| mode)
    }

    pub(crate) fn patterns_at(
        &self,
        directory: &NamespacePath,
    ) -> impl Iterator<Item = (&Pattern, ShareMode)> {
        self.patterns
            .get(directory)
            .into_iter()
            .flat_map(|at_level| at_level.iter().map(|(matches, mode)| (matches, *mode)))
    }

    #[must_use]
    pub fn child_allowlist(&self, directory: &NamespacePath) -> Option<&ChildAllowlist> {
        self.allowlists.get(directory)
    }

    pub fn child_allowlists(&self) -> impl Iterator<Item = (&NamespacePath, &ChildAllowlist)> {
        self.allowlists.iter()
    }

    #[must_use]
    pub(crate) fn is_intermediate_child(&self, directory: &NamespacePath, name: &Name) -> bool {
        self.intermediate_children
            .get(directory)
            .is_some_and(|names| names.contains(name))
    }

    #[must_use]
    pub fn structural_children(&self, directory: &NamespacePath) -> &[RuleChild] {
        self.rule_children
            .get(directory)
            .map(RuleChildren::structural)
            .unwrap_or_default()
    }

    pub(crate) fn children_after_host_entries(&self, directory: &NamespacePath) -> &[RuleChild] {
        self.rule_children
            .get(directory)
            .map(RuleChildren::after_host_entries)
            .unwrap_or_default()
    }

    pub(crate) fn lists_after_host_entries(&self, directory: &NamespacePath, name: &Name) -> bool {
        self.rule_children
            .get(directory)
            .is_some_and(|children| children.lists_after_host_entries(name))
    }

    pub fn number_children_after(&mut self, previous: Option<&Self>, ids: &mut RuleChildIds) {
        for (directory, children) in &mut self.rule_children {
            let before = previous.and_then(|previous| previous.rule_children.get(directory));
            children.number_after(before, ids);
        }
    }

    #[must_use]
    pub fn graft_targets(&self) -> BTreeSet<&HostTarget> {
        self.literals
            .values()
            .filter_map(|rule| rule.backing.as_ref())
            .map(HostBacking::graft)
            .chain(self.allowlists.values().map(ChildAllowlist::graft))
            .collect()
    }

    fn key_rules(rules: impl IntoIterator<Item = RuleSpec>) -> Result<KeyedRules, TableError> {
        let mut sorted: Vec<RuleSpec> = rules.into_iter().collect();
        sorted.sort_by(|left, right| left.inspection_order().cmp(&right.inspection_order()));
        let mut keyed = KeyedRules::default();
        for rule in sorted {
            let path = rule.key().map_err(|source| TableError::InvalidPath {
                path: rule.path.clone(),
                source,
            })?;
            let refuses_target = match &path {
                RulePath::Wildcard(_) | RulePath::Pattern(_) => true,
                RulePath::Literal(_) => rule.mode == ShareMode::Hidden,
                RulePath::Allowlist(_) => false,
            };
            if rule.target.is_some() && refuses_target {
                return Err(TableError::UnexpectedTarget { path });
            }
            let RuleSpec {
                mode,
                target,
                names,
                ..
            } = rule;
            let occupied = match &path {
                RulePath::Literal(entry) => keyed
                    .literals
                    .insert(entry.clone(), (mode, target))
                    .is_some(),
                RulePath::Wildcard(directory) => {
                    keyed.wildcards.insert(directory.clone(), mode).is_some()
                }
                RulePath::Pattern(key) => keyed
                    .patterns
                    .entry(key.directory.clone())
                    .or_default()
                    .insert(key.matches.clone(), mode)
                    .is_some(),
                RulePath::Allowlist(directory) => {
                    let allowlist = Self::key_allowlist(&path, mode, target, names)?;
                    keyed
                        .allowlists
                        .insert(directory.clone(), allowlist)
                        .is_some()
                }
            };
            if occupied {
                return Err(TableError::DuplicatePath { path });
            }
        }
        Ok(keyed)
    }

    fn key_allowlist(
        path: &RulePath,
        mode: ShareMode,
        target: Option<HostTarget>,
        names: Option<BTreeSet<Name>>,
    ) -> Result<ChildAllowlist, TableError> {
        let Some(mode) = mode.effective() else {
            return Err(TableError::HiddenAllowlist { path: path.clone() });
        };
        match (target, names) {
            (Some(target), Some(names)) => Ok(ChildAllowlist::new(target, mode, names)),
            _ => Err(TableError::AllowlistWithoutTarget { path: path.clone() }),
        }
    }

    fn check_pattern_overlap(patterns: &KeyedPatterns) -> Result<(), TableError> {
        for (directory, at_level) in patterns {
            let matches: Vec<&Pattern> = at_level.keys().collect();
            for (index, left) in matches.iter().enumerate() {
                for right in &matches[index + 1..] {
                    if left.overlaps(right) {
                        return Err(TableError::OverlappingPatterns {
                            path: pattern_rule(directory, left),
                            other: pattern_rule(directory, right),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn check_reachability(keyed: &KeyedRules) -> Result<(), TableError> {
        let KeyedRules {
            literals,
            wildcards,
            patterns,
            allowlists,
        } = keyed;
        let literal_paths = literals
            .keys()
            .map(|path| (RulePath::Literal(path.clone()), path.depth() - 1));
        let wildcard_paths = wildcards
            .keys()
            .map(|directory| (RulePath::Wildcard(directory.clone()), directory.depth()));
        let pattern_paths = patterns.iter().flat_map(|(directory, at_level)| {
            at_level
                .keys()
                .map(move |matches| (pattern_rule(directory, matches), directory.depth()))
        });
        let allowlist_paths = allowlists
            .keys()
            .map(|directory| (RulePath::Allowlist(directory.clone()), directory.depth()));
        for (rule, admitted_components) in literal_paths
            .chain(wildcard_paths)
            .chain(pattern_paths)
            .chain(allowlist_paths)
        {
            let path = rule.path().clone();
            for depth in 0..admitted_components {
                let directory = path.prefix(depth);
                let entry = path.prefix(depth + 1);
                let name = &path.components()[depth];
                let hidden_by = match literals.get(&entry) {
                    Some((ShareMode::Hidden, _)) => Some(RulePath::Literal(entry)),
                    Some(_) => None,
                    None if listing_allowlist(allowlists, &path, depth + 1).is_some() => None,
                    None => match covering_pattern(patterns, &directory, name) {
                        Some((matches, ShareMode::Hidden)) => {
                            Some(pattern_rule(&directory, matches))
                        }
                        Some(_) => None,
                        None => match wildcards.get(&directory) {
                            Some(ShareMode::Hidden) => Some(RulePath::Wildcard(directory)),
                            _ => None,
                        },
                    },
                };
                if let Some(hidden_by) = hidden_by {
                    return Err(TableError::Unreachable {
                        path: rule,
                        hidden_by,
                    });
                }
            }
        }
        Ok(())
    }

    fn check_default_backing(keyed: &KeyedRules) -> Result<(), TableError> {
        let KeyedRules {
            literals,
            wildcards,
            patterns,
            allowlists,
        } = keyed;
        let wildcard_rules = wildcards
            .keys()
            .map(|directory| (directory, RulePath::Wildcard(directory.clone())));
        let pattern_rules = patterns.iter().flat_map(|(directory, at_level)| {
            at_level
                .keys()
                .map(move |matches| (directory, pattern_rule(directory, matches)))
        });
        for (directory, rule) in wildcard_rules.chain(pattern_rules) {
            let grafted = (0..=directory.depth()).any(|depth| {
                let entry = directory.prefix(depth);
                literals.get(&entry).is_some_and(|(mode, _)| mode.admits())
                    || listing_allowlist(allowlists, directory, depth).is_some()
            });
            if !grafted {
                return Err(TableError::NotHostBacked { path: rule });
            }
        }
        Ok(())
    }

    fn derive_backings(
        keyed: KeyedLiterals,
        allowlists: &KeyedAllowlists,
    ) -> Result<BTreeMap<NamespacePath, LiteralRule>, TableError> {
        let mut by_depth: Vec<_> = keyed.into_iter().collect();
        by_depth.sort_by_key(|(path, _)| path.depth());
        let mut literals: BTreeMap<NamespacePath, LiteralRule> = BTreeMap::new();
        for (path, (mode, target)) in by_depth {
            let backing = match (mode.admits(), target) {
                (false, _) => None,
                (true, Some(target)) => Some(HostBacking::graft_root(target)),
                (true, None) => {
                    let derived = Self::derive_backing(&literals, allowlists, &path);
                    Some(derived.ok_or_else(|| TableError::MissingTarget {
                        path: RulePath::Literal(path.clone()),
                    })?)
                }
            };
            let earlier = literals.insert(path, LiteralRule { mode, backing });
            debug_assert!(earlier.is_none(), "keyed literals hold each path once");
        }
        Ok(literals)
    }

    fn derive_backing(
        resolved: &BTreeMap<NamespacePath, LiteralRule>,
        allowlists: &KeyedAllowlists,
        path: &NamespacePath,
    ) -> Option<HostBacking> {
        (1..path.depth()).rev().find_map(|depth| {
            let entry = path.prefix(depth);
            match resolved.get(&entry) {
                Some(rule) => rule
                    .backing
                    .as_ref()
                    .map(|backing| backing.extend(&path.components()[depth..])),
                None => listing_allowlist(allowlists, path, depth)
                    .map(|allowlist| allowlist.backing_below(&path.components()[depth - 1..])),
            }
        })
    }

    fn index_children(
        literals: &BTreeMap<NamespacePath, LiteralRule>,
        allowlists: &KeyedAllowlists,
    ) -> (LiteralChildIndex, ChildIndex) {
        let literal_children = group_by_directory(
            literals
                .keys()
                .filter_map(|path| Some((path.parent()?, (path.last()?.clone(), path.clone())))),
        );
        let admitting_literals = literals
            .iter()
            .filter(|(_, rule)| rule.mode.admits())
            .map(|(path, _)| (path, path.depth() - 1));
        let allowlist_directories = allowlists
            .keys()
            .map(|directory| (directory, directory.depth()));
        let intermediate_children = group_by_directory(
            admitting_literals
                .chain(allowlist_directories)
                .flat_map(|(path, components)| leading_components(path, components)),
        );
        (literal_children, intermediate_children)
    }
}

fn leading_components(
    path: &NamespacePath,
    components: usize,
) -> impl Iterator<Item = (NamespacePath, Name)> {
    (0..components).map(move |depth| (path.prefix(depth), path.components()[depth].clone()))
}

fn index_rule_children(
    literal_children: &LiteralChildIndex,
    intermediate_children: &ChildIndex,
    allowlists: &KeyedAllowlists,
    ids: &mut RuleChildIds,
) -> RuleChildIndex {
    let directories: BTreeSet<&NamespacePath> = literal_children
        .keys()
        .chain(intermediate_children.keys())
        .chain(allowlists.keys())
        .collect();
    directories
        .into_iter()
        .map(|directory| {
            let literal = literal_children.get(directory);
            let allowlist = allowlists.get(directory);
            let structural: BTreeSet<&Name> = literal
                .into_iter()
                .flat_map(BTreeMap::keys)
                .chain(intermediate_children.get(directory).into_iter().flatten())
                .chain(allowlist.into_iter().flat_map(ChildAllowlist::names))
                .collect();
            let after_host_entries = |name: &Name| {
                literal.is_some_and(|children| children.contains_key(name))
                    || allowlist.is_some_and(|allowlist| allowlist.covers(name))
            };
            let children = RuleChildren::new(structural, after_host_entries, ids);
            (directory.clone(), children)
        })
        .collect()
}

fn group_by_directory<Child, Children>(
    entries: impl Iterator<Item = (NamespacePath, Child)>,
) -> BTreeMap<NamespacePath, Children>
where
    Child: Clone,
    Children: FromIterator<Child>,
{
    let mut entries: Vec<_> = entries.collect();
    entries.sort_by(|(left, _), (right, _)| left.cmp(right));
    entries
        .chunk_by(|(left, _), (right, _)| left == right)
        .filter_map(|siblings| {
            let (directory, _) = siblings.first()?;
            let children = siblings.iter().map(|(_, child)| child.clone()).collect();
            Some((directory.clone(), children))
        })
        .collect()
}

fn pattern_rule(directory: &NamespacePath, matches: &Pattern) -> RulePath {
    RulePath::pattern(directory.clone(), matches.clone())
}

fn listing_allowlist<'a>(
    allowlists: &'a KeyedAllowlists,
    path: &NamespacePath,
    depth: usize,
) -> Option<&'a ChildAllowlist> {
    let parent = depth.checked_sub(1)?;
    allowlists
        .get(&path.prefix(parent))
        .filter(|allowlist| allowlist.covers(&path.components()[parent]))
}

fn covering_pattern<'a>(
    patterns: &'a KeyedPatterns,
    directory: &NamespacePath,
    name: &Name,
) -> Option<(&'a Pattern, ShareMode)> {
    patterns
        .get(directory)?
        .iter()
        .find(|(matches, _)| matches.covers(name))
        .map(|(matches, mode)| (matches, *mode))
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TableError {
    #[error("invalid rule path {path:?}: {source}")]
    InvalidPath { path: String, source: PathError },
    #[error("duplicate rule for {path}")]
    DuplicatePath { path: RulePath },
    #[error("rule {path} must not carry a host target")]
    UnexpectedTarget { path: RulePath },
    #[error("pattern rule {path} overlaps {other}: both cover a name, and no rule may")]
    OverlappingPatterns { path: RulePath, other: RulePath },
    #[error("rule {path} is unreachable: {hidden_by} hides the path to it")]
    Unreachable { path: RulePath, hidden_by: RulePath },
    #[error("rule {path} applies to a directory that is not host-backed")]
    NotHostBacked { path: RulePath },
    #[error("rule {path} needs a host target: no enclosing graft supplies one")]
    MissingTarget { path: RulePath },
    #[error("rule {path} needs a host target")]
    AllowlistWithoutTarget { path: RulePath },
    #[error("allowlist rule {path} cannot use mode `hidden`")]
    HiddenAllowlist { path: RulePath },
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;
    use alloc::format;

    use super::*;
    use crate::name::NameError;
    use crate::test_support::describe_backing;

    fn path(raw: &str) -> NamespacePath {
        NamespacePath::parse(raw).expect("valid namespace path")
    }

    fn rule_path(raw: &str) -> RulePath {
        RulePath::parse(raw).expect("valid rule path")
    }

    fn name(raw: &str) -> Name {
        Name::new(raw).expect("valid name")
    }

    fn structural(table: &RuleTable, raw: &str) -> Vec<Name> {
        table
            .structural_children(&path(raw))
            .iter()
            .map(|child| child.name().clone())
            .collect()
    }

    fn backing_of(table: &RuleTable, raw: &str) -> Option<String> {
        table
            .literal(&path(raw))
            .and_then(|rule| rule.backing.as_ref())
            .map(describe_backing)
    }

    #[test]
    fn a_graft_root_takes_its_stated_target() {
        let table =
            RuleTable::build(
                [RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project")],
            )
            .expect("valid table");
        let rule = table.literal(&path("/project")).expect("rule kept");
        assert_eq!(rule.mode, ShareMode::Rw);
        let backing = rule.backing.as_ref().expect("admitting rule is backed");
        assert_eq!(backing.graft(), &HostTarget::new("/srv/project"));
        assert_eq!(backing.relative(), []);
        assert!(backing.is_graft_root());
    }

    #[test]
    fn a_deeper_rule_derives_its_backing_from_the_enclosing_graft() {
        let table = RuleTable::build([
            RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
            RuleSpec::new("/project/docs/notes.txt", ShareMode::Ro),
        ])
        .expect("valid table");
        let rule = table
            .literal(&path("/project/docs/notes.txt"))
            .expect("rule kept");
        let backing = rule.backing.as_ref().expect("admitting rule is backed");
        assert_eq!(backing.graft(), &HostTarget::new("/srv/project"));
        assert_eq!(backing.relative(), [name("docs"), name("notes.txt")]);
        assert_eq!(
            describe_backing(backing),
            "graft=\"/srv/project\" relative=\"docs/notes.txt\""
        );
        assert!(!backing.is_graft_root());
    }

    #[test]
    fn a_deeper_rule_may_re_target_itself() {
        let table = RuleTable::build([
            RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
            RuleSpec::new("/project/docs", ShareMode::Ro).with_target("/srv/elsewhere/docs"),
            RuleSpec::new("/project/docs/notes.txt", ShareMode::Rw),
        ])
        .expect("valid table");
        assert_eq!(
            backing_of(&table, "/project/docs").as_deref(),
            Some("graft=\"/srv/elsewhere/docs\" relative=\"\"")
        );
        assert_eq!(
            backing_of(&table, "/project/docs/notes.txt").as_deref(),
            Some("graft=\"/srv/elsewhere/docs\" relative=\"notes.txt\"")
        );
    }

    #[test]
    fn hidden_rules_carry_no_backing() {
        let table = RuleTable::build([
            RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
            RuleSpec::new("/project/secret", ShareMode::Hidden),
        ])
        .expect("valid table");
        let rule = table.literal(&path("/project/secret")).expect("rule kept");
        assert_eq!(rule.mode, ShareMode::Hidden);
        assert_eq!(rule.backing, None);
    }

    #[test]
    fn wildcards_are_keyed_by_the_directory_they_govern() {
        let table = RuleTable::build([
            RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
            RuleSpec::new("/project/*", ShareMode::Hidden),
        ])
        .expect("valid table");
        assert_eq!(table.wildcard(&path("/project")), Some(ShareMode::Hidden));
        assert_eq!(table.wildcard(&path("/other")), None);
        assert_eq!(
            table.literal(&path("/project")).map(|rule| rule.mode),
            Some(ShareMode::Rw)
        );
    }

    fn family_rules() -> [RuleSpec; 3] {
        [
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Hidden),
            RuleSpec::new("/a", ShareMode::Rw).with_match("project-*"),
        ]
    }

    #[test]
    fn pattern_rules_are_keyed_by_their_directory_and_their_match() {
        let table = RuleTable::build(
            family_rules()
                .into_iter()
                .chain([RuleSpec::new("/a", ShareMode::Ro).with_match("docs-*")]),
        )
        .expect("two disjoint matches on one directory coexist");

        assert_eq!(
            table.pattern(&path("/a"), &name("project-one")),
            Some(ShareMode::Rw)
        );
        assert_eq!(
            table.pattern(&path("/a"), &name("docs-one")),
            Some(ShareMode::Ro)
        );
        assert_eq!(table.pattern(&path("/a"), &name("other")), None);
        assert_eq!(table.pattern(&path("/other"), &name("project-one")), None);

        assert_eq!(
            table.literal(&path("/a")).map(|rule| rule.mode),
            Some(ShareMode::Rw)
        );
        assert_eq!(table.wildcard(&path("/a")), Some(ShareMode::Hidden));
        let listed: Vec<String> = table
            .patterns_at(&path("/a"))
            .map(|(matches, mode)| format!("{matches} {mode:?}"))
            .collect();
        assert_eq!(listed, ["docs-* Ro".to_owned(), "project-* Rw".to_owned()]);
    }

    #[test]
    fn duplicate_pattern_keys_are_rejected() {
        let error = RuleTable::build(
            family_rules()
                .into_iter()
                .chain([RuleSpec::new("//a/", ShareMode::Ro).with_match("project-*")]),
        )
        .expect_err("the same directory and the same match");
        assert_eq!(
            error,
            TableError::DuplicatePath {
                path: RulePath::parse_match("/a", "project-*").expect("valid pattern rule"),
            }
        );
    }

    #[test]
    fn a_pattern_rule_is_mode_only() {
        let error = RuleTable::build(
            family_rules()
                .into_iter()
                .map(|rule| match rule.matches {
                    Some(_) => rule.with_target("/srv/anything"),
                    None => rule,
                })
                .collect::<Vec<_>>(),
        )
        .expect_err("a pattern refines what the enclosing backing supplies");
        assert_eq!(
            error,
            TableError::UnexpectedTarget {
                path: RulePath::parse_match("/a", "project-*").expect("valid pattern rule"),
            }
        );
    }

    #[test]
    fn a_match_the_pattern_syntax_refuses_is_refused_at_build() {
        for (matches, expected) in [
            ("*", crate::pattern::PatternError::MatchesEverything),
            ("", crate::pattern::PatternError::Empty),
        ] {
            let error = RuleTable::build([
                RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
                RuleSpec::new("/a", ShareMode::Rw).with_match(matches),
            ])
            .expect_err("the match is not a pattern");
            assert_eq!(
                error,
                TableError::InvalidPath {
                    path: "/a".to_owned(),
                    source: PathError::InvalidMatch { source: expected },
                }
            );
        }
    }

    #[test]
    fn a_pattern_needs_a_host_backed_directory() {
        let root = RuleTable::build([RuleSpec::new("/", ShareMode::Ro).with_match("x-*")])
            .expect_err("nothing to match against");
        assert_eq!(
            root,
            TableError::NotHostBacked {
                path: RulePath::parse_match("/", "x-*").expect("valid pattern rule"),
            }
        );

        let synthesized = RuleTable::build([
            RuleSpec::new("/a/b", ShareMode::Rw).with_target("/srv/b"),
            RuleSpec::new("/a", ShareMode::Ro).with_match("x-*"),
        ])
        .expect_err("nothing to match against");
        assert_eq!(
            synthesized,
            TableError::NotHostBacked {
                path: RulePath::parse_match("/a", "x-*").expect("valid pattern rule"),
            }
        );
    }

    #[test]
    fn overlapping_patterns_at_one_level_are_refused_naming_both_rules() {
        for (left, right) in [("ab*", "*ba"), ("a*b*c", "*d*")] {
            let error = RuleTable::build([
                RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
                RuleSpec::new("/a", ShareMode::Rw).with_match(left),
                RuleSpec::new("/a", ShareMode::Ro).with_match(right),
            ])
            .expect_err("both cover a name");
            let TableError::OverlappingPatterns { path, other } = &error else {
                panic!("expected an overlap refusal, got {error}");
            };
            let named = format!("{path} {other}");
            assert!(named.contains(left), "{named} names both rules");
            assert!(named.contains(right), "{named} names both rules");
            assert!(named.contains("/a"), "{named} names the directory");
        }

        for (left, right) in [("a*b", "b*a"), ("proj-*", "project-*"), ("*x", ".x*")] {
            drop(
                RuleTable::build([
                    RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
                    RuleSpec::new("/a", ShareMode::Rw).with_match(left),
                    RuleSpec::new("/a", ShareMode::Ro).with_match(right),
                ])
                .unwrap_or_else(|error| panic!("{left} and {right} are disjoint: {error}")),
            );
        }

        drop(
            RuleTable::build([
                RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
                RuleSpec::new("/a", ShareMode::Rw).with_match("ab*"),
                RuleSpec::new("/a/sub", ShareMode::Ro).with_match("*ba"),
            ])
            .expect("one match per level, and these are two levels"),
        );
    }

    #[test]
    fn an_admitting_pattern_keeps_a_deeper_rule_alive() {
        let table = RuleTable::build(
            family_rules()
                .into_iter()
                .chain([RuleSpec::new("/a/project-one/inner", ShareMode::Ro)]),
        )
        .expect("the pattern admits the name on the way");
        assert_eq!(
            backing_of(&table, "/a/project-one/inner").as_deref(),
            Some("graft=\"/srv/a\" relative=\"project-one/inner\"")
        );
    }

    #[test]
    fn a_rule_beneath_a_hidden_pattern_is_dead_configuration() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a", ShareMode::Hidden).with_match("secret-*"),
            RuleSpec::new("/a/secret-one/key", ShareMode::Ro),
        ])
        .expect_err("a hidden pattern cuts the chain like a hidden wildcard");
        assert_eq!(
            error,
            TableError::Unreachable {
                path: rule_path("/a/secret-one/key"),
                hidden_by: RulePath::parse_match("/a", "secret-*").expect("valid pattern rule"),
            }
        );
    }

    #[test]
    fn a_pattern_beneath_a_hidden_literal_is_dead_configuration() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/secret", ShareMode::Hidden),
            RuleSpec::new("/a/secret", ShareMode::Ro).with_match("x-*"),
        ])
        .expect_err("nothing beneath a hidden entry is reachable");
        assert_eq!(
            error,
            TableError::Unreachable {
                path: RulePath::parse_match("/a/secret", "x-*").expect("valid pattern rule"),
                hidden_by: rule_path("/a/secret"),
            }
        );
    }

    #[test]
    fn duplicate_literal_paths_are_rejected() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("//a/", ShareMode::Ro).with_target("/srv/other"),
        ])
        .expect_err("duplicate");
        assert_eq!(
            error,
            TableError::DuplicatePath {
                path: rule_path("/a")
            }
        );
    }

    #[test]
    fn duplicate_wildcard_paths_are_rejected() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Ro),
            RuleSpec::new("/a/*", ShareMode::Hidden),
        ])
        .expect_err("duplicate");
        assert_eq!(
            error,
            TableError::DuplicatePath {
                path: rule_path("/a/*")
            }
        );
    }

    #[test]
    fn a_literal_rule_and_a_wildcard_on_the_same_directory_coexist() {
        let table = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Ro),
        ])
        .expect("distinct keyspaces");
        assert_eq!(
            table.literal(&path("/a")).map(|rule| rule.mode),
            Some(ShareMode::Rw)
        );
        assert_eq!(table.wildcard(&path("/a")), Some(ShareMode::Ro));
    }

    #[test]
    fn non_canonical_paths_are_rejected() {
        let cases = [
            ("a/b", PathError::NotAbsolute),
            (
                "/a/./b",
                PathError::Component {
                    index: 1,
                    source: NameError::CurrentDir,
                },
            ),
            (
                "/a/../b",
                PathError::Component {
                    index: 1,
                    source: NameError::ParentDir,
                },
            ),
            ("/a/*/b", PathError::MisplacedWildcard),
            ("/", PathError::RootLiteral),
        ];
        for (raw, source) in cases {
            let error = RuleTable::build([RuleSpec::new(raw, ShareMode::Rw).with_target("/srv/a")])
                .expect_err("non-canonical path");
            assert_eq!(
                error,
                TableError::InvalidPath {
                    path: raw.to_owned(),
                    source
                }
            );
        }
    }

    #[test]
    fn rules_that_take_no_target_are_rejected_when_given_one() {
        let wildcard = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Ro).with_target("/srv/anything"),
        ])
        .expect_err("wildcards take their backing from the parent");
        assert_eq!(
            wildcard,
            TableError::UnexpectedTarget {
                path: rule_path("/a/*")
            }
        );

        let hidden = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/secret", ShareMode::Hidden).with_target("/srv/a/secret"),
        ])
        .expect_err("hidden rules need no backing");
        assert_eq!(
            hidden,
            TableError::UnexpectedTarget {
                path: rule_path("/a/secret")
            }
        );
    }

    #[test]
    fn a_rule_beneath_a_hidden_literal_rule_is_dead_configuration() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/secret", ShareMode::Hidden),
            RuleSpec::new("/a/secret/key", ShareMode::Ro),
        ])
        .expect_err("unreachable");
        assert_eq!(
            error,
            TableError::Unreachable {
                path: rule_path("/a/secret/key"),
                hidden_by: rule_path("/a/secret"),
            }
        );
    }

    #[test]
    fn a_rule_beneath_a_hidden_wildcard_is_dead_configuration() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Hidden),
            RuleSpec::new("/a/sub/file", ShareMode::Ro),
        ])
        .expect_err("unreachable");
        assert_eq!(
            error,
            TableError::Unreachable {
                path: rule_path("/a/sub/file"),
                hidden_by: rule_path("/a/*"),
            }
        );
    }

    #[test]
    fn an_admitting_literal_chain_rescues_a_rule_under_a_hidden_wildcard() {
        let table = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/*", ShareMode::Hidden),
            RuleSpec::new("/a/sub", ShareMode::Ro),
            RuleSpec::new("/a/sub/file", ShareMode::Rw),
        ])
        .expect("reachable through the literal chain");
        assert_eq!(
            backing_of(&table, "/a/sub/file").as_deref(),
            Some("graft=\"/srv/a\" relative=\"sub/file\"")
        );
    }

    #[test]
    fn a_wildcard_on_a_hidden_directory_is_dead_configuration() {
        let error = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/secret", ShareMode::Hidden),
            RuleSpec::new("/a/secret/*", ShareMode::Ro),
        ])
        .expect_err("unreachable");
        assert_eq!(
            error,
            TableError::Unreachable {
                path: rule_path("/a/secret/*"),
                hidden_by: rule_path("/a/secret"),
            }
        );
    }

    #[test]
    fn a_wildcard_needs_a_host_backed_directory() {
        let root = RuleTable::build([RuleSpec::new("/*", ShareMode::Ro)])
            .expect_err("nothing to enumerate");
        assert_eq!(
            root,
            TableError::NotHostBacked {
                path: rule_path("/*")
            }
        );

        let synthesized = RuleTable::build([
            RuleSpec::new("/a/b", ShareMode::Rw).with_target("/srv/b"),
            RuleSpec::new("/a/*", ShareMode::Ro),
        ])
        .expect_err("nothing to enumerate");
        assert_eq!(
            synthesized,
            TableError::NotHostBacked {
                path: rule_path("/a/*")
            }
        );
    }

    #[test]
    fn a_wildcard_inside_a_graft_is_host_backed_by_inheritance() {
        let table = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/deep/nested/*", ShareMode::Ro),
        ])
        .expect("the graft backs every directory beneath it");
        assert_eq!(table.wildcard(&path("/a/deep/nested")), Some(ShareMode::Ro));
    }

    #[test]
    fn a_targetless_graft_root_is_rejected() {
        let error = RuleTable::build([RuleSpec::new("/a", ShareMode::Rw)])
            .expect_err("nothing says where it lives");
        assert_eq!(
            error,
            TableError::MissingTarget {
                path: rule_path("/a")
            }
        );

        let orphan = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/b/c", ShareMode::Ro),
        ])
        .expect_err("no enclosing graft");
        assert_eq!(
            orphan,
            TableError::MissingTarget {
                path: rule_path("/b/c")
            }
        );
    }

    #[test]
    fn a_targetless_hidden_root_is_fine() {
        let table = RuleTable::build([RuleSpec::new("/a", ShareMode::Hidden)])
            .expect("hidden needs no target");
        assert_eq!(
            table.literal(&path("/a")).map(|rule| rule.mode),
            Some(ShareMode::Hidden)
        );
    }

    #[test]
    fn structural_children_index_literals_and_intermediate_components() {
        let table = RuleTable::build([
            RuleSpec::new("/a/b/c", ShareMode::Rw).with_target("/srv/c"),
            RuleSpec::new("/hidden", ShareMode::Hidden),
        ])
        .expect("valid table");

        assert_eq!(structural(&table, "/"), [name("a"), name("hidden")]);
        assert_eq!(structural(&table, "/a"), [name("b")]);
        assert_eq!(structural(&table, "/a/b"), [name("c")]);
        assert_eq!(structural(&table, "/a/b/c"), []);

        assert!(table.is_intermediate_child(&NamespacePath::root(), &name("a")));
        assert!(table.is_intermediate_child(&path("/a"), &name("b")));
        assert!(!table.is_intermediate_child(&path("/a/b"), &name("c")));
        assert!(!table.is_intermediate_child(&NamespacePath::root(), &name("hidden")));
    }

    #[test]
    fn graft_targets_are_the_distinct_pinnable_paths() {
        let table = RuleTable::build([
            RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/a/inherited", ShareMode::Ro),
            RuleSpec::new("/a/elsewhere", ShareMode::Ro).with_target("/srv/elsewhere"),
            RuleSpec::new("/b", ShareMode::Rw).with_target("/srv/a"),
            RuleSpec::new("/hidden", ShareMode::Hidden),
        ])
        .expect("valid table");
        let targets: Vec<&str> = table
            .graft_targets()
            .into_iter()
            .map(HostTarget::as_str)
            .collect();
        assert_eq!(targets, ["/srv/a", "/srv/elsewhere"]);
        assert!(RuleTable::default().graft_targets().is_empty());
    }

    #[test]
    fn an_empty_table_is_a_namespace_with_nothing_in_it() {
        let table = RuleTable::build([]).expect("valid table");
        assert_eq!(table, RuleTable::default());
        assert_eq!(structural(&table, "/"), []);
    }
}

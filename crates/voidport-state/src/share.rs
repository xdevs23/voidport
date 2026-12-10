// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;

use voidport_host::FileKind;
use voidport_rules::{
    ChildAllowlist, EffectiveMode, HostBacking, LiteralRule, NamespacePath, RuleTable,
};

use crate::namespace::Namespace;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind {
    Unknown,
    Directory,
    File,
}

impl ShareKind {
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

pub type ShareSet = BTreeMap<String, ShareEntry>;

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

pub fn shared_paths(rules: &RuleTable) -> impl Iterator<Item = &NamespacePath> {
    literal_shares(rules)
        .map(|(path, _, _)| path)
        .chain(allowlist_shares(rules).map(|(path, _)| path))
}

fn literal_shares(
    rules: &RuleTable,
) -> impl Iterator<Item = (&NamespacePath, EffectiveMode, &LiteralRule)> {
    rules
        .literal_rules()
        .filter_map(|(path, rule)| Some((path, rule.mode.effective()?, rule)))
}

fn allowlist_shares(rules: &RuleTable) -> impl Iterator<Item = (&NamespacePath, &ChildAllowlist)> {
    rules
        .child_allowlists()
        .filter(|(path, _)| is_synthesized(rules, path))
}

fn lies_below(path: &NamespacePath, subpath: &NamespacePath) -> bool {
    path.depth() > subpath.depth() && path.prefix(subpath.depth()) == *subpath
}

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

fn is_synthesized(rules: &RuleTable, directory: &NamespacePath) -> bool {
    rules
        .walk(directory)
        .is_some_and(|context| context.mode().is_none())
}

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

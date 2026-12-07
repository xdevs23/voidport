use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use super::children::RuleChildId;
use super::mode::EffectiveMode;
use super::name::Name;
use super::path::NamespacePath;
use super::resolve::{DirContext, Resolution};
use super::table::{HostBacking, RuleSpec, RuleTable};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DirEntry {
    pub(crate) name: Name,
    pub(crate) resolution: Resolution,
}

impl Resolution {
    pub(crate) fn is_admitted(&self) -> bool {
        !matches!(self, Self::Nonexistent)
    }

    pub(crate) fn mode(&self) -> Option<EffectiveMode> {
        match self {
            Self::HostBacked { mode, .. } => Some(*mode),
            Self::SynthesizedDir | Self::Nonexistent => None,
        }
    }
}

impl RuleSpec {
    pub(crate) fn with_match(mut self, matches: impl Into<String>) -> Self {
        self.matches = Some(matches.into());
        self
    }
}

/// The entries a listing of `directory` sends, composed as the server
/// composes a reply: [`host_entries`], then [`rule_child_entries`] from the
/// first rule child.
pub(crate) fn list(
    table: &RuleTable,
    directory: &DirContext,
    host_names: impl IntoIterator<Item = Name>,
) -> Vec<DirEntry> {
    let mut entries = host_entries(table, directory, host_names);
    entries.extend(rule_child_entries(table, directory, None));
    entries
}

/// Each name of `host_names` that [`RuleTable::lists_from_rules`] leaves to
/// the host and its lookup admits, in the order of `host_names`. A
/// synthesized directory has no host entries.
pub(crate) fn host_entries(
    table: &RuleTable,
    directory: &DirContext,
    host_names: impl IntoIterator<Item = Name>,
) -> Vec<DirEntry> {
    if directory.backing().is_none() {
        return Vec::new();
    }
    host_names
        .into_iter()
        .filter(|name| !table.lists_from_rules(directory, name))
        .filter_map(|name| admitted(table, directory, name))
        .collect()
}

/// The rule children of `directory` after the one with the id `after` that
/// their lookup admits, whatever the host directory has.
pub(crate) fn rule_child_entries(
    table: &RuleTable,
    directory: &DirContext,
    after: Option<RuleChildId>,
) -> Vec<DirEntry> {
    table
        .rule_children_after(directory, after)
        .iter()
        .filter_map(|child| admitted(table, directory, child.name().clone()))
        .collect()
}

fn admitted(table: &RuleTable, directory: &DirContext, name: Name) -> Option<DirEntry> {
    let resolution = table.resolve(directory, &name);
    resolution
        .is_admitted()
        .then_some(DirEntry { name, resolution })
}

pub(crate) fn name(raw: &str) -> Name {
    Name::new(raw).expect("valid name")
}

pub(crate) fn path(raw: &str) -> NamespacePath {
    NamespacePath::parse(raw).expect("valid namespace path")
}

pub(crate) fn table(rules: impl IntoIterator<Item = RuleSpec>) -> RuleTable {
    RuleTable::build(rules).expect("valid table")
}

pub(crate) fn dir(table: &RuleTable, raw: &str) -> DirContext {
    table.walk(&path(raw)).expect("reachable directory")
}

/// Rendered as its graft and relative components, never as an assembled
/// absolute host path.
pub(crate) fn describe_backing(backing: &HostBacking) -> String {
    let relative = backing
        .relative()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("/");
    format!("graft={:?} relative={relative:?}", backing.graft().as_str())
}

pub(crate) fn describe(resolution: &Resolution) -> String {
    match resolution {
        Resolution::HostBacked { backing, mode } => {
            format!("{mode:?} {}", describe_backing(backing))
        }
        Resolution::SynthesizedDir => "SynthesizedDir".to_owned(),
        Resolution::Nonexistent => "Nonexistent".to_owned(),
    }
}

pub(crate) fn listing(entries: &[DirEntry]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| format!("{} {}", entry.name, describe(&entry.resolution)))
        .collect()
}

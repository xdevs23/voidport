use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::name::Name;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RuleChildId(u64);

impl RuleChildId {
    #[must_use]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleChildIds {
    next: u64,
}

impl RuleChildIds {
    fn take(&mut self) -> RuleChildId {
        let id = RuleChildId(self.next);
        self.next += 1;
        id
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleChild {
    id: RuleChildId,
    name: Name,
}

impl RuleChild {
    #[must_use]
    pub fn id(&self) -> RuleChildId {
        self.id
    }

    #[must_use]
    pub fn name(&self) -> &Name {
        &self.name
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuleChildren {
    ids: BTreeMap<Name, RuleChildId>,
    structural: Vec<RuleChild>,
    after_host_entries: Vec<RuleChild>,
}

impl RuleChildren {
    pub(crate) fn new<'a>(
        structural: impl IntoIterator<Item = &'a Name>,
        lists_after_host_entries: impl Fn(&Name) -> bool,
        ids: &mut RuleChildIds,
    ) -> Self {
        Self::numbered(structural, lists_after_host_entries, |_| ids.take())
    }

    pub(crate) fn number_after(&mut self, previous: Option<&Self>, ids: &mut RuleChildIds) {
        let numbered = Self::numbered(
            self.ids.keys(),
            |name| self.lists_after_host_entries(name),
            |name| {
                previous
                    .and_then(|previous| previous.ids.get(name).copied())
                    .unwrap_or_else(|| ids.take())
            },
        );
        *self = numbered;
    }

    fn numbered<'a>(
        structural: impl IntoIterator<Item = &'a Name>,
        lists_after_host_entries: impl Fn(&Name) -> bool,
        mut id_of: impl FnMut(&Name) -> RuleChildId,
    ) -> Self {
        let ids: BTreeMap<Name, RuleChildId> = structural
            .into_iter()
            .map(|name| (name.clone(), id_of(name)))
            .collect();
        let by_id = |listed: &dyn Fn(&Name) -> bool| {
            let mut children: Vec<RuleChild> = ids
                .iter()
                .filter(|(name, _)| listed(name))
                .map(|(name, id)| RuleChild {
                    id: *id,
                    name: name.clone(),
                })
                .collect();
            children.sort_unstable_by_key(RuleChild::id);
            children
        };
        Self {
            structural: by_id(&|_| true),
            after_host_entries: by_id(&lists_after_host_entries),
            ids,
        }
    }

    pub(crate) fn structural(&self) -> &[RuleChild] {
        &self.structural
    }

    pub(crate) fn after_host_entries(&self) -> &[RuleChild] {
        &self.after_host_entries
    }

    pub(crate) fn lists_after_host_entries(&self, name: &Name) -> bool {
        self.ids.get(name).is_some_and(|id| {
            self.after_host_entries
                .binary_search_by_key(id, RuleChild::id)
                .is_ok()
        })
    }
}

pub(crate) fn resumed_after(children: &[RuleChild], after: Option<RuleChildId>) -> &[RuleChild] {
    let listed = after.map_or(0, |after| {
        children.partition_point(|child| child.id() <= after)
    });
    children.get(listed..).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec::Vec;

    use super::*;
    use crate::mode::ShareMode;
    use crate::table::{RuleSpec, RuleTable};
    use crate::test_support::{name, path, table};

    fn literals(names: &[&str]) -> RuleTable {
        table(
            names
                .iter()
                .map(|child| RuleSpec::new(format!("/{child}"), ShareMode::Ro).with_target("/srv")),
        )
    }

    fn rebuilt(names: &[&str], previous: &RuleTable, ids: &mut RuleChildIds) -> RuleTable {
        let mut rebuilt = literals(names);
        rebuilt.number_children_after(Some(previous), ids);
        rebuilt
    }

    fn first(names: &[&str], ids: &mut RuleChildIds) -> RuleTable {
        let mut first = literals(names);
        first.number_children_after(None, ids);
        first
    }

    fn names(children: &[RuleChild]) -> Vec<String> {
        children
            .iter()
            .map(|child| child.name().to_string())
            .collect()
    }

    fn root(table: &RuleTable) -> &[RuleChild] {
        table.structural_children(&path("/"))
    }

    fn id_of(table: &RuleTable, child: &str) -> Option<RuleChildId> {
        root(table)
            .iter()
            .find(|listed| listed.name() == &name(child))
            .map(RuleChild::id)
    }

    fn rest(before: &RuleTable, listed: &str, after: &RuleTable) -> Vec<String> {
        names(resumed_after(root(after), id_of(before, listed)))
    }

    #[test]
    fn a_fresh_table_numbers_the_children_of_a_directory_in_name_order() {
        let table = literals(&["zeta", "alpha", "mid"]);
        assert_eq!(names(root(&table)), ["alpha", "mid", "zeta"]);
        assert_eq!(rest(&table, "alpha", &table), ["mid", "zeta"]);
        assert_eq!(rest(&table, "zeta", &table), Vec::<String>::new());
    }

    #[test]
    fn a_child_added_before_the_cursor_mid_listing_comes_after_the_rest_and_repeats_none() {
        let mut ids = RuleChildIds::default();
        let before = first(&["b", "d"], &mut ids);
        let after = rebuilt(&["a", "b", "c", "d"], &before, &mut ids);
        assert_eq!(names(root(&after)), ["b", "d", "a", "c"]);
        assert_eq!(rest(&before, "b", &after), ["d", "a", "c"]);
        assert_eq!(rest(&before, "d", &after), ["a", "c"]);
    }

    #[test]
    fn a_child_removed_before_the_cursor_mid_listing_skips_none_of_the_rest() {
        let mut ids = RuleChildIds::default();
        let before = first(&["a", "b", "c"], &mut ids);
        let without_listed = rebuilt(&["b", "c"], &before, &mut ids);
        assert_eq!(rest(&before, "a", &without_listed), ["b", "c"]);
        let without_earlier = rebuilt(&["b", "c"], &before, &mut ids);
        assert_eq!(rest(&before, "b", &without_earlier), ["c"]);
    }

    #[test]
    fn a_child_removed_and_added_again_takes_an_id_no_child_had() {
        let mut ids = RuleChildIds::default();
        let before = first(&["a", "b"], &mut ids);
        let without = rebuilt(&["b"], &before, &mut ids);
        let again = rebuilt(&["a", "b"], &without, &mut ids);
        assert_eq!(names(root(&again)), ["b", "a"]);
        let readded = id_of(&again, "a").expect("listed");
        assert!(
            root(&before).iter().all(|child| child.id() < readded),
            "{readded:?} is past every id of the first table"
        );
        assert_eq!(id_of(&again, "b"), id_of(&before, "b"));
    }
}

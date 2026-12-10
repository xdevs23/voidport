// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::BTreeMap;
use std::sync::Arc;

use voidport_control::{NamespaceName, NamespaceSummary, OwnershipMode};
use voidport_rules::RuleChildIds;

use crate::namespace::Namespace;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registry {
    namespaces: BTreeMap<NamespaceName, Arc<Namespace>>,
    rule_child_ids: RuleChildIds,
}

impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub(crate) fn with_rule_child_ids_of(previous: &Self) -> Self {
        Self {
            namespaces: BTreeMap::new(),
            rule_child_ids: previous.rule_child_ids.clone(),
        }
    }

    pub fn insert(&mut self, mut namespace: Namespace) -> Option<Arc<Namespace>> {
        let name = namespace.name().clone();
        namespace.number_rule_children_after(
            self.namespaces.get(&name).map(Arc::as_ref),
            &mut self.rule_child_ids,
        );
        self.namespaces.insert(name, Arc::new(namespace))
    }

    pub(crate) fn insert_after(
        &mut self,
        mut namespace: Namespace,
        previous: Option<&Namespace>,
    ) -> Option<Arc<Namespace>> {
        let name = namespace.name().clone();
        namespace.number_rule_children_after(previous, &mut self.rule_child_ids);
        self.namespaces.insert(name, Arc::new(namespace))
    }

    pub(crate) fn insert_numbered(
        &mut self,
        namespace: Namespace,
        next_ids: RuleChildIds,
    ) -> Option<Arc<Namespace>> {
        let name = namespace.name().clone();
        self.rule_child_ids = next_ids;
        self.namespaces.insert(name, Arc::new(namespace))
    }

    #[must_use]
    pub(crate) fn rule_child_ids(&self) -> &RuleChildIds {
        &self.rule_child_ids
    }

    pub fn remove(&mut self, name: &NamespaceName) -> Option<Arc<Namespace>> {
        self.namespaces.remove(name)
    }

    #[must_use]
    pub fn get(&self, name: &NamespaceName) -> Option<Arc<Namespace>> {
        self.namespaces.get(name).cloned()
    }

    #[must_use]
    pub fn contains(&self, name: &NamespaceName) -> bool {
        self.namespaces.contains_key(name)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.namespaces.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.namespaces.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<Namespace>> {
        self.namespaces.values()
    }
}

impl<'a> IntoIterator for &'a Registry {
    type Item = &'a Arc<Namespace>;
    type IntoIter = std::collections::btree_map::Values<'a, NamespaceName, Arc<Namespace>>;

    fn into_iter(self) -> Self::IntoIter {
        self.namespaces.values()
    }
}

#[must_use]
pub fn summarize(
    namespace: &Namespace,
    ownership_mode: OwnershipMode,
    rules: usize,
) -> NamespaceSummary {
    NamespaceSummary {
        name: namespace.name().clone(),
        ownership: ownership_mode,
        permission: namespace.permission(),
        direct_io: namespace.direct_io(),
        auth: namespace.auth(),
        rules,
    }
}

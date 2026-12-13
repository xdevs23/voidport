// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};

use voidport_actor::{OomError, try_reserve_map};
use voidport_host::{HostIdentity, NodeIdentity};
use voidport_proto::ops::recall::Grants;
use voidport_rules::{EffectiveMode, HostBacking, Name, NamespacePath, Resolution, RuleTable};
use voidport_state::Namespace;

use super::{GivenName, NodeBacking, NodeEntry, NodeKey, NodeMove, NodeSnapshot, ROOT_NODE_ID};
use crate::data::descriptor_budget::{PinId, Placement};
use crate::data::ids::IdSpace;
use crate::data::{SmallSet, del_map, put_map, put_set, shrink_map_if_sparse};

pub type PinPathUpdate = (
    PinId,
    Option<Placement>,
    Option<HostBacking>,
    Option<HostBacking>,
);

#[derive(Debug)]
pub struct Interned {
    pub snapshot: NodeSnapshot,
    pub existed: bool,
    pub dropped_pin: Option<PinId>,
}

#[derive(Debug, thiserror::Error)]
#[error("out of memory interning node")]
pub struct InternOom {
    pub dropped_pin: Option<PinId>,
}

#[derive(Debug, Default)]
pub struct NamespaceReconcile {
    pub retire_delegations: Vec<HostIdentity>,
    pub retire_immutable: Vec<HostIdentity>,
    pub recall_synthesized: Vec<(u64, Grants)>,
}

#[derive(Debug)]
pub struct NodeTable {
    ids: IdSpace,
    entries: HashMap<u64, NodeEntry>,
    keys: HashMap<NodeKey, u64>,
    by_path: HashMap<NamespacePath, u64>,
    identities: HashMap<HostIdentity, SmallSet<u64>>,
}

impl NodeTable {
    #[must_use]
    pub fn new(ids: IdSpace) -> Self {
        Self {
            ids,
            entries: HashMap::new(),
            keys: HashMap::new(),
            by_path: HashMap::new(),
            identities: HashMap::new(),
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[must_use]
    pub fn get(&self, id: u64) -> Option<&NodeEntry> {
        self.entries.get(&id)
    }

    #[must_use]
    pub fn ids_for_host(&self, host_id: HostIdentity) -> &[u64] {
        self.identities
            .get(&host_id)
            .map_or(&[], SmallSet::as_slice)
    }

    fn unindex_path(&mut self, path: &NamespacePath, id: u64) {
        if self.by_path.get(path) == Some(&id) {
            del_map(&mut self.by_path, path);
        }
    }

    #[must_use]
    pub fn lookup_by_path(&self, path: &NamespacePath) -> Option<NodeSnapshot> {
        self.by_path
            .get(path)
            .and_then(|id| self.entries.get(id))
            .filter(|e| e.indexed && !e.unnamed)
            .map(NodeEntry::snapshot)
    }

    pub fn insert_root(&mut self, entry: NodeEntry) -> Result<(), OomError> {
        try_reserve_map(&mut self.entries, 1)?;
        if let Some(key) = entry.node_key() {
            try_reserve_map(&mut self.keys, 1)?;
            try_reserve_map(&mut self.by_path, 1)?;
            put_map(&mut self.keys, key, entry.id);
            put_map(&mut self.by_path, entry.path.clone(), entry.id);
        }
        if let Some(identity) = entry.identity() {
            let host_id = identity.host_identity();
            if !self.identities.contains_key(&host_id) {
                try_reserve_map(&mut self.identities, 1)?;
            }
            self.identities.entry(host_id).or_default().push(entry.id);
        }
        put_map(&mut self.entries, entry.id, entry);
        Ok(())
    }

    pub fn revisit(
        &mut self,
        key: &NodeKey,
        expected: Option<NodeIdentity>,
        given: Option<GivenName>,
    ) -> Option<NodeSnapshot> {
        let id = *self.keys.get(key)?;
        let entry = self.entries.get_mut(&id)?;
        if let Some(expected_id) = expected
            && !entry
                .identity()
                .is_some_and(|cur| cur.matches(&expected_id))
        {
            return None;
        }
        entry.nlookup = entry.nlookup.saturating_add(1);
        if let Some(given) = given {
            entry.push_given_name(given);
        }
        Some(entry.snapshot())
    }

    pub fn intern_with<T>(
        &mut self,
        key: NodeKey,
        path: NamespacePath,
        ino: u64,
        backing: NodeBacking,
        given: Option<GivenName>,
        prepare_new: impl FnOnce(&NodeSnapshot, Option<u64>) -> Result<T, OomError>,
    ) -> Result<(Interned, Option<T>), InternOom> {
        let existing_id = self.keys.get(&key).copied();
        if let Some(existing_id) = existing_id
            && let Some(existing) = self.entries.get_mut(&existing_id)
        {
            let same = match (&existing.backing, &backing) {
                (NodeBacking::Synthesized { .. }, NodeBacking::Synthesized { .. }) => true,
                (NodeBacking::Host { identity: a, .. }, NodeBacking::Host { identity: b, .. }) => {
                    a.matches(b)
                }
                _ => false,
            };
            if same {
                existing.nlookup = existing.nlookup.saturating_add(1);
                if let Some(given) = given {
                    existing.push_given_name(given);
                }
                return Ok((
                    Interned {
                        snapshot: existing.snapshot(),
                        existed: true,
                        dropped_pin: backing.pin(),
                    },
                    None,
                ));
            }
        }
        let reserve_res = try_reserve_map(&mut self.entries, 1)
            .and_then(|()| try_reserve_map(&mut self.keys, 1))
            .and_then(|()| try_reserve_map(&mut self.by_path, 1))
            .and_then(|()| {
                if let NodeBacking::Host { identity, .. } = &backing {
                    let host_id = identity.host_identity();
                    if !self.identities.contains_key(&host_id) {
                        return try_reserve_map(&mut self.identities, 1);
                    }
                }
                Ok(())
            });
        if reserve_res.is_err() {
            return Err(InternOom {
                dropped_pin: backing.pin(),
            });
        }

        let replaced_id =
            existing_id.filter(|eid| self.entries.get(eid).is_some_and(|e| !e.unnamed));
        let id = self.ids.take();
        let entry = NodeEntry {
            id,
            ino,
            nlookup: 1,
            path,
            backing,
            given_names: given.map(|g| Box::new(SmallSet::one(g))),
            indexed: true,
            unnamed: false,
        };
        debug_assert_eq!(entry.node_key().as_ref(), Some(&key));
        let snapshot = entry.snapshot();
        let Ok(prepared) = prepare_new(&snapshot, replaced_id) else {
            return Err(InternOom {
                dropped_pin: entry.pin(),
            });
        };

        let mut dropped_pin = None;
        if let Some(existing_id) = existing_id
            && let Some(existing) = self.entries.get_mut(&existing_id)
        {
            if existing.unnamed {
                existing.indexed = false;
            } else if let Some(old) = self.entries.remove(&existing_id) {
                dropped_pin = old.pin();
                self.unindex_path(&old.path, existing_id);
                if let Some(old_id) = old.identity().map(|id| id.host_identity())
                    && let Some(ids) = self.identities.get_mut(&old_id)
                    && ids.remove(&existing_id)
                    && ids.is_empty()
                {
                    del_map(&mut self.identities, &old_id);
                }
            }
        }

        if let NodeBacking::Host { identity, .. } = &entry.backing {
            self.identities
                .entry(identity.host_identity())
                .or_default()
                .push(id);
        }
        put_map(&mut self.by_path, entry.path.clone(), id);
        put_map(&mut self.keys, key, id);
        drop(self.entries.insert(id, entry));
        Ok((
            Interned {
                snapshot,
                existed: false,
                dropped_pin,
            },
            Some(prepared),
        ))
    }

    pub fn forget(&mut self, id: u64, nlookup: u64) -> (bool, Option<PinId>) {
        if id == ROOT_NODE_ID || nlookup == 0 {
            return (false, None);
        }
        let drop_now = match self.entries.get_mut(&id) {
            Some(entry) => {
                entry.nlookup = entry.nlookup.saturating_sub(nlookup);
                entry.nlookup == 0
            }
            None => return (false, None),
        };
        if !drop_now {
            return (false, None);
        }
        let Some(removed) = self.entries.remove(&id) else {
            return (false, None);
        };
        let dropped_pin = removed.pin();
        if let Some(key) = removed.node_key()
            && self.keys.get(&key) == Some(&id)
        {
            del_map(&mut self.keys, &key);
        }
        self.unindex_path(&removed.path, id);
        if let Some(identity) = removed.identity() {
            let host_id = identity.host_identity();
            if let Some(ids) = self.identities.get_mut(&host_id)
                && ids.remove(&id)
                && ids.is_empty()
            {
                del_map(&mut self.identities, &host_id);
            }
        }
        (self.maybe_shrink(), dropped_pin)
    }

    pub fn reconcile_namespace(&mut self, old: &Namespace, next: &Namespace) -> NamespaceReconcile {
        let mut out = NamespaceReconcile::default();
        let global_changed =
            old.ownership() != next.ownership() || old.privileged_bits() != next.privileged_bits();
        let changed_parents = changed_rule_parents(old.rules(), next.rules());
        let mut seen_deleg = HashSet::new();
        let mut seen_immut = HashSet::new();

        for entry in self.entries.values_mut() {
            let is_dir = entry.is_directory();
            let old_res = old.rules().resolve_path(&entry.path);
            let new_res = next.rules().resolve_path(&entry.path);
            let own_changed = old_res != new_res;
            let dir_changed = is_dir
                && (changed_parents.contains(&entry.path)
                    || old.rules().structural_children(&entry.path)
                        != next.rules().structural_children(&entry.path)
                    || old.rules().wildcard(&entry.path) != next.rules().wildcard(&entry.path)
                    || old.rules().child_allowlist(&entry.path)
                        != next.rules().child_allowlist(&entry.path)
                    || old.rules().is_immutable_at(&entry.path)
                        != next.rules().is_immutable_at(&entry.path));
            if own_changed {
                if let Some(key) = entry.node_key()
                    && self.keys.get(&key) == Some(&entry.id)
                {
                    del_map(&mut self.keys, &key);
                }
                if self.by_path.get(&entry.path) == Some(&entry.id) {
                    del_map(&mut self.by_path, &entry.path);
                }
                entry.indexed = false;
            }
            let NodeBacking::Host { identity, mode, .. } = &entry.backing else {
                let mut covers = Grants::NONE;
                if own_changed || global_changed {
                    covers |= Grants::ATTRIBUTES;
                }
                if own_changed || dir_changed {
                    covers |= Grants::NAMES;
                }
                if !covers.is_empty() {
                    out.recall_synthesized.push((entry.id, covers));
                }
                continue;
            };
            let host_id = identity.host_identity();
            let old_mode = *mode;

            if own_changed {
                if old_mode.is_immutable() {
                    if let NodeBacking::Host { mode, .. } = &mut entry.backing {
                        *mode = match new_res {
                            Resolution::HostBacked { mode: new_mode, .. } => new_mode,
                            Resolution::Nonexistent | Resolution::SynthesizedDir => {
                                EffectiveMode::Ro
                            }
                        };
                    }
                    if seen_immut.insert(host_id) {
                        out.retire_immutable.push(host_id);
                    }
                }
                if seen_deleg.insert(host_id) {
                    out.retire_delegations.push(host_id);
                }
            } else if (dir_changed || global_changed) && seen_deleg.insert(host_id) {
                out.retire_delegations.push(host_id);
            }
        }
        out
    }

    pub fn drain_pins(&mut self) -> Vec<PinId> {
        let pins = self.entries.values().filter_map(NodeEntry::pin).collect();
        self.entries.clear();
        self.keys.clear();
        self.by_path.clear();
        self.identities.clear();
        self.entries.shrink_to_fit();
        self.keys.shrink_to_fit();
        self.by_path.shrink_to_fit();
        self.identities.shrink_to_fit();
        pins
    }

    fn apply_moved_entries(
        &mut self,
        moved_entries: Vec<(u64, NamespacePath, NamespacePath, bool)>,
    ) {
        for (id, old_path, _, rekey_dir) in &moved_entries {
            self.unindex_path(old_path, *id);
            if *rekey_dir {
                let old_key = NodeKey::Directory(old_path.clone());
                if self.keys.get(&old_key) == Some(id) {
                    del_map(&mut self.keys, &old_key);
                }
            }
        }
        for (id, _, new_path, rekey_dir) in moved_entries {
            let mut displaced = None;
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.path = new_path.clone();
                if rekey_dir {
                    let key = NodeKey::Directory(new_path.clone());
                    if self.keys.contains_key(&key) || try_reserve_map(&mut self.keys, 1).is_ok() {
                        entry.indexed = true;
                        if let Some(prev_id) = self.keys.insert(key, id)
                            && prev_id != id
                        {
                            displaced = Some(prev_id);
                        }
                    } else {
                        entry.indexed = false;
                    }
                }
                if entry.indexed {
                    if self.by_path.contains_key(&new_path)
                        || try_reserve_map(&mut self.by_path, 1).is_ok()
                    {
                        put_map(&mut self.by_path, new_path, id);
                    } else {
                        del_map(&mut self.by_path, &new_path);
                    }
                }
            }
            if let Some(prev_id) = displaced
                && let Some(prev) = self.entries.get_mut(&prev_id)
            {
                prev.indexed = false;
            }
        }
    }

    pub fn rebind(&mut self, moves: &[NodeMove]) -> Vec<PinPathUpdate> {
        let mut pin_updates = Vec::new();
        let mut moved_entries = Vec::new();
        let mut subtree_moved = HashSet::new();
        for mv in moves {
            let mut handled_for_mv = HashSet::new();
            if let (Some(old_place), Some(new_place)) = (&mv.old_place, &mv.new_place) {
                let mut record = |entry: &NodeEntry| {
                    if entry.id == ROOT_NODE_ID
                        || entry.unnamed
                        || subtree_moved.contains(&entry.id)
                    {
                        return;
                    }
                    let Some(below) = entry
                        .path
                        .components()
                        .strip_prefix(old_place.path.components())
                    else {
                        return;
                    };
                    if below.is_empty()
                        && entry
                            .identity()
                            .is_some_and(|id| id.host_identity() != mv.entry)
                    {
                        return;
                    }
                    let next_path = NamespacePath::from_components(
                        new_place.path.components().iter().chain(below).cloned(),
                    );
                    moved_entries.push((
                        entry.id,
                        entry.path.clone(),
                        next_path.clone(),
                        entry.indexed && entry.is_directory(),
                    ));
                    put_set(&mut subtree_moved, entry.id);
                    put_set(&mut handled_for_mv, entry.id);
                    if let Some(pin) = entry.pin() {
                        pin_updates.push((
                            pin,
                            Some(Placement {
                                path: next_path,
                                backing: new_place.backing.extend(below),
                            }),
                            mv.old_host.clone(),
                            Some(mv.new_host.clone()),
                        ));
                    }
                };
                if mv.entry.kind.is_directory() {
                    self.entries.values().for_each(&mut record);
                } else if let Some(ids) = self.identities.get(&mv.entry) {
                    ids.iter()
                        .filter_map(|id| self.entries.get(id))
                        .for_each(&mut record);
                }
            }
            if let Some(ids) = self.identities.get(&mv.entry) {
                for &id in ids.iter().filter(|id| !handled_for_mv.contains(*id)) {
                    if let Some(pin) = self.entries.get(&id).and_then(NodeEntry::pin) {
                        pin_updates.push((
                            pin,
                            None,
                            mv.old_host.clone(),
                            Some(mv.new_host.clone()),
                        ));
                    }
                }
            }
        }
        self.apply_moved_entries(moved_entries);
        pin_updates
    }

    pub fn take_removed_names_for_entry(
        &mut self,
        parent_host: HostIdentity,
        name: &Name,
        identity: Option<HostIdentity>,
    ) -> Vec<(u64, Name)> {
        let mut removed = Vec::new();
        if let Some(host_id) = identity
            && let Some(ids) = self.identities.get(&host_id).cloned()
        {
            for &id in ids.iter() {
                if let Some(entry) = self.entries.get_mut(&id) {
                    let parents = entry.extract_given_names(|g| {
                        (g.parent_host == parent_host && &g.name == name).then_some(g.parent_id)
                    });
                    for parent_id in parents {
                        removed.push((parent_id, name.clone()));
                    }
                }
            }
        }
        removed
    }

    pub fn take_all_names_for_identity(&mut self, host_id: HostIdentity) -> Vec<(u64, Name)> {
        let mut removed = Vec::new();
        if let Some(ids) = self.identities.get(&host_id).cloned() {
            for &id in ids.iter() {
                if let Some(entry) = self.entries.get_mut(&id) {
                    entry.unnamed = true;
                    removed.extend(
                        entry
                            .drain_given_names()
                            .into_iter()
                            .map(|g| (g.parent_id, g.name)),
                    );
                }
            }
        }
        removed
    }

    pub fn mark_unnamed_identity(&mut self, host_id: HostIdentity) {
        if let Some(ids) = self.identities.get(&host_id).cloned() {
            for &id in ids.iter() {
                if let Some(entry) = self.entries.get_mut(&id) {
                    entry.unnamed = true;
                }
            }
        }
    }

    pub fn rename_given_name(
        &mut self,
        host_id: HostIdentity,
        old_parent: HostIdentity,
        old_name: &Name,
        new_given: &GivenName,
    ) {
        if let Some(ids) = self.identities.get(&host_id).cloned() {
            for &id in ids.iter() {
                if let Some(entry) = self.entries.get_mut(&id)
                    && !entry
                        .extract_given_names(|g| {
                            (g.parent_host == old_parent && &g.name == old_name)
                                .then_some(g.parent_id)
                        })
                        .is_empty()
                {
                    entry.push_given_name(new_given.clone());
                }
            }
        }
    }

    fn total_capacity(&self) -> usize {
        self.entries.capacity()
            + self.keys.capacity()
            + self.by_path.capacity()
            + self.identities.capacity()
    }

    fn maybe_shrink(&mut self) -> bool {
        let before = self.total_capacity();
        shrink_map_if_sparse(&mut self.entries);
        shrink_map_if_sparse(&mut self.keys);
        shrink_map_if_sparse(&mut self.by_path);
        shrink_map_if_sparse(&mut self.identities);
        self.total_capacity() < before
    }
}

fn record_ancestors(parents: &mut HashSet<NamespacePath>, path: &NamespacePath) {
    for depth in 0..path.depth() {
        put_set(parents, path.prefix(depth));
    }
}

fn changed_rule_parents(old: &RuleTable, next: &RuleTable) -> HashSet<NamespacePath> {
    let mut parents = HashSet::new();
    for (path, rule) in old.literal_rules() {
        if next.literal(path) != Some(rule) {
            record_ancestors(&mut parents, path);
        }
    }
    for (path, rule) in next.literal_rules() {
        if old.literal(path) != Some(rule) {
            record_ancestors(&mut parents, path);
        }
    }
    for (path, allow) in old.child_allowlists() {
        if next.child_allowlist(path) != Some(allow) {
            put_set(&mut parents, path.clone());
            record_ancestors(&mut parents, path);
        }
    }
    for (path, allow) in next.child_allowlists() {
        if old.child_allowlist(path) != Some(allow) {
            put_set(&mut parents, path.clone());
            record_ancestors(&mut parents, path);
        }
    }
    parents
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::path::Path;
    use std::sync::Arc;

    use voidport_actor::{IoPool, ManualPressure, MemoryCoordinator};
    use voidport_host::HostAttr;
    use voidport_state::{Environment, StateDocument, build_namespace};

    use super::*;
    use crate::data::descriptor_budget::{DescriptorBudget, DescriptorLimit, PinSpec, Placement};
    use crate::data::ids::Generations;
    use crate::data::ino::InoHold;
    use crate::reclaim::ReleaseSignal;

    fn namespace_with_mode(
        dir: &Path,
        mode: &str,
    ) -> Result<Namespace, Box<dyn std::error::Error>> {
        let toml = format!(
            "[[namespaces]]\nname = \"work\"\n\n[[namespaces.rules]]\npath = \"/share\"\ntarget = {:?}\nmode = {:?}\n",
            dir.to_string_lossy(),
            mode
        );
        let doc = StateDocument::from_toml(&toml)?;
        let spec = doc
            .namespaces
            .first()
            .ok_or("missing namespace in test document")?;
        Ok(build_namespace(
            spec,
            &Environment::for_state_file(&dir.join("state.toml")),
        )?)
    }

    fn empty_namespace(dir: &Path) -> Result<Namespace, Box<dyn std::error::Error>> {
        let toml = "[[namespaces]]\nname = \"work\"\n";
        let doc = StateDocument::from_toml(toml)?;
        let spec = doc
            .namespaces
            .first()
            .ok_or("missing namespace in test document")?;
        Ok(build_namespace(
            spec,
            &Environment::for_state_file(&dir.join("state.toml")),
        )?)
    }

    async fn intern_file(
        table: &mut NodeTable,
        budget: &DescriptorBudget,
        ns: &Namespace,
        path: &NamespacePath,
        file_path: &Path,
        ino: u64,
    ) -> Result<(NodeKey, NodeSnapshot, NodeIdentity), Box<dyn std::error::Error>> {
        let fd: OwnedFd = File::open(file_path)?.into();
        let identity = HostAttr::of(fd.as_fd())?.node_identity();
        let Resolution::HostBacked { backing, mode } = ns.rules().resolve_path(path) else {
            return Err("expected host-backed resolution".into());
        };
        let pin = budget
            .install(PinSpec {
                fd,
                placement: Placement {
                    path: path.clone(),
                    backing: backing.clone(),
                },
                host_path: backing,
                identity,
                immutable_fingerprint: None,
            })
            .await?;
        let key = NodeKey::of(path, identity.host_identity(), mode);
        let (interned, _) = table.intern_with(
            key.clone(),
            path.clone(),
            ino,
            NodeBacking::Host {
                pin,
                identity,
                mode,
                _ino_hold: InoHold::Host(ino),
            },
            None,
            |_, _| Ok(()),
        )?;
        assert!(!interned.existed);
        assert!(interned.dropped_pin.is_none());
        Ok((key, interned.snapshot, identity))
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconcile_namespace_updates_entry_mode_on_rule_change()
    -> Result<(), Box<dyn std::error::Error>> {
        assert!(size_of::<NodeEntry>() <= 128);
        assert_eq!(size_of::<SmallSet<u64>>(), 16);
        let dir = voidport_test_host::TempDir::new("node-table-reconcile");
        let file_path = dir.path().join("note.txt");
        drop(File::create(&file_path)?);

        let writable_ns = namespace_with_mode(dir.path(), "rw")?;
        let readonly_ns = namespace_with_mode(dir.path(), "ro")?;
        let immutable_ns = namespace_with_mode(dir.path(), "immutable")?;
        let hidden_ns = empty_namespace(dir.path())?;

        let io_pool = IoPool::new()?;
        let (_pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, _rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            DescriptorLimit::reached(32),
            io_pool.clone(),
            &memory,
            releases,
            Arc::new(tokio::sync::Notify::new()),
        );

        let path = NamespacePath::parse("/share/note.txt")?;
        let mut table = NodeTable::new(Generations::seeded().space());
        let (rw_key, snap, identity) =
            intern_file(&mut table, &budget, &writable_ns, &path, &file_path, 100).await?;
        assert_eq!(snap.mode, Some(EffectiveMode::Rw));
        assert!(snap.require_writable().is_ok());

        let rec = table.reconcile_namespace(&writable_ns, &readonly_ns);
        assert_eq!(rec.retire_delegations, vec![identity.host_identity()]);
        assert_eq!(rec.retire_immutable, Vec::<HostIdentity>::new());
        assert!(table.revisit(&rw_key, None, None).is_none());
        let kept = table
            .get(snap.id)
            .ok_or("node vanished after reconcile")?
            .snapshot();
        assert_eq!(kept.mode, Some(EffectiveMode::Rw));
        assert!(kept.require_writable().is_ok());

        let rec_hidden = table.reconcile_namespace(&readonly_ns, &hidden_ns);
        assert_eq!(
            rec_hidden.retire_delegations,
            vec![identity.host_identity()]
        );
        assert_eq!(rec_hidden.retire_immutable, Vec::<HostIdentity>::new());
        let hidden = table
            .get(snap.id)
            .ok_or("node vanished after hidden reconcile")?
            .snapshot();
        assert_eq!(hidden.mode, Some(EffectiveMode::Rw));

        let (immut_key, immut_snap, _) =
            intern_file(&mut table, &budget, &immutable_ns, &path, &file_path, 101).await?;
        assert_eq!(immut_snap.mode, Some(EffectiveMode::Immutable));

        let rec_immut = table.reconcile_namespace(&immutable_ns, &readonly_ns);
        assert_eq!(rec_immut.retire_delegations, vec![identity.host_identity()]);
        assert_eq!(rec_immut.retire_immutable, vec![identity.host_identity()]);
        assert!(table.revisit(&immut_key, None, None).is_none());
        let retired = table
            .get(immut_snap.id)
            .ok_or("immutable node vanished after reconcile")?
            .snapshot();
        assert_eq!(retired.mode, Some(EffectiveMode::Ro));
        assert!(retired.require_writable().is_err());

        budget.drop_pins(table.drain_pins());
        budget.flush_drops().await;
        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        Ok(())
    }

    fn resolved_placement(
        ns: &Namespace,
        path: &NamespacePath,
    ) -> Result<Placement, Box<dyn std::error::Error>> {
        let Resolution::HostBacked { backing, .. } = ns.rules().resolve_path(path) else {
            return Err("expected host-backed resolution".into());
        };
        Ok(Placement {
            path: path.clone(),
            backing,
        })
    }

    fn pin_place(updates: &[PinPathUpdate], pin: Option<PinId>) -> Option<Placement> {
        updates
            .iter()
            .find(|(p, ..)| Some(*p) == pin)
            .and_then(|(_, place, _, _)| place.clone())
    }

    fn dir_move(entry: HostIdentity, old: Placement, new: Placement) -> NodeMove {
        NodeMove {
            entry,
            old_host: Some(old.backing.clone()),
            new_host: new.backing.clone(),
            old_place: Some(old),
            new_place: Some(new),
        }
    }

    fn assert_subtree_rebound(
        table: &mut NodeTable,
        ns: &Namespace,
        updates: &[PinPathUpdate],
        nodes: [&NodeSnapshot; 3],
        old_root: &NamespacePath,
        new_paths: [&NamespacePath; 3],
    ) -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(updates.len(), 3);
        for (node, path) in nodes.iter().zip(new_paths) {
            assert_eq!(
                pin_place(updates, node.pin),
                Some(resolved_placement(ns, path)?)
            );
            assert_eq!(table.get(node.id).map(|e| &e.path), Some(path));
        }
        assert!(
            table
                .revisit(&NodeKey::Directory(old_root.clone()), None, None)
                .is_none()
        );
        for (node, path) in nodes[..2].iter().zip(&new_paths[..2]) {
            assert_eq!(table.get(node.id).map(|e| e.indexed), Some(true));
            assert_eq!(
                table
                    .revisit(&NodeKey::Directory((*path).clone()), None, None)
                    .map(|s| s.id),
                Some(node.id)
            );
        }
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rebind_updates_descendants_backings_double_rename_and_displaced_dir()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = voidport_test_host::TempDir::new("node-table-rebind");
        let (a_dir, other_dir) = (dir.path().join("a"), dir.path().join("other"));
        let sub_dir = a_dir.join("sub");
        let child_file = sub_dir.join("child.txt");
        std::fs::create_dir_all(&sub_dir)?;
        drop(File::create(&child_file)?);
        std::fs::create_dir(&other_dir)?;

        let ns = namespace_with_mode(dir.path(), "rw")?;
        let io_pool = IoPool::new()?;
        let (_pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, _rx) = ReleaseSignal::new();
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            DescriptorLimit::reached(32),
            io_pool.clone(),
            &memory,
            releases,
            Arc::new(tokio::sync::Notify::new()),
        );

        let p = NamespacePath::parse;
        let (a_p, sub_p, child_p) = (
            p("/share/a")?,
            p("/share/a/sub")?,
            p("/share/a/sub/child.txt")?,
        );
        let (b_p, b_sub_p, b_child_p) = (
            p("/share/b")?,
            p("/share/b/sub")?,
            p("/share/b/sub/child.txt")?,
        );
        let (o_p, o_sub_p, o_child_p) = (
            p("/share/other")?,
            p("/share/other/sub")?,
            p("/share/other/sub/child.txt")?,
        );

        let mut table = NodeTable::new(Generations::seeded().space());
        let (_, a, a_id) = intern_file(&mut table, &budget, &ns, &a_p, &a_dir, 200).await?;
        let (_, sub, _) = intern_file(&mut table, &budget, &ns, &sub_p, &sub_dir, 201).await?;
        let (_, child, _) =
            intern_file(&mut table, &budget, &ns, &child_p, &child_file, 202).await?;
        let (_, other, _) = intern_file(&mut table, &budget, &ns, &o_p, &other_dir, 203).await?;

        let (a_pl, b_pl) = (
            resolved_placement(&ns, &a_p)?,
            resolved_placement(&ns, &b_p)?,
        );
        let u1 = table.rebind(&[dir_move(a_id.host_identity(), a_pl, b_pl.clone())]);
        assert_subtree_rebound(
            &mut table,
            &ns,
            &u1,
            [&a, &sub, &child],
            &a_p,
            [&b_p, &b_sub_p, &b_child_p],
        )?;

        let o_pl = resolved_placement(&ns, &o_p)?;
        let u2 = table.rebind(&[dir_move(a_id.host_identity(), b_pl, o_pl)]);
        assert_subtree_rebound(
            &mut table,
            &ns,
            &u2,
            [&a, &sub, &child],
            &b_p,
            [&o_p, &o_sub_p, &o_child_p],
        )?;
        assert_eq!(table.get(other.id).map(|e| e.indexed), Some(false));

        budget.drop_pins(table.drain_pins());
        budget.flush_drops().await;
        budget_runner.stop().await?;
        coord.stop().await;
        io_pool.close().await;
        Ok(())
    }
}

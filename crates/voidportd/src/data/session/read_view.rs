// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::hash_map::RandomState;
use std::hash::BuildHasher as _;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{OomError, try_push_vec};
use voidport_rules::{Name, NamespacePath};

use super::hamt::Hamt;
use super::{DirHandleData, OpenHandle};
use crate::data::node::{NodeSnapshot, NodeTable};

#[derive(Clone, Default, Debug)]
struct SessionView {
    nodes: Hamt<u64, NodeSnapshot>,
    paths: Hamt<NamespacePath, u64>,
    handles: Hamt<u64, OpenHandle>,
}

pub(super) struct PreparedNodeView {
    nodes: Hamt<u64, NodeSnapshot>,
    paths: Hamt<NamespacePath, u64>,
}

#[derive(Clone, Debug)]
pub(super) struct SessionReadView {
    hasher: Arc<RandomState>,
    rx: watch::Receiver<SessionView>,
}

impl SessionReadView {
    pub(super) fn node(&self, id: u64) -> Option<NodeSnapshot> {
        let nodes = self.rx.borrow().nodes.clone();
        nodes.get(self.hasher.hash_one(id), &id).cloned()
    }

    pub(super) fn handle(&self, id: u64) -> Option<OpenHandle> {
        let handles = self.rx.borrow().handles.clone();
        handles.get(self.hasher.hash_one(id), &id).cloned()
    }

    pub(super) fn dir_handle(
        &self,
        node_id: u64,
        handle_id: u64,
    ) -> Result<(NodeSnapshot, DirHandleData), Errno> {
        let view = self.rx.borrow().clone();
        let node = view
            .nodes
            .get(self.hasher.hash_one(node_id), &node_id)
            .ok_or(Errno::STALE)?;
        if !node.is_directory() {
            return Err(Errno::NOTDIR);
        }
        match view
            .handles
            .get(self.hasher.hash_one(handle_id), &handle_id)
        {
            Some(OpenHandle::Directory(dir)) if dir.node_id == node.id => {
                Ok((node.clone(), dir.clone()))
            }
            Some(OpenHandle::File(file)) if file.node_id == node.id => Err(Errno::NOTDIR),
            _ => Err(Errno::BADF),
        }
    }

    pub(super) fn lookup_nodes(
        &self,
        parent_id: u64,
        name: &Name,
    ) -> Option<(NodeSnapshot, Option<NodeSnapshot>)> {
        let view = self.rx.borrow().clone();
        let parent = view
            .nodes
            .get(self.hasher.hash_one(parent_id), &parent_id)?
            .clone();
        let child_path = parent.path.child(name);
        let child = view
            .paths
            .get(self.hasher.hash_one(&child_path), &child_path)
            .and_then(|&child_id| {
                view.nodes
                    .get(self.hasher.hash_one(child_id), &child_id)
                    .cloned()
            });
        Some((parent, child))
    }
}

pub(super) struct SessionReadWriter {
    hasher: Arc<RandomState>,
    view: SessionView,
    tx: watch::Sender<SessionView>,
    handle_count: usize,
}

impl SessionReadWriter {
    pub(super) fn new() -> (Self, SessionReadView) {
        let hasher = Arc::new(RandomState::new());
        let view = SessionView::default();
        let (tx, rx) = watch::channel(view.clone());
        let writer = Self {
            hasher: Arc::clone(&hasher),
            view,
            tx,
            handle_count: 0,
        };
        let reader = SessionReadView { hasher, rx };
        (writer, reader)
    }

    pub(super) fn publish(&self) {
        drop(self.tx.send_replace(self.view.clone()));
    }

    fn unindex_in(
        hasher: &RandomState,
        paths: &mut Hamt<NamespacePath, u64>,
        path: &NamespacePath,
        id: u64,
    ) -> Result<(), OomError> {
        let hash = hasher.hash_one(path);
        if paths.get(hash, path) == Some(&id) && paths.remove(hash, path)?.is_some() {
            tracing::trace!(node_id = id, "unindexed session node path");
        }
        Ok(())
    }

    pub(super) fn insert_root(&mut self, snap: NodeSnapshot, indexed: bool) -> Result<(), Errno> {
        let mut next_nodes = self.view.nodes.clone();
        let mut next_paths = self.view.paths.clone();
        let id = snap.id;
        let path = snap.path.clone();
        next_nodes
            .insert(self.hasher.hash_one(id), id, snap)
            .map_err(|_| Errno::NOMEM)?;
        if indexed {
            next_paths
                .insert(self.hasher.hash_one(&path), path, id)
                .map_err(|_| Errno::NOMEM)?;
        }
        self.view.nodes = next_nodes;
        self.view.paths = next_paths;
        self.publish();
        Ok(())
    }

    pub(super) fn prepare_intern(
        &self,
        snap: &NodeSnapshot,
        replaced_id: Option<u64>,
    ) -> Result<PreparedNodeView, OomError> {
        let mut next_nodes = self.view.nodes.clone();
        let mut next_paths = self.view.paths.clone();
        if let Some(old_id) = replaced_id
            && let Some(old_snap) = next_nodes.remove(self.hasher.hash_one(old_id), &old_id)?
        {
            Self::unindex_in(&self.hasher, &mut next_paths, &old_snap.path, old_id)?;
        }
        next_nodes.insert(self.hasher.hash_one(snap.id), snap.id, snap.clone())?;
        next_paths.insert(self.hasher.hash_one(&snap.path), snap.path.clone(), snap.id)?;
        Ok(PreparedNodeView {
            nodes: next_nodes,
            paths: next_paths,
        })
    }

    pub(super) fn apply_prepared(&mut self, prepared: PreparedNodeView) {
        self.view.nodes = prepared.nodes;
        self.view.paths = prepared.paths;
    }

    pub(super) fn remove_node(&mut self, id: u64) -> Result<(), OomError> {
        let mut next_nodes = self.view.nodes.clone();
        let mut next_paths = self.view.paths.clone();
        let Some(removed) = next_nodes.remove(self.hasher.hash_one(id), &id)? else {
            return Ok(());
        };
        Self::unindex_in(&self.hasher, &mut next_paths, &removed.path, id)?;
        self.view.nodes = next_nodes;
        self.view.paths = next_paths;
        Ok(())
    }

    pub(super) fn unindex_nodes(&mut self, ids: &[u64]) {
        if ids.is_empty() {
            return;
        }
        let mut next_paths = self.view.paths.clone();
        for &id in ids {
            if let Some(snap) = self.view.nodes.get(self.hasher.hash_one(id), &id)
                && Self::unindex_in(&self.hasher, &mut next_paths, &snap.path, id).is_err()
            {
                tracing::warn!(node_id = id, "OOM unindexing unnamed node path");
                return;
            }
        }
        self.view.paths = next_paths;
        self.publish();
    }

    pub(super) fn sync_nodes_from_table(&mut self, ids: &[u64], table: &NodeTable) {
        if ids.is_empty() {
            return;
        }
        let mut next_nodes = self.view.nodes.clone();
        let mut next_paths = self.view.paths.clone();
        let res = self.apply_node_sync(&mut next_nodes, &mut next_paths, ids, table);
        if res.is_err() {
            tracing::warn!("OOM syncing rebound nodes into session read view");
            return;
        }
        self.view.nodes = next_nodes;
        self.view.paths = next_paths;
        self.publish();
    }

    fn apply_node_sync(
        &self,
        next_nodes: &mut Hamt<u64, NodeSnapshot>,
        next_paths: &mut Hamt<NamespacePath, u64>,
        ids: &[u64],
        table: &NodeTable,
    ) -> Result<(), OomError> {
        for &id in ids {
            let node_hash = self.hasher.hash_one(id);
            let Some(old_snap) = next_nodes.get(node_hash, &id).cloned() else {
                continue;
            };
            let Some(entry) = table.get(id) else {
                if next_nodes.remove(node_hash, &id)?.is_some() {
                    Self::unindex_in(&self.hasher, next_paths, &old_snap.path, id)?;
                }
                continue;
            };
            let next_snap = entry.snapshot();
            let path_changed = old_snap.path != next_snap.path;
            let mode_changed = old_snap.mode != next_snap.mode;
            if path_changed {
                Self::unindex_in(&self.hasher, next_paths, &old_snap.path, id)?;
            }
            if path_changed || mode_changed {
                next_nodes.insert(node_hash, id, next_snap.clone())?;
            }
            if entry.indexed && !entry.unnamed {
                if path_changed
                    && table
                        .lookup_by_path(&next_snap.path)
                        .is_some_and(|found| found.id == id)
                {
                    let path_hash = self.hasher.hash_one(&next_snap.path);
                    next_paths.insert(path_hash, next_snap.path, id)?;
                }
            } else {
                Self::unindex_in(&self.hasher, next_paths, &next_snap.path, id)?;
            }
        }
        Ok(())
    }

    pub(super) fn sync_from_node_table(&mut self, table: &NodeTable) {
        let mut next_nodes = self.view.nodes.clone();
        let mut next_paths = self.view.paths.clone();
        if self
            .build_full_sync(&mut next_nodes, &mut next_paths, table)
            .is_err()
        {
            tracing::warn!("OOM syncing node table into session read view");
            return;
        }
        self.view.nodes = next_nodes;
        self.view.paths = next_paths;
        self.publish();
    }

    fn build_full_sync(
        &self,
        next_nodes: &mut Hamt<u64, NodeSnapshot>,
        next_paths: &mut Hamt<NamespacePath, u64>,
        table: &NodeTable,
    ) -> Result<(), OomError> {
        let mut removed = Vec::new();
        let mut updated = Vec::new();
        let mut unindex = Vec::new();
        let mut index = Vec::new();
        let mut oom = false;

        self.view.nodes.for_each(&mut |&id, snap| {
            if oom {
                return;
            }
            let Some(entry) = table.get(id) else {
                if try_push_vec(&mut removed, id).is_err()
                    || try_push_vec(&mut unindex, (snap.path.clone(), id)).is_err()
                {
                    oom = true;
                }
                return;
            };
            let next_snap = entry.snapshot();
            let path_changed = snap.path != next_snap.path;
            let mode_changed = snap.mode != next_snap.mode;
            if path_changed && try_push_vec(&mut unindex, (snap.path.clone(), id)).is_err() {
                oom = true;
                return;
            }
            if (path_changed || mode_changed)
                && try_push_vec(&mut updated, (id, next_snap.clone())).is_err()
            {
                oom = true;
                return;
            }
            if !entry.indexed || entry.unnamed {
                if try_push_vec(&mut unindex, (next_snap.path, id)).is_err() {
                    oom = true;
                }
            } else if path_changed && try_push_vec(&mut index, (next_snap.path, id)).is_err() {
                oom = true;
            }
        });
        if oom {
            return Err(OomError::new());
        }

        for id in removed {
            if next_nodes.remove(self.hasher.hash_one(id), &id)?.is_some() {
                tracing::trace!(node_id = id, "removed stale node during table sync");
            }
        }
        for (id, snap) in updated {
            next_nodes.insert(self.hasher.hash_one(id), id, snap)?;
        }
        for (path, id) in unindex {
            Self::unindex_in(&self.hasher, next_paths, &path, id)?;
        }
        for (path, id) in index {
            if table
                .lookup_by_path(&path)
                .is_some_and(|found| found.id == id)
            {
                next_paths.insert(self.hasher.hash_one(&path), path, id)?;
            }
        }
        Ok(())
    }

    pub(super) fn insert_handle(&mut self, id: u64, handle: OpenHandle) -> Result<(), Errno> {
        let hash = self.hasher.hash_one(id);
        let existed = self.view.handles.get(hash, &id).is_some();
        self.view
            .handles
            .insert(hash, id, handle)
            .map_err(|_| Errno::NOMEM)?;
        if !existed {
            self.handle_count += 1;
        }
        self.publish();
        Ok(())
    }

    pub(super) fn remove_handle(&mut self, id: u64) -> Option<OpenHandle> {
        let hash = self.hasher.hash_one(id);
        let removed = match self.view.handles.remove(hash, &id) {
            Ok(val) => val?,
            Err(err) => {
                tracing::warn!(%err, handle_id = id, "OOM removing handle from session read view");
                return None;
            }
        };
        self.handle_count = self.handle_count.saturating_sub(1);
        self.publish();
        Some(removed)
    }

    pub(super) fn set_dir_list_fd(&mut self, id: u64, list_fd: Arc<OwnedFd>) -> Result<(), Errno> {
        let hash = self.hasher.hash_one(id);
        let Some(OpenHandle::Directory(dir)) = self.view.handles.get(hash, &id) else {
            return Ok(());
        };
        let mut updated = dir.clone();
        updated.list_fd = Some(list_fd);
        self.view
            .handles
            .insert(hash, id, OpenHandle::Directory(updated))
            .map_err(|_| Errno::NOMEM)?;
        self.publish();
        Ok(())
    }

    pub(super) const fn handle_count(&self) -> usize {
        self.handle_count
    }

    pub(super) fn release_and_clear_all(&mut self) {
        self.view.handles.for_each(&mut |_, handle| {
            handle.release_handle().release();
        });
        self.clear_all();
    }

    pub(super) fn clear_all(&mut self) {
        self.view.nodes.clear();
        self.view.paths.clear();
        self.view.handles.clear();
        self.handle_count = 0;
        self.publish();
    }
}

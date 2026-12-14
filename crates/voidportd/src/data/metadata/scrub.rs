// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use voidport_backend::{BackendObject, StorageBackend};
use voidport_backend_posix::PosixObject;
use voidport_host::open::dup;
use voidport_meta::{FileFingerprint, LiveStatus, ObjectId};
use voidport_state::{Namespace, ResolvedMetadataBackend};

use super::{resolve_child_volume_id, resolve_volume_id};
use crate::data::put_map;

struct WalkSnapshot {
    live: HashMap<ObjectId, FileFingerprint>,
    complete: bool,
}

fn walk_namespace_roots(ns: &Namespace, backend: &dyn StorageBackend) -> WalkSnapshot {
    let mut live = HashMap::new();
    let mut visited_dirs: HashSet<ObjectId> = HashSet::new();
    let mut stack: Vec<Arc<dyn BackendObject>> = Vec::new();
    let mut complete = true;

    for target in ns.rules().graft_targets() {
        let Some(graft_fd) = ns.grafts().get(target) else {
            complete = false;
            continue;
        };
        let Ok(root_fd) = dup(graft_fd) else {
            complete = false;
            continue;
        };
        let root_obj: Arc<dyn BackendObject> = Arc::new(PosixObject::new(Arc::new(root_fd)));
        let Ok(root_attr) = backend.stat(root_obj.as_ref()) else {
            complete = false;
            continue;
        };
        match resolve_volume_id(ns, backend, root_obj.as_ref(), root_attr.device()) {
            Ok(vol) => {
                let id = root_attr.object_id(vol);
                put_map(&mut live, id, root_attr.fingerprint());
                if root_attr.kind().is_directory() && visited_dirs.insert(id) {
                    stack.push(root_obj);
                }
            }
            Err(_) => complete = false,
        }
    }

    while let Some(dir_obj) = stack.pop() {
        let Ok(children) = backend.list_dir_children(dir_obj.as_ref()) else {
            complete = false;
            continue;
        };
        for child in children {
            let Ok(vol) = resolve_child_volume_id(
                ns,
                backend,
                dir_obj.as_ref(),
                &child.name,
                child.attr.device(),
            ) else {
                complete = false;
                continue;
            };
            let id = child.attr.object_id(vol);
            put_map(&mut live, id, child.attr.fingerprint());
            if child.attr.kind().is_directory() && visited_dirs.insert(id) {
                match backend.open_child_dir(dir_obj.as_ref(), &child.name) {
                    Ok(sub_obj) => stack.push(sub_obj),
                    Err(_) => complete = false,
                }
            }
        }
    }

    WalkSnapshot { live, complete }
}

pub fn scrub_namespace_orphans(ns: &Namespace, backend: &dyn StorageBackend) {
    if ns.metadata().is_noop() {
        return;
    }
    if !matches!(
        ns.metadata_backend(),
        ResolvedMetadataBackend::Sqlite { .. }
    ) {
        return;
    }
    let snapshot = OnceCell::<WalkSnapshot>::new();
    match ns.metadata().scrub_orphans(&|id, fingerprint| {
        let walked = snapshot.get_or_init(|| walk_namespace_roots(ns, backend));
        match walked.live.get(&id) {
            Some(live_fp) if live_fp.matches(fingerprint) => LiveStatus::Live,
            None if walked.complete => LiveStatus::Missing,
            Some(_) | None => LiveStatus::Indeterminate,
        }
    }) {
        Ok(0) => {}
        Ok(removed) => {
            tracing::info!(
                namespace = ns.name().as_str(),
                removed,
                "scrubbed orphaned metadata records at startup"
            );
        }
        Err(err) => {
            tracing::warn!(
                namespace = ns.name().as_str(),
                %err,
                "startup metadata orphan scrub failed"
            );
        }
    }
}

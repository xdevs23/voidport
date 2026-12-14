// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::os::fd::{AsFd as _, OwnedFd};

use rustix::fs::{Dir, Mode, OFlags, openat};
use voidport_host::open::reopen;
use voidport_host::{HostAttr, fingerprint_of, object_id_of};
use voidport_meta::{FileFingerprint, LiveStatus, ObjectId};
use voidport_rules::Name;
use voidport_state::{Namespace, ResolvedMetadataBackend};

use crate::data::put_map;

struct WalkSnapshot {
    live: HashMap<ObjectId, FileFingerprint>,
    complete: bool,
}

fn record_live(
    attr: &HostAttr,
    volume_id: u64,
    live: &mut HashMap<ObjectId, FileFingerprint>,
    complete: &mut bool,
) {
    match fingerprint_of(attr) {
        Ok(fp) => put_map(live, object_id_of(attr, volume_id), fp),
        Err(_) => {
            *complete = false;
        }
    }
}

fn walk_namespace_roots(ns: &Namespace) -> WalkSnapshot {
    let mut live = HashMap::new();
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut stack: Vec<OwnedFd> = Vec::new();
    let mut complete = true;

    for target in ns.rules().graft_targets() {
        let Some(graft_fd) = ns.grafts().get(target) else {
            complete = false;
            continue;
        };
        let Ok(root_attr) = HostAttr::of(graft_fd) else {
            complete = false;
            continue;
        };
        let root_id = root_attr.host_identity();
        match ns.grafts().volume_id_of(root_id.device, graft_fd) {
            Ok(volume_id) => record_live(&root_attr, volume_id, &mut live, &mut complete),
            Err(_) => complete = false,
        }
        if root_attr.kind().is_directory() && visited_dirs.insert((root_id.device, root_id.inode)) {
            match reopen(graft_fd, OFlags::RDONLY | OFlags::DIRECTORY) {
                Ok(dir_fd) => stack.push(dir_fd),
                Err(_) => complete = false,
            }
        }
    }

    while let Some(dir_fd) = stack.pop() {
        let Ok(dir) = Dir::read_from(dir_fd.as_fd()) else {
            complete = false;
            continue;
        };
        for entry_res in dir {
            let Ok(entry) = entry_res else {
                complete = false;
                continue;
            };
            let raw_name = entry.file_name().to_bytes();
            if raw_name == b"." || raw_name == b".." {
                continue;
            }
            let Ok(name) = Name::new(raw_name) else {
                complete = false;
                continue;
            };
            let Ok(child_attr) = HostAttr::of_child(dir_fd.as_fd(), &name) else {
                complete = false;
                continue;
            };
            let child_id = child_attr.host_identity();
            match ns
                .grafts()
                .volume_id_of_child(child_id.device, dir_fd.as_fd(), &name)
            {
                Ok(volume_id) => record_live(&child_attr, volume_id, &mut live, &mut complete),
                Err(_) => complete = false,
            }
            if child_attr.kind().is_directory()
                && visited_dirs.insert((child_id.device, child_id.inode))
            {
                let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
                match openat(dir_fd.as_fd(), name.as_bytes(), flags, Mode::empty()) {
                    Ok(sub_fd) => stack.push(sub_fd),
                    Err(_) => complete = false,
                }
            }
        }
    }

    WalkSnapshot { live, complete }
}

pub fn scrub_namespace_orphans(ns: &Namespace) {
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
        let walked = snapshot.get_or_init(|| walk_namespace_roots(ns));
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

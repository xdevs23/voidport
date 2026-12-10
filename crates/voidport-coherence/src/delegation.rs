// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::os::fd::RawFd;

use voidport_actor::{OomError, Reply, try_reserve_map};
use voidport_host::HostIdentity;
use voidport_proto::ops::recall::Grants;

use crate::msg::Key;
use crate::store::{IdentityStore, SharedFd, del_map, put_map, shrink_map_if_sparse};
use crate::types::{
    CoherenceError, Coverage, DelegationGrant, Holding, IdleLeaseKind, OwnChangeGuard,
    ServerWriteGuard,
};

#[derive(Default)]
pub(crate) enum DelegationState {
    #[default]
    Free,
    Acquiring {
        op: u64,
        parent_id: Option<HostIdentity>,
        self_gen: u64,
        parent_gen: u64,
        mount_gen: u64,
        reply: Reply<Option<Holding>>,
    },
    Held {
        fd: Option<SharedFd>,
        registered_fd: Option<RawFd>,
        holding: Holding,
        granted: Grants,
        directory_names: bool,
        mount_gen: u64,
    },
    Recalling {
        fd: Option<SharedFd>,
        registered_fd: Option<RawFd>,
        recall_id: u64,
        mount_gen: Option<u64>,
    },
}

use DelegationState as Ds;

impl DelegationState {
    pub(crate) fn held(
        fd: Option<SharedFd>,
        registered_fd: Option<RawFd>,
        holding: Holding,
        mount_gen: u64,
    ) -> Self {
        Self::Held {
            fd,
            registered_fd,
            holding,
            granted: Grants::NONE,
            directory_names: false,
            mount_gen,
        }
    }
}

#[derive(Default)]
pub(crate) struct DelegationEntry {
    pub(crate) node_id: u64,
    pub(crate) coverage: Coverage,
    pub(crate) state: DelegationState,
    pub(crate) own_changes: usize,
    pub(crate) retired: bool,
    pub(crate) own_change_waiters: Vec<Reply<Result<OwnChangeGuard, CoherenceError>>>,
}

impl DelegationEntry {
    pub(crate) fn is_live(&self) -> bool {
        !matches!(self.state, Ds::Free)
    }

    pub(crate) fn can_prune(&self) -> bool {
        self.own_changes == 0
            && !self.retired
            && self.own_change_waiters.is_empty()
            && !self.is_live()
    }

    pub(crate) fn idle_kind(&self) -> Option<IdleLeaseKind> {
        if self.coverage == Coverage::Immutable {
            return None;
        }
        match self.state {
            Ds::Held {
                fd: Some(_),
                granted,
                ..
            } => Some(if granted.is_empty() {
                IdleLeaseKind::Ungranted
            } else {
                IdleLeaseKind::Granted
            }),
            _ => None,
        }
    }

    pub(crate) fn record_grant(
        &mut self,
        holding: Holding,
        grant: DelegationGrant,
        mounts_watched: bool,
        current_mount_gen: u64,
    ) -> bool {
        let Ds::Held {
            granted,
            directory_names,
            holding: held,
            mount_gen,
            ..
        } = &mut self.state
        else {
            return false;
        };
        if !mounts_watched || *held != holding || *mount_gen != current_mount_gen {
            return false;
        }
        *granted |= grant.grants();
        if grant
            == (DelegationGrant::EntryName {
                of_a_directory: true,
            })
        {
            *directory_names = true;
        }
        true
    }

    pub(crate) fn can_drop_silently_for_own_change(&self) -> bool {
        matches!(self.state, Ds::Held { granted, directory_names: false, .. } if Grants::NAMES.contains(granted))
    }
}

#[derive(Default)]
pub(crate) struct DelegationStore {
    pub(crate) inner: IdentityStore<DelegationEntry>,
    pub(crate) change_gen: HashMap<HostIdentity, u64>,
    pub(crate) server_writers: HashMap<HostIdentity, usize>,
    pub(crate) pending_server_writes:
        HashMap<HostIdentity, Vec<Reply<Result<ServerWriteGuard, CoherenceError>>>>,
    pub(crate) mount_generation: u64,
    pub(crate) mounts_recalling: usize,
}

impl DelegationStore {
    pub(crate) fn change_gen(&self, id: HostIdentity) -> u64 {
        self.change_gen.get(&id).copied().unwrap_or(0)
    }

    pub(crate) fn bump_change_gen(&mut self, id: HostIdentity) -> Result<(), OomError> {
        if self.inner.sessions_slice(id).is_empty() {
            return Ok(());
        }
        let next = self.change_gen(id).wrapping_add(1);
        if !self.change_gen.contains_key(&id) {
            try_reserve_map(&mut self.change_gen, 1)?;
        }
        put_map(&mut self.change_gen, id, next);
        Ok(())
    }

    pub(crate) fn get_or_insert(
        &mut self,
        k: Key,
        node_id: u64,
        coverage: Coverage,
    ) -> Result<&mut DelegationEntry, OomError> {
        let entry = self.inner.get_or_insert_with(k, || DelegationEntry {
            node_id,
            coverage,
            ..DelegationEntry::default()
        })?;
        if node_id != 0 {
            entry.node_id = node_id;
        }
        if entry.own_changes == 0 && !entry.is_live() {
            entry.coverage = coverage;
        }
        Ok(entry)
    }

    pub(crate) fn has_server_writers(&self, id: HostIdentity) -> bool {
        self.server_writers.get(&id).copied().unwrap_or(0) > 0
    }

    pub(crate) fn inc_server_writer(&mut self, id: HostIdentity) -> Result<(), OomError> {
        let next = self.server_writers.get(&id).copied().unwrap_or(0) + 1;
        if !self.server_writers.contains_key(&id) {
            try_reserve_map(&mut self.server_writers, 1)?;
        }
        put_map(&mut self.server_writers, id, next);
        Ok(())
    }

    pub(crate) fn dec_server_writer(&mut self, id: HostIdentity) {
        let count = self.server_writers.get(&id).copied().unwrap_or(0);
        if count <= 1 {
            del_map(&mut self.server_writers, &id);
        } else {
            put_map(&mut self.server_writers, id, count - 1);
        }
    }

    pub(crate) fn active_count(&self) -> usize {
        self.inner
            .entries
            .values()
            .filter(|e| matches!(e.state, Ds::Held { .. } | Ds::Recalling { .. }))
            .count()
    }

    pub(crate) fn acquiring_count(&self) -> usize {
        self.inner
            .entries
            .values()
            .filter(|e| matches!(e.state, Ds::Acquiring { .. }))
            .count()
    }

    pub(crate) fn prune(&mut self, k: Key) {
        self.inner.prune_if(k, DelegationEntry::can_prune);
        if self.inner.sessions_slice(k.1).is_empty() {
            del_map(&mut self.change_gen, &k.1);
        }
    }

    pub(crate) fn shrink_if_sparse(&mut self) {
        self.inner.shrink_if_sparse();
        shrink_map_if_sparse(&mut self.change_gen);
        shrink_map_if_sparse(&mut self.server_writers);
        shrink_map_if_sparse(&mut self.pending_server_writes);
    }
}

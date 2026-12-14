// SPDX-License-Identifier: AGPL-3.0-only

mod coordinator;
mod coordinator_actor;
mod coordinator_cuts;
mod coordinator_rpc;
#[cfg(test)]
mod coordinator_tests;
mod link;
mod protocol;
mod worker;
mod worker_client;
mod worker_loop;

use rustix::io::Errno;
use rustix::process::{Resource, getrlimit};
use voidport_actor::raise_nofile_to_os_maximum;
use voidport_coherence::CutGuard;
use voidport_state::DescriptorCounts;

pub(crate) use coordinator::{
    HandoffStreamArgs, MeshCoordinator, MeshCoordinatorConfig, MeshCutToken,
};
pub use worker::run_worker;
pub(crate) use worker_client::{WorkerCutToken, WorkerMeshClient};

#[derive(Clone, Debug)]
pub(crate) enum MeshBridge {
    Primary(MeshCoordinator),
    Worker(WorkerMeshClient),
}

#[derive(Debug)]
pub(crate) struct DistributedCutGuard {
    _local: CutGuard,
    _remote: RemoteCutToken,
}

#[derive(Debug)]
enum RemoteCutToken {
    Primary { _token: MeshCutToken },
    Worker { _token: WorkerCutToken },
}

impl DistributedCutGuard {
    #[must_use]
    pub(crate) const fn from_primary(local: CutGuard, token: MeshCutToken) -> Self {
        Self {
            _local: local,
            _remote: RemoteCutToken::Primary { _token: token },
        }
    }

    #[must_use]
    pub(crate) const fn from_worker(local: CutGuard, token: WorkerCutToken) -> Self {
        Self {
            _local: local,
            _remote: RemoteCutToken::Worker { _token: token },
        }
    }
}

#[must_use]
pub(crate) fn current_soft_nofile() -> u64 {
    if let Ok(lim) = raise_nofile_to_os_maximum()
        && let Some(soft) = lim.soft
    {
        return soft;
    }
    getrlimit(Resource::Nofile).current.unwrap_or(1024)
}

#[must_use]
pub(crate) fn should_spill_local(
    local_counts: DescriptorCounts,
    open_fds: usize,
    soft_nofile: u64,
    hit_emfile: bool,
) -> bool {
    if hit_emfile {
        return true;
    }
    if let Some(cap) = local_counts.budget
        && local_counts.resident.saturating_add(local_counts.unnamed) >= cap
    {
        return true;
    }
    let half_soft = usize::try_from(soft_nofile / 2).unwrap_or(usize::MAX);
    open_fds >= half_soft
}

pub(crate) fn count_open_fds() -> Result<usize, Errno> {
    let entries = std::fs::read_dir("/proc/self/fd")
        .map_err(|err| Errno::from_io_error(&err).unwrap_or(Errno::IO))?;
    Ok(entries.count())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spillover_triggers_on_emfile_budget_or_half_nofile() {
        let low = DescriptorCounts {
            resident: 1,
            unnamed: 0,
            budget: Some(10),
        };
        assert!(!should_spill_local(low, 16, 1024, false));
        assert!(should_spill_local(low, 16, 1024, true));
        assert!(should_spill_local(low, 512, 1024, false));
        assert!(!should_spill_local(low, 511, 1024, false));

        let at_budget = DescriptorCounts {
            resident: 8,
            unnamed: 2,
            budget: Some(10),
        };
        assert!(should_spill_local(at_budget, 16, 1024, false));

        let unbounded = DescriptorCounts {
            resident: 100,
            unnamed: 10,
            budget: None,
        };
        assert!(!should_spill_local(unbounded, 16, 1024, false));
        assert!(should_spill_local(unbounded, 16, 1024, true));
        assert!(should_spill_local(unbounded, 512, 1024, false));

        assert!(count_open_fds().is_ok_and(|fds| fds > 0));
        assert!(current_soft_nofile() > 0);
    }
}

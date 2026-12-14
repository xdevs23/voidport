// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod actor;
mod actor_batch;
mod actor_close_retry;
mod actor_dax;
mod actor_dax_cut;
mod actor_deleg;
mod actor_deleg_ops;
mod actor_lease;
mod actor_lease_io;
mod actor_lease_ops;
mod actor_lease_watch;
mod actor_session;
mod breaks;
mod dax;
mod delegation;
pub mod handle;
mod idle;
mod lease;
mod msg;
mod recalls;
mod shard;
mod store;
pub mod types;

pub use handle::{
    CoherenceHandle, CoherenceRunner, spawn_coherence_actor, spawn_coherence_actor_with_memory,
    spawn_coherence_actor_with_pool,
};
pub use types::{
    Access, AttrGrantPolicy, BreakTimeReader, ChannelId, CoherenceConfig, CoherenceError,
    CoherenceStats, Coverage, CutGuard, DaxMapRequest, DaxWindowBackend, DelegationGrant,
    DelegationGrantRequest, Delivery, DirectMode, Holding, IdleLeaseKind, IoGuard, LeaseSnapshot,
    LookupDelegationRequest, Need, NoopPeerCoherence, NoticeSink, OpenFileRequest, OpenedFile,
    OwnChangeGuard, OwnDirWriteGuard, Pages, PeerCoherence, ServerWriteGuard, SessionId, Unleased,
    WindowRange,
};

#[cfg(test)]
mod tests;

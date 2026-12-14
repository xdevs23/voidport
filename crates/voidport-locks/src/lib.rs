// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

mod actor;
mod flock;
pub mod handle;
mod record;
pub mod release;
mod runtime;
mod synthesized;
pub mod types;

pub use handle::{
    LockHandle, LockRunner, spawn_lock_actor, spawn_lock_actor_with_op_pool,
    spawn_lock_actor_with_op_pool_and_health,
};
pub use release::{HandleRelease, Released};
pub use types::{
    FileKey, FlockMode, FlockRequest, FlockUnlockRequest, HandleId, HostLockBackend, HostLockFd,
    HostLockToken, Interrupt, LinuxHostLockBackend, LockAccess, LockConflict, LockDescriptor,
    LockError, LockInterrupt, LockKind, LockRange, OwnerId, RecordLockRequest, RecordTestRequest,
    RecordUnlockRequest, SessionId, SynthesizedFlockRequest, SynthesizedFlockUnlockRequest,
    WaitMode, is_conflict, lock_kind_from_wire, lock_kind_to_wire,
};

#[cfg(test)]
mod tests;

// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]

pub mod actor;
pub mod fair;
pub mod health;
pub mod io_pool;
pub mod oom;
pub mod pressure;

pub use actor::{
    Actor, ActorContext, ActorError, ActorHandle, ActorJoinError, ActorRunner, Control, Reply,
    WeakActorHandle, spawn_actor, spawn_actor_with_memory,
};
pub use fair::{FairKey, FairQueue, FairReservation, current_fair_key, with_fair_key};
pub use health::{HealthSnapshot, HostHealthHandle, HostHealthMonitor, ManualHealth};
pub use io_pool::{CloseBatcher, IoPool, IoPoolError};
pub use oom::{
    MemoryCoordinator, MemoryHandle, OomError, ReclaimSubscription, try_box_slice, try_clone_slice,
    try_push_vec, try_reserve_deque, try_reserve_map, try_reserve_vec, try_vec_with_capacity,
};
pub use pressure::{
    ManualPressure, ManualPressureHandle, NofileLimit, PressureClosed, PressureLevel,
    PressureSource, PsiPressureSource, raise_nofile_to_os_maximum,
};

#[cfg(test)]
mod tests;

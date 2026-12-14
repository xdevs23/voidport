// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{
    ActorHandle, ActorJoinError, ActorRunner, HostHealthHandle, IoPool, spawn_actor,
};

use crate::actor::{LockActor, LockMsg};
use crate::types::{
    FileKey, FlockRequest, FlockUnlockRequest, HandleId, HostLockBackend, LockConflict, LockError,
    OwnerId, RecordLockRequest, RecordTestRequest, RecordUnlockRequest, SessionId,
    SynthesizedFlockRequest, SynthesizedFlockUnlockRequest,
};

#[derive(Clone, Debug)]
pub struct LockHandle {
    inner: ActorHandle<LockMsg>,
    waiting_rx: watch::Receiver<usize>,
    pub(crate) waiter_pool: IoPool,
}

macro_rules! lock_ask {
    ($(pub async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty => $variant:ident;)*) => {
        $(
            pub async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, LockError> {
                self.inner.ask(|reply| LockMsg::$variant($($arg,)* reply)).await?
            }
        )*
    };
}

impl LockHandle {
    lock_ask! {
        pub async fn join_file(&self, session: SessionId, file: FileKey) -> () => JoinFile;
        pub async fn leave_file(&self, session: SessionId, file: FileKey) -> () => LeaveFile;
        pub async fn release_handle(&self, session: SessionId, file: FileKey, handle: HandleId, owner: Option<OwnerId>) -> () => ReleaseHandle;
        pub async fn test_record(&self, req: RecordTestRequest) -> Option<LockConflict> => TestRecord;
        pub async fn lock_record(&self, req: RecordLockRequest) -> () => LockRecord;
        pub async fn unlock_record(&self, req: RecordUnlockRequest) -> () => UnlockRecord;
        pub async fn release_record_owner(&self, session: SessionId, file: FileKey, owner: OwnerId) -> () => ReleaseRecordOwner;
        pub async fn lock_flock(&self, req: FlockRequest) -> () => LockFlock;
        pub async fn unlock_flock(&self, req: FlockUnlockRequest) -> () => UnlockFlock;
        pub async fn lock_synthesized_flock(&self, req: SynthesizedFlockRequest) -> () => LockSynthesizedFlock;
        pub async fn unlock_synthesized_flock(&self, req: SynthesizedFlockUnlockRequest) -> () => UnlockSynthesizedFlock;
        pub async fn release_synthesized_flock(&self, ino: u64, session: SessionId, handle: HandleId) -> () => ReleaseSynthesizedFlock;
        pub async fn disconnect_session(&self, session: SessionId) -> () => DisconnectSession;
    }

    #[must_use]
    pub fn waiting_count(&self) -> usize {
        *self.waiting_rx.borrow()
    }

    #[must_use]
    pub fn watch_waiting_count(&self) -> watch::Receiver<usize> {
        self.waiting_rx.clone()
    }

    pub async fn shrink_idle(&self) {
        self.waiter_pool.shrink_idle().await;
    }
}

#[derive(Debug)]
pub struct LockRunner {
    inner: ActorRunner,
}

impl LockRunner {
    pub async fn stop(self) -> Result<(), ActorJoinError> {
        self.inner.stop().await
    }

    pub async fn join(self) -> Result<(), ActorJoinError> {
        self.inner.join().await
    }
}

pub fn spawn_lock_actor<B: HostLockBackend>(
    backend: Arc<B>,
) -> io::Result<(LockHandle, LockRunner)> {
    let health = HostHealthHandle::local_host();
    let op_pool = IoPool::with_health(health.clone())?;
    spawn_lock_actor_inner(backend, op_pool, true, health)
}

pub fn spawn_lock_actor_with_op_pool<B: HostLockBackend>(
    backend: Arc<B>,
    op_pool: IoPool,
) -> io::Result<(LockHandle, LockRunner)> {
    spawn_lock_actor_inner(backend, op_pool, false, HostHealthHandle::local_host())
}

pub fn spawn_lock_actor_with_op_pool_and_health<B: HostLockBackend>(
    backend: Arc<B>,
    op_pool: IoPool,
    health: HostHealthHandle,
) -> io::Result<(LockHandle, LockRunner)> {
    spawn_lock_actor_inner(backend, op_pool, false, health)
}

fn spawn_lock_actor_inner<B: HostLockBackend>(
    backend: Arc<B>,
    op_pool: IoPool,
    owns_op_pool: bool,
    health: HostHealthHandle,
) -> io::Result<(LockHandle, LockRunner)> {
    let waiter_pool = IoPool::with_health_blocking(health)?;
    let (waiting_tx, waiting_rx) = watch::channel(0usize);
    let (handle, runner) = spawn_actor(LockActor::new(
        backend,
        op_pool,
        owns_op_pool,
        waiter_pool.clone(),
        waiting_tx,
    ));
    Ok((
        LockHandle {
            inner: handle,
            waiting_rx,
            waiter_pool,
        },
        LockRunner { inner: runner },
    ))
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{ActorHandle, ActorJoinError, ActorRunner, IoPool, spawn_actor};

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
}

impl LockHandle {
    /// # Errors
    /// Returns [`LockError`] if the actor is stopped or allocation fails.
    pub async fn join_file(&self, session: SessionId, file: FileKey) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::JoinFile(session, file, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError::Os`] (`EBADF`) if `(session, file)` is not joined, or [`LockError::Stopped`].
    pub async fn leave_file(&self, session: SessionId, file: FileKey) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::LeaveFile(session, file, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] on invalid range, unjoined file, host error, or actor stop.
    pub async fn test_record(
        &self,
        req: RecordTestRequest,
    ) -> Result<Option<LockConflict>, LockError> {
        self.inner
            .ask(|reply| LockMsg::TestRecord(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] (`EBADF`, `EAGAIN`, `EDEADLK`, `EINVAL`, `Oom`, `Stopped`).
    pub async fn lock_record(&self, req: RecordLockRequest) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::LockRecord(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] (`EBADF`, `EINVAL`, `Oom`, `Stopped`).
    pub async fn unlock_record(&self, req: RecordUnlockRequest) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::UnlockRecord(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] if the actor is stopped or allocation fails.
    pub async fn release_record_owner(
        &self,
        session: SessionId,
        file: FileKey,
        owner: OwnerId,
    ) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::ReleaseRecordOwner(session, file, owner, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] (`EBADF`, `EAGAIN`, `Oom`, `Stopped`).
    pub async fn lock_flock(&self, req: FlockRequest) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::LockFlock(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] (`EBADF`, `Oom`, `Stopped`).
    pub async fn unlock_flock(&self, req: FlockUnlockRequest) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::UnlockFlock(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] if the actor is stopped or allocation fails.
    pub async fn release_flock_handle(
        &self,
        session: SessionId,
        file: FileKey,
        handle: HandleId,
    ) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::ReleaseFlockHandle(session, file, handle, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] (`EBADF`, `EAGAIN`, `Oom`, `Stopped`).
    pub async fn lock_synthesized_flock(
        &self,
        req: SynthesizedFlockRequest,
    ) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::LockSynthesizedFlock(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] (`EBADF`, `Stopped`).
    pub async fn unlock_synthesized_flock(
        &self,
        req: SynthesizedFlockUnlockRequest,
    ) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::UnlockSynthesizedFlock(req, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] if the actor is stopped.
    pub async fn release_synthesized_flock(
        &self,
        ino: u64,
        session: SessionId,
        handle: HandleId,
    ) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::ReleaseSynthesizedFlock(ino, session, handle, reply))
            .await?
    }

    /// # Errors
    /// Returns [`LockError`] if the actor is stopped.
    pub async fn disconnect_session(&self, session: SessionId) -> Result<(), LockError> {
        self.inner
            .ask(|reply| LockMsg::DisconnectSession(session, reply))
            .await?
    }

    #[must_use]
    pub fn waiting_count(&self) -> usize {
        *self.waiting_rx.borrow()
    }

    #[must_use]
    pub fn watch_waiting_count(&self) -> watch::Receiver<usize> {
        self.waiting_rx.clone()
    }
}

#[derive(Debug)]
pub struct LockRunner {
    inner: ActorRunner,
}

impl LockRunner {
    /// # Errors
    /// Returns [`ActorJoinError`] if the actor task panicked or was cancelled.
    pub async fn stop(self) -> Result<(), ActorJoinError> {
        self.inner.stop().await
    }

    /// # Errors
    /// Returns [`ActorJoinError`] if the actor task panicked or was cancelled.
    pub async fn join(self) -> Result<(), ActorJoinError> {
        self.inner.join().await
    }
}

/// # Errors
/// Returns an `io::Error` if creating either dedicated [`IoPool`] fails.
pub fn spawn_lock_actor<B: HostLockBackend>(
    backend: Arc<B>,
) -> io::Result<(LockHandle, LockRunner)> {
    let op_pool = IoPool::new()?;
    spawn_lock_actor_inner(backend, op_pool, true)
}

/// # Errors
/// Returns an `io::Error` if creating the private lock-waiter [`IoPool`] fails.
pub fn spawn_lock_actor_with_op_pool<B: HostLockBackend>(
    backend: Arc<B>,
    op_pool: IoPool,
) -> io::Result<(LockHandle, LockRunner)> {
    spawn_lock_actor_inner(backend, op_pool, false)
}

fn spawn_lock_actor_inner<B: HostLockBackend>(
    backend: Arc<B>,
    op_pool: IoPool,
    owns_op_pool: bool,
) -> io::Result<(LockHandle, LockRunner)> {
    let waiter_pool = IoPool::new()?;
    let (waiting_tx, waiting_rx) = watch::channel(0usize);
    let (handle, runner) = spawn_actor(LockActor::new(
        backend,
        op_pool,
        owns_op_pool,
        waiter_pool,
        waiting_tx,
    ));
    Ok((
        LockHandle {
            inner: handle,
            waiting_rx,
        },
        LockRunner { inner: runner },
    ))
}

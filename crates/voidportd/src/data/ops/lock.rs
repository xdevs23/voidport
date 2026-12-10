// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd as _, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::OFlags;
use rustix::io::Errno;
use voidport_coherence::{CoherenceError, IoGuard};
use voidport_host::FileKind;
use voidport_host::open::reopen;
use voidport_locks::{
    FlockMode, FlockRequest, FlockUnlockRequest, HandleId, HandleRelease, HostLockFd,
    HostLockToken, LockConflict, LockDescriptor, LockError, LockKind, LockRange, OwnerId,
    RecordLockRequest, RecordTestRequest, RecordUnlockRequest, Released, SynthesizedFlockRequest,
    SynthesizedFlockUnlockRequest, WaitMode, lock_kind_from_wire, lock_kind_to_wire,
};
use voidport_proto::frame::Frame;
use voidport_proto::ops::file::{
    FileLock, FlushRequest, FlushResponse, GetlkRequest, GetlkResponse, LockDomain, ReleaseRequest,
    ReleaseResponse, SetlkRequest, SetlkResponse, lock_type, release_flags, setlk_flags,
};
use voidport_transport::FrameOutcome;
use zerocopy::byteorder::little_endian::{U32, U64};

use super::OpCtx;
use super::file::next_lock_token;
use crate::data::ResultTraceExt as _;
use crate::data::session::{
    CancelTarget, DirHandleData, FileHandleData, OpenHandle, SessionHandle,
};

struct IoGuardLockFd(IoGuard);

impl LockDescriptor for IoGuardLockFd {
    fn as_fd(&self) -> Option<BorrowedFd<'_>> {
        self.0.as_fd()
    }
}

pub async fn getlk(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<GetlkRequest>().map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let file = ctx.session.file_handle(body.handle.get()).await?;
    let kind = lock_kind_from_wire(body.lock.lock_type.get()).ok_or(Errno::INVAL)?;
    let range = LockRange::new(body.lock.start.get(), body.lock.end.get());
    let probe_fd = lock_fd_for_file(ctx, &file).await?;
    let conflict = ctx
        .plane
        .locks
        .test_record(RecordTestRequest {
            session: ctx.session.lock_session(),
            file: SessionHandle::file_key(file.identity),
            owner: OwnerId(body.lock.owner.get()),
            kind,
            range,
            probe_fd,
        })
        .await
        .map_err(LockError::errno)?;
    ctx.reply(&GetlkResponse {
        lock: conflict_reply(&body.lock, conflict),
    })
}

struct LockWaitGuard<'a> {
    ctx: &'a OpCtx<'a>,
    cancelled: Arc<AtomicBool>,
    cancel_rx: tokio::sync::watch::Receiver<bool>,
    forward_task: Option<tokio::task::JoinHandle<()>>,
}

impl<'a> LockWaitGuard<'a> {
    fn maybe_arm(
        ctx: &'a OpCtx<'a>,
        wait: WaitMode,
        handle_release: &HandleRelease,
    ) -> (Option<Self>, Released) {
        if wait != WaitMode::Wait {
            return (None, handle_release.observer());
        }
        let req_release = Arc::new(HandleRelease::new());
        let observed = req_release.observer();
        let (target, cancel_rx, cancelled) = CancelTarget::new(Some(Arc::clone(&req_release)));
        ctx.session
            .register_cancel(ctx.session_conn_id, ctx.request_id, target);
        ctx.session.inc_waiting_locks();
        let handle_obs = handle_release.observer();
        let forward_task = if handle_obs.is_released() {
            req_release.release();
            None
        } else {
            let rel_clone = Arc::clone(&req_release);
            Some(tokio::spawn(async move {
                handle_obs.cancelled().await;
                rel_clone.release();
            }))
        };
        (
            Some(Self {
                ctx,
                cancelled,
                cancel_rx,
                forward_task,
            }),
            observed,
        )
    }

    async fn wait_cancelled(&mut self) {
        if self.cancel_rx.wait_for(|&c| c).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    fn map_err(guard: Option<&Self>, err: LockError) -> Errno {
        if guard.is_some_and(|g| g.cancelled.load(Ordering::Acquire)) {
            Errno::INTR
        } else {
            err.errno()
        }
    }
}

impl Drop for LockWaitGuard<'_> {
    fn drop(&mut self) {
        if let Some(task) = self.forward_task.take() {
            task.abort();
        }
        self.ctx
            .session
            .unregister_cancel(self.ctx.session_conn_id, self.ctx.request_id);
        self.ctx.session.dec_waiting_locks();
    }
}

pub async fn setlk(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<SetlkRequest>().map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let wait = if body.flags.get() & setlk_flags::WAIT != 0 {
        WaitMode::Wait
    } else {
        WaitMode::Try
    };
    let kind = lock_kind_from_wire(body.lock.lock_type.get()).ok_or(Errno::INVAL)?;
    let range = LockRange::new(body.lock.start.get(), body.lock.end.get());
    let handle_id = body.handle.get();
    match body.domain() {
        LockDomain::Record => {
            let owner = OwnerId(body.lock.owner.get());
            setlk_record(ctx, handle_id, owner, kind, range, wait).await?;
        }
        LockDomain::Flock => match ctx.session.handle(handle_id).await? {
            OpenHandle::File(file) => setlk_flock_file(ctx, handle_id, &file, kind, wait).await?,
            OpenHandle::Directory(dir) => setlk_flock_dir(ctx, handle_id, &dir, kind, wait).await?,
        },
    }
    ctx.reply(&SetlkResponse {})
}

async fn setlk_record(
    ctx: &OpCtx<'_>,
    handle_id: u64,
    owner: OwnerId,
    kind: LockKind,
    range: LockRange,
    wait: WaitMode,
) -> Result<(), Errno> {
    let file = ctx.session.file_handle(handle_id).await?;
    if !file.access.permits(kind) {
        return Err(Errno::BADF);
    }
    if kind == LockKind::Unlock {
        return ctx
            .plane
            .locks
            .unlock_record(RecordUnlockRequest {
                session: ctx.session.lock_session(),
                file: SessionHandle::file_key(file.identity),
                owner,
                range,
                released: file.release.observer(),
            })
            .await
            .map_err(LockError::errno);
    }
    let (mut guard, released) = LockWaitGuard::maybe_arm(ctx, wait, &file.release);
    let fd = lock_fd_for_file_with_guard(ctx, &file, guard.as_mut(), &released).await?;
    ctx.plane
        .locks
        .lock_record(RecordLockRequest {
            session: ctx.session.lock_session(),
            file: SessionHandle::file_key(file.identity),
            owner,
            kind,
            range,
            mode: wait,
            fd,
            released,
        })
        .await
        .map_err(|err| LockWaitGuard::map_err(guard.as_ref(), err))
}

async fn unlock_flock_host(
    ctx: &OpCtx<'_>,
    handle_id: u64,
    key: voidport_locks::FileKey,
    release: &HandleRelease,
) -> Result<(), Errno> {
    ctx.plane
        .locks
        .unlock_flock(FlockUnlockRequest {
            session: ctx.session.lock_session(),
            file: key,
            handle: HandleId(handle_id),
            released: release.observer(),
        })
        .await
        .map_err(LockError::errno)
}

async fn setlk_flock_file(
    ctx: &OpCtx<'_>,
    handle_id: u64,
    file: &FileHandleData,
    kind: LockKind,
    wait: WaitMode,
) -> Result<(), Errno> {
    let key = SessionHandle::file_key(file.identity);
    let Some(mode) = FlockMode::of(kind) else {
        return unlock_flock_host(ctx, handle_id, key, &file.release).await;
    };
    let (mut guard, released) = LockWaitGuard::maybe_arm(ctx, wait, &file.release);
    let fd = lock_fd_for_file_with_guard(ctx, file, guard.as_mut(), &released).await?;
    ctx.plane
        .locks
        .lock_flock(FlockRequest {
            session: ctx.session.lock_session(),
            file: key,
            handle: HandleId(handle_id),
            mode,
            wait,
            fd,
            released,
        })
        .await
        .map_err(|err| LockWaitGuard::map_err(guard.as_ref(), err))
}

async fn acquire_regular_io(ctx: &OpCtx<'_>, file: &FileHandleData) -> Result<IoGuard, Errno> {
    ctx.plane
        .coherence
        .acquire_lock_fd(
            ctx.session.coherence_session(),
            file.identity.host_identity(),
        )
        .await
        .map_err(CoherenceError::to_errno)
}

async fn reopen_pin(
    ctx: &OpCtx<'_>,
    pin: crate::data::descriptor_budget::PinId,
    flags: OFlags,
) -> Result<Arc<std::os::fd::OwnedFd>, Errno> {
    let budget = &ctx.plane.budget;
    let pinned = budget.descriptor(pin, ctx.session.namespace()).await?;
    let opened = budget
        .open_making_room(|| {
            let p = Arc::clone(&pinned);
            move || reopen(p.as_fd(), flags)
        })
        .await?;
    Ok(Arc::new(opened))
}

async fn setlk_flock_dir(
    ctx: &OpCtx<'_>,
    handle_id: u64,
    dir: &DirHandleData,
    kind: LockKind,
    wait: WaitMode,
) -> Result<(), Errno> {
    if let (Some(id), Some(pin)) = (dir.identity, dir.pin) {
        let key = SessionHandle::file_key(id);
        let Some(mode) = FlockMode::of(kind) else {
            return unlock_flock_host(ctx, handle_id, key, &dir.release).await;
        };
        let dir_fd = match &dir.list_fd {
            Some(fd) => Arc::clone(fd),
            None => reopen_pin(ctx, pin, OFlags::RDONLY | OFlags::DIRECTORY).await?,
        };
        let fd = HostLockFd::new(HostLockToken(next_lock_token()), false, dir_fd);
        let (guard, released) = LockWaitGuard::maybe_arm(ctx, wait, &dir.release);
        return ctx
            .plane
            .locks
            .lock_flock(FlockRequest {
                session: ctx.session.lock_session(),
                file: key,
                handle: HandleId(handle_id),
                mode,
                wait,
                fd,
                released,
            })
            .await
            .map_err(|err| LockWaitGuard::map_err(guard.as_ref(), err));
    }
    if let Some(mode) = FlockMode::of(kind) {
        let (guard, released) = LockWaitGuard::maybe_arm(ctx, wait, &dir.release);
        ctx.plane
            .locks
            .lock_synthesized_flock(SynthesizedFlockRequest {
                ino: dir.ino,
                session: ctx.session.lock_session(),
                handle: HandleId(handle_id),
                mode,
                wait,
                released,
            })
            .await
            .map_err(|err| LockWaitGuard::map_err(guard.as_ref(), err))
    } else {
        ctx.plane
            .locks
            .unlock_synthesized_flock(SynthesizedFlockUnlockRequest {
                ino: dir.ino,
                session: ctx.session.lock_session(),
                handle: HandleId(handle_id),
                released: dir.release.observer(),
            })
            .await
            .map_err(LockError::errno)
    }
}

async fn lock_fd_for_file_with_guard(
    ctx: &OpCtx<'_>,
    file: &FileHandleData,
    guard: Option<&mut LockWaitGuard<'_>>,
    released: &Released,
) -> Result<HostLockFd, Errno> {
    let Some(guard) = guard else {
        return lock_fd_for_file(ctx, file).await;
    };
    tokio::select! {
        biased;
        () = guard.wait_cancelled() => Err(Errno::INTR),
        () = released.cancelled() => {
            if guard.cancelled.load(Ordering::Acquire) {
                Err(Errno::INTR)
            } else {
                Err(Errno::BADF)
            }
        }
        res = lock_fd_for_file(ctx, file) => res,
    }
}

async fn lock_fd_for_file(ctx: &OpCtx<'_>, file: &FileHandleData) -> Result<HostLockFd, Errno> {
    let writable = file.access.permits(LockKind::Write);
    if let Some(own) = &file.own_fd {
        return Ok(HostLockFd::new(
            HostLockToken(file.lock_token),
            writable,
            Arc::clone(own),
        ));
    }
    if file.identity.kind == FileKind::Regular {
        let guard = acquire_regular_io(ctx, file).await?;
        return Ok(HostLockFd::new(
            HostLockToken(guard.fd_token()),
            guard.is_writable(),
            Arc::new(IoGuardLockFd(guard)),
        ));
    }
    let flags = if writable {
        OFlags::RDWR
    } else {
        OFlags::RDONLY
    };
    Ok(HostLockFd::new(
        HostLockToken(next_lock_token()),
        writable,
        reopen_pin(ctx, file.pin, flags).await?,
    ))
}

fn conflict_reply(asked: &FileLock, conflict: Option<LockConflict>) -> FileLock {
    match conflict {
        Some(c) => FileLock {
            start: U64::new(c.range.start),
            end: U64::new(c.range.end),
            lock_type: U32::new(lock_kind_to_wire(c.kind)),
            pid: U32::new(c.pid.cast_unsigned()),
            owner: asked.owner,
        },
        None => FileLock {
            start: asked.start,
            end: asked.end,
            lock_type: U32::new(lock_type::UNLOCK),
            pid: U32::ZERO,
            owner: asked.owner,
        },
    }
}

async fn release_lock_op<F, Fut>(op: &'static str, mut call: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(), LockError>>,
{
    let res = match call().await {
        Err(LockError::Oom(_)) => call().await,
        other => other,
    };
    match res {
        Ok(()) => {}
        Err(LockError::Stopped) => tracing::debug!(op, "locks actor stopped during release"),
        Err(err) => tracing::error!(op, %err, "lock release failed during RELEASE"),
    }
}

pub async fn release(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<ReleaseRequest>()
        .map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let handle_id = body.handle.get();
    if let Some(removed) = ctx.session.remove_handle(handle_id).await {
        let (locks, sid, hid) = (
            &ctx.plane.locks,
            ctx.session.lock_session(),
            HandleId(handle_id),
        );
        match removed {
            OpenHandle::File(f) => {
                let key = SessionHandle::file_key(f.identity);
                release_lock_op("release_flock_handle", || {
                    locks.release_flock_handle(sid, key, hid)
                })
                .await;
                if body.release_flags.get() & release_flags::UNLOCK != 0 {
                    let owner = OwnerId(body.lock_owner.get());
                    release_lock_op("release_record_owner", || {
                        locks.release_record_owner(sid, key, owner)
                    })
                    .await;
                }
                release_lock_op("leave_file", || locks.leave_file(sid, key)).await;
                if f.identity.kind == FileKind::Regular {
                    ctx.plane
                        .coherence
                        .close_handle(
                            ctx.session.coherence_session(),
                            f.identity.host_identity(),
                            f.cached,
                        )
                        .await
                        .or_trace("close_handle");
                }
                if let Some(fd) = f.pin_fd.and_then(Arc::into_inner) {
                    ctx.plane.io_pool.defer_close(fd);
                }
            }
            OpenHandle::Directory(d) => {
                match d.identity {
                    Some(id) => {
                        let key = SessionHandle::file_key(id);
                        release_lock_op("dir release_flock_handle", || {
                            locks.release_flock_handle(sid, key, hid)
                        })
                        .await;
                        release_lock_op("dir leave_file", || locks.leave_file(sid, key)).await;
                    }
                    None => {
                        release_lock_op("release_synthesized_flock", || {
                            locks.release_synthesized_flock(d.ino, sid, hid)
                        })
                        .await;
                    }
                }
                if let Some(fd) = d.pin_fd.and_then(Arc::into_inner) {
                    ctx.plane.io_pool.defer_close(fd);
                }
                if let Some(fd) = d.list_fd.and_then(Arc::into_inner) {
                    ctx.plane.io_pool.defer_close(fd);
                }
            }
        }
    }
    ctx.reply(&ReleaseResponse {})
}

pub async fn flush(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<FlushRequest>().map_err(|_| Errno::INVAL)?;
    let body = req.body();
    let file = ctx.session.file_handle(body.handle.get()).await?;
    ctx.plane
        .locks
        .release_record_owner(
            ctx.session.lock_session(),
            SessionHandle::file_key(file.identity),
            OwnerId(body.lock_owner.get()),
        )
        .await
        .map_err(LockError::errno)?;
    ctx.reply(&FlushResponse {})
}

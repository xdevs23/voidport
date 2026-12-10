// SPDX-License-Identifier: AGPL-3.0-only

mod basic;
mod contention;
mod drain_stress;
mod mock;

use std::error::Error as _;
use std::fs::OpenOptions;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::NamedTempFile;
use voidport_actor::IoPool;

use crate::{
    FileKey, FlockMode, FlockRequest, HandleId, HandleRelease, HostLockFd, HostLockToken,
    LinuxHostLockBackend, LockAccess, LockError, LockHandle, LockKind, LockRange, OwnerId,
    RecordLockRequest, RecordUnlockRequest, Released, SessionId, WaitMode, lock_kind_from_wire,
    lock_kind_to_wire, spawn_lock_actor, spawn_lock_actor_with_op_pool,
};

use self::mock::{MockFileId, MockHostBackend, must};

pub(super) async fn wait_for_waiters(locks: &LockHandle, target: usize) {
    let mut rx = locks.watch_waiting_count();
    let count = *must(rx.wait_for(|&count| count >= target).await);
    assert!(count >= target);
}

pub(super) fn rec_req(
    (session, file): (SessionId, FileKey),
    owner: OwnerId,
    kind: LockKind,
    range: LockRange,
    mode: WaitMode,
    fd: HostLockFd,
    released: Released,
) -> RecordLockRequest {
    RecordLockRequest {
        session,
        file,
        owner,
        kind,
        range,
        mode,
        fd,
        released,
    }
}

pub(super) fn flock_req(
    session: SessionId,
    file: FileKey,
    handle: HandleId,
    mode: FlockMode,
    wait: WaitMode,
    fd: HostLockFd,
    released: Released,
) -> FlockRequest {
    FlockRequest {
        session,
        file,
        handle,
        mode,
        wait,
        fd,
        released,
    }
}

#[test]
fn lock_access_wire_roundtrip_error_display_and_range_bounds() {
    let ro = LockAccess::of(OFlags::RDONLY);
    assert!(
        ro.permits(LockKind::Read) && !ro.permits(LockKind::Write) && ro.permits(LockKind::Unlock)
    );
    let wo = LockAccess::of(OFlags::WRONLY);
    assert!(!wo.permits(LockKind::Read) && wo.permits(LockKind::Write));
    let rw = LockAccess::of(OFlags::RDWR);
    assert!(rw.permits(LockKind::Read) && rw.permits(LockKind::Write));
    let neither = LockAccess::of(OFlags::WRONLY | OFlags::RDWR);
    assert!(!neither.permits(LockKind::Read) && !neither.permits(LockKind::Write));

    for kind in [LockKind::Read, LockKind::Write, LockKind::Unlock] {
        assert_eq!(lock_kind_from_wire(lock_kind_to_wire(kind)), Some(kind));
    }
    assert_eq!(lock_kind_from_wire(99), None);

    let err = LockError::Os(Errno::AGAIN);
    assert_eq!(err.to_string(), "lock operation failed");
    assert!(err.source().is_some());

    let max_off = i64::MAX as u64;
    assert_eq!(LockRange::new(10, 5).as_held(), Err(Errno::INVAL));
    assert_eq!(
        LockRange::new(max_off + 1, u64::MAX).as_held(),
        Err(Errno::INVAL)
    );
    assert_eq!(LockRange::new(0, max_off + 1).as_held(), Err(Errno::INVAL));
    assert_eq!(LockRange::new(0, u64::MAX - 1).as_held(), Err(Errno::INVAL));
    assert_eq!(
        must(LockRange::whole_file().as_held()).from_held(),
        LockRange::whole_file()
    );
    assert_eq!(
        must(LockRange::new(4, u64::MAX).as_held()),
        LockRange::new(4, max_off)
    );
    assert_eq!(
        must(LockRange::new(4, u64::MAX).as_held()).from_held(),
        LockRange::new(4, u64::MAX)
    );
    assert_eq!(
        must(LockRange::new(10, 20).as_held()).from_held(),
        LockRange::new(10, 20)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unjoined_file_and_unbalanced_leave_return_ebadf() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));
    let (session, file) = (SessionId(1), FileKey::new(1, 50));
    let fd = backend.open_fd(MockFileId(50), true);
    let h = HandleRelease::new();

    assert_eq!(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Try,
                fd.clone(),
                h.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    assert_eq!(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(1),
                FlockMode::Exclusive,
                WaitMode::Try,
                fd,
                h.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    assert_eq!(
        locks.leave_file(session, file).await,
        Err(LockError::Os(Errno::BADF))
    );

    must(locks.join_file(session, file).await);
    must(locks.leave_file(session, file).await);
    assert_eq!(
        locks.leave_file(session, file).await,
        Err(LockError::Os(Errno::BADF))
    );
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ro_to_rw_fd_upgrade() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let (session, file) = (SessionId(1), FileKey::new(1, 400));
    let readonly_fd = backend.open_fd(MockFileId(4), false);
    let writable_fd = backend.open_fd(MockFileId(4), true);
    let h = HandleRelease::new();
    must(locks.join_file(session, file).await);

    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Read,
                LockRange::new(0, 9),
                WaitMode::Try,
                readonly_fd.clone(),
                h.observer(),
            ))
            .await,
    );
    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(2),
                LockKind::Write,
                LockRange::new(20, 29),
                WaitMode::Try,
                writable_fd.clone(),
                h.observer(),
            ))
            .await,
    );
    assert_eq!(backend.host_records(&readonly_fd), vec![]);
    assert_eq!(
        backend.host_records(&writable_fd),
        vec![
            (LockKind::Read, LockRange::new(0, 9)),
            (LockKind::Write, LockRange::new(20, 29)),
        ]
    );
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_backend_shared_op_pool_and_handle_release_cancel() {
    let shared_pool = must(IoPool::new());
    let (locks, runner) = must(spawn_lock_actor_with_op_pool(
        Arc::new(LinuxHostLockBackend),
        shared_pool.clone(),
    ));

    let tmp = must(NamedTempFile::new());
    let open_rw = || -> Arc<OwnedFd> {
        let f = must(OpenOptions::new().read(true).write(true).open(tmp.path()));
        Arc::new(OwnedFd::from(f))
    };
    let ext_fd = open_rw();
    let sess_raw = open_rw();
    let sess_fd = HostLockFd::new(HostLockToken(1), true, Arc::clone(&sess_raw));

    must(voidport_host::lock::set(
        std::os::fd::AsFd::as_fd(ext_fd.as_ref()),
        LockKind::Write,
        LockRange::new(0, 15),
    ));

    let (session, file) = (SessionId(1), FileKey::new(7, 7));
    must(locks.join_file(session, file).await);
    let rel = HandleRelease::new();
    let (lw, fdw, obs) = (locks.clone(), sess_fd.clone(), rel.observer());
    let waiter = tokio::spawn(async move {
        lw.lock_record(rec_req(
            (session, file),
            OwnerId(1),
            LockKind::Write,
            LockRange::new(0, 15),
            WaitMode::Wait,
            fdw,
            obs,
        ))
        .await
    });
    wait_for_waiters(&locks, 1).await;

    rel.release();
    assert_eq!(must(waiter.await), Err(LockError::Os(Errno::BADF)));

    must(runner.stop().await);

    let still_open = must(shared_pool.spawn(|| 42u32).await);
    assert_eq!(still_open, 42);
    shared_pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn intra_session_record_lock_cycle_returns_edeadlk() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let session = SessionId(1);
    let (f1, f2) = (FileKey::new(1, 801), FileKey::new(1, 802));
    let fd1 = backend.open_fd(MockFileId(801), true);
    let fd2 = backend.open_fd(MockFileId(802), true);
    let (h1, h2) = (HandleRelease::new(), HandleRelease::new());
    must(locks.join_file(session, f1).await);
    must(locks.join_file(session, f2).await);

    must(
        locks
            .lock_record(rec_req(
                (session, f1),
                OwnerId(1),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Try,
                fd1.clone(),
                h1.observer(),
            ))
            .await,
    );
    must(
        locks
            .lock_record(rec_req(
                (session, f2),
                OwnerId(2),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Try,
                fd2.clone(),
                h2.observer(),
            ))
            .await,
    );

    let (l1, fd2_w, o1) = (locks.clone(), fd2.clone(), h1.observer());
    let owner1_wait = tokio::spawn(async move {
        l1.lock_record(rec_req(
            (session, f2),
            OwnerId(1),
            LockKind::Write,
            LockRange::new(0, 9),
            WaitMode::Wait,
            fd2_w,
            o1,
        ))
        .await
    });
    wait_for_waiters(&locks, 1).await;

    assert_eq!(
        locks
            .lock_record(rec_req(
                (session, f1),
                OwnerId(2),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Wait,
                fd1.clone(),
                h2.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::DEADLK))
    );

    must(
        locks
            .unlock_record(RecordUnlockRequest {
                session,
                file: f2,
                owner: OwnerId(2),
                range: LockRange::new(0, 9),
                released: h2.observer(),
            })
            .await,
    );
    must(must(owner1_wait.await));
    must(runner.stop().await);
}

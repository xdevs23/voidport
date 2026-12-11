// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;

use crate::{
    FileKey, FlockMode, HandleId, HandleRelease, LockConflict, LockError, LockKind, LockRange,
    OwnerId, RecordTestRequest, RecordUnlockRequest, SessionId, SynthesizedFlockRequest,
    SynthesizedFlockUnlockRequest, WaitMode, spawn_lock_actor,
};

use super::mock::{FlockOp, MockFileId, MockHostBackend, must};
use super::{flock_req, rec_req, wait_for_waiters};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_owner_never_conflicts_distinct_owners_conflict_and_wake() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let (session, file) = (SessionId(1), FileKey::new(1, 100));
    let fd = backend.open_fd(MockFileId(1), true);
    let (h1, h2) = (HandleRelease::new(), HandleRelease::new());
    must(locks.join_file(session, file).await);

    for range in [LockRange::new(0, 19), LockRange::new(10, 29)] {
        must(
            locks
                .lock_record(rec_req(
                    (session, file),
                    OwnerId(1),
                    LockKind::Write,
                    range,
                    WaitMode::Try,
                    fd.clone(),
                    h1.observer(),
                ))
                .await,
        );
    }

    let conflict_err = locks
        .lock_record(rec_req(
            (session, file),
            OwnerId(2),
            LockKind::Write,
            LockRange::new(15, 25),
            WaitMode::Try,
            fd.clone(),
            h2.observer(),
        ))
        .await;
    assert_eq!(conflict_err, Err(LockError::Os(Errno::AGAIN)));
    assert_eq!(
        must(
            locks
                .test_record(RecordTestRequest {
                    session,
                    file,
                    owner: OwnerId(2),
                    kind: LockKind::Read,
                    range: LockRange::new(5, 25),
                    probe_fd: fd.clone(),
                })
                .await
        ),
        Some(LockConflict {
            kind: LockKind::Write,
            range: LockRange::new(0, 29),
            pid: -1
        })
    );
    assert_eq!(
        must(
            locks
                .test_record(RecordTestRequest {
                    session,
                    file,
                    owner: OwnerId(1),
                    kind: LockKind::Write,
                    range: LockRange::new(0, 29),
                    probe_fd: fd.clone(),
                })
                .await
        ),
        None
    );

    let (locks_wait, fd_wait, obs2) = (locks.clone(), fd.clone(), h2.observer());
    let waiter = tokio::spawn(async move {
        locks_wait
            .lock_record(rec_req(
                (session, file),
                OwnerId(2),
                LockKind::Write,
                LockRange::new(15, 25),
                WaitMode::Wait,
                fd_wait,
                obs2,
            ))
            .await
    });
    wait_for_waiters(&locks, 1).await;

    must(
        locks
            .unlock_record(RecordUnlockRequest {
                session,
                file,
                owner: OwnerId(1),
                range: LockRange::new(10, 29),
                released: h1.observer(),
            })
            .await,
    );
    must(must(waiter.await));
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unlock_middle_of_held_range_and_uncovered_release_owner() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let (session, file) = (SessionId(1), FileKey::new(1, 200));
    let fd = backend.open_fd(MockFileId(2), true);
    let h = HandleRelease::new();
    must(locks.join_file(session, file).await);

    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Write,
                LockRange::new(0, 100),
                WaitMode::Try,
                fd.clone(),
                h.observer(),
            ))
            .await,
    );
    must(
        locks
            .unlock_record(RecordUnlockRequest {
                session,
                file,
                owner: OwnerId(1),
                range: LockRange::new(20, 60),
                released: h.observer(),
            })
            .await,
    );
    assert_eq!(
        backend.host_records(&fd),
        vec![
            (LockKind::Write, LockRange::new(0, 19)),
            (LockKind::Write, LockRange::new(61, 100)),
        ]
    );
    must(locks.release_record_owner(session, file, OwnerId(1)).await);
    assert_eq!(backend.host_records(&fd), vec![]);

    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Read,
                LockRange::new(0, 100),
                WaitMode::Try,
                fd.clone(),
                h.observer(),
            ))
            .await,
    );
    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(2),
                LockKind::Read,
                LockRange::new(20, 60),
                WaitMode::Try,
                fd.clone(),
                h.observer(),
            ))
            .await,
    );
    must(locks.release_record_owner(session, file, OwnerId(1)).await);
    assert_eq!(
        backend.host_records(&fd),
        vec![(LockKind::Read, LockRange::new(20, 60))]
    );
    must(locks.release_record_owner(session, file, OwnerId(2)).await);
    assert_eq!(backend.host_records(&fd), vec![]);
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flush_releases_record_locks_without_releasing_flock() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let (session, file) = (SessionId(1), FileKey::new(1, 300));
    let fd = backend.open_fd(MockFileId(3), true);
    let (h1, h2) = (HandleRelease::new(), HandleRelease::new());
    must(locks.join_file(session, file).await);

    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(10),
                LockKind::Write,
                LockRange::whole_file(),
                WaitMode::Try,
                fd.clone(),
                h1.observer(),
            ))
            .await,
    );
    must(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(100),
                FlockMode::Exclusive,
                WaitMode::Try,
                fd.clone(),
                h1.observer(),
            ))
            .await,
    );

    must(locks.release_record_owner(session, file, OwnerId(10)).await);
    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(20),
                LockKind::Write,
                LockRange::whole_file(),
                WaitMode::Try,
                fd.clone(),
                h2.observer(),
            ))
            .await,
    );
    assert_eq!(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(200),
                FlockMode::Exclusive,
                WaitMode::Try,
                fd.clone(),
                h2.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::AGAIN))
    );
    assert_eq!(backend.host_flock(&fd), Some(FlockMode::Exclusive));
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flock_conversion_and_direct_release_handle_cancels_waiters() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let (session, file) = (SessionId(1), FileKey::new(1, 500));
    let fd = backend.open_fd(MockFileId(5), true);
    let (h1, h2) = (HandleRelease::new(), HandleRelease::new());
    must(locks.join_file(session, file).await);
    must(locks.join_file(session, file).await);

    for (hid, hr) in [(HandleId(1), &h1), (HandleId(2), &h2)] {
        must(
            locks
                .lock_flock(flock_req(
                    session,
                    file,
                    hid,
                    FlockMode::Shared,
                    WaitMode::Try,
                    fd.clone(),
                    hr.observer(),
                ))
                .await,
        );
    }
    assert_eq!(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(1),
                FlockMode::Exclusive,
                WaitMode::Try,
                fd.clone(),
                h1.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::AGAIN))
    );
    must(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(2),
                FlockMode::Exclusive,
                WaitMode::Try,
                fd.clone(),
                h2.observer(),
            ))
            .await,
    );

    let (l1, fd1, o1) = (locks.clone(), fd.clone(), h1.observer());
    let parked = tokio::spawn(async move {
        l1.lock_flock(flock_req(
            session,
            file,
            HandleId(1),
            FlockMode::Exclusive,
            WaitMode::Wait,
            fd1,
            o1,
        ))
        .await
    });
    wait_for_waiters(&locks, 1).await;
    must(locks.release_handle(session, file, HandleId(1), None).await);
    assert_eq!(must(parked.await), Err(LockError::Os(Errno::BADF)));

    let ops_before = backend.host_flock_ops(&fd).len();
    must(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(2),
                FlockMode::Shared,
                WaitMode::Try,
                fd.clone(),
                h2.observer(),
            ))
            .await,
    );
    assert_eq!(
        &backend.host_flock_ops(&fd)[ops_before..],
        &[FlockOp::Set(FlockMode::Shared)]
    );
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn synthesized_cross_session_contention_and_direct_handle_release() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend));

    let (ino, s1, s2) = (777, SessionId(1), SessionId(2));
    let (h1, h2) = (HandleRelease::new(), HandleRelease::new());

    for (session, hr) in [(s1, &h1), (s2, &h2)] {
        must(
            locks
                .lock_synthesized_flock(SynthesizedFlockRequest {
                    ino,
                    session,
                    handle: HandleId(1),
                    mode: FlockMode::Shared,
                    wait: WaitMode::Try,
                    released: hr.observer(),
                })
                .await,
        );
    }

    let (l1, o1) = (locks.clone(), h1.observer());
    let upgrade = tokio::spawn(async move {
        l1.lock_synthesized_flock(SynthesizedFlockRequest {
            ino,
            session: s1,
            handle: HandleId(1),
            mode: FlockMode::Exclusive,
            wait: WaitMode::Wait,
            released: o1,
        })
        .await
    });
    wait_for_waiters(&locks, 1).await;

    must(locks.disconnect_session(s2).await);
    must(must(upgrade.await));

    let h2b = HandleRelease::new();
    let (l2, o2) = (locks.clone(), h2b.observer());
    let s2_wait = tokio::spawn(async move {
        l2.lock_synthesized_flock(SynthesizedFlockRequest {
            ino,
            session: s2,
            handle: HandleId(2),
            mode: FlockMode::Shared,
            wait: WaitMode::Wait,
            released: o2,
        })
        .await
    });
    wait_for_waiters(&locks, 1).await;
    must(locks.release_synthesized_flock(ino, s2, HandleId(2)).await);
    assert_eq!(must(s2_wait.await), Err(LockError::Os(Errno::BADF)));

    h1.release();
    assert_eq!(
        locks
            .unlock_synthesized_flock(SynthesizedFlockUnlockRequest {
                ino,
                session: s1,
                handle: HandleId(1),
                released: h1.observer(),
            })
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn release_handle_merges_flock_record_and_leave() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));
    let (session, file) = (SessionId(9), FileKey::new(1, 900));
    let fd = backend.open_fd(MockFileId(9), true);
    let handles = [(HandleId(1), OwnerId(1)), (HandleId(2), OwnerId(2))];
    for _ in 0..2 {
        must(locks.join_file(session, file).await);
    }
    for (hid, oid) in handles {
        let rel = HandleRelease::new();
        must(
            locks
                .lock_flock(flock_req(
                    session,
                    file,
                    hid,
                    FlockMode::Exclusive,
                    WaitMode::Try,
                    fd.clone(),
                    rel.observer(),
                ))
                .await,
        );
        must(
            locks
                .lock_record(rec_req(
                    (session, file),
                    oid,
                    LockKind::Write,
                    LockRange::new(0, 63),
                    WaitMode::Try,
                    fd.clone(),
                    rel.observer(),
                ))
                .await,
        );
        rel.release();
        must(locks.release_handle(session, file, hid, Some(oid)).await);
    }
    assert_eq!(
        locks.leave_file(session, file).await,
        Err(LockError::Os(Errno::BADF))
    );
    must(locks.join_file(session, file).await);
    must(locks.release_handle(session, file, HandleId(3), None).await);
    assert_eq!(
        locks.leave_file(session, file).await,
        Err(LockError::Os(Errno::BADF))
    );
    must(runner.stop().await);
}

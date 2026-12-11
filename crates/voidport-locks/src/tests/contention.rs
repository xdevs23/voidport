// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;

use crate::{
    FileKey, FlockMode, FlockUnlockRequest, HandleId, HandleRelease, HostLockBackend, LockError,
    LockKind, LockRange, OwnerId, RecordUnlockRequest, SessionId, WaitMode, spawn_lock_actor,
};

use super::mock::{MockFileId, MockHostBackend, WaitEvent, must};
use super::{flock_req, rec_req};

pub(super) async fn recv_event(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<WaitEvent>,
) -> WaitEvent {
    match rx.recv().await {
        Some(ev) => ev,
        None => panic!("mock event channel closed unexpectedly"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handle_release_cancels_blocking_ofd_and_rolls_back_racing_grant() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_fd = backend.open_fd(MockFileId(10), true);
    let sess_fd = backend.open_fd(MockFileId(10), true);
    must(backend.ofd_set(&ext_fd, LockKind::Write, LockRange::new(0, 9)));

    let (session, file) = (SessionId(1), FileKey::new(2, 10));
    must(locks.join_file(session, file).await);
    let handle_rel = HandleRelease::new();
    let (l_w, fd_w, obs) = (locks.clone(), sess_fd.clone(), handle_rel.observer());
    let waiter = tokio::spawn(async move {
        l_w.lock_record(rec_req(
            (session, file),
            OwnerId(1),
            LockKind::Write,
            LockRange::new(0, 9),
            WaitMode::Wait,
            fd_w,
            obs,
        ))
        .await
    });

    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::RecordEntered {
            token: sess_fd.token(),
            kind: LockKind::Write
        }
    );

    backend.set_grant_on_cancel(true);
    handle_rel.release();

    assert_eq!(must(waiter.await), Err(LockError::Os(Errno::BADF)));
    assert_eq!(backend.host_records(&sess_fd), vec![]);

    assert_eq!(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Read,
                LockRange::new(100, 110),
                WaitMode::Try,
                sess_fd.clone(),
                handle_rel.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    assert_eq!(
        locks
            .unlock_record(RecordUnlockRequest {
                session,
                file,
                owner: OwnerId(1),
                range: LockRange::whole_file(),
                released: handle_rel.observer(),
            })
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    assert_eq!(backend.host_records(&sess_fd), vec![]);
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handle_release_cancels_blocking_flock_and_rolls_back_racing_grant() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_fd = backend.open_fd(MockFileId(11), true);
    let sess_fd = backend.open_fd(MockFileId(11), true);
    must(backend.flock_set(&ext_fd, FlockMode::Exclusive));

    let (session, file) = (SessionId(1), FileKey::new(2, 11));
    must(locks.join_file(session, file).await);
    let handle_rel = HandleRelease::new();
    let (l_w, fd_w, obs) = (locks.clone(), sess_fd.clone(), handle_rel.observer());
    let waiter = tokio::spawn(async move {
        l_w.lock_flock(flock_req(
            session,
            file,
            HandleId(1),
            FlockMode::Exclusive,
            WaitMode::Wait,
            fd_w,
            obs,
        ))
        .await
    });

    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::FlockEntered {
            token: sess_fd.token(),
            mode: FlockMode::Exclusive
        }
    );

    backend.set_grant_on_cancel(true);
    handle_rel.release();

    assert_eq!(must(waiter.await), Err(LockError::Os(Errno::BADF)));
    assert_eq!(backend.host_flock(&sess_fd), None);

    assert_eq!(
        locks
            .lock_flock(flock_req(
                session,
                file,
                HandleId(1),
                FlockMode::Shared,
                WaitMode::Try,
                sess_fd.clone(),
                handle_rel.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    assert_eq!(
        locks
            .unlock_flock(FlockUnlockRequest {
                session,
                file,
                handle: HandleId(1),
                released: handle_rel.observer(),
            })
            .await,
        Err(LockError::Os(Errno::BADF))
    );
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_preempts_sleeping_read_and_blocks_reader_reentry_while_writer_sleeps() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));
    let ext_fd = backend.open_fd(MockFileId(12), true);
    let sess_fd = backend.open_fd(MockFileId(12), true);
    let r = LockRange::new(0, 9);
    must(backend.ofd_set(&ext_fd, LockKind::Write, r));

    let (session, file) = (SessionId(1), FileKey::new(2, 12));
    must(locks.join_file(session, file).await);
    let (h_read, h_write, h_extra) = (
        HandleRelease::new(),
        HandleRelease::new(),
        HandleRelease::new(),
    );
    let spawn_req = |owner, kind, obs| {
        let (l, fd) = (locks.clone(), sess_fd.clone());
        tokio::spawn(async move {
            l.lock_record(rec_req(
                (session, file),
                owner,
                kind,
                r,
                WaitMode::Wait,
                fd,
                obs,
            ))
            .await
        })
    };

    let reader = spawn_req(OwnerId(1), LockKind::Read, h_read.observer());
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::RecordEntered {
            token: sess_fd.token(),
            kind: LockKind::Read
        }
    );
    let writer = spawn_req(OwnerId(2), LockKind::Write, h_write.observer());
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::RecordPreempted {
            token: sess_fd.token()
        }
    );
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::RecordEntered {
            token: sess_fd.token(),
            kind: LockKind::Write
        }
    );

    assert_eq!(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(3),
                LockKind::Read,
                r,
                WaitMode::Try,
                sess_fd.clone(),
                h_extra.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::AGAIN))
    );
    assert!(events.try_recv().is_err());

    must(backend.ofd_set(&ext_fd, LockKind::Unlock, r));
    must(must(writer.await));
    assert_eq!(backend.host_records(&sess_fd), vec![(LockKind::Write, r)]);
    assert_eq!(locks.waiting_count(), 1);

    must(
        locks
            .unlock_record(RecordUnlockRequest {
                session,
                file,
                owner: OwnerId(2),
                range: r,
                released: h_write.observer(),
            })
            .await,
    );
    must(must(reader.await));
    assert_eq!(backend.host_records(&sess_fd), vec![(LockKind::Read, r)]);
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_blocking_write_server_conflict_does_not_preempt_sleeping_reader() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_fd = backend.open_fd(MockFileId(14), true);
    let sess_fd = backend.open_fd(MockFileId(14), true);
    must(backend.ofd_set(&ext_fd, LockKind::Write, LockRange::new(0, 9)));

    let (session, file) = (SessionId(1), FileKey::new(2, 14));
    must(locks.join_file(session, file).await);
    let h = HandleRelease::new();

    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Read,
                LockRange::new(10, 19),
                WaitMode::Try,
                sess_fd.clone(),
                h.observer(),
            ))
            .await,
    );
    let (lr, fdr, or) = (locks.clone(), sess_fd.clone(), h.observer());
    let reader = tokio::spawn(async move {
        lr.lock_record(rec_req(
            (session, file),
            OwnerId(2),
            LockKind::Read,
            LockRange::new(0, 15),
            WaitMode::Wait,
            fdr,
            or,
        ))
        .await
    });
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::RecordEntered {
            token: sess_fd.token(),
            kind: LockKind::Read
        }
    );

    assert_eq!(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(3),
                LockKind::Write,
                LockRange::new(0, 15),
                WaitMode::Try,
                sess_fd.clone(),
                h.observer(),
            ))
            .await,
        Err(LockError::Os(Errno::AGAIN))
    );
    assert!(
        events.try_recv().is_err(),
        "server conflict must not preempt sleeping reader"
    );

    h.release();
    assert_eq!(must(reader.await), Err(LockError::Os(Errno::BADF)));
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exclusive_flock_preempts_sleeping_shared_host_waiter() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_fd = backend.open_fd(MockFileId(25), true);
    let sess_fd = backend.open_fd(MockFileId(25), true);
    must(backend.flock_set(&ext_fd, FlockMode::Exclusive));

    let (session, file) = (SessionId(1), FileKey::new(4, 25));
    must(locks.join_file(session, file).await);
    let (h_sh, h_ex) = (HandleRelease::new(), HandleRelease::new());

    let (lsh, fdsh, osh) = (locks.clone(), sess_fd.clone(), h_sh.observer());
    let shared_wait = tokio::spawn(async move {
        lsh.lock_flock(flock_req(
            session,
            file,
            HandleId(1),
            FlockMode::Shared,
            WaitMode::Wait,
            fdsh,
            osh,
        ))
        .await
    });
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::FlockEntered {
            token: sess_fd.token(),
            mode: FlockMode::Shared
        }
    );

    let (lex, fdex, oex) = (locks.clone(), sess_fd.clone(), h_ex.observer());
    let excl_wait = tokio::spawn(async move {
        lex.lock_flock(flock_req(
            session,
            file,
            HandleId(2),
            FlockMode::Exclusive,
            WaitMode::Wait,
            fdex,
            oex,
        ))
        .await
    });
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::FlockPreempted {
            token: sess_fd.token()
        }
    );
    assert_eq!(
        recv_event(&mut events).await,
        WaitEvent::FlockEntered {
            token: sess_fd.token(),
            mode: FlockMode::Exclusive
        }
    );

    must(backend.flock_unlock(&ext_fd));
    must(must(excl_wait.await));
    assert_eq!(backend.host_flock(&sess_fd), Some(FlockMode::Exclusive));
    assert_eq!(locks.waiting_count(), 1);

    must(
        locks
            .unlock_flock(FlockUnlockRequest {
                session,
                file,
                handle: HandleId(2),
                released: h_ex.observer(),
            })
            .await,
    );
    must(must(shared_wait.await));
    assert_eq!(backend.host_flock(&sess_fd), Some(FlockMode::Shared));
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cancelled_parked_waiter_does_not_cause_spurious_deadlk() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let (session, file_a, file_b) = (SessionId(1), FileKey::new(5, 30), FileKey::new(5, 31));
    let fd_a = backend.open_fd(MockFileId(30), true);
    let fd_b = backend.open_fd(MockFileId(31), true);
    must(locks.join_file(session, file_a).await);
    must(locks.join_file(session, file_b).await);

    let (owner_one_on_first, owner_two_on_first, owner_one_on_second, owner_two_on_second) = (
        HandleRelease::new(),
        HandleRelease::new(),
        HandleRelease::new(),
        HandleRelease::new(),
    );

    must(
        locks
            .lock_record(rec_req(
                (session, file_a),
                OwnerId(1),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Try,
                fd_a.clone(),
                owner_one_on_first.observer(),
            ))
            .await,
    );
    must(
        locks
            .lock_record(rec_req(
                (session, file_b),
                OwnerId(2),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Try,
                fd_b.clone(),
                owner_two_on_second.observer(),
            ))
            .await,
    );

    let mut waiting_rx = locks.watch_waiting_count();
    let (locks_w2, fd_w2, cancelled_obs) =
        (locks.clone(), fd_a.clone(), owner_two_on_first.observer());
    let o2_wait = tokio::spawn(async move {
        locks_w2
            .lock_record(rec_req(
                (session, file_a),
                OwnerId(2),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Wait,
                fd_w2,
                cancelled_obs,
            ))
            .await
    });
    assert_eq!(*must(waiting_rx.wait_for(|&count| count == 1).await), 1);

    o2_wait.abort();
    assert!(o2_wait.await.is_err());

    let (locks_w1, fd_w1, second_obs) =
        (locks.clone(), fd_b.clone(), owner_one_on_second.observer());
    let o1_wait = tokio::spawn(async move {
        locks_w1
            .lock_record(rec_req(
                (session, file_b),
                OwnerId(1),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Wait,
                fd_w1,
                second_obs,
            ))
            .await
    });
    assert_eq!(*must(waiting_rx.wait_for(|&count| count == 2).await), 2);

    must(
        locks
            .unlock_record(RecordUnlockRequest {
                session,
                file: file_b,
                owner: OwnerId(2),
                range: LockRange::new(0, 9),
                released: owner_two_on_second.observer(),
            })
            .await,
    );
    must(must(o1_wait.await));
    must(runner.stop().await);
}

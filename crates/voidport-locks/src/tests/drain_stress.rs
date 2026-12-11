// SPDX-License-Identifier: AGPL-3.0-only

use rustix::io::Errno;

use crate::{
    FileKey, FlockMode, HandleId, HandleRelease, HostLockBackend, HostLockFd, LockError,
    LockHandle, LockKind, LockRange, OwnerId, RecordUnlockRequest, SessionId,
    SynthesizedFlockRequest, WaitMode, spawn_lock_actor,
};

use super::contention::recv_event;
use super::mock::{MockFileId, MockHostBackend, WaitEvent, must};
use super::{flock_req, rec_req, wait_for_waiters};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_file_drains_racing_grant_before_returning() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_fd = backend.open_fd(MockFileId(13), true);
    let sess_fd = backend.open_fd(MockFileId(13), true);
    must(backend.ofd_set(&ext_fd, LockKind::Write, LockRange::new(50, 59)));

    let (session, file) = (SessionId(1), FileKey::new(2, 13));
    let h = HandleRelease::new();
    must(locks.join_file(session, file).await);
    must(locks.join_file(session, file).await);
    must(
        locks
            .lock_record(rec_req(
                (session, file),
                OwnerId(1),
                LockKind::Write,
                LockRange::new(0, 9),
                WaitMode::Try,
                sess_fd.clone(),
                h.observer(),
            ))
            .await,
    );

    let (lw, fdw, ow) = (locks.clone(), sess_fd.clone(), h.observer());
    let sleeping = tokio::spawn(async move {
        lw.lock_record(rec_req(
            (session, file),
            OwnerId(2),
            LockKind::Write,
            LockRange::new(50, 59),
            WaitMode::Wait,
            fdw,
            ow,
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

    must(locks.leave_file(session, file).await);
    assert_eq!(
        backend.host_records(&sess_fd),
        vec![(LockKind::Write, LockRange::new(0, 9))]
    );

    backend.set_grant_on_cancel(true);
    must(locks.leave_file(session, file).await);
    assert_eq!(backend.host_records(&sess_fd), vec![]);
    assert_eq!(must(sleeping.await), Err(LockError::Os(Errno::BADF)));
    must(runner.stop().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn actor_stop_cancels_all_sleepers_rolls_back_racing_grants_and_replies_stopped() {
    let (backend, mut events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_rec_fd = backend.open_fd(MockFileId(20), true);
    let sess_rec_fd = backend.open_fd(MockFileId(20), true);
    must(backend.ofd_set(&ext_rec_fd, LockKind::Write, LockRange::whole_file()));

    let ext_fl_fd = backend.open_fd(MockFileId(21), true);
    let sess_fl_fd = backend.open_fd(MockFileId(21), true);
    must(backend.flock_set(&ext_fl_fd, FlockMode::Exclusive));

    let h = HandleRelease::new();
    let (session, rec_file, fl_file) = (SessionId(1), FileKey::new(3, 20), FileKey::new(3, 21));
    must(locks.join_file(session, rec_file).await);
    must(locks.join_file(session, fl_file).await);

    let (l1, fd1, o1) = (locks.clone(), sess_rec_fd.clone(), h.observer());
    let w_rec = tokio::spawn(async move {
        l1.lock_record(rec_req(
            (session, rec_file),
            OwnerId(1),
            LockKind::Write,
            LockRange::whole_file(),
            WaitMode::Wait,
            fd1,
            o1,
        ))
        .await
    });
    let (l2, fd2, o2) = (locks.clone(), sess_fl_fd.clone(), h.observer());
    let w_fl = tokio::spawn(async move {
        l2.lock_flock(flock_req(
            session,
            fl_file,
            HandleId(1),
            FlockMode::Exclusive,
            WaitMode::Wait,
            fd2,
            o2,
        ))
        .await
    });

    let (mut rec_in, mut fl_in) = (false, false);
    while !rec_in || !fl_in {
        match recv_event(&mut events).await {
            WaitEvent::RecordEntered { .. } => rec_in = true,
            WaitEvent::FlockEntered { .. } => fl_in = true,
            _ => {}
        }
    }

    must(
        locks
            .lock_synthesized_flock(SynthesizedFlockRequest {
                ino: 999,
                session,
                handle: HandleId(1),
                mode: FlockMode::Exclusive,
                wait: WaitMode::Try,
                released: h.observer(),
            })
            .await,
    );
    let (l3, o3) = (locks.clone(), h.observer());
    let w_syn = tokio::spawn(async move {
        l3.lock_synthesized_flock(SynthesizedFlockRequest {
            ino: 999,
            session: SessionId(2),
            handle: HandleId(2),
            mode: FlockMode::Shared,
            wait: WaitMode::Wait,
            released: o3,
        })
        .await
    });
    wait_for_waiters(&locks, 3).await;

    backend.set_grant_on_cancel(true);
    must(runner.stop().await);
    assert_eq!(must(w_rec.await), Err(LockError::Stopped));
    assert_eq!(must(w_fl.await), Err(LockError::Stopped));
    assert_eq!(must(w_syn.await), Err(LockError::Stopped));
    assert_eq!(backend.host_records(&sess_rec_fd), vec![]);
    assert_eq!(backend.host_flock(&sess_fl_fd), None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disconnect_session_drains_racing_host_grants_before_returning() {
    let (backend, mut events) = MockHostBackend::new();
    backend.set_grant_on_cancel(true);
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let ext_fd = backend.open_fd(MockFileId(18), true);
    let sess_fd = backend.open_fd(MockFileId(18), true);
    must(backend.ofd_set(&ext_fd, LockKind::Write, LockRange::new(0, 9)));
    must(backend.flock_set(&ext_fd, FlockMode::Exclusive));

    let (session, file) = (SessionId(1), FileKey::new(2, 18));
    must(locks.join_file(session, file).await);
    let h = HandleRelease::new();

    let (l1, fd1, o1) = (locks.clone(), sess_fd.clone(), h.observer());
    let rec_waiter = tokio::spawn(async move {
        l1.lock_record(rec_req(
            (session, file),
            OwnerId(1),
            LockKind::Write,
            LockRange::new(0, 9),
            WaitMode::Wait,
            fd1,
            o1,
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

    let (l2, fd2, o2) = (locks.clone(), sess_fd.clone(), h.observer());
    let flock_waiter = tokio::spawn(async move {
        l2.lock_flock(flock_req(
            session,
            file,
            HandleId(1),
            FlockMode::Exclusive,
            WaitMode::Wait,
            fd2,
            o2,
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

    must(locks.disconnect_session(session).await);
    assert_eq!(backend.host_records(&sess_fd), vec![]);
    assert_eq!(backend.host_flock(&sess_fd), None);
    assert_eq!(must(rec_waiter.await), Err(LockError::Os(Errno::BADF)));
    assert_eq!(must(flock_waiter.await), Err(LockError::Os(Errno::BADF)));
    must(runner.stop().await);
}

async fn run_stress_worker(
    locks: LockHandle,
    worker: u64,
    session: SessionId,
    file: FileKey,
    fd: HostLockFd,
) {
    let h = HandleRelease::new();
    let owner = OwnerId(worker + 1);
    let handle = HandleId(worker + 1);
    for iter in 0u64..20 {
        must(locks.join_file(session, file).await);
        let start = (iter * 7) % 30;
        let range = LockRange::new(start, start + 5);
        let kind = if iter % 3 == 0 {
            LockKind::Write
        } else {
            LockKind::Read
        };
        let mode = if iter % 5 == 0 {
            WaitMode::Wait
        } else {
            WaitMode::Try
        };
        let res = locks
            .lock_record(rec_req(
                (session, file),
                owner,
                kind,
                range,
                mode,
                fd.clone(),
                h.observer(),
            ))
            .await;
        assert!(matches!(
            res,
            Ok(()) | Err(LockError::Os(Errno::AGAIN | Errno::DEADLK | Errno::BADF))
        ));
        let flock_mode = if iter % 2 == 0 {
            FlockMode::Exclusive
        } else {
            FlockMode::Shared
        };
        let fres = locks
            .lock_flock(flock_req(
                session,
                file,
                handle,
                flock_mode,
                WaitMode::Try,
                fd.clone(),
                h.observer(),
            ))
            .await;
        assert!(matches!(
            fres,
            Ok(()) | Err(LockError::Os(Errno::AGAIN | Errno::BADF))
        ));
        let sres = locks
            .lock_synthesized_flock(SynthesizedFlockRequest {
                ino: 500 + (iter % 2),
                session,
                handle,
                mode: flock_mode,
                wait: WaitMode::Try,
                released: h.observer(),
            })
            .await;
        assert!(matches!(sres, Ok(()) | Err(LockError::Os(Errno::AGAIN))));
        if iter % 4 == 0 {
            must(
                locks
                    .release_handle(session, file, handle, Some(owner))
                    .await,
            );
        } else {
            must(
                locks
                    .unlock_record(RecordUnlockRequest {
                        session,
                        file,
                        owner,
                        range,
                        released: h.observer(),
                    })
                    .await,
            );
            must(locks.release_handle(session, file, handle, None).await);
        }
        must(
            locks
                .release_synthesized_flock(500 + (iter % 2), session, handle)
                .await,
        );
    }
    h.release();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn multithread_blocking_contention_release_and_stop_stress() {
    let (backend, _events) = MockHostBackend::new();
    let (locks, runner) = must(spawn_lock_actor(backend.clone()));

    let mut session_fds = Vec::new();
    for s in 1u64..=3 {
        for f in 100u64..=101 {
            must(locks.join_file(SessionId(s), FileKey::new(9, f)).await);
            session_fds.push((
                SessionId(s),
                FileKey::new(9, f),
                backend.open_fd(MockFileId(f), true),
            ));
        }
    }

    let mut tasks = Vec::new();
    for worker in 0u64..12 {
        let idx = usize::try_from(worker % 6).unwrap_or(0);
        let (session, file, fd) = session_fds[idx].clone();
        tasks.push(tokio::spawn(run_stress_worker(
            locks.clone(),
            worker,
            session,
            file,
            fd,
        )));
    }

    for task in tasks {
        must(task.await);
    }
    for s in 1..=3 {
        must(locks.disconnect_session(SessionId(s)).await);
    }
    assert_eq!(locks.waiting_count(), 0);
    for (_, _, fd) in &session_fds {
        assert_eq!(backend.host_records(fd), vec![]);
        assert_eq!(backend.host_flock(fd), None);
    }
    must(runner.stop().await);
}

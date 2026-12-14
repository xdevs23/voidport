// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::os::fd::AsFd as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl};
use rustix::io::Errno;
use tempfile::TempDir;
use voidport_host::{FileOffset, LeaseKind, open_without_waiting, pread, pwrite};
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::tests::{
    NoticeEvent, ack_next_recall, create_ext4_file, default_window, must, must_some,
    open_fd_count_under, open_req, pin_existing_ro, recv_notice, start_harness,
    subscribe_with_window,
};
use crate::{
    CoherenceConfig, CoherenceError, Coverage, DelegationGrant, Delivery, DirectMode,
    LeaseSnapshot, Pages, SessionId,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_session_ext4_lease_contention_and_pages_taken_to_kept() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "contend.bin", 8192);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(1), SessionId(2));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let open1 = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                10,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "A open 1",
    );
    assert_eq!(open1.pages, Pages::Taken);
    handle.mark_open_used(sess_a, identity, open1.epoch);
    let open2 = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                10,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "A open 2",
    );
    assert_eq!(open2.pages, Pages::Kept);

    let io_guard_a = must(
        handle
            .acquire_io(sess_a, identity, true, false, DirectMode::Buffered)
            .await,
        "A IO guard",
    );
    let (h_b, pin_b) = (handle.clone(), Arc::clone(&pinned));
    let open_b_task = tokio::spawn(async move {
        h_b.open_file(open_req(
            sess_b,
            identity,
            20,
            Coverage::HostLease,
            &pin_b,
            OFlags::RDWR,
        ))
        .await
    });

    let recall_id = match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!((session, node_id, covers), (sess_a, 10, Grants::PAGES));
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall(PAGES), got {other:?}"),
    };
    must(handle.recalled(sess_a, recall_id).await, "A recalled");
    drop(io_guard_a);

    let open_b = must(must(open_b_task.await, "join B"), "B write open ok");
    assert_eq!(open_b.pages, Pages::Taken);
    assert_eq!(
        must(handle.lease_snapshot(sess_b, identity).await, "snap B"),
        LeaseSnapshot::Held {
            kind: LeaseKind::Write,
            covered: false
        }
    );
    must(
        handle.close_handle(sess_a, identity, true).await,
        "close A1",
    );
    must(
        handle.close_handle(sess_a, identity, true).await,
        "close A2",
    );
    must(handle.close_handle(sess_b, identity, true).await, "close B");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_lease_eviction_priority_and_emfile_renew_recovery() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_u, id_u) = create_ext4_file(dir.path(), "ungranted.bin", 4096);
    let (pin_g, id_g) = create_ext4_file(dir.path(), "granted.bin", 4096);
    let (pin_p, id_p) = create_ext4_file(dir.path(), "pages.bin", 4096);

    let calls = Arc::new(AtomicUsize::new(0));
    let fds_before = Arc::new(AtomicUsize::new(0));
    let fds_after = Arc::new(AtomicUsize::new(0));
    let watch_dir = dir.path().to_path_buf();
    let (calls_ref, before_ref, after_ref) = (
        Arc::clone(&calls),
        Arc::clone(&fds_before),
        Arc::clone(&fds_after),
    );
    let config = CoherenceConfig {
        break_time_reader: Arc::new(move || {
            if calls_ref.fetch_add(1, Ordering::SeqCst) == 0 {
                before_ref.store(open_fd_count_under(&watch_dir), Ordering::SeqCst);
                Err(io::Error::from(Errno::MFILE))
            } else {
                after_ref.store(open_fd_count_under(&watch_dir), Ordering::SeqCst);
                Ok(Duration::from_secs(40))
            }
        }),
        ..CoherenceConfig::default()
    };
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(config);
    let sess = SessionId(7);
    subscribe_with_window(&handle, sess, default_window()).await;

    let open_p = must(
        handle
            .open_file(open_req(
                sess,
                id_p,
                30,
                Coverage::HostLease,
                &pin_p,
                OFlags::RDONLY,
            ))
            .await,
        "open pages",
    );
    assert_eq!(open_p.pages, Pages::Taken);
    must(handle.close_handle(sess, id_p, true).await, "close pages");

    let _hu = must_some(
        must(
            handle
                .acquire_delegation(sess, id_u, 31, Coverage::HostLease, pin_u, None)
                .await,
            "deleg ungranted",
        ),
        "ext4 supports F_SETDELEG",
    );
    let hg = must_some(
        must(
            handle
                .acquire_delegation(sess, id_g, 32, Coverage::HostLease, pin_g, None)
                .await,
            "deleg granted",
        ),
        "ext4 supports F_SETDELEG",
    );
    assert!(must(
        handle
            .record_delegation_grant(sess, id_g, hg, DelegationGrant::Attributes)
            .await,
        "record grant"
    ));
    assert_eq!(must(handle.stats().await, "stats").idle_fds, 3);
    assert!(must(handle.renew_window(sess).await, "renew EMFILE").is_some());
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert!(
        fds_after.load(Ordering::SeqCst) < fds_before.load(Ordering::SeqCst),
        "EMFILE eviction must close at least one real host FD before retry"
    );
    assert!(notices.try_recv().is_err());

    for expected in [(32, Grants::ATTRIBUTES), (30, Grants::PAGES)] {
        assert_eq!(must(handle.evict_idle_leases(1).await, "evict"), 1);
        assert_eq!(ack_next_recall(&handle, &mut notices, sess).await, expected);
    }
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_refused_latches_and_serves_uncached_reads_without_eio() {
    let (pinned, identity) = pin_existing_ro(Path::new("/proc/version"));
    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(11);
    subscribe_with_window(&handle, sess, default_window()).await;

    let open1 = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                100,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "first open on /proc/version",
    );
    assert_eq!(open1.pages, Pages::Uncached);
    let open2 = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                100,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "second open after HostRefused latch",
    );
    assert_eq!(open2.pages, Pages::Uncached);

    let guard = must(
        handle
            .acquire_io(sess, identity, false, false, DirectMode::Buffered)
            .await,
        "acquire IO",
    );
    let mut buf = [0u8; 64];
    let n = must(
        pread(must_some(guard.as_fd(), "fd"), &mut buf, FileOffset::ZERO),
        "pread",
    );
    assert!(n > 0);
    drop(guard);
    must(handle.close_handle(sess, identity, false).await, "close 1");
    must(handle.close_handle(sess, identity, false).await, "close 2");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immutable_coverage_grants_without_host_lease_and_recalls_on_server_write_and_retire() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "immutable.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(21);
    subscribe_with_window(&handle, sess, default_window()).await;

    let opened = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                200,
                Coverage::Immutable,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "immutable open",
    );
    assert_eq!(opened.pages, Pages::Kept);
    must(handle.close_handle(sess, identity, true).await, "close");
    let stats = must(handle.stats().await, "stats");
    assert_eq!((stats.idle_fds, stats.active_leases), (0, 1));

    let h_write = handle.clone();
    let write_task = tokio::spawn(async move { h_write.begin_server_write(identity).await });
    match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!((session, node_id, covers), (sess, 200, Grants::PAGES));
            must(handle.recalled(sess, recall_id).await, "ack immutable");
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall(PAGES), got {other:?}"),
    }
    drop(must(must(write_task.await, "join write"), "write guard"));

    let reopened = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                200,
                Coverage::Immutable,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "reopen immutable",
    );
    assert_eq!(reopened.pages, Pages::Kept);
    must(
        handle.retire_immutable_lease(sess, identity).await,
        "retire",
    );
    match recv_notice(&mut notices).await {
        NoticeEvent::Recall { recall_id, .. } => {
            must(handle.recalled(sess, recall_id).await, "ack retire");
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    }
    let after_retire = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                200,
                Coverage::Immutable,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "open after retire",
    );
    assert_eq!(after_retire.pages, Pages::Uncached);
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_lapse_releases_all_leases_and_recovers_on_late_recalled() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin1, id1) = create_ext4_file(dir.path(), "lapse1.bin", 4096);
    let (pin2, id2) = create_ext4_file(dir.path(), "lapse2.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(31), SessionId(32));
    let short_window = must_some(
        Window::new(Duration::from_millis(60), Duration::from_millis(30)),
        "short",
    );
    subscribe_with_window(&handle, sess_a, short_window).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let o1 = must(
        handle
            .open_file(open_req(
                sess_a,
                id1,
                301,
                Coverage::HostLease,
                &pin1,
                OFlags::RDONLY,
            ))
            .await,
        "A1",
    );
    let o2 = must(
        handle
            .open_file(open_req(
                sess_a,
                id2,
                302,
                Coverage::HostLease,
                &pin2,
                OFlags::RDONLY,
            ))
            .await,
        "A2",
    );
    assert_eq!((o1.pages, o2.pages), (Pages::Taken, Pages::Taken));

    let (h_b, pin1_b) = (handle.clone(), Arc::clone(&pin1));
    let open_b1 = tokio::spawn(async move {
        h_b.open_file(open_req(
            sess_b,
            id1,
            401,
            Coverage::HostLease,
            &pin1_b,
            OFlags::RDWR,
        ))
        .await
    });
    let expired_id = match recv_notice(&mut notices).await {
        NoticeEvent::Recall { recall_id, .. } => recall_id,
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected recall, got {other:?}"),
    };
    let b1 = must(must(open_b1.await, "join B1"), "B1 ok");
    assert_eq!(b1.pages, Pages::Taken);
    assert_eq!(
        must(handle.delivery(sess_a).await, "A delivery"),
        Delivery::Impossible
    );

    let b2 = must(
        handle
            .open_file(open_req(
                sess_b,
                id2,
                402,
                Coverage::HostLease,
                &pin2,
                OFlags::RDWR,
            ))
            .await,
        "B2 immediate after O(1) session lapse",
    );
    assert_eq!(b2.pages, Pages::Taken);
    assert_eq!(
        handle
            .acquire_io(sess_a, id1, true, false, DirectMode::Buffered)
            .await
            .err(),
        Some(CoherenceError::Errno(Errno::IO))
    );

    must(handle.recalled(sess_a, expired_id).await, "late Recalled");
    assert_eq!(
        must(handle.delivery(sess_a).await, "A recovered"),
        Delivery::Possible
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relinquished_and_expired_window_sessions_release_leases_immediately_on_disconnect() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_rel, id_rel) = create_ext4_file(dir.path(), "disc_rel.bin", 4096);
    let (pin_exp, id_exp) = create_ext4_file(dir.path(), "disc_exp.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_rel, sess_exp, sess_b) = (SessionId(33), SessionId(35), SessionId(34));
    let long_window = must_some(
        Window::new(Duration::from_secs(30), Duration::from_secs(15)),
        "long window",
    );
    subscribe_with_window(&handle, sess_rel, long_window).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let oc = must(
        handle
            .open_file(open_req(
                sess_rel,
                id_rel,
                303,
                Coverage::HostLease,
                &pin_rel,
                OFlags::RDONLY,
            ))
            .await,
        "relinquish read lease",
    );
    assert_eq!(oc.pages, Pages::Taken);
    let (h_b, pin_b) = (handle.clone(), Arc::clone(&pin_rel));
    let open_b = tokio::spawn(async move {
        h_b.open_file(open_req(
            sess_b,
            id_rel,
            403,
            Coverage::HostLease,
            &pin_b,
            OFlags::RDWR,
        ))
        .await
    });
    let _notice = recv_notice(&mut notices).await;
    must(handle.relinquish(sess_rel).await, "relinquish");
    must(
        handle.session_disconnected(sess_rel).await,
        "disconnect relinquished",
    );

    let b_open = must(must(open_b.await, "join B"), "B got write lease");
    assert_eq!(b_open.pages, Pages::Taken);
    assert_eq!(
        must(handle.lease_snapshot(sess_rel, id_rel).await, "snap rel"),
        LeaseSnapshot::Closed
    );

    let short_window = must_some(
        Window::new(Duration::from_millis(60), Duration::from_millis(30)),
        "short window",
    );
    subscribe_with_window(&handle, sess_exp, short_window).await;
    let granted_at = Instant::now();
    let oe = must(
        handle
            .open_file(open_req(
                sess_exp,
                id_exp,
                305,
                Coverage::HostLease,
                &pin_exp,
                OFlags::RDONLY,
            ))
            .await,
        "expired-window read lease",
    );
    assert_eq!(oe.pages, Pages::Taken);
    let passed = short_window.surely_passed_from(granted_at) + Duration::from_millis(15);
    tokio::time::sleep_until(tokio::time::Instant::from_std(passed)).await;
    must(
        handle.session_disconnected(sess_exp).await,
        "disconnect expired window",
    );
    let b_exp = must(
        handle
            .open_file(open_req(
                sess_b,
                id_exp,
                405,
                Coverage::HostLease,
                &pin_exp,
                OFlags::RDWR,
            ))
            .await,
        "B immediately gets write lease after expired-window disconnect",
    );
    assert_eq!(b_exp.pages, Pages::Taken);
    let stats = must(handle.stats().await, "stats");
    assert_eq!((stats.open_recalls, stats.active_leases), (0, 2));
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrelinquished_active_window_lingers_until_window_passes_and_releases_on_stop() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_exp, id_exp) = create_ext4_file(dir.path(), "linger_expire.bin", 4096);
    let (pin_stop, id_stop) = create_ext4_file(dir.path(), "linger_stop.bin", 4096);
    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b, sess_c) = (SessionId(41), SessionId(42), SessionId(43));
    let short_window = must_some(
        Window::new(Duration::from_millis(120), Duration::from_millis(60)),
        "short window",
    );
    let long_window = must_some(
        Window::new(Duration::from_secs(30), Duration::from_secs(15)),
        "long window",
    );
    subscribe_with_window(&handle, sess_a, short_window).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;
    subscribe_with_window(&handle, sess_c, long_window).await;

    let oa = must(
        handle
            .open_file(open_req(
                sess_a,
                id_exp,
                501,
                Coverage::HostLease,
                &pin_exp,
                OFlags::RDONLY,
            ))
            .await,
        "A read lease",
    );
    assert_eq!(oa.pages, Pages::Taken);
    must(handle.session_disconnected(sess_a).await, "disconnect A");
    assert_eq!(
        open_without_waiting(pin_exp.as_fd(), OFlags::RDWR).err(),
        Some(Errno::WOULDBLOCK),
        "host lease must remain held while renewal window is still active"
    );

    let b_open = must(
        handle
            .open_file(open_req(
                sess_b,
                id_exp,
                502,
                Coverage::HostLease,
                &pin_exp,
                OFlags::RDWR,
            ))
            .await,
        "B acquires write lease once A's lingering window expires",
    );
    assert_eq!(b_open.pages, Pages::Taken);

    let oc = must(
        handle
            .open_file(open_req(
                sess_c,
                id_stop,
                503,
                Coverage::HostLease,
                &pin_stop,
                OFlags::RDONLY,
            ))
            .await,
        "C read lease",
    );
    assert_eq!(oc.pages, Pages::Taken);
    must(handle.session_disconnected(sess_c).await, "disconnect C");
    assert_eq!(
        open_without_waiting(pin_stop.as_fd(), OFlags::RDWR).err(),
        Some(Errno::WOULDBLOCK),
        "host lease must linger after un-relinquished disconnect"
    );

    let stop_started = Instant::now();
    let h_stop = handle.clone();
    let stop_task = tokio::spawn(async move { h_stop.recall_all_for_stop().await });
    must(handle.session_disconnected(sess_b).await, "disconnect B");
    must(must(stop_task.await, "join stop"), "recall_all_for_stop");
    assert!(
        stop_started.elapsed() < Duration::from_secs(5),
        "recall_all_for_stop must cancel lingering leases immediately"
    );
    drop(must(
        open_without_waiting(pin_stop.as_fd(), OFlags::RDWR),
        "lingering host lease must be released on stop",
    ));
    must(runner.stop().await, "stop runner");
}

#[repr(align(4096))]
struct AlignedPage([u8; 4096]);

fn assert_direct_flag(guard: &crate::IoGuard, expected: bool) {
    let fd = must_some(guard.as_fd(), "guard fd");
    assert_eq!(
        must(fcntl_getfl(fd), "getfl").contains(OFlags::DIRECT),
        expected
    );
}

async fn verify_mixed_direct_and_buffered_io(
    handle: &crate::CoherenceHandle,
    sess: SessionId,
    identity: voidport_host::HostIdentity,
) {
    let direct_guard = must(
        handle
            .acquire_io(sess, identity, true, false, DirectMode::Direct)
            .await,
        "direct guard",
    );
    assert_direct_flag(&direct_guard, true);
    let write_page = AlignedPage([b'D'; 4096]);
    let fd_direct = must_some(direct_guard.as_fd(), "direct fd");
    assert_eq!(
        must(
            pwrite(fd_direct, &write_page.0, FileOffset::ZERO),
            "direct pwrite"
        ),
        4096
    );
    drop(direct_guard);

    let buf_guard = must(
        handle
            .acquire_io(sess, identity, true, false, DirectMode::Buffered)
            .await,
        "buffered guard after direct",
    );
    assert_direct_flag(&buf_guard, false);
    let mut check = [0u8; 6];
    let fd_after = must_some(buf_guard.as_fd(), "buffered fd after direct");
    let off = must(FileOffset::try_from(4095), "offset 4095");
    assert_eq!(must(pread(fd_after, &mut check, off), "unaligned pread"), 6);
    assert_eq!(&check, b"Dxbuf!");
    drop(buf_guard);

    let direct_read = must(
        handle
            .acquire_io(sess, identity, true, false, DirectMode::Direct)
            .await,
        "second direct guard",
    );
    assert_direct_flag(&direct_read, true);
    let mut read_page = AlignedPage([0u8; 4096]);
    let fd_direct2 = must_some(direct_read.as_fd(), "direct fd 2");
    assert_eq!(
        must(
            pread(fd_direct2, &mut read_page.0, FileOffset::ZERO),
            "direct pread"
        ),
        4096
    );
    assert_eq!(&read_page.0[..], &[b'D'; 4096][..]);
    drop(direct_read);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn buffered_and_direct_handles_share_leased_fd_and_switch_o_direct() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "mixed_direct.bin", 8192);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let sess = SessionId(55);
    subscribe_with_window(&handle, sess, default_window()).await;

    let buffered = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                601,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "buffered open",
    );
    assert_eq!(
        (buffered.pages, buffered.transfer.is_direct()),
        (Pages::Taken, false)
    );
    handle.mark_open_used(sess, identity, buffered.epoch);

    let active_buffered = must(
        handle
            .acquire_io(sess, identity, true, false, DirectMode::Buffered)
            .await,
        "active buffered guard",
    );
    let (h_direct, pin_direct) = (handle.clone(), Arc::clone(&pinned));
    let direct_open_task = tokio::spawn(async move {
        h_direct
            .open_file(open_req(
                sess,
                identity,
                601,
                Coverage::HostLease,
                &pin_direct,
                OFlags::WRONLY | OFlags::DIRECT,
            ))
            .await
    });
    assert_direct_flag(&active_buffered, false);
    let unaligned_off = must(FileOffset::try_from(4097), "offset 4097");
    let fd_buf = must_some(active_buffered.as_fd(), "buffered fd");
    assert_eq!(
        must(pwrite(fd_buf, b"buf!", unaligned_off), "buffered pwrite"),
        4
    );
    drop(active_buffered);

    let direct = must(
        must(direct_open_task.await, "join direct open"),
        "direct open on leased file",
    );
    assert_eq!(
        (direct.pages, direct.transfer.is_direct()),
        (Pages::Kept, true)
    );
    assert_eq!(
        must(
            handle.lease_snapshot(sess, identity).await,
            "snap after direct open"
        ),
        LeaseSnapshot::Held {
            kind: LeaseKind::Write,
            covered: true,
        }
    );
    assert_eq!(must(handle.stats().await, "stats").active_leases, 1);
    assert!(notices.try_recv().is_err(), "no recall should be emitted");

    verify_mixed_direct_and_buffered_io(&handle, sess, identity).await;

    must(handle.close_handle(sess, identity, true).await, "close 1");
    must(handle.close_handle(sess, identity, true).await, "close 2");
    must(runner.stop().await, "stop runner");
}

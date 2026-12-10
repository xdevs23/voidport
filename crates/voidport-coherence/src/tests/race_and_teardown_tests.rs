// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::{Mode, OFlags, fcntl_getfl};
use rustix::io::Errno;
use tempfile::TempDir;
use tokio::sync::Barrier;
use voidport_host::{FileOffset, LeaseKind, PIN_FLAGS, pread};
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::tests::{
    DaxEvent, DaxReqSpec, NoticeEvent, ack_next_recall, create_ext4_file, default_window, must,
    must_some, open_req, page_size, pin_existing_ro, recv_dax, recv_notice, start_harness,
    subscribe_with_window,
};
use crate::{
    ChannelId, CoherenceConfig, CoherenceError, Coverage, DelegationGrant, Delivery, DirectMode,
    LeaseSnapshot, Pages, SessionId,
};

async fn wait_barrier(b: &Barrier) {
    if b.wait().await.is_leader() {
        tracing::trace!("barrier leader");
    }
}

async fn assert_dax_mapped(
    dax_rx: &mut tokio::sync::mpsc::UnboundedReceiver<DaxEvent>,
    channel: ChannelId,
    shm_offset: u64,
    len: u64,
    writable: bool,
) {
    assert_eq!(
        recv_dax(dax_rx).await,
        DaxEvent::Mapped {
            channel,
            shm_offset,
            len,
            file_offset: 0,
            writable,
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_opening_and_acquiring_sibling_never_deadlocks() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "race_open.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(101), SessionId(102));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let h_ack = handle.clone();
    let ack_task = tokio::spawn(async move {
        while let Some(ev) = notices.recv().await {
            let (NoticeEvent::Recall {
                session, recall_id, ..
            }
            | NoticeEvent::WindowRecall {
                session, recall_id, ..
            }) = ev;
            if h_ack.recalled(session, recall_id).await.is_err() {
                break;
            }
        }
    });

    for round in 0..16u64 {
        let barrier = Arc::new(Barrier::new(2));
        let (ha, hb) = (handle.clone(), handle.clone());
        let (pa, pb) = (Arc::clone(&pinned), Arc::clone(&pinned));
        let (ba, bb) = (Arc::clone(&barrier), Arc::clone(&barrier));
        let ta = tokio::spawn(async move {
            wait_barrier(&ba).await;
            ha.open_file(open_req(
                sess_a,
                identity,
                1000 + round,
                Coverage::HostLease,
                &pa,
                OFlags::RDONLY,
            ))
            .await
        });
        let tb = tokio::spawn(async move {
            wait_barrier(&bb).await;
            hb.open_file(open_req(
                sess_b,
                identity,
                2000 + round,
                Coverage::HostLease,
                &pb,
                OFlags::RDWR,
            ))
            .await
        });
        let (ra, rb) = tokio::join!(ta, tb);
        let oa = must(must(ra, "join A"), "A open ok");
        let ob = must(must(rb, "join B"), "B open ok");
        must(
            handle
                .close_handle(sess_a, identity, oa.pages != Pages::Uncached)
                .await,
            "close A",
        );
        must(
            handle
                .close_handle(sess_b, identity, ob.pages != Pages::Uncached)
                .await,
            "close B",
        );
    }

    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
    must(ack_task.await, "join ack task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cached_io_recovers_after_recall() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin, id) = create_ext4_file(dir.path(), "recover_io.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(111), SessionId(112));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let oa = must(
        handle
            .open_file(open_req(
                sess_a,
                id,
                1101,
                Coverage::HostLease,
                &pin,
                OFlags::RDONLY,
            ))
            .await,
        "A read lease",
    );
    assert_eq!(oa.pages, Pages::Taken);

    let (hb, pb) = (handle.clone(), Arc::clone(&pin));
    let ob_task = tokio::spawn(async move {
        hb.open_file(open_req(
            sess_b,
            id,
            1102,
            Coverage::HostLease,
            &pb,
            OFlags::RDWR,
        ))
        .await
    });
    assert_eq!(
        ack_next_recall(&handle, &mut notices, sess_a).await,
        (1101, Grants::PAGES)
    );
    assert_eq!(
        must(must(ob_task.await, "join B"), "B write").pages,
        Pages::Taken
    );
    assert_eq!(
        must(handle.lease_snapshot(sess_a, id).await, "A waiting"),
        LeaseSnapshot::Waiting
    );

    must(handle.close_handle(sess_b, id, true).await, "close B");
    let ha = handle.clone();
    let recover_task = tokio::spawn(async move {
        ha.acquire_io(sess_a, id, true, false, DirectMode::Buffered)
            .await
    });
    assert_eq!(
        ack_next_recall(&handle, &mut notices, sess_b).await,
        (1102, Grants::PAGES)
    );
    let guard = must(
        must(recover_task.await, "join A io"),
        "A recovered cached IO",
    );
    let mut buf = [0u8; 16];
    let n = must(
        pread(must_some(guard.as_fd(), "fd A"), &mut buf, FileOffset::ZERO),
        "pread A",
    );
    assert_eq!((n, &buf[..]), (16, &[b'x'; 16][..]));
    drop(guard);
    must(handle.close_handle(sess_a, id, true).await, "close A");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unleased_open_fd_reopens_lazily_after_give_way() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin, id) = create_ext4_file(dir.path(), "reopen_unleased.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_unleased, sess_writer) = (SessionId(113), SessionId(114));
    subscribe_with_window(&handle, sess_writer, default_window()).await;

    let open_u = must(
        handle
            .open_file(open_req(
                sess_unleased,
                id,
                1103,
                Coverage::HostLease,
                &pin,
                OFlags::RDONLY,
            ))
            .await,
        "unleased open",
    );
    assert_eq!(open_u.pages, Pages::Uncached);
    let open_w = must(
        handle
            .open_file(open_req(
                sess_writer,
                id,
                1104,
                Coverage::HostLease,
                &pin,
                OFlags::RDWR,
            ))
            .await,
        "writer forces unleased give_way",
    );
    assert_eq!(open_w.pages, Pages::Taken);
    must(
        handle.close_handle(sess_writer, id, true).await,
        "close writer",
    );

    let hu = handle.clone();
    let reopen_task = tokio::spawn(async move {
        hu.acquire_io(sess_unleased, id, false, false, DirectMode::Buffered)
            .await
    });
    assert_eq!(
        ack_next_recall(&handle, &mut notices, sess_writer).await,
        (1104, Grants::PAGES)
    );
    let guard = must(
        must(reopen_task.await, "join reopen"),
        "lazily reopened unleased fd",
    );
    let mut buf = [0u8; 16];
    let n = must(
        pread(must_some(guard.as_fd(), "fd"), &mut buf, FileOffset::ZERO),
        "pread",
    );
    assert_eq!((n, &buf[..]), (16, &[b'x'; 16][..]));
    drop(guard);
    must(
        handle.close_handle(sess_unleased, id, false).await,
        "close unleased",
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writable_dax_force_unmapped_on_recall() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_rw_recall.bin",
        must(usize::try_from(pg * 2), "sz"),
    );
    let (handle, runner, mut notices, _dax, mut dax_rx) = start_harness(CoherenceConfig::default());
    let (writer, reader, chan) = (SessionId(121), SessionId(122), ChannelId(12));
    subscribe_with_window(&handle, writer, default_window()).await;
    subscribe_with_window(&handle, reader, default_window()).await;

    let open_w = must(
        handle
            .open_file(open_req(
                writer,
                identity,
                1201,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "writer",
    );
    assert_eq!(open_w.pages, Pages::Taken);
    let req = DaxReqSpec {
        session: writer,
        channel: chan,
        identity,
        node_id: 1201,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    };
    must(handle.map_window(req.into_req()).await, "writer RW map");
    assert_dax_mapped(&mut dax_rx, chan, 0, pg, true).await;

    let (h_r, p_r) = (handle.clone(), Arc::clone(&pinned));
    let reader_task = tokio::spawn(async move {
        h_r.open_file(open_req(
            reader,
            identity,
            1202,
            Coverage::HostLease,
            &p_r,
            OFlags::RDONLY,
        ))
        .await
    });
    assert_eq!(
        ack_next_recall(&handle, &mut notices, writer).await,
        (1201, Grants::PAGES)
    );
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan,
            shm_offset: 0,
            len: pg
        }
    );
    assert_eq!(
        must(must(reader_task.await, "join reader"), "reader").pages,
        Pages::Taken
    );
    assert_eq!(must(handle.stats().await, "stats").dax_ranges, 0);
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writable_dax_force_unmapped_on_lapse() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_rw_lapse.bin",
        must(usize::try_from(pg * 2), "sz"),
    );
    let (handle, runner, mut notices, _dax, mut dax_rx) = start_harness(CoherenceConfig::default());
    let (writer, reader, chan) = (SessionId(123), SessionId(124), ChannelId(12));
    let short_win = must_some(
        Window::new(Duration::from_millis(60), Duration::from_millis(30)),
        "short",
    );
    subscribe_with_window(&handle, writer, short_win).await;
    subscribe_with_window(&handle, reader, default_window()).await;

    let open_w = must(
        handle
            .open_file(open_req(
                writer,
                identity,
                1203,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "writer",
    );
    assert_eq!(open_w.pages, Pages::Taken);
    let req = DaxReqSpec {
        session: writer,
        channel: chan,
        identity,
        node_id: 1203,
        file_offset: 0,
        window_offset: pg,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    };
    must(handle.map_window(req.into_req()).await, "writer RW map");
    assert_dax_mapped(&mut dax_rx, chan, pg, pg, true).await;

    let (h_r, p_r) = (handle.clone(), Arc::clone(&pinned));
    let reader_task = tokio::spawn(async move {
        h_r.open_file(open_req(
            reader,
            identity,
            1204,
            Coverage::HostLease,
            &p_r,
            OFlags::RDONLY,
        ))
        .await
    });
    match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            node_id,
            covers,
            ..
        } => {
            assert_eq!((session, node_id, covers), (writer, 1203, Grants::PAGES));
        }
        other @ NoticeEvent::WindowRecall { .. } => {
            panic!("expected Recall(PAGES), got {other:?}")
        }
    }
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan,
            shm_offset: pg,
            len: pg
        }
    );
    assert_eq!(
        must(must(reader_task.await, "join reader"), "reader").pages,
        Pages::Taken
    );
    assert_eq!(must(handle.stats().await, "stats").dax_ranges, 0);
    must(runner.stop().await, "stop runner");
}

async fn open_ro(
    handle: &crate::CoherenceHandle,
    session: SessionId,
    id: voidport_host::HostIdentity,
    node_id: u64,
    pin: &Arc<std::os::fd::OwnedFd>,
) -> crate::OpenedFile {
    let req = open_req(
        session,
        id,
        node_id,
        Coverage::HostLease,
        pin,
        OFlags::RDONLY,
    );
    must(handle.open_file(req).await, "open_ro")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_disconnected_tears_down_open_waiting_refused_delegation_and_dax() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_open, id_open) = create_ext4_file(dir.path(), "disc_open.bin", size);
    let (pin_wait, id_wait) = create_ext4_file(dir.path(), "disc_wait.bin", size);
    let (pin_deleg, id_deleg) = create_ext4_file(dir.path(), "disc_deleg.bin", size);
    let (pin_refused, id_refused) = pin_existing_ro(Path::new("/proc/version"));
    let (handle, runner, mut notices, _dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b, chan) = (SessionId(131), SessionId(132), ChannelId(13));
    assert_eq!(
        open_ro(&handle, sess_a, id_open, 1301, &pin_open)
            .await
            .pages,
        Pages::Uncached
    );
    assert_eq!(
        must(handle.lease_snapshot(sess_a, id_open).await, "open"),
        LeaseSnapshot::Open
    );

    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;
    assert_eq!(
        open_ro(&handle, sess_a, id_refused, 1302, &pin_refused)
            .await
            .pages,
        Pages::Uncached
    );
    assert_eq!(
        open_ro(&handle, sess_a, id_wait, 1303, &pin_wait)
            .await
            .pages,
        Pages::Taken
    );

    let (hb, pb) = (handle.clone(), Arc::clone(&pin_wait));
    let ob_task = tokio::spawn(async move {
        hb.open_file(open_req(
            sess_b,
            id_wait,
            1304,
            Coverage::HostLease,
            &pb,
            OFlags::RDWR,
        ))
        .await
    });
    assert_eq!(
        ack_next_recall(&handle, &mut notices, sess_a).await,
        (1303, Grants::PAGES)
    );
    assert_eq!(
        must(must(ob_task.await, "join B"), "B write").pages,
        Pages::Taken
    );
    assert_eq!(
        must(handle.lease_snapshot(sess_a, id_wait).await, "wait"),
        LeaseSnapshot::Waiting
    );

    let hold = must_some(
        must(
            handle
                .acquire_delegation(sess_a, id_deleg, 1305, Coverage::HostLease, pin_deleg, None)
                .await,
            "deleg",
        ),
        "ext4 supports F_SETDELEG",
    );
    assert!(must(
        handle
            .record_delegation_grant(sess_a, id_deleg, hold, DelegationGrant::Attributes)
            .await,
        "grant"
    ));
    let req = DaxReqSpec::simple(sess_a, chan, id_open, 1301, 0, pg, WindowAccess::Read);
    must(handle.map_window(req).await, "DAX RO");
    assert_dax_mapped(&mut dax_rx, chan, 0, pg, false).await;

    must(handle.session_disconnected(sess_a).await, "disconnect A");
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan,
            shm_offset: 0,
            len: pg
        }
    );
    assert_eq!(
        must(handle.delivery(sess_a).await, "delivery A"),
        Delivery::Impossible
    );
    for id in [id_open, id_refused, id_wait] {
        assert_eq!(
            must(handle.lease_snapshot(sess_a, id).await, "closed"),
            LeaseSnapshot::Closed
        );
    }
    let st = must(handle.stats().await, "stats");
    assert_eq!(
        (st.dax_ranges, st.active_delegations, st.open_recalls),
        (0, 0, 0)
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_delegation_give_way_recalls_attributes_and_concurrent_own_change_safe() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "host_deleg_own.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(141);
    subscribe_with_window(&handle, sess, default_window()).await;

    let holding = must_some(
        must(
            handle
                .acquire_delegation(
                    sess,
                    identity,
                    1401,
                    Coverage::HostLease,
                    Arc::clone(&pinned),
                    None,
                )
                .await,
            "deleg",
        ),
        "ext4 supports F_SETDELEG",
    );
    assert!(must(
        handle
            .record_delegation_grant(sess, identity, holding, DelegationGrant::Attributes)
            .await,
        "grant"
    ));

    let h_gw = handle.clone();
    let gw_task = tokio::spawn(async move { h_gw.give_way_to_own_change(sess, identity).await });
    let recall_id = match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!((session, node_id, covers), (sess, 1401, Grants::ATTRIBUTES));
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => {
            panic!("expected Recall(ATTRIBUTES), got {other:?}")
        }
    };
    assert!(
        !gw_task.is_finished(),
        "give_way_to_own_change must wait for Attributes recall ack"
    );
    must(
        handle.recalled(sess, recall_id).await,
        "ack Attributes recall",
    );
    drop(must(must(gw_task.await, "join gw"), "own change guard"));

    let h_ack = handle.clone();
    let ack_task = tokio::spawn(async move {
        while let Some(ev) = notices.recv().await {
            let (NoticeEvent::Recall {
                session, recall_id, ..
            }
            | NoticeEvent::WindowRecall {
                session, recall_id, ..
            }) = ev;
            if h_ack.recalled(session, recall_id).await.is_err() {
                break;
            }
        }
    });

    for _ in 0..24 {
        let barrier = Arc::new(Barrier::new(2));
        let (h1, h2, p1, b1, b2) = (
            handle.clone(),
            handle.clone(),
            Arc::clone(&pinned),
            Arc::clone(&barrier),
            Arc::clone(&barrier),
        );
        let t_acq = tokio::spawn(async move {
            wait_barrier(&b1).await;
            h1.acquire_delegation(sess, identity, 1401, Coverage::HostLease, p1, None)
                .await
        });
        let t_gw = tokio::spawn(async move {
            wait_barrier(&b2).await;
            h2.give_way_to_own_change(sess, identity).await
        });
        let (r_acq, r_gw) = tokio::join!(t_acq, t_gw);
        let _opt_h = must(must(r_acq, "join acq"), "acq ok");
        drop(must(must(r_gw, "join gw"), "give way"));
    }

    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
    must(ack_task.await, "join ack task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_forced_unmap_does_not_loop_stop_and_partial_unmap_rejected() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_fail_unmap.bin",
        must(usize::try_from(pg * 2), "sz"),
    );
    let (handle, runner, mut notices, dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess, chan) = (SessionId(151), ChannelId(15));
    subscribe_with_window(&handle, sess, default_window()).await;

    let opened = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                1501,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "RW",
    );
    assert_eq!(opened.pages, Pages::Taken);
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 1501,
        file_offset: 0,
        window_offset: 0,
        len: pg * 2,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    };
    must(handle.map_window(req.into_req()).await, "map 2 pages");
    assert_dax_mapped(&mut dax_rx, chan, 0, pg * 2, true).await;

    assert_eq!(
        handle.unmap_window(sess, chan, 0, pg).await,
        Err(CoherenceError::Errno(Errno::INVAL))
    );
    assert_eq!(must(handle.stats().await, "still mapped").dax_ranges, 1);

    dax.set_fail_unmap(true);
    let h_stop = handle.clone();
    let mut stop_task = Box::pin(tokio::spawn(
        async move { h_stop.recall_all_for_stop().await },
    ));
    loop {
        tokio::select! {
            res = &mut stop_task => {
                must(must(res, "join stop"), "recall_all_for_stop terminates on unmap failure");
                break;
            }
            notice = recv_notice(&mut notices) => {
                let (NoticeEvent::Recall { session, recall_id, .. }
                | NoticeEvent::WindowRecall { session, recall_id, .. }) = notice;
                must(handle.recalled(session, recall_id).await, "ack stop recall");
            }
        }
    }

    let stats = must(handle.stats().await, "final stats");
    assert_eq!(
        (stats.dax_ranges, stats.active_leases, stats.open_recalls),
        (0, 0, 0)
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_widening_open_from_fdless_state_preserves_open_and_unblocks_io() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "fail_widen.bin", 4096);
    let dir_pin = Arc::new(must(
        rustix::fs::openat(rustix::fs::CWD, dir.path(), PIN_FLAGS, Mode::empty()),
        "pin directory",
    ));
    let (handle, runner, notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(161), SessionId(162));
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let opened_a = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                1601,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "A unleased RO open",
    );
    assert_eq!(opened_a.pages, Pages::Uncached);

    let opened_b = must(
        handle
            .open_file(open_req(
                sess_b,
                identity,
                1602,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "B RW open triggers A give-way",
    );
    assert_eq!(opened_b.pages, Pages::Taken);

    must(handle.close_handle(sess_b, identity, true).await, "close B");
    must(handle.session_disconnected(sess_b).await, "disconnect B");
    assert_eq!(
        must(
            handle.lease_snapshot(sess_a, identity).await,
            "A still Open"
        ),
        LeaseSnapshot::Open
    );

    let err = handle
        .open_file(open_req(
            sess_a,
            identity,
            1601,
            Coverage::HostLease,
            &dir_pin,
            OFlags::RDWR,
        ))
        .await;
    assert_eq!(err, Err(CoherenceError::Errno(Errno::ISDIR)));
    assert_eq!(
        must(
            handle.lease_snapshot(sess_a, identity).await,
            "A remains Open after failed open_fd from fd: None",
        ),
        LeaseSnapshot::Open
    );

    let recovered = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                1601,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "subsequent RO open recovers cleanly",
    );
    assert_eq!(recovered.pages, Pages::Uncached);
    let guard = must(
        handle
            .acquire_io(sess_a, identity, false, false, DirectMode::Any)
            .await,
        "acquire_io succeeds after recovery",
    );
    assert!(guard.as_fd().is_some());
    drop(guard);

    must(
        handle.close_handle(sess_a, identity, false).await,
        "close A1",
    );
    must(
        handle.close_handle(sess_a, identity, false).await,
        "close A2",
    );
    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
    drop(notices);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn page_fill_wakes_when_host_closes_during_acquiring() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let host_path = dir.path().join("wake_acquiring_host.bin");
    let (pinned, identity) = create_ext4_file(dir.path(), "wake_acquiring_host.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess_a = SessionId(171);
    subscribe_with_window(&handle, sess_a, default_window()).await;

    for round in 0..12u64 {
        let host_writer = must(
            OpenOptions::new().read(true).write(true).open(&host_path),
            "host writer opens file",
        );
        let opened = must(
            handle
                .open_file(open_req(
                    sess_a,
                    identity,
                    1700 + round,
                    Coverage::HostLease,
                    &pinned,
                    OFlags::RDONLY,
                ))
                .await,
            "RO open falls back to Open while host writer holds file",
        );
        assert_eq!(opened.pages, Pages::Uncached);
        assert_eq!(
            must(handle.lease_snapshot(sess_a, identity).await, "snap open"),
            LeaseSnapshot::Open
        );

        let barrier = Arc::new(Barrier::new(2));
        let (h_fill, b_fill, b_close) =
            (handle.clone(), Arc::clone(&barrier), Arc::clone(&barrier));
        let fill_task = tokio::spawn(async move {
            wait_barrier(&b_fill).await;
            h_fill
                .acquire_io(sess_a, identity, false, true, DirectMode::Buffered)
                .await
        });
        let close_task = tokio::spawn(async move {
            wait_barrier(&b_close).await;
            drop(host_writer);
        });
        let guard = must(
            must(
                must(
                    tokio::time::timeout(Duration::from_secs(5), fill_task).await,
                    "page fill must not park forever after host close during Acquiring",
                ),
                "join fill",
            ),
            "page fill ok",
        );
        must(close_task.await, "join host close");
        let mut buf = [0u8; 8];
        let n = must(
            pread(must_some(guard.as_fd(), "fd"), &mut buf, FileOffset::ZERO),
            "pread",
        );
        assert_eq!((n, &buf[..]), (8, &[b'x'; 8][..]));
        drop(guard);
        assert_eq!(
            must(handle.lease_snapshot(sess_a, identity).await, "snap held"),
            LeaseSnapshot::Held {
                kind: LeaseKind::Read,
                covered: false,
            }
        );
        must(
            handle.close_handle(sess_a, identity, false).await,
            "close A",
        );
        assert_eq!(must(handle.evict_idle_leases(1).await, "evict idle"), 1);
        assert_eq!(
            ack_next_recall(&handle, &mut notices, sess_a).await,
            (1700 + round, Grants::PAGES)
        );
    }

    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn page_fill_wakes_when_sibling_closes_during_acquiring() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "wake_acquiring_sib.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(173), SessionId(174));
    subscribe_with_window(&handle, sess_a, default_window()).await;

    for round in 0..12u64 {
        let opened_b = open_rw(&handle, sess_b, identity, 1800 + round, &pinned).await;
        assert_eq!(opened_b.pages, Pages::Uncached);
        let sib_io = must(
            handle
                .acquire_io(sess_b, identity, false, false, DirectMode::Any)
                .await,
            "sibling holds open RW fd across give-way",
        );
        let opened_a = open_ro(&handle, sess_a, identity, 1850 + round, &pinned).await;
        assert_eq!(opened_a.pages, Pages::Uncached);
        assert_eq!(
            must(handle.lease_snapshot(sess_a, identity).await, "snap open"),
            LeaseSnapshot::Open
        );

        let barrier = Arc::new(Barrier::new(2));
        let (h_fill, b1, b2) = (handle.clone(), Arc::clone(&barrier), Arc::clone(&barrier));
        let fill_task = tokio::spawn(async move {
            wait_barrier(&b1).await;
            h_fill
                .acquire_io(sess_a, identity, false, true, DirectMode::Buffered)
                .await
        });
        let close_task = tokio::spawn(async move {
            wait_barrier(&b2).await;
            drop(sib_io);
        });
        let guard = must(
            must(
                must(
                    tokio::time::timeout(Duration::from_secs(5), fill_task).await,
                    "page fill must wake after sibling close during Acquiring",
                ),
                "join fill",
            ),
            "page fill ok",
        );
        must(close_task.await, "join sib drop");
        assert!(guard.as_fd().is_some());
        drop(guard);
        assert_eq!(
            must(handle.lease_snapshot(sess_a, identity).await, "snap held"),
            LeaseSnapshot::Held {
                kind: LeaseKind::Read,
                covered: false,
            }
        );

        must(
            handle.close_handle(sess_b, identity, false).await,
            "close B",
        );
        must(
            handle.close_handle(sess_a, identity, false).await,
            "close A",
        );
        assert_eq!(must(handle.evict_idle_leases(1).await, "evict idle"), 1);
        assert_eq!(
            ack_next_recall(&handle, &mut notices, sess_a).await,
            (1850 + round, Grants::PAGES)
        );
    }

    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

fn assert_guard_direct_flag(guard: &crate::IoGuard, expected_token: u64, expected_direct: bool) {
    assert_eq!(guard.fd_token(), expected_token);
    let fd = must_some(guard.as_fd(), "guard fd");
    assert_eq!(
        must(fcntl_getfl(fd), "getfl").contains(OFlags::DIRECT),
        expected_direct
    );
    if !expected_direct {
        let mut unaligned = [0u8; 7];
        let off = must(FileOffset::try_from(1), "offset 1");
        assert_eq!(must(pread(fd, &mut unaligned, off), "unaligned pread"), 7);
        assert_eq!(&unaligned, b"xxxxxxx");
    }
}

async fn open_rw(
    handle: &crate::CoherenceHandle,
    session: SessionId,
    id: voidport_host::HostIdentity,
    node_id: u64,
    pin: &Arc<std::os::fd::OwnedFd>,
) -> crate::OpenedFile {
    let req = open_req(session, id, node_id, Coverage::HostLease, pin, OFlags::RDWR);
    must(handle.open_file(req).await, "open_rw")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retained_fd_preserves_o_direct_state_across_give_way_and_adoption() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "retained_direct.bin", 8192);
    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b, sess_c) = (SessionId(191), SessionId(192), SessionId(193));
    subscribe_with_window(&handle, sess_b, default_window()).await;
    subscribe_with_window(&handle, sess_c, default_window()).await;

    assert_eq!(
        open_rw(&handle, sess_a, identity, 1901, &pinned)
            .await
            .pages,
        Pages::Uncached
    );
    let lock_guard = must(
        handle.acquire_lock_fd(sess_a, identity).await,
        "A lock fd retains SharedFd",
    );
    let orig_token = lock_guard.fd_token();

    let direct_guard = must(
        handle
            .acquire_io(sess_a, identity, false, false, DirectMode::Direct)
            .await,
        "flip A fd to O_DIRECT",
    );
    assert_guard_direct_flag(&direct_guard, orig_token, true);
    drop(direct_guard);

    assert_eq!(
        open_rw(&handle, sess_b, identity, 1902, &pinned)
            .await
            .pages,
        Pages::Uncached
    );
    must(
        handle.close_handle(sess_b, identity, false).await,
        "close B",
    );
    must(handle.session_disconnected(sess_b).await, "disconnect B");

    let adopted_buf = must(
        handle
            .acquire_io(sess_a, identity, false, false, DirectMode::Buffered)
            .await,
        "A adopts retained fd and flips back to buffered",
    );
    assert_guard_direct_flag(&adopted_buf, orig_token, false);
    drop(adopted_buf);

    let barrier = Arc::new(Barrier::new(2));
    let (h1, h2, p2, b1, b2) = (
        handle.clone(),
        handle.clone(),
        Arc::clone(&pinned),
        Arc::clone(&barrier),
        Arc::clone(&barrier),
    );
    let flip_task = tokio::spawn(async move {
        wait_barrier(&b1).await;
        h1.acquire_io(sess_a, identity, false, false, DirectMode::Direct)
            .await
    });
    let gw_task = tokio::spawn(async move {
        wait_barrier(&b2).await;
        open_rw(&h2, sess_c, identity, 1903, &p2).await
    });
    let (r_flip, r_gw) = tokio::join!(flip_task, gw_task);
    let flip_guard = must(must(r_flip, "join flip"), "direct io ok");
    assert_guard_direct_flag(&flip_guard, orig_token, true);
    drop(flip_guard);
    let open_c = must(r_gw, "join gw");
    must(
        handle
            .close_handle(sess_c, identity, open_c.pages != Pages::Uncached)
            .await,
        "close C",
    );
    must(handle.session_disconnected(sess_c).await, "disconnect C");

    let final_buf = must(
        handle
            .acquire_io(sess_a, identity, false, false, DirectMode::Buffered)
            .await,
        "A buffered IO after concurrent flip+give_way",
    );
    assert_guard_direct_flag(&final_buf, orig_token, false);
    drop(final_buf);
    drop(lock_guard);

    must(
        handle.close_handle(sess_a, identity, false).await,
        "close A",
    );
    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::TempDir;
use voidport_actor::IoPool;
use voidport_host::HostIdentity;
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::recall::Grants;

use crate::tests::{
    DaxEvent, DaxReqSpec, NoticeEvent, TestDaxBackend, TestSink, create_ext4_file, default_window,
    must, must_some, open_req, page_size, recv_dax, recv_notice, start_harness,
    subscribe_with_window,
};
use crate::{
    AttrGrantPolicy, ChannelId, CoherenceConfig, CoherenceError, Coverage, DelegationGrant,
    DelegationGrantRequest, Delivery, LookupDelegationRequest, OpenFileRequest, Pages, SessionId,
    spawn_coherence_actor_with_pool,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_lease_only_write_and_range_validation() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_readonly, id_readonly) = create_ext4_file(dir.path(), "dax_ro.bin", size);
    let (pin_writable, id_writable) = create_ext4_file(dir.path(), "dax_rw.bin", size);
    let (handle, runner, _notices, _dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess, chan) = (SessionId(51), ChannelId(1));
    subscribe_with_window(&handle, sess, default_window()).await;

    let open_ro = must(
        handle
            .open_file(open_req(
                sess,
                id_readonly,
                501,
                Coverage::HostLease,
                &pin_readonly,
                OFlags::RDONLY,
            ))
            .await,
        "open RO",
    );
    assert_eq!(open_ro.pages, Pages::Taken);

    let invalid_cases = [
        (
            0,
            pg,
            WindowAccess::ReadWrite,
            CoherenceError::WriteLeaseRequired,
        ),
        (
            pg,
            pg * 2,
            WindowAccess::Read,
            CoherenceError::Errno(Errno::INVAL),
        ),
        (
            123,
            pg,
            WindowAccess::Read,
            CoherenceError::Errno(Errno::INVAL),
        ),
    ];
    for (file_offset, len, access, expected) in invalid_cases {
        let req = DaxReqSpec {
            session: sess,
            channel: chan,
            identity: id_readonly,
            node_id: 501,
            file_offset,
            window_offset: 0,
            len,
            access,
            handle_cached: true,
            fallback_fd: None,
        }
        .into_req();
        assert_eq!(handle.map_window(req).await, Err(expected));
    }

    let open_w = must(
        handle
            .open_file(open_req(
                sess,
                id_writable,
                502,
                Coverage::HostLease,
                &pin_writable,
                OFlags::RDWR,
            ))
            .await,
        "open RW",
    );
    assert_eq!(open_w.pages, Pages::Taken);
    let rw_req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity: id_writable,
        node_id: 502,
        file_offset: 0,
        window_offset: pg,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    must(handle.map_window(rw_req).await, "RW DAX on write lease");
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan,
            shm_offset: pg,
            len: pg,
            file_offset: 0,
            writable: true
        }
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_cached_map_fails_eagain_while_recalling() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "dax_rec.bin", size);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b, chan_a) = (SessionId(53), SessionId(54), ChannelId(3));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let oa = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                501,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "open RO",
    );
    assert_eq!(oa.pages, Pages::Taken);
    let (h_b, pin_b) = (handle.clone(), Arc::clone(&pinned));
    let contend = tokio::spawn(async move {
        h_b.open_file(open_req(
            sess_b,
            identity,
            601,
            Coverage::HostLease,
            &pin_b,
            OFlags::RDWR,
        ))
        .await
    });
    let recall_id = match recv_notice(&mut notices).await {
        NoticeEvent::Recall { recall_id, .. } => recall_id,
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected recall, got {other:?}"),
    };
    let map_req = DaxReqSpec {
        session: sess_a,
        channel: chan_a,
        identity,
        node_id: 501,
        file_offset: 0,
        window_offset: pg * 2,
        len: pg,
        access: WindowAccess::Read,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    assert_eq!(
        handle.map_window(map_req).await,
        Err(CoherenceError::Recalling)
    );
    assert_eq!(CoherenceError::Recalling.to_errno(), Errno::AGAIN);
    must(handle.recalled(sess_a, recall_id).await, "ack recall");
    let contended = must(must(contend.await, "join contend"), "contend ok");
    assert_eq!(contended.pages, Pages::Taken);
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_unleased_ro_and_cut_forced_unmap() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_unleased, id_unleased) = create_ext4_file(dir.path(), "dax_unleased.bin", size);
    let (handle, runner, mut notices, dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess, chan) = (SessionId(55), ChannelId(2));
    subscribe_with_window(&handle, sess, default_window()).await;

    let fd = Arc::new(must(
        voidport_host::reopen(pin_unleased.as_fd(), OFlags::RDONLY),
        "open unleased fd",
    ));
    let rw_unleased = DaxReqSpec {
        session: sess,
        channel: chan,
        identity: id_unleased,
        node_id: 503,
        file_offset: 0,
        window_offset: pg * 4,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: false,
        fallback_fd: Some(Arc::clone(&fd)),
    }
    .into_req();
    assert_eq!(
        handle.map_window(rw_unleased).await,
        Err(CoherenceError::Errno(Errno::ACCESS))
    );
    let readonly_unleased = DaxReqSpec {
        session: sess,
        channel: chan,
        identity: id_unleased,
        node_id: 503,
        file_offset: pg,
        window_offset: pg * 4,
        len: pg,
        access: WindowAccess::Read,
        handle_cached: false,
        fallback_fd: Some(Arc::clone(&fd)),
    }
    .into_req();
    must(
        handle.map_window(readonly_unleased).await,
        "unleased read-only DAX mapping",
    );
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan,
            shm_offset: pg * 4,
            len: pg,
            file_offset: pg,
            writable: false
        }
    );

    let h_cut = handle.clone();
    let cut_task = tokio::spawn(async move { h_cut.begin_cut(id_unleased, pg).await });
    match recv_notice(&mut notices).await {
        NoticeEvent::WindowRecall {
            session,
            recall_id,
            node_id,
            from_offset,
        } => {
            assert_eq!((session, node_id, from_offset), (sess, 503, pg));
            must(handle.recalled(sess, recall_id).await, "ack window recall");
        }
        other @ NoticeEvent::Recall { .. } => panic!("expected WindowRecall, got {other:?}"),
    }
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan,
            shm_offset: pg * 4,
            len: pg
        }
    );
    drop(must(must(cut_task.await, "join cut"), "cut guard"));
    assert_eq!((dax.map_count(), dax.unmap_count()), (1, 1));
    must(runner.stop().await, "stop runner");
}

async fn open_and_map_ro(
    handle: &crate::CoherenceHandle,
    session: SessionId,
    channel: ChannelId,
    identity: voidport_host::HostIdentity,
    node_id: u64,
    pinned: &Arc<std::os::fd::OwnedFd>,
    pg: u64,
) {
    subscribe_with_window(handle, session, default_window()).await;
    let opened = must(
        handle
            .open_file(open_req(
                session,
                identity,
                node_id,
                Coverage::HostLease,
                pinned,
                OFlags::RDONLY,
            ))
            .await,
        "open RO",
    );
    assert_eq!(opened.pages, Pages::Taken);
    must(
        handle
            .map_window(DaxReqSpec::simple(
                session,
                channel,
                identity,
                node_id,
                0,
                pg,
                WindowAccess::Read,
            ))
            .await,
        "map offset 0",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_multi_channel_same_shm_offset_routing_and_mapped_files_watch() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "multi_vm.bin",
        must(usize::try_from(pg * 2), "size"),
    );

    let shared_pool = must(IoPool::new(), "create shared IoPool");
    let (sink, _notices) = TestSink::new();
    let (dax, mut dax_rx) = TestDaxBackend::new();
    let (handle, runner) = must(
        spawn_coherence_actor_with_pool(
            shared_pool.clone(),
            sink,
            Arc::clone(&dax),
            CoherenceConfig::default(),
            None,
        ),
        "spawn with shared pool",
    );

    let mut mapped_rx = handle.mapped_files();
    assert!(mapped_rx.borrow_and_update().is_empty());

    let (sess_a, chan_a) = (SessionId(61), ChannelId(101));
    let (sess_b, chan_b) = (SessionId(62), ChannelId(202));

    open_and_map_ro(&handle, sess_a, chan_a, identity, 610, &pinned, pg).await;
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan_a,
            shm_offset: 0,
            len: pg,
            file_offset: 0,
            writable: false,
        }
    );
    assert!(must(mapped_rx.has_changed(), "0 -> 1 publishes update"));
    assert!(mapped_rx.borrow_and_update().contains(&identity));

    open_and_map_ro(&handle, sess_b, chan_b, identity, 620, &pinned, pg).await;
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan_b,
            shm_offset: 0,
            len: pg,
            file_offset: 0,
            writable: false,
        }
    );
    assert!(!must(
        mapped_rx.has_changed(),
        "1 -> 2 must not republish watch"
    ));
    assert_eq!(must(handle.stats().await, "stats").dax_ranges, 2);

    must(
        handle.unmap_window(sess_a, chan_a, 0, pg).await,
        "unmap channel A offset 0",
    );
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan_a,
            shm_offset: 0,
            len: pg,
        }
    );
    assert!(!must(
        mapped_rx.has_changed(),
        "2 -> 1 must not republish watch"
    ));
    assert!(mapped_rx.borrow().contains(&identity));
    assert_eq!(must(handle.stats().await, "stats").dax_ranges, 1);

    must(
        handle.channel_disconnected(chan_b).await,
        "disconnect channel B",
    );
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan_b,
            shm_offset: 0,
            len: pg,
        }
    );
    assert!(must(mapped_rx.has_changed(), "1 -> 0 publishes update"));
    assert!(mapped_rx.borrow_and_update().is_empty());
    assert_eq!(must(handle.stats().await, "stats").dax_ranges, 0);

    must(runner.stop().await, "stop runner");
    assert_eq!(
        must(shared_pool.spawn(|| 42u8).await, "shared pool remains open"),
        42
    );
    shared_pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_recall_all_for_stop_drains_all_leases_and_ranges() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_rw, id_rw) = create_ext4_file(dir.path(), "dax_stop.bin", size);
    let (handle, runner, mut notices, dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess, chan) = (SessionId(56), ChannelId(4));
    subscribe_with_window(&handle, sess, default_window()).await;

    let open_w = must(
        handle
            .open_file(open_req(
                sess,
                id_rw,
                512,
                Coverage::HostLease,
                &pin_rw,
                OFlags::RDWR,
            ))
            .await,
        "open RW",
    );
    assert_eq!(open_w.pages, Pages::Taken);
    let rw_req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity: id_rw,
        node_id: 512,
        file_offset: 0,
        window_offset: pg,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    must(handle.map_window(rw_req).await, "map RW");
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan,
            shm_offset: pg,
            len: pg,
            file_offset: 0,
            writable: true
        }
    );

    let h_stop = handle.clone();
    let mut stop_task = Box::pin(tokio::spawn(
        async move { h_stop.recall_all_for_stop().await },
    ));
    loop {
        tokio::select! {
            res = &mut stop_task => {
                must(must(res, "join stop"), "recall_all_for_stop ok");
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
    assert_eq!((dax.map_count(), dax.unmap_count()), (1, 1));
    assert_eq!(
        handle
            .open_file(open_req(
                sess,
                id_rw,
                512,
                Coverage::HostLease,
                &pin_rw,
                OFlags::RDONLY
            ))
            .await,
        Err(CoherenceError::Stopping)
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delegation_give_way_to_own_change_and_immutable_delegation() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "deleg.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(71);
    subscribe_with_window(&handle, sess, default_window()).await;

    let holding = must_some(
        must(
            handle
                .acquire_delegation(
                    sess,
                    identity,
                    701,
                    Coverage::Immutable,
                    Arc::clone(&pinned),
                    None,
                )
                .await,
            "acquire immutable delegation",
        ),
        "holding granted",
    );
    assert!(must(
        handle
            .record_delegation_grant(
                sess,
                identity,
                holding,
                DelegationGrant::EntryName {
                    of_a_directory: false
                },
            )
            .await,
        "record non-dir entry name"
    ));

    let own_guard = must(
        handle.give_way_to_own_change(sess, identity).await,
        "own change",
    );
    assert!(notices.try_recv().is_err());
    assert!(
        must(
            handle
                .acquire_delegation(
                    sess,
                    identity,
                    701,
                    Coverage::Immutable,
                    Arc::clone(&pinned),
                    None
                )
                .await,
            "acquire during own change"
        )
        .is_none()
    );
    drop(own_guard);

    let holding2 = must_some(
        must(
            handle
                .acquire_delegation(
                    sess,
                    identity,
                    701,
                    Coverage::Immutable,
                    Arc::clone(&pinned),
                    None,
                )
                .await,
            "reacquire",
        ),
        "holding2",
    );
    assert!(must(
        handle
            .record_delegation_grant(sess, identity, holding2, DelegationGrant::Attributes)
            .await,
        "record attributes"
    ));
    drop(must(
        handle.give_way_to_own_change(sess, identity).await,
        "own change with attributes",
    ));

    let h_write = handle.clone();
    let write_task = tokio::spawn(async move { h_write.begin_server_write(identity).await });
    match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!((session, node_id, covers), (sess, 701, Grants::ATTRIBUTES));
            must(handle.recalled(sess, recall_id).await, "ack deleg recall");
        }
        other @ NoticeEvent::WindowRecall { .. } => {
            panic!("expected Recall(ATTRIBUTES), got {other:?}")
        }
    }
    drop(must(must(write_task.await, "join write"), "write guard"));
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delegation_blocked_while_write_lease_held_does_not_break_lease() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "write_no_deleg.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(72);
    subscribe_with_window(&handle, sess, default_window()).await;

    let opened = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                702,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "open RW",
    );
    assert_eq!(opened.pages, Pages::Taken);

    let holding = must(
        handle
            .acquire_delegation(
                sess,
                identity,
                702,
                Coverage::HostLease,
                Arc::clone(&pinned),
                None,
            )
            .await,
        "acquire delegation while write lease held",
    );
    assert!(holding.is_none());
    assert!(notices.try_recv().is_err());
    assert_eq!(
        must(handle.lease_snapshot(sess, identity).await, "snapshot"),
        crate::LeaseSnapshot::Held {
            kind: voidport_host::LeaseKind::Write,
            covered: false,
        }
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn page_fill_io_served_during_lease_recall() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "fill_recalling.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(73), SessionId(74));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let oa = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                703,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "open RO",
    );
    assert_eq!(oa.pages, Pages::Taken);

    let (h_b, pin_b) = (handle.clone(), Arc::clone(&pinned));
    let contend = tokio::spawn(async move {
        h_b.open_file(open_req(
            sess_b,
            identity,
            704,
            Coverage::HostLease,
            &pin_b,
            OFlags::RDWR,
        ))
        .await
    });
    let recall_id = match recv_notice(&mut notices).await {
        NoticeEvent::Recall { recall_id, .. } => recall_id,
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected recall, got {other:?}"),
    };

    let guard = must(
        handle
            .acquire_io(sess_a, identity, true, true, crate::DirectMode::Buffered)
            .await,
        "page fill served during recall",
    );
    assert!(guard.as_fd().is_some());
    drop(guard);

    must(handle.recalled(sess_a, recall_id).await, "ack recall");
    let ob = must(must(contend.await, "join contend"), "contend ok");
    assert_eq!(ob.pages, Pages::Taken);
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_unleased_rw_maps_and_cuts() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "dax_unleased_rw.bin", size);
    let _host_holder = must(
        voidport_host::reopen(pinned.as_fd(), OFlags::RDWR),
        "hold host fd to block lease",
    );
    let (handle, runner, mut notices, dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess, chan) = (SessionId(75), ChannelId(5));
    subscribe_with_window(&handle, sess, default_window()).await;

    let opened = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                705,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "open unleased RW",
    );
    assert_eq!(opened.pages, Pages::Uncached);

    let rw_req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 705,
        file_offset: 0,
        window_offset: pg,
        len: pg * 2,
        access: WindowAccess::ReadWrite,
        handle_cached: false,
        fallback_fd: None,
    }
    .into_req();
    must(handle.map_window(rw_req).await, "unleased RW DAX mapping");
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan,
            shm_offset: pg,
            len: pg * 2,
            file_offset: 0,
            writable: true,
        }
    );

    let h_cut = handle.clone();
    let cut_task = tokio::spawn(async move { h_cut.begin_cut(identity, pg).await });
    match recv_notice(&mut notices).await {
        NoticeEvent::WindowRecall {
            session,
            recall_id,
            node_id,
            from_offset,
        } => {
            assert_eq!((session, node_id, from_offset), (sess, 705, pg));
            must(handle.recalled(sess, recall_id).await, "ack window recall");
        }
        other @ NoticeEvent::Recall { .. } => panic!("expected WindowRecall, got {other:?}"),
    }
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Unmapped {
            channel: chan,
            shm_offset: pg,
            len: pg * 2,
        }
    );
    drop(must(must(cut_task.await, "join cut"), "cut guard"));
    assert_eq!((dax.map_count(), dax.unmap_count()), (1, 1));
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_unsubscribed_fails_nodev_immediately_while_subscribed_pending_parks() {
    let pg = page_size();
    let size = must(usize::try_from(pg * 2), "size");
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "dax_unsub.bin", size);
    let (handle, runner, _notices, dax, mut dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_unsub, sess_pending, chan) = (SessionId(76), SessionId(77), ChannelId(6));
    assert_eq!(
        must(handle.delivery(sess_unsub).await, "unsubscribed delivery"),
        Delivery::Impossible
    );
    let opened = must(
        handle
            .open_file(open_req(
                sess_unsub,
                identity,
                706,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "unsubscribed open",
    );
    assert_eq!(opened.pages, Pages::Uncached);
    assert_eq!(
        must(
            handle.delivery(sess_unsub).await,
            "still impossible after open"
        ),
        Delivery::Impossible
    );
    let unsub_req = DaxReqSpec {
        session: sess_unsub,
        channel: chan,
        identity,
        node_id: 706,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: false,
        fallback_fd: None,
    }
    .into_req();
    assert_eq!(
        handle.map_window(unsub_req).await,
        Err(CoherenceError::Errno(Errno::NODEV))
    );
    assert_eq!(dax.map_count(), 0);

    must(handle.subscribe(sess_pending).await, "subscribe pending");
    assert_eq!(
        must(handle.delivery(sess_pending).await, "pending delivery"),
        Delivery::Pending
    );
    let fd = Arc::new(must(
        voidport_host::reopen(pinned.as_fd(), OFlags::RDONLY),
        "open pending fd",
    ));
    let pending_req = DaxReqSpec {
        session: sess_pending,
        channel: chan,
        identity,
        node_id: 707,
        file_offset: 0,
        window_offset: pg,
        len: pg,
        access: WindowAccess::Read,
        handle_cached: false,
        fallback_fd: Some(fd),
    }
    .into_req();
    let h_map = handle.clone();
    let map_task = tokio::spawn(async move { h_map.map_window(pending_req).await });
    assert!(
        must(
            handle
                .grant_window(sess_pending, Some(default_window()))
                .await,
            "grant window wakes parked map",
        )
        .is_some()
    );
    must(must(map_task.await, "join map"), "parked map succeeds");
    assert_eq!(
        recv_dax(&mut dax_rx).await,
        DaxEvent::Mapped {
            channel: chan,
            shm_offset: pg,
            len: pg,
            file_offset: 0,
            writable: false,
        }
    );
    must(runner.stop().await, "stop runner");
}

fn deleg_attr_req(
    session: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
) -> DelegationGrantRequest {
    DelegationGrantRequest {
        session,
        identity,
        node_id,
        coverage: Coverage::HostLease,
        pinned: Arc::clone(pinned),
        parent: None,
        grant: DelegationGrant::Attributes,
        require_no_atime: false,
    }
}

async fn recv_pages_recall(
    notices: &mut tokio::sync::mpsc::UnboundedReceiver<NoticeEvent>,
    expected_sess: SessionId,
    expected_node: u64,
) -> u64 {
    match recv_notice(notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!(
                (session, node_id, covers),
                (expected_sess, expected_node, Grants::PAGES)
            );
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => {
            panic!("expected Recall(PAGES), got {other:?}")
        }
    }
}

async fn trigger_idle_write_recall(
    handle: &crate::CoherenceHandle,
    notices: &mut tokio::sync::mpsc::UnboundedReceiver<NoticeEvent>,
    sess: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
) -> u64 {
    assert!(!must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(sess, identity, node_id, pinned))
            .await,
        "first idle getattr preserves warm write lease",
    ));
    assert!(notices.try_recv().is_err());
    assert!(!must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(sess, identity, node_id, pinned))
            .await,
        "second idle getattr triggers async recall",
    ));
    recv_pages_recall(notices, sess, node_id).await
}

async fn await_delegation_granted(
    handle: &crate::CoherenceHandle,
    notices: &mut tokio::sync::mpsc::UnboundedReceiver<NoticeEvent>,
    sess: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
) {
    let mut granted = false;
    while !granted {
        granted = must(
            handle
                .acquire_and_record_delegation(deleg_attr_req(sess, identity, node_id, pinned))
                .await,
            "subsequent delegation succeeds after idle write recall",
        );
        assert!(notices.try_recv().is_err());
        if !granted {
            tokio::task::yield_now().await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wronly_create_no_self_recall_and_idle_write_delegation() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "wronly_create.bin", 4096);
    let created_fd = must(
        voidport_host::reopen(pinned.as_fd(), OFlags::RDWR),
        "O_RDWR",
    );
    let transfer = must(
        voidport_host::Transfer::of(created_fd.as_fd(), false),
        "transfer",
    );
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let sess = SessionId(81);
    subscribe_with_window(&handle, sess, default_window()).await;

    let open_w = must(
        handle
            .open_file(OpenFileRequest {
                session: sess,
                identity,
                node_id: 801,
                coverage: Coverage::HostLease,
                pinned: Arc::clone(&pinned),
                flags: OFlags::WRONLY,
                created: Some(created_fd),
                transfer: Some(transfer),
            })
            .await,
        "wronly create",
    );
    assert_eq!(open_w.pages, Pages::Taken);
    handle.mark_open_used(sess, identity, open_w.epoch);

    let open_ro = |label| {
        let h = handle.clone();
        let p = Arc::clone(&pinned);
        async move {
            let r = must(
                h.open_file(open_req(
                    sess,
                    identity,
                    801,
                    Coverage::HostLease,
                    &p,
                    OFlags::RDONLY,
                ))
                .await,
                label,
            );
            assert_eq!(r.pages, Pages::Kept);
        }
    };
    open_ro("rdonly reopen").await;
    assert!(notices.try_recv().is_err());

    must(handle.close_handle(sess, identity, true).await, "close 1");
    must(handle.close_handle(sess, identity, true).await, "close 2");

    assert!(!must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(sess, identity, 801, &pinned))
            .await,
        "first idle getattr preserves warm write lease",
    ));
    assert!(notices.try_recv().is_err());
    open_ro("rdonly open after single getattr keeps pages").await;
    assert!(notices.try_recv().is_err());
    must(
        handle.close_handle(sess, identity, true).await,
        "close warm ro",
    );

    let recall_id =
        trigger_idle_write_recall(&handle, &mut notices, sess, identity, 801, &pinned).await;
    let mut reopen_fut = Box::pin(handle.open_file(open_req(
        sess,
        identity,
        801,
        Coverage::HostLease,
        &pinned,
        OFlags::RDWR,
    )));
    tokio::select! {
        biased;
        res = &mut reopen_fut => {
            panic!("expected O_RDWR open to park during idle recall, got {res:?}");
        }
        stats = handle.stats() => {
            assert_eq!(must(stats, "stats barrier").open_recalls, 1);
        }
    }
    must(handle.recalled(sess, recall_id).await, "ack recall 1");
    assert_eq!(
        must(reopen_fut.await, "parked rdwr reopen acquires write lease").pages,
        Pages::Taken
    );

    must(handle.close_handle(sess, identity, true).await, "close 3");
    let recall_id2 =
        trigger_idle_write_recall(&handle, &mut notices, sess, identity, 801, &pinned).await;
    must(handle.recalled(sess, recall_id2).await, "ack recall 2");
    await_delegation_granted(&handle, &mut notices, sess, identity, 801, &pinned).await;
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_grants_and_self_invalidated_own_change() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (parent_pin, parent_id) = create_ext4_file(dir.path(), "parent_sim.bin", 4096);
    let (child_pin, child_id) = create_ext4_file(dir.path(), "child_sim.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let (s1, s2, s3) = (SessionId(82), SessionId(83), SessionId(89));
    subscribe_with_window(&handle, s1, default_window()).await;
    subscribe_with_window(&handle, s2, default_window()).await;
    subscribe_with_window(&handle, s3, default_window()).await;

    let ph = must_some(
        must(
            handle
                .acquire_delegation(
                    s1,
                    parent_id,
                    810,
                    Coverage::HostLease,
                    Arc::clone(&parent_pin),
                    None,
                )
                .await,
            "parent deleg",
        ),
        "parent holding",
    );
    let grants = must(
        handle
            .acquire_and_record_lookup_grants(LookupDelegationRequest {
                session: s1,
                parent: Some((parent_id, ph)),
                child_identity: child_id,
                child_node_id: 811,
                child_coverage: Coverage::HostLease,
                child_pinned: Arc::clone(&child_pin),
                child_is_directory: false,
                child_attributes: AttrGrantPolicy::Always,
            })
            .await,
        "merged lookup grants",
    );
    assert_eq!(grants, Grants::NAMES | Grants::ATTRIBUTES);

    assert!(must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, parent_id, 810, &parent_pin))
            .await,
        "s1 attrs",
    ));
    assert!(must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s2, parent_id, 820, &parent_pin))
            .await,
        "s2 attrs",
    ));

    let h_gw = handle.clone();
    let gw_task = tokio::spawn(async move {
        h_gw.give_way_to_own_change_self_invalidated(s1, parent_id)
            .await
    });
    let NoticeEvent::Recall {
        session,
        recall_id,
        node_id,
        covers,
    } = recv_notice(&mut notices).await
    else {
        panic!("expected s2 recall");
    };
    assert_eq!((session, node_id, covers), (s2, 820, Grants::ATTRIBUTES));
    assert!(!gw_task.is_finished());
    assert!(
        must(
            handle
                .acquire_delegation(
                    s3,
                    parent_id,
                    830,
                    Coverage::HostLease,
                    Arc::clone(&parent_pin),
                    None,
                )
                .await,
            "s3 blocked while s1 all-own-change waits",
        )
        .is_none()
    );
    must(handle.recalled(s2, recall_id).await, "ack s2 recall");
    let guard = must(must(gw_task.await, "join gw"), "self-invalidated guard");
    assert_eq!(guard.dropped_grants(), Grants::NAMES | Grants::ATTRIBUTES);
    guard.commit();
    let stats = must(handle.stats().await, "stats barrier after commit");
    assert_eq!(stats.open_recalls, 0);
    assert!(notices.try_recv().is_err());
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn self_invalidated_own_change_uncommitted_drop_recalls() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin, id) = create_ext4_file(dir.path(), "rollback_own.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let s1 = SessionId(90);
    subscribe_with_window(&handle, s1, default_window()).await;

    assert!(must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, id, 900, &pin))
            .await,
        "s1 acquire before uncommitted drop",
    ));
    let rollback_guard = must(
        handle.give_way_to_own_change_self_invalidated(s1, id).await,
        "self-invalidated guard for rollback",
    );
    assert_eq!(rollback_guard.dropped_grants(), Grants::ATTRIBUTES);
    drop(rollback_guard);
    match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!((session, node_id, covers), (s1, 900, Grants::ATTRIBUTES));
            must(handle.recalled(s1, recall_id).await, "ack rollback recall");
        }
        other @ NoticeEvent::WindowRecall { .. } => {
            panic!("expected rollback Recall(ATTRIBUTES), got {other:?}")
        }
    }
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delegation_no_atime_policy_matches_fstatvfs() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pin_host, id_host) = create_ext4_file(dir.path(), "noatime_host.bin", 4096);
    let (pin_imm, id_imm) = create_ext4_file(dir.path(), "noatime_imm.bin", 4096);
    let expected_no_atime = must(rustix::fs::fstatvfs(pin_host.as_fd()), "fstatvfs")
        .f_flag
        .intersects(rustix::fs::StatVfsMountFlags::NOATIME | rustix::fs::StatVfsMountFlags::RDONLY);
    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let sess = SessionId(84);
    subscribe_with_window(&handle, sess, default_window()).await;

    let granted_host = must(
        handle
            .acquire_and_record_delegation(DelegationGrantRequest {
                session: sess,
                identity: id_host,
                node_id: 840,
                coverage: Coverage::HostLease,
                pinned: Arc::clone(&pin_host),
                parent: None,
                grant: DelegationGrant::Attributes,
                require_no_atime: true,
            })
            .await,
        "host lease require_no_atime",
    );
    assert_eq!(granted_host, expected_no_atime);

    let lookup_host = must(
        handle
            .acquire_and_record_lookup_grants(LookupDelegationRequest {
                session: sess,
                parent: None,
                child_identity: id_host,
                child_node_id: 840,
                child_coverage: Coverage::HostLease,
                child_pinned: Arc::clone(&pin_host),
                child_is_directory: false,
                child_attributes: AttrGrantPolicy::IfNoAtime,
            })
            .await,
        "lookup host IfNoAtime",
    );
    assert!(lookup_host.contains(Grants::NAMES));
    assert_eq!(lookup_host.contains(Grants::ATTRIBUTES), expected_no_atime);

    let granted_imm = must(
        handle
            .acquire_and_record_delegation(DelegationGrantRequest {
                session: sess,
                identity: id_imm,
                node_id: 841,
                coverage: Coverage::Immutable,
                pinned: Arc::clone(&pin_imm),
                parent: None,
                grant: DelegationGrant::Attributes,
                require_no_atime: true,
            })
            .await,
        "immutable require_no_atime always grants",
    );
    assert!(granted_imm);
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_does_not_recall_own_idle_write_lease() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (parent_pin, parent_id) = create_ext4_file(dir.path(), "idle_parent.bin", 4096);
    let (child_pin, child_id) = create_ext4_file(dir.path(), "idle_child.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let sess = SessionId(85);
    subscribe_with_window(&handle, sess, default_window()).await;

    let ph = must_some(
        must(
            handle
                .acquire_delegation(
                    sess,
                    parent_id,
                    850,
                    Coverage::HostLease,
                    Arc::clone(&parent_pin),
                    None,
                )
                .await,
            "parent deleg",
        ),
        "parent holding",
    );
    let opened = must(
        handle
            .open_file(open_req(
                sess,
                child_id,
                851,
                Coverage::HostLease,
                &child_pin,
                OFlags::RDWR,
            ))
            .await,
        "open RW",
    );
    assert_eq!(opened.pages, Pages::Taken);
    handle.mark_open_used(sess, child_id, opened.epoch);
    must(handle.close_handle(sess, child_id, true).await, "close RW");

    let grants = must(
        handle
            .acquire_and_record_lookup_grants(LookupDelegationRequest {
                session: sess,
                parent: Some((parent_id, ph)),
                child_identity: child_id,
                child_node_id: 851,
                child_coverage: Coverage::HostLease,
                child_pinned: Arc::clone(&child_pin),
                child_is_directory: false,
                child_attributes: AttrGrantPolicy::Always,
            })
            .await,
        "lookup on idle write lease",
    );
    assert_eq!(grants, Grants::NONE);
    assert!(notices.try_recv().is_err());
    assert_eq!(
        must(handle.lease_snapshot(sess, child_id).await, "snapshot"),
        crate::LeaseSnapshot::Held {
            kind: voidport_host::LeaseKind::Write,
            covered: true,
        }
    );

    let recall_id =
        trigger_idle_write_recall(&handle, &mut notices, sess, child_id, 851, &child_pin).await;
    must(handle.recalled(sess, recall_id).await, "ack pages recall");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn begin_own_dir_write_fast_path_and_own_victim_undelegate() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (parent_pin, parent_id) = create_ext4_file(dir.path(), "dirwrite_parent.bin", 4096);
    let (victim_pin, victim_id) = create_ext4_file(dir.path(), "dirwrite_victim.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let s1 = SessionId(86);
    subscribe_with_window(&handle, s1, default_window()).await;

    let fast = must(
        handle
            .begin_own_dir_write(s1, parent_id, Some((victim_id, false)))
            .await,
        "fast path dir write",
    );
    assert!(notices.try_recv().is_err());
    assert!(!must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, parent_id, 860, &parent_pin))
            .await,
        "parent blocked while guard held",
    ));
    assert!(!must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, victim_id, 861, &victim_pin))
            .await,
        "victim blocked while guard held",
    ));
    fast.commit();

    assert!(must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, victim_id, 861, &victim_pin))
            .await,
        "s1 victim deleg",
    ));
    let own_victim_fast = must(
        handle
            .begin_own_dir_write(s1, parent_id, Some((victim_id, false)))
            .await,
        "no wait on own victim undelegating",
    );
    assert!(notices.try_recv().is_err());
    assert_eq!(own_victim_fast.dropped_grants().1, Some(Grants::ATTRIBUTES));
    own_victim_fast.commit();

    let parent_only = must(
        handle.begin_own_dir_write(s1, parent_id, None).await,
        "parent-only dir write",
    );
    assert!(parent_only.dropped_grants().1.is_none());
    parent_only.commit();

    assert!(must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, parent_id, 860, &parent_pin))
            .await,
        "s1 parent deleg before uncommitted dir write",
    ));
    assert!(must(
        handle
            .acquire_and_record_delegation(deleg_attr_req(s1, victim_id, 861, &victim_pin))
            .await,
        "s1 victim deleg before uncommitted dir write",
    ));
    let uncommitted = must(
        handle
            .begin_own_dir_write(s1, parent_id, Some((victim_id, false)))
            .await,
        "uncommitted dir write",
    );
    drop(uncommitted);
    let mut rolled_back = [false, false];
    for _ in 0..2 {
        match recv_notice(&mut notices).await {
            NoticeEvent::Recall {
                session,
                recall_id,
                node_id,
                covers,
            } => {
                assert_eq!((session, covers), (s1, Grants::ATTRIBUTES));
                match node_id {
                    860 => rolled_back[0] = true,
                    861 => rolled_back[1] = true,
                    other => panic!("unexpected rollback node {other}"),
                }
                must(handle.recalled(s1, recall_id).await, "ack rollback");
            }
            other @ NoticeEvent::WindowRecall { .. } => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(rolled_back, [true, true]);
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn begin_own_dir_write_slow_path_waits_for_peer_recalls() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (parent_pin, parent_id) = create_ext4_file(dir.path(), "dirwrite_slow_parent.bin", 4096);
    let (victim_pin, victim_id) = create_ext4_file(dir.path(), "dirwrite_slow_victim.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());
    let (s1, s2) = (SessionId(87), SessionId(88));
    subscribe_with_window(&handle, s1, default_window()).await;
    subscribe_with_window(&handle, s2, default_window()).await;

    for (s, nid, id, pin) in [
        (s1, 860, parent_id, &parent_pin),
        (s1, 861, victim_id, &victim_pin),
        (s2, 870, parent_id, &parent_pin),
        (s2, 871, victim_id, &victim_pin),
    ] {
        assert!(must(
            handle
                .acquire_and_record_delegation(deleg_attr_req(s, id, nid, pin))
                .await,
            "acquire deleg",
        ));
    }

    let h_slow = handle.clone();
    let slow_task = tokio::spawn(async move {
        h_slow
            .begin_own_dir_write(s1, parent_id, Some((victim_id, false)))
            .await
    });
    let (mut parent_recall, mut victim_recall) = (None, None);
    for _ in 0..2 {
        match recv_notice(&mut notices).await {
            NoticeEvent::Recall {
                session,
                recall_id,
                node_id,
                covers,
            } => {
                assert_eq!((session, covers), (s2, Grants::ATTRIBUTES));
                match node_id {
                    870 => parent_recall = Some(recall_id),
                    871 => victim_recall = Some(recall_id),
                    other => panic!("unexpected recall node_id {other}"),
                }
            }
            other @ NoticeEvent::WindowRecall { .. } => panic!("unexpected {other:?}"),
        }
    }
    assert!(notices.try_recv().is_err());

    must(
        handle
            .recalled(s2, must_some(parent_recall, "parent recall"))
            .await,
        "ack s2 parent recall",
    );
    assert_eq!(must(handle.stats().await, "stats barrier").open_recalls, 1);
    assert!(!slow_task.is_finished());

    must(
        handle
            .recalled(s2, must_some(victim_recall, "victim recall"))
            .await,
        "ack s2 victim recall",
    );
    let slow_guard = must(
        must(slow_task.await, "join slow dir write"),
        "slow path completes after s2 acks",
    );
    assert_eq!(
        slow_guard.dropped_grants(),
        (Grants::ATTRIBUTES, Some(Grants::ATTRIBUTES))
    );
    slow_guard.commit();
    assert_eq!(must(handle.stats().await, "stats barrier").open_recalls, 0);
    assert!(notices.try_recv().is_err());
    must(runner.stop().await, "stop runner");
}

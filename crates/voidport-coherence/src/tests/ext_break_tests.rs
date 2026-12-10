// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::OpenOptions;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::OFlags;
use tempfile::TempDir;
use tokio::sync::mpsc;
use voidport_host::{HostIdentity, LeaseKind};
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::tests::{
    NoticeEvent, create_ext4_file, default_window, must, must_some, open_req, recv_notice,
    start_harness, subscribe_with_window,
};
use crate::{
    CoherenceConfig, CoherenceHandle, Coverage, Delivery, DirectMode, LeaseSnapshot, Pages,
    PeerCoherence, SessionId,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn external_host_writer_breaks_ext4_read_lease_via_sigrtmin() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let path = dir.path().join("ext_break.bin");
    let (pinned, identity) = create_ext4_file(dir.path(), "ext_break.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(81);
    subscribe_with_window(&handle, sess, default_window()).await;

    let opened = must(
        handle
            .open_file(open_req(
                sess,
                identity,
                801,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "acquire read lease",
    );
    assert_eq!(opened.pages, Pages::Taken);
    assert_eq!(
        must(handle.lease_snapshot(sess, identity).await, "snap"),
        LeaseSnapshot::Held {
            kind: LeaseKind::Read,
            covered: false
        }
    );

    let writer_path = path.clone();
    let writer_task =
        tokio::task::spawn_blocking(move || OpenOptions::new().write(true).open(&writer_path));

    match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } => {
            assert_eq!((session, node_id, covers), (sess, 801, Grants::PAGES));
            must(handle.recalled(sess, recall_id).await, "ack external break");
        }
        other @ NoticeEvent::WindowRecall { .. } => {
            panic!("expected Recall(PAGES) on external writer break, got {other:?}")
        }
    }

    let writer_file = must(
        must(writer_task.await, "join external writer"),
        "external write ok",
    );
    drop(writer_file);

    must(
        handle.close_handle(sess, identity, true).await,
        "close handle",
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lapsed_session_recovers_on_resubscribe() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "resub.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(91), SessionId(92));
    let short_window = must_some(
        Window::new(Duration::from_millis(60), Duration::from_millis(30)),
        "short",
    );
    subscribe_with_window(&handle, sess_a, short_window).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let oa = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                901,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "A read lease",
    );
    assert_eq!(oa.pages, Pages::Taken);

    let (h_b, pin_b) = (handle.clone(), pinned.clone());
    let open_b = tokio::spawn(async move {
        h_b.open_file(open_req(
            sess_b,
            identity,
            902,
            Coverage::HostLease,
            &pin_b,
            OFlags::RDWR,
        ))
        .await
    });
    let _notice = recv_notice(&mut notices).await;
    let ob = must(must(open_b.await, "join B"), "B write lease");
    assert_eq!(ob.pages, Pages::Taken);
    assert_eq!(
        must(handle.delivery(sess_a).await, "A lapsed"),
        Delivery::Impossible
    );

    must(handle.subscribe(sess_a).await, "resubscribe recovers A");
    assert_eq!(
        must(handle.delivery(sess_a).await, "A recovered"),
        Delivery::Possible
    );
    must(runner.stop().await, "stop runner");
}

struct MockPeerBridge {
    peer: CoherenceHandle,
    tx: mpsc::UnboundedSender<(HostIdentity, LeaseKind)>,
}

impl PeerCoherence for MockPeerBridge {
    fn request_give_way(&self, file: HostIdentity, kind: LeaseKind) {
        if self.tx.send((file, kind)).is_err() {
            tracing::trace!("mock peer bridge receiver dropped");
        }
        self.peer.give_way_external(file, kind);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_give_way_unblocks_write_lease_via_inotify() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "peer_give_way_write.bin", 4096);
    let (handle_a, runner_a, _notices_a, _dax_a, _dax_rx_a) =
        start_harness(CoherenceConfig::default());
    let (handle_b, runner_b, _notices_b, _dax_b, _dax_rx_b) =
        start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(101), SessionId(102));
    subscribe_with_window(&handle_b, sess_b, default_window()).await;

    let open_a = must(
        handle_a
            .open_file(open_req(
                sess_a,
                identity,
                1001,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "actor A opens unleased rdonly",
    );
    assert_eq!(open_a.pages, Pages::Uncached);
    assert_eq!(
        must(handle_a.lease_snapshot(sess_a, identity).await, "snap A"),
        LeaseSnapshot::Open
    );

    handle_a.give_way_external(identity, LeaseKind::Read);
    assert!(
        must(
            handle_a
                .try_acquire_io(sess_a, identity, false, false, DirectMode::Any)
                .await,
            "rdonly unleased fd stays open on read give_way",
        )
        .is_some()
    );

    let open_b = must(
        handle_b
            .open_file(open_req(
                sess_b,
                identity,
                1002,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "actor B initial open blocked by actor A",
    );
    assert_eq!(open_b.pages, Pages::Uncached);
    assert_eq!(
        must(handle_b.lease_snapshot(sess_b, identity).await, "snap B"),
        LeaseSnapshot::Open
    );

    let (gw_tx, mut gw_rx) = mpsc::unbounded_channel();
    handle_b.attach_peer_coherence(Arc::new(MockPeerBridge {
        peer: handle_a.clone(),
        tx: gw_tx,
    }));

    let guard = must(
        handle_b
            .acquire_io(sess_b, identity, false, true, DirectMode::Any)
            .await,
        "actor B page fill wakes via inotify and takes write lease",
    );
    drop(guard);

    let (gw_file, gw_kind) = must_some(gw_rx.recv().await, "peer give_way notification");
    assert_eq!((gw_file, gw_kind), (identity, LeaseKind::Write));
    assert_eq!(
        must(
            handle_b.lease_snapshot(sess_b, identity).await,
            "snap B held"
        ),
        LeaseSnapshot::Held {
            kind: LeaseKind::Write,
            covered: false,
        }
    );

    let open_b_taken = must(
        handle_b
            .open_file(open_req(
                sess_b,
                identity,
                1002,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "actor B open sees Taken on held write lease",
    );
    assert_eq!(open_b_taken.pages, Pages::Taken);

    must(runner_a.stop().await, "stop runner A");
    must(runner_b.stop().await, "stop runner B");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_give_way_unblocks_read_lease_from_peer_writer() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "peer_give_way_read.bin", 4096);
    let (handle_a, runner_a, _notices_a, _dax_a, _dax_rx_a) =
        start_harness(CoherenceConfig::default());
    let (handle_b, runner_b, _notices_b, _dax_b, _dax_rx_b) =
        start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(111), SessionId(112));
    subscribe_with_window(&handle_b, sess_b, default_window()).await;

    let (gw_tx, mut gw_rx) = mpsc::unbounded_channel();
    handle_b.attach_peer_coherence(Arc::new(MockPeerBridge {
        peer: handle_a.clone(),
        tx: gw_tx,
    }));

    let open_a = must(
        handle_a
            .open_file(open_req(
                sess_a,
                identity,
                1101,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "actor A opens unleased rdwr",
    );
    assert_eq!(open_a.pages, Pages::Uncached);

    let open_b = must(
        handle_b
            .open_file(open_req(
                sess_b,
                identity,
                1102,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "actor B initial rdonly open triggers peer give_way",
    );
    assert_eq!(open_b.pages, Pages::Uncached);

    let (gw_file, gw_kind) = must_some(gw_rx.recv().await, "peer give_way notification");
    assert_eq!((gw_file, gw_kind), (identity, LeaseKind::Read));

    let guard = must(
        handle_b
            .acquire_io(sess_b, identity, false, true, DirectMode::Any)
            .await,
        "actor B page fill acquires read lease after actor A gives way",
    );
    drop(guard);
    assert_eq!(
        must(
            handle_b.lease_snapshot(sess_b, identity).await,
            "snap B held read"
        ),
        LeaseSnapshot::Held {
            kind: LeaseKind::Read,
            covered: false,
        }
    );

    let open_b_taken = must(
        handle_b
            .open_file(open_req(
                sess_b,
                identity,
                1102,
                Coverage::HostLease,
                &pinned,
                OFlags::RDONLY,
            ))
            .await,
        "actor B open sees Taken on held read lease",
    );
    assert_eq!(open_b_taken.pages, Pages::Taken);

    must(runner_a.stop().await, "stop runner A");
    must(runner_b.stop().await, "stop runner B");
}

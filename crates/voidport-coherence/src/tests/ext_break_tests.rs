// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::OpenOptions;
use std::time::Duration;

use rustix::fs::OFlags;
use tempfile::TempDir;
use voidport_host::LeaseKind;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::tests::{
    NoticeEvent, create_ext4_file, default_window, must, must_some, open_req, recv_notice,
    start_harness, subscribe_with_window,
};
use crate::{CoherenceConfig, Coverage, Delivery, LeaseSnapshot, Pages, SessionId};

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

// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::TempDir;
use tokio::sync::{Notify, mpsc, watch};
use voidport_actor::{IoPool, spawn_actor};
use voidport_host::closes::read_inotify_fd;
use voidport_host::{
    Breaks, Closed, Closes, FileOffset, HostIdentity, LeaseKind, open_without_waiting, pwrite,
    reopen,
};
use voidport_proto::ops::dax::WindowAccess;

use crate::actor::{BridgePhase, CoherenceActor, ShardWiring};
use crate::dax::host_page_size;
use crate::msg::{BridgeReadyInfo, CoherenceMsg};
use crate::shard::{CoherenceCoordActor, WatchCmd};
use crate::tests::{
    DaxReqSpec, NoticeEvent, TestSink, create_ext4_file, default_window, must, must_some, open_req,
    page_size, recv_notice,
};
use crate::{
    ChannelId, CoherenceError, Coverage, DaxWindowBackend, DirectMode, LeaseSnapshot, Pages,
    SessionId,
};

struct GatedUnmapDax {
    unmap_entered: Notify,
    unmap_release: Notify,
    gate_unmap: bool,
    unmap_count: AtomicUsize,
}

impl GatedUnmapDax {
    fn new(gate_unmap: bool) -> Arc<Self> {
        Arc::new(Self {
            unmap_entered: Notify::new(),
            unmap_release: Notify::new(),
            gate_unmap,
            unmap_count: AtomicUsize::new(0),
        })
    }
}

impl DaxWindowBackend for GatedUnmapDax {
    fn map_region<'a>(
        &'a self,
        _channel: ChannelId,
        _shm_offset: u64,
        _len: u64,
        _fd: BorrowedFd<'a>,
        _file_offset: u64,
        _writable: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn unmap_region(
        &self,
        _channel: ChannelId,
        _shm_offset: u64,
        _len: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>> {
        Box::pin(async move {
            if self.gate_unmap {
                let release = self.unmap_release.notified();
                tokio::pin!(release);
                let ready = release.as_mut().enable();
                self.unmap_entered.notify_waiters();
                if !ready {
                    release.await;
                }
            } else {
                self.unmap_entered.notify_waiters();
            }
            assert_ne!(self.unmap_count.fetch_add(1, Ordering::AcqRel), usize::MAX);
            Ok(())
        })
    }
}

fn new_single_shard_actor_with_dax(
    io_pool: IoPool,
    dax: Arc<GatedUnmapDax>,
) -> (
    CoherenceActor<Arc<TestSink>, GatedUnmapDax>,
    mpsc::UnboundedReceiver<NoticeEvent>,
    voidport_actor::ActorRunner,
) {
    let (sink, notices) = TestSink::new();
    let (mapped_tx, _mapped_rx) = watch::channel(Arc::new(HashSet::new()));
    let (coord, coord_runner) = spawn_actor(CoherenceCoordActor::new(mapped_tx));
    let (fd_reg_tx, _fd_reg_rx) = mpsc::unbounded_channel();
    let actor = CoherenceActor::new(
        ShardWiring {
            shard_id: 0,
            shard_count: NonZeroUsize::MIN,
            coord,
            fd_reg_tx,
            page_size: must(host_page_size(), "page size"),
            fd_released: None,
        },
        sink,
        dax,
        io_pool,
    );
    (actor, notices, coord_runner)
}

fn new_single_shard_actor_with_notices(
    io_pool: IoPool,
) -> (
    CoherenceActor<Arc<TestSink>, GatedUnmapDax>,
    mpsc::UnboundedReceiver<NoticeEvent>,
    voidport_actor::ActorRunner,
) {
    new_single_shard_actor_with_dax(io_pool, GatedUnmapDax::new(false))
}

struct PendingWatchGiveUpFixture {
    _dir: TempDir,
    _breaks: Breaks,
    pinned: Arc<OwnedFd>,
    key: (SessionId, HostIdentity),
    handle: voidport_actor::ActorHandle<CoherenceMsg>,
    runner: voidport_actor::ActorRunner,
    coord_runner: voidport_actor::ActorRunner,
    notices: mpsc::UnboundedReceiver<NoticeEvent>,
    ack_task: tokio::task::JoinHandle<Result<(), voidport_actor::ActorError>>,
    watch_pin: Arc<OwnedFd>,
    watch_kind: LeaseKind,
    watch_reply: tokio::sync::oneshot::Sender<Result<voidport_host::WatchId, Errno>>,
    _watch_rx: mpsc::UnboundedReceiver<WatchCmd>,
}

async fn open_leased_ro_and_break(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    notices: &mut mpsc::UnboundedReceiver<NoticeEvent>,
    session: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
) -> u64 {
    grant_test_window(handle, session).await;
    let opened =
        open_host_lease_file(handle, session, identity, node_id, pinned, OFlags::RDONLY).await;
    assert_eq!(opened.pages, Pages::Taken);
    assert_eq!(
        open_without_waiting(pinned.as_fd(), OFlags::RDWR).err(),
        Some(Errno::WOULDBLOCK)
    );
    must(
        handle.send(CoherenceMsg::HostBreakUnknown),
        "trigger break check",
    );
    match recv_notice(notices).await {
        NoticeEvent::Recall {
            session: s,
            recall_id,
            ..
        } => {
            assert_eq!(s, session);
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    }
}

async fn setup_pending_watch_give_up(
    file_name: &str,
    session: SessionId,
    node_id: u64,
) -> PendingWatchGiveUpFixture {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), file_name, 4096);
    let breaks = must(Breaks::install(), "install breaks");
    let io_pool = must(IoPool::new(), "io pool");
    let (watch_tx, mut watch_rx) = mpsc::unbounded_channel();
    let (mut actor, mut notices, coord_runner) =
        new_single_shard_actor_with_notices(io_pool.clone());
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: false,
        host_supports_deleg: false,
    });
    must(
        actor.recalls.subscribe(session, None, &actor.sink),
        "subscribe",
    );

    let key = (session, identity);
    let (handle, runner) = spawn_actor(actor);
    let recall_id =
        open_leased_ro_and_break(&handle, &mut notices, session, identity, node_id, &pinned).await;

    let h_ack = handle.clone();
    let ack_task = tokio::spawn(async move {
        h_ack
            .ask(|reply| CoherenceMsg::AcknowledgeRecall(session, recall_id, reply))
            .await
    });
    let cmd = must_some(watch_rx.recv().await, "watch_rx closed");
    let (watch_pin, watch_kind, watch_reply) = match cmd {
        WatchCmd::Add {
            pin, kind, reply, ..
        } => (pin, kind, reply),
        WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
    };

    assert_eq!(lease_snapshot(&handle, key).await, LeaseSnapshot::Waiting);
    io_pool.flush_closes().await;
    assert_eq!(
        open_without_waiting(pinned.as_fd(), OFlags::RDWR).err(),
        Some(Errno::WOULDBLOCK),
        "kernel lease must remain held until inotify watch installation finishes"
    );

    PendingWatchGiveUpFixture {
        _dir: dir,
        _breaks: breaks,
        pinned,
        key,
        handle,
        runner,
        coord_runner,
        notices,
        ack_task,
        watch_pin,
        watch_kind,
        watch_reply,
        _watch_rx: watch_rx,
    }
}

fn spawn_inotify_reader(
    closes: &Closes,
) -> (mpsc::UnboundedReceiver<Closed>, tokio::task::JoinHandle<()>) {
    let inotify_fd = must(closes.clone_fd(), "clone inotify fd");
    let (events_tx, events_rx) = mpsc::unbounded_channel();
    let reader = tokio::spawn(async move {
        let res = read_inotify_fd(inotify_fd, |ev| {
            if events_tx.send(ev).is_err() {
                tracing::trace!("test inotify events receiver dropped");
            }
        })
        .await;
        if let Err(err) = res {
            tracing::trace!(%err, "test inotify reader stopped");
        }
    });
    (events_rx, reader)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn teardown_lease_defers_unlock_until_watch_installed_and_recovers_stale_pages() {
    let mut fx = setup_pending_watch_give_up("watch_defer_recover.bin", SessionId(360), 3601).await;

    let writer_pin = Arc::clone(&fx.pinned);
    let writer_task = tokio::task::spawn_blocking(move || {
        let writer_fd = must(
            reopen(writer_pin.as_fd(), OFlags::RDWR | OFlags::TRUNC),
            "external writer reopen",
        );
        assert_eq!(
            must(
                pwrite(writer_fd.as_fd(), b"updated", FileOffset::ZERO),
                "external write",
            ),
            7
        );
    });

    let mut closes = must(Closes::new(), "closes");
    let watch_id = must(
        closes.watch(fx.watch_pin.as_fd(), fx.watch_kind),
        "install kernel inotify watch",
    );

    must(fx.watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");

    must(must(fx.ack_task.await, "join ack"), "ack ask");
    must(writer_task.await, "external writer unblocks and closes");

    let (mut events_rx, inotify_reader) = spawn_inotify_reader(&closes);
    let events = must_some(events_rx.recv().await, "inotify events channel closed");
    assert!(events.closed.contains(&watch_id));
    must(
        fx.handle.send(CoherenceMsg::InotifyEvents(events)),
        "forward inotify event",
    );

    ack_recovered_stale_pages(&fx.handle, &mut fx.notices, fx.key, LeaseKind::Read).await;

    inotify_reader.abort();
    drop(closes);
    must(
        fx.handle
            .ask(|reply| CoherenceMsg::CloseHandle(fx.key, true, reply))
            .await,
        "close handle",
    );
    relinquish_and_stop(&fx.handle, &[fx.key.0], fx.runner, fx.coord_runner).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_watch_give_up_unlocks_promptly_on_breaks_lost_disconnect_and_stop() {
    {
        let fx =
            setup_pending_watch_give_up("watch_defer_breaks_lost.bin", SessionId(361), 3611).await;
        must(fx.handle.send(CoherenceMsg::BreaksLost), "send BreaksLost");
        must(must(fx.ack_task.await, "join ack"), "ack ask");
        let host_fd = must(
            open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR),
            "kernel lease unlocked after BreaksLost",
        );
        drop(host_fd);
        drop(fx.watch_reply);
        must(
            fx.handle.ask(CoherenceMsg::RecallAllForStop).await,
            "stop drain",
        );
        must(fx.runner.stop().await, "stop actor");
        must(fx.coord_runner.stop().await, "stop coord");
    }

    {
        let fx =
            setup_pending_watch_give_up("watch_defer_disconnect.bin", SessionId(362), 3621).await;
        must(
            fx.handle
                .ask(|reply| CoherenceMsg::SessionDisconnected(fx.key.0, reply))
                .await,
            "disconnect ask",
        );
        must(must(fx.ack_task.await, "join ack"), "ack ask");
        let host_fd = must(
            open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR),
            "kernel lease unlocked after disconnect",
        );
        drop(host_fd);
        drop(fx.watch_reply);
        must(
            fx.handle.ask(CoherenceMsg::RecallAllForStop).await,
            "stop drain",
        );
        must(fx.runner.stop().await, "stop actor");
        must(fx.coord_runner.stop().await, "stop coord");
    }

    {
        let fx = setup_pending_watch_give_up("watch_defer_stop.bin", SessionId(363), 3631).await;
        must(
            fx.handle.ask(CoherenceMsg::RecallAllForStop).await,
            "stop ask",
        );
        must(must(fx.ack_task.await, "join ack"), "ack ask");
        let host_fd = must(
            open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR),
            "kernel lease unlocked after RecallAllForStop",
        );
        drop(host_fd);
        drop(fx.watch_reply);
        must(fx.runner.stop().await, "stop actor");
        must(fx.coord_runner.stop().await, "stop coord");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_watch_give_up_unlocks_on_close_handle() {
    let fx =
        setup_pending_watch_give_up("watch_defer_close_handle.bin", SessionId(364), 3641).await;
    must(
        fx.handle
            .ask(|reply| CoherenceMsg::CloseHandle(fx.key, true, reply))
            .await,
        "close handle",
    );
    must(must(fx.ack_task.await, "join ack"), "ack ask");
    let host_fd = must(
        open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR),
        "kernel lease unlocked after CloseHandle",
    );
    drop(host_fd);
    assert_eq!(
        lease_snapshot(&fx.handle, fx.key).await,
        LeaseSnapshot::Closed
    );
    drop(fx.watch_reply);
    must(
        fx.handle.ask(CoherenceMsg::RecallAllForStop).await,
        "stop drain",
    );
    must(fx.runner.stop().await, "stop actor");
    must(fx.coord_runner.stop().await, "stop coord");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_watch_give_up_unlocks_on_relinquish_session() {
    let fx = setup_pending_watch_give_up("watch_defer_relinquish.bin", SessionId(365), 3651).await;
    must(
        must(
            fx.handle
                .ask(|reply| CoherenceMsg::RelinquishSession(fx.key.0, reply))
                .await,
            "ask relinquish",
        ),
        "relinquish ok",
    );
    must(must(fx.ack_task.await, "join ack"), "ack ask");
    let host_fd = must(
        open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR),
        "kernel lease unlocked after RelinquishSession",
    );
    drop(host_fd);
    drop(fx.watch_reply);
    must(
        fx.handle.ask(CoherenceMsg::RecallAllForStop).await,
        "stop drain",
    );
    must(fx.runner.stop().await, "stop actor");
    must(fx.coord_runner.stop().await, "stop coord");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_watch_give_up_unlocks_on_inotify_lost() {
    let fx =
        setup_pending_watch_give_up("watch_defer_inotify_lost.bin", SessionId(366), 3661).await;
    must(
        fx.handle.send(CoherenceMsg::InotifyLost),
        "send InotifyLost",
    );
    must(must(fx.ack_task.await, "join ack"), "ack ask");
    let host_fd = must(
        open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR),
        "kernel lease unlocked after InotifyLost",
    );
    drop(host_fd);
    let io_res = must(
        fx.handle
            .ask(|reply| CoherenceMsg::AcquireIo(fx.key, true, false, DirectMode::Buffered, reply))
            .await,
        "ask cached io after InotifyLost",
    );
    assert_eq!(io_res.err(), Some(CoherenceError::Errno(Errno::IO)));
    drop(fx.watch_reply);
    must(
        fx.handle.ask(CoherenceMsg::RecallAllForStop).await,
        "stop drain",
    );
    must(fx.runner.stop().await, "stop actor");
    must(fx.coord_runner.stop().await, "stop coord");
}

async fn grant_test_window(handle: &voidport_actor::ActorHandle<CoherenceMsg>, session: SessionId) {
    assert!(
        must(
            must(
                handle
                    .ask(|reply| CoherenceMsg::GrantWindow(session, Some(default_window()), reply))
                    .await,
                "grant window",
            ),
            "grant ok",
        )
        .0
        .is_some()
    );
}

async fn ack_recovered_stale_pages(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    notices: &mut mpsc::UnboundedReceiver<NoticeEvent>,
    key: (SessionId, HostIdentity),
    expected_kind: LeaseKind,
) {
    let stale_recall_id = match recv_notice(notices).await {
        NoticeEvent::Recall {
            session, recall_id, ..
        } => {
            assert_eq!(session, key.0);
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    };
    must(
        handle
            .ask(|reply| CoherenceMsg::AcknowledgeRecall(key.0, stale_recall_id, reply))
            .await,
        "ack StalePages recall",
    );
    assert_eq!(
        lease_snapshot(handle, key).await,
        LeaseSnapshot::Held {
            kind: expected_kind,
            covered: true,
        }
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_waiting_defers_while_watch_give_up_queued_and_recovers_on_release_done() {
    let mut fx =
        setup_pending_watch_give_up("watch_defer_retry_queued.bin", SessionId(367), 3671).await;
    must(
        fx.handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: Vec::new(),
            lost: Vec::new(),
            overflowed: true,
        })),
        "trigger overflow recovery while give-up is queued",
    );
    assert_eq!(
        lease_snapshot(&fx.handle, fx.key).await,
        LeaseSnapshot::Waiting
    );
    assert_eq!(
        open_without_waiting(fx.pinned.as_fd(), OFlags::RDWR).err(),
        Some(Errno::WOULDBLOCK)
    );

    let mut closes = must(Closes::new(), "closes");
    let watch_id = must(
        closes.watch(fx.watch_pin.as_fd(), fx.watch_kind),
        "install watch",
    );
    must(fx.watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");
    must(must(fx.ack_task.await, "join ack"), "ack ask");

    ack_recovered_stale_pages(&fx.handle, &mut fx.notices, fx.key, LeaseKind::Read).await;

    drop(closes);
    must(
        fx.handle
            .ask(|reply| CoherenceMsg::CloseHandle(fx.key, true, reply))
            .await,
        "close handle",
    );
    relinquish_and_stop(&fx.handle, &[fx.key.0], fx.runner, fx.coord_runner).await;
}

async fn relinquish_and_stop(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    sessions: &[SessionId],
    runner: voidport_actor::ActorRunner,
    coord_runner: voidport_actor::ActorRunner,
) {
    for &session in sessions {
        must(
            must(
                handle
                    .ask(|reply| CoherenceMsg::RelinquishSession(session, reply))
                    .await,
                "relinquish before stop",
            ),
            "relinquish ok",
        );
    }
    must(
        handle.ask(CoherenceMsg::RecallAllForStop).await,
        "stop drain",
    );
    must(runner.stop().await, "stop actor");
    must(coord_runner.stop().await, "stop coord");
}

async fn lease_snapshot(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    key: (SessionId, HostIdentity),
) -> LeaseSnapshot {
    must(
        handle
            .ask(|reply| CoherenceMsg::LeaseSnapshot(key, reply))
            .await,
        "lease snapshot",
    )
}

async fn open_host_lease_file(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    session: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
    flags: OFlags,
) -> crate::OpenedFile {
    must(
        must(
            handle
                .ask(|reply| {
                    CoherenceMsg::OpenFile(
                        open_req(
                            session,
                            identity,
                            node_id,
                            Coverage::HostLease,
                            pinned,
                            flags,
                        ),
                        reply,
                    )
                })
                .await,
            "open file ask",
        ),
        "open file ok",
    )
}

async fn give_way_ro_to_rw_writer(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    notices: &mut mpsc::UnboundedReceiver<NoticeEvent>,
    watch_rx: &mut mpsc::UnboundedReceiver<WatchCmd>,
    closes: &mut Closes,
    (sess_b, sess_a): (SessionId, SessionId),
    identity: HostIdentity,
    pinned: &Arc<OwnedFd>,
) -> voidport_host::WatchId {
    let opened_b =
        open_host_lease_file(handle, sess_b, identity, 3681, pinned, OFlags::RDONLY).await;
    assert_eq!(opened_b.pages, Pages::Taken);

    let h_open_a = handle.clone();
    let pin_a = Arc::clone(pinned);
    let open_a_task = tokio::spawn(async move {
        open_host_lease_file(&h_open_a, sess_a, identity, 3682, &pin_a, OFlags::RDWR).await
    });

    let recall_b = match recv_notice(notices).await {
        NoticeEvent::Recall {
            session, recall_id, ..
        } => {
            assert_eq!(session, sess_b);
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    };
    must(
        handle
            .ask(|reply| CoherenceMsg::AcknowledgeRecall(sess_b, recall_b, reply))
            .await,
        "ack sibling give-way recall for b",
    );
    let watch_id = match must_some(watch_rx.recv().await, "watch_rx for b") {
        WatchCmd::Add {
            pin, kind, reply, ..
        } => {
            let wid = must(closes.watch(pin.as_fd(), kind), "install watch for b");
            must(reply.send(Ok(wid)), "complete watch for b");
            wid
        }
        WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
    };
    assert_eq!(must(open_a_task.await, "join open a").pages, Pages::Taken);
    assert_eq!(
        lease_snapshot(handle, (sess_b, identity)).await,
        LeaseSnapshot::Waiting
    );
    watch_id
}

async fn map_rw_dax_and_clear_linger(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    session: SessionId,
    identity: HostIdentity,
    node_id: u64,
    page: u64,
    prev: crate::recalls::WindowGrant,
) {
    let req = DaxReqSpec::simple(
        session,
        ChannelId(1),
        identity,
        node_id,
        0,
        page,
        WindowAccess::ReadWrite,
    );
    must(
        must(
            handle
                .ask(|reply| CoherenceMsg::MapWindow(req, reply))
                .await,
            "ask map writable dax",
        ),
        "map writable dax ok",
    );
    must(
        handle
            .ask(|reply| CoherenceMsg::RestoreWindowGrant(session, prev, reply))
            .await,
        "clear linger window",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retry_waiting_defers_while_dax_write_give_up_pending_after_disconnect() {
    let (dir, page) = (must(TempDir::new(), "tempdir on ext4"), page_size());
    let file_size = must(usize::try_from(page), "page size fits usize");
    let (pinned, identity) = create_ext4_file(dir.path(), "dax_disconnect_defer.bin", file_size);
    let (breaks, io_pool) = (
        must(Breaks::install(), "install breaks"),
        must(IoPool::new(), "io pool"),
    );
    let dax = GatedUnmapDax::new(true);
    let (watch_tx, mut watch_rx) = mpsc::unbounded_channel();
    let (mut actor, mut notices, coord_runner) =
        new_single_shard_actor_with_dax(io_pool, Arc::clone(&dax));
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: false,
        host_supports_deleg: false,
    });
    let (sess_a, sess_b) = (SessionId(368), SessionId(3680));
    let (key_a, key_b) = ((sess_a, identity), (sess_b, identity));
    for sess in [sess_a, sess_b] {
        must(
            actor.recalls.subscribe(sess, None, &actor.sink),
            "subscribe",
        );
    }

    let (handle, runner) = spawn_actor(actor);
    let prev_a = must(
        must(
            handle
                .ask(|reply| CoherenceMsg::GrantWindow(sess_a, Some(default_window()), reply))
                .await,
            "grant window a",
        ),
        "grant a ok",
    )
    .1;
    grant_test_window(&handle, sess_b).await;

    let mut closes = must(Closes::new(), "closes");
    let watch_id = give_way_ro_to_rw_writer(
        &handle,
        &mut notices,
        &mut watch_rx,
        &mut closes,
        (sess_b, sess_a),
        identity,
        &pinned,
    )
    .await;

    map_rw_dax_and_clear_linger(&handle, sess_a, identity, 3682, page, prev_a).await;

    let unmap_entered = dax.unmap_entered.notified();
    tokio::pin!(unmap_entered);
    assert!(!unmap_entered.as_mut().enable());

    let h_disc = handle.clone();
    let disc_task = tokio::spawn(async move {
        h_disc
            .ask(|reply| CoherenceMsg::SessionDisconnected(sess_a, reply))
            .await
    });
    unmap_entered.await;

    assert_eq!(
        open_without_waiting(pinned.as_fd(), OFlags::RDONLY).err(),
        Some(Errno::WOULDBLOCK)
    );
    must(
        handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: vec![watch_id],
            closed: Vec::new(),
            lost: Vec::new(),
            overflowed: false,
        })),
        "trigger recovery while disconnected sibling write give-up is parked behind DAX",
    );
    assert_eq!(lease_snapshot(&handle, key_b).await, LeaseSnapshot::Waiting);

    dax.unmap_release.notify_waiters();
    must(must(disc_task.await, "join disconnect a"), "disconnect a");
    ack_recovered_stale_pages(&handle, &mut notices, key_b, LeaseKind::Read).await;
    assert_eq!(lease_snapshot(&handle, key_a).await, LeaseSnapshot::Closed);

    drop((closes, breaks));
    must(
        handle
            .ask(|reply| CoherenceMsg::CloseHandle(key_b, true, reply))
            .await,
        "close b handle",
    );
    relinquish_and_stop(&handle, &[sess_b], runner, coord_runner).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cached_open_reuse_waits_for_pending_watch_give_up_and_recovers_on_release_done() {
    let mut fx =
        setup_pending_watch_give_up("watch_defer_reuse_open.bin", SessionId(3683), 3684).await;
    let sess_b = SessionId(3685);
    let key_b = (sess_b, fx.key.1);

    let unleased_b = open_host_lease_file(
        &fx.handle,
        sess_b,
        fx.key.1,
        3686,
        &fx.pinned,
        OFlags::RDONLY,
    )
    .await;
    assert_eq!(unleased_b.pages, Pages::Uncached);
    assert_eq!(lease_snapshot(&fx.handle, key_b).await, LeaseSnapshot::Open);

    must(
        must(
            fx.handle
                .ask(|reply| CoherenceMsg::Subscribe {
                    session: sess_b,
                    lapse_epoch: None,
                    reply,
                })
                .await,
            "subscribe b",
        ),
        "subscribe b ok",
    );
    grant_test_window(&fx.handle, sess_b).await;

    let mut reuse_fut = Box::pin(fx.handle.ask(|reply| {
        CoherenceMsg::OpenFile(
            open_req(
                sess_b,
                fx.key.1,
                3686,
                Coverage::HostLease,
                &fx.pinned,
                OFlags::RDONLY,
            ),
            reply,
        )
    }));
    tokio::select! {
        biased;
        res = &mut reuse_fut => panic!("cached open reuse completed while watch give-up pending: {res:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(lease_snapshot(&fx.handle, key_b).await, LeaseSnapshot::Open);
    tokio::select! {
        biased;
        res = &mut reuse_fut => panic!("cached open reuse completed before watch installed: {res:?}"),
        () = tokio::task::yield_now() => {}
    }

    let mut closes = must(Closes::new(), "closes");
    let watch_id = must(
        closes.watch(fx.watch_pin.as_fd(), fx.watch_kind),
        "install watch",
    );
    must(fx.watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");
    must(must(fx.ack_task.await, "join ack"), "ack ask");

    let reused = must(must(reuse_fut.await, "reuse open ask"), "reuse open ok");
    assert_eq!(reused.pages, Pages::Taken);
    assert_eq!(
        lease_snapshot(&fx.handle, key_b).await,
        LeaseSnapshot::Held {
            kind: LeaseKind::Read,
            covered: false,
        }
    );
    ack_recovered_stale_pages(&fx.handle, &mut fx.notices, fx.key, LeaseKind::Read).await;

    drop(closes);
    for (key, cached) in [(key_b, false), (key_b, true), (fx.key, true)] {
        must(
            fx.handle
                .ask(|reply| CoherenceMsg::CloseHandle(key, cached, reply))
                .await,
            "close handle",
        );
    }
    relinquish_and_stop(&fx.handle, &[sess_b, fx.key.0], fx.runner, fx.coord_runner).await;
}

async fn open_rw_with_writable_dax_and_break(
    handle: &voidport_actor::ActorHandle<CoherenceMsg>,
    notices: &mut mpsc::UnboundedReceiver<NoticeEvent>,
    session: SessionId,
    identity: HostIdentity,
    pinned: &Arc<OwnedFd>,
    page: u64,
) -> u64 {
    grant_test_window(handle, session).await;
    let opened = open_host_lease_file(handle, session, identity, 3691, pinned, OFlags::RDWR).await;
    assert_eq!(opened.pages, Pages::Taken);
    must(
        must(
            handle
                .ask(|reply| {
                    CoherenceMsg::MapWindow(
                        DaxReqSpec::simple(
                            session,
                            ChannelId(1),
                            identity,
                            3691,
                            0,
                            page,
                            WindowAccess::ReadWrite,
                        ),
                        reply,
                    )
                })
                .await,
            "ask map writable dax",
        ),
        "map writable dax ok",
    );
    assert_eq!(
        open_without_waiting(pinned.as_fd(), OFlags::RDONLY).err(),
        Some(Errno::WOULDBLOCK)
    );
    must(
        handle.send(CoherenceMsg::HostBreakUnknown),
        "trigger break check",
    );
    match recv_notice(notices).await {
        NoticeEvent::Recall {
            session: s,
            recall_id,
            ..
        } => {
            assert_eq!(s, session);
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deferred_write_give_up_behind_writable_dax_completes_ack_evict_accounting() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let page = page_size();
    let file_size = must(usize::try_from(page), "page size fits usize");
    let (pinned, identity) = create_ext4_file(dir.path(), "watch_defer_dax_evict.bin", file_size);
    let breaks = must(Breaks::install(), "install breaks");
    let io_pool = must(IoPool::new(), "io pool");
    let dax = GatedUnmapDax::new(true);
    let (watch_tx, mut watch_rx) = mpsc::unbounded_channel();
    let (mut actor, mut notices, coord_runner) =
        new_single_shard_actor_with_dax(io_pool.clone(), Arc::clone(&dax));
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: false,
        host_supports_deleg: false,
    });
    let session = SessionId(369);
    let key = (session, identity);
    must(
        actor.recalls.subscribe(session, None, &actor.sink),
        "subscribe",
    );

    let (handle, runner) = spawn_actor(actor);
    let recall_id = open_rw_with_writable_dax_and_break(
        &handle,
        &mut notices,
        session,
        identity,
        &pinned,
        page,
    )
    .await;

    let h_ack = handle.clone();
    let ack_task = tokio::spawn(async move {
        h_ack
            .ask(|reply| CoherenceMsg::AcknowledgeRecall(session, recall_id, reply))
            .await
    });
    let (watch_pin, watch_kind, watch_reply) = match must_some(watch_rx.recv().await, "watch_rx") {
        WatchCmd::Add {
            pin, kind, reply, ..
        } => (pin, kind, reply),
        WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
    };
    assert_eq!(lease_snapshot(&handle, key).await, LeaseSnapshot::Waiting);
    io_pool.flush_closes().await;
    assert_eq!(
        open_without_waiting(pinned.as_fd(), OFlags::RDONLY).err(),
        Some(Errno::WOULDBLOCK)
    );

    let unmap_entered = dax.unmap_entered.notified();
    tokio::pin!(unmap_entered);
    assert!(!unmap_entered.as_mut().enable());

    let mut closes = must(Closes::new(), "closes");
    let watch_id = must(closes.watch(watch_pin.as_fd(), watch_kind), "install watch");
    must(watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");

    unmap_entered.await;
    must(
        must(ack_task.await, "join ack"),
        "ack completes on DAX park",
    );
    assert_eq!(
        open_without_waiting(pinned.as_fd(), OFlags::RDONLY).err(),
        Some(Errno::WOULDBLOCK),
        "write lease must stay held while writable DAX unmap is still in flight"
    );

    dax.unmap_release.notify_waiters();
    must(
        handle.ask(CoherenceMsg::RecallAllForStop).await,
        "stop drains DAX unmap and pending write give-up",
    );
    assert_eq!(dax.unmap_count.load(Ordering::Acquire), 1);
    let host_fd = must(
        open_without_waiting(pinned.as_fd(), OFlags::RDONLY),
        "write lease unlocked once writable DAX unmap finished",
    );
    drop(host_fd);
    drop(closes);
    drop(breaks);
    must(runner.stop().await, "stop actor");
    must(coord_runner.stop().await, "stop coord");
}

struct ReadyWatchActor {
    _dir: TempDir,
    _breaks: Breaks,
    pinned: Arc<OwnedFd>,
    identity: HostIdentity,
    handle: voidport_actor::ActorHandle<CoherenceMsg>,
    runner: voidport_actor::ActorRunner,
    coord_runner: voidport_actor::ActorRunner,
    notices: mpsc::UnboundedReceiver<NoticeEvent>,
    watch_rx: mpsc::UnboundedReceiver<WatchCmd>,
}

fn spawn_ready_watch_actor(file_name: &str, subscribed: &[SessionId]) -> ReadyWatchActor {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), file_name, 4096);
    let breaks = must(Breaks::install(), "install breaks");
    let io_pool = must(IoPool::new(), "io pool");
    let (watch_tx, watch_rx) = mpsc::unbounded_channel();
    let (mut actor, notices, coord_runner) = new_single_shard_actor_with_notices(io_pool);
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: false,
        host_supports_deleg: false,
    });
    for &sess in subscribed {
        must(
            actor.recalls.subscribe(sess, None, &actor.sink),
            "subscribe",
        );
    }
    let (handle, runner) = spawn_actor(actor);
    ReadyWatchActor {
        _dir: dir,
        _breaks: breaks,
        pinned,
        identity,
        handle,
        runner,
        coord_runner,
        notices,
        watch_rx,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sibling_open_fd_with_direct_flip_parked_io_does_not_suppress_fresh_watch_recovery() {
    let (sess_a, sess_b) = (SessionId(370), SessionId(371));
    let mut fx = spawn_ready_watch_actor("sibling_direct_flip_parked_io.bin", &[sess_a]);
    let (key_a, key_b) = ((sess_a, fx.identity), (sess_b, fx.identity));
    grant_test_window(&fx.handle, sess_a).await;

    let host_blocker = must(reopen(fx.pinned.as_fd(), OFlags::RDWR), "host blocker");
    let open_a = open_host_lease_file(
        &fx.handle,
        sess_a,
        fx.identity,
        3701,
        &fx.pinned,
        OFlags::RDONLY,
    )
    .await;
    assert_eq!(open_a.pages, Pages::Uncached);
    let open_b = open_host_lease_file(
        &fx.handle,
        sess_b,
        fx.identity,
        3702,
        &fx.pinned,
        OFlags::RDONLY,
    )
    .await;
    assert_eq!(open_b.pages, Pages::Uncached);

    let buf_guard_b = must(
        must(
            fx.handle
                .ask(|reply| {
                    CoherenceMsg::AcquireIo(key_b, false, false, DirectMode::Buffered, reply)
                })
                .await,
            "acquire buffered io b",
        ),
        "buffered io b ok",
    );
    let mut direct_io_fut = Box::pin(
        fx.handle
            .ask(|reply| CoherenceMsg::AcquireIo(key_b, false, false, DirectMode::Direct, reply)),
    );
    tokio::select! {
        biased;
        res = &mut direct_io_fut => panic!("direct io b completed while buffered guard held: {res:?}"),
        () = tokio::task::yield_now() => {}
    }
    assert_eq!(lease_snapshot(&fx.handle, key_b).await, LeaseSnapshot::Open);

    let mut fill_fut = Box::pin(
        fx.handle
            .ask(|reply| CoherenceMsg::AcquireIo(key_a, false, true, DirectMode::Buffered, reply)),
    );
    tokio::select! {
        biased;
        res = &mut fill_fut => panic!("page fill completed while host blocker held: {res:?}"),
        () = tokio::task::yield_now() => {}
    }
    let (watch_pin, watch_kind, watch_reply) =
        match must_some(fx.watch_rx.recv().await, "watch_rx closed") {
            WatchCmd::Add {
                pin, kind, reply, ..
            } => (pin, kind, reply),
            WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
        };
    assert_eq!(
        lease_snapshot(&fx.handle, key_a).await,
        LeaseSnapshot::Waiting
    );

    drop(host_blocker);
    let mut closes = must(Closes::new(), "closes");
    let watch_id = must(
        closes.watch(watch_pin.as_fd(), watch_kind),
        "install kernel inotify watch",
    );
    must(watch_reply.send(Ok(watch_id)), "complete WatchCmd::Add");

    let fill_guard = must(must(fill_fut.await, "page fill ask"), "page fill ok");
    assert_eq!(
        lease_snapshot(&fx.handle, key_a).await,
        LeaseSnapshot::Held {
            kind: LeaseKind::Read,
            covered: false,
        }
    );
    drop(fill_guard);
    drop(buf_guard_b);
    let direct_guard_b = must(
        must(direct_io_fut.await, "direct io b ask"),
        "direct io b ok",
    );
    drop(direct_guard_b);
    drop(closes);
    for key in [key_b, key_a] {
        must(
            fx.handle
                .ask(|reply| CoherenceMsg::CloseHandle(key, false, reply))
                .await,
            "close handle",
        );
    }
    relinquish_and_stop(&fx.handle, &[sess_a], fx.runner, fx.coord_runner).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sibling_open_without_fd_parked_io_triggers_immediate_give_way_instead_of_watch_deferral() {
    let (sess_a, sess_b) = (SessionId(372), SessionId(373));
    let mut fx = spawn_ready_watch_actor("sibling_open_none_parked_io.bin", &[sess_a]);
    let (key_a, key_b) = ((sess_a, fx.identity), (sess_b, fx.identity));
    grant_test_window(&fx.handle, sess_a).await;

    let open_b = open_host_lease_file(
        &fx.handle,
        sess_b,
        fx.identity,
        3721,
        &fx.pinned,
        OFlags::RDWR,
    )
    .await;
    assert_eq!(open_b.pages, Pages::Uncached);
    let open_a = open_host_lease_file(
        &fx.handle,
        sess_a,
        fx.identity,
        3722,
        &fx.pinned,
        OFlags::RDWR,
    )
    .await;
    assert_eq!(open_a.pages, Pages::Taken);
    assert_eq!(lease_snapshot(&fx.handle, key_b).await, LeaseSnapshot::Open);

    let mut lock_fd_fut = Box::pin(
        fx.handle
            .ask(|reply| CoherenceMsg::AcquireLockFd(key_b, reply)),
    );
    tokio::select! {
        biased;
        res = &mut lock_fd_fut => panic!("acquire_lock_fd completed before sibling recall ack: {res:?}"),
        () = tokio::task::yield_now() => {}
    }

    let recall_a = match recv_notice(&mut fx.notices).await {
        NoticeEvent::Recall {
            session, recall_id, ..
        } => {
            assert_eq!(session, sess_a);
            recall_id
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    };
    let h_ack = fx.handle.clone();
    let ack_task = tokio::spawn(async move {
        h_ack
            .ask(|reply| CoherenceMsg::AcknowledgeRecall(sess_a, recall_a, reply))
            .await
    });
    let watch_reply = match must_some(fx.watch_rx.recv().await, "watch_rx closed") {
        WatchCmd::Add { reply, .. } => reply,
        WatchCmd::Remove { .. } => panic!("expected WatchCmd::Add"),
    };

    must(must(ack_task.await, "join ack"), "ack ask");
    let lock_guard_b = must(must(lock_fd_fut.await, "lock fd ask"), "lock fd ok");
    let host_fd = must(
        open_without_waiting(fx.pinned.as_fd(), OFlags::RDONLY),
        "write lease must unlock immediately for sibling parked_io instead of waiting on watch",
    );
    assert_eq!(
        lease_snapshot(&fx.handle, key_a).await,
        LeaseSnapshot::Waiting
    );
    assert_eq!(lease_snapshot(&fx.handle, key_b).await, LeaseSnapshot::Open);

    drop(host_fd);
    drop(lock_guard_b);
    drop(watch_reply);
    for (key, cached) in [(key_b, false), (key_a, true)] {
        must(
            fx.handle
                .ask(|reply| CoherenceMsg::CloseHandle(key, cached, reply))
                .await,
            "close handle",
        );
    }
    relinquish_and_stop(&fx.handle, &[sess_a], fx.runner, fx.coord_runner).await;
}

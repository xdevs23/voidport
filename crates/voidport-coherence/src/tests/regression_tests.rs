// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::TempDir;
use tokio::sync::{Notify, mpsc, watch};
use voidport_actor::{IoPool, spawn_actor};
use voidport_host::lock::{LockKind, LockRange, set as set_ofd_lock, test as test_ofd_lock};
use voidport_host::{Closed, Closes, FileOffset, HostIdentity, LeaseKind, pread, pwrite, reopen};
use voidport_proto::ops::dax::WindowAccess;

use crate::actor::{BridgePhase, CoherenceActor, ShardWiring};
use crate::dax::host_page_size;
use crate::lease::LeaseState;
use crate::msg::{BridgeReadyInfo, CoherenceMsg};
use crate::recalls::{OpenRecallError, RecallCovers, RecallSpec, RecallTarget, RecallsState};
use crate::shard::{CoherenceCoordActor, WatchCmd};
use crate::store::{DeferredFd, insert_session_map, put_map};
use crate::tests::{
    DaxReqSpec, NoticeEvent, TestSink, create_ext4_file, default_window, must, must_some, open_req,
    page_size, recv_notice, start_harness, subscribe_with_window,
};
use crate::{
    ChannelId, CoherenceConfig, CoherenceError, CoherenceHandle, Coverage, DaxWindowBackend,
    DirectMode, LeaseSnapshot, Pages, SessionId, spawn_coherence_actor,
};

struct GatedDaxBackend {
    map_entered: Notify,
    map_release: Notify,
    unmap_entered: Notify,
    unmap_release: Notify,
    gate_map: AtomicBool,
    gate_unmap: AtomicBool,
    fail_map: AtomicBool,
    fail_unmap: AtomicBool,
    unmap_count: AtomicUsize,
}

impl GatedDaxBackend {
    fn new(gate_map: bool, gate_unmap: bool) -> Arc<Self> {
        Arc::new(Self {
            map_entered: Notify::new(),
            map_release: Notify::new(),
            unmap_entered: Notify::new(),
            unmap_release: Notify::new(),
            gate_map: AtomicBool::new(gate_map),
            gate_unmap: AtomicBool::new(gate_unmap),
            fail_map: AtomicBool::new(false),
            fail_unmap: AtomicBool::new(false),
            unmap_count: AtomicUsize::new(0),
        })
    }
}

impl DaxWindowBackend for GatedDaxBackend {
    fn map_region<'a>(
        &'a self,
        _channel: ChannelId,
        _shm_offset: u64,
        _len: u64,
        _fd: BorrowedFd<'a>,
        _file_offset: u64,
        _writable: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + 'a>> {
        Box::pin(async move {
            if self.gate_map.load(Ordering::Acquire) {
                let release = self.map_release.notified();
                tokio::pin!(release);
                let ready = release.as_mut().enable();
                self.map_entered.notify_waiters();
                if !ready {
                    release.await;
                }
            } else {
                self.map_entered.notify_waiters();
            }
            if self.fail_map.load(Ordering::Acquire) {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        })
    }

    fn unmap_region(
        &self,
        _channel: ChannelId,
        _shm_offset: u64,
        _len: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), Errno>> + Send + '_>> {
        Box::pin(async move {
            if self.gate_unmap.load(Ordering::Acquire) {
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
            if self.fail_unmap.load(Ordering::Acquire) {
                Err(Errno::IO)
            } else {
                Ok(())
            }
        })
    }
}

async fn assert_uncached_pread(
    handle: &CoherenceHandle,
    session: SessionId,
    identity: HostIdentity,
    expected: &[u8; 11],
    label: &str,
) {
    let guard = must(
        tokio::time::timeout(
            Duration::from_secs(2),
            handle.acquire_io(session, identity, false, false, DirectMode::Buffered),
        )
        .await,
        label,
    );
    let guard = must(guard, label);
    let fd = must_some(guard.as_fd(), label);
    let mut buf = [0u8; 11];
    assert_eq!(must(pread(fd, &mut buf, FileOffset::ZERO), label), 11);
    assert_eq!(&buf, expected);
    drop(guard);
}

async fn open_rw_taken(
    handle: &CoherenceHandle,
    session: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
) {
    let opened = must(
        handle
            .open_file(open_req(
                session,
                identity,
                node_id,
                Coverage::HostLease,
                pinned,
                OFlags::RDWR,
            ))
            .await,
        "open RW",
    );
    assert_eq!(opened.pages, Pages::Taken);
}

async fn setup_ofd_locked_session(
    handle: &CoherenceHandle,
    session: SessionId,
    identity: HostIdentity,
    pinned: &Arc<OwnedFd>,
) -> crate::IoGuard {
    open_rw_taken(handle, session, identity, 3001, pinned).await;
    let lock_guard = must(
        handle.acquire_lock_fd(session, identity).await,
        "Process A acquire_lock_fd",
    );
    must(
        set_ofd_lock(
            must_some(lock_guard.as_fd(), "lock guard fd"),
            LockKind::Write,
            LockRange::whole_file(),
        ),
        "Process A F_OFD_SETLK(F_WRLCK)",
    );
    let write_guard = must(
        handle
            .acquire_io(session, identity, true, false, DirectMode::Buffered)
            .await,
        "Process A acquire_io",
    );
    assert_eq!(
        must(
            pwrite(
                must_some(write_guard.as_fd(), "write fd"),
                b"locked-by-A",
                FileOffset::ZERO,
            ),
            "write",
        ),
        11
    );
    drop(write_guard);
    lock_guard
}

fn host_open_and_verify(
    pinned: &Arc<OwnedFd>,
    expected: &'static [u8; 11],
) -> tokio::task::JoinHandle<OwnedFd> {
    let host_pin = Arc::clone(pinned);
    tokio::task::spawn_blocking(move || {
        let host_fd = must(reopen(host_pin.as_fd(), OFlags::RDWR), "host open O_RDWR");
        let mut buf = [0u8; 11];
        assert_eq!(
            must(
                pread(host_fd.as_fd(), &mut buf, FileOffset::ZERO),
                "host pread",
            ),
            11
        );
        assert_eq!(&buf, expected);
        host_fd
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ofd_lock_with_host_give_way_does_not_hang_concurrent_guest_pread() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "ofd_give_way.bin", 4096);
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let (sess_a, sess_b) = (SessionId(301), SessionId(302));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;
    let lock_guard = setup_ofd_locked_session(&handle, sess_a, identity, &pinned).await;
    let host_open = host_open_and_verify(&pinned, b"locked-by-A");

    match recv_notice(&mut notices).await {
        NoticeEvent::Recall {
            session, recall_id, ..
        } => {
            assert_eq!(session, sess_a);
            must(handle.recalled(session, recall_id).await, "ack recall");
        }
        other @ NoticeEvent::WindowRecall { .. } => panic!("expected Recall, got {other:?}"),
    }

    let host_fd = must(host_open.await, "join host open");
    assert_eq!(
        must(handle.lease_snapshot(sess_a, identity).await, "waiting"),
        LeaseSnapshot::Waiting
    );

    let open_b = must(
        handle
            .open_file(open_req(
                sess_a,
                identity,
                3001,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            ))
            .await,
        "Process B open_file",
    );
    assert_eq!(open_b.pages, Pages::Uncached);
    assert_uncached_pread(
        &handle,
        sess_a,
        identity,
        b"locked-by-A",
        "Process B pread while OFD lock and host fd held",
    )
    .await;

    let conflict = must(
        test_ofd_lock(host_fd.as_fd(), LockKind::Write, LockRange::whole_file()),
        "host F_OFD_GETLK sees Process A lock",
    );
    assert!(conflict.is_some());

    let open_sib = must(
        tokio::time::timeout(
            Duration::from_secs(2),
            handle.open_file(open_req(
                sess_b,
                identity,
                3002,
                Coverage::HostLease,
                &pinned,
                OFlags::RDWR,
            )),
        )
        .await,
        "sibling open with OFD-pinned fd",
    );
    assert_eq!(must(open_sib, "sibling open ok").pages, Pages::Uncached);
    assert_uncached_pread(
        &handle,
        sess_a,
        identity,
        b"locked-by-A",
        "Process B pread after sibling give-way",
    )
    .await;

    drop((host_fd, lock_guard));
    must(
        handle.close_handle(sess_b, identity, false).await,
        "close sibling",
    );
    must(
        handle.close_handle(sess_a, identity, false).await,
        "close Process B",
    );
    must(
        handle.close_handle(sess_a, identity, true).await,
        "close Process A",
    );
    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_truncate_recall_does_not_ping_pong_while_slot_is_unmapping() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_unmapping_no_pingpong.bin",
        must(usize::try_from(pg * 2), "size"),
    );
    let (sink, mut notices) = TestSink::new();
    let dax = GatedDaxBackend::new(false, true);
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), CoherenceConfig::default()),
        "spawn coherence actor",
    );

    let (sess, chan) = (SessionId(310), ChannelId(31));
    subscribe_with_window(&handle, sess, default_window()).await;
    open_rw_taken(&handle, sess, identity, 3101, &pinned).await;
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 3101,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    must(handle.map_window(req).await, "map window");

    let h_cut1 = handle.clone();
    let cut1 = tokio::spawn(async move { h_cut1.begin_cut(identity, 0).await });

    let recall_id = match recv_notice(&mut notices).await {
        NoticeEvent::WindowRecall {
            session, recall_id, ..
        } => {
            assert_eq!(session, sess);
            recall_id
        }
        other @ NoticeEvent::Recall { .. } => panic!("expected WindowRecall, got {other:?}"),
    };

    let unmap_entered = dax.unmap_entered.notified();
    must(handle.recalled(sess, recall_id).await, "ack window recall");
    unmap_entered.await;

    let h_cut2 = handle.clone();
    let cut2 = tokio::spawn(async move { h_cut2.begin_cut(identity, 0).await });

    let stats = must(handle.stats().await, "stats during unmap");
    assert_eq!(stats.open_recalls, 0);
    assert!(notices.try_recv().is_err());

    dax.unmap_release.notify_waiters();
    let g1 = must(must(cut1.await, "join cut1"), "cut1 ok");
    let g2 = must(must(cut2.await, "join cut2"), "cut2 ok");
    drop((g1, g2));

    must(handle.close_handle(sess, identity, true).await, "close");
    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_disconnected_session_does_not_reopen_recall_loop() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_disconnect_no_spin.bin",
        must(usize::try_from(pg * 2), "size"),
    );

    let (sink, mut notices) = TestSink::new();
    let dax = GatedDaxBackend::new(false, true);
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), CoherenceConfig::default()),
        "spawn coherence actor",
    );

    let (sess, chan) = (SessionId(321), ChannelId(32));
    subscribe_with_window(&handle, sess, default_window()).await;
    open_rw_taken(&handle, sess, identity, 3201, &pinned).await;
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 3201,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    must(handle.map_window(req).await, "map window");

    let unmap_entered = dax.unmap_entered.notified();
    let h_disc = handle.clone();
    let disc_task = tokio::spawn(async move { h_disc.session_disconnected(sess).await });
    unmap_entered.await;

    let h_cut = handle.clone();
    let cut_task = tokio::spawn(async move { h_cut.begin_cut(identity, 0).await });

    let stats = must(handle.stats().await, "stats while disconnected unmapping");
    assert_eq!(stats.open_recalls, 0);
    assert!(notices.try_recv().is_err());

    dax.unmap_release.notify_waiters();
    must(must(disc_task.await, "join disc"), "disconnect ok");
    let cut_guard = must(must(cut_task.await, "join cut"), "cut ok");
    drop(cut_guard);

    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_recall_rejects_disconnected_session_without_recreating_state() {
    struct CheckActor {
        recalls: RecallsState,
        sink: Arc<TestSink>,
        spec: RecallSpec,
    }

    impl voidport_actor::Actor for CheckActor {
        type Message = CoherenceMsg;

        fn handle(
            &mut self,
            msg: CoherenceMsg,
            ctx: &mut voidport_actor::ActorContext<CoherenceMsg>,
        ) -> impl Future<Output = voidport_actor::Control<CoherenceMsg>> + Send {
            if let CoherenceMsg::RecallAllForStop(reply) = msg {
                let res = self
                    .recalls
                    .open_recall(self.spec, &self.sink, ctx, ctx.weak_self());
                assert_eq!(res, Err(OpenRecallError::Disconnected));
                assert_eq!(self.recalls.total_open(), 0);
                reply.send(());
                return std::future::ready(voidport_actor::Control::Stop);
            }
            std::future::ready(voidport_actor::Control::Continue)
        }
    }

    let dir = must(TempDir::new(), "tempdir");
    let (_pinned, identity) = create_ext4_file(dir.path(), "recalls_disc.bin", 64);
    let (sink, mut notices) = TestSink::new();
    let sess = SessionId(325);
    let mut recalls = RecallsState::for_shard(0, NonZeroUsize::MIN);
    must(recalls.subscribe(sess, None, &sink), "subscribe");
    let (open, linger) = recalls.disconnect(sess);
    assert!(open.is_empty());
    assert!(linger.is_none());

    let (handle, runner) = spawn_actor(CheckActor {
        recalls,
        sink,
        spec: RecallSpec {
            session: sess,
            node_id: 1,
            covers: RecallCovers::WindowFrom(0),
            target: RecallTarget::Window(identity),
        },
    });
    must(
        handle.ask(CoherenceMsg::RecallAllForStop).await,
        "run check",
    );
    must(runner.join().await, "actor stops cleanly");
    assert!(notices.try_recv().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_forced_dax_unmap_still_advances_parked_cuts() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_forced_unmap_cut.bin",
        must(usize::try_from(pg * 2), "size"),
    );
    let (sink, mut notices) = TestSink::new();
    let dax = GatedDaxBackend::new(false, true);
    dax.fail_unmap.store(true, Ordering::Release);
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), CoherenceConfig::default()),
        "spawn coherence actor",
    );

    let (sess, chan) = (SessionId(330), ChannelId(33));
    subscribe_with_window(&handle, sess, default_window()).await;
    open_rw_taken(&handle, sess, identity, 3301, &pinned).await;
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 3301,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    must(handle.map_window(req).await, "map window");

    let h_cut = handle.clone();
    let cut_task = tokio::spawn(async move { h_cut.begin_cut(identity, 0).await });

    let recall = recv_notice(&mut notices).await;
    assert!(matches!(recall, NoticeEvent::WindowRecall { .. }));

    let unmap_entered = dax.unmap_entered.notified();
    let h_disc = handle.clone();
    let disc_task = tokio::spawn(async move { h_disc.session_disconnected(sess).await });
    unmap_entered.await;

    dax.unmap_release.notify_waiters();
    must(must(disc_task.await, "join disc"), "disconnect ok");

    let cut_guard = must(
        tokio::time::timeout(Duration::from_secs(2), cut_task).await,
        "parked cut must advance even when forced DAX unmap fails",
    );
    let cut_guard = must(must(cut_guard, "join cut"), "cut ok");
    drop(cut_guard);

    must(handle.recall_all_for_stop().await, "stop drain");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recall_all_for_stop_does_not_hang_on_stuck_dax_map_rpc() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_stuck_map_stop.bin",
        must(usize::try_from(pg * 2), "size"),
    );
    let (sink, mut notices) = TestSink::new();
    let dax = GatedDaxBackend::new(true, false);
    dax.fail_map.store(true, Ordering::Release);
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), CoherenceConfig::default()),
        "spawn coherence actor",
    );

    let (sess, chan) = (SessionId(340), ChannelId(34));
    subscribe_with_window(&handle, sess, default_window()).await;
    open_rw_taken(&handle, sess, identity, 3401, &pinned).await;

    let map_entered = dax.map_entered.notified();
    let h_map = handle.clone();
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 3401,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    let map_task = tokio::spawn(async move { h_map.map_window(req).await });
    map_entered.await;

    assert_eq!(must(handle.stats().await, "stats").dax_maps_in_flight, 1);

    let h_stop = handle.clone();
    let mut stop_task = Box::pin(tokio::spawn(
        async move { h_stop.recall_all_for_stop().await },
    ));

    let stop_done = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            tokio::select! {
                res = &mut stop_task => {
                    must(must(res, "join stop"), "recall_all_for_stop ok");
                    break;
                }
                notice = recv_notice(&mut notices) => {
                    let (NoticeEvent::Recall { session, recall_id, .. }
                    | NoticeEvent::WindowRecall { session, recall_id, .. }) = notice;
                    must(handle.recalled(session, recall_id).await, "ack recall");
                }
            }
        }
    })
    .await;
    must(
        stop_done,
        "recall_all_for_stop must not hang waiting on a stuck DAX map RPC",
    );

    dax.map_release.notify_waiters();
    assert_eq!(
        must(map_task.await, "join map"),
        Err(CoherenceError::Errno(Errno::IO))
    );
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dax_map_succeeding_during_stop_is_orphan_unmapped_before_runner_exits() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_orphan_unmap_on_stop.bin",
        must(usize::try_from(pg * 2), "size"),
    );
    let (sink, mut notices) = TestSink::new();
    let dax = GatedDaxBackend::new(true, false);
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), CoherenceConfig::default()),
        "spawn coherence actor",
    );

    let (sess, chan) = (SessionId(341), ChannelId(35));
    subscribe_with_window(&handle, sess, default_window()).await;
    open_rw_taken(&handle, sess, identity, 3411, &pinned).await;

    let map_entered = dax.map_entered.notified();
    let h_map = handle.clone();
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 3411,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    let map_task = tokio::spawn(async move { h_map.map_window(req).await });
    map_entered.await;

    let h_stop = handle.clone();
    let mut stop_task = Box::pin(tokio::spawn(
        async move { h_stop.recall_all_for_stop().await },
    ));
    let stop_done = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            tokio::select! {
                res = &mut stop_task => {
                    must(must(res, "join stop"), "recall_all_for_stop ok");
                    break;
                }
                notice = recv_notice(&mut notices) => {
                    let (NoticeEvent::Recall { session, recall_id, .. }
                    | NoticeEvent::WindowRecall { session, recall_id, .. }) = notice;
                    must(handle.recalled(session, recall_id).await, "ack recall");
                }
            }
        }
    })
    .await;
    must(stop_done, "recall_all_for_stop finishes promptly");

    let unmap_entered = dax.unmap_entered.notified();
    let runner_stop = tokio::spawn(async move { runner.stop().await });
    dax.map_release.notify_waiters();
    unmap_entered.await;
    must(
        must(
            tokio::time::timeout(Duration::from_secs(2), runner_stop).await,
            "runner.stop finishes after orphan unmap",
        ),
        "join runner stop",
    )
    .map_or_else(|e| panic!("runner stop failed: {e}"), |()| {});
    assert_eq!(dax.unmap_count.load(Ordering::Acquire), 1);
    assert!(matches!(
        must(map_task.await, "join map"),
        Err(CoherenceError::Stopping | CoherenceError::Actor(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn runner_stop_waits_for_in_flight_orphan_dax_unmap_after_recall_all_for_stop() {
    let pg = page_size();
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(
        dir.path(),
        "dax_orphan_unmap_wait_on_stop.bin",
        must(usize::try_from(pg * 2), "size"),
    );
    let (sink, mut notices) = TestSink::new();
    let dax = GatedDaxBackend::new(true, true);
    let (handle, runner) = must(
        spawn_coherence_actor(sink, Arc::clone(&dax), CoherenceConfig::default()),
        "spawn coherence actor",
    );

    let (sess, chan) = (SessionId(342), ChannelId(36));
    subscribe_with_window(&handle, sess, default_window()).await;
    open_rw_taken(&handle, sess, identity, 3412, &pinned).await;

    let map_entered = dax.map_entered.notified();
    let h_map = handle.clone();
    let req = DaxReqSpec {
        session: sess,
        channel: chan,
        identity,
        node_id: 3412,
        file_offset: 0,
        window_offset: 0,
        len: pg,
        access: WindowAccess::ReadWrite,
        handle_cached: true,
        fallback_fd: None,
    }
    .into_req();
    let map_task = tokio::spawn(async move { h_map.map_window(req).await });
    map_entered.await;

    let h_stop = handle.clone();
    let mut stop_task = Box::pin(tokio::spawn(
        async move { h_stop.recall_all_for_stop().await },
    ));
    let stop_done = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            tokio::select! {
                res = &mut stop_task => {
                    must(must(res, "join stop"), "recall_all_for_stop ok");
                    break;
                }
                notice = recv_notice(&mut notices) => {
                    let (NoticeEvent::Recall { session, recall_id, .. }
                    | NoticeEvent::WindowRecall { session, recall_id, .. }) = notice;
                    must(handle.recalled(session, recall_id).await, "ack recall");
                }
            }
        }
    })
    .await;
    must(stop_done, "recall_all_for_stop finishes promptly");

    let unmap_entered = dax.unmap_entered.notified();
    dax.map_release.notify_waiters();
    unmap_entered.await;
    assert_eq!(
        must(map_task.await, "join map"),
        Err(CoherenceError::Stopping)
    );

    let runner_stop = tokio::spawn(async move { runner.stop().await });
    assert_eq!(dax.unmap_count.load(Ordering::Acquire), 0);
    dax.unmap_release.notify_waiters();
    must(
        must(
            tokio::time::timeout(Duration::from_secs(2), runner_stop).await,
            "runner.stop finishes once gated orphan unmap completes",
        ),
        "join runner stop",
    )
    .map_or_else(|e| panic!("runner stop failed: {e}"), |()| {});
    assert_eq!(dax.unmap_count.load(Ordering::Acquire), 1);
}

fn new_single_shard_actor(
    io_pool: IoPool,
) -> (
    CoherenceActor<Arc<TestSink>, GatedDaxBackend>,
    voidport_actor::ActorRunner,
) {
    let (sink, _notices) = TestSink::new();
    let dax = GatedDaxBackend::new(false, false);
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
    (actor, coord_runner)
}

fn spawn_test_watch_router(
    mut closes: Closes,
) -> (mpsc::UnboundedSender<WatchCmd>, tokio::task::JoinHandle<()>) {
    let (watch_tx, mut watch_rx) = mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        while let Some(cmd) = watch_rx.recv().await {
            match cmd {
                WatchCmd::Add {
                    shard_id: _,
                    pin,
                    kind,
                    reply,
                } => {
                    let res = closes
                        .watch(pin.as_fd(), kind)
                        .map_err(|err| Errno::from_io_error(&err).unwrap_or(Errno::IO));
                    if reply.send(res).is_err()
                        && let Ok(wd) = res
                    {
                        closes.unwatch(wd, kind, None);
                    }
                }
                WatchCmd::Remove { watch, kind } => closes.unwatch(watch, kind, None),
            }
        }
    });
    (watch_tx, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncached_io_waits_for_acquiring_and_serves_waiting_only_when_host_blocked() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "acquiring_uncached.bin", 4096);
    let raw_fd = must(reopen(pinned.as_fd(), OFlags::RDWR), "open rw");
    let io_pool = must(IoPool::new(), "io pool");
    let shared_fd = DeferredFd::new(raw_fd, false, io_pool.clone(), None, None);
    let (watch_tx, _watch_rx) = mpsc::unbounded_channel();
    let (mut actor, coord_runner) = new_single_shard_actor(io_pool);
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: false,
        host_supports_deleg: false,
    });

    let sess = SessionId(345);
    let key = (sess, identity);
    must(
        actor.recalls.subscribe(sess, None, &actor.sink),
        "subscribe",
    );
    let entry = must(
        actor.leases.get_or_insert(key, 3451, Coverage::HostLease),
        "insert entry",
    );
    entry.handles = 1;
    entry.cached = 1;
    entry.state = LeaseState::Acquiring {
        op: 1,
        fd: Arc::clone(&shared_fd),
        registered_fd: None,
        access: OFlags::RDWR,
        kind: LeaseKind::Write,
        broken: false,
        needs_break_check: false,
        pending_open: None,
    };

    let (handle, runner) = spawn_actor(actor);
    assert!(
        must(
            must(
                handle
                    .ask(|reply| CoherenceMsg::GrantWindow(sess, Some(default_window()), reply))
                    .await,
                "grant window",
            ),
            "grant ok",
        )
        .0
        .is_some()
    );
    let guard = must(
        must(
            handle
                .ask(|reply| {
                    CoherenceMsg::TryAcquireIo(key, false, false, DirectMode::Buffered, reply)
                })
                .await,
            "ask try_acquire_io in Acquiring",
        ),
        "try_acquire_io ok",
    );
    assert!(
        guard.is_none(),
        "uncached IO must wait for in-flight Acquiring lease attempt to resolve"
    );
    must(runner.stop().await, "stop actor");
    must(coord_runner.stop().await, "stop coord");
    drop(shared_fd);
}

fn seed_waiting_watch_entry(
    actor: &mut CoherenceActor<Arc<TestSink>, GatedDaxBackend>,
    sess: SessionId,
    identity: HostIdentity,
    node_id: u64,
    pinned: &Arc<OwnedFd>,
    fd: Option<Arc<DeferredFd>>,
    watch: voidport_host::WatchId,
) {
    let entry = must(
        actor
            .leases
            .get_or_insert((sess, identity), node_id, Coverage::HostLease),
        "insert entry",
    );
    entry.handles = 1;
    entry.cached = 1;
    entry.pin = Some(Arc::clone(pinned));
    entry.state = LeaseState::Waiting {
        fd,
        access: OFlags::RDWR,
        failed: None,
        host_blocked: false,
    };
    put_map(&mut actor.leases.by_watch, watch, identity);
    put_map(
        &mut actor.leases.watch_of,
        identity,
        (watch, LeaseKind::Write),
    );
    must(
        insert_session_map(&mut actor.leases.watch_waiters, identity, sess),
        "insert watch waiter",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_inotify_watch_fails_waiting_entries_when_reinstall_impossible() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "lost_watch_fail.bin", 4096);
    let io_pool = must(IoPool::new(), "io pool");
    let (mut actor, coord_runner) = new_single_shard_actor(io_pool);
    actor.bridge = BridgePhase::Lost;

    let sess = SessionId(350);
    let key = (sess, identity);
    let mut tmp_closes = must(Closes::new(), "temp closes for real watch id");
    let watch_fail = must(tmp_closes.watch(pinned.as_fd(), LeaseKind::Write), "watch");
    seed_waiting_watch_entry(&mut actor, sess, identity, 3501, &pinned, None, watch_fail);

    let (handle, runner) = spawn_actor(actor);
    let h_io = handle.clone();
    let io_task = tokio::spawn(async move {
        h_io.ask(|reply| CoherenceMsg::AcquireIo(key, true, false, DirectMode::Buffered, reply))
            .await
    });

    must(
        handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: Vec::new(),
            lost: vec![watch_fail],
            overflowed: false,
        })),
        "send lost watch event",
    );

    let io_res = must(
        tokio::time::timeout(Duration::from_secs(2), io_task).await,
        "parked cached IO must fail when watch is lost and cannot be reinstalled",
    );
    assert_eq!(
        must(must(io_res, "join io"), "ask io").err(),
        Some(CoherenceError::Errno(Errno::IO))
    );
    drop(tmp_closes);
    must(runner.stop().await, "stop actor");
    must(coord_runner.stop().await, "stop coord");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lost_inotify_watch_reinstalls_and_recovers_waiting_entry() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let (pinned, identity) = create_ext4_file(dir.path(), "lost_watch_reinstall.bin", 4096);
    let host_blocker = must(reopen(pinned.as_fd(), OFlags::RDWR), "host blocker");
    let io_pool = must(IoPool::new(), "io pool");
    let raw_fd = must(reopen(pinned.as_fd(), OFlags::RDWR), "open rw");
    let shared_fd = DeferredFd::new(raw_fd, false, io_pool.clone(), None, None);
    let (mut actor, coord_runner) = new_single_shard_actor(io_pool);
    let mut closes = must(Closes::new(), "closes");
    let stale_watch = must(closes.watch(pinned.as_fd(), LeaseKind::Write), "watch");
    let (watch_tx, watch_task) = spawn_test_watch_router(closes);
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: false,
        host_supports_deleg: false,
    });
    let sess = SessionId(352);
    let key = (sess, identity);
    must(
        actor.recalls.subscribe(sess, None, &actor.sink),
        "subscribe",
    );
    seed_waiting_watch_entry(
        &mut actor,
        sess,
        identity,
        3521,
        &pinned,
        Some(shared_fd),
        stale_watch,
    );

    let (handle, runner) = spawn_actor(actor);
    assert!(
        must(
            must(
                handle
                    .ask(|reply| CoherenceMsg::GrantWindow(sess, Some(default_window()), reply))
                    .await,
                "grant window",
            ),
            "grant ok",
        )
        .0
        .is_some()
    );

    let mut io_task = Box::pin(
        handle.ask(|reply| CoherenceMsg::AcquireIo(key, true, false, DirectMode::Buffered, reply)),
    );
    tokio::select! {
        biased;
        res = &mut io_task => panic!("acquire_io completed while host blocker held: {res:?}"),
        () = tokio::task::yield_now() => {}
    }
    must(
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snap = must(
                    handle
                        .ask(|reply| CoherenceMsg::LeaseSnapshot(key, reply))
                        .await,
                    "sync after acquire_io parks",
                );
                if snap == LeaseSnapshot::Waiting {
                    break;
                }
                assert_eq!(snap, LeaseSnapshot::Acquiring);
                tokio::task::yield_now().await;
            }
        })
        .await,
        "entry must settle in Waiting while host blocker is open",
    );
    drop(host_blocker);

    must(
        handle.send(CoherenceMsg::InotifyEvents(Closed {
            changed: Vec::new(),
            closed: Vec::new(),
            lost: vec![stale_watch],
            overflowed: false,
        })),
        "send lost watch event",
    );
    let recovered = must(
        tokio::time::timeout(Duration::from_secs(2), io_task).await,
        "lost watch event must reinstall watch and recover waiting lease",
    );
    let guard = must(recovered, "ask io");
    assert!(guard.is_ok());
    drop(guard);
    must(runner.stop().await, "stop actor");
    must(watch_task.await, "stop watch task");
    must(coord_runner.stop().await, "stop coord");
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::TempDir;
use tokio::sync::{mpsc, watch};
use voidport_actor::{ActorHandle, ActorRunner, IoPool, spawn_actor};
use voidport_host::{Breaks, HostIdentity, LeaseKind, open_without_waiting};
use voidport_proto::ops::recall::Grants;

use crate::actor::{BridgePhase, CoherenceActor, ShardWiring};
use crate::actor_batch::batch_parallelism;
use crate::dax::host_page_size;
use crate::msg::{BridgeReadyInfo, CoherenceMsg};
use crate::shard::{CoherenceCoordActor, WatchCmd};
use crate::tests::{
    NoticeEvent, TestDaxBackend, TestSink, create_ext4_file, default_window, must, open_req,
    recv_notice, subscribe_with_window,
};
use crate::{
    CoherenceConfig, CoherenceHandle, CoherenceRunner, Coverage, LeaseSnapshot, Pages, SessionId,
    spawn_coherence_actor_with_pool,
};

fn bulk_file_count() -> usize {
    batch_parallelism(NonZeroUsize::MIN)
        .saturating_mul(4)
        .max(64)
}

fn node_id_for(idx: usize) -> u64 {
    must(u64::try_from(idx), "index fits u64") + 1
}

fn start_single_shard_with_pool(io_pool: IoPool) -> (CoherenceHandle, CoherenceRunner) {
    let (sink, notices) = TestSink::new();
    drop(notices);
    let (dax, dax_events) = TestDaxBackend::new();
    drop(dax_events);
    let config = CoherenceConfig {
        shard_count: Some(NonZeroUsize::MIN),
        ..CoherenceConfig::default()
    };
    must(
        spawn_coherence_actor_with_pool(io_pool, sink, dax, config, None),
        "coherence actor starts with pool",
    )
}

struct DirectShardFixture {
    handle: ActorHandle<CoherenceMsg>,
    runner: ActorRunner,
    coord_runner: ActorRunner,
    notices: mpsc::UnboundedReceiver<NoticeEvent>,
    watch_rx: mpsc::UnboundedReceiver<WatchCmd>,
}

fn spawn_ready_single_shard(io_pool: IoPool) -> DirectShardFixture {
    let (sink, notices) = TestSink::new();
    let (dax, dax_events) = TestDaxBackend::new();
    drop(dax_events);
    let (mapped_tx, mapped_rx) = watch::channel(Arc::new(HashSet::new()));
    drop(mapped_rx);
    let (coord, coord_runner) = spawn_actor(CoherenceCoordActor::new(mapped_tx));
    let (fd_reg_tx, fd_reg_rx) = mpsc::unbounded_channel();
    drop(fd_reg_rx);
    let (watch_tx, watch_rx) = mpsc::unbounded_channel();

    let mut actor = CoherenceActor::new(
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
    actor.bridge = BridgePhase::Ready(BridgeReadyInfo {
        signal_tid: rustix::thread::gettid(),
        watch_tx,
        mounts_watched: true,
        host_supports_deleg: false,
    });
    let (handle, runner) = spawn_actor(actor);
    DirectShardFixture {
        handle,
        runner,
        coord_runner,
        notices,
        watch_rx,
    }
}

async fn open_direct_leased_files(
    handle: &ActorHandle<CoherenceMsg>,
    dir: &TempDir,
    session: SessionId,
    count: usize,
) -> Vec<(Arc<OwnedFd>, HostIdentity, u64)> {
    must(
        must(
            handle
                .ask(|reply| CoherenceMsg::Subscribe {
                    session,
                    lapse_epoch: None,
                    reply,
                })
                .await,
            "subscribe ask",
        ),
        "subscribe ok",
    );
    let granted = must(
        must(
            handle
                .ask(|reply| CoherenceMsg::GrantWindow(session, Some(default_window()), reply))
                .await,
            "grant window ask",
        ),
        "grant window ok",
    );
    assert!(granted.0.is_some());

    let mut files = Vec::with_capacity(count);
    for idx in 0..count {
        let name = format!("break_unknown_{idx}.bin");
        let (pinned, identity) = create_ext4_file(dir.path(), &name, 4096);
        let node_id = node_id_for(idx);
        let opened = must(
            must(
                handle
                    .ask(|reply| {
                        CoherenceMsg::OpenFile(
                            open_req(
                                session,
                                identity,
                                node_id,
                                Coverage::HostLease,
                                &pinned,
                                OFlags::RDONLY,
                            ),
                            reply,
                        )
                    })
                    .await,
                "open file ask",
            ),
            "open file ok",
        );
        assert_eq!(opened.pages, Pages::Taken);
        files.push((pinned, identity, node_id));
    }
    files
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn host_break_unknown_checks_all_leases_with_bounded_io_pool_workers() {
    let count = bulk_file_count();
    let max_workers = batch_parallelism(NonZeroUsize::MIN) + 1;
    let dir = must(TempDir::new(), "tempdir on ext4");
    let breaks = must(Breaks::install(), "install breaks");
    let io_pool = must(IoPool::new(), "io pool");
    let mut fixture = spawn_ready_single_shard(io_pool.clone());

    let session = SessionId(701);
    let files = open_direct_leased_files(&fixture.handle, &dir, session, count).await;

    let mut expected_broken = HashSet::new();
    for (idx, (pinned, _, node_id)) in files.iter().enumerate() {
        if idx % 2 == 0 {
            assert_eq!(
                open_without_waiting(pinned.as_fd(), OFlags::RDWR).err(),
                Some(Errno::WOULDBLOCK)
            );
            assert!(expected_broken.insert(*node_id));
        }
    }

    io_pool.shrink_idle().await;
    must(
        fixture.handle.send(CoherenceMsg::HostBreakUnknown),
        "send HostBreakUnknown",
    );

    let mut recalled_nodes = HashSet::new();
    for _ in 0..expected_broken.len() {
        match recv_notice(&mut fixture.notices).await {
            NoticeEvent::Recall {
                session: got_session,
                node_id,
                covers,
                ..
            } => {
                assert_eq!((got_session, covers), (session, Grants::PAGES));
                assert!(recalled_nodes.insert(node_id));
            }
            other @ NoticeEvent::WindowRecall { .. } => {
                panic!("expected Recall notice, got {other:?}")
            }
        }
    }
    assert_eq!(recalled_nodes, expected_broken);

    io_pool.wait_epoch_drained().await;
    let stats = must(
        fixture.handle.ask(CoherenceMsg::Stats).await,
        "stats after checks",
    );
    assert_eq!(stats.open_recalls, expected_broken.len());
    assert!(
        fixture.notices.try_recv().is_err(),
        "unbroken leases must not be recalled"
    );
    assert!(
        io_pool.worker_count() <= max_workers,
        "expected IoPool workers <= {max_workers}, got {}",
        io_pool.worker_count()
    );

    for (idx, (_, identity, _)) in files.iter().enumerate() {
        let snap = must(
            fixture
                .handle
                .ask(|reply| CoherenceMsg::LeaseSnapshot((session, *identity), reply))
                .await,
            "lease snapshot",
        );
        let expected = if idx % 2 == 0 {
            LeaseSnapshot::Recalling {
                kind: LeaseKind::Read,
            }
        } else {
            LeaseSnapshot::Held {
                kind: LeaseKind::Read,
                covered: false,
            }
        };
        assert_eq!(snap, expected);
    }

    must(
        fixture
            .handle
            .ask(|reply| CoherenceMsg::SessionDisconnected(session, reply))
            .await,
        "disconnect session",
    );
    must(
        fixture.handle.ask(CoherenceMsg::RecallAllForStop).await,
        "recall all for stop",
    );
    must(fixture.runner.stop().await, "stop actor");
    must(fixture.coord_runner.stop().await, "stop coord");
    drop(fixture.watch_rx);
    drop(breaks);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_disconnect_session_releases_all_fds_with_bounded_workers() {
    let count = bulk_file_count();
    let max_workers = batch_parallelism(NonZeroUsize::MIN) + 1;
    let dir = must(TempDir::new(), "tempdir on ext4");
    let io_pool = must(IoPool::new(), "io pool");
    let (handle, runner) = start_single_shard_with_pool(io_pool.clone());

    let session = SessionId(702);
    let mut files = Vec::with_capacity(count);
    for idx in 0..count {
        let name = format!("disconnect_{idx}.bin");
        let (pinned, identity) = create_ext4_file(dir.path(), &name, 4096);
        let opened = must(
            handle
                .open_file(open_req(
                    session,
                    identity,
                    node_id_for(idx),
                    Coverage::HostLease,
                    &pinned,
                    OFlags::RDONLY,
                ))
                .await,
            "open unleased file",
        );
        assert_eq!(opened.pages, Pages::Uncached);
        files.push((pinned, identity));
    }

    io_pool.shrink_idle().await;
    must(
        handle.session_disconnected(session).await,
        "disconnect session",
    );
    io_pool.wait_epoch_drained().await;
    io_pool.flush_closes().await;

    assert!(
        io_pool.worker_count() <= max_workers,
        "expected IoPool workers <= {max_workers}, got {}",
        io_pool.worker_count()
    );
    let stats = must(handle.stats().await, "stats after disconnect");
    assert_eq!(stats.active_leases, 0);
    assert_eq!(stats.open_recalls, 0);

    for (pinned, identity) in &files {
        assert_eq!(
            must(
                handle.lease_snapshot(session, *identity).await,
                "snapshot closed"
            ),
            LeaseSnapshot::Closed
        );
        drop(must(
            open_without_waiting(pinned.as_fd(), OFlags::RDWR),
            "host rdwr open succeeds after disconnect",
        ));
    }

    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_relinquish_session_waits_for_all_batched_releases() {
    let count = bulk_file_count();
    let max_workers = batch_parallelism(NonZeroUsize::MIN) + 1;
    let dir = must(TempDir::new(), "tempdir on ext4");
    let io_pool = must(IoPool::new(), "io pool");
    let (handle, runner) = start_single_shard_with_pool(io_pool.clone());

    let session = SessionId(703);
    subscribe_with_window(&handle, session, default_window()).await;

    let mut files = Vec::with_capacity(count);
    for idx in 0..count {
        let name = format!("relinquish_{idx}.bin");
        let (pinned, identity) = create_ext4_file(dir.path(), &name, 4096);
        let opened = must(
            handle
                .open_file(open_req(
                    session,
                    identity,
                    node_id_for(idx),
                    Coverage::HostLease,
                    &pinned,
                    OFlags::RDONLY,
                ))
                .await,
            "open leased file",
        );
        assert_eq!(opened.pages, Pages::Taken);
        files.push((pinned, identity));
    }

    let before = must(handle.stats().await, "stats before relinquish");
    assert_eq!(before.active_leases, count);

    io_pool.shrink_idle().await;
    must(handle.relinquish(session).await, "relinquish session");

    assert!(
        io_pool.worker_count() <= max_workers,
        "expected IoPool workers <= {max_workers}, got {}",
        io_pool.worker_count()
    );
    let after = must(handle.stats().await, "stats after relinquish");
    assert_eq!(after.active_leases, 0);
    assert_eq!(after.open_recalls, 0);

    for (pinned, identity) in &files {
        assert_eq!(
            must(
                handle.lease_snapshot(session, *identity).await,
                "snapshot after relinquish"
            ),
            LeaseSnapshot::Waiting
        );
        drop(must(
            open_without_waiting(pinned.as_fd(), OFlags::RDWR),
            "host lease already released on relinquish return",
        ));
    }

    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bulk_recall_all_for_stop_flushes_lingering_and_open_fds_cleanly() {
    let count = bulk_file_count();
    let half = count / 2;
    let max_workers = batch_parallelism(NonZeroUsize::MIN) + 1;
    let dir = must(TempDir::new(), "tempdir on ext4");
    let io_pool = must(IoPool::new(), "io pool");
    let (handle, runner) = start_single_shard_with_pool(io_pool.clone());

    let leased_session = SessionId(704);
    let unleased_session = SessionId(705);
    subscribe_with_window(&handle, leased_session, default_window()).await;

    let mut files = Vec::with_capacity(count);
    for idx in 0..half {
        let name = format!("stop_leased_{idx}.bin");
        let (pinned, identity) = create_ext4_file(dir.path(), &name, 4096);
        let opened = must(
            handle
                .open_file(open_req(
                    leased_session,
                    identity,
                    node_id_for(idx),
                    Coverage::HostLease,
                    &pinned,
                    OFlags::RDONLY,
                ))
                .await,
            "open leased file",
        );
        assert_eq!(opened.pages, Pages::Taken);
        files.push(pinned);
    }
    for idx in half..count {
        let name = format!("stop_unleased_{idx}.bin");
        let (pinned, identity) = create_ext4_file(dir.path(), &name, 4096);
        let opened = must(
            handle
                .open_file(open_req(
                    unleased_session,
                    identity,
                    node_id_for(idx),
                    Coverage::HostLease,
                    &pinned,
                    OFlags::RDONLY,
                ))
                .await,
            "open unleased file",
        );
        assert_eq!(opened.pages, Pages::Uncached);
        files.push(pinned);
    }

    must(
        handle.session_disconnected(leased_session).await,
        "disconnect parks lingering leases",
    );

    io_pool.shrink_idle().await;
    must(runner.stop().await, "stop flushes all bulk releases");

    assert!(
        io_pool.worker_count() <= max_workers,
        "expected IoPool workers <= {max_workers}, got {}",
        io_pool.worker_count()
    );
    for pinned in &files {
        drop(must(
            open_without_waiting(pinned.as_fd(), OFlags::RDWR),
            "host lease released after stop",
        ));
    }
}

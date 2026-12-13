// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tempfile::TempDir;
use tokio::task::JoinSet;
use voidport_host::HostIdentity;
use voidport_proto::ops::dax::WindowAccess;
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::shard::{next_recall_id, recall_shard_index, shard_index};
use crate::tests::{
    DaxReqSpec, NoticeEvent, create_ext4_file, default_window, must, must_some, open_req,
    page_size, pin_path, recv_notice, start_harness, subscribe_with_window,
};
use crate::{
    AttrGrantPolicy, ChannelId, CoherenceConfig, CoherenceError, Coverage, Delivery, DirectMode,
    Holding, LookupDelegationRequest, Pages, SessionId,
};

fn test_shards() -> NonZeroUsize {
    must_some(NonZeroUsize::new(4), "non-zero test shard count")
}

fn sharded_config() -> CoherenceConfig {
    CoherenceConfig {
        shard_count: Some(test_shards()),
        ..CoherenceConfig::default()
    }
}

fn create_files_on_distinct_shards(
    dir: &Path,
    prefix: &str,
    want_shards: usize,
) -> Vec<(Arc<OwnedFd>, HostIdentity)> {
    let total_shards = test_shards();
    let target = want_shards.min(total_shards.get()).max(1);
    let mut picked = Vec::new();
    let mut seen = HashSet::new();
    for idx in 0..256usize {
        let (pin, id) = create_ext4_file(dir, &format!("{prefix}_{idx}.bin"), 4096);
        let shard = shard_index(id, total_shards);
        if seen.insert(shard) {
            picked.push((pin, id));
            if picked.len() >= target {
                break;
            }
        }
    }
    assert_eq!(
        picked.len(),
        target,
        "failed to find files on {target} distinct shards out of {total_shards}"
    );
    picked
}

fn create_dir_and_child_on_distinct_shards(
    dir: &Path,
    prefix: &str,
) -> ((Arc<OwnedFd>, HostIdentity), (Arc<OwnedFd>, HostIdentity)) {
    let total_shards = test_shards();
    let parent_path = dir.join(format!("{prefix}_dir"));
    must(std::fs::create_dir(&parent_path), "create parent dir");
    let (parent_pin, parent_id) = pin_path(&parent_path);
    let parent_shard = shard_index(parent_id, total_shards);
    for idx in 0..256usize {
        let (child_pin, child_id) =
            create_ext4_file(&parent_path, &format!("{prefix}_child_{idx}.bin"), 4096);
        if shard_index(child_id, total_shards) != parent_shard {
            return ((parent_pin, parent_id), (child_pin, child_id));
        }
    }
    panic!("failed to place child on a distinct shard from parent");
}

#[test]
fn recall_id_partitioning_is_non_zero_and_routes_back_to_exact_shard() {
    for raw_count in [1usize, 2, 3, 4, 8, 16] {
        let shard_count = must_some(NonZeroUsize::new(raw_count), "non-zero shard count");
        let mut seen = HashSet::new();
        for shard_id in 0..shard_count.get() {
            let mut seq = 0u64;
            for _ in 0..32 {
                let rid = next_recall_id(&mut seq, shard_id, shard_count);
                assert_ne!(rid, 0, "recall id must never be zero");
                assert_eq!(recall_shard_index(rid, shard_count), shard_id);
                assert!(seen.insert(rid), "recall ids must be unique across shards");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_shard_concurrent_acquire_io_recall_routing_and_stats_aggregation() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let files = create_files_on_distinct_shards(dir.path(), "io", 4);
    let shard_count = test_shards();
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(sharded_config());

    let (sess_a, sess_b) = (SessionId(501), SessionId(502));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    for (i, (pin, id)) in files.iter().enumerate() {
        let opened = must(
            handle
                .open_file(open_req(
                    sess_a,
                    *id,
                    100 + i as u64,
                    Coverage::HostLease,
                    pin,
                    OFlags::RDONLY,
                ))
                .await,
            "open_file across shards",
        );
        assert_eq!(opened.pages, Pages::Taken);
    }

    let stats = must(handle.stats().await, "stats after cross-shard opens");
    assert_eq!(stats.active_leases, files.len());

    let mut io_tasks = JoinSet::new();
    for &(_, id) in &files {
        let h = handle.clone();
        drop(io_tasks.spawn(async move {
            for _ in 0..8 {
                let guard = must(
                    h.acquire_io(sess_a, id, true, false, DirectMode::Buffered)
                        .await,
                    "concurrent cross-shard acquire_io",
                );
                assert!(guard.as_fd().is_some());
            }
        }));
    }
    while let Some(joined) = io_tasks.join_next().await {
        must(joined, "join acquire_io task");
    }

    let mut writer_tasks = JoinSet::new();
    for (i, (pin, id)) in files.iter().enumerate() {
        let (h, pin, id) = (handle.clone(), Arc::clone(pin), *id);
        drop(writer_tasks.spawn(async move {
            must(
                h.open_file(open_req(
                    sess_b,
                    id,
                    200 + i as u64,
                    Coverage::HostLease,
                    &pin,
                    OFlags::RDWR,
                ))
                .await,
                "peer open triggers recall on shard",
            )
        }));
    }

    for _ in 0..files.len() {
        let NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            covers,
        } = recv_notice(&mut notices).await
        else {
            panic!("expected lease recall notice");
        };
        assert_eq!(session, sess_a);
        assert_eq!(covers, Grants::PAGES);
        let file_idx = usize::try_from(node_id - 100).unwrap_or(usize::MAX);
        let expected_shard = shard_index(files[file_idx].1, shard_count);
        assert_eq!(
            recall_shard_index(recall_id, shard_count),
            expected_shard,
            "recall_id must route in O(1) directly to owning shard"
        );
        must(handle.recalled(session, recall_id).await, "ack recall");
    }

    while let Some(joined) = writer_tasks.join_next().await {
        let opened = must(joined, "join peer writer");
        assert_eq!(opened.pages, Pages::Taken);
    }

    let after = must(handle.stats().await, "stats after recalls");
    assert_eq!(after.open_recalls, 0);
    assert_eq!(after.active_leases, files.len());

    must(handle.recall_all_for_stop().await, "recall_all_for_stop");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_shard_lookup_grants_and_parent_write_blocking() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let ((parent_pin, parent_id), (child_pin, child_id)) =
        create_dir_and_child_on_distinct_shards(dir.path(), "xlookup");
    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(sharded_config());

    let (sess_a, sess_b) = (SessionId(601), SessionId(602));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    let parent_holding_a = must_some(
        must(
            handle
                .acquire_delegation(
                    sess_a,
                    parent_id,
                    610,
                    Coverage::HostLease,
                    Arc::clone(&parent_pin),
                    None,
                )
                .await,
            "acquire parent deleg A",
        ),
        "ext4 supports parent directory delegation",
    );

    let denied_stale = must(
        handle
            .acquire_and_record_lookup_grants(LookupDelegationRequest {
                session: sess_a,
                parent: Some((parent_id, Holding(u64::MAX))),
                child_identity: child_id,
                child_node_id: 611,
                child_coverage: Coverage::HostLease,
                child_pinned: Arc::clone(&child_pin),
                child_is_directory: false,
                child_attributes: AttrGrantPolicy::Never,
            })
            .await,
        "lookup with stale parent holding",
    );
    assert_eq!(denied_stale, Grants::NONE);

    let grants_a = must(
        handle
            .acquire_and_record_lookup_grants(LookupDelegationRequest {
                session: sess_a,
                parent: Some((parent_id, parent_holding_a)),
                child_identity: child_id,
                child_node_id: 611,
                child_coverage: Coverage::HostLease,
                child_pinned: Arc::clone(&child_pin),
                child_is_directory: false,
                child_attributes: AttrGrantPolicy::Always,
            })
            .await,
        "cross-shard lookup grants A",
    );
    assert_eq!(grants_a, Grants::NAMES | Grants::ATTRIBUTES);
    assert_eq!(
        must(handle.stats().await, "deleg stats").active_delegations,
        2
    );

    let write_guard = must(
        handle.begin_server_write(parent_id).await,
        "begin_server_write on parent",
    );
    let blocked_child = must(
        handle
            .acquire_delegation(
                sess_b,
                child_id,
                611,
                Coverage::HostLease,
                Arc::clone(&child_pin),
                Some(parent_id),
            )
            .await,
        "child deleg while parent server_write active",
    );
    assert_eq!(blocked_child, None);
    drop(write_guard);

    must(handle.recall_all_for_stop().await, "recall_all_for_stop");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_shard_begin_own_dir_write_with_peer_recalls() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let ((parent_pin, parent_id), (child_pin, child_id)) =
        create_dir_and_child_on_distinct_shards(dir.path(), "xdirwrite");
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(sharded_config());

    let (sess_a, sess_b) = (SessionId(621), SessionId(622));
    subscribe_with_window(&handle, sess_a, default_window()).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    for sess in [sess_a, sess_b] {
        let parent_holding = must_some(
            must(
                handle
                    .acquire_delegation(
                        sess,
                        parent_id,
                        630,
                        Coverage::HostLease,
                        Arc::clone(&parent_pin),
                        None,
                    )
                    .await,
                "acquire parent deleg",
            ),
            "ext4 supports parent delegation",
        );
        let grants = must(
            handle
                .acquire_and_record_lookup_grants(LookupDelegationRequest {
                    session: sess,
                    parent: Some((parent_id, parent_holding)),
                    child_identity: child_id,
                    child_node_id: 631,
                    child_coverage: Coverage::HostLease,
                    child_pinned: Arc::clone(&child_pin),
                    child_is_directory: false,
                    child_attributes: AttrGrantPolicy::Always,
                })
                .await,
            "lookup grants",
        );
        assert_eq!(grants, Grants::NAMES | Grants::ATTRIBUTES);
    }
    assert_eq!(
        must(handle.stats().await, "deleg stats").active_delegations,
        4
    );

    let h_write = handle.clone();
    let dir_write = tokio::spawn(async move {
        h_write
            .begin_own_dir_write(sess_a, parent_id, Some((child_id, true)))
            .await
    });

    let mut peer_recalled_nodes = HashSet::new();
    for _ in 0..2 {
        let NoticeEvent::Recall {
            session,
            recall_id,
            node_id,
            ..
        } = recv_notice(&mut notices).await
        else {
            panic!("expected peer delegation recall");
        };
        assert_eq!(session, sess_b);
        assert!(peer_recalled_nodes.insert(node_id));
        must(handle.recalled(session, recall_id).await, "ack peer recall");
    }
    assert_eq!(peer_recalled_nodes, HashSet::from([630, 631]));

    let guard = must(
        must(dir_write.await, "join dir write"),
        "begin_own_dir_write",
    );
    assert_eq!(
        guard.dropped_grants(),
        (Grants::NAMES, Some(Grants::NAMES | Grants::ATTRIBUTES))
    );
    guard.commit();

    let wait_live_guard = must(
        handle
            .begin_own_dir_write(sess_a, parent_id, Some((child_id, false)))
            .await,
        "cross-shard begin_own_dir_write with AllLive mode",
    );
    wait_live_guard.commit();

    must(handle.recall_all_for_stop().await, "recall_all_for_stop");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_shard_dax_overlap_rejection_unmap_routing_and_mapped_files_watch() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let files = create_files_on_distinct_shards(dir.path(), "dax", 2);
    let ((pin_a, id_a), (pin_b, id_b)) = (
        (Arc::clone(&files[0].0), files[0].1),
        (Arc::clone(&files[1].0), files[1].1),
    );

    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(sharded_config());
    let (sess, chan, pg) = (SessionId(701), ChannelId(7), page_size());
    subscribe_with_window(&handle, sess, default_window()).await;

    let open_a = must(
        handle
            .open_file(open_req(
                sess,
                id_a,
                710,
                Coverage::HostLease,
                &pin_a,
                OFlags::RDWR,
            ))
            .await,
        "open file A",
    );
    assert_eq!(open_a.pages, Pages::Taken);
    let open_b = must(
        handle
            .open_file(open_req(
                sess,
                id_b,
                711,
                Coverage::HostLease,
                &pin_b,
                OFlags::RDWR,
            ))
            .await,
        "open file B",
    );
    assert_eq!(open_b.pages, Pages::Taken);

    let mapped_rx = handle.mapped_files();
    must(
        handle
            .map_window(DaxReqSpec::simple(
                sess,
                chan,
                id_a,
                710,
                0,
                pg,
                WindowAccess::ReadWrite,
            ))
            .await,
        "map file A at offset 0",
    );
    assert_eq!(*mapped_rx.borrow(), Arc::new(HashSet::from([id_a])));

    let overlap = handle
        .map_window(DaxReqSpec::simple(
            sess,
            chan,
            id_b,
            711,
            0,
            pg,
            WindowAccess::ReadWrite,
        ))
        .await;
    assert_eq!(overlap, Err(CoherenceError::Errno(Errno::BUSY)));

    must(
        handle
            .map_window(DaxReqSpec::simple(
                sess,
                chan,
                id_b,
                711,
                pg,
                pg,
                WindowAccess::ReadWrite,
            ))
            .await,
        "map file B at offset pg",
    );
    assert_eq!(*mapped_rx.borrow(), Arc::new(HashSet::from([id_a, id_b])));
    assert_eq!(must(handle.stats().await, "dax stats").dax_ranges, 2);

    must(
        handle.unmap_window(sess, chan, pg, pg).await,
        "unmap file B",
    );
    assert_eq!(*mapped_rx.borrow(), Arc::new(HashSet::from([id_a])));
    assert_eq!(
        must(handle.stats().await, "dax stats after unmap").dax_ranges,
        1
    );

    must(handle.recall_all_for_stop().await, "recall_all_for_stop");
    must(runner.stop().await, "stop runner");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cross_shard_lapse_on_one_shard_recovers_via_late_ack_on_another_shard() {
    let dir = must(TempDir::new(), "tempdir on ext4");
    let files = create_files_on_distinct_shards(dir.path(), "lapse", 2);
    let ((pin_a, id_a), (pin_b, id_b)) = (
        (Arc::clone(&files[0].0), files[0].1),
        (Arc::clone(&files[1].0), files[1].1),
    );
    let (handle, runner, mut notices, _dax, _dax_rx) = start_harness(sharded_config());

    let (sess_a, sess_b) = (SessionId(801), SessionId(802));
    let short_window = must_some(
        Window::new(Duration::from_millis(80), Duration::from_millis(40)),
        "short window",
    );
    subscribe_with_window(&handle, sess_a, short_window).await;
    subscribe_with_window(&handle, sess_b, default_window()).await;

    for (node_id, (pin, id)) in [(810u64, (&pin_a, id_a)), (811u64, (&pin_b, id_b))] {
        let opened = must(
            handle
                .open_file(open_req(
                    sess_a,
                    id,
                    node_id,
                    Coverage::HostLease,
                    pin,
                    OFlags::RDONLY,
                ))
                .await,
            "open_file for sess_a",
        );
        assert_eq!(opened.pages, Pages::Taken);
    }

    let (h_open, pin_open) = (handle.clone(), Arc::clone(&pin_a));
    let peer_open = tokio::spawn(async move {
        h_open
            .open_file(open_req(
                sess_b,
                id_a,
                820,
                Coverage::HostLease,
                &pin_open,
                OFlags::RDWR,
            ))
            .await
    });
    let NoticeEvent::Recall {
        recall_id: rid_a, ..
    } = recv_notice(&mut notices).await
    else {
        panic!("expected recall on file A");
    };
    let peer_opened = must(must(peer_open.await, "join peer open"), "peer open ok");
    assert_eq!(peer_opened.pages, Pages::Taken);
    assert_eq!(
        must(handle.delivery(sess_a).await, "lapsed delivery"),
        Delivery::Impossible
    );

    let other_shard = shard_index(id_b, test_shards());
    assert_ne!(other_shard, shard_index(id_a, test_shards()));
    let mut seq = 0u64;
    let ack_on_other_shard = next_recall_id(&mut seq, other_shard, test_shards());
    must(
        handle.recalled(sess_a, ack_on_other_shard).await,
        "ack on different shard recovers lapse",
    );
    assert_eq!(
        must(handle.delivery(sess_a).await, "recovered delivery"),
        Delivery::Possible
    );

    must(handle.recalled(sess_a, rid_a).await, "late ack idempotent");
    must(handle.recall_all_for_stop().await, "recall_all_for_stop");
    must(runner.stop().await, "stop runner");
}

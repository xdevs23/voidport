//! Runs at the client level, without a FUSE mount: the claim is about ids on
//! the wire, and a mount would let the kernel's caching decide which of them
//! were still in play.

use voidport_test_client as support;

use std::collections::HashSet;
use std::fs;

use rustix::fs::OFlags;
use rustix::io::Errno;
use support::daemon::{Ground, reconnected_after, runtime};
use voidport::client::{Caller, Lock, LockKind, MountState, Origin, ROOT_NODE_ID};
use voidport_proto::ops::file::LockDomain;

/// Session one resolves `alpha` first, session two (after a real restart)
/// resolves `beta` first. With per-session counters both take the same first
/// id, and the old id would return `beta`. With generation-disjoint ids the old
/// id names nothing and the answer is a plain `ESTALE`.
#[test]
fn a_stale_node_id_never_aliases_another_file() {
    let mut ground = Ground::start("aliasing");
    let runtime = runtime();
    let client = ground.connect(&runtime);
    let origin = Origin::default();
    let root = ROOT_NODE_ID;

    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft resolves")
        .value;
    let alpha = runtime
        .block_on(client.lookup(origin, tree.node_id, b"alpha"))
        .expect("alpha resolves")
        .value;

    reconnected_after(&client, || ground.server.restart());

    let fresh_tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft resolves again")
        .value;
    let beta = runtime
        .block_on(client.lookup(origin, fresh_tree.node_id, b"beta"))
        .expect("beta resolves")
        .value;
    // Distinguished by contents, not by inos: inos are not stable across server
    // restarts, so the first file each lifetime resolves gets the same number.
    assert_ne!(
        alpha.attr.size.get(),
        beta.attr.size.get(),
        "the two files must be distinguishable, or this proves nothing"
    );

    assert_ne!(
        alpha.node_id, beta.node_id,
        "the new session reused the id the old session gave another file"
    );
    assert_ne!(tree.node_id, fresh_tree.node_id, "and so did the directory");
    assert_eq!(
        runtime
            .block_on(client.getattr(origin, alpha.node_id, None))
            .expect_err("the old node id belongs to a dead session"),
        Errno::STALE
    );

    assert_eq!(client.state(), MountState::Connected);
    runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .map(drop)
        .expect("the session survives an answer about a stale id");
}

#[test]
fn no_id_from_the_old_session_is_accepted_by_the_new_one() {
    let mut ground = Ground::start("disjoint");
    let runtime = runtime();
    let client = ground.connect(&runtime);
    let caller = Caller::default();
    let origin = Origin::default();
    let root = ROOT_NODE_ID;

    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft resolves")
        .value;
    let mut old_nodes = HashSet::new();
    let mut old_handles = HashSet::new();
    for name in [&b"alpha"[..], b"beta"] {
        let entry = runtime
            .block_on(client.lookup(origin, tree.node_id, name))
            .expect("resolves")
            .value;
        assert!(
            old_nodes.insert(entry.node_id),
            "a node id is handed out once"
        );
        let handle = runtime
            .block_on(client.open(origin, entry.node_id, OFlags::RDONLY.bits()))
            .expect("opens");
        assert!(old_handles.insert(handle), "a handle is handed out once");
    }
    assert!(
        old_nodes.insert(tree.node_id),
        "a node id is handed out once"
    );

    reconnected_after(&client, || ground.server.restart());

    let fresh_tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft resolves again")
        .value;
    let mut fresh_handles = Vec::new();
    for name in [&b"alpha"[..], b"beta"] {
        let entry = runtime
            .block_on(client.lookup(origin, fresh_tree.node_id, name))
            .expect("resolves")
            .value;
        assert!(
            !old_nodes.contains(&entry.node_id),
            "node id {} was handed out by both sessions",
            entry.node_id
        );
        let handle = runtime
            .block_on(client.open(origin, entry.node_id, OFlags::RDONLY.bits()))
            .expect("opens");
        assert!(
            !old_handles.contains(&handle),
            "handle {handle} was handed out by both sessions"
        );
        fresh_handles.push((entry.node_id, handle));
    }
    assert!(
        !old_nodes.contains(&fresh_tree.node_id),
        "the directory's node id was handed out by both sessions"
    );

    for node_id in &old_nodes {
        assert_eq!(
            runtime
                .block_on(client.getattr(origin, *node_id, None))
                .expect_err("a dead session's node"),
            Errno::STALE
        );
    }
    let (live_node, _) = fresh_handles[0];
    for handle in &old_handles {
        assert_eq!(
            runtime
                .block_on(support::read(&client, caller, live_node, *handle, 0, 16))
                .expect_err("a dead session's handle"),
            Errno::BADF
        );
    }
    assert_eq!(client.state(), MountState::Connected);

    runtime
        .block_on(client.getattr(origin, root, None))
        .map(drop)
        .expect("the mount root is the one id every session shares");
}

/// The handle died with its session, so the server answers `EBADF`.
#[test]
fn a_lock_lost_with_its_server_surfaces_as_ebadf_and_is_reacquirable() {
    let mut ground = Ground::start("locks");
    let runtime = runtime();
    let client = ground.connect(&runtime);
    let caller = Caller::default();
    let origin = Origin::default();
    let root = ROOT_NODE_ID;
    let owner = 0x5ba7_efc0;

    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft resolves")
        .value;
    let alpha = runtime
        .block_on(client.lookup(origin, tree.node_id, b"alpha"))
        .expect("alpha resolves")
        .value;
    let handle = runtime
        .block_on(client.open(origin, alpha.node_id, OFlags::RDWR.bits()))
        .expect("opens");
    let exclusive = Lock {
        start: 0,
        end: u64::MAX,
        owner,
        pid: 0,
        kind: LockKind::Write,
    };
    runtime
        .block_on(client.place_lock(
            Origin::detached(caller),
            alpha.node_id,
            handle,
            exclusive,
            false,
            LockDomain::Record,
        ))
        .expect("the range is free");

    reconnected_after(&client, || ground.server.restart());

    assert_eq!(
        runtime
            .block_on(client.getlk(Origin::detached(caller), alpha.node_id, handle, exclusive))
            .expect_err("the handle died with the session"),
        Errno::BADF
    );
    assert_eq!(
        runtime
            .block_on(client.place_lock(
                Origin::detached(caller),
                alpha.node_id,
                handle,
                exclusive,
                false,
                LockDomain::Record
            ))
            .expect_err("the handle died with the session"),
        Errno::BADF
    );

    let tree = runtime
        .block_on(client.lookup(origin, root, b"tree"))
        .expect("the graft resolves again")
        .value;
    let alpha = runtime
        .block_on(client.lookup(origin, tree.node_id, b"alpha"))
        .expect("alpha resolves again")
        .value;
    let reopened = runtime
        .block_on(client.open(origin, alpha.node_id, OFlags::RDWR.bits()))
        .expect("reopens");
    runtime
        .block_on(client.place_lock(
            Origin::detached(caller),
            alpha.node_id,
            reopened,
            exclusive,
            false,
            LockDomain::Record,
        ))
        .expect("the lock is free again, because it died with its server");

    assert_eq!(
        runtime
            .block_on(support::read(
                &client,
                caller,
                alpha.node_id,
                reopened,
                0,
                16
            ))
            .expect("reads"),
        fs::read(ground.tree.join("alpha")).expect("host side")
    );
}

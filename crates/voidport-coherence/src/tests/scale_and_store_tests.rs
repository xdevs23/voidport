// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use tempfile::TempDir;
use voidport_host::{FileKind, HostIdentity};

use crate::store::{IdentityStore, SessionSet};
use crate::tests::{
    create_ext4_file, default_window, must, must_some, start_harness, subscribe_with_window,
};
use crate::{CoherenceConfig, Coverage, DelegationGrant, SessionId};

const fn fake_id(inode: u64) -> HostIdentity {
    HostIdentity {
        device: 42,
        inode,
        kind: FileKind::Regular,
    }
}

#[test]
fn session_set_inline_size_and_transitions() {
    assert_eq!(std::mem::size_of::<SessionSet>(), 16);

    let mut set = SessionSet::default();
    assert!(set.is_empty());
    assert_eq!(set.as_slice(), &[]);

    must(set.insert(SessionId(1)), "insert first");
    assert!(!set.is_empty());
    assert_eq!(set.as_slice(), &[SessionId(1)]);

    must(set.insert(SessionId(1)), "duplicate first");
    assert_eq!(set.as_slice(), &[SessionId(1)]);

    must(set.insert(SessionId(2)), "upgrade to many");
    assert_eq!(set.as_slice().len(), 2);
    assert!(set.as_slice().contains(&SessionId(1)));
    assert!(set.as_slice().contains(&SessionId(2)));

    must(set.insert(SessionId(2)), "duplicate many");
    assert_eq!(set.as_slice().len(), 2);

    for i in 3..=64u64 {
        must(set.insert(SessionId(i)), "grow many");
    }
    assert_eq!(set.as_slice().len(), 64);

    set.remove(SessionId(999));
    assert_eq!(set.as_slice().len(), 64);

    for i in 3..=64u64 {
        set.remove(SessionId(i));
    }
    set.shrink_if_sparse();
    assert_eq!(set.as_slice().len(), 2);

    set.remove(SessionId(1));
    assert_eq!(set.as_slice(), &[SessionId(2)]);

    set.remove(SessionId(2));
    assert!(set.is_empty());
    assert_eq!(set.as_slice(), &[]);
}

#[test]
fn identity_store_shrink_if_sparse_releases_buffers() {
    let mut store: IdentityStore<u64> = IdentityStore::default();
    let (s1, s2) = (SessionId(1), SessionId(2));

    for i in 1..=20_000u64 {
        let id = fake_id(i);
        let slot = must(store.get_or_insert_with((s1, id), || i), "insert s1");
        assert_eq!(*slot, i);
    }
    for i in 1..=100u64 {
        let id = fake_id(i);
        let slot = must(store.get_or_insert_with((s2, id), || i + 1), "insert s2");
        assert_eq!(*slot, i + 1);
    }

    assert_eq!(store.identities_of(s1).len(), 20_000);
    assert_eq!(store.identities_of(s2).len(), 100);
    assert_eq!(store.siblings(fake_id(1), s1), vec![s2]);
    assert_eq!(store.siblings(fake_id(1), s2), vec![s1]);
    assert_eq!(store.sessions_slice(fake_id(500)), &[s1]);

    for id in store.identities_of(s1) {
        store.prune_if((s1, id), |_| true);
    }
    assert_eq!(store.identities_of(s1), Vec::new());
    assert_eq!(store.identities_of(s2).len(), 100);
    assert_eq!(store.sessions_slice(fake_id(1)), &[s2]);

    store.shrink_if_sparse();
    assert!(store.entries.capacity() < 1024);
    assert!(store.by_identity.capacity() < 1024);

    for id in store.identities_of(s2) {
        store.prune_if((s2, id), |_| true);
    }
    store.shrink_if_sparse();
    assert_eq!(store.entries.capacity(), 0);
    assert_eq!(store.by_identity.capacity(), 0);
    assert_eq!(store.by_session.capacity(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn twenty_thousand_delegations_acquire_grant_and_disconnect() {
    const COUNT: u64 = 20_000;

    let dir = must(TempDir::new(), "tempdir");
    let (pinned, _) = create_ext4_file(dir.path(), "pin.bin", 64);
    let (handle, runner, _notices, _dax, _dax_rx) = start_harness(CoherenceConfig::default());

    let sess = SessionId(500);
    subscribe_with_window(&handle, sess, default_window()).await;

    for i in 1..=COUNT {
        let id = fake_id(i);
        let holding = must_some(
            must(
                handle
                    .acquire_delegation(sess, id, i, Coverage::Immutable, Arc::clone(&pinned), None)
                    .await,
                "acquire immutable delegation",
            ),
            "immutable delegation granted",
        );
        assert!(must(
            handle
                .record_delegation_grant(sess, id, holding, DelegationGrant::Attributes)
                .await,
            "record grant",
        ));
    }

    let before = must(handle.stats().await, "stats before disconnect");
    assert_eq!(before.active_delegations, 20_000);

    must(
        handle.session_disconnected(sess).await,
        "disconnect session",
    );

    let after = must(handle.stats().await, "stats after disconnect");
    assert_eq!(after.active_delegations, 0);
    assert_eq!(after.open_recalls, 0);

    must(runner.stop().await, "stop runner");
}

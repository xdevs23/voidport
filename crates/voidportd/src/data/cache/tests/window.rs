//! A range of a file is mapped into the window of the guest only under a
//! lease ([`Grant::window`]).

use std::time::Duration;

use rustix::fs::Mode;
use voidport_memory::Memory;
use voidport_test_host::TempDir;

use super::super::*;
use super::{cached, postponed, recall_sent};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::LeaseThread;
use crate::data::pending;
use crate::data::rig::{pinned_file, renew_window};
use crate::data::subscribe::NotificationQueue;

#[tokio::test]
async fn a_mapping_waits_while_the_lease_is_recalled_and_goes_on_once_it_is_held_again() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("window-recalled");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let grant = cached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        None,
    ));
    drop(grant.window().expect("the lease is held"));

    let path = scratch.join("file");
    let breaking = rustix::fs::open(&path, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty());
    assert_eq!(
        breaking.err(),
        Some(Errno::WOULDBLOCK),
        "the writer breaks the lease"
    );
    let broken = recall_sent(&recalls, &queue).await;
    let recalling = postponed(grant.window());
    let mut settled = Box::pin(recalling.ended());
    assert!(
        pending(&mut settled).await,
        "the mapping waits for the recall"
    );
    recalls.replied(broken);
    settled.await.expect("the recall settled");

    let waiting = postponed(grant.window());
    waiting.ended().await.expect("the lease is gained again");
    let settling = recall_sent(&recalls, &queue).await;
    let recalling = postponed(grant.window());
    let mut settled = Box::pin(recalling.ended());
    assert!(
        pending(&mut settled).await,
        "the mapping waits for the recall of the lease gained again"
    );
    recalls.replied(settling);
    settled.await.expect("the recall settled");
    drop(grant.window().expect("the lease is held again"));
}

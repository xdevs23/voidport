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
use crate::data::locks::FileLocks;
use crate::data::rig::{pinned_file, renew_window};
use crate::data::subscribe::NotificationQueue;

fn refused_while_recalled(grant: &Grant) -> bool {
    matches!(grant.window(), Err(Unserved::Failed(Errno::AGAIN)))
}

#[tokio::test]
async fn a_mapping_fails_at_once_while_the_lease_is_recalled_and_goes_on_once_it_is_held_again() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("window-recalled");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let grant = cached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        &mut None,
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
    assert!(
        refused_while_recalled(&grant),
        "the mapping fails without waiting for the recall"
    );
    recalls.replied(broken);

    let waiting = postponed(grant.window());
    waiting.ended().await.expect("the lease is gained again");
    let settling = recall_sent(&recalls, &queue).await;
    assert!(
        refused_while_recalled(&grant),
        "the mapping fails without waiting for the recall of the lease gained again"
    );
    recalls.replied(settling);
    drop(grant.window().expect("the lease is held again"));
}

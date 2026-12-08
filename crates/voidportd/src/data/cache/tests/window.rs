//! A range of a file is mapped into the window of the guest under a lease, or
//! through an uncached handle while the guest can be recalled
//! ([`Grant::window`]).

use std::time::Duration;

use rustix::fs::Mode;
use voidport_memory::Memory;
use voidport_test_host::TempDir;

use super::super::*;
use super::{cached, postponed, recall_sent, uncached};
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

#[tokio::test]
async fn an_uncached_handle_maps_through_the_description_of_the_session_while_the_guest_can_be_recalled()
 {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("window-uncached");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let writer = rustix::fs::open(scratch.join("file"), OFlags::WRONLY, Mode::empty())
        .expect("the host writer opens");
    let cache = FileCache::new(7, identity, Coverage::HostLease, &recalls, thread.leases());
    let grant = uncached(cache.open(
        &pinned,
        OFlags::RDWR,
        &FileLocks::new(&Memory::host()),
        &mut None,
    ));
    let io = grant.window().expect("the window maps the file");
    assert!(io.description().writable(), "as the handle was opened");
    let node = grant.session_node();
    assert_eq!(node.node_id, 7);
    assert!(Arc::ptr_eq(&node.recalls, &recalls));
    drop(io);

    recalls.route(None);
    let waiting = postponed(grant.window());
    recalls.route(Some(&queue));
    waiting
        .ended()
        .await
        .expect("the guest can be recalled once it subscribed again");
    drop(grant.window().expect("the window maps the file again"));

    recalls.relinquish();
    assert!(
        matches!(grant.window(), Err(Unserved::Failed(Errno::NODEV))),
        "a guest that can no longer be recalled maps nothing"
    );
    drop(writer);
}

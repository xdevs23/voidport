//! The pages of an immutable node are covered without a host lease: nothing
//! is placed on the host, so neither a host writer nor a full budget takes
//! them, and only a session of the server that writes the file recalls them.

use std::time::Duration;

use rustix::fs::Mode;
use voidport_memory::Memory;
use voidport_test_host::TempDir;

use super::super::*;
use super::{ServedLeases, cached, recall_sent, uncached};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::LeaseThread;
use crate::data::locks::FileLocks;
use crate::data::rig::{pinned_file, renew_window};
use crate::data::subscribe::NotificationQueue;
use crate::data::tests::pending;

fn kept(grant: Result<Grant, Unserved>) -> Grant {
    let grant = cached(grant);
    assert_eq!(grant.pages(), Pages::Kept, "the guest keeps its pages");
    grant
}

#[tokio::test]
async fn an_immutable_file_keeps_its_pages_and_its_window_beside_a_host_writer() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-host-writer");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, Coverage::Immutable, &recalls, thread.leases());
    let writer = rustix::fs::open(scratch.join("file"), OFlags::WRONLY, Mode::empty())
        .expect("the host writer opens");

    let grant = kept(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        &mut None,
    ));
    drop(grant.window().expect("the window maps the file"));
    drop(writer);
}

#[tokio::test]
async fn an_immutable_file_needs_no_slot_of_the_budget_and_keeps_its_pages_across_opens() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-no-slot");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (first, identity) = pinned_file(&scratch, "first");
    let idle = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    drop(idle.open(&first, OFlags::RDONLY, &locks, &mut None));
    assert!(idle.leased(), "the closed file has the only slot");

    let (second, identity) = pinned_file(&scratch, "second");
    let cache = FileCache::new(2, identity, Coverage::Immutable, &recalls, thread.leases());
    drop(kept(cache.open(&second, OFlags::RDONLY, &locks, &mut None)));
    drop(kept(cache.open(&second, OFlags::RDONLY, &locks, &mut None)));
    assert!(
        pending(&mut Box::pin(queue.next())).await,
        "no lease is asked back and nothing is recalled"
    );
    assert!(idle.leased());
}

#[tokio::test]
async fn a_session_that_writes_the_file_recalls_the_pages_of_an_immutable_node_first() {
    let thread = LeaseThread::start(DescriptorBudget::new(2), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-written");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (pinned, identity) = pinned_file(&scratch, "file");
    let immutable = FileCache::new(1, identity, Coverage::Immutable, &recalls, thread.leases());
    let writable = FileCache::new(2, identity, Coverage::HostLease, &recalls, thread.leases());
    let reader = kept(immutable.open(&pinned, OFlags::RDONLY, &locks, &mut None));

    let Err(Unserved::Postponed(waiting)) = writable.open(&pinned, OFlags::RDWR, &locks, &mut None)
    else {
        panic!("the writer waits until the pages are recalled");
    };
    let recall = recall_sent(&recalls, &queue).await;
    recalls.replied(recall);
    waiting.ended().await.expect("the recall ends");
    let writer = writable
        .open(&pinned, OFlags::RDWR, &locks, &mut None)
        .unwrap_or_else(|_| panic!("the writer opens once the pages are recalled"));
    assert!(
        !immutable.leased(),
        "the immutable node is not leased while the file is written"
    );
    drop(writer);
    drop(reader);
}

#[tokio::test]
async fn an_immutable_file_is_not_leased_while_another_session_has_it_open_for_writing() {
    let thread = LeaseThread::start(DescriptorBudget::new(2), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-open-for-writing");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (pinned, identity) = pinned_file(&scratch, "file");
    let immutable = FileCache::new(1, identity, Coverage::Immutable, &recalls, thread.leases());
    // A session whose guest cannot be recalled takes no lease of its own.
    let writable = FileCache::new(
        2,
        identity,
        Coverage::HostLease,
        &Recalls::new(),
        thread.leases(),
    );
    let writer = writable
        .open(&pinned, OFlags::RDWR, &locks, &mut None)
        .unwrap_or_else(|_| panic!("the writer opens"));
    assert!(!writable.leased());

    drop(uncached(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
    drop(writer);
    drop(kept(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
}

#[tokio::test]
async fn the_pages_an_immutable_node_keeps_after_its_last_close_are_recalled_by_a_writer() {
    let thread = LeaseThread::start(DescriptorBudget::new(2), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-kept-written");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (pinned, identity) = pinned_file(&scratch, "file");
    let immutable = FileCache::new(1, identity, Coverage::Immutable, &recalls, thread.leases());
    let writable = FileCache::new(2, identity, Coverage::HostLease, &recalls, thread.leases());
    drop(kept(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
    assert!(immutable.leased(), "the closed node keeps its pages");

    let Err(Unserved::Postponed(waiting)) = writable.open(&pinned, OFlags::RDWR, &locks, &mut None)
    else {
        panic!("the writer waits until the kept pages are recalled");
    };
    let recall = recall_sent(&recalls, &queue).await;
    recalls.replied(recall);
    waiting.ended().await.expect("the recall ends");
    let writer = writable
        .open(&pinned, OFlags::RDWR, &locks, &mut None)
        .unwrap_or_else(|_| panic!("the writer opens once the pages are recalled"));
    assert!(!immutable.leased());
    drop(writer);
}

#[tokio::test(start_paused = true)]
async fn pages_whose_recall_went_unanswered_are_dropped_at_the_next_open() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("immutable-unanswered");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_millis(500)).await;
    let locks = FileLocks::new(&Memory::host());
    let (pinned, identity) = pinned_file(&scratch, "file");
    let immutable = FileCache::new(1, identity, Coverage::Immutable, &recalls, &leases.leases);
    // A session whose guest cannot be recalled takes no lease of its own.
    let writable = FileCache::new(
        2,
        identity,
        Coverage::HostLease,
        &Recalls::new(),
        &leases.leases,
    );
    drop(kept(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));

    let Err(Unserved::Postponed(waiting)) = writable.open(&pinned, OFlags::RDWR, &locks, &mut None)
    else {
        panic!("the writer waits until the kept pages are recalled");
    };
    waiting.ended().await.expect("the recall closes unanswered");
    drop(waiting);
    let writer = writable
        .open(&pinned, OFlags::RDWR, &locks, &mut None)
        .unwrap_or_else(|_| panic!("the writer opens once the recall closed"));
    drop(writer);

    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_millis(500)).await;
    let grant = cached(immutable.open(&pinned, OFlags::RDONLY, &locks, &mut None));
    assert_eq!(
        grant.pages(),
        Pages::Taken,
        "the guest may still have the pages from before the write"
    );
}

#[tokio::test]
async fn an_immutable_file_is_not_leased_while_a_change_of_the_server_runs() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-changing");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (pinned, identity) = pinned_file(&scratch, "file");
    let immutable = FileCache::new(1, identity, Coverage::Immutable, &recalls, thread.leases());
    let change = thread.leases().count_writer(identity);

    drop(uncached(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
    drop(change);
    drop(kept(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
}

#[tokio::test]
async fn a_retired_immutable_node_has_its_pages_recalled_and_takes_no_lease_after() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("immutable-retired");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (pinned, identity) = pinned_file(&scratch, "file");
    let immutable = FileCache::new(1, identity, Coverage::Immutable, &recalls, thread.leases());
    let reader = kept(immutable.open(&pinned, OFlags::RDONLY, &locks, &mut None));

    immutable.retire();
    let recall = recall_sent(&recalls, &queue).await;
    recalls.replied(recall);
    assert!(!immutable.leased(), "the pages are given up");
    drop(reader);
    drop(uncached(immutable.open(
        &pinned,
        OFlags::RDONLY,
        &locks,
        &mut None,
    )));
}

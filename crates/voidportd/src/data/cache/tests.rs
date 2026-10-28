use super::*;
use std::path::Path;
use std::time::Duration;

use rustix::fs::Mode;
use voidport_memory::Memory;
use voidport_test_host::TempDir;

use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::LeaseThread;
use crate::data::pending;
use crate::data::rig::{pinned_file, renew_window, sent_recall};
use crate::data::subscribe::NotificationQueue;
use crate::host::Io;

async fn recall_sent(recalls: &Recalls, queue: &Arc<NotificationQueue>) -> u64 {
    sent_recall(recalls, queue).await.recall.get()
}

fn uncached(grant: Result<Grant, Unserved>) -> Grant {
    let Ok(grant) = grant else {
        panic!("the file opens");
    };
    assert_eq!(grant.pages(), Pages::Uncached);
    grant
}

fn cached(grant: Result<Grant, Unserved>) -> Grant {
    let Ok(grant) = grant else {
        panic!("the file opens");
    };
    assert_ne!(grant.pages(), Pages::Uncached);
    grant
}

/// The writer blocks the lease at the open.
fn uncached_beside_a_host_writer(cache: &Arc<FileCache>, pinned: &NodeFd, path: &Path) -> Grant {
    let writer =
        rustix::fs::open(path, OFlags::WRONLY, Mode::empty()).expect("the host writer opens");
    let grant = uncached(cache.open(
        pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        None,
    ));
    drop(writer);
    grant
}

fn postponed(served: Result<Io, Unserved>) -> Postponed {
    let Err(Unserved::Postponed(postponed)) = served else {
        panic!("the read waits");
    };
    postponed
}

#[tokio::test]
async fn a_recall_without_a_reply_closes_once_the_window_has_surely_passed() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("recall-deadline");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    renew_window(&recalls, Duration::from_millis(500)).await;
    drop(cache.open(&pinned, OFlags::RDONLY, &locks, None));
    assert!(cache.leased(), "the file is leased");

    let Err(Unserved::Postponed(recalling)) = cache.open(&pinned, OFlags::RDWR, &locks, None)
    else {
        panic!("an open for writing recalls the pages of the read lease first");
    };
    recalling.ended().await.expect("the recall closes");
    assert!(!cache.leased(), "the lease is given up without a reply");
}

#[tokio::test]
async fn a_read_into_the_page_cache_goes_on_while_the_budget_is_full() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("fill-full-budget");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let busy = thread.leases().slot(&cache).expect("the budget has room");

    let grant = uncached_beside_a_host_writer(&cache, &pinned, &scratch.join("file"));
    drop(grant.filling().expect("the read goes on"));
    assert!(cache.leased());
    drop(busy);
}

#[tokio::test]
async fn a_read_into_the_page_cache_asks_no_lease_back() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("fill-asks-nothing");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (first, identity) = pinned_file(&scratch, "first");
    let idle = FileCache::new(1, identity, &recalls, thread.leases());
    drop(idle.open(&first, OFlags::RDONLY, &locks, None));
    assert!(idle.leased(), "the closed file has the only slot");

    let (second, identity) = pinned_file(&scratch, "second");
    let cache = FileCache::new(2, identity, &recalls, thread.leases());
    let grant = uncached_beside_a_host_writer(&cache, &second, &scratch.join("second"));
    drop(grant.filling().expect("the read goes on"));
    assert!(cache.leased());
    assert!(
        pending(&mut Box::pin(queue.next())).await,
        "no lease is asked back"
    );
    assert!(idle.leased());
}

#[tokio::test]
async fn a_lease_takes_a_slot_once_its_last_handle_is_closed_or_is_given_up() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("lease-slot-on-close");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (first, identity) = pinned_file(&scratch, "first");
    let first_cache = FileCache::new(1, identity, &recalls, thread.leases());
    let (second, identity) = pinned_file(&scratch, "second");
    let second_cache = FileCache::new(2, identity, &recalls, thread.leases());
    let first_grant = cached(first_cache.open(&first, OFlags::RDONLY, &locks, None));
    let second_grant = cached(second_cache.open(&second, OFlags::RDONLY, &locks, None));

    drop(first_grant);
    assert!(first_cache.leased(), "the closed file takes the only slot");
    assert!(
        pending(&mut Box::pin(queue.next())).await,
        "nothing is recalled"
    );

    drop(second_grant);
    let refused = sent_recall(&recalls, &queue).await;
    let asked = sent_recall(&recalls, &queue).await;
    assert_eq!(
        (refused.node_id.get(), asked.node_id.get()),
        (2, 1),
        "the budget refuses the second file a slot and asks the first back"
    );
    recalls.replied(refused.recall.get());
    recalls.replied(asked.recall.get());
    assert!(!second_cache.leased());
    assert!(!first_cache.leased());
}

#[tokio::test]
async fn a_lease_settled_by_a_recall_is_given_up_once_its_last_handle_finds_no_slot() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("settle-without-slot");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let busy = thread.leases().slot(&cache).expect("the budget has room");
    let grant = cached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        None,
    ));

    let path = scratch.join("file");
    let breaking = rustix::fs::open(&path, OFlags::WRONLY | OFlags::NONBLOCK, Mode::empty());
    assert_eq!(
        breaking.err(),
        Some(Errno::WOULDBLOCK),
        "the writer breaks the lease"
    );
    recalls.replied(recall_sent(&recalls, &queue).await);
    drop(rustix::fs::open(&path, OFlags::WRONLY, Mode::empty()).expect("the writer opens"));
    let settling = recall_sent(&recalls, &queue).await;
    assert!(
        cache.leased(),
        "the lease is gained again once the writer is gone"
    );

    drop(grant);
    recalls.replied(settling);
    assert!(!cache.leased());
    drop(busy);
}

#[tokio::test]
async fn a_read_into_the_page_cache_waits_for_the_first_renewal() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("fill-renewal");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let grant = uncached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        None,
    ));

    let waiting = postponed(grant.filling());
    let mut ended = Box::pin(waiting.ended());
    assert!(pending(&mut ended).await, "the guest has no window yet");
    renew_window(&recalls, Duration::from_secs(60)).await;
    ended.await.expect("the window is renewed");
    drop(grant.filling().expect("the read goes on"));
    assert!(cache.leased());
}

#[tokio::test]
async fn a_read_into_the_page_cache_fails_with_eio_once_the_lease_thread_has_ended() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("fill-unleased");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    drop(thread);
    let grant = uncached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        None,
    ));

    assert!(
        matches!(grant.filling(), Err(Unserved::Failed(Errno::IO))),
        "no break of a lease would arrive"
    );
}

#[tokio::test]
async fn a_read_into_the_page_cache_waits_for_an_open_that_widens_the_description() {
    let thread = LeaseThread::start(DescriptorBudget::new(2)).expect("the lease thread starts");
    let scratch = TempDir::new("fill-widening");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    let writer = rustix::fs::open(scratch.join("file"), OFlags::WRONLY, Mode::empty())
        .expect("the host writer opens");
    let grant = uncached(cache.open(&pinned, OFlags::RDONLY, &locks, None));
    drop(writer);
    let Ok(cached) = cache.open(&pinned, OFlags::RDONLY, &locks, None) else {
        panic!("the file opens");
    };
    assert!(cache.leased(), "the read lease is taken");

    let Err(Unserved::Postponed(widening)) = cache.open(&pinned, OFlags::RDWR, &locks, None) else {
        panic!("an open for writing recalls the pages of the read lease first");
    };
    let recall = recall_sent(&recalls, &queue).await;
    drop(cached);
    recalls.replied(recall);
    assert!(!cache.leased(), "the read lease is given up");
    let waiting = postponed(grant.filling());
    let mut ended = Box::pin(waiting.ended());
    assert!(
        pending(&mut ended).await,
        "a lease now would be on the description opened for reading"
    );

    widening.ended().await.expect("the recall closed");
    let Ok(read_write) = cache.open(&pinned, OFlags::RDWR, &locks, None) else {
        panic!("the open for writing goes on");
    };
    drop(widening);
    ended
        .await
        .expect("no open widens the description any more");
    let io = grant.filling().expect("the read goes on");
    assert!(cache.leased());
    assert!(io.description().access().contains(OFlags::RDWR));
    drop(read_write);
}

#[tokio::test]
async fn an_open_takes_no_lease_on_the_description_that_a_waiting_open_replaces() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = TempDir::new("open-widening");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    let grant = uncached_beside_a_host_writer(&cache, &pinned, &scratch.join("file"));
    let reading = cached(cache.open(&pinned, OFlags::RDONLY, &locks, None));
    let Err(Unserved::Postponed(widening)) = cache.open(&pinned, OFlags::RDWR, &locks, None) else {
        panic!("an open for writing recalls the pages of the read lease first");
    };
    let recall = recall_sent(&recalls, &queue).await;
    drop(reading);
    recalls.replied(recall);
    assert!(!cache.leased(), "the read lease is given up");

    let other = uncached(cache.open(&pinned, OFlags::RDONLY, &locks, None));
    assert!(
        !cache.leased(),
        "the open for writing would recall a lease on the description opened for reading"
    );
    widening.ended().await.expect("the recall closed");
    let Ok(read_write) = cache.open(&pinned, OFlags::RDWR, &locks, None) else {
        panic!("the open for writing goes on");
    };
    drop(widening);
    assert!(cache.leased());
    assert!(
        pending(&mut Box::pin(queue.next())).await,
        "nothing is recalled again"
    );
    drop(grant.filling().expect("the read goes on"));
    drop((other, read_write));
}

use super::*;
use std::time::Duration;

use rustix::fs::Mode;
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::ops::recall::Recall;
use voidport_session::Window;
use voidport_test_host::Scratch;

use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::LeaseThread;
use crate::data::pending;
use crate::data::subscribe::{Notice, NotificationQueue, Wake};
use crate::host::Io;
use crate::host::attr::HostAttr;

fn pinned(scratch: &Scratch, name: &str) -> (Arc<OwnedFd>, NodeIdentity) {
    let pinned = Arc::new(
        rustix::fs::open(scratch.file(name, b"data"), OFlags::PATH, Mode::empty())
            .expect("the file opens by path"),
    );
    let identity = HostAttr::of(pinned.as_fd())
        .expect("stattable")
        .node_identity();
    (pinned, identity)
}

async fn renew(recalls: &Recalls, length: Duration) {
    let window = Window::new(length, Duration::from_millis(100));
    recalls.renew(window.expect("a window")).await;
}

async fn recall_sent(queue: &NotificationQueue) -> u64 {
    let Wake::Notice(Notice::Frame(bytes)) = queue.next().await else {
        panic!("a recall is sent");
    };
    let frame = Frame::parse(&bytes, &LIMITS).expect("a frame");
    frame
        .notification::<Recall>()
        .expect("a recall")
        .body()
        .recall
        .get()
}

fn uncached(grant: Result<Grant, Unserved>) -> Grant {
    let Ok(grant) = grant else {
        panic!("the file opens");
    };
    assert_eq!(grant.pages(), Pages::Uncached);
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
    let scratch = Scratch::new("recall-deadline");
    let (pinned, identity) = pinned(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let locks = FileLocks::default();
    renew(&recalls, Duration::from_millis(500)).await;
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
async fn a_read_into_the_page_cache_waits_until_a_lease_gives_its_slot_back() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = Scratch::new("fill-budget");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::default();
    let (first, identity) = pinned(&scratch, "first");
    let idle = FileCache::new(1, identity, &recalls, thread.leases());
    drop(idle.open(&first, OFlags::RDONLY, &locks, None));
    assert!(idle.leased(), "the only slot of the budget is idle");

    let (second, identity) = pinned(&scratch, "second");
    let cache = FileCache::new(2, identity, &recalls, thread.leases());
    let grant = uncached(cache.open(&second, OFlags::RDONLY, &locks, None));
    let recall = recall_sent(&queue).await;
    let waiting = postponed(grant.filling());
    let mut ended = Box::pin(waiting.ended());
    assert!(
        pending(&mut ended).await,
        "the idle lease has its slot until the guest replies to its recall"
    );

    idle.recalled(recall);
    ended.await.expect("the slot is given back");
    grant.filling().expect("the read goes on");
    assert!(cache.leased());
}

#[tokio::test]
async fn a_read_into_the_page_cache_waits_for_the_first_renewal() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = Scratch::new("fill-renewal");
    let (pinned, identity) = pinned(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let grant = uncached(cache.open(&pinned, OFlags::RDONLY, &FileLocks::default(), None));

    let waiting = postponed(grant.filling());
    let mut ended = Box::pin(waiting.ended());
    assert!(pending(&mut ended).await, "the guest has no window yet");
    renew(&recalls, Duration::from_secs(60)).await;
    ended.await.expect("the window is renewed");
    grant.filling().expect("the read goes on");
    assert!(cache.leased());
}

#[tokio::test]
async fn a_read_into_the_page_cache_fails_with_eio_once_the_lease_thread_has_ended() {
    let thread = LeaseThread::start(DescriptorBudget::new(1)).expect("the lease thread starts");
    let scratch = Scratch::new("fill-unleased");
    let (pinned, identity) = pinned(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    drop(thread);
    let grant = uncached(cache.open(&pinned, OFlags::RDONLY, &FileLocks::default(), None));

    assert!(
        matches!(grant.filling(), Err(Unserved::Failed(Errno::IO))),
        "no break of a lease would arrive"
    );
}

#[tokio::test]
async fn a_read_into_the_page_cache_waits_for_an_open_that_widens_the_description() {
    let thread = LeaseThread::start(DescriptorBudget::new(2)).expect("the lease thread starts");
    let scratch = Scratch::new("fill-widening");
    let (pinned, identity) = pinned(&scratch, "file");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, &recalls, thread.leases());
    let locks = FileLocks::default();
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
    let recall = recall_sent(&queue).await;
    drop(cached);
    cache.recalled(recall);
    assert!(!cache.leased(), "the read lease is given up");
    let waiting = postponed(grant.filling());
    let mut ended = Box::pin(waiting.ended());
    assert!(
        pending(&mut ended).await,
        "a lease now would be on the description opened for reading"
    );

    widening.ended().await.expect("the recall closed");
    let Ok(writing) = cache.open(&pinned, OFlags::RDWR, &locks, None) else {
        panic!("the open for writing goes on");
    };
    drop(widening);
    ended
        .await
        .expect("no open widens the description any more");
    let io = grant.filling().expect("the read goes on");
    assert!(cache.leased());
    assert!(io.description().access().contains(OFlags::RDWR));
    drop(writing);
}

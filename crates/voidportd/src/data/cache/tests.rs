mod immutable;
mod lapse;
mod refused;
mod stop;
mod window;

use super::*;
use std::path::Path;
use std::time::Duration;

use rustix::fs::Mode;
use voidport_memory::Memory;
use voidport_test_host::TempDir;

use super::contend::Claim;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::{LeaseThread, Leases};
use crate::data::locks::{FileFlocks, FileLocks, HandleRelease, LockRoom, Placed};
use crate::data::rig::{pinned_file, pinned_path, renew_window, sent_recall, window};
use crate::data::subscribe::NotificationQueue;
use crate::data::tests::pending;
use crate::host::Io;
use crate::host::lock::{FlockMode, LockKind, LockRange};

async fn recall_sent(recalls: &Recalls, queue: &Arc<NotificationQueue>) -> u64 {
    sent_recall(recalls, queue).await.recall.get()
}

pub(super) fn uncached(grant: Result<Grant, Unserved>) -> Grant {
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
        &mut None,
    ));
    drop(writer);
    grant
}

pub(super) fn postponed(served: Result<Io, Unserved>) -> Postponed {
    let Err(Unserved::Postponed(postponed)) = served else {
        panic!("the read waits");
    };
    postponed
}

#[tokio::test(start_paused = true)]
async fn a_recall_without_a_reply_closes_once_the_window_has_surely_passed() {
    let leases = ServedLeases::start(DescriptorBudget::new(1));
    let scratch = TempDir::new("recall-deadline");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, &leases.leases);
    let locks = FileLocks::new(&Memory::host());
    renew_window(&recalls, Duration::from_millis(500)).await;
    drop(cache.open(&pinned, OFlags::RDONLY, &locks, &mut None));
    assert!(cache.leased(), "the file is leased");

    let Err(Unserved::Postponed(recalling)) = cache.open(&pinned, OFlags::RDWR, &locks, &mut None)
    else {
        panic!("an open for writing recalls the pages of the read lease first");
    };
    recalling.ended().await.expect("the recall closes");
    assert!(!cache.leased(), "the lease is given up without a reply");
}

#[tokio::test]
async fn a_read_into_the_page_cache_goes_on_while_the_budget_is_full() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("fill-full-budget");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let busy = thread.leases().slot(&cache).expect("the budget has room");

    let grant = uncached_beside_a_host_writer(&cache, &pinned, &scratch.join("file"));
    drop(grant.filling().expect("the read goes on"));
    assert!(cache.leased());
    drop(busy);
}

#[tokio::test]
async fn a_read_into_the_page_cache_asks_no_lease_back() {
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("fill-asks-nothing");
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
    let cache = FileCache::new(2, identity, Coverage::HostLease, &recalls, thread.leases());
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
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("lease-slot-on-close");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let locks = FileLocks::new(&Memory::host());
    let (first, identity) = pinned_file(&scratch, "first");
    let first_cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let (second, identity) = pinned_file(&scratch, "second");
    let second_cache = FileCache::new(2, identity, Coverage::HostLease, &recalls, thread.leases());
    let first_grant = cached(first_cache.open(&first, OFlags::RDONLY, &locks, &mut None));
    let second_grant = cached(second_cache.open(&second, OFlags::RDONLY, &locks, &mut None));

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
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("settle-without-slot");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let (pinned, identity) = pinned_file(&scratch, "file");
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let busy = thread.leases().slot(&cache).expect("the budget has room");
    let grant = cached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        &mut None,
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
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("fill-renewal");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let grant = uncached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        &mut None,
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
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("fill-unleased");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let recalls = Recalls::new();
    recalls.route(Some(&NotificationQueue::new()));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    drop(thread);
    let grant = uncached(cache.open(
        &pinned,
        OFlags::RDONLY,
        &FileLocks::new(&Memory::host()),
        &mut None,
    ));

    assert!(
        matches!(grant.filling(), Err(Unserved::Failed(Errno::IO))),
        "no break of a lease would arrive"
    );
}

#[tokio::test]
async fn a_read_into_the_page_cache_waits_for_an_open_that_widens_the_description() {
    let thread = LeaseThread::start(DescriptorBudget::new(2), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("fill-widening");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    let writer = rustix::fs::open(scratch.join("file"), OFlags::WRONLY, Mode::empty())
        .expect("the host writer opens");
    let grant = uncached(cache.open(&pinned, OFlags::RDONLY, &locks, &mut None));
    drop(writer);
    let Ok(cached) = cache.open(&pinned, OFlags::RDONLY, &locks, &mut None) else {
        panic!("the file opens");
    };
    assert!(cache.leased(), "the read lease is taken");

    let Err(Unserved::Postponed(widening)) = cache.open(&pinned, OFlags::RDWR, &locks, &mut None)
    else {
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
    let Ok(read_write) = cache.open(&pinned, OFlags::RDWR, &locks, &mut None) else {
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
    let thread = LeaseThread::start(DescriptorBudget::new(1), tokio::runtime::Handle::current())
        .expect("the lease thread starts");
    let scratch = TempDir::new("open-widening");
    let (pinned, identity) = pinned_file(&scratch, "file");
    let queue = NotificationQueue::new();
    let recalls = Recalls::new();
    recalls.route(Some(&queue));
    renew_window(&recalls, Duration::from_secs(60)).await;
    let cache = FileCache::new(1, identity, Coverage::HostLease, &recalls, thread.leases());
    let locks = FileLocks::new(&Memory::host());
    let grant = uncached_beside_a_host_writer(&cache, &pinned, &scratch.join("file"));
    let reading = cached(cache.open(&pinned, OFlags::RDONLY, &locks, &mut None));
    let Err(Unserved::Postponed(widening)) = cache.open(&pinned, OFlags::RDWR, &locks, &mut None)
    else {
        panic!("an open for writing recalls the pages of the read lease first");
    };
    let recall = recall_sent(&recalls, &queue).await;
    drop(reading);
    recalls.replied(recall);
    assert!(!cache.leased(), "the read lease is given up");

    let other = uncached(cache.open(&pinned, OFlags::RDONLY, &locks, &mut None));
    assert!(
        !cache.leased(),
        "the open for writing would recall a lease on the description opened for reading"
    );
    widening.ended().await.expect("the recall closed");
    let Ok(read_write) = cache.open(&pinned, OFlags::RDWR, &locks, &mut None) else {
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

/// The window the sessions of the tests below grant their guests.
pub(super) const WINDOW: Duration = Duration::from_secs(60);

/// The leases, served on the runtime of the test, whose clock is paused: it
/// runs ahead only while every task waits, and then to the next timer.
pub(super) struct ServedLeases {
    pub(super) leases: Arc<Leases>,
    serving: tokio::task::JoinHandle<()>,
}

impl ServedLeases {
    pub(super) fn start(budget: Arc<DescriptorBudget>) -> Self {
        let (leases, serving) = Leases::serve_here(budget, tokio::runtime::Handle::current())
            .expect("the leases are served");
        Self {
            leases,
            serving: tokio::spawn(serving),
        }
    }
}

impl Drop for ServedLeases {
    fn drop(&mut self) {
        self.serving.abort();
    }
}

/// The wait of `postponed`, which fails the test once nothing is left that
/// could end it. The last timer the leases arm is the deadline of a recall,
/// once the window has surely passed since the renewal, so the paused clock
/// runs past it only once every other wait is over.
pub(super) async fn ends(postponed: &Postponed) -> Result<(), Errno> {
    tokio::time::timeout(window(WINDOW).surely_passed(), postponed.ended())
        .await
        .expect("nothing is left that could end the wait")
}

/// A session of the server with one handle on the file, whose guest replies to
/// a recall once no read of the session is in flight, as a guest kernel does,
/// whose drop of the pages waits for the pages those reads fill.
pub(super) struct Session {
    queue: Arc<NotificationQueue>,
    pub(super) recalls: Arc<Recalls>,
    pub(super) cache: Arc<FileCache>,
    pinned: NodeFd,
    locks: Arc<FileLocks>,
    reads: tokio::sync::RwLock<()>,
}

impl Session {
    pub(super) async fn start(leases: &Arc<Leases>, path: &Path, node_id: u64) -> Self {
        let queue = NotificationQueue::new();
        let recalls = Recalls::new();
        recalls.route(Some(&queue));
        renew_window(&recalls, WINDOW).await;
        let (pinned, identity) = pinned_path(path);
        let cache = FileCache::new(node_id, identity, Coverage::HostLease, &recalls, leases);
        Self {
            queue,
            recalls,
            cache,
            pinned,
            locks: Arc::new(FileLocks::new(&Memory::host())),
            reads: tokio::sync::RwLock::default(),
        }
    }

    pub(super) fn open(&self, flags: OFlags) -> Result<Grant, Unserved> {
        self.cache.open(&self.pinned, flags, &self.locks, &mut None)
    }

    pub(super) async fn answer_recall(&self) {
        let recall = self.recalled().await;
        self.reply(recall).await;
    }

    /// The next recall sent to the guest. Fails the test once nothing is left
    /// that could send it, as [`ends`] does.
    pub(super) async fn recalled(&self) -> u64 {
        tokio::time::timeout(
            window(WINDOW).surely_passed(),
            recall_sent(&self.recalls, &self.queue),
        )
        .await
        .expect("nothing is left that could send a recall")
    }

    pub(super) async fn reply(&self, recall: u64) {
        let _no_read_in_flight = self.reads.write().await;
        self.recalls.replied(recall);
    }

    async fn answering(self: Arc<Self>) {
        loop {
            self.reply(recall_sent(&self.recalls, &self.queue).await)
                .await;
        }
    }
}

/// Two sessions open the file while a host writer blocks every lease, so
/// neither handle caches pages, and the writer is gone afterwards.
async fn unleased_pair(leases: &ServedLeases, path: &Path) -> [(Session, Grant); 2] {
    let writer =
        rustix::fs::open(path, OFlags::WRONLY, Mode::empty()).expect("the host writer opens");
    let writing = Session::start(&leases.leases, path, 1).await;
    let reading = Session::start(&leases.leases, path, 2).await;
    let written = uncached(writing.open(OFlags::RDWR));
    let read = uncached(reading.open(OFlags::RDONLY));
    drop(writer);
    [(writing, written), (reading, read)]
}

fn read_through(io: &Io) -> Vec<u8> {
    let mut bytes = vec![0; 16];
    let read = rustix::io::pread(io.description().fd(), &mut bytes, 0).expect("readable");
    bytes.truncate(read);
    bytes
}

/// A request waits for whatever it is postponed by, as the connection does,
/// until it goes on.
async fn served(mut request: impl FnMut() -> Result<Io, Unserved>) -> Io {
    loop {
        match request() {
            Ok(io) => return io,
            Err(Unserved::Postponed(postponed)) => {
                ends(&postponed).await.expect("the wait ends");
            }
            Err(Unserved::Failed(errno)) => panic!("the request fails with {errno}"),
        }
    }
}

/// Each description blocks the lease of the other session, and neither session
/// would close it for as long as its handle is open.
#[tokio::test(start_paused = true)]
async fn two_sessions_holding_the_file_without_a_lease_both_read_it_into_the_page_cache() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-both-unleased");
    let path = scratch.write("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;

    let pending = postponed(written.filling());
    ends(&pending)
        .await
        .expect("the reading session closes its description");
    assert_eq!(
        read_through(&written.filling().expect("the read goes on")),
        b"data"
    );
    assert!(writing.cache.leased());

    let Err(Unserved::Postponed(recalling)) = read.filling() else {
        panic!("the reading session opens its description again once the write lease is recalled");
    };
    writing.answer_recall().await;
    ends(&recalling).await.expect("the write lease is given up");
    let io = served(|| read.filling()).await;
    assert_eq!(read_through(&io), b"data");
    assert!(reading.cache.leased());
    assert!(!writing.cache.leased());
}

#[tokio::test(start_paused = true)]
async fn a_session_whose_read_lease_was_broken_reads_into_the_page_cache_beside_a_writing_session()
{
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-after-break");
    let path = scratch.write("file", b"data");
    let reading = Session::start(&leases.leases, &path, 1).await;
    let writing = Session::start(&leases.leases, &path, 2).await;
    let Ok(cached) = reading.open(OFlags::RDONLY) else {
        panic!("the file opens");
    };
    assert!(reading.cache.leased(), "the read lease is taken");

    let Err(Unserved::Postponed(breaking)) = writing.open(OFlags::RDWR) else {
        panic!("the open for writing recalls the read lease first");
    };
    reading.answer_recall().await;
    ends(&breaking).await.expect("the read lease is given up");
    let Ok(written) = writing.open(OFlags::RDWR) else {
        panic!("the file opens for writing");
    };
    assert!(writing.cache.leased(), "the write lease is taken");

    // The writing session keeps its handle open throughout.
    let pending = postponed(cached.filling());
    writing.answer_recall().await;
    reading.answer_recall().await;
    ends(&pending)
        .await
        .expect("the read lease is gained again");
    assert_eq!(
        read_through(&cached.filling().expect("the read goes on")),
        b"data"
    );
    assert!(reading.cache.leased());
    assert!(!writing.cache.leased());
    drop(written);
}

/// The file was replaced by a rename, as `git` replaces `packed-refs`, so it
/// has no name left to be opened by.
#[tokio::test(start_paused = true)]
async fn a_description_that_gave_way_opens_again_after_the_file_was_unlinked() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-unlinked");
    let path = scratch.write("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;
    std::fs::remove_file(&path).expect("the file is unlinked");

    let pending = postponed(written.filling());
    ends(&pending)
        .await
        .expect("the reading session closes its description");
    let io = written.filling().expect("the write lease is held");
    assert_eq!(
        rustix::io::pwrite(io.description().fd(), b"DATA", 0).expect("writable"),
        4
    );
    drop(io);

    let Err(Unserved::Postponed(recalling)) = read.io() else {
        panic!("the reading session opens its description again once the write lease is recalled");
    };
    writing.answer_recall().await;
    ends(&recalling).await.expect("the write lease is given up");
    let io = read
        .io()
        .expect("the description opens again by the pinned file");
    assert_eq!(read_through(&io), b"DATA", "it is the unlinked file");
    drop(reading);
}

/// The open would wait in the kernel for the break of the read lease while it
/// holds the lock of its cache, which a break or a change of the file that the
/// leases of the server handle meanwhile needs, and here while it holds the
/// thread of the test, which replies to the recall.
///
/// The other server closes its handle while the recall is out, so the lease
/// it gives up with the reply leaves it nothing to take the lease again for,
/// and the open after the break runs once.
#[tokio::test]
async fn an_open_that_the_lease_of_another_server_blocks_waits_for_its_break_outside_the_cache() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let other_server =
        LeaseThread::start(DescriptorBudget::new(2), tokio::runtime::Handle::current())
            .expect("the lease thread starts");
    let scratch = TempDir::new("open-blocked");
    let path = scratch.write("file", b"data");
    let leasing = Session::start(other_server.leases(), &path, 1).await;
    let Ok(leased_open) = leasing.open(OFlags::RDONLY) else {
        panic!("the file opens");
    };
    assert!(leasing.cache.leased(), "the read lease is taken");
    let opening = Session::start(&leases.leases, &path, 2).await;

    let Err(Unserved::Postponed(breaking)) = opening.open(OFlags::RDWR) else {
        panic!("the open waits for the break of the read lease");
    };
    let recall = recall_sent(&leasing.recalls, &leasing.queue).await;
    drop(leased_open);
    leasing.reply(recall).await;
    breaking
        .ended()
        .await
        .expect("the other server gives the read lease up");
    let Ok(written) = opening.open(OFlags::RDWR) else {
        panic!("the open goes on once the read lease is broken");
    };
    assert!(
        !leasing.cache.leased(),
        "the read lease went with its recall"
    );
    drop(written);
}

/// The open would keep the description of the second session for as long as
/// its handle is open, and the first session would wait for its close.
#[tokio::test(start_paused = true)]
async fn a_description_opened_while_another_session_claims_the_lease_is_closed_after_its_use() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-claimed");
    let path = scratch.write("file", b"data");
    let claiming = Session::start(&leases.leases, &path, 1).await;
    let opening = Session::start(&leases.leases, &path, 2).await;
    let reader =
        rustix::fs::open(&path, OFlags::RDONLY, Mode::empty()).expect("the host reader opens");
    let written = uncached(claiming.open(OFlags::RDWR));
    let waiting = postponed(written.filling());

    let read = uncached(opening.open(OFlags::RDONLY));
    drop(reader);
    ends(&waiting)
        .await
        .expect("the host reader was the last opener");
    assert!(claiming.cache.leased());

    let Err(Unserved::Postponed(recalling)) = read.io() else {
        panic!("the description of the second session is closed");
    };
    claiming.answer_recall().await;
    ends(&recalling).await.expect("the write lease is given up");
    assert_eq!(read_through(&read.io().expect("the read goes on")), b"data");
}

/// Both run at once, and each recall is replied to as soon as the guest can.
#[tokio::test(start_paused = true)]
async fn two_sessions_that_read_into_the_page_cache_at_once_take_turns_with_the_lease() {
    const ROUNDS: usize = 20;
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-turns");
    let path = scratch.write("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;
    let writing = Arc::new(writing);
    let reading = Arc::new(reading);
    let answering = [
        tokio::spawn(Arc::clone(&writing).answering()),
        tokio::spawn(Arc::clone(&reading).answering()),
    ];

    let reads = |session: Arc<Session>, grant: Grant| async move {
        let mut read = Vec::new();
        for _ in 0..ROUNDS {
            let in_flight = session.reads.read().await;
            read.push(read_through(&served(|| grant.filling()).await));
            drop(in_flight);
            tokio::task::yield_now().await;
        }
        read
    };
    let (written, read) = tokio::join!(
        reads(Arc::clone(&writing), written),
        reads(Arc::clone(&reading), read)
    );
    for task in answering {
        task.abort();
    }
    assert_eq!(written, vec![b"data".to_vec(); ROUNDS]);
    assert_eq!(read, vec![b"data".to_vec(); ROUNDS]);
}

/// The owner of the locks that a guest process places.
const LOCK_OWNER: u64 = 1;

/// A lock of the session through `grant`, which keeps the description of the
/// session open until the session unlocks the file.
fn lock(session: &Session, grant: &Grant) {
    let description = grant
        .lock_description()
        .expect("the description of the session is usable");
    assert!(matches!(
        lock_record(session, LockKind::Read, &description),
        Ok(Placed::Done)
    ));
}

fn lock_record(
    session: &Session,
    kind: LockKind,
    description: &Arc<Description>,
) -> Result<Placed, Errno> {
    let waits = false;
    session.locks.place(
        HandleRelease::default().lock_requester(LOCK_OWNER),
        kind,
        LockRange::whole_file(),
        waits,
        description,
        LockRoom::default(),
    )
}

fn unlock(session: &Session) {
    let unlocked = session
        .locks
        .unlock(
            HandleRelease::default().lock_requester(LOCK_OWNER),
            LockRange::whole_file(),
            LockRoom::default(),
        )
        .expect("the file unlocks");
    assert!(matches!(unlocked, Placed::Done));
}

/// A known limitation: a description that gave way is closed only once
/// nothing of the session uses it, and its locks use it, so each session waits
/// for the other to unlock.
#[tokio::test(start_paused = true)]
async fn a_session_that_locks_the_file_holds_back_the_lease_of_the_other_until_it_unlocks() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-locked");
    let path = scratch.write("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;
    lock(&writing, &written);
    lock(&reading, &read);

    let writes = postponed(written.filling());
    let reads = postponed(read.filling());
    assert!(
        !writing.cache.leased() && !reading.cache.leased(),
        "the description each lock keeps open blocks the lease of the other session"
    );

    unlock(&reading);
    ends(&writes)
        .await
        .expect("the description of the reading session is closed");
    assert_eq!(
        read_through(&written.filling().expect("the read goes on")),
        b"data"
    );
    writing.answer_recall().await;
    assert!(
        !reading.cache.leased(),
        "the lock of the writing session keeps its description open after its lease"
    );

    unlock(&writing);
    ends(&reads)
        .await
        .expect("the description of the writing session is closed");
    assert_eq!(
        read_through(&read.filling().expect("the read goes on")),
        b"data"
    );
    assert!(reading.cache.leased());
}

/// The lock of the writing session keeps its description open, so the write
/// lease that the cached handle waits for cannot be gained until it unlocks,
/// and a lock that waited for that lease would wait for as long.
#[tokio::test(start_paused = true)]
async fn a_lock_through_a_handle_whose_session_waits_for_the_lease_is_placed_without_waiting() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("lock-waiting");
    let path = scratch.write("file", b"data");
    let waiting = Session::start(&leases.leases, &path, 1).await;
    let other = Session::start(&leases.leases, &path, 2).await;
    let grant = cached(waiting.open(OFlags::RDWR));
    assert!(waiting.cache.leased(), "the write lease is taken");
    lock(&waiting, &grant);

    let Err(Unserved::Postponed(breaking)) = other.open(OFlags::RDWR) else {
        panic!("the open for writing recalls the write lease first");
    };
    waiting.answer_recall().await;
    ends(&breaking).await.expect("the write lease is given up");
    let written = uncached(other.open(OFlags::RDWR));
    lock(&other, &written);
    unlock(&waiting);
    drop(postponed(grant.io()));

    let description = grant
        .lock_description()
        .expect("a lock waits for no lease of the session");
    assert!(matches!(
        lock_record(&waiting, LockKind::Read, &description),
        Ok(Placed::Done)
    ));
    assert_eq!(
        lock_record(&waiting, LockKind::Write, &description).err(),
        Some(Errno::AGAIN),
        "the read lock of the writing session is in the way"
    );
    let flocks = Arc::new(FileFlocks::new(&Memory::host()));
    let waits = false;
    let flocked = flocks.place(
        HandleRelease::default().lock_requester(LOCK_OWNER),
        FlockMode::Shared,
        waits,
        || Ok(description),
        LockRoom::default(),
    );
    assert!(matches!(flocked, Ok(Placed::Done)));
    drop(postponed(grant.io()));
    drop(written);
}

/// The reading session claims the lease first, and its only waiting request
/// is dropped, as a request that is cancelled or whose connection stops.
#[tokio::test(start_paused = true)]
async fn a_claimant_whose_waiting_request_is_dropped_lets_the_other_session_take_the_lease() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = TempDir::new("fill-interrupted");
    let path = scratch.write("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;
    let host_writer =
        rustix::fs::open(&path, OFlags::WRONLY, Mode::empty()).expect("the host writer opens");
    let reads = postponed(read.filling());
    let writes = postponed(written.filling());
    assert!(
        reading
            .cache
            .presence()
            .stops(Kind::Write, Claim::Contending),
        "the host writer blocks the lease that the reading session claims"
    );

    drop(reads);
    drop(host_writer);
    ends(&writes)
        .await
        .expect("the reading session no longer claims the lease");
    assert_eq!(
        read_through(&written.filling().expect("the read goes on")),
        b"data"
    );
    assert!(writing.cache.leased());
}

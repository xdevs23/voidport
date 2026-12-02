use super::*;
use std::time::Duration;

use rustix::fs::Mode;
use voidport_proto::frame::Frame;
use voidport_proto::limits::LIMITS;
use voidport_proto::ops::recall::Recall;
use voidport_session::Window;
use voidport_test_host::Scratch;

use super::contend::Claim;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::leases::{LeaseThread, Leases};
use crate::data::locks::Placed;
use crate::data::pending;
use crate::data::subscribe::{Notice, NotificationQueue, Wake};
use crate::host::Io;
use crate::host::attr::HostAttr;
use crate::host::lock::{LockKind, LockRange};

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

/// How often the guests of these tests renew their window.
const RENEWAL_PERIOD: Duration = Duration::from_millis(100);

fn window(length: Duration) -> Window {
    Window::new(length, RENEWAL_PERIOD).expect("a window")
}

async fn renew(recalls: &Recalls, length: Duration) {
    recalls.renew(window(length)).await;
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

pub(super) fn postponed(served: Result<Io, Unserved>) -> Postponed {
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

/// The window the sessions of the tests below grant their guests.
const WINDOW: Duration = Duration::from_secs(60);

/// The leases, served on the runtime of the test, whose clock is paused: it
/// runs ahead only while every task waits, and then to the next timer.
pub(super) struct ServedLeases {
    pub(super) leases: Arc<Leases>,
    serving: tokio::task::JoinHandle<()>,
}

impl ServedLeases {
    pub(super) fn start(budget: Arc<DescriptorBudget>) -> Self {
        let (leases, serving) = Leases::serve_here(budget).expect("the leases are served");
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
    pub(super) cache: Arc<FileCache>,
    pinned: Arc<OwnedFd>,
    locks: FileLocks,
    reads: tokio::sync::RwLock<()>,
}

impl Session {
    pub(super) async fn start(leases: &Arc<Leases>, path: &std::path::Path, node_id: u64) -> Self {
        let queue = NotificationQueue::new();
        let recalls = Recalls::new();
        recalls.route(Some(&queue));
        renew(&recalls, WINDOW).await;
        let pinned = Arc::new(
            rustix::fs::open(path, OFlags::PATH, Mode::empty()).expect("the file opens by path"),
        );
        let identity = HostAttr::of(pinned.as_fd())
            .expect("stattable")
            .node_identity();
        let cache = FileCache::new(node_id, identity, &recalls, leases);
        Self {
            queue,
            cache,
            pinned,
            locks: FileLocks::default(),
            reads: tokio::sync::RwLock::default(),
        }
    }

    pub(super) fn open(&self, flags: OFlags) -> Result<Grant, Unserved> {
        self.cache.open(&self.pinned, flags, &self.locks, None)
    }

    /// Fails the test once nothing is left that could send the recall, as
    /// [`ends`] does.
    pub(super) async fn answer_recall(&self) {
        let recall = tokio::time::timeout(window(WINDOW).surely_passed(), recall_sent(&self.queue))
            .await
            .expect("nothing is left that could send a recall");
        self.reply(recall).await;
    }

    async fn reply(&self, recall: u64) {
        let _no_read_in_flight = self.reads.write().await;
        self.cache.recalled(recall);
    }

    async fn answering(self: Arc<Self>) {
        loop {
            self.reply(recall_sent(&self.queue).await).await;
        }
    }
}

/// Two sessions open the file while a host writer blocks every lease, so
/// neither handle caches pages, and the writer is gone afterwards.
async fn unleased_pair(leases: &ServedLeases, path: &std::path::Path) -> [(Session, Grant); 2] {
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
    let scratch = Scratch::new("fill-both-unleased");
    let path = scratch.file("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;

    let waiting = postponed(written.filling());
    ends(&waiting)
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
    let scratch = Scratch::new("fill-after-break");
    let path = scratch.file("file", b"data");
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
    let waiting = postponed(cached.filling());
    writing.answer_recall().await;
    reading.answer_recall().await;
    ends(&waiting)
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
    let scratch = Scratch::new("fill-unlinked");
    let path = scratch.file("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;
    std::fs::remove_file(&path).expect("the file is unlinked");

    let waiting = postponed(written.filling());
    ends(&waiting)
        .await
        .expect("the reading session closes its description");
    let io = written.filling().expect("the write lease is held");
    rustix::io::pwrite(io.description().fd(), b"DATA", 0).expect("writable");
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
#[tokio::test]
async fn an_open_that_the_lease_of_another_server_blocks_waits_for_its_break_outside_the_cache() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let other_server =
        LeaseThread::start(DescriptorBudget::new(2)).expect("the lease thread starts");
    let scratch = Scratch::new("open-blocked");
    let path = scratch.file("file", b"data");
    let leasing = Session::start(other_server.leases(), &path, 1).await;
    let Ok(leased) = leasing.open(OFlags::RDONLY) else {
        panic!("the file opens");
    };
    assert!(leasing.cache.leased(), "the read lease is taken");
    let opening = Session::start(&leases.leases, &path, 2).await;

    let Err(Unserved::Postponed(breaking)) = opening.open(OFlags::RDWR) else {
        panic!("the open waits for the break of the read lease");
    };
    leasing.answer_recall().await;
    ends(&breaking)
        .await
        .expect("the other server gives the read lease up");
    let Ok(written) = opening.open(OFlags::RDWR) else {
        panic!("the open goes on");
    };
    assert!(
        !leasing.cache.leased(),
        "the read lease went with its recall"
    );
    drop((written, leased));
}

/// The open would keep the description of the second session for as long as
/// its handle is open, and the first session would wait for its close.
#[tokio::test(start_paused = true)]
async fn a_description_opened_while_another_session_claims_the_lease_is_closed_after_its_use() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = Scratch::new("fill-claimed");
    let path = scratch.file("file", b"data");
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
    let scratch = Scratch::new("fill-turns");
    let path = scratch.file("file", b"data");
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
    let io = grant
        .io()
        .expect("the description of the session is usable");
    let waits = false;
    let placed = session
        .locks
        .place(
            LOCK_OWNER,
            LockKind::Read,
            LockRange::whole_file(),
            waits,
            io.description(),
        )
        .expect("the file locks");
    assert!(matches!(placed, Placed::Done));
}

fn unlock(session: &Session) {
    session
        .locks
        .unlock(LOCK_OWNER, LockRange::whole_file())
        .expect("the file unlocks");
}

/// A known limitation: a description that gave way is closed only once
/// nothing of the session uses it, and its locks use it, so each session waits
/// for the other to unlock.
#[tokio::test(start_paused = true)]
async fn a_session_that_locks_the_file_holds_back_the_lease_of_the_other_until_it_unlocks() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = Scratch::new("fill-locked");
    let path = scratch.file("file", b"data");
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

/// The reading session claims the lease first, and its only waiting request
/// is dropped, as a request that is cancelled or whose connection stops.
#[tokio::test(start_paused = true)]
async fn a_claimant_whose_waiting_request_is_dropped_lets_the_other_session_take_the_lease() {
    let leases = ServedLeases::start(DescriptorBudget::new(2));
    let scratch = Scratch::new("fill-interrupted");
    let path = scratch.file("file", b"data");
    let [(writing, written), (reading, read)] = unleased_pair(&leases, &path).await;
    let writer =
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
    drop(writer);
    ends(&writes)
        .await
        .expect("the reading session no longer claims the lease");
    assert_eq!(
        read_through(&written.filling().expect("the read goes on")),
        b"data"
    );
    assert!(writing.cache.leased());
}

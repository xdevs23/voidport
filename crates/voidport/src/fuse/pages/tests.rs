use std::collections::VecDeque;
use std::ops::Deref;
use std::os::fd::OwnedFd;
use std::sync::Mutex;
use std::time::Duration;

use rustix::io::Errno;
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use voidport_tasks::Tasks;
use voidport_test_alloc::{Allocations, LARGE};
use voidport_test_host::alone_on_a_runtime;

use super::*;
use crate::client::tests::RefusingMemory;
use crate::fuse::invalidate::Invalidate;
use crate::fuse::tests::mounted;
use crate::guardian::{Event, Unstarted, receive};
use crate::tests::ALLOC;

#[derive(Debug)]
pub(crate) struct Dropper {
    drops: Mutex<Vec<(u64, u64, Option<u64>)>>,
    grants: Mutex<Vec<Grant>>,
    names: Mutex<Vec<(u64, Vec<u8>)>>,
    /// The results of the next drops of names, success once they run out.
    name_results: Mutex<VecDeque<Result<(), Errno>>>,
    /// How many of the next drops fail, of pages and of grants alike.
    failing: Mutex<usize>,
    /// What each of them fails with.
    failure: Errno,
    pausing: Option<Pausing>,
    /// Pauses each drop of a name of the directory it names.
    pausing_names: Option<Pausing>,
    name_drops: Mutex<NameDrops>,
    ended: mpsc::UnboundedSender<u64>,
    pub(crate) expires_names: bool,
}

#[derive(Debug)]
struct Pausing {
    node_id: u64,
    started: mpsc::UnboundedSender<()>,
    go: Mutex<std::sync::mpsc::Receiver<()>>,
}

/// The drops of names under way, now and at most at once.
#[derive(Debug, Default)]
struct NameDrops {
    under_way: usize,
    most: usize,
}

impl Pausing {
    /// Waits for a go when `node_id` is the node it pauses. A test that
    /// stopped watching the starts, or ended, leaves nothing to tell or to
    /// wait for.
    fn pause(&self, node_id: u64) {
        if self.node_id != node_id {
            return;
        }
        match self.started.send(()) {
            Ok(()) | Err(mpsc::error::SendError(())) => {}
        }
        match self.go.lock().unwrap().recv() {
            Ok(()) | Err(std::sync::mpsc::RecvError) => {}
        }
    }
}

/// A test end of a [`Pausing`] of node `node_id`.
fn paused(node_id: u64) -> (Pausing, Pauses) {
    let (started, starts) = mpsc::unbounded_channel();
    let (go, gone) = std::sync::mpsc::channel();
    let pausing = Pausing {
        node_id,
        started,
        go: Mutex::new(gone),
    };
    let pauses = Pauses {
        go,
        started: starts,
    };
    (pausing, pauses)
}

pub(crate) struct Pauses {
    pub(crate) go: std::sync::mpsc::Sender<()>,
    pub(crate) started: mpsc::UnboundedReceiver<()>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Grant {
    Attributes(u64),
    Names,
}

impl Invalidate for Dropper {
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno> {
        self.pause(node_id);
        self.drops.lock().unwrap().push((node_id, offset, len));
        self.fail()?;
        match self.ended.send(node_id) {
            // The test may have stopped watching the ends.
            Ok(()) | Err(mpsc::error::SendError(_)) => {}
        }
        Ok(())
    }

    fn invalidate_attributes(&self, node_id: u64) -> Result<(), Errno> {
        self.pause(node_id);
        self.grants.lock().unwrap().push(Grant::Attributes(node_id));
        self.fail()
    }

    fn invalidate_entry(&self, parent_id: u64, name: &[u8]) -> Result<(), Errno> {
        {
            let mut drops = self.name_drops.lock().unwrap();
            drops.under_way += 1;
            drops.most = drops.most.max(drops.under_way);
        }
        if let Some(pausing) = &self.pausing_names {
            pausing.pause(parent_id);
        }
        self.names.lock().unwrap().push((parent_id, name.to_vec()));
        self.name_drops.lock().unwrap().under_way -= 1;
        self.name_results
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(Ok(()))
    }

    fn expire_names(&self) -> Result<(), Errno> {
        self.grants.lock().unwrap().push(Grant::Names);
        self.fail()
    }

    fn expires_names(&self) -> bool {
        self.expires_names
    }
}

impl Dropper {
    pub(crate) fn drops(&self) -> Vec<(u64, u64, Option<u64>)> {
        self.drops.lock().unwrap().clone()
    }

    pub(crate) fn grants(&self) -> Vec<Grant> {
        self.grants.lock().unwrap().clone()
    }

    /// The names dropped from the kernel cache, each in its directory.
    pub(crate) fn names(&self) -> Vec<(u64, Vec<u8>)> {
        self.names.lock().unwrap().clone()
    }

    /// The most drops of names that were under way at once.
    pub(crate) fn most_name_drops_at_once(&self) -> usize {
        self.name_drops.lock().unwrap().most
    }

    pub(crate) fn dropping_names_with(
        self,
        results: impl IntoIterator<Item = Result<(), Errno>>,
    ) -> Self {
        Self {
            name_results: Mutex::new(results.into_iter().collect()),
            ..self
        }
    }

    pub(crate) fn failing_with(self, failure: Errno) -> Self {
        Self { failure, ..self }
    }

    pub(crate) fn without_name_expiry(self) -> Self {
        Self {
            expires_names: false,
            ..self
        }
    }

    pub(crate) fn attached(self) -> (Arc<Notifications>, Arc<Self>) {
        let dropper = Arc::new(self);
        let notifications = new_notifications();
        notifications.attach(Arc::clone(&dropper) as Arc<dyn Invalidate>);
        (notifications, dropper)
    }

    fn pause(&self, node_id: u64) {
        if let Some(pausing) = &self.pausing {
            pausing.pause(node_id);
        }
    }

    fn fail(&self) -> Result<(), Errno> {
        let mut failing = self.failing.lock().unwrap();
        if *failing > 0 {
            *failing -= 1;
            return Err(self.failure);
        }
        Ok(())
    }
}

/// The socket a test reads the feed of a guardian from, and the writer of
/// the feed, which ends with it.
pub(crate) struct GuardianEnd {
    socket: OwnedFd,
    _writing: Tasks,
}

impl Deref for GuardianEnd {
    type Target = OwnedFd;

    fn deref(&self) -> &OwnedFd {
        &self.socket
    }
}

/// The feed of a guardian, and the end the guardian reads it from.
pub(crate) fn feed() -> (Arc<Feed>, GuardianEnd) {
    feed_in(&Memory::host())
}

fn feed_in(memory: &Arc<Memory>) -> (Arc<Feed>, GuardianEnd) {
    let Unstarted {
        feed,
        writer,
        theirs,
    } = Unstarted::new(memory).expect("a feed");
    let writing = Tasks::new("a test");
    writer.start(&writing, &Handle::current());
    (
        feed,
        GuardianEnd {
            socket: theirs,
            _writing: writing,
        },
    )
}

fn new_notifications() -> Arc<Notifications> {
    Arc::new(Notifications::new().expect("the first thread that sends drops"))
}

fn page_cache(notifications: Arc<Notifications>, file_io: FileIo) -> (Arc<PageCache>, GuardianEnd) {
    page_cache_in(notifications, file_io, Memory::host())
}

fn page_cache_in(
    notifications: Arc<Notifications>,
    file_io: FileIo,
    memory: Arc<Memory>,
) -> (Arc<PageCache>, GuardianEnd) {
    let (feed, guardian) = feed_in(&memory);
    let pages = PageCache::new(notifications, feed, file_io, memory);
    (Arc::new(pages), guardian)
}

fn pages(dropper: Dropper) -> (Arc<PageCache>, Arc<Dropper>, GuardianEnd) {
    pages_with(FileIo::Direct, dropper)
}

fn pages_with(file_io: FileIo, dropper: Dropper) -> (Arc<PageCache>, Arc<Dropper>, GuardianEnd) {
    let (notifications, dropper) = dropper.attached();
    let (pages, guardian) = page_cache(notifications, file_io);
    (pages, dropper, guardian)
}

/// The first `failing` drops fail for a lack of memory, which a later try can
/// pass.
pub(crate) fn plain(failing: usize) -> (Dropper, mpsc::UnboundedReceiver<u64>) {
    let (ended, endings) = mpsc::unbounded_channel();
    let dropper = Dropper {
        drops: Mutex::default(),
        grants: Mutex::default(),
        names: Mutex::default(),
        name_results: Mutex::default(),
        failing: Mutex::new(failing),
        failure: Errno::NOMEM,
        pausing: None,
        pausing_names: None,
        name_drops: Mutex::default(),
        ended,
        expires_names: true,
    };
    (dropper, endings)
}

pub(crate) fn pausing(node_id: u64) -> (Dropper, Pauses, mpsc::UnboundedReceiver<u64>) {
    let (pausing, pauses) = paused(node_id);
    let (dropper, endings) = plain(0);
    let dropper = Dropper {
        pausing: Some(pausing),
        ..dropper
    };
    (dropper, pauses, endings)
}

/// Each drop of a name of directory `parent` waits for a go.
pub(crate) fn pausing_names(parent: u64) -> (Dropper, Pauses) {
    let (pausing, pauses) = paused(parent);
    let dropper = Dropper {
        pausing_names: Some(pausing),
        ..plain(0).0
    };
    (dropper, pauses)
}

pub(crate) async fn pending(future: &mut (impl Future + Unpin)) -> bool {
    tokio::select! {
        biased;
        _ = future => false,
        () = std::future::ready(()) => true,
    }
}

async fn lapsed(pages: &Arc<PageCache>) {
    let (lapse, dropping) = pages.lapse().await;
    dropping.await;
    drop(lapse);
}

#[tokio::test(start_paused = true)]
async fn a_recall_holds_new_reads_until_its_reply_was_received() {
    let (pages, dropper, _guardian) = pages(plain(0).0);
    let held = pages.recall(7).await;
    assert_eq!(dropper.drops(), [(7, 0, None)]);

    let mut read = Box::pin(pages.fill(7, 0, 4096, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "a read waits while the recall holds"
    );
    pages.fill(8, 0, 4096, Access::PageCache).await;

    drop(held);
    read.await;
}

#[tokio::test(start_paused = true)]
async fn a_read_that_goes_ahead_during_a_drop_is_dropped_by_another() {
    let (dropper, mut pauses, _) = pausing(7);
    let (pages, dropper, _guardian) = pages(dropper);
    let recalling = tokio::spawn({
        let pages = Arc::clone(&pages);
        async move {
            drop(pages.recall(7).await);
        }
    });

    pauses.started.recv().await.expect("the first drop starts");
    let page = pages.page;
    pages.fill(7, page * 2 + 1, 10, Access::PageCache).await;
    pauses.go.send(()).expect("the first drop ends");
    pauses.started.recv().await.expect("a second drop starts");
    pauses.go.send(()).expect("the second drop ends");
    recalling.await.expect("the recall ends");

    assert_eq!(
        dropper.drops(),
        [(7, 0, None), (7, page * 2, Some(page))],
        "the second drop removes the page of the read that went ahead"
    );
}

#[tokio::test(start_paused = true)]
async fn a_waiting_request_goes_ahead_once_a_drop_starts() {
    let (dropper, mut pauses, _) = pausing(7);
    let (pages, dropper, _guardian) = pages(dropper);
    let page = pages.page;
    open(&pages, 7).await;
    pages.fill(7, 0, page, Access::PageCache).await;
    let (lapse, _) = pages.hold().await;
    let mut read = Box::pin(pages.fill(7, 0, page, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "a request waits while the lapse is in effect"
    );

    let releasing = tokio::spawn({
        let pages = Arc::clone(&pages);
        async move { pages.released(7).await }
    });
    // The drop waits for a page locked past the request by the readahead of
    // the request.
    pauses.started.recv().await.expect("the first pass starts");
    assert!(
        !pending(&mut read).await,
        "the request goes ahead, so that the readahead sends its next request"
    );
    pauses.go.send(()).expect("the first pass ends");
    pauses.started.recv().await.expect("a second pass starts");
    pauses.go.send(()).expect("the second pass ends");
    releasing
        .await
        .expect("the release ends")
        .expect("the pages are dropped");

    assert_eq!(
        dropper.drops(),
        [(7, 0, None), (7, 0, Some(page))],
        "the second pass removes the page covered by the request that went ahead"
    );
    drop(lapse);
}

#[tokio::test(start_paused = true)]
async fn every_request_during_a_pass_goes_ahead_and_forces_one_more_pass() {
    let (dropper, mut pauses, _) = pausing(7);
    let (pages, dropper, _guardian) = pages(dropper);
    let page = pages.page;
    pages.fill(7, 0, page, Access::PageCache).await;
    let mut recalling = tokio::spawn({
        let pages = Arc::clone(&pages);
        async move {
            drop(pages.recall(7).await);
        }
    });

    // From the second pass on, each request lies past the spans of the pass.
    for offset in [0, 2 * page, 4 * page] {
        pauses.started.recv().await.expect("a pass starts");
        let mut read = Box::pin(pages.fill(7, offset, page, Access::PageCache));
        assert!(
            !pending(&mut read).await,
            "the request at {offset} goes ahead during the pass"
        );
        pauses.go.send(()).expect("the pass ends");
    }
    pauses.started.recv().await.expect("a last pass starts");
    assert!(
        pending(&mut recalling).await,
        "the recall waits for the last pass"
    );
    pauses.go.send(()).expect("the last pass ends");
    recalling.await.expect("the recall ends");

    assert_eq!(
        dropper.drops(),
        [
            (7, 0, None),
            (7, 0, Some(page)),
            (7, 2 * page, Some(page)),
            (7, 4 * page, Some(page)),
        ],
        "each pass drops what went ahead during the pass before, and the pass \
         during which nothing went ahead is the last"
    );
}

#[tokio::test(start_paused = true)]
async fn the_writeback_started_by_a_drop_goes_ahead_and_a_direct_write_forces_no_pass() {
    let (dropper, mut pauses, _) = pausing(7);
    let (pages, dropper, _guardian) = pages(dropper);
    let page = pages.page;
    pages.fill(7, 0, page, Access::PageCache).await;
    let (lapse, dropping) = pages.lapse().await;
    let dropping = tokio::spawn(dropping);

    pauses.started.recv().await.expect("the first pass starts");
    pages.fill(7, page, 10, Access::PageCache).await;
    pages.fill(7, 2 * page, 10, Access::Direct).await;
    pauses.go.send(()).expect("the first pass ends");
    pauses.started.recv().await.expect("a second pass starts");
    pauses.go.send(()).expect("the second pass ends");
    dropping.await.expect("the drops end");

    assert_eq!(
        dropper.drops(),
        [(7, 0, None), (7, page, Some(page))],
        "only the page of the writeback is dropped again"
    );
    drop(lapse);
}

#[tokio::test(start_paused = true)]
async fn a_request_waiting_on_a_node_that_is_forgotten_goes_ahead_after_the_lapse() {
    let (pages, _, guardian) = pages(plain(0).0);
    pages.looked_up(7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    let (lapse, _) = pages.hold().await;
    let mut read = Box::pin(pages.fill(7, 0, 4096, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "the request waits while the lapse is in effect"
    );

    assert!(pages.forget(7, 1), "no lookup is left");
    assert!(
        pending(&mut read).await,
        "the request tells the guardian again"
    );
    let told = pages
        .shard(7)
        .nodes
        .get(&7)
        .and_then(|fills| fills.told)
        .expect("the guardian is told of the node again");
    pages.feed.written(told).await;
    assert!(
        pending(&mut read).await,
        "the request still waits while the lapse is in effect"
    );
    drop(lapse);
    assert!(!pending(&mut read).await, "the request goes ahead");

    pages.feed.close();
    pages.feed.written(u64::MAX).await;
    let told = std::iter::from_fn(|| receive(&guardian).expect("a message"));
    assert_eq!(
        told.collect::<Vec<_>>(),
        [Event::Cached(7), Event::Forgot(7), Event::Cached(7)],
        "the guardian is told of the node again before the request goes ahead"
    );
}

#[tokio::test(start_paused = true)]
async fn a_drop_the_kernel_lacked_memory_for_is_tried_again_before_the_recall_ends() {
    let (pages, dropper, _guardian) = pages(plain(2).0);
    drop(pages.recall(7).await);
    assert_eq!(dropper.drops(), [(7, 0, None); 3]);
}

#[tokio::test(start_paused = true)]
async fn a_drop_the_kernel_refuses_for_good_is_sent_once_and_the_recall_ends() {
    for refusal in [Errno::NODEV, Errno::INVAL] {
        let (pages, dropper, _guardian) = pages(plain(1).0.failing_with(refusal));
        drop(pages.recall(7).await);
        assert_eq!(dropper.drops(), [(7, 0, None)], "{refusal:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_lapse_whose_drop_the_kernel_refuses_for_good_ends_without_trying_again() {
    let (pages, dropper, _guardian) = pages(plain(1).0.failing_with(Errno::NODEV));
    pages.fill(7, 0, 4096, Access::PageCache).await;
    lapsed(&pages).await;
    assert_eq!(dropper.drops(), [(7, 0, None)]);
}

#[tokio::test(start_paused = true)]
async fn a_recall_before_the_notifier_is_attached_waits_for_it() {
    let notifications = new_notifications();
    let (pages, _guardian) = page_cache(Arc::clone(&notifications), FileIo::Direct);
    let recalling = tokio::spawn({
        let pages = Arc::clone(&pages);
        async move {
            drop(pages.recall(7).await);
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !recalling.is_finished(),
        "nothing has dropped the pages yet"
    );

    let dropper = Arc::new(plain(0).0);
    notifications.attach(Arc::clone(&dropper) as Arc<dyn Invalidate>);
    recalling.await.expect("the recall ends");
    assert_eq!(dropper.drops(), [(7, 0, None)]);
}

#[test]
fn a_drop_merges_the_spans_that_overlap_or_touch() {
    assert_eq!(
        merged(vec![300..400, 0..100, 50..200, 400..500]),
        [0..200, 300..500]
    );
    assert_eq!(merged(vec![10..20, WHOLE]), [WHOLE]);
}

#[test]
fn the_whole_file_takes_in_every_span_and_a_take_leaves_nothing() {
    let memory = Memory::host();
    let mut cached = Cached::Whole;
    cached.add(&memory, 0..10);
    assert_eq!(cached.take(), Cached::Whole);
    assert!(cached.is_empty());
    cached.add(&memory, 10..20);
    cached.extend(&memory, Cached::Spans(vec![30..40, 0..10]));
    assert_eq!(cached.take(), Cached::Spans(vec![0..20, 30..40]));
    cached.extend(&memory, Cached::Whole);
    assert_eq!(cached.spans().collect::<Vec<_>>(), [WHOLE]);
}

#[test]
fn a_span_without_room_makes_the_whole_file_cached() {
    voidport_test_host::alone(|| {
        let memory = Memory::host();
        let refusal = ALLOC.refusal();
        let first_room = refusal.first_growth_of_vec::<Span>();
        let more = Cached::Spans(vec![0..10, 20..30]);
        refusal.refuse(&[first_room.expect("spans with a size")]);
        let mut added = Cached::Spans(Vec::new());
        added.add(&memory, 0..10);
        let mut extended = Cached::Spans(Vec::new());
        extended.extend(&memory, more);
        refusal.lift();
        assert_eq!(added, Cached::Whole);
        assert_eq!(extended, Cached::Whole);
        assert_eq!(refusal.refused(), 2);
    });
}

#[test]
fn a_lookup_count_whose_allocation_fails_parks_until_a_wake() {
    alone_on_a_runtime(async || {
        let refusals = RefusingMemory::of(Allocations::tables_of::<(u64, u64)>());
        let (notifications, _dropper) = plain(0).0.attached();
        let (pages, _guardian) =
            page_cache_in(notifications, FileIo::Direct, Arc::clone(&refusals.memory));
        refusals.refuse();
        let counting = tokio::spawn({
            let pages = Arc::clone(&pages);
            async move { pages.looked_up(7).await }
        });

        let parked = refusals.until_parked().await;
        let counted_while_parked = pages.shard(7).lookups.0.contains_key(&7);
        refusals.lift();
        assert_eq!(parked, 1, "the lookup count parks");
        assert!(!counted_while_parked);
        counting.await.expect("joined");
        assert_eq!(pages.shard(7).lookups.0.get(&7), Some(&1));
    });
}

#[test]
fn a_hold_whose_node_list_allocation_fails_marks_nothing_until_a_wake() {
    alone_on_a_runtime(async || {
        let refusals = RefusingMemory::first_growth_of_vec::<u64>();
        let (notifications, _dropper) = plain(0).0.attached();
        let (pages, _guardian) =
            page_cache_in(notifications, FileIo::Direct, Arc::clone(&refusals.memory));
        pages.fill(7, 0, 4096, Access::PageCache).await;
        refusals.refuse();
        let holding = tokio::spawn({
            let pages = Arc::clone(&pages);
            async move { pages.hold().await }
        });

        let parked = refusals.until_parked().await;
        let lapses_while_parked = pages.shard(7).lapses;
        refusals.lift();
        assert_eq!(parked, 1, "the node list parks");
        assert_eq!(lapses_while_parked, 0);
        let (lapse, nodes) = holding.await.expect("joined");
        assert_eq!(nodes, [7]);
        assert_eq!(pages.shard(7).lapses, 1);
        drop(lapse);
        assert_eq!(pages.shard(7).lapses, 0);
    });
}

#[test]
fn an_open_count_whose_allocation_fails_parks_until_a_wake() {
    alone_on_a_runtime(async || {
        let refusals = RefusingMemory::of(Allocations::tables_of::<(u64, u64)>());
        let (notifications, _dropper) = plain(0).0.attached();
        let (pages, _guardian) =
            page_cache_in(notifications, FileIo::Direct, Arc::clone(&refusals.memory));
        refusals.refuse();
        let opening = tokio::spawn({
            let pages = Arc::clone(&pages);
            async move { pages.opened(7, Pages::UntilClose).await }
        });

        let parked = refusals.until_parked().await;
        let counted_while_parked = pages.shard(7).handles.0.contains_key(&7);
        refusals.lift();
        assert_eq!(parked, 1, "the open count parks");
        assert!(!counted_while_parked);
        let flags = opening.await.expect("joined");
        assert!(
            flags.contains(FopenFlags::DIRECT_IO),
            "a direct mount opens past the page cache"
        );
        assert_eq!(pages.shard(7).handles.0.get(&7), Some(&1));
    });
}

#[test]
fn a_lapse_whose_list_allocation_fails_completes_after_a_wake() {
    alone_on_a_runtime(async || {
        let refusals = RefusingMemory::first_growth_of_vec::<(u64, Retry)>();
        let (notifications, _dropper) = plain(0).0.attached();
        let (pages, _guardian) =
            page_cache_in(notifications, FileIo::Direct, Arc::clone(&refusals.memory));
        pages.fill(7, 0, 4096, Access::PageCache).await;
        refusals.refuse();
        let lapsing = tokio::spawn({
            let pages = Arc::clone(&pages);
            async move { pages.lapse().await }
        });

        let parked = refusals.until_parked().await;
        refusals.lift();
        assert_eq!(parked, 1, "the lapse list parks");
        let (lapse, dropping) = lapsing.await.expect("joined");
        dropping.await;
        drop(lapse);
        assert_eq!(pages.shard(7).lapses, 0);
    });
}

/// Each of the two shards holds half the nodes of a list of [`LARGE`] bytes,
/// so the list grows for the later shard into an allocation that no other one
/// of the test thread has.
#[test]
fn cancelling_a_hold_after_a_later_shard_fails_unmarks_every_shard() {
    alone_on_a_runtime(async || {
        let per_shard = LARGE / size_of::<u64>() / 2;
        let mut nodes_of_the_first_shard = vec![0u64; per_shard];
        let refusals = RefusingMemory::first_of(|| nodes_of_the_first_shard.try_reserve(per_shard));
        let filled = 7..7 + u64::try_from(2 * per_shard).expect("a node count");
        let (notifications, _dropper) = plain(0).0.attached();
        let (feed, guardian) = feed();
        let mut cache = PageCache::new(
            notifications,
            feed,
            FileIo::Direct,
            Arc::clone(&refusals.memory),
        );
        cache.shards = (0..2).map(|_| Mutex::default()).collect();
        let pages = Arc::new(cache);
        for node_id in filled.clone() {
            pages.fill(node_id, 0, 4096, Access::PageCache).await;
            assert_eq!(
                receive(&guardian).expect("a message"),
                Some(Event::Cached(node_id)),
                "the guardian is told of each filled node"
            );
        }
        refusals.refuse();
        let holding = tokio::spawn({
            let pages = Arc::clone(&pages);
            async move { pages.hold().await }
        });

        let parked = refusals.until_parked().await;
        holding.abort();
        let ended = holding.await;
        refusals.lift();
        assert_eq!(parked, 1, "the hold parks");
        assert!(ended.expect_err("cancelled").is_cancelled());
        for shard in &pages.shards {
            assert_eq!(locked(shard).lapses, 0);
        }

        let (lapse, mut nodes) = pages.hold().await;
        nodes.sort_unstable();
        assert_eq!(nodes, filled.collect::<Vec<_>>());
        drop(lapse);
        drop(guardian);
    });
}

#[test]
fn a_fill_whose_node_record_allocation_fails_parks_until_a_wake() {
    alone_on_a_runtime(async || {
        let refusals = RefusingMemory::of(Allocations::tables_of::<(u64, Fills)>());
        let (notifications, _dropper) = plain(0).0.attached();
        let (pages, _guardian) =
            page_cache_in(notifications, FileIo::Direct, Arc::clone(&refusals.memory));
        refusals.refuse();
        let filling = tokio::spawn({
            let pages = Arc::clone(&pages);
            async move { pages.fill(7, 0, 4096, Access::PageCache).await }
        });

        let parked = refusals.until_parked().await;
        let recorded_while_parked = pages.shard(7).nodes.contains_key(&7);
        refusals.lift();
        assert_eq!(parked, 1, "the node record parks");
        assert!(!recorded_while_parked);
        filling.await.expect("joined");
        assert!(pages.shard(7).nodes.contains_key(&7));
    });
}

#[tokio::test(start_paused = true)]
async fn an_ending_mount_shows_its_pages_gone_once_dropped_or_destroyed() {
    let (pages, dropper, _guardian) = pages(plain(1).0);
    pages.fill(7, 0, 4096, Access::PageCache).await;

    let (_held, nodes) = pages.hold().await;
    assert!(
        pages.shown_gone(nodes.clone(), true).await,
        "a destroyed connection removed the pages"
    );
    assert!(dropper.drops().is_empty(), "nothing is dropped");

    assert!(
        !pages.shown_gone(nodes.clone(), false).await,
        "a failed drop leaves the pages"
    );
    assert_eq!(dropper.drops(), [(7, 0, None)], "it is not tried again");

    assert!(pages.shown_gone(nodes, false).await, "the drop succeeds");
    assert_eq!(dropper.drops(), [(7, 0, None); 2]);
}

#[tokio::test(start_paused = true)]
async fn a_lapse_drops_each_node_on_its_own() {
    let (dropper, mut pauses, mut endings) = pausing(7);
    let (pages, _, _guardian) = pages(dropper);
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.fill(8, 0, 4096, Access::PageCache).await;
    let (lapse, dropping) = pages.lapse().await;
    let dropping = tokio::spawn(dropping);

    pauses
        .started
        .recv()
        .await
        .expect("the drop of node 7 starts");
    assert_eq!(
        endings.recv().await,
        Some(8),
        "node 8 is dropped while node 7 waits"
    );
    pauses.go.send(()).expect("the drop of node 7 ends");
    dropping.await.expect("the drops end");
    drop(lapse);
}

#[tokio::test]
async fn a_held_fill_fails_once_the_requests_of_the_mount_fail() {
    let (pages, _, _guardian) = pages(plain(0).0);
    let (client, _server) = mounted("failing-fill").await;
    let (lapse, _) = pages.hold().await;
    let mut read = Box::pin(pages.fill_for(&client, 7, 0, 4096, Access::PageCache));
    assert!(
        pending(&mut read).await,
        "a read waits while a session serves the mount"
    );

    client.close();
    assert_eq!(read.await, Err(Errno::IO));
    drop(lapse);
}

#[tokio::test]
async fn a_drop_cancelled_with_the_runtime_is_no_failed_drop() {
    let cancelled = tokio::spawn(std::future::pending::<Result<(), DropError>>());
    cancelled.abort();
    assert_eq!(Drops::of(cancelled.await), Drops::Cancelled);
    assert_eq!(Drops::of(Ok(Ok(()))), Drops::Succeeded);
    assert_eq!(
        Drops::of(Ok(Err(DropError::Kernel(Errno::IO)))),
        Drops::Failed
    );
}

#[tokio::test]
async fn a_drop_after_the_threads_that_send_drops_closed_is_no_failed_drop() {
    let notifications = new_notifications();
    notifications.attach(Arc::new(plain(0).0));
    notifications.close().await;
    let unsent = notifications.notify(Invalidate::expire_names).await;
    assert_eq!(Drops::of(Ok(unsent)), Drops::Cancelled);
}

#[tokio::test(start_paused = true)]
async fn a_node_is_forgotten_once_the_kernel_gave_every_lookup_back() {
    let (pages, dropper, _guardian) = pages(plain(0).0);
    pages.looked_up(7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    // A lookup gives the node a new inode before the forget of the old
    // inode arrives.
    pages.looked_up(7).await;
    assert!(!pages.forget(7, 1), "a lookup is left");
    lapsed(&pages).await;
    assert_eq!(
        dropper.drops(),
        [(7, 0, None)],
        "the pages of the new inode are dropped"
    );

    assert!(pages.forget(7, 1), "no lookup is left");
    lapsed(&pages).await;
    assert_eq!(
        dropper.drops(),
        [(7, 0, None)],
        "a node the kernel has no inode of has no pages to drop"
    );
}

#[tokio::test(start_paused = true)]
async fn the_guardian_is_told_of_a_node_once_and_of_its_forget_at_a_lookup_count_of_zero() {
    let (pages, _, guardian) = pages(plain(0).0);
    pages.looked_up(7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.looked_up(7).await;
    assert!(!pages.forget(7, 1), "a lookup is left");
    assert!(pages.forget(7, 1), "no lookup is left");
    pages.looked_up(7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;

    pages.feed.close();
    pages.feed.written(u64::MAX).await;
    let told = std::iter::from_fn(|| receive(&guardian).expect("a message"));
    assert_eq!(
        told.collect::<Vec<_>>(),
        [Event::Cached(7), Event::Forgot(7), Event::Cached(7)]
    );
}

#[test]
fn a_count_is_removed_at_zero_and_an_uncounted_node_is_told_apart() {
    let mut counts = Counts::default();
    counts.add(7);
    counts.add(7);
    assert_eq!(counts.give_back(7, 1), Remaining::Left);
    assert_eq!(counts.give_back(7, 5), Remaining::Zero);
    assert_eq!(counts.give_back(7, 1), Remaining::Uncounted);
}

/// Opens a handle of node `node_id`, of which only the count matters here.
async fn open(pages: &PageCache, node_id: u64) {
    let _flags_of_a_reply_not_sent = pages.opened(node_id, Pages::UntilClose).await;
}

#[tokio::test(start_paused = true)]
async fn the_release_of_the_last_handle_drops_the_pages_a_fill_from_the_page_cache_left() {
    let (pages, dropper, _guardian) = pages(plain(0).0);
    open(&pages, 7).await;
    open(&pages, 7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.released(7).await.expect("nothing is dropped");
    assert!(dropper.drops().is_empty(), "node 7 has a handle open");
    pages.released(7).await.expect("the pages are dropped");
    assert_eq!(dropper.drops(), [(7, 0, None)]);

    open(&pages, 8).await;
    pages.fill(8, 0, 4096, Access::Direct).await;
    pages.released(8).await.expect("nothing is dropped");
    open(&pages, 7).await;
    pages.released(7).await.expect("nothing is dropped");
    assert_eq!(
        dropper.drops(),
        [(7, 0, None)],
        "a direct read and an open without a read leave no page"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_drop_at_the_last_release_is_tried_again_at_the_next_one() {
    let one_failing_drop = plain(1).0;
    let (pages, dropper, _guardian) = pages(one_failing_drop);
    open(&pages, 7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    assert!(pages.released(7).await.is_err());
    assert_eq!(dropper.drops(), [(7, 0, None)], "the drop is tried once");

    open(&pages, 7).await;
    pages.released(7).await.expect("the pages are dropped");
    assert_eq!(dropper.drops(), [(7, 0, None); 2]);
}

#[tokio::test(start_paused = true)]
async fn a_recall_after_a_drop_at_the_last_release_drops_every_page() {
    let (pages, dropper, _guardian) = pages(plain(0).0);
    open(&pages, 7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.released(7).await.expect("the pages are dropped");
    pages.fill(7, 0, 4096, Access::PageCache).await;
    drop(pages.recall(7).await);
    assert_eq!(dropper.drops(), [(7, 0, None); 2]);
}

#[tokio::test(start_paused = true)]
async fn a_direct_io_mount_settled_as_served_opens_and_releases_as_a_mount_without_the_option() {
    let (pages, dropper, _guardian) = pages(plain(0).0);
    pages.settle_file_io(FileIo::AsServed);
    assert_eq!(pages.file_io(), FileIo::AsServed);
    assert_eq!(
        pages.opened(7, Pages::UntilClose).await,
        FileIo::AsServed.open_flags(Pages::UntilClose),
        "the file is opened through the page cache"
    );
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.released(7).await.expect("nothing is dropped");
    assert_eq!(dropper.drops(), Vec::new());
}

#[tokio::test(start_paused = true)]
async fn a_mount_without_the_option_drops_no_page_at_a_release() {
    let (pages, dropper, _guardian) = pages_with(FileIo::AsServed, plain(0).0);
    open(&pages, 7).await;
    pages.fill(7, 0, 4096, Access::PageCache).await;
    pages.released(7).await.expect("nothing is dropped");
    assert_eq!(dropper.drops(), Vec::new());
    assert_eq!(
        pages.shard(7).handles.give_back(7, 1),
        Remaining::Uncounted,
        "no handle is counted"
    );
}

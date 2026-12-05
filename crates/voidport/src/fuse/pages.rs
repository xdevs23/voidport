//! From the moment a recall starts until the server has received the reply, new
//! reads and writes of the node wait in this client: the server lets the writer
//! go ahead as it receives the reply, so a page read before that could be stale
//! right after it. The kernel discards the result of an invalidation
//! (`fuse_reverse_inval_inode`, `fs/fuse/inode.c`), so a drop cannot tell
//! whether it left a page behind. A drop unmaps and removes every page, and it
//! waits for the lock of every page it finds and for the writeback of a page
//! being written (`invalidate_inode_pages2_range`, `mm/truncate.c`). A dirty
//! page is written back first, as a write to this client, and it remains only
//! when that write fails. A page a read fills is locked from before the read
//! reaches this client until its reply has filled it, and so is the last page
//! of a write that leaves a page the cache did not have partly unwritten
//! (`fuse_fill_write_pages`, `fs/fuse/file.c`). A read or a write that started
//! before the recall therefore has its page removed by the drop, after it is
//! done.
//!
//! Any other request of the node may have locked a page awaited by the drop:
//! one that waits here, one that reaches this client during the drop, and the
//! writeback started by the drop. So every request of the node goes ahead
//! while a pass of the drop runs, and the start of a pass wakes the requests
//! that wait. A page awaited by the drop can lie past the request: the kernel
//! locks every page of a run of missing pages of a readahead before it sends
//! the first request of that run, and without `ASYNC_READ` it sends the next
//! request only once the one before is answered (`page_cache_ra_unbounded`,
//! `mm/readahead.c`, and `fuse_readahead`, `fs/fuse/file.c`). Another pass
//! then removes the pages added by the requests from the page cache that went
//! ahead, or the dirty page on which the writeback failed.
//!
//! The drop ends after a pass during which no request from the page cache went
//! ahead, so a node that the guest reads without a pause keeps the drop going
//! for as long as the requests go on. A request made to wait during a later
//! pass would bring the stall back, since that pass can wait for a page that
//! only the next request of a readahead fills. The wait of a writer on the
//! host is bounded by the recall deadline of the server: the server lets the
//! writer go on without the reply once the window granted to the mount before
//! the recall has lapsed. A drop the kernel fails for a lack of memory is
//! tried again until it succeeds, because the recall is replied to only once
//! every page is gone. Every other failure would fail each later try too, so
//! it is logged and the recall is replied to all the same. A mount that ended
//! does not try again, because the kernel fails every drop once the
//! connection ended.
//!
//! The pages are valid only within a window the server grants the mount at
//! every renewal ([`voidport_session::window`]), because a server that cannot
//! reach the mount cannot recall them. The end of the session that granted the
//! window drops the pages too, since the leases of that session are gone with
//! it.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use tokio::sync::watch;
use tokio::task::{JoinError, JoinSet};
use voidport_fuse::{Access, Errno, FopenFlags};
use voidport_memory::{Attempt, Memory, Refused};

use crate::client::{Changes, Client, EndedForChange, EndsStreams, Pages};
use crate::fuse::invalidate::{DropError, Notifications, until_dropped};
use crate::guardian::{Event, Feed};
use crate::mount::FileIo;

#[derive(Debug)]
pub struct PageCache {
    notifications: Arc<Notifications>,
    feed: Arc<Feed>,
    /// The bytes read ahead are part of what a drop removes, so the streams of
    /// a node end before its pages are dropped.
    streams: Arc<dyn EndsStreams>,
    /// How the mount asked to read and write files, which holds until
    /// `FUSE_INIT` settles how it does ([`Self::settle_file_io`]).
    asked_file_io: FileIo,
    settled_file_io: OnceLock<FileIo>,
    /// The nodes, spread over one lock per processor, so that the reads of
    /// different nodes rarely take the same lock.
    shards: Box<[Mutex<Shard>]>,
    page: u64,
    memory: Arc<Memory>,
}

type Span = Range<u64>;

#[derive(Debug, Default)]
struct Shard {
    nodes: HashMap<u64, Fills>,
    /// The lookup count the kernel has of every node it has an inode of: one
    /// for every reply that handed it the node, less what its forgets gave
    /// back.
    lookups: Counts,
    /// The handles the kernel has open of every node, from the reply that
    /// opened each until the release of that handle.
    handles: Counts,
    lapses: usize,
}

/// The nodes whose waiting requests and drops a change of a [`Shard`] wakes.
#[derive(Clone, Copy, Debug)]
enum Woken {
    Node(u64),
    Every,
}

/// A count for every node, removed once it is given back to zero.
#[derive(Debug, Default)]
struct Counts(HashMap<u64, u64>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Remaining {
    Uncounted,
    Left,
    Zero,
}

#[derive(Debug)]
struct Fills {
    holds: usize,
    /// What may be cached that no drop has removed since: the whole file
    /// while the node is not held, and the spans of the requests from the page
    /// cache that went ahead during a drop.
    cached: Cached,
    /// Whether a read or a write from the page cache went ahead since a drop
    /// last took `cached`.
    filled: bool,
    /// Whether a pass of a drop of the pages of the node runs.
    dropping: bool,
    /// Once the guardian was told of the node, how many messages the feed
    /// has sent when the guardian has it.
    told: Option<u64>,
    /// Sends at every change of the holds, the lapses or the drop of the
    /// node. A forgotten node drops it, which wakes its receivers too.
    changed: watch::Sender<()>,
}

#[derive(Debug)]
pub struct Held {
    pages: Arc<PageCache>,
    node_id: u64,
}

/// The fields drop in order: the streams that a read started during the lapse
/// end before the reads may cache pages again.
#[derive(Debug)]
pub struct Lapse {
    _ended: EndedForChange<Arc<dyn EndsStreams>>,
    lapsed: Lapsed,
}

#[derive(Debug)]
struct Lapsed {
    pages: Arc<PageCache>,
    /// The leading shards whose lapse count this value incremented. A hold
    /// dropped part-way decrements only those.
    shards: usize,
}

/// How the drops of [`PageCache::drop_every_node`] ended, the worst of them
/// last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Drops {
    Succeeded,
    /// The teardown of the mount ended a drop: the runtime shut down before
    /// it ended, since nothing else cancels a drop, or the threads that send
    /// the drops had closed ([`DropError::is_teardown`]).
    Cancelled,
    Failed,
}

impl Drops {
    fn of(drop: Result<Result<(), DropError>, JoinError>) -> Self {
        match drop {
            Ok(Ok(())) => Self::Succeeded,
            Ok(Err(error)) if error.is_teardown() => Self::Cancelled,
            Err(error) if error.is_cancelled() => Self::Cancelled,
            Ok(Err(_)) | Err(_) => Self::Failed,
        }
    }
}

/// What a drop of the pages of a node does next.
enum Pass {
    /// Waits for the end of another drop of the node.
    After(watch::Receiver<()>),
    Drops(Cached),
}

#[derive(Debug)]
enum Retry {
    /// Holds the node until the drop succeeded or failed for good.
    UntilDropped(Held),
    /// Counts the node as one whose pages remain.
    Once,
}

impl Default for Fills {
    fn default() -> Self {
        Self {
            holds: 0,
            cached: Cached::Whole,
            filled: false,
            dropping: false,
            told: None,
            // `watch::Sender::new` cannot return an error, so a refusal of its
            // channel aborts the process.
            changed: watch::Sender::new(()),
        }
    }
}

const WHOLE: Span = 0..u64::MAX;

/// The spans only spare a drop the pages outside them, so a span whose room
/// the host refuses is skipped and the whole file is dropped instead.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Cached {
    /// Allocates nothing, so a hold can end whatever memory is left.
    Whole,
    Spans(Vec<Span>),
}

impl Cached {
    fn add(&mut self, memory: &Arc<Memory>, span: Span) {
        self.take_in(memory, [span]);
    }

    fn extend(&mut self, memory: &Arc<Memory>, other: Self) {
        match other {
            Self::Whole => *self = Self::Whole,
            Self::Spans(more) => self.take_in(memory, more),
        }
    }

    fn take_in<I>(&mut self, memory: &Arc<Memory>, more: I)
    where
        I: IntoIterator<Item = Span, IntoIter: ExactSizeIterator>,
    {
        let Self::Spans(spans) = self else {
            return;
        };
        let more = more.into_iter();
        if memory
            .optional(|attempt| attempt.reserve(spans, more.len()))
            .is_some()
        {
            spans.extend(more);
        } else {
            *self = Self::Whole;
        }
    }

    /// What may be cached, which leaves nothing cached.
    fn take(&mut self) -> Self {
        match std::mem::replace(self, Self::Spans(Vec::new())) {
            Self::Whole => Self::Whole,
            Self::Spans(spans) => Self::Spans(merged(spans)),
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Spans(spans) if spans.is_empty())
    }

    fn spans(&self) -> impl Iterator<Item = Span> + '_ {
        let (whole, spans) = match self {
            Self::Whole => (Some(WHOLE), &[][..]),
            Self::Spans(spans) => (None, &spans[..]),
        };
        whole.into_iter().chain(spans.iter().cloned())
    }
}

impl Counts {
    fn count(&mut self, attempt: &Attempt<'_>, node_id: u64) -> Result<(), Refused> {
        reserve_for_node(attempt, &mut self.0, node_id)?;
        self.add(node_id);
        Ok(())
    }

    fn add(&mut self, node_id: u64) {
        *self.0.entry(node_id).or_default() += 1;
    }

    fn give_back(&mut self, node_id: u64, count: u64) -> Remaining {
        let Entry::Occupied(mut counted) = self.0.entry(node_id) else {
            return Remaining::Uncounted;
        };
        *counted.get_mut() = counted.get().saturating_sub(count);
        if *counted.get() > 0 {
            return Remaining::Left;
        }
        let _zero = counted.remove();
        Remaining::Zero
    }
}

impl PageCache {
    pub(crate) fn new(
        notifications: Arc<Notifications>,
        feed: Arc<Feed>,
        streams: Arc<dyn EndsStreams>,
        file_io: FileIo,
        memory: Arc<Memory>,
    ) -> Self {
        let shards = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            notifications,
            feed,
            streams,
            asked_file_io: file_io,
            settled_file_io: OnceLock::new(),
            shards: (0..shards).map(|_| Mutex::default()).collect(),
            page: rustix::param::page_size() as u64,
            memory,
        }
    }

    pub(crate) fn file_io(&self) -> FileIo {
        self.settled_file_io
            .get()
            .copied()
            .unwrap_or(self.asked_file_io)
    }

    /// Settles how the mount reads and writes files once `FUSE_INIT` has
    /// shown what the kernel takes, before the kernel sends any request.
    pub(crate) fn settle_file_io(&self, file_io: FileIo) {
        if self.settled_file_io.set(file_io).is_err() {
            tracing::error!("file I/O mode was already initialized; ignoring duplicate init");
        }
    }

    /// Lets a request to read or write `len` bytes at `offset` of node
    /// `node_id` go ahead once the guardian has the node and either a pass of a
    /// drop of the node runs or the node is not held.
    pub(super) async fn fill(&self, node_id: u64, offset: u64, len: u64, access: Access) {
        let span = self.span(offset, len);
        loop {
            // Again after every wait, since a forget may have removed the
            // node meanwhile.
            self.tell_guardian(node_id).await;
            let mut changed = {
                let mut shard = self.recorded(node_id).await;
                let lapsed = shard.lapses > 0;
                let fills = shard.nodes.entry(node_id).or_default();
                let held = fills.holds > 0 || lapsed;
                if !held || fills.dropping {
                    if access == Access::PageCache {
                        fills.filled = true;
                        if held {
                            fills.cached.add(&self.memory, span);
                        }
                    }
                    return;
                }
                fills.changed.subscribe()
            };
            let _changed_or_forgotten = changed.changed().await;
        }
    }

    /// Notifies the guardian of node `node_id` once, and returns once the
    /// guardian has it: the guardian drops what the kernel caches of the node
    /// if this client dies.
    pub(crate) async fn tell_guardian(&self, node_id: u64) {
        let told = *self
            .recorded(node_id)
            .await
            .nodes
            .entry(node_id)
            .or_default()
            .told
            .get_or_insert_with(|| self.feed.tell(Event::Cached(node_id)));
        self.feed.written(told).await;
    }

    /// As [`Self::fill`] for a request of `client`, which fails while it waits
    /// once the requests of `client` fail ([`Client::fails_requests`]).
    pub(crate) async fn fill_for(
        &self,
        client: &Client,
        node_id: u64,
        offset: u64,
        len: u64,
        access: Access,
    ) -> Result<(), Errno> {
        tokio::select! {
            biased;
            () = self.fill(node_id, offset, len, access) => Ok(()),
            errno = client.fails_requests() => Err(errno),
        }
    }

    /// Counts a lookup of node `node_id` that the kernel takes from a reply,
    /// before the reply is sent. A new count reserves its place first and
    /// parks while the host fails the reservation.
    pub async fn looked_up(&self, node_id: u64) {
        self.counted(node_id, |shard| &mut shard.lookups).await;
    }

    async fn counted(
        &self,
        node_id: u64,
        select: impl for<'a> Fn(&'a mut Shard) -> &'a mut Counts + Copy,
    ) {
        self.memory
            .obtain(|attempt| {
                let mut shard = self.shard(node_id);
                let counts = select(&mut shard);
                counts.count(attempt, node_id)?;
                Ok(())
            })
            .await;
    }

    /// The node is forgotten once no lookup is left: the kernel then has no inode
    /// of it, and no page. The count decides, and not the forget alone, because
    /// the kernel can give the node a new inode, through a lookup the client
    /// replies to, before the client receives the forget of the old inode. The
    /// guardian is told in the order of the messages of the node. Returns
    /// whether the node is forgotten.
    #[must_use]
    pub fn forget(&self, node_id: u64, nlookup: u64) -> bool {
        let mut shard = self.shard(node_id);
        if shard.lookups.give_back(node_id, nlookup) != Remaining::Zero {
            return false;
        }
        let Some(fills) = shard.nodes.get_mut(&node_id) else {
            return true;
        };
        if fills.told.take().is_some() {
            let _not_awaited = self.feed.tell(Event::Forgot(node_id));
        }
        if fills.holds == 0 && !fills.dropping {
            drop(shard.nodes.remove(&node_id));
        }
        true
    }

    /// The reads and writes are held until the server has received the reply,
    /// which is when the returned value is dropped.
    pub async fn recall(self: &Arc<Self>, node_id: u64) -> Held {
        let held = self.held(node_id).await;
        if let Err(error) = self.drop_pages(node_id).await
            && !error.is_teardown()
        {
            tracing::error!(node_id, %error, "the kernel refused to drop the pages of a recalled file, so the guest may read stale pages of it");
        }
        held
    }

    async fn held(self: &Arc<Self>, node_id: u64) -> Held {
        Held::new(self, node_id, &mut *self.recorded(node_id).await)
    }

    /// Counts a handle of node `node_id` that the kernel receives in a reply,
    /// before the reply is sent, and returns the flags of that reply. A new
    /// count reserves its place first and parks while the host fails the
    /// reservation.
    pub async fn opened(&self, node_id: u64, pages: Pages) -> FopenFlags {
        let file_io = self.file_io();
        if file_io.drops_pages_at_last_release() {
            self.counted(node_id, |shard| &mut shard.handles).await;
        }
        file_io.open_flags(pages)
    }

    /// Releases a handle of node `node_id`. On a mount that drops the pages
    /// at the last release, the release of the last handle drops the pages
    /// once where a read or a write from the page cache went ahead since the
    /// last drop. Mapping a file opens it, so the last release comes after
    /// the last unmap. A release that no open counted, which only an open
    /// path without the count leads to, is logged and treated as the last one.
    pub(crate) async fn released(self: &Arc<Self>, node_id: u64) -> Result<(), DropError> {
        if !self.file_io().drops_pages_at_last_release() {
            return Ok(());
        }
        let held = {
            let mut shard = self.shard(node_id);
            match shard.handles.give_back(node_id, 1) {
                Remaining::Left => return Ok(()),
                Remaining::Uncounted => tracing::warn!(
                    node_id,
                    "a handle of a file was released that was never counted as open"
                ),
                Remaining::Zero => {}
            }
            if !shard.nodes.get(&node_id).is_some_and(|fills| fills.filled) {
                return Ok(());
            }
            // A drop takes `cached`, and only the end of a hold sets it to
            // the whole file again, so that a later recall drops every page.
            Held::new(self, node_id, &mut shard)
        };
        let dropped = self.try_drop_pages(node_id).await;
        drop(held);
        dropped
    }

    async fn drop_pages(&self, node_id: u64) -> Result<(), DropError> {
        until_dropped(Some(node_id), || self.try_drop_pages(node_id)).await
    }

    async fn try_drop_pages(&self, node_id: u64) -> Result<(), DropError> {
        self.streams.end(Changes::Node(node_id));
        loop {
            let pass = {
                let mut shard = self.recorded(node_id).await;
                let fills = shard.nodes.entry(node_id).or_default();
                if fills.dropping {
                    Pass::After(fills.changed.subscribe())
                } else {
                    let spans = fills.cached.take();
                    fills.filled = false;
                    if spans.is_empty() {
                        return Ok(());
                    }
                    shard.change(Woken::Node(node_id), |shard| {
                        shard.nodes.entry(node_id).or_default().dropping = true;
                    });
                    Pass::Drops(spans)
                }
            };
            let spans = match pass {
                Pass::After(mut changed) => {
                    let _changed_or_forgotten = changed.changed().await;
                    continue;
                }
                Pass::Drops(spans) => spans,
            };
            let dropped = self.invalidate(node_id, spans.clone()).await;
            self.recorded(node_id)
                .await
                .change(Woken::Node(node_id), |shard| {
                    let fills = shard.nodes.entry(node_id).or_default();
                    fills.dropping = false;
                    if dropped.is_err() {
                        fills.cached.extend(&self.memory, spans);
                        fills.filled = true;
                    }
                });
            dropped?;
        }
    }

    /// Makes every request wait until the returned lapse is dropped, and drops
    /// the pages of every node in the returned future. Each node remains held
    /// until its pages are dropped, also after the lapse, except for the
    /// requests that go ahead during a pass of the drop of the node. A node
    /// first read meanwhile has no pages: the requests to it wait.
    pub(crate) async fn lapse(
        self: &Arc<Self>,
    ) -> (Lapse, impl Future<Output = ()> + Send + 'static + use<>) {
        let (lapse, nodes) = self.hold().await;
        let mut retries = Vec::new();
        self.memory
            .obtain(|attempt| attempt.reserve(&mut retries, nodes.len()))
            .await;
        for node_id in nodes {
            let held = self.held(node_id).await;
            // Within the room reserved above, so this cannot allocate again.
            retries.push((node_id, Retry::UntilDropped(held)));
        }
        let pages = Arc::clone(self);
        let dropping = async move {
            if pages.drop_every_node(retries).await == Drops::Failed {
                tracing::error!(
                    "a drop of the pages of a file ended before it succeeded, so the guest may read pages of a lapsed window"
                );
            }
        };
        (lapse, dropping)
    }

    /// Whether the kernel caches no page of a mount that ended, whose
    /// `nodes` are blocked: `destroyed` says that the kernel destroyed the
    /// connection, which removes every page with the superblock, and
    /// otherwise every node is dropped once.
    pub async fn shown_gone(self: &Arc<Self>, nodes: Vec<u64>, destroyed: bool) -> bool {
        destroyed
            || self
                .drop_every_node(
                    nodes
                        .into_iter()
                        .map(|node_id| (node_id, Retry::Once))
                        .collect(),
                )
                .await
                == Drops::Succeeded
    }

    /// Drops the pages of every node in `nodes`, each in a task of its own,
    /// so that one node whose drop waits for a stalled read delays no other.
    /// A task that panicked counts as a failed drop.
    async fn drop_every_node(self: &Arc<Self>, nodes: Vec<(u64, Retry)>) -> Drops {
        let mut drops = JoinSet::new();
        for (node_id, retry) in nodes {
            let pages = Arc::clone(self);
            drop(drops.spawn(async move {
                match retry {
                    Retry::UntilDropped(held) => {
                        let dropped = pages.drop_pages(node_id).await;
                        drop(held);
                        dropped
                    }
                    Retry::Once => pages.try_drop_pages(node_id).await,
                }
            }));
        }
        let mut ended = Drops::Succeeded;
        while let Some(drop) = drops.join_next().await {
            ended = ended.max(Drops::of(drop));
        }
        ended
    }

    fn start_hold(self: &Arc<Self>) -> (Lapse, Vec<u64>) {
        let lapse = Lapse {
            _ended: EndedForChange::new(Arc::clone(&self.streams), Changes::Everything),
            lapsed: Lapsed {
                pages: Arc::clone(self),
                shards: 0,
            },
        };
        (lapse, Vec::new())
    }

    /// Marks every node held and returns its ids. A failed reservation at a
    /// later shard drops the partial lapse before the call parks, and the whole
    /// walk starts again after a wake.
    pub async fn hold(self: &Arc<Self>) -> (Lapse, Vec<u64>) {
        self.memory
            .obtain(|attempt| {
                let (mut lapse, mut nodes) = self.start_hold();
                for shard in &self.shards {
                    hold_shard(&mut lapse, &mut nodes, shard, attempt)?;
                }
                Ok((lapse, nodes))
            })
            .await
    }

    /// [`Self::hold`] for a thread that runs without an async runtime.
    #[must_use]
    pub fn hold_blocking(self: &Arc<Self>) -> (Lapse, Vec<u64>) {
        self.memory.obtain_blocking(|attempt| {
            let (mut lapse, mut nodes) = self.start_hold();
            for shard in &self.shards {
                hold_shard(&mut lapse, &mut nodes, shard, attempt)?;
            }
            Ok((lapse, nodes))
        })
    }

    async fn invalidate(&self, node_id: u64, cached: Cached) -> Result<(), DropError> {
        self.notifications
            .notify(move |kernel| {
                cached.spans().try_for_each(|span| {
                    let len = (span.end != u64::MAX).then(|| span.end - span.start);
                    kernel.invalidate(node_id, span.start, len)
                })
            })
            .await
    }

    fn span(&self, offset: u64, len: u64) -> Span {
        let start = offset - offset % self.page;
        let end = offset.saturating_add(len).div_ceil(self.page);
        start..end.saturating_mul(self.page)
    }

    /// The shard of node `node_id`, with room for the record of the node
    /// where it has none, which parks while the host fails the reservation.
    async fn recorded(&self, node_id: u64) -> MutexGuard<'_, Shard> {
        self.memory
            .obtain(|attempt| {
                let mut shard = self.shard(node_id);
                reserve_for_node(attempt, &mut shard.nodes, node_id)?;
                Ok(shard)
            })
            .await
    }

    fn shard(&self, node_id: u64) -> MutexGuard<'_, Shard> {
        let shard = usize::try_from(node_id).unwrap_or(usize::MAX) % self.shards.len();
        locked(&self.shards[shard])
    }
}

/// Reserves the place of `node_id` where the map has none yet.
fn reserve_for_node<V: 'static>(
    attempt: &Attempt<'_>,
    map: &mut HashMap<u64, V>,
    node_id: u64,
) -> Result<(), Refused> {
    if map.contains_key(&node_id) {
        Ok(())
    } else {
        attempt.reserve(map, 1)
    }
}

/// Reserves the list of `shard`, collects its nodes and marks it held. Nothing
/// changes when the host fails the reservation, so the caller may try again.
fn hold_shard(
    lapse: &mut Lapse,
    nodes: &mut Vec<u64>,
    shard: &Mutex<Shard>,
    attempt: &Attempt<'_>,
) -> Result<(), Refused> {
    let mut shard = locked(shard);
    attempt.reserve(nodes, shard.nodes.len())?;
    nodes.extend(shard.nodes.keys().copied());
    shard.change(Woken::Every, |shard| {
        shard.lapses += 1;
    });
    lapse.lapsed.shards += 1;
    Ok(())
}

fn locked(shard: &Mutex<Shard>) -> MutexGuard<'_, Shard> {
    shard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Allocates nothing, since a drop takes the spans under the lock of their
/// shard.
fn merged(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_unstable_by_key(|span| span.start);
    spans.dedup_by(|span, last| {
        let touches = span.start <= last.end;
        if touches {
            last.end = last.end.max(span.end);
        }
        touches
    });
    spans
}

impl Shard {
    /// Applies `change` to the holds, the lapses or the drops of the shard,
    /// and wakes the requests and the drops that wait on the `woken` nodes.
    /// Every such change goes through here, so that no waiter misses one.
    fn change(&mut self, woken: Woken, change: impl FnOnce(&mut Self)) {
        change(self);
        let wake = |fills: &Fills| fills.changed.send_replace(());
        match woken {
            Woken::Node(node_id) => self.nodes.get(&node_id).into_iter().for_each(wake),
            Woken::Every => self.nodes.values().for_each(wake),
        }
    }
}

impl Held {
    /// Makes the reads and writes of node `node_id` wait until the returned
    /// value is dropped. The caller has the `shard` of the node locked.
    fn new(pages: &Arc<PageCache>, node_id: u64, shard: &mut Shard) -> Self {
        shard.change(Woken::Node(node_id), |shard| {
            shard.nodes.entry(node_id).or_default().holds += 1;
        });
        Self {
            pages: Arc::clone(pages),
            node_id,
        }
    }
}

impl Drop for Held {
    /// The reads and writes go ahead once no recall holds them, and may cache any
    /// page then.
    fn drop(&mut self) {
        let node_id = self.node_id;
        self.pages
            .shard(node_id)
            .change(Woken::Node(node_id), |shard| {
                let lapsed = shard.lapses > 0;
                if let Some(fills) = shard.nodes.get_mut(&node_id) {
                    fills.holds -= 1;
                    if fills.holds == 0 && !lapsed {
                        fills.cached = Cached::Whole;
                    }
                }
            });
    }
}

impl Drop for Lapsed {
    /// Once no other lapse blocks them, the reads and writes of every node no
    /// recall covers go ahead, and may cache any page then.
    fn drop(&mut self) {
        for shard in self.pages.shards.iter().take(self.shards) {
            locked(shard).change(Woken::Every, |shard| {
                shard.lapses -= 1;
                if shard.lapses > 0 {
                    return;
                }
                for fills in shard.nodes.values_mut().filter(|fills| fills.holds == 0) {
                    fills.cached = Cached::Whole;
                }
            });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;

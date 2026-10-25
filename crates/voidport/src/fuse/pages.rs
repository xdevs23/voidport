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
//! done. Two kinds need more:
//!
//! * a read or a write that waits here locked its pages before it waited, so the
//!   drop leaves the pages of every waiting one alone, which a read has not
//!   filled yet;
//! * a read or a write that reaches this client during the drop, the writeback
//!   the drop starts included, may have locked a page the drop waits for, so it
//!   goes ahead when its pages lie in what the drop removes, and another drop
//!   then removes the pages it adds, or the dirty page whose writeback failed.
//!
//! The drops end once one ran during which nothing went ahead. A drop the
//! kernel fails is tried again until it succeeds, because the recall is replied
//! to only once every page is gone. A mount that ended does not try again,
//! because the kernel fails every drop once the connection ended.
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
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use voidport_fuse::{Access, Errno, FopenFlags, Notifier};
use voidport_session::time::Instant;
use voidport_session::window::{Granted, Validity};

use crate::client::{Caller, Changes, Client, EndedForChange, EndsStreams, MountState, Pages};
use crate::fuse::FileIo;
use crate::guardian::{Event, Feed};
use crate::subscribe::Recall;

pub async fn answer_recalls(
    pages: Arc<PageCache>,
    client: Arc<Client>,
    mut recalls: mpsc::UnboundedReceiver<Recall>,
) {
    let mut answering = JoinSet::new();
    loop {
        tokio::select! {
            recall = recalls.recv() => {
                let Some(Recall { node_id, recall, .. }) = recall else {
                    return;
                };
                let (pages, client) = (Arc::clone(&pages), Arc::clone(&client));
                answering.spawn(async move {
                    let held = pages.recall(node_id).await;
                    if let Err(errno) = client.recalled(Caller::default(), node_id, recall).await {
                        tracing::warn!(node_id, %errno, "the server did not receive the reply to a recall");
                    }
                    drop(held);
                });
            }
            Some(_) = answering.join_next(), if !answering.is_empty() => {}
        }
    }
}

/// A renewal is sent one period after the last one was sent, or as soon as a
/// session after the one that granted the window serves the mount. One the mount
/// could not send is sent again once the mount changes its state, after a
/// reconnect. A server that does not grant a window leases no file to the mount
/// any more, so the pages cached under the last window are dropped and the
/// renewals end. They also end once the client is closed, which fails every
/// request, and the close starts no lapse ([`PageWindow::until_ended`]).
pub async fn renew_window(
    pages: Arc<PageCache>,
    client: Arc<Client>,
    renewed: oneshot::Sender<()>,
) {
    let mut renewed = Some(renewed);
    let mut changes = client.changes();
    let mut sessions = client.changes();
    let mut window = PageWindow::new();
    loop {
        let sent = window.now();
        let reply = window
            .until_ended(
                &pages,
                &client,
                &mut sessions,
                client.renew(Caller::default()),
            )
            .await;
        if let Some(renewed) = renewed.take() {
            // Nothing receives this once the start of the mount is over.
            let _start_over = renewed.send(());
        }
        let Some(reply) = reply else {
            return;
        };
        match reply {
            Ok(granted) => {
                window.granted(&pages, granted, sent);
                let Some(granted_window) = granted.window else {
                    tracing::warn!(
                        "the server grants no window, so the mount caches no page of a leased file any more"
                    );
                    return;
                };
                let next = window.sleep_until(granted_window.next_renewal(sent));
                let moved_on = served_after(&client, granted.generation);
                let due = async {
                    tokio::select! {
                        () = next => {}
                        () = moved_on => {}
                    }
                };
                if window
                    .until_ended(&pages, &client, &mut sessions, due)
                    .await
                    .is_none()
                {
                    return;
                }
            }
            Err(_) if client.state() == MountState::Closed => return,
            Err(errno) => {
                tracing::warn!(%errno, "the window of the pages the mount caches was not renewed");
                // The changes end only with the client, and so does the
                // renewal then.
                if window
                    .until_ended(&pages, &client, &mut sessions, changes.changed())
                    .await
                    .is_none_or(|changed| changed.is_err())
                {
                    return;
                }
            }
        }
    }
}

/// Waits until a session other than the one of `generation` serves the mount, or
/// the client ends.
async fn served_after(client: &Client, generation: u64) {
    let mut changes = client.changes();
    while client
        .connected_generation()
        .is_none_or(|serving| serving == generation)
    {
        if changes.changed().await.is_err() {
            return;
        }
    }
}

/// Gives the leases of the session up for a mount whose guardian is lost, the
/// way a renewal that grants no window does. The server leases the session no
/// file after that, so the requests through cached handles fail, and the others
/// go on.
pub async fn relinquish(pages: Arc<PageCache>, client: Arc<Client>) {
    let (lapse, dropping) = pages.lapse();
    match dropping.await {
        Ok(()) => {}
        Err(error) if error.is_cancelled() => return,
        Err(_) => tracing::error!("the drops of the pages ended without a result"),
    }
    if let Err(errno) = client.relinquish(Caller::default()).await {
        tracing::warn!(%errno, "the server was not told that the mount caches no page, so the leases of the session remain until the window has passed");
    }
    drop(lapse);
}

/// Applies the [`Validity`] of the pages of the mount on the clock of the
/// runtime, and stops every read and write while a lapse delays the fills.
#[derive(Debug)]
struct PageWindow {
    validity: Validity,
    lapse: Option<Lapse>,
    origin: tokio::time::Instant,
}

impl PageWindow {
    fn new() -> Self {
        Self {
            validity: Validity::default(),
            lapse: None,
            origin: tokio::time::Instant::now(),
        }
    }

    fn now(&self) -> Instant {
        Instant::from_duration(self.origin.elapsed())
    }

    fn sleep_until(&self, at: Instant) -> tokio::time::Sleep {
        tokio::time::sleep_until(self.origin + at.as_duration())
    }

    /// The renewal goes on during a lapse: a drop can wait for a page locked
    /// by a read that waits at the server for the renewal.
    async fn until_lapsed<T>(
        &mut self,
        pages: &Arc<PageCache>,
        future: impl Future<Output = T>,
    ) -> T {
        tokio::pin!(future);
        loop {
            self.settle(pages);
            let deadline = self.validity.deadline().map(|at| self.sleep_until(at));
            tokio::select! {
                output = &mut future => return output,
                () = sleep_some(deadline) => {}
            }
        }
    }

    /// As [`Self::until_lapsed`], and the grants of a session end once
    /// `client` tells through `changes` that the session no longer serves the
    /// mount. A closed client returns `None` and starts no lapse: the teardown
    /// that closes it has shown the pages gone or leaves them to the guardian,
    /// and then releases the runtime that the drops would run on.
    async fn until_ended<T>(
        &mut self,
        pages: &Arc<PageCache>,
        client: &Client,
        changes: &mut watch::Receiver<u64>,
        future: impl Future<Output = T>,
    ) -> Option<T> {
        tokio::pin!(future);
        loop {
            if client.state() == MountState::Closed {
                return None;
            }
            self.serving(pages, client.connected_generation());
            tokio::select! {
                output = self.until_lapsed(pages, future.as_mut()) => return Some(output),
                Ok(()) = changes.changed() => {}
            }
        }
    }

    fn granted(&mut self, pages: &Arc<PageCache>, granted: Granted, sent: Instant) {
        self.validity.granted(granted, sent, self.now());
        self.settle(pages);
    }

    fn serving(&mut self, pages: &Arc<PageCache>, serving: Option<u64>) {
        self.validity.serving(serving);
        self.settle(pages);
    }

    /// Drops every page once the validity sets them due, and lets the
    /// reads and writes go ahead once it no longer delays them. The drops go
    /// on in the background, and each node stays held until its pages are
    /// gone, so the validity counts the pages as dropped once the drops start.
    fn settle(&mut self, pages: &Arc<PageCache>) {
        if self.validity.drop_due(self.now()) {
            let (lapse, _dropping) = pages.lapse();
            self.lapse = Some(lapse);
            self.validity.dropped(self.now());
        }
        if !self.validity.delays_fills(self.now()) {
            self.lapse = None;
        }
    }
}

async fn sleep_some(sleep: Option<tokio::time::Sleep>) {
    match sleep {
        Some(sleep) => sleep.await,
        None => std::future::pending().await,
    }
}

pub trait Invalidate: Send + Sync + std::fmt::Debug + 'static {
    /// Drops the pages of node `node_id` in the byte range `offset` to
    /// `offset + len`, or to the end of the file for no `len`, and returns once
    /// the kernel has done so.
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno>;
}

impl Invalidate for Notifier {
    fn invalidate(&self, node_id: u64, offset: u64, len: Option<u64>) -> Result<(), Errno> {
        self.invalidate_pages(node_id, offset, len)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DropError {
    #[error("no notifier of the session is attached")]
    Unattached,
    #[error("the kernel rejected the drop")]
    Kernel(#[source] Errno),
    #[error("the thread that sent the drop ended without a result")]
    Thread(#[source] JoinError),
}

/// The notifier belongs to the session, and the session does not exist until the
/// filesystem is handed to it. The adapter therefore stores this, and the mount
/// attaches the notifier before the first dispatch loop starts.
#[derive(Debug)]
pub struct PageCache {
    dropper: OnceLock<Arc<dyn Invalidate>>,
    feed: Arc<Feed>,
    /// The bytes read ahead are part of what a drop removes, so the streams of
    /// a node end before its pages are dropped.
    streams: Arc<dyn EndsStreams>,
    file_io: FileIo,
    /// The nodes, spread over one lock per processor, so that the reads of
    /// different nodes rarely take the same lock.
    shards: Box<[Mutex<Shard>]>,
    /// Woken when the fills of a node stop being held, and when a drop ends.
    changed: Notify,
    page: u64,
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
    /// while nothing holds the reads and writes, and the spans of those that
    /// went ahead during a drop.
    cached: Vec<Span>,
    /// Whether a read or a write from the page cache went ahead since a drop
    /// last took `cached`.
    filled: bool,
    dropping: Option<Vec<Span>>,
    waiting: Vec<Span>,
    /// Once the guardian was told of the node, how many messages the feed
    /// has sent when the guardian has it.
    told: Option<u64>,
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
    _lapsed: Lapsed,
}

#[derive(Debug)]
struct Lapsed {
    pages: Arc<PageCache>,
}

/// How the drops of [`PageCache::drop_every_node`] ended, the worst of them
/// last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Drops {
    Succeeded,
    /// The runtime shut down before every drop ended, which happens only with
    /// the teardown of the mount, since nothing else cancels a drop.
    Cancelled,
    Failed,
}

impl Drops {
    fn of(drop: Result<Result<(), DropError>, JoinError>) -> Self {
        match drop {
            Ok(Ok(())) => Self::Succeeded,
            Err(error) if error.is_cancelled() => Self::Cancelled,
            Ok(Err(_)) | Err(_) => Self::Failed,
        }
    }
}

#[derive(Debug)]
enum Retry {
    /// Holds the node until the drop succeeded.
    UntilDropped(Held),
    /// Counts the node as one whose pages remain.
    Once,
}

struct Waiting<'a> {
    pages: &'a PageCache,
    node_id: u64,
    span: Span,
}

impl Default for Fills {
    fn default() -> Self {
        Self {
            holds: 0,
            cached: vec![WHOLE],
            filled: false,
            dropping: None,
            waiting: Vec::new(),
            told: None,
        }
    }
}

const WHOLE: Span = 0..u64::MAX;

impl Counts {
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
    pub(crate) fn new(feed: Arc<Feed>, streams: Arc<dyn EndsStreams>, file_io: FileIo) -> Self {
        let shards = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            dropper: OnceLock::new(),
            feed,
            streams,
            file_io,
            shards: (0..shards).map(|_| Mutex::default()).collect(),
            changed: Notify::new(),
            page: rustix::param::page_size() as u64,
        }
    }

    pub(crate) fn file_io(&self) -> FileIo {
        self.file_io
    }

    pub fn attach(&self, notifier: Notifier) {
        self.attach_dropper(Arc::new(notifier));
    }

    fn attach_dropper(&self, dropper: Arc<dyn Invalidate>) {
        if self.dropper.set(dropper).is_err() {
            tracing::error!("a second session notifier was attached and is ignored");
        }
    }

    /// Lets a read or a write of `len` bytes at `offset` of node `node_id` go
    /// ahead, once the guardian has the node, no recall holds the reads and
    /// writes of the node, and the window has not lapsed.
    async fn fill(&self, node_id: u64, offset: u64, len: u64, access: Access) {
        let told = *self
            .shard(node_id)
            .nodes
            .entry(node_id)
            .or_default()
            .told
            .get_or_insert_with(|| self.feed.tell(Event::Cached(node_id)));
        self.feed.written(told).await;
        let span = self.span(offset, len);
        let mut waiting = None;
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            {
                let mut shard = self.shard(node_id);
                let lapsed = shard.lapses > 0;
                let fills = shard.nodes.entry(node_id).or_default();
                let held = fills.holds > 0 || lapsed;
                // The drop may wait for a page this request locked.
                let during_a_drop = held
                    && fills
                        .dropping
                        .as_deref()
                        .is_some_and(|dropping| overlaps(dropping, &span));
                if !held || during_a_drop {
                    if during_a_drop {
                        fills.cached.push(span);
                    }
                    fills.filled |= access == Access::PageCache;
                    return;
                }
                if waiting.is_none() {
                    fills.waiting.push(span.clone());
                    waiting = Some(Waiting {
                        pages: self,
                        node_id,
                        span: span.clone(),
                    });
                }
            }
            changed.await;
        }
    }

    /// As [`Self::fill`] for a request of `client`, which fails while it waits
    /// once the requests of `client` fail ([`Client::fails_requests`]).
    pub async fn fill_for(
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
    /// before the reply is sent.
    pub fn looked_up(&self, node_id: u64) {
        self.shard(node_id).lookups.add(node_id);
    }

    /// The node is forgotten once no lookup is left: the kernel then has no inode
    /// of it, and no page. The count decides, and not the forget alone, because
    /// the kernel can give the node a new inode, through a lookup the client
    /// replies to, before the client receives the forget of the old inode. The
    /// guardian is told in the order of the messages of the node.
    pub fn forget(&self, node_id: u64, nlookup: u64) {
        let mut shard = self.shard(node_id);
        if shard.lookups.give_back(node_id, nlookup) != Remaining::Zero {
            return;
        }
        let Some(fills) = shard.nodes.get_mut(&node_id) else {
            return;
        };
        if fills.told.take().is_some() {
            self.feed.tell(Event::Forgot(node_id));
        }
        if fills.holds == 0 && fills.dropping.is_none() && fills.waiting.is_empty() {
            shard.nodes.remove(&node_id);
        }
    }

    /// The reads and writes are held until the server has received the reply,
    /// which is when the returned value is dropped.
    pub async fn recall(self: &Arc<Self>, node_id: u64) -> Held {
        let held = self.held(node_id);
        self.drop_pages(node_id).await;
        held
    }

    fn held(self: &Arc<Self>, node_id: u64) -> Held {
        Held::new(
            self,
            node_id,
            self.shard(node_id).nodes.entry(node_id).or_default(),
        )
    }

    /// Counts a handle of node `node_id` that the kernel receives in a reply,
    /// before the reply is sent, and returns the flags of that reply.
    #[must_use]
    pub fn opened(&self, node_id: u64, pages: Pages) -> FopenFlags {
        if self.file_io.drops_pages_at_last_release() {
            self.shard(node_id).handles.add(node_id);
        }
        self.file_io.open_flags(pages)
    }

    /// Releases a handle of node `node_id`. On a mount that drops the pages
    /// at the last release, the release of the last handle drops the pages
    /// once where a read or a write from the page cache went ahead since the
    /// last drop. Mapping a file opens it, so the last release comes after
    /// the last unmap. A release that no open counted, which only an open
    /// path without the count leads to, is logged and treated as the last one.
    pub async fn released(self: &Arc<Self>, node_id: u64) -> Result<(), DropError> {
        if !self.file_io.drops_pages_at_last_release() {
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
            let Some(fills) = shard.nodes.get_mut(&node_id).filter(|fills| fills.filled) else {
                return Ok(());
            };
            // A drop takes `cached`, and only the end of a hold sets it to
            // the whole file again, so that a later recall drops every page.
            Held::new(self, node_id, fills)
        };
        let dropped = self.try_drop_pages(node_id).await;
        drop(held);
        dropped
    }

    async fn drop_pages(&self, node_id: u64) {
        let mut failures = 0;
        while let Err(error) = self.try_drop_pages(node_id).await {
            failures += 1;
            tracing::warn!(node_id, %error, "the kernel did not drop the pages of a file, so the drop is tried again");
            tokio::time::sleep(pause(failures)).await;
        }
    }

    async fn try_drop_pages(&self, node_id: u64) -> Result<(), DropError> {
        self.streams.end(Changes::Node(node_id));
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let spans = {
                let mut shard = self.shard(node_id);
                let fills = shard.nodes.entry(node_id).or_default();
                if fills.dropping.is_some() {
                    None
                } else {
                    let spans = without(&std::mem::take(&mut fills.cached), &fills.waiting);
                    fills.filled = false;
                    if spans.is_empty() {
                        return Ok(());
                    }
                    fills.dropping = Some(spans.clone());
                    Some(spans)
                }
            };
            // Another drop of the node's pages runs: this one goes on once
            // that drop ended.
            let Some(spans) = spans else {
                changed.await;
                continue;
            };
            let dropped = self.invalidate(node_id, spans.clone()).await;
            {
                let mut shard = self.shard(node_id);
                let fills = shard.nodes.entry(node_id).or_default();
                fills.dropping = None;
                if dropped.is_err() {
                    fills.cached.extend(spans);
                    fills.filled = true;
                }
            }
            self.changed.notify_waiters();
            dropped?;
        }
    }

    /// Holds every read and write until the returned lapse is dropped, and
    /// drops the pages of every node in the returned task. Each node remains
    /// held until its pages are dropped, also after the lapse. A node first
    /// read meanwhile has no pages: its reads wait.
    fn lapse(self: &Arc<Self>) -> (Lapse, JoinHandle<()>) {
        let (lapse, nodes) = self.hold();
        let nodes = nodes
            .into_iter()
            .map(|node_id| (node_id, Retry::UntilDropped(self.held(node_id))))
            .collect();
        let pages = Arc::clone(self);
        let dropping = tokio::spawn(async move {
            if pages.drop_every_node(nodes).await == Drops::Failed {
                tracing::error!(
                    "a drop of the pages of a file ended before it succeeded, so the guest may read pages of a lapsed window"
                );
            }
        });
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
            drops.spawn(async move {
                match retry {
                    Retry::UntilDropped(held) => {
                        pages.drop_pages(node_id).await;
                        drop(held);
                        Ok(())
                    }
                    Retry::Once => pages.try_drop_pages(node_id).await,
                }
            });
        }
        let mut ended = Drops::Succeeded;
        while let Some(drop) = drops.join_next().await {
            ended = ended.max(Drops::of(drop));
        }
        ended
    }

    pub fn hold(self: &Arc<Self>) -> (Lapse, Vec<u64>) {
        let mut nodes = Vec::new();
        for shard in &self.shards {
            let mut shard = locked(shard);
            shard.lapses += 1;
            nodes.extend(shard.nodes.keys().copied());
        }
        let lapse = Lapse {
            _ended: EndedForChange::new(Arc::clone(&self.streams), Changes::Everything),
            _lapsed: Lapsed {
                pages: Arc::clone(self),
            },
        };
        (lapse, nodes)
    }

    /// The notification goes out from a blocking thread. The kernel waits for
    /// the lock of every page it drops, and a locked page can be waiting for a
    /// read reply that a task of this runtime has to send, so a runtime worker
    /// that waited here could be the one that never sends it.
    async fn invalidate(&self, node_id: u64, spans: Vec<Span>) -> Result<(), DropError> {
        let dropper = self.dropper.get().cloned().ok_or(DropError::Unattached)?;
        tokio::task::spawn_blocking(move || {
            spans.into_iter().try_for_each(|span| {
                let len = (span.end != u64::MAX).then(|| span.end - span.start);
                dropper.invalidate(node_id, span.start, len)
            })
        })
        .await
        .map_err(DropError::Thread)?
        .map_err(DropError::Kernel)
    }

    fn span(&self, offset: u64, len: u64) -> Span {
        let start = offset - offset % self.page;
        let end = offset.saturating_add(len).div_ceil(self.page);
        start..end.saturating_mul(self.page)
    }

    fn shard(&self, node_id: u64) -> MutexGuard<'_, Shard> {
        let shard = usize::try_from(node_id).unwrap_or(usize::MAX) % self.shards.len();
        locked(&self.shards[shard])
    }
}

fn locked(shard: &Mutex<Shard>) -> MutexGuard<'_, Shard> {
    shard.lock().unwrap_or_else(|poison| poison.into_inner())
}

fn pause(failures: u32) -> Duration {
    Duration::from_millis(10u64 << failures.min(7)).min(Duration::from_secs(1))
}

fn overlaps(spans: &[Span], span: &Span) -> bool {
    spans
        .iter()
        .any(|other| other.start < span.end && span.start < other.end)
}

fn without(spans: &[Span], holes: &[Span]) -> Vec<Span> {
    let mut sorted = spans.to_vec();
    sorted.sort_by_key(|span| span.start);
    let mut merged: Vec<Span> = Vec::new();
    for span in sorted {
        match merged.last_mut() {
            Some(last) if span.start <= last.end => last.end = last.end.max(span.end),
            _ => merged.push(span),
        }
    }
    for hole in holes {
        merged = merged
            .into_iter()
            .flat_map(|span| {
                [
                    span.start..hole.start.min(span.end),
                    hole.end.max(span.start)..span.end,
                ]
            })
            .filter(|span| !span.is_empty())
            .collect();
    }
    merged
}

impl Held {
    /// Makes the reads and writes of node `node_id` wait until the returned
    /// value is dropped. The caller has the `fills` of the node locked.
    fn new(pages: &Arc<PageCache>, node_id: u64, fills: &mut Fills) -> Self {
        fills.holds += 1;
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
        let mut shard = self.pages.shard(self.node_id);
        let lapsed = shard.lapses > 0;
        if let Some(fills) = shard.nodes.get_mut(&self.node_id) {
            fills.holds -= 1;
            if fills.holds == 0 && !lapsed {
                fills.cached = vec![WHOLE];
            }
        }
        drop(shard);
        self.pages.changed.notify_waiters();
    }
}

impl Drop for Lapsed {
    /// Once no other lapse blocks them, the reads and writes of every node no
    /// recall covers go ahead, and may cache any page then.
    fn drop(&mut self) {
        for shard in &self.pages.shards {
            let mut shard = locked(shard);
            shard.lapses -= 1;
            if shard.lapses > 0 {
                continue;
            }
            for fills in shard.nodes.values_mut() {
                if fills.holds == 0 {
                    fills.cached = vec![WHOLE];
                }
            }
        }
        self.pages.changed.notify_waiters();
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(fills) = self.pages.shard(self.node_id).nodes.get_mut(&self.node_id)
            && let Some(at) = fills.waiting.iter().position(|span| *span == self.span)
        {
            fills.waiting.swap_remove(at);
        }
    }
}

#[cfg(test)]
mod tests;

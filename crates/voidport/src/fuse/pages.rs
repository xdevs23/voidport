use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::future::Future;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use tokio::sync::watch;
use tokio::task::{JoinError, JoinSet};
use voidport_fuse::{Access, Errno, FopenFlags};
use voidport_memory::{Attempt, Memory, Refused};

use crate::client::{Client, Pages};
use crate::fuse::invalidate::{DropError, Notifications, until_dropped};
use crate::guardian::Feed;
use crate::mount::FileIo;

#[derive(Debug)]
pub(crate) struct PageCache {
    notifications: Arc<Notifications>,
    feed: Arc<Feed>,
    asked_file_io: FileIo,
    settled_file_io: OnceLock<FileIo>,
    shards: Box<[Mutex<Shard>]>,
    page: u64,
    memory: Arc<Memory>,
}

type Span = Range<u64>;

#[derive(Debug, Default)]
struct Shard {
    nodes: HashMap<u64, Fills>,
    lookups: Counts,
    handles: Counts,
    lapses: usize,
}

#[derive(Clone, Copy, Debug)]
enum Woken {
    Node(u64),
    Every,
}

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
    cached: Cached,
    filled: bool,
    dropping: bool,
    told: Option<u64>,
    changed: watch::Sender<()>,
}

#[derive(Debug)]
pub(crate) struct Held {
    pages: Arc<PageCache>,
    node_id: u64,
}

#[derive(Debug)]
pub(crate) struct Lapse {
    lapsed: Lapsed,
}

#[derive(Debug)]
struct Lapsed {
    pages: Arc<PageCache>,
    shards: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Drops {
    Succeeded,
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

enum Pass {
    After(watch::Receiver<()>),
    Drops(Cached),
}

#[derive(Debug)]
enum Retry {
    UntilDropped(Held),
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
            changed: watch::Sender::new(()),
        }
    }
}

const WHOLE: Span = 0..u64::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Cached {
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
        file_io: FileIo,
        memory: Arc<Memory>,
    ) -> Self {
        let shards = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            notifications,
            feed,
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

    pub(crate) fn settle_file_io(&self, file_io: FileIo) {
        if self.settled_file_io.set(file_io).is_err() {
            tracing::error!("file I/O mode was already initialized; ignoring duplicate init");
        }
    }

    pub(super) async fn fill(&self, node_id: u64, offset: u64, len: u64, access: Access) {
        let span = self.span(offset, len);
        loop {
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

    pub(crate) async fn tell_guardian(&self, node_id: u64) {
        let told = self
            .recorded(node_id)
            .await
            .nodes
            .entry(node_id)
            .or_default()
            .told;
        let told = if let Some(told) = told {
            told
        } else {
            let place = self.feed.place().await;
            *self
                .recorded(node_id)
                .await
                .nodes
                .entry(node_id)
                .or_default()
                .told
                .get_or_insert_with(|| self.feed.cached(node_id, place))
        };
        self.feed.written(told).await;
    }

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

    pub(crate) async fn looked_up(&self, node_id: u64) {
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

    #[must_use]
    pub(crate) fn forget(&self, node_id: u64, nlookup: u64) -> bool {
        let mut shard = self.shard(node_id);
        if shard.lookups.give_back(node_id, nlookup) != Remaining::Zero {
            return false;
        }
        let Some(fills) = shard.nodes.get_mut(&node_id) else {
            return true;
        };
        if fills.told.take().is_some() {
            self.feed.forgot(node_id);
        }
        if fills.holds == 0 && !fills.dropping {
            drop(shard.nodes.remove(&node_id));
        }
        true
    }

    pub(crate) async fn recall(self: &Arc<Self>, node_id: u64) -> Held {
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

    pub(crate) async fn opened(&self, node_id: u64, pages: Pages) -> FopenFlags {
        let file_io = self.file_io();
        if file_io.drops_pages_at_last_release() {
            self.counted(node_id, |shard| &mut shard.handles).await;
        }
        file_io.open_flags(pages)
    }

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

    pub(crate) async fn shown_gone(self: &Arc<Self>, nodes: Vec<u64>, destroyed: bool) -> bool {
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
            lapsed: Lapsed {
                pages: Arc::clone(self),
                shards: 0,
            },
        };
        (lapse, Vec::new())
    }

    pub(crate) async fn hold(self: &Arc<Self>) -> (Lapse, Vec<u64>) {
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

    #[must_use]
    pub(crate) fn hold_blocking(self: &Arc<Self>) -> (Lapse, Vec<u64>) {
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

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;
use voidport_fuse::Notifier;
use voidport_memory::{Attempt, Memory, Refused};
use voidport_proto::ops::recall::Grants;
use voidport_session::time::Instant;
use voidport_session::window::{Granted, Validity};
use voidport_tasks::Tasks;

use crate::client::{Caller, Client, MountState};
use crate::fuse::invalidate::{Notifications, until_dropped};
use crate::fuse::kept::{Epoch, Kept, KeptGrants, KeptLapse};
use crate::fuse::pages::{self, Held, PageCache};
use crate::guardian::Feed;
use crate::mount::FileIo;
use crate::subscribe::{CacheNotices, Recall, RemovedName};

mod removed_names;

use removed_names::{DirectoryTask, Queued, RemovedNameQueue};

#[derive(Debug)]
pub(crate) struct MountCache {
    notifications: Arc<Notifications>,
    pages: Arc<PageCache>,
    kept: Arc<KeptGrants>,
    removed_names: Arc<RemovedNameQueue>,
}

#[derive(Debug)]
pub(crate) struct Lapse {
    _pages: pages::Lapse,
    _kept: KeptLapse,
}

impl MountCache {
    pub(crate) fn new(feed: Arc<Feed>, file_io: FileIo, memory: Arc<Memory>) -> io::Result<Self> {
        let notifications = Arc::new(Notifications::new()?);
        Ok(Self {
            removed_names: Arc::new(RemovedNameQueue::new(Arc::clone(&memory))),
            pages: Arc::new(PageCache::new(
                Arc::clone(&notifications),
                feed,
                file_io,
                memory,
            )),
            kept: Arc::new(KeptGrants::new(Arc::clone(&notifications))),
            notifications,
        })
    }

    pub(crate) fn attach(&self, notifier: Notifier) {
        self.notifications.attach(Arc::new(notifier));
    }

    pub(crate) async fn close(&self) {
        self.notifications.close().await;
    }

    #[must_use]
    pub(crate) fn pages(&self) -> &Arc<PageCache> {
        &self.pages
    }

    #[must_use]
    pub(crate) fn kept(&self) -> &KeptGrants {
        &self.kept
    }

    pub(crate) async fn keep_attributes(&self, node_id: u64, epoch: Epoch, grants: Grants) -> Kept {
        if !grants.contains(Grants::ATTRIBUTES) {
            return Kept::Asked;
        }
        self.pages.tell_guardian(node_id).await;
        self.kept.keep_attributes(node_id, epoch)
    }

    pub(crate) fn forget(&self, node_id: u64, nlookup: u64) {
        if self.pages.forget(node_id, nlookup) {
            self.kept.forget(node_id);
        }
    }

    pub(crate) async fn recall(&self, node_id: u64, covers: Grants) -> Option<Held> {
        if covers.contains(Grants::ATTRIBUTES) {
            self.kept.drop_attributes(node_id).await;
        }
        if covers.contains(Grants::NAMES) {
            self.kept.expire_names().await;
        }
        if !covers.contains(Grants::PAGES) {
            return None;
        }
        Some(self.pages.recall(node_id).await)
    }

    pub(crate) fn queue_removed_name(
        &self,
        removed: RemovedName<'_>,
        attempt: &Attempt<'_>,
    ) -> Result<Option<DirectoryTask>, Refused> {
        let queued = self
            .removed_names
            .queue(removed.parent, removed.name, attempt)?;
        let first = queued == Queued::FirstOfDirectory;
        Ok(first.then(|| self.removed_names.task(removed.parent)))
    }

    pub(crate) async fn drop_removed_names(&self, mut task: DirectoryTask) {
        let parent = task.parent();
        while let Some(name) = task.next_name() {
            self.drop_removed_name(parent, name).await;
        }
    }

    async fn drop_removed_name(&self, parent: u64, name: Vec<u8>) {
        let name: Arc<[u8]> = name.into();
        let dropped = until_dropped(Some(parent), || {
            let name = Arc::clone(&name);
            self.notifications
                .notify(move |kernel| kernel.invalidate_entry(parent, &name))
        })
        .await;
        if let Err(error) = dropped
            && !error.is_teardown()
        {
            tracing::warn!(parent, %error, "the kernel refused to drop a removed name it caches");
        }
    }

    async fn lapse(self: &Arc<Self>) -> (Lapse, JoinHandle<()>) {
        let kept = self.kept.lapse();
        let (pages, dropping_pages) = self.pages.lapse().await;
        let grants = Arc::clone(&self.kept);
        let dropping = tokio::spawn(async move {
            let dropping_grants = async {
                if let Err(error) = until_dropped(None, || grants.try_drop_all()).await
                    && !error.is_teardown()
                {
                    tracing::error!(%error, "the kernel refused to drop the attributes and names it caches, so the guest may use those of a lapsed window");
                }
            };
            tokio::join!(dropping_grants, dropping_pages);
        });
        (
            Lapse {
                _pages: pages,
                _kept: kept,
            },
            dropping,
        )
    }

    pub(crate) fn hold(&self) -> (Lapse, Vec<u64>) {
        let kept = self.kept.lapse();
        let (pages, nodes) = self.pages.hold_blocking();
        (
            Lapse {
                _pages: pages,
                _kept: kept,
            },
            nodes,
        )
    }

    pub(crate) async fn shown_gone(&self, nodes: Vec<u64>, destroyed: bool) -> bool {
        let grants_gone = destroyed || self.kept.try_drop_all().await.is_ok();
        let pages_gone = self.pages.shown_gone(nodes, destroyed).await;
        grants_gone && pages_gone
    }
}

#[derive(Debug)]
pub(crate) struct CacheNoticeTasks {
    pub(crate) cache: Arc<MountCache>,
    pub(crate) client: Arc<Client>,
    pub(crate) tasks: Arc<Tasks>,
}

impl CacheNotices for CacheNoticeTasks {
    fn recalled(&self, recall: Recall) {
        let cache = Arc::clone(&self.cache);
        let client = Arc::clone(&self.client);
        self.tasks.spawn(answer_recall(cache, client, recall));
    }

    fn name_removed(&self, removed: RemovedName<'_>, attempt: &Attempt<'_>) -> Result<(), Refused> {
        if let Some(task) = self.cache.queue_removed_name(removed, attempt)? {
            let cache = Arc::clone(&self.cache);
            self.tasks
                .spawn(async move { cache.drop_removed_names(task).await });
        }
        Ok(())
    }
}

async fn answer_recall(cache: Arc<MountCache>, client: Arc<Client>, recall: Recall) {
    let Recall {
        node_id,
        recall,
        covers,
    } = recall;
    let held = cache.recall(node_id, covers).await;
    if let Err(errno) = client.recalled(Caller::default(), node_id, recall).await {
        tracing::warn!(node_id, %errno, "the server did not receive the reply to a recall");
    }
    drop(held);
}

pub(crate) async fn renew_window<Alongside>(
    cache: Arc<MountCache>,
    client: Arc<Client>,
    lapse_alongside: impl Fn() -> Alongside,
    renewed: oneshot::Sender<()>,
) {
    let mut renewed = Some(renewed);
    let mut changes = client.changes();
    let mut sessions = client.changes();
    let mut window = PageWindow::new(lapse_alongside);
    loop {
        let sent = window.now();
        let renewal = client.renew(Caller::default());
        let reply = until_ended(&mut window, &cache, &client, &mut sessions, renewal).await;
        if let Some(renewed) = renewed.take() {
            match renewed.send(()) {
                Ok(()) | Err(()) => {}
            }
        }
        let Some(reply) = reply else {
            return;
        };
        match reply {
            Ok(granted) => {
                window.granted(&cache, granted, sent).await;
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
                let ended = until_ended(&mut window, &cache, &client, &mut sessions, due).await;
                if ended.is_none() {
                    return;
                }
            }
            Err(_) if client.state() == MountState::Closed => return,
            Err(errno) => {
                tracing::warn!(%errno, "the window of the pages the mount caches was not renewed");
                let change = changes.changed();
                let ended = until_ended(&mut window, &cache, &client, &mut sessions, change).await;
                if ended.is_none_or(|changed| changed.is_err()) {
                    return;
                }
            }
        }
    }
}

async fn until_ended<T, Alongside>(
    window: &mut PageWindow<impl Fn() -> Alongside, Alongside>,
    cache: &Arc<MountCache>,
    client: &Client,
    changes: &mut watch::Receiver<u64>,
    future: impl Future<Output = T>,
) -> Option<T> {
    tokio::pin!(future);
    loop {
        if client.state() == MountState::Closed {
            return None;
        }
        window.serving(client.connected_generation());
        tokio::select! {
            output = window.until_lapsed(cache, future.as_mut()) => return Some(output),
            Ok(()) = changes.changed() => {}
        }
    }
}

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

pub(crate) async fn relinquish(cache: Arc<MountCache>, client: Arc<Client>) {
    let (lapse, dropping) = cache.lapse().await;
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

struct PageWindow<LapseAlongside, Alongside> {
    validity: Validity,
    lapse_alongside: LapseAlongside,
    lapse: Option<(Alongside, Lapse)>,
    origin: tokio::time::Instant,
}

impl<LapseAlongside: Fn() -> Alongside, Alongside> PageWindow<LapseAlongside, Alongside> {
    fn new(lapse_alongside: LapseAlongside) -> Self {
        Self {
            validity: Validity::default(),
            lapse_alongside,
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

    async fn until_lapsed<T>(
        &mut self,
        cache: &Arc<MountCache>,
        future: impl Future<Output = T>,
    ) -> T {
        tokio::pin!(future);
        loop {
            tokio::select! {
                output = &mut future => return output,
                () = self.settle(cache) => {}
            }
            let deadline = self.validity.deadline().map(|at| self.sleep_until(at));
            tokio::select! {
                output = &mut future => return output,
                () = sleep_some(deadline) => {}
            }
        }
    }

    async fn granted(&mut self, cache: &Arc<MountCache>, granted: Granted, sent: Instant) {
        self.validity.granted(granted, sent, self.now());
        self.settle(cache).await;
    }

    fn serving(&mut self, serving: Option<u64>) {
        self.validity.serving(serving);
    }

    async fn settle(&mut self, cache: &Arc<MountCache>) {
        if self.validity.drop_due(self.now()) {
            let alongside = (self.lapse_alongside)();
            let (lapse, dropping) = cache.lapse().await;
            drop(dropping);
            self.lapse = Some((alongside, lapse));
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

#[cfg(test)]
mod tests;

//! The pages of leased files and what the server granted are valid only within
//! the window the server grants the mount at every renewal
//! ([`voidport_session::window`]), so a lapse of the window drops both.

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

/// What the guest kernel caches of the mount under the server: the pages of
/// leased files, and the attributes and names the server granted.
#[derive(Debug)]
pub(crate) struct MountCache {
    notifications: Arc<Notifications>,
    pages: Arc<PageCache>,
    kept: Arc<KeptGrants>,
    removed_names: Arc<RemovedNameQueue>,
}

/// Nothing is cached and no request goes ahead until it is dropped, except a
/// request made during a pass of a drop of the node named by the request: it
/// goes ahead, and a later pass removes the pages added by it.
#[derive(Debug)]
pub(crate) struct Lapse {
    _pages: pages::Lapse,
    _kept: KeptLapse,
}

impl MountCache {
    /// # Errors
    ///
    /// The refusal of the host to start the first thread that sends the drops.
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

    /// Drops nothing from here on, and returns once every drop in flight has
    /// returned.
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

    /// The guardian is told of node `node_id` first, so that it drops the
    /// attributes if this client dies.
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

    /// Drops what `covers` lists for node `node_id`. The reads and writes of a
    /// recall of pages are held until the server has received the reply, which
    /// is when the returned value is dropped.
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

    /// Keeps `removed` until it is dropped, in room `attempt` reserves, and
    /// returns the task that drops it when its directory has none yet.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the room, which keeps nothing.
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

    /// Drops the removed names of the directory of `task`, one at a time,
    /// until none waits, so a directory the kernel holds locked holds this
    /// one task.
    pub(crate) async fn drop_removed_names(&self, mut task: DirectoryTask) {
        let parent = task.parent();
        while let Some(name) = task.next_name() {
            self.drop_removed_name(parent, name).await;
        }
    }

    /// A name the kernel refuses to drop is cached until its lookup times
    /// out.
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

    /// Holds every read and write until the returned lapse is dropped, and
    /// drops the pages of every node, the attributes the kernel caches and
    /// every name in the returned task.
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

    /// Holds every read and write, and caches nothing, until the returned lapse
    /// is dropped, and returns every node.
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

    /// Whether the kernel caches nothing of a mount that ended, whose `nodes`
    /// are blocked: `destroyed` says that the kernel destroyed the connection,
    /// which removes everything with the superblock, and otherwise every drop
    /// is tried once.
    pub(crate) async fn shown_gone(&self, nodes: Vec<u64>, destroyed: bool) -> bool {
        let grants_gone = destroyed || self.kept.try_drop_all().await.is_ok();
        let pages_gone = self.pages.shown_gone(nodes, destroyed).await;
        grants_gone && pages_gone
    }
}

/// Applies each notice of the subscription of the mount to its cache in a task
/// of `tasks`, the tasks of the mount: a recall whose pages wait for a stalled
/// read, or a removed name whose directory the kernel holds locked, delays no
/// notice behind it. Each recall has a task of its own, and the removed names
/// of a directory share one.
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

/// A renewal is sent one period after the last one was sent, or as soon as a
/// session after the one that granted the window serves the mount. One the mount
/// could not send is sent again once the mount changes its state, after a
/// reconnect. A server that does not grant a window leases no file to the mount
/// any more, so the pages cached under the last window are dropped and the
/// renewals end. They also end once the client is closed, which fails every
/// request, and the close starts no lapse ([`until_ended`]). Each lapse calls
/// `lapse_alongside`, and holds what it returns until the reads go on.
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
                // Nothing receives this once the start of the mount is over.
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
                // The changes end only with the client, and so does the
                // renewal then.
                let change = changes.changed();
                let ended = until_ended(&mut window, &cache, &client, &mut sessions, change).await;
                if ended.is_none_or(|changed| changed.is_err()) {
                    return;
                }
            }
        }
    }
}

/// As [`PageWindow::until_lapsed`], and the grants of a session end once
/// `client` tells through `changes` that the session no longer serves the
/// mount. A closed client returns `None` and starts no lapse: the teardown
/// that closes it has shown the pages gone or leaves them to the guardian, and
/// then releases the runtime that the drops would run on.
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

/// Applies the [`Validity`] of the pages of the mount on the clock of the
/// runtime, and stops every read and write while a lapse delays the fills.
/// Each lapse holds what `lapse_alongside` returns as well, which drops before
/// the reads go on.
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

    /// The renewal goes on during a lapse: a drop can wait for a page locked
    /// by a read that waits at the server for the renewal.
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

    /// Drops every page, and what the server granted, once the validity sets
    /// them due, and lets the reads and writes go ahead once it no longer
    /// delays them. The drops go on in the background, and each node stays
    /// held until its pages are gone, so the validity counts the pages as
    /// dropped once the drops start.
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

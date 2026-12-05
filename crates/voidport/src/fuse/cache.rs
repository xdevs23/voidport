//! The pages of leased files and what the server granted are valid only within
//! the window the server grants the mount at every renewal
//! ([`voidport_session::window`]), so a lapse of the window drops both.

use std::future::Future;
use std::io;
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use voidport_fuse::Notifier;
use voidport_memory::Memory;
use voidport_proto::ops::recall::Grants;
use voidport_session::time::Instant;
use voidport_session::window::{Granted, Validity};
use voidport_tasks::Tasks;

use crate::client::{Caller, Client, EndsStreams, MountState};
use crate::fuse::invalidate::{Notifications, until_dropped};
use crate::fuse::kept::{Epoch, Kept, KeptGrants, KeptLapse};
use crate::fuse::pages::{self, Held, PageCache};
use crate::guardian::Feed;
use crate::mount::FileIo;
use crate::subscribe::{Recall, RemovedName};

/// What the guest kernel caches of the mount under the server: the pages of
/// leased files, and the attributes and names the server granted.
#[derive(Debug)]
pub struct MountCache {
    notifications: Arc<Notifications>,
    pages: Arc<PageCache>,
    kept: Arc<KeptGrants>,
}

/// Nothing is cached and no request goes ahead until it is dropped, except a
/// request made during a pass of a drop of the node named by the request: it
/// goes ahead, and a later pass removes the pages added by it.
#[derive(Debug)]
pub struct Lapse {
    _pages: pages::Lapse,
    _kept: KeptLapse,
}

impl MountCache {
    /// # Errors
    ///
    /// The refusal of the host to start the first thread that sends the drops.
    pub(crate) fn new(
        feed: Arc<Feed>,
        streams: Arc<dyn EndsStreams>,
        file_io: FileIo,
        memory: Arc<Memory>,
    ) -> io::Result<Self> {
        let notifications = Arc::new(Notifications::new()?);
        Ok(Self {
            pages: Arc::new(PageCache::new(
                Arc::clone(&notifications),
                feed,
                streams,
                file_io,
                memory,
            )),
            kept: Arc::new(KeptGrants::new(Arc::clone(&notifications))),
            notifications,
        })
    }

    pub fn attach(&self, notifier: Notifier) {
        self.notifications.attach(Arc::new(notifier));
    }

    /// Drops nothing from here on, and returns once every drop in flight has
    /// returned.
    pub async fn close(&self) {
        self.notifications.close().await;
    }

    #[must_use]
    pub fn pages(&self) -> &Arc<PageCache> {
        &self.pages
    }

    #[must_use]
    pub fn kept(&self) -> &KeptGrants {
        &self.kept
    }

    /// The guardian is told of node `node_id` first, so that it drops the
    /// attributes if this client dies.
    pub async fn keep_attributes(&self, node_id: u64, epoch: Epoch, grants: Grants) -> Kept {
        if !grants.contains(Grants::ATTRIBUTES) {
            return Kept::Asked;
        }
        self.pages.tell_guardian(node_id).await;
        self.kept.keep_attributes(node_id, epoch)
    }

    pub fn forget(&self, node_id: u64, nlookup: u64) {
        if self.pages.forget(node_id, nlookup) {
            self.kept.forget(node_id);
        }
    }

    /// Drops what `covers` lists for node `node_id`. The reads and writes of a
    /// recall of pages are held until the server has received the reply, which
    /// is when the returned value is dropped.
    pub async fn recall(&self, node_id: u64, covers: Grants) -> Option<Held> {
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

    /// A name the kernel refuses to drop is cached until its lookup times
    /// out.
    pub(crate) async fn drop_removed_name(&self, removed: RemovedName) {
        let RemovedName { parent, name } = removed;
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
    pub async fn shown_gone(&self, nodes: Vec<u64>, destroyed: bool) -> bool {
        let grants_gone = destroyed || self.kept.try_drop_all().await.is_ok();
        let pages_gone = self.pages.shown_gone(nodes, destroyed).await;
        grants_gone && pages_gone
    }
}

/// A recall is answered in a task of `answering`, the tasks of the mount, so
/// that one whose pages wait for a stalled read delays no other.
pub async fn answer_recalls(
    cache: Arc<MountCache>,
    client: Arc<Client>,
    mut recalls: mpsc::UnboundedReceiver<Recall>,
    answering: Arc<Tasks>,
) {
    while let Some(Recall {
        node_id,
        recall,
        covers,
    }) = recalls.recv().await
    {
        let (cache, client) = (Arc::clone(&cache), Arc::clone(&client));
        answering.spawn(async move {
            let held = cache.recall(node_id, covers).await;
            if let Err(errno) = client.recalled(Caller::default(), node_id, recall).await {
                tracing::warn!(node_id, %errno, "the server did not receive the reply to a recall");
            }
            drop(held);
        });
    }
}

/// One at a time, in the order the server sent them: a drop waits only for the
/// lock of its directory in the kernel.
pub(crate) async fn drop_removed_names(
    cache: Arc<MountCache>,
    mut removed: mpsc::UnboundedReceiver<RemovedName>,
) {
    while let Some(name) = removed.recv().await {
        cache.drop_removed_name(name).await;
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
    cache: Arc<MountCache>,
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
                &cache,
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
                if window
                    .until_ended(&cache, &client, &mut sessions, due)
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
                    .until_ended(&cache, &client, &mut sessions, changes.changed())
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
pub async fn relinquish(cache: Arc<MountCache>, client: Arc<Client>) {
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

    /// As [`Self::until_lapsed`], and the grants of a session end once
    /// `client` tells through `changes` that the session no longer serves the
    /// mount. A closed client returns `None` and starts no lapse: the teardown
    /// that closes it has shown the pages gone or leaves them to the guardian,
    /// and then releases the runtime that the drops would run on.
    async fn until_ended<T>(
        &mut self,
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
            self.serving(client.connected_generation());
            tokio::select! {
                output = self.until_lapsed(cache, future.as_mut()) => return Some(output),
                Ok(()) = changes.changed() => {}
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
            let (lapse, _dropping) = cache.lapse().await;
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

#[cfg(test)]
mod tests;

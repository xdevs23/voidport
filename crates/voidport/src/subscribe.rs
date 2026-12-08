//! ```no_run
//! # async fn example() -> Result<(), Box<dyn std::error::Error>> {
//! use voidport::client::{Client, Memory};
//! use voidport::subscribe::{ShareEvent, Subscription};
//! use voidport::url::MountUrl;
//!
//! let url = MountUrl::parse("voidport://127.0.0.1:9000/@project")?;
//! let client = Client::mount(
//!     &url.endpoint,
//!     url.namespace.as_str(),
//!     &url.subpath,
//!     Memory::host(),
//! )
//! .await?;
//! let mut shares = Subscription::open(client).await?;
//! while let Some(event) = shares.next().await {
//!     match event {
//!         ShareEvent::Snapshot { entries } => { /* reconcile the whole set */ }
//!         ShareEvent::Added(entry) => { /* mount it */ }
//!         ShareEvent::Removed { path } => { /* unmount it */ }
//!         _ => {}
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::mpsc;
use tokio::sync::watch;
use voidport_linux_limits::LIMITS;
use voidport_memory::{Attempt, Refused};
use voidport_proto::frame::{Frame, FrameKind};
use voidport_proto::limits::Part;
use voidport_proto::message::Notification;
use voidport_proto::opcode::NotificationOpcode;
use voidport_proto::ops::recall::{Grants, NameRemoved, Recall as RecallBody, WindowRecall};
use voidport_proto::ops::share::{
    SHARE_END_NAMESPACE_REMOVED, SHARE_KIND_DIRECTORY, SHARE_KIND_FILE, SHARE_MODE_RW, ShareAdded,
    ShareChanged, ShareEnded, ShareEntryHeader, ShareRemoved, ShareSnapshotBegin, ShareSnapshotEnd,
};
use voidport_proto::piece;

use crate::client::{Caller, Client, Notice, SubscriptionView};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareMode {
    Rw,
    Ro,
}

impl ShareMode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rw => "rw",
            Self::Ro => "ro",
        }
    }

    /// The mode a wire value names; anything unknown reads as read-only, which
    /// is the safe direction for a consumer that will act on it.
    fn of(raw: u16) -> Self {
        match raw {
            SHARE_MODE_RW => Self::Rw,
            _ => Self::Ro,
        }
    }
}

/// [`ShareKind::Unknown`] is not a failure: the server reports a kind only where
/// it already knows one without host I/O, and a consumer treats unknown as
/// try-and-see.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareKind {
    Unknown,
    Directory,
    File,
}

impl ShareKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Directory => "directory",
            Self::File => "file",
        }
    }

    fn of(raw: u16) -> Self {
        match raw {
            SHARE_KIND_DIRECTORY => Self::Directory,
            SHARE_KIND_FILE => Self::File,
            _ => Self::Unknown,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareEntry {
    pub path: Vec<u8>,
    pub mode: ShareMode,
    pub kind: ShareKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// The mount keeps serving the tombstone of the deleted namespace, which can
    /// never change again, so nothing is left to report.
    NamespaceRemoved,
    MountClosed,
    Other,
}

impl EndReason {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NamespaceRemoved => "namespace-removed",
            Self::MountClosed => "mount-closed",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShareEvent {
    Snapshot {
        entries: Vec<ShareEntry>,
    },
    Added(ShareEntry),
    Changed(ShareEntry),
    Removed {
        path: Vec<u8>,
    },
    Lapsed,
    /// The server session was lost. Requests and re-subscription wait for the
    /// same URL and namespace.
    Stalled,
    /// The connection broke away. Nothing arrives until `Resumed`.
    Disconnected,
    Resumed,
    Ended {
        reason: EndReason,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recall {
    pub node_id: u64,
    pub recall: u64,
    pub covers: Grants,
}

/// `name` in the directory `parent` is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RemovedName<'a> {
    pub parent: u64,
    pub name: &'a [u8],
}

impl<'a> RemovedName<'a> {
    fn of(notice: &'a Notification<'_, NameRemoved>) -> Self {
        Self {
            parent: notice.body().parent_node_id.get(),
            name: notice.name(),
        }
    }
}

/// A vector, as the share events carry their bytes.
fn copied(attempt: &Attempt<'_>, bytes: &[u8]) -> Result<Vec<u8>, Refused> {
    let mut copy = Vec::new();
    attempt.reserve(&mut copy, bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

/// Where a subscription hands each notice of what the kernel of the mount is
/// to drop, the moment it is decoded. The subscription keeps none, so a
/// handler that cannot act at once keeps the notice for a task of its own.
pub(crate) trait CacheNotices: fmt::Debug + Send + Sync {
    fn recalled(&self, recall: Recall);

    /// Keeps `removed` in room `attempt` reserves. A refusal keeps nothing,
    /// and the subscription reads no further notice until the room is there,
    /// so the server waits for the client.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the host refuses the room.
    fn name_removed(&self, removed: RemovedName<'_>, attempt: &Attempt<'_>) -> Result<(), Refused>;
}

#[derive(Clone, Copy, Debug)]
enum Disconnect {
    Owed,
    NotOwed,
}

#[derive(Debug)]
pub struct Subscription {
    client: Arc<Client>,
    /// Room for one notice: the reader of the connection reads the next frame
    /// only once the one before is taken.
    frames: mpsc::Receiver<Notice>,
    changes: watch::Receiver<u64>,
    /// The connected session whose loss has not been reported. This is separate
    /// from the subscription because a replacement session can connect and die
    /// while the bracket is open.
    session: Option<u64>,
    /// The session generation and the id of the connection the stream is
    /// subscribed on, or `None` while the bracket is open. The connection id is
    /// part of the key because a subscription belongs to the connection it was
    /// made on.
    subscribed: Option<(u64, u64)>,
    /// A whole-session loss reports `Stalled` before this owed disconnect.
    disconnect: Disconnect,
    building: Option<Vec<ShareEntry>>,
    /// An unsolicited snapshot is the lapse signal, because the wire has no
    /// lapse message.
    expected: bool,
    finished: bool,
    /// Given back exactly once, by [`Self::close`] or by the drop, so a
    /// subscription opened after this one closed is never released by this one's
    /// drop.
    routing: bool,
    /// Without it the recalls and the removed names are dropped.
    cache: Option<Arc<dyn CacheNotices>>,
}

impl Subscription {
    /// A mount carries one notification stream, and the server has no way to
    /// say which of two consumers a frame belongs to. A second subscription on
    /// the same [`Client`] therefore fails, so that it cannot starve the first.
    /// A dropped or [closed](Self::close) subscription releases the mount for
    /// the next one.
    ///
    /// # Errors
    ///
    /// `ENOENT` when the namespace has been deleted, `EBUSY` when this mount
    /// already carries a subscription, or `EIO` on a mount that is not serving.
    pub async fn open(client: Arc<Client>) -> Result<Self, Errno> {
        Self::open_with(client, None).await
    }

    pub(crate) async fn open_for_cache(
        client: Arc<Client>,
        cache: Arc<dyn CacheNotices>,
    ) -> Result<Self, Errno> {
        Self::open_with(client, Some(cache)).await
    }

    async fn open_with(
        client: Arc<Client>,
        cache: Option<Arc<dyn CacheNotices>>,
    ) -> Result<Self, Errno> {
        let (sink, frames) = mpsc::channel(1);
        let changes = client.changes();
        if !client.route_notifications(sink) {
            return Err(Errno::BUSY);
        }
        // Subscribing after the sink is installed, so the snapshot the server
        // sends after its confirm has a receiver.
        //
        // The generation comes back from the call instead of being read around
        // it: the replay may carry a written-but-unanswered `Subscribe` across a
        // reconnect, and then the session that holds the subscription is the one
        // that answered. Recording that generation stops the bracket below from
        // re-subscribing on top of the replay and handing the consumer two
        // snapshots for one outage.
        let key = match client.subscribe_on(Caller::default()).await {
            Ok(key) => key,
            Err(errno) => {
                client.release_notifications();
                return Err(errno);
            }
        };
        Ok(Self {
            client,
            frames,
            changes,
            session: Some(key.0),
            subscribed: Some(key),
            disconnect: Disconnect::NotOwed,
            building: None,
            expected: true,
            finished: false,
            routing: true,
            cache,
        })
    }

    pub async fn next(&mut self) -> Option<ShareEvent> {
        loop {
            if self.finished {
                return None;
            }
            if matches!(self.disconnect, Disconnect::Owed) {
                self.disconnect = Disconnect::NotOwed;
                return Some(ShareEvent::Disconnected);
            }
            tokio::select! {
                frame = self.frames.recv() => {
                    let frame = frame?;
                    let memory = Arc::clone(self.client.memory());
                    let decoded = memory.obtain(|attempt| self.decode(attempt, &frame).transpose());
                    if let Some(event) = decoded.await {
                        return Some(event);
                    }
                }
                changed = self.changes.changed() => {
                    if changed.is_err() {
                        self.finished = true;
                        return Some(ShareEvent::Ended { reason: EndReason::MountClosed });
                    }
                    if let Some(event) = self.bracket().await {
                        return Some(event);
                    }
                }
            }
        }
    }

    /// A mount that is already gone is not an error to stop listening to.
    ///
    /// # Errors
    ///
    /// The errno the server answered the unsubscribe with.
    pub async fn close(&mut self) -> Result<(), Errno> {
        // Closed before the unsubscribe is sent: the reader of the connection
        // may wait for room for a notice nobody reads any more, and the reply
        // to the unsubscribe arrives behind it.
        self.frames.close();
        self.finished = true;
        self.subscribed = None;
        // Released here as well as on drop, so a consumer that closes and opens
        // another subscription on the same mount is not refused by its own
        // finished stream.
        self.release();
        match self.client.unsubscribe(Caller::default()).await {
            Ok(()) | Err(Errno::IO) => Ok(()),
            Err(errno) => Err(errno),
        }
    }

    /// The server drops a subscription when the connection it was made on goes
    /// while the session lives on, so a changed key means a re-subscribe, and
    /// `resumed` is reported only once the re-subscribe has succeeded.
    async fn bracket(&mut self) -> Option<ShareEvent> {
        loop {
            let view = self.client.subscription_view();
            if let Some(event) = self.observe(view) {
                return Some(event);
            }
            let SubscriptionView::Connected { .. } = view else {
                return None;
            };
            if self.subscribed.is_some() {
                return None;
            }

            // The new session or connection has no subscription, and `Subscribe`
            // is idempotent, so re-issuing it is the resync that the level-triggered
            // consumer needs. The snapshot it answers with is expected, not a lapse.
            self.expected = true;
            self.building = None;
            let client = Arc::clone(&self.client);
            let subscribing = client.subscribe_on(Caller::default());
            tokio::pin!(subscribing);
            let answered = loop {
                tokio::select! {
                    answered = &mut subscribing => break answered,
                    changed = self.changes.changed() => {
                        if changed.is_err() {
                            self.finished = true;
                            return Some(ShareEvent::Ended { reason: EndReason::MountClosed });
                        }
                        let view = client.subscription_view();
                        if let Some(event) = self.observe(view) {
                            // Cancelling is safe before transmission because no request
                            // was sent, and after it because the connection owns the
                            // request until its reply or loss. A later `Subscribe` is
                            // idempotent and asks for a fresh snapshot.
                            return Some(event);
                        }
                    }
                }
            };
            match answered {
                Ok(answered) => {
                    // A session can change after the reply and before this task runs.
                    // Establish only the subscription that the current view still
                    // holds; a loss observed here precedes `Resumed`.
                    let view = client.subscription_view();
                    if let Some(event) = self.observe(view) {
                        return Some(event);
                    }
                    match view {
                        SubscriptionView::Connected {
                            generation,
                            connection: Some(connection),
                        } if answered == (generation, connection) => {
                            self.subscribed = Some(answered);
                            return Some(ShareEvent::Resumed);
                        }
                        SubscriptionView::Connected { .. } => {}
                        SubscriptionView::Reconnecting | SubscriptionView::Closed => return None,
                    }
                }
                // The namespace was deleted while the mount was away: the session
                // has its tombstone, which can never change again, so the consumer
                // consumer gets the same `ended` a live subscriber would have been
                // sent.
                Err(Errno::NOENT) => {
                    self.finished = true;
                    return Some(ShareEvent::Ended {
                        reason: EndReason::NamespaceRemoved,
                    });
                }
                Err(errno) => {
                    tracing::warn!(?errno, "the share subscription could not be re-established");
                    // Re-subscription is still needed, so the next phase change
                    // tries again. The consumer receives `Resumed` only after a
                    // successful answer.
                    return None;
                }
            }
        }
    }

    fn observe(&mut self, view: SubscriptionView) -> Option<ShareEvent> {
        match view {
            SubscriptionView::Closed => {
                self.finished = true;
                Some(ShareEvent::Ended {
                    reason: EndReason::MountClosed,
                })
            }
            SubscriptionView::Reconnecting => {
                if self.session.take().is_some() {
                    return Some(self.stall());
                }
                self.disconnect()
            }
            SubscriptionView::Connected {
                generation,
                connection,
            } => {
                if self.session.is_some_and(|session| session != generation) {
                    self.session = Some(generation);
                    return Some(self.stall());
                }
                self.session = Some(generation);
                let live = connection.map(|connection| (generation, connection));
                if live == self.subscribed {
                    None
                } else {
                    self.disconnect()
                }
            }
        }
    }

    fn stall(&mut self) -> ShareEvent {
        self.disconnect = if self.subscribed.take().is_some() {
            Disconnect::Owed
        } else {
            Disconnect::NotOwed
        };
        self.changes.mark_changed();
        ShareEvent::Stalled
    }

    fn disconnect(&mut self) -> Option<ShareEvent> {
        let (_, _) = self.subscribed.take()?;
        self.changes.mark_changed();
        Some(ShareEvent::Disconnected)
    }

    fn release(&mut self) {
        if std::mem::take(&mut self.routing) {
            self.client.release_notifications();
        }
    }

    /// A snapshot part produces nothing on its own. The `end` marker hands the
    /// aggregated snapshot over, and the entries streamed after it arrive here
    /// one notice each. A refused copy leaves the subscription as it was, so
    /// the notice can be decoded again.
    fn decode(
        &mut self,
        attempt: &Attempt<'_>,
        notice: &Notice,
    ) -> Option<Result<ShareEvent, Refused>> {
        let bytes = match notice {
            Notice::Message(bytes) => bytes,
            Notice::Entry(entry) => return self.take_entry(attempt, entry).err().map(Err),
        };
        let frame = Frame::parse(bytes, &LIMITS).ok()?;
        if frame.kind() != FrameKind::Notification {
            return None;
        }
        match frame.notification_opcode().ok()? {
            NotificationOpcode::ShareSnapshotBegin => {
                if frame.notification::<ShareSnapshotBegin>().is_err() {
                    return None;
                }
                self.building = Some(Vec::new());
                if self.expected {
                    self.expected = false;
                    None
                } else {
                    Some(Ok(ShareEvent::Lapsed))
                }
            }
            NotificationOpcode::ShareSnapshotPart => None,
            NotificationOpcode::ShareSnapshotEnd => {
                if frame.notification::<ShareSnapshotEnd>().is_err() {
                    return None;
                }
                let entries = self.building.take()?;
                Some(Ok(ShareEvent::Snapshot { entries }))
            }
            NotificationOpcode::ShareAdded => {
                let event = frame.notification::<ShareAdded>().ok()?;
                Some(copied(attempt, event.path()).map(|path| {
                    ShareEvent::Added(ShareEntry {
                        path,
                        mode: ShareMode::of(event.body().mode.get()),
                        kind: ShareKind::of(event.body().kind.get()),
                    })
                }))
            }
            NotificationOpcode::ShareChanged => {
                let event = frame.notification::<ShareChanged>().ok()?;
                Some(copied(attempt, event.path()).map(|path| {
                    ShareEvent::Changed(ShareEntry {
                        path,
                        mode: ShareMode::of(event.body().mode.get()),
                        kind: ShareKind::of(event.body().kind.get()),
                    })
                }))
            }
            NotificationOpcode::ShareRemoved => {
                let event = frame.notification::<ShareRemoved>().ok()?;
                Some(copied(attempt, event.path()).map(|path| ShareEvent::Removed { path }))
            }
            NotificationOpcode::Recall => {
                let recall = frame.notification::<RecallBody>().ok()?;
                self.cache.as_ref()?.recalled(Recall {
                    node_id: recall.body().node_id.get(),
                    recall: recall.body().recall.get(),
                    covers: Grants::from_wire(recall.body().covers),
                });
                None
            }
            NotificationOpcode::WindowRecall => {
                let recall = frame.notification::<WindowRecall>().ok()?;
                self.cache.as_ref()?.recalled(Recall {
                    node_id: recall.body().node_id.get(),
                    recall: recall.body().recall.get(),
                    covers: Grants::NONE,
                });
                None
            }
            NotificationOpcode::NameRemoved => {
                let removed = frame.notification::<NameRemoved>().ok()?;
                let cache = self.cache.as_ref()?;
                cache
                    .name_removed(RemovedName::of(&removed), attempt)
                    .err()
                    .map(Err)
            }
            NotificationOpcode::ShareEnded => {
                let event = frame.notification::<ShareEnded>().ok()?;
                self.finished = true;
                Some(Ok(ShareEvent::Ended {
                    reason: match event.body().reason.get() {
                        SHARE_END_NAMESPACE_REMOVED => EndReason::NamespaceRemoved,
                        _ => EndReason::Other,
                    },
                }))
            }
        }
    }

    /// An entry outside a snapshot, or a notice that is not exactly one
    /// well-formed entry, adds nothing.
    fn take_entry(&mut self, attempt: &Attempt<'_>, entry: &[u8]) -> Result<(), Refused> {
        let Some(building) = self.building.as_mut() else {
            return Ok(());
        };
        let longest_path = LIMITS
            .bound(Part::Path)
            .expect("a path part always has a bound");
        let Ok(entry) = piece::entry::<ShareEntryHeader>(entry, longest_path) else {
            return Ok(());
        };
        attempt.reserve(building, 1)?;
        building.push(ShareEntry {
            path: copied(attempt, entry.tail)?,
            mode: ShareMode::of(entry.header.mode.get()),
            kind: ShareKind::of(entry.header.kind.get()),
        });
        Ok(())
    }
}

impl Drop for Subscription {
    /// It does not unsubscribe the session, because the server drops the
    /// subscription with the connection anyway. A consumer that wants the
    /// subscription ended calls [`Subscription::close`].
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use voidport_memory::Memory;
    use voidport_proto::frame::FrameWriter;
    use voidport_proto::ops::share::SHARE_MODE_RO;
    use zerocopy::byteorder::little_endian::{U16, U32, U64};

    use crate::client::tests::RefusingMemory;
    use crate::fuse::tests::mounted_with;

    #[test]
    fn a_refused_path_copy_parks_the_event_until_a_wake() {
        voidport_test_host::alone_on_a_runtime(async || {
            const PATH: &[u8] = b"/parked/share";
            let refusals = RefusingMemory::bytes(PATH.len());
            let (client, _server) =
                mounted_with("parked-share", Arc::clone(&refusals.memory)).await;
            let (sink, frames) = mpsc::channel(1);
            let mut subscription = Subscription {
                changes: client.changes(),
                client,
                frames,
                session: None,
                subscribed: None,
                disconnect: Disconnect::NotOwed,
                building: None,
                expected: false,
                finished: false,
                routing: false,
                cache: None,
            };
            let body = ShareAdded {
                mode: U16::new(SHARE_MODE_RW),
                kind: U16::new(SHARE_KIND_FILE),
                path_len: U32::new(PATH.len().try_into().expect("a short path")),
            };
            let mut buffer = [0u8; 64];
            let mut writer = FrameWriter::notification(&mut buffer, &LIMITS, &body).expect("room");
            writer.payload(PATH).expect("room");
            let added = Memory::host()
                .copied(writer.finish().expect("a frame"))
                .await;
            sink.send(Notice::Message(added)).await.expect("a receiver");
            refusals.refuse();
            let next = tokio::spawn(async move { subscription.next().await });

            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the path copy parks");
            assert_eq!(
                next.await.expect("joined"),
                Some(ShareEvent::Added(ShareEntry {
                    path: PATH.to_vec(),
                    mode: ShareMode::Rw,
                    kind: ShareKind::File,
                }))
            );
        });
    }

    #[test]
    fn a_removed_name_is_read_from_its_notice() {
        let body = NameRemoved {
            parent_node_id: U64::new(4),
            name_len: U32::new(4),
        };
        let mut buffer = [0u8; 64];
        let mut writer = FrameWriter::notification(&mut buffer, &LIMITS, &body).expect("room");
        writer.payload(b"gone").expect("room");
        let bytes = writer.finish().expect("a frame");
        let frame = Frame::parse(bytes, &LIMITS).expect("a frame");
        assert_eq!(
            frame.notification_opcode(),
            Ok(NotificationOpcode::NameRemoved)
        );
        let notice = frame.notification::<NameRemoved>().expect("a removed name");
        assert_eq!(
            RemovedName::of(&notice),
            RemovedName {
                parent: 4,
                name: b"gone",
            }
        );
    }

    #[test]
    fn wire_values_map_to_the_documented_vocabulary() {
        assert_eq!(ShareMode::of(SHARE_MODE_RW).as_str(), "rw");
        assert_eq!(ShareMode::of(SHARE_MODE_RO).as_str(), "ro");
        assert_eq!(ShareMode::of(0), ShareMode::Ro);

        assert_eq!(ShareKind::of(SHARE_KIND_DIRECTORY).as_str(), "directory");
        assert_eq!(ShareKind::of(SHARE_KIND_FILE).as_str(), "file");
        assert_eq!(ShareKind::of(0).as_str(), "unknown");
        assert_eq!(ShareKind::of(9).as_str(), "unknown");

        assert_eq!(EndReason::NamespaceRemoved.as_str(), "namespace-removed");
        assert_eq!(EndReason::MountClosed.as_str(), "mount-closed");
    }
}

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

    fn of(raw: u16) -> Self {
        match raw {
            SHARE_MODE_RW => Self::Rw,
            _ => Self::Ro,
        }
    }
}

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
    Snapshot { entries: Vec<ShareEntry> },
    Added(ShareEntry),
    Changed(ShareEntry),
    Removed { path: Vec<u8> },
    Lapsed,
    Stalled,
    Disconnected,
    Resumed,
    Ended { reason: EndReason },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Recall {
    pub node_id: u64,
    pub recall: u64,
    pub covers: Grants,
}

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

fn copied(attempt: &Attempt<'_>, bytes: &[u8]) -> Result<Vec<u8>, Refused> {
    let mut copy = Vec::new();
    attempt.reserve(&mut copy, bytes.len())?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

pub(crate) trait CacheNotices: fmt::Debug + Send + Sync {
    fn recalled(&self, recall: Recall);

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
    frames: mpsc::Receiver<Notice>,
    changes: watch::Receiver<u64>,
    session: Option<u64>,
    subscribed: Option<(u64, u64)>,
    disconnect: Disconnect,
    building: Option<Vec<ShareEntry>>,
    expected: bool,
    finished: bool,
    routing: bool,
    cache: Option<Arc<dyn CacheNotices>>,
}

impl Subscription {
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

    pub async fn close(&mut self) -> Result<(), Errno> {
        self.frames.close();
        self.finished = true;
        self.subscribed = None;
        self.release();
        match self.client.unsubscribe(Caller::default()).await {
            Ok(()) | Err(Errno::IO) => Ok(()),
            Err(errno) => Err(errno),
        }
    }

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
                            return Some(event);
                        }
                    }
                }
            };
            match answered {
                Ok(answered) => {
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
                Err(Errno::NOENT) => {
                    self.finished = true;
                    return Some(ShareEvent::Ended {
                        reason: EndReason::NamespaceRemoved,
                    });
                }
                Err(errno) => {
                    tracing::warn!(?errno, "the share subscription could not be re-established");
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

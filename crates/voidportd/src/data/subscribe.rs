//! The mutation path never blocks on a subscriber and keeps nothing for it but
//! the latest share set: publishing swaps that set in under a short mutex and
//! wakes the writer. The writer sends the difference between the set it sent
//! last and the latest set once the socket takes it, so a consumer that reads
//! slowly receives fewer, larger differences, and the server holds one set per
//! subscriber however fast the edits come.
//!
//! Registration and publication both run under the write lock of the published
//! snapshot, so every difference a subscriber receives comes after its
//! snapshot.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use voidport_control::NamespaceName;
use voidport_linux_limits::LIMITS;
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::FrameWriter;
use voidport_proto::length::wire_len;
use voidport_proto::message::NotificationBody;
use voidport_proto::ops::recall::{NameRemoved, Recall, WindowRecall};
use voidport_proto::ops::share::{
    SHARE_END_NAMESPACE_REMOVED, SHARE_KIND_DIRECTORY, SHARE_KIND_FILE, SHARE_KIND_UNKNOWN,
    SHARE_MODE_RO, SHARE_MODE_RW, ShareAdded, ShareChanged, ShareEnded, ShareEntryHeader,
    ShareRemoved, ShareSnapshotBegin, ShareSnapshotEnd,
};
use voidport_rules::{EffectiveMode, Name, NamespacePath};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::{U16, U32, U64};

use crate::data::recall::{Covers, RecallNotice};
use crate::namespace::Namespace;
use crate::registry::Registry;
use crate::share::{ShareEntry, ShareKind, ShareSet, share_set};

/// The set the subscriber was registered with, read only through the entries
/// a receiver accepts.
#[derive(Debug)]
pub struct Snapshot(Arc<ShareSet>);

impl Snapshot {
    /// Every path fits the path region of a piece, because a namespace refuses
    /// a rule that shares a longer one.
    pub fn entries(&self) -> impl Iterator<Item = (&String, &ShareEntry)> {
        self.0.iter()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.0.len()
    }

    /// The frame that opens the snapshot with the number of its
    /// [`Self::entries`]. An empty set still brackets itself, with the begin
    /// and end frames next to each other.
    #[must_use]
    pub fn begin(&self) -> Option<FixedFrame> {
        fixed(wire_len(self.count()).map(|entries| ShareSnapshotBegin {
            entries,
            reserved: U32::ZERO,
        }))
    }

    #[must_use]
    pub fn end() -> Option<FixedFrame> {
        fixed(Ok(ShareSnapshotEnd {
            reserved: U32::ZERO,
        }))
    }
}

/// What the subscriber has not been sent yet of the shares, as one step.
#[derive(Debug)]
pub enum ShareUpdate {
    /// The whole set: the first after a registration.
    Snapshot(Snapshot),
    Delta(Delta),
    /// The stream is over.
    Ended(FixedFrame),
}

/// The set the writer sent last and the latest set.
#[derive(Debug)]
pub struct Delta {
    sent: Arc<ShareSet>,
    latest: Arc<ShareSet>,
}

impl Delta {
    /// An entry only in the set sent was removed, one only in the latest was
    /// added, and one in both whose mode or kind differs changed. A
    /// two-operation re-mode, a remove followed by an add, arrives as the two
    /// publishes it was, unless the writer took neither before the second.
    pub fn changes(&self) -> impl Iterator<Item = ShareChange<'_>> {
        let (sent, latest) = (&*self.sent, &*self.latest);
        let gone_or_changed = sent
            .iter()
            .filter_map(|(path, was)| match latest.get(path) {
                None => Some(ShareChange::Removed(path)),
                Some(now) if now != was => Some(ShareChange::Changed(path, *now)),
                Some(_) => None,
            });
        let added = latest
            .iter()
            .filter(|(path, _)| !sent.contains_key(*path))
            .map(|(path, now)| ShareChange::Added(path, *now));
        gone_or_changed.chain(added)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareChange<'a> {
    Removed(&'a str),
    Changed(&'a str, ShareEntry),
    Added(&'a str, ShareEntry),
}

/// A path is at most as long as a namespace shares one, so the notification of
/// any change fits in place.
pub const SHARE_CHANGE_LONGEST: usize = longer(
    longer(
        FrameWriter::notification_len::<ShareAdded>(LIMITS.path_max as usize),
        FrameWriter::notification_len::<ShareChanged>(LIMITS.path_max as usize),
    ),
    FrameWriter::notification_len::<ShareRemoved>(LIMITS.path_max as usize),
);

const fn longer(one: usize, other: usize) -> usize {
    if one > other { one } else { other }
}

impl ShareChange<'_> {
    /// Writes the notification of the change into `into`, which is
    /// [`SHARE_CHANGE_LONGEST`] long, and returns its length. `None` for a
    /// change that cannot be encoded, which is left out with a log, as in
    /// [`fixed`].
    #[must_use]
    pub fn frame(&self, into: &mut [u8]) -> Option<usize> {
        dropped(self.encode(into))
    }

    fn encode(&self, into: &mut [u8]) -> Result<usize, FramingError> {
        match *self {
            Self::Removed(path) => encode(
                into,
                wire_len(path.len()).map(|path_len| ShareRemoved { path_len }),
                path.as_bytes(),
            ),
            Self::Changed(path, entry) => encode(
                into,
                wire_len(path.len()).map(|path_len| ShareChanged {
                    mode: U16::new(wire_mode(entry.mode)),
                    kind: U16::new(wire_kind(entry.kind)),
                    path_len,
                }),
                path.as_bytes(),
            ),
            Self::Added(path, entry) => encode(
                into,
                wire_len(path.len()).map(|path_len| ShareAdded {
                    mode: U16::new(wire_mode(entry.mode)),
                    kind: U16::new(wire_kind(entry.kind)),
                    path_len,
                }),
                path.as_bytes(),
            ),
        }
    }
}

#[derive(Debug)]
pub enum Wake {
    /// The session has recalls to send to the consumer.
    RecallsOwed,
    Shares(ShareUpdate),
    /// The session owes the consumer removed names.
    NamesOwed,
}

#[derive(Debug)]
pub struct NotificationQueue {
    state: Mutex<QueueState>,
    ready: Notify,
}

#[derive(Debug, Default)]
struct QueueState {
    recalls_owed: bool,
    shares: Shares,
    names_owed: bool,
}

/// The shares of the subscriber, as the writer is to send them.
#[derive(Debug, Default)]
struct Shares {
    /// `None` while no subscription is registered through the queue.
    latest: Option<Arc<ShareSet>>,
    /// `None` until the writer takes the snapshot of a registration.
    sent: Option<Arc<ShareSet>>,
    ended: Option<FixedFrame>,
}

impl Shares {
    /// The end of the stream comes first: it supersedes every change the
    /// writer has not taken.
    fn take(&mut self) -> Option<ShareUpdate> {
        if let Some(ended) = self.ended.take() {
            return Some(ShareUpdate::Ended(ended));
        }
        let latest = Arc::clone(self.latest.as_ref()?);
        let update = match self.sent.replace(Arc::clone(&latest)) {
            None => ShareUpdate::Snapshot(Snapshot(latest)),
            Some(sent) if Arc::ptr_eq(&sent, &latest) => return None,
            Some(sent) => ShareUpdate::Delta(Delta { sent, latest }),
        };
        Some(update)
    }
}

impl NotificationQueue {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::default(),
            ready: Notify::new(),
        })
    }

    /// The recalls are kept in the record of the session until the writer
    /// reads them, so a recall costs the queue nothing in memory.
    pub fn owe_recalls(&self) {
        self.locked().recalls_owed = true;
        self.ready.notify_one();
    }

    /// The names themselves stay in the record of the session until the
    /// writer can take them, so a slow consumer costs no memory here.
    pub fn owe_names(&self) {
        self.locked().names_owed = true;
        self.ready.notify_one();
    }

    /// Called under the publish lock, so the set the consumer gets as its
    /// snapshot and the set the registry now records are the same set. The
    /// changes and the end the writer has not taken are superseded.
    fn open(&self, entries: Arc<ShareSet>) {
        self.locked().shares = Shares {
            latest: Some(entries),
            sent: None,
            ended: None,
        };
        self.ready.notify_one();
    }

    /// A set equal to the latest one changes nothing the writer sends, so it
    /// does not wake the writer.
    fn publish(&self, entries: Arc<ShareSet>) {
        let mut state = self.locked();
        let Some(latest) = &mut state.shares.latest else {
            return;
        };
        if **latest == *entries {
            return;
        }
        *latest = entries;
        drop(state);
        self.ready.notify_one();
    }

    /// The end is sent even when the writer never took the snapshot: the only
    /// thing that ends a stream is the subscriber leaving the registry, and a
    /// consumer left without the end would wait forever.
    fn finish(&self, frame: Option<FixedFrame>) {
        self.locked().shares = Shares {
            latest: None,
            sent: None,
            ended: frame,
        };
        self.ready.notify_one();
    }

    /// Waits for the next thing the notification task must do. It parks when
    /// there is nothing; the shutdown of the connection ends the task, not this
    /// queue.
    pub async fn next(&self) -> Wake {
        loop {
            // Registered before the state is examined, so a publish arriving
            // between the two is not missed.
            let waiting = self.ready.notified();
            {
                let mut state = self.locked();
                if std::mem::take(&mut state.recalls_owed) {
                    return Wake::RecallsOwed;
                }
                if let Some(update) = state.shares.take() {
                    return Wake::Shares(update);
                }
                if std::mem::take(&mut state.names_owed) {
                    return Wake::NamesOwed;
                }
            }
            waiting.await;
        }
    }

    fn locked(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Only changed under the write lock of
/// [`Published`](crate::control::service::Published) by registration and
/// publication, plus the lock-free [`is_subscribed`](Self::is_subscribed) the
/// session list reads.
#[derive(Debug, Default)]
pub struct Subscribers {
    state: Mutex<BTreeMap<u64, Subscriber>>,
}

#[derive(Debug)]
struct Subscriber {
    name: NamespaceName,
    subpath: NamespacePath,
    queue: Arc<NotificationQueue>,
}

impl Subscribers {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Re-registration is the resync path of the consumer: the writer sends a
    /// fresh snapshot of the current set.
    ///
    /// The caller holds the write lock of the published snapshot, which makes
    /// capturing the table and registering the subscriber one atomic step with
    /// respect to publish.
    ///
    /// A namespace that has left the registry ends the stream here instead of
    /// opening one. The request path reads the registry outside this lock, so a
    /// namespace deleted in that window arrives here after the fan-out of its
    /// deletion ended every stream it knew about. Registering then would leave a
    /// consumer with a stream nothing can ever end.
    pub fn register(
        &self,
        id: u64,
        name: &NamespaceName,
        subpath: &NamespacePath,
        queue: &Arc<NotificationQueue>,
        registry: &Registry,
    ) {
        let Some(namespace) = registry.get(name) else {
            drop(self.locked().remove(&id));
            queue.finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
            return;
        };
        queue.open(shared_set(&namespace, subpath));
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        drop(self.locked().insert(
            id,
            Subscriber {
                name: name.clone(),
                subpath: subpath.clone(),
                queue: Arc::clone(queue),
            },
        ));
    }

    /// A session that has none is untouched, which makes `Unsubscribe` a plain
    /// success.
    pub fn unregister(&self, id: u64) {
        drop(self.locked().remove(&id));
    }

    #[must_use]
    pub fn is_subscribed(&self, id: u64) -> bool {
        self.locked().contains_key(&id)
    }

    /// The entry set of each subscriber is recomputed and handed to its queue,
    /// whose writer sends the difference to the set it sent last, so an edit
    /// reaches exactly the sessions whose scope it changes.
    ///
    /// A namespace that has left the registry ends the streams of its subscribers
    /// with a final `ended` event: a frozen tombstone can never change again.
    pub fn republish(&self, registry: &Registry) {
        self.locked().retain(|_, subscriber| {
            let Some(namespace) = registry.get(&subscriber.name) else {
                subscriber
                    .queue
                    .finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
                return false;
            };
            subscriber
                .queue
                .publish(shared_set(&namespace, &subscriber.subpath));
            true
        });
    }

    fn locked(&self) -> MutexGuard<'_, BTreeMap<u64, Subscriber>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One set for the queue and the snapshot and differences the writer sends
/// from it, which share it instead of copying, since it is made under the
/// publish lock.
fn shared_set(namespace: &Namespace, subpath: &NamespacePath) -> Arc<ShareSet> {
    // `Arc::new` cannot return an error, so a refusal of the set aborts the
    // process.
    Arc::new(share_set(namespace, subpath))
}

#[must_use]
pub fn encode_entry(path: &str, entry: &ShareEntry, piece: &mut [u8]) -> Option<usize> {
    let header = ShareEntryHeader::new(
        wire_mode(entry.mode),
        wire_kind(entry.kind),
        wire_len(path.len()).ok()?,
    );
    let header = header.as_bytes();
    let len = header.len() + path.len();
    let slot = piece.get_mut(..len)?;
    slot[..header.len()].copy_from_slice(header);
    slot[header.len()..].copy_from_slice(path.as_bytes());
    Some(len)
}

fn wire_mode(mode: EffectiveMode) -> u16 {
    match mode {
        EffectiveMode::Rw => SHARE_MODE_RW,
        EffectiveMode::Ro | EffectiveMode::Immutable => SHARE_MODE_RO,
    }
}

fn wire_kind(kind: ShareKind) -> u16 {
    match kind {
        ShareKind::Unknown => SHARE_KIND_UNKNOWN,
        ShareKind::Directory => SHARE_KIND_DIRECTORY,
        ShareKind::File => SHARE_KIND_FILE,
    }
}

/// A name is at most as long as the kernel allows one, so the notification of
/// any removed name fits in place.
pub const NAME_REMOVED_LONGEST: usize =
    FrameWriter::notification_len::<NameRemoved>(LIMITS.name_max as usize);

/// Writes the notification of a removed name into `into`, which is
/// [`NAME_REMOVED_LONGEST`] long, and returns its length.
///
/// # Errors
///
/// When the frame cannot be encoded.
pub fn name_removed_frame(
    parent: u64,
    name: &Name,
    into: &mut [u8],
) -> Result<usize, FramingError> {
    encode(
        into,
        wire_len(name.as_bytes().len()).map(|name_len| NameRemoved {
            parent_node_id: U64::new(parent),
            name_len,
        }),
        name.as_bytes(),
    )
}

#[must_use]
pub fn recall_frame(notice: &RecallNotice) -> Option<FixedFrame> {
    let (node_id, recall) = (U64::new(notice.node_id), U64::new(notice.recall));
    match notice.covers {
        Covers::Grants(grants) => fixed(Ok(Recall {
            node_id,
            recall,
            covers: grants.to_wire(),
            reserved: U32::ZERO,
        })),
        Covers::WindowFrom(from) => fixed(Ok(WindowRecall {
            node_id,
            recall,
            from: U64::new(from),
        })),
    }
}

fn ended_frame(reason: u32) -> Option<FixedFrame> {
    fixed(Ok(ShareEnded {
        reason: U32::new(reason),
    }))
}

/// A frame that cannot be encoded is dropped with a log. It does not poison a
/// connection: a subscriber must never cost its session the mount.
fn fixed<M: NotificationBody>(body: Result<M, FramingError>) -> Option<FixedFrame> {
    dropped(body.and_then(|body| FixedFrame::notification(&body)))
}

/// Writes the notification with `body` and `payload` into `into` and returns
/// its length.
fn encode<M: NotificationBody>(
    into: &mut [u8],
    body: Result<M, FramingError>,
    payload: &[u8],
) -> Result<usize, FramingError> {
    let mut writer = FrameWriter::notification(into, &LIMITS, &body?)?;
    writer.payload(payload)?;
    Ok(writer.finish()?.len())
}

fn dropped<T>(encoded: Result<T, FramingError>) -> Option<T> {
    encoded
        .inspect_err(|error| tracing::error!(%error, "a share notification could not be encoded"))
        .ok()
}

#[cfg(test)]
pub(crate) mod tests;

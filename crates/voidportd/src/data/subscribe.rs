//! The mutation path never blocks on a subscriber: pushing is a short mutex and
//! a wakeup, and a queue that fills is dropped, never waited on. The consumer
//! learns of the lapse from an unsolicited snapshot.
//!
//! Registration and publication both run under the write lock of the published
//! snapshot, so every delta a subscriber receives comes after its snapshot.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use voidport_control::NamespaceName;
use voidport_memory::{Attempt, Buffer, Memory, Refused, Reserved};
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::FrameWriter;
use voidport_proto::length::wire_len;
use voidport_proto::limits::LIMITS;
use voidport_proto::message::NotificationBody;
use voidport_proto::ops::recall::{NameRemoved, Recall};
use voidport_proto::ops::share::{
    SHARE_END_NAMESPACE_REMOVED, SHARE_KIND_DIRECTORY, SHARE_KIND_FILE, SHARE_KIND_UNKNOWN,
    SHARE_MODE_RO, SHARE_MODE_RW, ShareAdded, ShareChanged, ShareEnded, ShareEntryHeader,
    ShareRemoved, ShareSnapshotBegin, ShareSnapshotEnd,
};
use voidport_rules::{EffectiveMode, Name, NamespacePath};
use zerocopy::IntoBytes as _;
use zerocopy::byteorder::little_endian::{U16, U32, U64};

use crate::data::recall::RecallNotice;
use crate::namespace::Namespace;
use crate::registry::Registry;
use crate::share::{ShareEntry, ShareKind, ShareSet, share_set};

/// A handoff depth: a consumer that drains at all never reaches it. Sized so an
/// ordinary burst of control-plane edits is absorbed whole.
pub const NOTIFICATION_QUEUE_DEPTH: usize = 256;

#[derive(Debug)]
pub enum Notice {
    /// A notification frame, whole. It bypasses request-id retirement: a
    /// notification replies to no request.
    Frame(NoticeFrame),
    Part(Snapshot),
}

/// The set the subscriber was registered with, read only through the entries
/// a receiver accepts.
#[derive(Debug)]
pub struct Snapshot(Arc<ShareSet>);

impl Snapshot {
    /// An entry whose path is longer than the kernel accepts for a path is
    /// left out, because a receiver would fail on its piece.
    pub fn entries(&self) -> impl Iterator<Item = (&String, &ShareEntry)> {
        self.0.iter().filter(|(path, _)| fits(path))
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.entries().count()
    }
}

#[derive(Debug)]
pub enum NoticeFrame {
    Fixed(FixedFrame),
    Payload(Buffer),
}

impl Deref for NoticeFrame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Fixed(frame) => frame,
            Self::Payload(frame) => frame,
        }
    }
}

#[derive(Debug)]
pub enum Wake {
    Notice(Notice),
    /// The queue overflowed and was dropped. The task sends the consumer a fresh
    /// snapshot.
    Lapsed,
    /// The session has recalls to send to the consumer.
    RecallsOwed,
    /// The session owes the consumer removed names.
    NamesOwed,
}

#[derive(Debug)]
pub struct NotificationQueue {
    state: Mutex<QueueState>,
    ready: Notify,
}

#[derive(Debug)]
struct QueueState {
    recalls_owed: bool,
    frames: std::collections::VecDeque<Notice>,
    lapse: Lapse,
    names_owed: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Lapse {
    Current,
    /// The deltas were dropped, and the lapse notice is not sent yet.
    Owed,
    /// The lapse has been handed to the writer, so it is not handed out again
    /// while the writer computes the resnapshot.
    Announced,
}

impl NotificationQueue {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                recalls_owed: false,
                frames: std::collections::VecDeque::new(),
                lapse: Lapse::Current,
                names_owed: false,
            }),
            ready: Notify::new(),
        })
    }

    /// Called from the publish path, which holds the write lock of the published
    /// snapshot, so it never waits: the room for `frames` comes from an attempt
    /// of the optional form.
    ///
    /// # Errors
    ///
    /// [`Refused`] when the queue cannot grow by `frames`.
    pub fn push(&self, attempt: &Attempt<'_>, frames: &mut Vec<Buffer>) -> Result<(), Refused> {
        let mut state = self.locked();
        if state.lapse != Lapse::Current {
            // A delta relative to a set the consumer never received would be
            // wrong. The pending resnapshot replaces it.
            return Ok(());
        }
        if state.frames.len() + frames.len() > NOTIFICATION_QUEUE_DEPTH {
            drop(state);
            self.lapse();
            return Ok(());
        }
        attempt.reserve(&mut state.frames, frames.len())?;
        state.frames.extend(
            frames
                .drain(..)
                .map(|frame| Notice::Frame(NoticeFrame::Payload(frame))),
        );
        drop(state);
        self.ready.notify_one();
        Ok(())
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

    /// The deltas queued so far are dropped: the consumer gets a fresh
    /// snapshot instead.
    fn lapse(&self) {
        let mut state = self.locked();
        state.frames.clear();
        state.lapse = Lapse::Owed;
        drop(state);
        self.ready.notify_one();
    }

    /// A terminal frame is not a delta, so the rule that drops deltas while
    /// lapsed must not drop it: the only thing that ends a stream is the
    /// subscriber leaving the registry, which the resnapshot of a lapse is
    /// computed from, so a dropped `ended` leaves a consumer waiting forever.
    /// The lapse is cleared with it, because the stream being over supersedes
    /// everything the lapse dropped.
    fn finish(&self, frame: Option<FixedFrame>) {
        let mut state = self.locked();
        if state.lapse != Lapse::Current {
            state.frames.clear();
            state.lapse = Lapse::Current;
        }
        state
            .frames
            .extend(frame.map(|frame| Notice::Frame(NoticeFrame::Fixed(frame))));
        drop(state);
        self.ready.notify_one();
    }

    /// Called under the publish lock, so the set the notices describe and the
    /// set the registry now records for this subscriber are the same set.
    fn resume(&self, frames: impl IntoIterator<Item = Notice>) {
        let mut state = self.locked();
        state.frames.clear();
        state.lapse = Lapse::Current;
        state.frames.extend(frames);
        drop(state);
        self.ready.notify_one();
    }

    /// Waits for the next thing the notification task must do. It parks when
    /// there is nothing; the shutdown of the connection ends the task, not this
    /// queue.
    pub async fn next(&self) -> Wake {
        loop {
            // Registered before the state is examined, so a push arriving between
            // the two is not missed.
            let waiting = self.ready.notified();
            {
                let mut state = self.locked();
                if std::mem::take(&mut state.recalls_owed) {
                    return Wake::RecallsOwed;
                }
                if let Some(notice) = state.frames.pop_front() {
                    return Wake::Notice(notice);
                }
                if state.lapse == Lapse::Owed {
                    state.lapse = Lapse::Announced;
                    return Wake::Lapsed;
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
#[derive(Debug)]
pub struct Subscribers {
    state: Mutex<BTreeMap<u64, Subscriber>>,
    memory: Arc<Memory>,
}

#[derive(Debug)]
struct Subscriber {
    name: NamespaceName,
    subpath: NamespacePath,
    queue: Arc<NotificationQueue>,
    /// A delta is the difference between this and a fresh computation, so an
    /// event is a function of the session-scoped set, not of the raw table.
    entries: Arc<ShareSet>,
}

impl Subscribers {
    #[must_use]
    pub fn new(memory: Arc<Memory>) -> Self {
        Self {
            state: Mutex::default(),
            memory,
        }
    }

    /// Re-registration is the resync path of the consumer: the stored set is
    /// replaced by a fresh one and a fresh snapshot is queued.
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
        let entries = shared_set(&namespace, subpath);
        queue.resume(snapshot_frames(&entries));
        // A BTreeMap insert cannot return an error, so a refusal of its node
        // aborts the process.
        drop(self.locked().insert(
            id,
            Subscriber {
                name: name.clone(),
                subpath: subpath.clone(),
                queue: Arc::clone(queue),
                entries,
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

    /// Runs under the publish lock like every other snapshot, so the set the
    /// consumer receives and the set the registry records for it are the same.
    pub fn refresh(&self, id: u64, registry: &Registry) {
        let mut subscribers = self.locked();
        let Some(subscriber) = subscribers.get_mut(&id) else {
            return;
        };
        // No subscriber outlives its namespace.
        let Some(namespace) = registry.get(&subscriber.name) else {
            subscriber
                .queue
                .finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
            drop(subscribers.remove(&id));
            return;
        };
        let entries = shared_set(&namespace, &subscriber.subpath);
        subscriber.queue.resume(snapshot_frames(&entries));
        subscriber.entries = entries;
    }

    /// The entry set of each subscriber is recomputed and diffed against the set
    /// last sent to it, so an edit reaches exactly the sessions whose scope it
    /// changes.
    ///
    /// A namespace that has left the registry ends the streams of its subscribers
    /// with a final `ended` event: a frozen tombstone can never change again.
    pub fn republish(&self, registry: &Registry) {
        self.locked().retain(|_, subscriber| {
            let Some(namespace) = registry.get(&subscriber.name) else {
                // Through `finish`, not `push`: the subscriber is about to leave
                // the registry, so a lapsed queue that swallowed this frame could
                // never be resnapshotted either.
                subscriber
                    .queue
                    .finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
                return false;
            };
            subscriber.publish(&self.memory, shared_set(&namespace, &subscriber.subpath));
            true
        });
    }

    fn locked(&self) -> MutexGuard<'_, BTreeMap<u64, Subscriber>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Subscriber {
    /// The publish path cannot wait for memory, and a delta can be replaced by
    /// a snapshot, so a refused delta lapses the queue.
    fn publish(&mut self, memory: &Arc<Memory>, entries: Arc<ShareSet>) {
        let queued = memory.optional(|attempt| {
            let mut frames = diff_frames(attempt, &self.entries, &entries)?;
            self.queue.push(attempt, &mut frames)
        });
        if queued.is_none() {
            self.queue.lapse();
        }
        self.entries = entries;
    }
}

/// One set for the subscriber and its snapshot, which the snapshot shares
/// instead of copying, since it is made under the publish lock.
fn shared_set(namespace: &Namespace, subpath: &NamespacePath) -> Arc<ShareSet> {
    // `Arc::new` cannot return an error, so a refusal of the set aborts the
    // process.
    Arc::new(share_set(namespace, subpath))
}

fn fits(path: &str) -> bool {
    path.len() <= LIMITS.path_max.saturating_sub(1) as usize
}

/// The begin frame contains the number of [`Snapshot::entries`] that the parts
/// send, and each entry left out is logged. An empty share set still
/// brackets itself, with the begin and end frames next to each other.
fn snapshot_frames(entries: &Arc<ShareSet>) -> impl Iterator<Item = Notice> + use<> {
    for path in entries.keys().filter(|path| !fits(path)) {
        tracing::error!(
            path,
            "The snapshot omits a shared folder because its path exceeds the maximum length \
             allowed by the protocol, so the subscriber does not see that folder. Share the \
             folder under a shorter path to include it in future snapshots."
        );
    }
    let snapshot = Snapshot(Arc::clone(entries));
    let count = snapshot.count();
    let begin = begin_frame(count).map(|begin| Notice::Frame(NoticeFrame::Fixed(begin)));
    let part = (count > 0).then_some(Notice::Part(snapshot));
    let end = end_frame().map(|end| Notice::Frame(NoticeFrame::Fixed(end)));
    [begin, part, end].into_iter().flatten()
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

/// An entry only in `previous` was removed, one only in `current` was added,
/// and one in both whose mode or kind differs changed. A two-operation re-mode,
/// a remove followed by an add, arrives as the two publishes it was.
fn diff_frames(
    attempt: &Attempt<'_>,
    previous: &ShareSet,
    current: &ShareSet,
) -> Result<Reserved<Buffer>, Refused> {
    let mut frames = attempt.reserved(0)?;
    for (path, was) in previous {
        let encoded = match current.get(path) {
            None => removed_frame(attempt, path)?,
            Some(now) if now != was => changed_frame(attempt, path, *now)?,
            Some(_) => continue,
        };
        keep(attempt, &mut frames, encoded)?;
    }
    for (path, now) in current {
        if !previous.contains_key(path) {
            keep(attempt, &mut frames, added_frame(attempt, path, *now)?)?;
        }
    }
    Ok(frames)
}

fn keep(attempt: &Attempt<'_>, frames: &mut Vec<Buffer>, encoded: Encoded) -> Result<(), Refused> {
    if let Encoded::Frame(frame) = encoded {
        attempt.reserve(frames, 1)?;
        frames.push(frame);
    }
    Ok(())
}

fn wire_mode(mode: EffectiveMode) -> u16 {
    match mode {
        EffectiveMode::Rw => SHARE_MODE_RW,
        EffectiveMode::Ro => SHARE_MODE_RO,
    }
}

fn wire_kind(kind: ShareKind) -> u16 {
    match kind {
        ShareKind::Unknown => SHARE_KIND_UNKNOWN,
        ShareKind::Directory => SHARE_KIND_DIRECTORY,
        ShareKind::File => SHARE_KIND_FILE,
    }
}

fn begin_frame(entries: usize) -> Option<FixedFrame> {
    fixed(wire_len(entries).map(|entries| ShareSnapshotBegin {
        entries,
        reserved: U32::ZERO,
    }))
}

fn end_frame() -> Option<FixedFrame> {
    fixed(Ok(ShareSnapshotEnd {
        reserved: U32::ZERO,
    }))
}

fn added_frame(attempt: &Attempt<'_>, path: &str, entry: ShareEntry) -> Result<Encoded, Refused> {
    encode(
        attempt,
        wire_len(path.len()).map(|path_len| ShareAdded {
            mode: U16::new(wire_mode(entry.mode)),
            kind: U16::new(wire_kind(entry.kind)),
            path_len,
        }),
        path.as_bytes(),
    )
}

fn changed_frame(attempt: &Attempt<'_>, path: &str, entry: ShareEntry) -> Result<Encoded, Refused> {
    encode(
        attempt,
        wire_len(path.len()).map(|path_len| ShareChanged {
            mode: U16::new(wire_mode(entry.mode)),
            kind: U16::new(wire_kind(entry.kind)),
            path_len,
        }),
        path.as_bytes(),
    )
}

fn removed_frame(attempt: &Attempt<'_>, path: &str) -> Result<Encoded, Refused> {
    encode(
        attempt,
        wire_len(path.len()).map(|path_len| ShareRemoved { path_len }),
        path.as_bytes(),
    )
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
    let body = NameRemoved {
        parent_node_id: U64::new(parent),
        name_len: wire_len(name.as_bytes().len())?,
    };
    let mut writer = FrameWriter::notification(into, &LIMITS, &body)?;
    writer.payload(name.as_bytes())?;
    Ok(writer.finish()?.len())
}

#[must_use]
pub fn recall_frame(notice: &RecallNotice) -> Option<FixedFrame> {
    fixed(Ok(Recall {
        node_id: U64::new(notice.node_id),
        recall: U64::new(notice.recall),
        covers: notice.covers.to_wire(),
        reserved: U32::ZERO,
    }))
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

enum Encoded {
    Frame(Buffer),
    /// Dropped with a log, as in [`fixed`].
    Unencodable,
}

/// The frame is made through an attempt of the optional form, since the
/// publish path cannot wait for memory.
fn encode<M: NotificationBody>(
    attempt: &Attempt<'_>,
    body: Result<M, FramingError>,
    payload: &[u8],
) -> Result<Encoded, Refused> {
    let mut frame = attempt.buffer(FrameWriter::notification_len::<M>(payload.len()), 1)?;
    let written = body.and_then(|body| {
        let mut writer = FrameWriter::notification(&mut frame, &LIMITS, &body)?;
        writer.payload(payload)?;
        writer.finish().map(<[u8]>::len)
    });
    Ok(match dropped(written) {
        Some(len) => {
            frame.truncate(len);
            Encoded::Frame(frame)
        }
        None => Encoded::Unencodable,
    })
}

fn dropped<T>(encoded: Result<T, FramingError>) -> Option<T> {
    encoded
        .inspect_err(|error| tracing::error!(%error, "a share notification could not be encoded"))
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::pending;
    use crate::share::ShareEntry;

    fn entry(mode: EffectiveMode, kind: ShareKind) -> ShareEntry {
        ShareEntry { mode, kind }
    }

    fn set(entries: &[(&str, EffectiveMode, ShareKind)]) -> ShareSet {
        entries
            .iter()
            .map(|(path, mode, kind)| ((*path).to_owned(), entry(*mode, *kind)))
            .collect()
    }

    fn opcode(frame: &[u8]) -> u16 {
        u16::from_le_bytes([frame[0], frame[1]])
    }

    fn notice_opcode(notice: &Notice) -> u16 {
        match notice {
            Notice::Frame(frame) => opcode(frame),
            Notice::Part(_) => voidport_proto::opcode::notifications::SHARE_SNAPSHOT_PART,
        }
    }

    fn frame(byte: u8) -> Buffer {
        let mut frame = Memory::host().spare(1, 1).expect("one byte");
        frame[0] = byte;
        frame
    }

    fn push(queue: &NotificationQueue, bytes: impl IntoIterator<Item = u8>) {
        let mut frames: Vec<Buffer> = bytes.into_iter().map(frame).collect();
        Memory::host()
            .optional(|attempt| queue.push(attempt, &mut frames))
            .expect("the host gives the room");
    }

    fn full_queue() -> Arc<NotificationQueue> {
        let queue = NotificationQueue::new();
        push(&queue, std::iter::repeat_n(0, NOTIFICATION_QUEUE_DEPTH));
        queue
    }

    fn diff(previous: &ShareSet, current: &ShareSet) -> Reserved<Buffer> {
        Memory::host()
            .optional(|attempt| diff_frames(attempt, previous, current))
            .expect("the host gives the frames")
    }

    fn lapsed(queue: &NotificationQueue) -> bool {
        queue.locked().lapse != Lapse::Current
    }

    fn is_frame(wake: &Wake, expected: &[u8]) -> bool {
        matches!(wake, Wake::Notice(Notice::Frame(frame)) if **frame == *expected)
    }

    #[test]
    fn a_diff_names_exactly_what_changed() {
        use voidport_proto::opcode::notifications;

        let before = set(&[
            ("/a", EffectiveMode::Rw, ShareKind::Directory),
            ("/b", EffectiveMode::Ro, ShareKind::Unknown),
        ]);
        let after = set(&[
            ("/b", EffectiveMode::Rw, ShareKind::Unknown),
            ("/c", EffectiveMode::Ro, ShareKind::File),
        ]);
        let frames: Vec<u16> = diff(&before, &after)
            .iter()
            .map(|frame| opcode(frame))
            .collect();
        assert_eq!(
            frames,
            vec![
                notifications::SHARE_REMOVED,
                notifications::SHARE_CHANGED,
                notifications::SHARE_ADDED,
            ]
        );
        assert!(diff(&after, &after).is_empty());
    }

    #[test]
    fn a_snapshot_is_a_begin_some_parts_and_an_end() {
        use voidport_proto::opcode::notifications;

        let frames = snapshot_frames(&Arc::new(set(&[
            ("/a", EffectiveMode::Rw, ShareKind::Directory),
            ("/b", EffectiveMode::Ro, ShareKind::File),
        ])));
        let opcodes: Vec<u16> = frames.map(|notice| notice_opcode(&notice)).collect();
        assert_eq!(
            opcodes,
            vec![
                notifications::SHARE_SNAPSHOT_BEGIN,
                notifications::SHARE_SNAPSHOT_PART,
                notifications::SHARE_SNAPSHOT_END,
            ]
        );

        let empty: Vec<u16> = snapshot_frames(&Arc::default())
            .map(|notice| notice_opcode(&notice))
            .collect();
        assert_eq!(
            empty,
            vec![
                notifications::SHARE_SNAPSHOT_BEGIN,
                notifications::SHARE_SNAPSHOT_END,
            ]
        );
    }

    #[test]
    fn a_large_snapshot_is_one_part_carrying_every_entry() {
        use voidport_proto::opcode::notifications;

        let long = "b".repeat(3000);
        let entries: Arc<ShareSet> = (0..2000)
            .map(|index| {
                (
                    format!("/{index:06}{long}"),
                    entry(EffectiveMode::Rw, ShareKind::Directory),
                )
            })
            .collect::<ShareSet>()
            .into();
        let parts: Vec<Snapshot> = snapshot_frames(&entries)
            .filter_map(|notice| match notice {
                Notice::Part(snapshot) => Some(snapshot),
                Notice::Frame(frame) => {
                    assert_ne!(opcode(&frame), notifications::SHARE_SNAPSHOT_PART);
                    None
                }
            })
            .collect();
        assert_eq!(parts.len(), 1, "one part, whatever the size");
        assert_eq!(parts[0].count(), entries.len());
        let mut piece = vec![0u8; size_of::<ShareEntryHeader>() + LIMITS.path_max as usize];
        for (path, entry) in parts[0].entries() {
            let len = encode_entry(path, entry, &mut piece).expect("an entry fits its piece");
            assert_eq!(len, size_of::<ShareEntryHeader>() + path.len());
        }
    }

    #[test]
    fn a_path_longer_than_a_path_can_be_is_left_out_of_the_snapshot() {
        let long = format!("/{}", "c".repeat(LIMITS.path_max as usize));
        let entries = Arc::new(set(&[
            ("/a", EffectiveMode::Rw, ShareKind::Directory),
            (&long, EffectiveMode::Ro, ShareKind::File),
        ]));
        let notices: Vec<Notice> = snapshot_frames(&entries).collect();
        let Some(Notice::Part(part)) = notices.get(1) else {
            panic!("a part follows the begin");
        };
        assert_eq!(part.count(), 1);
        let Notice::Frame(begin) = &notices[0] else {
            panic!("the begin is a frame");
        };
        let frame = voidport_proto::frame::Frame::parse(begin, &LIMITS).expect("a frame");
        assert_eq!(
            frame
                .notification::<ShareSnapshotBegin>()
                .expect("a begin")
                .body()
                .entries
                .get(),
            1
        );
    }

    #[tokio::test]
    async fn an_overflowing_queue_lapses_instead_of_blocking() {
        let queue = full_queue();
        assert!(!lapsed(&queue));
        push(&queue, [1]);
        assert!(lapsed(&queue));
        push(&queue, [2]);

        assert!(matches!(queue.next().await, Wake::Lapsed));
        let mut next = std::pin::pin!(queue.next());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(next.as_mut().poll(cx).is_pending())
            })
            .await,
            "an announced lapse is not repeated"
        );

        queue.resume([9, 10].map(|byte| Notice::Frame(NoticeFrame::Payload(frame(byte)))));
        assert!(!lapsed(&queue));
        assert!(is_frame(&next.await, &[9]));
        assert!(is_frame(&queue.next().await, &[10]));
    }

    /// The end of a stream outranks a lapse in both orders the writer can
    /// observe one: an `ended` swallowed by a lapsed queue would leave the
    /// consumer waiting forever for a resnapshot nobody is left to compute.
    #[tokio::test]
    async fn the_end_of_a_stream_survives_a_lapse() {
        use voidport_proto::opcode::notifications;

        let queue = full_queue();
        push(&queue, [1]);
        assert!(lapsed(&queue));
        queue.finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
        assert!(!lapsed(&queue), "the stream is over, not behind");
        assert!(
            matches!(queue.next().await, Wake::Notice(Notice::Frame(frame)) if opcode(&frame) == notifications::SHARE_ENDED)
        );

        let queue = full_queue();
        push(&queue, [1]);
        assert!(matches!(queue.next().await, Wake::Lapsed));
        queue.finish(ended_frame(SHARE_END_NAMESPACE_REMOVED));
        assert!(
            matches!(queue.next().await, Wake::Notice(Notice::Frame(frame)) if opcode(&frame) == notifications::SHARE_ENDED)
        );
    }

    #[tokio::test]
    async fn a_subscribe_that_lost_the_race_to_a_deletion_gets_the_ended_stream() {
        use voidport_proto::opcode::notifications;

        let queue = NotificationQueue::new();
        let subscribers = Subscribers::new(Memory::host());
        let registry = Registry::new();
        let name = NamespaceName::new("gone").expect("a valid name");

        subscribers.register(7, &name, &NamespacePath::root(), &queue, &registry);

        assert!(
            !subscribers.is_subscribed(7),
            "nothing may stay registered against a namespace that is gone"
        );
        assert!(
            matches!(queue.next().await, Wake::Notice(Notice::Frame(frame)) if opcode(&frame) == notifications::SHARE_ENDED),
            "the consumer is told the stream is over, not left waiting"
        );
        let mut next = std::pin::pin!(queue.next());
        assert!(
            std::future::poll_fn(|cx| {
                std::task::Poll::Ready(next.as_mut().poll(cx).is_pending())
            })
            .await
        );
    }

    #[tokio::test]
    async fn a_refused_delta_raises_pressure_and_lapses_the_queue() {
        let memory = Memory::refusing(|_| true);
        let mut pressure = std::pin::pin!(memory.pressure());
        let queue = NotificationQueue::new();
        let mut subscriber = Subscriber {
            name: NamespaceName::new("shares").expect("a valid name"),
            subpath: NamespacePath::root(),
            queue: Arc::clone(&queue),
            entries: Arc::default(),
        };
        let added = Arc::new(set(&[("/a", EffectiveMode::Rw, ShareKind::File)]));
        subscriber.publish(&memory, Arc::clone(&added));
        assert!(lapsed(&queue));
        assert!(!pending(&mut pressure).await, "the refusal raised pressure");
        assert_eq!(
            subscriber.entries, added,
            "the resnapshot starts from the new set"
        );
    }

    #[tokio::test]
    async fn frames_are_delivered_in_the_order_they_were_enqueued() {
        let queue = NotificationQueue::new();
        for index in 0..16u8 {
            push(&queue, [index]);
        }
        for index in 0..16u8 {
            assert!(is_frame(&queue.next().await, &[index]));
        }
    }
}

//! The streams of the handles of a mount ([`voidport_session::ahead`]). A handle
//! has a record once the server leases the file that the handle opens, and a
//! stream ends before anything that could change the bytes in it proceeds.

use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use voidport_memory::Memory;
use voidport_session::ahead::{Positioned, Read, Reads};

use super::connection::ahead::AheadStream;
use super::{Client, Pages, Placement};

type Handles = HashMap<u64, Reads<AheadStream>>;

/// The records of the handles, by node, spread over one lock per processor, so
/// that the requests of different nodes rarely take the same lock.
#[derive(Debug)]
pub(crate) struct Streams {
    shards: Box<[Mutex<HashMap<u64, Handles>>]>,
}

/// What a request changes, whose streams end before it is sent and again once
/// it is done.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Changes {
    Nothing,
    /// The size of the node, or every byte of it.
    Node(u64),
    Bytes {
        node_id: u64,
        offset: u64,
        len: u64,
    },
    /// The node is known only from the reply, in which the function finds it.
    NodeNamedByReply(fn(&[u8]) -> Option<u64>),
    /// Every node, as a lapse of the window changes them.
    Everything,
}

/// For the parts of the mount outside the client that drop what the guest
/// caches of a node.
pub(crate) trait EndsStreams: Send + Sync + fmt::Debug {
    fn end(&self, changes: Changes);
}

impl Default for Streams {
    fn default() -> Self {
        let shards = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            shards: (0..shards).map(|_| Mutex::default()).collect(),
        }
    }
}

impl Streams {
    /// An allocation that fails leaves the handle without a record, and the
    /// reads of that handle are sent as requests of their own.
    pub(crate) fn opened(&self, memory: &Arc<Memory>, node_id: u64, handle: u64, pages: Pages) {
        if pages == Pages::Uncached {
            return;
        }
        let mut nodes = self.shard(node_id);
        if memory
            .optional(|attempt| attempt.reserve(&mut *nodes, 1))
            .is_none()
        {
            return;
        }
        let handles = nodes.entry(node_id).or_default();
        if memory
            .optional(|attempt| attempt.reserve(handles, 1))
            .is_some()
        {
            if handles.insert(handle, Reads::default()).is_some() {
                tracing::warn!(
                    node_id,
                    handle,
                    "a handle was opened again, so the reads ahead of its earlier open end"
                );
            }
        } else if handles.is_empty() {
            drop(nodes.remove(&node_id));
        }
    }

    /// Removes the record of the handle, which ends its stream.
    pub(crate) fn released(&self, node_id: u64, handle: u64) {
        let mut nodes = self.shard(node_id);
        if let Some(handles) = nodes.get_mut(&node_id) {
            drop(handles.remove(&handle));
            if handles.is_empty() {
                drop(nodes.remove(&node_id));
            }
        }
    }

    pub(crate) fn read(&self, at: Placement, len: u64) -> Read<AheadStream> {
        let mut nodes = self.shard(at.node_id);
        match nodes
            .get_mut(&at.node_id)
            .and_then(|handles| handles.get_mut(&at.handle))
        {
            Some(reads) => reads.read(at.offset, len),
            None => Read::Plain { ended: None },
        }
    }

    pub(crate) fn returning(&self, at: Placement) -> StreamReturn<'_> {
        StreamReturn {
            streams: self,
            at,
            open: None,
        }
    }

    /// A stream given back to a handle whose record is gone ends.
    pub(crate) fn give_back(&self, at: Placement, open: Option<Positioned<AheadStream>>) {
        let mut nodes = self.shard(at.node_id);
        match nodes
            .get_mut(&at.node_id)
            .and_then(|handles| handles.get_mut(&at.handle))
        {
            Some(reads) => drop(reads.back(open)),
            None => drop(open),
        }
    }

    fn end_node(&self, node_id: u64, end: impl Fn(&mut Reads<AheadStream>) -> Option<AheadStream>) {
        let mut nodes = self.shard(node_id);
        for reads in nodes
            .get_mut(&node_id)
            .into_iter()
            .flat_map(HashMap::values_mut)
        {
            drop(end(reads));
        }
    }

    fn shard(&self, node_id: u64) -> MutexGuard<'_, HashMap<u64, Handles>> {
        let shard = usize::try_from(node_id).unwrap_or(usize::MAX) % self.shards.len();
        locked(&self.shards[shard])
    }
}

impl EndsStreams for Streams {
    /// A node named by a reply that is not at hand is not known, so every
    /// stream ends.
    fn end(&self, changes: Changes) {
        match changes {
            Changes::Nothing => {}
            Changes::Node(node_id) => self.end_node(node_id, Reads::end),
            Changes::Bytes {
                node_id,
                offset,
                len,
            } => self.end_node(node_id, |reads| reads.write(offset, len)),
            Changes::NodeNamedByReply(_) | Changes::Everything => {
                for shard in &self.shards {
                    for reads in locked(shard).values_mut().flat_map(HashMap::values_mut) {
                        drop(reads.end());
                    }
                }
            }
        }
    }
}

impl EndsStreams for Client {
    fn end(&self, changes: Changes) {
        self.streams.end(changes);
    }
}

/// The bytes of a stream wait in the socket buffers of the two kernels, and
/// an ended stream gives them back once its reply is drained.
pub(super) async fn end_on_pressure(client: Weak<Client>, memory: Arc<Memory>) {
    let mut pressure = memory.pressure();
    loop {
        pressure.await;
        // Made before the streams end, so that a press meanwhile is not lost.
        pressure = memory.pressure();
        let Some(client) = client.upgrade() else {
            return;
        };
        client.streams.end(Changes::Everything);
    }
}

fn locked<T>(shard: &Mutex<T>) -> MutexGuard<'_, T> {
    shard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Ends the streams that a change reaches when it is made, and again once it
/// is dropped, because a read that started a stream meanwhile may have read
/// the bytes from before the change.
#[must_use]
#[derive(Debug)]
pub(crate) struct EndedForChange<S: Deref<Target: EndsStreams>> {
    streams: S,
    changes: Changes,
}

impl<S: Deref<Target: EndsStreams>> EndedForChange<S> {
    /// A node named by the reply is not known yet, so nothing ends before.
    pub(crate) fn new(streams: S, changes: Changes) -> Self {
        if !matches!(changes, Changes::NodeNamedByReply(_)) {
            streams.end(changes);
        }
        Self { streams, changes }
    }

    pub(crate) fn answered(&mut self, frame: &[u8]) {
        if let Changes::NodeNamedByReply(named) = self.changes {
            self.changes = named(frame).map_or(Changes::Everything, Changes::Node);
        }
    }
}

impl<S: Deref<Target: EndsStreams>> Drop for EndedForChange<S> {
    fn drop(&mut self) {
        self.streams.end(self.changes);
    }
}

/// Gives the stream to the record of its handle once the read that started it
/// or read from it is done, also when an interrupt drops that read.
pub(crate) struct StreamReturn<'a> {
    streams: &'a Streams,
    pub(crate) at: Placement,
    pub(crate) open: Option<Positioned<AheadStream>>,
}

impl Drop for StreamReturn<'_> {
    fn drop(&mut self) {
        self.streams.give_back(self.at, self.open.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(handle: u64, offset: u64) -> Placement {
        Placement {
            node_id: 1,
            handle,
            offset,
        }
    }

    #[test]
    fn only_a_handle_the_server_leases_starts_a_stream() {
        let streams = Streams::default();
        let memory = Memory::host();
        streams.opened(&memory, 1, 10, Pages::Uncached);
        streams.opened(&memory, 1, 11, Pages::Kept);
        for handle in [10, 11] {
            assert!(matches!(
                streams.read(at(handle, 0), 8),
                Read::Plain { ended: None }
            ));
        }
        assert!(matches!(
            streams.read(at(10, 8), 8),
            Read::Plain { ended: None }
        ));
        assert!(matches!(streams.read(at(11, 8), 8), Read::Start));
        streams.give_back(at(11, 8), None);

        streams.released(1, 11);
        assert!(
            matches!(streams.read(at(11, 16), 8), Read::Plain { ended: None }),
            "a released handle has no record"
        );
        assert!(streams.shards.iter().all(|shard| locked(shard).is_empty()));
    }

    /// Records `Some` for one node and `None` for every node.
    #[derive(Debug, Default)]
    struct Recorded(Mutex<Vec<Option<u64>>>);

    impl EndsStreams for Recorded {
        fn end(&self, changes: Changes) {
            let ended = match changes {
                Changes::Node(node_id) => Some(node_id),
                Changes::NodeNamedByReply(_) | Changes::Everything => None,
                Changes::Nothing | Changes::Bytes { .. } => return,
            };
            locked(&self.0).push(ended);
        }
    }

    #[test]
    fn a_change_named_by_its_reply_ends_that_node_or_else_every_node() {
        let named: fn(&[u8]) -> Option<u64> = |frame| frame.first().copied().map(u64::from);
        let recorded = Recorded::default();
        let mut answered = EndedForChange::new(&recorded, Changes::NodeNamedByReply(named));
        assert!(locked(&recorded.0).is_empty(), "the node is not known yet");
        answered.answered(&[7]);
        drop(answered);
        assert_eq!(*locked(&recorded.0), [Some(7)]);

        let unanswered = EndedForChange::new(&recorded, Changes::NodeNamedByReply(named));
        drop(unanswered);
        assert_eq!(*locked(&recorded.0), [Some(7), None]);
    }
}

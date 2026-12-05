//! The streams of the handles of a mount ([`voidport_session::ahead`]). A handle
//! has a record once the server leases the file that the handle opens, and a
//! stream ends before anything that could change the bytes in it proceeds.
//!
//! Every request of the client passes [`Streams::sending`] with the
//! [`StreamEvent`] of its body, which is all the streams learn of the rest of
//! the client: the handles that open and release, and the changes that end
//! streams.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use rustix::fs::OFlags;
use voidport_memory::Memory;
use voidport_proto::error::FramingError;
use voidport_proto::message::ResponseBody;
use voidport_proto::ops::dir::{
    LinkRequest, MkdirRequest, MknodRequest, ReaddirplusRequest, RenameRequest, RmdirRequest,
    SymlinkRequest, UnlinkRequest,
};
use voidport_proto::ops::file::{
    CreateRequest, CreateResponse, FlushRequest, FsyncRequest, GetlkRequest, OpenRequest,
    OpenResponse, ReadRequest, ReleaseRequest, SetlkRequest, WriteRequest,
};
use voidport_proto::ops::node::{
    GetattrRequest, LookupRequest, ReadlinkRequest, SetattrRequest, StatfsRequest, setattr_valid,
};
use voidport_proto::ops::recall::{RecalledRequest, RelinquishRequest, RenewRequest};
use voidport_proto::ops::xattr::{
    GetxattrRequest, ListxattrRequest, RemovexattrRequest, SetxattrRequest,
};
use voidport_session::ahead::{Positioned, Read, Reads};

use super::connection::parked::ParkedReply;
use super::{Client, Pages, Placement, reply_value};

/// What a request does to the streams of the handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamEvent {
    Nothing,
    Writes {
        offset: u64,
        len: u64,
    },
    /// Sets the size of the node.
    Resizes,
    Opens {
        truncating: bool,
    },
    Creates {
        truncating: bool,
    },
    Releases {
        handle: u64,
    },
    /// Gives the pages of the node back to the server.
    Recalls,
    /// Gives every lease of the session up.
    Relinquishes,
}

/// The body of a request, which says what the request does to the streams.
pub(super) trait StreamEvents {
    fn stream_event(&self) -> StreamEvent;
}

impl StreamEvents for WriteRequest {
    fn stream_event(&self) -> StreamEvent {
        StreamEvent::Writes {
            offset: self.offset.get(),
            len: u64::from(self.data_len.get()),
        }
    }
}

impl StreamEvents for SetattrRequest {
    fn stream_event(&self) -> StreamEvent {
        if self.valid.get() & setattr_valid::SIZE == 0 {
            StreamEvent::Nothing
        } else {
            StreamEvent::Resizes
        }
    }
}

impl StreamEvents for OpenRequest {
    fn stream_event(&self) -> StreamEvent {
        StreamEvent::Opens {
            truncating: truncates(self.flags.get()),
        }
    }
}

impl StreamEvents for CreateRequest {
    fn stream_event(&self) -> StreamEvent {
        StreamEvent::Creates {
            truncating: truncates(self.flags.get()),
        }
    }
}

impl StreamEvents for ReleaseRequest {
    fn stream_event(&self) -> StreamEvent {
        StreamEvent::Releases {
            handle: self.handle.get(),
        }
    }
}

impl StreamEvents for RecalledRequest {
    fn stream_event(&self) -> StreamEvent {
        StreamEvent::Recalls
    }
}

impl StreamEvents for RelinquishRequest {
    fn stream_event(&self) -> StreamEvent {
        StreamEvent::Relinquishes
    }
}

/// The bodies of the requests that change no byte a stream holds.
macro_rules! change_no_stream {
    ($($body:ty),* $(,)?) => {$(
        impl StreamEvents for $body {
            fn stream_event(&self) -> StreamEvent {
                StreamEvent::Nothing
            }
        }
    )*};
}

change_no_stream!(
    LookupRequest,
    GetattrRequest,
    ReadlinkRequest,
    SymlinkRequest,
    MkdirRequest,
    MknodRequest,
    UnlinkRequest,
    RmdirRequest,
    RenameRequest,
    LinkRequest,
    ReadRequest,
    StatfsRequest,
    FlushRequest,
    FsyncRequest,
    SetxattrRequest,
    GetxattrRequest,
    ListxattrRequest,
    RemovexattrRequest,
    ReaddirplusRequest,
    GetlkRequest,
    SetlkRequest,
    RenewRequest,
);

/// The reads of a handle, and the session that opened the handle.
#[derive(Debug)]
struct Record {
    generation: u64,
    reads: Reads<ParkedReply>,
}

type Handles = HashMap<u64, Record>;

/// The records of the handles, by node, spread over one lock per processor, so
/// that the requests of different nodes rarely take the same lock.
#[derive(Debug)]
pub(crate) struct Streams {
    shards: Box<[Mutex<HashMap<u64, Handles>>]>,
    /// The newest session that opened a handle. Every handle of an older one
    /// died with it.
    newest: Mutex<u64>,
}

/// The streams whose bytes a request may change.
#[derive(Clone, Copy, Debug)]
enum Reach {
    Nothing,
    /// The size of the node, or every byte of it.
    Node(u64),
    Bytes {
        node_id: u64,
        offset: u64,
        len: u64,
    },
    /// The node that a create opened, known only from its reply.
    Created,
    Everything,
}

/// The handle a request opens, which its reply names.
#[derive(Clone, Copy, Debug)]
enum Opens {
    Nothing,
    Node(u64),
    Created,
}

/// A handle that a reply opened.
#[derive(Clone, Copy, Debug)]
struct Opened {
    generation: u64,
    node_id: u64,
    handle: u64,
    pages: Pages,
}

impl Default for Streams {
    fn default() -> Self {
        let shards = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
        Self {
            shards: (0..shards).map(|_| Mutex::default()).collect(),
            newest: Mutex::new(0),
        }
    }
}

impl Streams {
    /// Ends the streams that a request to node `node_id` doing `event` may
    /// change, and removes the record of a handle it releases. The returned
    /// value ends those streams again once it is dropped, after the request is
    /// done, because a read that started a stream meanwhile may have read the
    /// bytes from before the change.
    pub(super) fn sending<'a>(
        &'a self,
        memory: &'a Arc<Memory>,
        node_id: u64,
        event: StreamEvent,
    ) -> Changing<'a> {
        if let StreamEvent::Releases { handle } = event {
            self.released(node_id, handle);
        }
        let (reach, opens) = classify(node_id, event);
        self.end(reach);
        Changing {
            streams: self,
            memory,
            reach,
            opens,
        }
    }

    /// An allocation that fails leaves the handle without a record, and the
    /// reads of that handle are sent as requests of their own.
    fn opened(&self, memory: &Arc<Memory>, at: Opened) {
        if at.pages == Pages::Uncached {
            return;
        }
        self.forget_sessions_before(at.generation);
        let mut nodes = self.shard(at.node_id);
        if memory
            .optional(|attempt| attempt.reserve(&mut *nodes, 1))
            .is_none()
        {
            return;
        }
        let handles = nodes.entry(at.node_id).or_default();
        if memory
            .optional(|attempt| attempt.reserve(handles, 1))
            .is_some()
        {
            let record = Record {
                generation: at.generation,
                reads: Reads::default(),
            };
            if handles.insert(at.handle, record).is_some() {
                tracing::warn!(
                    node_id = at.node_id,
                    handle = at.handle,
                    "a handle was opened again, so the reads ahead of its earlier open end"
                );
            }
        } else if handles.is_empty() {
            drop(nodes.remove(&at.node_id));
        }
    }

    /// The release of a handle does not reach the server once its session has
    /// ended, so the first handle of a later session removes the records of
    /// the handles of every earlier one.
    fn forget_sessions_before(&self, generation: u64) {
        {
            let mut newest = locked(&self.newest);
            if generation <= *newest {
                return;
            }
            *newest = generation;
        }
        for shard in &self.shards {
            let mut nodes = locked(shard);
            for handles in nodes.values_mut() {
                handles.retain(|_, record| record.generation >= generation);
            }
            nodes.retain(|_, handles| !handles.is_empty());
        }
    }

    /// Removes the record of the handle, which ends its stream.
    fn released(&self, node_id: u64, handle: u64) {
        let mut nodes = self.shard(node_id);
        if let Some(handles) = nodes.get_mut(&node_id) {
            drop(handles.remove(&handle));
            if handles.is_empty() {
                drop(nodes.remove(&node_id));
            }
        }
    }

    pub(crate) fn read(&self, at: Placement, len: u64) -> Read<ParkedReply> {
        let mut nodes = self.shard(at.node_id);
        match nodes
            .get_mut(&at.node_id)
            .and_then(|handles| handles.get_mut(&at.handle))
        {
            Some(record) => record.reads.read(at.offset, len),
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
    pub(crate) fn give_back(&self, at: Placement, open: Option<Positioned<ParkedReply>>) {
        let mut nodes = self.shard(at.node_id);
        match nodes
            .get_mut(&at.node_id)
            .and_then(|handles| handles.get_mut(&at.handle))
        {
            Some(record) => drop(record.reads.back(open)),
            None => drop(open),
        }
    }

    /// The node that a create opens is not known before its reply, so nothing
    /// ends for it until then.
    fn end(&self, reach: Reach) {
        match reach {
            Reach::Nothing | Reach::Created => {}
            Reach::Node(node_id) => self.end_node(node_id, Reads::end),
            Reach::Bytes {
                node_id,
                offset,
                len,
            } => self.end_node(node_id, |reads| reads.write(offset, len)),
            Reach::Everything => self.end_every_stream(),
        }
    }

    fn end_every_stream(&self) {
        for shard in &self.shards {
            for record in locked(shard).values_mut().flat_map(HashMap::values_mut) {
                drop(record.reads.end());
            }
        }
    }

    fn end_node(&self, node_id: u64, end: impl Fn(&mut Reads<ParkedReply>) -> Option<ParkedReply>) {
        let mut nodes = self.shard(node_id);
        for record in nodes
            .get_mut(&node_id)
            .into_iter()
            .flat_map(HashMap::values_mut)
        {
            drop(end(&mut record.reads));
        }
    }

    fn shard(&self, node_id: u64) -> MutexGuard<'_, HashMap<u64, Handles>> {
        let shard = usize::try_from(node_id).unwrap_or(usize::MAX) % self.shards.len();
        locked(&self.shards[shard])
    }
}

/// What a request reaches, and the handle it opens.
fn classify(node_id: u64, event: StreamEvent) -> (Reach, Opens) {
    match event {
        StreamEvent::Nothing | StreamEvent::Releases { .. } => (Reach::Nothing, Opens::Nothing),
        StreamEvent::Writes { offset, len } => (
            Reach::Bytes {
                node_id,
                offset,
                len,
            },
            Opens::Nothing,
        ),
        StreamEvent::Resizes | StreamEvent::Recalls => (Reach::Node(node_id), Opens::Nothing),
        StreamEvent::Opens { truncating } => (
            reach_if(truncating, Reach::Node(node_id)),
            Opens::Node(node_id),
        ),
        StreamEvent::Creates { truncating } => {
            (reach_if(truncating, Reach::Created), Opens::Created)
        }
        StreamEvent::Relinquishes => (Reach::Everything, Opens::Nothing),
    }
}

fn reach_if(changes: bool, reach: Reach) -> Reach {
    if changes { reach } else { Reach::Nothing }
}

fn truncates(flags: u32) -> bool {
    OFlags::from_bits_retain(flags).contains(OFlags::TRUNC)
}

/// The streams that a request reaches, which end again once it is dropped.
#[must_use]
#[derive(Debug)]
pub(super) struct Changing<'a> {
    streams: &'a Streams,
    memory: &'a Arc<Memory>,
    reach: Reach,
    opens: Opens,
}

impl Changing<'_> {
    /// Records the handle that the reply opened, on the session of
    /// `generation`, and finds the node that a create opened.
    pub(super) fn answered(&mut self, generation: u64, frame: &[u8]) {
        let opened = match self.opens {
            Opens::Nothing => return,
            Opens::Node(node_id) => opened_by::<OpenResponse>(frame, |body| Opened {
                generation,
                node_id,
                handle: body.handle.get(),
                pages: Pages::of(body.flags.get()),
            }),
            Opens::Created => opened_by::<CreateResponse>(frame, |body| Opened {
                generation,
                node_id: body.entry.node_id.get(),
                handle: body.handle.get(),
                pages: Pages::of(body.flags.get()),
            }),
        };
        if matches!(self.reach, Reach::Created)
            && let Some(opened) = opened
        {
            self.reach = Reach::Node(opened.node_id);
        }
        if let Some(opened) = opened {
            self.streams.opened(self.memory, opened);
        }
    }
}

/// A create whose reply named no node may have truncated any of them.
impl Drop for Changing<'_> {
    fn drop(&mut self) {
        let reach = match self.reach {
            Reach::Created => Reach::Everything,
            reach => reach,
        };
        self.streams.end(reach);
    }
}

/// What a successful reply opened.
fn opened_by<R: ResponseBody>(frame: &[u8], opened: impl FnOnce(&R) -> Opened) -> Option<Opened> {
    reply_value::<R, _, FramingError>(frame, |body, _| Ok(opened(body)))
        .ok()?
        .ok()
}

/// Ends every stream when it is made and again when it is dropped, for a lapse
/// of the window, after which the server may have changed any leased file.
#[must_use]
#[derive(Debug)]
pub(crate) struct WindowLapse(Arc<Streams>);

impl WindowLapse {
    pub(super) fn new(streams: &Arc<Streams>) -> Self {
        streams.end_every_stream();
        Self(Arc::clone(streams))
    }
}

impl Drop for WindowLapse {
    fn drop(&mut self) {
        self.0.end_every_stream();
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
        client.streams.end_every_stream();
    }
}

fn locked<T>(shard: &Mutex<T>) -> MutexGuard<'_, T> {
    shard.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Gives the stream to the record of its handle once the read that started it
/// or read from it is done, also when an interrupt drops that read.
pub(crate) struct StreamReturn<'a> {
    streams: &'a Streams,
    pub(crate) at: Placement,
    pub(crate) open: Option<Positioned<ParkedReply>>,
}

impl Drop for StreamReturn<'_> {
    fn drop(&mut self) {
        self.streams.give_back(self.at, self.open.take());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use voidport_proto::attr::EntryOut;
    use voidport_proto::frame::FrameWriter;
    use voidport_proto::limits::LIMITS;
    use voidport_proto::ops::file::open_flags::{KEEP_CACHE, UNCACHED};
    use zerocopy::FromZeros as _;
    use zerocopy::byteorder::little_endian::{U32, U64};

    use crate::client::ops::release_request;

    const GENERATION: u64 = 1;

    fn reply_frame<R: ResponseBody>(body: &R) -> Vec<u8> {
        let mut buffer = vec![0u8; FrameWriter::response_len::<R>(0)];
        FrameWriter::response(&mut buffer, &LIMITS, 1, body)
            .and_then(FrameWriter::finish)
            .expect("encodable")
            .to_vec()
    }

    fn at(node_id: u64, handle: u64, offset: u64) -> Placement {
        Placement {
            node_id,
            handle,
            offset,
        }
    }

    fn open(streams: &Streams, memory: &Arc<Memory>, node_id: u64, handle: u64, flags: u32) {
        opened_on(streams, memory, GENERATION, at(node_id, handle, 0), flags);
    }

    fn opened_on(
        streams: &Streams,
        memory: &Arc<Memory>,
        generation: u64,
        at: Placement,
        flags: u32,
    ) {
        let request = OpenRequest {
            flags: U32::ZERO,
            reserved: U32::ZERO,
        };
        let reply = OpenResponse {
            handle: U64::new(at.handle),
            flags: U32::new(flags),
            reserved: U32::ZERO,
        };
        let mut changing = streams.sending(memory, at.node_id, request.stream_event());
        changing.answered(generation, &reply_frame(&reply));
    }

    /// Reads twice in sequence, which starts a stream, and gives back none, so
    /// that the next read in sequence starts one again while the reads of the
    /// handle go on.
    fn read_in_sequence(streams: &Streams, node_id: u64, handle: u64) {
        assert!(matches!(
            streams.read(at(node_id, handle, 0), 8),
            Read::Plain { ended: None }
        ));
        assert!(matches!(
            streams.read(at(node_id, handle, 8), 8),
            Read::Start
        ));
        streams.give_back(at(node_id, handle, 8), None);
    }

    /// Whether the read after [`read_in_sequence`] goes on in sequence, which
    /// an end of the reads of the handle stops.
    fn goes_on(streams: &Streams, node_id: u64, handle: u64) -> bool {
        let read = streams.read(at(node_id, handle, 16), 8);
        let started = matches!(read, Read::Start);
        drop(read);
        streams.give_back(at(node_id, handle, 16), None);
        started
    }

    fn create(streams: &Streams, memory: &Arc<Memory>, reply: Option<u64>) {
        let request = CreateRequest {
            flags: U32::new(OFlags::TRUNC.bits()),
            mode: U32::ZERO,
            umask: U32::ZERO,
            name_len: U32::ZERO,
        };
        let mut changing = streams.sending(memory, 1, request.stream_event());
        if let Some(node_id) = reply {
            let mut entry = EntryOut::new_zeroed();
            entry.node_id = U64::new(node_id);
            let reply = CreateResponse {
                entry,
                handle: U64::new(99),
                flags: U32::new(UNCACHED),
                reserved: U32::ZERO,
            };
            changing.answered(GENERATION, &reply_frame(&reply));
        }
    }

    #[test]
    fn only_a_handle_the_server_leases_starts_a_stream() {
        let streams = Streams::default();
        let memory = Memory::host();
        open(&streams, &memory, 1, 10, UNCACHED);
        open(&streams, &memory, 1, 11, KEEP_CACHE);
        for handle in [10, 11] {
            assert!(matches!(
                streams.read(at(1, handle, 0), 8),
                Read::Plain { ended: None }
            ));
        }
        assert!(matches!(
            streams.read(at(1, 10, 8), 8),
            Read::Plain { ended: None }
        ));
        assert!(matches!(streams.read(at(1, 11, 8), 8), Read::Start));
        streams.give_back(at(1, 11, 8), None);

        let release = release_request(11, 0, None, false);
        drop(streams.sending(&memory, 1, release.stream_event()));
        assert!(
            matches!(streams.read(at(1, 11, 16), 8), Read::Plain { ended: None }),
            "a released handle has no record"
        );
        assert!(streams.shards.iter().all(|shard| locked(shard).is_empty()));
    }

    #[test]
    fn a_truncating_create_ends_the_node_its_reply_names_or_else_every_node() {
        let streams = Streams::default();
        let memory = Memory::host();
        for node_id in [7, 8] {
            open(&streams, &memory, node_id, node_id * 10, KEEP_CACHE);
            read_in_sequence(&streams, node_id, node_id * 10);
        }
        create(&streams, &memory, Some(7));
        assert!(!goes_on(&streams, 7, 70), "the created node ends");
        assert!(goes_on(&streams, 8, 80), "another node goes on");

        for node_id in [7, 8] {
            read_in_sequence(&streams, node_id, node_id * 10);
        }
        create(&streams, &memory, None);
        assert!(!goes_on(&streams, 7, 70));
        assert!(
            !goes_on(&streams, 8, 80),
            "a create without a reply ends every node"
        );
    }

    #[test]
    fn only_a_change_of_the_size_ends_the_streams_of_the_node_it_sets() {
        let streams = Streams::default();
        let memory = Memory::host();
        open(&streams, &memory, 7, 70, KEEP_CACHE);
        let setattr = |valid: u32| {
            let mut setattr = SetattrRequest::new_zeroed();
            setattr.valid = U32::new(valid);
            setattr
        };
        read_in_sequence(&streams, 7, 70);
        let mode = setattr(setattr_valid::MODE).stream_event();
        drop(streams.sending(&memory, 7, mode));
        assert!(
            goes_on(&streams, 7, 70),
            "a change of the mode ends nothing"
        );

        read_in_sequence(&streams, 7, 70);
        let size = setattr(setattr_valid::SIZE).stream_event();
        drop(streams.sending(&memory, 7, size));
        assert!(
            !goes_on(&streams, 7, 70),
            "a change of the size ends the reads"
        );
    }

    #[test]
    fn a_relinquish_ends_every_stream() {
        let streams = Streams::default();
        let memory = Memory::host();
        for node_id in [7, 8] {
            open(&streams, &memory, node_id, node_id * 10, KEEP_CACHE);
            read_in_sequence(&streams, node_id, node_id * 10);
        }
        let relinquish = RelinquishRequest {
            reserved: U32::ZERO,
        };
        drop(streams.sending(&memory, 0, relinquish.stream_event()));
        assert!(!goes_on(&streams, 7, 70));
        assert!(!goes_on(&streams, 8, 80));
    }

    #[test]
    fn the_first_handle_of_a_later_session_drops_the_handles_of_the_earlier_ones() {
        let streams = Streams::default();
        let memory = Memory::host();
        open(&streams, &memory, 7, 70, KEEP_CACHE);
        opened_on(&streams, &memory, GENERATION + 1, at(8, 80, 0), KEEP_CACHE);
        read_in_sequence(&streams, 8, 80);
        assert!(
            matches!(streams.read(at(7, 70, 8), 8), Read::Plain { ended: None }),
            "the handle of the ended session has no record"
        );
        assert!(goes_on(&streams, 8, 80));
    }

    #[test]
    fn a_lapse_of_the_window_ends_every_stream_until_it_is_over() {
        let streams = Arc::new(Streams::default());
        let memory = Memory::host();
        open(&streams, &memory, 7, 70, KEEP_CACHE);
        read_in_sequence(&streams, 7, 70);
        let lapse = WindowLapse::new(&streams);
        assert!(!goes_on(&streams, 7, 70));

        read_in_sequence(&streams, 7, 70);
        drop(lapse);
        assert!(
            !goes_on(&streams, 7, 70),
            "the end of the lapse ends them again"
        );
    }
}

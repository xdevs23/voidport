//! A protocol fault is connection loss. An invalid frame, a response id nobody
//! is waiting for, the wrong opcode for an outstanding id, a mid-frame EOF or a
//! status that is not an errno means the byte stream can no longer be trusted,
//! so the connection is marked dead atomically, every caller waiting on it is
//! woken, the socket is shut down, and nothing further is written to it.
//!
//! The reader takes exactly one message at a time: the frame header has no
//! length, so a message is sized by its opcode, its status and the length
//! fields inside its body. The pieces of a streamed reply are not part of the
//! message. The reply to a request whose caller went away is still read to its
//! end, so the connection stays in frame. A reply that goes on past its
//! destination parks, and is read only as other reads take from it
//! ([`parked`]).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{Notify, mpsc, oneshot};
use voidport_linux_limits::LIMITS;
use voidport_memory::{Attempt, Buffer, Failure, Memory, Refused, Reserved};
use voidport_proto::error::FramingError;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{FRAME_HEADER_LEN, Frame, FrameKind, FrameWriter, Parsed};
use voidport_proto::message::{Follows, RequestBody};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::CancelRequest;
use voidport_proto::ops::dir::DirEntryHeader;
use voidport_proto::ops::handshake::{Mutability, Pings};
use voidport_proto::piece::{self, CLOSING_LEN, Closing, ClosingBody, PIECE_LEN_LEN, Stream};
use voidport_session::handshake;
use voidport_session::pool::Pooled;
use voidport_session::replay::{self, Decision, OpenFlags, Sent};
use voidport_session::table::{
    AllocationRefused, ClaimError, INITIAL_SLOTS, InvariantError, Requests, RoutingFault, Slot,
    Ticket,
};
use zerocopy::byteorder::little_endian::U64;

use super::storage::{Grown, retry_with_room};
use super::transport::{ReadHalf, ReadVectored, Stream as Transport, WriteHalf};
use super::{Caller, ConnectError, Death, DirEntry, Entry, Target};

pub(crate) mod parked;

use parked::{ParkedReply, Tap};

/// A request whose connection was lost while its session lives on may be
/// answered from the reply the server kept for it ([`Self::resume`]), streamed
/// into the same destination.
pub(crate) trait Destination: Send {
    fn stream(&self) -> Option<Stream>;

    /// The length is checked against the room left before anything is read, so
    /// no piece is ever copied past the destination.
    fn slot(&mut self, len: u32) -> Result<&mut [u8], FramingError>;

    /// Called again after a refusal, which leaves the destination as it was.
    fn took(&mut self, attempt: &Attempt<'_>, len: usize) -> Result<(), Unread>;

    /// Entries already received are lookups that session counted, so they are
    /// not dropped while it lives.
    fn restartable(&self) -> bool;

    /// Drops what the destination took. Called on a destination that is
    /// [`Destination::restartable`], or after the session of the request ended,
    /// which is owed nothing for what the destination took.
    fn restart(&mut self);

    /// The kept reply begins with the very pieces already received, so dropping
    /// them and taking the whole kept reply is taking only what follows them.
    fn resume(&mut self);

    /// How many bytes the destination takes before it is full.
    fn room(&self) -> u32;

    fn owed(lent: Lent<Self>) -> Owed
    where
        Self: Sized;
}

/// A reply, or a piece of one, that breaks the protocol, or whose copy failed
/// on the memory.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Unread {
    Framing(FramingError),
    Refused,
}

impl From<FramingError> for Unread {
    fn from(fault: FramingError) -> Self {
        Self::Framing(fault)
    }
}

impl From<Refused> for Unread {
    fn from(Refused: Refused) -> Self {
        Self::Refused
    }
}

impl Failure for Unread {
    type Cause = FramingError;

    fn cause(self) -> Result<FramingError, Refused> {
        match self {
            Self::Framing(fault) => Ok(fault),
            Self::Refused => Err(Refused),
        }
    }
}

#[derive(Debug)]
pub struct Nothing;

impl Destination for Nothing {
    fn stream(&self) -> Option<Stream> {
        None
    }

    fn slot(&mut self, len: u32) -> Result<&mut [u8], FramingError> {
        piece::check(len, 0).map(|()| &mut [][..])
    }

    fn took(&mut self, _attempt: &Attempt<'_>, _len: usize) -> Result<(), Unread> {
        Ok(())
    }

    fn restartable(&self) -> bool {
        true
    }

    fn restart(&mut self) {}

    fn resume(&mut self) {}

    fn room(&self) -> u32 {
        0
    }

    fn owed(lent: Lent<Self>) -> Owed {
        Owed::Nothing(lent)
    }
}

#[derive(Debug)]
pub struct Data {
    buffer: Buffer,
    filled: usize,
    start: usize,
}

impl Data {
    #[must_use]
    pub fn new(buffer: Buffer) -> Self {
        Self {
            buffer,
            filled: 0,
            start: 0,
        }
    }

    #[must_use]
    pub fn filled(&self) -> &[u8] {
        &self.buffer[..self.filled]
    }

    #[must_use]
    pub(crate) fn remaining(&self) -> usize {
        self.buffer.len() - self.filled
    }

    pub(crate) fn begin(&mut self) {
        self.start = self.filled;
    }

    /// Gives the room past the bytes received back to the memory, so a read
    /// answered short holds only what it received, and takes no more.
    pub(crate) fn shrink_to_filled(&mut self) {
        self.buffer.truncate(self.filled);
        self.buffer.shrink_to_fit();
    }
}

impl Destination for Data {
    fn stream(&self) -> Option<Stream> {
        Some(Stream::Data)
    }

    fn slot(&mut self, len: u32) -> Result<&mut [u8], FramingError> {
        piece::check(len, self.remaining() as u64)?;
        let end = self.filled + len as usize;
        Ok(&mut self.buffer[self.filled..end])
    }

    fn took(&mut self, _attempt: &Attempt<'_>, len: usize) -> Result<(), Unread> {
        self.filled += len;
        Ok(())
    }

    fn restartable(&self) -> bool {
        true
    }

    fn restart(&mut self) {
        self.filled = self.start;
    }

    fn resume(&mut self) {
        self.filled = self.start;
    }

    fn room(&self) -> u32 {
        u32::try_from(self.remaining()).unwrap_or(u32::MAX)
    }

    fn owed(lent: Lent<Self>) -> Owed {
        Owed::Data(lent)
    }
}

pub trait EntrySink: std::any::Any + Send {
    /// Returns `true` when the sink is full and refuses the entry.
    fn offer(&mut self, entry: &DirEntry) -> bool;
}

/// Every entry counts a lookup on the server, so the destination collects every
/// entry of the reply, and the caller gives back the lookups of the entries the
/// kernel does not take.
pub(crate) struct Entries {
    listed: Vec<DirEntry>,
    /// Entries of a kept reply already received before the connection was lost.
    skip: usize,
    /// Last, so the release of this buffer comes after `listed` is freed.
    piece: Buffer,
}

impl fmt::Debug for Entries {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entries")
            .field("listed", &self.listed.len())
            .finish_non_exhaustive()
    }
}

impl Entries {
    /// Each entry is read into the one piece buffer of this length.
    fn piece_bound() -> u32 {
        Stream::DirEntries
            .piece_bound(&LIMITS)
            .expect("only the data stream has no piece bound")
    }

    pub(crate) fn piece_len() -> usize {
        Self::piece_bound() as usize
    }

    pub(crate) fn new(piece: Buffer) -> Self {
        Self {
            listed: Vec::new(),
            skip: 0,
            piece,
        }
    }

    pub(crate) fn listed(&self) -> &[DirEntry] {
        &self.listed
    }

    /// The nodes of every entry received, one lookup each.
    pub(crate) fn lookups(&self, attempt: &Attempt<'_>) -> Result<Reserved<u64>, Refused> {
        let mut lookups = attempt.reserved(self.listed.len())?;
        lookups.extend(self.listed.iter().map(|listed| listed.entry.node_id));
        Ok(lookups)
    }
}

impl Destination for Entries {
    fn stream(&self) -> Option<Stream> {
        Some(Stream::DirEntries)
    }

    fn slot(&mut self, len: u32) -> Result<&mut [u8], FramingError> {
        piece::check(len, self.piece.len() as u64)?;
        Ok(&mut self.piece[..len as usize])
    }

    fn took(&mut self, attempt: &Attempt<'_>, len: usize) -> Result<(), Unread> {
        let item = piece::entry::<DirEntryHeader>(&self.piece[..len], LIMITS.name_max)?;
        if self.skip > 0 {
            self.skip -= 1;
            return Ok(());
        }
        attempt.reserve(&mut self.listed, 1)?;
        self.listed.push(DirEntry {
            name: attempt.copied(item.tail)?,
            entry: Entry::of(&item.header.entry),
            next_cookie: item.header.next_cookie,
            entry_type: item.header.entry_type()? as u32,
        });
        Ok(())
    }

    fn restartable(&self) -> bool {
        self.listed.is_empty()
    }

    fn restart(&mut self) {
        self.listed.clear();
    }

    fn resume(&mut self) {
        self.skip = self.listed.len();
    }

    fn room(&self) -> u32 {
        Self::piece_bound()
    }

    fn owed(lent: Lent<Self>) -> Owed {
        Owed::Entries(lent)
    }
}

#[derive(Debug)]
pub struct Answer {
    pub frame: Buffer,
    pub tail: Tail,
}

/// What follows the message of an answer.
#[derive(Debug)]
pub enum Tail {
    Nothing,
    Closed(Closing),
    /// The destination is full, and the rest of the reply waits on the
    /// connection.
    Parked(ParkedReply),
}

impl Answer {
    #[must_use]
    pub fn closing(&self) -> Option<Closing> {
        match self.tail {
            Tail::Closed(closing) => Some(closing),
            Tail::Nothing | Tail::Parked(_) => None,
        }
    }
}

/// What a reply does once it has more bytes than its destination takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Overflow {
    /// It is a protocol fault.
    Fault,
    /// The rest of the reply waits on the connection as a stream.
    Park,
}

#[derive(Debug)]
enum Delivery {
    Answered(Answer),
    Buried,
}

/// Whichever of the burial, the answer and the drop comes first wakes the
/// request with its destination. A waiter dropped without a burial, as a reader
/// dropped by a runtime shutting down drops the one it holds, wakes the request
/// exactly as its burial does.
#[derive(Debug)]
struct Waiter {
    owed: Option<Owed>,
    overflow: Overflow,
}

#[derive(Debug)]
pub(crate) struct Lent<D> {
    wake: oneshot::Sender<(D, Delivery)>,
    destination: D,
}

impl<D> Lent<D> {
    fn give_back(self, delivery: Delivery) {
        // A caller that gave up has no receiver, and the destination is dropped
        // with the delivery.
        let _caller_gave_up = self.wake.send((self.destination, delivery));
    }
}

#[derive(Debug)]
pub(crate) enum Owed {
    Data(Lent<Data>),
    Entries(Lent<Entries>),
    Nothing(Lent<Nothing>),
}

impl Owed {
    fn destination(&mut self) -> &mut dyn Destination {
        match self {
            Self::Data(lent) => &mut lent.destination,
            Self::Entries(lent) => &mut lent.destination,
            Self::Nothing(lent) => &mut lent.destination,
        }
    }

    fn give_back(self, delivery: Delivery) {
        match self {
            Self::Data(lent) => lent.give_back(delivery),
            Self::Entries(lent) => lent.give_back(delivery),
            Self::Nothing(lent) => lent.give_back(delivery),
        }
    }
}

impl Waiter {
    fn new<D: Destination>(
        wake: oneshot::Sender<(D, Delivery)>,
        destination: D,
        overflow: Overflow,
    ) -> Self {
        Self {
            owed: Some(D::owed(Lent { wake, destination })),
            overflow,
        }
    }

    fn destination(&mut self) -> Option<&mut dyn Destination> {
        self.owed.as_mut().map(Owed::destination)
    }

    fn bury(mut self) {
        self.deliver(Delivery::Buried);
    }

    fn answer(mut self, frame: Buffer, tail: Tail) {
        self.deliver(Delivery::Answered(Answer { frame, tail }));
    }

    /// Answers with the rest of the reply parked, whose reader is the returned
    /// tap.
    fn park(self, frame: Buffer) -> Arc<Tap> {
        let parked = ParkedReply::new();
        let tap = parked.tap();
        self.answer(frame, Tail::Parked(parked));
        tap
    }

    fn deliver(&mut self, delivery: Delivery) {
        if let Some(owed) = self.owed.take() {
            owed.give_back(delivery);
        }
    }
}

impl Drop for Waiter {
    fn drop(&mut self) {
        self.deliver(Delivery::Buried);
    }
}

#[derive(Debug)]
pub(crate) struct Pending<D> {
    ticket: Ticket,
    sent: Sent,
    woken: oneshot::Receiver<(D, Delivery)>,
}

impl<D> Pending<D> {
    pub(crate) async fn answer(self) -> (D, Result<Answer, Decision>) {
        let (destination, delivery) = self
            .woken
            .await
            .expect("every waiter wakes its request before it goes");
        let outcome = match (self.sent, delivery) {
            (Sent::Written, Delivery::Answered(answer)) => Ok(answer),
            // The write failed and `Connection::bury` woke the waiter, or the
            // waiter was never armed and its drop woke it, or the connection died
            // under a request written whole.
            (_, Delivery::Answered(_) | Delivery::Buried) => Err(self.ticket.decide(self.sent)),
        };
        (destination, outcome)
    }
}

#[derive(Debug)]
pub(crate) enum Notice {
    Message(Buffer),
    Entry(Buffer),
}

#[derive(Debug)]
pub struct Connection {
    /// Monotonic. It tells a death observation whether it describes the session
    /// the mount currently holds or one already replaced.
    generation: u64,
    id: u64,
    pings: Pings,
    /// The single serialization point: every request is written while it is
    /// held, a write's data included.
    send: tokio::sync::Mutex<WriteHalf>,
    socket: OwnedFd,
    state: Mutex<State>,
    /// Unset by default: a connection that does not carry the subscription of
    /// the mount reads and drops what it never asked for.
    notifications: Mutex<Option<mpsc::Sender<Notice>>>,
    /// The forgets written on this connection since the last reply it delivered,
    /// whose fate only the server knows if the connection is lost.
    forgets: Mutex<Vec<Forgotten>>,
    carried: std::sync::atomic::AtomicBool,
    /// Raised when the connection is discarded.
    buried: Notify,
    memory: Arc<Memory>,
}

#[derive(Clone, Copy, Debug)]
pub struct Forget {
    pub caller: Caller,
    pub node_id: u64,
    pub nlookup: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Forgotten {
    pub request_id: u64,
    pub forget: Forget,
}

#[derive(Debug)]
struct State {
    /// A `forget` never appears in it: it expects no reply and holds no slot.
    requests: Table,
    death: Option<Death>,
}

type Table = Requests<Waiter, Storage>;

#[derive(Debug)]
struct Storage(Grown<Slot<Waiter>>);

impl voidport_session::table::Slots<Waiter> for Storage {
    fn slots(&self) -> &[Slot<Waiter>] {
        self.0.cells()
    }
    fn slots_mut(&mut self) -> &mut [Slot<Waiter>] {
        self.0.cells_mut()
    }
}

impl Storage {
    fn grow(&mut self, attempt: &Attempt<'_>, len: usize) -> Result<(), AllocationRefused> {
        self.0.grow(attempt, len, Slot::vacant)
    }
}

/// The slots a request table starts with.
fn vacant_slots(attempt: &Attempt<'_>) -> Result<Reserved<Slot<Waiter>>, Refused> {
    let mut slots = attempt.reserved(INITIAL_SLOTS)?;
    slots.resize_with(INITIAL_SLOTS, Slot::vacant);
    Ok(slots)
}

pub type Replies = ReadHalf;

#[derive(Debug)]
pub struct Established {
    pub connection: Connection,
    pub reader: Replies,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Unsent {
    /// The request table is damaged, and the connection is buried.
    Claim(InvariantError),
    Encode(FramingError),
}

impl Pooled for Connection {
    fn lives(&self) -> bool {
        self.lock().death.is_none()
    }

    fn carried(&self) -> bool {
        self.carried.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn pings(&self) -> Pings {
        self.pings
    }
}

impl Connection {
    /// The handshake is done inline, before the reader task exists, with the same
    /// reader the task uses, so nothing the server sends behind its reply is
    /// taken off the socket here. A completed handshake is the probe of the
    /// reconnect machine, so the caller may install this connection the moment
    /// it is returned.
    pub async fn open(
        target: &Target,
        generation: u64,
        memory: &Arc<Memory>,
    ) -> Result<(Established, Buffer), ConnectError> {
        let namespace = target.namespace.as_bytes();
        let len = handshake::request_len(namespace, &target.subpath);
        let mut buffer = memory.buffer(len, 1).await;
        let hello = handshake::request(
            &mut buffer,
            &LIMITS,
            namespace,
            &target.subpath,
            target.removed_names,
            Mutability::Mutable,
        )?;
        Self::handshake(target, hello, generation, memory, async |token: &[u8]| {
            memory.copied(token).await
        })
        .await
    }

    /// Any refusal of the join means the session has ended.
    pub async fn join(
        target: &Target,
        token: &[u8],
        generation: u64,
        memory: &Arc<Memory>,
    ) -> Result<Established, ConnectError> {
        let len = handshake::join_request_len(token);
        let mut buffer = memory.buffer(len, 1).await;
        let hello = handshake::join_request(&mut buffer, &LIMITS, token)?;
        Self::handshake(target, hello, generation, memory, async |_: &[u8]| {})
            .await
            .map(|(established, ())| established)
    }

    /// `keep` is given the session token that the reply contains. The session
    /// that opens copies it, and a connection that joins saves nothing.
    async fn handshake<T>(
        target: &Target,
        hello: &[u8],
        generation: u64,
        memory: &Arc<Memory>,
        keep: impl AsyncFnOnce(&[u8]) -> T,
    ) -> Result<(Established, T), ConnectError> {
        let endpoint = &target.endpoint;
        let stream =
            Transport::connect(endpoint)
                .await
                .map_err(|source| ConnectError::Connect {
                    endpoint: endpoint.to_string(),
                    source,
                })?;

        let transport = |source: io::Error| ConnectError::Transport {
            endpoint: endpoint.to_string(),
            source,
        };
        let socket = stream.duplicate().map_err(transport)?;
        let (mut reader, mut writer) = stream.split().map_err(transport)?;
        writer.write_all(hello).await.map_err(transport)?;

        let bytes = read_message(memory, &mut reader)
            .await
            .map_err(|error| match error {
                ReadError::Transport(error) => transport(error),
                ReadError::Fault(fault) => ConnectError::Protocol {
                    reason: fault.to_string(),
                },
            })?
            .ok_or_else(|| {
                transport(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the server closed the connection during the handshake",
                ))
            })?;
        // The session core judges the reply, including the version and the flag
        // bits. Only the kernel module mounts a session beneath which nothing
        // changes.
        let accepted = handshake::session(&bytes, &LIMITS, Mutability::Mutable)?;
        let token = keep(accepted.token).await;
        let slots = memory.obtain(vacant_slots).await;

        let connection = Self::over(
            generation,
            accepted.negotiated,
            socket,
            writer,
            Arc::clone(memory),
            slots,
        )
        .map_err(transport)?;
        Ok((Established { connection, reader }, token))
    }

    fn over(
        generation: u64,
        negotiated: handshake::Negotiated,
        socket: OwnedFd,
        writer: WriteHalf,
        memory: Arc<Memory>,
        slots: Reserved<Slot<Waiter>>,
    ) -> io::Result<Self> {
        let requests = Requests::new(Storage(Grown::new(slots, &memory))).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid request storage length",
            )
        })?;
        Ok(Self {
            generation,
            id: negotiated.connection_id,
            pings: negotiated.pings,
            send: tokio::sync::Mutex::new(writer),
            socket,
            state: Mutex::new(State {
                requests,
                death: None,
            }),
            notifications: Mutex::new(None),
            forgets: Mutex::new(Vec::new()),
            carried: std::sync::atomic::AtomicBool::new(false),
            buried: Notify::new(),
            memory,
        })
    }

    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The record parks while the host refuses its room, with the lock let
    /// go.
    pub async fn wrote_forget(&self, forgotten: Forgotten) {
        self.memory
            .obtain(|attempt| {
                let mut forgets = self.forgets.lock().unwrap_or_else(PoisonError::into_inner);
                attempt.reserve(&mut *forgets, 1)?;
                forgets.push(forgotten);
                Ok(())
            })
            .await;
    }

    pub fn take_forgets(&self) -> Vec<Forgotten> {
        std::mem::take(&mut *self.forgets.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The server read every forget written before the request of this reply,
    /// and applied each before it read the next frame.
    fn delivered(&self) {
        self.forgets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
    }

    pub(crate) fn withdraw_forget(&self, request_id: u64) -> bool {
        let mut forgets = self.forgets.lock().unwrap_or_else(PoisonError::into_inner);
        let before = forgets.len();
        forgets.retain(|forgotten| forgotten.request_id != request_id);
        forgets.len() != before
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn death(&self) -> Option<Death> {
        self.lock().death.clone()
    }

    /// A full table reserves its growth under its lock without waiting. A
    /// failed reservation parks with the lock released and then claims again.
    async fn claim(&self, opcode: Opcode, open: OpenFlags) -> Result<Ticket, InvariantError> {
        let claimed = retry_with_room(&self.memory, |attempt| {
            let mut state = self.lock();
            match state
                .requests
                .claim_with(opcode, replay::of(opcode, open), |storage, len| {
                    storage.grow(attempt, len)
                }) {
                Ok(ticket) => Ok(Ok(ticket)),
                Err(ClaimError::Allocation { .. }) => Err(AllocationRefused),
                Err(ClaimError::Invariant(error)) => Ok(Err(error)),
            }
        })
        .await;
        claimed.inspect_err(|InvariantError| {
            self.bury(Death::Local("inconsistent request table".to_owned()));
        })
    }

    /// A claim whose frame cannot be encoded is released. The frame is made
    /// before the claim, so a refusal parks without claiming a request id.
    pub(crate) async fn compose<Q: RequestBody>(
        &self,
        opcode: Opcode,
        open: OpenFlags,
        caller: Caller,
        node_id: u64,
        body: &Q,
        payload: &[u8],
    ) -> Result<(Ticket, Buffer), Unsent> {
        let len = FrameWriter::request_len::<Q>(payload.len());
        let mut frame = self.memory.buffer(len, 1).await;
        let ticket = self.claim(opcode, open).await.map_err(Unsent::Claim)?;
        match write_request(
            &mut frame,
            ticket.request_id(),
            caller,
            node_id,
            body,
            payload,
        ) {
            Ok(()) => Ok((ticket, frame)),
            Err(error) => {
                self.release(ticket);
                Err(Unsent::Encode(error))
            }
        }
    }

    fn release(&self, mut ticket: Ticket) {
        let result = self.lock().requests.abandon(&mut ticket);
        if matches!(
            result,
            Err(voidport_session::table::LifecycleError::Invariant(_))
        ) {
            self.bury(Death::Local("inconsistent request table".to_owned()));
        }
    }

    pub fn take_request_id(&self) -> Result<u64, voidport_session::table::InvariantError> {
        let result = self.lock().requests.take_request_id();
        if result.is_err() {
            self.bury(Death::Local("inconsistent request table".to_owned()));
        }
        result
    }

    pub async fn call<D: Destination>(
        &self,
        ticket: Ticket,
        frame: &[u8],
        data: &[u8],
        destination: D,
    ) -> (D, Result<Answer, Decision>) {
        self.send_request(ticket, frame, data, destination, Overflow::Fault)
            .await
            .answer()
            .await
    }

    /// Once this returns, the connection has the request, with `frame` and
    /// `data`, so its answer can be awaited by a task that outlives both.
    pub(crate) async fn send_request<D: Destination>(
        &self,
        mut ticket: Ticket,
        frame: &[u8],
        data: &[u8],
        destination: D,
        overflow: Overflow,
    ) -> Pending<D> {
        let (wake, woken) = oneshot::channel();
        let waiter = Waiter::new(wake, destination, overflow);
        let sent = self
            .transmit(frame, data, Some((&mut ticket, waiter)))
            .await;
        Pending {
            ticket,
            sent,
            woken,
        }
    }

    pub async fn send(&self, frame: &[u8]) -> Sent {
        self.transmit(frame, &[], None).await
    }

    /// A cancel whose write fails is not sent again: the failed write ended the
    /// connection, and the end of a connection ends the waits of the requests on
    /// it in the server. The frame is made in place, so ending a stream to give
    /// memory back needs none.
    pub async fn cancel(&self, request_id: u64) {
        let Ok(id) = self.take_request_id() else {
            return;
        };
        let body = CancelRequest {
            request_id: U64::new(request_id),
        };
        match FixedFrame::request(id, &Caller::default().request_head(0), &body) {
            Ok(frame) => match self.send(&frame).await {
                Sent::Written => {}
                Sent::Queued => tracing::debug!(request_id, "a cancel was not sent"),
            },
            Err(error) => tracing::error!(%error, "a cancel could not be encoded"),
        }
    }

    /// Registration happens under the writer lock, so a reply can never arrive
    /// before the waiter that is owed it is in the table.
    ///
    /// A request is [`Sent::Written`] exactly when `write_all` reported the
    /// whole of it and its data onto the socket. Anything else, a connection
    /// already dead or a write that failed part-way, is [`Sent::Queued`],
    /// because the death path shuts the socket down and the server never
    /// dispatches a frame it did not receive whole. A write whose data stopped
    /// part-way may have placed the pieces that arrived, so a write is classed
    /// once-only and is not sent again when its answer is lost.
    async fn transmit(
        &self,
        frame: &[u8],
        data: &[u8],
        waiter: Option<(&mut Ticket, Waiter)>,
    ) -> Sent {
        let mut stream = self.send.lock().await;
        {
            let mut state = self.lock();
            if state.death.is_some() {
                if let Some((ticket, _)) = waiter {
                    let _moot_on_a_dead_connection = state.requests.abandon(ticket);
                }
                return Sent::Queued;
            }
            if let Some((ticket, waiter)) = waiter
                && state.requests.arm(ticket, || waiter).is_err()
            {
                drop(state);
                self.bury(Death::Local(
                    "a request lost its claim before transmission".to_owned(),
                ));
                return Sent::Queued;
            }
        }
        self.carried
            .store(true, std::sync::atomic::Ordering::SeqCst);
        // A death recorded while this write is in flight shuts the socket down
        // underneath it, so the write fails here instead of putting a frame on a
        // dead connection.
        let written = match stream.write_all(frame).await {
            Ok(()) => stream.write_all(data).await,
            Err(error) => Err(error),
        };
        if let Err(error) = written {
            self.bury(Death::Transport(format!("the connection failed: {error}")));
            return Sent::Queued;
        }
        Sent::Written
    }

    pub fn poison(&self, fault: FramingError) {
        self.bury(Death::Protocol(Fault::Framing(fault).to_string()));
    }

    /// The shutdown goes through the duplicate descriptor, not the writer half,
    /// so it never waits for whoever holds the writer and aborts that write if
    /// one is in flight. It happens first, so by the time any other thread can
    /// observe the death the socket is already gone: a caller that passed its
    /// liveness check a moment earlier gets an error instead of putting a frame
    /// on a connection the client has given up on.
    pub fn bury(&self, death: Death) {
        // ENOTCONN is the normal answer for a peer that has already gone.
        let _peer_already_gone = rustix::net::shutdown(&self.socket, rustix::net::Shutdown::Both);
        let mut state = self.lock();
        if state.death.is_none() {
            tracing::debug!(generation = self.generation, %death, "the data connection ended");
            state.death = Some(death);
        }
        state.requests.bury(Waiter::bury);
        drop(state);
        self.buried.notify_waiters();
    }

    /// Every check here is a framing check, and the caller does the typed one.
    /// Anything wrong at this level means the stream can no longer be trusted,
    /// so it is reported as a fault, not as the error of this request.
    fn waiter_for(&self, frame: &Frame<'_>) -> Result<Waiter, Fault> {
        let request_id = frame.request_id();
        let raw_opcode = frame.raw_opcode();
        // The core matches the reply to its request and checks the opcode it
        // echoes, because the table knows which opcode that id was sent under.
        // The opcode is raw, so one this client cannot name still mismatches.
        // Ids are handed out in order, so the id retired here is not claimed
        // again while the pieces of this reply are still arriving.
        let answer = self.lock().requests.answer(request_id, raw_opcode);
        answer.route(request_id, raw_opcode).map_err(|failure| {
            if let Some(waiter) = failure.wake {
                waiter.bury();
            }
            Fault::Routing(failure.fault)
        })
    }

    /// Installed by the mount before the reader task starts, so that no
    /// notification of this connection is missed.
    pub fn route_notifications(&self, sink: mpsc::Sender<Notice>) {
        *self
            .notifications
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(sink);
    }

    fn notification_sink(&self) -> Option<mpsc::Sender<Notice>> {
        self.notifications
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .filter(|sink| !sink.is_closed())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `first_reply` runs when the connection delivers its first reply.
pub async fn read_replies<R: ReadVectored>(
    connection: std::sync::Arc<Connection>,
    mut reader: R,
    first_reply: impl FnOnce(),
) -> Death {
    let memory = &connection.memory;
    let mut entry = held_entry(memory).await;
    let mut discarded = memory.buffer(rustix::param::page_size(), 1).await;
    let mut first_reply = Some(first_reply);
    let mut replied = || {
        if let Some(first_reply) = first_reply.take() {
            first_reply();
        }
    };
    let death = loop {
        let read = read_one(
            &connection,
            &mut reader,
            &mut entry,
            &mut discarded,
            &mut replied,
        );
        match read.await {
            Ok(true) => {}
            Ok(false) => break Death::Transport("the server closed the connection".to_owned()),
            Err(ReadError::Fault(fault)) => break Death::Protocol(fault.to_string()),
            Err(ReadError::Transport(error)) => {
                break Death::Transport(format!("the connection failed: {error}"));
            }
        }
    };
    connection.bury(death.clone());
    death
}

/// Made once, with the reader, so reading an entry into it allocates nothing.
/// Handing the entry on makes one owned copy per notice, because the
/// notification channel takes owned values.
async fn held_entry(memory: &Arc<Memory>) -> Buffer {
    memory.buffer(share_entry_bound() as usize, 1).await
}

fn share_entry_bound() -> u32 {
    Stream::ShareEntries
        .piece_bound(&LIMITS)
        .expect("only the data stream has no piece bound")
}

/// `discarded` receives the bytes of a stream that ended before they were
/// read. `replied` runs when the frame read is the reply to a request.
async fn read_one<R: ReadVectored>(
    connection: &Connection,
    reader: &mut R,
    entry: &mut [u8],
    discarded: &mut [u8],
    replied: &mut impl FnMut(),
) -> Result<bool, ReadError> {
    let memory = &connection.memory;
    let Some(bytes) = read_message(memory, reader).await? else {
        return Ok(false);
    };
    let frame = Frame::parse(&bytes, &LIMITS).map_err(Fault::Framing)?;
    match frame.kind() {
        FrameKind::Response => {}
        // A notification answers nothing, so it wakes no waiter and retires no
        // id. Without a subscription listening it is read to its end and
        // dropped, since there is nothing to skip it by without a length in the
        // header. The reader reads nothing more until the subscription has room
        // for it.
        FrameKind::Notification => {
            let follows = frame.follows();
            let sink = hand_on(connection.notification_sink(), Notice::Message(bytes)).await;
            match follows {
                Follows::Pieces(Stream::ShareEntries) => {
                    read_entries(memory, reader, entry, sink).await?;
                }
                Follows::Pieces(_) => return Err(Fault::Unrequested.into()),
                Follows::Nothing | Follows::Data(_) => {}
            }
            return Ok(true);
        }
        FrameKind::Request => return Err(Fault::RequestFromServer.into()),
    }
    let request_id = frame.request_id();
    let follows = frame.follows();
    let mut waiter = connection.waiter_for(&frame)?;
    // The waiter wakes its request before the caller gives the connection back
    // for the next request and its forgets.
    connection.delivered();
    replied();
    let tail = match follows {
        Follows::Pieces(stream) => {
            let overflow = waiter.overflow;
            let streamed = match waiter.destination() {
                Some(destination) if destination.stream() == Some(stream) => {
                    stream_into(memory, reader, destination, overflow).await
                }
                _ => Err(Fault::Unrequested.into()),
            };
            match streamed {
                Ok(Received::Closed(closing)) => Tail::Closed(closing),
                Ok(Received::Parked { rest }) => {
                    let tap = waiter.park(bytes);
                    return parked::serve(connection, reader, request_id, rest, &tap, discarded)
                        .await;
                }
                Err(error) => {
                    waiter.bury();
                    return Err(error);
                }
            }
        }
        Follows::Nothing | Follows::Data(_) => Tail::Nothing,
    };
    waiter.answer(bytes, tail);
    Ok(true)
}

pub(crate) async fn kept_answer(
    memory: &Arc<Memory>,
    kept: &[u8],
    request_id: u64,
    opcode: Opcode,
    destination: &mut dyn Destination,
) -> Result<Answer, String> {
    let fault = |error: ReadError| match error {
        ReadError::Transport(error) => error.to_string(),
        ReadError::Fault(fault) => fault.to_string(),
    };
    let mut reader = kept;
    let bytes = read_message(memory, &mut reader)
        .await
        .map_err(fault)?
        .ok_or_else(|| "the kept reply is empty".to_owned())?;
    let frame = Frame::parse(&bytes, &LIMITS).map_err(|error| error.to_string())?;
    if frame.kind() != FrameKind::Response
        || frame.request_id() != request_id
        || frame.raw_opcode() != opcode.as_u16()
    {
        return Err(format!(
            "the kept reply answers request {} of opcode {:#06x}, not request {request_id} of {opcode}",
            frame.request_id(),
            frame.raw_opcode()
        ));
    }
    let tail = match frame.follows() {
        Follows::Pieces(stream) if destination.stream() == Some(stream) => {
            destination.resume();
            match stream_into(memory, &mut reader, destination, Overflow::Fault)
                .await
                .map_err(fault)?
            {
                Received::Closed(closing) => Tail::Closed(closing),
                Received::Parked { .. } => return Err(Fault::Unrequested.to_string()),
            }
        }
        Follows::Pieces(_) => return Err(Fault::Unrequested.to_string()),
        Follows::Nothing | Follows::Data(_) => Tail::Nothing,
    };
    if !reader.is_empty() {
        return Err("bytes follow the kept reply".to_owned());
    }
    Ok(Answer { frame: bytes, tail })
}

enum Received {
    Closed(Closing),
    /// The destination is full. `rest` is what is left of the piece read last.
    Parked {
        rest: u32,
    },
}

/// A reply that may park stops where the room of `destination` ends, also
/// inside a piece.
async fn stream_into<R: ReadVectored>(
    memory: &Arc<Memory>,
    reader: &mut R,
    destination: &mut dyn Destination,
    overflow: Overflow,
) -> Result<Received, ReadError> {
    let mut next = None;
    loop {
        let piece = match next.take() {
            Some(piece) => piece,
            None if overflow == Overflow::Park && destination.room() == 0 => {
                return Ok(Received::Parked { rest: 0 });
            }
            None => read_length(reader).await?,
        };
        let len = match piece {
            Piece::Closing(closing) => return Ok(Received::Closed(closing)),
            Piece::Of(len) => len,
        };
        let taken = match overflow {
            Overflow::Park => len.min(destination.room()),
            Overflow::Fault => len,
        };
        let fills = overflow == Overflow::Park && taken == destination.room();
        let slot = destination.slot(taken).map_err(Fault::Framing)?;
        let length = read_piece(reader, slot, fills).await?;
        memory
            .try_obtain(|attempt| destination.took(attempt, taken as usize))
            .await
            .map_err(Fault::Framing)?;
        if let Some(length) = length {
            next = Some(length.finish(reader).await?);
        }
        if taken < len {
            return Ok(Received::Parked { rest: len - taken });
        }
    }
}

/// Reads `piece` whole. A piece that does not fill its buffer is read together
/// with as much of the next length as the last call returns. That length is
/// always part of the same reply. A piece that fills its buffer is read alone.
/// A full buffer returns without waiting. The server may not have sent the next
/// length yet.
async fn read_piece<R: ReadVectored>(
    reader: &mut R,
    piece: &mut [u8],
    fills: bool,
) -> Result<Option<Length>, ReadError> {
    if fills {
        fill_whole(reader, piece).await?;
        return Ok(None);
    }
    let mut length = Length::default();
    let mut filled = 0;
    while filled < piece.len() {
        let mut parts = [
            IoSliceMut::new(&mut piece[filled..]),
            IoSliceMut::new(&mut length.bytes),
        ];
        match reader
            .read_vectored(&mut parts)
            .await
            .map_err(ReadError::Transport)?
        {
            0 => return Err(ended_inside_a_message()),
            read => filled += read,
        }
    }
    length.read = filled - piece.len();
    Ok(Some(length))
}

#[derive(Default)]
struct Length {
    bytes: [u8; PIECE_LEN_LEN],
    read: usize,
}

impl Length {
    async fn finish<R: AsyncRead + Unpin>(mut self, reader: &mut R) -> Result<Piece, ReadError> {
        fill_whole(reader, &mut self.bytes[self.read..]).await?;
        next_piece(reader, &self.bytes).await
    }
}

/// An entry is copied only while a subscription takes the entries.
async fn read_entries<R: AsyncRead + Unpin>(
    memory: &Arc<Memory>,
    reader: &mut R,
    entry: &mut [u8],
    mut sink: Option<mpsc::Sender<Notice>>,
) -> Result<(), ReadError> {
    let bound = u64::from(share_entry_bound());
    loop {
        let len = match read_length(reader).await? {
            Piece::Closing(_) => return Ok(()),
            Piece::Of(len) => len,
        };
        piece::check(len, bound).map_err(Fault::Framing)?;
        let read = &mut entry[..len as usize];
        fill_whole(reader, read).await?;
        if sink.is_some() {
            let entry = memory.copied(read).await;
            sink = hand_on(sink, Notice::Entry(entry)).await;
        }
    }
}

/// Waits until the subscription has room for `notice`. Returns the sink while
/// its subscription takes notices, and `None` once it has gone.
async fn hand_on(
    sink: Option<mpsc::Sender<Notice>>,
    notice: Notice,
) -> Option<mpsc::Sender<Notice>> {
    let sink = sink?;
    sink.send(notice).await.ok()?;
    Some(sink)
}

enum Piece {
    Of(u32),
    Closing(Closing),
}

async fn read_length<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Piece, ReadError> {
    Length::default().finish(reader).await
}

async fn next_piece<R: AsyncRead + Unpin>(
    reader: &mut R,
    len: &[u8; PIECE_LEN_LEN],
) -> Result<Piece, ReadError> {
    match piece::read_length(len) {
        0 => {
            let mut body = [0u8; CLOSING_LEN];
            fill_whole(reader, &mut body).await?;
            Ok(Piece::Closing(
                ClosingBody::parse(&body).map_err(Fault::Framing)?,
            ))
        }
        len => Ok(Piece::Of(len)),
    }
}

#[derive(Debug)]
enum ReadError {
    Transport(io::Error),
    Fault(Fault),
}

impl From<Fault> for ReadError {
    fn from(fault: Fault) -> Self {
        Self::Fault(fault)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Framing(FramingError),
    Routing(RoutingFault),
    /// Only responses and notifications may travel in that direction.
    RequestFromServer,
    Unrequested,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the server sent a frame the protocol does not allow: ")?;
        match self {
            Self::Framing(error) => write!(f, "{error}"),
            Self::Routing(error) => write!(f, "{error}"),
            Self::RequestFromServer => f.write_str("a request, which only a client may send"),
            Self::Unrequested => f.write_str("pieces the request made no room for"),
        }
    }
}

/// A stream that ends inside a message is a connection that ended, as it ends
/// when the server stops, and no frame that the protocol forbids.
fn ended_inside_a_message() -> ReadError {
    ReadError::Transport(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the stream ended in the middle of a message",
    ))
}

/// Nothing is allocated before the length of the message is known from its
/// header.
async fn read_message<R: AsyncRead + Unpin>(
    memory: &Arc<Memory>,
    reader: &mut R,
) -> Result<Option<Buffer>, ReadError> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match fill(reader, &mut header).await? {
        Filled::Complete => {}
        Filled::Empty => return Ok(None),
        Filled::Partial => return Err(ended_inside_a_message()),
    }
    let mut bytes = memory.buffer_from(&header, message_len(&header)?, 1).await;
    let mut have = header.len();
    while have < bytes.len() {
        fill_whole(reader, &mut bytes[have..]).await?;
        have = bytes.len();
        let len = message_len(&bytes)?;
        if len > have {
            bytes = memory.buffer_from(&bytes, len, 1).await;
        }
    }
    Ok(Some(bytes))
}

/// The length of the message that begins with `prefix`, as far as `prefix`
/// determines it.
fn message_len(prefix: &[u8]) -> Result<usize, ReadError> {
    match Frame::parse_prefix(prefix, &LIMITS).map_err(Fault::Framing)? {
        Parsed::Frame(_) => Ok(prefix.len()),
        Parsed::Need(needed) => Ok(needed),
    }
}

async fn fill_whole<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<(), ReadError> {
    match fill(reader, buffer).await? {
        Filled::Complete => Ok(()),
        Filled::Empty | Filled::Partial => Err(ended_inside_a_message()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filled {
    Complete,
    Empty,
    Partial,
}

async fn fill<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
) -> Result<Filled, ReadError> {
    if buffer.is_empty() {
        return Ok(Filled::Complete);
    }
    let mut filled = 0;
    while filled < buffer.len() {
        let read = reader
            .read(&mut buffer[filled..])
            .await
            .map_err(ReadError::Transport)?;
        if read == 0 {
            return Ok(if filled == 0 {
                Filled::Empty
            } else {
                Filled::Partial
            });
        }
        filled += read;
    }
    Ok(Filled::Complete)
}

/// `frame` is as long as [`FrameWriter::request_len`] returns for `payload`.
fn write_request<Q: RequestBody>(
    frame: &mut Buffer,
    request_id: u64,
    caller: Caller,
    node_id: u64,
    body: &Q,
    payload: &[u8],
) -> Result<(), FramingError> {
    let head = caller.request_head(node_id);
    let mut writer = FrameWriter::request(frame, &LIMITS, request_id, &head, body)?;
    writer.payload(payload)?;
    let len = writer.finish()?.len();
    frame.truncate(len);
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::alloc::Layout;
    use std::sync::Arc;

    use voidport_memory::Memory;
    use voidport_proto::attr::EntryOut;
    use voidport_proto::length::wire_len;
    use voidport_proto::ops::dir::{DirCursor, DirEntryWriter, EntryType, ReaddirplusResponse};
    use voidport_proto::ops::file::ReadResponse;
    use voidport_test_alloc::{Allocations, Refusal, Scope};
    use voidport_test_host::alone_on_a_runtime;
    use voidportd::data::SocketTransport;
    use zerocopy::FromZeros as _;

    use crate::client::ops::{Streamed, settle};
    use crate::tests::ALLOC;

    impl ReadVectored for tokio::io::DuplexStream {}

    impl Data {
        /// The bytes of the memory the buffer holds.
        pub(crate) fn held(&self) -> usize {
            self.buffer.held()
        }
    }

    pub(super) struct CountedReads<R> {
        pub(super) reader: R,
        pub(super) reads: usize,
    }

    impl<R: AsyncRead + Unpin + Send> AsyncRead for CountedReads<R> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            let counted = self.get_mut();
            let read = std::pin::Pin::new(&mut counted.reader).poll_read(context, buffer);
            if read.is_ready() {
                counted.reads += 1;
            }
            read
        }
    }

    impl<R: ReadVectored> ReadVectored for CountedReads<R> {
        async fn read_vectored(&mut self, parts: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
            self.reads += 1;
            self.reader.read_vectored(parts).await
        }
    }

    /// The reads `read_one` makes for a whole reply of `pieces`.
    async fn reads_of<D: Destination + 'static, M: voidport_proto::message::ResponseBody>(
        transport: SocketTransport,
        opcode: Opcode,
        destination: D,
        response: &M,
        pieces: &[Vec<u8>],
    ) -> usize {
        let (client, mut server) = socket_pair(transport);
        let Established { connection, reader } =
            established(client, 1, Pings::Unanswered, Memory::host());
        let connection = Arc::new(connection);
        let (id, call) = request(&connection, &mut server, opcode, destination).await;
        let mut stream = head(id, response);
        for bytes in pieces {
            stream.extend(piece(bytes));
        }
        stream.extend(closing(0, true));
        server.write_all(&stream).await.expect("sent");
        let mut reader = CountedReads { reader, reads: 0 };
        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut || {}
            )
            .await
            .expect("in frame")
        );
        let (_, answered) = call.await.expect("joined");
        drop(answered.expect("answered"));
        reader.reads
    }

    pub(super) async fn assert_one_read_per_piece<P>(
        pieces: &[P],
        count_reads: impl AsyncFn(SocketTransport, &[P]) -> usize,
    ) {
        let transports = SocketTransport::ALL.into_iter().filter(|transport| {
            *transport != SocketTransport::Vsock || voidport_test_host::vsock::preflight()
        });
        for transport in transports {
            let first = count_reads(transport, &pieces[..1]).await;
            let all = count_reads(transport, pieces).await;
            assert_eq!(
                all - first,
                pieces.len() - 1,
                "{transport}: one system call for each piece"
            );
        }
    }

    #[tokio::test]
    async fn each_piece_of_a_listing_reply_takes_one_read() {
        let entries: Vec<Vec<u8>> = (1..=9).map(|node_id| entry(node_id, b"name")).collect();
        assert_one_read_per_piece(&entries, async |transport, pieces| {
            let piece_buffer = Memory::host().buffer(Entries::piece_len(), 1).await;
            let destination = Entries::new(piece_buffer);
            reads_of(
                transport,
                Opcode::Readdirplus,
                destination,
                &ReaddirplusResponse,
                pieces,
            )
            .await
        })
        .await;
    }

    #[tokio::test]
    async fn each_piece_of_a_read_reply_takes_one_read() {
        let pieces: Vec<Vec<u8>> = (0..9u8).map(|at| vec![at; 16]).collect();
        assert_one_read_per_piece(&pieces, async |transport, pieces| {
            let destination = data(1024).await;
            reads_of(transport, Opcode::Read, destination, &ReadResponse, pieces).await
        })
        .await;
    }

    #[tokio::test]
    async fn opening_a_connection_negotiates_pings() {
        use voidport_proto::ops::handshake::{HelloReply, HelloRequest, hello_flags};
        use zerocopy::byteorder::little_endian::U32;

        let path = crate::client::pool::tests::endpoint_path("open-pings");
        let listener = tokio::net::UnixListener::bind(&path).expect("a listener");
        let memory = Memory::host();
        let target = Target {
            endpoint: crate::url::Endpoint::Unix { path: path.clone() },
            namespace: "plain".to_owned(),
            subpath: memory.buffer(0, 1).await,
            removed_names: crate::client::RemovedNames::Ignored,
        };
        let serving = async {
            let (mut stream, _) = listener.accept().await.expect("the mount connects");
            let mut bytes = vec![0u8; FrameWriter::request_len::<HelloRequest>(5)];
            let _read = stream.read_exact(&mut bytes).await.expect("a hello");
            let frame = Frame::parse(&bytes, &LIMITS).expect("a frame");
            let request = frame.request::<HelloRequest>().expect("a hello request");
            assert_eq!(request.body().pings(), Pings::Answered);

            let token = b"t";
            let reply = HelloReply {
                root_node_id: U64::new(handshake::ROOT_NODE_ID),
                protocol_version: U32::new(voidport_proto::PROTOCOL_VERSION),
                flags: U32::new(hello_flags::PING),
                connection_id: U64::new(7),
                token_len: U32::new(1),
                reserved: U32::ZERO,
            };
            let mut bytes = vec![0u8; FrameWriter::response_len::<HelloReply>(token.len())];
            let mut writer = FrameWriter::response(&mut bytes, &LIMITS, frame.request_id(), &reply)
                .expect("encodable");
            writer.payload(token).expect("fits");
            let len = writer.finish().expect("whole").len();
            bytes.truncate(len);
            stream.write_all(&bytes).await.expect("the reply");
        };
        let (opened, ()) = tokio::join!(Connection::open(&target, 1, &memory), serving);
        let (established, _session_token) = opened.expect("the session opens");
        assert_eq!(established.connection.pings(), Pings::Answered);
        let _absent_on_a_fresh_run = std::fs::remove_file(&path);
    }

    pub(crate) fn over_pair(id: u64) -> (Established, tokio::net::UnixStream) {
        over_pair_where(id, Pings::Unanswered)
    }

    /// As [`over_pair`], with `pings` as the negotiated ping answer.
    pub(crate) fn over_pair_where(id: u64, pings: Pings) -> (Established, tokio::net::UnixStream) {
        let (client, server) = tokio::net::UnixStream::pair().expect("a socket pair");
        (
            established(Transport::Unix(client), id, pings, Memory::host()),
            server,
        )
    }

    fn established(stream: Transport, id: u64, pings: Pings, memory: Arc<Memory>) -> Established {
        let socket = stream.duplicate().expect("a duplicate");
        let (reader, writer) = stream.split().expect("two halves");
        let slots = memory.optional(vacant_slots).expect("room for the slots");
        let negotiated = handshake::Negotiated {
            root_node_id: handshake::ROOT_NODE_ID,
            connection_id: id,
            pings,
        };
        let connection =
            Connection::over(1, negotiated, socket, writer, memory, slots).expect("a connection");
        Established { connection, reader }
    }

    /// Returns the client end and the server end.
    pub(super) fn socket_pair(transport: SocketTransport) -> (Transport, Transport) {
        match transport {
            SocketTransport::Tcp => {
                let (client, server) =
                    voidport_test_host::tcp::loopback_pair().expect("a tcp pair");
                let registered = |stream: std::net::TcpStream| {
                    stream.set_nonblocking(true).expect("nonblocking");
                    Transport::Tcp(tokio::net::TcpStream::from_std(stream).expect("registered"))
                };
                (registered(client), registered(server))
            }
            SocketTransport::Unix => {
                let (client, server) = tokio::net::UnixStream::pair().expect("a socket pair");
                (Transport::Unix(client), Transport::Unix(server))
            }
            SocketTransport::Vsock => {
                let (client, server) =
                    voidport_test_host::vsock::loopback_pair().expect("a vsock pair");
                let registered = |stream| {
                    Transport::Vsock(tokio_vsock::VsockStream::new(stream).expect("registered"))
                };
                (registered(client), registered(server))
            }
        }
    }

    fn pair() -> (Arc<Connection>, ReadHalf, tokio::net::UnixStream) {
        pair_with(Memory::host())
    }

    fn pair_with(memory: Arc<Memory>) -> (Arc<Connection>, ReadHalf, tokio::net::UnixStream) {
        let (client, server) = tokio::net::UnixStream::pair().expect("a socket pair");
        let Established { connection, reader } =
            established(Transport::Unix(client), 1, Pings::Unanswered, memory);
        (Arc::new(connection), reader, server)
    }

    /// The memory of a test, and a refusal of one kind of allocation on the
    /// thread of the test that refuses nothing until [`Self::refuse`]. Its
    /// layouts are small ones that the runtime and the test harness ask for
    /// too, so a test that refuses through it runs alone in a child process
    /// of the test binary.
    pub(crate) struct RefusingMemory {
        pub(crate) memory: Arc<Memory>,
        refusal: Refusal,
        refused: Allocations,
    }

    impl RefusingMemory {
        pub(crate) fn bytes(len: usize) -> Self {
            Self::of(Allocations::bytes(len).expect("a length within the address space"))
        }

        pub(crate) fn of(refused: Allocations) -> Self {
            Self::with(ALLOC.refusal(), refused)
        }

        /// Refuses the allocation an empty `Vec<T>` makes for its first
        /// element.
        pub(crate) fn first_growth_of_vec<T>() -> Self {
            let refusal = ALLOC.refusal();
            let refused = refusal
                .first_growth_of_vec::<T>()
                .expect("an element with a size");
            Self::with(refusal, refused)
        }

        /// Refuses the allocation `allocate` makes first on the thread of the
        /// test.
        pub(crate) fn first_of<R>(allocate: impl FnOnce() -> R) -> Self {
            let refusal = ALLOC.refusal();
            let refused = refusal.layout_of(allocate).expect("an allocation");
            Self::with(refusal, Allocations::Exactly(refused))
        }

        fn with(refusal: Refusal, refused: Allocations) -> Self {
            Self {
                memory: Memory::host(),
                refusal,
                refused,
            }
        }

        /// The threads the refusal refuses on, for a thread the test starts.
        pub(crate) fn scope(&self) -> Scope {
            self.refusal.scope()
        }

        /// Waits until the refused allocation parked, and returns how many
        /// allocations of the memory are parked then. The refusal stays in
        /// place, so a test checks the count after [`Self::lift`].
        pub(crate) async fn until_parked(&self) -> usize {
            voidport_test_support::until_parked(&self.memory).await
        }

        pub(crate) fn refuse(&self) {
            self.refusal.refuse(&[self.refused]);
        }

        pub(crate) fn lift(&self) {
            self.refusal.lift();
            self.memory.wake();
        }
    }

    async fn request<D: Destination + 'static>(
        connection: &Arc<Connection>,
        server: &mut (impl AsyncRead + Unpin),
        opcode: Opcode,
        destination: D,
    ) -> (u64, tokio::task::JoinHandle<(D, Result<Answer, Decision>)>) {
        let ticket = connection
            .claim(opcode, OpenFlags::NONE)
            .await
            .expect("a slot");
        let request_id = ticket.request_id();
        let calling = Arc::clone(connection);
        let call = tokio::spawn(async move { calling.call(ticket, b"q", &[], destination).await });
        let _filled = server.read_exact(&mut [0u8; 1]).await.expect("the request");
        (request_id, call)
    }

    pub(crate) fn head<R: voidport_proto::message::ResponseBody>(
        request_id: u64,
        body: &R,
    ) -> Vec<u8> {
        let mut buffer = [0u8; 64];
        FrameWriter::response(&mut buffer, &LIMITS, request_id, body)
            .and_then(FrameWriter::finish)
            .expect("encodable")
            .to_vec()
    }

    pub(crate) fn piece(bytes: &[u8]) -> Vec<u8> {
        let mut out = piece::length(bytes.len()).expect("a length").to_vec();
        out.extend_from_slice(bytes);
        out
    }

    pub(crate) fn closing(status: i32, exhausted: bool) -> Vec<u8> {
        Closing { status, exhausted }.encode().to_vec()
    }

    pub(crate) fn entry(node_id: u64, name: &[u8]) -> Vec<u8> {
        let mut out = EntryOut::new_zeroed();
        out.node_id = zerocopy::byteorder::little_endian::U64::new(node_id);
        let name_len = wire_len(name.len()).expect("a short name");
        let mut cursor = [0; 16];
        cursor[..8].copy_from_slice(&node_id.to_le_bytes());
        let header = DirEntryHeader::new(
            out,
            DirCursor::from_bytes(cursor),
            EntryType::Regular,
            name_len,
        );
        let mut buffer = [0u8; 512];
        let mut writer = DirEntryWriter::new(&mut buffer);
        writer.push(&header, name).expect("fits");
        let len = writer.written();
        buffer[..len].to_vec()
    }

    pub(super) async fn data(len: usize) -> Data {
        Data::new(Memory::host().buffer(len, 1).await)
    }

    #[tokio::test]
    async fn a_read_that_fails_after_its_first_piece_keeps_the_bytes_it_received() {
        let (connection, mut reader, mut server) = pair();
        let (id, call) = request(&connection, &mut server, Opcode::Read, data(8).await).await;
        let mut reply = head(id, &ReadResponse);
        reply.extend(piece(b"abc"));
        reply.extend(closing(-5, false));
        server.write_all(&reply).await.expect("sent");
        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut || {}
            )
            .await
            .expect("in frame")
        );
        let (data, answered) = call.await.expect("joined");
        let answer = answered.expect("answered");
        assert_eq!(data.filled(), b"abc");
        assert_eq!(
            answer.closing(),
            Some(Closing {
                status: -5,
                exhausted: false
            })
        );
    }

    #[tokio::test]
    async fn a_failed_write_hands_the_destination_back() {
        let (connection, _reader, server) = pair();
        // A shutdown ends the socket itself, where a close ends only this
        // descriptor: a process forked meanwhile by another test can keep a
        // copy of it open until it execs, and the write would then succeed.
        server
            .into_std()
            .expect("a std socket")
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down");
        let ticket = connection
            .claim(Opcode::Read, OpenFlags::NONE)
            .await
            .expect("a slot");
        let (data, outcome) = connection.call(ticket, b"q", &[], data(8).await).await;
        let decision = outcome.expect_err("the write failed");
        assert!(
            connection.death().is_some(),
            "the failed write buried the connection"
        );
        assert_eq!(data.remaining(), 8, "the destination comes back");
        assert_eq!(
            decision,
            Decision::Resend,
            "a read that never reached the server is sent again"
        );
    }

    #[tokio::test]
    async fn a_waiter_dropped_without_a_burial_hands_the_destination_back() {
        let (connection, _replies, mut server) = pair();
        let (id, call) = request(&connection, &mut server, Opcode::Read, data(8).await).await;
        // The replies arrive on a stream that stays open, so the reader holds
        // the waiter while it waits for the rest of the reply.
        let (mut far, near) = tokio::io::duplex(64);
        let mut reply = head(id, &ReadResponse);
        reply.extend(piece(b"abc"));
        far.write_all(&reply).await.expect("sent");
        let mut reading = Box::pin(read_replies(Arc::clone(&connection), near, || {}));
        let polled =
            std::future::poll_fn(|cx| std::task::Poll::Ready(reading.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "the reply is not whole");
        assert_eq!(
            connection.lock().requests.outstanding(),
            0,
            "the reader holds the waiter"
        );

        drop(reading);
        let (data, outcome) = call.await.expect("joined");
        let decision = outcome.expect_err("no reply was delivered");
        assert_eq!(data.filled(), b"abc", "with the bytes it received");
        assert_eq!(decision, Decision::Resend);
    }

    #[tokio::test]
    async fn a_piece_longer_than_the_destination_ends_the_connection() {
        let (connection, reader, mut server) = pair();
        let (id, call) = request(&connection, &mut server, Opcode::Read, data(4).await).await;
        let mut reply = head(id, &ReadResponse);
        reply.extend(piece(b"too long"));
        server.write_all(&reply).await.expect("sent");
        let death = read_replies(Arc::clone(&connection), reader, || {}).await;
        assert!(matches!(death, Death::Protocol(_)), "{death:?}");
        let (data, outcome) = call.await.expect("joined");
        assert!(outcome.is_err(), "the connection died");
        assert!(data.filled().is_empty(), "nothing was copied");
    }

    #[tokio::test]
    async fn a_reply_for_a_departed_caller_is_read_to_its_end() {
        let (connection, mut reader, mut server) = pair();
        let (first, departed) =
            request(&connection, &mut server, Opcode::Read, data(8).await).await;
        departed.abort();
        let _aborted = departed.await;
        let (second, call) = request(&connection, &mut server, Opcode::Getattr, Nothing).await;

        let mut stream = head(first, &ReadResponse);
        stream.extend(piece(b"abcd"));
        stream.extend(piece(b"efgh"));
        stream.extend(closing(0, true));
        let mut error = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let refused = FrameWriter::error_response(&mut error, second, Opcode::Getattr, -2)
            .expect("encodable")
            .to_vec();
        stream.extend_from_slice(&refused);
        server.write_all(&stream).await.expect("sent");

        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut || {}
            )
            .await
            .expect("in frame")
        );
        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut || {}
            )
            .await
            .expect("in frame")
        );
        let (Nothing, answered) = call.await.expect("joined");
        let answer = answered.expect("answered");
        assert_eq!(
            answer.frame[..],
            refused,
            "the next reply is delivered whole"
        );
    }

    struct Recording {
        room: usize,
        taken: Vec<u64>,
    }

    impl Recording {
        fn with_room(room: usize) -> Self {
            Self {
                room,
                taken: Vec::new(),
            }
        }
    }

    impl EntrySink for Recording {
        fn offer(&mut self, entry: &DirEntry) -> bool {
            if self.taken.len() == self.room {
                return true;
            }
            self.taken.push(entry.entry.node_id);
            false
        }
    }

    async fn listed(
        pieces: &[Vec<u8>],
        close: Vec<u8>,
    ) -> (Entries, Result<Streamed, rustix::io::Errno>) {
        let (connection, mut reader, mut server) = pair();
        let piece_buffer = Memory::host().buffer(Entries::piece_len(), 1).await;
        let (id, call) = request(
            &connection,
            &mut server,
            Opcode::Readdirplus,
            Entries::new(piece_buffer),
        )
        .await;
        let mut stream = head(id, &ReaddirplusResponse);
        for entry in pieces {
            stream.extend(piece(entry));
        }
        stream.extend(close);
        server.write_all(&stream).await.expect("sent");
        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut || {}
            )
            .await
            .expect("in frame")
        );
        let (entries, answered) = call.await.expect("joined");
        let closing = answered
            .expect("answered")
            .closing()
            .expect("a closing piece");
        let streamed = Streamed {
            exhausted: closing.exhausted,
            failed: (closing.status != 0)
                .then(|| rustix::io::Errno::from_raw_os_error(-closing.status)),
        };
        (entries, Ok(streamed))
    }

    async fn lookups(entries: &Entries) -> Reserved<u64> {
        Memory::host()
            .obtain(|attempt| entries.lookups(attempt))
            .await
    }

    #[tokio::test]
    async fn a_listing_that_fails_partway_gives_every_entry_back() {
        let pieces = [entry(7, b"seven"), entry(8, b"eight")];
        let (entries, streamed) = listed(&pieces, closing(-5, false)).await;
        let lookups = lookups(&entries).await;
        assert_eq!(lookups[..], [7, 8]);
        let mut sink = Recording::with_room(8);
        let settled = settle(&mut sink, &entries, lookups, streamed);
        assert!(sink.taken.is_empty(), "no entry reaches the kernel");
        assert_eq!(settled.give_back(), [7, 8]);
        assert_eq!(settled.outcome, Err(rustix::io::Errno::IO));
        assert!(settled.into_accepted().is_empty());
    }

    #[tokio::test]
    async fn the_exhausted_bit_and_not_a_short_batch_ends_a_listing() {
        let pieces = [entry(1, b"one"), entry(2, b"two"), entry(3, b"three")];
        let (entries, streamed) = listed(&pieces, closing(0, true)).await;
        let mut sink = Recording::with_room(2);
        let settled = settle(&mut sink, &entries, lookups(&entries).await, streamed);
        assert_eq!(sink.taken, vec![1, 2]);
        assert_eq!(settled.give_back(), [3], "the refused entry is given back");
        assert_eq!(settled.outcome, Ok(true));
        assert_eq!(settled.into_accepted()[..], [1, 2]);

        let (entries, streamed) = listed(&pieces[..1], closing(0, false)).await;
        let lookups = lookups(&entries).await;
        let settled = settle(&mut Recording::with_room(8), &entries, lookups, streamed);
        assert_eq!(settled.outcome, Ok(false), "a short batch is not the end");
        assert_eq!(settled.give_back(), &[] as &[u64]);
    }

    #[tokio::test]
    async fn an_unsubscribed_notification_is_read_through() {
        use voidport_proto::ops::share::ShareSnapshotPart;

        let (connection, mut reader, mut server) = pair();
        let (id, call) = request(&connection, &mut server, Opcode::Getattr, Nothing).await;
        let mut buffer = [0u8; 32];
        let mut stream = FrameWriter::notification(&mut buffer, &LIMITS, &ShareSnapshotPart)
            .and_then(FrameWriter::finish)
            .expect("encodable")
            .to_vec();
        stream.extend(piece(&[0u8; 300]));
        stream.extend(closing(0, false));
        let mut error = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let refused = FrameWriter::error_response(&mut error, id, Opcode::Getattr, -2)
            .expect("encodable")
            .to_vec();
        stream.extend_from_slice(&refused);
        server.write_all(&stream).await.expect("sent");
        let delivered = std::cell::Cell::new(0);
        let mut replied = || delivered.set(delivered.get() + 1);
        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut replied
            )
            .await
            .expect("in frame")
        );
        assert_eq!(delivered.get(), 0, "a notification answers no request");
        assert!(
            read_one(
                &connection,
                &mut reader,
                &mut held_entry(&connection.memory).await,
                &mut [0; 64],
                &mut replied
            )
            .await
            .expect("in frame")
        );
        assert_eq!(delivered.get(), 1);
        let (Nothing, answered) = call.await.expect("joined");
        assert_eq!(answered.expect("answered").frame[..], refused);
    }

    #[test]
    fn a_refused_name_copy_parks_the_listing_until_a_wake() {
        alone_on_a_runtime(async || {
            const NAME: &[u8] = b"parked-name";
            let refusals = RefusingMemory::bytes(NAME.len());
            let (connection, reader, mut server) = pair_with(Arc::clone(&refusals.memory));
            let piece_buffer = Memory::host().buffer(Entries::piece_len(), 1).await;
            let destination = Entries::new(piece_buffer);
            let (id, call) =
                request(&connection, &mut server, Opcode::Readdirplus, destination).await;
            let mut stream = head(id, &ReaddirplusResponse);
            stream.extend(piece(&entry(7, NAME)));
            stream.extend(closing(0, true));
            server.write_all(&stream).await.expect("sent");
            let reading = tokio::spawn(read_replies(Arc::clone(&connection), reader, || {}));

            refusals.refuse();
            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the refused allocation parks");
            let (entries, answered) = call.await.expect("joined");
            assert!(answered.is_ok(), "the listing is answered");
            assert_eq!(entries.listed()[0].name[..], *NAME);
            drop(server);
            assert!(matches!(
                reading.await.expect("joined"),
                Death::Transport(_)
            ));
        });
    }

    fn share_entry(path: &[u8]) -> Vec<u8> {
        use voidport_proto::ops::share::{SHARE_KIND_FILE, SHARE_MODE_RW, ShareEntryHeader};
        use zerocopy::IntoBytes as _;

        let path_len = wire_len(path.len()).expect("a short path");
        let header = ShareEntryHeader::new(SHARE_MODE_RW, SHARE_KIND_FILE, path_len);
        let mut out = header.as_bytes().to_vec();
        out.extend_from_slice(path);
        out
    }

    #[tokio::test]
    async fn a_snapshot_part_hands_each_entry_on_as_it_is_read() {
        use voidport_proto::ops::share::ShareSnapshotPart;

        let (connection, reader, mut server) = pair();
        let (sink, mut notices) = mpsc::channel(1);
        connection.route_notifications(sink);
        let reading = tokio::spawn(read_replies(Arc::clone(&connection), reader, || {}));

        let mut buffer = [0u8; 32];
        let part = FrameWriter::notification(&mut buffer, &LIMITS, &ShareSnapshotPart)
            .and_then(FrameWriter::finish)
            .expect("encodable")
            .to_vec();
        let first = share_entry(b"first");
        let mut sent = part.clone();
        sent.extend(piece(&first));
        server.write_all(&sent).await.expect("sent");

        let Some(Notice::Message(message)) = notices.recv().await else {
            panic!("the part's message comes first");
        };
        assert_eq!(message[..], part);
        let Some(Notice::Entry(delivered)) = notices.recv().await else {
            panic!("the first entry is handed on");
        };
        assert_eq!(delivered[..], first);

        let last = share_entry(b"last");
        let mut rest = piece(&last);
        rest.extend(closing(0, false));
        server.write_all(&rest).await.expect("sent");
        let Some(Notice::Entry(delivered)) = notices.recv().await else {
            panic!("the last entry is handed on");
        };
        assert_eq!(delivered[..], last);

        drop(server);
        assert!(matches!(
            reading.await.expect("joined"),
            Death::Transport(_)
        ));
        assert!(notices.try_recv().is_err(), "nothing else was handed on");
    }

    #[tokio::test]
    async fn a_message_is_read_whole_and_no_end_of_the_stream_is_a_fault() {
        let mut error = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let bytes = FrameWriter::error_response(&mut error, 7, Opcode::Getattr, -2)
            .expect("encodable")
            .to_vec();
        let mut two = bytes.clone();
        two.extend_from_slice(&bytes);
        let mut stream = std::io::Cursor::new(two);
        for _ in 0..2 {
            let message = read_message(&Memory::host(), &mut stream)
                .await
                .expect("a whole message")
                .expect("a message");
            assert_eq!(message[..], bytes);
        }
        assert!(
            read_message(&Memory::host(), &mut stream)
                .await
                .expect("a clean close")
                .is_none()
        );
        for cut in [3, bytes.len() - 1] {
            let mut stream = std::io::Cursor::new(bytes[..cut].to_vec());
            assert!(matches!(
                read_message(&Memory::host(), &mut stream).await,
                Err(ReadError::Transport(error)) if error.kind() == io::ErrorKind::UnexpectedEof,
            ));
        }
    }
    #[test]
    fn a_refused_frame_parks_the_reader_until_a_wake() {
        alone_on_a_runtime(async || {
            let mut error = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
            let bytes = FrameWriter::error_response(&mut error, 7, Opcode::Getattr, -2)
                .expect("encodable")
                .to_vec();
            let refusals = RefusingMemory::bytes(bytes.len());
            let reading = tokio::spawn({
                let memory = Arc::clone(&refusals.memory);
                let mut stream = std::io::Cursor::new(bytes.clone());
                async move {
                    let read = read_message(&memory, &mut stream).await;
                    read.expect("a whole message").expect("a message").to_vec()
                }
            });

            refusals.refuse();
            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the refused allocation parks");
            assert_eq!(reading.await.expect("joined"), bytes);
        });
    }

    #[test]
    fn a_refused_record_of_a_forget_parks_until_a_wake() {
        alone_on_a_runtime(async || {
            let refusals = RefusingMemory::first_growth_of_vec::<Forgotten>();
            let (connection, _reader, _server) = pair_with(Arc::clone(&refusals.memory));
            let forget = Forget {
                caller: Caller::default(),
                node_id: 2,
                nlookup: 1,
            };
            let writing = tokio::spawn({
                let connection = Arc::clone(&connection);
                async move {
                    connection
                        .wrote_forget(Forgotten {
                            request_id: 7,
                            forget,
                        })
                        .await;
                }
            });

            refusals.refuse();
            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the refused allocation parks");
            writing.await.expect("joined");
            let forgets = connection.take_forgets();
            assert_eq!(forgets.len(), 1);
            assert_eq!(forgets[0].request_id, 7);
        });
    }

    #[test]
    fn a_refused_request_frame_parks_until_a_wake() {
        use voidport_proto::ops::node::GetattrRequest;

        alone_on_a_runtime(async || {
            let refusals = RefusingMemory::bytes(FrameWriter::request_len::<GetattrRequest>(0));
            let (connection, _reader, _server) = pair_with(Arc::clone(&refusals.memory));
            let composing = tokio::spawn({
                let connection = Arc::clone(&connection);
                async move {
                    let body = GetattrRequest::new_zeroed();
                    let composed = connection
                        .compose(
                            Opcode::Getattr,
                            OpenFlags::NONE,
                            Caller::default(),
                            1,
                            &body,
                            &[],
                        )
                        .await;
                    let (ticket, frame) = composed.expect("composed");
                    let request_id = ticket.request_id();
                    connection.release(ticket);
                    Frame::parse(&frame, &LIMITS).expect("a frame").request_id() == request_id
                }
            });

            refusals.refuse();
            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the refused allocation parks");
            assert!(composing.await.expect("joined"), "the frame carries its id");
        });
    }

    #[test]
    fn a_claim_that_finds_the_table_full_parks_until_a_wake() {
        alone_on_a_runtime(async || {
            let refusals = RefusingMemory::of(Allocations::Exactly(
                Layout::array::<Slot<Waiter>>(2 * INITIAL_SLOTS).expect("a table that fits"),
            ));
            let (connection, _reader, _server) = pair_with(Arc::clone(&refusals.memory));
            let mut held = Vec::new();
            for _ in 0..INITIAL_SLOTS {
                let claimed = connection.claim(Opcode::Getattr, OpenFlags::NONE).await;
                held.push(claimed.expect("a slot"));
            }
            refusals.refuse();
            let claiming = tokio::spawn({
                let connection = Arc::clone(&connection);
                async move { connection.claim(Opcode::Getattr, OpenFlags::NONE).await }
            });

            let parked = refusals.until_parked().await;
            refusals.lift();
            assert_eq!(parked, 1, "the claim parks");
            held.push(claiming.await.expect("joined").expect("a slot"));
            assert_eq!(connection.lock().requests.storage_len(), 2 * INITIAL_SLOTS);
            for ticket in held {
                connection.release(ticket);
            }
        });
    }

    #[test]
    fn a_refused_notice_copy_parks_the_reader_until_a_wake() {
        use voidport_proto::ops::share::ShareSnapshotPart;

        alone_on_a_runtime(async || {
            let entry = share_entry(b"parked/notice");
            let refusals = RefusingMemory::bytes(entry.len());
            let (connection, reader, mut server) = pair_with(Arc::clone(&refusals.memory));
            let (sink, mut notices) = mpsc::channel(1);
            connection.route_notifications(sink);
            let reading = tokio::spawn(read_replies(Arc::clone(&connection), reader, || {}));
            let mut buffer = [0u8; 32];
            let mut sent = FrameWriter::notification(&mut buffer, &LIMITS, &ShareSnapshotPart)
                .and_then(FrameWriter::finish)
                .expect("encodable")
                .to_vec();
            sent.extend(piece(&entry));
            sent.extend(closing(0, false));
            refusals.refuse();
            let written = server.write_all(&sent).await;
            let first = notices.recv().await;
            let parked = refusals.until_parked().await;
            refusals.lift();
            written.expect("sent");
            let Some(Notice::Message(_)) = first else {
                panic!("the part's message comes first");
            };
            assert_eq!(parked, 1, "the entry copy parks");
            let Some(Notice::Entry(delivered)) = notices.recv().await else {
                panic!("the entry is handed on");
            };
            assert_eq!(delivered[..], entry);
            drop(server);
            assert!(matches!(
                reading.await.expect("joined"),
                Death::Transport(_)
            ));
        });
    }

    fn name_removed(name: &[u8]) -> Vec<u8> {
        use voidport_proto::ops::recall::NameRemoved;
        use zerocopy::byteorder::little_endian::U32;

        let body = NameRemoved {
            parent_node_id: U64::new(1),
            name_len: U32::new(wire_len(name.len()).expect("a short name")),
        };
        let mut buffer = [0u8; 64];
        let mut writer = FrameWriter::notification(&mut buffer, &LIMITS, &body).expect("room");
        writer.payload(name).expect("room");
        writer.finish().expect("a frame").to_vec()
    }

    #[tokio::test]
    async fn a_notification_the_subscription_has_no_room_for_holds_back_the_frames_behind_it() {
        let (connection, _replies, mut server) = pair();
        let (sink, mut notices) = mpsc::channel(1);
        connection.route_notifications(sink);
        let (id, call) = request(&connection, &mut server, Opcode::Getattr, Nothing).await;
        let (first, second) = (name_removed(b"first"), name_removed(b"second"));
        let mut error = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
        let refused = FrameWriter::error_response(&mut error, id, Opcode::Getattr, -2)
            .expect("encodable")
            .to_vec();
        let stream = [first.as_slice(), &second, &refused].concat();
        let (mut far, near) = tokio::io::duplex(stream.len());
        far.write_all(&stream).await.expect("sent");
        let mut reading = Box::pin(read_replies(Arc::clone(&connection), near, || {}));
        let mut stalled = async || {
            std::future::poll_fn(|cx| std::task::Poll::Ready(reading.as_mut().poll(cx)))
                .await
                .is_pending()
        };

        assert!(stalled().await, "the second notification waits for room");
        assert_eq!(
            connection.lock().requests.outstanding(),
            1,
            "the reply behind it is unread"
        );
        let Some(Notice::Message(taken)) = notices.recv().await else {
            panic!("the first notification is handed on");
        };
        assert_eq!(taken[..], first);
        assert!(stalled().await, "the reader waits for the next frame");
        let (Nothing, answered) = call.await.expect("joined");
        assert_eq!(answered.expect("answered").frame[..], refused);
        let Some(Notice::Message(taken)) = notices.recv().await else {
            panic!("the second notification is handed on");
        };
        assert_eq!(taken[..], second);
    }
}

use std::fmt;
use std::io::{self, IoSliceMut};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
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
use super::transport::{ReadHalf, ReadVectored, Stream as Transport};
use super::{Caller, ConnectError, Death, DirEntry, Entry, Target};

pub(crate) mod parked;
mod writer;

pub(crate) use writer::{OutboundFrame, Payload};

use parked::{ParkedReply, Tap};

pub(crate) trait Destination: Send {
    fn stream(&self) -> Option<Stream>;

    fn slot(&mut self, len: u32) -> Result<&mut [u8], FramingError>;

    fn took(&mut self, attempt: &Attempt<'_>, len: usize) -> Result<(), Unread>;

    fn restartable(&self) -> bool;

    fn restart(&mut self);

    fn resume(&mut self);

    fn room(&self) -> u32;

    fn owed(lent: Lent<Self>) -> Owed
    where
        Self: Sized;
}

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
    fn offer(&mut self, entry: &DirEntry) -> bool;
}

pub(crate) struct Entries {
    listed: Vec<DirEntry>,
    skip: usize,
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

#[derive(Debug)]
pub enum Tail {
    Nothing,
    Closed(Closing),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Overflow {
    Fault,
    Park,
}

#[derive(Debug)]
enum Delivery {
    Answered(Answer),
    Buried,
}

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
struct Shared {
    generation: u64,
    socket: OwnedFd,
    state: Mutex<State>,
    buried: Notify,
}

impl Shared {
    fn is_dead(&self) -> bool {
        self.lock().death.is_some()
    }

    fn bury(&self, death: Death) {
        if let Err(error) = rustix::net::shutdown(&self.socket, rustix::net::Shutdown::Both) {
            tracing::trace!(%error, "shutting down a data connection socket");
        }
        let mut state = self.lock();
        if state.death.is_none() {
            tracing::debug!(generation = self.generation, %death, "the data connection ended");
            state.death = Some(death);
        }
        drop(state.writer.take());
        state.requests.bury(Waiter::bury);
        drop(state);
        self.buried.notify_waiters();
    }

    fn shutdown_write(&self) {
        if let Err(error) = rustix::net::shutdown(&self.socket, rustix::net::Shutdown::Write) {
            tracing::trace!(
                %error,
                "shutting down the write half of a dropped data connection"
            );
        }
        drop(self.lock().writer.take());
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub struct Connection {
    id: u64,
    pings: Pings,
    shared: Arc<Shared>,
    writer: tokio::task::JoinHandle<()>,
    notifications: Mutex<Option<mpsc::Sender<Notice>>>,
    forgets: Mutex<Vec<Forgotten>>,
    carried: std::sync::atomic::AtomicBool,
    memory: Arc<Memory>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.shared.shutdown_write();
        self.writer.abort();
    }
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
    requests: Table,
    death: Option<Death>,
    writer: Option<mpsc::UnboundedSender<writer::Outbound>>,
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

    fn over<W: AsyncWrite + Unpin + Send + 'static>(
        generation: u64,
        negotiated: handshake::Negotiated,
        socket: OwnedFd,
        writer: W,
        memory: Arc<Memory>,
        slots: Reserved<Slot<Waiter>>,
    ) -> io::Result<Self> {
        let requests = Requests::new(Storage(Grown::new(slots, &memory))).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid request storage length",
            )
        })?;
        let shared = Arc::new(Shared {
            generation,
            socket,
            state: Mutex::new(State {
                requests,
                death: None,
                writer: None,
            }),
            buried: Notify::new(),
        });
        let (sender, writer_task) = writer::spawn(writer, Arc::downgrade(&shared));
        shared.lock().writer = Some(sender);
        Ok(Self {
            id: negotiated.connection_id,
            pings: negotiated.pings,
            shared,
            writer: writer_task,
            notifications: Mutex::new(None),
            forgets: Mutex::new(Vec::new()),
            carried: std::sync::atomic::AtomicBool::new(false),
            memory,
        })
    }

    #[must_use]
    pub fn id(&self) -> u64 {
        self.id
    }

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
        self.shared.generation
    }

    #[must_use]
    pub fn death(&self) -> Option<Death> {
        self.lock().death.clone()
    }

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
        let invariant_failed = {
            let mut state = self.lock();
            abandon_ticket(&mut state.requests, &mut ticket)
        };
        if invariant_failed {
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

    pub(crate) async fn call<D: Destination>(
        &self,
        ticket: Ticket,
        frame: Buffer,
        data: Payload,
        destination: D,
    ) -> (D, Result<Answer, Decision>) {
        self.send_request(ticket, frame, data, destination, Overflow::Fault)
            .await
            .answer()
            .await
    }

    pub(crate) async fn send_request<D: Destination>(
        &self,
        mut ticket: Ticket,
        frame: Buffer,
        data: Payload,
        destination: D,
        overflow: Overflow,
    ) -> Pending<D> {
        let (wake, woken) = oneshot::channel();
        let waiter = Waiter::new(wake, destination, overflow);
        let sent = self
            .transmit(
                OutboundFrame::Buffer(frame),
                data,
                Some((&mut ticket, waiter)),
            )
            .await;
        Pending {
            ticket,
            sent,
            woken,
        }
    }

    pub(crate) async fn send(&self, frame: impl Into<OutboundFrame>) -> Sent {
        self.transmit(frame.into(), Payload::Empty, None).await
    }

    pub async fn cancel(&self, request_id: u64) {
        let Ok(id) = self.take_request_id() else {
            return;
        };
        let body = CancelRequest {
            request_id: U64::new(request_id),
        };
        match FixedFrame::request(id, &Caller::default().request_head(0), &body) {
            Ok(frame) => match self.send(frame).await {
                Sent::Written => {}
                Sent::Queued => tracing::debug!(request_id, "a cancel was not sent"),
            },
            Err(error) => tracing::error!(%error, "a cancel could not be encoded"),
        }
    }

    async fn transmit(
        &self,
        frame: OutboundFrame,
        data: Payload,
        waiter: Option<(&mut Ticket, Waiter)>,
    ) -> Sent {
        let done_rx = {
            let mut state = self.lock();
            if state.death.is_some() || state.writer.is_none() {
                let invariant_failed =
                    waiter.is_some_and(|(ticket, _)| abandon_ticket(&mut state.requests, ticket));
                drop(state);
                if invariant_failed {
                    self.bury(Death::Local("inconsistent request table".to_owned()));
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
            let (done_tx, done_rx) = oneshot::channel();
            let queued = state.writer.as_ref().is_some_and(|writer| {
                writer
                    .send(writer::Outbound {
                        frame,
                        data,
                        done: done_tx,
                    })
                    .is_ok()
            });
            if !queued {
                drop(state.writer.take());
                drop(state);
                self.bury(Death::Transport("the connection writer stopped".to_owned()));
                return Sent::Queued;
            }
            self.carried
                .store(true, std::sync::atomic::Ordering::SeqCst);
            done_rx
        };
        done_rx.await.unwrap_or(Sent::Queued)
    }

    pub fn poison(&self, fault: FramingError) {
        self.bury(Death::Protocol(Fault::Framing(fault).to_string()));
    }

    pub fn bury(&self, death: Death) {
        self.shared.bury(death);
    }

    fn waiter_for(&self, frame: &Frame<'_>) -> Result<Waiter, Fault> {
        let request_id = frame.request_id();
        let raw_opcode = frame.raw_opcode();
        let answer = self.lock().requests.answer(request_id, raw_opcode);
        answer.route(request_id, raw_opcode).map_err(|failure| {
            if let Some(waiter) = failure.wake {
                waiter.bury();
            }
            Fault::Routing(failure.fault)
        })
    }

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
        self.shared.lock()
    }
}

fn abandon_ticket(requests: &mut Table, ticket: &mut Ticket) -> bool {
    match requests.abandon(ticket) {
        Ok(()) => false,
        Err(voidport_session::table::LifecycleError::Invariant(_)) => true,
        Err(error) => {
            tracing::trace!(?error, "abandoning ticket that was no longer claimed");
            false
        }
    }
}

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

async fn held_entry(memory: &Arc<Memory>) -> Buffer {
    memory.buffer(share_entry_bound() as usize, 1).await
}

fn share_entry_bound() -> u32 {
    Stream::ShareEntries
        .piece_bound(&LIMITS)
        .expect("only the data stream has no piece bound")
}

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
    Parked { rest: u32 },
}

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

fn ended_inside_a_message() -> ReadError {
    ReadError::Transport(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the stream ended in the middle of a message",
    ))
}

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

        pub(crate) fn first_growth_of_vec<T>() -> Self {
            let refusal = ALLOC.refusal();
            let refused = refusal
                .first_growth_of_vec::<T>()
                .expect("an element with a size");
            Self::with(refusal, refused)
        }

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

        pub(crate) fn scope(&self) -> Scope {
            self.refusal.scope()
        }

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
        let call = tokio::spawn(async move {
            let frame = calling.memory.copied(b"q").await;
            calling
                .call(ticket, frame, Payload::Empty, destination)
                .await
        });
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
        server
            .into_std()
            .expect("a std socket")
            .shutdown(std::net::Shutdown::Both)
            .expect("shut down");
        let ticket = connection
            .claim(Opcode::Read, OpenFlags::NONE)
            .await
            .expect("a slot");
        let frame = connection.memory.copied(b"q").await;
        let (data, outcome) = connection
            .call(ticket, frame, Payload::Empty, data(8).await)
            .await;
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

    struct ControlledState {
        paused: bool,
        entered: Option<oneshot::Sender<()>>,
        waker: Option<std::task::Waker>,
        written: Vec<u8>,
        slice_counts: Vec<usize>,
        max_per_write: usize,
        fail_after: Option<usize>,
    }

    struct ControlledWriter {
        state: Arc<Mutex<ControlledState>>,
    }

    impl ControlledWriter {
        fn new(
            max_per_write: usize,
            fail_after: Option<usize>,
        ) -> (Self, Arc<Mutex<ControlledState>>, oneshot::Receiver<()>) {
            let (entered_tx, entered_rx) = oneshot::channel();
            let state = Arc::new(Mutex::new(ControlledState {
                paused: true,
                entered: Some(entered_tx),
                waker: None,
                written: Vec::new(),
                slice_counts: Vec::new(),
                max_per_write,
                fail_after,
            }));
            (
                Self {
                    state: Arc::clone(&state),
                },
                state,
                entered_rx,
            )
        }
    }

    impl AsyncWrite for ControlledWriter {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            self.poll_write_vectored(cx, &[io::IoSlice::new(buf)])
        }

        fn poll_write_vectored(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            bufs: &[io::IoSlice<'_>],
        ) -> std::task::Poll<io::Result<usize>> {
            let mut state = self.state.lock().expect("not poisoned");
            if let Some(entered) = state.entered.take()
                && entered.send(()).is_err()
            {
                tracing::trace!("test receiver dropped before writer entered");
            }
            if state.paused {
                state.waker = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
            if let Some(limit) = state.fail_after
                && state.written.len() >= limit
            {
                return std::task::Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
            }
            state.slice_counts.push(bufs.len());
            let mut budget = state.max_per_write;
            if let Some(limit) = state.fail_after {
                budget = budget.min(limit.saturating_sub(state.written.len()));
            }
            let mut wrote = 0usize;
            for slice in bufs {
                if budget == 0 {
                    break;
                }
                let take = slice.len().min(budget);
                state.written.extend_from_slice(&slice[..take]);
                wrote += take;
                budget -= take;
            }
            std::task::Poll::Ready(Ok(wrote))
        }

        fn is_write_vectored(&self) -> bool {
            true
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn connection_over<W: AsyncWrite + Unpin + Send + 'static>(writer: W) -> Arc<Connection> {
        let (client, _server) = tokio::net::UnixStream::pair().expect("a socket pair");
        let socket = Transport::Unix(client).duplicate().expect("a duplicate");
        let memory = Memory::host();
        let slots = memory.optional(vacant_slots).expect("room for slots");
        let negotiated = handshake::Negotiated {
            root_node_id: handshake::ROOT_NODE_ID,
            connection_id: 1,
            pings: Pings::Unanswered,
        };
        Arc::new(
            Connection::over(1, negotiated, socket, writer, memory, slots).expect("a connection"),
        )
    }

    #[tokio::test]
    async fn write_halves_report_vectored_writes() {
        use tokio::io::AsyncWrite as _;

        let transports = SocketTransport::ALL.into_iter().filter(|transport| {
            *transport != SocketTransport::Vsock || voidport_test_host::vsock::preflight()
        });
        for transport in transports {
            let (client, _server) = socket_pair(transport);
            if transport != SocketTransport::Vsock {
                assert!(client.is_write_vectored(), "{transport} stream is vectored");
            }
            let (_reader, writer) = client.split().expect("two halves");
            assert!(
                writer.is_write_vectored(),
                "{transport} write half is vectored"
            );
        }
    }

    #[tokio::test]
    async fn concurrent_calls_and_sends_preserve_boundaries_and_reply_routing() {
        use voidport_proto::ops::file::WriteRequest;
        use zerocopy::byteorder::little_endian::U32;

        let (connection, reader, mut server) = pair();
        let reading = tokio::spawn(read_replies(Arc::clone(&connection), reader, || {}));

        let mut call_handles = Vec::new();
        for index in 0..8u8 {
            let payload =
                Payload::from(connection.memory.copied(&[index.wrapping_add(1); 16]).await);
            let body = WriteRequest {
                handle: U64::new(u64::from(index) + 1),
                offset: U64::ZERO,
                data_len: U32::new(16),
                flags: U32::ZERO,
                write_flags: U32::ZERO,
                reserved: U32::ZERO,
            };
            let (ticket, frame) = connection
                .compose(
                    Opcode::Write,
                    OpenFlags::NONE,
                    Caller::default(),
                    u64::from(index) + 1,
                    &body,
                    &[],
                )
                .await
                .expect("composed");
            let request_id = ticket.request_id();
            let conn = Arc::clone(&connection);
            call_handles.push(tokio::spawn(async move {
                (
                    request_id,
                    conn.call(ticket, frame, payload, Nothing).await.1,
                )
            }));
        }
        let mut send_handles = Vec::new();
        for index in 0..4u64 {
            let conn = Arc::clone(&connection);
            send_handles.push(tokio::spawn(async move {
                let id = conn.take_request_id().expect("a request id");
                let body = CancelRequest {
                    request_id: U64::new(100 + index),
                };
                let frame = FixedFrame::request(id, &Caller::default().request_head(0), &body)
                    .expect("encodable");
                conn.send(frame).await
            }));
        }

        let mut seen_call_ids = Vec::new();
        let mut seen_cancels = 0usize;
        for _ in 0..call_handles.len() + send_handles.len() {
            let message = read_message(&connection.memory, &mut server)
                .await
                .expect("in frame")
                .expect("a request");
            let parsed = Frame::parse(&message, &LIMITS).expect("valid frame");
            match parsed.opcode().expect("known opcode") {
                Opcode::Write => {
                    let request = parsed.request::<WriteRequest>().expect("a write request");
                    let len = usize::try_from(request.body().data_len.get()).expect("fits usize");
                    let byte = u8::try_from(request.body().handle.get()).expect("small handle");
                    let mut received = vec![0u8; len];
                    assert_eq!(server.read_exact(&mut received).await.expect("data"), len);
                    assert_eq!(received, vec![byte; len]);
                    seen_call_ids.push(parsed.request_id());
                }
                Opcode::Cancel => seen_cancels += 1,
                other => panic!("unexpected opcode {other}"),
            }
        }
        assert_eq!(
            (seen_call_ids.len(), seen_cancels),
            (call_handles.len(), send_handles.len())
        );

        for &request_id in seen_call_ids.iter().rev() {
            let mut reply = [0u8; FrameWriter::ERROR_RESPONSE_LEN];
            let encoded = FrameWriter::error_response(
                &mut reply,
                request_id,
                Opcode::Write,
                -i32::try_from(request_id).expect("small id"),
            )
            .expect("encodable");
            server.write_all(encoded).await.expect("replied");
        }

        for handle in send_handles {
            assert_eq!(handle.await.expect("joined"), Sent::Written);
        }
        for handle in call_handles {
            let (request_id, outcome) = handle.await.expect("joined");
            let answer = outcome.expect("answered");
            let parsed = Frame::parse(&answer.frame, &LIMITS).expect("valid reply");
            assert_eq!(parsed.request_id(), request_id);
        }

        drop(server);
        assert!(matches!(
            reading.await.expect("joined"),
            Death::Transport(_)
        ));
    }

    #[tokio::test]
    async fn concurrent_writes_coalesce_into_vectored_batches_and_survive_partial_writes() {
        let (writer, state, entered) = ControlledWriter::new(3, None);
        let connection = connection_over(writer);

        let probe = tokio::spawn({
            let connection = Arc::clone(&connection);
            async move {
                let frame = connection.memory.copied(b"PROBE").await;
                connection.send(frame).await
            }
        });
        entered.await.expect("writer entered poll_write_vectored");

        let payloads: [(&[u8], &[u8]); 4] = [
            (b"HEAD0:", b"data-zero!"),
            (b"HEAD1:", b"data-one!!"),
            (b"HEAD2:", b"data-two!!"),
            (b"HEAD3:", b"data-three"),
        ];
        let mut futures = Vec::new();
        let mut expected = b"PROBE".to_vec();
        for (head, data) in payloads {
            expected.extend_from_slice(head);
            expected.extend_from_slice(data);
            let frame = connection.memory.copied(head).await;
            let data = Payload::from(connection.memory.copied(data).await);
            let ticket = connection
                .claim(Opcode::Write, OpenFlags::NONE)
                .await
                .expect("a slot");
            let mut future =
                Box::pin(connection.send_request(ticket, frame, data, Nothing, Overflow::Fault));
            let first_poll =
                std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await;
            assert!(
                first_poll.is_pending(),
                "queued behind the paused probe write"
            );
            futures.push(future);
        }

        {
            let mut guard = state.lock().expect("not poisoned");
            guard.paused = false;
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
        }

        assert_eq!(probe.await.expect("joined"), Sent::Written);
        for future in futures {
            let pending = future.await;
            assert_eq!(pending.sent, Sent::Written);
        }

        let guard = state.lock().expect("not poisoned");
        assert_eq!(guard.written, expected);
        assert!(
            guard.slice_counts.contains(&8),
            "4 two-slice requests coalesced into one 8-slice writev call: {:?}",
            guard.slice_counts
        );
        assert!(
            guard.slice_counts.len() > 2,
            "3-byte cap forced partial writes across slice boundaries"
        );
    }

    #[tokio::test]
    async fn a_transport_error_mid_batch_buries_the_connection_and_classifies_each_request() {
        let probe_bytes = b"PROBE";
        let req1 = (b"REQ1:".as_slice(), b"12345".as_slice());
        let req2 = (b"REQ2:".as_slice(), b"67890".as_slice());
        let req3 = (b"REQ3:".as_slice(), b"abcde".as_slice());
        let fail_after = probe_bytes.len() + req1.0.len() + req1.1.len() + 4;

        let (writer, state, entered) = ControlledWriter::new(64, Some(fail_after));
        let connection = connection_over(writer);

        let probe = tokio::spawn({
            let connection = Arc::clone(&connection);
            async move {
                let frame = connection.memory.copied(probe_bytes).await;
                connection.send(frame).await
            }
        });
        entered.await.expect("writer entered poll_write_vectored");

        let mut queued = Vec::new();
        for (head, data) in [req1, req2, req3] {
            let frame = connection.memory.copied(head).await;
            let data = Payload::from(connection.memory.copied(data).await);
            let ticket = connection
                .claim(Opcode::Write, OpenFlags::NONE)
                .await
                .expect("a slot");
            let mut future =
                Box::pin(connection.send_request(ticket, frame, data, Nothing, Overflow::Fault));
            let first_poll =
                std::future::poll_fn(|cx| std::task::Poll::Ready(future.as_mut().poll(cx))).await;
            assert!(first_poll.is_pending());
            queued.push(future);
        }

        {
            let mut guard = state.lock().expect("not poisoned");
            guard.paused = false;
            if let Some(waker) = guard.waker.take() {
                waker.wake();
            }
        }

        assert_eq!(probe.await.expect("joined"), Sent::Written);
        let mut iter = queued.into_iter();
        let first = iter.next().expect("first").await;
        let second = iter.next().expect("second").await;
        let third = iter.next().expect("third").await;

        assert!(
            matches!(connection.death(), Some(Death::Transport(_))),
            "failed batched write buried the connection: {:?}",
            connection.death()
        );
        assert_eq!(
            first.sent,
            Sent::Written,
            "every byte of req1 reached the wire before the error"
        );
        assert_eq!(
            second.sent,
            Sent::Queued,
            "req2 was only partially written before the error"
        );
        assert_eq!(
            third.sent,
            Sent::Queued,
            "req3 had zero bytes written before the error"
        );
        assert_eq!(first.answer().await.1.expect_err("buried"), Decision::Fail);
        assert_eq!(
            second.answer().await.1.expect_err("buried"),
            Decision::Resend
        );
        assert_eq!(
            third.answer().await.1.expect_err("buried"),
            Decision::Resend
        );
        let late = connection.memory.copied(b"LATE").await;
        assert_eq!(connection.send(late).await, Sent::Queued);
    }

    #[test]
    fn transmit_sends_owned_payload_and_cancel_without_copying_under_memory_pressure() {
        const DATA_LEN: usize = 4111;
        alone_on_a_runtime(async || {
            let refusals = RefusingMemory::bytes(DATA_LEN);
            let (connection, _reader, mut server) = pair_with(Arc::clone(&refusals.memory));
            let body = voidport_proto::ops::file::WriteRequest {
                handle: U64::new(1),
                offset: U64::ZERO,
                data_len: zerocopy::byteorder::little_endian::U32::new(
                    u32::try_from(DATA_LEN).expect("fits u32"),
                ),
                flags: zerocopy::byteorder::little_endian::U32::ZERO,
                write_flags: zerocopy::byteorder::little_endian::U32::ZERO,
                reserved: zerocopy::byteorder::little_endian::U32::ZERO,
            };
            let (ticket, frame) = connection
                .compose(
                    Opcode::Write,
                    OpenFlags::NONE,
                    Caller::default(),
                    1,
                    &body,
                    &[],
                )
                .await
                .expect("composed");
            let payload = Payload::from(connection.memory.copied(&[0x5au8; DATA_LEN]).await);
            let request_id = ticket.request_id();

            refusals.refuse();
            let pending = connection
                .send_request(ticket, frame, payload, Nothing, Overflow::Fault)
                .await;
            connection.cancel(request_id).await;
            refusals.lift();

            assert_eq!(pending.sent, Sent::Written);
            assert_eq!(refusals.memory.parked(), 0);
            let first = read_message(&connection.memory, &mut server)
                .await
                .expect("in frame")
                .expect("write frame");
            let parsed = Frame::parse(&first, &LIMITS).expect("valid frame");
            assert_eq!(parsed.opcode().expect("known opcode"), Opcode::Write);
            let mut received = vec![0u8; DATA_LEN];
            assert_eq!(
                server.read_exact(&mut received).await.expect("data"),
                DATA_LEN
            );
            assert!(received.iter().all(|&byte| byte == 0x5a));
            let second = read_message(&connection.memory, &mut server)
                .await
                .expect("in frame")
                .expect("cancel frame");
            let parsed = Frame::parse(&second, &LIMITS).expect("valid frame");
            assert_eq!(parsed.opcode().expect("known opcode"), Opcode::Cancel);
        });
    }
}

// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::{new_mutex, Arc, Mutex};
use kernel::types::Opaque;
use voidport_proto::error::FramingError;
use voidport_proto::frame::{
    Frame, FrameHeader, FrameKind, FrameWriter, FRAME_HEADER_LEN, NOTIFICATION_FIXED_LEN_MAX,
};
use voidport_proto::message::{Follows, NotificationBody, RequestBody};
use voidport_proto::opcode::{NotificationOpcode, Opcode};
use voidport_proto::ops::connection::{CancelRequest, OutcomeResponse};
use voidport_proto::ops::dir::{listing_reply_bound, DirEntryHeader};
use voidport_proto::ops::file::SetlkRequest;
use voidport_proto::ops::handshake::Pings;
use voidport_proto::ops::node::ForgetRequest;
use voidport_proto::ops::recall::Recall;
use voidport_proto::piece::{self, Closing, Stream as PieceKind};
use voidport_session::cleanup::{Discharge, Forgot};
use voidport_session::forgets::{self, Count, Recorded};
use voidport_session::handshake::Negotiated;
use voidport_session::replay::{OpenFlags, Replay, Sent};
use voidport_session::table::{
    AllocationRefused, GrowSlots, InvariantError, LifecycleError, Requests, RoutingFault, Slot,
    Slots, Ticket,
};

use zerocopy::byteorder::little_endian::U64;

use crate::aops::FolioPages;
use crate::buffer::Buffer;
use crate::cleanup::{Callerless, Cleanup};
use crate::handshake;
use crate::part::{ended, for_first_bytes, Part, Step};
use crate::stats::{self, Counted, Event, Gauge, Reference};
use crate::virtio::{ChannelWindow, DirectOutcome, Returned};
use crate::wire::{
    encode, read_header, read_piece, read_rest, reply_capacity, request_len, Behind, Caller, Kept,
    Piece, ReadError, ReadFrame, Source, LIMITS,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Death {
    Closed,
    Transport(Error),
    Protocol(Fault),
    Local(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Framing(FramingError),
    Routing(RoutingFault),
    RequestFromServer,
    Unrequested,
    ReplyTooLong {
        declared: usize,
        allowed: usize,
    },
    Link(&'static str),
}

pub(crate) mod ahead;
mod chain;
mod stream;

use ahead::{AheadStream, StreamHandoff};
use chain::ChannelLink;
use stream::StreamLink;

pub(crate) use voidport_session::table::INITIAL_SLOTS;

struct Armed {
    reply: Arc<Reply>,
    opcode: Opcode,
    _requests: Counted,
    _reads: Option<Counted>,
}

impl Armed {
    fn new(reply: Arc<Reply>, opcode: Opcode) -> Self {
        Self {
            reply,
            opcode,
            _requests: Counted::new(Gauge::Requests),
            _reads: matches!(opcode, Opcode::Read).then(|| Counted::new(Gauge::Reads)),
        }
    }

    fn into_reply(self) -> Arc<Reply> {
        self.reply
    }
}

struct Storage {
    slots: KVec<Slot<Armed>>,
}

impl Slots<Armed> for Storage {
    fn slots(&self) -> &[Slot<Armed>] {
        &self.slots
    }

    fn slots_mut(&mut self) -> &mut [Slot<Armed>] {
        &mut self.slots
    }
}

impl GrowSlots<Armed> for Storage {
    fn grow(&mut self, len: usize) -> core::result::Result<(), AllocationRefused> {
        if len <= self.slots.len() {
            return Ok(());
        }
        let old = self.slots.len();
        self.slots
            .reserve(len - old, GFP_KERNEL)
            .map_err(|_| AllocationRefused)?;
        for _ in old..len {
            if self.slots.push(Slot::vacant(), GFP_KERNEL).is_err() {
                self.slots.truncate(old);
                return Err(AllocationRefused);
            }
        }
        Ok(())
    }
}

struct State {
    requests: Requests<Armed, Storage>,
    death: Option<Death>,
    carried: bool,
    forgets: KVVec<Forgotten>,
    owed: Option<Owed>,
    left: Option<Owed>,
    stream: Option<Arc<StreamHandoff>>,
}

impl State {
    fn abandon_claim(&mut self, ticket: &mut Ticket) -> core::result::Result<(), InvariantError> {
        match self.requests.abandon(ticket) {
            Ok(()) | Err(LifecycleError::Armed | LifecycleError::Retired) => Ok(()),
            Err(LifecycleError::Invariant(error)) => Err(error),
        }
    }

    fn arm(&mut self, ticket: &mut Ticket, reply: Arc<Reply>) -> bool {
        let opcode = ticket.opcode();
        self.requests
            .arm(ticket, || Armed::new(reply, opcode))
            .is_ok()
    }
}

#[derive(Clone)]
pub(crate) struct ReadRange {
    pages: ReadPages,
    start: usize,
    at: usize,
    handoff: Option<Arc<StreamHandoff>>,
}

#[derive(Clone)]
pub(crate) enum ReadPages {
    Folio(FolioPages),
    Buffer(Arc<Buffer>),
}

impl ReadRange {
    pub(crate) fn new(pages: ReadPages, start: usize) -> Self {
        Self {
            pages,
            start,
            at: start,
            handoff: None,
        }
    }

    pub(crate) fn reading_ahead(self, handoff: Arc<StreamHandoff>) -> Self {
        Self {
            handoff: Some(handoff),
            ..self
        }
    }

    pub(crate) fn reads_ahead(&self) -> bool {
        self.handoff.is_some()
    }

    pub(crate) fn pages(&self) -> &ReadPages {
        &self.pages
    }

    fn len(&self) -> usize {
        match &self.pages {
            ReadPages::Folio(folio) => folio.len(),
            ReadPages::Buffer(buffer) => buffer.len(),
        }
    }

    pub(crate) fn filled(&self) -> usize {
        self.at - self.start
    }

    pub(crate) fn taken_back(self) -> Self {
        Self {
            at: self.start,
            ..self
        }
    }

    pub(crate) fn remaining(&self) -> u64 {
        (self.len() - self.at) as u64
    }

    fn receive(&mut self, source: &impl Source, len: usize, behind: Behind) -> Result {
        match &mut self.pages {
            ReadPages::Folio(folio) => folio.receive(source, self.at, len, behind),
            ReadPages::Buffer(buffer) => buffer.receive(source, self.at, len, behind),
        }?;
        self.at += len;
        Ok(())
    }

    fn advance(&mut self, len: usize) {
        self.at += len;
    }

    pub(crate) fn parts(&self, visit: &mut dyn FnMut(Part) -> Step) -> Result {
        let rest = self.len() - self.at;
        ended(match &self.pages {
            ReadPages::Folio(folio) => folio.parts(self.at, rest, visit),
            ReadPages::Buffer(buffer) => buffer.parts(self.at, rest, visit),
        })
    }

    fn end_folio_read(self, filled: Filled) {
        if let ReadPages::Folio(folio) = self.pages {
            folio.complete(self.start, self.at, filled.of_read(self.filled()));
        }
    }
}

impl ReadPages {
    pub(crate) fn interrupt(&self) -> Interrupt {
        match self {
            Self::Folio(_) => Interrupt::Any,
            Self::Buffer(_) => Interrupt::Fatal,
        }
    }

    pub(crate) fn left(&self) -> Error {
        match self {
            Self::Folio(_) => crate::session::handed(),
            Self::Buffer(_) => ERESTARTSYS,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum End {
    Closed(Closing),
    Lost,
}

#[derive(Clone, Copy)]
pub(crate) enum Filled {
    Full,
    Ended(End),
}

#[derive(Clone, Copy)]
pub(crate) enum ReadEnd {
    Full,
    EndOfFile,
    Stopped,
    Refused(i32),
    Lost,
}

impl Filled {
    pub(crate) fn of_read(self, filled: usize) -> ReadEnd {
        match self {
            Self::Full => ReadEnd::Full,
            Self::Ended(End::Lost) => ReadEnd::Lost,
            Self::Ended(End::Closed(closing)) => match closing.status {
                0 if closing.exhausted => ReadEnd::EndOfFile,
                status if status != 0 && filled == 0 => ReadEnd::Refused(status),
                _ => ReadEnd::Stopped,
            },
        }
    }
}

pub(crate) enum Pieces {
    None,
    Read(ReadRange),
    Entries {
        buffer: KVVec<u8>,
        limit: usize,
    },
    Drained {
        room: u64,
        handoff: Option<Arc<StreamHandoff>>,
    },
    Bytes {
        buffer: KVVec<u8>,
        limit: usize,
    },
    Failed {
        kind: PieceKind,
        room: u64,
        error: Error,
    },
}

pub(crate) fn reply_area(capacity: usize, pieces: &Pieces) -> usize {
    match pieces {
        Pieces::None | Pieces::Failed { .. } => capacity,
        Pieces::Read(_) | Pieces::Drained { .. } => capacity + piece::stream_len(1, 0),
        Pieces::Entries { limit, .. } => {
            listing_reply_bound(u32::try_from(*limit).unwrap_or(u32::MAX))
        }
        Pieces::Bytes { limit, .. } => capacity + piece::stream_len(1, *limit),
    }
}

fn entries_budget(max_reply: usize) -> Result<u32> {
    let overhead =
        listing_reply_bound(0) + reply_capacity::<OutcomeResponse>(0) + piece::stream_len(1, 0);
    let available = max_reply.checked_sub(overhead).ok_or(EIO)?;
    let entry_header = size_of::<DirEntryHeader>();
    let budget = (available as u128 * entry_header as u128)
        / (entry_header as u128 + piece::PIECE_LEN_LEN as u128);
    let budget = u32::try_from(budget).unwrap_or(u32::MAX);
    if budget == 0 {
        return Err(EIO);
    }
    Ok(budget)
}

impl Pieces {
    fn drained(&self) -> Option<Self> {
        match self {
            Self::Read(range) => Some(Self::Drained {
                room: range.remaining(),
                handoff: range.handoff.clone(),
            }),
            Self::Bytes { buffer, limit } => Some(Self::Drained {
                room: (*limit - buffer.len()) as u64,
                handoff: None,
            }),
            _ => None,
        }
    }

    fn handoff(&self) -> Option<&Arc<StreamHandoff>> {
        match self {
            Self::Read(range) => range.handoff.as_ref(),
            Self::Drained { handoff, .. } => handoff.as_ref(),
            _ => None,
        }
    }

    pub(crate) fn entries(&self) -> &[u8] {
        match self {
            Self::Entries { buffer, .. } => buffer.as_slice(),
            _ => &[],
        }
    }
}

pub(crate) struct Landing {
    pub(crate) frame: KVVec<u8>,
    pub(crate) len: usize,
    pub(crate) pieces: Pieces,
    tail: Tail,
}

enum Tail {
    Unclosed,
    Closed(Closing),
    Streaming {
        stream: AheadStream,
        rest: u32,
    },
}

impl Landing {
    pub(crate) fn new(capacity: usize, pieces: Pieces) -> Result<Self> {
        Ok(Self {
            frame: KVVec::from_elem(0u8, capacity, GFP_KERNEL)?,
            len: 0,
            pieces,
            tail: Tail::Unclosed,
        })
    }

    pub(crate) fn closing(&self) -> Option<Closing> {
        match self.tail {
            Tail::Closed(closing) => Some(closing),
            Tail::Unclosed | Tail::Streaming { .. } => None,
        }
    }

    pub(crate) fn filled(&self) -> Filled {
        match self.tail {
            Tail::Unclosed => Filled::Ended(End::Lost),
            Tail::Closed(closing) => Filled::Ended(End::Closed(closing)),
            Tail::Streaming { .. } => Filled::Full,
        }
    }

    pub(crate) fn has_stream(&self) -> bool {
        matches!(self.tail, Tail::Streaming { .. })
    }

    fn stream_rest(&self) -> Option<(Arc<StreamHandoff>, u32)> {
        match &self.tail {
            Tail::Streaming { stream, rest } => Some((stream.handoff().clone(), *rest)),
            Tail::Unclosed | Tail::Closed(_) => None,
        }
    }

    pub(crate) fn take_stream(&mut self) -> Option<AheadStream> {
        match core::mem::replace(&mut self.tail, Tail::Unclosed) {
            Tail::Streaming { stream, .. } => Some(stream),
            tail => {
                self.tail = tail;
                None
            }
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.frame[..self.len]
    }

    pub(crate) fn error(&self) -> Option<Error> {
        match self.pieces {
            Pieces::Failed { error, .. } => Some(error),
            _ => None,
        }
    }

    fn reply_area(&self) -> usize {
        reply_area(self.frame.len(), &self.pieces)
    }

    pub(crate) fn kept_bound(&self) -> usize {
        match &self.pieces {
            Pieces::Entries { limit, .. } => {
                listing_reply_bound(u32::try_from(*limit).unwrap_or(u32::MAX))
            }
            _ => self.frame.len(),
        }
    }

    pub(crate) fn read_kept(&mut self, kept: &[u8], request_id: u64) -> Result {
        self.len = 0;
        self.tail = Tail::Unclosed;
        match &mut self.pieces {
            Pieces::Entries { buffer, .. } | Pieces::Bytes { buffer, .. } => buffer.clear(),
            Pieces::Read(range) => range.handoff = None,
            Pieces::None | Pieces::Drained { .. } | Pieces::Failed { .. } => {}
        }
        let source = Kept::new(kept);
        let mut header = [0u8; FRAME_HEADER_LEN];
        if !read_header(&source, &mut header).map_err(|_| EIO)? {
            return Err(EIO);
        }
        let head = FrameHeader::parse(&header).map_err(|_| EIO)?;
        if head.kind() != FrameKind::Response || head.request_id.get() != request_id {
            return Err(EIO);
        }
        fill(&source, &header, self, &mut Arrival::Inline).map_err(|_| EIO)?;
        if !source.is_empty() {
            return Err(EIO);
        }
        Ok(())
    }

    fn complete_folio(self) {
        let filled = self.filled();
        if let Pieces::Read(range) = self.pieces {
            range.end_folio_read(filled);
        }
    }
}

pub(crate) type Forgotten = Recorded<Forget>;

#[derive(Clone, Copy)]
pub(crate) struct Forget {
    pub(crate) caller: Caller,
    pub(crate) node_id: u64,
    pub(crate) nlookup: u64,
}

pub(crate) fn record_owed(count: Count, nlookup: u64, by: Discharge) {
    if let Some(by) = count.discharge(by) {
        stats::record(Event::Discharged {
            reference: Reference::Node,
            count: nlookup,
            by,
        });
    }
}

const FORGET_LEN: usize = request_len::<ForgetRequest>(0);
const CANCEL_LEN: usize = request_len::<CancelRequest>(0);

const CALLERLESS_LEN: usize = request_len::<SetlkRequest>(0);

impl Forget {
    fn frame<'a>(&self, request_id: u64, frame: &'a mut [u8; FORGET_LEN]) -> Result<&'a [u8]> {
        let body = ForgetRequest {
            nlookup: U64::new(self.nlookup),
        };
        encode(frame, request_id, self.caller, self.node_id, &body, &[]).map_err(|_| EOVERFLOW)
    }
}

pub(crate) struct Owed {
    pub(crate) request_id: u64,
    pub(crate) opcode: Opcode,
    pub(crate) reply: Arc<Reply>,
}

impl Owed {
    pub(crate) fn end(self) {
        if let Some(Pending::Callerless { completion, .. }) = self.reply.take_unsettled() {
            completion.finish(false);
        }
    }
}

pub(crate) enum Pending {
    Admitting {
        landing: Landing,
        orphan: KBox<Cleanup>,
    },
    Callerless {
        landing: Landing,
        completion: Callerless,
    },
    Other,
}

pub(crate) enum Failed {
    Caller,
    Thread,
}

enum ReplyState {
    Waiting {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Filling {
        abandoned: bool,
        left: Error,
        orphan: Option<KBox<Cleanup>>,
    },
    Delivered {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Failed {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Abandoned {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Unsettled {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Done,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Interrupt {
    Any,
    CancelAndWait,
    Fatal,
}

#[pin_data]
struct Wakeup {
    #[pin]
    completion: Opaque<bindings::completion>,
}

impl Wakeup {
    fn new() -> impl PinInit<Self> {
        pin_init!(Self {
            completion <- Opaque::ffi_init(|slot: *mut bindings::completion| {
                // SAFETY: `slot` is valid storage for an uninitialized completion.
                unsafe { bindings::init_completion(slot) }
            }),
        })
    }

    fn wake(&self) {
        // SAFETY: the completion was initialized by `new`.
        unsafe { bindings::complete(self.completion.get()) };
    }

    fn sleep(&self, interrupt: Interrupt) -> bool {
        let completion = self.completion.get();
        // SAFETY: the completion was initialized by `new`.
        let ended = unsafe {
            match interrupt {
                Interrupt::Any | Interrupt::CancelAndWait => {
                    bindings::wait_for_completion_interruptible(completion)
                }
                Interrupt::Fatal => bindings::wait_for_completion_killable(completion),
            }
        };
        ended != 0
    }
}

// SAFETY: a completion is a counter and a wait queue under its own lock, which
// any task may wake or sleep on.
unsafe impl Send for Wakeup {}
// SAFETY: as above.
unsafe impl Sync for Wakeup {}

struct ReplyInner {
    state: ReplyState,
    cleanup: Option<Callerless>,
}

#[pin_data]
pub(crate) struct Reply {
    #[pin]
    inner: Mutex<ReplyInner>,
    #[pin]
    ready: Wakeup,
    live: Counted,
}

pub(crate) enum Wait {
    Answered {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Lost {
        landing: Landing,
        orphan: Option<KBox<Cleanup>>,
    },
    Interrupted(Error),
}

impl Reply {
    pub(crate) fn new(
        capacity: usize,
        pieces: Pieces,
        orphan: Option<KBox<Cleanup>>,
    ) -> Result<Arc<Self>> {
        let landing = Landing::new(capacity, pieces)?;
        let reply = Arc::pin_init(
            pin_init!(Reply {
                inner <- new_mutex!(ReplyInner {
                    state: ReplyState::Waiting { landing, orphan },
                    cleanup: None,
                }, "voidport::reply"),
                ready <- Wakeup::new(),
                live: Counted::new(Gauge::Replies),
            }),
            GFP_KERNEL,
        )?;
        Ok(reply)
    }

    pub(crate) fn complete_cleanup(&self, completion: Callerless) {
        let previous = self.inner.lock().cleanup.replace(completion);
        drop(previous);
    }

    pub(crate) fn wait(&self, mut interrupt: Interrupt, mut on_cancel: impl FnMut()) -> Wait {
        let mut inner = self.inner.lock();
        loop {
            match &inner.state {
                ReplyState::Delivered { .. } => {
                    if let ReplyState::Delivered { landing, orphan } =
                        core::mem::replace(&mut inner.state, ReplyState::Done)
                    {
                        return Wait::Answered { landing, orphan };
                    }
                }
                ReplyState::Failed { .. } => {
                    if let ReplyState::Failed { landing, orphan } =
                        core::mem::replace(&mut inner.state, ReplyState::Done)
                    {
                        return Wait::Lost { landing, orphan };
                    }
                }
                ReplyState::Waiting { .. } | ReplyState::Filling { .. } => {}
                ReplyState::Abandoned { .. } | ReplyState::Unsettled { .. } | ReplyState::Done => {
                    return Wait::Interrupted(ERESTARTSYS);
                }
            }
            drop(inner);
            let signalled = self.ready.sleep(interrupt);
            inner = self.inner.lock();
            if signalled {
                if interrupt == Interrupt::CancelAndWait
                    && matches!(
                        inner.state,
                        ReplyState::Waiting { .. } | ReplyState::Filling { .. }
                    )
                    && !crate::task::fatal_signal_pending()
                {
                    drop(inner);
                    on_cancel();
                    interrupt = Interrupt::Fatal;
                    inner = self.inner.lock();
                    continue;
                }
                match core::mem::replace(&mut inner.state, ReplyState::Done) {
                    ReplyState::Waiting {
                        mut landing,
                        orphan,
                    } => {
                        if let Some(drained) = landing.pieces.drained() {
                            landing.pieces = drained;
                        }
                        inner.state = ReplyState::Abandoned { landing, orphan };
                        drop(inner);
                        if interrupt == Interrupt::CancelAndWait {
                            on_cancel();
                        }
                        return Wait::Interrupted(ERESTARTSYS);
                    }
                    ReplyState::Filling { left, orphan, .. } => {
                        inner.state = ReplyState::Filling {
                            abandoned: true,
                            left,
                            orphan,
                        };
                        drop(inner);
                        if interrupt == Interrupt::CancelAndWait {
                            on_cancel();
                        }
                        return Wait::Interrupted(left);
                    }
                    arrived => inner.state = arrived,
                }
            }
        }
    }

    pub(crate) fn fail(&self) -> Failed {
        let mut inner = self.inner.lock();
        let unsettled = match core::mem::replace(&mut inner.state, ReplyState::Done) {
            ReplyState::Waiting { landing, orphan } if inner.cleanup.is_some() => {
                ReplyState::Unsettled { landing, orphan }
            }
            ReplyState::Waiting { landing, orphan } => {
                inner.state = ReplyState::Failed { landing, orphan };
                drop(inner);
                self.ready.wake();
                return Failed::Caller;
            }
            ReplyState::Abandoned { landing, orphan } => ReplyState::Unsettled { landing, orphan },
            other => {
                inner.state = other;
                return Failed::Caller;
            }
        };
        inner.state = unsettled;
        Failed::Thread
    }

    pub(crate) fn leave_unsettled(&self, landing: Landing, orphan: Option<KBox<Cleanup>>) {
        self.inner.lock().state = ReplyState::Unsettled { landing, orphan };
    }

    pub(crate) fn take_unsettled(&self) -> Option<Pending> {
        let mut inner = self.inner.lock();
        let (landing, orphan) = match core::mem::replace(&mut inner.state, ReplyState::Done) {
            ReplyState::Unsettled { landing, orphan } => (landing, orphan),
            other => {
                inner.state = other;
                return None;
            }
        };
        Some(match (inner.cleanup.take(), orphan) {
            (Some(completion), _) => Pending::Callerless {
                landing,
                completion,
            },
            (None, Some(orphan)) => Pending::Admitting { landing, orphan },
            (None, None) => Pending::Other,
        })
    }

    pub(crate) fn rearm(&self, landing: Landing, completion: Callerless) {
        let previous = {
            let mut inner = self.inner.lock();
            inner.state = ReplyState::Waiting {
                landing,
                orphan: None,
            };
            inner.cleanup.replace(completion)
        };
        drop(previous);
    }

    pub(crate) fn withdraw_callerless(&self) -> Option<Callerless> {
        self.inner.lock().cleanup.take()
    }

    fn reply_area(&self) -> Result<usize> {
        match &self.inner.lock().state {
            ReplyState::Waiting { landing, .. } => Ok(landing.reply_area()),
            _ => Err(EIO),
        }
    }

    fn begin_fill(&self) -> Option<Landing> {
        let mut inner = self.inner.lock();
        match core::mem::replace(&mut inner.state, ReplyState::Done) {
            ReplyState::Waiting { landing, orphan } => {
                inner.state = ReplyState::Filling {
                    abandoned: false,
                    left: match &landing.pieces {
                        Pieces::Read(range) => range.pages().left(),
                        _ => ERESTARTSYS,
                    },
                    orphan,
                };
                Some(landing)
            }
            ReplyState::Abandoned { landing, orphan } => {
                inner.state = ReplyState::Filling {
                    abandoned: true,
                    left: ERESTARTSYS,
                    orphan,
                };
                Some(landing)
            }
            other => {
                inner.state = other;
                None
            }
        }
    }

    fn validate(&self, bytes: &[u8]) -> core::result::Result<(), FramingError> {
        if let Some(completion) = self.inner.lock().cleanup.as_ref() {
            completion.validate(bytes)?;
        }
        Ok(())
    }

    fn end_fill(&self, landing: Landing) -> Received {
        let mut inner = self.inner.lock();
        let mut finished = None;
        let received = match core::mem::replace(&mut inner.state, ReplyState::Done) {
            ReplyState::Filling {
                abandoned: false,
                orphan,
                ..
            } => {
                if let Some(completion) = inner.cleanup.take() {
                    finished = Some(completion);
                    Received::Callerless(None)
                } else {
                    inner.state = ReplyState::Delivered { landing, orphan };
                    Received::Taken
                }
            }
            ReplyState::Filling {
                abandoned: true,
                orphan,
                ..
            } => {
                stats::record(Event::Orphaned);
                match orphan {
                    Some(mut cleanup) => {
                        cleanup.carry(landing);
                        Received::Callerless(Some(cleanup))
                    }
                    None => {
                        landing.complete_folio();
                        Received::Callerless(None)
                    }
                }
            }
            other => {
                inner.state = other;
                Received::Taken
            }
        };
        drop(inner);
        self.ready.wake();
        if let Some(completion) = finished {
            completion.finish(true);
        }
        received
    }

    fn abort_fill(&self, landing: Option<Landing>) {
        let mut inner = self.inner.lock();
        inner.state = match (landing, core::mem::replace(&mut inner.state, ReplyState::Done)) {
            (
                Some(mut landing),
                ReplyState::Filling {
                    abandoned: true,
                    orphan,
                    ..
                },
            ) => {
                if let Pieces::Read(range) = core::mem::replace(&mut landing.pieces, Pieces::None) {
                    range.end_folio_read(Filled::Ended(End::Lost));
                }
                ReplyState::Abandoned { landing, orphan }
            }
            (
                Some(landing),
                ReplyState::Filling {
                    abandoned: false,
                    orphan,
                    ..
                },
            ) => ReplyState::Waiting { landing, orphan },
            (_, other) => other,
        };
    }
}

pub(crate) enum Received {
    Taken,
    Dropped,
    Notification(KBox<Notification>),
    Callerless(Option<KBox<Cleanup>>),
}

pub(crate) const NOTIFICATION_LEN: usize = {
    let recall = FrameWriter::notification_len::<Recall>(0);
    if recall > NOTIFICATION_FIXED_LEN_MAX {
        recall
    } else {
        NOTIFICATION_FIXED_LEN_MAX
    }
};

pub(crate) struct Notification {
    message: [u8; NOTIFICATION_LEN],
    len: usize,
    opcode: NotificationOpcode,
    generation: u64,
}

impl Notification {
    pub(crate) fn of(
        message: &[u8],
        generation: u64,
    ) -> core::result::Result<Option<Self>, FramingError> {
        let frame = Frame::parse(message, &LIMITS)?;
        let Ok(opcode) = frame.notification_opcode() else {
            return Ok(None);
        };
        let mut copy = [0u8; NOTIFICATION_LEN];
        let len = message.len();
        copy.get_mut(..len)
            .ok_or(FramingError::LengthOverflow)?
            .copy_from_slice(message);
        Ok(Some(Self {
            message: copy,
            len,
            opcode,
            generation,
        }))
    }

    pub(crate) fn opcode(&self) -> NotificationOpcode {
        self.opcode
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn body<M: NotificationBody + Copy>(&self) -> core::result::Result<M, FramingError> {
        let frame = Frame::parse(&self.message[..self.len], &LIMITS)?;
        Ok(*frame.notification::<M>()?.body())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionIdentity {
    generation: u64,
    id: u64,
}

struct Removed {
    request_id: u64,
    opcode: Opcode,
    reply: Arc<Reply>,
    landing: Option<Landing>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transmit {
    Written,
    Dead,
    Cancelled,
    Failed(Error),
}

pub(crate) trait Data {
    fn len(&self) -> usize;

    fn parts(&self, visit: &mut dyn FnMut(Part) -> Step) -> Result;
}

#[derive(Clone, Copy)]
pub(crate) enum PageData<'a> {
    None,
    Write(&'a dyn Data),
    Read(&'a ReadRange),
}

impl PageData<'_> {
    pub(crate) fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Write(data) => data.len(),
            Self::Read(range) => range.remaining() as usize,
        }
    }

    pub(crate) fn parts(&self, visit: &mut dyn FnMut(Part) -> Step) -> Result {
        match self {
            Self::None => Ok(()),
            Self::Write(data) => data.parts(visit),
            Self::Read(range) => range.parts(visit),
        }
    }
}

pub(crate) struct Outbound<'a> {
    pub(crate) frame: &'a [u8],
    pub(crate) reply_len: usize,
    pub(crate) data: PageData<'a>,
    pub(crate) data_len: usize,
}

impl Outbound<'_> {
    fn parts(&self, each: impl FnMut(&Part) -> Result) -> Result {
        for_first_bytes(self.data_len, |visit| self.data.parts(visit), each)
    }
}

#[derive(Clone, Copy)]
enum Ending {
    Abrupt,
    Clean,
}

trait Link: Send + Sync {
    fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<Option<usize>>;

    fn entries_budget(&self, frame_len: usize, max_reply: usize) -> Result<u32>;

    fn transmit(
        &self,
        connection: &Connection,
        ticket: &mut Ticket,
        request: &Outbound<'_>,
        reply: Arc<Reply>,
    ) -> Transmit;

    fn send_callerless(
        &self,
        connection: &Connection,
        ticket: Ticket,
        frame: &[u8],
        reply: Arc<Reply>,
    ) -> Result;

    fn forget(
        &self,
        connection: &Connection,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
    ) -> Result<Forgot>;

    fn cancel(&self, connection: &Connection, request_id: u64);

    fn receive(&self, connection: &Arc<Connection>) -> core::result::Result<Received, Death>;

    fn try_complete(&self, _connection: &Connection, returned: Returned) -> DirectOutcome {
        DirectOutcome::Defer(returned)
    }

    fn drain(&self, connection: &Connection) -> Result;

    fn end(&self, connection: &Connection, ending: Ending, death: Death) -> bool;

    fn wait_for_senders(&self);

    fn abort(&self);

    fn window(&self) -> Option<ChannelWindow> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Claim {
    Dead,
    Allocation,
}

#[derive(Clone)]
pub(crate) struct ClosedConnection(Arc<Connection>);

impl ClosedConnection {
    pub(crate) fn drain(&self) {
        self.0.drain();
    }

    pub(crate) fn abort(&self) {
        self.0.link.abort();
    }
}

#[pin_data]
pub(crate) struct Connection {
    id: u64,
    generation: u64,
    pings: Pings,
    link: Arc<dyn Link>,
    #[pin]
    state: Mutex<State>,
    live: Counted,
}

impl Connection {
    pub(crate) fn new(
        link: handshake::Link,
        negotiated: Negotiated,
        generation: u64,
    ) -> Result<Arc<Self>> {
        let link: Arc<dyn Link> = match link {
            handshake::Link::Stream(stream) => Arc::pin_init(StreamLink::new(stream), GFP_KERNEL)?,
            handshake::Link::Channel(channel) => {
                Arc::pin_init(ChannelLink::new(channel), GFP_KERNEL)?
            }
        };
        let mut slots = KVec::with_capacity(INITIAL_SLOTS, GFP_KERNEL)?;
        for _ in 0..INITIAL_SLOTS {
            slots.push(Slot::vacant(), GFP_KERNEL)?;
        }
        let requests = Requests::new(Storage { slots }).map_err(|_| EINVAL)?;
        let connection = Arc::pin_init(
            pin_init!(Connection {
                id: negotiated.connection_id,
                generation,
                pings: negotiated.pings,
                link,
                state <- new_mutex!(State {
                    requests,
                    death: None,
                    carried: false,
                    forgets: KVVec::new(),
                    owed: None,
                    left: None,
                    stream: None,
                }, "voidport::connection"),
                live: Counted::new(Gauge::Connections),
            }),
            GFP_KERNEL,
        )?;
        Ok(connection)
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn identity(&self) -> ConnectionIdentity {
        ConnectionIdentity {
            generation: self.generation,
            id: self.id,
        }
    }

    pub(crate) fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<Option<usize>> {
        self.link.data_room(frame_len, reply_len)
    }

    pub(crate) fn entries_budget(&self, frame_len: usize, max_reply: usize) -> Result<u32> {
        self.link.entries_budget(frame_len, max_reply)
    }

    pub(crate) fn death(&self) -> Option<Death> {
        self.state.lock().death
    }

    pub(crate) fn window(&self) -> Option<ChannelWindow> {
        self.link.window()
    }

    pub(crate) fn carried(&self) -> bool {
        self.state.lock().carried
    }

    pub(crate) fn pings(&self) -> Pings {
        self.pings
    }

    pub(crate) fn wait_for_senders(&self) {
        self.link.wait_for_senders();
    }

    pub(crate) fn take_forgets(&self) -> KVVec<Forgotten> {
        core::mem::take(&mut self.state.lock().forgets)
    }

    pub(crate) fn take_owed(&self) -> Option<Owed> {
        self.state.lock().owed.take()
    }

    pub(crate) fn leave(&self, left: Owed) {
        self.state.lock().left = Some(left);
    }

    pub(crate) fn take_left(&self) -> Option<Owed> {
        self.state.lock().left.take()
    }

    fn take_request_id(&self) -> core::result::Result<u64, Death> {
        let mut state = self.state.lock();
        if let Some(death) = state.death {
            return Err(death);
        }
        let Ok(request_id) = state.requests.take_request_id() else {
            drop(state);
            let death = Death::Local("inconsistent request table");
            self.bury(death);
            return Err(death);
        };
        Ok(request_id)
    }

    pub(crate) fn claim(
        &self,
        opcode: Opcode,
        replay: Replay,
    ) -> core::result::Result<Ticket, Claim> {
        let mut state = self.state.lock();
        if state.death.is_some() {
            return Err(Claim::Dead);
        }
        match state.requests.claim(opcode, replay) {
            Ok(ticket) => Ok(ticket),
            Err(voidport_session::table::ClaimError::Allocation { .. }) => Err(Claim::Allocation),
            Err(voidport_session::table::ClaimError::Invariant(_)) => {
                drop(state);
                self.bury(Death::Local("inconsistent request table"));
                Err(Claim::Dead)
            }
        }
    }

    pub(crate) fn abandon(&self, mut ticket: Ticket) {
        self.abandon_claim(&mut ticket);
    }

    pub(crate) fn abandon_claim(&self, ticket: &mut Ticket) {
        let result = self.state.lock().abandon_claim(ticket);
        if result.is_err() {
            self.bury(Death::Local("inconsistent request table"));
        }
    }

    pub(crate) fn transmit(
        &self,
        ticket: &mut Ticket,
        request: &Outbound<'_>,
        reply: Arc<Reply>,
    ) -> Transmit {
        self.link.transmit(self, ticket, request, reply)
    }

    pub(crate) fn forget(
        &self,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
    ) -> Result<Forgot> {
        self.link.forget(self, caller, node_id, nlookup, count)
    }

    pub(crate) fn cancel(&self, request_id: u64) {
        self.link.cancel(self, request_id);
    }

    fn encode_cancel<'f>(
        &self,
        target: u64,
        buffer: &'f mut [u8; CANCEL_LEN],
    ) -> core::result::Result<&'f [u8], Death> {
        let id = self.take_request_id()?;
        let body = CancelRequest {
            request_id: U64::new(target),
        };
        encode(buffer, id, Caller::default(), 0, &body, &[])
            .map_err(|_| Death::Local("a cancel did not fit its frame"))
    }

    fn record_forget<'f>(
        &self,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
        frame: &'f mut [u8; FORGET_LEN],
    ) -> Result<(u64, &'f [u8])> {
        let mut state = self.state.lock();
        if state.death.is_some() {
            return Err(EIO);
        }
        state.forgets.reserve(1, GFP_KERNEL)?;
        let Ok(request_id) = state.requests.take_request_id() else {
            drop(state);
            self.bury(Death::Local("inconsistent request table"));
            return Err(EIO);
        };
        let forget = Forget {
            caller,
            node_id,
            nlookup,
        };
        let frame = forget.frame(request_id, frame)?;
        let forgotten = Forgotten::new(forget, request_id, count);
        state.forgets.push(forgotten, GFP_KERNEL)?;
        state.carried = true;
        Ok((request_id, frame))
    }

    fn withdraw_unsent_forget(&self, request_id: u64, error: Error) -> Result<Forgot> {
        if self.withdraw_forget(request_id) {
            Err(error)
        } else {
            Ok(Forgot::Settling)
        }
    }

    fn withdraw_forget_and_bury(&self, request_id: u64, death: Death) -> Result<Forgot> {
        let withdrawn = self.withdraw_unsent_forget(request_id, EIO);
        self.bury(death);
        withdrawn
    }

    fn confirm_forget(&self, request_id: u64) -> Forgot {
        forgets::confirm(&mut self.state.lock().forgets, request_id)
    }

    fn withdraw_forget(&self, request_id: u64) -> bool {
        let mut state = self.state.lock();
        let recorded = state.forgets.len();
        state
            .forgets
            .retain(|forgotten| forgotten.request_id != request_id);
        state.forgets.len() != recorded
    }

    pub(crate) fn send_callerless<Q: RequestBody>(
        &self,
        caller: Caller,
        node_id: u64,
        body: &Q,
        reply: Arc<Reply>,
    ) -> Result {
        const { assert!(request_len::<Q>(0) <= CALLERLESS_LEN) };
        let replay = voidport_session::replay::of(Q::OPCODE, OpenFlags::NONE);
        let ticket = self.claim(Q::OPCODE, replay).map_err(|error| match error {
            Claim::Dead => EIO,
            Claim::Allocation => ENOMEM,
        })?;
        let mut buffer = [0u8; CALLERLESS_LEN];
        let Ok(frame) = encode(&mut buffer, ticket.request_id(), caller, node_id, body, &[]) else {
            self.abandon(ticket);
            return Err(EOVERFLOW);
        };
        self.link.send_callerless(self, ticket, frame, reply)
    }

    pub(crate) fn bury(&self, death: Death) {
        self.link.end(self, Ending::Abrupt, death);
    }

    pub(crate) fn close(self: &Arc<Self>) -> Option<ClosedConnection> {
        self.link
            .end(self, Ending::Clean, Death::Closed)
            .then(|| ClosedConnection(self.clone()))
    }

    pub(crate) fn drain(&self) {
        if self.link.drain(self).is_err() {
            self.link.abort();
        }
    }

    fn record(&self, death: Death) -> bool {
        let mut state = self.state.lock();
        if let Some(recorded) = state.death {
            pr_err!("voidport: a connection dead of {recorded:?} died again of {death:?}\n");
        }
        state.death = Some(death);
        if let Some(handoff) = &state.stream {
            handoff.bury(death);
        }
        let mut owed: Option<Owed> = None;
        state.requests.bury_with(|request_id, opcode, armed| {
            let Some(armed) = armed else {
                return;
            };
            let reply = armed.into_reply();
            if let Failed::Thread = reply.fail() {
                if let Some(earlier) = &owed {
                    let earlier = earlier.request_id;
                    pr_err!("voidport: requests {earlier} and {request_id} both lack a caller\n");
                }
                owed = Some(Owed {
                    request_id,
                    opcode,
                    reply,
                });
            }
        });
        state.owed = owed;
        state.stream.is_some()
    }

    pub(crate) fn receive(self: &Arc<Self>) -> core::result::Result<Received, Death> {
        self.link.receive(self)
    }

    fn try_complete(&self, returned: Returned) -> DirectOutcome {
        self.link.try_complete(self, returned)
    }

    fn route(
        &self,
        request_id: u64,
        raw_opcode: u16,
    ) -> core::result::Result<Armed, (Death, Option<Armed>)> {
        let answer = {
            let mut state = self.state.lock();
            if let Some(death) = state.death {
                return Err((death, None));
            }
            state.forgets.retain(|forgotten| !forgotten.written());
            state.requests.answer(request_id, raw_opcode)
        };
        answer
            .route(request_id, raw_opcode)
            .map_err(|failure| (Death::Protocol(Fault::Routing(failure.fault)), failure.wake))
    }

    fn lose(&self, death: Death, removed: Removed) -> Death {
        self.bury(death);
        self.settle_removed(removed);
        death
    }

    fn settle_removed(&self, removed: Removed) {
        removed.reply.abort_fill(removed.landing);
        if let Failed::Thread = removed.reply.fail() {
            let mut state = self.state.lock();
            if let Some(earlier) = &state.owed {
                let (earlier, request_id) = (earlier.request_id, removed.request_id);
                pr_err!("voidport: requests {earlier} and {request_id} both lack a caller\n");
            }
            state.owed = Some(Owed {
                request_id: removed.request_id,
                opcode: removed.opcode,
                reply: removed.reply,
            });
        }
    }

    pub(crate) fn poison(&self, fault: FramingError) {
        self.bury(Death::Protocol(Fault::Framing(fault)));
    }
}

enum Arrival {
    Inline,
    InPlace { room: usize, placed: usize },
}

impl Arrival {
    fn placed(&self) -> usize {
        match self {
            Self::Inline => 0,
            Self::InPlace { placed, .. } => *placed,
        }
    }
}

fn fill(
    source: &impl Source,
    header: &[u8; FRAME_HEADER_LEN],
    landing: &mut Landing,
    arrival: &mut Arrival,
) -> core::result::Result<(), Death> {
    let allowed = landing.frame.len();
    let Some(front) = landing.frame.get_mut(..FRAME_HEADER_LEN) else {
        return Err(Death::Protocol(Fault::ReplyTooLong {
            declared: FRAME_HEADER_LEN,
            allowed,
        }));
    };
    front.copy_from_slice(header);
    let follows = match read_rest(source, &mut landing.frame, FRAME_HEADER_LEN).map_err(death_of)? {
        ReadFrame::Whole(len, follows) => {
            landing.len = len;
            follows
        }
        ReadFrame::BufferTooSmall { declared, .. } => {
            return Err(Death::Protocol(Fault::ReplyTooLong { declared, allowed }));
        }
    };
    if let Follows::Pieces(kind) = follows {
        let handoff = landing.pieces.handoff().cloned();
        landing.tail = match (&mut landing.pieces, kind, arrival, handoff) {
            (pieces, PieceKind::Data, Arrival::Inline, Some(handoff)) => {
                ahead::read_up_to_stream(source, pieces, handoff)?
            }
            (Pieces::Read(range), PieceKind::Data, Arrival::Inline, None) => {
                match fill_range(source, range, &mut 0, PastRange::Refused)? {
                    Some(closing) => Tail::Closed(closing),
                    None => return Err(Death::Local("a read stopped short of its reply")),
                }
            }
            (pieces, kind, arrival, _) => {
                Tail::Closed(stream_pieces(source, kind, pieces, arrival)?)
            }
        };
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PastRange {
    Refused,
    Waits,
}

fn fill_range(
    source: &impl Source,
    range: &mut ReadRange,
    rest: &mut u32,
    past: PastRange,
) -> core::result::Result<Option<Closing>, Death> {
    loop {
        if *rest == 0 {
            if past == PastRange::Waits && range.remaining() == 0 {
                return Ok(None);
            }
            match read_piece(source).map_err(death_of)? {
                Piece::Closing(closing) => return Ok(Some(closing)),
                Piece::Of(len) if past == PastRange::Refused => {
                    piece::check(len, range.remaining())
                        .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?;
                    *rest = len;
                }
                Piece::Of(len) => *rest = len,
            }
            continue;
        }
        if range.remaining() == 0 {
            return Ok(None);
        }
        let step = u32::try_from(range.remaining()).map_or(*rest, |left| left.min(*rest));
        *rest -= step;
        let behind = Behind::LengthWord.after_part(*rest as usize);
        range
            .receive(source, step as usize, behind)
            .map_err(Death::Transport)?;
    }
}

fn stream_pieces(
    source: &impl Source,
    kind: PieceKind,
    pieces: &mut Pieces,
    arrival: &mut Arrival,
) -> core::result::Result<Closing, Death> {
    let bound = kind.piece_bound(&LIMITS).map_or(u64::MAX, u64::from);
    loop {
        let len = match read_piece(source).map_err(death_of)? {
            Piece::Closing(closing) => return Ok(closing),
            Piece::Of(len) => len,
        };
        let framing = |fault| Death::Protocol(Fault::Framing(fault));
        match (&mut *pieces, kind, &mut *arrival) {
            (Pieces::Read(range), PieceKind::Data, Arrival::InPlace { room, placed }) => {
                let left = range.remaining().min((*room - *placed) as u64);
                piece::check(len, left).map_err(framing)?;
                range.advance(len as usize);
                *placed += len as usize;
            }
            (Pieces::Entries { buffer, limit }, PieceKind::DirEntries, _) => {
                let have = buffer.len();
                let room = (*limit - have) as u64;
                piece::check(len, room.min(bound)).map_err(framing)?;
                let end = have + len as usize;
                if buffer.resize(end, 0, GFP_KERNEL).is_err() {
                    source.discard(len as usize).map_err(Death::Transport)?;
                    *pieces = Pieces::Failed {
                        kind,
                        room: room - u64::from(len),
                        error: ENOMEM,
                    };
                    continue;
                }
                source
                    .receive_exact_before(&mut buffer[have..end], Behind::LengthWord)
                    .map_err(Death::Transport)?;
                piece::entry::<DirEntryHeader>(&buffer[have..end], LIMITS.name_max)
                    .map_err(framing)?;
            }
            (Pieces::Bytes { buffer, limit }, PieceKind::Data, _) => {
                let have = buffer.len();
                let room = (*limit - have) as u64;
                piece::check(len, room).map_err(framing)?;
                let end = have + len as usize;
                if buffer.resize(end, 0, GFP_KERNEL).is_err() {
                    source.discard(len as usize).map_err(Death::Transport)?;
                    *pieces = Pieces::Failed {
                        kind,
                        room: room - u64::from(len),
                        error: ENOMEM,
                    };
                    continue;
                }
                source
                    .receive_exact_before(&mut buffer[have..end], Behind::LengthWord)
                    .map_err(Death::Transport)?;
            }
            (Pieces::Failed { kind: expected, room, .. }, kind, _) if *expected == kind => {
                piece::check(len, (*room).min(bound)).map_err(framing)?;
                source.discard(len as usize).map_err(Death::Transport)?;
                *room -= u64::from(len);
            }
            (Pieces::Drained { room, .. }, PieceKind::Data, arrival) => {
                match arrival {
                    Arrival::Inline => {
                        piece::check(len, *room).map_err(framing)?;
                        source.discard(len as usize).map_err(Death::Transport)?;
                    }
                    Arrival::InPlace { room: area, placed } => {
                        let left = (*room).min((*area - *placed) as u64);
                        piece::check(len, left).map_err(framing)?;
                        *placed += len as usize;
                    }
                }
                *room -= u64::from(len);
            }
            _ => return Err(Death::Protocol(Fault::Unrequested)),
        }
    }
}

fn death_of(error: ReadError) -> Death {
    match error {
        ReadError::Transport(error) => Death::Transport(error),
        ReadError::Framing(fault) => Death::Protocol(Fault::Framing(fault)),
    }
}

pub(crate) fn sent_of(transmit: Transmit) -> Sent {
    match transmit {
        Transmit::Written => Sent::Written,
        Transmit::Dead | Transmit::Cancelled | Transmit::Failed(_) => Sent::Queued,
    }
}

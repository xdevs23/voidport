// SPDX-License-Identifier: GPL-2.0

use core::sync::atomic::{AtomicBool, Ordering};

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
use voidport_proto::ops::handshake::Pings;
use voidport_proto::ops::node::ForgetRequest;
use voidport_proto::ops::recall::Recall;
use voidport_proto::piece::{self, Closing, Stream as PieceKind};
use voidport_session::cleanup::{Discharge, Forgot};
use voidport_session::forgets::{self, Count, Recorded};
use voidport_session::handshake::Negotiated;
use voidport_session::replay::{OpenFlags, Replay, Sent};
use voidport_session::reply::{
    AbandonOutcome, AbortFill, EndFill, Fail, ReplyState, Unsettled, WaitPoll,
};
use voidport_session::table::{
    Answer, InvariantError, LifecycleError, Requests, RoutingFault, Slot, Ticket,
};
use voidport_transport::handshake;
use voidport_transport::part::{ended, for_first_bytes, Part, Step};
use voidport_transport::virtio::{ChannelWindow, DirectOutcome, DirectReturn, Returned};
use voidport_transport::wire::{
    encode, read_header, read_message, read_piece, read_rest, reply_capacity, request_len, Behind,
    Caller, Kept, Message, Piece, PieceReader, ReadError, ReadFrame, Source, LIMITS,
};
use zerocopy::byteorder::little_endian::U64;

use crate::aops::FolioPages;
use crate::buffer::Buffer;
use crate::cleanup::{Callerless, Cleanup, CALLERLESS_LEN};
use crate::diag::warn_limited;
use crate::grow_vec::GrowVec;
use crate::stats::{self, Counted, Event, Gauge, Reference};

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
    MissingTail,
    ReplyTooLong { declared: usize, allowed: usize },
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

struct State {
    requests: Requests<Armed, GrowVec<Slot<Armed>>>,
    death: Option<Death>,
    carried: bool,
    forgets: KVVec<Forgotten>,
    owed: KVVec<Owed>,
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

fn push_owed(list: &mut KVVec<Owed>, owed: Owed) -> Option<Owed> {
    if list.len() == list.capacity() && list.reserve(1, GFP_KERNEL).is_err() {
        return Some(owed);
    }
    if list.push(owed, GFP_KERNEL).is_err() {
        warn_limited!(
            Cleanup,
            "failed to store an owed request despite reserved capacity"
        );
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Left {
    Interrupted(Error),
    Handed,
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

    pub(crate) fn left(&self) -> Left {
        match self {
            Self::Folio(_) => Left::Handed,
            Self::Buffer(_) => Left::Interrupted(ERESTARTSYS),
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

pub(crate) enum ReplyTail<'a> {
    None,
    Closing(Closing),
    Read {
        filled: usize,
        end: ReadEnd,
    },
    Entries {
        closing: Closing,
        entries: &'a [u8],
        kept_bound: usize,
    },
}

impl ReplyTail<'_> {
    pub(crate) fn closing(&self) -> Option<Closing> {
        match *self {
            Self::Closing(closing) | Self::Entries { closing, .. } => Some(closing),
            Self::None | Self::Read { .. } => None,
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
    Streaming { stream: AheadStream, rest: u32 },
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

    pub(crate) fn tail(&self) -> ReplyTail<'_> {
        match &self.pieces {
            Pieces::Read(range) => {
                let filled = range.filled();
                ReplyTail::Read {
                    filled,
                    end: self.filled().of_read(filled),
                }
            }
            Pieces::Entries { buffer, .. } => match self.closing() {
                Some(closing) => ReplyTail::Entries {
                    closing,
                    entries: buffer.as_slice(),
                    kept_bound: self.kept_bound(),
                },
                None => ReplyTail::None,
            },
            Pieces::None
            | Pieces::Drained { .. }
            | Pieces::Bytes { .. }
            | Pieces::Failed { .. } => match self.closing() {
                Some(closing) => ReplyTail::Closing(closing),
                None => ReplyTail::None,
            },
        }
    }

    fn closing(&self) -> Option<Closing> {
        match self.tail {
            Tail::Closed(closing) => Some(closing),
            Tail::Unclosed | Tail::Streaming { .. } => None,
        }
    }

    fn filled(&self) -> Filled {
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

    fn left(&self) -> Left {
        match &self.pieces {
            Pieces::Read(range) => range.pages().left(),
            _ => Left::Interrupted(ERESTARTSYS),
        }
    }

    fn drain_pieces(&mut self) {
        if let Some(drained) = self.pieces.drained() {
            self.pieces = drained;
        }
    }

    fn take_folio_read(&mut self) -> Option<ReadRange> {
        match core::mem::replace(&mut self.pieces, Pieces::None) {
            Pieces::Read(range) => Some(range),
            other => {
                self.pieces = other;
                None
            }
        }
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

    fn fail_folios(mut self) {
        if let Some(range) = self.take_folio_read() {
            range.end_folio_read(Filled::Ended(End::Lost));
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
const MISSING_UNSENT_CHAIN: &str = "the record of a chain the device never got went missing";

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
        if let Some(Unsettled::Callerless { completion, .. }) = self.reply.take_unsettled() {
            completion.finish(false);
        }
    }
}

pub(crate) type Pending = Unsettled<Landing, KBox<Cleanup>, Callerless>;

enum Failed {
    Caller,
    Thread,
}

enum AbortedFill {
    Done(Option<ReadRange>),
    Unexpected(Landing),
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

type CoreReply = ReplyState<Landing, KBox<Cleanup>, Callerless, Left>;

#[pin_data]
pub(crate) struct Reply {
    #[pin]
    state: Mutex<CoreReply>,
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
    Left(Left),
}

impl Reply {
    pub(crate) fn new(
        capacity: usize,
        pieces: Pieces,
        orphan: Option<KBox<Cleanup>>,
    ) -> Result<Arc<Self>> {
        let landing = Landing::new(capacity, pieces)?;
        Arc::pin_init(
            pin_init!(Reply {
                state <- new_mutex!(CoreReply::new(landing, orphan), "voidport::reply"),
                ready <- Wakeup::new(),
                live: Counted::new(Gauge::Replies),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn complete_cleanup(&self, completion: Callerless) -> Result {
        let set = self.state.lock().set_callerless(completion);
        if let Err(rejected) = set {
            rejected.finish(false);
            return Err(EIO);
        }
        Ok(())
    }

    pub(crate) fn wait(&self, mut interrupt: Interrupt, mut on_cancel: impl FnMut()) -> Wait {
        let mut state = self.state.lock();
        loop {
            match state.poll_wait() {
                WaitPoll::Answered { landing, orphan } => {
                    return Wait::Answered { landing, orphan };
                }
                WaitPoll::Lost { landing, orphan } => return Wait::Lost { landing, orphan },
                WaitPoll::Pending => {}
                WaitPoll::Closed => return Wait::Left(Left::Interrupted(ERESTARTSYS)),
            }
            drop(state);
            let signalled = self.ready.sleep(interrupt);
            state = self.state.lock();
            if !signalled {
                continue;
            }
            if interrupt == Interrupt::CancelAndWait
                && state.is_active()
                && !voidport_transport::task::fatal_signal_pending()
            {
                drop(state);
                on_cancel();
                interrupt = Interrupt::Fatal;
                state = self.state.lock();
                continue;
            }
            match state.abandon(Left::Interrupted(ERESTARTSYS), Landing::drain_pieces) {
                AbandonOutcome::Answered { landing, orphan } => {
                    return Wait::Answered { landing, orphan };
                }
                AbandonOutcome::Lost { landing, orphan } => {
                    return Wait::Lost { landing, orphan };
                }
                AbandonOutcome::Left(left) => {
                    drop(state);
                    if interrupt == Interrupt::CancelAndWait {
                        on_cancel();
                    }
                    return Wait::Left(left);
                }
                AbandonOutcome::Closed(left) => return Wait::Left(left),
            }
        }
    }

    fn fail(&self) -> Failed {
        let mut state = self.state.lock();
        let outcome = state.fail();
        drop(state);
        match outcome {
            Fail::Wake => {
                self.ready.wake();
                Failed::Caller
            }
            Fail::Unsettled => Failed::Thread,
            Fail::Unchanged => Failed::Caller,
        }
    }

    pub(crate) fn fail_caller(&self) {
        if let Failed::Thread = self.fail() {
            warn_limited!(
                Transport,
                "a caller-owned reply entered an unsettled state while failing"
            );
        }
    }

    pub(crate) fn leave_unsettled(&self, landing: Landing, orphan: Option<KBox<Cleanup>>) {
        self.state.lock().leave_unsettled(landing, orphan);
    }

    pub(crate) fn take_unsettled(&self) -> Option<Pending> {
        self.state.lock().take_unsettled()
    }

    pub(crate) fn rearm(&self, landing: Landing, completion: Callerless) {
        let previous = self.state.lock().rearm(landing, None, Some(completion));
        if let Some(previous) = previous {
            previous.finish(false);
            warn_limited!(
                Cleanup,
                "rearming a callerless reply replaced an earlier completion"
            );
        }
    }

    pub(crate) fn withdraw_callerless(&self) -> Option<Callerless> {
        self.state.lock().withdraw_callerless()
    }

    fn reply_area(&self) -> Result<usize> {
        self.state
            .lock()
            .waiting_landing()
            .map(Landing::reply_area)
            .ok_or(EIO)
    }

    fn begin_fill(&self) -> Option<Landing> {
        self.state.lock().begin_fill(Landing::left)
    }

    fn validate(&self, bytes: &[u8]) -> core::result::Result<(), FramingError> {
        if let Some(completion) = self.state.lock().callerless() {
            completion.validate(bytes)?;
        }
        Ok(())
    }

    fn end_fill(&self, landing: Landing) -> EndFill<Landing, KBox<Cleanup>, Callerless> {
        let outcome = self.state.lock().end_fill(landing);
        self.ready.wake();
        outcome
    }

    fn abort_fill(&self, landing: Landing) -> AbortedFill {
        let mut abandoned_folio = None;
        let outcome = self.state.lock().abort_fill(landing, |landing| {
            abandoned_folio = landing.take_folio_read();
        });
        match outcome {
            AbortFill::Unexpected(unexpected) => AbortedFill::Unexpected(unexpected),
            AbortFill::Waiting | AbortFill::Abandoned => AbortedFill::Done(abandoned_folio),
        }
    }
}

pub(crate) enum Received {
    Taken,
    Dropped,
    Notification(Notification),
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
        let found = copy.len();
        copy.get_mut(..len)
            .ok_or(FramingError::BufferTooSmall { needed: len, found })?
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

struct Carrying {
    request_id: u64,
    opcode: Opcode,
    reply: Arc<Reply>,
    landing: Landing,
}

impl Carrying {
    fn into_removed(self) -> Removed {
        Removed {
            request_id: self.request_id,
            opcode: self.opcode,
            reply: self.reply,
            landing: Some(self.landing),
        }
    }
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

enum ArmMode {
    Wait,
    Fill,
}

enum ArmOutcome {
    Armed,
    Carrying(Carrying),
    Dead,
    LocalFault(&'static str),
}

enum SendOutcome {
    Written,
    Dead,
    Cancelled,
    Failed(Error),
    Transport(Error),
    LocalFault(&'static str),
    NotAvailable {
        carrying: Option<Carrying>,
        ended: bool,
        error: Error,
    },
}

enum ForgetOutcome {
    Done(Result<Forgot>),
    Bury {
        result: Result<Forgot>,
        error: Error,
    },
    LocalFault {
        result: Result<Forgot>,
        message: &'static str,
    },
}

enum CancelOutcome {
    Sent,
    Skipped,
    Ended,
    Unsent(&'static str),
    Failed(Death),
}

enum ChannelEvent {
    Notification(Returned),
    ForgetConfirmed(u64),
    Reply {
        returned: Returned,
        carrying: Carrying,
        ended: bool,
    },
    UnexpectedChain,
    ListenFailed(Error),
}

enum PollChannel {
    Ready(Received),
    Idle,
    Closed,
}

enum DirectClaim {
    Handled,
    ConfirmForget(u64),
    Defer(Returned),
    Complete {
        returned: Returned,
        carrying: Carrying,
    },
}

trait ForgetOps {
    fn record(&mut self, frame: &mut [u8; FORGET_LEN]) -> Result<(u64, usize)>;

    fn confirm(&mut self, request_id: u64) -> Forgot;

    fn withdraw(&mut self, request_id: u64, error: Error) -> Result<Forgot>;
}

struct PendingForget<'a> {
    connection: &'a Connection,
    caller: Caller,
    node_id: u64,
    nlookup: u64,
    count: Count,
}

impl ForgetOps for PendingForget<'_> {
    fn record(&mut self, frame: &mut [u8; FORGET_LEN]) -> Result<(u64, usize)> {
        self.connection
            .record_forget(self.caller, self.node_id, self.nlookup, self.count, frame)
    }

    fn confirm(&mut self, request_id: u64) -> Forgot {
        self.connection.confirm_forget(request_id)
    }

    fn withdraw(&mut self, request_id: u64, error: Error) -> Result<Forgot> {
        self.connection.withdraw_unsent_forget(request_id, error)
    }
}

pub(crate) trait DeferredWake: Send + Sync {
    fn wake(self: Arc<Self>);
}

enum Transport {
    Stream(Arc<StreamLink>),
    Channel(Arc<ChannelLink>),
}

impl Transport {
    fn abort(&self) {
        match self {
            Self::Stream(stream) => stream.abort(),
            Self::Channel(channel) => channel.abort(),
        }
    }
}

pub(crate) enum ConnectionDriver {
    Channel(ChannelDriver),
    Stream(StreamDriver),
}

#[derive(Clone)]
pub(crate) struct ChannelDriver {
    connection: Arc<Connection>,
    channel: Arc<ChannelLink>,
}

pub(crate) struct StreamDriver {
    connection: Arc<Connection>,
    stream: Arc<StreamLink>,
}

impl ChannelDriver {
    pub(crate) fn install_deferred(&self, wake: Arc<dyn DeferredWake>) -> Result {
        self.channel.install_deferred(wake, &mut || {
            Ok(Arc::new(ChannelReturn(self.clone()), GFP_KERNEL)? as Arc<dyn DirectReturn>)
        })
    }

    pub(crate) fn clear_deferred(&self) {
        self.channel.clear_deferred();
    }

    pub(crate) fn try_receive(&self) -> core::result::Result<Option<Received>, Death> {
        match self
            .channel
            .try_receive(&mut |event| self.connection.handle_channel_event(&self.channel, event))
        {
            PollChannel::Ready(received) => {
                if matches!(received, Received::Taken | Received::Callerless(_)) {
                    self.connection.replied.store(true, Ordering::Release);
                }
                Ok(Some(received))
            }
            PollChannel::Idle => Ok(None),
            PollChannel::Closed => Err(self.connection.death().unwrap_or(Death::Closed)),
        }
    }

    fn try_complete(&self, returned: Returned) -> DirectOutcome {
        let (returned, carrying) = match self.channel.claim_direct(returned) {
            DirectClaim::Handled => return DirectOutcome::Handled,
            DirectClaim::ConfirmForget(request_id) => {
                self.connection
                    .finish_pipelined_forget(&self.channel, request_id);
                return DirectOutcome::Handled;
            }
            DirectClaim::Defer(returned) => return DirectOutcome::Defer(returned),
            DirectClaim::Complete { returned, carrying } => (returned, carrying),
        };
        let stash = match self.connection.accept_chain_reply(returned, carrying) {
            None => None,
            Some(received) => {
                let first_reply = matches!(received, Received::Taken | Received::Callerless(_))
                    && !self.connection.replied.load(Ordering::Acquire)
                    && !self.connection.replied.swap(true, Ordering::AcqRel);
                match received {
                    Received::Taken | Received::Dropped | Received::Callerless(None)
                        if !first_reply =>
                    {
                        None
                    }
                    received => Some(received),
                }
            }
        };
        if self.channel.finish_direct(stash).is_some() {
            self.connection
                .bury(Death::Local("pending direct-reply capacity was exhausted"));
        }
        DirectOutcome::Handled
    }
}

impl StreamDriver {
    pub(crate) fn receive(&self) -> core::result::Result<Received, Death> {
        let received = self.stream.receive(&mut |source, send_cancel| {
            self.connection.accept_stream_frame(source, send_cancel)
        })?;
        if matches!(received, Received::Taken | Received::Callerless(_)) {
            self.connection.replied.store(true, Ordering::Release);
        }
        Ok(received)
    }
}

struct ChannelReturn(ChannelDriver);

impl DirectReturn for ChannelReturn {
    fn try_complete(&self, returned: Returned) -> DirectOutcome {
        self.0.try_complete(returned)
    }

    fn on_deferred(&self) {
        self.0.channel.wake_deferred();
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
    link: Transport,
    replied: AtomicBool,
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
        let link = match link {
            handshake::Link::Stream(stream) => {
                Transport::Stream(Arc::pin_init(StreamLink::new(stream), GFP_KERNEL)?)
            }
            handshake::Link::Channel(channel) => {
                Transport::Channel(Arc::pin_init(ChannelLink::new(channel), GFP_KERNEL)?)
            }
        };
        let slots = GrowVec::with_initial(INITIAL_SLOTS)?;
        let requests = Requests::new(slots).map_err(|_| EINVAL)?;
        Arc::pin_init(
            pin_init!(Connection {
                id: negotiated.connection_id,
                generation,
                pings: negotiated.pings,
                link,
                replied: AtomicBool::new(false),
                state <- new_mutex!(State {
                    requests,
                    death: None,
                    carried: false,
                    forgets: KVVec::new(),
                    owed: KVVec::new(),
                    left: None,
                    stream: None,
                }, "voidport::connection"),
                live: Counted::new(Gauge::Connections),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn driver(self: &Arc<Self>) -> ConnectionDriver {
        match &self.link {
            Transport::Channel(channel) => ConnectionDriver::Channel(ChannelDriver {
                connection: self.clone(),
                channel: channel.clone(),
            }),
            Transport::Stream(stream) => ConnectionDriver::Stream(StreamDriver {
                connection: self.clone(),
                stream: stream.clone(),
            }),
        }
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
        match &self.link {
            Transport::Stream(_) => Ok(None),
            Transport::Channel(channel) => channel.data_room(frame_len, reply_len),
        }
    }

    pub(crate) fn entries_budget(&self, frame_len: usize, max_reply: usize) -> Result<u32> {
        match &self.link {
            Transport::Stream(stream) => stream.entries_budget(max_reply),
            Transport::Channel(channel) => channel.entries_budget(frame_len, max_reply),
        }
    }

    pub(crate) fn death(&self) -> Option<Death> {
        self.state.lock().death
    }

    pub(crate) fn window(&self) -> Option<ChannelWindow> {
        match &self.link {
            Transport::Stream(_) => None,
            Transport::Channel(channel) => channel.window(),
        }
    }

    pub(crate) fn carried(&self) -> bool {
        self.state.lock().carried
    }

    pub(crate) fn pings(&self) -> Pings {
        self.pings
    }

    pub(crate) fn wait_for_senders(&self) {
        match &self.link {
            Transport::Stream(stream) => stream.wait_for_senders(),
            Transport::Channel(channel) => channel.wait_for_senders(),
        }
    }

    pub(crate) fn take_forgets(&self) -> KVVec<Forgotten> {
        core::mem::take(&mut self.state.lock().forgets)
    }

    pub(crate) fn take_owed(&self) -> KVVec<Owed> {
        core::mem::take(&mut self.state.lock().owed)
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
        let needed = state.requests.outstanding().saturating_add(1);
        if state.owed.capacity() < needed {
            let extra = needed.saturating_sub(state.owed.len());
            if state.owed.reserve(extra, GFP_KERNEL).is_err() {
                return Err(Claim::Allocation);
            }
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

    fn arm_request(&self, ticket: &mut Ticket, reply: &Arc<Reply>, mode: ArmMode) -> ArmOutcome {
        let mut state = self.state.lock();
        if state.death.is_some() {
            return ArmOutcome::Dead;
        }
        if !state.arm(ticket, reply.clone()) {
            return ArmOutcome::LocalFault("a request lost its claim before transmission");
        }
        let outcome = match mode {
            ArmMode::Wait => ArmOutcome::Armed,
            ArmMode::Fill => {
                let Some(landing) = reply.begin_fill() else {
                    return ArmOutcome::LocalFault("a request lost its waiting storage");
                };
                ArmOutcome::Carrying(Carrying {
                    request_id: ticket.request_id(),
                    opcode: ticket.opcode(),
                    reply: reply.clone(),
                    landing,
                })
            }
        };
        state.carried = true;
        outcome
    }

    fn unwind_unsent(&self, carrying: Carrying) -> bool {
        let mut state = self.state.lock();
        if state.death.is_some() {
            drop(state);
            self.abort_reply_fill(&carrying.reply, carrying.landing);
            return false;
        }
        let removed = state
            .requests
            .answer(carrying.request_id, carrying.opcode.as_u16());
        drop(state);
        self.abort_reply_fill(&carrying.reply, carrying.landing);
        match removed {
            Answer::Deliver(armed) => {
                drop(armed);
                true
            }
            Answer::Unknown | Answer::Mismatch { .. } | Answer::Invariant(_) => {
                self.bury(Death::Local("inconsistent request table"));
                false
            }
        }
    }

    fn handle_not_available(&self, carrying: Option<Carrying>, ended: bool, error: Error) {
        match carrying {
            Some(carrying) if ended => self.settle_removed(carrying.into_removed()),
            Some(carrying) => self.end_unanswered(Death::Transport(error), carrying),
            None => self.bury(Death::Local(MISSING_UNSENT_CHAIN)),
        }
    }

    pub(crate) fn transmit(
        &self,
        ticket: &mut Ticket,
        request: &Outbound<'_>,
        interrupt: Interrupt,
        reply: Arc<Reply>,
    ) -> Transmit {
        let opcode = ticket.opcode();
        let mut armed = false;
        let mut arm = |mode| {
            let outcome = self.arm_request(ticket, &reply, mode);
            if matches!(outcome, ArmOutcome::Armed | ArmOutcome::Carrying(_)) {
                armed = true;
            }
            outcome
        };
        let outcome = match &self.link {
            Transport::Stream(stream) => stream.transmit(request, interrupt, &mut arm),
            Transport::Channel(channel) => channel.transmit(opcode, request, interrupt, &mut arm),
        };
        match outcome {
            SendOutcome::Written => Transmit::Written,
            SendOutcome::Cancelled => {
                if !armed {
                    self.abandon_claim(ticket);
                }
                Transmit::Cancelled
            }
            SendOutcome::Failed(error) => {
                if !armed {
                    self.abandon_claim(ticket);
                }
                Transmit::Failed(error)
            }
            SendOutcome::Dead => {
                if !armed {
                    self.abandon_claim(ticket);
                }
                Transmit::Dead
            }
            SendOutcome::Transport(error) => {
                if !armed {
                    self.abandon_claim(ticket);
                }
                self.bury(Death::Transport(error));
                let signalled = match interrupt {
                    Interrupt::Fatal => voidport_transport::task::fatal_signal_pending(),
                    Interrupt::Any | Interrupt::CancelAndWait => {
                        kernel::current!().signal_pending()
                    }
                };
                if armed && signalled {
                    Transmit::Cancelled
                } else {
                    Transmit::Dead
                }
            }
            SendOutcome::LocalFault(message) => {
                if !armed {
                    self.abandon_claim(ticket);
                }
                self.bury(Death::Local(message));
                reply.fail_caller();
                Transmit::Dead
            }
            SendOutcome::NotAvailable {
                carrying: Some(carrying),
                error,
                ..
            } if error == ERESTARTSYS => {
                if self.unwind_unsent(carrying) {
                    Transmit::Cancelled
                } else {
                    Transmit::Dead
                }
            }
            SendOutcome::NotAvailable {
                carrying: Some(carrying),
                ended: false,
                error,
            } if error == ENOMEM => {
                if self.unwind_unsent(carrying) {
                    Transmit::Failed(ENOMEM)
                } else {
                    Transmit::Dead
                }
            }
            SendOutcome::NotAvailable {
                carrying,
                ended,
                error,
            } => {
                self.handle_not_available(carrying, ended, error);
                Transmit::Dead
            }
        }
    }

    pub(crate) fn forget(
        &self,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
    ) -> Result<Forgot> {
        let mut ops = PendingForget {
            connection: self,
            caller,
            node_id,
            nlookup,
            count,
        };
        let outcome = match &self.link {
            Transport::Stream(stream) => stream.send_forget(&mut ops),
            Transport::Channel(channel) => channel.send_forget(&mut ops),
        };
        match outcome {
            ForgetOutcome::Done(result) => result,
            ForgetOutcome::Bury { result, error } => {
                self.bury(Death::Transport(error));
                result
            }
            ForgetOutcome::LocalFault { result, message } => {
                self.bury(Death::Local(message));
                result
            }
        }
    }

    pub(crate) fn cancel(&self, request_id: u64) {
        let mut encode =
            |buffer: &mut [u8; CANCEL_LEN]| self.encode_cancel(request_id, buffer).map(<[u8]>::len);
        let outcome = match &self.link {
            Transport::Stream(stream) => stream.cancel(&mut encode),
            Transport::Channel(channel) => channel.cancel(request_id, &mut encode),
        };
        match outcome {
            CancelOutcome::Sent | CancelOutcome::Skipped => {}
            CancelOutcome::Ended => {
                if self.death().is_none() {
                    warn_limited!(
                        Transport,
                        "advisory cancel of request {request_id} was not sent: sending ended on a live connection"
                    );
                }
            }
            CancelOutcome::Unsent(reason) => {
                if self.death().is_none() {
                    warn_limited!(
                        Transport,
                        "advisory cancel of request {request_id} was not sent: {reason}"
                    );
                }
            }
            CancelOutcome::Failed(death) => {
                if self.death().is_none() {
                    warn_limited!(
                        Transport,
                        "advisory cancel of request {request_id} was not sent: {death:?}"
                    );
                }
            }
        }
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

    fn record_forget(
        &self,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
        frame: &mut [u8; FORGET_LEN],
    ) -> Result<(u64, usize)> {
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
        let len = forget.frame(request_id, frame)?.len();
        let forgotten = Forgotten::new(forget, request_id, count);
        state.forgets.push(forgotten, GFP_KERNEL)?;
        state.carried = true;
        Ok((request_id, len))
    }

    fn withdraw_unsent_forget(&self, request_id: u64, error: Error) -> Result<Forgot> {
        if self.withdraw_forget(request_id) {
            Err(error)
        } else {
            Ok(Forgot::Settling)
        }
    }

    fn confirm_forget(&self, request_id: u64) -> Forgot {
        forgets::confirm(&mut self.state.lock().forgets, request_id)
    }

    fn confirm_pipelined_forget(&self, request_id: u64) {
        let confirmed = {
            let mut state = self.state.lock();
            forgets::confirm_recorded(&mut state.forgets, request_id)
                .map(|(count, forget)| (count, forget.nlookup))
        };
        if let Some((count, nlookup)) = confirmed {
            record_owed(count, nlookup, Discharge::Sent);
        }
    }

    fn finish_pipelined_forget(&self, channel: &ChannelLink, request_id: u64) {
        self.confirm_pipelined_forget(request_id);
        if channel.finish_forget_recording().is_err() {
            self.bury(Death::Local("inconsistent forget flight recording count"));
        }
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
        let mut ticket = self.claim(Q::OPCODE, replay).map_err(|error| match error {
            Claim::Dead => EIO,
            Claim::Allocation => ENOMEM,
        })?;
        let mut buffer = [0u8; CALLERLESS_LEN];
        let Ok(frame) = encode(&mut buffer, ticket.request_id(), caller, node_id, body, &[]) else {
            self.abandon(ticket);
            return Err(EOVERFLOW);
        };
        let reply_area = match reply.reply_area() {
            Ok(area) => area,
            Err(error) => {
                self.abandon(ticket);
                return Err(error);
            }
        };
        let mut armed = false;
        let mut arm = |mode| {
            let outcome = self.arm_request(&mut ticket, &reply, mode);
            if matches!(outcome, ArmOutcome::Armed | ArmOutcome::Carrying(_)) {
                armed = true;
            }
            outcome
        };
        let outcome = match &self.link {
            Transport::Stream(stream) => stream.send_callerless(frame, &mut arm),
            Transport::Channel(channel) => channel.send_callerless(frame, reply_area, &mut arm),
        };
        match outcome {
            SendOutcome::Written => Ok(()),
            SendOutcome::Failed(error) => {
                if !armed {
                    self.abandon(ticket);
                }
                Err(error)
            }
            SendOutcome::Dead | SendOutcome::Cancelled => {
                if !armed {
                    self.abandon(ticket);
                }
                Err(EIO)
            }
            SendOutcome::Transport(error) => {
                if !armed {
                    self.abandon(ticket);
                }
                self.bury(Death::Transport(error));
                if armed {
                    Ok(())
                } else {
                    Err(EIO)
                }
            }
            SendOutcome::LocalFault(message) => {
                self.bury(Death::Local(message));
                Err(EIO)
            }
            SendOutcome::NotAvailable {
                carrying: Some(carrying),
                ended: false,
                error,
            } if error == ENOMEM => {
                if self.unwind_unsent(carrying) {
                    Err(ENOMEM)
                } else {
                    Err(EIO)
                }
            }
            SendOutcome::NotAvailable {
                carrying: Some(carrying),
                ended,
                error,
            } => {
                let alive = self.unwind_unsent(carrying);
                if alive && !ended {
                    self.bury(Death::Transport(error));
                }
                Err(EIO)
            }
            SendOutcome::NotAvailable { carrying: None, .. } => {
                self.bury(Death::Local(MISSING_UNSENT_CHAIN));
                Err(EIO)
            }
        }
    }

    pub(crate) fn bury(&self, death: Death) {
        let mut record = || self.record(death);
        match &self.link {
            Transport::Stream(stream) => stream.end_abrupt(&mut record),
            Transport::Channel(channel) => channel.end_abrupt(&mut record),
        }
    }

    pub(crate) fn close(self: &Arc<Self>) -> Option<ClosedConnection> {
        let mut record = || self.record(Death::Closed);
        let ended = match &self.link {
            Transport::Stream(stream) => stream.end_clean(&mut record, &|| self.has_stream()),
            Transport::Channel(channel) => channel.end_clean(&mut record),
        };
        ended.then(|| ClosedConnection(self.clone()))
    }

    fn has_stream(&self) -> bool {
        self.state.lock().stream.is_some()
    }

    pub(crate) fn drain(&self) {
        let drained = match &self.link {
            Transport::Stream(stream) => stream.drain(),
            Transport::Channel(channel) => {
                channel.drain(&mut |event| drop(self.handle_channel_event(channel, event)))
            }
        };
        if drained.is_err() {
            self.link.abort();
        }
    }

    fn record(&self, death: Death) {
        let mut state = self.state.lock();
        if let Some(recorded) = state.death {
            pr_err!("voidport: a connection dead of {recorded:?} died again of {death:?}\n");
        }
        state.death = Some(death);
        if let Some(handoff) = &state.stream {
            handoff.bury(death);
        }
        let State { requests, owed, .. } = &mut *state;
        requests.bury_with(|request_id, opcode, armed| {
            let Some(armed) = armed else {
                return;
            };
            let reply = armed.into_reply();
            if let Failed::Thread = reply.fail() {
                if let Some(unstored) = push_owed(
                    owed,
                    Owed {
                        request_id,
                        opcode,
                        reply,
                    },
                ) {
                    unstored.end();
                }
            }
        });
    }

    fn handle_channel_event(&self, channel: &ChannelLink, event: ChannelEvent) -> Option<Received> {
        match event {
            ChannelEvent::Notification(returned) => self
                .accept_chain_notification(&returned)
                .inspect_err(|&death| self.bury(death))
                .ok(),
            ChannelEvent::ForgetConfirmed(request_id) => {
                self.finish_pipelined_forget(channel, request_id);
                None
            }
            ChannelEvent::Reply {
                returned,
                carrying,
                ended,
            } => {
                if ended {
                    self.settle_removed(carrying.into_removed());
                    None
                } else {
                    self.accept_chain_reply(returned, carrying)
                }
            }
            ChannelEvent::UnexpectedChain => {
                self.bury(Death::Local(
                    "a chain returned that no request made available",
                ));
                None
            }
            ChannelEvent::ListenFailed(error) => {
                self.bury(Death::Transport(error));
                None
            }
        }
    }

    fn accept_frame<S: Source>(
        &self,
        source: &S,
        expected: Option<FrameKind>,
    ) -> core::result::Result<([u8; FRAME_HEADER_LEN], FrameHeader), Death> {
        let mut header = [0u8; FRAME_HEADER_LEN];
        match read_header(source, &mut header) {
            Ok(true) => {}
            Ok(false) => return Err(Death::Transport(voidport_transport::errno::econnreset())),
            Err(error) => return Err(death_of(error)),
        }
        let head = FrameHeader::parse(&header)
            .and_then(|head| head.validate().map(|()| head))
            .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?;
        if let Some(expected) = expected {
            if head.kind() != expected {
                let message = match expected {
                    FrameKind::Notification => {
                        "a listen chain returned with a message that is not a notification"
                    }
                    FrameKind::Response => {
                        "a chain returned with a message that is not the reply to its request"
                    }
                    FrameKind::Request => "unexpected frame kind",
                };
                return Err(Death::Protocol(Fault::Link(message)));
            }
        }
        Ok((header, *head))
    }

    fn accept_notification<S: Source>(
        &self,
        source: &S,
        header: &[u8; FRAME_HEADER_LEN],
        check_complete: impl FnOnce() -> core::result::Result<(), Death>,
    ) -> core::result::Result<Received, Death> {
        let mut buffer = [0u8; NOTIFICATION_LEN];
        let Message::Whole(message) =
            read_message(source, header, &mut buffer).map_err(death_of)?
        else {
            return Ok(Received::Dropped);
        };
        check_complete()?;
        let Some(notification) = Notification::of(message, self.generation())
            .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?
        else {
            return Ok(Received::Dropped);
        };
        Ok(Received::Notification(notification))
    }

    fn accept_stream_frame(
        &self,
        source: &PieceReader<'_>,
        send_cancel: &mut dyn FnMut(&[u8]) -> Result,
    ) -> core::result::Result<Received, Death> {
        let (header, head) = self.accept_frame(source, None)?;
        match head.kind() {
            FrameKind::Response => {}
            FrameKind::Notification => {
                return self.accept_notification(source, &header, || Ok(()));
            }
            FrameKind::Request => return Err(Death::Protocol(Fault::RequestFromServer)),
        }
        let request_id = head.request_id.get();
        let raw_opcode = head.opcode.get();
        let armed = match self.route(request_id, raw_opcode) {
            Ok(armed) => armed,
            Err((death, Some(armed))) => {
                let removed = Removed {
                    request_id,
                    opcode: armed.opcode,
                    reply: armed.into_reply(),
                    landing: None,
                };
                return Err(self.lose(death, removed));
            }
            Err((death, None)) => return Err(death),
        };
        let opcode = armed.opcode;
        let reply = armed.into_reply();
        let Some(mut landing) = reply.begin_fill() else {
            return Err(Death::Local("a response lost its waiting storage"));
        };
        let removed = |landing| Removed {
            request_id,
            opcode,
            reply: reply.clone(),
            landing: Some(landing),
        };
        if let Err(death) = fill(source, &header, &mut landing, &mut Arrival::Inline) {
            return Err(self.lose(death, removed(landing)));
        }
        if let Err(error) = reply.validate(landing.bytes()) {
            let death = Death::Protocol(Fault::Framing(error));
            return Err(self.lose(death, removed(landing)));
        }
        let Some((handoff, rest)) = landing.stream_rest() else {
            if let Err(death) = caught_up(source) {
                return Err(self.lose(death, removed(landing)));
            }
            return Ok(self.finish_fill(&reply, landing));
        };
        self.park(&handoff);
        let received = self.finish_fill(&reply, landing);
        let cleanup = match received {
            Received::Callerless(cleanup) => cleanup,
            Received::Taken | Received::Dropped | Received::Notification(_) => None,
        };
        let cancel = || {
            let mut buffer = [0u8; CANCEL_LEN];
            let frame = self.encode_cancel(request_id, &mut buffer)?;
            send_cancel(frame).map_err(|error| {
                if error == EIO {
                    self.death()
                        .unwrap_or(Death::Local("sending ended on a live connection"))
                } else {
                    Death::Transport(error)
                }
            })
        };
        ahead::feed(source, cancel, rest, &handoff)?;
        caught_up(source)?;
        self.unpark();
        Ok(Received::Callerless(cleanup))
    }

    fn accept_chain_notification(
        &self,
        returned: &Returned,
    ) -> core::result::Result<Received, Death> {
        if returned.written() == 0 {
            return Err(Death::Transport(voidport_transport::errno::econnreset()));
        }
        let source = returned.reply();
        let (header, _) = self.accept_frame(&source, Some(FrameKind::Notification))?;
        self.accept_notification(&source, &header, || {
            if source.is_empty() {
                Ok(())
            } else {
                Err(Death::Protocol(Fault::Link(
                    "the device wrote more into a listen chain than its notification",
                )))
            }
        })
    }

    fn accept_chain_reply(&self, returned: Returned, carrying: Carrying) -> Option<Received> {
        if returned.written() == 0 {
            let death = Death::Transport(voidport_transport::errno::econnreset());
            self.end_unanswered(death, carrying);
            return None;
        }
        let written = returned.written();
        let data_area_len = returned.data_area_len();
        let source = returned.reply();
        let (header, head) = match self.accept_frame(&source, Some(FrameKind::Response)) {
            Ok(parsed) => parsed,
            Err(death) => {
                self.end_unanswered(death, carrying);
                return None;
            }
        };
        if head.request_id.get() != carrying.request_id {
            let death = Death::Protocol(Fault::Link(
                "a chain returned with a message that is not the reply to its request",
            ));
            self.end_unanswered(death, carrying);
            return None;
        }
        if let Err((death, _)) = self.route(carrying.request_id, head.opcode.get()) {
            self.lose_removed(death, carrying.into_removed());
            return None;
        }
        let Carrying {
            request_id,
            opcode,
            reply,
            mut landing,
        } = carrying;
        let mut arrival = Arrival::InPlace {
            room: data_area_len,
            placed: 0,
        };
        let filled = fill(&source, &header, &mut landing, &mut arrival).and_then(|()| {
            let read = source.consumed() + arrival.placed();
            if read != written {
                Err(Death::Protocol(Fault::Link(
                    "the device wrote another count of bytes into a chain than its reply accounts for",
                )))
            } else {
                Ok(())
            }
        });
        drop(returned);
        let filled = filled.and_then(|()| {
            reply
                .validate(landing.bytes())
                .map_err(|fault| Death::Protocol(Fault::Framing(fault)))
        });
        if let Err(death) = filled {
            let removed = Removed {
                request_id,
                opcode,
                reply,
                landing: Some(landing),
            };
            self.lose_removed(death, removed);
            return None;
        }
        Some(self.finish_fill(&reply, landing))
    }

    fn end_unanswered(&self, death: Death, carrying: Carrying) {
        let state = self.state.lock();
        if state.death.is_some() {
            drop(state);
            self.settle_removed(carrying.into_removed());
            return;
        }
        let aborted = carrying.reply.abort_fill(carrying.landing);
        drop(state);
        let death = match aborted {
            AbortedFill::Done(abandoned_folio) => {
                if let Some(range) = abandoned_folio {
                    range.end_folio_read(Filled::Ended(End::Lost));
                }
                death
            }
            AbortedFill::Unexpected(landing) => {
                landing.fail_folios();
                Death::Local("reply state machine entered an unexpected state")
            }
        };
        self.bury(death);
    }

    fn finish_fill(&self, reply: &Reply, landing: Landing) -> Received {
        match reply.end_fill(landing) {
            EndFill::Delivered => Received::Taken,
            EndFill::Callerless {
                landing: _,
                completion,
            } => {
                completion.finish(true);
                Received::Callerless(None)
            }
            EndFill::Abandoned { landing, orphan } => {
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
            EndFill::Unexpected(landing) => {
                landing.fail_folios();
                self.bury(Death::Local(
                    "reply state machine entered an unexpected state",
                ));
                Received::Taken
            }
        }
    }

    fn abort_reply_fill(&self, reply: &Reply, landing: Landing) {
        match reply.abort_fill(landing) {
            AbortedFill::Done(Some(range)) => range.end_folio_read(Filled::Ended(End::Lost)),
            AbortedFill::Done(None) => {}
            AbortedFill::Unexpected(landing) => {
                landing.fail_folios();
                self.bury(Death::Local(
                    "reply state machine entered an unexpected state",
                ));
            }
        }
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
        self.lose_removed(death, removed);
        death
    }

    fn lose_removed(&self, death: Death, removed: Removed) {
        self.bury(death);
        self.settle_removed(removed);
    }

    fn settle_removed(&self, removed: Removed) {
        if let Some(landing) = removed.landing {
            self.abort_reply_fill(&removed.reply, landing);
        }
        if let Failed::Thread = removed.reply.fail() {
            let unstored = push_owed(
                &mut self.state.lock().owed,
                Owed {
                    request_id: removed.request_id,
                    opcode: removed.opcode,
                    reply: removed.reply,
                },
            );
            if let Some(owed) = unstored {
                owed.end();
            }
        }
    }

    pub(crate) fn poison(&self, fault: FramingError) {
        self.poison_fault(Fault::Framing(fault));
    }

    pub(crate) fn poison_fault(&self, fault: Fault) {
        self.bury(Death::Protocol(fault));
    }
}

fn caught_up(source: &PieceReader<'_>) -> core::result::Result<(), Death> {
    if source.is_caught_up() {
        Ok(())
    } else {
        Err(Death::Local(
            "reply ended with unread lookahead bytes buffered",
        ))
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
            (
                Pieces::Failed {
                    kind: expected,
                    room,
                    ..
                },
                kind,
                _,
            ) if *expected == kind => {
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

// SPDX-License-Identifier: GPL-2.0

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::chain::ChainId;
use voidport_proto::frame::{FrameHeader, FrameKind, FRAME_HEADER_LEN};
use voidport_proto::message::Follows;
use voidport_proto::opcode::Opcode;
use voidport_proto::piece;
use voidport_session::forgets::SenderAtLoss;
use voidport_session::table::Ticket;

use super::{
    death_of, fill, Arrival, Connection, Count, Death, Ending, Fault, Forgot, Landing, Link,
    Notification, Outbound, PageData, Received, Removed, Reply, Transmit, CANCEL_LEN, FORGET_LEN,
    NOTIFICATION_LEN,
};
use crate::diag::warn_limited;
use crate::virtio::{
    Chain, Channel, ChannelWindow, DirectOutcome, DirectReturn, Next, Reply as ChainReply,
    Returned, Room, Wait,
};
use crate::wire::{
    read_header, read_piece, read_rest, Caller, Piece, ReadError, ReadFrame, Source, LIMITS,
};

const LISTENING: usize = 2;

const LISTEN_LEN: usize = NOTIFICATION_LEN;

struct Carrying {
    chain: ChainId,
    request_id: u64,
    opcode: Opcode,
    reply: Arc<Reply>,
    landing: Landing,
    direct: bool,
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

struct Flights {
    request: Option<Carrying>,
    forget: Option<ForgetChain>,
    cancels: KVec<ChainId>,
    listening: usize,
    replied: bool,
    direct_installed: bool,
    pending: Option<Received>,
    ended: Option<Death>,
}

enum Unlistened {
    Built(Error),
    Queued(Error),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForgetChain {
    Awaited(ChainId),
    Returned,
    Abandoned(ChainId),
}

impl Flights {
    fn sender_at_loss(&self) -> SenderAtLoss {
        match self.forget {
            Some(ForgetChain::Returned) => SenderAtLoss::Recording,
            Some(ForgetChain::Awaited(_) | ForgetChain::Abandoned(_)) | None => SenderAtLoss::Clear,
        }
    }
}

#[pin_data]
pub(super) struct ChannelLink {
    channel: Channel,
    #[pin]
    flights: Mutex<Flights>,
    #[pin]
    returned: CondVar,
}

enum Carried {
    Available,
    Refused,
    Lost,
}

impl ChannelLink {
    pub(super) fn new(channel: Channel) -> impl PinInit<Self> {
        pin_init!(Self {
            channel,
            flights <- new_mutex!(Flights {
                request: None,
                forget: None,
                cancels: KVec::new(),
                listening: 0,
                replied: false,
                direct_installed: false,
                pending: None,
                ended: None,
            }, "voidport::flights"),
            returned <- new_condvar!("voidport::chain_returned"),
        })
    }

    fn chain_of(&self, request: &Outbound<'_>) -> Result<Chain> {
        let mut chain = self.channel.frame(request.frame, request.reply_len)?;
        match request.data {
            PageData::None => {}
            PageData::Write(_) => request.parts(|part| chain.data(part))?,
            PageData::Read(_) => request.parts(|part| chain.read_into(part))?,
        }
        Ok(chain)
    }

    fn carry(
        &self,
        connection: &Connection,
        room: Room<'_>,
        ticket: &mut Ticket,
        chain: Chain,
        reply: &Arc<Reply>,
        direct: bool,
    ) -> Carried {
        let mut flights = self.flights.lock();
        let mut state = connection.state.lock();
        if state.death.is_some() {
            return Carried::Refused;
        }
        let refusal = if flights.request.is_some() {
            Some("two requests in flight on one channel")
        } else if !state.arm(ticket, reply.clone()) {
            Some("a request lost its claim before transmission")
        } else {
            None
        };
        if let Some(refusal) = refusal {
            drop(state);
            drop(flights);
            drop(room);
            connection.bury(Death::Local(refusal));
            return Carried::Refused;
        }
        let Some(landing) = reply.begin_fill() else {
            drop(state);
            drop(flights);
            drop(room);
            connection.bury(Death::Local("a request lost its waiting storage"));
            return Carried::Lost;
        };
        state.carried = true;
        drop(state);
        let id = chain.id();
        flights.request = Some(Carrying {
            chain: id,
            request_id: ticket.request_id(),
            opcode: ticket.opcode(),
            reply: reply.clone(),
            landing,
            direct,
        });
        drop(flights);
        let Err(error) = room.make_available(chain) else {
            return Carried::Available;
        };
        let mut flights = self.flights.lock();
        let ours = flights
            .request
            .as_ref()
            .is_some_and(|carrying| carrying.chain == id);
        let carrying = if ours { flights.request.take() } else { None };
        let ended = flights.ended.is_some();
        drop(flights);
        match carrying {
            Some(carrying) if ended => connection.settle_removed(carrying.into_removed()),
            Some(carrying) => {
                carrying.reply.abort_fill(Some(carrying.landing));
                connection.bury(Death::Transport(error));
            }
            None => connection.bury(Death::Local(
                "the record of a chain the device never got went missing",
            )),
        }
        Carried::Lost
    }

    fn listen(&self, wait: Wait) -> core::result::Result<(), Unlistened> {
        loop {
            if self.flights.lock().listening >= LISTENING {
                return Ok(());
            }
            let chain = self.channel.listen(LISTEN_LEN).map_err(Unlistened::Built)?;
            let room = self
                .channel
                .listen_room(chain.descriptors(), wait)
                .map_err(Unlistened::Queued)?;
            let mut flights = self.flights.lock();
            if flights.ended.is_some() {
                return Err(Unlistened::Queued(EIO));
            }
            if flights.listening >= LISTENING {
                return Ok(());
            }
            flights.listening += 1;
            drop(flights);
            if let Err(error) = room.make_available(chain) {
                self.flights.lock().listening -= 1;
                return Err(Unlistened::Queued(error));
            }
        }
    }

    fn take_notification(&self, connection: &Connection, returned: &Returned) -> Option<Received> {
        let ended = {
            let mut flights = self.flights.lock();
            flights.listening -= 1;
            flights.ended.is_some()
        };
        if ended {
            return None;
        }
        if returned.written() == 0 {
            connection.bury(Death::Transport(crate::errno::econnreset()));
            return None;
        }
        let received = match self.listen(Wait::Always) {
            Ok(()) => notification_in(connection, returned),
            Err(Unlistened::Built(error) | Unlistened::Queued(error)) => {
                Err(Death::Transport(error))
            }
        };
        received.inspect_err(|&death| connection.bury(death)).ok()
    }

    fn take_returned(&self, connection: &Connection, returned: Returned) -> Option<Received> {
        if returned.listens() {
            return self.take_notification(connection, &returned);
        }
        let mut flights = self.flights.lock();
        if self.take_control(&mut flights, returned.id()) {
            return None;
        }
        let ours = flights
            .request
            .as_ref()
            .is_some_and(|carrying| carrying.chain == returned.id());
        let carrying = if ours { flights.request.take() } else { None };
        let ended = flights.ended.is_some();
        drop(flights);
        let Some(carrying) = carrying else {
            connection.bury(Death::Local(
                "a chain returned that no request made available",
            ));
            return None;
        };
        if ended {
            connection.settle_removed(carrying.into_removed());
            return None;
        }
        let received = Self::answer_chain(connection, returned, carrying);
        if matches!(received, Some(Received::Taken | Received::Callerless(_))) {
            self.flights.lock().replied = true;
        }
        received
    }

    fn take_control(&self, flights: &mut Flights, id: ChainId) -> bool {
        match flights.forget {
            Some(ForgetChain::Awaited(awaited)) if awaited == id => {
                flights.forget = Some(ForgetChain::Returned);
                self.returned.notify_all();
                return true;
            }
            Some(ForgetChain::Abandoned(abandoned)) if abandoned == id => {
                flights.forget = None;
                return true;
            }
            _ => {}
        }
        let before = flights.cancels.len();
        flights.cancels.retain(|cancel| *cancel != id);
        flights.cancels.len() != before
    }

    fn install_direct(&self, connection: &Arc<Connection>) -> Result {
        {
            let flights = self.flights.lock();
            if flights.direct_installed || flights.ended.is_some() {
                return Ok(());
            }
        }
        let handler = Arc::new(ConnectionReturn(connection.clone()), GFP_KERNEL)?;
        let mut flights = self.flights.lock();
        if flights.direct_installed || flights.ended.is_some() {
            return Ok(());
        }
        self.channel.set_direct(handler);
        flights.direct_installed = true;
        Ok(())
    }

    fn answer_chain(
        connection: &Connection,
        returned: Returned,
        carrying: Carrying,
    ) -> Option<Received> {
        if returned.written() == 0 {
            let death = Death::Transport(crate::errno::econnreset());
            return Self::end_unanswered(connection, death, carrying);
        }
        let source = returned.reply();
        let mut header = [0u8; FRAME_HEADER_LEN];
        let head = match read_header(&source, &mut header) {
            Ok(true) => FrameHeader::parse(&header)
                .and_then(|head| head.validate().map(|()| head))
                .map_err(|fault| Death::Protocol(Fault::Framing(fault))),
            Ok(false) => Err(Death::Transport(crate::errno::econnreset())),
            Err(error) => Err(death_of(error)),
        };
        let head = match head {
            Ok(head) => head,
            Err(death) => return Self::end_unanswered(connection, death, carrying),
        };
        if head.kind() != FrameKind::Response || head.request_id.get() != carrying.request_id {
            let death = Death::Protocol(Fault::Link(
                "a chain returned with a message that is not the reply to its request",
            ));
            return Self::end_unanswered(connection, death, carrying);
        }
        if let Err((death, _)) = connection.route(carrying.request_id, head.opcode.get()) {
            connection.lose(death, carrying.into_removed());
            return None;
        }
        let Carrying {
            request_id,
            opcode,
            reply,
            mut landing,
            ..
        } = carrying;
        let filled = fill_chain(&returned, &source, &header, &mut landing);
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
            connection.lose(death, removed);
            return None;
        }
        Some(reply.end_fill(landing))
    }

    fn end_unanswered(
        connection: &Connection,
        death: Death,
        carrying: Carrying,
    ) -> Option<Received> {
        let state = connection.state.lock();
        if state.death.is_some() {
            drop(state);
            connection.settle_removed(carrying.into_removed());
            return None;
        }
        carrying.reply.abort_fill(Some(carrying.landing));
        drop(state);
        connection.bury(death);
        None
    }
}

struct ConnectionReturn(Arc<Connection>);

impl DirectReturn for ConnectionReturn {
    fn try_complete(&self, returned: Returned) -> DirectOutcome {
        self.0.try_complete(returned)
    }
}

impl Link for ChannelLink {
    fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<Option<usize>> {
        self.channel.data_room(frame_len, reply_len).map(Some)
    }

    fn entries_budget(&self, frame_len: usize, max_reply: usize) -> Result<u32> {
        let pages = self.channel.data_room(frame_len, 0)?;
        super::entries_budget(pages.saturating_mul(PAGE_SIZE).min(max_reply))
    }

    fn transmit(
        &self,
        connection: &Connection,
        ticket: &mut Ticket,
        request: &Outbound<'_>,
        reply: Arc<Reply>,
    ) -> Transmit {
        if kernel::current!().signal_pending() {
            connection.abandon_claim(ticket);
            return Transmit::Cancelled;
        }
        if ticket.opcode() == Opcode::Subscribe {
            match self.listen(Wait::Interruptible) {
                Ok(()) => {}
                Err(Unlistened::Built(error)) => {
                    connection.abandon_claim(ticket);
                    return Transmit::Failed(error);
                }
                Err(Unlistened::Queued(error)) => return unqueued(connection, ticket, error),
            }
        }
        let chain = match self.chain_of(request) {
            Ok(chain) => chain,
            Err(error) => {
                connection.abandon_claim(ticket);
                return Transmit::Failed(error);
            }
        };
        let room = match self.channel.room(chain.descriptors(), Wait::Interruptible) {
            Ok(room) => room,
            Err(error) => return unqueued(connection, ticket, error),
        };
        match self.carry(connection, room, ticket, chain, &reply, true) {
            Carried::Available => Transmit::Written,
            Carried::Refused | Carried::Lost => Transmit::Dead,
        }
    }

    fn send_callerless(
        &self,
        connection: &Connection,
        mut ticket: Ticket,
        frame: &[u8],
        reply: Arc<Reply>,
    ) -> Result {
        let chain = match reply
            .reply_area()
            .and_then(|area| self.channel.frame(frame, area))
        {
            Ok(chain) => chain,
            Err(error) => {
                connection.abandon(ticket);
                return Err(error);
            }
        };
        let room = match self.channel.room(chain.descriptors(), Wait::Always) {
            Ok(room) => room,
            Err(error) => {
                connection.abandon(ticket);
                connection.bury(Death::Transport(error));
                return Err(EIO);
            }
        };
        match self.carry(connection, room, &mut ticket, chain, &reply, false) {
            Carried::Available | Carried::Lost => Ok(()),
            Carried::Refused => Err(EIO),
        }
    }

    fn forget(
        &self,
        connection: &Connection,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
    ) -> Result<Forgot> {
        let mut frame = [0u8; FORGET_LEN];
        let (request_id, frame) =
            connection.record_forget(caller, node_id, nlookup, count, &mut frame)?;
        let chain = match self.channel.frame(frame, 0) {
            Ok(chain) => chain,
            Err(error) => return connection.withdraw_unsent_forget(request_id, error),
        };
        let room = match self.channel.room(chain.descriptors(), Wait::Always) {
            Ok(room) => room,
            Err(error) => {
                return connection.withdraw_forget_and_bury(request_id, Death::Transport(error));
            }
        };
        let id = chain.id();
        let mut flights = self.flights.lock();
        if flights.ended.is_some() {
            drop(flights);
            drop(room);
            return connection.withdraw_unsent_forget(request_id, EIO);
        }
        flights.forget = Some(ForgetChain::Awaited(id));
        drop(flights);
        if let Err(error) = room.make_available(chain) {
            let mut flights = self.flights.lock();
            if flights.forget == Some(ForgetChain::Awaited(id)) {
                flights.forget = None;
            }
            drop(flights);
            return connection.withdraw_forget_and_bury(request_id, Death::Transport(error));
        }
        let mut flights = self.flights.lock();
        while flights.forget == Some(ForgetChain::Awaited(id)) && flights.ended.is_none() {
            self.returned.wait(&mut flights);
        }
        drop(flights);
        let forgot = connection.confirm_forget(request_id);
        let mut flights = self.flights.lock();
        flights.forget = match flights.forget {
            Some(ForgetChain::Awaited(id)) => Some(ForgetChain::Abandoned(id)),
            Some(ForgetChain::Returned | ForgetChain::Abandoned(_)) | None => None,
        };
        drop(flights);
        self.returned.notify_all();
        Ok(forgot)
    }

    fn cancel(&self, connection: &Connection, request_id: u64) {
        let still_in_flight = |flights: &Flights| {
            flights.ended.is_none()
                && flights
                    .request
                    .as_ref()
                    .is_some_and(|carrying| carrying.request_id == request_id)
        };
        let warn_unsent = |reason: &str| {
            if connection.death().is_none() {
                warn_limited!(
                    Transport,
                    "advisory cancel of request {request_id} was not sent: {reason}"
                );
            }
        };
        {
            let mut flights = self.flights.lock();
            if !still_in_flight(&flights) {
                return;
            }
            if flights.cancels.reserve(1, GFP_KERNEL).is_err() {
                drop(flights);
                warn_unsent("out of memory reserving cancel slot");
                return;
            }
        }
        let mut buffer = [0u8; CANCEL_LEN];
        let Ok(frame) = connection.encode_cancel(request_id, &mut buffer) else {
            warn_unsent("could not encode cancel frame");
            return;
        };
        let Ok(chain) = self.channel.frame(frame, 0) else {
            warn_unsent("could not allocate cancel chain");
            return;
        };
        let Ok(room) = self
            .channel
            .listen_room(chain.descriptors(), Wait::Interruptible)
        else {
            warn_unsent("no high-priority queue room available");
            return;
        };
        let chain_id = chain.id();
        let mut flights = self.flights.lock();
        if !still_in_flight(&flights) {
            return;
        }
        if flights.cancels.push_within_capacity(chain_id).is_err() {
            drop(flights);
            drop(room);
            warn_unsent("cancel tracking capacity exhausted");
            return;
        }
        drop(flights);
        if room.make_available(chain).is_err() {
            let mut flights = self.flights.lock();
            flights.cancels.retain(|id| *id != chain_id);
            drop(flights);
            warn_unsent("high-priority queue did not accept cancel chain");
        }
    }

    fn try_complete(&self, connection: &Connection, returned: Returned) -> DirectOutcome {
        if returned.listens() {
            return DirectOutcome::Defer(returned);
        }
        let carrying = {
            let mut flights = self.flights.lock();
            if flights.ended.is_some() {
                return DirectOutcome::Defer(returned);
            }
            if self.take_control(&mut flights, returned.id()) {
                return DirectOutcome::Handled;
            }
            if !flights.replied || flights.pending.is_some() {
                return DirectOutcome::Defer(returned);
            }
            let direct_hit = flights
                .request
                .as_ref()
                .is_some_and(|carrying| carrying.direct && carrying.chain == returned.id());
            if !direct_hit {
                return DirectOutcome::Defer(returned);
            }
            flights.request.take()
        };
        let Some(carrying) = carrying else {
            return DirectOutcome::Defer(returned);
        };
        match Self::answer_chain(connection, returned, carrying) {
            None | Some(Received::Taken | Received::Dropped) => DirectOutcome::Handled,
            Some(received) => {
                self.flights.lock().pending = Some(received);
                DirectOutcome::Wake
            }
        }
    }

    fn receive(&self, connection: &Arc<Connection>) -> core::result::Result<Received, Death> {
        if let Err(error) = self.install_direct(connection) {
            warn_limited!(
                Transport,
                "direct completion handler was not installed: {error:?}"
            );
        }
        loop {
            if let Some(pending) = self.flights.lock().pending.take() {
                return Ok(pending);
            }
            match self.channel.next(Wait::Always) {
                Ok(Next::Returned(returned)) => {
                    if let Some(received) = self.take_returned(connection, returned) {
                        return Ok(received);
                    }
                }
                Ok(Next::Woken) => {}
                Ok(Next::Closed) | Err(_) => break,
            }
        }
        let mut flights = self.flights.lock();
        if let Some(pending) = flights.pending.take() {
            return Ok(pending);
        }
        loop {
            if let Some(death) = flights.ended {
                return Err(death);
            }
            self.returned.wait(&mut flights);
        }
    }

    fn drain(&self, connection: &Connection) -> Result {
        loop {
            match self.channel.next(Wait::Interruptible)? {
                Next::Returned(returned) => drop(self.take_returned(connection, returned)),
                Next::Woken => {}
                Next::Closed => return Ok(()),
            }
        }
    }

    fn end(&self, connection: &Connection, _ending: Ending, death: Death) -> bool {
        let mut flights = self.flights.lock();
        if flights.ended.is_some() {
            return false;
        }
        flights.ended = Some(death);
        connection.record(death);
        drop(flights);
        self.returned.notify_all();
        self.channel.shut();
        true
    }

    fn wait_for_senders(&self) {
        let mut flights = self.flights.lock();
        while !flights.sender_at_loss().lets_loss_take_forgets() {
            self.returned.wait(&mut flights);
        }
    }

    fn abort(&self) {
        self.channel.shut();
    }

    fn window(&self) -> Option<ChannelWindow> {
        self.channel.window()
    }
}

fn unqueued(connection: &Connection, ticket: &mut Ticket, error: Error) -> Transmit {
    connection.abandon_claim(ticket);
    if error == ERESTARTSYS {
        return Transmit::Cancelled;
    }
    connection.bury(Death::Transport(error));
    Transmit::Dead
}

fn notification_in(
    connection: &Connection,
    returned: &Returned,
) -> core::result::Result<Received, Death> {
    let source = returned.reply();
    let mut header = [0u8; FRAME_HEADER_LEN];
    match read_header(&source, &mut header) {
        Ok(true) => {}
        Ok(false) => return Err(Death::Transport(crate::errno::econnreset())),
        Err(error) => return Err(death_of(error)),
    }
    let head = FrameHeader::parse(&header)
        .and_then(|head| head.validate().map(|()| head))
        .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?;
    if head.kind() != FrameKind::Notification {
        return Err(Death::Protocol(Fault::Link(
            "a listen chain returned with a message that is not a notification",
        )));
    }
    let mut message = [0u8; NOTIFICATION_LEN];
    message[..FRAME_HEADER_LEN].copy_from_slice(&header);
    let (len, follows) = match read_rest(&source, &mut message, FRAME_HEADER_LEN) {
        Ok(ReadFrame::Whole(len, follows)) => (len, follows),
        Ok(ReadFrame::BufferTooSmall { .. }) => return Ok(Received::Dropped),
        Err(error) => return Err(death_of(error)),
    };
    skip_follows(&source, follows).map_err(death_of)?;
    if !source.is_empty() {
        return Err(Death::Protocol(Fault::Link(
            "the device wrote more into a listen chain than its notification",
        )));
    }
    let Some(notification) = Notification::of(&message[..len], connection.generation())
        .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?
    else {
        return Ok(Received::Dropped);
    };
    let notification = KBox::new(notification, GFP_KERNEL)
        .map_err(|_| Death::Local("a notification did not fit in memory"))?;
    Ok(Received::Notification(notification))
}

fn skip_follows(source: &ChainReply<'_>, follows: Follows) -> core::result::Result<(), ReadError> {
    match follows {
        Follows::Nothing => Ok(()),
        Follows::Data(len) => source.discard(len as usize).map_err(ReadError::Transport),
        Follows::Pieces(kind) => {
            let bound = kind.piece_bound(&LIMITS).map_or(u64::MAX, u64::from);
            loop {
                match read_piece(source)? {
                    Piece::Closing(_) => return Ok(()),
                    Piece::Of(len) => {
                        piece::check(len, bound).map_err(ReadError::Framing)?;
                        source.discard(len as usize).map_err(ReadError::Transport)?;
                    }
                }
            }
        }
    }
}

fn fill_chain(
    returned: &Returned,
    source: &ChainReply<'_>,
    header: &[u8; FRAME_HEADER_LEN],
    landing: &mut Landing,
) -> core::result::Result<(), Death> {
    let mut arrival = Arrival::InPlace {
        room: returned.data_area_len(),
        placed: 0,
    };
    fill(source, header, landing, &mut arrival)?;
    let read = source.consumed() + arrival.placed();
    if read != returned.written() {
        return Err(Death::Protocol(Fault::Link(
            "the device wrote another count of bytes into a chain than its reply accounts for",
        )));
    }
    Ok(())
}

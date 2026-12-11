// SPDX-License-Identifier: GPL-2.0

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
use crate::virtio::{Chain, Channel, ChannelWindow, Reply as ChainReply, Returned, Room, Wait};
use crate::wire::{
    read_header, read_piece, read_rest, Caller, Piece, ReadError, ReadFrame, Source, LIMITS,
};

/// How many listen chains the device has of a subscribed connection: one into
/// which the server writes the next notification while the connection reads
/// the one returned before, which is replaced before it is handled.
const LISTENING: usize = 2;

/// The room of a listen chain: as long as the longest notification the mount
/// reads, which the server sends only when it fits.
const LISTEN_LEN: usize = NOTIFICATION_LEN;

/// A request in a chain that the device has, and where the reply lands,
/// which the reader has from the moment the chain is made available.
struct Carrying {
    chain: ChainId,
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

struct Flights {
    /// The request whose chain the device has. The pool lends a connection to
    /// one request at a time.
    request: Option<Carrying>,
    /// The chain of the forget being sent, until the device returned it and
    /// its sender confirmed the forget.
    forget: Option<ForgetChain>,
    /// The chains of Cancel requests the device has not returned yet.
    cancels: KVec<ChainId>,
    /// How many listen chains the device has.
    listening: usize,
    /// Why the connection ended, once [`Link::end`] recorded it.
    ended: Option<Death>,
}

/// Why a listen chain was not made available.
enum Unlistened {
    /// The chain could not be built, and nothing of it reached the device.
    Built(Error),
    /// The wait for room ended, the queue did not take the chain, or the
    /// connection ended.
    Queued(Error),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForgetChain {
    /// The device has the chain, and the sender waits until it returns.
    Awaited(ChainId),
    /// The device read the forget, and its sender has yet to confirm it.
    Returned,
    /// The connection ended first, and the sender recorded the forget
    /// without waiting for the chain.
    Abandoned(ChainId),
}

impl Flights {
    /// What became of a chain the device has not returned is unknown, so the
    /// loss settles its forget by asking.
    fn sender_at_loss(&self) -> SenderAtLoss {
        match self.forget {
            Some(ForgetChain::Returned) => SenderAtLoss::Recording,
            Some(ForgetChain::Awaited(_) | ForgetChain::Abandoned(_)) | None => SenderAtLoss::Clear,
        }
    }
}

/// A channel of a virtio device, and the chains of the connection on it.
///
/// Every chain is recorded in `flights` before it is made available, under
/// the lock of `flights`, which the end of the connection acquires too, so a
/// chain is recorded only on a connection that lives, and the reader finds
/// the record of every chain the device returns. The chain is made available
/// once the lock of `flights` is released, since the queue may wait for room
/// for it, and the end of the connection acquires the lock of `flights`
/// before the shut of the channel ends that wait. The queue takes no chain of
/// a channel that is shut, and a chain it took between the end and the shut
/// returns as any chain of a connection that ended does. A chain the queue
/// did not take is removed from `flights` again. The lock of a queue is
/// acquired before the lock of `flights`, and the lock of `flights` before
/// the lock of the state of the connection. The shut of the channel ends
/// every wait for room of a chain of the connection.
///
/// A subscribe makes [`LISTENING`] listen chains available first, in which
/// the notifications of the subscription arrive, and each listen chain the
/// device returns with a notification is replaced before the notification is
/// read. The device returns them with nothing written once the channel ends.
#[pin_data]
pub(super) struct ChannelLink {
    channel: Channel,
    #[pin]
    flights: Mutex<Flights>,
    /// Notified when the chain of a forget returns, when its sender
    /// confirmed the forget, and when the connection ends.
    #[pin]
    returned: CondVar,
}

enum Carried {
    Available,
    /// The connection is dead, and the claim of the request is retired.
    Refused,
    /// The connection died with the reply of the request armed, which the
    /// death path ends.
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
                ended: None,
            }, "voidport::flights"),
            returned <- new_condvar!("voidport::chain_returned"),
        })
    }

    /// The chain of `request`: its frame, the room for its reply, and the
    /// parts of its data, which the device reads for a write and fills for a
    /// read.
    fn chain_of(&self, request: &Outbound<'_>) -> Result<Chain> {
        let mut chain = self.channel.frame(request.frame, request.reply_len)?;
        match request.data {
            PageData::None => {}
            PageData::Write(_) => request.parts(|part| chain.data(part))?,
            PageData::Read(_) => request.parts(|part| chain.read_into(part))?,
        }
        Ok(chain)
    }

    /// Arms `reply` with `ticket` and hands its landing to the reader, under
    /// the locks of the flights and of the state of `connection`, which the
    /// death of the connection acquires too, and then makes `chain`
    /// available in `room` with neither lock held. A chain the queue does not
    /// take is removed from the flights again. When the connection ended
    /// meanwhile, its death removed the request from the table and left the
    /// reply to the holder of the chain, which settles it as the reader
    /// settles a reply it took out of the table.
    fn carry(
        &self,
        connection: &Connection,
        room: Room<'_>,
        ticket: &mut Ticket,
        chain: Chain,
        reply: &Arc<Reply>,
    ) -> Carried {
        let mut flights = self.flights.lock();
        let mut state = connection.state.lock();
        if state.death.is_some() {
            // Connection burial has already retired the claim.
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

    /// Makes listen chains available until the device has [`LISTENING`] of
    /// them, with the wait for room given by `wait`. Each is counted under
    /// the lock of the flights before it is made available, so none is
    /// counted on a connection that ended, which is `EIO`.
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

    /// Reads the notification in `returned`, a listen chain, once another
    /// listen chain took its place. `None` when it contains no message for
    /// the reader to report: the chain of a connection that ended, or one
    /// with nothing written, which shows that the channel is not open.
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

    /// Marks the chain of the forget returned, or removes the request that
    /// `returned` was made available for from the flights and reads the reply
    /// in it, or reads the notification in a listen chain. `None` when it
    /// contains no message for the reader to report: the chain of a forget,
    /// or one of a connection that ended.
    fn take_returned(&self, connection: &Connection, returned: Returned) -> Option<Received> {
        if returned.listens() {
            return self.take_notification(connection, &returned);
        }
        let mut flights = self.flights.lock();
        match flights.forget {
            Some(ForgetChain::Awaited(id)) if id == returned.id() => {
                flights.forget = Some(ForgetChain::Returned);
                drop(flights);
                self.returned.notify_all();
                return None;
            }
            Some(ForgetChain::Abandoned(id)) if id == returned.id() => {
                flights.forget = None;
                return None;
            }
            _ => {}
        }
        let before = flights.cancels.len();
        flights.cancels.retain(|id| *id != returned.id());
        if flights.cancels.len() != before {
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
            // The death removed the request from the table and left the
            // reply to the reader.
            connection.settle_removed(carrying.into_removed());
            return None;
        }
        Self::answer_chain(connection, &returned, carrying)
    }

    /// Reads the reply in `returned` for the request of `carrying`, and
    /// hands it to the request. `None` when the connection ended over it.
    fn answer_chain(
        connection: &Connection,
        returned: &Returned,
        carrying: Carrying,
    ) -> Option<Received> {
        // The device returns a chain with nothing written on a channel that
        // is not open.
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
        // The table returns the reply that `carrying` has.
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
        let filled = fill_chain(returned, &source, &header, &mut landing).and_then(|()| {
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

    /// Ends `connection` with `death` over the chain of `carrying`, whose
    /// request is in the table unless a death removed it meanwhile, and ends
    /// its reply the way it leaves the table.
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
        // The burial of the table ends the reply, which waits again.
        carrying.reply.abort_fill(Some(carrying.landing));
        drop(state);
        connection.bury(death);
        None
    }
}

impl Link for ChannelLink {
    fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<Option<usize>> {
        self.channel.data_room(frame_len, reply_len).map(Some)
    }

    /// A signal ends the wait for room on the queue and cancels the request:
    /// nothing of it reached the device. The chain is [`Transmit::Written`]
    /// once the device has it.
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
        match self.carry(connection, room, ticket, chain, &reply) {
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
        // The cleanup waits for room as it waits for a stream to accept a
        // frame: no signal ends the wait, only the end of the connection or
        // the removal of the device.
        let room = match self.channel.room(chain.descriptors(), Wait::Always) {
            Ok(room) => room,
            Err(error) => {
                connection.abandon(ticket);
                connection.bury(Death::Transport(error));
                return Err(EIO);
            }
        };
        match self.carry(connection, room, &mut ticket, chain, &reply) {
            // The table owns completion, also after a death.
            Carried::Available | Carried::Lost => Ok(()),
            Carried::Refused => Err(EIO),
        }
    }

    /// Makes the chain of the forget available, and waits until the device
    /// returned it or the connection ended, so a reply still shows that the
    /// server read every forget sent before the request of that reply.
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
        // A forget has no reply.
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
        // A death leaves the forget to the settling of the loss.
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
        // Send on the high-priority queue so blocked requests filling the
        // request queues never block a cancel. Without `FatalSignalsOnly`, a
        // full high-priority queue also returns `ERESTARTSYS` immediately for
        // the pending signal instead of deadlocking.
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

    /// No signal ends the wait: until the device returned a chain, it may
    /// write into the pages of the landing, and it returns every chain.
    fn receive(&self, connection: &Connection) -> core::result::Result<Received, Death> {
        while let Ok(Some(returned)) = self.channel.next(Wait::Always) {
            if let Some(received) = self.take_returned(connection, returned) {
                return Ok(received);
            }
        }
        // The end of the connection shut the channel, and the device returned
        // every chain of it.
        let mut flights = self.flights.lock();
        loop {
            if let Some(death) = flights.ended {
                return Err(death);
            }
            self.returned.wait(&mut flights);
        }
    }

    /// Settles every chain the device returns after the connection ended,
    /// until it returned all of them or a signal ends the wait.
    fn drain(&self, connection: &Connection) -> Result {
        while let Some(returned) = self.channel.next(Wait::Interruptible)? {
            // A connection that ended reports no reply to anyone.
            drop(self.take_returned(connection, returned));
        }
        Ok(())
    }

    /// Records the death and shuts the channel, either way the connection
    /// ends: the server ends the channel once the device returned every
    /// chain of it. A chain is made available only under the lock of the
    /// flights on a connection whose death is not recorded, so none is made
    /// available after the death. The channel is shut once the lock of the
    /// flights is released, since a sender holds the lock of a queue while
    /// it acquires the lock of the flights, and the shut waits for room on a
    /// queue.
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

/// Ends the request of `ticket`, whose chain did not reach the device, with
/// `error`: a signal cancels it, and anything else ends the connection.
fn unqueued(connection: &Connection, ticket: &mut Ticket, error: Error) -> Transmit {
    connection.abandon_claim(ticket);
    if error == ERESTARTSYS {
        return Transmit::Cancelled;
    }
    connection.bury(Death::Transport(error));
    Transmit::Dead
}

/// Reads the notification in `returned`, a listen chain: its frame, then the
/// data or the pieces that follow it, which end where the device stopped
/// writing. One longer than the buffer of a notification, or one the mount
/// does not know, is dropped.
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

/// Reads and drops what follows a notification in `source`: its data, or its
/// pieces up to and including its closing piece.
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

/// Reads the rest of the reply in `returned` from `source`, its reply area
/// after the header read into `header`, into `landing`, the data of a read
/// counted where the device put it, and checks that the reply accounts for
/// every byte the device wrote.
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

// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::frame::{FrameHeader, FrameKind, FRAME_HEADER_LEN};
use voidport_proto::ops::connection::CancelRequest;
use voidport_session::sending::{Sending, Shutdown, Start};
use voidport_session::table::Ticket;
use zerocopy::byteorder::little_endian::U64;

use super::ahead::{self, StreamHandoff};
use super::{
    death_of, fill, Arrival, Connection, Count, Death, Ending, Fault, Forgot, Link, Notification,
    Outbound, PageData, Received, Removed, Reply, Transmit, FORGET_LEN, NOTIFICATION_LEN,
};
use crate::part::Part;
use crate::socket::{Continued, Stream};
use crate::task::FatalSignalsOnly;
use crate::wire::{encode, read_header, read_message, request_len, Caller, Message, PieceReader};

const CANCEL_LEN: usize = request_len::<CancelRequest>(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum SendMode {
    /// Any signal ends the wait of a caller.
    Foreground,
    /// Only a fatal signal ends the wait of the cleanup, which a kernel
    /// thread sleeps through without counting as hung.
    Cleanup,
}

#[pin_data]
pub(super) struct StreamLink {
    stream: Stream,
    /// The single serialization point of the stream: every frame is written
    /// while it is held, so two frames never interleave on the socket.
    #[pin]
    send: Mutex<Sending>,
    #[pin]
    send_ready: CondVar,
}

struct Sender<'a>(&'a StreamLink);

impl Drop for Sender<'_> {
    fn drop(&mut self) {
        let mut send = self.0.send.lock();
        self.0.shut_down(send.end_frame());
        drop(send);
        self.0.send_ready.notify_all();
    }
}

impl StreamLink {
    pub(super) fn new(stream: Stream) -> impl PinInit<Self> {
        pin_init!(Self {
            stream,
            send <- new_mutex!(Sending::default(), "voidport::send"),
            send_ready <- new_condvar!("voidport::send_ready"),
        })
    }

    fn shut_down(&self, shutdown: Shutdown) {
        match shutdown {
            Shutdown::SendingDirection => self.stream.shutdown_send(),
            Shutdown::Nothing => {}
        }
    }

    /// Reserves the writing of one complete frame without holding a mutex
    /// over peer I/O. Every waiter leaves with `EIO` once the connection
    /// ended, which wakes it, so none waits behind a frame that a dying
    /// connection never finishes. A signal that [`SendMode`] lets through
    /// ends the wait with `ERESTARTSYS`. Releasing the sender wakes both
    /// classes.
    fn sender(&self, mode: SendMode) -> Result<Sender<'_>> {
        let mut send = self.send.lock();
        loop {
            match send.start() {
                Start::Started => return Ok(Sender(self)),
                Start::Ended => return Err(EIO),
                Start::Busy => {
                    let _signals = (mode == SendMode::Cleanup).then(FatalSignalsOnly::enter);
                    if self.send_ready.wait_interruptible(&mut send) {
                        return Err(ERESTARTSYS);
                    }
                }
            }
        }
    }

    fn send_cleanup_frame(&self, frame: &[u8]) -> Result {
        self.stream.send_interruptibly(frame).map(|_| ())
    }

    /// Sends a Cancel of the request `request_id`, whose reply then closes. A
    /// Cancel whose write fails is not sent again: the failed write ends the
    /// connection, and the end of a connection ends its requests in the
    /// server.
    fn cancel(&self, connection: &Connection, request_id: u64) -> core::result::Result<(), Death> {
        // Sending ends only once the death of the connection is recorded.
        let _serialized = self.sender(SendMode::Cleanup).map_err(|_| {
            connection
                .death()
                .unwrap_or(Death::Local("sending ended on a live connection"))
        })?;
        let id = connection.take_request_id()?;
        let body = CancelRequest {
            request_id: U64::new(request_id),
        };
        let mut buffer = [0u8; CANCEL_LEN];
        let frame = encode(&mut buffer, id, Caller::default(), 0, &body, &[])
            .map_err(|_| Death::Local("a cancel did not fit its frame"))?;
        self.send_cleanup_frame(frame).map_err(|error| {
            let death = Death::Transport(error);
            connection.bury(death);
            death
        })
    }

    /// Feeds the stream of the rest of the reply to the read `request_id`
    /// from `source` through `handoff` until the stream ends, and returns
    /// what the reply still owes. `rest` is what is left of the piece read
    /// last. The connection goes back once the stream ended.
    fn feed_stream(
        &self,
        connection: &Connection,
        request_id: u64,
        source: &PieceReader<'_>,
        (handoff, rest): (Arc<StreamHandoff>, u32),
        received: Received,
    ) -> core::result::Result<Received, Death> {
        let cleanup = match received {
            Received::Callerless(cleanup) => cleanup,
            Received::Taken | Received::Dropped | Received::Notification(_) => None,
        };
        let cancel = || self.cancel(connection, request_id);
        ahead::feed(source, cancel, rest, &handoff)?;
        caught_up(source)?;
        connection.unpark();
        Ok(Received::Callerless(cleanup))
    }
}

/// Ends the connection when `source`, the reader of a reply whose closing
/// piece was read, holds bytes it took in ahead and never read: they belong
/// to no message, and the next message would start without them.
fn caught_up(source: &PieceReader<'_>) -> core::result::Result<(), Death> {
    if source.is_caught_up() {
        Ok(())
    } else {
        Err(Death::Local(
            "reply ended with unread lookahead bytes buffered",
        ))
    }
}

impl Link for StreamLink {
    fn data_room(&self, _frame_len: usize, _reply_len: usize) -> Result<Option<usize>> {
        Ok(None)
    }

    /// The data that follows a frame is part of it here. While the frame and
    /// its data are sent, only a fatal signal ends the send, and the
    /// connection with it: a long send that any signal could end partway
    /// would end the connection at every signal.
    fn transmit(
        &self,
        connection: &Connection,
        ticket: &mut Ticket,
        request: &Outbound<'_>,
        reply: Arc<Reply>,
    ) -> Transmit {
        let serialized = match self.sender(SendMode::Foreground) {
            Ok(sender) => sender,
            Err(error) => {
                connection.abandon_claim(ticket);
                return if error == ERESTARTSYS {
                    Transmit::Cancelled
                } else {
                    Transmit::Dead
                };
            }
        };
        if kernel::current!().signal_pending() {
            connection.abandon_claim(ticket);
            return Transmit::Cancelled;
        }
        {
            let mut state = connection.state.lock();
            if state.death.is_some() {
                // Connection burial has already retired this claim.
                return Transmit::Dead;
            }
            if !state.arm(ticket, reply.clone()) {
                drop(state);
                connection.bury(Death::Local("a request lost its claim before transmission"));
                reply.fail();
                return Transmit::Dead;
            }
            state.carried = true;
        }
        // The data of a read arrives in the pieces of its reply.
        let mut data_left = match request.data {
            PageData::Write(_) => request.data_len,
            PageData::None | PageData::Read(_) => 0,
        };
        let written = self
            .stream
            .send_killably(request.frame, continued(data_left))
            .and_then(|()| match request.data {
                PageData::Write(_) => request.parts(|part| {
                    data_left = data_left.saturating_sub(part.len());
                    send_part(&self.stream, part, continued(data_left))
                }),
                PageData::None | PageData::Read(_) => Ok(()),
            });
        if let Err(error) = written {
            connection.bury(Death::Transport(error));
            return if kernel::current!().signal_pending() {
                Transmit::Cancelled
            } else {
                Transmit::Dead
            };
        }
        drop(serialized);
        Transmit::Written
    }

    fn send_callerless(
        &self,
        connection: &Connection,
        mut ticket: Ticket,
        frame: &[u8],
        reply: Arc<Reply>,
    ) -> Result {
        let _serialized = self.sender(SendMode::Cleanup).inspect_err(|_| {
            connection.abandon_claim(&mut ticket);
        })?;
        {
            let mut state = connection.state.lock();
            if state.death.is_some() {
                // Connection burial has already retired this claim.
                return Err(EIO);
            }
            if !state.arm(&mut ticket, reply) {
                drop(state);
                connection.bury(Death::Local("a request lost its claim before transmission"));
                return Err(EIO);
            }
            state.carried = true;
        }
        if let Err(error) = self.send_cleanup_frame(frame) {
            connection.bury(Death::Transport(error));
        }
        // The table owns completion. The producer can send the next request
        // immediately, without retaining this reply or waiting for the peer.
        Ok(())
    }

    /// Writes the forget under the send lock, so it is recorded and written
    /// in the order of the frames on the stream.
    fn forget(
        &self,
        connection: &Connection,
        caller: Caller,
        node_id: u64,
        nlookup: u64,
        count: Count,
    ) -> Result<Forgot> {
        let _serialized = self.sender(SendMode::Cleanup)?;
        let mut frame = [0u8; FORGET_LEN];
        let (request_id, frame) =
            connection.record_forget(caller, node_id, nlookup, count, &mut frame)?;
        match self.send_cleanup_frame(frame) {
            Ok(()) => Ok(connection.confirm_forget(request_id)),
            Err(error) => connection.withdraw_forget_and_bury(request_id, Death::Transport(error)),
        }
    }

    fn receive(&self, connection: &Connection) -> core::result::Result<Received, Death> {
        let stream = &self.stream;
        let mut header = [0u8; FRAME_HEADER_LEN];
        match read_header(stream, &mut header) {
            Ok(true) => {}
            Ok(false) => return Err(Death::Transport(crate::errno::econnreset())),
            Err(error) => return Err(death_of(error)),
        }
        let head =
            FrameHeader::parse(&header).map_err(|fault| Death::Protocol(Fault::Framing(fault)))?;
        head.validate()
            .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?;
        match head.kind() {
            FrameKind::Response => {}
            // A notification is the reply to no request, so it wakes no
            // waiter and retires no id. One that does not fit the buffer, or
            // that the mount does not know, is read to its end and dropped,
            // pieces included.
            FrameKind::Notification => {
                let mut buffer = [0u8; NOTIFICATION_LEN];
                let Message::Whole(message) =
                    read_message(stream, &header, &mut buffer).map_err(death_of)?
                else {
                    return Ok(Received::Dropped);
                };
                let Some(notification) = Notification::of(message, connection.generation())
                    .map_err(|fault| Death::Protocol(Fault::Framing(fault)))?
                else {
                    return Ok(Received::Dropped);
                };
                let notification = KBox::new(notification, GFP_KERNEL)
                    .map_err(|_| Death::Local("a notification did not fit in memory"))?;
                return Ok(Received::Notification(notification));
            }
            FrameKind::Request => return Err(Death::Protocol(Fault::RequestFromServer)),
        }
        let request_id = head.request_id.get();
        let raw_opcode = head.opcode.get();
        let armed = match connection.route(request_id, raw_opcode) {
            Ok(armed) => armed,
            // Cleanup completion must follow source termination, even when
            // the receiver owns the last buffer of the reply.
            Err((death, Some(armed))) => {
                let removed = Removed {
                    request_id,
                    opcode: armed.opcode,
                    reply: armed.into_reply(),
                    landing: None,
                };
                return Err(connection.lose(death, removed));
            }
            Err((death, None)) => return Err(death),
        };
        let opcode = armed.opcode;
        let reply = armed.into_reply();
        let Some(mut landing) = reply.begin_fill() else {
            // A reply that is not waiting for a message is one the death path
            // already ended, and a death is recorded once.
            return Err(Death::Local("a response lost its waiting storage"));
        };
        let removed = |landing| Removed {
            request_id,
            opcode,
            reply: reply.clone(),
            landing: Some(landing),
        };
        // The reply is read through one reader, which reads every length
        // word it takes in ahead before the closing piece of the reply.
        let source = PieceReader::new(stream);
        if let Err(death) = fill(&source, &header, &mut landing, &mut Arrival::Inline) {
            return Err(connection.lose(death, removed(landing)));
        }
        if let Err(error) = reply.validate(landing.bytes()) {
            let death = Death::Protocol(Fault::Framing(error));
            return Err(connection.lose(death, removed(landing)));
        }
        let Some(streaming) = landing.stream_rest() else {
            if let Err(death) = caught_up(&source) {
                return Err(connection.lose(death, removed(landing)));
            }
            return Ok(reply.end_fill(landing));
        };
        // The rest of the reply is the stream of the read, which this thread
        // feeds before it reads anything else on the connection.
        connection.park(&streaming.0);
        let received = reply.end_fill(landing);
        self.feed_stream(connection, request_id, &source, streaming, received)
    }

    fn drain(&self, _connection: &Connection) -> Result {
        self.stream.discard_to_end()
    }

    /// The call that ends sending records the death, so it is recorded once.
    /// The death is recorded and the socket shut under the send lock, so a
    /// task that sees the death and buries the connection finds it already
    /// ended, and a clean close is never turned into an abrupt one. A clean
    /// end records the death before the end of file, so a reply the server
    /// sends after it finds every waiter already failed, and it waits for a
    /// frame in progress to end before it shuts the sending direction. The
    /// send lock is acquired before the state lock.
    fn end(&self, connection: &Connection, ending: Ending, death: Death) -> bool {
        let mut send = self.send.lock();
        if send.ended() {
            return false;
        }
        match ending {
            Ending::Abrupt => {
                self.stream.shutdown();
                connection.record(death);
                send.shut();
            }
            Ending::Clean => {
                let streaming = connection.record(death);
                // The server streams to the end of the file until its
                // connection ends, and a drain would read all of it.
                if streaming {
                    self.stream.shutdown();
                    send.shut();
                } else {
                    self.shut_down(send.close());
                }
            }
        }
        drop(send);
        self.send_ready.notify_all();
        true
    }

    /// The write of a cut frame returns on the shut socket.
    fn wait_for_senders(&self) {
        let mut send = self.send.lock();
        while !send.sender_at_loss().lets_loss_take_forgets() {
            self.send_ready.wait(&mut send);
        }
    }

    fn abort(&self) {
        self.stream.shutdown();
    }
}

/// Whether more bytes of a frame follow, while `left` bytes of its data are
/// still to be sent.
fn continued(left: usize) -> Continued {
    if left > 0 {
        Continued::Follows
    } else {
        Continued::Ends
    }
}

/// Sends the bytes of `part` on `stream`, which no signal but a fatal one
/// ends. `continued` tells whether more bytes of the frame follow the part.
fn send_part(stream: &Stream, part: &Part, continued: Continued) -> Result {
    part.map(|bytes| {
        // SAFETY: `map` maps the `part.len()` bytes of the part for the call.
        // The mapping ends when the call returns, so `map` gives an address
        // and no slice, and the slice is made here for the call alone.
        let bytes = unsafe { core::slice::from_raw_parts(bytes, part.len()) };
        stream.send_killably(bytes, continued)
    })
}

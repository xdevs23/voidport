// SPDX-License-Identifier: GPL-2.0

use kernel::page::PAGE_SIZE;
use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::frame::{FrameHeader, FrameKind, FRAME_HEADER_LEN};
use voidport_session::sending::{Sending, Shutdown, Start};
use voidport_session::table::Ticket;

use super::ahead::{self, StreamHandoff};
use super::{
    death_of, fill, Arrival, Connection, Count, Death, Ending, Fault, Forgot, Link, Notification,
    Outbound, PageData, Received, Removed, Reply, Transmit, CANCEL_LEN, FORGET_LEN,
    NOTIFICATION_LEN,
};
use crate::diag::warn_limited;
use crate::part::Part;
use crate::socket::{Continued, Stream};
use crate::task::FatalSignalsOnly;
use crate::wire::{read_header, read_message, Caller, Message, PieceReader};

#[derive(Clone, Copy, PartialEq, Eq)]
enum SendMode {
    Foreground,
    Cleanup,
}

#[pin_data]
pub(super) struct StreamLink {
    stream: Stream,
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

    fn cancel_stream(
        &self,
        connection: &Connection,
        request_id: u64,
    ) -> core::result::Result<(), Death> {
        let _serialized = self.sender(SendMode::Cleanup).map_err(|error| {
            if error == ERESTARTSYS {
                Death::Transport(error)
            } else {
                connection
                    .death()
                    .unwrap_or(Death::Local("sending ended on a live connection"))
            }
        })?;
        let mut buffer = [0u8; CANCEL_LEN];
        let frame = connection.encode_cancel(request_id, &mut buffer)?;
        self.stream
            .send_killably(frame, Continued::Ends)
            .map_err(Death::Transport)
    }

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
        let cancel = || self.cancel_stream(connection, request_id);
        ahead::feed(source, cancel, rest, &handoff)?;
        caught_up(source)?;
        connection.unpark();
        Ok(Received::Callerless(cleanup))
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

impl Link for StreamLink {
    fn data_room(&self, _frame_len: usize, _reply_len: usize) -> Result<Option<usize>> {
        Ok(None)
    }

    fn entries_budget(&self, _frame_len: usize, max_reply: usize) -> Result<u32> {
        let cap = self.stream.receive_buffer_size().max(PAGE_SIZE);
        super::entries_budget(max_reply.min(cap))
    }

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
        Ok(())
    }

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

    fn cancel(&self, connection: &Connection, request_id: u64) {
        if let Err(death) = self.cancel_stream(connection, request_id) {
            if connection.death().is_none() {
                warn_limited!(
                    Transport,
                    "advisory cancel of request {request_id} was not sent: {death:?}"
                );
            }
        }
    }

    fn receive(&self, connection: &Arc<Connection>) -> core::result::Result<Received, Death> {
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
            return Err(Death::Local("a response lost its waiting storage"));
        };
        let removed = |landing| Removed {
            request_id,
            opcode,
            reply: reply.clone(),
            landing: Some(landing),
        };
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
        connection.park(&streaming.0);
        let received = reply.end_fill(landing);
        self.feed_stream(connection, request_id, &source, streaming, received)
    }

    fn drain(&self, _connection: &Connection) -> Result {
        self.stream.discard_to_end()
    }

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

fn continued(left: usize) -> Continued {
    if left > 0 {
        Continued::Follows
    } else {
        Continued::Ends
    }
}

fn send_part(stream: &Stream, part: &Part, continued: Continued) -> Result {
    part.map(|bytes| {
        // SAFETY: `map` maps the `part.len()` bytes of the part for the call.
        // The mapping ends when the call returns, so `map` gives an address
        // and no slice, and the slice is made here for the call alone.
        let bytes = unsafe { core::slice::from_raw_parts(bytes, part.len()) };
        stream.send_killably(bytes, continued)
    })
}

// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_mutex, Mutex};
use voidport_proto::opcode::Opcode;
use voidport_session::cleanup::Forgot;
use voidport_session::sending::{Sending, Shutdown, Start};
use voidport_transport::part::Part;
use voidport_transport::socket::{Continued, Stream};
use voidport_transport::wire::PieceReader;

use super::{
    ArmMode, ArmOutcome, CancelOutcome, ChannelEvent, Death, ForgetOutcome, FrameReceiver,
    Interrupt, Link, Outbound, PageData, ReceiveStop, Received, RecordForget, SendOutcome,
    CANCEL_LEN, FORGET_LEN,
};
use crate::killable_condvar::KillableCondVar;

#[derive(Clone, Copy, PartialEq, Eq)]
enum SendMode {
    Interruptible,
    Killable,
}

#[pin_data]
pub(super) struct StreamLink {
    stream: Stream,
    #[pin]
    send: Mutex<Sending>,
    #[pin]
    send_ready: KillableCondVar,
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
            send_ready <- KillableCondVar::new(
                kernel::optional_name!("voidport::send_ready"),
                kernel::static_lock_class!(),
            ),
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
                Start::Busy => match mode {
                    SendMode::Interruptible => send = self.send_ready.wait_interruptible(send)?,
                    SendMode::Killable => send = self.send_ready.wait_killable(send)?,
                },
            }
        }
    }

    fn send_cleanup_frame(&self, frame: &[u8]) -> Result {
        self.stream.send_killably(frame, Continued::Ends)
    }

    fn send_cancel_bytes(&self, frame: &[u8]) -> Result {
        let _serialized = self.sender(SendMode::Killable)?;
        self.stream.send_killably(frame, Continued::Ends)
    }

    fn try_finish_end(&self, on_end: &mut dyn FnMut(), close: impl FnOnce(&mut Sending)) -> bool {
        let mut send = self.send.lock();
        if send.ended() {
            return false;
        }
        on_end();
        close(&mut send);
        true
    }
}

impl Link for StreamLink {
    fn data_room(&self, _frame_len: usize, _reply_len: usize) -> Result<Option<usize>> {
        Ok(None)
    }

    fn entries_budget(&self, _frame_len: usize, max_reply: usize) -> Result<u32> {
        let cap = self.stream.receive_buffer_size()?;
        super::entries_budget(max_reply.min(cap))
    }

    fn transmit(
        &self,
        _opcode: Opcode,
        _request_id: u64,
        request: &Outbound<'_>,
        interrupt: Interrupt,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let mode = match interrupt {
            Interrupt::Fatal => SendMode::Killable,
            Interrupt::Any | Interrupt::CancelAndWait => SendMode::Interruptible,
        };
        let serialized = match self.sender(mode) {
            Ok(sender) => sender,
            Err(error) => {
                return if error == ERESTARTSYS {
                    SendOutcome::Cancelled
                } else {
                    SendOutcome::Dead
                };
            }
        };
        let signalled = match interrupt {
            Interrupt::Fatal => voidport_transport::task::fatal_signal_pending(),
            Interrupt::Any | Interrupt::CancelAndWait => kernel::current!().signal_pending(),
        };
        if signalled {
            return SendOutcome::Cancelled;
        }
        match arm(ArmMode::Wait) {
            ArmOutcome::Armed => {}
            ArmOutcome::Dead => return SendOutcome::Dead,
            ArmOutcome::LocalFault(message) => return SendOutcome::LocalFault(message),
            ArmOutcome::Carrying(_) => {
                return SendOutcome::LocalFault("stream arming returned a channel carrier");
            }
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
            return SendOutcome::Transport(error);
        }
        drop(serialized);
        SendOutcome::Written
    }

    fn send_callerless(
        &self,
        _opcode: Opcode,
        _request_id: u64,
        frame: &[u8],
        _reply_area: usize,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let _serialized = match self.sender(SendMode::Killable) {
            Ok(sender) => sender,
            Err(error) => return SendOutcome::Failed(error),
        };
        match arm(ArmMode::Wait) {
            ArmOutcome::Armed => {}
            ArmOutcome::Dead => return SendOutcome::Dead,
            ArmOutcome::LocalFault(message) => return SendOutcome::LocalFault(message),
            ArmOutcome::Carrying(_) => {
                return SendOutcome::LocalFault("stream arming returned a channel carrier");
            }
        }
        match self.send_cleanup_frame(frame) {
            Ok(()) => SendOutcome::Written,
            Err(error) => SendOutcome::Transport(error),
        }
    }

    fn send_forget(
        &self,
        record: RecordForget<'_>,
        confirm: &mut dyn FnMut(u64) -> Forgot,
        withdraw: &mut dyn FnMut(u64, Error) -> Result<Forgot>,
    ) -> ForgetOutcome {
        let serialized = match self.sender(SendMode::Killable) {
            Ok(sender) => sender,
            Err(error) => return ForgetOutcome::Done(Err(error)),
        };
        let mut frame = [0u8; FORGET_LEN];
        let (request_id, len) = match record(&mut frame) {
            Ok(recorded) => recorded,
            Err(error) => return ForgetOutcome::Done(Err(error)),
        };
        match self.send_cleanup_frame(&frame[..len]) {
            Ok(()) => ForgetOutcome::Done(Ok(confirm(request_id))),
            Err(error) => {
                let result = withdraw(request_id, EIO);
                drop(serialized);
                ForgetOutcome::Bury { result, error }
            }
        }
    }

    fn cancel(
        &self,
        _request_id: u64,
        encode: &mut dyn FnMut(&mut [u8; CANCEL_LEN]) -> core::result::Result<usize, Death>,
    ) -> CancelOutcome {
        let _serialized = match self.sender(SendMode::Killable) {
            Ok(sender) => sender,
            Err(error) => {
                return if error == ERESTARTSYS {
                    CancelOutcome::Failed(Death::Transport(error))
                } else {
                    CancelOutcome::Ended
                };
            }
        };
        let mut buffer = [0u8; CANCEL_LEN];
        let len = match encode(&mut buffer) {
            Ok(len) => len,
            Err(death) => return CancelOutcome::Failed(death),
        };
        match self.stream.send_killably(&buffer[..len], Continued::Ends) {
            Ok(()) => CancelOutcome::Sent,
            Err(error) => CancelOutcome::Failed(Death::Transport(error)),
        }
    }

    fn receive(
        &self,
        receiver: &mut dyn FrameReceiver,
    ) -> core::result::Result<Received, ReceiveStop> {
        let source = PieceReader::new(&self.stream);
        let mut send_cancel = |frame: &[u8]| self.send_cancel_bytes(frame);
        receiver
            .on_stream_frame(&source, &mut send_cancel)
            .map_err(ReceiveStop::Death)
    }

    fn drain(&self, _on_event: &mut dyn FnMut(ChannelEvent)) -> Result {
        self.stream.discard_to_end()
    }

    fn end_abrupt(&self, on_end: &mut dyn FnMut()) {
        if self.try_finish_end(on_end, |send| {
            self.stream.shutdown();
            send.shut();
        }) {
            self.send_ready.notify_all();
        }
    }

    fn end_clean(&self, on_end: &mut dyn FnMut(), streaming: &dyn Fn() -> bool) -> bool {
        let ended = self.try_finish_end(on_end, |send| {
            if streaming() {
                self.stream.shutdown();
                send.shut();
            } else {
                self.shut_down(send.close());
            }
        });
        if ended {
            self.send_ready.notify_all();
        }
        ended
    }

    fn wait_for_senders(&self) {
        let mut send = self.send.lock();
        while !send.sender_at_loss().lets_loss_take_forgets() {
            send = self.send_ready.wait(send);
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

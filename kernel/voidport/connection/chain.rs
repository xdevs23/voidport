// SPDX-License-Identifier: GPL-2.0

use kernel::prelude::*;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use voidport_proto::chain::ChainId;
use voidport_proto::opcode::Opcode;
use voidport_session::cleanup::Forgot;
use voidport_session::flights::{
    FlightSlot, Flights, ForgetReturned, ListenReturn, ListenStart, ReserveRequest, StartForget,
    StartRequest,
};
use voidport_session::table::InvariantError;
use voidport_transport::virtio::{
    Chain, Channel, ChannelWindow, DirectReturn, Next, Returned, Room, Wait,
};

use super::{
    ArmMode, ArmOutcome, CancelOutcome, Carrying, ChannelEvent, Death, DirectClaim, ForgetOps,
    ForgetOutcome, FrameReceiver, Interrupt, Link, Outbound, PageData, ReceiveStop, Received,
    SendOutcome, CANCEL_LEN, FORGET_LEN, NOTIFICATION_LEN,
};
use crate::grow_vec::GrowVec;

const LISTENING: usize = 2;

const LISTEN_LEN: usize = NOTIFICATION_LEN;

struct FlightState {
    flights: Flights<Carrying, GrowVec<FlightSlot<Carrying>>, GrowVec<FlightSlot<u64>>>,
    cancels: KVec<ChainId>,
    reserved_cancels: usize,
    pending: Option<Received>,
    pending_claimed: bool,
}

enum Control {
    ConfirmForget(u64),
    Handled,
    Other,
}

enum Unlistened {
    Built(Error),
    Queued(Error),
}

struct CancelReservation<'a> {
    link: &'a ChannelLink,
    active: bool,
}

impl Drop for CancelReservation<'_> {
    fn drop(&mut self) {
        if self.active {
            self.link.flights.lock().reserved_cancels -= 1;
        }
    }
}

#[pin_data]
pub(super) struct ChannelLink {
    channel: Channel,
    #[pin]
    flights: Mutex<FlightState>,
    #[pin]
    returned: CondVar,
}

impl ChannelLink {
    pub(super) fn new(channel: Channel) -> impl PinInit<Self> {
        pin_init!(Self {
            channel,
            flights <- new_mutex!(FlightState {
                flights: Flights::new(GrowVec::new(), GrowVec::new()),
                cancels: KVec::new(),
                reserved_cancels: 0,
                pending: None,
                pending_claimed: false,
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
        room: Room<'_>,
        chain: Chain,
        direct: bool,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let id = chain.id();
        {
            let mut state = self.flights.lock();
            match state.flights.reserve_request() {
                Ok(ReserveRequest::Ready) => {}
                Ok(ReserveRequest::Ended) => return SendOutcome::Dead,
                Ok(ReserveRequest::NoRoom { .. }) => return SendOutcome::Failed(ENOMEM),
                Err(_) => return SendOutcome::LocalFault("inconsistent flight table"),
            }
            let carrying = match arm(ArmMode::Fill { direct }) {
                ArmOutcome::Carrying(carrying) => carrying,
                ArmOutcome::Dead => return SendOutcome::Dead,
                ArmOutcome::LocalFault(message) => return SendOutcome::LocalFault(message),
                ArmOutcome::Armed => {
                    return SendOutcome::LocalFault("channel arming returned no carrier");
                }
            };
            match state.flights.start_request(id.0, carrying) {
                Ok(StartRequest::Started) => {}
                Ok(StartRequest::Ended(carrying)) => {
                    drop(state);
                    drop(room);
                    return SendOutcome::NotAvailable {
                        carrying: Some(carrying),
                        ended: true,
                        error: EIO,
                    };
                }
                Ok(StartRequest::Duplicate(carrying) | StartRequest::NoRoom { request: carrying, .. }) => {
                    let ended = state.flights.is_ended();
                    drop(state);
                    drop(room);
                    return SendOutcome::NotAvailable {
                        carrying: Some(carrying),
                        ended,
                        error: EIO,
                    };
                }
                Err(_) => return SendOutcome::LocalFault("inconsistent flight table"),
            }
        }
        let Err(error) = room.make_available(chain) else {
            return SendOutcome::Written;
        };
        let mut state = self.flights.lock();
        let carrying = state.flights.take_request(id.0);
        let ended = state.flights.is_ended();
        drop(state);
        SendOutcome::NotAvailable {
            carrying,
            ended,
            error,
        }
    }

    fn listen(&self, wait: Wait) -> core::result::Result<(), Unlistened> {
        loop {
            if self.flights.lock().flights.listening() >= LISTENING {
                return Ok(());
            }
            let chain = self.channel.listen(LISTEN_LEN).map_err(Unlistened::Built)?;
            let room = self
                .channel
                .listen_room(chain.descriptors(), wait)
                .map_err(Unlistened::Queued)?;
            let mut state = self.flights.lock();
            if state.flights.listening() >= LISTENING {
                return Ok(());
            }
            if state.flights.add_listening() == ListenStart::Ended {
                return Err(Unlistened::Queued(EIO));
            }
            drop(state);
            if let Err(error) = room.make_available(chain) {
                let mut state = self.flights.lock();
                if state.flights.cancel_listening().is_err() {
                    return Err(Unlistened::Queued(EIO));
                }
                return Err(Unlistened::Queued(error));
            }
        }
    }

    fn classify_returned(&self, returned: Returned) -> Option<ChannelEvent> {
        if returned.listens() {
            let ended = match self.flights.lock().flights.listening_returned() {
                Ok(ListenReturn::Active) => false,
                Ok(ListenReturn::Ended) | Err(_) => true,
            };
            if ended {
                return None;
            }
            if returned.written() == 0 {
                return Some(ChannelEvent::Notification(returned));
            }
            if let Err(Unlistened::Built(error) | Unlistened::Queued(error)) =
                self.listen(Wait::Always)
            {
                return Some(ChannelEvent::ListenFailed(error));
            }
            return Some(ChannelEvent::Notification(returned));
        }
        let mut state = self.flights.lock();
        match self.take_control(&mut state, returned.id()) {
            Control::ConfirmForget(request_id) => {
                drop(state);
                return Some(ChannelEvent::ForgetConfirmed(request_id));
            }
            Control::Handled => return None,
            Control::Other => {}
        }
        let carrying = state.flights.take_request(returned.id().0);
        let ended = state.flights.is_ended();
        drop(state);
        match carrying {
            Some(carrying) => Some(ChannelEvent::Reply {
                returned,
                carrying,
                ended,
            }),
            None => Some(ChannelEvent::UnexpectedChain),
        }
    }

    fn take_control(&self, state: &mut FlightState, id: ChainId) -> Control {
        match state.flights.forget_returned(id.0) {
            ForgetReturned::Confirm(request_id) => return Control::ConfirmForget(request_id),
            ForgetReturned::Consumed => return Control::Handled,
            ForgetReturned::NotForget => {}
        }
        let before = state.cancels.len();
        state.cancels.retain(|cancel| *cancel != id);
        if state.cancels.len() != before {
            Control::Handled
        } else {
            Control::Other
        }
    }

    fn try_mark_ended(&self, on_end: &mut dyn FnMut()) -> bool {
        let mut state = self.flights.lock();
        if state.flights.mark_ended(()).is_err() {
            return false;
        }
        on_end();
        true
    }
}

impl Link for ChannelLink {
    fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<Option<usize>> {
        self.channel.data_room(frame_len, reply_len).map(Some)
    }

    fn entries_budget(&self, frame_len: usize, max_reply: usize) -> Result<u32> {
        let bytes = self.channel.data_room_bytes(frame_len, 0)?;
        super::entries_budget(bytes.min(max_reply))
    }

    fn transmit(
        &self,
        opcode: Opcode,
        _request_id: u64,
        request: &Outbound<'_>,
        interrupt: Interrupt,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let (signalled, wait) = match interrupt {
            Interrupt::Fatal => (voidport_transport::task::fatal_signal_pending(), Wait::Always),
            Interrupt::Any | Interrupt::CancelAndWait => {
                (kernel::current!().signal_pending(), Wait::Interruptible)
            }
        };
        if signalled {
            return SendOutcome::Cancelled;
        }
        if opcode == Opcode::Subscribe {
            match self.listen(wait) {
                Ok(()) => {}
                Err(Unlistened::Built(error)) => return SendOutcome::Failed(error),
                Err(Unlistened::Queued(error)) => return unqueued(error),
            }
        }
        let chain = match self.chain_of(request) {
            Ok(chain) => chain,
            Err(error) => return SendOutcome::Failed(error),
        };
        let room = match self.channel.room(chain.descriptors(), wait) {
            Ok(room) => room,
            Err(error) => return unqueued(error),
        };
        self.carry(room, chain, true, arm)
    }

    fn send_callerless(
        &self,
        _opcode: Opcode,
        _request_id: u64,
        frame: &[u8],
        reply_area: usize,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let chain = match self.channel.frame(frame, reply_area) {
            Ok(chain) => chain,
            Err(error) => return SendOutcome::Failed(error),
        };
        let room = match self.channel.room(chain.descriptors(), Wait::Always) {
            Ok(room) => room,
            Err(error) => return SendOutcome::Transport(error),
        };
        self.carry(room, chain, false, arm)
    }

    fn send_forget(&self, ops: &mut dyn ForgetOps) -> ForgetOutcome {
        let mut frame = [0u8; FORGET_LEN];
        let (request_id, len) = match ops.record(&mut frame) {
            Ok(recorded) => recorded,
            Err(error) => return ForgetOutcome::Done(Err(error)),
        };
        let chain = match self.channel.frame(&frame[..len], 0) {
            Ok(chain) => chain,
            Err(error) => return ForgetOutcome::Done(ops.withdraw(request_id, error)),
        };
        let room = match self.channel.room(chain.descriptors(), Wait::Always) {
            Ok(room) => room,
            Err(error) => {
                return ForgetOutcome::Bury {
                    result: ops.withdraw(request_id, EIO),
                    error,
                };
            }
        };
        let id = chain.id().0;
        {
            let mut state = self.flights.lock();
            match state.flights.start_forget(id, request_id) {
                Ok(StartForget::Started) => {}
                Ok(StartForget::Ended) => {
                    drop(state);
                    drop(room);
                    return ForgetOutcome::Done(ops.withdraw(request_id, EIO));
                }
                Ok(StartForget::NoRoom) => {
                    drop(state);
                    drop(room);
                    return ForgetOutcome::Done(ops.withdraw(request_id, ENOMEM));
                }
                Ok(StartForget::Duplicate) | Err(_) => {
                    drop(state);
                    drop(room);
                    return ForgetOutcome::LocalFault {
                        result: ops.withdraw(request_id, EIO),
                        message: "inconsistent forget flight table",
                    };
                }
            }
        }
        if let Err(error) = room.make_available(chain) {
            let mut state = self.flights.lock();
            state.flights.cancel_forget(id);
            drop(state);
            return ForgetOutcome::Bury {
                result: ops.withdraw(request_id, EIO),
                error,
            };
        }
        ForgetOutcome::Done(Ok(Forgot::Settling))
    }

    fn cancel(
        &self,
        request_id: u64,
        encode: &mut dyn FnMut(&mut [u8; CANCEL_LEN]) -> core::result::Result<usize, Death>,
    ) -> CancelOutcome {
        let still_in_flight = |state: &FlightState| {
            !state.flights.is_ended()
                && state
                    .flights
                    .requests()
                    .any(|(_, carrying)| carrying.request_id == request_id)
        };
        let mut reservation = {
            let mut state = self.flights.lock();
            if !still_in_flight(&state) {
                return CancelOutcome::Skipped;
            }
            let needed = state.reserved_cancels + 1;
            if state.cancels.reserve(needed, GFP_KERNEL).is_err() {
                return CancelOutcome::Unsent("out of memory reserving cancel slot");
            }
            state.reserved_cancels += 1;
            CancelReservation {
                link: self,
                active: true,
            }
        };
        let mut buffer = [0u8; CANCEL_LEN];
        let Ok(len) = encode(&mut buffer) else {
            return CancelOutcome::Unsent("could not encode cancel frame");
        };
        let Ok(chain) = self.channel.frame(&buffer[..len], 0) else {
            return CancelOutcome::Unsent("could not allocate cancel chain");
        };
        let Ok(room) = self
            .channel
            .listen_room(chain.descriptors(), Wait::Interruptible)
        else {
            return CancelOutcome::Unsent("no high-priority queue room available");
        };
        let chain_id = chain.id();
        let mut state = self.flights.lock();
        reservation.active = false;
        state.reserved_cancels -= 1;
        if !still_in_flight(&state) {
            return CancelOutcome::Skipped;
        }
        if state.cancels.push_within_capacity(chain_id).is_err() {
            drop(state);
            drop(room);
            return CancelOutcome::Unsent("cancel tracking capacity exhausted");
        }
        drop(state);
        if room.make_available(chain).is_err() {
            let mut state = self.flights.lock();
            state.cancels.retain(|id| *id != chain_id);
            drop(state);
            return CancelOutcome::Unsent("high-priority queue did not accept cancel chain");
        }
        CancelOutcome::Sent
    }

    fn install_direct(
        &self,
        handler: &mut dyn FnMut() -> Result<Arc<dyn DirectReturn>>,
    ) -> Result {
        if !self.flights.lock().flights.should_install_direct() {
            return Ok(());
        }
        let handler = handler()?;
        let mut state = self.flights.lock();
        if !state.flights.mark_direct_installed() {
            return Ok(());
        }
        self.channel.set_direct(handler);
        Ok(())
    }

    fn claim_direct(&self, returned: Returned) -> DirectClaim {
        if returned.listens() {
            return DirectClaim::Defer(returned);
        }
        let mut state = self.flights.lock();
        if state.flights.is_ended() {
            return DirectClaim::Defer(returned);
        }
        match self.take_control(&mut state, returned.id()) {
            Control::ConfirmForget(request_id) => return DirectClaim::ConfirmForget(request_id),
            Control::Handled => return DirectClaim::Handled,
            Control::Other => {}
        }
        if state.pending.is_some() || state.pending_claimed {
            return DirectClaim::Defer(returned);
        }
        match state
            .flights
            .take_request_if(returned.id().0, |carrying| carrying.direct)
        {
            Some(carrying) => {
                state.pending_claimed = true;
                DirectClaim::Complete { returned, carrying }
            }
            None => DirectClaim::Defer(returned),
        }
    }

    fn finish_direct(&self, pending: Option<Received>) {
        let mut state = self.flights.lock();
        state.pending_claimed = false;
        if let Some(received) = pending {
            state.pending = Some(received);
        }
        drop(state);
        self.returned.notify_all();
    }

    fn finish_forget_recording(&self) -> core::result::Result<(), InvariantError> {
        let mut state = self.flights.lock();
        state.flights.finish_forget_recording()?;
        let clear = state.flights.sender_at_loss().lets_loss_take_forgets();
        drop(state);
        if clear {
            self.returned.notify_all();
        }
        Ok(())
    }

    fn receive(
        &self,
        receiver: &mut dyn FrameReceiver,
    ) -> core::result::Result<Received, ReceiveStop> {
        loop {
            if let Some(pending) = self.flights.lock().pending.take() {
                return Ok(pending);
            }
            match self.channel.next(Wait::Always) {
                Ok(Next::Returned(returned)) => {
                    if let Some(event) = self.classify_returned(returned) {
                        if let Some(received) = receiver.on_channel_event(event) {
                            return Ok(received);
                        }
                    }
                }
                Ok(Next::Woken) => {}
                Ok(Next::Closed) | Err(_) => break,
            }
        }
        let mut state = self.flights.lock();
        loop {
            if let Some(pending) = state.pending.take() {
                return Ok(pending);
            }
            if state.flights.is_ended() && !state.pending_claimed {
                return Err(ReceiveStop::Closed);
            }
            self.returned.wait(&mut state);
        }
    }

    fn drain(&self, on_event: &mut dyn FnMut(ChannelEvent)) -> Result {
        loop {
            match self.channel.next(Wait::Interruptible)? {
                Next::Returned(returned) => {
                    if let Some(event) = self.classify_returned(returned) {
                        on_event(event);
                    }
                }
                Next::Woken => {}
                Next::Closed => return Ok(()),
            }
        }
    }

    fn end_abrupt(&self, on_end: &mut dyn FnMut()) {
        if self.try_mark_ended(on_end) {
            self.returned.notify_all();
            self.channel.shut();
        }
    }

    fn end_clean(&self, on_end: &mut dyn FnMut(), _streaming: &dyn Fn() -> bool) -> bool {
        if !self.try_mark_ended(on_end) {
            return false;
        }
        self.returned.notify_all();
        self.channel.shut();
        true
    }

    fn wait_for_senders(&self) {
        let mut state = self.flights.lock();
        while !state.flights.sender_at_loss().lets_loss_take_forgets() {
            self.returned.wait(&mut state);
        }
    }

    fn abort(&self) {
        self.channel.shut();
    }

    fn window(&self) -> Option<ChannelWindow> {
        self.channel.window()
    }
}

fn unqueued(error: Error) -> SendOutcome {
    if error == ERESTARTSYS {
        SendOutcome::Cancelled
    } else {
        SendOutcome::Transport(error)
    }
}

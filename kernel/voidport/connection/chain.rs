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
    Chain, Channel, ChannelWindow, DirectReturn, Next, Returned, Wait,
};

use super::{
    ArmMode, ArmOutcome, CancelOutcome, Carrying, ChannelEvent, Death, DeferredWake, DirectClaim,
    ForgetOps, ForgetOutcome, Interrupt, Outbound, PageData, PollChannel, Received, SendOutcome,
    CANCEL_LEN, FORGET_LEN, NOTIFICATION_LEN,
};
use crate::grow_vec::GrowVec;

const LISTENING: usize = 2;

const LISTEN_LEN: usize = NOTIFICATION_LEN;

struct FlightState {
    flights: Flights<Carrying, GrowVec<FlightSlot<Carrying>>, GrowVec<FlightSlot<u64>>>,
    cancels: KVec<ChainId>,
    reserved_cancels: usize,
    pending: KVec<Received>,
    claims_in_flight: usize,
    wake: Option<Arc<dyn DeferredWake>>,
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
                pending: KVec::new(),
                claims_in_flight: 0,
                wake: None,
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
        chain: Chain,
        wait: Wait,
        subscribe: bool,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let id = chain.id();
        {
            let mut state = self.flights.lock();
            if subscribe && state.flights.listening() < LISTENING {
                drop(state);
                match self.listen(wait) {
                    Ok(()) => {}
                    Err(Unlistened::Built(error)) => return SendOutcome::Failed(error),
                    Err(Unlistened::Queued(error)) => return unqueued(error),
                }
                state = self.flights.lock();
            }
            match state.flights.reserve_request() {
                Ok(ReserveRequest::Ready) => {}
                Ok(ReserveRequest::Ended) => return SendOutcome::Dead,
                Ok(ReserveRequest::NoRoom { .. }) => return SendOutcome::Failed(ENOMEM),
                Err(_) => return SendOutcome::LocalFault("inconsistent flight table"),
            }
            let carrying = match arm(ArmMode::Fill) {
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
                    return SendOutcome::NotAvailable {
                        carrying: Some(carrying),
                        ended: true,
                        error: EIO,
                    };
                }
                Ok(
                    StartRequest::Duplicate(carrying)
                    | StartRequest::NoRoom {
                        request: carrying, ..
                    },
                ) => {
                    let ended = state.flights.is_ended();
                    drop(state);
                    return SendOutcome::NotAvailable {
                        carrying: Some(carrying),
                        ended,
                        error: EIO,
                    };
                }
                Err(_) => return SendOutcome::LocalFault("inconsistent flight table"),
            }
        }
        let Err(error) = self
            .channel
            .room(chain.descriptors(), wait)
            .and_then(|room| room.make_available(chain))
        else {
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
            {
                let mut state = self.flights.lock();
                if state.flights.listening() >= LISTENING {
                    return Ok(());
                }
                if state.flights.add_listening() == ListenStart::Ended {
                    return Err(Unlistened::Queued(EIO));
                }
            }
            let chain = match self.channel.listen(LISTEN_LEN) {
                Ok(chain) => chain,
                Err(error) => {
                    let mut state = self.flights.lock();
                    if state.flights.cancel_listening().is_err() {
                        return Err(Unlistened::Queued(EIO));
                    }
                    return Err(Unlistened::Built(error));
                }
            };
            let queued = self
                .channel
                .listen_room(chain.descriptors(), wait)
                .and_then(|room| room.make_available(chain));
            if let Err(error) = queued {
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

    pub(super) fn data_room(&self, frame_len: usize, reply_len: usize) -> Result<Option<usize>> {
        self.channel.data_room(frame_len, reply_len).map(Some)
    }

    pub(super) fn entries_budget(&self, frame_len: usize, max_reply: usize) -> Result<u32> {
        let bytes = self.channel.data_room_bytes(frame_len, 0)?;
        super::entries_budget(bytes.min(max_reply))
    }

    pub(super) fn transmit(
        &self,
        opcode: Opcode,
        request: &Outbound<'_>,
        interrupt: Interrupt,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let (signalled, wait) = match interrupt {
            Interrupt::Fatal => (
                voidport_transport::task::fatal_signal_pending(),
                Wait::Always,
            ),
            Interrupt::Any | Interrupt::CancelAndWait => {
                (kernel::current!().signal_pending(), Wait::Interruptible)
            }
        };
        if signalled {
            return SendOutcome::Cancelled;
        }
        let chain = match self.chain_of(request) {
            Ok(chain) => chain,
            Err(error) => return SendOutcome::Failed(error),
        };
        self.carry(chain, wait, opcode == Opcode::Subscribe, arm)
    }

    pub(super) fn send_callerless(
        &self,
        frame: &[u8],
        reply_area: usize,
        arm: &mut dyn FnMut(ArmMode) -> ArmOutcome,
    ) -> SendOutcome {
        let chain = match self.channel.frame(frame, reply_area) {
            Ok(chain) => chain,
            Err(error) => return SendOutcome::Failed(error),
        };
        self.carry(chain, Wait::Always, false, arm)
    }

    pub(super) fn send_forget(&self, ops: &mut dyn ForgetOps) -> ForgetOutcome {
        let mut frame = [0u8; FORGET_LEN];
        let (request_id, len) = match ops.record(&mut frame) {
            Ok(recorded) => recorded,
            Err(error) => return ForgetOutcome::Done(Err(error)),
        };
        let chain = match self.channel.frame(&frame[..len], 0) {
            Ok(chain) => chain,
            Err(error) => return ForgetOutcome::Done(ops.withdraw(request_id, error)),
        };
        let id = chain.id().0;
        {
            let mut state = self.flights.lock();
            match state.flights.start_forget(id, request_id) {
                Ok(StartForget::Started) => {}
                Ok(StartForget::Ended) => {
                    drop(state);
                    return ForgetOutcome::Done(ops.withdraw(request_id, EIO));
                }
                Ok(StartForget::NoRoom) => {
                    drop(state);
                    return ForgetOutcome::Done(ops.withdraw(request_id, ENOMEM));
                }
                Ok(StartForget::Duplicate) | Err(_) => {
                    drop(state);
                    return ForgetOutcome::LocalFault {
                        result: ops.withdraw(request_id, EIO),
                        message: "inconsistent forget flight table",
                    };
                }
            }
        }
        let queued = self
            .channel
            .room(chain.descriptors(), Wait::Always)
            .and_then(|room| room.make_available(chain));
        if let Err(error) = queued {
            let mut state = self.flights.lock();
            state.flights.cancel_forget(id);
            drop(state);
            if error == ENOMEM {
                return ForgetOutcome::Done(ops.withdraw(request_id, ENOMEM));
            }
            return ForgetOutcome::Bury {
                result: ops.withdraw(request_id, EIO),
                error,
            };
        }
        ForgetOutcome::Done(Ok(Forgot::Settling))
    }

    pub(super) fn cancel(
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
        let chain_id = chain.id();
        {
            let mut state = self.flights.lock();
            reservation.active = false;
            state.reserved_cancels -= 1;
            if !still_in_flight(&state) {
                return CancelOutcome::Skipped;
            }
            if state.cancels.push_within_capacity(chain_id).is_err() {
                return CancelOutcome::Unsent("cancel tracking capacity exhausted");
            }
        }
        let queued = self
            .channel
            .listen_room(chain.descriptors(), Wait::Interruptible)
            .and_then(|room| room.make_available(chain));
        if queued.is_err() {
            let mut state = self.flights.lock();
            state.cancels.retain(|id| *id != chain_id);
            drop(state);
            return CancelOutcome::Unsent("high-priority queue did not accept cancel chain");
        }
        CancelOutcome::Sent
    }

    pub(super) fn install_deferred(
        &self,
        wake: Arc<dyn DeferredWake>,
        handler: &mut dyn FnMut() -> Result<Arc<dyn DirectReturn>>,
    ) -> Result {
        let direct = if self.flights.lock().flights.is_direct_installed() {
            None
        } else {
            Some(handler()?)
        };
        let (install, unused) = {
            let mut state = self.flights.lock();
            state.wake = Some(wake.clone());
            let should_install = state.flights.mark_direct_installed()
                || (state.flights.is_ended() && !state.flights.is_direct_installed());
            if should_install {
                (direct, None)
            } else {
                (None, direct)
            }
        };
        drop(unused);
        if let Some(direct) = install {
            self.channel.set_direct(direct);
        }
        let pending_or_ended = {
            let state = self.flights.lock();
            !state.pending.is_empty() || (state.flights.is_ended() && state.claims_in_flight == 0)
        };
        if pending_or_ended || self.channel.has_pending_or_closed() {
            wake.wake();
        }
        Ok(())
    }

    pub(super) fn clear_deferred(&self) {
        let wake = self.flights.lock().wake.take();
        drop(wake);
    }

    pub(super) fn wake_deferred(&self) {
        let wake = self.flights.lock().wake.clone();
        if let Some(wake) = wake {
            wake.wake();
        }
    }

    pub(super) fn claim_direct(&self, returned: Returned) -> DirectClaim {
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
        let Some(additional) = state.claims_in_flight.checked_add(1) else {
            return DirectClaim::Defer(returned);
        };
        let Some(needed) = state.pending.len().checked_add(additional) else {
            return DirectClaim::Defer(returned);
        };
        if state.pending.capacity() < needed
            && state.pending.reserve(additional, GFP_NOWAIT).is_err()
        {
            return DirectClaim::Defer(returned);
        }
        match state.flights.take_request(returned.id().0) {
            Some(carrying) => {
                state.claims_in_flight += 1;
                DirectClaim::Complete { returned, carrying }
            }
            None => DirectClaim::Defer(returned),
        }
    }

    pub(super) fn finish_direct(&self, pending: Option<Received>) -> Option<Received> {
        let mut state = self.flights.lock();
        state.claims_in_flight -= 1;
        let mut overflow = None;
        let mut pushed = false;
        if let Some(received) = pending {
            match state.pending.push_within_capacity(received) {
                Ok(()) => pushed = true,
                Err(err) => overflow = Some(err.0),
            }
        }
        let done = state.claims_in_flight == 0 && state.flights.is_ended();
        let wake = (pushed || done).then(|| state.wake.clone()).flatten();
        let notify = pushed || done;
        drop(state);
        if notify {
            self.returned.notify_all();
        }
        if let Some(wake) = wake {
            wake.wake();
        }
        overflow
    }

    pub(super) fn finish_forget_recording(&self) -> core::result::Result<(), InvariantError> {
        let mut state = self.flights.lock();
        state.flights.finish_forget_recording()?;
        let clear = state.flights.is_ended()
            && state.claims_in_flight == 0
            && state.flights.sender_at_loss().lets_loss_take_forgets();
        drop(state);
        if clear {
            self.returned.notify_all();
        }
        Ok(())
    }

    pub(super) fn try_receive(
        &self,
        on_event: &mut dyn FnMut(ChannelEvent) -> Option<Received>,
    ) -> PollChannel {
        loop {
            if let Ok(pending) = self.flights.lock().pending.remove(0) {
                return PollChannel::Ready(pending);
            }
            match self.channel.try_next() {
                Some(Next::Returned(returned)) => {
                    if let Some(event) = self.classify_returned(returned) {
                        if let Some(received) = on_event(event) {
                            return PollChannel::Ready(received);
                        }
                    }
                }
                None => return PollChannel::Idle,
                Some(Next::Closed) => {
                    let mut state = self.flights.lock();
                    if let Ok(pending) = state.pending.remove(0) {
                        return PollChannel::Ready(pending);
                    }
                    if state.claims_in_flight > 0 {
                        return PollChannel::Idle;
                    }
                    let wake = state.wake.take();
                    drop(state);
                    drop(wake);
                    return PollChannel::Closed;
                }
            }
        }
    }

    pub(super) fn drain(&self, on_event: &mut dyn FnMut(ChannelEvent)) -> Result {
        while let Next::Returned(returned) = self.channel.next(Wait::Interruptible)? {
            if let Some(event) = self.classify_returned(returned) {
                on_event(event);
            }
        }
        let (pending, wake) = {
            let mut state = self.flights.lock();
            while state.claims_in_flight > 0
                || !state.flights.sender_at_loss().lets_loss_take_forgets()
            {
                if self.returned.wait_interruptible(&mut state) {
                    return Err(ERESTARTSYS);
                }
            }
            (core::mem::take(&mut state.pending), state.wake.take())
        };
        drop(pending);
        drop(wake);
        Ok(())
    }

    pub(super) fn end_abrupt(&self, on_end: &mut dyn FnMut()) {
        if self.try_mark_ended(on_end) {
            self.returned.notify_all();
            self.channel.shut();
        }
    }

    pub(super) fn end_clean(&self, on_end: &mut dyn FnMut()) -> bool {
        if !self.try_mark_ended(on_end) {
            return false;
        }
        self.returned.notify_all();
        self.channel.shut();
        true
    }

    pub(super) fn wait_for_senders(&self) {
        let mut state = self.flights.lock();
        while state.claims_in_flight > 0 || !state.flights.sender_at_loss().lets_loss_take_forgets()
        {
            self.returned.wait(&mut state);
        }
    }

    pub(super) fn abort(&self) {
        self.channel.shut();
    }

    pub(super) fn window(&self) -> Option<ChannelWindow> {
        self.channel.window()
    }
}

fn unqueued(error: Error) -> SendOutcome {
    if error == ERESTARTSYS {
        SendOutcome::Cancelled
    } else if error == ENOMEM {
        SendOutcome::Failed(ENOMEM)
    } else {
        SendOutcome::Transport(error)
    }
}

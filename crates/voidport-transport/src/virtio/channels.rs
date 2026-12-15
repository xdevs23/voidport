// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use tokio::sync::{Notify, watch};
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, FairKey, IoPool, Reply,
    WeakActorHandle, spawn_actor, try_reserve_vec, with_fair_key,
};
use voidport_proto::chain::{ChainHead, ChainKind, ChannelNumber};
use voidport_proto::opcode::Opcode;
use zerocopy::IntoBytes as _;

use super::chain_io::{Framed, ListensHandle};
use super::channel_ops::{
    dispatch_open_frame, dispatch_open_frame_tracked, read_chain_hello, refuse_chain,
    run_open_channel,
};
use super::dax::DaxShmemBackend;
use super::guest::Chain;
use crate::callback::{HelloOutcome, Peer, RequestHandler};
use crate::stream::ReadHello;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ChannelStopReason {
    ClientClose,
    GuestReset,
    DeviceReset,
    SessionClose,
    MalformedFrameChain,
    MalformedListenChain,
    UnknownChainKind,
    HelloReplyFailed,
    NotificationError,
    RefusalReplyFailed,
    FrameReplyFailed,
    InvalidFrame,
    PingReplyFailed,
    GuestMemoryOutside,
    ReadReplyInitFailed,
    ReadCountOverflow,
    ReadReplyWriteFailed,
    WriteReplyEncodeFailed,
    WriteReplyWriteFailed,
}

impl ChannelStopReason {
    const fn is_expected(self) -> bool {
        matches!(
            self,
            Self::ClientClose | Self::GuestReset | Self::DeviceReset | Self::SessionClose
        )
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::ClientClose => "client closed channel",
            Self::GuestReset => "guest reset virtio device",
            Self::DeviceReset => "host reset virtio device",
            Self::SessionClose => "session requested close",
            Self::MalformedFrameChain => "malformed frame descriptor chain",
            Self::MalformedListenChain => "malformed listen descriptor chain",
            Self::UnknownChainKind => "unknown chain kind",
            Self::HelloReplyFailed => "failed to write hello reply",
            Self::NotificationError => "notification pump error",
            Self::RefusalReplyFailed => "failed to write error refusal reply",
            Self::FrameReplyFailed => "failed to write frame reply",
            Self::InvalidFrame => "invalid request frame",
            Self::PingReplyFailed => "failed to write ping reply",
            Self::GuestMemoryOutside => "guest memory outside mapped region",
            Self::ReadReplyInitFailed => "failed to initialize read reply sink",
            Self::ReadCountOverflow => "read byte count overflow",
            Self::ReadReplyWriteFailed => "failed to write read reply",
            Self::WriteReplyEncodeFailed => "failed to encode write reply",
            Self::WriteReplyWriteFailed => "failed to write write reply",
        }
    }
}

pub(super) struct OpenChannel {
    pub(super) id: u64,
    pub(super) connection_id: u64,
    pub(super) session_id: u64,
    pub(super) listens: ListensHandle,
    pub(super) stop_tx: Arc<watch::Sender<bool>>,
    pub(super) stopped: watch::Receiver<bool>,
    pub(super) gone: watch::Receiver<bool>,
    pub(super) oom_warned: AtomicBool,
}

impl OpenChannel {
    pub(super) const fn fair_key(&self) -> FairKey {
        FairKey::Session(self.session_id)
    }

    fn mark_stopped(&self) -> bool {
        let mut first = false;
        self.stop_tx.send_modify(|flag| {
            if !*flag {
                *flag = true;
                first = true;
            }
        });
        first
    }

    pub(super) fn trigger_stop(&self, reason: ChannelStopReason) {
        if !self.mark_stopped() {
            return;
        }
        if reason.is_expected() {
            tracing::debug!(
                connection_id = self.connection_id,
                session_id = self.session_id,
                reason = reason.as_str(),
                "stopping virtio channel"
            );
        } else {
            tracing::warn!(
                connection_id = self.connection_id,
                session_id = self.session_id,
                reason = reason.as_str(),
                "stopping virtio channel"
            );
        }
    }

    pub(super) fn trigger_stop_with_error(
        &self,
        reason: ChannelStopReason,
        error: &dyn fmt::Display,
    ) {
        if !self.mark_stopped() {
            return;
        }
        tracing::warn!(
            connection_id = self.connection_id,
            session_id = self.session_id,
            reason = reason.as_str(),
            %error,
            "stopping virtio channel"
        );
    }
}

const CLOSED_BIT: u64 = 1 << 63;

#[derive(Clone, Debug, Default)]
pub(crate) struct InFlightTasks {
    inner: Arc<InFlightInner>,
}

#[derive(Debug, Default)]
struct InFlightInner {
    state: AtomicU64,
    zero: Notify,
}

pub(crate) struct InFlightGuard {
    inner: Arc<InFlightInner>,
}

impl InFlightTasks {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn try_track(&self) -> Option<InFlightGuard> {
        let mut current = self.inner.state.load(Ordering::Acquire);
        loop {
            if current & CLOSED_BIT != 0 {
                return None;
            }
            let next = current.checked_add(1)?;
            if next & CLOSED_BIT != 0 {
                return None;
            }
            match self.inner.state.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(InFlightGuard {
                        inner: Arc::clone(&self.inner),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }

    pub(crate) fn close(&self) {
        let prev = self.inner.state.fetch_or(CLOSED_BIT, Ordering::AcqRel);
        if (prev & !CLOSED_BIT) == 0 {
            self.inner.zero.notify_waiters();
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        (self.inner.state.load(Ordering::Acquire) & CLOSED_BIT) != 0
    }

    pub(crate) async fn wait_zero(&self) {
        loop {
            let mut notified = std::pin::pin!(self.inner.zero.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if (self.inner.state.load(Ordering::Acquire) & !CLOSED_BIT) == 0 {
                return;
            }
            notified.await;
        }
    }

    pub(crate) async fn close_and_wait(&self) {
        self.close();
        self.wait_zero().await;
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if (self.inner.state.fetch_sub(1, Ordering::AcqRel) & !CLOSED_BIT) == 1 {
            self.inner.zero.notify_waiters();
        }
    }
}

pub(crate) struct OpenSlot {
    pub(super) channel: Arc<OpenChannel>,
    pub(super) in_flight: InFlightTasks,
    pub(super) slow_pending: Arc<AtomicUsize>,
}

struct SlowGuard {
    counter: Arc<AtomicUsize>,
}

impl SlowGuard {
    fn enter(counter: &Arc<AtomicUsize>) -> Self {
        let prev = counter.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev < usize::MAX);
        Self {
            counter: Arc::clone(counter),
        }
    }
}

impl Drop for SlowGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
    }
}

pub(super) struct SlowChain {
    ready: ReadyChain,
    guard: Option<SlowGuard>,
}

pub(crate) type OpenSlotsSnapshot = Arc<HashMap<ChannelNumber, Arc<OpenSlot>>>;

struct PendingOpen {
    id: u64,
    frames: Vec<Framed>,
    listens: Vec<Framed>,
}

enum Slot {
    Opening(PendingOpen),
    Open(Arc<OpenSlot>),
}

#[derive(Debug)]
pub struct ReadyChain {
    head: ChainHead,
    chain: Chain,
}

impl ReadyChain {
    #[must_use]
    pub fn read(chain: Chain) -> Option<Self> {
        let mut head = ChainHead::default();
        chain
            .copy_out_at(chain.readable(), 0, head.as_mut_bytes())
            .ok()
            .map(|()| Self { head, chain })
    }

    fn into_framed(self) -> Result<Framed, Self> {
        let Self { head, chain } = self;
        match Framed::try_split(chain, head.reply_len.get()) {
            Ok(framed) => Ok(framed),
            Err(chain) => Err(Self { head, chain }),
        }
    }
}

pub(super) enum ChannelsMsg {
    Serve(SlowChain),
    ServeBatch(Vec<SlowChain>),
    CompleteOpen(ChannelNumber, u64, OpenSlot, Reply<bool>),
    AbandonOpen(ChannelNumber, u64),
    RemoveOpen(ChannelNumber, u64, Reply<()>),
    Reset(Reply<Vec<watch::Receiver<bool>>>),
}

struct ChannelsActor<H> {
    handler: Arc<H>,
    peer: Peer,
    io_pool: IoPool,
    dax: DaxShmemBackend,
    draining: watch::Receiver<bool>,
    slots: HashMap<ChannelNumber, Slot>,
    open_slots_tx: watch::Sender<OpenSlotsSnapshot>,
    next_id: u64,
}

impl<H: RequestHandler> ChannelsActor<H> {
    fn serve_chain(&mut self, slow: SlowChain, ctx: &mut ActorContext<ChannelsMsg>) {
        let SlowChain { ready, guard } = slow;
        let ReadyChain { head, chain } = ready;
        let channel = head.channel();
        match head.kind() {
            Ok(ChainKind::Frame) => match Framed::split(chain, head.reply_len.get()) {
                Some(framed) => self.handle_frame_chain(channel, framed, ctx),
                None => self.stop_channel(channel, ChannelStopReason::MalformedFrameChain),
            },
            Ok(ChainKind::Listen) => match Framed::listen(chain, head.reply_len.get()) {
                Some(framed) => self.handle_listen_chain(channel, framed),
                None => self.stop_channel(channel, ChannelStopReason::MalformedListenChain),
            },
            Ok(ChainKind::Close) => {
                if let Some(gone) =
                    self.stop_channel_returning_gone(channel, ChannelStopReason::ClientClose)
                {
                    ctx.spawn(async move {
                        wait_gone(gone).await;
                        drop(chain);
                    });
                }
            }
            Err(_) => self.stop_channel(channel, ChannelStopReason::UnknownChainKind),
            Ok(ChainKind::Reset) => {
                let gone_list = self.drain_all_slots(ChannelStopReason::GuestReset);
                ctx.spawn(async move {
                    for gone in gone_list {
                        wait_gone(gone).await;
                    }
                    drop(chain);
                });
            }
        }
        drop(guard);
    }

    fn handle_frame_chain(
        &mut self,
        channel: ChannelNumber,
        framed: Framed,
        ctx: &mut ActorContext<ChannelsMsg>,
    ) {
        match self.slots.get_mut(&channel) {
            Some(Slot::Opening(pending)) => {
                let limit = usize::from(framed.chain.ring_size());
                if pending.frames.len() < limit && try_reserve_vec(&mut pending.frames, 1).is_ok() {
                    pending.frames.push(framed);
                } else {
                    tracing::warn!(channel = channel.0, "dropping excess frame during open");
                    drop(framed);
                }
            }
            Some(Slot::Open(slot)) => {
                dispatch_open_frame(&self.handler, &self.io_pool, slot, framed);
            }
            None => {
                let hello_id = self.next_id;
                self.next_id = self.next_id.wrapping_add(1);
                if self.slots.try_reserve(1).is_err() {
                    drop(framed);
                    return;
                }
                drop(self.slots.insert(
                    channel,
                    Slot::Opening(PendingOpen {
                        id: hello_id,
                        frames: Vec::new(),
                        listens: Vec::new(),
                    }),
                ));
                let args = OpenArgs {
                    weak_actor: ctx.weak_self(),
                    channel,
                    hello_id,
                    framed,
                    handler: Arc::clone(&self.handler),
                    peer: self.peer.clone(),
                    dax: self.dax.clone(),
                    draining: self.draining.clone(),
                };
                ctx.spawn(with_fair_key(
                    FairKey::Channel(channel.0),
                    open_channel(args),
                ));
            }
        }
    }

    fn handle_listen_chain(&mut self, channel: ChannelNumber, framed: Framed) {
        match self.slots.get_mut(&channel) {
            Some(Slot::Open(slot)) => slot.channel.listens.park(framed),
            Some(Slot::Opening(pending)) => {
                let limit = usize::from(framed.chain.ring_size());
                if pending.listens.len() < limit && try_reserve_vec(&mut pending.listens, 1).is_ok()
                {
                    pending.listens.push(framed);
                } else {
                    drop(framed);
                }
            }
            None => drop(framed),
        }
    }

    fn complete_open(&mut self, channel: ChannelNumber, hello_id: u64, slot: OpenSlot) -> bool {
        let matches =
            matches!(self.slots.get(&channel), Some(Slot::Opening(p)) if p.id == hello_id);
        if !matches {
            return false;
        }
        let open = Arc::new(slot);
        let Some(Slot::Opening(pending)) =
            self.slots.insert(channel, Slot::Open(Arc::clone(&open)))
        else {
            return false;
        };
        for listen in pending.listens {
            open.channel.listens.park(listen);
        }
        for frame in pending.frames {
            dispatch_open_frame(&self.handler, &self.io_pool, &open, frame);
        }
        self.publish_open_slots();
        true
    }
}

impl<H: RequestHandler> Actor for ChannelsActor<H> {
    type Message = ChannelsMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl std::future::Future<Output = Control<Self::Message>> + Send {
        match msg {
            ChannelsMsg::Serve(chain) => self.serve_chain(chain, ctx),
            ChannelsMsg::ServeBatch(chains) => {
                for chain in chains {
                    self.serve_chain(chain, ctx);
                }
            }
            ChannelsMsg::CompleteOpen(ch, id, open, reply) => {
                reply.send(self.complete_open(ch, id, open));
            }
            ChannelsMsg::AbandonOpen(ch, id) => {
                if matches!(self.slots.get(&ch), Some(Slot::Opening(p)) if p.id == id) {
                    drop(self.slots.remove(&ch));
                }
            }
            ChannelsMsg::RemoveOpen(ch, id, reply) => {
                if matches!(self.slots.get(&ch), Some(Slot::Open(slot)) if slot.channel.id == id) {
                    if let Some(Slot::Open(slot)) = self.slots.remove(&ch) {
                        slot.in_flight.close();
                    }
                    self.publish_open_slots();
                }
                reply.send(());
            }
            ChannelsMsg::Reset(reply) => {
                reply.send(self.drain_all_slots(ChannelStopReason::DeviceReset));
            }
        }
        std::future::ready(Control::Continue)
    }
}

impl<H> ChannelsActor<H> {
    fn publish_open_slots(&self) {
        let open_count = self
            .slots
            .values()
            .filter(|slot| matches!(slot, Slot::Open(open) if !open.in_flight.is_closed()))
            .count();
        let mut snapshot = HashMap::new();
        if open_count > 0 && snapshot.try_reserve(open_count).is_ok() {
            for (&channel, slot) in &self.slots {
                if let Slot::Open(open) = slot
                    && !open.in_flight.is_closed()
                {
                    drop(snapshot.insert(channel, Arc::clone(open)));
                }
            }
        }
        drop(self.open_slots_tx.send_replace(Arc::new(snapshot)));
    }

    fn stop_channel(&mut self, channel: ChannelNumber, reason: ChannelStopReason) {
        drop(self.stop_channel_returning_gone(channel, reason));
    }

    fn stop_channel_returning_gone(
        &mut self,
        channel: ChannelNumber,
        reason: ChannelStopReason,
    ) -> Option<watch::Receiver<bool>> {
        match self.slots.get(&channel) {
            Some(Slot::Open(slot)) => {
                slot.in_flight.close();
                slot.channel.trigger_stop(reason);
                let gone = slot.channel.gone.clone();
                self.publish_open_slots();
                Some(gone)
            }
            Some(Slot::Opening(_)) => {
                if !reason.is_expected() {
                    tracing::debug!(
                        channel = channel.0,
                        reason = reason.as_str(),
                        "stopping opening virtio channel"
                    );
                }
                drop(self.slots.remove(&channel));
                None
            }
            None => {
                if !reason.is_expected() {
                    tracing::debug!(
                        channel = channel.0,
                        reason = reason.as_str(),
                        "ignoring invalid chain on inactive virtio channel"
                    );
                }
                None
            }
        }
    }

    fn drain_all_slots(&mut self, reason: ChannelStopReason) -> Vec<watch::Receiver<bool>> {
        let mut waiting = Vec::new();
        for (_, slot) in self.slots.drain() {
            if let Slot::Open(slot) = slot {
                slot.in_flight.close();
                slot.channel.trigger_stop(reason);
                waiting.push(slot.channel.gone.clone());
            }
        }
        self.publish_open_slots();
        waiting
    }
}

trait OpenFrameDispatch: Send + Sync {
    fn dispatch_tracked(&self, slot: &OpenSlot, guard: InFlightGuard, framed: Framed);
}

struct HandlerDispatch<H> {
    handler: Arc<H>,
    io_pool: IoPool,
}

impl<H: RequestHandler> OpenFrameDispatch for HandlerDispatch<H> {
    fn dispatch_tracked(&self, slot: &OpenSlot, guard: InFlightGuard, framed: Framed) {
        dispatch_open_frame_tracked(&self.handler, &self.io_pool, slot, guard, framed);
    }
}

#[derive(Clone)]
pub struct ChannelsHandle {
    handle: ActorHandle<ChannelsMsg>,
    open_slots: watch::Receiver<OpenSlotsSnapshot>,
    reset_pending: Arc<AtomicUsize>,
    dispatcher: Arc<dyn OpenFrameDispatch>,
}

impl fmt::Debug for ChannelsHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelsHandle")
            .field("handle", &self.handle)
            .field("open_slots", &self.open_slots.borrow().len())
            .finish_non_exhaustive()
    }
}

impl ChannelsHandle {
    #[must_use]
    pub fn spawn<H: RequestHandler>(
        handler: Arc<H>,
        peer: Peer,
        io_pool: IoPool,
        dax: DaxShmemBackend,
        draining: watch::Receiver<bool>,
    ) -> (Self, ActorRunner) {
        let (open_slots_tx, open_slots) = watch::channel(Arc::new(HashMap::new()));
        let dispatcher: Arc<dyn OpenFrameDispatch> = Arc::new(HandlerDispatch {
            handler: Arc::clone(&handler),
            io_pool: io_pool.clone(),
        });
        let (handle, runner) = spawn_actor(ChannelsActor {
            handler,
            peer,
            io_pool,
            dax,
            draining,
            slots: HashMap::new(),
            open_slots_tx,
            next_id: 1,
        });
        (
            Self {
                handle,
                open_slots,
                reset_pending: Arc::new(AtomicUsize::new(0)),
                dispatcher,
            },
            runner,
        )
    }

    pub(crate) fn open_slots_snapshot(&self) -> OpenSlotsSnapshot {
        Arc::clone(&self.open_slots.borrow())
    }

    pub(crate) fn try_dispatch_open_frame(
        &self,
        open_slots: &HashMap<ChannelNumber, Arc<OpenSlot>>,
        ready: ReadyChain,
    ) -> Option<ReadyChain> {
        if ready.head.kind() != Ok(ChainKind::Frame) {
            return Some(ready);
        }
        if self.reset_pending.load(Ordering::Acquire) != 0 {
            return Some(ready);
        }
        let Some(slot) = open_slots.get(&ready.head.channel()) else {
            return Some(ready);
        };
        if slot.slow_pending.load(Ordering::Acquire) != 0 {
            return Some(ready);
        }
        let Some(guard) = slot.in_flight.try_track() else {
            return Some(ready);
        };
        if *slot.channel.stopped.borrow() {
            drop(guard);
            return Some(ready);
        }
        match ready.into_framed() {
            Ok(framed) => {
                self.dispatcher.dispatch_tracked(slot, guard, framed);
                None
            }
            Err(ready) => {
                drop(guard);
                Some(ready)
            }
        }
    }

    fn wrap_slow(
        &self,
        open_slots: &HashMap<ChannelNumber, Arc<OpenSlot>>,
        ready: ReadyChain,
    ) -> SlowChain {
        let guard = if ready.head.kind() == Ok(ChainKind::Reset) {
            Some(SlowGuard::enter(&self.reset_pending))
        } else {
            open_slots
                .get(&ready.head.channel())
                .map(|slot| SlowGuard::enter(&slot.slow_pending))
        };
        SlowChain { ready, guard }
    }

    fn send_slow_chain(&self, slow: SlowChain) {
        if self.handle.send(ChannelsMsg::Serve(slow)).is_err() {
            tracing::trace!("channels actor stopped before serving chain");
        }
    }

    fn send_slow_batch(&self, batch: Vec<SlowChain>) {
        if self.handle.send(ChannelsMsg::ServeBatch(batch)).is_err() {
            tracing::trace!("channels actor stopped before serving chain batch");
        }
    }

    pub fn serve(&self, chain: Chain) {
        let Some(ready) = ReadyChain::read(chain) else {
            return;
        };
        let open_slots = self.open_slots_snapshot();
        if let Some(remaining) = self.try_dispatch_open_frame(&open_slots, ready) {
            let slow = self.wrap_slow(&open_slots, remaining);
            self.send_slow_chain(slow);
        }
    }

    pub fn serve_batch(&self, chains: impl IntoIterator<Item = ReadyChain>) {
        let open_slots = self.open_slots_snapshot();
        let mut slow_first: Option<SlowChain> = None;
        let mut slow_batch: Vec<SlowChain> = Vec::new();
        for ready in chains {
            let Some(remaining) = self.try_dispatch_open_frame(&open_slots, ready) else {
                continue;
            };
            let slow = self.wrap_slow(&open_slots, remaining);
            if !slow_batch.is_empty() {
                if try_reserve_vec(&mut slow_batch, 1).is_ok() {
                    slow_batch.push(slow);
                } else {
                    let flushed = std::mem::take(&mut slow_batch);
                    self.send_slow_batch(flushed);
                    self.send_slow_chain(slow);
                }
            } else if let Some(first) = slow_first.take() {
                if try_reserve_vec(&mut slow_batch, 2).is_ok() {
                    slow_batch.push(first);
                    slow_batch.push(slow);
                } else {
                    self.send_slow_chain(first);
                    self.send_slow_chain(slow);
                }
            } else {
                slow_first = Some(slow);
            }
        }
        if !slow_batch.is_empty() {
            self.send_slow_batch(slow_batch);
        } else if let Some(first) = slow_first {
            self.send_slow_chain(first);
        }
    }

    pub async fn reset(&self) {
        let reset_guard = SlowGuard::enter(&self.reset_pending);
        let gone_list = self.handle.ask(ChannelsMsg::Reset).await;
        drop(reset_guard);
        if let Ok(gone_list) = gone_list {
            for gone in gone_list {
                wait_gone(gone).await;
            }
        }
    }
}

async fn wait_gone(mut gone: watch::Receiver<bool>) {
    if gone.wait_for(|done| *done).await.is_err() {
        tracing::trace!("channel gone watch closed during teardown");
    }
}

struct OpenArgs<H> {
    weak_actor: WeakActorHandle<ChannelsMsg>,
    channel: ChannelNumber,
    hello_id: u64,
    framed: Framed,
    handler: Arc<H>,
    peer: Peer,
    dax: DaxShmemBackend,
    draining: watch::Receiver<bool>,
}

async fn open_channel<H: RequestHandler>(args: OpenArgs<H>) {
    let OpenArgs {
        weak_actor,
        channel,
        hello_id,
        framed,
        handler,
        peer,
        dax,
        draining,
    } = args;
    let (request_id, hello_bytes) =
        match read_chain_hello(&framed.chain, handler.hello_limits()).await {
            ReadHello::Ready { request_id, bytes } => (request_id, bytes),
            ReadHello::Refused { request_id, errno } => {
                return abandon_refused(&weak_actor, channel, hello_id, &framed, request_id, errno);
            }
            ReadHello::Closed => return abandon(&weak_actor, channel, hello_id),
        };

    let accepted = match handler
        .on_hello(&peer, request_id, hello_bytes, Some(dax))
        .await
    {
        HelloOutcome::Accepted(accepted) => accepted,
        HelloOutcome::Refused(errno) => {
            return abandon_refused(&weak_actor, channel, hello_id, &framed, request_id, errno);
        }
    };

    run_open_channel(
        weak_actor, channel, hello_id, framed, handler, *accepted, draining,
    )
    .await;
}

fn abandon_refused(
    weak_actor: &WeakActorHandle<ChannelsMsg>,
    channel: ChannelNumber,
    hello_id: u64,
    framed: &Framed,
    request_id: u64,
    errno: rustix::io::Errno,
) {
    abandon(weak_actor, channel, hello_id);
    if !refuse_chain(framed, request_id, Opcode::Hello, errno) {
        tracing::trace!(
            channel = channel.0,
            request_id,
            "failed to write hello refusal"
        );
    }
}

fn abandon(weak_actor: &WeakActorHandle<ChannelsMsg>, channel: ChannelNumber, hello_id: u64) {
    if let Some(actor) = weak_actor.upgrade()
        && actor
            .send(ChannelsMsg::AbandonOpen(channel, hello_id))
            .is_err()
    {
        tracing::trace!("channels actor already stopped before AbandonOpen");
    }
}

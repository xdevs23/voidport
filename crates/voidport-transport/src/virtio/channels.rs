// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::sync::{Notify, watch};
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, IoPool, Reply, WeakActorHandle,
    spawn_actor, try_reserve_vec,
};
use voidport_proto::chain::{ChainHead, ChainKind, ChannelNumber};
use voidport_proto::opcode::Opcode;
use zerocopy::IntoBytes as _;

use super::chain_io::{Framed, ListensHandle};
use super::channel_ops::{dispatch_open_frame, read_chain_hello, refuse_chain, run_open_channel};
use super::dax::DaxShmemBackend;
use super::guest::Chain;
use crate::callback::{HelloOutcome, Peer, RequestHandler};
use crate::stream::ReadHello;

pub(super) struct OpenChannel {
    pub(super) id: u64,
    pub(super) connection_id: u64,
    pub(super) listens: ListensHandle,
    pub(super) stop_tx: Arc<watch::Sender<bool>>,
    pub(super) stopped: watch::Receiver<bool>,
    pub(super) gone: watch::Receiver<bool>,
}

impl OpenChannel {
    pub(super) fn trigger_stop(&self) {
        self.stop_tx.send_modify(|flag| *flag = true);
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct InFlightTasks {
    inner: Arc<InFlightInner>,
}

#[derive(Debug, Default)]
struct InFlightInner {
    count: AtomicUsize,
    zero: Notify,
}

pub(crate) struct InFlightGuard {
    inner: Arc<InFlightInner>,
}

impl InFlightTasks {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn track(&self) -> InFlightGuard {
        let prev = self.inner.count.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev < usize::MAX);
        InFlightGuard {
            inner: Arc::clone(&self.inner),
        }
    }

    pub(crate) async fn wait_zero(&self) {
        loop {
            let mut notified = std::pin::pin!(self.inner.zero.notified());
            if notified.as_mut().enable() {
                continue;
            }
            if self.inner.count.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.inner.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.zero.notify_waiters();
        }
    }
}

pub(super) struct OpenSlot {
    pub(super) channel: Arc<OpenChannel>,
    pub(super) in_flight: InFlightTasks,
}

struct PendingOpen {
    id: u64,
    frames: Vec<Framed>,
    listens: Vec<Framed>,
}

enum Slot {
    Opening(PendingOpen),
    Open(OpenSlot),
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
}

pub(super) enum ChannelsMsg {
    Serve(ReadyChain),
    ServeBatch(Vec<ReadyChain>),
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
    next_id: u64,
}

impl<H: RequestHandler> ChannelsActor<H> {
    fn serve_chain(&mut self, ready: ReadyChain, ctx: &mut ActorContext<ChannelsMsg>) {
        let ReadyChain { head, chain } = ready;
        let channel = head.channel();
        match head.kind() {
            Ok(ChainKind::Frame) => match Framed::split(chain, head.reply_len.get()) {
                Some(framed) => self.handle_frame_chain(channel, framed, ctx),
                None => self.stop_channel(channel),
            },
            Ok(ChainKind::Listen) => match Framed::listen(chain, head.reply_len.get()) {
                Some(framed) => self.handle_listen_chain(channel, framed),
                None => self.stop_channel(channel),
            },
            Ok(ChainKind::Close) => {
                if let Some(gone) = self.stop_channel_returning_gone(channel) {
                    ctx.spawn(async move {
                        wait_gone(gone).await;
                        drop(chain);
                    });
                }
            }
            Err(_) => self.stop_channel(channel),
            Ok(ChainKind::Reset) => {
                let gone_list = self.drain_all_slots();
                ctx.spawn(async move {
                    for gone in gone_list {
                        wait_gone(gone).await;
                    }
                    drop(chain);
                });
            }
        }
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
                ctx.spawn(open_channel(args));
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
        let Some(Slot::Opening(pending)) = self.slots.insert(channel, Slot::Open(slot)) else {
            return false;
        };
        let Some(Slot::Open(open)) = self.slots.get(&channel) else {
            return false;
        };
        for listen in pending.listens {
            open.channel.listens.park(listen);
        }
        for frame in pending.frames {
            dispatch_open_frame(&self.handler, &self.io_pool, open, frame);
        }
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
                    drop(self.slots.remove(&ch));
                }
                reply.send(());
            }
            ChannelsMsg::Reset(reply) => reply.send(self.drain_all_slots()),
        }
        std::future::ready(Control::Continue)
    }
}

impl<H> ChannelsActor<H> {
    fn stop_channel(&mut self, channel: ChannelNumber) {
        drop(self.stop_channel_returning_gone(channel));
    }

    fn stop_channel_returning_gone(
        &mut self,
        channel: ChannelNumber,
    ) -> Option<watch::Receiver<bool>> {
        match self.slots.get(&channel) {
            Some(Slot::Open(slot)) => {
                slot.channel.trigger_stop();
                Some(slot.channel.gone.clone())
            }
            Some(Slot::Opening(_)) => {
                drop(self.slots.remove(&channel));
                None
            }
            None => None,
        }
    }

    fn drain_all_slots(&mut self) -> Vec<watch::Receiver<bool>> {
        let mut waiting = Vec::new();
        for (_, slot) in self.slots.drain() {
            if let Slot::Open(slot) = slot {
                slot.channel.trigger_stop();
                waiting.push(slot.channel.gone.clone());
            }
        }
        waiting
    }
}

#[derive(Clone, Debug)]
pub struct ChannelsHandle {
    handle: ActorHandle<ChannelsMsg>,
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
        let (handle, runner) = spawn_actor(ChannelsActor {
            handler,
            peer,
            io_pool,
            dax,
            draining,
            slots: HashMap::new(),
            next_id: 1,
        });
        (Self { handle }, runner)
    }

    pub fn serve(&self, chain: Chain) {
        let Some(ready) = ReadyChain::read(chain) else {
            return;
        };
        if self.handle.send(ChannelsMsg::Serve(ready)).is_err() {
            tracing::trace!("channels actor stopped before serving chain");
        }
    }

    pub fn serve_batch(&self, chains: Vec<ReadyChain>) {
        if chains.is_empty() {
            return;
        }
        if self.handle.send(ChannelsMsg::ServeBatch(chains)).is_err() {
            tracing::trace!("channels actor stopped before serving chain batch");
        }
    }

    pub async fn reset(&self) {
        if let Ok(gone_list) = self.handle.ask(ChannelsMsg::Reset).await {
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

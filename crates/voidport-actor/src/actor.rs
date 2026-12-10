// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::future::{self, Future};

use thiserror::Error;
use tokio::sync::{mpsc, oneshot};
use tokio::task::{JoinHandle, JoinSet};

use crate::oom::{MemoryHandle, MemoryWaiter, ParkedWake};
use crate::pressure::PressureLevel;

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ActorError {
    #[error("actor has stopped")]
    Stopped,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ActorJoinError {
    #[error("actor task panicked")]
    Panicked,
    #[error("actor task was cancelled")]
    Cancelled,
}

#[derive(Debug)]
pub struct Reply<T> {
    tx: oneshot::Sender<T>,
}

impl<T> Reply<T> {
    #[must_use]
    pub(crate) fn new(tx: oneshot::Sender<T>) -> Self {
        Self { tx }
    }

    pub fn send(self, value: T) {
        drop(self.tx.send(value));
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

#[derive(Debug)]
pub enum Control<M> {
    Continue,
    Oom(M),
    Stop,
}

pub trait Actor: Send + 'static {
    type Message: Send + 'static;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send;

    fn on_reclaim(
        &mut self,
        _level: PressureLevel,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        future::ready(false)
    }

    fn on_stop(
        &mut self,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        future::ready(())
    }
}

pub struct ActorContext<M> {
    weak_self: WeakActorHandle<M>,
    children: JoinSet<()>,
}

impl<M: Send + 'static> ActorContext<M> {
    #[must_use]
    pub fn weak_self(&self) -> WeakActorHandle<M> {
        self.weak_self.clone()
    }

    pub fn spawn<F>(&mut self, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        self.reap_finished();
        drop(self.children.spawn(fut));
    }

    pub async fn join_children(&mut self) {
        while let Some(res) = self.children.join_next().await {
            if let Err(err) = res {
                tracing::error!(error = %err, "actor child task failed");
            }
        }
    }

    fn reap_finished(&mut self) {
        while let Some(res) = self.children.try_join_next() {
            if let Err(err) = res {
                tracing::error!(error = %err, "actor child task failed");
            }
        }
    }

    async fn abort_and_drain(&mut self) {
        self.children.abort_all();
        while let Some(res) = self.children.join_next().await {
            if let Err(err) = res
                && !err.is_cancelled()
            {
                tracing::error!(error = %err, "actor child task panicked during shutdown");
            }
        }
    }
}

pub struct ActorHandle<M> {
    tx: mpsc::UnboundedSender<M>,
}

impl<M> Clone for ActorHandle<M> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<M> fmt::Debug for ActorHandle<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActorHandle")
            .field("closed", &self.tx.is_closed())
            .finish()
    }
}

impl<M> ActorHandle<M> {
    /// # Errors
    /// Returns [`ActorError::Stopped`] if the actor mailbox is closed.
    pub fn send(&self, msg: M) -> Result<(), ActorError> {
        self.tx.send(msg).map_err(|_| ActorError::Stopped)
    }

    /// # Errors
    /// Returns [`ActorError::Stopped`] if the actor stops before sending a reply.
    pub async fn ask<R>(&self, build: impl FnOnce(Reply<R>) -> M) -> Result<R, ActorError> {
        let (tx, rx) = oneshot::channel();
        let msg = build(Reply::new(tx));
        self.send(msg)?;
        rx.await.map_err(|_| ActorError::Stopped)
    }

    #[must_use]
    pub fn downgrade(&self) -> WeakActorHandle<M> {
        WeakActorHandle {
            tx: self.tx.downgrade(),
        }
    }

    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

pub struct WeakActorHandle<M> {
    tx: mpsc::WeakUnboundedSender<M>,
}

impl<M> Clone for WeakActorHandle<M> {
    fn clone(&self) -> Self {
        Self {
            tx: self.tx.clone(),
        }
    }
}

impl<M> fmt::Debug for WeakActorHandle<M> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeakActorHandle").finish()
    }
}

impl<M> WeakActorHandle<M> {
    #[must_use]
    pub fn upgrade(&self) -> Option<ActorHandle<M>> {
        self.tx.upgrade().map(|tx| ActorHandle { tx })
    }
}

#[derive(Debug)]
pub struct ActorRunner {
    stop_tx: Option<oneshot::Sender<()>>,
    join: JoinHandle<()>,
}

impl ActorRunner {
    /// # Errors
    /// Returns [`ActorJoinError`] if the actor task panicked or was cancelled.
    pub async fn stop(mut self) -> Result<(), ActorJoinError> {
        drop(self.stop_tx.take());
        map_join(self.join.await)
    }

    /// # Errors
    /// Returns [`ActorJoinError`] if the actor task panicked or was cancelled.
    pub async fn join(self) -> Result<(), ActorJoinError> {
        let keep_stop_open = self.stop_tx;
        let res = map_join(self.join.await);
        drop(keep_stop_open);
        res
    }
}

fn map_join(res: Result<(), tokio::task::JoinError>) -> Result<(), ActorJoinError> {
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.is_cancelled() => Err(ActorJoinError::Cancelled),
        Err(_) => Err(ActorJoinError::Panicked),
    }
}

#[must_use]
pub fn spawn_actor<A: Actor>(actor: A) -> (ActorHandle<A::Message>, ActorRunner) {
    spawn_actor_inner(actor, None)
}

#[must_use]
pub fn spawn_actor_with_memory<A: Actor>(
    actor: A,
    memory: &MemoryHandle,
) -> (ActorHandle<A::Message>, ActorRunner) {
    spawn_actor_inner(actor, Some(memory.waiter()))
}

fn spawn_actor_inner<A: Actor>(
    actor: A,
    memory: Option<MemoryWaiter>,
) -> (ActorHandle<A::Message>, ActorRunner) {
    let (tx, rx) = mpsc::unbounded_channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let handle = ActorHandle { tx };
    let weak_self = handle.downgrade();

    let join = tokio::spawn(run_actor(actor, rx, stop_rx, weak_self, memory));

    (
        handle,
        ActorRunner {
            stop_tx: Some(stop_tx),
            join,
        },
    )
}

async fn next_optional_reclaim(memory: &mut Option<MemoryWaiter>) -> Option<PressureLevel> {
    match memory.as_mut() {
        Some(waiter) => waiter.next_reclaim().await,
        None => future::pending().await,
    }
}

async fn run_actor<A: Actor>(
    mut actor: A,
    mut rx: mpsc::UnboundedReceiver<A::Message>,
    mut stop_rx: oneshot::Receiver<()>,
    weak_self: WeakActorHandle<A::Message>,
    mut memory: Option<MemoryWaiter>,
) {
    let mut ctx = ActorContext {
        weak_self,
        children: JoinSet::new(),
    };
    let mut parked: Option<A::Message> = None;
    let mut parked_gen: u64 = 0;

    loop {
        ctx.reap_finished();

        let msg = if let Some(parked_msg) = parked.take() {
            let Some(waiter) = memory.as_mut() else {
                drop(parked_msg);
                continue;
            };
            let wake = tokio::select! {
                biased;
                _ = &mut stop_rx => {
                    drop(parked_msg);
                    break;
                }
                wake = waiter.wait_parked(parked_gen) => wake,
            };
            match wake {
                ParkedWake::Reclaim(level) => {
                    parked = Some(parked_msg);
                    if actor.on_reclaim(level, &mut ctx).await
                        && let Some(w) = memory.as_ref()
                    {
                        w.signal_memory_available();
                    }
                    continue;
                }
                ParkedWake::MemoryAvailable => parked_msg,
                ParkedWake::CoordinatorClosed => {
                    memory = None;
                    drop(parked_msg);
                    continue;
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = &mut stop_rx => break,
                maybe_level = next_optional_reclaim(&mut memory) => {
                    if let Some(level) = maybe_level {
                        if actor.on_reclaim(level, &mut ctx).await
                            && let Some(w) = memory.as_ref()
                        {
                            w.signal_memory_available();
                        }
                    } else {
                        memory = None;
                    }
                    continue;
                }
                maybe_msg = rx.recv() => {
                    let Some(msg) = maybe_msg else {
                        break;
                    };
                    msg
                }
            }
        };

        let gen_before = memory.as_mut().map(MemoryWaiter::snapshot_gen);
        match actor.handle(msg, &mut ctx).await {
            Control::Continue => {}
            Control::Stop => break,
            Control::Oom(retry_msg) => {
                if let (Some(waiter), Some(snap)) = (memory.as_mut(), gen_before) {
                    parked = Some(retry_msg);
                    parked_gen = snap;
                    waiter.report_oom();
                } else {
                    drop(retry_msg);
                }
            }
        }
    }

    rx.close();
    drop(parked);
    // UnboundedReceiver::drop in Tokio drains via try_recv, which stops on a
    // concurrent mid-push slot and strands a Reply while senders remain open.
    while let Some(msg) = rx.recv().await {
        drop(msg);
    }
    drop(rx);
    actor.on_stop(&mut ctx).await;
    ctx.abort_and_drain().await;
}

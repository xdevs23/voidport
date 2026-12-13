// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use voidport_actor::{Actor, ActorContext, ActorHandle, Control, MemoryHandle, Reply};
use voidport_control::{Listener, ListenerInfo};
use voidport_host::HostIo;
use voidport_vhost::window_files::WindowFiles;

use crate::callback::RequestHandler;
use crate::endpoint::{BoundListener, Endpoint, HeldId, HeldListener};
use crate::scale::AcceptGate;
use crate::virtio::Conversation;

use super::accept::{AcceptContext, run_accept};

pub(super) struct Live {
    id: HeldId,
    config: Listener,
    endpoint: Endpoint,
    state: LiveState,
}

enum LiveState {
    Bound(BoundListener),
    Serving(AcceptLoop),
}

pub(super) struct AcceptLoop {
    pub(super) stop_tx: watch::Sender<bool>,
    pub(super) task: JoinHandle<()>,
}

impl Live {
    pub(super) fn bound(HeldListener { id, config, bound }: HeldListener) -> Self {
        Self {
            id,
            endpoint: bound.endpoint(),
            config,
            state: LiveState::Bound(bound),
        }
    }

    fn start_serving<H: RequestHandler>(self, runtime: &Handle, ctx: &AcceptContext<H>) -> Self {
        let Self {
            id,
            config,
            endpoint,
            state,
        } = self;
        let bound = match state {
            LiveState::Bound(bound) => bound,
            serving @ LiveState::Serving(_) => {
                return Self {
                    id,
                    config,
                    endpoint,
                    state: serving,
                };
            }
        };
        tracing::info!(
            transport = %endpoint.transport(),
            endpoint = endpoint.render(),
            "serving a data listener"
        );
        let (stop_tx, stopped) = watch::channel(false);
        let task = runtime.spawn(run_accept(bound, ctx.clone(), stopped));
        Self {
            id,
            config,
            endpoint,
            state: LiveState::Serving(AcceptLoop { stop_tx, task }),
        }
    }
}

pub(super) enum ListenersMsg {
    StartServing {
        reply: Reply<()>,
    },
    Info {
        reply: Reply<Vec<ListenerInfo>>,
    },
    IsEmpty {
        reply: Reply<bool>,
    },
    Duplicate {
        config: Listener,
        reply: Reply<Option<ListenerInfo>>,
    },
    Configured {
        endpoint: String,
        reply: Reply<Option<Listener>>,
    },
    InstallListener {
        listener: HeldListener,
        reply: Reply<ListenerInfo>,
    },
    RemoveListener {
        endpoint: String,
        reply: Reply<Option<(HeldId, Option<AcceptLoop>)>>,
    },
    RegisterStreamTask {
        task: JoinHandle<()>,
    },
    RegisterConversation {
        id: u64,
        conversation: Conversation,
        reply: Reply<Option<Conversation>>,
    },
    ConversationFinished {
        id: u64,
    },
    ReapFinished,
    StopAcceptLoops {
        reply: Reply<Vec<AcceptLoop>>,
    },
    TakeConnectionsForShutdown {
        reply: Reply<ShutdownConnections>,
    },
}

pub(super) struct ShutdownConnections {
    pub(super) stream_tasks: Vec<JoinHandle<()>>,
    pub(super) conversations: Vec<Conversation>,
    pub(super) drain_tx: Option<watch::Sender<bool>>,
}

pub(super) struct ListenersActor<H> {
    pub(super) handler: Arc<H>,
    pub(super) host_io: HostIo,
    pub(super) memory: Option<MemoryHandle>,
    pub(super) accept_gate: AcceptGate,
    pub(super) window_files: Arc<dyn WindowFiles + Send + Sync>,
    pub(super) dax_window_len: u64,
    pub(super) drain_tx: Option<watch::Sender<bool>>,
    pub(super) draining: watch::Receiver<bool>,
    pub(super) serving: bool,
    pub(super) live: Vec<Live>,
    pub(super) stream_tasks: Vec<JoinHandle<()>>,
    pub(super) next_conversation_id: Arc<AtomicU64>,
    pub(super) conversations: HashMap<u64, Conversation>,
    pub(super) finished_before_register: HashSet<u64>,
}

impl<H: RequestHandler> ListenersActor<H> {
    fn accept_ctx(&self, actor: ActorHandle<ListenersMsg>) -> AcceptContext<H> {
        AcceptContext {
            handler: Arc::clone(&self.handler),
            host_io: self.host_io.clone(),
            memory: self.memory.clone(),
            accept_gate: self.accept_gate.clone(),
            window_files: Arc::clone(&self.window_files),
            dax_window_len: self.dax_window_len,
            draining: self.draining.clone(),
            next_conversation_id: Arc::clone(&self.next_conversation_id),
            actor,
        }
    }

    fn reap_finished(&mut self) {
        self.stream_tasks.retain(|task| !task.is_finished());
        if self.stream_tasks.capacity() > 0
            && self.stream_tasks.len().saturating_mul(4) <= self.stream_tasks.capacity()
        {
            self.stream_tasks.shrink_to_fit();
        }
    }

    fn spawn_end_conversation(&self, conv: Conversation, ctx: &mut ActorContext<ListenersMsg>) {
        let pool = self.host_io.pool().clone();
        let gate = self.accept_gate.clone();
        ctx.spawn(async move {
            if let Err(err) = pool.spawn(move || conv.end()).await {
                tracing::debug!(%err, "io pool closed while ending vhost-user conversation");
            }
            gate.notify_released();
        });
    }

    fn handle_register_conversation(
        &mut self,
        id: u64,
        conversation: Conversation,
        reply: Reply<Option<Conversation>>,
    ) {
        if self.finished_before_register.remove(&id) || self.drain_tx.is_none() {
            reply.send(Some(conversation));
        } else {
            if self.conversations.insert(id, conversation).is_some() {
                tracing::trace!(id, "replaced existing vhost-user conversation entry");
            }
            reply.send(None);
        }
    }

    fn handle_conversation_finished(&mut self, id: u64, ctx: &mut ActorContext<ListenersMsg>) {
        if let Some(conv) = self.conversations.remove(&id) {
            if self.conversations.capacity() > 0
                && self.conversations.len().saturating_mul(4) <= self.conversations.capacity()
            {
                self.conversations.shrink_to_fit();
            }
            self.spawn_end_conversation(conv, ctx);
        } else if self.drain_tx.is_some() && !self.finished_before_register.insert(id) {
            tracing::trace!(id, "duplicate early vhost-user conversation finish");
        }
    }

    fn take_connections_for_shutdown(&mut self) -> ShutdownConnections {
        self.finished_before_register.clear();
        self.finished_before_register.shrink_to_fit();
        let conversations = self.conversations.drain().map(|(_, conv)| conv).collect();
        self.conversations.shrink_to_fit();
        ShutdownConnections {
            stream_tasks: std::mem::take(&mut self.stream_tasks),
            conversations,
            drain_tx: self.drain_tx.take(),
        }
    }
}

impl<H: RequestHandler> Actor for ListenersActor<H> {
    type Message = ListenersMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        self.reap_finished();
        match msg {
            ListenersMsg::StartServing { reply } => {
                self.serving = true;
                if let Some(self_handle) = ctx.weak_self().upgrade() {
                    let accept_ctx = self.accept_ctx(self_handle);
                    let runtime = Handle::current();
                    let live = std::mem::take(&mut self.live);
                    self.live = live
                        .into_iter()
                        .map(|item| item.start_serving(&runtime, &accept_ctx))
                        .collect();
                }
                reply.send(());
            }
            ListenersMsg::Info { reply } => {
                reply.send(self.live.iter().map(|item| item.endpoint.info()).collect());
            }
            ListenersMsg::IsEmpty { reply } => reply.send(self.live.is_empty()),
            ListenersMsg::Duplicate { config, reply } => {
                reply.send(
                    self.live
                        .iter()
                        .find(|item| item.config == config)
                        .map(|item| item.endpoint.info()),
                );
            }
            ListenersMsg::Configured { endpoint, reply } => {
                reply.send(
                    self.live
                        .iter()
                        .find(|item| item.endpoint.render() == endpoint)
                        .map(|item| item.config.clone()),
                );
            }
            ListenersMsg::InstallListener { listener, reply } => {
                let mut live = Live::bound(listener);
                let info = live.endpoint.info();
                if self.serving
                    && let Some(self_handle) = ctx.weak_self().upgrade()
                {
                    let accept_ctx = self.accept_ctx(self_handle);
                    live = live.start_serving(&Handle::current(), &accept_ctx);
                }
                self.live.push(live);
                reply.send(info);
            }
            ListenersMsg::RemoveListener { endpoint, reply } => {
                let removed = self
                    .live
                    .iter()
                    .position(|item| item.endpoint.render() == endpoint)
                    .map(|idx| self.live.remove(idx));
                let result = removed.map(|item| {
                    let accept_loop = match item.state {
                        LiveState::Bound(bound) => {
                            drop(bound);
                            None
                        }
                        LiveState::Serving(accept_loop) => Some(accept_loop),
                    };
                    (item.id, accept_loop)
                });
                reply.send(result);
            }
            ListenersMsg::RegisterStreamTask { task } => self.stream_tasks.push(task),
            ListenersMsg::RegisterConversation {
                id,
                conversation,
                reply,
            } => self.handle_register_conversation(id, conversation, reply),
            ListenersMsg::ConversationFinished { id } => {
                self.handle_conversation_finished(id, ctx);
            }
            ListenersMsg::ReapFinished => {}
            ListenersMsg::StopAcceptLoops { reply } => {
                self.serving = false;
                let mut accept_loops = Vec::new();
                for item in self.live.drain(..) {
                    match item.state {
                        LiveState::Bound(bound) => drop(bound),
                        LiveState::Serving(accept_loop) => accept_loops.push(accept_loop),
                    }
                }
                reply.send(accept_loops);
            }
            ListenersMsg::TakeConnectionsForShutdown { reply } => {
                reply.send(self.take_connections_for_shutdown());
            }
        }
        std::future::ready(Control::Continue)
    }

    fn on_stop(
        &mut self,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        ctx.join_children()
    }
}

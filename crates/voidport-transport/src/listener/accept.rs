// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::sync::watch;
use voidport_actor::{ActorHandle, MemoryHandle};
use voidport_host::HostIo;
use voidport_vhost::window_files::WindowFiles;

use super::actor::ListenersMsg;
use crate::callback::{Peer, RequestHandler};
use crate::endpoint::{BoundListener, HandedUnixSocket, Transport};
use crate::scale::AcceptGate;
use crate::stream::{DataStream, StreamConfig, serve_stream};
use crate::virtio::{VhostUserConfig, serve_vhost_user};
use crate::vsock;

pub(super) struct AcceptContext<H> {
    pub(super) handler: Arc<H>,
    pub(super) host_io: HostIo,
    pub(super) memory: Option<MemoryHandle>,
    pub(super) accept_gate: AcceptGate,
    pub(super) window_files: Arc<dyn WindowFiles + Send + Sync>,
    pub(super) dax_window_len: u64,
    pub(super) draining: watch::Receiver<bool>,
    pub(super) next_conversation_id: Arc<AtomicU64>,
    pub(super) actor: ActorHandle<ListenersMsg>,
}

impl<H> AcceptContext<H> {
    fn next_conversation_id(&self) -> u64 {
        self.next_conversation_id.fetch_add(1, Ordering::Relaxed)
    }
}

impl<H> Clone for AcceptContext<H> {
    fn clone(&self) -> Self {
        Self {
            handler: Arc::clone(&self.handler),
            host_io: self.host_io.clone(),
            memory: self.memory.clone(),
            accept_gate: self.accept_gate.clone(),
            window_files: Arc::clone(&self.window_files),
            dax_window_len: self.dax_window_len,
            draining: self.draining.clone(),
            next_conversation_id: Arc::clone(&self.next_conversation_id),
            actor: self.actor.clone(),
        }
    }
}

pub(super) async fn run_accept<H: RequestHandler>(
    bound: BoundListener,
    ctx: AcceptContext<H>,
    stopped: watch::Receiver<bool>,
) {
    match bound {
        BoundListener::Tcp { listener, .. } => {
            let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
                tracing::error!("tcp data listener failed to register with tokio");
                return;
            };
            while let Ok(Some((stream, addr))) = ctx
                .accept_gate
                .accept_with_recovery(stopped.clone(), || listener.accept())
                .await
            {
                if let Err(error) = stream.set_nodelay(true) {
                    tracing::warn!(%error, "could not set TCP_NODELAY on data connection");
                }
                spawn_stream(stream, Peer::new(Transport::Tcp, addr.to_string()), &ctx);
            }
        }
        BoundListener::Unix(socket) => {
            accept_unix(socket, Transport::Unix, stopped, &ctx, |stream, peer| {
                spawn_stream(stream, peer, &ctx);
            })
            .await;
        }
        BoundListener::VhostUser(socket) => {
            accept_unix(
                socket,
                Transport::VhostUser,
                stopped,
                &ctx,
                |stream, peer| {
                    spawn_vhost_user(stream, peer, &ctx);
                },
            )
            .await;
        }
        BoundListener::Vsock {
            listener,
            cid,
            port,
        } => {
            let acceptor = match vsock::Acceptor::new(listener) {
                Ok(acceptor) => acceptor,
                Err(error) => {
                    tracing::error!(%error, cid, port, "vsock listener failed to register");
                    return;
                }
            };
            while let Ok(Some((stream, addr))) = ctx
                .accept_gate
                .accept_with_recovery(stopped.clone(), || acceptor.accept())
                .await
            {
                let peer = Peer::new(Transport::Vsock, format!("{}:{}", addr.cid(), addr.port()));
                spawn_stream(stream, peer, &ctx);
            }
        }
    }
}

async fn accept_unix<H: RequestHandler>(
    socket: HandedUnixSocket,
    transport: Transport,
    stopped: watch::Receiver<bool>,
    ctx: &AcceptContext<H>,
    on_accept: impl Fn(tokio::net::UnixStream, Peer),
) {
    let path = socket.path().display().to_string();
    let Ok(listener) = tokio::net::UnixListener::from_std(socket.into_listener()) else {
        tracing::error!(%transport, "unix data listener failed to register");
        return;
    };
    while let Ok(Some((stream, _))) = ctx
        .accept_gate
        .accept_with_recovery(stopped.clone(), || listener.accept())
        .await
    {
        on_accept(stream, Peer::new(transport, path.clone()));
    }
}

fn reap_finished(actor: &ActorHandle<ListenersMsg>) {
    if actor.send(ListenersMsg::ReapFinished).is_err() {
        tracing::trace!("listeners actor stopped before reaping finished task");
    }
}

fn spawn_vhost_user<H: RequestHandler>(
    stream: tokio::net::UnixStream,
    peer: Peer,
    ctx: &AcceptContext<H>,
) {
    let ctx = ctx.clone();
    let actor = ctx.actor.clone();
    let task = tokio::spawn(async move {
        let route = ctx.handler.route_vhost_user(&peer).await;
        if *ctx.draining.borrow() {
            if let Some(target) = route {
                ctx.handler.cancel_handoff(target).await;
            }
            drop(stream);
            ctx.accept_gate.notify_released();
            reap_finished(&ctx.actor);
            return;
        }
        if let Some(target) = route {
            match stream.into_std() {
                Ok(std_stream) => {
                    let fd = OwnedFd::from(std_stream);
                    if let Err(errno) = ctx.handler.handoff_vhost_user(target, peer, fd).await {
                        tracing::warn!(target, %errno, "vhost-user handoff failed");
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "vhost-user socket conversion for handoff failed");
                    ctx.handler.cancel_handoff(target).await;
                }
            }
            ctx.accept_gate.notify_released();
            reap_finished(&ctx.actor);
            return;
        }
        start_local_vhost_user(stream, peer, &ctx).await;
        reap_finished(&ctx.actor);
    });
    if actor
        .send(ListenersMsg::RegisterStreamTask { task })
        .is_err()
    {
        tracing::debug!("listeners actor stopped before registering vhost-user task");
    }
}

async fn start_local_vhost_user<H: RequestHandler>(
    stream: tokio::net::UnixStream,
    peer: Peer,
    ctx: &AcceptContext<H>,
) {
    if *ctx.draining.borrow() {
        drop(stream);
        ctx.accept_gate.notify_released();
        return;
    }
    let id = ctx.next_conversation_id();
    let actor = ctx.actor.clone();
    let config = VhostUserConfig {
        host_io: ctx.host_io.clone(),
        memory: ctx.memory.clone(),
        draining: ctx.draining.clone(),
        window_files: Arc::clone(&ctx.window_files),
        dax_window_len: ctx.dax_window_len,
    };
    match serve_vhost_user(stream, peer, Arc::clone(&ctx.handler), config, move || {
        if actor
            .send(ListenersMsg::ConversationFinished { id })
            .is_err()
        {
            tracing::trace!(
                id,
                "listeners actor stopped before vhost-user conversation ended"
            );
        }
    }) {
        Ok(conversation) => match ctx
            .actor
            .ask(|reply| ListenersMsg::RegisterConversation {
                id,
                conversation,
                reply,
            })
            .await
        {
            Ok(None) => {}
            Ok(Some(conversation)) => {
                if let Err(err) = ctx.host_io.pool().spawn(move || conversation.end()).await {
                    tracing::debug!(
                        %err,
                        "io pool closed while stopping late vhost-user conversation"
                    );
                }
                ctx.accept_gate.notify_released();
            }
            Err(err) => {
                tracing::debug!(%err, "listeners actor stopped before registering conversation");
                ctx.accept_gate.notify_released();
            }
        },
        Err(error) => {
            tracing::warn!(%error, "vhost-user connection failed to start");
            ctx.accept_gate.notify_released();
        }
    }
}

fn spawn_stream<S: DataStream, H: RequestHandler>(stream: S, peer: Peer, ctx: &AcceptContext<H>) {
    let handler = Arc::clone(&ctx.handler);
    let gate = ctx.accept_gate.clone();
    let actor = ctx.actor.clone();
    let config = StreamConfig {
        host_io: ctx.host_io.clone(),
        memory: ctx.memory.clone(),
        draining: ctx.draining.clone(),
    };
    let task = tokio::spawn(async move {
        if let Err(error) = serve_stream(stream, peer.clone(), handler, config).await {
            tracing::debug!(
                %error,
                transport = %peer.transport(),
                peer = peer.address(),
                "data connection ended"
            );
        }
        gate.notify_released();
        reap_finished(&actor);
    });
    if ctx
        .actor
        .send(ListenersMsg::RegisterStreamTask { task })
        .is_err()
    {
        tracing::debug!("listeners actor stopped before registering stream task");
    }
}

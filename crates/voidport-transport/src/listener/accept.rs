// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{ActorHandle, IoPool, MemoryHandle};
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
    pub(super) io_pool: IoPool,
    pub(super) memory: Option<MemoryHandle>,
    pub(super) accept_gate: AcceptGate,
    pub(super) window_files: Arc<dyn WindowFiles + Send + Sync>,
    pub(super) dax_window_len: u64,
    pub(super) draining: watch::Receiver<bool>,
    pub(super) actor: ActorHandle<ListenersMsg>,
}

impl<H> Clone for AcceptContext<H> {
    fn clone(&self) -> Self {
        Self {
            handler: Arc::clone(&self.handler),
            io_pool: self.io_pool.clone(),
            memory: self.memory.clone(),
            accept_gate: self.accept_gate.clone(),
            window_files: Arc::clone(&self.window_files),
            dax_window_len: self.dax_window_len,
            draining: self.draining.clone(),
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
                    let gate = ctx.accept_gate.clone();
                    let actor = ctx.actor.clone();
                    let config = VhostUserConfig {
                        io_pool: ctx.io_pool.clone(),
                        memory: ctx.memory.clone(),
                        draining: ctx.draining.clone(),
                        window_files: Arc::clone(&ctx.window_files),
                        dax_window_len: ctx.dax_window_len,
                    };
                    match serve_vhost_user(
                        stream,
                        peer,
                        Arc::clone(&ctx.handler),
                        config,
                        move || {
                            gate.notify_released();
                            if actor.send(ListenersMsg::ReapFinished).is_err() {
                                tracing::trace!(
                                    "listeners actor stopped before reaping conversation"
                                );
                            }
                        },
                    ) {
                        Ok(conversation) => {
                            if ctx
                                .actor
                                .send(ListenersMsg::RegisterConversation { conversation })
                                .is_err()
                            {
                                tracing::debug!(
                                    "listeners actor stopped before registering conversation"
                                );
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "vhost-user connection failed to start");
                        }
                    }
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

fn spawn_stream<S: DataStream, H: RequestHandler>(stream: S, peer: Peer, ctx: &AcceptContext<H>) {
    let handler = Arc::clone(&ctx.handler);
    let gate = ctx.accept_gate.clone();
    let actor = ctx.actor.clone();
    let config = StreamConfig {
        io_pool: ctx.io_pool.clone(),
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
        if actor.send(ListenersMsg::ReapFinished).is_err() {
            tracing::trace!("listeners actor stopped before reaping stream task");
        }
    });
    if ctx
        .actor
        .send(ListenersMsg::RegisterStreamTask { task })
        .is_err()
    {
        tracing::debug!("listeners actor stopped before registering stream task");
    }
}

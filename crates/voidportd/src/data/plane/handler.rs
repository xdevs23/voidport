// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_control::{Listener, ListenerInfo, SessionSummary};
use voidport_linux_limits::LIMITS;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::frame::Frame;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{ReadRequest, WriteRequest};
use voidport_proto::ops::handshake::HelloRequest;
use voidport_state::{
    AddListenerError, BridgeError, BridgeFuture, DescriptorCounts, PersistError, RuntimeBridge,
    RuntimeEvent,
};
use voidport_transport::listener::{AddError, CloseError};
use voidport_transport::{
    DaxShmemBackend, FrameOutcome, HelloAccepted, HelloLimits, HelloOutcome, Peer, ReadPlan,
    RequestHandler, SocketsError, WritePlan,
};

use super::{DataPlane, encode_hello_reply};
use crate::data::ResultTraceExt as _;
use crate::data::ops::{self, OpCtx};

impl DataPlane {
    async fn release_dax_channel(&self, connection_id: u64) {
        if let Some(window) = self.dax.unregister_channel(connection_id).await {
            self.coherence
                .channel_disconnected(window)
                .await
                .or_trace("coherence stopped before channel_disconnected");
            self.dax.remove_if_unused(window);
        }
    }
}

impl RequestHandler for DataPlane {
    fn hello_limits(&self) -> HelloLimits {
        HelloLimits {
            max_namespace_len: usize::try_from(LIMITS.name_max).unwrap_or(usize::MAX),
            max_token_len: self.signer.longest(),
        }
    }

    async fn on_hello(
        &self,
        peer: &Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        dax: Option<DaxShmemBackend>,
    ) -> HelloOutcome {
        let Ok(frame) = Frame::parse(&frame_bytes, &LIMITS) else {
            return HelloOutcome::Refused(Errno::INVAL);
        };
        let Ok(req) = frame.request::<HelloRequest>() else {
            return HelloOutcome::Refused(Errno::INVAL);
        };
        if req.body().protocol_version.get() != PROTOCOL_VERSION {
            return HelloOutcome::Refused(Errno::PROTONOSUPPORT);
        }
        let pings = req.body().pings();
        let outcome = if req.body().joins() {
            self.join_session(req.token(), dax).await
        } else {
            self.mount_namespace(peer, &req, dax).await
        };
        match outcome {
            Ok((session, global_cid, attached)) => {
                match encode_hello_reply(request_id, attached.connection_id, &session, pings) {
                    Ok(reply_bytes) => HelloOutcome::Accepted(Box::new(HelloAccepted {
                        connection_id: global_cid,
                        reply_bytes,
                        notifications: Some((attached.queue, attached.provider)),
                        close: Some(attached.close),
                    })),
                    Err(errno) => {
                        self.sessions.disconnect(global_cid).await;
                        self.release_dax_channel(global_cid).await;
                        HelloOutcome::Refused(errno)
                    }
                }
            }
            Err(errno) => HelloOutcome::Refused(errno),
        }
    }

    async fn on_frame(
        &self,
        connection_id: u64,
        request_id: u64,
        opcode: Opcode,
        frame_bytes: Vec<u8>,
    ) -> FrameOutcome {
        let Some(route) = self.sessions.route(connection_id) else {
            return FrameOutcome::Error(Errno::NODEV);
        };
        let ctx = OpCtx {
            plane: self,
            session: &route.session,
            session_conn_id: route.session_conn_id,
            dax_window: route.dax_window,
            request_id,
        };
        ops::dispatch(&ctx, opcode, frame_bytes).await
    }

    async fn on_prepare_read(
        &self,
        connection_id: u64,
        request_id: u64,
        request: ReadRequest,
    ) -> ReadPlan {
        let Some(route) = self.sessions.route(connection_id) else {
            return ReadPlan::Error(Errno::NODEV);
        };
        route
            .session
            .record_read(route.session_conn_id, request_id, false);
        let ctx = OpCtx {
            plane: self,
            session: &route.session,
            session_conn_id: route.session_conn_id,
            dax_window: route.dax_window,
            request_id,
        };
        ops::io::prepare_read(&ctx, request).await
    }

    async fn on_prepare_write(
        &self,
        connection_id: u64,
        request_id: u64,
        node_id: u64,
        request: WriteRequest,
    ) -> WritePlan {
        let Some(route) = self.sessions.route(connection_id) else {
            return WritePlan::Error(Errno::NODEV);
        };
        route
            .session
            .record_read(route.session_conn_id, request_id, true);
        let ctx = OpCtx {
            plane: self,
            session: &route.session,
            session_conn_id: route.session_conn_id,
            dax_window: route.dax_window,
            request_id,
        };
        ops::io::prepare_write(&ctx, node_id, request).await
    }

    fn on_store_write_reply(
        &self,
        connection_id: u64,
        request_id: u64,
        reply_bytes: Vec<u8>,
    ) -> impl Future<Output = ()> + Send {
        if let Some(route) = self.sessions.route(connection_id) {
            route.session.keep_reply(
                route.session_conn_id,
                request_id,
                Arc::from(reply_bytes),
                false,
            );
        }
        std::future::ready(())
    }

    fn on_cancel(
        &self,
        connection_id: u64,
        target_request_id: u64,
    ) -> impl Future<Output = ()> + Send {
        if let Some(route) = self.sessions.route(connection_id) {
            route
                .session
                .cancel_request(route.session_conn_id, target_request_id);
        }
        std::future::ready(())
    }

    fn on_connection_closing(&self, connection_id: u64) -> impl Future<Output = ()> + Send {
        if let Some(route) = self.sessions.route(connection_id) {
            route.session.cancel_connection(route.session_conn_id);
        }
        std::future::ready(())
    }

    async fn on_unmap_dax(&self, connection_id: u64) {
        self.release_dax_channel(connection_id).await;
    }

    async fn on_disconnect(&self, connection_id: u64) {
        self.sessions.disconnect(connection_id).await;
        self.release_dax_channel(connection_id).await;
        self.accept_gate.notify_released();
    }

    async fn on_pre_drain(&self) {
        self.sessions.cancel_all_waits();
        self.coherence
            .recall_all_for_stop()
            .await
            .or_trace("coherence stopped before recall_all_for_stop");
    }
}

fn configured_render(listener: &Listener) -> String {
    match listener {
        Listener::Tcp { addr } => addr.to_string(),
        Listener::Unix { path } | Listener::VhostUser { path } => path.display().to_string(),
        Listener::Vsock { cid, port } => format!("{cid}:{port}"),
    }
}

impl RuntimeBridge for DataPlane {
    fn listeners(&self) -> BridgeFuture<'_, Result<Vec<ListenerInfo>, BridgeError>> {
        Box::pin(async move {
            let listeners = self.listeners_controller()?;
            let info = listeners
                .info()
                .await
                .map_err(|_| BridgeError::ShuttingDown)?;
            drop(self.listeners_info_tx.send_replace(info.clone()));
            Ok(info)
        })
    }

    fn descriptor_counts(&self) -> BridgeFuture<'_, Result<DescriptorCounts, BridgeError>> {
        Box::pin(async move { Ok(self.budget.counts().await) })
    }

    fn sessions(&self) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        Box::pin(async move { Ok(self.sessions.list().await) })
    }

    fn sessions_once_disconnected(
        &self,
    ) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        Box::pin(async move {
            self.sessions
                .list_once_disconnected()
                .await
                .ok_or(BridgeError::ShuttingDown)
        })
    }

    fn add_listener(
        &self,
        listener: Listener,
        persist: Box<dyn FnOnce() -> Result<(), PersistError> + Send>,
    ) -> BridgeFuture<'_, Result<ListenerInfo, AddListenerError>> {
        Box::pin(async move {
            let listeners = self.listeners_controller()?;
            if let Some(dup) = listeners
                .duplicate(&listener)
                .await
                .map_err(|_| BridgeError::ShuttingDown)?
            {
                return Err(BridgeError::ListenerAlreadyExists {
                    endpoint: format!(
                        "{} {} ({})",
                        dup.transport,
                        configured_render(&listener),
                        dup.endpoint
                    ),
                }
                .into());
            }
            let info = listeners
                .add(listener, persist)
                .await
                .map_err(|err| match err {
                    AddError::Bind(SocketsError::Stopping) | AddError::Stopped => {
                        AddListenerError::Bridge(BridgeError::ShuttingDown)
                    }
                    AddError::Bind(sock_err) => AddListenerError::Bridge(BridgeError::Bind {
                        source: io::Error::other(sock_err),
                    }),
                    AddError::Persist(err) => AddListenerError::Persist(err),
                })?;
            self.refresh_listeners_info().await;
            Ok(info)
        })
    }

    fn lookup_listener_config(
        &self,
        endpoint: String,
    ) -> BridgeFuture<'_, Result<Option<Listener>, BridgeError>> {
        Box::pin(async move {
            let listeners = self.listeners_controller()?;
            listeners
                .configured(&endpoint)
                .await
                .map_err(|_| BridgeError::ShuttingDown)
        })
    }

    fn close_listener(&self, endpoint: String) -> BridgeFuture<'_, Result<bool, BridgeError>> {
        Box::pin(async move {
            let listeners = self.listeners_controller()?;
            let closed = listeners.close(&endpoint).await.map_err(|err| match err {
                CloseError::Stopped(_) | CloseError::Sockets(SocketsError::Stopping) => {
                    BridgeError::ShuttingDown
                }
                CloseError::Sockets(sock_err) => BridgeError::Close {
                    source: io::Error::other(sock_err),
                },
            })?;
            self.refresh_listeners_info().await;
            Ok(closed)
        })
    }

    fn notify(&self, event: RuntimeEvent) {
        match event {
            RuntimeEvent::NamespacesChanged { changes } => {
                self.sessions.notify_namespaces_changed(changes);
            }
            RuntimeEvent::NamespaceDeleted(name) => {
                self.metadata.remove_namespace(name);
            }
        }
    }
}

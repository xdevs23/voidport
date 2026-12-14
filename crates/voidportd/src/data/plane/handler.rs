// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use voidport_actor::{FairKey, with_fair_key};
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
    DaxShmemBackend, FrameOutcome, HelloLimits, HelloOutcome, Peer, ReadPlan, RequestHandler,
    SocketsError, StreamRoute, WritePlan,
};

use super::DataPlane;
use crate::data::ResultTraceExt as _;
use crate::data::ops::{self, OpCtx};
use crate::data::sessions::ConnectionRoute;
use crate::mesh::{HandoffStreamArgs, MeshBridge, count_open_fds, should_spill_local};

impl DataPlane {
    pub(super) async fn release_dax_channel(&self, connection_id: u64) {
        if let Some(window) = self.dax.unregister_channel(connection_id).await {
            self.coherence
                .channel_disconnected(window)
                .await
                .or_trace("coherence stopped before channel_disconnected");
            self.dax.remove_if_unused(window);
        }
    }

    async fn should_spill_on_primary(&self, soft_nofile: u64) -> bool {
        let pressure = self.budget.pressure_snapshot();
        let counts = pressure.counts;
        if let Some(cap) = counts.budget
            && counts.resident.saturating_add(counts.unnamed) >= cap
        {
            return true;
        }
        let half_soft = usize::try_from(soft_nofile / 2).unwrap_or(usize::MAX);
        let active_conns = self.sessions.active_connection_count();
        let tracked = counts
            .resident
            .saturating_add(counts.unnamed)
            .saturating_add(active_conns);
        if !pressure.emfile {
            if tracked < half_soft / 2 {
                return false;
            }
            if tracked >= half_soft {
                return true;
            }
        }
        match self.host_io.pool().spawn(count_open_fds).await {
            Ok(Ok(fds)) => {
                let over = should_spill_local(counts, fds, soft_nofile, false);
                if !over && pressure.emfile {
                    self.budget.clear_emfile();
                }
                over
            }
            Ok(Err(errno)) if voidport_host::out_of_descriptors(errno) => true,
            Ok(Err(errno)) => {
                tracing::debug!(%errno, "failed to count open descriptors on primary");
                pressure.emfile
            }
            Err(err) => {
                tracing::debug!(%err, "io_pool failed while counting open descriptors on primary");
                pressure.emfile
            }
        }
    }
    fn session_fair_key(&self, connection_id: u64) -> FairKey {
        self.sessions
            .route(connection_id)
            .map_or(FairKey::Global, |route| {
                FairKey::Session(route.session.id())
            })
    }

    pub(super) async fn with_session_route<T, F, Fut>(
        &self,
        connection_id: u64,
        missing: T,
        f: F,
    ) -> T
    where
        F: FnOnce(ConnectionRoute) -> Fut,
        Fut: Future<Output = T>,
    {
        let Some(route) = self.sessions.route(connection_id) else {
            return missing;
        };
        with_fair_key(FairKey::Session(route.session.id()), f(route)).await
    }

    fn op_ctx<'a>(&'a self, route: &'a ConnectionRoute, request_id: u64) -> OpCtx<'a> {
        OpCtx {
            plane: self,
            session: &route.session,
            session_conn_id: route.session_conn_id,
            dax_window: route.dax_window,
            request_id,
        }
    }
}

impl RequestHandler for DataPlane {
    fn hello_limits(&self) -> HelloLimits {
        HelloLimits {
            max_namespace_len: usize::try_from(LIMITS.name_max).unwrap_or(usize::MAX),
            max_token_len: self.max_token_len,
        }
    }

    async fn on_hello(
        &self,
        peer: &Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        dax: Option<DaxShmemBackend>,
    ) -> HelloOutcome {
        self.on_hello_with_handoff(peer, request_id, frame_bytes, dax, None, None)
            .await
    }

    async fn route_hello(&self, _peer: &Peer, _request_id: u64, frame_bytes: &[u8]) -> StreamRoute {
        let MeshBridge::Primary(coord) = &self.mesh else {
            return StreamRoute::Local;
        };
        let Ok(frame) = Frame::parse(frame_bytes, &LIMITS) else {
            return StreamRoute::Local;
        };
        let Ok(req) = frame.request::<HelloRequest>() else {
            return StreamRoute::Local;
        };
        if req.body().protocol_version.get() != PROTOCOL_VERSION {
            return StreamRoute::Local;
        }
        if req.body().joins() {
            let Some(signer) = &self.signer else {
                return StreamRoute::Local;
            };
            let session_id = match signer.verify(req.token()) {
                Ok(id) => id,
                Err(refused) => return StreamRoute::Refuse(refused.errno()),
            };
            return match coord.reserve_join_token(session_id).await {
                Some(token) => StreamRoute::HandOff(token),
                None => StreamRoute::Local,
            };
        }
        if !coord.has_worker_program() {
            return StreamRoute::Local;
        }
        if !self.should_spill_on_primary(coord.soft_nofile()).await {
            return StreamRoute::Local;
        }
        match coord.reserve_spillover_token().await {
            Ok(Some(token)) => StreamRoute::HandOff(token),
            Ok(None) | Err(_) => StreamRoute::Local,
        }
    }

    async fn handoff_stream(
        &self,
        target: u64,
        peer: Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        fd: OwnedFd,
    ) -> Result<(), Errno> {
        let MeshBridge::Primary(coord) = &self.mesh else {
            return Err(Errno::OPNOTSUPP);
        };
        let reservation = coord.take_reservation(target).await.ok_or(Errno::AGAIN)?;
        let frame = Frame::parse(&frame_bytes, &LIMITS).map_err(|_| Errno::INVAL)?;
        let req = frame.request::<HelloRequest>().map_err(|_| Errno::INVAL)?;
        let signer = self.signer.as_ref().ok_or(Errno::NODEV)?;
        if req.body().joins() {
            let session_id = signer
                .verify(req.token())
                .map_err(voidport_state::Refused::errno)?;
            coord
                .handoff_stream(
                    reservation,
                    HandoffStreamArgs {
                        peer,
                        request_id,
                        hello_bytes: frame_bytes,
                        session_id,
                        token: None,
                        fd,
                    },
                )
                .await
        } else {
            let session_id = self.sessions.allocate_id().await?;
            let token = signer.mint(session_id)?;
            coord
                .handoff_stream(
                    reservation,
                    HandoffStreamArgs {
                        peer,
                        request_id,
                        hello_bytes: frame_bytes,
                        session_id,
                        token: Some(token),
                        fd,
                    },
                )
                .await
        }
    }

    async fn route_vhost_user(&self, _peer: &Peer) -> Option<u64> {
        let MeshBridge::Primary(coord) = &self.mesh else {
            return None;
        };
        if !coord.has_worker_program() {
            return None;
        }
        if !self.should_spill_on_primary(coord.soft_nofile()).await {
            return None;
        }
        match coord.reserve_spillover_token().await {
            Ok(Some(token)) => Some(token),
            Ok(None) | Err(_) => None,
        }
    }

    async fn handoff_vhost_user(&self, target: u64, peer: Peer, fd: OwnedFd) -> Result<(), Errno> {
        let MeshBridge::Primary(coord) = &self.mesh else {
            return Err(Errno::OPNOTSUPP);
        };
        let reservation = coord.take_reservation(target).await.ok_or(Errno::AGAIN)?;
        coord.handoff_vhost_user(reservation, peer, fd).await
    }

    fn cancel_handoff(&self, target: u64) -> impl Future<Output = ()> + Send {
        if let MeshBridge::Primary(coord) = &self.mesh {
            coord.cancel_reservation(target);
        }
        std::future::ready(())
    }

    async fn on_frame(
        &self,
        connection_id: u64,
        request_id: u64,
        opcode: Opcode,
        frame_bytes: Vec<u8>,
    ) -> FrameOutcome {
        self.with_session_route(
            connection_id,
            FrameOutcome::Error(Errno::NODEV),
            |route| async move {
                ops::dispatch(&self.op_ctx(&route, request_id), opcode, frame_bytes).await
            },
        )
        .await
    }

    async fn on_prepare_read(
        &self,
        connection_id: u64,
        request_id: u64,
        request: ReadRequest,
    ) -> ReadPlan {
        self.with_session_route(
            connection_id,
            ReadPlan::Error(Errno::NODEV),
            |route| async move {
                route
                    .session
                    .record_read(route.session_conn_id, request_id, false);
                ops::io::prepare_read(&self.op_ctx(&route, request_id), request).await
            },
        )
        .await
    }

    async fn on_prepare_write(
        &self,
        connection_id: u64,
        request_id: u64,
        _node_id: u64,
        request: WriteRequest,
    ) -> WritePlan {
        self.with_session_route(
            connection_id,
            WritePlan::Error(Errno::NODEV),
            |route| async move {
                route
                    .session
                    .record_read(route.session_conn_id, request_id, true);
                ops::io::prepare_write(&self.op_ctx(&route, request_id), request).await
            },
        )
        .await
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
        with_fair_key(
            self.session_fair_key(connection_id),
            self.release_dax_channel(connection_id),
        )
        .await;
    }

    async fn on_disconnect(&self, connection_id: u64) {
        let key = self.session_fair_key(connection_id);
        with_fair_key(key, async move {
            self.sessions.disconnect(connection_id).await;
            self.release_dax_channel(connection_id).await;
            self.accept_gate.notify_released();
        })
        .await;
    }

    async fn on_pre_drain(&self) {
        if let MeshBridge::Primary(coord) = &self.mesh {
            coord.begin_stop();
        }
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
        Box::pin(async move {
            let local = self.budget.counts().await;
            match &self.mesh {
                MeshBridge::Primary(coord) => Ok(coord.aggregate_descriptor_counts(local).await),
                MeshBridge::Worker(_) => Ok(local),
            }
        })
    }

    fn sessions(&self) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        Box::pin(async move {
            let local = self.sessions.list().await;
            match &self.mesh {
                MeshBridge::Primary(coord) => Ok(coord.aggregate_sessions(local).await),
                MeshBridge::Worker(_) => Ok(local),
            }
        })
    }

    fn sessions_once_disconnected(
        &self,
    ) -> BridgeFuture<'_, Result<Vec<SessionSummary>, BridgeError>> {
        Box::pin(async move {
            let local = self
                .sessions
                .list_once_disconnected()
                .await
                .ok_or(BridgeError::ShuttingDown)?;
            match &self.mesh {
                MeshBridge::Primary(coord) => {
                    coord.wait_no_remote_sessions().await;
                    Ok(coord.aggregate_sessions(local).await)
                }
                MeshBridge::Worker(_) => Ok(local),
            }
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
                if let MeshBridge::Primary(coord) = &self.mesh {
                    coord.notify_namespaces_changed();
                }
            }
            RuntimeEvent::NamespaceDeleted(name) => {
                if let MeshBridge::Primary(coord) = &self.mesh {
                    coord.notify_namespace_deleted(name);
                }
            }
        }
    }
}

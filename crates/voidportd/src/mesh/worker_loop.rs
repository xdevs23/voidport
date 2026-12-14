// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use voidport_actor::{IoPool, MemoryHandle};
use voidport_coherence::{CoherenceError, CoherenceHandle, CutGuard};
use voidport_control::NamespaceName;
use voidport_host::{FileKind, HostIdentity, HostIo, LeaseKind};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::{ReadRequest, WriteRequest};
use voidport_state::{Environment, NamespaceChange, StateDocument, StateService, rebuild_registry};
use voidport_transport::{
    Conversation, DaxShmemBackend, FrameOutcome, HelloLimits, HelloOutcome, Peer, ReadPlan,
    RequestHandler, StreamConfig, Transport, VhostUserConfig, WritePlan, handed_stream_from_fd,
    serve_stream_after_hello, serve_vhost_user,
};

use super::protocol::{
    FromWorker, MetadataErrorWire, ToWorker, decode_privileged_map, errno_to_i32,
};
use super::worker_client::{WorkerMeshClient, WorkerReply};
use super::{count_open_fds, should_spill_local};
use crate::data::dax::CoherenceWindowFiles;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::metadata::MetadataHandle;
use crate::data::plane::DataPlane;
use crate::data::put_set;
use crate::data::sessions::SessionsHandle;

pub(super) struct HandedStreamHandler {
    pub(super) plane: Arc<DataPlane>,
    pub(super) assigned_session: Option<(u64, String)>,
    pub(super) verified_join_session: Option<u64>,
}

macro_rules! forward_plane {
    ($(fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty;)*) => {
        $(
            fn $name(&self $(, $arg: $ty)*) -> impl Future<Output = $ret> + Send {
                self.plane.$name($($arg),*)
            }
        )*
    };
}

impl RequestHandler for HandedStreamHandler {
    fn hello_limits(&self) -> HelloLimits {
        self.plane.hello_limits()
    }

    fn on_hello(
        &self,
        peer: &Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        dax: Option<DaxShmemBackend>,
    ) -> impl Future<Output = HelloOutcome> + Send {
        self.plane.on_hello_with_handoff(
            peer,
            request_id,
            frame_bytes,
            dax,
            self.assigned_session.clone(),
            self.verified_join_session,
        )
    }

    forward_plane! {
        fn on_frame(&self, connection_id: u64, request_id: u64, opcode: Opcode, frame_bytes: Vec<u8>) -> FrameOutcome;
        fn on_prepare_read(&self, connection_id: u64, request_id: u64, request: ReadRequest) -> ReadPlan;
        fn on_prepare_write(&self, connection_id: u64, request_id: u64, node_id: u64, request: WriteRequest) -> WritePlan;
        fn on_store_write_reply(&self, connection_id: u64, request_id: u64, reply_bytes: Vec<u8>) -> ();
        fn on_cancel(&self, connection_id: u64, target_request_id: u64) -> ();
        fn on_connection_closing(&self, connection_id: u64) -> ();
        fn on_unmap_dax(&self, connection_id: u64) -> ();
        fn on_disconnect(&self, connection_id: u64) -> ();
        fn on_pre_drain(&self) -> ();
    }
}

pub(super) enum NamespaceSyncOp {
    Changed {
        version: u64,
        document: StateDocument,
    },
    Deleted {
        version: u64,
        name: NamespaceName,
    },
}

pub(super) struct WorkerLoopState {
    pub(super) plane: Arc<DataPlane>,
    pub(super) coherence: CoherenceHandle,
    pub(super) sessions: SessionsHandle,
    pub(super) budget: DescriptorBudget,
    pub(super) metadata: MetadataHandle,
    pub(super) client: WorkerMeshClient,
    pub(super) host_io: HostIo,
    pub(super) memory: MemoryHandle,
    pub(super) dax_window_len: u64,
    pub(super) draining: bool,
    pub(super) draining_rx: watch::Receiver<bool>,
    pub(super) ns_sync_tx: mpsc::UnboundedSender<NamespaceSyncOp>,
    pub(super) stream_tasks: JoinSet<()>,
    pub(super) aux_tasks: JoinSet<()>,
    pub(super) vhost_conversations: Vec<Conversation>,
    pub(super) active_peer_cuts: HashMap<u64, CutGuard>,
    pub(super) cancelled_peer_cuts: HashSet<u64>,
}

struct HandedStreamSpec {
    transport: Transport,
    address: String,
    request_id: u64,
    hello_bytes: Vec<u8>,
    assigned_session: Option<(u64, String)>,
    verified_join_session: Option<u64>,
    fd: Option<OwnedFd>,
}

impl WorkerLoopState {
    pub(super) fn reap_finished(&mut self) {
        while let Some(res) = self.stream_tasks.try_join_next() {
            if let Err(err) = res {
                tracing::error!(%err, "worker stream task failed");
            }
        }
        while let Some(res) = self.aux_tasks.try_join_next() {
            if let Err(err) = res {
                tracing::error!(%err, "worker helper task failed");
            }
        }
        self.vhost_conversations.retain(|conv| !conv.is_finished());
    }

    fn send_cut_ready(&self, cut_id: u64, result: Result<(), Errno>) {
        self.client.send_raw(&FromWorker::MeshCutReady {
            cut_id,
            result: result.map_err(errno_to_i32),
        });
    }

    fn send_ns_sync(&self, op: NamespaceSyncOp) {
        if self.ns_sync_tx.send(op).is_err() {
            tracing::trace!("worker namespace sync channel closed");
        }
    }

    pub(super) fn finish_peer_cut(&mut self, cut_id: u64, res: Result<CutGuard, Errno>) {
        if self.cancelled_peer_cuts.remove(&cut_id) {
            return;
        }
        if self.draining {
            return self.send_cut_ready(cut_id, Err(Errno::NODEV));
        }
        match res {
            Ok(guard) => {
                drop(self.active_peer_cuts.insert(cut_id, guard));
                self.send_cut_ready(cut_id, Ok(()));
            }
            Err(errno) => self.send_cut_ready(cut_id, Err(errno)),
        }
    }

    pub(super) fn handle_message(
        &mut self,
        msg: ToWorker,
        fds: Vec<OwnedFd>,
        cut_done_tx: &mpsc::UnboundedSender<(u64, Result<CutGuard, Errno>)>,
    ) {
        let mut fds = fds.into_iter();
        match msg {
            ToWorker::Init { .. } | ToWorker::Stop => {}
            ToWorker::HandOffStream {
                transport,
                address,
                request_id,
                hello_bytes,
                assigned_session,
                verified_join_session,
            } => self.start_handed_stream(HandedStreamSpec {
                transport: Transport::from(transport),
                address,
                request_id,
                hello_bytes,
                assigned_session,
                verified_join_session,
                fd: fds.next(),
            }),
            ToWorker::HandOffVhostUser { address } => self.start_vhost_user(address, fds.next()),
            ToWorker::NamespacesChanged { version, document } => {
                self.send_ns_sync(NamespaceSyncOp::Changed { version, document });
            }
            ToWorker::NamespaceDeleted { version, name } => {
                self.send_ns_sync(NamespaceSyncOp::Deleted { version, name });
            }
            ToWorker::PrivilegedUpdated {
                namespace,
                version,
                map,
            } => self
                .metadata
                .push_update(namespace, version, decode_privileged_map(map)),
            ToWorker::SessionAllocated { req_id, result } => {
                self.client
                    .deliver(WorkerReply::SessionAllocated { req_id, result });
            }
            ToWorker::JoinVerified { req_id, result } => {
                self.client
                    .deliver(WorkerReply::JoinVerified { req_id, result });
            }
            ToWorker::DeviceSlot { req_id, result } => {
                self.client
                    .deliver(WorkerReply::DeviceSlot { req_id, result });
            }
            ToWorker::CountedIno { req_id, result } => {
                self.client
                    .deliver(WorkerReply::CountedIno { req_id, result });
            }
            ToWorker::CountedInoBatch { req_id, results } => {
                self.client
                    .deliver(WorkerReply::CountedInoBatch { req_id, results });
            }
            ToWorker::MetadataSubscribed { req_id, result } => {
                self.client
                    .deliver(WorkerReply::MetadataSubscribed { req_id, result });
            }
            ToWorker::MetadataBool { req_id, result } => {
                self.deliver_metadata_bool(req_id, result);
            }
            ToWorker::MeshCutBegin {
                cut_id,
                device,
                inode,
                new_size,
            } => self.spawn_peer_cut(cut_id, device, inode, new_size, cut_done_tx),
            ToWorker::MeshCutEnd { cut_id } => {
                if self.active_peer_cuts.remove(&cut_id).is_none() {
                    put_set(&mut self.cancelled_peer_cuts, cut_id);
                }
            }
            ToWorker::MeshCutGranted { req_id, result } => {
                self.client
                    .deliver(WorkerReply::MeshCutGranted { req_id, result });
            }
            ToWorker::MeshGiveWay {
                device,
                inode,
                write,
            } => self.handle_mesh_give_way(device, inode, write),
            ToWorker::QuerySessions { req_id } => self.spawn_query_sessions(req_id),
            ToWorker::QueryDescriptors { req_id } => self.spawn_query_descriptors(req_id),
        }
    }

    fn deliver_metadata_bool(&mut self, req_id: u64, result: Result<bool, MetadataErrorWire>) {
        if matches!(result, Ok(true)) {
            let (metadata, client) = (self.metadata.clone(), self.client.clone());
            drop(self.aux_tasks.spawn(async move {
                metadata.flush_all().await;
                client.deliver(WorkerReply::MetadataBool { req_id, result });
            }));
        } else {
            self.client
                .deliver(WorkerReply::MetadataBool { req_id, result });
        }
    }

    fn handle_mesh_give_way(&self, device: u64, inode: u64, write: bool) {
        let kind = if write {
            LeaseKind::Write
        } else {
            LeaseKind::Read
        };
        self.coherence.give_way_external(
            HostIdentity {
                device,
                inode,
                kind: FileKind::Regular,
            },
            kind,
        );
    }

    fn start_handed_stream(&mut self, spec: HandedStreamSpec) {
        let stream = (!self.draining)
            .then_some(spec.fd)
            .flatten()
            .and_then(|fd| match handed_stream_from_fd(spec.transport, fd) {
                Ok(stream) => Some(stream),
                Err(error) => {
                    tracing::warn!(%error, "worker failed to adopt handed stream");
                    None
                }
            });
        let Some(stream) = stream else {
            if let Some((sid, _)) = spec.assigned_session {
                self.client.session_ended(sid);
            }
            return;
        };
        let handler = Arc::new(HandedStreamHandler {
            plane: Arc::clone(&self.plane),
            assigned_session: spec.assigned_session,
            verified_join_session: spec.verified_join_session,
        });
        let peer = Peer::new(spec.transport, spec.address);
        let config = StreamConfig {
            host_io: self.host_io.clone(),
            memory: Some(self.memory.clone()),
            draining: self.draining_rx.clone(),
        };
        drop(self.stream_tasks.spawn(async move {
            if let Err(error) = serve_stream_after_hello(
                stream,
                peer.clone(),
                spec.request_id,
                spec.hello_bytes,
                handler,
                config,
            )
            .await
            {
                tracing::debug!(
                    %error,
                    transport = %peer.transport(),
                    peer = peer.address(),
                    "handed data connection ended"
                );
            }
        }));
    }

    fn spawn_peer_cut(
        &mut self,
        cut_id: u64,
        device: u64,
        inode: u64,
        new_size: u64,
        cut_done_tx: &mpsc::UnboundedSender<(u64, Result<CutGuard, Errno>)>,
    ) {
        if self.draining {
            return self.send_cut_ready(cut_id, Err(Errno::NODEV));
        }
        let coherence = self.coherence.clone();
        let done_tx = cut_done_tx.clone();
        let file = HostIdentity {
            device,
            inode,
            kind: FileKind::Regular,
        };
        drop(self.aux_tasks.spawn(async move {
            let res = coherence
                .begin_cut(file, new_size)
                .await
                .map_err(CoherenceError::to_errno);
            if done_tx.send((cut_id, res)).is_err() {
                tracing::trace!(cut_id, "worker cut channel closed");
            }
        }));
    }

    fn spawn_query_sessions(&mut self, req_id: u64) {
        let sessions = self.sessions.clone();
        let client = self.client.clone();
        drop(self.aux_tasks.spawn(async move {
            let list = sessions.list().await;
            client.send_raw(&FromWorker::SessionsReply {
                req_id,
                sessions: list,
            });
        }));
    }

    fn spawn_query_descriptors(&mut self, req_id: u64) {
        let budget = self.budget.clone();
        let client = self.client.clone();
        drop(self.aux_tasks.spawn(async move {
            let counts = budget.counts().await;
            client.send_raw(&FromWorker::DescriptorsReply {
                req_id,
                resident: counts.resident,
                unnamed: counts.unnamed,
                budget: counts.budget,
            });
        }));
    }

    fn start_vhost_user(&mut self, address: String, fd: Option<OwnedFd>) {
        let Some(fd) = (!self.draining).then_some(fd).flatten() else {
            self.client.vhost_conversation_ended();
            return;
        };
        let std_stream = std::os::unix::net::UnixStream::from(fd);
        let unix_stream = std_stream
            .set_nonblocking(true)
            .and_then(|()| tokio::net::UnixStream::from_std(std_stream));
        let unix_stream = match unix_stream {
            Ok(stream) => stream,
            Err(error) => {
                tracing::warn!(%error, "worker failed to adopt handed vhost-user stream");
                self.client.vhost_conversation_ended();
                return;
            }
        };
        let client = self.client.clone();
        let config = VhostUserConfig {
            host_io: self.host_io.clone(),
            memory: Some(self.memory.clone()),
            draining: self.draining_rx.clone(),
            window_files: Arc::new(CoherenceWindowFiles::new(self.coherence.mapped_files())),
            dax_window_len: self.dax_window_len,
        };
        match serve_vhost_user(
            unix_stream,
            Peer::new(Transport::VhostUser, address),
            Arc::clone(&self.plane),
            config,
            move || client.vhost_conversation_ended(),
        ) {
            Ok(conv) => self.vhost_conversations.push(conv),
            Err(error) => {
                tracing::warn!(%error, "worker vhost-user conversation failed to start");
                self.client.vhost_conversation_ended();
            }
        }
    }
}

pub(super) async fn run_namespace_sync(
    mut rx: mpsc::UnboundedReceiver<NamespaceSyncOp>,
    state: StateService,
    sessions: SessionsHandle,
    metadata: MetadataHandle,
    io_pool: IoPool,
    environment: Environment,
    mut last_doc_version: u64,
) {
    while let Some(op) = rx.recv().await {
        match op {
            NamespaceSyncOp::Changed { version, document } => {
                if version <= last_doc_version {
                    continue;
                }
                let Ok(snapshot) = state.snapshot().await else {
                    break;
                };
                let prev = snapshot.registry.clone();
                let env = environment.clone();
                let doc_build = document.clone();
                let rebuilt = io_pool
                    .spawn(move || rebuild_registry(Some(&prev), &doc_build, &env))
                    .await;
                match rebuilt {
                    Ok(Ok(registry)) => match state.apply_mirror(document, registry).await {
                        Ok(changes) => {
                            last_doc_version = version;
                            for change in &changes {
                                if let NamespaceChange::Removed { name } = change {
                                    metadata.remove_namespace(name.clone());
                                }
                            }
                            if !changes.is_empty() {
                                sessions.notify_namespaces_changed(changes);
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "worker failed to apply mirrored namespaces");
                        }
                    },
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "worker failed to rebuild mirrored namespaces");
                    }
                    Err(error) => {
                        tracing::debug!(%error, "worker io_pool closed during namespace rebuild");
                        break;
                    }
                }
            }
            NamespaceSyncOp::Deleted { version, name } => {
                if version <= last_doc_version {
                    continue;
                }
                match state.remove_mirror_namespace(name.clone()).await {
                    Ok(true) => {
                        last_doc_version = version;
                        sessions.notify_namespaces_changed(vec![NamespaceChange::Removed {
                            name: name.clone(),
                        }]);
                        metadata.remove_namespace(name);
                    }
                    Ok(false) => {
                        last_doc_version = version;
                        metadata.remove_namespace(name);
                    }
                    Err(error) => {
                        tracing::warn!(
                            namespace = name.as_str(),
                            %error,
                            "worker failed to remove mirrored namespace"
                        );
                    }
                }
            }
        }
    }
}

pub(super) async fn run_pressure_reporter(
    budget: DescriptorBudget,
    sessions: SessionsHandle,
    io_pool: IoPool,
    client: WorkerMeshClient,
    soft_nofile: u64,
    mut draining: watch::Receiver<bool>,
) {
    let mut pressure_rx = budget.subscribe_pressure();
    let mut routes_rx = sessions.subscribe_routes();
    let mut last_pressured = false;
    let half_soft = usize::try_from(soft_nofile / 2).unwrap_or(usize::MAX);
    let scan_threshold = half_soft / 2;
    loop {
        tokio::select! {
            biased;
            _ = draining.wait_for(|flag| *flag) => return,
            changed = pressure_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            changed = routes_rx.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
        let pressure = *pressure_rx.borrow_and_update();
        let active_conns = routes_rx.borrow_and_update().len();
        let counts = pressure.counts;
        let tracked = counts
            .resident
            .saturating_add(counts.unnamed)
            .saturating_add(active_conns);
        let need_scan = pressure.emfile
            || counts
                .budget
                .is_some_and(|cap| counts.resident.saturating_add(counts.unnamed) >= cap / 2)
            || tracked >= scan_threshold;
        let (open_fds, hit_emfile) = if need_scan {
            match io_pool.spawn(count_open_fds).await {
                Ok(Ok(fds)) => {
                    if pressure.emfile
                        && fds < half_soft
                        && counts
                            .budget
                            .is_none_or(|cap| counts.resident.saturating_add(counts.unnamed) < cap)
                    {
                        budget.clear_emfile();
                        (fds, false)
                    } else {
                        (fds, pressure.emfile)
                    }
                }
                Ok(Err(_)) | Err(_) => (usize::try_from(soft_nofile).unwrap_or(usize::MAX), true),
            }
        } else {
            (0, false)
        };
        let pressured = should_spill_local(counts, open_fds, soft_nofile, hit_emfile);
        if pressured != last_pressured || hit_emfile {
            last_pressured = pressured;
            client.report_fd_pressure(
                counts.resident,
                counts.unnamed,
                counts.budget,
                open_fds,
                soft_nofile,
                hit_emfile,
            );
        }
    }
}

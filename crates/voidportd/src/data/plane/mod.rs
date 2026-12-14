// SPDX-License-Identifier: AGPL-3.0-only

mod handler;
#[cfg(test)]
mod tests;

use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::try_vec_with_capacity;
use voidport_backend::{BackendObject, StorageBackend};
use voidport_backend_posix::PosixObject;
use voidport_coherence::{ChannelId, CoherenceError, CoherenceHandle};
use voidport_control::{ListenerInfo, NamespaceName};
use voidport_host::open::pin_relative_no_symlinks;
use voidport_host::{HostAttr, HostIdentity, HostIo, IntoSharedFd, SynthesizedTimes};
use voidport_linux_limits::LIMITS;
use voidport_locks::LockHandle;
use voidport_proto::PROTOCOL_VERSION;
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::length::wire_len;
use voidport_proto::ops::handshake::{HelloReply, HelloRequest, Mutability, Pings};
use voidport_rules::{DirState, NamespacePath};
use voidport_state::{BridgeError, Namespace, Signer, StateService};
use voidport_transport::{
    AcceptGate, DaxShmemBackend, HelloAccepted, HelloOutcome, ListenersController, Peer,
};
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::data::dax::DaxRouter;
use crate::data::descriptor_budget::{DescriptorBudget, PinSpec, Placement};
use crate::data::ids::IdSpace;
use crate::data::ino::{InoHandle, Numbered};
use crate::data::node::{NodeBacking, NodeEntry, ROOT_NODE_ID};
use crate::data::session::{AttachedConnection, SessionHandle, SessionInit};
use crate::data::sessions::SessionsHandle;
use crate::mesh::{DistributedCutGuard, MeshBridge};
use crate::reclaim::ReleaseSignal;

pub struct DataPlane {
    pub state: StateService,
    pub sessions: SessionsHandle,
    pub coherence: CoherenceHandle,
    pub locks: LockHandle,
    pub ino: InoHandle,
    pub ids: IdSpace,
    pub budget: DescriptorBudget,
    pub dax: DaxRouter,
    pub host_io: HostIo,
    pub backend: Arc<dyn StorageBackend>,
    pub signer: Option<Arc<Signer>>,
    pub max_token_len: usize,
    pub synthesized_times: SynthesizedTimes,
    pub accept_gate: AcceptGate,
    pub releases: ReleaseSignal,
    pub mesh: MeshBridge,
    pub(crate) listeners_slot: watch::Sender<Option<ListenersController>>,
    pub(crate) listeners_info_tx: watch::Sender<Vec<ListenerInfo>>,
}

impl std::fmt::Debug for DataPlane {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DataPlane").finish_non_exhaustive()
    }
}

impl DataPlane {
    #[must_use]
    pub fn backend_object(fd: impl IntoSharedFd) -> Arc<dyn BackendObject> {
        Arc::new(PosixObject::new(fd))
    }

    pub fn defer_close(&self, fd: OwnedFd) {
        self.host_io
            .pool()
            .defer_close_notify(fd, &self.accept_gate.released());
    }

    pub fn defer_close_batch(&self, fds: Vec<OwnedFd>) {
        self.host_io
            .pool()
            .defer_close_batch_notify(fds, &self.accept_gate.released());
    }

    pub fn attach_listeners(&self, listeners: ListenersController) {
        drop(self.listeners_slot.send_replace(Some(listeners)));
    }

    pub async fn refresh_listeners_info(&self) {
        let listeners = { self.listeners_slot.borrow().clone() };
        if let Some(listeners) = listeners
            && let Ok(info) = listeners.info().await
        {
            let changed = *self.listeners_info_tx.borrow() != info;
            drop(self.listeners_info_tx.send_replace(info));
            if changed {
                self.state.changes().changed();
            }
        }
    }

    pub(super) fn listeners_controller(&self) -> Result<ListenersController, BridgeError> {
        self.listeners_slot
            .borrow()
            .clone()
            .ok_or(BridgeError::NotAttached)
    }

    pub async fn begin_cut(
        &self,
        file: HostIdentity,
        new_size: u64,
    ) -> Result<DistributedCutGuard, Errno> {
        let local = self
            .coherence
            .begin_cut(file, new_size)
            .await
            .map_err(CoherenceError::to_errno)?;
        match &self.mesh {
            MeshBridge::Primary(coord) => {
                let remote = coord.begin_cut_from_primary(file, new_size).await?;
                Ok(DistributedCutGuard::from_primary(local, remote))
            }
            MeshBridge::Worker(client) => {
                let remote = client.begin_cut(file, new_size).await?;
                Ok(DistributedCutGuard::from_worker(local, remote))
            }
        }
    }

    pub async fn on_hello_with_handoff(
        &self,
        peer: &Peer,
        request_id: u64,
        frame_bytes: Vec<u8>,
        dax: Option<DaxShmemBackend>,
        assigned_session: Option<(u64, String)>,
        verified_join_session: Option<u64>,
    ) -> HelloOutcome {
        let assigned_id = assigned_session.as_ref().map(|(id, _)| *id);
        let Ok(frame) = Frame::parse(&frame_bytes, &LIMITS) else {
            self.notify_failed_assigned(assigned_id);
            return HelloOutcome::Refused(Errno::INVAL);
        };
        let Ok(req) = frame.request::<HelloRequest>() else {
            self.notify_failed_assigned(assigned_id);
            return HelloOutcome::Refused(Errno::INVAL);
        };
        if req.body().protocol_version.get() != PROTOCOL_VERSION {
            self.notify_failed_assigned(assigned_id);
            return HelloOutcome::Refused(Errno::PROTONOSUPPORT);
        }
        let pings = req.body().pings();
        let outcome = if req.body().joins() {
            self.join_session(req.token(), dax, verified_join_session)
                .await
        } else {
            self.mount_namespace(peer, &req, dax, assigned_session)
                .await
        };
        match outcome {
            Ok((session, global_cid, attached)) => {
                match encode_hello_reply(request_id, attached.connection_id, &session, pings) {
                    Ok(reply_bytes) => {
                        if let (Some(sid), MeshBridge::Worker(client)) = (assigned_id, &self.mesh) {
                            client.session_attached(sid);
                        }
                        HelloOutcome::Accepted(Box::new(HelloAccepted {
                            connection_id: global_cid,
                            session_id: session.id(),
                            reply_bytes,
                            notifications: Some((attached.queue, attached.provider)),
                            close: Some(attached.close),
                        }))
                    }
                    Err(errno) => {
                        self.sessions.disconnect(global_cid).await;
                        self.release_dax_channel(global_cid).await;
                        HelloOutcome::Refused(errno)
                    }
                }
            }
            Err(errno) => {
                self.notify_failed_assigned(assigned_id);
                HelloOutcome::Refused(errno)
            }
        }
    }

    fn notify_failed_assigned(&self, assigned_id: Option<u64>) {
        if let (Some(sid), MeshBridge::Worker(client)) = (assigned_id, &self.mesh) {
            client.session_ended(sid);
        }
    }

    pub(super) async fn mount_namespace(
        &self,
        peer: &Peer,
        req: &voidport_proto::message::Request<'_, HelloRequest>,
        dax: Option<DaxShmemBackend>,
        assigned_session: Option<(u64, String)>,
    ) -> Result<(SessionHandle, u64, AttachedConnection), Errno> {
        let name_str = std::str::from_utf8(req.namespace()).map_err(|_| Errno::INVAL)?;
        let name = NamespaceName::new(name_str).map_err(|_| Errno::INVAL)?;
        let namespace = self
            .state
            .namespace(name.clone())
            .await
            .map_err(|_| Errno::NODEV)?
            .ok_or(Errno::NOENT)?;
        let subpath = parse_subpath(req.subpath())?;
        let mutability = req.body().mutability();
        let removed_names = req.body().removed_names();
        let context = namespace.rules().walk(&subpath).ok_or(Errno::NOENT)?;
        let root = build_mount_root(self, &namespace, &name, &subpath, &context).await?;
        let root_pin = root.pin();
        let dax_window = dax.as_ref().map(|b| ChannelId(b.window_id()));
        let mut allocated_remote_session = None;
        let attach = async {
            if mutability == Mutability::Immutable && !namespace.rules().is_immutable_at(&subpath) {
                return Err(Errno::INVAL);
            }
            let (id, token) = if let Some((id, token)) = assigned_session {
                (id, token)
            } else {
                match &self.mesh {
                    MeshBridge::Primary(_) => {
                        let id = self.sessions.allocate_id().await?;
                        let token = self.signer.as_ref().ok_or(Errno::NODEV)?.mint(id)?;
                        (id, token)
                    }
                    MeshBridge::Worker(client) => {
                        let (id, token) = client.allocate_session().await?;
                        allocated_remote_session = Some(id);
                        (id, token)
                    }
                }
            };
            let init = SessionInit {
                id,
                token,
                peer: peer.clone(),
                name,
                subpath,
                namespace,
                removed_names,
                mutability,
                root,
                ids: self.ids,
                budget: self.budget.clone(),
                releases: self.releases.clone(),
                changes: self.state.changes().clone(),
            };
            self.sessions.register_and_attach(init, dax_window).await
        }
        .await;
        let (session, global_cid, attached) = match attach {
            Ok(attached) => attached,
            Err(err) => {
                if let Some(pin) = root_pin {
                    self.budget.drop_pin(pin);
                }
                if let (Some(sid), MeshBridge::Worker(client)) =
                    (allocated_remote_session, &self.mesh)
                {
                    client.session_ended(sid);
                }
                return Err(err);
            }
        };
        if let Some(dax_backend) = dax {
            self.dax.register_channel(global_cid, dax_backend).await;
        }
        Ok((session, global_cid, attached))
    }

    pub(super) async fn join_session(
        &self,
        token: &[u8],
        dax: Option<DaxShmemBackend>,
        verified_join_session: Option<u64>,
    ) -> Result<(SessionHandle, u64, AttachedConnection), Errno> {
        let session_id = if let Some(id) = verified_join_session {
            id
        } else {
            match &self.mesh {
                MeshBridge::Primary(_) => self
                    .signer
                    .as_ref()
                    .ok_or(Errno::NODEV)?
                    .verify(token)
                    .map_err(voidport_state::Refused::errno)?,
                MeshBridge::Worker(client) => client.verify_join(token).await?,
            }
        };
        let dax_window = dax.as_ref().map(|b| ChannelId(b.window_id()));
        let (session, global_cid, attached) = self
            .sessions
            .join_and_attach(session_id, dax_window)
            .await?;
        if let Some(dax_backend) = dax {
            self.dax.register_channel(global_cid, dax_backend).await;
        }
        Ok((session, global_cid, attached))
    }
}

async fn build_mount_root(
    plane: &DataPlane,
    namespace: &Arc<Namespace>,
    name: &NamespaceName,
    subpath: &NamespacePath,
    context: &voidport_rules::DirContext,
) -> Result<NodeEntry, Errno> {
    match context.state() {
        DirState::Synthesized => {
            let hold = plane.ino.hold(Numbered::synthesized(name, subpath)).await?;
            let ino = hold.ino();
            Ok(NodeEntry {
                id: ROOT_NODE_ID,
                ino,
                nlookup: 1,
                path: subpath.clone(),
                backing: NodeBacking::Synthesized { _ino_hold: hold },
                given_names: None,
                indexed: true,
                unnamed: false,
            })
        }
        DirState::HostBacked { backing, mode } => {
            let ns_open = Arc::clone(namespace);
            let bk_open = backing.clone();
            let (fd, attr) = plane
                .budget
                .open_making_room(|| {
                    let (ns, bk) = (Arc::clone(&ns_open), bk_open.clone());
                    move || {
                        let graft = ns.grafts().graft_of(&bk).ok_or(Errno::NOENT)?;
                        let fd = pin_relative_no_symlinks(graft, bk.relative())?;
                        let attr = HostAttr::of(fd.as_fd())?;
                        if !attr.kind().is_directory() {
                            return Err(Errno::NOTDIR);
                        }
                        Ok((fd, attr))
                    }
                })
                .await?;
            let identity = attr.node_identity();
            let hold = plane
                .ino
                .hold(Numbered::host(identity.host_identity()))
                .await?;
            let ino = hold.ino();
            let pin = plane
                .budget
                .install(PinSpec {
                    fd,
                    placement: Placement {
                        path: subpath.clone(),
                        backing: backing.clone(),
                    },
                    host_path: backing.clone(),
                    identity,
                    immutable_fingerprint: None,
                })
                .await?;
            Ok(NodeEntry {
                id: ROOT_NODE_ID,
                ino,
                nlookup: 1,
                path: subpath.clone(),
                backing: NodeBacking::Host {
                    pin,
                    identity,
                    mode: *mode,
                    _ino_hold: hold,
                },
                given_names: None,
                indexed: true,
                unnamed: false,
            })
        }
    }
}

fn parse_subpath(raw: &[u8]) -> Result<NamespacePath, Errno> {
    if raw.is_empty() {
        Ok(NamespacePath::root())
    } else {
        NamespacePath::parse_bytes(raw).map_err(|_| Errno::INVAL)
    }
}

pub(super) fn encode_hello_reply(
    request_id: u64,
    session_conn_id: u64,
    session: &SessionHandle,
    pings: Pings,
) -> Result<Vec<u8>, Errno> {
    let token = session.token().as_bytes();
    let total = FrameWriter::response_len::<HelloReply>(token.len());
    let mut buf = try_vec_with_capacity(total).map_err(|_| Errno::NOMEM)?;
    buf.resize(total, 0);
    let flags = session.removed_names().flags() | session.mutability().flags() | pings.flags();
    let token_len = wire_len(token.len()).map_err(|_| Errno::IO)?;
    let mut writer = FrameWriter::response(
        &mut buf,
        &LIMITS,
        request_id,
        &HelloReply {
            root_node_id: U64::new(ROOT_NODE_ID),
            protocol_version: U32::new(PROTOCOL_VERSION),
            flags: U32::new(flags),
            connection_id: U64::new(session_conn_id),
            token_len: U32::new(token_len),
            reserved: U32::ZERO,
        },
    )
    .map_err(|_| Errno::IO)?;
    writer.payload(token).map_err(|_| Errno::IO)?;
    let len = writer.finish().map_err(|_| Errno::IO)?.len();
    buf.truncate(len);
    Ok(buf)
}

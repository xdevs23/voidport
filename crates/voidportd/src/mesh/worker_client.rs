// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::path::PathBuf;

use rustix::io::Errno;
use tokio::sync::mpsc;
use voidport_actor::{
    Actor, ActorContext, ActorHandle, ActorRunner, Control, Reply, WeakActorHandle, spawn_actor,
};
use voidport_coherence::PeerCoherence;
use voidport_control::NamespaceName;
use voidport_host::{
    HostIdentity, HostLocator, LeaseKind, MetadataError, NodeIdentity, PrivilegedBits, RecordMove,
    StripReason,
};
use voidport_transport::Outgoing;

use super::protocol::{
    FromWorker, HostLocatorWire, MetadataErrorWire, NodeIdentityWire, NumberedWire, RecordMoveWire,
    StripReasonWire, decode_privileged_map, encode_outgoing, errno_from_i32,
};
use crate::data::ResultTraceExt as _;
use crate::data::ino::{CountedInoBatchFuture, DeviceSlotFuture, DeviceSlotResolver, Numbered};
use crate::data::metadata::{MetadataFuture, PrivilegedMap, RemoteMetadata};

fn disconnected_metadata_error() -> MetadataError {
    MetadataError::Io {
        path: PathBuf::new(),
        source: io::Error::from_raw_os_error(Errno::NODEV.raw_os_error()),
    }
}

pub(super) enum WorkerReply {
    SessionAllocated {
        req_id: u64,
        result: Result<(u64, String), i32>,
    },
    JoinVerified {
        req_id: u64,
        result: Result<u64, i32>,
    },
    DeviceSlot {
        req_id: u64,
        result: Result<u64, i32>,
    },
    CountedIno {
        req_id: u64,
        result: Result<u64, i32>,
    },
    CountedInoBatch {
        req_id: u64,
        results: Result<Vec<Result<u64, i32>>, i32>,
    },
    MetadataSubscribed {
        req_id: u64,
        result: Result<(u64, Vec<(NodeIdentityWire, u32)>), MetadataErrorWire>,
    },
    MetadataBool {
        req_id: u64,
        result: Result<bool, MetadataErrorWire>,
    },
    MeshCutGranted {
        req_id: u64,
        result: Result<u64, i32>,
    },
}

enum ClientMsg {
    AllocateSession {
        reply: Reply<Result<(u64, String), Errno>>,
    },
    VerifyJoin {
        token: Vec<u8>,
        reply: Reply<Result<u64, Errno>>,
    },
    ResolveDeviceSlot {
        device: u64,
        reply: Reply<Result<u64, Errno>>,
    },
    ResolveCountedIno {
        numbered: Numbered,
        reply: Reply<Result<u64, Errno>>,
    },
    ResolveCountedInoBatch {
        numbered: Vec<Numbered>,
        reply: Reply<Result<Vec<Result<u64, Errno>>, Errno>>,
    },
    MetadataSubscribe {
        namespace: NamespaceName,
        reply: Reply<Result<(u64, PrivilegedMap), MetadataError>>,
    },
    MetadataSet {
        namespace: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        bits: PrivilegedBits,
        reply: Reply<Result<bool, MetadataError>>,
    },
    MetadataStrip {
        namespace: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        reason: StripReason,
        guest_mode: u32,
        reply: Reply<Result<bool, MetadataError>>,
    },
    BeginCut {
        file: HostIdentity,
        new_size: u64,
        reply: Reply<Result<u64, Errno>>,
    },
    EndCut {
        cut_id: u64,
    },
    Deliver(WorkerReply),
    PrimaryDisconnected,
}

type AllocReplyMap = HashMap<u64, Reply<Result<(u64, String), Errno>>>;
type U64ReplyMap = HashMap<u64, Reply<Result<u64, Errno>>>;
type CountedBatchReplyMap = HashMap<u64, Reply<Result<Vec<Result<u64, Errno>>, Errno>>>;
type MetaSubscribeReplyMap = HashMap<u64, Reply<Result<(u64, PrivilegedMap), MetadataError>>>;
type MetaBoolReplyMap = HashMap<u64, Reply<Result<bool, MetadataError>>>;

struct WorkerClientActor {
    out_tx: mpsc::UnboundedSender<Outgoing>,
    next_req_id: u64,
    disconnected: bool,
    alloc_session: AllocReplyMap,
    verify_join: U64ReplyMap,
    device_slot: U64ReplyMap,
    counted_ino: U64ReplyMap,
    counted_ino_batch: CountedBatchReplyMap,
    meta_subscribe: MetaSubscribeReplyMap,
    meta_bool: MetaBoolReplyMap,
    cut_begin: U64ReplyMap,
}

impl WorkerClientActor {
    fn new(out_tx: mpsc::UnboundedSender<Outgoing>) -> Self {
        Self {
            out_tx,
            next_req_id: 1,
            disconnected: false,
            alloc_session: HashMap::new(),
            verify_join: HashMap::new(),
            device_slot: HashMap::new(),
            counted_ino: HashMap::new(),
            counted_ino_batch: HashMap::new(),
            meta_subscribe: HashMap::new(),
            meta_bool: HashMap::new(),
            cut_begin: HashMap::new(),
        }
    }

    fn alloc_req_id(&mut self) -> u64 {
        let id = self.next_req_id;
        self.next_req_id = self.next_req_id.wrapping_add(1).max(1);
        id
    }

    fn send(&self, msg: &FromWorker) -> bool {
        if self.disconnected {
            return false;
        }
        match encode_outgoing(msg, None) {
            Ok(outgoing) => self.out_tx.send(outgoing).is_ok(),
            Err(error) => {
                tracing::warn!(%error, "failed to encode FromWorker message");
                false
            }
        }
    }

    fn fail_all(&mut self) {
        self.disconnected = true;
        for (_, r) in self.alloc_session.drain() {
            r.send(Err(Errno::NODEV));
        }
        for (_, r) in self.verify_join.drain() {
            r.send(Err(Errno::NODEV));
        }
        for (_, r) in self.device_slot.drain() {
            r.send(Err(Errno::NODEV));
        }
        for (_, r) in self.counted_ino.drain() {
            r.send(Err(Errno::NODEV));
        }
        for (_, r) in self.counted_ino_batch.drain() {
            r.send(Err(Errno::NODEV));
        }
        for (_, r) in self.meta_subscribe.drain() {
            r.send(Err(disconnected_metadata_error()));
        }
        for (_, r) in self.meta_bool.drain() {
            r.send(Err(disconnected_metadata_error()));
        }
        for (_, r) in self.cut_begin.drain() {
            r.send(Err(Errno::NODEV));
        }
    }

    fn handle_deliver(&mut self, reply: WorkerReply) {
        match reply {
            WorkerReply::SessionAllocated { req_id, result } => {
                if let Some(waiter) = self.alloc_session.remove(&req_id) {
                    waiter.send(result.map_err(errno_from_i32));
                }
            }
            WorkerReply::JoinVerified { req_id, result } => {
                if let Some(waiter) = self.verify_join.remove(&req_id) {
                    waiter.send(result.map_err(errno_from_i32));
                }
            }
            WorkerReply::DeviceSlot { req_id, result } => {
                if let Some(waiter) = self.device_slot.remove(&req_id) {
                    waiter.send(result.map_err(errno_from_i32));
                }
            }
            WorkerReply::CountedIno { req_id, result } => {
                if let Some(waiter) = self.counted_ino.remove(&req_id) {
                    waiter.send(result.map_err(errno_from_i32));
                }
            }
            WorkerReply::CountedInoBatch { req_id, results } => {
                if let Some(waiter) = self.counted_ino_batch.remove(&req_id) {
                    let decoded = match results {
                        Ok(items) => {
                            let Ok(mut out) = voidport_actor::try_vec_with_capacity(items.len())
                            else {
                                return waiter.send(Err(Errno::NOMEM));
                            };
                            for r in items {
                                out.push(r.map_err(errno_from_i32));
                            }
                            Ok(out)
                        }
                        Err(err) => Err(errno_from_i32(err)),
                    };
                    waiter.send(decoded);
                }
            }
            WorkerReply::MetadataSubscribed { req_id, result } => {
                if let Some(waiter) = self.meta_subscribe.remove(&req_id) {
                    let decoded = match result {
                        Ok((version, entries)) => Ok((version, decode_privileged_map(entries))),
                        Err(err) => Err(MetadataError::from(err)),
                    };
                    waiter.send(decoded);
                }
            }
            WorkerReply::MetadataBool { req_id, result } => {
                if let Some(waiter) = self.meta_bool.remove(&req_id) {
                    waiter.send(result.map_err(MetadataError::from));
                }
            }
            WorkerReply::MeshCutGranted { req_id, result } => {
                if let Some(waiter) = self.cut_begin.remove(&req_id) {
                    waiter.send(result.map_err(errno_from_i32));
                }
            }
        }
    }
    fn fire(&self, msg: &FromWorker) {
        if !self.send(msg) {
            tracing::trace!("worker client channel closed before send");
        }
    }

    fn handle_metadata_set(
        &mut self,
        namespace: NamespaceName,
        identity: NodeIdentity,
        locators: &[HostLocator],
        bits: PrivilegedBits,
        reply: Reply<Result<bool, MetadataError>>,
    ) {
        let req_id = self.alloc_req_id();
        let msg = FromWorker::MetadataSet {
            req_id,
            namespace,
            identity: NodeIdentityWire::from(identity),
            locators: locators.iter().map(HostLocatorWire::from).collect(),
            bits: bits.bits(),
        };
        if self.send(&msg) {
            drop(self.meta_bool.insert(req_id, reply));
        } else {
            reply.send(Err(disconnected_metadata_error()));
        }
    }

    fn handle_metadata_strip(
        &mut self,
        namespace: NamespaceName,
        identity: NodeIdentity,
        locators: &[HostLocator],
        reason: StripReason,
        guest_mode: u32,
        reply: Reply<Result<bool, MetadataError>>,
    ) {
        let req_id = self.alloc_req_id();
        let msg = FromWorker::MetadataStrip {
            req_id,
            namespace,
            identity: NodeIdentityWire::from(identity),
            locators: locators.iter().map(HostLocatorWire::from).collect(),
            reason: StripReasonWire::from(reason),
            guest_mode,
        };
        if self.send(&msg) {
            drop(self.meta_bool.insert(req_id, reply));
        } else {
            reply.send(Err(disconnected_metadata_error()));
        }
    }
}

impl Actor for WorkerClientActor {
    type Message = ClientMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            ClientMsg::AllocateSession { reply } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::AllocateSession { req_id }) {
                    drop(self.alloc_session.insert(req_id, reply));
                } else {
                    reply.send(Err(Errno::NODEV));
                }
            }
            ClientMsg::VerifyJoin { token, reply } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::VerifyJoin { req_id, token }) {
                    drop(self.verify_join.insert(req_id, reply));
                } else {
                    reply.send(Err(Errno::NODEV));
                }
            }
            ClientMsg::ResolveDeviceSlot { device, reply } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::ResolveDeviceSlot { req_id, device }) {
                    drop(self.device_slot.insert(req_id, reply));
                } else {
                    reply.send(Err(Errno::NODEV));
                }
            }
            ClientMsg::ResolveCountedIno { numbered, reply } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::AllocateCountedIno {
                    req_id,
                    numbered: NumberedWire::from(&numbered),
                }) {
                    drop(self.counted_ino.insert(req_id, reply));
                } else {
                    reply.send(Err(Errno::NODEV));
                }
            }
            ClientMsg::ResolveCountedInoBatch { numbered, reply } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::AllocateCountedInoBatch {
                    req_id,
                    numbered: numbered.iter().map(NumberedWire::from).collect(),
                }) {
                    drop(self.counted_ino_batch.insert(req_id, reply));
                } else {
                    reply.send(Err(Errno::NODEV));
                }
            }
            ClientMsg::MetadataSubscribe { namespace, reply } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::MetadataSubscribe { req_id, namespace }) {
                    drop(self.meta_subscribe.insert(req_id, reply));
                } else {
                    reply.send(Err(disconnected_metadata_error()));
                }
            }
            ClientMsg::MetadataSet {
                namespace,
                identity,
                locators,
                bits,
                reply,
            } => self.handle_metadata_set(namespace, identity, &locators, bits, reply),
            ClientMsg::MetadataStrip {
                namespace,
                identity,
                locators,
                reason,
                guest_mode,
                reply,
            } => self
                .handle_metadata_strip(namespace, identity, &locators, reason, guest_mode, reply),
            ClientMsg::BeginCut {
                file,
                new_size,
                reply,
            } => {
                let req_id = self.alloc_req_id();
                if self.send(&FromWorker::MeshCutBegin {
                    req_id,
                    device: file.device,
                    inode: file.inode,
                    new_size,
                }) {
                    drop(self.cut_begin.insert(req_id, reply));
                } else {
                    reply.send(Err(Errno::NODEV));
                }
            }
            ClientMsg::EndCut { cut_id } => self.fire(&FromWorker::MeshCutEnd { cut_id }),
            ClientMsg::Deliver(reply) => self.handle_deliver(reply),
            ClientMsg::PrimaryDisconnected => self.fail_all(),
        }
        std::future::ready(Control::Continue)
    }

    fn on_stop(
        &mut self,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        self.fail_all();
        std::future::ready(())
    }
}

#[derive(Debug)]
pub struct WorkerCutToken {
    cut_id: u64,
    actor: WeakActorHandle<ClientMsg>,
}

impl Drop for WorkerCutToken {
    fn drop(&mut self) {
        if let Some(actor) = self.actor.upgrade() {
            actor
                .send(ClientMsg::EndCut {
                    cut_id: self.cut_id,
                })
                .or_trace("worker client stopped before EndCut");
        }
    }
}

#[derive(Clone, Debug)]
pub struct WorkerMeshClient {
    inner: ActorHandle<ClientMsg>,
    out_tx: mpsc::UnboundedSender<Outgoing>,
}

impl WorkerMeshClient {
    #[must_use]
    pub(super) fn spawn(out_tx: mpsc::UnboundedSender<Outgoing>) -> (Self, ActorRunner) {
        let (inner, runner) = spawn_actor(WorkerClientActor::new(out_tx.clone()));
        (Self { inner, out_tx }, runner)
    }

    pub(super) fn deliver(&self, reply: WorkerReply) {
        self.inner
            .send(ClientMsg::Deliver(reply))
            .or_trace("worker client stopped before deliver");
    }

    pub(super) fn primary_disconnected(&self) {
        self.inner
            .send(ClientMsg::PrimaryDisconnected)
            .or_trace("worker client stopped before primary_disconnected");
    }

    pub(super) fn send_raw(&self, msg: &FromWorker) {
        match encode_outgoing(msg, None) {
            Ok(outgoing) => self.out_tx.send(outgoing).or_trace("worker out_tx closed"),
            Err(error) => tracing::warn!(%error, "failed to encode worker reply"),
        }
    }

    pub async fn allocate_session(&self) -> Result<(u64, String), Errno> {
        self.inner
            .ask(|reply| ClientMsg::AllocateSession { reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn verify_join(&self, token: &[u8]) -> Result<u64, Errno> {
        self.inner
            .ask(|reply| ClientMsg::VerifyJoin {
                token: token.to_vec(),
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub fn session_attached(&self, session_id: u64) {
        self.send_raw(&FromWorker::SessionAttached { session_id });
    }

    pub fn session_ended(&self, session_id: u64) {
        self.send_raw(&FromWorker::SessionEnded { session_id });
    }

    pub fn vhost_conversation_ended(&self) {
        self.send_raw(&FromWorker::VhostConversationEnded);
    }

    pub fn report_fd_pressure(
        &self,
        resident: usize,
        unnamed: usize,
        budget: Option<usize>,
        open_fds: usize,
        soft_nofile: u64,
        hit_emfile: bool,
    ) {
        self.send_raw(&FromWorker::FdPressure {
            resident,
            unnamed,
            budget,
            open_fds,
            soft_nofile,
            hit_emfile,
        });
    }

    pub async fn begin_cut(
        &self,
        file: HostIdentity,
        new_size: u64,
    ) -> Result<WorkerCutToken, Errno> {
        let cut_id = self
            .inner
            .ask(|reply| ClientMsg::BeginCut {
                file,
                new_size,
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)??;
        Ok(WorkerCutToken {
            cut_id,
            actor: self.inner.downgrade(),
        })
    }
}

impl DeviceSlotResolver for WorkerMeshClient {
    fn resolve_device_slot(&self, device: u64) -> DeviceSlotFuture<'_> {
        Box::pin(async move {
            self.inner
                .ask(|reply| ClientMsg::ResolveDeviceSlot { device, reply })
                .await
                .map_err(|_| Errno::NODEV)?
        })
    }

    fn resolve_counted_ino(&self, numbered: Numbered) -> DeviceSlotFuture<'_> {
        Box::pin(async move {
            self.inner
                .ask(|reply| ClientMsg::ResolveCountedIno { numbered, reply })
                .await
                .map_err(|_| Errno::NODEV)?
        })
    }

    fn resolve_counted_ino_batch(&self, numbered: Vec<Numbered>) -> CountedInoBatchFuture<'_> {
        Box::pin(async move {
            self.inner
                .ask(|reply| ClientMsg::ResolveCountedInoBatch { numbered, reply })
                .await
                .map_err(|_| Errno::NODEV)?
        })
    }

    fn release_counted_ino(&self, numbered: Numbered) {
        self.send_raw(&FromWorker::ReleaseCountedIno {
            numbered: NumberedWire::from(&numbered),
        });
    }
}

impl RemoteMetadata for WorkerMeshClient {
    fn subscribe_namespace(
        &self,
        name: NamespaceName,
    ) -> MetadataFuture<'_, Result<(u64, PrivilegedMap), MetadataError>> {
        Box::pin(async move {
            self.inner
                .ask(|reply| ClientMsg::MetadataSubscribe {
                    namespace: name,
                    reply,
                })
                .await
                .map_err(|_| disconnected_metadata_error())?
        })
    }

    fn set_privileged(
        &self,
        name: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        bits: PrivilegedBits,
    ) -> MetadataFuture<'_, Result<bool, MetadataError>> {
        Box::pin(async move {
            self.inner
                .ask(|reply| ClientMsg::MetadataSet {
                    namespace: name,
                    identity,
                    locators,
                    bits,
                    reply,
                })
                .await
                .map_err(|_| disconnected_metadata_error())?
        })
    }

    fn strip_privileged(
        &self,
        name: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        reason: StripReason,
        guest_mode: u32,
    ) -> MetadataFuture<'_, Result<bool, MetadataError>> {
        Box::pin(async move {
            self.inner
                .ask(|reply| ClientMsg::MetadataStrip {
                    namespace: name,
                    identity,
                    locators,
                    reason,
                    guest_mode,
                    reply,
                })
                .await
                .map_err(|_| disconnected_metadata_error())?
        })
    }

    fn relocate_privileged(&self, name: NamespaceName, moves: Vec<RecordMove>) {
        let wire_moves: Vec<RecordMoveWire> = moves.iter().map(RecordMoveWire::from).collect();
        self.send_raw(&FromWorker::MetadataRelocate {
            namespace: name,
            moves: wire_moves,
        });
    }
}

impl PeerCoherence for WorkerMeshClient {
    fn request_give_way(&self, file: HostIdentity, kind: LeaseKind) {
        self.send_raw(&FromWorker::MeshGiveWay {
            device: file.device,
            inode: file.inode,
            write: matches!(kind, LeaseKind::Write),
        });
    }
}

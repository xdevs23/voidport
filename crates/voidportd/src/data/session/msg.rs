// SPDX-License-Identifier: AGPL-3.0-only

use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{oneshot, watch};
use voidport_actor::Reply;
use voidport_coherence::CoherenceHandle;
use voidport_control::{NamespaceName, SessionSummary};
use voidport_host::{HostIdentity, NodeIdentity};
use voidport_locks::LockHandle;
use voidport_proto::ops::handshake::{Mutability, RemovedNames};
use voidport_rules::{HostBacking, Name, NamespacePath};
use voidport_state::{Namespace, ShareSubscription};
use voidport_transport::Peer;
use voidport_transport::subscribe::{NoticeProvider, NotificationQueue, RecallNotice};

use super::conn::NoticeAck;
use super::{CancelTarget, DirHandleData, OpenHandle, RequestOutcome};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::metadata::PrivilegedMap;
use crate::data::node::{
    GivenName, NamespaceReconcile, NodeBacking, NodeEntry, NodeKey, NodeMove, NodeSnapshot,
};
use crate::reclaim::ReleaseSignal;

pub(super) type EndedWaitReply =
    Reply<Result<(watch::Receiver<bool>, Option<watch::Receiver<bool>>), Errno>>;

pub struct AttachedConnection {
    pub connection_id: u64,
    pub queue: NotificationQueue,
    pub provider: Arc<dyn NoticeProvider>,
    pub close: watch::Receiver<bool>,
}

pub struct BatchInternItem {
    pub key: NodeKey,
    pub path: NamespacePath,
    pub ino: u64,
    pub backing: NodeBacking,
    pub host_path: Option<HostBacking>,
    pub given: Option<GivenName>,
}

pub struct RevisitCandidate {
    pub key: NodeKey,
    pub expected: NodeIdentity,
    pub given: Option<GivenName>,
    pub host_path: HostBacking,
}

pub struct SessionInit {
    pub id: u64,
    pub token: String,
    pub peer: Peer,
    pub name: NamespaceName,
    pub subpath: NamespacePath,
    pub namespace: Arc<Namespace>,
    pub privileged_rx: watch::Receiver<Arc<PrivilegedMap>>,
    pub removed_names: RemovedNames,
    pub mutability: Mutability,
    pub root: NodeEntry,
    pub budget: DescriptorBudget,
    pub releases: ReleaseSignal,
}

pub(super) enum OutcomeMsg {
    RecordRead {
        connection_id: u64,
        request_id: u64,
        settled: bool,
    },
    KeepReply {
        connection_id: u64,
        request_id: u64,
        reply_bytes: Arc<[u8]>,
        is_intr: bool,
    },
    WaitConnectionEnded {
        caller_connection_id: u64,
        connection_id: u64,
        reply: EndedWaitReply,
    },
    QueryOutcome {
        connection_id: u64,
        request_id: u64,
        reply: Reply<Result<RequestOutcome, Errno>>,
    },
    RetireConnection {
        connection_id: u64,
        reply: Reply<()>,
    },
}

pub(super) enum SessionMsg {
    AttachConnection(Reply<Result<AttachedConnection, Errno>>),
    DetachConnection(u64, Reply<bool>),
    Node(u64, Reply<Option<NodeSnapshot>>),
    LookupNodes(
        u64,
        Name,
        Reply<Option<(NodeSnapshot, Option<NodeSnapshot>)>>,
    ),
    Revisit(
        NodeKey,
        Option<NodeIdentity>,
        Option<GivenName>,
        Reply<Option<NodeSnapshot>>,
    ),
    RevisitBatch(Vec<RevisitCandidate>, Reply<Vec<Option<NodeSnapshot>>>),
    Intern(BatchInternItem, Reply<Result<NodeSnapshot, Errno>>),
    InternBatch(
        Vec<BatchInternItem>,
        Reply<Result<Vec<NodeSnapshot>, Errno>>,
    ),
    Forget(u64, u64),
    InsertHandle(OpenHandle, Reply<Result<u64, Errno>>),
    GetHandle(u64, Reply<Option<OpenHandle>>),
    DirHandle(
        u64,
        u64,
        Reply<Result<(NodeSnapshot, DirHandleData), Errno>>,
    ),
    RemoveHandle(u64, Reply<Option<OpenHandle>>),
    SetDirListFd(u64, Arc<std::os::fd::OwnedFd>),
    Subscribe(
        u64,
        ShareSubscription,
        oneshot::Receiver<()>,
        Reply<Result<(), Errno>>,
    ),
    SubscribeReady(u64),
    Unsubscribe(Reply<()>),
    RegisterCancel(u64, u64, CancelTarget),
    UnregisterCancel(u64, u64),
    CancelRequest(u64, u64),
    CancelConnection(u64),
    CancelAllWaits,
    PushRecall(RecallNotice),
    PushRemovedName(HostIdentity, Name, Option<HostIdentity>, bool),
    PushUnnamed(HostIdentity, Option<HostIdentity>, Option<Name>),
    RenameGivenName(HostIdentity, HostIdentity, Name, GivenName),
    NoticeAck(NoticeAck),
    Outcome(OutcomeMsg),
    Rebind(Vec<NodeMove>, oneshot::Sender<()>),
    NamespaceUpdated(Arc<Namespace>, oneshot::Sender<NamespaceReconcile>),
    NamespaceRemoved,
    Summary(Reply<SessionSummary>),
    Teardown(Option<CoherenceHandle>, Option<LockHandle>, Reply<()>),
}

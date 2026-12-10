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
use super::{CancelTarget, OpenHandle, RequestOutcome};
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
    AttachConnection {
        reply: Reply<Result<AttachedConnection, Errno>>,
    },
    DetachConnection {
        connection_id: u64,
        reply: Reply<bool>,
    },
    Node {
        id: u64,
        reply: Reply<Option<NodeSnapshot>>,
    },
    Revisit {
        key: NodeKey,
        expected: Option<NodeIdentity>,
        given: Option<GivenName>,
        reply: Reply<Option<NodeSnapshot>>,
    },
    RevisitBatch {
        candidates: Vec<RevisitCandidate>,
        reply: Reply<Vec<Option<NodeSnapshot>>>,
    },
    Intern {
        item: BatchInternItem,
        reply: Reply<Result<NodeSnapshot, Errno>>,
    },
    InternBatch {
        items: Vec<BatchInternItem>,
        reply: Reply<Result<Vec<NodeSnapshot>, Errno>>,
    },
    Forget {
        id: u64,
        nlookup: u64,
    },
    InsertHandle {
        handle: OpenHandle,
        reply: Reply<Result<u64, Errno>>,
    },
    GetHandle {
        id: u64,
        reply: Reply<Option<OpenHandle>>,
    },
    RemoveHandle {
        id: u64,
        reply: Reply<Option<OpenHandle>>,
    },
    SetDirListFd {
        id: u64,
        list_fd: std::sync::Arc<std::os::fd::OwnedFd>,
    },
    Subscribe {
        connection_id: u64,
        subscription: ShareSubscription,
        on_queued: oneshot::Receiver<()>,
        reply: Reply<Result<(), Errno>>,
    },
    SubscribeReady {
        connection_id: u64,
    },
    Unsubscribe {
        reply: Reply<()>,
    },
    RegisterCancel {
        connection_id: u64,
        request_id: u64,
        target: CancelTarget,
    },
    UnregisterCancel {
        connection_id: u64,
        request_id: u64,
    },
    CancelRequest {
        connection_id: u64,
        request_id: u64,
    },
    CancelConnection {
        connection_id: u64,
    },
    CancelAllWaits,
    PushRecall {
        notice: RecallNotice,
    },
    PushRemovedName {
        parent_host: HostIdentity,
        name: Name,
        identity: Option<HostIdentity>,
        silent: bool,
    },
    PushUnnamed {
        identity: HostIdentity,
        exclude_parent: Option<HostIdentity>,
        exclude_name: Option<Name>,
    },
    RenameGivenName {
        identity: HostIdentity,
        old_parent: HostIdentity,
        old_name: Name,
        new_given: GivenName,
    },
    NoticeAck(NoticeAck),
    Outcome(OutcomeMsg),
    Rebind {
        moves: Vec<NodeMove>,
        reply: oneshot::Sender<()>,
    },
    NamespaceUpdated {
        namespace: Arc<Namespace>,
        reply: oneshot::Sender<NamespaceReconcile>,
    },
    NamespaceRemoved,
    Summary {
        reply: Reply<SessionSummary>,
    },
    Teardown {
        coherence: Option<CoherenceHandle>,
        locks: Option<LockHandle>,
        reply: Reply<()>,
    },
}

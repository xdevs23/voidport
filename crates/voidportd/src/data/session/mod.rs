// SPDX-License-Identifier: AGPL-3.0-only

mod actor;
mod conn;
mod hamt;
mod msg;
mod outcome;
mod read_view;

use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::{oneshot, watch};
use voidport_actor::{ActorHandle, ActorRunner, MemoryHandle, spawn_actor_with_memory};
use voidport_coherence::CoherenceHandle;
use voidport_control::{NamespaceName, SessionSummary};
use voidport_host::{HostIdentity, NodeIdentity, Transfer};
use voidport_locks::{FileKey, HandleRelease, LockAccess, LockHandle, SessionId};
use voidport_proto::ops::handshake::{Mutability, RemovedNames};
use voidport_rules::{HostBacking, Name, NamespacePath};
use voidport_state::{Namespace, ShareSubscription};
use voidport_transport::subscribe::RecallNotice;

use self::actor::SessionActor;
pub use self::conn::CancelTarget;
use self::conn::NoticePump;
pub use self::msg::{AttachedConnection, BatchInternItem, RevisitCandidate, SessionInit};
use self::msg::{ForgetTicket, OutcomeMsg, SessionMsg};
use self::read_view::SessionReadView;
use crate::data::ResultTraceExt as _;
use crate::data::descriptor_budget::PinId;
use crate::data::metadata::{PrivilegedMap, PrivilegedView};
use crate::data::node::{GivenName, NamespaceReconcile, NodeKey, NodeMove, NodeSnapshot};

#[derive(Clone, Debug)]
pub struct FileHandleData {
    pub node_id: u64,
    pub pin: PinId,
    pub identity: NodeIdentity,
    pub flags: OFlags,
    pub access: LockAccess,
    pub cached: bool,
    pub epoch: u64,
    pub transfer: Transfer,
    pub own_fd: Option<Arc<OwnedFd>>,
    pub pin_fd: Option<Arc<OwnedFd>>,
    pub release: Arc<HandleRelease>,
    pub lock_token: u64,
}

#[derive(Clone, Debug)]
pub struct DirHandleData {
    pub node_id: u64,
    pub pin: Option<PinId>,
    pub pin_fd: Option<Arc<OwnedFd>>,
    pub host_path: Option<HostBacking>,
    pub list_fd: Option<Arc<OwnedFd>>,
    pub identity: Option<NodeIdentity>,
    pub ino: u64,
    pub listed_host: bool,
    pub release: Arc<HandleRelease>,
}

#[derive(Clone, Debug)]
pub enum OpenHandle {
    File(FileHandleData),
    Directory(DirHandleData),
}

impl OpenHandle {
    #[must_use]
    pub const fn node_id(&self) -> u64 {
        match self {
            Self::File(f) => f.node_id,
            Self::Directory(d) => d.node_id,
        }
    }

    #[must_use]
    pub fn release_handle(&self) -> &HandleRelease {
        match self {
            Self::File(f) => &f.release,
            Self::Directory(d) => &d.release,
        }
    }
}

#[derive(Clone, Debug)]
pub enum RequestOutcome {
    NotStarted,
    Applied,
    Replied(Arc<[u8]>),
}

#[derive(Clone, Debug)]
pub struct SessionHandle {
    id: u64,
    token: Arc<str>,
    name: NamespaceName,
    subpath: NamespacePath,
    removed_names: RemovedNames,
    mutability: Mutability,
    inner: ActorHandle<SessionMsg>,
    read_view: SessionReadView,
    pending_forgets: Arc<AtomicUsize>,
    forget_drained_tx: watch::Sender<u64>,
    forget_drained_rx: watch::Receiver<u64>,
    ns_rx: watch::Receiver<Arc<Namespace>>,
    tombstoned_rx: watch::Receiver<bool>,
    privileged_rx: watch::Receiver<Arc<PrivilegedMap>>,
    waiting_locks: Arc<AtomicUsize>,
}

impl SessionHandle {
    pub fn spawn_with_connection(
        init: SessionInit,
        memory: &MemoryHandle,
    ) -> Result<(Self, ActorRunner, AttachedConnection), Errno> {
        let (id, token) = (init.id, Arc::from(init.token.as_str()));
        let (name, subpath) = (init.name.clone(), init.subpath.clone());
        let (removed_names, mutability) = (init.removed_names, init.mutability);
        let privileged_rx = init.privileged_rx.clone();
        let (ns_tx, ns_rx) = watch::channel(Arc::clone(&init.namespace));
        let (tombstoned_tx, tombstoned_rx) = watch::channel(false);
        let (forget_drained_tx, forget_drained_rx) = watch::channel(0u64);
        let (notices, ack_rx) = NoticePump::new();
        let (mut actor, read_view) =
            SessionActor::new(init, ns_tx, tombstoned_tx, notices, ack_rx)?;
        let attached = actor.attach_slot()?;
        let (inner, runner) = spawn_actor_with_memory(actor, memory);
        let handle = Self {
            id,
            token,
            name,
            subpath,
            removed_names,
            mutability,
            inner,
            read_view,
            pending_forgets: Arc::new(AtomicUsize::new(0)),
            forget_drained_tx,
            forget_drained_rx,
            ns_rx,
            tombstoned_rx,
            privileged_rx,
            waiting_locks: Arc::new(AtomicUsize::new(0)),
        };
        Ok((handle, runner, attached))
    }

    fn fire(&self, msg: SessionMsg, label: &'static str) {
        self.inner.send(msg).or_trace(label);
    }

    #[must_use]
    pub const fn id(&self) -> u64 {
        self.id
    }
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }
    #[must_use]
    pub const fn name(&self) -> &NamespaceName {
        &self.name
    }
    #[must_use]
    pub const fn subpath(&self) -> &NamespacePath {
        &self.subpath
    }
    #[must_use]
    pub const fn removed_names(&self) -> RemovedNames {
        self.removed_names
    }
    #[must_use]
    pub const fn mutability(&self) -> Mutability {
        self.mutability
    }
    #[must_use]
    pub fn namespace(&self) -> Arc<Namespace> {
        Arc::clone(&self.ns_rx.borrow())
    }
    #[must_use]
    pub fn is_tombstoned(&self) -> bool {
        *self.tombstoned_rx.borrow()
    }
    #[must_use]
    pub fn waiting_locks(&self) -> usize {
        self.waiting_locks.load(Ordering::Acquire)
    }
    pub fn inc_waiting_locks(&self) {
        let prev = self.waiting_locks.fetch_add(1, Ordering::AcqRel);
        debug_assert!(prev < usize::MAX);
    }
    pub fn dec_waiting_locks(&self) {
        let prev = self.waiting_locks.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(prev > 0);
    }
    #[must_use]
    pub const fn file_key(identity: NodeIdentity) -> FileKey {
        FileKey::new(identity.device, identity.inode)
    }
    #[must_use]
    pub const fn lock_session(&self) -> SessionId {
        SessionId(self.id)
    }
    #[must_use]
    pub const fn coherence_session(&self) -> voidport_coherence::SessionId {
        voidport_coherence::SessionId(self.id)
    }
    #[must_use]
    pub fn privileged(&self, namespace: &Namespace) -> PrivilegedView {
        if namespace.privileged_bits() {
            PrivilegedView::recorded(Arc::clone(&self.privileged_rx.borrow()))
        } else {
            PrivilegedView::masked()
        }
    }

    async fn wait_forgets_drained(&self) {
        if self.pending_forgets.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut rx = self.forget_drained_rx.clone();
        loop {
            let seen = *rx.borrow_and_update();
            if self.pending_forgets.load(Ordering::Acquire) == 0 {
                return;
            }
            if rx.wait_for(|&epoch| epoch != seen).await.is_err() {
                return;
            }
        }
    }

    pub async fn node(&self, id: u64) -> Result<NodeSnapshot, Errno> {
        self.wait_forgets_drained().await;
        self.read_view.node(id).ok_or(Errno::STALE)
    }

    pub async fn lookup_nodes(
        &self,
        parent_id: u64,
        name: impl std::borrow::Borrow<Name>,
    ) -> Result<(NodeSnapshot, Option<NodeSnapshot>), Errno> {
        self.wait_forgets_drained().await;
        self.read_view
            .lookup_nodes(parent_id, name.borrow())
            .ok_or(Errno::STALE)
    }

    pub fn handle(&self, id: u64) -> std::future::Ready<Result<OpenHandle, Errno>> {
        std::future::ready(self.read_view.handle(id).ok_or(Errno::BADF))
    }

    pub async fn dir_handle(
        &self,
        node_id: u64,
        handle_id: u64,
    ) -> Result<(NodeSnapshot, DirHandleData), Errno> {
        self.wait_forgets_drained().await;
        self.read_view.dir_handle(node_id, handle_id)
    }

    pub async fn directory(&self, id: u64) -> Result<NodeSnapshot, Errno> {
        let node = self.node(id).await?;
        if !node.is_directory() {
            return Err(Errno::NOTDIR);
        }
        Ok(node)
    }

    pub fn file_handle(&self, id: u64) -> std::future::Ready<Result<FileHandleData, Errno>> {
        let res = self
            .read_view
            .handle(id)
            .ok_or(Errno::BADF)
            .and_then(|handle| match handle {
                OpenHandle::File(f) => Ok(f),
                OpenHandle::Directory(_) => Err(Errno::ISDIR),
            });
        std::future::ready(res)
    }

    pub fn cancel_all_waits(&self) {
        self.fire(SessionMsg::CancelAllWaits, "cancel_all_waits");
    }

    pub fn enqueue_rebind(&self, moves: Vec<NodeMove>) -> Option<oneshot::Receiver<()>> {
        if moves.is_empty() {
            return None;
        }
        let (reply, rx) = oneshot::channel();
        self.fire(SessionMsg::Rebind(moves, reply), "rebind");
        Some(rx)
    }

    pub fn enqueue_namespace_updated(
        &self,
        namespace: Arc<Namespace>,
    ) -> oneshot::Receiver<NamespaceReconcile> {
        let (reply, rx) = oneshot::channel();
        self.fire(
            SessionMsg::NamespaceUpdated(namespace, reply),
            "namespace_updated",
        );
        rx
    }

    pub fn namespace_removed(&self) {
        self.fire(SessionMsg::NamespaceRemoved, "namespace_removed");
    }
}

macro_rules! session_fire {
    ($(pub fn $name:ident(&self $(, $arg:ident : $ty:ty)*) => $($variant:ident)::+;)*) => {
        $(
            pub fn $name(&self $(, $arg: $ty)*) {
                self.fire(session_fire!(@msg $($variant)::+ { $($arg),* }), stringify!($name));
            }
        )*
    };
    (@msg Outcome::$variant:ident { $($arg:ident),* }) => {
        SessionMsg::Outcome(OutcomeMsg::$variant { $($arg),* })
    };
    (@msg $variant:ident { $($arg:ident),* }) => {
        SessionMsg::$variant($($arg),*)
    };
}

macro_rules! session_ask {
    (pub async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> Result<$ok:ty, Errno> => res $($variant:ident)::+, $err:expr;) => {
        pub async fn $name(&self $(, $arg: $ty)*) -> Result<$ok, Errno> {
            self.inner.ask(|reply| session_ask!(@msg $($variant)::+ { $($arg,)* reply })).await.map_err(|_| $err)?
        }
    };
    (pub async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> Result<$ok:ty, Errno> => ok $variant:ident, $err:expr;) => {
        pub async fn $name(&self $(, $arg: $ty)*) -> Result<$ok, Errno> {
            self.inner.ask(|reply| SessionMsg::$variant($($arg,)* reply)).await.map_err(|_| $err)
        }
    };
    (pub async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> Option<$ok:ty> => flat $variant:ident;) => {
        pub async fn $name(&self $(, $arg: $ty)*) -> Option<$ok> {
            self.inner.ask(|reply| SessionMsg::$variant($($arg,)* reply)).await.ok().flatten()
        }
    };
    (pub async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty => or $variant:ident, $fallback:expr;) => {
        pub async fn $name(&self $(, $arg: $ty)*) -> $ret {
            self.inner.ask(|reply| SessionMsg::$variant($($arg,)* reply)).await.unwrap_or_else(|_| $fallback)
        }
    };
    (pub async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) => unit $($variant:ident)::+;) => {
        pub async fn $name(&self $(, $arg: $ty)*) {
            self.inner.ask(|reply| session_ask!(@msg $($variant)::+ { $($arg,)* reply })).await.or_trace(stringify!($name));
        }
    };
    (@msg Outcome::$variant:ident { $($arg:ident),* }) => {
        SessionMsg::Outcome(OutcomeMsg::$variant { $($arg),* })
    };
    (@msg $variant:ident { $($arg:ident),* }) => {
        SessionMsg::$variant($($arg),*)
    };
}

impl SessionHandle {
    pub async fn forget(&self, id: u64, nlookup: u64) {
        let ticket = ForgetTicket::acquire(&self.pending_forgets, &self.forget_drained_tx);
        self.inner
            .ask(|reply| SessionMsg::Forget(id, nlookup, ticket, Some(reply)))
            .await
            .or_trace("forget");
    }

    pub fn forget_detached(&self, id: u64, nlookup: u64) {
        let ticket = ForgetTicket::acquire(&self.pending_forgets, &self.forget_drained_tx);
        self.fire(
            SessionMsg::Forget(id, nlookup, ticket, None),
            "forget_detached",
        );
    }

    session_fire! {
        pub fn register_cancel(&self, connection_id: u64, request_id: u64, target: CancelTarget) => RegisterCancel;
        pub fn unregister_cancel(&self, connection_id: u64, request_id: u64) => UnregisterCancel;
        pub fn cancel_request(&self, connection_id: u64, request_id: u64) => CancelRequest;
        pub fn cancel_connection(&self, connection_id: u64) => CancelConnection;
        pub fn push_recall(&self, notice: RecallNotice) => PushRecall;
        pub fn push_removed_name(&self, parent_host: HostIdentity, name: Name, identity: Option<HostIdentity>, silent: bool) => PushRemovedName;
        pub fn push_unnamed(&self, identity: HostIdentity, exclude_parent: Option<HostIdentity>, exclude_name: Option<Name>) => PushUnnamed;
        pub fn rename_given_name(&self, identity: HostIdentity, old_parent: HostIdentity, old_name: Name, new_given: GivenName) => RenameGivenName;
        pub fn record_read(&self, connection_id: u64, request_id: u64, settled: bool) => Outcome::RecordRead;
        pub fn keep_reply(&self, connection_id: u64, request_id: u64, reply_bytes: Arc<[u8]>, is_intr: bool) => Outcome::KeepReply;
    }

    session_ask!(pub async fn wait_connection_ended(&self, caller_connection_id: u64, connection_id: u64) -> Result<(watch::Receiver<bool>, Option<watch::Receiver<bool>>), Errno> => res Outcome::WaitConnectionEnded, Errno::STALE;);
    session_ask!(pub async fn query_outcome(&self, connection_id: u64, request_id: u64) -> Result<RequestOutcome, Errno> => res Outcome::QueryOutcome, Errno::STALE;);
    session_ask!(pub async fn retire_connection(&self, connection_id: u64) => unit Outcome::RetireConnection;);

    session_ask!(pub async fn attach_connection(&self) -> Result<AttachedConnection, Errno> => res AttachConnection, Errno::NOENT;);
    session_ask!(pub async fn detach_connection(&self, connection_id: u64) -> bool => or DetachConnection, true;);
    session_ask!(pub async fn revisit(&self, key: NodeKey, expected: Option<NodeIdentity>, given: Option<GivenName>) -> Option<NodeSnapshot> => flat Revisit;);
    session_ask!(pub async fn revisit_batch(&self, candidates: Vec<RevisitCandidate>) -> Result<Vec<Option<NodeSnapshot>>, Errno> => ok RevisitBatch, Errno::NODEV;);
    session_ask!(pub async fn intern(&self, item: BatchInternItem) -> Result<NodeSnapshot, Errno> => res Intern, Errno::NODEV;);
    session_ask!(pub async fn intern_batch(&self, items: Vec<BatchInternItem>) -> Result<Vec<NodeSnapshot>, Errno> => res InternBatch, Errno::NODEV;);
    session_ask!(pub async fn insert_handle(&self, handle: OpenHandle) -> Result<u64, Errno> => res InsertHandle, Errno::NODEV;);
    session_ask!(pub async fn remove_handle(&self, id: u64) -> Option<OpenHandle> => flat RemoveHandle;);
    session_ask!(pub async fn set_dir_list_fd(&self, id: u64, list_fd: Arc<OwnedFd>) -> Result<(), Errno> => res SetDirListFd, Errno::NODEV;);
    session_ask!(pub async fn subscribe(&self, connection_id: u64, subscription: ShareSubscription, on_queued: oneshot::Receiver<()>) -> Result<(), Errno> => res Subscribe, Errno::NODEV;);
    session_ask!(pub async fn unsubscribe(&self) => unit Unsubscribe;);
    session_ask!(pub async fn teardown(&self, coherence: Option<CoherenceHandle>, locks: Option<LockHandle>) => unit Teardown;);

    pub async fn summary(&self) -> Option<SessionSummary> {
        self.inner.ask(SessionMsg::Summary).await.ok()
    }
}

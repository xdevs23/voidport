// SPDX-License-Identifier: AGPL-3.0-only

mod actor;
mod remote;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use tokio::sync::watch;
use voidport_actor::{
    ActorHandle, ActorRunner, IoPool, IoPoolError, MemoryHandle, Reply, spawn_actor_with_memory,
};
use voidport_control::NamespaceName;
use voidport_host::{
    HostLocator, MetadataError, NodeIdentity, Privileged, PrivilegedBits, RecordHome, RecordMove,
    SidecarMetadataStore, StripReason,
};

use self::actor::MetadataActor;
use self::remote::RemoteMetadataActor;
use crate::data::ResultTraceExt as _;

pub type PrivilegedMap = HashMap<NodeIdentity, PrivilegedBits>;
pub type MetadataFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait MetadataObserver: Send + Sync + 'static {
    fn on_privileged_updated(&self, name: NamespaceName, version: u64, map: Arc<PrivilegedMap>);
}

pub trait RemoteMetadata: Send + Sync + 'static {
    fn subscribe_namespace(
        &self,
        name: NamespaceName,
    ) -> MetadataFuture<'_, Result<(u64, PrivilegedMap), MetadataError>>;

    fn set_privileged(
        &self,
        name: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        bits: PrivilegedBits,
    ) -> MetadataFuture<'_, Result<bool, MetadataError>>;

    fn strip_privileged(
        &self,
        name: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        reason: StripReason,
        guest_mode: u32,
    ) -> MetadataFuture<'_, Result<bool, MetadataError>>;

    fn relocate_privileged(&self, name: NamespaceName, moves: Vec<RecordMove>);
}
pub(super) type SubscribeReply = Reply<Result<watch::Receiver<Arc<PrivilegedMap>>, MetadataError>>;
pub(super) type VersionedSnapshotReply = Reply<Result<(u64, Arc<PrivilegedMap>), MetadataError>>;
pub(super) type OpenOutcome = Result<Result<SidecarMetadataStore, MetadataError>, IoPoolError>;
pub(super) type FlushOutcome =
    Result<(SidecarMetadataStore, Result<(), MetadataError>), IoPoolError>;

#[derive(Clone, Debug)]
pub struct PrivilegedView(Option<Arc<PrivilegedMap>>);

impl PrivilegedView {
    #[must_use]
    pub const fn masked() -> Self {
        Self(None)
    }
    #[must_use]
    pub const fn recorded(map: Arc<PrivilegedMap>) -> Self {
        Self(Some(map))
    }
    #[must_use]
    pub const fn is_masked(&self) -> bool {
        self.0.is_none()
    }
    #[must_use]
    pub fn of(&self, identity: &NodeIdentity) -> Privileged {
        match &self.0 {
            None => Privileged::Masked,
            Some(map) => {
                Privileged::Recorded(map.get(identity).copied().unwrap_or(PrivilegedBits::NONE))
            }
        }
    }
}

pub(super) enum DeferredOp {
    Set(
        NodeIdentity,
        Vec<HostLocator>,
        PrivilegedBits,
        Reply<Result<bool, MetadataError>>,
    ),
    Strip(
        NodeIdentity,
        Vec<HostLocator>,
        StripReason,
        u32,
        Reply<Result<bool, MetadataError>>,
    ),
    Relocate(Vec<RecordMove>),
}

impl DeferredOp {
    pub(super) fn fail_retired(self) {
        match self {
            Self::Set(_, _, _, reply) => reply.send(Err(MetadataError::Retired)),
            Self::Strip(_, _, _, _, reply) => reply.send(Ok(false)),
            Self::Relocate(_) => {}
        }
    }
}

pub(super) enum MetadataMsg {
    EnsureNamespace(NamespaceName, SubscribeReply),
    EnsureNamespaceVersioned(NamespaceName, VersionedSnapshotReply),
    NamespaceOpened(NamespaceName, OpenOutcome),
    RemoteSubscribed(
        NamespaceName,
        u64,
        Result<(u64, PrivilegedMap), MetadataError>,
    ),
    PushUpdate(NamespaceName, u64, PrivilegedMap),
    AttachObserver(Arc<dyn MetadataObserver>),
    RemoveNamespace(NamespaceName, Option<Reply<()>>),
    Op(NamespaceName, DeferredOp),
    FlushOne(NamespaceName),
    FlushFinished(NamespaceName, FlushOutcome),
    FlushAll(Reply<()>),
}

#[derive(Clone, Debug)]
pub struct MetadataHandle {
    inner: ActorHandle<MetadataMsg>,
}

impl MetadataHandle {
    #[must_use]
    pub fn spawn(home: RecordHome, io_pool: IoPool, memory: &MemoryHandle) -> (Self, ActorRunner) {
        let (inner, runner) = spawn_actor_with_memory(MetadataActor::new(home, io_pool), memory);
        (Self { inner }, runner)
    }

    #[must_use]
    pub fn spawn_remote(
        remote: Arc<dyn RemoteMetadata>,
        memory: &MemoryHandle,
    ) -> (Self, ActorRunner) {
        let (inner, runner) = spawn_actor_with_memory(RemoteMetadataActor::new(remote), memory);
        (Self { inner }, runner)
    }

    pub fn attach_observer(&self, observer: Arc<dyn MetadataObserver>) {
        self.inner
            .send(MetadataMsg::AttachObserver(observer))
            .or_trace("attach_observer");
    }

    pub fn push_update(&self, name: NamespaceName, version: u64, map: PrivilegedMap) {
        self.inner
            .send(MetadataMsg::PushUpdate(name, version, map))
            .or_trace("push_update");
    }

    pub async fn subscribe_namespace(
        &self,
        name: NamespaceName,
    ) -> Result<watch::Receiver<Arc<PrivilegedMap>>, MetadataError> {
        self.inner
            .ask(|r| MetadataMsg::EnsureNamespace(name, r))
            .await
            .map_err(|_| MetadataError::Retired)?
    }

    pub async fn subscribe_namespace_versioned(
        &self,
        name: NamespaceName,
    ) -> Result<(u64, Arc<PrivilegedMap>), MetadataError> {
        self.inner
            .ask(|r| MetadataMsg::EnsureNamespaceVersioned(name, r))
            .await
            .map_err(|_| MetadataError::Retired)?
    }

    pub fn remove_namespace(&self, name: NamespaceName) {
        self.inner
            .send(MetadataMsg::RemoveNamespace(name, None))
            .or_trace("remove_namespace");
    }

    pub async fn remove_namespace_and_wait(&self, name: NamespaceName) {
        self.inner
            .ask(|reply| MetadataMsg::RemoveNamespace(name, Some(reply)))
            .await
            .or_trace("remove_namespace_and_wait");
    }

    pub async fn set_privileged(
        &self,
        name: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        bits: PrivilegedBits,
    ) -> Result<bool, MetadataError> {
        self.inner
            .ask(|r| MetadataMsg::Op(name, DeferredOp::Set(identity, locators, bits, r)))
            .await
            .map_err(|_| MetadataError::Retired)?
    }

    pub async fn strip_privileged(
        &self,
        name: NamespaceName,
        identity: NodeIdentity,
        locators: Vec<HostLocator>,
        reason: StripReason,
        guest_mode: u32,
    ) -> Result<bool, MetadataError> {
        self.inner
            .ask(|r| {
                MetadataMsg::Op(
                    name,
                    DeferredOp::Strip(identity, locators, reason, guest_mode, r),
                )
            })
            .await
            .map_err(|_| MetadataError::Retired)?
    }

    pub fn relocate(&self, name: NamespaceName, moves: Vec<RecordMove>) {
        if !moves.is_empty() {
            self.inner
                .send(MetadataMsg::Op(name, DeferredOp::Relocate(moves)))
                .or_trace("relocate");
        }
    }

    pub fn flush_namespace(&self, name: NamespaceName) {
        self.inner
            .send(MetadataMsg::FlushOne(name))
            .or_trace("flush_namespace");
    }

    pub async fn flush_all(&self) {
        self.inner
            .ask(MetadataMsg::FlushAll)
            .await
            .or_trace("flush_all");
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

mod actor;

use std::collections::HashMap;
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
use crate::data::ResultTraceExt as _;

pub type PrivilegedMap = HashMap<NodeIdentity, PrivilegedBits>;
pub(super) type SubscribeReply = Reply<Result<watch::Receiver<Arc<PrivilegedMap>>, MetadataError>>;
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
    NamespaceOpened(NamespaceName, OpenOutcome),
    RemoveNamespace(NamespaceName),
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

    pub async fn subscribe_namespace(
        &self,
        name: NamespaceName,
    ) -> Result<watch::Receiver<Arc<PrivilegedMap>>, MetadataError> {
        self.inner
            .ask(|r| MetadataMsg::EnsureNamespace(name, r))
            .await
            .map_err(|_| MetadataError::Retired)?
    }

    pub fn remove_namespace(&self, name: NamespaceName) {
        self.inner
            .send(MetadataMsg::RemoveNamespace(name))
            .or_trace("remove_namespace");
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

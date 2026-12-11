// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use tokio::sync::{oneshot, watch};
use voidport_actor::{
    ActorHandle, ActorJoinError, ActorRunner, IoPool, MemoryHandle, spawn_actor,
    spawn_actor_with_memory,
};
use voidport_host::{HostIdentity, LeaseKind};
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::actor::CoherenceActor;
use crate::breaks::BreakBridge;
use crate::msg::{AcquireDelegationReq, CoherenceMsg, DelegationReply};
use crate::types::{
    ChannelId, CoherenceConfig, CoherenceError, CoherenceStats, Coverage, CutGuard, DaxMapRequest,
    DaxWindowBackend, DelegationGrant, DelegationGrantRequest, Delivery, DirectMode, Holding,
    IoGuard, LeaseSnapshot, LookupDelegationRequest, NoticeSink, OpenFileRequest, OpenedFile,
    OwnChangeGuard, OwnDirWriteGuard, PeerCoherence, ServerWriteGuard, SessionId,
};

#[derive(Clone, Debug)]
pub struct CoherenceHandle {
    inner: ActorHandle<CoherenceMsg>,
    mapped_files: watch::Receiver<Arc<HashSet<HostIdentity>>>,
}

macro_rules! ask {
    ($vis:vis async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty => ok $build:expr) => {
        $vis async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, CoherenceError> {
            Ok(self.inner.ask($build).await?)
        }
    };
    ($vis:vis async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty => res $build:expr) => {
        $vis async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, CoherenceError> {
            self.inner.ask($build).await?
        }
    };
    ($vis:vis async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty => slot $build:expr) => {
        $vis async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, CoherenceError> {
            self.inner.ask($build).await??.resolve().await
        }
    };
}

impl CoherenceHandle {
    #[must_use]
    pub fn mapped_files(&self) -> watch::Receiver<Arc<HashSet<HostIdentity>>> {
        self.mapped_files.clone()
    }

    fn fire(&self, msg: CoherenceMsg, label: &'static str) {
        if self.inner.send(msg).is_err() {
            tracing::trace!("coherence actor stopped before {label}");
        }
    }

    pub fn attach_peer_coherence(&self, peer: Arc<dyn PeerCoherence>) {
        self.fire(
            CoherenceMsg::SetPeerCoherence(peer),
            "attach_peer_coherence",
        );
    }

    pub fn mark_open_used(&self, session: SessionId, identity: HostIdentity, epoch: u64) {
        self.fire(
            CoherenceMsg::MarkOpenUsed((session, identity), epoch),
            "mark_open_used",
        );
    }

    pub fn give_way_external(&self, file: HostIdentity, kind: LeaseKind) {
        self.fire(
            CoherenceMsg::GiveWayExternal(file, kind),
            "give_way_external",
        );
    }

    ask!(pub async fn subscribe(&self, session: SessionId) -> () => res |r| CoherenceMsg::Subscribe(session, r));
    ask!(pub async fn unsubscribe(&self, session: SessionId) -> () => ok |r| CoherenceMsg::Unsubscribe(session, r));
    ask!(pub async fn renew_window(&self, session: SessionId) -> Option<Window> => res |r| CoherenceMsg::RenewWindow(session, r));
    ask!(pub async fn grant_window(&self, session: SessionId, window: Option<Window>) -> Option<Window> => res |r| CoherenceMsg::GrantWindow(session, window, r));
    ask!(pub async fn relinquish(&self, session: SessionId) -> () => res |r| CoherenceMsg::RelinquishSession(session, r));
    ask!(pub async fn recalled(&self, session: SessionId, recall_id: u64) -> () => ok |r| CoherenceMsg::AcknowledgeRecall(session, recall_id, r));
    ask!(pub async fn session_disconnected(&self, session: SessionId) -> () => ok |r| CoherenceMsg::SessionDisconnected(session, r));
    ask!(pub async fn channel_disconnected(&self, channel: ChannelId) -> () => ok |r| CoherenceMsg::ChannelDisconnected(channel, r));
    ask!(pub async fn open_file(&self, req: OpenFileRequest) -> OpenedFile => res |r| CoherenceMsg::OpenFile(req, r));
    ask!(pub async fn acquire_io(&self, session: SessionId, identity: HostIdentity, handle_cached: bool, for_page_fill: bool, direct: DirectMode) -> IoGuard => res |r| CoherenceMsg::AcquireIo((session, identity), handle_cached, for_page_fill, direct, r));
    ask!(pub async fn try_acquire_io(&self, session: SessionId, identity: HostIdentity, handle_cached: bool, for_page_fill: bool, direct: DirectMode) -> Option<IoGuard> => res |r| CoherenceMsg::TryAcquireIo((session, identity), handle_cached, for_page_fill, direct, r));
    ask!(pub async fn acquire_lock_fd(&self, session: SessionId, identity: HostIdentity) -> IoGuard => res |r| CoherenceMsg::AcquireLockFd((session, identity), r));
    ask!(pub async fn close_handle(&self, session: SessionId, identity: HostIdentity, handle_cached: bool) -> () => ok |r| CoherenceMsg::CloseHandle((session, identity), handle_cached, r));
    ask!(pub async fn retire_immutable_lease(&self, session: SessionId, identity: HostIdentity) -> () => ok |r| CoherenceMsg::RetireImmutableLease((session, identity), r));
    ask!(pub async fn acquire_delegation(&self, session: SessionId, identity: HostIdentity, node_id: u64, coverage: Coverage, pinned: Arc<OwnedFd>, parent: Option<HostIdentity>) -> Option<Holding> => ok |reply| CoherenceMsg::AcquireDelegation(AcquireDelegationReq { key: (session, identity), node_id, coverage, pinned, parent_id: parent, reply: DelegationReply::Holding(reply) }));
    ask!(pub async fn acquire_and_record_delegation(&self, req: DelegationGrantRequest) -> bool => ok |reply| CoherenceMsg::AcquireDelegation(AcquireDelegationReq { key: (req.session, req.identity), node_id: req.node_id, coverage: req.coverage, pinned: req.pinned, parent_id: req.parent, reply: DelegationReply::Record { grant: req.grant, require_no_atime: req.require_no_atime, reply } }));
    ask!(pub async fn acquire_and_record_lookup_grants(&self, req: LookupDelegationRequest) -> Grants => ok |reply| CoherenceMsg::AcquireDelegation(AcquireDelegationReq { key: (req.session, req.child_identity), node_id: req.child_node_id, coverage: req.child_coverage, pinned: req.child_pinned, parent_id: req.parent.map(|(id, _)| id), reply: DelegationReply::Lookup { parent: req.parent, child_is_directory: req.child_is_directory, child_attributes: req.child_attributes, reply } }));
    ask!(pub async fn record_delegation_grant(&self, session: SessionId, identity: HostIdentity, holding: Holding, grant: DelegationGrant) -> bool => ok |r| CoherenceMsg::RecordDelegationGrant((session, identity), holding, grant, r));
    ask!(pub async fn give_way_to_own_change(&self, session: SessionId, identity: HostIdentity) -> OwnChangeGuard => slot |r| CoherenceMsg::GiveWayToOwnChange((session, identity), r));
    ask!(pub async fn give_way_to_own_change_self_invalidated(&self, session: SessionId, identity: HostIdentity) -> OwnChangeGuard => slot |r| CoherenceMsg::GiveWayToOwnChangeSelfInvalidated((session, identity), r));
    ask!(pub async fn retire_delegation(&self, session: SessionId, identity: HostIdentity) -> () => ok |r| CoherenceMsg::RetireDelegation((session, identity), r));
    ask!(pub async fn recall_node(&self, session: SessionId, node_id: u64, covers: Grants) -> () => ok |r| CoherenceMsg::RecallNode(session, node_id, covers, r));
    ask!(pub async fn begin_server_write(&self, identity: HostIdentity) -> ServerWriteGuard => slot |r| CoherenceMsg::BeginServerWrite(identity, r));

    pub async fn begin_own_dir_write(
        &self,
        session: SessionId,
        parent: HostIdentity,
        victim: Option<(HostIdentity, bool)>,
    ) -> Result<OwnDirWriteGuard, CoherenceError> {
        let (p_own, p_write, v_own) = self
            .inner
            .ask(|r| CoherenceMsg::BeginOwnDirWrite(session, parent, victim, r))
            .await??;
        let (parent_own, parent_write, victim_own) =
            tokio::try_join!(p_own.resolve(), p_write.resolve(), async {
                match v_own {
                    Some(slot) => slot.resolve().await.map(Some),
                    None => Ok(None),
                }
            })?;
        Ok(OwnDirWriteGuard {
            parent_own,
            parent_write,
            victim_own,
        })
    }
    ask!(pub async fn map_window(&self, req: DaxMapRequest) -> () => res |r| CoherenceMsg::MapWindow(req, r));
    ask!(pub async fn unmap_window(&self, session: SessionId, channel: ChannelId, window_offset: u64, len: u64) -> () => res |r| CoherenceMsg::UnmapWindow(session, (channel, window_offset), len, r));
    ask!(pub async fn begin_cut(&self, file: HostIdentity, new_size: u64) -> CutGuard => res |r| CoherenceMsg::BeginCut(file, new_size, r));
    ask!(pub async fn evict_idle_leases(&self, count: usize) -> usize => ok |r| CoherenceMsg::EvictIdleLeases(count, r));
    ask!(pub async fn recall_all_for_stop(&self) -> () => ok CoherenceMsg::RecallAllForStop);
    ask!(pub async fn delivery(&self, session: SessionId) -> Delivery => ok |r| CoherenceMsg::DeliveryOf(session, r));
    ask!(pub async fn lease_snapshot(&self, session: SessionId, identity: HostIdentity) -> LeaseSnapshot => ok |r| CoherenceMsg::LeaseSnapshot((session, identity), r));
    ask!(pub async fn stats(&self) -> CoherenceStats => ok CoherenceMsg::Stats);
}

#[derive(Debug)]
pub struct CoherenceRunner {
    runner: ActorRunner,
    bridge: Option<BreakBridge>,
    owned_pool: Option<IoPool>,
}

impl CoherenceRunner {
    pub async fn stop(mut self) -> Result<(), ActorJoinError> {
        let res = self.runner.stop().await;
        if let Some(mut bridge) = self.bridge.take()
            && tokio::task::spawn_blocking(move || bridge.stop_blocking())
                .await
                .is_err()
        {
            tracing::error!("coherence break bridge join task failed");
        }
        if let Some(pool) = self.owned_pool.take() {
            pool.close().await;
        }
        res
    }
}

pub fn spawn_coherence_actor<N: NoticeSink, D: DaxWindowBackend>(
    sink: Arc<N>,
    dax_backend: Arc<D>,
    config: CoherenceConfig,
) -> io::Result<(CoherenceHandle, CoherenceRunner)> {
    spawn_inner(None, sink, dax_backend, config, None)
}

pub fn spawn_coherence_actor_with_memory<N: NoticeSink, D: DaxWindowBackend>(
    sink: Arc<N>,
    dax_backend: Arc<D>,
    config: CoherenceConfig,
    memory: &MemoryHandle,
) -> io::Result<(CoherenceHandle, CoherenceRunner)> {
    spawn_inner(None, sink, dax_backend, config, Some(memory))
}

pub fn spawn_coherence_actor_with_pool<N: NoticeSink, D: DaxWindowBackend>(
    io_pool: IoPool,
    sink: Arc<N>,
    dax_backend: Arc<D>,
    config: CoherenceConfig,
    memory: Option<&MemoryHandle>,
) -> io::Result<(CoherenceHandle, CoherenceRunner)> {
    spawn_inner(Some(io_pool), sink, dax_backend, config, memory)
}

fn spawn_inner<N: NoticeSink, D: DaxWindowBackend>(
    shared_pool: Option<IoPool>,
    sink: Arc<N>,
    dax_backend: Arc<D>,
    config: CoherenceConfig,
    memory: Option<&MemoryHandle>,
) -> io::Result<(CoherenceHandle, CoherenceRunner)> {
    let (io_pool, owned_pool) = if let Some(pool) = shared_pool {
        (pool, None)
    } else {
        let pool = IoPool::new()?;
        (pool.clone(), Some(pool))
    };
    let (actor_tx, actor_rx) = oneshot::channel();
    let bridge = BreakBridge::start(actor_rx)?;
    let (mapped_tx, mapped_files) = watch::channel(Arc::new(HashSet::new()));
    let actor = CoherenceActor::new(sink, dax_backend, io_pool, config, mapped_tx);
    let (handle, runner) = match memory {
        Some(mem) => spawn_actor_with_memory(actor, mem),
        None => spawn_actor(actor),
    };
    if actor_tx.send(handle.downgrade()).is_err() {
        tracing::error!("coherence break bridge exited before receiving actor handle");
    }
    Ok((
        CoherenceHandle {
            inner: handle,
            mapped_files,
        },
        CoherenceRunner {
            runner,
            bridge: Some(bridge),
            owned_pool,
        },
    ))
}

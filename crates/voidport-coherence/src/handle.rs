// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use voidport_actor::{
    ActorError, ActorHandle, ActorJoinError, ActorRunner, IoPool, MemoryHandle, Reply,
    WeakActorHandle, spawn_actor, spawn_actor_with_memory, with_fair_key,
};
use voidport_host::{HostIdentity, LeaseKind};
use voidport_proto::ops::recall::Grants;
use voidport_session::Window;

use crate::actor::{CoherenceActor, ShardWiring};
use crate::breaks::BreakBridge;
use crate::dax::{host_page_size, validate_dax_range};
use crate::delegation::OwnChangeWait;
use crate::msg::{AcquireDelegationReq, CoherenceMsg, DelegationReply, EvictCounts};
use crate::shard::{
    CoherenceCoordActor, CoordMsg, UnmapLookup, default_shard_count, recall_shard_index, route_u64,
    shard_index,
};
use crate::types::{
    AttrGrantPolicy, BreakTimeReader, ChannelId, CoherenceConfig, CoherenceError, CoherenceStats,
    Coverage, CutGuard, DaxMapRequest, DaxWindowBackend, DelegationGrant, DelegationGrantRequest,
    Delivery, DirectMode, Holding, IdleLeaseKind, IoGuard, LeaseSnapshot, LookupDelegationRequest,
    NoticeSink, OpenFileRequest, OpenedFile, OwnChangeGuard, OwnDirWriteGuard, PeerCoherence,
    ServerWriteGuard, SessionId,
};

#[derive(Clone)]
pub struct CoherenceHandle {
    shards: Arc<[ActorHandle<CoherenceMsg>]>,
    shard_count: NonZeroUsize,
    coord: ActorHandle<CoordMsg>,
    io_pool: IoPool,
    break_time_reader: BreakTimeReader,
    mapped_files: watch::Receiver<Arc<HashSet<HostIdentity>>>,
    page_size: u64,
}

impl fmt::Debug for CoherenceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoherenceHandle")
            .field("shards", &self.shards.len())
            .finish_non_exhaustive()
    }
}

struct ParentAcquireGuard {
    shard: ActorHandle<CoherenceMsg>,
    parent: HostIdentity,
    expected_gen: u64,
    armed: bool,
}

impl ParentAcquireGuard {
    fn new(shard: ActorHandle<CoherenceMsg>, parent: HostIdentity, expected_gen: u64) -> Self {
        Self {
            shard,
            parent,
            expected_gen,
            armed: true,
        }
    }

    async fn finish(
        mut self,
        lookup_record: Option<(SessionId, Holding, DelegationGrant)>,
    ) -> Result<(bool, bool), CoherenceError> {
        self.armed = false;
        let (parent, expected_gen) = (self.parent, self.expected_gen);
        Ok(self
            .shard
            .ask(|reply| CoherenceMsg::EndParentAcquire {
                parent,
                expected_gen,
                lookup_record,
                reply,
            })
            .await?)
    }
}

impl Drop for ParentAcquireGuard {
    fn drop(&mut self) {
        if self.armed
            && self
                .shard
                .send(CoherenceMsg::AbortParentAcquire(self.parent))
                .is_err()
        {
            tracing::trace!("coherence shard stopped before aborting parent acquire watcher");
        }
    }
}

async fn ask_all_indexed<R, F>(
    shards: &[ActorHandle<CoherenceMsg>],
    build: F,
) -> Result<Vec<(usize, R)>, CoherenceError>
where
    R: Send + 'static,
    F: Fn(Reply<R>) -> CoherenceMsg + Copy + Send + 'static,
{
    if let [only] = shards {
        return Ok(vec![(0, only.ask(build).await?)]);
    }
    let mut set = JoinSet::new();
    for (idx, shard) in shards.iter().enumerate() {
        let shard = shard.clone();
        drop(set.spawn(async move { shard.ask(build).await.map(|val| (idx, val)) }));
    }
    let mut results = Vec::with_capacity(shards.len());
    while let Some(joined) = set.join_next().await {
        let pair = joined.map_err(|_| CoherenceError::Actor(ActorError::Stopped))??;
        results.push(pair);
    }
    Ok(results)
}

async fn ask_all<R, F>(
    shards: &[ActorHandle<CoherenceMsg>],
    build: F,
) -> Result<Vec<R>, CoherenceError>
where
    R: Send + 'static,
    F: Fn(Reply<R>) -> CoherenceMsg + Copy + Send + 'static,
{
    Ok(ask_all_indexed(shards, build)
        .await?
        .into_iter()
        .map(|(_, val)| val)
        .collect())
}

async fn ask_all_res<T, F>(
    shards: &[ActorHandle<CoherenceMsg>],
    build: F,
) -> Result<Vec<T>, CoherenceError>
where
    T: Send + 'static,
    F: Fn(Reply<Result<T, CoherenceError>>) -> CoherenceMsg + Copy + Send + 'static,
{
    let raw = ask_all(shards, build).await?;
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        out.push(item?);
    }
    Ok(out)
}

macro_rules! ask_shard {
    ($vis:vis async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty, $id:expr => ok $build:expr) => {
        $vis async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, CoherenceError> {
            Ok(self.shard($id).ask($build).await?)
        }
    };
    ($vis:vis async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty, $id:expr => res $build:expr) => {
        $vis async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, CoherenceError> {
            self.shard($id).ask($build).await?
        }
    };
    ($vis:vis async fn $name:ident(&self $(, $arg:ident : $ty:ty)*) -> $ret:ty, $id:expr => slot $build:expr) => {
        $vis async fn $name(&self $(, $arg: $ty)*) -> Result<$ret, CoherenceError> {
            self.shard($id).ask($build).await??.resolve().await
        }
    };
}

impl CoherenceHandle {
    #[must_use]
    pub fn mapped_files(&self) -> watch::Receiver<Arc<HashSet<HostIdentity>>> {
        self.mapped_files.clone()
    }

    fn shard_idx(&self, identity: HostIdentity) -> usize {
        shard_index(identity, self.shard_count)
    }

    fn shard(&self, identity: HostIdentity) -> &ActorHandle<CoherenceMsg> {
        &self.shards[self.shard_idx(identity)]
    }

    fn fire_to(shard: &ActorHandle<CoherenceMsg>, msg: CoherenceMsg, label: &'static str) {
        if shard.send(msg).is_err() {
            tracing::trace!("coherence actor stopped before {label}");
        }
    }

    async fn prepare_session_all(
        &self,
        session: SessionId,
        reject_stopping: bool,
    ) -> Result<(), CoherenceError> {
        drop(
            ask_all_res(&self.shards, move |reply| CoherenceMsg::PrepareSession {
                session,
                reject_stopping,
                reply,
            })
            .await?,
        );
        Ok(())
    }

    pub fn attach_peer_coherence(&self, peer: Arc<dyn PeerCoherence>) {
        if let Some((last, rest)) = self.shards.split_last() {
            for shard in rest {
                Self::fire_to(
                    shard,
                    CoherenceMsg::SetPeerCoherence(Arc::clone(&peer)),
                    "attach_peer_coherence",
                );
            }
            Self::fire_to(
                last,
                CoherenceMsg::SetPeerCoherence(peer),
                "attach_peer_coherence",
            );
        }
    }

    pub fn mark_open_used(&self, session: SessionId, identity: HostIdentity, epoch: u64) {
        Self::fire_to(
            self.shard(identity),
            CoherenceMsg::MarkOpenUsed((session, identity), epoch),
            "mark_open_used",
        );
    }

    pub fn give_way_external(&self, file: HostIdentity, kind: LeaseKind) {
        Self::fire_to(
            self.shard(file),
            CoherenceMsg::GiveWayExternal(file, kind),
            "give_way_external",
        );
    }

    pub async fn subscribe(&self, session: SessionId) -> Result<(), CoherenceError> {
        self.prepare_session_all(session, true).await?;
        let lapse_epoch = self
            .coord
            .ask(|reply| CoordMsg::ClearSessionLapsed {
                session,
                only_if_lapsed: false,
                reply,
            })
            .await?;
        let outcomes = ask_all_indexed(&self.shards, move |reply| CoherenceMsg::Subscribe {
            session,
            lapse_epoch,
            reply,
        })
        .await?;
        let first_err = outcomes.iter().find_map(|(_, res)| res.err());
        if let Some(err) = first_err {
            let mut rollback = JoinSet::new();
            for (idx, res) in outcomes {
                if res.is_ok() {
                    let shard = self.shards[idx].clone();
                    drop(rollback.spawn(async move {
                        if let Err(unsub_err) =
                            shard.ask(|r| CoherenceMsg::Unsubscribe(session, r)).await
                        {
                            tracing::trace!(%unsub_err, "rollback unsubscribe skipped");
                        }
                    }));
                }
            }
            while let Some(res) = rollback.join_next().await {
                if let Err(join_err) = res {
                    tracing::error!(error = %join_err, "subscribe rollback task failed");
                }
            }
            return Err(err);
        }
        Ok(())
    }

    pub async fn unsubscribe(&self, session: SessionId) -> Result<(), CoherenceError> {
        drop(ask_all(&self.shards, move |r| CoherenceMsg::Unsubscribe(session, r)).await?);
        Ok(())
    }

    pub async fn renew_window(&self, session: SessionId) -> Result<Option<Window>, CoherenceError> {
        let window = loop {
            if self.coord.ask(CoordMsg::IsStopping).await? {
                return Err(CoherenceError::Stopping);
            }
            let reader = Arc::clone(&self.break_time_reader);
            match with_fair_key(session.fair_key(), self.io_pool.spawn(move || reader())).await {
                Ok(Ok(dur)) => break Window::of(dur),
                Ok(Err(err)) if err.raw_os_error() == Some(Errno::MFILE.raw_os_error()) => {
                    let evicted = self.evict_idle_counts(1).await?;
                    if evicted.closed == 0 {
                        break None;
                    }
                }
                _ => break None,
            }
        };
        self.grant_window(session, window).await
    }

    pub async fn grant_window(
        &self,
        session: SessionId,
        window: Option<Window>,
    ) -> Result<Option<Window>, CoherenceError> {
        self.prepare_session_all(session, true).await?;
        let outcomes = ask_all_indexed(&self.shards, move |r| {
            CoherenceMsg::GrantWindow(session, window, r)
        })
        .await?;
        let first_err = outcomes.iter().find_map(|(_, res)| res.err());
        if let Some(err) = first_err {
            let mut rollback = JoinSet::new();
            for (idx, res) in outcomes {
                if let Ok((_, prev_grant)) = res {
                    let shard = self.shards[idx].clone();
                    drop(rollback.spawn(async move {
                        if let Err(restore_err) = shard
                            .ask(|r| CoherenceMsg::RestoreWindowGrant(session, prev_grant, r))
                            .await
                        {
                            tracing::trace!(%restore_err, "rollback window grant skipped");
                        }
                    }));
                }
            }
            while let Some(res) = rollback.join_next().await {
                if let Err(join_err) = res {
                    tracing::error!(error = %join_err, "grant_window rollback task failed");
                }
            }
            return Err(err);
        }
        let mut granted: Option<Window> = None;
        let mut all_some = true;
        for (_, res) in outcomes {
            let (win, _) = res?;
            if let Some(w) = win {
                if granted.is_none() {
                    granted = Some(w);
                }
            } else {
                all_some = false;
            }
        }
        Ok(if all_some { granted } else { None })
    }

    pub async fn relinquish(&self, session: SessionId) -> Result<(), CoherenceError> {
        self.prepare_session_all(session, false).await?;
        drop(
            ask_all_res(&self.shards, move |r| {
                CoherenceMsg::RelinquishSession(session, r)
            })
            .await?,
        );
        Ok(())
    }

    pub async fn recalled(&self, session: SessionId, recall_id: u64) -> Result<(), CoherenceError> {
        let idx = recall_shard_index(recall_id, self.shard_count);
        self.shards[idx]
            .ask(|r| CoherenceMsg::AcknowledgeRecall(session, recall_id, r))
            .await?;
        if let Some(epoch) = self
            .coord
            .ask(|reply| CoordMsg::ClearSessionLapsed {
                session,
                only_if_lapsed: true,
                reply,
            })
            .await?
        {
            drop(
                ask_all(&self.shards, move |r| CoherenceMsg::SyncSessionLapsed {
                    session,
                    epoch,
                    lapsed: false,
                    reply: Some(r),
                })
                .await?,
            );
        }
        Ok(())
    }

    pub async fn session_disconnected(&self, session: SessionId) -> Result<(), CoherenceError> {
        if self.coord.send(CoordMsg::ClearSession(session)).is_err() {
            tracing::trace!("coherence coordinator stopped before session disconnect clear");
        }
        drop(
            ask_all(&self.shards, move |r| {
                CoherenceMsg::SessionDisconnected(session, r)
            })
            .await?,
        );
        Ok(())
    }

    pub async fn channel_disconnected(&self, channel: ChannelId) -> Result<(), CoherenceError> {
        drop(
            ask_all(&self.shards, move |r| {
                CoherenceMsg::ChannelDisconnected(channel, r)
            })
            .await?,
        );
        Ok(())
    }

    ask_shard!(pub async fn open_file(&self, req: OpenFileRequest) -> OpenedFile, req.identity => res |r| CoherenceMsg::OpenFile(req, r));
    ask_shard!(pub async fn acquire_io(&self, session: SessionId, identity: HostIdentity, handle_cached: bool, for_page_fill: bool, direct: DirectMode) -> IoGuard, identity => res |r| CoherenceMsg::AcquireIo((session, identity), handle_cached, for_page_fill, direct, r));
    ask_shard!(pub async fn try_acquire_io(&self, session: SessionId, identity: HostIdentity, handle_cached: bool, for_page_fill: bool, direct: DirectMode) -> Option<IoGuard>, identity => res |r| CoherenceMsg::TryAcquireIo((session, identity), handle_cached, for_page_fill, direct, r));
    ask_shard!(pub async fn acquire_lock_fd(&self, session: SessionId, identity: HostIdentity) -> IoGuard, identity => res |r| CoherenceMsg::AcquireLockFd((session, identity), r));
    ask_shard!(pub async fn close_handle(&self, session: SessionId, identity: HostIdentity, handle_cached: bool) -> (), identity => ok |r| CoherenceMsg::CloseHandle((session, identity), handle_cached, r));
    ask_shard!(pub async fn retire_immutable_lease(&self, session: SessionId, identity: HostIdentity) -> (), identity => ok |r| CoherenceMsg::RetireImmutableLease((session, identity), r));

    async fn begin_parent_acquire(
        &self,
        parent: HostIdentity,
        lookup_check: Option<(SessionId, Holding)>,
    ) -> Result<Option<(ParentAcquireGuard, bool)>, CoherenceError> {
        let parent_shard = self.shard(parent).clone();
        let started = parent_shard
            .ask(|reply| CoherenceMsg::BeginParentAcquire {
                parent,
                lookup_check,
                reply,
            })
            .await?;
        Ok(started.map(|(expected_gen, held)| {
            (
                ParentAcquireGuard::new(parent_shard, parent, expected_gen),
                held,
            )
        }))
    }

    fn rollback_child_delegation(&self, session: SessionId, child: HostIdentity, holding: Holding) {
        Self::fire_to(
            self.shard(child),
            CoherenceMsg::RollbackUngrantedDelegation((session, child), holding),
            "rollback_child_delegation",
        );
    }

    pub async fn acquire_delegation(
        &self,
        session: SessionId,
        identity: HostIdentity,
        node_id: u64,
        coverage: Coverage,
        pinned: Arc<OwnedFd>,
        parent: Option<HostIdentity>,
    ) -> Result<Option<Holding>, CoherenceError> {
        let cross_parent = parent.filter(|&p| self.shard_idx(p) != self.shard_idx(identity));
        let Some(parent_id) = cross_parent else {
            return Ok(self
                .shard(identity)
                .ask(|reply| {
                    CoherenceMsg::AcquireDelegation(AcquireDelegationReq {
                        key: (session, identity),
                        node_id,
                        coverage,
                        pinned,
                        parent_id: parent,
                        reply: DelegationReply::Holding(reply),
                    })
                })
                .await?);
        };
        let Some((guard, _)) = self.begin_parent_acquire(parent_id, None).await? else {
            return Ok(None);
        };
        let acquired = self
            .shard(identity)
            .ask(|reply| {
                CoherenceMsg::AcquireDelegation(AcquireDelegationReq {
                    key: (session, identity),
                    node_id,
                    coverage,
                    pinned,
                    parent_id: None,
                    reply: DelegationReply::Holding(reply),
                })
            })
            .await?;
        let (valid, _) = guard.finish(None).await?;
        match acquired {
            Some(holding) if valid => Ok(Some(holding)),
            Some(holding) => {
                self.rollback_child_delegation(session, identity, holding);
                Ok(None)
            }
            None => Ok(None),
        }
    }

    pub async fn acquire_and_record_delegation(
        &self,
        req: DelegationGrantRequest,
    ) -> Result<bool, CoherenceError> {
        let cross_parent = req
            .parent
            .filter(|&p| self.shard_idx(p) != self.shard_idx(req.identity));
        let Some(parent_id) = cross_parent else {
            return Ok(self
                .shard(req.identity)
                .ask(|reply| {
                    CoherenceMsg::AcquireDelegation(AcquireDelegationReq {
                        key: (req.session, req.identity),
                        node_id: req.node_id,
                        coverage: req.coverage,
                        pinned: req.pinned,
                        parent_id: req.parent,
                        reply: DelegationReply::Record {
                            grant: req.grant,
                            require_no_atime: req.require_no_atime,
                            reply,
                        },
                    })
                })
                .await?);
        };
        let Some((guard, _)) = self.begin_parent_acquire(parent_id, None).await? else {
            return Ok(false);
        };
        let acquired = self
            .shard(req.identity)
            .ask(|reply| {
                CoherenceMsg::AcquireDelegation(AcquireDelegationReq {
                    key: (req.session, req.identity),
                    node_id: req.node_id,
                    coverage: req.coverage,
                    pinned: req.pinned,
                    parent_id: None,
                    reply: DelegationReply::HoldingWithNoAtime(reply),
                })
            })
            .await?;
        let (valid, _) = guard.finish(None).await?;
        let Some((holding, no_atime)) = acquired else {
            return Ok(false);
        };
        if !valid {
            self.rollback_child_delegation(req.session, req.identity, holding);
            return Ok(false);
        }
        if req.require_no_atime && !no_atime {
            return Ok(false);
        }
        self.record_delegation_grant(req.session, req.identity, holding, req.grant)
            .await
    }

    pub async fn acquire_and_record_lookup_grants(
        &self,
        req: LookupDelegationRequest,
    ) -> Result<Grants, CoherenceError> {
        let child_shard = self.shard_idx(req.child_identity);
        let cross_shard_parent = req
            .parent
            .filter(|&(parent_id, _)| self.shard_idx(parent_id) != child_shard);
        let Some((parent_id, parent_holding)) = cross_shard_parent else {
            return Ok(self.shards[child_shard]
                .ask(|reply| {
                    CoherenceMsg::AcquireDelegation(AcquireDelegationReq {
                        key: (req.session, req.child_identity),
                        node_id: req.child_node_id,
                        coverage: req.child_coverage,
                        pinned: req.child_pinned,
                        parent_id: req.parent.map(|(id, _)| id),
                        reply: DelegationReply::Lookup {
                            parent: req.parent,
                            child_is_directory: req.child_is_directory,
                            child_attributes: req.child_attributes,
                            reply,
                        },
                    })
                })
                .await?);
        };
        let Some((guard, parent_held)) = self
            .begin_parent_acquire(parent_id, Some((req.session, parent_holding)))
            .await?
        else {
            return Ok(Grants::NONE);
        };
        if req.child_attributes == AttrGrantPolicy::Never && !parent_held {
            drop(guard);
            return Ok(Grants::NONE);
        }
        let acquired = self.shards[child_shard]
            .ask(|reply| {
                CoherenceMsg::AcquireDelegation(AcquireDelegationReq {
                    key: (req.session, req.child_identity),
                    node_id: req.child_node_id,
                    coverage: req.child_coverage,
                    pinned: req.child_pinned,
                    parent_id: None,
                    reply: DelegationReply::LookupChild(reply),
                })
            })
            .await?;
        let Some((child_holding, child_no_atime)) = acquired else {
            drop(guard);
            return Ok(Grants::NONE);
        };
        let entry_grant = DelegationGrant::EntryName {
            of_a_directory: req.child_is_directory,
        };
        let (valid, parent_recorded) = guard
            .finish(Some((req.session, parent_holding, entry_grant)))
            .await?;
        if !valid {
            self.rollback_child_delegation(req.session, req.child_identity, child_holding);
            return Ok(Grants::NONE);
        }
        let mut grants = Grants::NONE;
        if parent_recorded
            && self
                .record_delegation_grant(
                    req.session,
                    req.child_identity,
                    child_holding,
                    DelegationGrant::OwnName,
                )
                .await?
        {
            grants |= Grants::NAMES;
        }
        if req.child_attributes.allows(child_no_atime)
            && self
                .record_delegation_grant(
                    req.session,
                    req.child_identity,
                    child_holding,
                    DelegationGrant::Attributes,
                )
                .await?
        {
            grants |= Grants::ATTRIBUTES;
        }
        Ok(grants)
    }

    ask_shard!(pub async fn record_delegation_grant(&self, session: SessionId, identity: HostIdentity, holding: Holding, grant: DelegationGrant) -> bool, identity => ok |r| CoherenceMsg::RecordDelegationGrant((session, identity), holding, grant, r));
    ask_shard!(pub async fn give_way_to_own_change(&self, session: SessionId, identity: HostIdentity) -> OwnChangeGuard, identity => slot |r| CoherenceMsg::StartOwnChange((session, identity), OwnChangeWait::SelfBusy, r));
    ask_shard!(pub async fn give_way_to_own_change_self_invalidated(&self, session: SessionId, identity: HostIdentity) -> OwnChangeGuard, identity => slot |r| CoherenceMsg::StartOwnChange((session, identity), OwnChangeWait::AllBusy, r));
    ask_shard!(pub async fn retire_delegation(&self, session: SessionId, identity: HostIdentity) -> (), identity => ok |r| CoherenceMsg::RetireDelegation((session, identity), r));

    pub async fn recall_node(
        &self,
        session: SessionId,
        node_id: u64,
        covers: Grants,
    ) -> Result<(), CoherenceError> {
        let idx = route_u64(node_id, self.shard_count);
        Ok(self.shards[idx]
            .ask(|r| CoherenceMsg::RecallNode(session, node_id, covers, r))
            .await?)
    }

    ask_shard!(pub async fn begin_server_write(&self, identity: HostIdentity) -> ServerWriteGuard, identity => slot |r| CoherenceMsg::BeginServerWrite(identity, r));

    pub async fn begin_own_dir_write(
        &self,
        session: SessionId,
        parent: HostIdentity,
        victim: Option<(HostIdentity, bool)>,
    ) -> Result<OwnDirWriteGuard, CoherenceError> {
        let parent_idx = self.shard_idx(parent);
        if let Some((victim_id, wait_for_undeleg)) = victim
            && self.shard_idx(victim_id) != parent_idx
        {
            let victim_wait = if wait_for_undeleg {
                OwnChangeWait::AllBusy
            } else {
                OwnChangeWait::AllLive
            };
            let ((p_own, p_write, _), v_own) = tokio::try_join!(
                async {
                    self.shards[parent_idx]
                        .ask(|r| CoherenceMsg::BeginOwnDirWrite(session, parent, None, r))
                        .await?
                },
                async {
                    self.shard(victim_id)
                        .ask(|r| CoherenceMsg::StartOwnChange((session, victim_id), victim_wait, r))
                        .await?
                }
            )?;
            let (parent_own, parent_write, victim_own) =
                tokio::try_join!(p_own.resolve(), p_write.resolve(), v_own.resolve())?;
            return Ok(OwnDirWriteGuard {
                parent_own,
                parent_write,
                victim_own: Some(victim_own),
            });
        }
        let (p_own, p_write, v_own) = self.shards[parent_idx]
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

    ask_shard!(pub async fn map_window(&self, req: DaxMapRequest) -> (), req.identity => res |r| CoherenceMsg::MapWindow(req, r));

    pub async fn unmap_window(
        &self,
        session: SessionId,
        channel: ChannelId,
        window_offset: u64,
        len: u64,
    ) -> Result<(), CoherenceError> {
        let slot = (channel, window_offset);
        let end = validate_dax_range(self.page_size, window_offset, len, None)
            .map_err(CoherenceError::Errno)?;
        match self
            .coord
            .ask(|reply| CoordMsg::LookupUnmap {
                session,
                slot,
                len,
                end,
                reply,
            })
            .await?
        {
            UnmapLookup::Route(file) => {
                self.shard(file)
                    .ask(|r| CoherenceMsg::UnmapWindow(session, slot, len, r))
                    .await?
            }
            UnmapLookup::Perm => Err(CoherenceError::Errno(Errno::PERM)),
            UnmapLookup::Inval => Err(CoherenceError::Errno(Errno::INVAL)),
            UnmapLookup::None => Ok(()),
        }
    }

    ask_shard!(pub async fn begin_cut(&self, file: HostIdentity, new_size: u64) -> CutGuard, file => res |r| CoherenceMsg::BeginCut(file, new_size, r));

    async fn evict_idle_counts(&self, count: usize) -> Result<EvictCounts, CoherenceError> {
        let mut remaining = count;
        let mut total = EvictCounts::default();
        for tier in IdleLeaseKind::EVICTION_ORDER {
            while remaining > 0 {
                let mut counts = ask_all_indexed(&self.shards, move |r| {
                    CoherenceMsg::IdleCountInTier(tier, r)
                })
                .await?;
                counts.sort_unstable_by_key(|&(idx, _)| idx);
                let mut set = JoinSet::new();
                let mut scheduled = 0usize;
                for (idx, avail) in counts {
                    if scheduled >= remaining {
                        break;
                    }
                    if avail == 0 {
                        continue;
                    }
                    let take = avail.min(remaining - scheduled);
                    scheduled += take;
                    let shard = self.shards[idx].clone();
                    drop(set.spawn(async move {
                        shard
                            .ask(|r| CoherenceMsg::EvictIdleLeases(take, tier, r))
                            .await
                    }));
                }
                if scheduled == 0 {
                    break;
                }
                let mut round_evicted = 0usize;
                while let Some(joined) = set.join_next().await {
                    let got = joined.map_err(|_| CoherenceError::Actor(ActorError::Stopped))??;
                    total.closed += got.closed;
                    total.recalled += got.recalled;
                    round_evicted += got.closed + got.recalled;
                }
                remaining = remaining.saturating_sub(round_evicted);
                if round_evicted == 0 {
                    break;
                }
            }
        }
        Ok(total)
    }

    pub async fn evict_idle_leases(&self, count: usize) -> Result<usize, CoherenceError> {
        let counts = self.evict_idle_counts(count).await?;
        Ok(counts.closed + counts.recalled)
    }

    pub async fn recall_all_for_stop(&self) -> Result<(), CoherenceError> {
        self.coord.ask(CoordMsg::MarkStopping).await?;
        drop(ask_all(&self.shards, CoherenceMsg::RecallAllForStop).await?);
        Ok(())
    }

    pub async fn delivery(&self, session: SessionId) -> Result<Delivery, CoherenceError> {
        let states = ask_all(&self.shards, move |r| CoherenceMsg::DeliveryOf(session, r)).await?;
        if states.contains(&Delivery::Impossible) {
            Ok(Delivery::Impossible)
        } else if states.contains(&Delivery::Pending) {
            Ok(Delivery::Pending)
        } else {
            Ok(Delivery::Possible)
        }
    }

    ask_shard!(pub async fn lease_snapshot(&self, session: SessionId, identity: HostIdentity) -> LeaseSnapshot, identity => ok |r| CoherenceMsg::LeaseSnapshot((session, identity), r));

    pub async fn stats(&self) -> Result<CoherenceStats, CoherenceError> {
        let all = ask_all(&self.shards, CoherenceMsg::Stats).await?;
        Ok(all.into_iter().fold(
            CoherenceStats {
                active_leases: 0,
                active_delegations: 0,
                idle_fds: 0,
                dax_ranges: 0,
                dax_maps_in_flight: 0,
                open_recalls: 0,
            },
            |acc, s| CoherenceStats {
                active_leases: acc.active_leases + s.active_leases,
                active_delegations: acc.active_delegations + s.active_delegations,
                idle_fds: acc.idle_fds + s.idle_fds,
                dax_ranges: acc.dax_ranges + s.dax_ranges,
                dax_maps_in_flight: acc.dax_maps_in_flight + s.dax_maps_in_flight,
                open_recalls: acc.open_recalls + s.open_recalls,
            },
        ))
    }
}

#[derive(Debug)]
pub struct CoherenceRunner {
    runners: Vec<ActorRunner>,
    coord_runner: Option<ActorRunner>,
    bridge: Option<BreakBridge>,
    owned_pool: Option<IoPool>,
}

impl CoherenceRunner {
    pub async fn stop(mut self) -> Result<(), ActorJoinError> {
        let mut set = JoinSet::new();
        for runner in self.runners.drain(..) {
            drop(set.spawn(async move { runner.stop().await }));
        }
        let mut first_err = None;
        while let Some(joined) = set.join_next().await {
            let res = match joined {
                Ok(res) => res,
                Err(err) if err.is_cancelled() => Err(ActorJoinError::Cancelled),
                Err(_) => Err(ActorJoinError::Panicked),
            };
            if let Err(err) = res
                && first_err.is_none()
            {
                first_err = Some(err);
            }
        }
        if let Some(coord_runner) = self.coord_runner.take()
            && let Err(err) = coord_runner.stop().await
            && first_err.is_none()
        {
            first_err = Some(err);
        }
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
        first_err.map_or(Ok(()), Err)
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

fn spawn_shard<N: NoticeSink, D: DaxWindowBackend>(
    actor: CoherenceActor<N, D>,
    memory: Option<&MemoryHandle>,
) -> (ActorHandle<CoherenceMsg>, ActorRunner) {
    match memory {
        Some(mem) => spawn_actor_with_memory(actor, mem),
        None => spawn_actor(actor),
    }
}

fn spawn_inner<N: NoticeSink, D: DaxWindowBackend>(
    shared_pool: Option<IoPool>,
    sink: Arc<N>,
    dax_backend: Arc<D>,
    config: CoherenceConfig,
    memory: Option<&MemoryHandle>,
) -> io::Result<(CoherenceHandle, CoherenceRunner)> {
    let page_size = host_page_size()?;
    let (io_pool, owned_pool) = if let Some(pool) = shared_pool {
        (pool, None)
    } else {
        let pool = IoPool::new()?;
        (pool.clone(), Some(pool))
    };
    let shard_count = config.shard_count.unwrap_or_else(default_shard_count);
    let (mapped_tx, mapped_files) = watch::channel(Arc::new(HashSet::new()));
    let (coord, coord_runner) = spawn_actor(CoherenceCoordActor::new(mapped_tx));
    let (fd_reg_tx, fd_reg_rx) = mpsc::unbounded_channel();
    let (shards_tx, shards_rx) = oneshot::channel();
    let bridge = BreakBridge::start(shards_rx, fd_reg_rx)?;

    let mut handles = Vec::with_capacity(shard_count.get());
    let mut runners = Vec::with_capacity(shard_count.get());
    for shard_id in 0..shard_count.get().saturating_sub(1) {
        let actor = CoherenceActor::new(
            ShardWiring {
                shard_id,
                shard_count,
                coord: coord.clone(),
                fd_reg_tx: fd_reg_tx.clone(),
                page_size,
                fd_released: config.fd_released.clone(),
            },
            Arc::clone(&sink),
            Arc::clone(&dax_backend),
            io_pool.clone(),
        );
        let (handle, runner) = spawn_shard(actor, memory);
        handles.push(handle);
        runners.push(runner);
    }
    let last_actor = CoherenceActor::new(
        ShardWiring {
            shard_id: shard_count.get() - 1,
            shard_count,
            coord: coord.clone(),
            fd_reg_tx,
            page_size,
            fd_released: config.fd_released,
        },
        sink,
        dax_backend,
        io_pool.clone(),
    );
    let (last_handle, last_runner) = spawn_shard(last_actor, memory);
    handles.push(last_handle);
    runners.push(last_runner);

    let weak_shards: Box<[WeakActorHandle<CoherenceMsg>]> =
        handles.iter().map(ActorHandle::downgrade).collect();
    if coord
        .send(CoordMsg::InitPeers(weak_shards.clone()))
        .is_err()
    {
        tracing::error!("coherence coordinator exited before receiving shard handles");
    }
    if shards_tx.send(weak_shards).is_err() {
        tracing::error!("coherence break bridge exited before receiving shard handles");
    }

    let shards: Arc<[ActorHandle<CoherenceMsg>]> = Arc::from(handles);
    Ok((
        CoherenceHandle {
            shards,
            shard_count,
            coord,
            io_pool,
            break_time_reader: config.break_time_reader,
            mapped_files,
            page_size,
        },
        CoherenceRunner {
            runners,
            coord_runner: Some(coord_runner),
            bridge: Some(bridge),
            owned_pool,
        },
    ))
}

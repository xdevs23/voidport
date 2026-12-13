// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::HashMap;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{
    ActorHandle, ActorRunner, IoPool, MemoryHandle, Reply, WeakActorHandle, spawn_actor_with_memory,
};
use voidport_coherence::{CoherenceHandle, CutGuard, PeerCoherence};
use voidport_control::{NamespaceName, SessionSummary};
use voidport_host::{HostIdentity, LeaseKind, SynthesizedTimes};
use voidport_state::{DescriptorCounts, Signer, StateService};
use voidport_transport::{Outgoing, Peer};

use super::coordinator_actor::MeshCoordinatorActor;
use super::protocol::{FromWorker, WorkerId};
use crate::data::ResultTraceExt as _;
use crate::data::ino::{InoHandle, Numbered};
use crate::data::metadata::{MetadataHandle, MetadataObserver, PrivilegedMap};
use crate::data::sessions::SessionsHandle;

pub struct MeshCoordinatorConfig {
    pub worker_program: Option<PathBuf>,
    pub state_file: PathBuf,
    pub state: StateService,
    pub sessions: SessionsHandle,
    pub coherence: CoherenceHandle,
    pub ino: InoHandle,
    pub metadata: MetadataHandle,
    pub signer: Arc<Signer>,
    pub io_pool: IoPool,
    pub synthesized_times: SynthesizedTimes,
    pub node_descriptor_budget: Option<usize>,
    pub soft_nofile: u64,
}

pub(crate) struct HandoffStreamArgs {
    pub peer: Peer,
    pub request_id: u64,
    pub hello_bytes: Vec<u8>,
    pub session_id: u64,
    pub token: Option<String>,
    pub fd: OwnedFd,
}

#[derive(Debug)]
pub struct WorkerReservation {
    worker_id: WorkerId,
    coord: WeakActorHandle<CoordMsg>,
    active: bool,
}

impl WorkerReservation {
    pub(super) const fn new(worker_id: WorkerId, coord: WeakActorHandle<CoordMsg>) -> Self {
        Self {
            worker_id,
            coord,
            active: true,
        }
    }

    pub(super) fn consume(mut self) -> WorkerId {
        self.active = false;
        self.worker_id
    }
}

impl Drop for WorkerReservation {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Some(coord) = self.coord.upgrade() {
                coord
                    .send(CoordMsg::ReleaseReservation {
                        worker_id: self.worker_id,
                    })
                    .or_trace("mesh coordinator stopped before ReleaseReservation");
            }
        }
    }
}

pub(super) type CountedInoBatchEntry = (Option<Numbered>, Result<u64, Errno>);

pub(super) enum CoordMsg {
    SelectSpilloverWorker {
        reply: Reply<Result<Option<WorkerReservation>, Errno>>,
    },
    ReserveJoinWorker {
        session_id: u64,
        reply: Reply<Option<u64>>,
    },
    ParkReservation {
        reservation: WorkerReservation,
        reply: Reply<u64>,
    },
    TakeReservation {
        token: u64,
        reply: Reply<Option<WorkerReservation>>,
    },
    CancelReservation {
        token: u64,
    },
    ReleaseReservation {
        worker_id: WorkerId,
    },
    HandoffStream {
        reservation: WorkerReservation,
        args: HandoffStreamArgs,
        reply: Reply<Result<(), Errno>>,
    },
    HandoffVhostUser {
        reservation: WorkerReservation,
        peer: Peer,
        fd: OwnedFd,
        reply: Reply<Result<(), Errno>>,
    },
    BeginCutFromPrimary {
        file: HostIdentity,
        new_size: u64,
        reply: Reply<Result<Option<u64>, Errno>>,
    },
    PrimaryCutReady {
        cut_id: u64,
        result: Result<CutGuard, Errno>,
    },
    EndPrimaryCut {
        cut_id: u64,
    },
    BroadcastGiveWay {
        origin: WorkerId,
        file: HostIdentity,
        kind: LeaseKind,
    },
    NotifyNamespacesChanged,
    NotifyNamespaceDeleted {
        name: NamespaceName,
    },
    BroadcastPrivilegedUpdated {
        namespace: NamespaceName,
        version: u64,
        map: Arc<PrivilegedMap>,
    },
    AggregateSessions {
        local: Vec<SessionSummary>,
        reply: Reply<Vec<SessionSummary>>,
    },
    AggregateDescriptors {
        local: DescriptorCounts,
        reply: Reply<DescriptorCounts>,
    },
    SessionAllocatedForWorker {
        worker_id: WorkerId,
        req_id: u64,
        result: Result<(u64, String), Errno>,
    },
    CountedInoAllocated {
        worker_id: WorkerId,
        req_id: u64,
        numbered: Option<Numbered>,
        result: Result<u64, Errno>,
    },
    CountedInoBatchAllocated {
        worker_id: WorkerId,
        req_id: u64,
        entries: Result<Vec<CountedInoBatchEntry>, Errno>,
    },
    SendToWorker {
        worker_id: WorkerId,
        outgoing: Outgoing,
    },
    SendBatchToWorker {
        worker_id: WorkerId,
        outgoing: Vec<Outgoing>,
    },
    KillWorker {
        worker_id: WorkerId,
    },
    FromWorker {
        worker_id: WorkerId,
        msg: FromWorker,
        fds: Vec<OwnedFd>,
    },
    WorkerExited {
        worker_id: WorkerId,
    },
    BeginStop,
    StopAll {
        reply: Reply<()>,
    },
}

#[derive(Debug)]
pub struct MeshCutToken {
    active: Option<(u64, WeakActorHandle<CoordMsg>)>,
}

impl MeshCutToken {
    #[must_use]
    pub(crate) const fn noop() -> Self {
        Self { active: None }
    }
}

impl Drop for MeshCutToken {
    fn drop(&mut self) {
        if let Some((cut_id, weak)) = self.active.take()
            && let Some(coord) = weak.upgrade()
        {
            coord
                .send(CoordMsg::EndPrimaryCut { cut_id })
                .or_trace("mesh coordinator stopped before EndPrimaryCut");
        }
    }
}

#[derive(Clone, Debug)]
pub struct MeshCoordinator {
    inner: ActorHandle<CoordMsg>,
    has_program: bool,
    soft_nofile: u64,
    has_workers: watch::Receiver<bool>,
    session_owners: watch::Receiver<Arc<HashMap<u64, WorkerId>>>,
}

impl MeshCoordinator {
    #[must_use]
    pub fn spawn(config: MeshCoordinatorConfig, memory: &MemoryHandle) -> (Self, ActorRunner) {
        let has_program = config.worker_program.is_some();
        let soft_nofile = config.soft_nofile;
        let (has_workers_tx, has_workers) = watch::channel(false);
        let (session_owners_tx, session_owners) = watch::channel(Arc::new(HashMap::new()));
        let actor = MeshCoordinatorActor::new(config, has_workers_tx, session_owners_tx);
        let (inner, runner) = spawn_actor_with_memory(actor, memory);
        (
            Self {
                inner,
                has_program,
                soft_nofile,
                has_workers,
                session_owners,
            },
            runner,
        )
    }

    #[must_use]
    pub const fn has_worker_program(&self) -> bool {
        self.has_program
    }

    #[must_use]
    pub const fn soft_nofile(&self) -> u64 {
        self.soft_nofile
    }

    #[must_use]
    pub fn has_live_workers(&self) -> bool {
        *self.has_workers.borrow()
    }

    pub async fn wait_no_remote_sessions(&self) {
        let mut rx = self.session_owners.clone();
        if rx.wait_for(|owners| owners.is_empty()).await.is_err() {
            tracing::trace!("mesh session owners watch closed");
        }
    }

    pub async fn select_spillover_worker(&self) -> Result<Option<WorkerReservation>, Errno> {
        if !self.has_program {
            return Ok(None);
        }
        self.inner
            .ask(|reply| CoordMsg::SelectSpilloverWorker { reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn reserve_spillover_token(&self) -> Result<Option<u64>, Errno> {
        let Some(reservation) = self.select_spillover_worker().await? else {
            return Ok(None);
        };
        let token = self
            .inner
            .ask(|reply| CoordMsg::ParkReservation { reservation, reply })
            .await
            .map_err(|_| Errno::NODEV)?;
        Ok(Some(token))
    }

    pub async fn reserve_join_token(&self, session_id: u64) -> Option<u64> {
        if !self.session_owners.borrow().contains_key(&session_id) {
            return None;
        }
        self.inner
            .ask(|reply| CoordMsg::ReserveJoinWorker { session_id, reply })
            .await
            .ok()
            .flatten()
    }

    pub async fn take_reservation(&self, token: u64) -> Option<WorkerReservation> {
        self.inner
            .ask(|reply| CoordMsg::TakeReservation { token, reply })
            .await
            .ok()
            .flatten()
    }

    pub fn cancel_reservation(&self, token: u64) {
        self.inner
            .send(CoordMsg::CancelReservation { token })
            .or_trace("mesh coordinator stopped before CancelReservation");
    }

    pub async fn handoff_stream(
        &self,
        reservation: WorkerReservation,
        args: HandoffStreamArgs,
    ) -> Result<(), Errno> {
        self.inner
            .ask(|reply| CoordMsg::HandoffStream {
                reservation,
                args,
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn handoff_vhost_user(
        &self,
        reservation: WorkerReservation,
        peer: Peer,
        fd: OwnedFd,
    ) -> Result<(), Errno> {
        self.inner
            .ask(|reply| CoordMsg::HandoffVhostUser {
                reservation,
                peer,
                fd,
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn begin_cut_from_primary(
        &self,
        file: HostIdentity,
        new_size: u64,
    ) -> Result<MeshCutToken, Errno> {
        if !self.has_live_workers() {
            return Ok(MeshCutToken::noop());
        }
        let maybe_id = self
            .inner
            .ask(|reply| CoordMsg::BeginCutFromPrimary {
                file,
                new_size,
                reply,
            })
            .await
            .map_err(|_| Errno::NODEV)??;
        Ok(match maybe_id {
            Some(cut_id) => MeshCutToken {
                active: Some((cut_id, self.inner.downgrade())),
            },
            None => MeshCutToken::noop(),
        })
    }

    pub fn broadcast_give_way(&self, origin: WorkerId, file: HostIdentity, kind: LeaseKind) {
        if !self.has_live_workers() {
            return;
        }
        self.inner
            .send(CoordMsg::BroadcastGiveWay { origin, file, kind })
            .or_trace("mesh coordinator stopped before BroadcastGiveWay");
    }

    pub fn notify_namespaces_changed(&self) {
        if !self.has_live_workers() {
            return;
        }
        self.inner
            .send(CoordMsg::NotifyNamespacesChanged)
            .or_trace("mesh coordinator stopped before NotifyNamespacesChanged");
    }

    pub fn notify_namespace_deleted(&self, name: NamespaceName) {
        if !self.has_live_workers() {
            return;
        }
        self.inner
            .send(CoordMsg::NotifyNamespaceDeleted { name })
            .or_trace("mesh coordinator stopped before NotifyNamespaceDeleted");
    }

    pub fn broadcast_privileged_updated(
        &self,
        namespace: NamespaceName,
        version: u64,
        map: Arc<PrivilegedMap>,
    ) {
        if !self.has_live_workers() {
            return;
        }
        self.inner
            .send(CoordMsg::BroadcastPrivilegedUpdated {
                namespace,
                version,
                map,
            })
            .or_trace("mesh coordinator stopped before BroadcastPrivilegedUpdated");
    }

    pub async fn aggregate_sessions(&self, local: Vec<SessionSummary>) -> Vec<SessionSummary> {
        if !self.has_live_workers() {
            return local;
        }
        self.inner
            .ask(|reply| CoordMsg::AggregateSessions {
                local: local.clone(),
                reply,
            })
            .await
            .unwrap_or(local)
    }

    pub async fn aggregate_descriptor_counts(&self, local: DescriptorCounts) -> DescriptorCounts {
        if !self.has_live_workers() {
            return local;
        }
        self.inner
            .ask(|reply| CoordMsg::AggregateDescriptors { local, reply })
            .await
            .unwrap_or(local)
    }

    pub fn begin_stop(&self) {
        if !self.has_live_workers() {
            return;
        }
        self.inner
            .send(CoordMsg::BeginStop)
            .or_trace("mesh coordinator stopped before BeginStop");
    }

    pub async fn stop_all(&self) {
        self.inner
            .ask(|reply| CoordMsg::StopAll { reply })
            .await
            .or_trace("mesh coordinator stopped before StopAll");
    }
}

impl PeerCoherence for MeshCoordinator {
    fn request_give_way(&self, file: HostIdentity, kind: LeaseKind) {
        self.broadcast_give_way(WorkerId::LOCAL, file, kind);
    }
}

impl MetadataObserver for MeshCoordinator {
    fn on_privileged_updated(&self, name: NamespaceName, version: u64, map: Arc<PrivilegedMap>) {
        self.broadcast_privileged_updated(name, version, map);
    }
}

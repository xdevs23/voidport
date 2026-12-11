// SPDX-License-Identifier: AGPL-3.0-only

mod actor;

use std::num::NonZeroUsize;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use tokio::sync::watch;
use voidport_actor::{
    ActorHandle, ActorRunner, IoPool, MemoryHandle, Reply, spawn_actor_with_memory,
};
use voidport_coherence::CoherenceHandle;
use voidport_host::open::{
    ImmutableFingerprint, ReopenPolicy, out_of_descriptors, pin_relative, reopen_backing,
};
use voidport_host::{HostAttr, NodeIdentity};
use voidport_rules::{HostBacking, HostTarget, NamespacePath, Resolution};
use voidport_state::{DescriptorCounts, Namespace};
use voidport_transport::scale::{EvictionCallback, EvictionFuture};

use self::actor::DescriptorBudgetActor;
use crate::data::ResultTraceExt as _;
use crate::data::node::PinPathUpdate;
use crate::reclaim::ReleaseSignal;

pub(super) type DescriptorReply = Reply<Result<Arc<OwnedFd>, Errno>>;
pub(super) type GraftDescriptorReply = Reply<Result<Option<(Arc<OwnedFd>, HostBacking)>, Errno>>;

pub(super) enum DescriptorWaiter {
    Fd(DescriptorReply),
    ForGraft {
        host_path: HostBacking,
        reply: GraftDescriptorReply,
    },
}

impl DescriptorWaiter {
    pub(super) fn send_ok(self, fd: Arc<OwnedFd>) {
        match self {
            Self::Fd(reply) => reply.send(Ok(fd)),
            Self::ForGraft { host_path, reply } => reply.send(Ok(Some((fd, host_path)))),
        }
    }

    pub(super) fn send_err(self, errno: Errno) {
        match self {
            Self::Fd(reply) => reply.send(Err(errno)),
            Self::ForGraft { reply, .. } => reply.send(Err(errno)),
        }
    }
}

pub(super) enum BudgetMsg {
    Install {
        spec: PinSpec,
        reply: Reply<Result<PinId, Errno>>,
    },
    InstallWithFd {
        spec: PinSpec,
        reply: Reply<Result<(PinId, Arc<OwnedFd>), Errno>>,
    },
    InstallBatch {
        specs: Vec<PinSpec>,
        reply: Reply<Result<Vec<PinId>, Errno>>,
    },
    Descriptor {
        pin: PinId,
        namespace: Arc<Namespace>,
        reply: DescriptorReply,
    },
    DescriptorForGraft {
        pin: PinId,
        graft: HostTarget,
        namespace: Arc<Namespace>,
        reply: GraftDescriptorReply,
    },
    ReopenFinished {
        pin: PinId,
        result: Result<ReopenResult, Errno>,
    },
    DropPin {
        pin: PinId,
    },
    DropPins {
        pins: Vec<PinId>,
    },
    AdoptUnnamed {
        identity: NodeIdentity,
        fd: Arc<OwnedFd>,
    },
    UpdatePaths {
        updates: Vec<PinPathUpdate>,
    },
    RewriteHostPaths {
        swaps: Vec<(HostBacking, HostBacking)>,
    },
    AddHostPath {
        pin: PinId,
        host_path: HostBacking,
    },
    EvictForRoom {
        count: Option<usize>,
        reply: Reply<usize>,
    },
    SnapshotPaths {
        pin: PinId,
        reply: Reply<Option<(Placement, Vec<HostBacking>)>>,
    },
    Counts {
        reply: Reply<DescriptorCounts>,
    },
    NoteEmfile,
    ClearEmfile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BudgetPressure {
    pub counts: DescriptorCounts,
    pub emfile: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DescriptorLimit(usize);

impl DescriptorLimit {
    #[must_use]
    pub fn reached(soft: u64) -> Self {
        let clamped = usize::try_from(soft).unwrap_or(usize::MAX);
        Self((clamped / 2).max(1))
    }

    #[must_use]
    pub const fn get(self) -> usize {
        self.0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct PinId(pub u64);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Placement {
    pub path: NamespacePath,
    pub backing: HostBacking,
}

#[derive(Debug)]
pub(crate) struct PinSpec {
    pub fd: OwnedFd,
    pub placement: Placement,
    pub host_path: HostBacking,
    pub identity: NodeIdentity,
    pub immutable_fingerprint: Option<ImmutableFingerprint>,
}

#[derive(Clone, Debug)]
pub(crate) struct DescriptorBudget {
    inner: ActorHandle<BudgetMsg>,
    io_pool: IoPool,
    pressure: watch::Receiver<BudgetPressure>,
    coherence_tx: watch::Sender<Option<CoherenceHandle>>,
}

impl DescriptorBudget {
    #[must_use]
    pub fn spawn(
        configured: Option<NonZeroUsize>,
        limit: DescriptorLimit,
        io_pool: IoPool,
        memory: &MemoryHandle,
        releases: ReleaseSignal,
    ) -> (Self, ActorRunner) {
        let initial_budget = configured.map_or_else(|| limit.get(), NonZeroUsize::get);
        let initial_pressure = BudgetPressure {
            counts: DescriptorCounts {
                resident: 0,
                unnamed: 0,
                budget: initial_budget,
            },
            emfile: false,
        };
        let (pressure_tx, pressure) = watch::channel(initial_pressure);
        let (coherence_tx, _) = watch::channel(None);
        let actor = DescriptorBudgetActor::new(
            configured.map(NonZeroUsize::get),
            limit.get(),
            initial_budget,
            io_pool.clone(),
            pressure_tx,
            releases,
        );
        let (inner, runner) = spawn_actor_with_memory(actor, memory);
        (
            Self {
                inner,
                io_pool,
                pressure,
                coherence_tx,
            },
            runner,
        )
    }

    fn fire(&self, msg: BudgetMsg, label: &'static str) {
        self.inner.send(msg).or_trace(label);
    }

    pub fn attach_coherence(&self, coherence: CoherenceHandle) {
        drop(self.coherence_tx.send_replace(Some(coherence)));
    }

    #[must_use]
    pub fn counts_snapshot(&self) -> DescriptorCounts {
        self.pressure.borrow().counts
    }

    #[must_use]
    pub fn pressure_snapshot(&self) -> BudgetPressure {
        *self.pressure.borrow()
    }

    #[must_use]
    pub fn subscribe_pressure(&self) -> watch::Receiver<BudgetPressure> {
        self.pressure.clone()
    }

    pub fn note_emfile(&self) {
        self.fire(BudgetMsg::NoteEmfile, "note_emfile");
    }

    pub fn clear_emfile(&self) {
        self.fire(BudgetMsg::ClearEmfile, "clear_emfile");
    }

    pub async fn counts(&self) -> DescriptorCounts {
        self.inner
            .ask(|reply| BudgetMsg::Counts { reply })
            .await
            .unwrap_or_else(|_| self.counts_snapshot())
    }

    pub async fn install(&self, spec: PinSpec) -> Result<PinId, Errno> {
        self.inner
            .ask(|reply| BudgetMsg::Install { spec, reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn install_with_fd(&self, spec: PinSpec) -> Result<(PinId, Arc<OwnedFd>), Errno> {
        self.inner
            .ask(|reply| BudgetMsg::InstallWithFd { spec, reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn install_batch(&self, specs: Vec<PinSpec>) -> Result<Vec<PinId>, Errno> {
        if specs.is_empty() {
            return Ok(Vec::new());
        }
        self.inner
            .ask(|reply| BudgetMsg::InstallBatch { specs, reply })
            .await
            .map_err(|_| Errno::NODEV)?
    }

    pub async fn descriptor(
        &self,
        pin: PinId,
        namespace: Arc<Namespace>,
    ) -> Result<Arc<OwnedFd>, Errno> {
        for attempt in 0..3 {
            let res = self
                .inner
                .ask(|reply| BudgetMsg::Descriptor {
                    pin,
                    namespace: Arc::clone(&namespace),
                    reply,
                })
                .await
                .map_err(|_| Errno::NODEV)?;
            match res {
                Ok(fd) => return Ok(fd),
                Err(errno) if out_of_descriptors(errno) => {
                    self.note_emfile();
                    if attempt < 2 && self.evict_for_room(None).await > 0 {
                        continue;
                    }
                    return Err(errno);
                }
                Err(errno) => return Err(errno),
            }
        }
        Err(Errno::MFILE)
    }

    pub async fn descriptor_for_graft(
        &self,
        pin: PinId,
        graft: HostTarget,
        namespace: Arc<Namespace>,
    ) -> Result<Option<(Arc<OwnedFd>, HostBacking)>, Errno> {
        for attempt in 0..3 {
            let res = self
                .inner
                .ask(|reply| BudgetMsg::DescriptorForGraft {
                    pin,
                    graft: graft.clone(),
                    namespace: Arc::clone(&namespace),
                    reply,
                })
                .await
                .map_err(|_| Errno::NODEV)?;
            match res {
                Ok(found) => return Ok(found),
                Err(errno) if out_of_descriptors(errno) => {
                    self.note_emfile();
                    if attempt < 2 && self.evict_for_room(None).await > 0 {
                        continue;
                    }
                    return Err(errno);
                }
                Err(errno) => return Err(errno),
            }
        }
        Err(Errno::MFILE)
    }

    pub fn drop_pin(&self, pin: PinId) {
        self.fire(BudgetMsg::DropPin { pin }, "drop_pin");
    }

    pub fn drop_pins(&self, pins: Vec<PinId>) {
        if !pins.is_empty() {
            self.fire(BudgetMsg::DropPins { pins }, "drop_pins");
        }
    }

    pub fn adopt_unnamed(&self, identity: NodeIdentity, fd: Arc<OwnedFd>) {
        self.fire(BudgetMsg::AdoptUnnamed { identity, fd }, "adopt_unnamed");
    }

    pub fn update_paths(&self, updates: Vec<PinPathUpdate>) {
        if !updates.is_empty() {
            self.fire(BudgetMsg::UpdatePaths { updates }, "update_paths");
        }
    }

    pub fn rewrite_host_paths(&self, swaps: Vec<(HostBacking, HostBacking)>) {
        if !swaps.is_empty() {
            self.fire(BudgetMsg::RewriteHostPaths { swaps }, "rewrite_host_paths");
        }
    }

    pub fn add_host_path(&self, pin: PinId, host_path: HostBacking) {
        self.fire(BudgetMsg::AddHostPath { pin, host_path }, "add_host_path");
    }

    pub async fn snapshot_paths(&self, pin: PinId) -> Option<(Placement, Vec<HostBacking>)> {
        self.inner
            .ask(|reply| BudgetMsg::SnapshotPaths { pin, reply })
            .await
            .ok()
            .flatten()
    }

    pub async fn flush_drops(&self) {
        self.inner
            .ask(|reply| BudgetMsg::Counts { reply })
            .await
            .or_trace("budget stopped before flush_drops");
        self.io_pool.flush_closes().await;
    }

    pub async fn evict_for_room(&self, count: Option<usize>) -> usize {
        let evicted_pins = self
            .inner
            .ask(|reply| BudgetMsg::EvictForRoom { count, reply })
            .await
            .unwrap_or(0);
        if evicted_pins > 0 {
            self.io_pool.flush_closes().await;
            return evicted_pins;
        }
        let coherence = self.coherence_tx.borrow().clone();
        if let Some(coherence) = coherence {
            let want = count.unwrap_or(1).max(1);
            let evicted_leases = coherence.evict_idle_leases(want).await.unwrap_or(0);
            if evicted_leases > 0 {
                self.io_pool.flush_closes().await;
                return evicted_leases;
            }
        }
        0
    }

    pub async fn open_making_room<T, F>(&self, mut make_op: impl FnMut() -> F) -> Result<T, Errno>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T, Errno> + Send + 'static,
    {
        for attempt in 0..3 {
            let op = make_op();
            match self.io_pool.spawn(op).await.unwrap_or(Err(Errno::IO)) {
                Ok(val) => return Ok(val),
                Err(errno) if out_of_descriptors(errno) => {
                    self.note_emfile();
                    if attempt < 2 && self.evict_for_room(None).await > 0 {
                        continue;
                    }
                    return Err(errno);
                }
                Err(errno) => return Err(errno),
            }
        }
        Err(Errno::MFILE)
    }
}

impl EvictionCallback for DescriptorBudget {
    fn evict_descriptors(&self) -> EvictionFuture {
        let budget = self.clone();
        Box::pin(async move { budget.evict_for_room(None).await })
    }
}

pub(super) struct ReopenResult {
    pub(super) fd: OwnedFd,
    pub(super) identity: NodeIdentity,
}

pub(super) fn reopen_pin_blocking(
    namespace: &Namespace,
    placement: &Placement,
    host_paths: &[HostBacking],
    expected: NodeIdentity,
    policy: ReopenPolicy,
) -> Result<ReopenResult, Errno> {
    let Resolution::HostBacked { .. } = namespace.rules().resolve_path(&placement.path) else {
        return Err(Errno::STALE);
    };
    let grafts = namespace.grafts();
    for backing in host_paths {
        let Some(graft) = grafts.graft_of(backing) else {
            continue;
        };
        match pin_relative(graft, backing.relative()) {
            Ok(fd) => match HostAttr::of(fd.as_fd()) {
                Ok(attr) if expected.matches(&attr.node_identity()) => {
                    return Ok(ReopenResult {
                        fd,
                        identity: attr.node_identity(),
                    });
                }
                Err(err) if out_of_descriptors(err) => return Err(err),
                Ok(_) | Err(_) => {}
            },
            Err(err) if out_of_descriptors(err) => return Err(err),
            Err(_) => {}
        }
    }
    let reopened = reopen_backing(
        namespace.rules(),
        grafts,
        &placement.path,
        OFlags::PATH,
        &expected,
        policy,
    )?;
    Ok(ReopenResult {
        fd: reopened.fd,
        identity: reopened.identity,
    })
}

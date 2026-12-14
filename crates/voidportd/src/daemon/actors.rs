// SPDX-License-Identifier: AGPL-3.0-only

#![forbid(unsafe_code)]

use std::io;
use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use voidport_actor::{
    ActorRunner, HostHealthHandle, HostHealthMonitor, IoPool, MemoryCoordinator, MemoryHandle,
};
use voidport_backend::StorageBackend;
use voidport_backend_posix::PosixBackend;
use voidport_coherence::{
    CoherenceConfig, CoherenceHandle, CoherenceRunner, spawn_coherence_actor_with_pool,
};
use voidport_host::{HostIo, SynthesizedTimes};
use voidport_locks::{
    LinuxHostLockBackend, LockHandle, LockRunner, spawn_lock_actor_with_op_pool_and_health,
};
use voidport_state::{
    FdRecovery, LoadedState, NoopBridge, RuntimeBridge, Signer, Snapshot, StateConfig, StateService,
};
use voidport_transport::{
    AcceptGate, DataListeners, HeldListener, ListenerServices, ListenerSockets,
};

use super::StartupError;
use crate::control::service::Service;
use crate::data::dax::{CoherenceWindowFiles, DaxRouter};
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::ids::IdSpace;
use crate::data::ino::InoHandle;
use crate::data::metadata::scrub::scrub_namespace_orphans;
use crate::data::plane::DataPlane;
use crate::data::sessions::SessionsHandle;
use crate::mesh::{MeshBridge, MeshCoordinator, MeshCoordinatorConfig, current_soft_nofile};
use crate::reclaim::{ReleaseSignal, run_reclaim};

pub(super) struct DaemonRuntime {
    pub(super) io_pool: IoPool,
    pub(super) memory: MemoryHandle,
    pub(super) memory_coordinator: MemoryCoordinator,
    pub(super) health: HostHealthHandle,
    pub(super) health_monitor: HostHealthMonitor,
}

pub(super) struct DaemonActors {
    mesh: MeshCoordinator,
    sessions: SessionsHandle,
    host_io: HostIo,
    mesh_runner: ActorRunner,
    sessions_runner: ActorRunner,
    locks_runner: LockRunner,
    coherence_runner: CoherenceRunner,
    state_runner: ActorRunner,
    budget_runner: ActorRunner,
    ino_runner: ActorRunner,
    dax_runner: ActorRunner,
    health_monitor: HostHealthMonitor,
    memory_coordinator: MemoryCoordinator,
    reclaim_stop: watch::Sender<bool>,
    reclaim_task: JoinHandle<()>,
    fd_recovery: FdRecovery,
}

async fn stop_runner(name: &'static str, runner: ActorRunner) {
    if let Err(err) = runner.stop().await {
        tracing::debug!(actor = name, %err, "actor stopped with error");
    }
}

struct SpawnedCore {
    soft_nofile: u64,
    sessions: SessionsHandle,
    dax: DaxRouter,
    coherence: CoherenceHandle,
    locks: LockHandle,
    ino: InoHandle,
    ids: IdSpace,
    budget: DescriptorBudget,
    sessions_runner: ActorRunner,
    dax_runner: ActorRunner,
    coherence_runner: CoherenceRunner,
    locks_runner: LockRunner,
    ino_runner: ActorRunner,
    budget_runner: ActorRunner,
}

fn spawn_core(
    node_budget: Option<std::num::NonZeroUsize>,
    io_pool: &IoPool,
    memory: &MemoryHandle,
    health: &HostHealthHandle,
    releases: &ReleaseSignal,
    fd_released: &Arc<Notify>,
) -> Result<SpawnedCore, StartupError> {
    let soft = current_soft_nofile();
    let ids = IdSpace::seeded()?;
    let (sessions, sessions_runner) = SessionsHandle::spawn(memory);
    let (dax, dax_runner) = DaxRouter::spawn(io_pool.clone());
    let (coherence, coherence_runner) = spawn_coherence_actor_with_pool(
        io_pool.clone(),
        Arc::new(sessions.clone()),
        Arc::new(dax.clone()),
        CoherenceConfig {
            fd_released: Some(Arc::clone(fd_released)),
            ..CoherenceConfig::default()
        },
        Some(memory),
    )
    .map_err(StartupError::Runtime)?;
    let (locks, locks_runner) = spawn_lock_actor_with_op_pool_and_health(
        Arc::new(LinuxHostLockBackend),
        io_pool.clone(),
        health.clone(),
    )
    .map_err(StartupError::Runtime)?;
    let (ino, ino_runner) =
        InoHandle::spawn(memory, releases.clone()).map_err(StartupError::Runtime)?;
    let (budget, budget_runner) = DescriptorBudget::spawn(
        node_budget,
        io_pool.clone(),
        memory,
        releases.clone(),
        Arc::clone(fd_released),
    );
    budget.attach_coherence(coherence.clone());
    Ok(SpawnedCore {
        soft_nofile: soft,
        sessions,
        dax,
        coherence,
        locks,
        ino,
        ids,
        budget,
        sessions_runner,
        dax_runner,
        coherence_runner,
        locks_runner,
        ino_runner,
        budget_runner,
    })
}

struct MeshPlaneInputs<'a> {
    core: &'a SpawnedCore,
    worker_program: Option<PathBuf>,
    state_file: PathBuf,
    node_descriptor_budget: Option<usize>,
    state: &'a StateService,
    signer: Arc<Signer>,
    io_pool: &'a IoPool,
    host_io: &'a HostIo,
    memory: &'a MemoryHandle,
    health: &'a HostHealthHandle,
    releases: ReleaseSignal,
    fd_released: Arc<Notify>,
}

struct BuiltMeshPlane {
    mesh: MeshCoordinator,
    mesh_runner: ActorRunner,
    plane: Arc<DataPlane>,
    accept_gate: AcceptGate,
    fd_recovery: FdRecovery,
    listeners_info_rx: watch::Receiver<Vec<voidport_control::ListenerInfo>>,
}

fn build_mesh_and_plane(inputs: MeshPlaneInputs<'_>) -> BuiltMeshPlane {
    let MeshPlaneInputs {
        core,
        worker_program,
        state_file,
        node_descriptor_budget,
        state,
        signer,
        io_pool,
        host_io,
        memory,
        health,
        releases,
        fd_released,
    } = inputs;
    let synthesized_times = SynthesizedTimes::at_startup();
    let (mesh, mesh_runner) = MeshCoordinator::spawn(
        MeshCoordinatorConfig {
            worker_program,
            state_file,
            state: state.clone(),
            sessions: core.sessions.clone(),
            coherence: core.coherence.clone(),
            ino: core.ino.clone(),
            signer: Arc::clone(&signer),
            io_pool: io_pool.clone(),
            health: health.clone(),
            synthesized_times,
            node_descriptor_budget,
            soft_nofile: core.soft_nofile,
            fd_released: Arc::clone(&fd_released),
        },
        memory,
    );
    core.coherence.attach_peer_coherence(Arc::new(mesh.clone()));
    let fd_recovery =
        FdRecovery::with_evictor(Arc::clone(&fd_released), Arc::new(core.budget.clone()));
    let accept_gate = AcceptGate::with_notify(Arc::new(core.budget.clone()), fd_released);
    let (listeners_slot, _) = watch::channel(None);
    let (listeners_info_tx, listeners_info_rx) = watch::channel(Vec::new());
    let max_token_len = signer.longest();
    let backend: Arc<dyn StorageBackend> = Arc::new(PosixBackend::new());
    let plane = Arc::new(DataPlane {
        state: state.clone(),
        sessions: core.sessions.clone(),
        coherence: core.coherence.clone(),
        locks: core.locks.clone(),
        ino: core.ino.clone(),
        ids: core.ids,
        budget: core.budget.clone(),
        dax: core.dax.clone(),
        host_io: host_io.clone(),
        backend,
        signer: Some(signer),
        max_token_len,
        synthesized_times,
        accept_gate: accept_gate.clone(),
        releases,
        mesh: MeshBridge::Primary(mesh.clone()),
        listeners_slot,
        listeners_info_tx,
    });
    BuiltMeshPlane {
        mesh,
        mesh_runner,
        plane,
        accept_gate,
        fd_recovery,
        listeners_info_rx,
    }
}

impl SpawnedCore {
    fn into_actors(
        self,
        mesh: (MeshCoordinator, ActorRunner),
        host_io: HostIo,
        state_runner: ActorRunner,
        monitors: (HostHealthMonitor, MemoryCoordinator),
        reclaim: (watch::Sender<bool>, JoinHandle<()>, FdRecovery),
    ) -> DaemonActors {
        DaemonActors {
            mesh: mesh.0,
            sessions: self.sessions,
            host_io,
            mesh_runner: mesh.1,
            sessions_runner: self.sessions_runner,
            locks_runner: self.locks_runner,
            coherence_runner: self.coherence_runner,
            state_runner,
            budget_runner: self.budget_runner,
            ino_runner: self.ino_runner,
            dax_runner: self.dax_runner,
            health_monitor: monitors.0,
            memory_coordinator: monitors.1,
            reclaim_stop: reclaim.0,
            reclaim_task: reclaim.1,
            fd_recovery: reclaim.2,
        }
    }
}

async fn run_startup_scrub(
    registry: &voidport_state::Registry,
    backend: &Arc<dyn StorageBackend>,
    io_pool: &IoPool,
) {
    for ns in registry {
        let ns = Arc::clone(ns);
        let backend = Arc::clone(backend);
        if let Err(err) = io_pool
            .spawn(move || scrub_namespace_orphans(&ns, backend.as_ref()))
            .await
        {
            tracing::debug!(%err, "I/O pool stopped during startup metadata scrub");
            break;
        }
    }
}

async fn build_data_listeners(
    listeners: Vec<HeldListener>,
    sockets: Arc<dyn ListenerSockets>,
    plane: &Arc<DataPlane>,
    accept_gate: AcceptGate,
    host_io: &HostIo,
    memory: &MemoryHandle,
    coherence: &CoherenceHandle,
) -> Result<DataListeners<DataPlane>, StartupError> {
    let dax_window_len = u64::try_from(rustix::param::page_size())
        .map_err(|_| StartupError::Runtime(io::Error::other("invalid page size")))?;
    let data = DataListeners::new(
        listeners,
        ListenerServices {
            handler: Arc::clone(plane),
            sockets,
            host_io: host_io.clone(),
            memory: Some(memory.clone()),
            accept_gate,
            window_files: Arc::new(CoherenceWindowFiles::new(coherence.mapped_files())),
            dax_window_len,
        },
    );
    plane.attach_listeners(data.controller());
    plane.refresh_listeners_info().await;
    Ok(data)
}

impl DaemonActors {
    pub(super) async fn start(
        (state_config, worker_program): (StateConfig, Option<PathBuf>),
        loaded: LoadedState,
        signer: Signer,
        listeners: Vec<HeldListener>,
        sockets: Arc<dyn ListenerSockets>,
        runtime: DaemonRuntime,
    ) -> Result<(Arc<Service>, StateService, DataListeners<DataPlane>, Self), StartupError> {
        let DaemonRuntime {
            io_pool,
            memory,
            memory_coordinator,
            health,
            health_monitor,
        } = runtime;
        let host_io = HostIo::with_health(io_pool.clone(), health.clone());
        let state_file = state_config.state_file.clone();
        let node_descriptor_budget = loaded
            .document
            .server
            .node_descriptor_budget
            .map(std::num::NonZeroUsize::get);
        let fallback_snapshot = Arc::new(Snapshot {
            document: loaded.document.clone(),
            registry: loaded.registry.clone(),
        });
        let (releases, released_rx) = ReleaseSignal::new();
        let fd_released = Arc::new(Notify::new());
        let core = spawn_core(
            loaded.document.server.node_descriptor_budget,
            &io_pool,
            &memory,
            &health,
            &releases,
            &fd_released,
        )?;
        let (state, state_runner) = StateService::spawn_with_memory(
            state_config,
            loaded,
            io_pool.clone(),
            Arc::new(NoopBridge),
            &memory,
        );
        core.sessions
            .attach_services(core.coherence.clone(), core.locks.clone(), state.clone());
        let built = build_mesh_and_plane(MeshPlaneInputs {
            core: &core,
            worker_program,
            state_file,
            node_descriptor_budget,
            state: &state,
            signer: Arc::new(signer),
            io_pool: &io_pool,
            host_io: &host_io,
            memory: &memory,
            health: &health,
            releases,
            fd_released,
        });
        if state
            .attach_bridge(Arc::clone(&built.plane) as Arc<dyn RuntimeBridge>)
            .is_err()
        {
            tracing::warn!("state actor stopped before attaching runtime bridge");
        }
        run_startup_scrub(&fallback_snapshot.registry, &built.plane.backend, &io_pool).await;
        let data = build_data_listeners(
            listeners,
            sockets,
            &built.plane,
            built.accept_gate,
            &host_io,
            &memory,
            &core.coherence,
        )
        .await?;
        let (reclaim_stop, stop_rx) = watch::channel(false);
        let reclaim_task = tokio::spawn(run_reclaim(
            memory.clone(),
            io_pool.clone(),
            core.locks.clone(),
            released_rx,
            stop_rx,
        ));
        let service = Arc::new(Service::from_daemon(
            state.clone(),
            fallback_snapshot,
            core.sessions.clone(),
            core.locks.clone(),
            memory,
            built.listeners_info_rx,
            tokio::runtime::Handle::current(),
        ));
        let actors = core.into_actors(
            (built.mesh, built.mesh_runner),
            host_io,
            state_runner,
            (health_monitor, memory_coordinator),
            (reclaim_stop, reclaim_task, built.fd_recovery),
        );
        Ok((service, state, data, actors))
    }

    pub(super) fn fd_recovery(&self) -> FdRecovery {
        self.fd_recovery.clone()
    }

    pub(super) async fn stop(self) {
        self.mesh.stop_all().await;
        stop_runner("mesh", self.mesh_runner).await;
        self.sessions.stop_all().await;
        self.reclaim_stop.send_modify(|s| *s = true);
        if let Err(err) = self.reclaim_task.await {
            tracing::debug!(%err, "reclaim task ended with error");
        }
        stop_runner("sessions", self.sessions_runner).await;
        if let Err(err) = self.locks_runner.stop().await {
            tracing::debug!(%err, "locks actor stopped with error");
        }
        if let Err(err) = self.coherence_runner.stop().await {
            tracing::debug!(%err, "coherence actor stopped with error");
        }
        for (name, runner) in [
            ("state", self.state_runner),
            ("budget", self.budget_runner),
            ("ino", self.ino_runner),
            ("dax", self.dax_runner),
        ] {
            stop_runner(name, runner).await;
        }
        self.health_monitor.stop().await;
        self.memory_coordinator.stop().await;
        self.host_io.shutdown().await;
        self.host_io.pool().close().await;
    }
}

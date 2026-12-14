// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::io;
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rustix::io::Errno;
use rustix::process::{Signal, set_parent_process_death_signal};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::{JoinError, JoinHandle, JoinSet};
use voidport_actor::{
    ActorRunner, HostHealthHandle, HostHealthMonitor, IoPool, MemoryCoordinator, MemoryHandle,
    PsiPressureSource,
};
use voidport_backend::StorageBackend;
use voidport_backend_posix::PosixBackend;
use voidport_coherence::{
    CoherenceConfig, CoherenceRunner, CutGuard, spawn_coherence_actor_with_pool,
};
use voidport_host::{FileKind, HostIdentity, HostIo, SynthesizedTimes};
use voidport_locks::{LinuxHostLockBackend, LockRunner, spawn_lock_actor_with_op_pool_and_health};
use voidport_state::{
    Environment, LoadedState, NoopBridge, Registry, StateConfig, StateDocument, StateService,
    rebuild_registry,
};
use voidport_transport::{AcceptGate, Outgoing, PairEnd, PairError, RequestHandler as _};

use super::protocol::{FromWorker, MESH_MAX_FDS, ToWorker, WorkerId};
use super::worker_client::WorkerMeshClient;
use super::worker_loop::{
    NamespaceSyncOp, WorkerLoopState, run_namespace_sync, run_pressure_reporter,
};
use super::{MeshBridge, current_soft_nofile};
use crate::control::service::SERVER_VERSION;
use crate::data::dax::DaxRouter;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::ids::IdSpace;
use crate::data::ino::InoHandle;
use crate::data::plane::DataPlane;
use crate::data::sessions::SessionsHandle;
use crate::reclaim::{ReleaseSignal, run_reclaim};

struct WorkerHostRuntime {
    io_pool: IoPool,
    memory: MemoryHandle,
    memory_coordinator: MemoryCoordinator,
    health: HostHealthHandle,
    health_monitor: HostHealthMonitor,
}

struct WorkerActors {
    sessions_runner: ActorRunner,
    locks_runner: LockRunner,
    coherence_runner: CoherenceRunner,
    state_runner: ActorRunner,
    budget_runner: ActorRunner,
    ino_runner: ActorRunner,
    dax_runner: ActorRunner,
    client_runner: ActorRunner,
    health_monitor: HostHealthMonitor,
    memory_coordinator: MemoryCoordinator,
    host_io: HostIo,
}

impl WorkerActors {
    async fn stop(self) {
        for (name, runner) in [
            ("worker-client", self.client_runner),
            ("sessions", self.sessions_runner),
        ] {
            stop_runner(name, runner).await;
        }
        if let Err(err) = self.locks_runner.stop().await {
            tracing::debug!(%err, "worker locks actor stopped with error");
        }
        if let Err(err) = self.coherence_runner.stop().await {
            tracing::debug!(%err, "worker coherence actor stopped with error");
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

async fn stop_runner(name: &'static str, runner: ActorRunner) {
    if let Err(err) = runner.stop().await {
        tracing::debug!(actor = name, %err, "worker actor stopped with error");
    }
}

struct InitPayload {
    worker_id: WorkerId,
    doc_version: u64,
    document: StateDocument,
    active_cuts: Vec<(u64, u64, u64, u64)>,
    scramble_keys: [u64; 4],
    synthesized_times: SynthesizedTimes,
    node_descriptor_budget: Option<NonZeroUsize>,
    max_token_len: usize,
}

struct WorkerRuntime {
    worker_id: WorkerId,
    plane: Arc<DataPlane>,
    sessions: SessionsHandle,
    client: WorkerMeshClient,
    draining_tx: watch::Sender<bool>,
    reclaim_stop: watch::Sender<bool>,
    reclaim_task: JoinHandle<()>,
    ns_sync_task: JoinHandle<()>,
    pressure_task: JoinHandle<()>,
    ended_task: JoinHandle<()>,
    out_rx: mpsc::UnboundedReceiver<Outgoing>,
    loop_state: WorkerLoopState,
    actors: WorkerActors,
}

fn synthesized_time_from_wire(sec: i64, nsec: u32) -> SystemTime {
    if sec >= 0 {
        SystemTime::UNIX_EPOCH
            .checked_add(Duration::new(sec.cast_unsigned(), nsec))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    } else {
        let neg = Duration::new(sec.unsigned_abs(), 0)
            .saturating_sub(Duration::from_nanos(u64::from(nsec)));
        SystemTime::UNIX_EPOCH
            .checked_sub(neg)
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }
}

async fn receive_init(pair: &PairEnd) -> io::Result<InitPayload> {
    let Some((msg, _fds)) = pair
        .receive::<ToWorker>(MESH_MAX_FDS)
        .await
        .map_err(io::Error::other)?
    else {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "primary closed mesh channel before Init",
        ));
    };
    let ToWorker::Init {
        worker_id,
        doc_version,
        document,
        active_cuts,
        scramble_keys,
        synthesized_sec,
        synthesized_nsec,
        node_descriptor_budget,
        max_token_len,
    } = msg
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected Init as first mesh message",
        ));
    };
    let synthesized_times = SynthesizedTimes::at(synthesized_time_from_wire(
        synthesized_sec,
        synthesized_nsec,
    ));
    Ok(InitPayload {
        worker_id,
        doc_version,
        document,
        active_cuts,
        scramble_keys,
        synthesized_times,
        node_descriptor_budget: node_descriptor_budget.and_then(NonZeroUsize::new),
        max_token_len,
    })
}

type WorkerChannels = (
    watch::Receiver<u64>,
    mpsc::UnboundedReceiver<u64>,
    mpsc::UnboundedReceiver<Outgoing>,
);

fn spawn_worker_state(
    state_file: &PathBuf,
    environment: &Environment,
    document: StateDocument,
    registry: Registry,
    io_pool: &IoPool,
    memory: &voidport_actor::MemoryHandle,
) -> (StateService, ActorRunner) {
    let config = StateConfig::new(
        state_file,
        PathBuf::new(),
        environment.clone(),
        None,
        SERVER_VERSION,
    );
    let loaded = LoadedState { document, registry };
    StateService::spawn_with_memory(
        config,
        loaded,
        io_pool.clone(),
        Arc::new(NoopBridge),
        memory,
    )
}

fn spawn_worker_plane(
    state_file: &PathBuf,
    environment: &Environment,
    init: &InitPayload,
    registry: Registry,
    host_rt: WorkerHostRuntime,
    host_io: &HostIo,
) -> io::Result<(
    Arc<DataPlane>,
    WorkerActors,
    WorkerMeshClient,
    MemoryHandle,
    WorkerChannels,
)> {
    let WorkerHostRuntime {
        io_pool,
        memory,
        memory_coordinator,
        health,
        health_monitor,
    } = host_rt;
    let ids = IdSpace::seeded().map_err(io::Error::other)?;
    let (out_tx, out_rx) = mpsc::unbounded_channel::<Outgoing>();
    let (client, client_runner) = WorkerMeshClient::spawn(out_tx);
    let (releases, released_rx) = ReleaseSignal::new();
    let fd_released = Arc::new(Notify::new());
    let (sessions, sessions_runner) = SessionsHandle::spawn(&memory);
    let (session_ended_tx, session_ended_rx) = mpsc::unbounded_channel::<u64>();
    sessions.attach_session_ended(session_ended_tx);
    let (dax, dax_runner) = DaxRouter::spawn(io_pool.clone());
    let (coherence, coherence_runner) = spawn_coherence_actor_with_pool(
        io_pool.clone(),
        Arc::new(sessions.clone()),
        Arc::new(dax.clone()),
        CoherenceConfig {
            fd_released: Some(Arc::clone(&fd_released)),
            ..CoherenceConfig::default()
        },
        Some(&memory),
    )?;
    coherence.attach_peer_coherence(Arc::new(client.clone()));
    let (locks, locks_runner) = spawn_lock_actor_with_op_pool_and_health(
        Arc::new(LinuxHostLockBackend),
        io_pool.clone(),
        health,
    )?;
    let (ino, ino_runner) = InoHandle::spawn_with_keys(
        init.scramble_keys,
        Some(Arc::new(client.clone())),
        &memory,
        releases.clone(),
    );
    let (budget, budget_runner) = DescriptorBudget::spawn(
        init.node_descriptor_budget,
        io_pool.clone(),
        &memory,
        releases.clone(),
        Arc::clone(&fd_released),
    );
    budget.attach_coherence(coherence.clone());
    let (state, state_runner) = spawn_worker_state(
        state_file,
        environment,
        init.document.clone(),
        registry,
        &io_pool,
        &memory,
    );
    sessions.attach_services(coherence.clone(), locks.clone(), state.clone());
    let actors = WorkerActors {
        sessions_runner,
        locks_runner,
        coherence_runner,
        state_runner,
        budget_runner,
        ino_runner,
        dax_runner,
        client_runner,
        health_monitor,
        memory_coordinator,
        host_io: host_io.clone(),
    };
    let backend: Arc<dyn StorageBackend> = Arc::new(PosixBackend::new());
    let plane = Arc::new(DataPlane {
        state,
        sessions,
        coherence,
        locks,
        ino,
        ids,
        accept_gate: AcceptGate::with_notify(Arc::new(budget.clone()), fd_released),
        budget,
        dax,
        host_io: host_io.clone(),
        backend,
        signer: None,
        max_token_len: init.max_token_len,
        synthesized_times: init.synthesized_times,
        releases,
        mesh: MeshBridge::Worker(client.clone()),
        listeners_slot: watch::channel(None).0,
        listeners_info_tx: watch::channel(Vec::new()).0,
    });
    Ok((
        plane,
        actors,
        client,
        memory,
        (released_rx, session_ended_rx, out_rx),
    ))
}

fn spawn_worker_runtime(
    state_file: &PathBuf,
    environment: Environment,
    init: &InitPayload,
    registry: Registry,
    host_rt: WorkerHostRuntime,
    soft_nofile: u64,
) -> io::Result<WorkerRuntime> {
    let dax_window_len = u64::try_from(rustix::param::page_size())
        .map_err(|_| io::Error::other("invalid page size"))?;
    let io_pool = host_rt.io_pool.clone();
    let host_io = HostIo::with_health(io_pool.clone(), host_rt.health.clone());
    let (plane, actors, client, memory, (released_rx, mut session_ended_rx, out_rx)) =
        spawn_worker_plane(state_file, &environment, init, registry, host_rt, &host_io)?;
    let (draining_tx, draining_rx) = watch::channel(false);
    let (reclaim_stop, reclaim_stop_rx) = watch::channel(false);
    let reclaim_task = tokio::spawn(run_reclaim(
        memory.clone(),
        io_pool.clone(),
        plane.locks.clone(),
        released_rx,
        reclaim_stop_rx,
    ));
    let (ns_sync_tx, ns_sync_rx) = mpsc::unbounded_channel::<NamespaceSyncOp>();
    let ns_sync_task = tokio::spawn(run_namespace_sync(
        ns_sync_rx,
        plane.state.clone(),
        plane.sessions.clone(),
        io_pool.clone(),
        environment,
        init.doc_version,
    ));
    let pressure_task = tokio::spawn(run_pressure_reporter(
        plane.budget.clone(),
        plane.sessions.clone(),
        io_pool,
        client.clone(),
        soft_nofile,
        draining_rx.clone(),
    ));
    let ended_client = client.clone();
    let ended_task = tokio::spawn(async move {
        while let Some(sid) = session_ended_rx.recv().await {
            ended_client.session_ended(sid);
        }
    });
    let loop_state = WorkerLoopState {
        coherence: plane.coherence.clone(),
        sessions: plane.sessions.clone(),
        budget: plane.budget.clone(),
        plane: Arc::clone(&plane),
        client: client.clone(),
        host_io,
        memory,
        dax_window_len,
        draining: false,
        draining_rx,
        ns_sync_tx,
        stream_tasks: JoinSet::new(),
        aux_tasks: JoinSet::new(),
        vhost_conversations: Vec::new(),
        active_peer_cuts: HashMap::new(),
        cancelled_peer_cuts: HashSet::new(),
    };
    Ok(WorkerRuntime {
        worker_id: init.worker_id,
        sessions: plane.sessions.clone(),
        plane,
        client,
        draining_tx,
        reclaim_stop,
        reclaim_task,
        ns_sync_task,
        pressure_task,
        ended_task,
        out_rx,
        loop_state,
        actors,
    })
}

struct DrainHandles {
    pre_drain: Option<JoinHandle<()>>,
    vhost_end: Option<JoinHandle<()>>,
}

impl DrainHandles {
    const fn empty() -> Self {
        Self {
            pre_drain: None,
            vhost_end: None,
        }
    }

    fn start(&mut self, rt: &mut WorkerRuntime) {
        if rt.loop_state.draining {
            return;
        }
        rt.loop_state.draining = true;
        rt.draining_tx.send_modify(|flag| *flag = true);
        rt.loop_state.active_peer_cuts.clear();
        let plane = Arc::clone(&rt.plane);
        self.pre_drain = Some(tokio::spawn(async move {
            plane.on_pre_drain().await;
        }));
        let conversations = std::mem::take(&mut rt.loop_state.vhost_conversations);
        if !conversations.is_empty() {
            self.vhost_end = Some(tokio::task::spawn_blocking(move || {
                for conv in conversations {
                    conv.end();
                }
            }));
        }
    }

    const fn is_done(&self) -> bool {
        self.pre_drain.is_none() && self.vhost_end.is_none()
    }
}

async fn pump_worker_ipc(
    pair: &PairEnd,
    rt: &mut WorkerRuntime,
    sigterm: &mut tokio::signal::unix::Signal,
) -> DrainHandles {
    let (cut_done_tx, mut cut_done_rx) =
        mpsc::unbounded_channel::<(u64, Result<CutGuard, Errno>)>();
    let mut pending_out: Option<Outgoing> = None;
    let mut drain = DrainHandles::empty();
    loop {
        rt.loop_state.reap_finished();
        if pending_out.is_none()
            && let Ok(next) = rt.out_rx.try_recv()
        {
            pending_out = Some(next);
        }
        if rt.loop_state.draining
            && drain.is_done()
            && rt.loop_state.stream_tasks.is_empty()
            && rt.loop_state.aux_tasks.is_empty()
            && pending_out.is_none()
        {
            break;
        }
        tokio::select! {
            biased;
            _ = sigterm.recv() => {
                tracing::info!(worker = rt.worker_id.0, "spillover worker received SIGTERM");
                rt.client.primary_disconnected();
                break;
            }
            sent = send_if_some(pair, pending_out.as_ref()), if pending_out.is_some() => {
                match sent {
                    Ok(()) => pending_out = None,
                    Err(error) => {
                        tracing::debug!(worker = rt.worker_id.0, %error, "worker IPC send failed");
                        rt.client.primary_disconnected();
                        break;
                    }
                }
            }
            next = rt.out_rx.recv(), if pending_out.is_none() => {
                if let Some(msg) = next {
                    pending_out = Some(msg);
                } else {
                    rt.client.primary_disconnected();
                    break;
                }
            }
            done = cut_done_rx.recv() => {
                if let Some((cut_id, res)) = done {
                    rt.loop_state.finish_peer_cut(cut_id, res);
                }
            }
            res = join_opt(drain.pre_drain.as_mut()), if drain.pre_drain.is_some() => {
                drain.pre_drain = None;
                if let Err(err) = res {
                    tracing::error!(worker = rt.worker_id.0, %err, "worker pre-drain task panicked");
                }
            }
            res = join_opt(drain.vhost_end.as_mut()), if drain.vhost_end.is_some() => {
                drain.vhost_end = None;
                if let Err(err) = res {
                    tracing::error!(worker = rt.worker_id.0, %err, "worker vhost-user join task panicked");
                }
            }
            res = rt.loop_state.stream_tasks.join_next(), if rt.loop_state.draining && !rt.loop_state.stream_tasks.is_empty() => {
                if let Some(Err(err)) = res {
                    tracing::error!(worker = rt.worker_id.0, %err, "worker stream task panicked on drain");
                }
            }
            res = rt.loop_state.aux_tasks.join_next(), if rt.loop_state.draining && !rt.loop_state.aux_tasks.is_empty() => {
                if let Some(Err(err)) = res {
                    tracing::error!(worker = rt.worker_id.0, %err, "worker helper task panicked on drain");
                }
            }
            received = pair.receive::<ToWorker>(MESH_MAX_FDS) => {
                match received {
                    Ok(Some((ToWorker::Stop, _))) => {
                        tracing::info!(worker = rt.worker_id.0, "spillover worker draining on Stop");
                        drain.start(rt);
                    }
                    Ok(Some((msg, fds))) => rt.loop_state.handle_message(msg, fds, &cut_done_tx),
                    Ok(None) => {
                        tracing::debug!(worker = rt.worker_id.0, "primary closed mesh IPC channel");
                        rt.client.primary_disconnected();
                        break;
                    }
                    Err(error) => {
                        tracing::debug!(worker = rt.worker_id.0, %error, "worker IPC receive failed");
                        rt.client.primary_disconnected();
                        break;
                    }
                }
            }
        }
    }
    drain
}

async fn join_task(worker_id: WorkerId, label: &'static str, handle: JoinHandle<()>) {
    if let Err(err) = handle.await {
        tracing::debug!(worker = worker_id.0, task = label, %err, "worker task ended with error");
    }
}

async fn drain_join_set(worker_id: WorkerId, label: &'static str, tasks: &mut JoinSet<()>) {
    while let Some(res) = tasks.join_next().await {
        if let Err(err) = res {
            tracing::error!(worker = worker_id.0, task = label, %err, "worker task panicked on shutdown");
        }
    }
}

async fn shutdown_worker(mut rt: WorkerRuntime, mut drain: DrainHandles) {
    let worker_id = rt.worker_id;
    rt.client.primary_disconnected();
    drain.start(&mut rt);
    for (label, handle) in [
        ("pre-drain", drain.pre_drain.take()),
        ("vhost-user join", drain.vhost_end.take()),
    ] {
        if let Some(handle) = handle {
            join_task(worker_id, label, handle).await;
        }
    }
    drain_join_set(worker_id, "stream", &mut rt.loop_state.stream_tasks).await;
    drain_join_set(worker_id, "helper", &mut rt.loop_state.aux_tasks).await;
    drop(rt.loop_state);
    join_task(worker_id, "namespace sync", rt.ns_sync_task).await;
    join_task(worker_id, "pressure", rt.pressure_task).await;
    rt.reclaim_stop.send_modify(|flag| *flag = true);
    join_task(worker_id, "reclaim", rt.reclaim_task).await;
    rt.sessions.stop_all().await;
    drop(rt.plane);
    rt.actors.stop().await;
    join_task(worker_id, "session ended forwarder", rt.ended_task).await;
    tracing::info!(worker = worker_id.0, "spillover worker stopped");
}

pub async fn run_worker(state_file: PathBuf, ipc_fd: OwnedFd) -> io::Result<()> {
    if let Err(error) = set_parent_process_death_signal(Some(Signal::TERM)) {
        tracing::warn!(%error, "failed to set PR_SET_PDEATHSIG for spillover worker");
    }
    let mut sigterm = signal(SignalKind::terminate())?;
    let soft_nofile = current_soft_nofile();
    let pair = PairEnd::new(ipc_fd).map_err(io::Error::other)?;
    let init = receive_init(&pair).await?;

    let (memory, memory_coordinator) =
        MemoryCoordinator::start(PsiPressureSource::system_default());
    let (health, health_monitor) = HostHealthMonitor::start(&memory);
    let io_pool = IoPool::with_health(health.clone())?;
    let environment = Environment::for_state_file(&state_file);
    let doc_for_build = init.document.clone();
    let env_for_build = environment.clone();
    let registry = io_pool
        .spawn(move || rebuild_registry(None, &doc_for_build, &env_for_build))
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;

    let mut rt = spawn_worker_runtime(
        &state_file,
        environment,
        &init,
        registry,
        WorkerHostRuntime {
            io_pool,
            memory,
            memory_coordinator,
            health,
            health_monitor,
        },
        soft_nofile,
    )?;
    for &(cut_id, device, inode, new_size) in &init.active_cuts {
        let file = HostIdentity {
            device,
            inode,
            kind: FileKind::Regular,
        };
        match rt.loop_state.coherence.begin_cut(file, new_size).await {
            Ok(guard) => {
                drop(rt.loop_state.active_peer_cuts.insert(cut_id, guard));
            }
            Err(error) => {
                tracing::error!(
                    worker = init.worker_id.0,
                    cut_id,
                    %error,
                    "worker failed to acquire inherited active cut; aborting startup"
                );
                shutdown_worker(rt, DrainHandles::empty()).await;
                return Err(io::Error::other(format!(
                    "worker {} failed to acquire inherited active cut {cut_id}: {error}",
                    init.worker_id.0
                )));
            }
        }
    }
    tracing::info!(
        worker = init.worker_id.0,
        soft_nofile,
        "spillover worker ready"
    );
    rt.client.send_raw(&FromWorker::Ready { soft_nofile });
    let drain = pump_worker_ipc(&pair, &mut rt, &mut sigterm).await;
    shutdown_worker(rt, drain).await;
    Ok(())
}

async fn send_if_some(pair: &PairEnd, msg: Option<&Outgoing>) -> Result<(), PairError> {
    match msg {
        Some(msg) => pair.send(msg).await,
        None => std::future::pending().await,
    }
}

async fn join_opt(handle: Option<&mut JoinHandle<()>>) -> Result<(), JoinError> {
    match handle {
        Some(handle) => handle.await,
        None => std::future::pending().await,
    }
}

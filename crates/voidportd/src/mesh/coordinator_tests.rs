// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rustix::io::Errno;
use tokio::sync::{Notify, mpsc, watch};
use voidport_actor::{
    ActorHandle, ActorRunner, HealthSnapshot, IoPool, ManualHealth, ManualPressure,
    ManualPressureHandle, MemoryCoordinator, PressureLevel, spawn_actor_with_memory,
};
use voidport_coherence::{CoherenceConfig, CoherenceRunner, spawn_coherence_actor_with_pool};
use voidport_host::SynthesizedTimes;
use voidport_state::{Environment, LoadedState, NoopBridge, Signer, StateConfig, StateService};
use voidport_test_host::TempDir;

use super::coordinator::{CoordMsg, MeshCoordinator, MeshCoordinatorConfig};
use super::coordinator_actor::{MeshCoordinatorActor, WorkerEntry};
use super::link::WorkerOut;
use super::protocol::{FromWorker, WorkerId};
use crate::data::dax::DaxRouter;
use crate::data::ino::InoHandle;
use crate::data::sessions::SessionsHandle;
use crate::reclaim::ReleaseSignal;

fn healthy_snapshot() -> HealthSnapshot {
    HealthSnapshot {
        online_cpus: 4,
        cpu_pressure: PressureLevel::Normal,
        memory_pressure: PressureLevel::Normal,
        io_pressure: PressureLevel::Normal,
        runnable_tasks: Some(1),
        system_threads: Some(64),
        process_threads: Some(8),
        task_headroom: Some(1024),
    }
}

struct TestCoordinatorDeps {
    dir: TempDir,
    pressure: ManualPressureHandle,
    releases: ReleaseSignal,
    released_rx: watch::Receiver<u64>,
    manual_health: ManualHealth,
    config: Option<MeshCoordinatorConfig>,
    memory: voidport_actor::MemoryHandle,
    memory_coord: MemoryCoordinator,
    io_pool: IoPool,
    sessions_runner: ActorRunner,
    dax_runner: ActorRunner,
    coherence_runner: CoherenceRunner,
    ino_runner: ActorRunner,
    state_runner: ActorRunner,
}

impl TestCoordinatorDeps {
    fn new(label: &str, initial: HealthSnapshot) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = TempDir::new(label);
        let (pressure, source) = ManualPressure::new();
        let (memory, memory_coord) = MemoryCoordinator::start(source);
        let (health, manual_health) = ManualHealth::new(initial);
        let io_pool = IoPool::with_health(health.clone())?;
        let (releases, released_rx) = ReleaseSignal::new();
        let (sessions, sessions_runner) = SessionsHandle::spawn(&memory);
        let (dax, dax_runner) = DaxRouter::spawn(io_pool.clone());
        let (coherence, coherence_runner) = spawn_coherence_actor_with_pool(
            io_pool.clone(),
            Arc::new(sessions.clone()),
            Arc::new(dax),
            CoherenceConfig::default(),
            Some(&memory),
        )?;
        let (ino, ino_runner) = InoHandle::spawn(&memory, releases.clone())?;
        let state_file = dir.path().join("state.toml");
        let (state, state_runner) = StateService::spawn_with_memory(
            StateConfig::new(
                &state_file,
                dir.path().join("control.sock"),
                Environment::for_state_file(&state_file),
                None,
                "2.0.0-test",
            ),
            LoadedState::default(),
            io_pool.clone(),
            Arc::new(NoopBridge),
            &memory,
        );
        let signer = Arc::new(Signer::load(None)?);
        let config = MeshCoordinatorConfig {
            worker_program: Some(dir.path().join("missing-voidport-worker")),
            state_file,
            state,
            sessions,
            coherence,
            ino,
            signer,
            io_pool: io_pool.clone(),
            health,
            synthesized_times: SynthesizedTimes::at_startup(),
            node_descriptor_budget: None,
            soft_nofile: 1024,
            fd_released: Arc::new(Notify::new()),
        };
        Ok(Self {
            dir,
            pressure,
            releases,
            released_rx,
            manual_health,
            config: Some(config),
            memory,
            memory_coord,
            io_pool,
            sessions_runner,
            dax_runner,
            coherence_runner,
            ino_runner,
            state_runner,
        })
    }

    fn take_config(&mut self) -> Result<MeshCoordinatorConfig, Box<dyn std::error::Error>> {
        self.config
            .take()
            .ok_or_else(|| "test coordinator config already taken".into())
    }

    async fn stop(self) {
        drop(self.config);
        for runner in [
            self.sessions_runner,
            self.ino_runner,
            self.state_runner,
            self.dax_runner,
        ] {
            assert!(runner.stop().await.is_ok());
        }
        assert!(self.coherence_runner.stop().await.is_ok());
        self.memory_coord.stop().await;
        self.io_pool.close().await;
        drop((self.dir, self.pressure, self.releases, self.released_rx));
    }
}

async fn assert_reuses_worker(
    handle: &ActorHandle<CoordMsg>,
    expected: WorkerId,
) -> Result<(), Box<dyn std::error::Error>> {
    let token = handle
        .ask(|reply| CoordMsg::ReserveSpilloverToken { reply })
        .await??
        .ok_or("expected reservation on existing ready worker")?;
    let reservation = handle
        .ask(|reply| CoordMsg::TakeReservation { token, reply })
        .await?
        .ok_or("expected pending reservation for token")?;
    let reserved_wid = reservation.consume();
    assert_eq!(reserved_wid, expected);
    handle.send(CoordMsg::ReleaseReservation {
        worker_id: reserved_wid,
    })?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pressured_host_returns_none_instead_of_spawning_first_worker()
-> Result<(), Box<dyn std::error::Error>> {
    let mut deps = TestCoordinatorDeps::new("mesh-health-no-worker", healthy_snapshot())?;
    let (coord, coord_runner) = MeshCoordinator::spawn(deps.take_config()?, &deps.memory);

    for stressed in [
        HealthSnapshot {
            cpu_pressure: PressureLevel::Critical,
            ..healthy_snapshot()
        },
        HealthSnapshot {
            memory_pressure: PressureLevel::Elevated,
            ..healthy_snapshot()
        },
        HealthSnapshot {
            io_pressure: PressureLevel::Critical,
            ..healthy_snapshot()
        },
        HealthSnapshot {
            task_headroom: Some(1),
            ..healthy_snapshot()
        },
        HealthSnapshot {
            process_threads: Some(8),
            task_headroom: Some(16),
            ..healthy_snapshot()
        },
    ] {
        deps.manual_health.set(stressed);
        assert_eq!(coord.reserve_spillover_token().await?, None);
        assert!(!coord.has_live_workers());
    }

    coord.stop_all().await;
    assert!(coord_runner.stop().await.is_ok());
    deps.stop().await;
    Ok(())
}

async fn assert_defers_for_snapshots(
    handle: &ActorHandle<CoordMsg>,
    manual_health: &ManualHealth,
    cases: &[HealthSnapshot],
) -> Result<(), Box<dyn std::error::Error>> {
    for &snapshot in cases {
        manual_health.set(snapshot);
        let token = handle
            .ask(|reply| CoordMsg::ReserveSpilloverToken { reply })
            .await??;
        assert_eq!(token, None);
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pressured_host_reuses_ready_worker_and_healthy_host_scales_out()
-> Result<(), Box<dyn std::error::Error>> {
    let mut deps = TestCoordinatorDeps::new("mesh-health-reuse-worker", healthy_snapshot())?;
    let (has_workers_tx, has_workers_rx) = watch::channel(true);
    let (session_owners_tx, session_owners_rx) = watch::channel(HashMap::new());
    let mut actor =
        MeshCoordinatorActor::new(deps.take_config()?, has_workers_tx, session_owners_tx);

    let (worker_tx, worker_rx) = mpsc::unbounded_channel::<WorkerOut>();
    let existing_wid = WorkerId(1);
    drop(actor.workers.insert(
        existing_wid,
        WorkerEntry {
            tx: worker_tx,
            ready: true,
            soft_nofile: 1024,
            pressured: false,
            stopping: false,
            sessions: HashSet::from([42]),
            counted_inos: HashMap::new(),
            reserved_handoffs: 0,
            vhost_conversations: 0,
            ready_waiters: Vec::new(),
        },
    ));
    let (handle, actor_runner) = spawn_actor_with_memory(actor, &deps.memory);

    let hard_stressed = [
        HealthSnapshot {
            cpu_pressure: PressureLevel::Critical,
            ..healthy_snapshot()
        },
        HealthSnapshot {
            memory_pressure: PressureLevel::Critical,
            ..healthy_snapshot()
        },
        HealthSnapshot {
            process_threads: Some(8),
            task_headroom: Some(12),
            ..healthy_snapshot()
        },
    ];

    deps.manual_health.set(HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        ..healthy_snapshot()
    });
    assert_reuses_worker(&handle, existing_wid).await?;
    for stressed in hard_stressed {
        deps.manual_health.set(stressed);
        assert_reuses_worker(&handle, existing_wid).await?;
    }

    handle.send(CoordMsg::FromWorker {
        worker_id: existing_wid,
        msg: FromWorker::FdPressure {
            resident: 2,
            unnamed: 0,
            budget: Some(2),
            open_fds: 64,
            soft_nofile: 1024,
            hit_emfile: true,
        },
        fds: Vec::new(),
    })?;

    assert_defers_for_snapshots(&handle, &deps.manual_health, &hard_stressed).await?;
    assert_defers_for_snapshots(
        &handle,
        &deps.manual_health,
        &[HealthSnapshot {
            online_cpus: 1,
            process_threads: Some(8),
            task_headroom: Some(12),
            ..healthy_snapshot()
        }],
    )
    .await?;

    deps.manual_health.set(HealthSnapshot {
        online_cpus: 1,
        ..healthy_snapshot()
    });
    let fd_overflow_spawn = handle
        .ask(|reply| CoordMsg::ReserveSpilloverToken { reply })
        .await?;
    assert_eq!(fd_overflow_spawn, Err(Errno::IO));

    deps.manual_health.set(healthy_snapshot());
    let spawn_attempt = handle
        .ask(|reply| CoordMsg::ReserveSpilloverToken { reply })
        .await?;
    assert_eq!(spawn_attempt, Err(Errno::IO));

    handle.send(CoordMsg::WorkerExited {
        worker_id: existing_wid,
    })?;
    handle.ask(|reply| CoordMsg::StopAll { reply }).await?;
    assert!(actor_runner.stop().await.is_ok());
    drop((has_workers_rx, session_owners_rx, worker_rx));
    deps.stop().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fd_overflow_spawn_stops_when_active_workers_exhaust_headroom()
-> Result<(), Box<dyn std::error::Error>> {
    let mut deps = TestCoordinatorDeps::new("mesh-health-fd-headroom", healthy_snapshot())?;
    let (has_workers_tx, has_workers_rx) = watch::channel(true);
    let (session_owners_tx, session_owners_rx) = watch::channel(HashMap::new());
    let mut actor =
        MeshCoordinatorActor::new(deps.take_config()?, has_workers_tx, session_owners_tx);

    let mut worker_rxs = Vec::new();
    for wid in [WorkerId(1), WorkerId(2)] {
        let (worker_tx, worker_rx) = mpsc::unbounded_channel::<WorkerOut>();
        worker_rxs.push(worker_rx);
        drop(actor.workers.insert(
            wid,
            WorkerEntry {
                tx: worker_tx,
                ready: true,
                soft_nofile: 1024,
                pressured: true,
                stopping: false,
                sessions: HashSet::from([wid.0]),
                counted_inos: HashMap::new(),
                reserved_handoffs: 0,
                vhost_conversations: 0,
                ready_waiters: Vec::new(),
            },
        ));
    }
    let (handle, actor_runner) = spawn_actor_with_memory(actor, &deps.memory);

    deps.manual_health.set(HealthSnapshot {
        online_cpus: 1,
        process_threads: Some(8),
        task_headroom: Some(20),
        ..healthy_snapshot()
    });
    let capped = handle
        .ask(|reply| CoordMsg::ReserveSpilloverToken { reply })
        .await??;
    assert_eq!(capped, None);

    deps.manual_health.set(HealthSnapshot {
        online_cpus: 1,
        process_threads: Some(8),
        task_headroom: Some(24),
        ..healthy_snapshot()
    });
    let allowed = handle
        .ask(|reply| CoordMsg::ReserveSpilloverToken { reply })
        .await?;
    assert_eq!(allowed, Err(Errno::IO));

    for wid in [WorkerId(1), WorkerId(2)] {
        handle.send(CoordMsg::WorkerExited { worker_id: wid })?;
    }
    handle.ask(|reply| CoordMsg::StopAll { reply }).await?;
    assert!(actor_runner.stop().await.is_ok());
    drop((has_workers_rx, session_owners_rx, worker_rxs));
    deps.stop().await;
    Ok(())
}

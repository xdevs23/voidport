// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc as std_mpsc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use tokio::sync::{Notify, oneshot, watch};
use tokio::time::timeout;
use voidport_actor::{
    ActorRunner, FairKey, HealthSnapshot, IoPool, ManualHealth, ManualPressure,
    ManualPressureHandle, MemoryCoordinator, PressureLevel, current_fair_key, with_fair_key,
};
use voidport_backend::StorageBackend;
use voidport_backend_posix::PosixBackend;
use voidport_coherence::{CoherenceConfig, CoherenceRunner, spawn_coherence_actor_with_pool};
use voidport_host::{HostIo, SynthesizedTimes};
use voidport_linux_limits::LIMITS;
use voidport_locks::{LinuxHostLockBackend, LockRunner, spawn_lock_actor_with_op_pool_and_health};
use voidport_proto::frame::FrameWriter;
use voidport_proto::message::{RequestBody, RequestHead};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::handshake::{HelloRequest, Mutability, RemovedNames};
use voidport_proto::ops::node::StatfsRequest;
use voidport_state::{
    Environment, LoadedState, NoopBridge, Signer, StateConfig, StateDocument, StateService,
    rebuild_registry,
};
use voidport_transport::{AcceptGate, FrameOutcome, HelloOutcome, Peer, RequestHandler, Transport};

use super::DataPlane;
use crate::data::dax::DaxRouter;
use crate::data::descriptor_budget::DescriptorBudget;
use crate::data::ids::IdSpace;
use crate::data::ino::InoHandle;
use crate::data::node::ROOT_NODE_ID;
use crate::data::sessions::SessionsHandle;
use crate::mesh::{MeshBridge, MeshCoordinator, MeshCoordinatorConfig};
use crate::reclaim::ReleaseSignal;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct PlaneFixture {
    _dir: voidport_test_host::TempDir,
    plane: Arc<DataPlane>,
    io_pool: IoPool,
    _health: ManualHealth,
    _pressure: ManualPressureHandle,
    _rel_rx: watch::Receiver<u64>,
    coord: MemoryCoordinator,
    coherence_runner: CoherenceRunner,
    locks_runner: LockRunner,
    runners: Vec<ActorRunner>,
}

fn single_worker_health() -> HealthSnapshot {
    HealthSnapshot {
        online_cpus: 1,
        cpu_pressure: PressureLevel::Elevated,
        memory_pressure: PressureLevel::Normal,
        io_pressure: PressureLevel::Normal,
        runnable_tasks: Some(0),
        system_threads: Some(100),
        process_threads: Some(10),
        task_headroom: Some(100),
    }
}

fn spawn_test_state(
    dir: &std::path::Path,
    io_pool: &IoPool,
    memory: &voidport_actor::MemoryHandle,
) -> TestResult<(std::path::PathBuf, StateService, ActorRunner)> {
    let root_dir = dir.join("root");
    std::fs::create_dir_all(&root_dir)?;
    let state_file = dir.join("state.toml");
    let env = Environment::for_state_file(&state_file);
    let toml = format!(
        "[[namespaces]]\nname = \"work\"\n\n[[namespaces.rules]]\npath = \"/share\"\ntarget = {:?}\nmode = \"rw\"\n",
        root_dir.to_string_lossy()
    );
    let document = StateDocument::from_toml(&toml)?;
    let registry = rebuild_registry(None, &document, &env)?;
    let (state, runner) = StateService::spawn_with_memory(
        StateConfig::new(
            &state_file,
            dir.join("control.sock"),
            env,
            None,
            "2.0.0-test",
        ),
        LoadedState { document, registry },
        io_pool.clone(),
        Arc::new(NoopBridge),
        memory,
    );
    Ok((state_file, state, runner))
}

impl PlaneFixture {
    fn new(tag: &str) -> TestResult<Self> {
        let dir = voidport_test_host::TempDir::new(tag);
        let (health_handle, health) = ManualHealth::new(single_worker_health());
        let io_pool = IoPool::with_health(health_handle.clone())?;
        let host_io = HostIo::with_health(io_pool.clone(), health_handle.clone());
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, rel_rx) = ReleaseSignal::new();
        let fd_released = Arc::new(Notify::new());

        let (sessions, sessions_runner) = SessionsHandle::spawn(&memory);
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
        let (locks, locks_runner) = spawn_lock_actor_with_op_pool_and_health(
            Arc::new(LinuxHostLockBackend),
            io_pool.clone(),
            health_handle.clone(),
        )?;
        let (ino, ino_runner) = InoHandle::spawn(&memory, releases.clone())?;
        let (budget, budget_runner) = DescriptorBudget::spawn(
            None,
            io_pool.clone(),
            &memory,
            releases.clone(),
            Arc::clone(&fd_released),
        );
        budget.attach_coherence(coherence.clone());

        let (state_file, state, state_runner) = spawn_test_state(dir.path(), &io_pool, &memory)?;
        sessions.attach_services(coherence.clone(), locks.clone(), state.clone());

        let signer = Arc::new(Signer::load(None)?);
        let synthesized_times = SynthesizedTimes::at_startup();
        let (mesh, mesh_runner) = MeshCoordinator::spawn(
            MeshCoordinatorConfig {
                worker_program: None,
                state_file,
                state: state.clone(),
                sessions: sessions.clone(),
                coherence: coherence.clone(),
                ino: ino.clone(),
                signer: Arc::clone(&signer),
                io_pool: io_pool.clone(),
                health: health_handle,
                synthesized_times,
                node_descriptor_budget: None,
                soft_nofile: 4096,
                fd_released: Arc::clone(&fd_released),
            },
            &memory,
        );
        let accept_gate = AcceptGate::with_notify(Arc::new(budget.clone()), fd_released);
        let (listeners_slot, _) = watch::channel(None);
        let (listeners_info_tx, _) = watch::channel(Vec::new());
        let max_token_len = signer.longest();
        let backend: Arc<dyn StorageBackend> = Arc::new(PosixBackend::new());
        let plane = Arc::new(DataPlane {
            state,
            sessions,
            coherence,
            locks,
            ino,
            ids: IdSpace::seeded()?,
            budget,
            dax,
            host_io,
            backend,
            signer: Some(signer),
            max_token_len,
            synthesized_times,
            accept_gate,
            releases,
            mesh: MeshBridge::Primary(mesh),
            listeners_slot,
            listeners_info_tx,
        });

        Ok(Self {
            _dir: dir,
            plane,
            io_pool,
            _health: health,
            _pressure: pressure,
            _rel_rx: rel_rx,
            coord,
            coherence_runner,
            locks_runner,
            runners: vec![
                mesh_runner,
                sessions_runner,
                budget_runner,
                dax_runner,
                ino_runner,
                state_runner,
            ],
        })
    }

    async fn mount_session(&self, request_id: u64) -> TestResult<(u64, u64)> {
        let hello = encode_request(
            request_id,
            0,
            &HelloRequest::new(4, 6, RemovedNames::Ignored, Mutability::Mutable),
            b"work/share",
        )?;
        let peer = Peer::new(Transport::Unix, "fair-key-test");
        let HelloOutcome::Accepted(accepted) =
            self.plane.on_hello(&peer, request_id, hello, None).await
        else {
            return Err("expected HelloOutcome::Accepted".into());
        };
        let conn_id = accepted.connection_id;
        let session_id = self
            .plane
            .sessions
            .route(conn_id)
            .ok_or("missing session route after hello")?
            .session
            .id();
        assert_eq!(accepted.session_id, session_id);
        Ok((conn_id, session_id))
    }

    async fn stop(self) -> TestResult {
        self.plane.sessions.stop_all().await;
        for runner in self.runners {
            runner.stop().await?;
        }
        self.coherence_runner.stop().await?;
        self.locks_runner.stop().await?;
        self.coord.stop().await;
        self.plane.host_io.shutdown().await;
        self.io_pool.close().await;
        Ok(())
    }
}

fn encode_request<M: RequestBody>(
    request_id: u64,
    node_id: u64,
    body: &M,
    payload: &[u8],
) -> TestResult<Vec<u8>> {
    let mut buffer = vec![0u8; FrameWriter::request_len::<M>(payload.len())];
    let mut writer = FrameWriter::request(
        &mut buffer,
        &LIMITS,
        request_id,
        &RequestHead::new(node_id, 0, 0, 0),
        body,
    )?;
    if !payload.is_empty() {
        writer.payload(payload)?;
    }
    Ok(writer.finish()?.to_vec())
}

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct TaskWake(Notify);

impl Wake for TaskWake {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

type PendingFrame = Pin<Box<dyn Future<Output = FrameOutcome> + Send>>;

async fn block_single_worker(pool: &IoPool, key: FairKey) -> TestResult<std_mpsc::Sender<()>> {
    let (entered_tx, entered_rx) = oneshot::channel();
    let (release_tx, release_rx) = std_mpsc::channel::<()>();
    let submitted = with_fair_key(key, async {
        pool.submit_detached(move || {
            assert!(entered_tx.send(()).is_ok());
            assert_eq!(release_rx.recv(), Ok(()));
        })
    })
    .await;
    assert_eq!(submitted, Ok(()));
    timeout(TEST_TIMEOUT, entered_rx).await??;
    assert_eq!(pool.worker_count(), 1);
    Ok(release_tx)
}

async fn enqueue_backlog(
    pool: &IoPool,
    key: FairKey,
    count: usize,
) -> TestResult<(Arc<AtomicUsize>, Vec<std_mpsc::Sender<()>>)> {
    let done = Arc::new(AtomicUsize::new(0));
    let mut gates = Vec::with_capacity(count);
    with_fair_key(key, async {
        for _ in 0..count {
            let (tx, rx) = std_mpsc::channel::<()>();
            gates.push(tx);
            let done_clone = Arc::clone(&done);
            assert_eq!(
                pool.submit_detached(move || {
                    assert_eq!(rx.recv(), Ok(()));
                    let prev = done_clone.fetch_add(1, Ordering::AcqRel);
                    assert!(prev < count);
                }),
                Ok(())
            );
        }
    })
    .await;
    Ok((done, gates))
}

async fn drive_statfs_into_io_pool(
    plane: &Arc<DataPlane>,
    conn_id: u64,
    request_id: u64,
) -> TestResult<PendingFrame> {
    let frame = encode_request(request_id, ROOT_NODE_ID, &StatfsRequest, &[])?;
    let baseline_backend_refs = Arc::strong_count(&plane.backend);
    let plane_task = Arc::clone(plane);
    let mut fut: PendingFrame = Box::pin(async move {
        plane_task
            .on_frame(conn_id, request_id, Opcode::Statfs, frame)
            .await
    });
    let wake = Arc::new(TaskWake(Notify::new()));
    let waker = Waker::from(Arc::clone(&wake));
    timeout(TEST_TIMEOUT, async {
        loop {
            let mut notified = std::pin::pin!(wake.0.notified());
            let already_notified = notified.as_mut().enable();
            let mut cx = Context::from_waker(&waker);
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(_) => {
                    return Err::<(), Box<dyn std::error::Error>>(
                        "statfs completed before worker was released".into(),
                    );
                }
                Poll::Pending => {}
            }
            if Arc::strong_count(&plane.backend) > baseline_backend_refs {
                return Ok(());
            }
            if !already_notified {
                notified.await;
            }
        }
    })
    .await??;
    Ok(fut)
}

#[tokio::test(flavor = "current_thread")]
async fn data_plane_dispatch_sets_session_fair_key_and_avoids_cross_session_starvation()
-> TestResult {
    const BACKLOG: usize = 16;

    let fixture = PlaneFixture::new("data-plane-fair-key")?;
    assert_eq!(current_fair_key(), FairKey::Global);

    let (conn_a, session_a) = fixture.mount_session(1).await?;
    let (conn_b, session_b) = fixture.mount_session(2).await?;
    assert_ne!(session_a, session_b);
    assert_eq!(current_fair_key(), FairKey::Global);

    let observed_a = fixture
        .plane
        .with_session_route(conn_a, FairKey::Global, |route| async move {
            assert_eq!(route.session.id(), session_a);
            current_fair_key()
        })
        .await;
    let observed_b = fixture
        .plane
        .with_session_route(conn_b, FairKey::Global, |route| async move {
            assert_eq!(route.session.id(), session_b);
            current_fair_key()
        })
        .await;
    let observed_missing = fixture
        .plane
        .with_session_route(u64::MAX, FairKey::Global, |_| async {
            FairKey::Session(u64::MAX)
        })
        .await;
    assert_eq!(observed_a, FairKey::Session(session_a));
    assert_eq!(observed_b, FairKey::Session(session_b));
    assert_eq!(observed_missing, FairKey::Global);
    assert_eq!(current_fair_key(), FairKey::Global);

    let release_global = block_single_worker(&fixture.io_pool, FairKey::Global).await?;
    let (global_done, global_gates) =
        enqueue_backlog(&fixture.io_pool, FairKey::Global, BACKLOG).await?;
    let first_task = drive_statfs_into_io_pool(&fixture.plane, conn_a, 10).await?;
    assert!(release_global.send(()).is_ok());
    assert!(matches!(
        timeout(TEST_TIMEOUT, first_task).await?,
        FrameOutcome::Fixed(_)
    ));
    assert_eq!(global_done.load(Ordering::Acquire), 0);
    for gate in global_gates {
        assert!(gate.send(()).is_ok());
    }
    timeout(TEST_TIMEOUT, fixture.io_pool.wait_epoch_drained()).await?;
    assert_eq!(global_done.load(Ordering::Acquire), BACKLOG);

    let release_a = block_single_worker(&fixture.io_pool, FairKey::Session(session_a)).await?;
    let (a_done, a_gates) =
        enqueue_backlog(&fixture.io_pool, FairKey::Session(session_a), BACKLOG).await?;
    let second_task = drive_statfs_into_io_pool(&fixture.plane, conn_b, 11).await?;
    assert!(release_a.send(()).is_ok());
    assert!(matches!(
        timeout(TEST_TIMEOUT, second_task).await?,
        FrameOutcome::Fixed(_)
    ));
    assert_eq!(a_done.load(Ordering::Acquire), 0);
    for gate in a_gates {
        assert!(gate.send(()).is_ok());
    }
    timeout(TEST_TIMEOUT, fixture.io_pool.wait_epoch_drained()).await?;
    assert_eq!(a_done.load(Ordering::Acquire), BACKLOG);

    let release_same = block_single_worker(&fixture.io_pool, FairKey::Session(session_a)).await?;
    let same_done = Arc::new(AtomicUsize::new(0));
    with_fair_key(FairKey::Session(session_a), async {
        for _ in 0..BACKLOG {
            let done_clone = Arc::clone(&same_done);
            assert_eq!(
                fixture.io_pool.submit_detached(move || {
                    let prev = done_clone.fetch_add(1, Ordering::AcqRel);
                    assert!(prev < BACKLOG);
                }),
                Ok(())
            );
        }
    })
    .await;
    let same_bucket_task = drive_statfs_into_io_pool(&fixture.plane, conn_a, 12).await?;
    assert!(release_same.send(()).is_ok());
    assert!(matches!(
        timeout(TEST_TIMEOUT, same_bucket_task).await?,
        FrameOutcome::Fixed(_)
    ));
    assert_eq!(same_done.load(Ordering::Acquire), BACKLOG);

    fixture.stop().await
}

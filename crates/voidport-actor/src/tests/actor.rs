// SPDX-License-Identifier: AGPL-3.0-only

use std::future::{self, Future};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use tokio::sync::{Barrier, Notify, mpsc, oneshot};

use crate::{
    Actor, ActorContext, ActorError, Control, ManualPressure, MemoryCoordinator, PressureLevel,
    Reply, spawn_actor, spawn_actor_with_memory,
};

enum CounterMsg {
    Inc(Reply<usize>),
}

struct CounterActor {
    count: usize,
    stopped: Arc<AtomicUsize>,
}

impl Actor for CounterActor {
    type Message = CounterMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            CounterMsg::Inc(reply) => {
                self.count += 1;
                reply.send(self.count);
                future::ready(Control::Continue)
            }
        }
    }

    fn on_stop(
        &mut self,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        let prev = self.stopped.fetch_add(1, Ordering::SeqCst);
        assert_eq!(prev, 0);
        future::ready(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_ask_and_stop_race_torture() {
    const ITERATIONS: usize = 1_000;
    const CALLERS: usize = 4;

    for _ in 0..ITERATIONS {
        let stopped = Arc::new(AtomicUsize::new(0));
        let (handle, runner) = spawn_actor(CounterActor {
            count: 0,
            stopped: Arc::clone(&stopped),
        });
        let start = Arc::new(Barrier::new(CALLERS + 1));
        let mut caller_tasks = Vec::with_capacity(CALLERS);

        for _ in 0..CALLERS {
            let h = handle.clone();
            let b = Arc::clone(&start);
            caller_tasks.push(tokio::spawn(async move {
                let wait = b.wait().await;
                for _ in 0..4 {
                    match h.ask(CounterMsg::Inc).await {
                        Ok(n) => assert!(n >= 1),
                        Err(ActorError::Stopped) => break,
                    }
                }
                wait.is_leader()
            }));
        }

        let wait = start.wait().await;
        assert_eq!(runner.stop().await, Ok(()));

        let mut leaders = usize::from(wait.is_leader());
        for task in caller_tasks {
            let joined = task.await;
            assert!(joined.is_ok());
            if let Ok(is_leader) = joined {
                leaders += usize::from(is_leader);
            }
        }
        assert_eq!(leaders, 1);
        assert_eq!(stopped.load(Ordering::SeqCst), 1);
    }
}

enum WeakSelfMsg {
    SpawnChild(Reply<()>),
}

struct WeakSelfActor {
    stopped: Arc<AtomicBool>,
}

impl Actor for WeakSelfActor {
    type Message = WeakSelfMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        match msg {
            WeakSelfMsg::SpawnChild(reply) => {
                let weak = ctx.weak_self();
                ctx.spawn(async move {
                    let upgraded = weak.upgrade();
                    assert!(upgraded.is_some());
                    drop(upgraded);
                    reply.send(());
                });
                future::ready(Control::Continue)
            }
        }
    }

    fn on_stop(
        &mut self,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        self.stopped.store(true, Ordering::SeqCst);
        future::ready(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actor_stops_when_all_handles_drop_despite_weak_self() {
    let stopped = Arc::new(AtomicBool::new(false));
    let (handle, runner) = spawn_actor(WeakSelfActor {
        stopped: Arc::clone(&stopped),
    });

    assert_eq!(handle.ask(WeakSelfMsg::SpawnChild).await, Ok(()));
    drop(handle);

    assert_eq!(runner.join().await, Ok(()));
    assert!(stopped.load(Ordering::SeqCst));
}

enum OomMsg {
    Work { id: usize, reply: Reply<usize> },
    Fire(usize),
}

struct OomActor {
    oom_active: Arc<AtomicBool>,
    parked_notify: Arc<Notify>,
    reclaim_notify: Arc<Notify>,
    reclaimed_count: Arc<AtomicUsize>,
    reclaim_frees_memory: bool,
    processed_tx: mpsc::UnboundedSender<usize>,
    stopped: Arc<AtomicBool>,
}

impl Actor for OomActor {
    type Message = OomMsg;

    fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = Control<Self::Message>> + Send {
        if self.oom_active.load(Ordering::SeqCst) {
            self.parked_notify.notify_one();
            return future::ready(Control::Oom(msg));
        }
        match msg {
            OomMsg::Work { id, reply } => {
                assert!(self.processed_tx.send(id).is_ok());
                reply.send(id);
            }
            OomMsg::Fire(id) => {
                assert!(self.processed_tx.send(id).is_ok());
            }
        }
        future::ready(Control::Continue)
    }

    fn on_reclaim(
        &mut self,
        _level: PressureLevel,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = bool> + Send {
        let prev = self.reclaimed_count.fetch_add(1, Ordering::SeqCst);
        assert!(prev < usize::MAX);
        self.reclaim_notify.notify_one();
        if self.reclaim_frees_memory {
            self.oom_active.store(false, Ordering::SeqCst);
            future::ready(true)
        } else {
            future::ready(false)
        }
    }

    fn on_stop(
        &mut self,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> impl Future<Output = ()> + Send {
        self.stopped.store(true, Ordering::SeqCst);
        future::ready(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oom_queue_front_preemption_reclaim_and_replay_in_order() {
    let (_pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, coord) = MemoryCoordinator::start(pressure_rx);

    let oom_active = Arc::new(AtomicBool::new(true));
    let parked_notify = Arc::new(Notify::new());
    let reclaim_notify = Arc::new(Notify::new());
    let reclaimed_count = Arc::new(AtomicUsize::new(0));
    let (processed_tx, mut processed_rx) = mpsc::unbounded_channel();
    let stopped = Arc::new(AtomicBool::new(false));

    let mut external_reclaim = memory.subscribe_reclaim();
    let external_seen = Arc::new(Notify::new());
    let external_seen_tx = Arc::clone(&external_seen);
    let oom_for_reclaimer = Arc::clone(&oom_active);
    let release_reclaim = Arc::new(Notify::new());
    let release_reclaim_wait = Arc::clone(&release_reclaim);

    let reclaimer_task = tokio::spawn(async move {
        let level = external_reclaim.next_reclaim().await;
        assert_eq!(level, Some(PressureLevel::Critical));
        external_seen_tx.notify_one();
        release_reclaim_wait.notified().await;
        oom_for_reclaimer.store(false, Ordering::SeqCst);
        external_reclaim.report_reclaimed();
    });

    let (handle, runner) = spawn_actor_with_memory(
        OomActor {
            oom_active: Arc::clone(&oom_active),
            parked_notify: Arc::clone(&parked_notify),
            reclaim_notify: Arc::clone(&reclaim_notify),
            reclaimed_count: Arc::clone(&reclaimed_count),
            reclaim_frees_memory: false,
            processed_tx,
            stopped: Arc::clone(&stopped),
        },
        &memory,
    );

    let h1 = handle.clone();
    let t1 = tokio::spawn(async move { h1.ask(|reply| OomMsg::Work { id: 1, reply }).await });

    parked_notify.notified().await;

    assert_eq!(handle.send(OomMsg::Fire(2)), Ok(()));
    assert_eq!(handle.send(OomMsg::Fire(3)), Ok(()));
    let h4 = handle.clone();
    let t4 = tokio::spawn(async move { h4.ask(|reply| OomMsg::Work { id: 4, reply }).await });

    external_seen.notified().await;
    if reclaimed_count.load(Ordering::SeqCst) == 0 {
        reclaim_notify.notified().await;
    }

    assert!(processed_rx.try_recv().is_err());
    release_reclaim.notify_one();

    assert_eq!(t1.await.ok(), Some(Ok(1)));
    assert_eq!(t4.await.ok(), Some(Ok(4)));
    assert!(reclaimer_task.await.is_ok());

    let mut order = Vec::new();
    while let Ok(id) = processed_rx.try_recv() {
        order.push(id);
    }
    assert_eq!(order, vec![1, 2, 3, 4]);

    assert_eq!(runner.stop().await, Ok(()));
    assert!(stopped.load(Ordering::SeqCst));
    coord.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oom_parked_actor_self_reclaim_wakes_and_replays() {
    let (_pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, coord) = MemoryCoordinator::start(pressure_rx);

    let (processed_tx, mut processed_rx) = mpsc::unbounded_channel();
    let reclaimed_count = Arc::new(AtomicUsize::new(0));
    let (handle, runner) = spawn_actor_with_memory(
        OomActor {
            oom_active: Arc::new(AtomicBool::new(true)),
            parked_notify: Arc::new(Notify::new()),
            reclaim_notify: Arc::new(Notify::new()),
            reclaimed_count: Arc::clone(&reclaimed_count),
            reclaim_frees_memory: true,
            processed_tx,
            stopped: Arc::new(AtomicBool::new(false)),
        },
        &memory,
    );

    assert_eq!(
        handle.ask(|reply| OomMsg::Work { id: 11, reply }).await,
        Ok(11)
    );
    assert!(reclaimed_count.load(Ordering::SeqCst) >= 1);
    assert_eq!(processed_rx.try_recv(), Ok(11));

    assert_eq!(runner.stop().await, Ok(()));
    coord.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oom_parked_actor_stops_immediately_without_hanging() {
    let (_pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, coord) = MemoryCoordinator::start(pressure_rx);

    let parked_notify = Arc::new(Notify::new());
    let stopped = Arc::new(AtomicBool::new(false));
    let (processed_tx, _processed_rx) = mpsc::unbounded_channel();
    let (handle, runner) = spawn_actor_with_memory(
        OomActor {
            oom_active: Arc::new(AtomicBool::new(true)),
            parked_notify: Arc::clone(&parked_notify),
            reclaim_notify: Arc::new(Notify::new()),
            reclaimed_count: Arc::new(AtomicUsize::new(0)),
            reclaim_frees_memory: false,
            processed_tx,
            stopped: Arc::clone(&stopped),
        },
        &memory,
    );

    let ask_task = tokio::spawn({
        let h = handle.clone();
        async move { h.ask(|reply| OomMsg::Work { id: 99, reply }).await }
    });

    parked_notify.notified().await;
    assert_eq!(runner.stop().await, Ok(()));
    assert_eq!(ask_task.await.ok(), Some(Err(ActorError::Stopped)));
    assert!(stopped.load(Ordering::SeqCst));
    coord.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oom_parked_actor_wakes_when_pressure_drops_to_normal() {
    let (pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, coord) = MemoryCoordinator::start(pressure_rx);
    let mut pressure_sub = memory.subscribe_reclaim();

    assert_eq!(pressure_tx.set(PressureLevel::Critical), Ok(()));
    assert_eq!(
        pressure_sub.next_reclaim().await,
        Some(PressureLevel::Critical)
    );
    assert_eq!(memory.pressure(), PressureLevel::Critical);

    let oom_active = Arc::new(AtomicBool::new(true));
    let parked_notify = Arc::new(Notify::new());
    let (processed_tx, _processed_rx) = mpsc::unbounded_channel();
    let (handle, runner) = spawn_actor_with_memory(
        OomActor {
            oom_active: Arc::clone(&oom_active),
            parked_notify: Arc::clone(&parked_notify),
            reclaim_notify: Arc::new(Notify::new()),
            reclaimed_count: Arc::new(AtomicUsize::new(0)),
            reclaim_frees_memory: false,
            processed_tx,
            stopped: Arc::new(AtomicBool::new(false)),
        },
        &memory,
    );

    let ask_task = tokio::spawn({
        let h = handle.clone();
        async move { h.ask(|reply| OomMsg::Work { id: 7, reply }).await }
    });

    parked_notify.notified().await;
    oom_active.store(false, Ordering::SeqCst);
    assert_eq!(pressure_tx.set(PressureLevel::Normal), Ok(()));

    assert_eq!(ask_task.await.ok(), Some(Ok(7)));
    assert_eq!(runner.stop().await, Ok(()));
    coord.stop().await;
}

struct WindowRaceActor {
    oom_once: Arc<AtomicBool>,
    entered_tx: Option<oneshot::Sender<()>>,
    proceed_rx: Option<oneshot::Receiver<()>>,
}

impl Actor for WindowRaceActor {
    type Message = OomMsg;

    async fn handle(
        &mut self,
        msg: Self::Message,
        _ctx: &mut ActorContext<Self::Message>,
    ) -> Control<Self::Message> {
        if self.oom_once.load(Ordering::SeqCst) {
            if let Some(tx) = self.entered_tx.take() {
                Reply::new(tx).send(());
            }
            if let Some(rx) = self.proceed_rx.take() {
                assert_eq!(rx.await, Ok(()));
            }
            return Control::Oom(msg);
        }
        if let OomMsg::Work { id, reply } = msg {
            reply.send(id);
        }
        Control::Continue
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oom_lost_wakeup_window_before_park_replays_immediately() {
    let (_pressure_tx, pressure_rx) = ManualPressure::new();
    let (memory, coord) = MemoryCoordinator::start(pressure_rx);

    let oom_once = Arc::new(AtomicBool::new(true));
    let (entered_tx, entered_rx) = oneshot::channel();
    let (proceed_tx, proceed_rx) = oneshot::channel();

    let (handle, runner) = spawn_actor_with_memory(
        WindowRaceActor {
            oom_once: Arc::clone(&oom_once),
            entered_tx: Some(entered_tx),
            proceed_rx: Some(proceed_rx),
        },
        &memory,
    );

    let ask_task = tokio::spawn({
        let h = handle.clone();
        async move { h.ask(|reply| OomMsg::Work { id: 55, reply }).await }
    });

    assert_eq!(entered_rx.await, Ok(()));
    oom_once.store(false, Ordering::SeqCst);
    memory.signal_memory_available();
    assert_eq!(proceed_tx.send(()), Ok(()));

    assert_eq!(ask_task.await.ok(), Some(Ok(55)));
    assert_eq!(runner.stop().await, Ok(()));
    coord.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oom_without_coordinator_drops_request_without_spinning() {
    let oom_active = Arc::new(AtomicBool::new(true));
    let (processed_tx, mut processed_rx) = mpsc::unbounded_channel();
    let (handle, runner) = spawn_actor(OomActor {
        oom_active: Arc::clone(&oom_active),
        parked_notify: Arc::new(Notify::new()),
        reclaim_notify: Arc::new(Notify::new()),
        reclaimed_count: Arc::new(AtomicUsize::new(0)),
        reclaim_frees_memory: false,
        processed_tx,
        stopped: Arc::new(AtomicBool::new(false)),
    });

    assert_eq!(
        handle.ask(|reply| OomMsg::Work { id: 1, reply }).await,
        Err(ActorError::Stopped)
    );
    oom_active.store(false, Ordering::SeqCst);
    assert_eq!(
        handle.ask(|reply| OomMsg::Work { id: 2, reply }).await,
        Ok(2)
    );
    assert_eq!(processed_rx.try_recv(), Ok(2));
    assert_eq!(runner.stop().await, Ok(()));
}

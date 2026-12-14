// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::future::Future;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier as OsBarrier, mpsc as std_mpsc};
use std::task::{Context, Poll, Waker};
use std::thread;
use std::time::Duration;

use tokio::sync::{Notify, oneshot};
use tokio::time::timeout;

use crate::{
    FairKey, HealthSnapshot, IoPool, IoPoolError, ManualHealth, PressureLevel, Reply, with_fair_key,
};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

struct ThreadExitSignal(Option<Reply<()>>);

impl Drop for ThreadExitSignal {
    fn drop(&mut self) {
        if let Some(reply) = self.0.take() {
            reply.send(());
        }
    }
}

thread_local! {
    static WORKER_EXIT: Cell<Option<ThreadExitSignal>> = const { Cell::new(None) };
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_scales_concurrently_without_stalling_tokio_and_closes_cleanly() -> io::Result<()> {
    const WORKERS: usize = 8;
    let pool = IoPool::new()?;
    let barrier = Arc::new(OsBarrier::new(WORKERS));
    let tokio_thread = thread::current().id();

    let mut tasks = Vec::with_capacity(WORKERS);
    for idx in 0..WORKERS {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            p.spawn(move || {
                let name = thread::current().name().unwrap_or_default().to_owned();
                let tid = thread::current().id();
                let wait = b.wait();
                (idx, tid, name, wait.is_leader())
            })
            .await
        }));
    }

    let mut leaders = 0usize;
    for task in tasks {
        let joined = task.await;
        assert!(joined.is_ok());
        if let Ok(res) = joined {
            assert!(res.is_ok());
            if let Ok((_idx, tid, name, is_leader)) = res {
                assert_ne!(tid, tokio_thread);
                assert_eq!(name, "voidport-io");
                if is_leader {
                    leaders += 1;
                }
            }
        }
    }
    assert_eq!(leaders, 1);

    let panic_res: Result<(), IoPoolError> =
        pool.spawn(|| panic!("intentional worker panic")).await;
    assert_eq!(panic_res, Err(IoPoolError::Panicked));
    assert_eq!(pool.spawn(|| 123usize).await, Ok(123));

    tokio::join!(pool.close(), pool.close());

    assert_eq!(pool.worker_count(), 0);
    assert_eq!(pool.spawn(|| 1usize).await, Err(IoPoolError::Closed));
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn io_pool_submit_detached_panic_does_not_break_pool() -> io::Result<()> {
    let pool = IoPool::new()?;
    let (done_tx, done_rx) = oneshot::channel();

    let submitted = pool.submit_detached(|| {
        panic!("intentional detached panic");
    });
    assert_eq!(submitted, Ok(()));

    let followup = pool.submit_detached(move || Reply::new(done_tx).send(42usize));
    assert_eq!(followup, Ok(()));
    assert_eq!(done_rx.await, Ok(42));
    assert_eq!(pool.spawn(|| 99usize).await, Ok(99));

    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn io_pool_drop_without_close_drains_work_and_exits_threads() -> io::Result<()> {
    let pool = IoPool::new()?;
    let (exit_tx, exit_rx) = oneshot::channel();

    let armed = pool
        .spawn(move || {
            WORKER_EXIT.with(|slot| {
                drop(slot.replace(Some(ThreadExitSignal(Some(Reply::new(exit_tx))))));
            });
        })
        .await;
    assert_eq!(armed, Ok(()));

    let (gate_tx, gate_rx) = std_mpsc::channel::<()>();
    let (entered_tx, entered_rx) = oneshot::channel::<()>();
    let gate_submitted = pool.submit_detached(move || {
        Reply::new(entered_tx).send(());
        assert_eq!(gate_rx.recv(), Ok(()));
    });
    assert_eq!(gate_submitted, Ok(()));
    assert_eq!(entered_rx.await, Ok(()));

    let (mut read_end, write_end) = UnixStream::pair()?;
    pool.defer_close(OwnedFd::from(write_end));

    drop(pool);
    assert!(gate_tx.send(()).is_ok());

    assert_eq!(exit_rx.await, Ok(()));
    let mut buf = [0u8; 1];
    assert_eq!(read_end.read(&mut buf)?, 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_defer_close_arrival_order_and_flush_under_constant_traffic() -> io::Result<()> {
    const PAIRS: usize = 512;
    let pool = IoPool::new()?;
    let batcher = pool.close_batcher();

    let mut read_ends: Vec<UnixStream> = Vec::with_capacity(PAIRS);
    let mut batch_writes: Vec<OwnedFd> = Vec::with_capacity(PAIRS / 2);

    for i in 0..PAIRS {
        let (r, w) = UnixStream::pair()?;
        read_ends.push(r);
        let w_fd = OwnedFd::from(w);
        if i < PAIRS / 2 {
            batcher.defer_close(w_fd);
        } else {
            batch_writes.push(w_fd);
        }
    }
    batcher.defer_close_batch(batch_writes);
    batcher.flush().await;

    for r in &mut read_ends {
        let mut buf = [0u8; 1];
        assert_eq!(r.read(&mut buf)?, 0);
    }
    drop(read_ends);

    let keep_going = Arc::new(AtomicBool::new(true));
    let producer_flag = Arc::clone(&keep_going);
    let producer_batcher = batcher.clone();
    let producer = tokio::spawn(async move {
        let mut produced = 0usize;
        while producer_flag.load(Ordering::Relaxed) {
            if let Ok((r, w)) = UnixStream::pair() {
                producer_batcher.defer_close(OwnedFd::from(w));
                drop(r);
                produced += 1;
            }
        }
        produced
    });

    for _ in 0..8 {
        batcher.flush().await;
    }

    keep_going.store(false, Ordering::Relaxed);
    let joined = producer.await;
    assert!(joined.is_ok());
    batcher.flush().await;
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_steals_across_all_shards_with_single_worker() -> io::Result<()> {
    let pool = IoPool::new()?;
    let shard_count = thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
    let iterations = shard_count * 4;

    for i in 0..iterations {
        let out = pool.spawn(move || i * 3 + 1).await;
        assert_eq!(out, Ok(i * 3 + 1));
        pool.wait_epoch_drained().await;
    }
    assert_eq!(pool.worker_count(), 1);

    pool.close().await;
    Ok(())
}

const fn manual_snapshot(online_cpus: usize, task_headroom: usize) -> HealthSnapshot {
    HealthSnapshot {
        online_cpus,
        cpu_pressure: PressureLevel::Normal,
        memory_pressure: PressureLevel::Normal,
        io_pressure: PressureLevel::Normal,
        runnable_tasks: Some(1),
        system_threads: Some(64),
        process_threads: Some(4),
        task_headroom: Some(task_headroom),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_fast_job_burst_does_not_ratchet_threads() -> io::Result<()> {
    const JOBS: usize = 2_000;
    const HEADROOM: usize = 200;
    let (health, manual) = ManualHealth::new(manual_snapshot(4, HEADROOM));
    let pool = IoPool::with_health(health)?;
    let completed = Arc::new(AtomicUsize::new(0));

    for _ in 0..JOBS {
        let counter = Arc::clone(&completed);
        assert_eq!(
            pool.submit_detached(move || {
                let prev = counter.fetch_add(1, Ordering::Relaxed);
                assert!(prev < JOBS);
            }),
            Ok(())
        );
    }

    pool.wait_epoch_drained().await;
    assert_eq!(completed.load(Ordering::Acquire), JOBS);
    assert!(pool.worker_count() < 50);

    drop(manual);
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_respects_manual_health_growth_limit_and_resumes_when_healthy() -> io::Result<()> {
    let pressured = HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        ..manual_snapshot(2, 100)
    };
    let (health, manual) = ManualHealth::new(pressured);
    let pool = IoPool::with_health(health)?;

    let barrier = Arc::new(OsBarrier::new(4));
    let entered = Arc::new(AtomicUsize::new(0));
    let two_entered = Arc::new(Notify::new());
    let mut replies = Vec::with_capacity(4);

    for _ in 0..4 {
        let (tx, rx) = oneshot::channel();
        replies.push(rx);
        let b = Arc::clone(&barrier);
        let ent = Arc::clone(&entered);
        let notify = Arc::clone(&two_entered);
        assert_eq!(
            pool.submit_detached(move || {
                if ent.fetch_add(1, Ordering::AcqRel) + 1 == 2 {
                    notify.notify_waiters();
                }
                Reply::new(tx).send(b.wait().is_leader());
            }),
            Ok(())
        );
    }

    assert!(
        timeout(TEST_TIMEOUT, async {
            while entered.load(Ordering::Acquire) < 2 {
                two_entered.notified().await;
            }
        })
        .await
        .is_ok()
    );

    assert_eq!(pool.worker_count(), 2);
    assert_eq!(entered.load(Ordering::Acquire), 2);

    manual.set(manual_snapshot(2, 100));

    let mut leaders = 0usize;
    for rx in replies {
        let res = timeout(TEST_TIMEOUT, rx).await;
        assert!(res.is_ok());
        if let Ok(inner) = res {
            assert!(inner.is_ok());
            if inner == Ok(true) {
                leaders += 1;
            }
        }
    }
    assert_eq!(leaders, 1);
    assert_eq!(pool.worker_count(), 4);

    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_shrinks_automatically_on_health_pressure_and_reaps_handles() -> io::Result<()> {
    const BURST: usize = 6;
    let healthy = manual_snapshot(2, 100);
    let (health, manual) = ManualHealth::new(healthy);
    let pool = IoPool::with_health(health)?;

    let barrier = Arc::new(OsBarrier::new(BURST));
    let mut tasks = Vec::with_capacity(BURST);
    for _ in 0..BURST {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            p.spawn(move || b.wait().is_leader()).await
        }));
    }
    for task in tasks {
        assert!(matches!(task.await, Ok(Ok(_))));
    }
    pool.wait_epoch_drained().await;
    assert_eq!(pool.worker_count(), BURST);

    manual.set(HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        ..healthy
    });
    assert!(
        timeout(TEST_TIMEOUT, async {
            while pool.worker_count() != 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );

    manual.set(HealthSnapshot {
        memory_pressure: PressureLevel::Critical,
        ..healthy
    });
    assert!(
        timeout(TEST_TIMEOUT, async {
            while pool.worker_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );
    assert_eq!(pool.spawn(|| 7usize).await, Ok(7));

    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_retire_budget_not_wiped_by_small_work_when_excess_idle() -> io::Result<()> {
    const BURST: usize = 6;
    let healthy = manual_snapshot(2, 100);
    let (health, manual) = ManualHealth::new(healthy);
    let pool = IoPool::with_health(health)?;

    let barrier = Arc::new(OsBarrier::new(BURST));
    let mut tasks = Vec::with_capacity(BURST);
    for _ in 0..BURST {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            p.spawn(move || b.wait().is_leader()).await
        }));
    }
    for task in tasks {
        assert!(matches!(task.await, Ok(Ok(_))));
    }
    pool.wait_epoch_drained().await;
    assert_eq!(pool.worker_count(), BURST);

    let critical = HealthSnapshot {
        memory_pressure: PressureLevel::Critical,
        ..healthy
    };
    manual.set(critical);
    pool.apply_health(critical);

    assert_eq!(pool.spawn(|| 11usize).await, Ok(11));
    assert!(
        timeout(TEST_TIMEOUT, async {
            while pool.worker_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );

    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_shrink_idle_returns_promptly_when_all_workers_are_busy_under_pressure()
-> io::Result<()> {
    const WORKERS: usize = 4;
    let healthy = manual_snapshot(2, 100);
    let (health, manual) = ManualHealth::new(healthy);
    let pool = IoPool::with_health(health)?;

    let entered = Arc::new(AtomicUsize::new(0));
    let all_entered = Arc::new(Notify::new());
    let mut releases = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let (release_tx, release_rx) = std_mpsc::channel::<()>();
        releases.push(release_tx);
        let ent = Arc::clone(&entered);
        let notify = Arc::clone(&all_entered);
        assert_eq!(
            pool.submit_detached(move || {
                if ent.fetch_add(1, Ordering::AcqRel) + 1 == WORKERS {
                    notify.notify_waiters();
                }
                assert_eq!(release_rx.recv(), Ok(()));
            }),
            Ok(())
        );
    }

    assert!(
        timeout(TEST_TIMEOUT, async {
            while entered.load(Ordering::Acquire) < WORKERS {
                all_entered.notified().await;
            }
        })
        .await
        .is_ok()
    );
    assert_eq!(pool.worker_count(), WORKERS);

    let critical = HealthSnapshot {
        memory_pressure: PressureLevel::Critical,
        ..healthy
    };
    manual.set(critical);
    pool.apply_health(critical);

    assert!(timeout(TEST_TIMEOUT, pool.shrink_idle()).await.is_ok());

    for tx in releases {
        assert!(tx.send(()).is_ok());
    }
    pool.wait_epoch_drained().await;

    assert!(
        timeout(TEST_TIMEOUT, async {
            while pool.worker_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );

    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn io_pool_blocking_waiter_mode_grows_under_cpu_pressure_and_shrinks_when_idle()
-> io::Result<()> {
    const WAITERS: usize = 4;
    let cpu_critical = HealthSnapshot {
        cpu_pressure: PressureLevel::Critical,
        ..manual_snapshot(1, 32)
    };
    let (health, manual) = ManualHealth::new(cpu_critical);
    let pool = IoPool::with_health_blocking(health)?;

    let barrier = Arc::new(OsBarrier::new(WAITERS));
    let mut tasks = Vec::with_capacity(WAITERS);
    for _ in 0..WAITERS {
        let p = pool.clone();
        let b = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            p.spawn(move || b.wait().is_leader()).await
        }));
    }

    let mut leaders = 0usize;
    for task in tasks {
        let res = timeout(TEST_TIMEOUT, task).await;
        assert!(res.is_ok());
        if let Ok(Ok(Ok(true))) = res {
            leaders += 1;
        }
    }
    assert_eq!(leaders, 1);
    pool.wait_epoch_drained().await;

    manual.set(HealthSnapshot {
        memory_pressure: PressureLevel::Critical,
        ..cpu_critical
    });
    assert!(
        timeout(TEST_TIMEOUT, async {
            while pool.worker_count() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .is_ok()
    );

    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn io_pool_priority_close_drains_ahead_of_queued_backlog() -> io::Result<()> {
    let single_worker = HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        ..manual_snapshot(1, 100)
    };
    let (health, manual) = ManualHealth::new(single_worker);
    let pool = IoPool::with_health(health)?;

    let (entered1_tx, entered1_rx) = oneshot::channel();
    let (release1_tx, release1_rx) = std_mpsc::channel::<()>();
    assert_eq!(
        pool.submit_detached(move || {
            Reply::new(entered1_tx).send(());
            assert_eq!(release1_rx.recv(), Ok(()));
        }),
        Ok(())
    );
    assert_eq!(timeout(TEST_TIMEOUT, entered1_rx).await, Ok(Ok(())));

    let (release2_tx, release2_rx) = std_mpsc::channel::<()>();
    assert_eq!(
        pool.submit_detached(move || {
            assert_eq!(release2_rx.recv(), Ok(()));
        }),
        Ok(())
    );

    let (mut read_end, write_end) = UnixStream::pair()?;
    pool.defer_close(OwnedFd::from(write_end));

    assert!(release1_tx.send(()).is_ok());

    assert!(timeout(TEST_TIMEOUT, pool.flush_closes()).await.is_ok());
    let mut buf = [0u8; 1];
    assert_eq!(read_end.read(&mut buf)?, 0);

    assert!(release2_tx.send(()).is_ok());
    pool.wait_epoch_drained().await;
    drop(manual);
    pool.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn io_pool_close_drain_fallback_completes_when_pool_closed() -> io::Result<()> {
    let pool = IoPool::new()?;
    pool.close().await;

    let (mut read_end, write_end) = UnixStream::pair()?;
    pool.defer_close(OwnedFd::from(write_end));
    pool.flush_closes().await;

    let mut buf = [0u8; 1];
    assert_eq!(read_end.read(&mut buf)?, 0);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn io_pool_fair_queue_serves_other_key_immediately_after_running_job() -> io::Result<()> {
    const BACKLOG: usize = 64;
    let single_worker = HealthSnapshot {
        cpu_pressure: PressureLevel::Elevated,
        ..manual_snapshot(1, 100)
    };
    let (health, manual) = ManualHealth::new(single_worker);
    let pool = IoPool::with_health(health)?;

    let (running_tx, running_rx) = oneshot::channel();
    let (release_running_tx, release_running_rx) = std_mpsc::channel::<()>();
    let first = with_fair_key(FairKey::Session(1), async {
        pool.submit_detached(move || {
            Reply::new(running_tx).send(());
            assert_eq!(release_running_rx.recv(), Ok(()));
        })
    })
    .await;
    assert_eq!(first, Ok(()));
    assert_eq!(timeout(TEST_TIMEOUT, running_rx).await, Ok(Ok(())));
    assert_eq!(pool.worker_count(), 1);

    let backlog_done = Arc::new(AtomicUsize::new(0));
    let mut backlog_gates = Vec::with_capacity(BACKLOG);
    with_fair_key(FairKey::Session(1), async {
        for _ in 0..BACKLOG {
            let (tx, rx) = std_mpsc::channel::<()>();
            backlog_gates.push(tx);
            let done = Arc::clone(&backlog_done);
            assert_eq!(
                pool.submit_detached(move || {
                    assert_eq!(rx.recv(), Ok(()));
                    let prev = done.fetch_add(1, Ordering::AcqRel);
                    assert!(prev < BACKLOG);
                }),
                Ok(())
            );
        }
    })
    .await;

    let mut fast_fut = std::pin::pin!(with_fair_key(FairKey::Session(2), pool.spawn(|| 42usize)));
    let mut noop_cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        fast_fut.as_mut().poll(&mut noop_cx),
        Poll::Pending
    ));

    assert!(release_running_tx.send(()).is_ok());
    assert_eq!(timeout(TEST_TIMEOUT, fast_fut).await, Ok(Ok(42)));
    assert_eq!(backlog_done.load(Ordering::Acquire), 0);

    for tx in backlog_gates {
        assert!(tx.send(()).is_ok());
    }
    pool.wait_epoch_drained().await;
    assert_eq!(backlog_done.load(Ordering::Acquire), BACKLOG);
    assert_eq!(
        with_fair_key(FairKey::Session(3), pool.spawn(|| 7usize)).await,
        Ok(7)
    );

    drop(manual);
    pool.close().await;
    Ok(())
}

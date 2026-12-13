// SPDX-License-Identifier: AGPL-3.0-only

use std::cell::Cell;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier as OsBarrier, mpsc as std_mpsc};
use std::thread;

use tokio::sync::oneshot;

use crate::{IoPool, IoPoolError, Reply};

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

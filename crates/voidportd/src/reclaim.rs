// SPDX-License-Identifier: AGPL-3.0-only

use std::future::Future;

use tokio::sync::watch;
use voidport_actor::{IoPool, MemoryHandle, ReclaimSubscription};
use voidport_locks::LockHandle;

#[derive(Clone, Debug)]
pub(crate) struct ReleaseSignal {
    tx: watch::Sender<u64>,
}

impl ReleaseSignal {
    #[must_use]
    pub(crate) fn new() -> (Self, watch::Receiver<u64>) {
        let (tx, rx) = watch::channel(0u64);
        (Self { tx }, rx)
    }

    pub(crate) fn notify(&self) {
        self.tx.send_modify(|seq| *seq = seq.wrapping_add(1));
    }
}

pub(crate) async fn run_reclaim(
    memory: MemoryHandle,
    io_pool: IoPool,
    locks: LockHandle,
    released: watch::Receiver<u64>,
    stop: watch::Receiver<bool>,
) {
    let sub = memory.subscribe_reclaim();
    reclaim_loop(
        sub,
        released,
        stop,
        || io_pool.wait_epoch_drained(),
        || async {
            io_pool.shrink_idle().await;
            locks.shrink_idle().await;
            io_pool
                .spawn(|| {
                    if voidport_host::trim_heap() {
                        tracing::trace!("trimmed allocator heap");
                    }
                })
                .await
                .is_ok()
        },
    )
    .await;
}

async fn wait_stop(stop: &mut watch::Receiver<bool>) {
    drop(stop.wait_for(|stopped| *stopped).await);
}

async fn reclaim_loop<I, T>(
    mut sub: ReclaimSubscription,
    mut released: watch::Receiver<u64>,
    mut stop: watch::Receiver<bool>,
    mut settled: impl FnMut() -> I,
    mut trim: impl FnMut() -> T,
) where
    I: Future<Output = ()>,
    T: Future<Output = bool>,
{
    loop {
        tokio::select! {
            biased;
            () = wait_stop(&mut stop) => return,
            level = sub.next_reclaim() => {
                if level.is_none() {
                    return;
                }
            }
            ready = async {
                if released.changed().await.is_err() {
                    return false;
                }
                settled().await;
                true
            } => {
                if !ready {
                    return;
                }
            }
        }
        released.mark_unchanged();
        tokio::select! {
            biased;
            () = wait_stop(&mut stop) => return,
            trimmed = trim() => {
                if !trimmed {
                    return;
                }
            }
        }
        sub.report_reclaimed();
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Waker};

    use tokio::sync::watch;
    use voidport_actor::{ManualPressure, MemoryCoordinator, PressureLevel};

    use super::{ReleaseSignal, reclaim_loop};

    fn is_pending<F: Future<Output = ()>>(fut: Pin<&mut F>) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        matches!(fut.poll(&mut cx), Poll::Pending)
    }

    async fn wait_idle(idle_tx: &watch::Sender<bool>) {
        let mut rx = idle_tx.subscribe();
        drop(rx.wait_for(|idle| *idle).await);
    }

    #[tokio::test]
    async fn multiple_releases_while_busy_coalesce_into_one_trim() {
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, released_rx) = ReleaseSignal::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (idle_tx, idle_rx) = watch::channel(false);
        let trims = Arc::new(AtomicUsize::new(0));

        let trims_ref = Arc::clone(&trims);
        let mut loop_fut = pin!(reclaim_loop(
            memory.subscribe_reclaim(),
            released_rx,
            stop_rx,
            || wait_idle(&idle_tx),
            || {
                assert_eq!(trims_ref.fetch_add(1, Ordering::SeqCst), 0);
                std::future::ready(true)
            },
        ));

        releases.notify();
        releases.notify();
        releases.notify();
        assert!(is_pending(loop_fut.as_mut()));
        assert_eq!(trims.load(Ordering::SeqCst), 0);

        idle_tx.send_modify(|idle| *idle = true);
        assert!(is_pending(loop_fut.as_mut()));
        assert_eq!(trims.load(Ordering::SeqCst), 1);

        stop_tx.send_modify(|stopped| *stopped = true);
        loop_fut.await;
        coord.stop().await;
        drop((pressure, idle_rx));
    }

    #[tokio::test]
    async fn idle_pool_with_no_releases_performs_zero_trims() {
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, released_rx) = ReleaseSignal::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (idle_tx, idle_rx) = watch::channel(true);
        let trims = Arc::new(AtomicUsize::new(0));

        let trims_ref = Arc::clone(&trims);
        let mut loop_fut = pin!(reclaim_loop(
            memory.subscribe_reclaim(),
            released_rx,
            stop_rx,
            || wait_idle(&idle_tx),
            || {
                let prev = trims_ref.fetch_add(1, Ordering::SeqCst);
                assert_eq!(prev, 0);
                std::future::ready(true)
            },
        ));

        assert!(is_pending(loop_fut.as_mut()));
        idle_tx.send_modify(|idle| *idle = false);
        idle_tx.send_modify(|idle| *idle = true);
        assert!(is_pending(loop_fut.as_mut()));
        assert_eq!(trims.load(Ordering::SeqCst), 0);

        stop_tx.send_modify(|stopped| *stopped = true);
        loop_fut.await;
        coord.stop().await;
        drop((pressure, releases, idle_rx));
    }

    #[tokio::test]
    async fn release_during_trim_owes_exactly_one_more_trim() {
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, released_rx) = ReleaseSignal::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (idle_tx, idle_rx) = watch::channel(true);
        let trims = Arc::new(AtomicUsize::new(0));

        let trims_ref = Arc::clone(&trims);
        let releases_during = releases.clone();
        let mut loop_fut = pin!(reclaim_loop(
            memory.subscribe_reclaim(),
            released_rx,
            stop_rx,
            || wait_idle(&idle_tx),
            || {
                if trims_ref.fetch_add(1, Ordering::SeqCst) == 0 {
                    releases_during.notify();
                }
                std::future::ready(true)
            },
        ));

        releases.notify();
        assert!(is_pending(loop_fut.as_mut()));
        assert_eq!(trims.load(Ordering::SeqCst), 2);

        stop_tx.send_modify(|stopped| *stopped = true);
        loop_fut.await;
        coord.stop().await;
        drop((pressure, idle_rx));
    }

    #[tokio::test]
    async fn memory_pressure_trims_immediately_even_while_pool_is_busy() {
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, released_rx) = ReleaseSignal::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (idle_tx, idle_rx) = watch::channel(false);
        let trims = Arc::new(AtomicUsize::new(0));

        let trims_ref = Arc::clone(&trims);
        let task = tokio::spawn(async move {
            reclaim_loop(
                memory.subscribe_reclaim(),
                released_rx,
                stop_rx,
                || wait_idle(&idle_tx),
                || {
                    assert_eq!(trims_ref.fetch_add(1, Ordering::SeqCst), 0);
                    std::future::ready(true)
                },
            )
            .await;
        });

        releases.notify();
        tokio::task::yield_now().await;
        assert_eq!(trims.load(Ordering::SeqCst), 0);

        assert!(pressure.set(PressureLevel::Elevated).is_ok());
        while trims.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(trims.load(Ordering::SeqCst), 1);

        stop_tx.send_modify(|stopped| *stopped = true);
        assert!(task.await.is_ok());
        coord.stop().await;
        drop(idle_rx);
    }

    #[tokio::test]
    async fn stop_cancels_in_flight_trim_immediately() {
        let (pressure, source) = ManualPressure::new();
        let (memory, coord) = MemoryCoordinator::start(source);
        let (releases, released_rx) = ReleaseSignal::new();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (idle_tx, idle_rx) = watch::channel(true);
        let (trim_started_tx, trim_started_rx) = watch::channel(false);

        let mut loop_fut = pin!(reclaim_loop(
            memory.subscribe_reclaim(),
            released_rx,
            stop_rx,
            || wait_idle(&idle_tx),
            || {
                let started_tx = trim_started_tx.clone();
                async move {
                    started_tx.send_modify(|started| *started = true);
                    std::future::pending::<bool>().await
                }
            },
        ));

        releases.notify();
        assert!(is_pending(loop_fut.as_mut()));
        assert!(*trim_started_rx.borrow());

        stop_tx.send_modify(|stopped| *stopped = true);
        assert!(!is_pending(loop_fut.as_mut()));

        coord.stop().await;
        drop((pressure, idle_rx));
    }
}

//! A thread is held for a host call and for nothing else: never while a socket
//! is written or waited for, and never while a request is parked on a file
//! lock or on the allocator. The threads are those of a
//! [`BlockingPool`], which has no queue of calls, only the list of waiting
//! askers, served in the order they asked, so nothing waits here holding the
//! data of a request. The refusal of the host is the only limit on the number
//! of threads.
//!
//! A request engages the pool while it has a thread or waits for one, and so
//! does a call the request left running ([`Idle`]).

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use voidport_tasks::{BlockingPool, Closed, Failed, PooledThread};

/// The requests that have a thread, wait for one, or left a call running,
/// counted by the epoch in which they engaged the pool. Each call of
/// [`Idle::passed`] ends the current epoch.
#[derive(Debug, Default)]
struct Engaged {
    epochs: Mutex<Epochs>,
    /// Notified each time the last engagement ends in the earliest epoch that
    /// has engagements left.
    earliest_ended: Notify,
}

#[derive(Debug, Default)]
struct Epochs {
    current: u64,
    /// The count of engagements per epoch that has engagements left, earliest
    /// first. An epoch without engagements has no entry, so a long-running
    /// request has one entry however many epochs end meanwhile.
    engaged: VecDeque<(u64, usize)>,
}

impl Epochs {
    /// Every engagement of an epoch before the one returned has ended.
    fn earliest(&self) -> u64 {
        self.engaged
            .front()
            .map_or(self.current, |&(epoch, _)| epoch)
    }

    /// Counts one more engagement in the current epoch and returns it.
    fn engage(&mut self) -> u64 {
        match self.engaged.back_mut() {
            Some((epoch, count)) if *epoch == self.current => *count += 1,
            _ => self.engaged.push_back((self.current, 1)),
        }
        self.current
    }

    /// Counts one engagement of `epoch` less. Returns whether that ended the
    /// earliest epoch with engagements left.
    fn release(&mut self, epoch: u64) -> bool {
        let index = self
            .engaged
            .partition_point(|&(engaged, _)| engaged < epoch);
        match self.engaged.get_mut(index) {
            Some((engaged, count)) if *engaged == epoch && *count > 1 => {
                *count -= 1;
                false
            }
            Some((engaged, _)) if *engaged == epoch => {
                self.engaged.remove(index).is_some() && index == 0
            }
            _ => false,
        }
    }

    /// Ends the current epoch and returns it, or `None` where no request is
    /// engaged, so there is nothing to wait for.
    fn end(&mut self) -> Option<u64> {
        if self.engaged.is_empty() {
            return None;
        }
        let ended = self.current;
        self.current += 1;
        Some(ended)
    }
}

impl Engaged {
    fn lock(&self) -> MutexGuard<'_, Epochs> {
        self.epochs.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Counts one engagement of the pool for as long as it lives. A request holds
/// one from its ask until it gives its thread back, and every call it runs
/// holds one until the call has returned.
#[derive(Debug)]
struct Engagement {
    engaged: Arc<Engaged>,
    epoch: u64,
}

impl Engagement {
    fn new(engaged: &Arc<Engaged>) -> Arc<Self> {
        let epoch = engaged.lock().engage();
        Arc::new(Self {
            engaged: Arc::clone(engaged),
            epoch,
        })
    }
}

impl Drop for Engagement {
    fn drop(&mut self) {
        let earliest_ended = self.engaged.lock().release(self.epoch);
        if earliest_ended {
            self.engaged.earliest_ended.notify_waiters();
        }
    }
}

/// A thread granted to one request.
///
/// Dropping it gives the thread back: at once when it is between calls, and
/// as soon as the call it is running returns otherwise, so a request that
/// stopped waiting for a call never lets a second call onto a thread that is
/// still inside the first.
pub struct Thread {
    thread: PooledThread,
    engagement: Arc<Engagement>,
}

impl fmt::Debug for Thread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Thread").finish_non_exhaustive()
    }
}

impl Thread {
    /// # Errors
    ///
    /// [`Failed`] for a call that panicked.
    pub async fn run<R: Send + 'static>(
        &mut self,
        call: impl FnOnce() -> R + Send + 'static,
    ) -> Result<R, Failed> {
        let running = Arc::clone(&self.engagement);
        self.thread
            .run(move || {
                let answer = call();
                drop(running);
                answer
            })
            .await
    }
}

/// Watches a pool, but does not count as an open handle of it.
pub struct Idle(Arc<Engaged>);

impl Idle {
    /// Completes once every request that engaged the pool before the call has
    /// ended the engagement, without waiting for the requests that engage the
    /// pool later. Completes at once where no request is engaged. Any number
    /// of calls may wait at once, and a call dropped before it completes does
    /// not leave a registration behind.
    pub async fn passed(&self) {
        let Some(ended) = self.0.lock().end() else {
            return;
        };
        loop {
            let mut notified = std::pin::pin!(self.0.earliest_ended.notified());
            // Enabled before the check of `earliest`, so an end between the
            // two is not missed.
            let notified_already = notified.as_mut().enable();
            if self.0.lock().earliest() > ended {
                return;
            }
            if !notified_already {
                notified.await;
            }
        }
    }
}

pub struct Pool {
    threads: BlockingPool,
    engaged: Arc<Engaged>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Pool")
            .field("threads", &self.threads)
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// # Errors
    ///
    /// The refusal of the host to start the first thread.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            threads: BlockingPool::new("voidport-request")?,
            engaged: Arc::default(),
        })
    }

    /// Dropping the future leaves the list of askers, and a thread granted to
    /// it meanwhile goes back to the pool.
    ///
    /// # Errors
    ///
    /// [`Closed`] once the pool has closed.
    pub async fn acquire(&self) -> Result<Thread, Closed> {
        let engagement = Engagement::new(&self.engaged);
        let thread = self.threads.acquire().await?;
        Ok(Thread { thread, engagement })
    }

    /// Waits for the host calls in flight, so it belongs where the server
    /// stops, after every request ended.
    pub async fn close(&self) {
        self.threads.close().await;
    }

    #[must_use]
    pub fn idle(&self) -> Idle {
        Idle(Arc::clone(&self.engaged))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    fn pool() -> Pool {
        Pool::new().expect("the host starts the first thread")
    }

    async fn poll_once<F: Future>(future: std::pin::Pin<&mut F>) -> Option<F::Output> {
        let mut future = future;
        std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
            std::task::Poll::Ready(output) => std::task::Poll::Ready(Some(output)),
            std::task::Poll::Pending => std::task::Poll::Ready(None),
        })
        .await
    }

    async fn pending<F: Future>(future: std::pin::Pin<&mut F>) -> bool {
        poll_once(future).await.is_none()
    }

    #[tokio::test]
    async fn the_pool_is_idle_once_its_last_held_thread_comes_back() {
        let pool = pool();
        let idle = pool.idle();
        assert!(
            !pending(std::pin::pin!(idle.passed())).await,
            "nothing is held"
        );
        let first = pool.acquire().await.expect("open");
        let second = pool.acquire().await.expect("a second thread");
        let mut reached = std::pin::pin!(idle.passed());
        assert!(pending(reached.as_mut()).await, "two threads are held");
        drop(first);
        assert!(pending(reached.as_mut()).await, "one thread is still held");
        drop(second);
        assert!(
            !pending(reached.as_mut()).await,
            "the last thread came back"
        );
    }

    /// Requests of other guests engage the pool throughout, yet the wait ends
    /// once the requests engaged when the wait started have ended.
    #[tokio::test]
    async fn a_request_that_engages_the_pool_during_the_wait_does_not_hold_it() {
        let pool = pool();
        let idle = pool.idle();
        let earlier = pool.acquire().await.expect("open");
        let mut passed = std::pin::pin!(idle.passed());
        assert!(pending(passed.as_mut()).await, "the earlier request runs");
        let later = pool.acquire().await.expect("a second thread");
        drop(earlier);
        assert!(
            !pending(passed.as_mut()).await,
            "the earlier request ended while the later one runs"
        );
        let mut next = std::pin::pin!(idle.passed());
        assert!(pending(next.as_mut()).await, "the next wait waits for it");
        drop(later);
        assert!(!pending(next.as_mut()).await);
    }

    /// The second wait starts while a request engaged before the first wait
    /// still runs, and ends only after that request, although every request
    /// that engaged the pool since the first wait has ended before.
    #[tokio::test]
    async fn two_waits_at_once_each_wait_for_every_request_engaged_before_their_call() {
        let pool = pool();
        let (first_idle, second_idle) = (pool.idle(), pool.idle());
        let earlier = pool.acquire().await.expect("open");
        let mut first = std::pin::pin!(first_idle.passed());
        assert!(pending(first.as_mut()).await, "the earlier request runs");
        let later = pool.acquire().await.expect("a second thread");
        let mut second = std::pin::pin!(second_idle.passed());
        assert!(pending(second.as_mut()).await, "both requests run");

        drop(later);
        assert!(
            pending(second.as_mut()).await,
            "the earlier request still runs"
        );
        assert!(
            pending(first.as_mut()).await,
            "the earlier request still runs"
        );
        drop(earlier);
        assert!(!pending(first.as_mut()).await, "every request has ended");
        assert!(!pending(second.as_mut()).await, "every request has ended");
    }

    /// While a long-running request engages the pool and other requests start
    /// and end, the waits that the reclaimer drops at each memory pressure
    /// leave one entry: the count for the epoch of the long-running request.
    #[tokio::test]
    async fn dropped_waits_behind_a_long_request_leave_nothing_behind() {
        let pool = pool();
        let idle = pool.idle();
        let earlier = pool.acquire().await.expect("open");
        for _ in 0..1000 {
            let later = pool.acquire().await.expect("a second thread");
            assert!(pending(std::pin::pin!(idle.passed())).await);
            drop(later);
        }
        assert_eq!(pool.engaged.lock().engaged.len(), 1, "the earlier request");
        let mut last = std::pin::pin!(idle.passed());
        assert!(pending(last.as_mut()).await, "the earlier request runs");
        drop(earlier);
        assert!(!pending(last.as_mut()).await);
        assert!(pool.engaged.lock().engaged.is_empty());
    }

    async fn ran_on(thread: &mut Thread) -> std::thread::ThreadId {
        thread
            .run(|| std::thread::current().id())
            .await
            .expect("the call answers")
    }

    #[tokio::test]
    async fn an_ask_while_every_thread_is_held_gets_a_thread_of_its_own_that_engages_the_pool() {
        let pool = pool();
        let idle = pool.idle();
        let mut held = pool.acquire().await.expect("open");
        let mut asker = std::pin::pin!(pool.acquire());
        let mut handed = match poll_once(asker.as_mut()).await {
            Some(handed) => handed.expect("open"),
            None => panic!("the pool starts a thread for an ask while every thread is held"),
        };
        assert_ne!(
            ran_on(&mut held).await,
            ran_on(&mut handed).await,
            "each request runs on a thread of its own"
        );
        let mut reached = std::pin::pin!(idle.passed());
        drop(held);
        assert!(
            pending(reached.as_mut()).await,
            "the asker still engages the pool"
        );
        drop(handed);
        assert!(!pending(reached.as_mut()).await, "then it came back");
    }

    #[tokio::test]
    async fn a_thread_held_when_its_pool_is_dropped_runs_its_calls_until_it_comes_back() {
        let pool = pool();
        let idle = pool.idle();
        let mut held = pool.acquire().await.expect("open");
        drop(pool);
        assert_eq!(held.run(|| 7).await, Ok(7), "the held thread still runs");
        let mut reached = std::pin::pin!(idle.passed());
        assert!(pending(reached.as_mut()).await, "the thread is still held");
        drop(held);
        assert!(!pending(reached.as_mut()).await, "then it came back");
    }

    #[tokio::test]
    async fn a_closed_pool_retires_its_threads_and_an_ask_it_refuses_leaves_it_idle() {
        let pool = pool();
        let idle = pool.idle();
        let mut held = pool.acquire().await.expect("open");
        let mut other = pool.acquire().await.expect("a second thread");
        assert_ne!(ran_on(&mut held).await, ran_on(&mut other).await);
        drop((held, other));
        pool.close().await;
        assert!(
            matches!(pool.acquire().await, Err(Closed)),
            "a closed pool grants no thread"
        );
        assert!(
            !pending(std::pin::pin!(idle.passed())).await,
            "the refused ask engages the pool no longer"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_call_left_running_by_its_request_keeps_the_pool_busy_until_it_returns() {
        let pool = pool();
        let idle = pool.idle();
        let mut held = pool.acquire().await.expect("open");
        let (release, released) = mpsc::channel::<()>();
        let (entered, inside) = mpsc::channel();
        {
            let mut call = std::pin::pin!(held.run(move || {
                entered.send(()).expect("reported");
                released.recv().expect("released");
            }));
            assert!(
                pending(call.as_mut()).await,
                "the call waits for its release"
            );
            inside.recv().expect("the thread took the call");
        }
        drop(held);
        let mut reached = std::pin::pin!(idle.passed());
        assert!(
            pending(reached.as_mut()).await,
            "the call the request left still runs"
        );
        release.send(()).expect("the call still runs");
        reached.await;
    }
}

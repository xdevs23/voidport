//! A thread is held for a host call and for nothing else: never while a socket
//! is written or waited for, and never while a request is parked on a file
//! lock or on the allocator. The threads are those of a
//! [`BlockingPool`], which has no queue of calls, only the list of waiting
//! askers, served in the order they asked, so nothing waits here holding the
//! data of a request. The refusal of the host is the only limit on the number
//! of threads.
//!
//! The pool is idle while no request holds a thread or asks for one, and
//! while no call a request left behind still runs ([`Idle`]).

use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tokio::sync::Notify;
use voidport_tasks::{BlockingPool, Closed, Failed, PooledThread};

/// How many requests hold a thread, ask for one, or left a call running.
#[derive(Debug, Default)]
struct Engaged {
    count: Mutex<usize>,
    all_idle: Notify,
}

impl Engaged {
    fn lock(&self) -> MutexGuard<'_, usize> {
        self.count.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Counts one engagement of the pool for as long as it lives. A request holds
/// one from its ask until it gives its thread back, and every call it runs
/// holds one until the call has returned.
#[derive(Debug)]
struct Engagement(Arc<Engaged>);

impl Engagement {
    fn new(engaged: &Arc<Engaged>) -> Arc<Self> {
        *engaged.lock() += 1;
        Arc::new(Self(Arc::clone(engaged)))
    }
}

impl Drop for Engagement {
    fn drop(&mut self) {
        let mut count = self.0.lock();
        *count -= 1;
        let all_idle = *count == 0;
        drop(count);
        if all_idle {
            self.0.all_idle.notify_waiters();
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
    /// Completes at once while the pool is idle, and otherwise when the last
    /// request that engaged it lets go.
    pub async fn reached(&self) {
        let all_idle = self.0.all_idle.notified();
        if *self.0.lock() == 0 {
            return;
        }
        all_idle.await;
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
            .field("engaged", &*self.engaged.lock())
            .finish()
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
            !pending(std::pin::pin!(idle.reached())).await,
            "nothing is held"
        );
        let first = pool.acquire().await.expect("open");
        let second = pool.acquire().await.expect("a second thread");
        let mut reached = std::pin::pin!(idle.reached());
        assert!(pending(reached.as_mut()).await, "two threads are held");
        drop(first);
        assert!(pending(reached.as_mut()).await, "one thread is still held");
        drop(second);
        assert!(
            !pending(reached.as_mut()).await,
            "the last thread came back"
        );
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
        let mut reached = std::pin::pin!(idle.reached());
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
        let mut reached = std::pin::pin!(idle.reached());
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
            !pending(std::pin::pin!(idle.reached())).await,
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
        let mut reached = std::pin::pin!(idle.reached());
        assert!(
            pending(reached.as_mut()).await,
            "the call the request left still runs"
        );
        release.send(()).expect("the call still runs");
        reached.await;
    }
}

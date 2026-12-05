//! A task belongs to the object whose life it shares. That object keeps the
//! task in a [`Tasks`], and joins or aborts it where its own life ends.
//!
//! A call that blocks its thread runs on a [`BlockingPool`], which starts a
//! thread whenever every thread it has is held, and grants a thread given back
//! to the next asker, in the order they asked, while the host refuses another
//! one. The pool starts with one thread, so an asker always has a thread to
//! wait for. The refusal of the host is the only limit on the number of
//! threads.
//! The pool has no queue of calls, only the list of waiting askers, so nothing
//! waits there holding what a call works on.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use tokio::runtime::Handle;
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinSet};

/// The tasks of one owner. A task that ended is collected at the next spawn,
/// and the owner waits for or aborts the rest where its own life ends. A task
/// that panicked is logged at error level when it is collected.
#[derive(Debug)]
pub struct Tasks {
    /// Names the owner in the log line of a task that panicked.
    owner: &'static str,
    set: Mutex<JoinSet<()>>,
}

impl Tasks {
    #[must_use]
    pub fn new(owner: &'static str) -> Self {
        Self {
            owner,
            set: Mutex::default(),
        }
    }

    /// Spawns on the runtime of the calling task.
    pub fn spawn(&self, task: impl Future<Output = ()> + Send + 'static) {
        let mut set = self.collected();
        drop(set.spawn(task));
    }

    pub fn spawn_on(&self, task: impl Future<Output = ()> + Send + 'static, runtime: &Handle) {
        let mut set = self.collected();
        drop(set.spawn_on(task, runtime));
    }

    /// Returns once every task has ended, also those spawned while it waits.
    pub async fn join(&self) {
        loop {
            let mut set = std::mem::take(&mut *self.locked());
            if set.is_empty() {
                return;
            }
            while let Some(ended) = set.join_next().await {
                self.report(ended);
            }
        }
    }

    pub async fn abort_and_join(&self) {
        loop {
            let mut set = std::mem::take(&mut *self.locked());
            if set.is_empty() {
                return;
            }
            set.abort_all();
            while let Some(ended) = set.join_next().await {
                self.report(ended);
            }
        }
    }

    /// For an owner that ends where it cannot wait.
    pub fn abort_all(&self) {
        self.locked().abort_all();
    }

    /// For an owner whose tasks hold it alive: kept where the owner is served,
    /// it ends the tasks when that serving is dropped before it joined them.
    pub fn aborted_on_drop(&self) -> AbortedOnDrop<'_> {
        AbortedOnDrop(self)
    }

    fn collected(&self) -> MutexGuard<'_, JoinSet<()>> {
        let mut set = self.locked();
        while let Some(ended) = set.try_join_next() {
            self.report(ended);
        }
        set
    }

    fn report(&self, ended: Result<(), JoinError>) {
        if let Err(error) = ended
            && error.is_panic()
        {
            tracing::error!(%error, "a task of {} panicked", self.owner);
        }
    }

    /// Ignores poisoning: a panicking holder leaves the set well-formed.
    fn locked(&self) -> MutexGuard<'_, JoinSet<()>> {
        self.set.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub struct AbortedOnDrop<'a>(&'a Tasks);

impl Drop for AbortedOnDrop<'_> {
    fn drop(&mut self) {
        self.0.abort_all();
    }
}

type Call = Box<dyn FnOnce() + Send + 'static>;

/// The pool has closed, so it grants no thread.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Closed;

impl fmt::Display for Closed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the blocking pool has closed")
    }
}

impl std::error::Error for Closed {}

/// A call ended without an answer, because it panicked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Failed;

impl fmt::Display for Failed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a call on the blocking pool ended without an answer")
    }
}

impl std::error::Error for Failed {}

/// Why [`BlockingPool::run`] returned no answer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unanswered {
    Closed(Closed),
    Failed(Failed),
}

impl fmt::Display for Unanswered {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed(closed) => fmt::Display::fmt(closed, formatter),
            Self::Failed(failed) => fmt::Display::fmt(failed, formatter),
        }
    }
}

impl std::error::Error for Unanswered {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Closed(closed) => Some(closed),
            Self::Failed(failed) => Some(failed),
        }
    }
}

#[derive(Default)]
struct Slot {
    call: Option<Call>,
    running: bool,
    released: bool,
    leave: bool,
}

#[derive(Default)]
struct Worker {
    slot: Mutex<Slot>,
    changed: Condvar,
}

impl Worker {
    fn lock(&self) -> MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn leave(&self) {
        self.lock().leave = true;
        self.changed.notify_all();
    }
}

struct Asker {
    id: u64,
    grant: oneshot::Sender<PooledThread>,
}

#[derive(Default)]
struct State {
    idle: Vec<Arc<Worker>>,
    askers: VecDeque<Asker>,
    next_asker: u64,
    closed: bool,
    /// A thread leaves once the pool is closed and its call in flight has
    /// returned, and [`BlockingPool::close`] joins it. A thread is started
    /// with the state locked, so the close takes every thread started before
    /// it, and none is started after it.
    threads: Vec<JoinHandle<()>>,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An asker whose future is gone hands the thread back through the drop of
    /// the grant, which comes straight back here, so it goes to the next asker
    /// instead.
    fn give_back(self: &Arc<Self>, worker: Arc<Worker>) {
        let mut state = self.lock();
        if state.closed {
            drop(state);
            worker.leave();
            return;
        }
        if let Some(asker) = state.askers.pop_front() {
            drop(state);
            let thread = PooledThread {
                worker: Some(worker),
                shared: Arc::clone(self),
            };
            // A refused send drops the grant, whose drop gives the thread back
            // to the next asker.
            let _asker_gone = asker.grant.send(thread);
            return;
        }
        state.idle.push(worker);
    }

    fn serve(self: &Arc<Self>, worker: &Arc<Worker>) {
        let mut slot = worker.lock();
        loop {
            if slot.leave {
                return;
            }
            if let Some(call) = slot.call.take() {
                slot.running = true;
                drop(slot);
                // A call that unwinds takes no thread down; its holder learns
                // of it through the answer it never gets.
                if panic::catch_unwind(AssertUnwindSafe(call)).is_err() {
                    tracing::error!("blocking pool task panicked");
                }
                slot = worker.lock();
                slot.running = false;
                if slot.released {
                    slot.released = false;
                    drop(slot);
                    self.give_back(Arc::clone(worker));
                    slot = worker.lock();
                }
                continue;
            }
            slot = worker
                .changed
                .wait(slot)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// A thread of a [`BlockingPool`] granted to one holder.
///
/// Dropping it gives the thread back: at once when it is between calls, and
/// as soon as the call it runs returns otherwise, so a holder that stopped
/// waiting for a call never lets a second call onto a thread that is still
/// inside the first.
pub struct PooledThread {
    worker: Option<Arc<Worker>>,
    shared: Arc<Shared>,
}

impl fmt::Debug for PooledThread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PooledThread")
            .finish_non_exhaustive()
    }
}

impl PooledThread {
    /// Dropping the future before the thread took the call withdraws the
    /// call, so it never runs. Dropped later, the call runs to its end, and
    /// the next call on this thread runs after it.
    ///
    /// # Errors
    ///
    /// [`Failed`] for a call that panicked.
    pub async fn run<R: Send + 'static>(
        &mut self,
        call: impl FnOnce() -> R + Send + 'static,
    ) -> Result<R, Failed> {
        let (answer, answered) = oneshot::channel();
        let worker = self.worker.as_ref().ok_or(Failed)?;
        worker.lock().call = Some(Box::new(move || {
            let _holder_gone = answer.send(call());
        }));
        worker.changed.notify_all();
        let queued = QueuedCall(worker);
        let answer = answered.await.map_err(|_| Failed);
        drop(queued);
        answer
    }
}

/// The call of a [`PooledThread::run`] whose future may be dropped before the
/// thread took it.
struct QueuedCall<'a>(&'a Worker);

impl Drop for QueuedCall<'_> {
    /// The thread takes the call before it runs it, so a call still in the
    /// slot has not started.
    fn drop(&mut self) {
        let withdrawn = self.0.lock().call.take();
        drop(withdrawn);
    }
}

impl Drop for PooledThread {
    fn drop(&mut self) {
        let Some(worker) = self.worker.take() else {
            return;
        };
        let mut slot = worker.lock();
        if slot.running {
            slot.released = true;
            return;
        }
        drop(slot);
        self.shared.give_back(worker);
    }
}

/// Threads for calls that block, started on demand ([crate docs](crate)).
pub struct BlockingPool {
    /// The name of every thread of the pool.
    thread_name: &'static str,
    shared: Arc<Shared>,
    /// Held by a close until it has joined the threads, so that a second close
    /// returns only after that too, also when the first close is dropped.
    joining: Arc<tokio::sync::Mutex<()>>,
}

impl fmt::Debug for BlockingPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.shared.lock();
        formatter
            .debug_struct("BlockingPool")
            .field("thread_name", &self.thread_name)
            .field("idle", &state.idle.len())
            .field("askers", &state.askers.len())
            .field("closed", &state.closed)
            .finish_non_exhaustive()
    }
}

impl BlockingPool {
    /// A pool with its first thread started.
    ///
    /// # Errors
    ///
    /// The refusal of the host to start the first thread.
    pub fn new(thread_name: &'static str) -> io::Result<Self> {
        let pool = Self {
            thread_name,
            shared: Arc::default(),
            joining: Arc::default(),
        };
        {
            let mut state = pool.shared.lock();
            let first = pool.start_a_thread(&mut state)?;
            state.idle.push(first);
        }
        Ok(pool)
    }

    /// Runs `call` on a thread of the pool and returns its answer.
    ///
    /// # Errors
    ///
    /// [`Unanswered::Closed`] once the pool has closed, and
    /// [`Unanswered::Failed`] for a call that panicked.
    pub async fn run<R: Send + 'static>(
        &self,
        call: impl FnOnce() -> R + Send + 'static,
    ) -> Result<R, Unanswered> {
        let mut thread = self.acquire().await.map_err(Unanswered::Closed)?;
        thread.run(call).await.map_err(Unanswered::Failed)
    }

    /// Dropping the future leaves the list of askers, and a thread granted to
    /// it meanwhile goes back to the pool.
    ///
    /// # Errors
    ///
    /// [`Closed`] once the pool has closed.
    pub async fn acquire(&self) -> Result<PooledThread, Closed> {
        {
            let mut state = self.shared.lock();
            if state.closed {
                return Err(Closed);
            }
            if let Some(worker) = state.idle.pop() {
                return Ok(self.thread(worker));
            }
            // A refusal of the host applies to this moment, and the asker then
            // waits for a thread given back.
            match self.start_a_thread(&mut state) {
                Ok(worker) => return Ok(self.thread(worker)),
                Err(error) => tracing::debug!(
                    %error,
                    "host refused to spawn another blocking worker; waiting for an active worker"
                ),
            }
        }
        self.wait_for_a_thread().await
    }

    async fn wait_for_a_thread(&self) -> Result<PooledThread, Closed> {
        let (grant, granted) = oneshot::channel();
        let id = {
            let mut state = self.shared.lock();
            if state.closed {
                return Err(Closed);
            }
            if let Some(worker) = state.idle.pop() {
                return Ok(self.thread(worker));
            }
            let id = state.next_asker;
            state.next_asker = state.next_asker.wrapping_add(1);
            state.askers.push_back(Asker { id, grant });
            id
        };
        let _waiting = Waiting {
            shared: Arc::clone(&self.shared),
            id,
        };
        granted.await.map_err(|_| Closed)
    }

    /// Grants no thread from here on, and returns once every thread has left,
    /// which a thread does once its call in flight has returned.
    pub async fn close(&self) {
        let joining = Arc::clone(&self.joining).lock_owned().await;
        let threads = {
            let mut state = self.shared.lock();
            stop_granting(&mut state);
            std::mem::take(&mut state.threads)
        };
        let joined = tokio::task::spawn_blocking(move || {
            for thread in threads {
                if thread.join().is_err() {
                    tracing::error!("blocking pool worker thread panicked");
                }
            }
            drop(joining);
        });
        if let Err(error) = joined.await {
            tracing::error!(%error, "failed to join blocking pool threads");
        }
    }

    fn thread(&self, worker: Arc<Worker>) -> PooledThread {
        PooledThread {
            worker: Some(worker),
            shared: Arc::clone(&self.shared),
        }
    }

    /// Takes the locked `state`, so that a close cannot take the threads
    /// between the start of a thread and its record ([`State::threads`]).
    fn start_a_thread(&self, state: &mut State) -> io::Result<Arc<Worker>> {
        let worker = Arc::new(Worker::default());
        let shared = Arc::clone(&self.shared);
        let serving = Arc::clone(&worker);
        let thread = std::thread::Builder::new()
            .name(self.thread_name.to_owned())
            .spawn(move || shared.serve(&serving))?;
        state.threads.push(thread);
        Ok(worker)
    }
}

impl Drop for BlockingPool {
    /// Closes the pool without waiting: the last holder of the pool may be a
    /// task on a runtime worker, which must not block on a call in flight.
    /// [`BlockingPool::close`] is the place that waits.
    fn drop(&mut self) {
        stop_granting(&mut self.shared.lock());
    }
}

/// Every idle thread leaves at once, and every held one once it is given
/// back.
fn stop_granting(state: &mut State) {
    if state.closed {
        return;
    }
    state.closed = true;
    state.askers.clear();
    for worker in state.idle.drain(..) {
        worker.leave();
    }
}

/// Takes the asker off the list when its wait ends without a grant.
struct Waiting {
    shared: Arc<Shared>,
    id: u64,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        state.askers.retain(|asker| asker.id != self.id);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Poll;

    use super::*;

    #[tokio::test]
    async fn join_waits_for_a_task_spawned_meanwhile() {
        let tasks = Arc::new(Tasks::new("the test"));
        let inner_ran = Arc::new(AtomicBool::new(false));
        let (spawner, ran) = (Arc::clone(&tasks), Arc::clone(&inner_ran));
        tasks.spawn(async move {
            tokio::task::yield_now().await;
            spawner.spawn(async move { ran.store(true, Ordering::SeqCst) });
        });
        tasks.join().await;
        assert!(inner_ran.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_panicking_task_is_collected_and_the_rest_are_aborted() {
        let tasks = Tasks::new("the test");
        tasks.spawn(async { panic!("a task panics") });
        tokio::task::yield_now().await;
        tasks.spawn(std::future::pending());
        tasks.abort_and_join().await;
        assert!(tasks.locked().is_empty());
    }

    thread_local! {
        static HELD_UNTIL_THE_THREAD_ENDS: Cell<Option<Arc<()>>> = const { Cell::new(None) };
    }

    async fn polled<F: Future>(mut future: Pin<&mut F>) -> Option<F::Output> {
        std::future::poll_fn(|cx| match future.as_mut().poll(cx) {
            Poll::Ready(output) => Poll::Ready(Some(output)),
            Poll::Pending => Poll::Ready(None),
        })
        .await
    }

    async fn pending<F: Future>(future: Pin<&mut F>) -> bool {
        polled(future).await.is_none()
    }

    fn new_pool() -> BlockingPool {
        BlockingPool::new("pool-test").expect("the host starts the first thread")
    }

    async fn ran_on(thread: &mut PooledThread) -> std::thread::ThreadId {
        thread
            .run(|| std::thread::current().id())
            .await
            .expect("the call answers")
    }

    #[tokio::test]
    async fn an_asker_of_a_new_pool_is_granted_the_first_thread_without_a_wait() {
        let pool = new_pool();
        let waiting = std::pin::pin!(pool.wait_for_a_thread());
        let mut first = polled(waiting)
            .await
            .expect("the first thread runs before anyone asks")
            .expect("open");
        let name = first
            .run(|| std::thread::current().name().map(str::to_owned))
            .await
            .expect("the call answers");
        assert_eq!(name.as_deref(), Some("pool-test"));
    }

    #[tokio::test]
    async fn a_call_whose_future_was_dropped_before_its_thread_took_it_never_runs() {
        let pool = new_pool();
        let mut thread = pool.acquire().await.expect("open");
        let held_on = ran_on(&mut thread).await;
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (entered, inside) = std::sync::mpsc::channel();
        {
            let mut first = std::pin::pin!(thread.run(move || {
                entered.send(()).expect("reported");
                released.recv().expect("released");
            }));
            assert!(
                pending(first.as_mut()).await,
                "the first call waits for its release"
            );
            inside.recv().expect("the thread took the first call");
        }
        let withdrawn_ran = Arc::new(AtomicBool::new(false));
        {
            let ran = Arc::clone(&withdrawn_ran);
            let second = std::pin::pin!(thread.run(move || ran.store(true, Ordering::SeqCst)));
            assert!(
                pending(second).await,
                "the thread still runs the first call"
            );
        }
        drop(thread);
        release.send(()).expect("the first call still runs");
        let mut again = pool
            .wait_for_a_thread()
            .await
            .expect("the thread came back");
        assert_eq!(ran_on(&mut again).await, held_on);
        assert!(!withdrawn_ran.load(Ordering::SeqCst));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_joins_every_thread_started_before_it() {
        let pool = Arc::new(new_pool());
        let alive = Arc::new(());
        let askers: Vec<_> = (0..4)
            .map(|_| {
                let (pool, alive) = (Arc::clone(&pool), Arc::clone(&alive));
                tokio::spawn(async move {
                    if let Ok(mut thread) = pool.acquire().await {
                        thread
                            .run(move || HELD_UNTIL_THE_THREAD_ENDS.set(Some(alive)))
                            .await
                            .expect("the call answers");
                    }
                })
            })
            .collect();
        pool.close().await;
        for asker in askers {
            asker.await.expect("the asker ends");
        }
        assert_eq!(
            Arc::strong_count(&alive),
            1,
            "every thread that held a clone has ended"
        );
    }

    #[tokio::test]
    async fn a_thread_given_back_runs_the_next_call() {
        let pool = new_pool();
        let mut thread = pool.acquire().await.expect("open");
        let first = ran_on(&mut thread).await;
        drop(thread);
        let mut again = pool.acquire().await.expect("the thread given back");
        assert_eq!(ran_on(&mut again).await, first);
    }

    #[tokio::test]
    async fn an_acquire_while_every_thread_is_held_starts_another() {
        let pool = new_pool();
        let mut first = pool.acquire().await.expect("open");
        let mut second = pool.acquire().await.expect("a second thread");
        assert_ne!(ran_on(&mut first).await, ran_on(&mut second).await);
    }

    #[tokio::test]
    async fn askers_are_granted_the_threads_given_back_in_the_order_they_asked() {
        let pool = new_pool();
        let mut held = pool.acquire().await.expect("open");
        let held_on = ran_on(&mut held).await;
        let mut early = std::pin::pin!(pool.wait_for_a_thread());
        let mut late = std::pin::pin!(pool.wait_for_a_thread());
        assert!(pending(early.as_mut()).await, "the only thread is held");
        assert!(pending(late.as_mut()).await);
        drop(held);
        assert!(pending(late.as_mut()).await, "the later asker still waits");
        let mut early = early.await.expect("the earlier asker is granted");
        assert_eq!(ran_on(&mut early).await, held_on);
        drop(early);
        drop(late.await.expect("then the later one"));
    }

    #[tokio::test]
    async fn a_dropped_asker_that_was_granted_gives_the_thread_back() {
        let pool = new_pool();
        let held = pool.acquire().await.expect("open");
        {
            let mut abandoned = std::pin::pin!(pool.wait_for_a_thread());
            assert!(pending(abandoned.as_mut()).await);
            drop(held);
        }
        let mut again = pool
            .wait_for_a_thread()
            .await
            .expect("the thread came back");
        let _thread = ran_on(&mut again).await;
    }

    #[tokio::test]
    async fn a_call_that_panics_fails_and_leaves_its_thread_to_the_next() {
        let pool = new_pool();
        let mut thread = pool.acquire().await.expect("open");
        let failed_on = ran_on(&mut thread).await;
        assert_eq!(
            thread.run(|| panic!("a call that fails")).await,
            Err::<(), _>(Failed)
        );
        drop(thread);
        let mut next = pool.wait_for_a_thread().await.expect("the survivor");
        assert_eq!(ran_on(&mut next).await, failed_on, "the thread survived");
    }

    #[tokio::test]
    async fn closing_ends_a_waiting_asker_and_every_later_one() {
        let pool = new_pool();
        let _held = pool.acquire().await.expect("open");
        let mut waiting = std::pin::pin!(pool.wait_for_a_thread());
        assert!(pending(waiting.as_mut()).await, "the only thread is held");
        stop_granting(&mut pool.shared.lock());
        assert_eq!(waiting.await.map(drop), Err(Closed));
        assert_eq!(pool.acquire().await.map(drop), Err(Closed));
        assert_eq!(pool.run(|| ()).await, Err(Unanswered::Closed(Closed)));
    }

    // Two workers: this test blocks one of them on a channel while the call
    // it spawned has to be run by the other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closing_waits_for_the_call_in_flight() {
        let pool = new_pool();
        let mut held = pool.acquire().await.expect("open");
        let (release, released) = std::sync::mpsc::channel::<()>();
        let (entered, inside) = std::sync::mpsc::channel();
        let call = tokio::spawn(async move {
            held.run(move || {
                entered.send(()).expect("reported");
                released.recv().expect("released");
            })
            .await
        });
        inside.recv().expect("inside the call");
        let mut closing = std::pin::pin!(pool.close());
        assert!(pending(closing.as_mut()).await, "the call is still running");
        release.send(()).expect("the call is still running");
        closing.await;
        call.await.expect("joined").expect("answered");
    }
}

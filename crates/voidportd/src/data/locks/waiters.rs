//! The threads the blocking lock requests of a session sleep on in the host
//! ([`super::FileLocks::wait_on_host`], [`super::FileFlocks::wait_on_host`]).
//! They are apart from the request pool ([`crate::data::pool`]), whose threads
//! stay free for the host calls that end such a sleep, an unlock or a close,
//! and for the writes that drain Arena 2, however many requests sleep.
//!
//! Each wait starts a thread of its own, which is handed the call once it
//! runs. When the host refuses one, the wait starts it again once another
//! wait has ended and left, and fails with `ENOLCK` while no other wait has a
//! thread that could leave.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use rustix::io::Errno;
use tokio::sync::{Notify, oneshot};

use crate::host::lock::Interrupt;

type Call = Box<dyn FnOnce() + Send>;

#[derive(Debug, Default)]
pub struct HostLockWaiters {
    threads: Mutex<Threads>,
    /// Notified as each thread leaves.
    left: Arc<Notify>,
}

#[derive(Debug, Default)]
struct Threads {
    running: Vec<Waiter>,
    closed: bool,
}

#[derive(Debug)]
struct Waiter {
    thread: JoinHandle<()>,
    /// Set by the thread as it leaves, which can come before the handle
    /// reports it finished.
    left: Arc<AtomicBool>,
    /// Ends the host call the thread sleeps in.
    interrupt: Arc<Interrupt>,
}

/// What asking the host for a thread came to.
enum Start {
    /// The thread runs the call sent to it.
    Running(oneshot::Sender<Call>),
    Refused {
        others_running: bool,
    },
    Closed,
}

/// A started thread that waits for the call to run.
pub struct WaitingThread(oneshot::Sender<Call>);

impl WaitingThread {
    /// Sends `wait` to the thread before `run` returns, and returns a future
    /// of what `wait` returned. The interrupt passed to
    /// [`HostLockWaiters::acquire`] ends the host call that `wait` sleeps in,
    /// and [`HostLockWaiters::close`] ends it too.
    ///
    /// Dropping the future lets the thread end once the interrupt ends the host
    /// call. The thread then drops what `wait` returned.
    ///
    /// # Errors
    ///
    /// The future fails with `EIO` when `wait` panics.
    pub fn run<R: Send + 'static>(
        self,
        wait: impl FnOnce() -> R + Send + 'static,
    ) -> impl Future<Output = Result<R, Errno>> + Send + 'static {
        let (answer, answered) = oneshot::channel();
        let call: Call = Box::new(move || give(answer, wait()));
        // A thread that is gone drops the call, and with it the answer.
        if let Err(unsent) = self.0.send(call) {
            drop(unsent);
        }
        async move { answered.await.map_err(|_| Errno::IO) }
    }
}

impl HostLockWaiters {
    /// Starts a thread that waits for a call, recorded with `interrupt`.
    ///
    /// # Errors
    ///
    /// `ENOLCK` once the waiters are closed, or when starting a thread fails
    /// while zero other threads run.
    pub async fn acquire(&self, interrupt: &Arc<Interrupt>) -> Result<WaitingThread, Errno> {
        loop {
            // Registered before the host is asked, so a thread that leaves in
            // between still wakes this wait.
            let another_left = self.left.notified();
            tokio::pin!(another_left);
            let notified_before_try = another_left.as_mut().enable();
            match self.start(interrupt) {
                Start::Running(thread) => return Ok(WaitingThread(thread)),
                Start::Refused {
                    others_running: true,
                } => {
                    if !notified_before_try {
                        another_left.await;
                    }
                }
                Start::Refused {
                    others_running: false,
                }
                | Start::Closed => return Err(Errno::NOLCK),
            }
        }
    }

    /// Ends the wait of every thread and joins them all, so it belongs where
    /// the session ends, after its last request. A wait that asks for a
    /// thread afterwards fails.
    pub async fn close(&self) {
        let running = {
            let mut threads = self.threads();
            threads.closed = true;
            std::mem::take(&mut threads.running)
        };
        for waiter in &running {
            waiter.interrupt.cancel();
        }
        let joined = tokio::task::spawn_blocking(move || {
            for waiter in running {
                join(waiter.thread);
            }
        });
        if let Err(error) = joined.await {
            tracing::error!(%error, "failed to join host-lock waiter threads");
        }
    }

    /// The thread is recorded under the lock it is started under, so a close
    /// either finds it or comes first and starts none.
    fn start(&self, interrupt: &Arc<Interrupt>) -> Start {
        let mut threads = self.threads();
        if threads.closed {
            return Start::Closed;
        }
        threads.join_left();
        if threads.running.try_reserve(1).is_err() {
            return threads.refused();
        }
        let (call_sender, call_receiver) = oneshot::channel::<Call>();
        let left = Arc::new(AtomicBool::new(false));
        let (thread_left, refused_waits) = (Arc::clone(&left), Arc::clone(&self.left));
        let started = std::thread::Builder::new()
            .name("voidport-lock-wait".to_owned())
            .spawn(move || {
                let leaving = Leaving {
                    left: thread_left,
                    refused_waits,
                };
                if let Ok(call) = call_receiver.blocking_recv() {
                    call();
                }
                drop(leaving);
            });
        match started {
            Ok(thread) => {
                threads.running.push(Waiter {
                    thread,
                    left,
                    interrupt: Arc::clone(interrupt),
                });
                Start::Running(call_sender)
            }
            Err(error) => {
                tracing::debug!(%error, "host refused to spawn lock-waiter thread");
                threads.refused()
            }
        }
    }

    /// Ignores poisoning: no change of the list can be left half done.
    fn threads(&self) -> MutexGuard<'_, Threads> {
        self.threads.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Threads {
    /// Joins the threads that have left, which only have to return, so the
    /// host has their stacks back before it is asked for another thread.
    fn join_left(&mut self) {
        for waiter in self
            .running
            .extract_if(.., |waiter| waiter.left.load(Ordering::Acquire))
        {
            join(waiter.thread);
        }
    }

    /// Called after [`Self::join_left`], which comes after the refused wait
    /// began to listen: a thread still recorded had not left then, so its
    /// leaving wakes that wait, and the next try joins it.
    fn refused(&self) -> Start {
        Start::Refused {
            others_running: !self.running.is_empty(),
        }
    }
}

/// A wait whose future is gone drops what it returned, which gives back a
/// grant of the host.
fn give<R>(answer: oneshot::Sender<R>, waited: R) {
    if let Err(unanswered) = answer.send(waited) {
        drop(unanswered);
    }
}

fn join(thread: JoinHandle<()>) {
    if thread.join().is_err() {
        tracing::error!("host-lock waiter thread panicked");
    }
}

/// Marks its thread as left and then wakes the waits whose thread the host
/// refused, as the thread leaves, also when its wait panics.
struct Leaving {
    left: Arc<AtomicBool>,
    refused_waits: Arc<Notify>,
}

impl Drop for Leaving {
    fn drop(&mut self) {
        self.left.store(true, Ordering::Release);
        self.refused_waits.notify_waiters();
    }
}

#[cfg(test)]
mod tests;

//! A task belongs to the object whose life it shares. That object keeps the
//! task in a [`Tasks`], and joins or aborts it where its own life ends.

#![forbid(unsafe_code)]

use std::sync::{Mutex, MutexGuard, PoisonError};

use tokio::runtime::Handle;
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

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
}

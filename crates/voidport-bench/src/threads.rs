//! The threads of a scenario, started together once all of them exist.

use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, Scope, ScopedJoinHandle};
use std::time::Instant;

use anyhow::{Context as _, Result};

/// Hands out a ticket to every thread of a scenario, and starts them all at
/// one instant. Dropped without a start, it releases every waiting thread
/// with an error, so a thread that fails to spawn leaves none waiting.
#[derive(Default)]
pub struct Start {
    waiting: Vec<Sender<Instant>>,
}

pub struct Ticket(Receiver<Instant>);

impl Start {
    pub fn ticket(&mut self) -> Ticket {
        let (sender, receiver) = mpsc::channel();
        self.waiting.push(sender);
        Ticket(receiver)
    }

    /// Returns the instant every thread starts at.
    pub fn go(self) -> Instant {
        let now = Instant::now();
        for thread in self.waiting {
            let _thread_died_before_its_start = thread.send(now);
        }
        now
    }
}

impl Ticket {
    pub fn wait(self) -> Result<Instant> {
        self.0
            .recv()
            .context("the scenario stopped before this thread started")
    }
}

pub fn spawn<'scope, T: Send + 'scope>(
    scope: &'scope Scope<'scope, '_>,
    work: impl FnOnce() -> Result<T> + Send + 'scope,
) -> Result<ScopedJoinHandle<'scope, Result<T>>> {
    thread::Builder::new()
        .spawn_scoped(scope, work)
        .context("cannot start a thread")
}

pub fn joined<T>(thread: ScopedJoinHandle<'_, Result<T>>, name: &str) -> Result<T> {
    thread
        .join()
        .map_err(|_| anyhow::anyhow!("{name} panicked"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waited(start: impl FnOnce(Start), threads: usize) -> Vec<Result<Instant>> {
        thread::scope(|scope| {
            let mut gate = Start::default();
            let waiting = (0..threads)
                .map(|_| {
                    let ticket = gate.ticket();
                    spawn(scope, || Ok(ticket.wait()))
                })
                .collect::<Result<Vec<_>>>()
                .expect("the threads spawn");
            start(gate);
            waiting
                .into_iter()
                .map(|thread| joined(thread, "a waiting thread").expect("the thread returns"))
                .collect()
        })
    }

    #[test]
    fn every_thread_starts_at_the_instant_of_the_start() {
        let started = waited(
            |start| {
                let _instant = start.go();
            },
            4,
        );
        let first = started[0].as_ref().expect("the thread started");
        assert!(started.iter().all(|at| at.as_ref().ok() == Some(first)));
    }

    #[test]
    fn a_start_dropped_without_going_releases_every_waiting_thread() {
        let started = waited(drop, 4);
        assert_eq!(started.len(), 4);
        assert!(started.iter().all(Result::is_err));
    }
}

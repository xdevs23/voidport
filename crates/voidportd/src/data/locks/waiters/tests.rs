use std::fs;
use std::os::fd::AsFd;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{self, RecvError};
use std::task::{Context, Waker};

use rustix::io::Errno;
use voidport_test_host::TempDir;

use super::{HostLockWaiters, Leaving, Start, Waiter};
use crate::host::lock::{Interrupt, LockKind, LockRange, set, set_waiting};

/// A thread marks itself left before it returns, so its handle can still
/// report it unfinished when the refused wait it woke tries again.
#[test]
fn a_thread_that_left_before_its_handle_finished_is_joined_by_the_woken_wait() {
    let waiters = HostLockWaiters::default();
    let mut another_left = pin!(waiters.left.notified());
    let left = Arc::new(AtomicBool::new(false));
    let leaving = Leaving {
        left: Arc::clone(&left),
        refused_waits: Arc::clone(&waiters.left),
    };
    let (leave, leaves) = mpsc::channel::<()>();
    let (reported, has_left) = mpsc::channel::<()>();
    let (release, released) = mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        assert_eq!(leaves.recv(), Err(RecvError), "the test lets it leave");
        drop(leaving);
        reported.send(()).expect("the test waits for it");
        assert_eq!(released.recv(), Err(RecvError), "the test lets it return");
    });
    waiters.threads().running.push(Waiter {
        thread,
        left,
        interrupt: Arc::new(Interrupt::default()),
    });
    assert!(
        matches!(
            waiters.threads().refused(),
            Start::Refused {
                others_running: true,
            }
        ),
        "a refused wait waits for the running thread"
    );

    drop(leave);
    has_left.recv().expect("the thread leaves");
    assert!(
        another_left
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready(),
        "the leaving wakes the refused wait"
    );
    let mut threads = waiters.threads();
    assert!(
        threads
            .running
            .iter()
            .all(|waiter| !waiter.thread.is_finished()),
        "the thread has left but not returned"
    );
    drop(release);
    threads.join_left();
    assert!(threads.running.is_empty(), "the thread that left is joined");
    assert!(
        matches!(
            threads.refused(),
            Start::Refused {
                others_running: false,
            }
        ),
        "no thread is left to wait for"
    );
}

#[tokio::test]
async fn a_wait_runs_on_a_thread_of_its_own() {
    let waiters = HostLockWaiters::default();
    let interrupt = Arc::new(Interrupt::default());
    let ran_on = waiters
        .run(&interrupt, || std::thread::current().id())
        .await
        .expect("the host gives a thread");
    assert_ne!(ran_on, std::thread::current().id());
    waiters.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closing_ends_a_sleeping_wait_and_joins_its_thread() {
    let scratch = TempDir::new("lock-waiters");
    let path = scratch.write("file", &[0u8; 64]);
    let open = || {
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("openable")
    };
    let (holding, waiting) = (open(), Arc::new(open()));
    set(holding.as_fd(), LockKind::Write, LockRange::whole_file()).expect("free");
    let waiters = Arc::new(HostLockWaiters::default());
    let interrupt = Arc::new(Interrupt::default());
    let (entered, mut inside) = tokio::sync::mpsc::unbounded_channel();
    let sleeping = {
        let (waiters, interrupt) = (Arc::clone(&waiters), Arc::clone(&interrupt));
        tokio::spawn(async move {
            let ended = Arc::clone(&interrupt);
            waiters
                .run(&interrupt, move || {
                    entered.send(()).expect("the test waits for it");
                    set_waiting(
                        waiting.as_fd(),
                        LockKind::Write,
                        LockRange::whole_file(),
                        &ended,
                    )
                })
                .await
        })
    };
    inside.recv().await.expect("the wait has its thread");
    waiters.close().await;
    assert!(
        waiters.threads().running.is_empty(),
        "every thread is joined"
    );
    assert_eq!(
        sleeping.await.expect("joined"),
        Ok(Err(Errno::INTR)),
        "the close ended the call without the lock"
    );
    assert!(interrupt.cancelled());
}

#[tokio::test]
async fn a_wait_after_the_close_starts_no_thread() {
    let waiters = HostLockWaiters::default();
    waiters.close().await;
    let interrupt = Arc::new(Interrupt::default());
    assert_eq!(waiters.run(&interrupt, || ()).await, Err(Errno::NOLCK));
}

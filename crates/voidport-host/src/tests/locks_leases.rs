// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::mpsc;

use rustix::event::{PollFd, PollFlags};
use rustix::io::Errno;
use rustix::net::RecvFlags;
use rustix::process::{Pid, Signal, getpid, kill_process};
use tempfile::TempDir;

use super::TestResult;
use crate::closes::{Closes, read_inotify_fd};
use crate::lease::{self, Breaks, LeaseError, LeaseKind};
use crate::lock::interrupt::send_signal;
use crate::lock::{
    FlockMode, Interrupt, LockKind, LockRange, is_conflict, remove_flock, set, set_flock,
    set_flock_waiting, set_waiting, test,
};

fn open_pair(dir: &TempDir) -> io::Result<(File, File)> {
    let path = dir.path().join("lockfile");
    fs::write(&path, [0u8; 256])?;
    let open = || OpenOptions::new().read(true).write(true).open(&path);
    Ok((open()?, open()?))
}

fn wait_until_blocked_in_lock(tid: Pid) {
    let wchan_path = format!("/proc/self/task/{}/wchan", tid.as_raw_nonzero());
    loop {
        if let Ok(wchan) = fs::read_to_string(&wchan_path)
            && (wchan.contains("lock") || wchan.contains("setlk"))
        {
            return;
        }
        std::thread::yield_now();
    }
}

#[test]
fn lease_break_time_and_refuses_inode() -> TestResult {
    let dur = lease::break_time()?;
    assert!(dur.as_secs() > 0);
    assert!(LeaseError::Unavailable(Errno::ACCESS).refuses_the_inode());
    assert!(LeaseError::Unavailable(Errno::INVAL).refuses_the_inode());
    assert!(!LeaseError::Blocked.refuses_the_inode());
    assert!(!LeaseError::Unavailable(Errno::SRCH).refuses_the_inode());
    Ok(())
}

#[test]
fn lease_break_delivers_descriptor_and_sigio_counts_unknown() -> TestResult {
    let breaks = Breaks::install()?;
    let dir = TempDir::new()?;
    let path = dir.path().join("leased");
    fs::write(&path, b"data")?;
    let leased = File::open(&path)?;
    let signalled = rustix::thread::gettid();

    let take_res = std::thread::scope(|scope| {
        scope
            .spawn(|| lease::take(leased.as_fd(), LeaseKind::Read, signalled))
            .join()
    })
    .map_err(|_| "lease thread panicked")?;
    take_res?;

    assert_eq!(lease::is_broken(leased.as_fd(), LeaseKind::Read), Ok(false));

    let conflict = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path);
    assert_eq!(
        conflict.err().and_then(|e| e.raw_os_error()),
        Some(libc::EWOULDBLOCK)
    );
    assert_eq!(lease::is_broken(leased.as_fd(), LeaseKind::Read), Ok(true));

    let reported: Vec<RawFd> = std::iter::from_fn(|| {
        let mut raw = [0u8; size_of::<RawFd>()];
        rustix::net::recv(breaks.descriptors(), &mut raw, RecvFlags::DONTWAIT)
            .ok()
            .map(|_| RawFd::from_ne_bytes(raw))
    })
    .collect();
    lease::give_up(leased.as_fd());
    assert!(reported.contains(&leased.as_raw_fd()));

    kill_process(getpid(), Signal::IO)?;
    let unknown_fd = breaks.unknown();
    let mut pollfd = [PollFd::new(&unknown_fd, PollFlags::IN)];
    assert!(rustix::event::poll(&mut pollfd, None)? >= 1);
    let mut count = [0u8; 8];
    assert_eq!(rustix::io::read(breaks.unknown(), &mut count)?, 8);
    assert_ne!(u64::from_ne_bytes(count), 0);
    assert!(!breaks.take_eventfd_error());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closes_refcounts_shared_watches_and_reports_close_write() -> TestResult {
    let dir = TempDir::new()?;
    let path = dir.path().join("watched");
    fs::write(&path, b"init")?;
    let pinned = File::open(&path)?;

    let mut closes = Closes::new()?;
    let wd_read = closes.watch(pinned.as_fd(), LeaseKind::Read)?;
    let wd_write = closes.watch(pinned.as_fd(), LeaseKind::Write)?;
    assert_eq!(wd_read, wd_write);
    assert_eq!(closes.holder_count(wd_read), 2);

    closes.unwatch(wd_write, LeaseKind::Write, Some(pinned.as_fd()));
    assert_eq!(closes.holder_count(wd_read), 1);

    let (tx, mut rx) = tokio::sync::mpsc::channel(8);
    let inotify_fd = closes.clone_fd()?;
    let reader = tokio::spawn(async move {
        let res = read_inotify_fd(inotify_fd, |batch| {
            let sent = tx.try_send(batch);
            assert!(sent.is_ok());
        })
        .await;
        assert!(res.is_ok());
    });

    let mut writer = OpenOptions::new().write(true).open(&path)?;
    writer.write_all(b"updated")?;
    let modify_batch = rx.recv().await.ok_or("missing modify event")?;
    assert!(modify_batch.changed.contains(&wd_read));

    drop(writer);
    let close_batch = rx.recv().await.ok_or("missing close_write event")?;
    assert!(close_batch.changed.contains(&wd_read));

    closes.unwatch(wd_read, LeaseKind::Read, None);
    assert_eq!(closes.holder_count(wd_read), 0);
    reader.abort();
    Ok(())
}

#[test]
fn ofd_flock_and_exact_range_validation() -> TestResult {
    let max_off = libc::off_t::MAX.unsigned_abs();
    assert!(LockRange::new(0, max_off).as_held().is_ok());
    assert!(LockRange::new(0, u64::MAX).as_held().is_ok());
    assert_eq!(
        LockRange::new(max_off + 1, u64::MAX).as_held(),
        Err(Errno::INVAL)
    );
    assert_eq!(LockRange::new(0, max_off + 1).as_held(), Err(Errno::INVAL));
    assert_eq!(LockRange::new(10, 5).as_held(), Err(Errno::INVAL));

    let dir = TempDir::new()?;
    let (first, second) = open_pair(&dir)?;

    set(first.as_fd(), LockKind::Write, LockRange::new(0, 9))?;
    assert_eq!(
        set(second.as_fd(), LockKind::Write, LockRange::new(5, 20)),
        Err(Errno::AGAIN)
    );
    let conflict =
        test(second.as_fd(), LockKind::Write, LockRange::new(0, 4))?.ok_or("expected conflict")?;
    assert_eq!(conflict.kind, LockKind::Write);
    assert_eq!(conflict.range, LockRange::new(0, 9));
    assert_eq!(conflict.pid, -1);

    set_flock(first.as_fd(), FlockMode::Exclusive)?;
    let Err(flock_err) = set_flock(second.as_fd(), FlockMode::Shared) else {
        return Err("expected flock conflict".into());
    };
    assert!(is_conflict(flock_err));
    remove_flock(first.as_fd())?;
    set(first.as_fd(), LockKind::Unlock, LockRange::whole_file())?;
    Ok(())
}

#[test]
fn blocking_lock_waits_cancel_from_kernel_sleep_and_preempt_renews() -> TestResult {
    let dir = TempDir::new()?;
    let (first, second) = open_pair(&dir)?;

    set(first.as_fd(), LockKind::Write, LockRange::whole_file())?;
    let interrupt = Interrupt::default();
    let (tid_tx, tid_rx) = mpsc::channel();
    let ofd_res = std::thread::scope(
        |scope| -> Result<Result<(), Errno>, Box<dyn std::error::Error>> {
            let waiter = scope.spawn(|| {
                assert!(tid_tx.send(rustix::thread::gettid()).is_ok());
                set_waiting(
                    second.as_fd(),
                    LockKind::Read,
                    LockRange::whole_file(),
                    &interrupt,
                )
            });
            let waiter_tid = tid_rx.recv()?;
            wait_until_blocked_in_lock(waiter_tid);
            interrupt.cancel();
            waiter.join().map_err(|_| "ofd waiter panicked".into())
        },
    )?;
    assert_eq!(ofd_res, Err(Errno::INTR));
    assert!(interrupt.cancelled());
    set(first.as_fd(), LockKind::Unlock, LockRange::whole_file())?;
    assert_eq!(
        test(first.as_fd(), LockKind::Write, LockRange::whole_file())?,
        None
    );

    set_flock(first.as_fd(), FlockMode::Exclusive)?;
    let flock_int = Interrupt::default();
    let (flock_tx, flock_rx) = mpsc::channel();
    let flock_res = std::thread::scope(
        |scope| -> Result<Result<(), Errno>, Box<dyn std::error::Error>> {
            let waiter = scope.spawn(|| {
                assert!(flock_tx.send(rustix::thread::gettid()).is_ok());
                set_flock_waiting(second.as_fd(), FlockMode::Shared, &flock_int)
            });
            let waiter_tid = flock_rx.recv()?;
            wait_until_blocked_in_lock(waiter_tid);
            flock_int.cancel();
            waiter.join().map_err(|_| "flock waiter panicked".into())
        },
    )?;
    assert_eq!(flock_res, Err(Errno::INTR));
    remove_flock(first.as_fd())?;

    let preempt_int = Interrupt::default();
    preempt_int.preempt();
    set(first.as_fd(), LockKind::Write, LockRange::whole_file())?;
    assert_eq!(
        set_waiting(
            second.as_fd(),
            LockKind::Write,
            LockRange::whole_file(),
            &preempt_int,
        ),
        Err(Errno::INTR)
    );
    assert!(!preempt_int.cancelled());
    set(first.as_fd(), LockKind::Unlock, LockRange::whole_file())?;
    preempt_int.renew();
    assert_eq!(
        set_waiting(
            second.as_fd(),
            LockKind::Write,
            LockRange::whole_file(),
            &preempt_int,
        ),
        Ok(())
    );
    set(second.as_fd(), LockKind::Unlock, LockRange::whole_file())?;

    let (mut reader, mut writer) = std::io::pipe()?;
    let pipe_res = std::thread::scope(
        |scope| -> Result<(usize, [u8; 1]), Box<dyn std::error::Error>> {
            let (pipe_tx, pipe_rx) = mpsc::channel();
            let reading = scope.spawn(move || -> io::Result<(usize, [u8; 1])> {
                assert!(pipe_tx.send(rustix::thread::gettid()).is_ok());
                let mut byte = [0u8; 1];
                let n = reader.read(&mut byte)?;
                Ok((n, byte))
            });
            send_signal(pipe_rx.recv()?)?;
            writer.write_all(&[9])?;
            let read_res = reading.join().map_err(|_| "pipe reader panicked")?;
            Ok(read_res?)
        },
    )?;
    assert_eq!(pipe_res, (1, [9]));
    Ok(())
}

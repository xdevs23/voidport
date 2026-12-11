use std::ffi::c_void;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::atomic::AtomicU32;
use std::thread::JoinHandle;

use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::{MemfdFlags, fstat, ftruncate, memfd_create};
use rustix::io::{Errno, retry_on_intr};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};
use rustix::net::{AddressFamily, SocketFlags, SocketType, socketpair};
use rustix::process::{PidfdFlags, pidfd_open};
use rustix::thread::{futex, gettid};

#[derive(Debug, thiserror::Error)]
pub enum LifelineError {
    #[error("the memory of the lifeline failed")]
    Memory(#[source] Errno),
    #[error("the memory of the lifeline could not be shared")]
    Share(#[source] io::Error),
    #[error("the memory of the lifeline could not be mapped")]
    Map(#[source] Errno),
    #[error("a futex of the lifeline failed")]
    Futex(#[source] Errno),
    #[error("a pidfd of a dispatch thread could not be opened")]
    Pidfd(#[source] Errno),
    #[error("lifeline memory size is {0} bytes, expected one futex")]
    Size(i64),
    #[error("dispatch thread does not hold the lifeline futex")]
    Unheld,
    #[error("cannot create socket pair for dispatch-thread watch")]
    Socket(#[source] Errno),
    #[error("cannot start dispatch-thread watch thread")]
    Thread(#[source] io::Error),
    #[error("cannot poll dispatch-thread exit state")]
    Poll(#[source] Errno),
    #[error("the wait for a dispatch thread of the mount panicked")]
    WaitPanicked,
}

#[derive(Debug)]
pub(super) struct Lifeline {
    memory: OwnedFd,
}

impl Lifeline {
    pub(super) fn new() -> Result<Self, LifelineError> {
        let memory = memfd_create("voidport-lifeline", MemfdFlags::CLOEXEC)
            .map_err(LifelineError::Memory)?;
        ftruncate(&memory, size_of::<AtomicU32>() as u64).map_err(LifelineError::Memory)?;
        Ok(Self { memory })
    }

    pub(super) fn memory(&self) -> Result<OwnedFd, LifelineError> {
        self.memory.try_clone().map_err(LifelineError::Share)
    }

    pub(super) fn hold(&self) -> Result<OwnedFd, LifelineError> {
        let mapping = Mapping::new(&self.memory)?;
        futex::lock_pi(mapping.futex(), futex::Flags::empty(), None)
            .map_err(LifelineError::Futex)?;
        pidfd_open(gettid(), PidfdFlags::from_bits_retain(libc::PIDFD_THREAD))
            .map_err(LifelineError::Pidfd)
    }
}

#[derive(Debug)]
pub(super) struct Waiting {
    pub(super) gone: OwnedFd,
    pub(super) watcher: JoinHandle<Result<(), LifelineError>>,
}

pub(super) fn follow(memory: OwnedFd, pidfd: OwnedFd) -> Result<Waiting, LifelineError> {
    let bytes = fstat(&memory).map_err(LifelineError::Memory)?.st_size;
    if usize::try_from(bytes).ok() != Some(size_of::<AtomicU32>()) {
        return Err(LifelineError::Size(bytes));
    }
    let mapping = Mapping::new(&memory)?;
    match futex::trylock_pi(mapping.futex(), futex::Flags::empty()) {
        Err(Errno::WOULDBLOCK | HOLDER_ENDED) => {}
        Ok(_) => return Err(LifelineError::Unheld),
        Err(errno) => return Err(LifelineError::Futex(errno)),
    }
    drop(mapping);
    let (handed_over, waiter) = pair()?;
    let wait = std::thread::Builder::new()
        .name("voidport-lifeline".to_owned())
        .spawn(move || {
            let outcome = wait(&memory);
            drop(waiter);
            outcome
        })
        .map_err(LifelineError::Thread)?;
    let dispatch_thread = DispatchThread {
        handed_over,
        pidfd,
        wait,
    };
    let (gone, watching) = pair()?;
    let watcher = std::thread::Builder::new()
        .name("voidport-lifeline".to_owned())
        .spawn(move || {
            let watched = watch(dispatch_thread);
            drop(watching);
            watched
        })
        .map_err(LifelineError::Thread)?;
    Ok(Waiting { gone, watcher })
}

struct DispatchThread {
    handed_over: OwnedFd,
    pidfd: OwnedFd,
    wait: JoinHandle<Result<(), LifelineError>>,
}

impl DispatchThread {
    fn join(self) -> Result<(), LifelineError> {
        self.wait.join().map_err(|_| LifelineError::WaitPanicked)?
    }
}

fn watch(thread: DispatchThread) -> Result<(), LifelineError> {
    let handed_over = {
        let mut ready = [
            PollFd::new(&thread.handed_over, PollFlags::IN),
            PollFd::new(&thread.pidfd, PollFlags::IN),
        ];
        retry_on_intr(|| poll(&mut ready, None))
            .map(drop)
            .map_err(LifelineError::Poll)?;
        !ready[0].revents().is_empty()
    };
    if handed_over { thread.join() } else { Ok(()) }
}

fn pair() -> Result<(OwnedFd, OwnedFd), LifelineError> {
    socketpair(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC,
        None,
    )
    .map_err(LifelineError::Socket)
}

const HOLDER_ENDED: Errno = Errno::SRCH;

fn wait(memory: &OwnedFd) -> Result<(), LifelineError> {
    let mapping = Mapping::new(memory)?;
    match futex::lock_pi(mapping.futex(), futex::Flags::empty(), None) {
        Ok(()) | Err(HOLDER_ENDED) => Ok(()),
        Err(errno) => Err(LifelineError::Futex(errno)),
    }
}

struct Mapping {
    start: *mut c_void,
}

impl Mapping {
    fn new(memory: &OwnedFd) -> Result<Self, LifelineError> {
        // SAFETY: Unavoidable: std maps no memory, and rustix maps it only
        // through this `unsafe` call. A new mapping at an address the kernel
        // picks overlaps no memory this process uses.
        let start = unsafe {
            mmap(
                std::ptr::null_mut(),
                size_of::<AtomicU32>(),
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED,
                memory,
                0,
            )
            .map_err(LifelineError::Map)?
        };
        Ok(Self { start })
    }

    fn futex(&self) -> &AtomicU32 {
        // SAFETY: Unavoidable: a mapping is raw memory, and std makes a
        // reference to raw memory only through a dereference of a raw pointer.
        // The mapping holds one futex at its start, which the page aligns,
        // until `self` is dropped, and every process that maps the memory
        // accesses it only atomically.
        unsafe { &*self.start.cast::<AtomicU32>() }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // SAFETY: Unavoidable: rustix unmaps memory only through this `unsafe`
        // call, and closing the descriptor leaves the mapping in place. The
        // mapping was made by `new` with this length, and no reference into it
        // outlives `self`.
        let unmapped = unsafe { munmap(self.start, size_of::<AtomicU32>()) };
        if let Err(error) = unmapped {
            tracing::error!(%error, "the lifeline mapping did not unmap");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, mpsc};

    use rustix::event::Timespec;

    use super::*;

    fn dispatch_thread(lifeline: &Arc<Lifeline>) -> (mpsc::Sender<()>, JoinHandle<()>, OwnedFd) {
        let lifeline = Arc::clone(lifeline);
        let (held, holding) = mpsc::channel();
        let (end, ending) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            held.send(lifeline.hold()).expect("the test waits");
            assert!(
                ending.recv().is_err(),
                "the test ends the hold by dropping its end"
            );
        });
        let pidfd = holding
            .recv()
            .expect("the thread reports")
            .expect("the thread holds its futex");
        (end, thread, pidfd)
    }

    fn readable(gone: &OwnedFd) -> bool {
        let mut ready = [PollFd::new(gone, PollFlags::IN)];
        retry_on_intr(|| poll(&mut ready, Some(&Timespec::default()))).expect("a poll") > 0
    }

    fn until_readable(gone: &OwnedFd) -> usize {
        retry_on_intr(|| poll(&mut [PollFd::new(gone, PollFlags::IN)], None)).expect("a poll")
    }

    #[test]
    fn the_guardian_waits_until_the_dispatch_thread_has_ended() {
        let lifeline = Arc::new(Lifeline::new().expect("a lifeline"));
        let (end, thread, pidfd) = dispatch_thread(&lifeline);
        let Waiting { gone, watcher } = follow(lifeline.memory().expect("the memory"), pidfd)
            .expect("the lifeline is followed");

        assert!(
            !readable(&gone),
            "the dispatch thread still runs, so the guardian waits"
        );
        drop(end);
        thread.join().expect("the thread ends");
        assert_eq!(until_readable(&gone), 1, "the dispatch thread has ended");
        watcher
            .join()
            .expect("the watch ends")
            .expect("the futex was handed over");
    }

    #[test]
    fn a_dispatch_thread_that_ended_before_the_guardian_followed_it_counts_as_ended() {
        let lifeline = Arc::new(Lifeline::new().expect("a lifeline"));
        let (end, thread, pidfd) = dispatch_thread(&lifeline);
        drop(end);
        thread.join().expect("the thread ends");
        let Waiting { gone, watcher } = follow(lifeline.memory().expect("the memory"), pidfd)
            .expect("the lifeline is followed");

        assert_eq!(until_readable(&gone), 1, "the dispatch thread has ended");
        watcher
            .join()
            .expect("the watch ends")
            .expect("no wait on the futex failed");
    }

    #[test]
    fn a_lifeline_that_the_dispatch_thread_does_not_hold_yet_is_not_followed() {
        let lifeline = Lifeline::new().expect("a lifeline");
        let pidfd = pidfd_open(gettid(), PidfdFlags::from_bits_retain(libc::PIDFD_THREAD))
            .expect("a pidfd of this thread");

        assert!(matches!(
            follow(lifeline.memory().expect("the memory"), pidfd),
            Err(LifelineError::Unheld)
        ));
    }
}

// SPDX-License-Identifier: AGPL-3.0-only

use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicPtr, Ordering};

use rustix::fs::{Mode, OFlags};
use rustix::io::{Errno, fcntl_dupfd_cloexec};
use rustix::process::Pid;
use signal_hook_registry::SigId;

use crate::{last_errno, retry_eintr};

const INTERRUPT_SIGNAL: libc::c_int = libc::SIGURG;
const SLEEPER_UNARMED: i32 = 0;
const SLEEPER_SENDING: i32 = -1;

#[derive(Debug, Default)]
pub struct Interrupt {
    cancelled: AtomicBool,
    preempted: AtomicBool,
    sleeper: AtomicI32,
}

impl Interrupt {
    pub fn cancel(&self) {
        self.end(&self.cancelled);
    }

    pub fn preempt(&self) {
        self.end(&self.preempted);
    }

    pub fn renew(&self) {
        self.preempted.store(false, Ordering::SeqCst);
    }

    #[must_use]
    pub fn cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    fn ended(&self) -> bool {
        self.cancelled() || self.preempted.load(Ordering::SeqCst)
    }

    fn end(&self, reason: &AtomicBool) {
        reason.store(true, Ordering::SeqCst);
        loop {
            let state = self.sleeper.load(Ordering::SeqCst);
            if state <= SLEEPER_UNARMED {
                return;
            }
            if self
                .sleeper
                .compare_exchange(state, SLEEPER_SENDING, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                if let Some(thread) = Pid::from_raw(state)
                    && let Err(errno) = send_signal(thread)
                    && errno != Errno::SRCH
                {
                    tracing::warn!(%errno, "failed to interrupt blocking host lock wait");
                }
                self.sleeper.store(SLEEPER_UNARMED, Ordering::SeqCst);
                return;
            }
        }
    }
}

struct Interrupting {
    refusing: OwnedFd,
    signals: libc::sigset_t,
    action: SigId,
}

impl Drop for Interrupting {
    fn drop(&mut self) {
        if !signal_hook_registry::unregister(self.action) {
            tracing::debug!("lock interrupt signal action already unregistered");
        }
    }
}

struct Sleeping {
    descriptor: RawFd,
    refusing: RawFd,
    interrupt: *const Interrupt,
    unreplaced: AtomicBool,
}

thread_local! {
    static SLEEPING: AtomicPtr<Sleeping> = const { AtomicPtr::new(std::ptr::null_mut()) };
}

pub(super) fn sleep(
    fd: BorrowedFd<'_>,
    interrupt: &Interrupt,
    mut call: impl FnMut(BorrowedFd<'_>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let interrupting = interrupting()?;
    let waiting = retry_eintr(|| fcntl_dupfd_cloexec(fd, 0))?;
    let sleeping = Sleeping {
        descriptor: waiting.as_raw_fd(),
        refusing: interrupting.refusing.as_raw_fd(),
        interrupt: std::ptr::from_ref(interrupt),
        unreplaced: AtomicBool::new(false),
    };
    let armed = Armed::arm(&sleeping, interrupt, interrupting)?;
    let outcome = call_until_ended(interrupt, || call(waiting.as_fd()));
    drop(armed);
    if sleeping.unreplaced.load(Ordering::SeqCst) {
        tracing::warn!("blocking host lock call continued after cancellation");
    }
    outcome
}

fn call_until_ended(
    interrupt: &Interrupt,
    mut call: impl FnMut() -> Result<(), Errno>,
) -> Result<(), Errno> {
    loop {
        if interrupt.ended() {
            return Err(Errno::INTR);
        }
        match call() {
            Err(_) if interrupt.ended() => return Err(Errno::INTR),
            Err(Errno::INTR) => {}
            other => return other,
        }
    }
}

struct Armed<'a> {
    sleeping: PhantomData<&'a Sleeping>,
    interrupt: &'a Interrupt,
    interrupting: &'static Interrupting,
    tid: i32,
    old_mask: libc::sigset_t,
}

impl<'a> Armed<'a> {
    fn arm(
        sleeping: &'a Sleeping,
        interrupt: &'a Interrupt,
        interrupting: &'static Interrupting,
    ) -> Result<Self, Errno> {
        let old_mask = mask(libc::SIG_BLOCK, &interrupting.signals)?;
        let tid = rustix::thread::gettid().as_raw_nonzero().get();
        let pointer = std::ptr::from_ref(sleeping).cast_mut();
        let installed = SLEEPING.with(|slot| {
            slot.compare_exchange(
                std::ptr::null_mut(),
                pointer,
                Ordering::SeqCst,
                Ordering::SeqCst,
            )
            .is_ok()
        });
        if !installed {
            restore_mask(&old_mask);
            return Err(Errno::BUSY);
        }
        if interrupt
            .sleeper
            .compare_exchange(SLEEPER_UNARMED, tid, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            SLEEPING.with(|slot| slot.store(std::ptr::null_mut(), Ordering::SeqCst));
            restore_mask(&old_mask);
            return Err(Errno::BUSY);
        }
        let armed = Self {
            sleeping: PhantomData,
            interrupt,
            interrupting,
            tid,
            old_mask,
        };
        set_mask(libc::SIG_UNBLOCK, &interrupting.signals)?;
        Ok(armed)
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if let Err(errno) = set_mask(libc::SIG_BLOCK, &self.interrupting.signals) {
            tracing::warn!(%errno, "failed to mask lock-interrupt signal");
        }
        loop {
            let state = self.interrupt.sleeper.load(Ordering::SeqCst);
            if state == SLEEPER_SENDING {
                std::hint::spin_loop();
                continue;
            }
            if state == self.tid
                && self
                    .interrupt
                    .sleeper
                    .compare_exchange(
                        self.tid,
                        SLEEPER_UNARMED,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_err()
            {
                continue;
            }
            break;
        }
        SLEEPING.with(|slot| slot.store(std::ptr::null_mut(), Ordering::SeqCst));
        restore_mask(&self.old_mask);
    }
}

fn end_the_sleep(_info: &libc::siginfo_t) {
    // SAFETY: `__errno_location` returns the valid `errno` cell for the current thread and is
    // async-signal-safe.
    let saved_errno = unsafe { *libc::__errno_location() };
    handle_sleep_interrupt();
    // SAFETY: Restoring thread-local `errno` prevents failed `dup3` from clobbering caller errno.
    unsafe {
        *libc::__errno_location() = saved_errno;
    }
}

fn retry_replace_fd(mut dup_once: impl FnMut() -> Result<(), libc::c_int>) -> bool {
    loop {
        match dup_once() {
            Ok(()) => return true,
            Err(libc::EINTR | libc::EBUSY) => {}
            Err(_) => return false,
        }
    }
}

fn handle_sleep_interrupt() {
    let sleeping = SLEEPING.with(|slot| slot.load(Ordering::SeqCst));
    // SAFETY: `SLEEPING` is set only by `Armed::arm` on this thread to a stack-allocated
    // `Sleeping` that does not move and outlives `Armed`, whose `Drop` masks `SIGURG`, waits
    // for any in-flight `tgkill`, and clears `SLEEPING` before return.
    let Some(sleeping) = (unsafe { sleeping.as_ref() }) else {
        return;
    };
    // SAFETY: `sleeping.interrupt` is borrowed by `Armed` for as long as `SLEEPING` is non-null,
    // and only the atomics inside `Interrupt` are read here.
    if !unsafe { &*sleeping.interrupt }.ended() {
        return;
    }
    let replaced = retry_replace_fd(|| {
        // SAFETY: `dup3` and `__errno_location` are async-signal-safe (signal-safety(7)).
        // Both fds are valid and distinct: `refusing` is a process-lifetime `O_PATH` fd and
        // `descriptor` is owned by the sleeping frame until after `Armed::drop` clears `SLEEPING`.
        if unsafe { libc::dup3(sleeping.refusing, sleeping.descriptor, libc::O_CLOEXEC) } < 0 {
            // SAFETY: `__errno_location` returns the valid `errno` cell for the current thread.
            Err(unsafe { *libc::__errno_location() })
        } else {
            Ok(())
        }
    });
    if !replaced {
        sleeping.unreplaced.store(true, Ordering::SeqCst);
    }
}

fn interrupting() -> Result<&'static Interrupting, Errno> {
    static INTERRUPTING: OnceLock<Interrupting> = OnceLock::new();
    if let Some(ready) = INTERRUPTING.get() {
        return Ok(ready);
    }
    let built = install_interrupting()?;
    if let Err(duplicate) = INTERRUPTING.set(built) {
        drop(duplicate);
    }
    INTERRUPTING.get().ok_or(Errno::IO)
}

fn install_interrupting() -> Result<Interrupting, Errno> {
    let refusing =
        retry_eintr(|| rustix::fs::open("/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty()))?;
    let signals = signal_set()?;
    // SAFETY: `end_the_sleep` is async-signal-safe (reads only atomics, saves/restores `errno`,
    // and calls `dup3`). `signal_hook_registry` installs handlers with `SA_RESTART | SA_SIGINFO`.
    let action =
        unsafe { signal_hook_registry::register_unchecked(INTERRUPT_SIGNAL, end_the_sleep) }
            .map_err(|err| Errno::from_raw_os_error(err.raw_os_error().unwrap_or(libc::EIO)))?;
    Ok(Interrupting {
        refusing,
        signals,
        action,
    })
}

fn signal_set() -> Result<libc::sigset_t, Errno> {
    let mut signals = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `sigemptyset` initializes `signals` before `sigaddset` modifies it.
    let ok = unsafe {
        libc::sigemptyset(signals.as_mut_ptr()) == 0
            && libc::sigaddset(signals.as_mut_ptr(), INTERRUPT_SIGNAL) == 0
    };
    if !ok {
        return Err(last_errno());
    }
    // SAFETY: `sigemptyset` succeeded, so all bytes of `signals` are initialized.
    Ok(unsafe { signals.assume_init() })
}

fn set_mask(how: libc::c_int, signals: &libc::sigset_t) -> Result<(), Errno> {
    // SAFETY: `signals` is initialized and a null `oldset` is permitted.
    match unsafe { libc::pthread_sigmask(how, signals, std::ptr::null_mut()) } {
        0 => Ok(()),
        error => Err(Errno::from_raw_os_error(error)),
    }
}

fn restore_mask(old_mask: &libc::sigset_t) {
    if let Err(errno) = set_mask(libc::SIG_SETMASK, old_mask) {
        tracing::warn!(%errno, "failed to restore thread signal mask");
    }
}

fn mask(how: libc::c_int, signals: &libc::sigset_t) -> Result<libc::sigset_t, Errno> {
    let mut old = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `signals` is initialized and `old` points to valid writable storage for `oldset`.
    match unsafe { libc::pthread_sigmask(how, signals, old.as_mut_ptr()) } {
        0 => {
            // SAFETY: `pthread_sigmask` returned 0 and initialized `old`.
            Ok(unsafe { old.assume_init() })
        }
        error => Err(Errno::from_raw_os_error(error)),
    }
}

pub(crate) fn send_signal(thread: Pid) -> Result<(), Errno> {
    let process = rustix::process::getpid();
    // SAFETY: `SYS_tgkill` receives three integer arguments (tgid, tid, sig).
    let ret = unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            libc::c_long::from(process.as_raw_nonzero().get()),
            libc::c_long::from(thread.as_raw_nonzero().get()),
            libc::c_long::from(INTERRUPT_SIGNAL),
        )
    };
    if ret < 0 { Err(last_errno()) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::retry_replace_fd;

    #[test]
    fn retry_replace_fd_retries_eintr_and_ebusy_until_success() {
        let mut sequence =
            [Err(libc::EINTR), Err(libc::EBUSY), Err(libc::EINTR), Ok(())].into_iter();
        let mut calls = 0usize;
        let replaced = retry_replace_fd(|| {
            calls += 1;
            sequence.next().unwrap_or(Err(libc::EIO))
        });
        assert!(replaced);
        assert_eq!(calls, 4);
    }

    #[test]
    fn retry_replace_fd_stops_on_permanent_error() {
        let mut sequence = [Err(libc::EBUSY), Err(libc::EBADF), Ok(())].into_iter();
        let mut calls = 0usize;
        let replaced = retry_replace_fd(|| {
            calls += 1;
            sequence.next().unwrap_or(Ok(()))
        });
        assert!(!replaced);
        assert_eq!(calls, 2);
    }
}

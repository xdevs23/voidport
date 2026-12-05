//! Classic POSIX record locks belong to the process, so two guest lock holders
//! multiplexed through one server process would replace the locks of each
//! other. OFD locks (`F_OFD_SETLK`, `F_OFD_GETLK`) belong to the open file
//! description. The server places the locks of the lock holders of a session on
//! one description of the file, so they conflict as they would with the locks
//! of an independent process on the host. `F_OFD_GETLK` reports `l_pid` as -1,
//! because a description belongs to no process.
//!
//! A blocking lock sleeps in the kernel ([`set_waiting`], [`set_flock_waiting`])
//! on a thread of its own until the host grants it or its [`Interrupt`] ends
//! it with a signal. The handler puts a descriptor that refuses every lock
//! with `EBADF` in place of the one the call sleeps on or is about to use. With
//! `SA_RESTART` the kernel restarts the `F_OFD_SETLKW` or `flock` call the
//! signal interrupts, so the call it ends fails at once on the refusing
//! descriptor. On any other thread, which only a signal from outside the
//! server can reach, the handler changes nothing: `SA_RESTART` restarts most
//! calls it interrupts there, such as `read`, while `poll`, `epoll_wait` and
//! the other calls signal(7) lists fail with `EINTR` whatever the flags, as
//! they do for any signal
//! (<https://man7.org/linux/man-pages/man7/signal.7.html>, checked 2026-12-04).

use std::io;
use std::marker::PhantomData;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use rustix::fs::{FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::process::Pid;

use super::constant::c_short_of;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    Read,
    Write,
    Unlock,
}

impl LockKind {
    fn as_raw(self) -> libc::c_short {
        match self {
            Self::Read => const { c_short_of(libc::F_RDLCK) },
            Self::Write => const { c_short_of(libc::F_WRLCK) },
            Self::Unlock => const { c_short_of(libc::F_UNLCK) },
        }
    }

    fn from_raw(raw: libc::c_short) -> Option<Self> {
        match i32::from(raw) {
            libc::F_RDLCK => Some(Self::Read),
            libc::F_WRLCK => Some(Self::Write),
            libc::F_UNLCK => Some(Self::Unlock),
            _ => None,
        }
    }
}

/// `u64::MAX` as the end means to the end of the file, however it grows.
/// `l_len == 0` means the same to the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockRange {
    pub start: u64,
    pub end: u64,
}

impl LockRange {
    #[must_use]
    pub fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub fn whole_file() -> Self {
        Self::new(0, u64::MAX)
    }

    /// The range the kernel holds when it accepts this one, in its own
    /// coordinates.
    ///
    /// # Errors
    ///
    /// Returns `EINVAL` for a range that ends before it starts.
    pub fn as_held(self) -> Result<Self, Errno> {
        let (start, length) = self.as_raw()?;
        let (start, last) = (start.unsigned_abs(), libc::off_t::MAX.unsigned_abs());
        let end = if length <= 0 {
            last
        } else {
            start.saturating_add(length.unsigned_abs() - 1).min(last)
        };
        Ok(Self::new(start, end))
    }

    #[must_use]
    pub fn from_held(self) -> Self {
        if self.end >= libc::off_t::MAX.unsigned_abs() {
            Self::new(self.start, u64::MAX)
        } else {
            self
        }
    }

    /// # Errors
    ///
    /// Returns `EINVAL` for a range that ends before it starts.
    fn as_raw(self) -> Result<(libc::off_t, libc::off_t), Errno> {
        if self.end == u64::MAX {
            return Ok((clamp_offset(self.start), 0));
        }
        if self.end < self.start {
            return Err(Errno::INVAL);
        }
        let length = self.end - self.start + 1;
        Ok((clamp_offset(self.start), clamp_offset(length)))
    }

    fn from_raw(start: libc::off_t, length: libc::off_t) -> Self {
        let start = u64::try_from(start).unwrap_or(0);
        match u64::try_from(length) {
            Ok(length) if length > 0 => {
                Self::new(start, start.saturating_add(length).saturating_sub(1))
            }
            _ => Self::new(start, u64::MAX),
        }
    }
}

/// A value past the signed maximum cannot name a byte of any file, so it
/// saturates instead of wrapping into a negative offset.
fn clamp_offset(value: u64) -> libc::off_t {
    libc::off_t::try_from(value).unwrap_or(libc::off_t::MAX)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub kind: LockKind,
    pub range: LockRange,
    /// The pid the kernel reports; OFD locks report -1.
    pub pid: i32,
}

/// Never sleeps in the kernel: a conflict is reported at once.
///
/// # Errors
///
/// Returns the host errno: `EAGAIN` for a conflict, `EBADF` when the access
/// mode of the description does not permit the lock kind, and `EINVAL` for a
/// malformed range.
pub fn set(fd: BorrowedFd<'_>, kind: LockKind, range: LockRange) -> Result<(), Errno> {
    let mut lock = flock(kind, range)?;
    fcntl(fd, libc::F_OFD_SETLK, &mut lock)
}

/// POSIX allows `EAGAIN` or `EACCES` for a refused non-blocking lock, and Linux
/// returns `EAGAIN`.
#[must_use]
pub fn is_conflict(error: Errno) -> bool {
    error == Errno::AGAIN || error == Errno::ACCESS
}

/// Returns the lock that would block it, or `None` when the range is free.
///
/// # Errors
///
/// Returns the host errno.
pub fn test(
    fd: BorrowedFd<'_>,
    kind: LockKind,
    range: LockRange,
) -> Result<Option<Conflict>, Errno> {
    let mut lock = flock(kind, range)?;
    fcntl(fd, libc::F_OFD_GETLK, &mut lock)?;
    match LockKind::from_raw(lock.l_type) {
        // The kernel reports a free range by setting the type to F_UNLCK.
        Some(LockKind::Unlock) | None => Ok(None),
        Some(kind) => Ok(Some(Conflict {
            kind,
            range: LockRange::from_raw(lock.l_start, lock.l_len),
            pid: lock.l_pid,
        })),
    }
}

/// What a `flock(2)` lock of a description lets others do: share it, or
/// nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlockMode {
    Shared,
    Exclusive,
}

impl FlockMode {
    /// The mode of a lock of `kind`, or `None` for an unlock.
    #[must_use]
    pub fn of(kind: LockKind) -> Option<Self> {
        match kind {
            LockKind::Read => Some(Self::Shared),
            LockKind::Write => Some(Self::Exclusive),
            LockKind::Unlock => None,
        }
    }

    /// Whether a lock of this mode and one of `other`, held through two
    /// descriptions, conflict.
    #[must_use]
    pub fn conflicts_with(self, other: Self) -> bool {
        self == Self::Exclusive || other == Self::Exclusive
    }

    fn operation(self) -> FlockOperation {
        match self {
            Self::Shared => FlockOperation::NonBlockingLockShared,
            Self::Exclusive => FlockOperation::NonBlockingLockExclusive,
        }
    }

    fn waiting_operation(self) -> FlockOperation {
        match self {
            Self::Shared => FlockOperation::LockShared,
            Self::Exclusive => FlockOperation::LockExclusive,
        }
    }
}

/// `flock(2)` locks and the record locks of [`set`] are apart: neither ever
/// conflicts with the other. Never sleeps in the kernel: a conflict is
/// reported at once, as [`is_conflict`] tells.
///
/// Linux converts the lock a description has by removing it first, so a
/// conversion that conflicts leaves the description without a lock (`flock(2)`).
///
/// # Errors
///
/// Returns the host errno: `EWOULDBLOCK` for a conflict.
pub fn set_flock(fd: BorrowedFd<'_>, mode: FlockMode) -> Result<(), Errno> {
    rustix::fs::flock(fd, mode.operation())
}

/// # Errors
///
/// Returns the host errno.
pub fn remove_flock(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    rustix::fs::flock(fd, FlockOperation::NonBlockingUnlock)
}

/// [`set`] that sleeps in the kernel on the calling thread while another
/// description has a lock in the way.
///
/// # Errors
///
/// `EINTR` once `interrupt` ends the call before the host grants the lock, and
/// otherwise the host errno, as for [`set`].
pub fn set_waiting(
    fd: BorrowedFd<'_>,
    kind: LockKind,
    range: LockRange,
    interrupt: &Interrupt,
) -> Result<(), Errno> {
    let mut lock = flock(kind, range)?;
    sleep(fd, interrupt, |waiting| {
        fcntl(waiting, libc::F_OFD_SETLKW, &mut lock)
    })
}

/// [`set_flock`] that sleeps in the kernel on the calling thread while
/// another description has a lock in the way.
///
/// # Errors
///
/// `EINTR` once `interrupt` ends the call before the host grants the lock, and
/// otherwise the host errno.
pub fn set_flock_waiting(
    fd: BorrowedFd<'_>,
    mode: FlockMode,
    interrupt: &Interrupt,
) -> Result<(), Errno> {
    sleep(fd, interrupt, |waiting| {
        rustix::fs::flock(waiting, mode.waiting_operation())
    })
}

/// Ends a blocking lock call of [`set_waiting`] or [`set_flock_waiting`] from
/// another thread, also one that has not reached the kernel yet. A wait that
/// is cancelled stays cancelled; one that is preempted sleeps again once it is
/// [renewed](Self::renew).
#[derive(Debug, Default)]
pub struct Interrupt {
    /// Read by the signal handler, so atomic.
    cancelled: AtomicBool,
    /// Read by the signal handler, so atomic.
    preempted: AtomicBool,
    /// The thread in the call while it is there, which the signal is sent to.
    sleeper: Mutex<Option<Pid>>,
}

impl Interrupt {
    /// The wait is over: its request is cancelled, or its set is gone.
    pub fn cancel(&self) {
        self.end(&self.cancelled);
    }

    /// The call ends so another change of the set can go first.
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

    /// The reason is recorded before the sleeper is read and the sleeper is
    /// recorded before the reason is read, both under one lock, so either the
    /// signal reaches the sleeper or the sleeper sees the reason before its
    /// call.
    fn end(&self, reason: &AtomicBool) {
        reason.store(true, Ordering::SeqCst);
        let sleeper = self.sleeper();
        if let Some(thread) = *sleeper
            && let Err(errno) = signal(thread)
        {
            tracing::warn!(%errno, "failed to interrupt blocking host lock call");
        }
    }

    /// Ignores poisoning: the slot holds a plain value.
    fn sleeper(&self) -> MutexGuard<'_, Option<Pid>> {
        self.sleeper.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `SIGURG`: its default action is to ignore it, and only a socket whose owner
/// is set with `F_SETOWN` raises it, which the server never sets.
const INTERRUPT_SIGNAL: libc::c_int = libc::SIGURG;

/// What the handler of the signal works with, set up once per process.
struct Interrupting {
    /// An `O_PATH` descriptor: every lock command on it fails with `EBADF`.
    refusing: OwnedFd,
    /// Only [`INTERRUPT_SIGNAL`].
    signals: libc::sigset_t,
}

/// The call of the thread that sleeps, for the signal handler.
struct Sleeping {
    descriptor: RawFd,
    refusing: RawFd,
    interrupt: *const Interrupt,
    /// Set by a handler whose `dup3` failed, which it cannot report itself.
    unreplaced: AtomicBool,
}

thread_local! {
    static SLEEPING: AtomicPtr<Sleeping> = const { AtomicPtr::new(std::ptr::null_mut()) };
}

/// Calls `call` with a duplicate of `fd`, which shares its open file
/// description and so its locks, while the signal can reach this thread.
fn sleep(
    fd: BorrowedFd<'_>,
    interrupt: &Interrupt,
    mut call: impl FnMut(BorrowedFd<'_>) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let interrupting = interrupting()?;
    let waiting = rustix::io::fcntl_dupfd_cloexec(fd, 0)?;
    let sleeping = Sleeping {
        descriptor: waiting.as_raw_fd(),
        refusing: interrupting.refusing.as_raw_fd(),
        interrupt: std::ptr::from_ref(interrupt),
        unreplaced: AtomicBool::new(false),
    };
    let armed = Armed::arm(&sleeping, interrupt, interrupting)?;
    let called = call_until_ended(interrupt, || call(waiting.as_fd()));
    drop(armed);
    if sleeping.unreplaced.load(Ordering::SeqCst) {
        tracing::warn!("blocking host lock call continued after cancellation");
    }
    called
}

/// A call the signal ends fails on the refusing descriptor, whatever the
/// error, and an `EINTR` of a call the signal did not end is tried again.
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
            Err(errno) if errno == Errno::INTR => {}
            called => return called,
        }
    }
}

/// While it lives, the signal reaches the thread and its handler finds the
/// call; its drop blocks the signal again first, so a late one stays pending
/// until the next call of the thread, whose handler leaves that call alone
/// unless it is ended too.
struct Armed<'a> {
    /// The handler reads it through [`SLEEPING`] while the signal is armed.
    sleeping: PhantomData<&'a Sleeping>,
    interrupt: &'a Interrupt,
    interrupting: &'static Interrupting,
}

impl<'a> Armed<'a> {
    fn arm(
        sleeping: &'a Sleeping,
        interrupt: &'a Interrupt,
        interrupting: &'static Interrupting,
    ) -> Result<Self, Errno> {
        let pointer = std::ptr::from_ref(sleeping).cast_mut();
        SLEEPING.with(|slot| slot.store(pointer, Ordering::SeqCst));
        *interrupt.sleeper() = Some(rustix::thread::gettid());
        let armed = Self {
            sleeping: PhantomData,
            interrupt,
            interrupting,
        };
        mask(libc::SIG_UNBLOCK, &interrupting.signals)?;
        Ok(armed)
    }
}

impl Drop for Armed<'_> {
    fn drop(&mut self) {
        if let Err(errno) = mask(libc::SIG_BLOCK, &self.interrupting.signals) {
            tracing::warn!(%errno, "failed to mask lock-interrupt signal");
        }
        *self.interrupt.sleeper() = None;
        SLEEPING.with(|slot| slot.store(std::ptr::null_mut(), Ordering::SeqCst));
    }
}

extern "C" fn end_the_sleep(_signal: libc::c_int) {
    let sleeping = SLEEPING.with(|slot| slot.load(Ordering::SeqCst));
    // SAFETY: Unavoidable: the handler reaches the call only through the
    // pointer [`Armed::arm`] stored. It points to a `Sleeping` that outlives
    // the `Armed` whose drop clears the pointer, on this same thread, so it is
    // null or valid here; the handler only reads it.
    let Some(sleeping) = (unsafe { sleeping.as_ref() }) else {
        return;
    };
    // SAFETY: The `Interrupt` is borrowed by the `Armed` as long as the
    // pointer is set, so it is valid; the handler only reads its atomics.
    if !unsafe { &*sleeping.interrupt }.ended() {
        return;
    }
    // SAFETY: Unavoidable: `dup3` is the async-signal-safe way to change what
    // a descriptor number refers to while keeping it close-on-exec
    // (signal-safety(7), <https://man7.org/linux/man-pages/man7/signal-safety.7.html>,
    // checked 2026-12-04), and rustix takes the target as an `OwnedFd`, which
    // the handler would have to forge for a descriptor it does not own.
    // `dup3` takes three integers and no pointers. Both numbers are open and
    // differ: the sleeping thread owns the duplicate until after the pointer
    // is cleared, and the refusing descriptor lives for the process. The
    // kernel restarts the interrupted call only after the handler returns, so
    // the restarted call meets the refusing descriptor.
    if unsafe { libc::dup3(sleeping.refusing, sleeping.descriptor, libc::O_CLOEXEC) } < 0 {
        sleeping.unreplaced.store(true, Ordering::SeqCst);
    }
}

fn interrupting() -> Result<&'static Interrupting, Errno> {
    static INTERRUPTING: OnceLock<Result<Interrupting, Errno>> = OnceLock::new();
    INTERRUPTING
        .get_or_init(install_interrupting)
        .as_ref()
        .map_err(|errno| *errno)
}

fn install_interrupting() -> Result<Interrupting, Errno> {
    let refusing = rustix::fs::open("/", OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?;
    let signals = signal_set()?;
    // SAFETY: Unavoidable: neither std nor rustix installs a signal handler.
    // `sigaction` is plain data whose all-zero value is valid: integer flags,
    // an empty mask on Linux, a null handler and no restorer.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = end_the_sleep as extern "C" fn(libc::c_int) as libc::sighandler_t;
    action.sa_flags = libc::SA_RESTART;
    // SAFETY: `action` is a valid `sigaction` that outlives the call, its
    // handler is an `extern "C" fn(c_int)` that only touches atomics and calls
    // the async-signal-safe `dup3`, and a null old action is accepted. The
    // handler is process-wide: on a thread that sleeps in no lock call it
    // returns at once and changes nothing.
    if unsafe { libc::sigaction(INTERRUPT_SIGNAL, &raw const action, std::ptr::null_mut()) } != 0 {
        return Err(last_errno());
    }
    Ok(Interrupting { refusing, signals })
}

fn signal_set() -> Result<libc::sigset_t, Errno> {
    let mut signals = MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: Unavoidable: neither std nor rustix builds a signal set.
    // `sigemptyset` initializes the storage `signals` points to before
    // `sigaddset` reads it.
    let filled = unsafe {
        libc::sigemptyset(signals.as_mut_ptr()) == 0
            && libc::sigaddset(signals.as_mut_ptr(), INTERRUPT_SIGNAL) == 0
    };
    if !filled {
        return Err(last_errno());
    }
    // SAFETY: `sigemptyset` succeeded, so every byte is initialized.
    Ok(unsafe { signals.assume_init() })
}

fn mask(how: libc::c_int, signals: &libc::sigset_t) -> Result<(), Errno> {
    // SAFETY: Unavoidable: neither std nor rustix sets the signal mask of a
    // thread. `signals` is an initialized set, and a null old mask is
    // accepted.
    match unsafe { libc::pthread_sigmask(how, signals, std::ptr::null_mut()) } {
        0 => Ok(()),
        error => Err(Errno::from_raw_os_error(error)),
    }
}

fn signal(thread: Pid) -> Result<(), Errno> {
    let process = rustix::process::getpid();
    // SAFETY: Unavoidable: neither std nor rustix sends a signal to one
    // thread. `tgkill` takes three integers and no pointers; the process id
    // keeps the signal from reaching a thread of another process that reuses
    // the thread id.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_tgkill,
            libc::c_long::from(process.as_raw_nonzero().get()),
            libc::c_long::from(thread.as_raw_nonzero().get()),
            libc::c_long::from(INTERRUPT_SIGNAL),
        )
    };
    if sent < 0 {
        return Err(last_errno());
    }
    Ok(())
}

fn flock(kind: LockKind, range: LockRange) -> Result<libc::flock, Errno> {
    let (start, length) = range.as_raw()?;
    Ok(libc::flock {
        l_type: kind.as_raw(),
        l_whence: const { c_short_of(libc::SEEK_SET) },
        l_start: start,
        l_len: length,
        l_pid: 0,
    })
}

fn fcntl(fd: BorrowedFd<'_>, command: libc::c_int, lock: &mut libc::flock) -> Result<(), Errno> {
    // SAFETY: Unavoidable: `rustix::fs::fcntl_lock` and
    // `rustix::process::fcntl_getlk`, the safe forms, lock and query only
    // process-associated locks, and rustix has no `F_OFD_*` command. `command`
    // is one of `F_OFD_SETLK`, `F_OFD_SETLKW` and `F_OFD_GETLK`, whose contract
    // is exactly
    // "the variadic argument is a `*mut libc::flock`". `lock` is a live,
    // exclusively borrowed `flock` that outlives the call, and `fd` is a valid
    // descriptor for the duration of the borrow. The kernel does not retain the
    // pointer past the call and writes only within the struct.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), command, std::ptr::from_mut(lock)) };
    if result < 0 {
        return Err(last_errno());
    }
    Ok(())
}

fn last_errno() -> Errno {
    Errno::from_raw_os_error(
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::fd::AsFd;
    use voidport_test_host::TempDir;

    fn descriptions(scratch: &TempDir) -> (fs::File, fs::File) {
        let path = scratch.write("file", &[0u8; 1024]);
        let open = || {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("openable")
        };
        (open(), open())
    }

    #[test]
    fn ranges_translate_to_the_kernels_spelling_and_back() {
        assert_eq!(LockRange::new(0, 9).as_raw(), Ok((0, 10)));
        assert_eq!(LockRange::whole_file().as_raw(), Ok((0, 0)));
        assert_eq!(LockRange::new(4, u64::MAX).as_raw(), Ok((4, 0)));
        assert_eq!(LockRange::new(9, 0).as_raw(), Err(Errno::INVAL));
        assert_eq!(LockRange::from_raw(0, 10), LockRange::new(0, 9));
        assert_eq!(LockRange::from_raw(4, 0), LockRange::new(4, u64::MAX));
    }

    #[test]
    fn two_descriptions_of_one_process_genuinely_conflict() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);

        set(first.as_fd(), LockKind::Write, LockRange::new(0, 9)).expect("the range is free");
        assert_eq!(
            set(second.as_fd(), LockKind::Write, LockRange::new(5, 20)).expect_err("overlapping"),
            Errno::AGAIN
        );
        set(second.as_fd(), LockKind::Write, LockRange::new(10, 20))
            .expect("disjoint ranges do not conflict");

        let conflict = test(second.as_fd(), LockKind::Write, LockRange::new(0, 4))
            .expect("testable")
            .expect("the first description holds it");
        assert_eq!(conflict.kind, LockKind::Write);
        assert_eq!(conflict.range, LockRange::new(0, 9));
        assert_eq!(conflict.pid, -1, "an OFD lock has no owning process");

        set(first.as_fd(), LockKind::Unlock, LockRange::whole_file()).expect("releasable");
        assert_eq!(
            test(second.as_fd(), LockKind::Write, LockRange::new(0, 4)).expect("testable"),
            None
        );
        assert!(
            test(first.as_fd(), LockKind::Write, LockRange::new(10, 20))
                .expect("testable")
                .is_some(),
            "the second description still holds its own range"
        );
    }

    #[test]
    fn closing_a_description_drops_its_locks() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set(first.as_fd(), LockKind::Write, LockRange::whole_file()).expect("free");
        assert!(
            test(second.as_fd(), LockKind::Read, LockRange::whole_file())
                .expect("testable")
                .is_some()
        );
        drop(first);
        assert_eq!(
            test(second.as_fd(), LockKind::Read, LockRange::whole_file()).expect("testable"),
            None
        );
    }

    #[test]
    fn flock_locks_of_two_descriptions_share_only_when_both_are_shared() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set_flock(first.as_fd(), FlockMode::Shared).expect("free");
        set_flock(second.as_fd(), FlockMode::Shared).expect("shared locks share");
        let refused = set_flock(second.as_fd(), FlockMode::Exclusive)
            .expect_err("a shared lock of another description is in the way");
        assert!(is_conflict(refused), "{refused}");
        remove_flock(first.as_fd()).expect("releasable");
        set_flock(second.as_fd(), FlockMode::Exclusive).expect("nothing is in the way");
        let refused =
            set_flock(first.as_fd(), FlockMode::Shared).expect_err("an exclusive lock is held");
        assert!(is_conflict(refused), "{refused}");
    }

    #[test]
    fn a_refused_flock_conversion_leaves_the_description_without_a_lock() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set_flock(first.as_fd(), FlockMode::Shared).expect("free");
        set_flock(second.as_fd(), FlockMode::Shared).expect("shared locks share");
        assert!(set_flock(second.as_fd(), FlockMode::Exclusive).is_err());
        set_flock(first.as_fd(), FlockMode::Exclusive)
            .expect("the refused conversion removed the shared lock it started from");
    }

    #[test]
    fn flock_locks_and_record_locks_never_conflict() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set_flock(first.as_fd(), FlockMode::Exclusive).expect("free");
        set(second.as_fd(), LockKind::Write, LockRange::whole_file())
            .expect("a flock lock is no record lock");
        assert_eq!(
            test(first.as_fd(), LockKind::Write, LockRange::new(0, 9))
                .expect("testable")
                .map(|conflict| conflict.kind),
            Some(LockKind::Write),
            "only the record lock is a record lock"
        );
        set_flock(first.as_fd(), FlockMode::Shared).expect("a downgrade meets nothing");
    }

    #[test]
    fn a_waiting_lock_is_granted_once_the_lock_in_the_way_goes() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set(first.as_fd(), LockKind::Write, LockRange::whole_file()).expect("free");
        let interrupt = Interrupt::default();
        let (granted, waited) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                let outcome = set_waiting(
                    second.as_fd(),
                    LockKind::Write,
                    LockRange::new(0, 9),
                    &interrupt,
                );
                granted.send(outcome).expect("the test waits for it");
            });
            assert!(
                waited.try_recv().is_err(),
                "the first description holds the range"
            );
            set(first.as_fd(), LockKind::Unlock, LockRange::whole_file()).expect("releasable");
            assert_eq!(waited.recv().expect("the call returns"), Ok(()));
            waiting.join().expect("the waiter does not panic");
        });
        assert!(
            test(first.as_fd(), LockKind::Read, LockRange::new(0, 9))
                .expect("testable")
                .is_some(),
            "the second description has the range now"
        );
    }

    /// The cancel may reach the waiter before its call, inside it, or both;
    /// each way the call ends without the lock.
    #[test]
    fn a_cancel_ends_a_record_lock_call_without_the_lock() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set(first.as_fd(), LockKind::Write, LockRange::whole_file()).expect("free");
        let interrupt = Interrupt::default();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| {
                set_waiting(
                    second.as_fd(),
                    LockKind::Read,
                    LockRange::whole_file(),
                    &interrupt,
                )
            });
            interrupt.cancel();
            assert_eq!(
                waiting.join().expect("the waiter does not panic"),
                Err(Errno::INTR)
            );
        });
        set(first.as_fd(), LockKind::Unlock, LockRange::whole_file()).expect("releasable");
        assert_eq!(
            test(first.as_fd(), LockKind::Write, LockRange::whole_file()).expect("testable"),
            None,
            "the cancelled call took nothing"
        );
        assert!(interrupt.cancelled());
    }

    #[test]
    fn a_cancel_ends_a_flock_call_without_the_lock() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set_flock(first.as_fd(), FlockMode::Exclusive).expect("free");
        let interrupt = Interrupt::default();
        std::thread::scope(|scope| {
            let waiting =
                scope.spawn(|| set_flock_waiting(second.as_fd(), FlockMode::Shared, &interrupt));
            interrupt.cancel();
            assert_eq!(
                waiting.join().expect("the waiter does not panic"),
                Err(Errno::INTR)
            );
        });
        remove_flock(first.as_fd()).expect("releasable");
        set_flock(first.as_fd(), FlockMode::Exclusive).expect("the cancelled call took nothing");
    }

    #[test]
    fn the_refusing_descriptor_fails_both_lock_calls_with_ebadf() {
        let refusing = &interrupting().expect("installed").refusing;
        let mut lock = flock(LockKind::Write, LockRange::whole_file()).expect("a valid range");
        assert_eq!(
            fcntl(refusing.as_fd(), libc::F_OFD_SETLKW, &mut lock),
            Err(Errno::BADF)
        );
        assert_eq!(
            rustix::fs::flock(refusing, FlockOperation::LockExclusive),
            Err(Errno::BADF)
        );
    }

    /// The signal may reach the reader before its call or inside it; either
    /// way the call returns what it reads and no `EINTR`.
    #[test]
    fn the_signal_lets_a_call_on_a_thread_in_no_lock_call_go_on() {
        use std::io::{Read, Write};

        assert!(interrupting().is_ok(), "the handler is installed");
        let (mut reader, mut writer) = std::io::pipe().expect("a pipe");
        std::thread::scope(|scope| {
            let (reported, thread) = std::sync::mpsc::channel();
            let reading = scope.spawn(move || {
                reported
                    .send(rustix::thread::gettid())
                    .expect("the test waits for it");
                let mut byte = [0u8; 1];
                let read = reader.read(&mut byte).map_err(|error| error.kind());
                read.map(|len| (len, byte))
            });
            signal(thread.recv().expect("the reader reports itself")).expect("sent");
            writer.write_all(&[7]).expect("writable");
            assert_eq!(
                reading.join().expect("the reader does not panic"),
                Ok((1, [7]))
            );
        });
    }

    #[test]
    fn a_renewed_preemption_lets_the_next_call_sleep_until_it_is_granted() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        let interrupt = Interrupt::default();
        interrupt.preempt();
        set(first.as_fd(), LockKind::Write, LockRange::whole_file()).expect("free");
        assert_eq!(
            set_waiting(
                second.as_fd(),
                LockKind::Write,
                LockRange::whole_file(),
                &interrupt
            ),
            Err(Errno::INTR),
            "a preempted call does not sleep"
        );
        assert!(!interrupt.cancelled(), "a preemption is no cancel");
        set(first.as_fd(), LockKind::Unlock, LockRange::whole_file()).expect("releasable");
        interrupt.renew();
        assert_eq!(
            set_waiting(
                second.as_fd(),
                LockKind::Write,
                LockRange::whole_file(),
                &interrupt
            ),
            Ok(())
        );
    }

    #[test]
    fn read_locks_share_and_write_locks_do_not() {
        let scratch = TempDir::new("lock");
        let (first, second) = descriptions(&scratch);
        set(first.as_fd(), LockKind::Read, LockRange::new(0, 9)).expect("free");
        set(second.as_fd(), LockKind::Read, LockRange::new(0, 9)).expect("read locks share");
        assert_eq!(
            set(second.as_fd(), LockKind::Write, LockRange::new(0, 9))
                .expect_err("a reader blocks a writer"),
            Errno::AGAIN
        );
    }
}

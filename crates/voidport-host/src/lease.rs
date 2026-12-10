// SPDX-License-Identifier: AGPL-3.0-only

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::event::EventfdFlags;
use rustix::fs::OFlags;
use rustix::io::Errno;
use rustix::net::SendFlags;
use rustix::process::Pid;
use signal_hook_registry::SigId;

use crate::{c_int_of, last_errno, retry_eintr, retry_eintr_io, u16_of};

// Linux 6.19 UAPI (include/uapi/linux/fcntl.h): F_GETDELEG = F_LINUX_SPECIFIC_BASE + 15,
// F_SETDELEG = F_LINUX_SPECIFIC_BASE + 16.
const F_GETDELEG: libc::c_int = c_int_of(linux_raw_sys::general::F_LINUX_SPECIFIC_BASE + 15);
const F_SETDELEG: libc::c_int = c_int_of(linux_raw_sys::general::F_LINUX_SPECIFIC_BASE + 16);
const F_SETSIG: libc::c_int = c_int_of(linux_raw_sys::general::F_SETSIG);
const F_SETOWN_EX: libc::c_int = c_int_of(linux_raw_sys::general::F_SETOWN_EX);
const F_OWNER_TID: libc::c_int = c_int_of(linux_raw_sys::general::F_OWNER_TID);

fn break_signal() -> libc::c_int {
    libc::SIGRTMIN()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LeaseKind {
    Read,
    Write,
}

impl LeaseKind {
    #[must_use]
    pub fn of(flags: OFlags) -> Self {
        if flags.intersects(OFlags::WRONLY | OFlags::RDWR) {
            Self::Write
        } else {
            Self::Read
        }
    }

    #[must_use]
    pub const fn excludes(self, other: Self) -> bool {
        matches!(self, Self::Write) || matches!(other, Self::Write)
    }

    const fn lock_type(self) -> libc::c_int {
        match self {
            Self::Read => libc::F_RDLCK,
            Self::Write => libc::F_WRLCK,
        }
    }
}

#[repr(C)]
struct DelegationArg {
    flags: u32,
    kind: u16,
    padding: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Delegated {
    Read,
    None,
}

impl Delegated {
    const fn raw(self) -> u16 {
        match self {
            Self::Read => u16_of(linux_raw_sys::general::F_RDLCK),
            Self::None => u16_of(linux_raw_sys::general::F_UNLCK),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LeaseError {
    #[error("another opener has a conflicting access on the file")]
    Blocked,
    #[error("the host cannot lease the file")]
    Unavailable(#[source] Errno),
}

impl LeaseError {
    #[must_use]
    pub const fn refuses_the_inode(self) -> bool {
        matches!(self, Self::Unavailable(Errno::ACCESS | Errno::INVAL))
    }
}

/// # Errors
/// Returns [`LeaseError::Blocked`] on `EAGAIN` or [`LeaseError::Unavailable`] for any other errno.
pub fn take(file: BorrowedFd<'_>, kind: LeaseKind, signalled: Pid) -> Result<(), LeaseError> {
    let prior = get_lease(file).unwrap_or(libc::F_UNLCK);
    placed(
        file,
        signalled,
        || fcntl_int(file, libc::F_SETLEASE, kind.lock_type()),
        |fd| {
            if let Err(errno) = fcntl_int(fd, libc::F_SETLEASE, prior) {
                tracing::debug!(%errno, prior, "failed to restore prior lease after rollback");
            }
        },
    )
}

/// # Errors
/// Returns [`LeaseError::Blocked`] on `EAGAIN` or [`LeaseError::Unavailable`] for any other errno.
pub fn delegate(file: BorrowedFd<'_>, signalled: Pid) -> Result<(), LeaseError> {
    let prior = delegation(file, F_GETDELEG, Delegated::None).unwrap_or(Delegated::None);
    placed(
        file,
        signalled,
        || delegation(file, F_SETDELEG, Delegated::Read).map(drop),
        |fd| {
            if let Err(errno) = delegation(fd, F_SETDELEG, prior) {
                tracing::debug!(%errno, ?prior, "failed to restore prior delegation after rollback");
            }
        },
    )
}

fn placed(
    file: BorrowedFd<'_>,
    signalled: Pid,
    place: impl FnOnce() -> Result<(), Errno>,
    rollback: impl FnOnce(BorrowedFd<'_>),
) -> Result<(), LeaseError> {
    fcntl_int(file, F_SETSIG, break_signal()).map_err(LeaseError::Unavailable)?;
    place().map_err(|errno| match errno {
        Errno::AGAIN => LeaseError::Blocked,
        other => LeaseError::Unavailable(other),
    })?;
    signal_thread(file, signalled)
        .inspect_err(|_| rollback(file))
        .map_err(LeaseError::Unavailable)
}

fn signal_thread(file: BorrowedFd<'_>, thread: Pid) -> Result<(), Errno> {
    let signalled = linux_raw_sys::general::f_owner_ex {
        type_: F_OWNER_TID,
        pid: thread.as_raw_nonzero().get(),
    };
    retry_eintr(|| {
        // SAFETY: `F_SETOWN_EX` reads `f_owner_ex` synchronously during the call and retains no
        // pointer; `file` is a valid borrowed descriptor and `signalled` lives until return.
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), F_SETOWN_EX, &raw const signalled) };
        if ret < 0 { Err(last_errno()) } else { Ok(()) }
    })
}

fn get_lease(file: BorrowedFd<'_>) -> Result<libc::c_int, Errno> {
    retry_eintr(|| {
        // SAFETY: `F_GETLEASE` receives no variadic argument and `file` is a valid descriptor.
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLEASE) };
        if ret < 0 { Err(last_errno()) } else { Ok(ret) }
    })
}

/// # Errors
/// Returns the host errno from `F_GETLEASE` (for example `EBADF`).
pub fn is_broken(file: BorrowedFd<'_>, kind: LeaseKind) -> Result<bool, Errno> {
    Ok(get_lease(file)? != kind.lock_type())
}

pub fn give_up(file: BorrowedFd<'_>) {
    if let Err(errno) = fcntl_int(file, libc::F_SETLEASE, libc::F_UNLCK) {
        tracing::debug!(%errno, "lease already cleared on release");
    }
}

#[must_use]
pub fn delegates(any: BorrowedFd<'_>) -> bool {
    delegation(any, F_GETDELEG, Delegated::None).is_ok()
}

/// # Errors
/// Returns the host errno from `F_GETDELEG` (for example `EBADF` or `EINVAL`).
pub fn is_undelegated(file: BorrowedFd<'_>) -> Result<bool, Errno> {
    Ok(delegation(file, F_GETDELEG, Delegated::None)? != Delegated::Read)
}

pub fn undelegate(file: BorrowedFd<'_>) {
    if let Err(errno) = delegation(file, F_SETDELEG, Delegated::None) {
        tracing::debug!(%errno, "delegation already cleared on release");
    }
}

fn delegation(
    file: BorrowedFd<'_>,
    command: libc::c_int,
    kind: Delegated,
) -> Result<Delegated, Errno> {
    let mut argument = DelegationArg {
        flags: 0,
        kind: kind.raw(),
        padding: 0,
    };
    retry_eintr(|| {
        // SAFETY: `F_GETDELEG`/`F_SETDELEG` read/write `DelegationArg` synchronously and retain no
        // pointer; `argument` lives until the call returns and `file` is a valid descriptor.
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), command, &raw mut argument) };
        if ret < 0 { Err(last_errno()) } else { Ok(()) }
    })?;
    Ok(if argument.kind == Delegated::Read.raw() {
        Delegated::Read
    } else {
        Delegated::None
    })
}

/// # Errors
/// Returns an I/O error if `/proc/sys/fs/lease-break-time` cannot be read or parsed as seconds.
pub fn break_time() -> io::Result<Duration> {
    let text = retry_eintr_io(|| std::fs::read_to_string("/proc/sys/fs/lease-break-time"))?;
    text.trim()
        .parse()
        .map(Duration::from_secs)
        .map_err(io::Error::other)
}

#[derive(Debug)]
pub struct Breaks {
    descriptors: UnixDatagram,
    unknown: OwnedFd,
    eventfd_error: Arc<AtomicBool>,
    actions: [SigId; 2],
}

impl Breaks {
    /// # Errors
    /// Returns an I/O error if creating the socket pair or eventfd or registering signal actions
    /// fails.
    pub fn install() -> io::Result<Self> {
        let (sender, descriptors) = UnixDatagram::pair()?;
        sender.set_nonblocking(true)?;
        descriptors.set_nonblocking(true)?;
        let unknown = rustix::event::eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        let counter = Arc::new(unknown.try_clone()?);
        let lost = Arc::clone(&counter);
        let eventfd_error = Arc::new(AtomicBool::new(false));
        let broken_err = Arc::clone(&eventfd_error);
        let plain_err = Arc::clone(&eventfd_error);

        let broken = move |info: &libc::siginfo_t| {
            let delivered = descriptor_of(info).is_some_and(|file| {
                rustix::net::send(&sender, &file.to_ne_bytes(), SendFlags::DONTWAIT).is_ok()
            });
            if !delivered {
                count_unknown(&counter, &broken_err);
            }
        };
        // SAFETY: Closure is async-signal-safe: reads `siginfo_t`, performs nonblocking `send(2)`
        // and at most one `write(2)` to an eventfd, with no allocations or locks.
        let broken_id =
            unsafe { signal_hook_registry::register_sigaction(break_signal(), broken) }?;
        // SAFETY: Closure is async-signal-safe: performs only one nonblocking `write(2)` to an
        // eventfd, with no allocations or locks.
        let plain_id = unsafe {
            signal_hook_registry::register_sigaction(libc::SIGIO, move |_: &libc::siginfo_t| {
                count_unknown(&lost, &plain_err);
            })
        };
        let plain_id = plain_id.inspect_err(|_| {
            if !signal_hook_registry::unregister(broken_id) {
                tracing::error!("lease break signal action vanished during registration rollback");
            }
        })?;
        Ok(Self {
            descriptors,
            unknown,
            eventfd_error,
            actions: [broken_id, plain_id],
        })
    }

    #[must_use]
    pub const fn descriptors(&self) -> &UnixDatagram {
        &self.descriptors
    }

    #[must_use]
    pub fn unknown(&self) -> BorrowedFd<'_> {
        self.unknown.as_fd()
    }

    #[must_use]
    pub fn take_eventfd_error(&self) -> bool {
        self.eventfd_error.swap(false, Ordering::AcqRel)
    }
}

impl Drop for Breaks {
    fn drop(&mut self) {
        for action in self.actions {
            if !signal_hook_registry::unregister(action) {
                tracing::error!("lease signal action missing on drop");
            }
        }
    }
}

fn count_unknown(unknown: &OwnedFd, error_flag: &AtomicBool) {
    match rustix::io::write(unknown, &1u64.to_ne_bytes()) {
        Ok(_) | Err(Errno::AGAIN) => {}
        Err(_) => error_flag.store(true, Ordering::Release),
    }
}

fn descriptor_of(info: &libc::siginfo_t) -> Option<RawFd> {
    let info = std::ptr::from_ref(info).cast::<linux_raw_sys::general::siginfo_t>();
    // SAFETY: Linux `libc::siginfo_t` and `linux_raw_sys::general::siginfo_t` share the same
    // 128-byte kernel ABI layout; `si_code` is always initialized and `_sigpoll._fd` is valid when
    // `si_code > 0` (kernel-originated `F_SETSIG` break signal).
    let (code, fd) = unsafe {
        let inner = &(*info).__bindgen_anon_1.__bindgen_anon_1;
        (inner.si_code, inner._sifields._sigpoll._fd)
    };
    (code > 0 && fd >= 0).then_some(fd)
}

fn fcntl_int(file: BorrowedFd<'_>, command: libc::c_int, arg: libc::c_int) -> Result<(), Errno> {
    retry_eintr(|| {
        // SAFETY: `command` (`F_SETSIG` or `F_SETLEASE`) receives a single `c_int` argument and
        // `file` is a valid borrowed descriptor.
        let ret = unsafe { libc::fcntl(file.as_raw_fd(), command, arg) };
        if ret < 0 { Err(last_errno()) } else { Ok(()) }
    })
}

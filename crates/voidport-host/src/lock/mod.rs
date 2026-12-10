// SPDX-License-Identifier: AGPL-3.0-only

pub(crate) mod interrupt;

use std::os::fd::{AsRawFd, BorrowedFd};

use rustix::fs::FlockOperation;
use rustix::io::Errno;

use crate::{c_short_of, last_errno, retry_eintr};

pub use interrupt::Interrupt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    Read,
    Write,
    Unlock,
}

impl LockKind {
    const fn as_raw(self) -> libc::c_short {
        match self {
            Self::Read => c_short_of(libc::F_RDLCK),
            Self::Write => c_short_of(libc::F_WRLCK),
            Self::Unlock => c_short_of(libc::F_UNLCK),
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockRange {
    pub start: u64,
    pub end: u64,
}

impl LockRange {
    #[must_use]
    pub const fn new(start: u64, end: u64) -> Self {
        Self { start, end }
    }

    #[must_use]
    pub const fn whole_file() -> Self {
        Self::new(0, u64::MAX)
    }

    /// # Errors
    /// Returns `EINVAL` when `start` or `end` (other than `u64::MAX`) exceeds `off_t::MAX` or
    /// `end < start`.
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
    pub const fn from_held(self) -> Self {
        if self.end >= libc::off_t::MAX.unsigned_abs() {
            Self::new(self.start, u64::MAX)
        } else {
            self
        }
    }

    fn as_raw(self) -> Result<(libc::off_t, libc::off_t), Errno> {
        let max_off = libc::off_t::MAX.unsigned_abs();
        let start = libc::off_t::try_from(self.start).map_err(|_| Errno::INVAL)?;
        if self.end == u64::MAX {
            return Ok((start, 0));
        }
        if self.end > max_off || self.end < self.start {
            return Err(Errno::INVAL);
        }
        if self.end == max_off {
            return Ok((start, 0));
        }
        let length = self.end - self.start + 1;
        let len_off = libc::off_t::try_from(length).map_err(|_| Errno::INVAL)?;
        Ok((start, len_off))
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conflict {
    pub kind: LockKind,
    pub range: LockRange,
    pub pid: i32,
}

#[must_use]
pub const fn is_conflict(error: Errno) -> bool {
    matches!(error, Errno::AGAIN | Errno::ACCESS)
}

/// # Errors
/// Returns the host errno from `F_OFD_SETLK` (`EAGAIN` on conflict, `EINVAL` on invalid range).
pub fn set(fd: BorrowedFd<'_>, kind: LockKind, range: LockRange) -> Result<(), Errno> {
    let mut lock = make_flock(kind, range)?;
    retry_eintr(|| fcntl_ofd(fd, libc::F_OFD_SETLK, &mut lock))
}

/// # Errors
/// Returns the host errno from `F_OFD_GETLK`.
pub fn test(
    fd: BorrowedFd<'_>,
    kind: LockKind,
    range: LockRange,
) -> Result<Option<Conflict>, Errno> {
    let mut lock = make_flock(kind, range)?;
    retry_eintr(|| fcntl_ofd(fd, libc::F_OFD_GETLK, &mut lock))?;
    match LockKind::from_raw(lock.l_type) {
        Some(LockKind::Unlock) | None => Ok(None),
        Some(kind) => Ok(Some(Conflict {
            kind,
            range: LockRange::from_raw(lock.l_start, lock.l_len),
            pid: lock.l_pid,
        })),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlockMode {
    Shared,
    Exclusive,
}

impl FlockMode {
    #[must_use]
    pub const fn of(kind: LockKind) -> Option<Self> {
        match kind {
            LockKind::Read => Some(Self::Shared),
            LockKind::Write => Some(Self::Exclusive),
            LockKind::Unlock => None,
        }
    }

    #[must_use]
    pub const fn conflicts_with(self, other: Self) -> bool {
        matches!(self, Self::Exclusive) || matches!(other, Self::Exclusive)
    }

    const fn nonblocking_op(self) -> FlockOperation {
        match self {
            Self::Shared => FlockOperation::NonBlockingLockShared,
            Self::Exclusive => FlockOperation::NonBlockingLockExclusive,
        }
    }

    const fn waiting_op(self) -> FlockOperation {
        match self {
            Self::Shared => FlockOperation::LockShared,
            Self::Exclusive => FlockOperation::LockExclusive,
        }
    }
}

/// # Errors
/// Returns the host errno from non-blocking `flock`.
pub fn set_flock(fd: BorrowedFd<'_>, mode: FlockMode) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::flock(fd, mode.nonblocking_op()))
}

/// # Errors
/// Returns the host errno from unlocking `flock`.
pub fn remove_flock(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::flock(fd, FlockOperation::NonBlockingUnlock))
}

/// # Errors
/// Returns `EINTR` if cancelled or preempted via `interrupt`, `EBUSY` if `interrupt` is already
/// armed by another waiter, or the host errno from `F_OFD_SETLKW`.
pub fn set_waiting(
    fd: BorrowedFd<'_>,
    kind: LockKind,
    range: LockRange,
    interrupt: &Interrupt,
) -> Result<(), Errno> {
    let mut lock = make_flock(kind, range)?;
    interrupt::sleep(fd, interrupt, |waiting| {
        fcntl_ofd(waiting, libc::F_OFD_SETLKW, &mut lock)
    })
}

/// # Errors
/// Returns `EINTR` if cancelled or preempted via `interrupt`, `EBUSY` if `interrupt` is already
/// armed by another waiter, or the host errno from `flock`.
pub fn set_flock_waiting(
    fd: BorrowedFd<'_>,
    mode: FlockMode,
    interrupt: &Interrupt,
) -> Result<(), Errno> {
    interrupt::sleep(fd, interrupt, |waiting| {
        rustix::fs::flock(waiting, mode.waiting_op())
    })
}

fn make_flock(kind: LockKind, range: LockRange) -> Result<libc::flock, Errno> {
    let (start, length) = range.as_raw()?;
    Ok(libc::flock {
        l_type: kind.as_raw(),
        l_whence: c_short_of(libc::SEEK_SET),
        l_start: start,
        l_len: length,
        l_pid: 0,
    })
}

fn fcntl_ofd(
    fd: BorrowedFd<'_>,
    command: libc::c_int,
    lock: &mut libc::flock,
) -> Result<(), Errno> {
    // SAFETY: `command` is `F_OFD_SETLK`, `F_OFD_SETLKW`, or `F_OFD_GETLK`, which read or write
    // `*mut libc::flock` synchronously and retain no pointer; `fd` is a valid borrowed descriptor.
    let ret = unsafe { libc::fcntl(fd.as_raw_fd(), command, std::ptr::from_mut(lock)) };
    if ret < 0 { Err(last_errno()) } else { Ok(()) }
}

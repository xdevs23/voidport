// SPDX-License-Identifier: AGPL-3.0-only

use std::fmt;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::Arc;

use rustix::fs::OFlags;
use rustix::io::Errno;
use thiserror::Error;
use voidport_actor::{ActorError, OomError};
use voidport_host::lock as host_lock;
use voidport_proto::ops::file::lock_type;

pub use voidport_host::lock::{
    Conflict as LockConflict, FlockMode, Interrupt, LockKind, LockRange, is_conflict,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SessionId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileKey {
    pub dev: u64,
    pub ino: u64,
}

impl FileKey {
    #[must_use]
    pub const fn new(dev: u64, ino: u64) -> Self {
        Self { dev, ino }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HandleId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OwnerId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HostLockToken(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitMode {
    Try,
    Wait,
}

impl WaitMode {
    #[must_use]
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Wait)
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum LockError {
    #[error("lock operation failed")]
    Os(#[from] Errno),
    #[error(transparent)]
    Oom(#[from] OomError),
    #[error("lock actor stopped")]
    Stopped,
}

impl LockError {
    #[must_use]
    pub const fn errno(self) -> Errno {
        match self {
            Self::Os(errno) => errno,
            Self::Oom(_) => Errno::NOMEM,
            Self::Stopped => Errno::BADF,
        }
    }
}

impl From<ActorError> for LockError {
    fn from(ActorError::Stopped: ActorError) -> Self {
        Self::Stopped
    }
}

#[must_use]
pub const fn lock_kind_from_wire(raw: u32) -> Option<LockKind> {
    match raw {
        lock_type::READ => Some(LockKind::Read),
        lock_type::WRITE => Some(LockKind::Write),
        lock_type::UNLOCK => Some(LockKind::Unlock),
        _ => None,
    }
}

#[must_use]
pub const fn lock_kind_to_wire(kind: LockKind) -> u32 {
    match kind {
        LockKind::Read => lock_type::READ,
        LockKind::Write => lock_type::WRITE,
        LockKind::Unlock => lock_type::UNLOCK,
    }
}

pub(crate) const fn lock_kind_rank(kind: LockKind) -> u8 {
    match kind {
        LockKind::Read => 0,
        LockKind::Write => 1,
        LockKind::Unlock => 2,
    }
}

pub(crate) const fn ranges_overlap(a: LockRange, b: LockRange) -> bool {
    a.start <= b.end && b.start <= a.end
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockAccess {
    read: bool,
    write: bool,
}

impl LockAccess {
    #[must_use]
    pub fn of(flags: OFlags) -> Self {
        match (flags.contains(OFlags::WRONLY), flags.contains(OFlags::RDWR)) {
            (false, false) => Self {
                read: true,
                write: false,
            },
            (true, false) => Self {
                read: false,
                write: true,
            },
            (false, true) => Self {
                read: true,
                write: true,
            },
            (true, true) => Self {
                read: false,
                write: false,
            },
        }
    }

    #[must_use]
    pub const fn permits(self, kind: LockKind) -> bool {
        match kind {
            LockKind::Read => self.read,
            LockKind::Write => self.write,
            LockKind::Unlock => true,
        }
    }
}

pub trait LockDescriptor: Send + Sync {
    fn as_fd(&self) -> Option<BorrowedFd<'_>>;
}

impl LockDescriptor for OwnedFd {
    fn as_fd(&self) -> Option<BorrowedFd<'_>> {
        Some(AsFd::as_fd(self))
    }
}

#[derive(Clone)]
pub struct HostLockFd {
    token: HostLockToken,
    writable: bool,
    inner: Arc<dyn LockDescriptor>,
}

impl fmt::Debug for HostLockFd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostLockFd")
            .field("token", &self.token)
            .field("writable", &self.writable)
            .finish_non_exhaustive()
    }
}

impl HostLockFd {
    #[must_use]
    pub fn new<T: LockDescriptor + 'static>(
        token: HostLockToken,
        writable: bool,
        inner: Arc<T>,
    ) -> Self {
        Self {
            token,
            writable,
            inner,
        }
    }

    #[must_use]
    pub const fn token(&self) -> HostLockToken {
        self.token
    }

    #[must_use]
    pub const fn is_writable(&self) -> bool {
        self.writable
    }

    #[must_use]
    pub fn same_description(&self, other: &Self) -> bool {
        self.token == other.token
    }

    #[must_use]
    pub fn as_fd(&self) -> Option<BorrowedFd<'_>> {
        self.inner.as_fd()
    }
}

pub trait LockInterrupt: Send + Sync + 'static {
    fn cancel(&self);
    fn preempt(&self);
    fn is_cancelled(&self) -> bool;
}

impl LockInterrupt for Interrupt {
    fn cancel(&self) {
        Self::cancel(self);
    }

    fn preempt(&self) {
        Self::preempt(self);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled()
    }
}

#[derive(Clone, Debug)]
pub struct RecordLockRequest {
    pub session: SessionId,
    pub file: FileKey,
    pub owner: OwnerId,
    pub kind: LockKind,
    pub range: LockRange,
    pub mode: WaitMode,
    pub fd: HostLockFd,
    pub released: crate::release::Released,
}

#[derive(Clone, Debug)]
pub struct RecordTestRequest {
    pub session: SessionId,
    pub file: FileKey,
    pub owner: OwnerId,
    pub kind: LockKind,
    pub range: LockRange,
    pub probe_fd: HostLockFd,
}

#[derive(Clone, Debug)]
pub struct RecordUnlockRequest {
    pub session: SessionId,
    pub file: FileKey,
    pub owner: OwnerId,
    pub range: LockRange,
    pub released: crate::release::Released,
}

#[derive(Clone, Debug)]
pub struct FlockRequest {
    pub session: SessionId,
    pub file: FileKey,
    pub handle: HandleId,
    pub mode: FlockMode,
    pub wait: WaitMode,
    pub fd: HostLockFd,
    pub released: crate::release::Released,
}

#[derive(Clone, Debug)]
pub struct FlockUnlockRequest {
    pub session: SessionId,
    pub file: FileKey,
    pub handle: HandleId,
    pub released: crate::release::Released,
}

#[derive(Clone, Debug)]
pub struct SynthesizedFlockRequest {
    pub ino: u64,
    pub session: SessionId,
    pub handle: HandleId,
    pub mode: FlockMode,
    pub wait: WaitMode,
    pub released: crate::release::Released,
}

#[derive(Clone, Debug)]
pub struct SynthesizedFlockUnlockRequest {
    pub ino: u64,
    pub session: SessionId,
    pub handle: HandleId,
    pub released: crate::release::Released,
}

pub trait HostLockBackend: Send + Sync + 'static {
    type Interrupt: LockInterrupt;

    fn new_interrupt(&self) -> Arc<Self::Interrupt>;

    /// # Errors
    /// Returns the host errno.
    fn ofd_set(&self, fd: &HostLockFd, kind: LockKind, range: LockRange) -> Result<(), Errno>;

    /// # Errors
    /// Returns the host errno.
    fn ofd_get(
        &self,
        fd: &HostLockFd,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Option<LockConflict>, Errno>;

    /// # Errors
    /// Returns `EINTR` when ended by `interrupt`, or the host errno.
    fn ofd_set_waiting(
        &self,
        fd: &HostLockFd,
        kind: LockKind,
        range: LockRange,
        interrupt: &Self::Interrupt,
    ) -> Result<(), Errno>;

    /// # Errors
    /// Returns the host errno.
    fn flock_set(&self, fd: &HostLockFd, mode: FlockMode) -> Result<(), Errno>;

    /// # Errors
    /// Returns the host errno.
    fn flock_unlock(&self, fd: &HostLockFd) -> Result<(), Errno>;

    /// # Errors
    /// Returns `EINTR` when ended by `interrupt`, or the host errno.
    fn flock_set_waiting(
        &self,
        fd: &HostLockFd,
        mode: FlockMode,
        interrupt: &Self::Interrupt,
    ) -> Result<(), Errno>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxHostLockBackend;

impl HostLockBackend for LinuxHostLockBackend {
    type Interrupt = Interrupt;

    fn new_interrupt(&self) -> Arc<Interrupt> {
        Arc::new(Interrupt::default())
    }

    fn ofd_set(&self, fd: &HostLockFd, kind: LockKind, range: LockRange) -> Result<(), Errno> {
        host_lock::set(fd.as_fd().ok_or(Errno::BADF)?, kind, range)
    }

    fn ofd_get(
        &self,
        fd: &HostLockFd,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Option<LockConflict>, Errno> {
        host_lock::test(fd.as_fd().ok_or(Errno::BADF)?, kind, range)
    }

    fn ofd_set_waiting(
        &self,
        fd: &HostLockFd,
        kind: LockKind,
        range: LockRange,
        interrupt: &Interrupt,
    ) -> Result<(), Errno> {
        host_lock::set_waiting(fd.as_fd().ok_or(Errno::BADF)?, kind, range, interrupt)
    }

    fn flock_set(&self, fd: &HostLockFd, mode: FlockMode) -> Result<(), Errno> {
        host_lock::set_flock(fd.as_fd().ok_or(Errno::BADF)?, mode)
    }

    fn flock_unlock(&self, fd: &HostLockFd) -> Result<(), Errno> {
        host_lock::remove_flock(fd.as_fd().ok_or(Errno::BADF)?)
    }

    fn flock_set_waiting(
        &self,
        fd: &HostLockFd,
        mode: FlockMode,
        interrupt: &Interrupt,
    ) -> Result<(), Errno> {
        host_lock::set_flock_waiting(fd.as_fd().ok_or(Errno::BADF)?, mode, interrupt)
    }
}

pub(crate) fn uncovered<I: Iterator<Item = LockRange>>(
    range: LockRange,
    taken: impl Fn() -> I,
) -> impl Iterator<Item = LockRange> {
    let mut next = Some(range.start);
    std::iter::from_fn(move || {
        while let Some(start) = next.filter(|&start| start <= range.end) {
            let first = taken()
                .filter(|span| span.end >= start && span.start <= range.end)
                .min_by_key(|span| span.start);
            next = first.and_then(|span| span.end.checked_add(1));
            match first {
                Some(span) if span.start <= start => {}
                Some(span) => return Some(LockRange::new(start, span.start - 1)),
                None => return Some(LockRange::new(start, range.end)),
            }
        }
        None
    })
}

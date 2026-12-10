// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{IoSlice, IoSliceMut};
use std::os::fd::BorrowedFd;

use rustix::fs::{
    AtFlags, FallocateFlags, OFlags, Statx, StatxFlags, fcntl_getfl, fcntl_setfl, statx,
};
use rustix::io::{Errno, ReadWriteFlags};

use crate::retry_eintr;

// Minimum Linux logical block device sector size used only when STATX_DIOALIGN is unsupported.
const MIN_LOGICAL_SECTOR: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TransferError {
    #[error("host statx failed")]
    Errno(#[from] Errno),
    #[error("direct I/O is not supported on this file")]
    DirectIoUnsupported,
}

impl TransferError {
    #[must_use]
    pub const fn as_errno(self) -> Errno {
        match self {
            Self::Errno(errno) => errno,
            Self::DirectIoUnsupported => Errno::INVAL,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirectAlign {
    memory: usize,
    offset: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transfer {
    block: usize,
    direct: Option<DirectAlign>,
}

impl Transfer {
    /// # Errors
    /// Returns [`TransferError::Errno`] from `statx`, or [`TransferError::DirectIoUnsupported`]
    /// when `direct` is requested and `STATX_DIOALIGN` reports zero alignment.
    pub fn of(fd: BorrowedFd<'_>, direct: bool) -> Result<Self, TransferError> {
        let stat = retry_eintr(|| {
            statx(
                fd,
                "",
                AtFlags::EMPTY_PATH,
                StatxFlags::BASIC_STATS | StatxFlags::DIOALIGN,
            )
        })?;
        Self::from_stat(&stat, direct)
    }

    /// # Errors
    /// Returns [`TransferError::DirectIoUnsupported`] when `direct` is requested and
    /// `STATX_DIOALIGN` is present with a zero alignment field.
    pub fn from_stat(stat: &Statx, direct: bool) -> Result<Self, TransferError> {
        let block = (stat.stx_blksize as usize).max(1);
        if !direct {
            return Ok(Self {
                block,
                direct: None,
            });
        }
        let filled = StatxFlags::from_bits_truncate(stat.stx_mask);
        let align = if filled.contains(StatxFlags::DIOALIGN) {
            if stat.stx_dio_mem_align == 0 || stat.stx_dio_offset_align == 0 {
                return Err(TransferError::DirectIoUnsupported);
            }
            DirectAlign {
                memory: stat.stx_dio_mem_align as usize,
                offset: stat.stx_dio_offset_align as usize,
            }
        } else {
            let fallback = if (stat.stx_blksize as usize) >= MIN_LOGICAL_SECTOR
                && stat.stx_blksize.is_power_of_two()
            {
                stat.stx_blksize as usize
            } else {
                MIN_LOGICAL_SECTOR
            };
            DirectAlign {
                memory: fallback,
                offset: fallback,
            }
        };
        Ok(Self {
            block,
            direct: Some(align),
        })
    }

    #[must_use]
    pub const fn is_direct(&self) -> bool {
        self.direct.is_some()
    }

    #[must_use]
    pub const fn buffered(self) -> Self {
        Self {
            block: self.block,
            direct: None,
        }
    }

    #[must_use]
    pub const fn piece_len(&self) -> usize {
        match self.direct {
            Some(direct) => self.block.next_multiple_of(direct.offset),
            None => self.block,
        }
    }

    #[must_use]
    pub const fn memory_alignment(&self) -> usize {
        match self.direct {
            Some(direct) => direct.memory,
            None => 1,
        }
    }

    #[must_use]
    pub const fn offset_alignment(&self) -> Option<usize> {
        match self.direct {
            Some(direct) => Some(direct.offset),
            None => None,
        }
    }

    #[must_use]
    pub fn continues_at(&self, offset: u64) -> bool {
        self.direct.is_none_or(|direct| {
            u64::try_from(direct.offset)
                .is_ok_and(|alignment| offset.checked_rem(alignment) == Some(0))
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FileOffset(libc::off_t);

impl TryFrom<u64> for FileOffset {
    type Error = Errno;

    fn try_from(value: u64) -> Result<Self, Errno> {
        libc::off_t::try_from(value)
            .map(Self)
            .map_err(|_| Errno::INVAL)
    }
}

impl FileOffset {
    pub const ZERO: Self = Self(0);

    #[must_use]
    pub const fn get(self) -> u64 {
        self.0.unsigned_abs()
    }

    #[must_use]
    pub const fn as_off_t(self) -> libc::off_t {
        self.0
    }

    /// # Errors
    /// Returns `EINVAL` if `self + by` exceeds `off_t::MAX`.
    pub fn advanced(self, by: usize) -> Result<Self, Errno> {
        libc::off_t::try_from(by)
            .ok()
            .and_then(|delta| self.0.checked_add(delta))
            .map(Self)
            .ok_or(Errno::INVAL)
    }
}

/// # Errors
/// Returns the host errno from `F_GETFL` or `F_SETFL`.
pub fn set_direct(fd: BorrowedFd<'_>, direct: bool) -> Result<(), Errno> {
    let flags = retry_eintr(|| fcntl_getfl(fd))?;
    let next = if direct {
        flags | OFlags::DIRECT
    } else {
        flags.difference(OFlags::DIRECT)
    };
    if next != flags {
        retry_eintr(|| fcntl_setfl(fd, next))?;
    }
    Ok(())
}

/// # Errors
/// Returns the host errno from `pread`.
pub fn pread(fd: BorrowedFd<'_>, into: &mut [u8], offset: FileOffset) -> Result<usize, Errno> {
    retry_eintr(|| rustix::io::pread(fd, &mut *into, offset.get()))
}

/// # Errors
/// Returns the host errno from `preadv`.
pub fn preadv(
    fd: BorrowedFd<'_>,
    bufs: &mut [IoSliceMut<'_>],
    offset: FileOffset,
) -> Result<usize, Errno> {
    retry_eintr(|| rustix::io::preadv(fd, bufs, offset.get()))
}

/// # Errors
/// Returns the host errno from `pwrite`.
pub fn pwrite(fd: BorrowedFd<'_>, from: &[u8], offset: FileOffset) -> Result<usize, Errno> {
    retry_eintr(|| rustix::io::pwrite(fd, from, offset.get()))
}

/// # Errors
/// Returns the host errno from `pwritev2`.
pub fn pwritev2(
    fd: BorrowedFd<'_>,
    from: &[IoSlice<'_>],
    offset: FileOffset,
    flags: ReadWriteFlags,
) -> Result<usize, Errno> {
    retry_eintr(|| rustix::io::pwritev2(fd, from, offset.get(), flags))
}

/// # Errors
/// Returns the host errno from `pwritev2` with `RWF_APPEND`.
pub fn pwritev2_append(
    fd: BorrowedFd<'_>,
    from: &[IoSlice<'_>],
    flags: ReadWriteFlags,
) -> Result<usize, Errno> {
    retry_eintr(|| rustix::io::pwritev2(fd, from, 0, flags | ReadWriteFlags::APPEND))
}

/// # Errors
/// Returns the host errno from `ftruncate`.
pub fn ftruncate(fd: BorrowedFd<'_>, length: FileOffset) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::ftruncate(fd, length.get()))
}

/// # Errors
/// Returns the host errno from `fallocate`.
pub fn fallocate(
    fd: BorrowedFd<'_>,
    mode: FallocateFlags,
    offset: FileOffset,
    length: FileOffset,
) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::fallocate(fd, mode, offset.get(), length.get()))
}

/// # Errors
/// Returns the host errno from `fsync`.
pub fn fsync(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::fsync(fd))
}

/// # Errors
/// Returns the host errno from `fdatasync`.
pub fn fdatasync(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::fdatasync(fd))
}

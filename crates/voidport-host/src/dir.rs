// SPDX-License-Identifier: AGPL-3.0-only

use std::mem::{align_of, offset_of};
use std::os::fd::{AsRawFd, BorrowedFd};

use linux_raw_sys::general::{NAME_MAX, linux_dirent64};
use rustix::io::Errno;
use voidport_actor::{OomError, try_reserve_vec};

use crate::{last_errno, retry_eintr};

const INO_OFF: usize = offset_of!(linux_dirent64, d_ino);
const OFF_OFF: usize = offset_of!(linux_dirent64, d_off);
const RECLEN_OFF: usize = offset_of!(linux_dirent64, d_reclen);
const TYPE_OFF: usize = offset_of!(linux_dirent64, d_type);
const NAME_OFF: usize = offset_of!(linux_dirent64, d_name);
const MIN_DIR_BUF_SIZE: usize =
    (NAME_OFF + NAME_MAX as usize + 1).next_multiple_of(align_of::<linux_dirent64>());

#[must_use]
pub fn default_dir_buf_size() -> usize {
    rustix::param::page_size()
        .saturating_mul(8)
        .max(MIN_DIR_BUF_SIZE)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DirReadError {
    #[error("directory read failed")]
    Errno(#[from] Errno),
    #[error("malformed linux_dirent64 record")]
    MalformedRecord,
    #[error(transparent)]
    Oom(#[from] OomError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawDirEntry<'a> {
    pub d_ino: u64,
    pub d_off: i64,
    pub d_type: u8,
    pub name: &'a [u8],
}

#[derive(Clone, Debug)]
pub struct DirChunk<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> DirChunk<'a> {
    /// # Errors
    /// Returns [`DirReadError::MalformedRecord`] if any `linux_dirent64` record has invalid
    /// `d_reclen`, extends past `bytes`, or lacks a NUL-terminated name.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DirReadError> {
        let mut pos = 0usize;
        while pos < bytes.len() {
            let rem = &bytes[pos..];
            if rem.len() < NAME_OFF {
                return Err(DirReadError::MalformedRecord);
            }
            let reclen = usize::from(u16::from_ne_bytes([rem[RECLEN_OFF], rem[RECLEN_OFF + 1]]));
            if reclen < NAME_OFF || reclen > rem.len() {
                return Err(DirReadError::MalformedRecord);
            }
            if !rem[NAME_OFF..reclen].contains(&0) {
                return Err(DirReadError::MalformedRecord);
            }
            pos += reclen;
        }
        Ok(Self { bytes, pos: 0 })
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    #[must_use]
    pub const fn raw_len(&self) -> usize {
        self.bytes.len()
    }
}

impl<'a> Iterator for DirChunk<'a> {
    type Item = RawDirEntry<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.bytes.len() {
            return None;
        }
        let rem = &self.bytes[self.pos..];
        let reclen = usize::from(u16::from_ne_bytes([rem[RECLEN_OFF], rem[RECLEN_OFF + 1]]));
        let d_ino = u64::from_ne_bytes([
            rem[INO_OFF],
            rem[INO_OFF + 1],
            rem[INO_OFF + 2],
            rem[INO_OFF + 3],
            rem[INO_OFF + 4],
            rem[INO_OFF + 5],
            rem[INO_OFF + 6],
            rem[INO_OFF + 7],
        ]);
        let d_off = i64::from_ne_bytes([
            rem[OFF_OFF],
            rem[OFF_OFF + 1],
            rem[OFF_OFF + 2],
            rem[OFF_OFF + 3],
            rem[OFF_OFF + 4],
            rem[OFF_OFF + 5],
            rem[OFF_OFF + 6],
            rem[OFF_OFF + 7],
        ]);
        let d_type = rem[TYPE_OFF];
        let name_field = &rem[NAME_OFF..reclen];
        let name_len = name_field
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_field.len());
        self.pos += reclen;
        Some(RawDirEntry {
            d_ino,
            d_off,
            d_type,
            name: &name_field[..name_len],
        })
    }
}

/// # Errors
/// Returns [`DirReadError::Oom`] if the buffer cannot be reserved, [`DirReadError::Errno`] from
/// `getdents64`, or [`DirReadError::MalformedRecord`] if returned bytes are corrupt.
pub fn read_dir_chunk<'a>(
    fd: BorrowedFd<'_>,
    buf: &'a mut Vec<u8>,
) -> Result<DirChunk<'a>, DirReadError> {
    buf.clear();
    let target = default_dir_buf_size();
    if buf.capacity() < target {
        try_reserve_vec(buf, target)?;
    }
    let count = buf.capacity().min(libc::c_uint::MAX as usize);
    let read = retry_eintr(|| {
        let ptr = buf.spare_capacity_mut().as_mut_ptr();
        // SAFETY: `fd` is a valid borrowed descriptor, `ptr` points to at least `count` writable
        // bytes in the spare capacity of `buf`, and `SYS_getdents64` writes at most `count` bytes
        // and returns the byte count written or -1 with errno set.
        let ret = unsafe { libc::syscall(libc::SYS_getdents64, fd.as_raw_fd(), ptr, count) };
        if ret < 0 {
            return Err(last_errno());
        }
        usize::try_from(ret).map_err(|_| Errno::IO)
    })?;
    if read > count {
        return Err(DirReadError::Errno(Errno::IO));
    }
    // SAFETY: `getdents64` initialized the first `read` bytes in the spare capacity of `buf` and
    // `read <= count <= buf.capacity()`.
    unsafe {
        buf.set_len(read);
    }
    DirChunk::parse(&buf[..read])
}

/// # Errors
/// Returns the host errno from `lseek`.
pub fn seek_dir(fd: BorrowedFd<'_>, offset: i64) -> Result<i64, Errno> {
    retry_eintr(|| {
        // SAFETY: `fd` is a valid borrowed descriptor and `lseek` receives only integer arguments.
        let ret = unsafe { libc::lseek(fd.as_raw_fd(), offset, libc::SEEK_SET) };
        if ret < 0 { Err(last_errno()) } else { Ok(ret) }
    })
}

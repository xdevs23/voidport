// SPDX-License-Identifier: AGPL-3.0-only

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use rustix::fs::{
    self as rfs, AtFlags, CWD, Dev, FileType, IFlags, Mode, OFlags, RenameFlags, StatFs, StatVfs,
    StatxAttributes, Timestamps,
};
use rustix::io::Errno;
use rustix::path::Arg;
use rustix::process::{Gid, Uid};
use rustix::rand::GetRandomFlags;
use voidport_actor::try_vec_with_capacity;

use crate::attr::{FileKind, HostAttr};
use crate::open::{proc_path, reopen};
use crate::{retry_eintr, retry_eintr_io};

const IMMUTABLE_OR_APPEND_STATX: StatxAttributes =
    StatxAttributes::IMMUTABLE.union(StatxAttributes::APPEND);
const IMMUTABLE_OR_APPEND_FLAGS: IFlags = IFlags::IMMUTABLE.union(IFlags::APPEND);

#[derive(Debug, thiserror::Error)]
pub enum AtomicWriteError {
    #[error("cannot write file at {path}")]
    NotCommitted {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("file written, but directory fsync failed at {path}")]
    Committed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

pub fn mkdirat(dir: BorrowedFd<'_>, name: impl Arg + Copy, mode: Mode) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::mkdirat(dir, name, mode))
}

pub fn mknodat(
    dir: BorrowedFd<'_>,
    name: impl Arg + Copy,
    file_type: FileType,
    mode: Mode,
    dev: Dev,
) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::mknodat(dir, name, file_type, mode, dev))
}

pub fn symlinkat(
    target: impl Arg + Copy,
    dir: BorrowedFd<'_>,
    name: impl Arg + Copy,
) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::symlinkat(target, dir, name))
}

pub fn unlinkat(dir: BorrowedFd<'_>, name: impl Arg + Copy, flags: AtFlags) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::unlinkat(dir, name, flags))
}

pub fn renameat_with(
    old_dir: BorrowedFd<'_>,
    old_name: impl Arg + Copy,
    new_dir: BorrowedFd<'_>,
    new_name: impl Arg + Copy,
    flags: RenameFlags,
) -> Result<(), Errno> {
    retry_eintr(|| rustix::fs::renameat_with(old_dir, old_name, new_dir, new_name, flags))
}

pub fn linkat_fd(
    target: BorrowedFd<'_>,
    new_dir: BorrowedFd<'_>,
    new_name: impl Arg + Copy,
) -> Result<(), Errno> {
    let p = proc_path(target);
    retry_eintr(|| rfs::linkat(CWD, p.as_str(), new_dir, new_name, AtFlags::SYMLINK_FOLLOW))
}

pub fn chown_fd(fd: BorrowedFd<'_>, uid: Option<u32>, gid: Option<u32>) -> Result<(), Errno> {
    let p = proc_path(fd);
    let (uid, gid) = (uid.map(Uid::from_raw), gid.map(Gid::from_raw));
    retry_eintr(|| rfs::chownat(CWD, p.as_str(), uid, gid, AtFlags::empty()))
}

fn get_fs_flags(fd: BorrowedFd<'_>) -> Result<IFlags, Errno> {
    retry_eintr(|| rfs::ioctl_getflags(fd))
}

pub fn is_immutable_or_append_only(fd: BorrowedFd<'_>) -> Result<bool, Errno> {
    let attr = HostAttr::of(fd)?;
    let stat = attr.raw();
    if (stat.stx_attributes & stat.stx_attributes_mask).intersects(IMMUTABLE_OR_APPEND_STATX) {
        return Ok(true);
    }
    if stat.stx_attributes_mask.contains(IMMUTABLE_OR_APPEND_STATX) {
        return Ok(false);
    }
    if !matches!(attr.kind(), FileKind::Regular | FileKind::Directory) {
        return Ok(false);
    }
    let flags = match get_fs_flags(fd) {
        Ok(flags) => Ok(flags),
        Err(Errno::BADF) => reopen(fd, OFlags::RDONLY | OFlags::NONBLOCK)
            .and_then(|opened| get_fs_flags(opened.as_fd())),
        Err(err) => Err(err),
    };
    match flags {
        Ok(bits) => Ok(bits.intersects(IMMUTABLE_OR_APPEND_FLAGS)),
        Err(Errno::NOTTY | Errno::OPNOTSUPP | Errno::INVAL) => Ok(false),
        Err(err) => Err(err),
    }
}

pub fn chmod_fd(fd: BorrowedFd<'_>, mode: Mode) -> Result<(), Errno> {
    let p = proc_path(fd);
    retry_eintr(|| rfs::chmodat(CWD, p.as_str(), mode, AtFlags::empty()))
}

pub fn utimens_fd(fd: BorrowedFd<'_>, times: &Timestamps) -> Result<(), Errno> {
    let p = proc_path(fd);
    retry_eintr(|| rfs::utimensat(CWD, p.as_str(), times, AtFlags::empty()))
}

pub fn readlink_fd(fd: BorrowedFd<'_>) -> Result<Vec<u8>, Errno> {
    let cap = voidport_linux_limits::LIMITS.path_max as usize;
    let mut buf = try_vec_with_capacity::<u8>(cap).map_err(|_| Errno::NOMEM)?;
    buf.resize(cap, 0);
    let len = retry_eintr(|| rfs::readlinkat_raw(fd, "", &mut buf))?;
    buf.truncate(len);
    Ok(buf)
}

pub fn fstatfs(fd: BorrowedFd<'_>) -> Result<StatFs, Errno> {
    retry_eintr(|| rfs::fstatfs(fd))
}

pub fn fstatvfs(fd: BorrowedFd<'_>) -> Result<StatVfs, Errno> {
    retry_eintr(|| rfs::fstatvfs(fd))
}

pub fn getrandom_bytes(buf: &mut [u8]) -> Result<(), Errno> {
    let mut filled = 0usize;
    while filled < buf.len() {
        filled +=
            retry_eintr(|| rustix::rand::getrandom(&mut buf[filled..], GetRandomFlags::empty()))?;
    }
    Ok(())
}

pub fn write_and_rename(
    temporary: &Path,
    target: &Path,
    directory: &Path,
    bytes: &[u8],
    mode: u32,
    noreplace: bool,
) -> Result<(), AtomicWriteError> {
    let fail = |path: &Path, source: io::Error| AtomicWriteError::NotCommitted {
        path: path.to_path_buf(),
        source,
    };
    let written = (|| -> Result<(), AtomicWriteError> {
        let mut opts = OpenOptions::new();
        let mut file =
            retry_eintr_io(|| opts.write(true).create_new(true).mode(mode).open(temporary))
                .map_err(|source| fail(temporary, source))?;
        let perms = fs::Permissions::from_mode(mode);
        retry_eintr_io(|| file.write_all(bytes))
            .and_then(|()| retry_eintr_io(|| file.set_permissions(perms.clone())))
            .and_then(|()| retry_eintr_io(|| file.sync_all()))
            .map_err(|source| fail(temporary, source))?;
        drop(file);
        let flags = if noreplace {
            RenameFlags::NOREPLACE
        } else {
            RenameFlags::empty()
        };
        renameat_with(CWD, temporary, CWD, target, flags)
            .map_err(|errno| fail(target, errno.into()))?;
        retry_eintr_io(|| File::open(directory))
            .and_then(|dir| retry_eintr_io(|| dir.sync_all()))
            .map_err(|source| AtomicWriteError::Committed {
                path: directory.to_path_buf(),
                source,
            })
    })();
    if matches!(written, Err(AtomicWriteError::NotCommitted { .. }))
        && let Err(error) = retry_eintr_io(|| fs::remove_file(temporary))
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(%error, temporary = %temporary.display(), "failed to remove temporary file after aborted atomic write");
    }
    written
}

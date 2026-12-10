// SPDX-License-Identifier: AGPL-3.0-only

use std::os::fd::BorrowedFd;

use rustix::fs::XattrFlags;
use rustix::io::Errno;
use voidport_actor::{try_push_vec, try_vec_with_capacity};
use voidport_rules::XattrRules;

use crate::open::proc_path;
use crate::retry_eintr;

pub const USER_VOIDPORT_PREFIX: &[u8] = b"user.voidport.";
pub const USER_VOIDPORT_MODE: &[u8] = b"user.voidport.mode";
pub const POSIX_ACL_ACCESS: &[u8] = b"system.posix_acl_access";
pub const POSIX_ACL_DEFAULT: &[u8] = b"system.posix_acl_default";

#[must_use]
pub fn is_internal_xattr(name: &[u8]) -> bool {
    name.starts_with(USER_VOIDPORT_PREFIX)
}

#[must_use]
pub fn is_posix_acl(name: &[u8]) -> bool {
    matches!(name, POSIX_ACL_ACCESS | POSIX_ACL_DEFAULT)
}

pub(crate) fn size(fd: BorrowedFd<'_>, name: &[u8]) -> Result<usize, Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::getxattr(path.as_str(), name, &mut [0u8; 0][..]))
}

pub(crate) fn get_into(fd: BorrowedFd<'_>, name: &[u8], into: &mut [u8]) -> Result<usize, Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::getxattr(path.as_str(), name, &mut *into))
}

pub(crate) fn set(
    fd: BorrowedFd<'_>,
    name: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> Result<(), Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::setxattr(path.as_str(), name, value, flags))
}

pub(crate) fn remove(fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::removexattr(path.as_str(), name))
}

pub(crate) fn list(fd: BorrowedFd<'_>) -> Result<Vec<u8>, Errno> {
    let path = proc_path(fd);
    loop {
        let len = retry_eintr(|| rustix::fs::listxattr(path.as_str(), &mut [0u8; 0][..]))?;
        let mut buf = try_vec_with_capacity(len).map_err(|_| Errno::NOMEM)?;
        buf.resize(len, 0);
        match retry_eintr(|| rustix::fs::listxattr(path.as_str(), buf.as_mut_slice())) {
            Ok(read) => {
                buf.truncate(read);
                return Ok(buf);
            }
            Err(Errno::RANGE) => {}
            Err(err) => return Err(err),
        }
    }
}

/// # Errors
/// Returns `ENODATA` if `name` is an internal `user.voidport.*` attribute or not readable under
/// `rules`, or the host errno from `getxattr`.
pub fn size_xattr_checked(
    fd: BorrowedFd<'_>,
    rules: &XattrRules,
    name: &[u8],
) -> Result<usize, Errno> {
    if is_internal_xattr(name) || !rules.readable(name) {
        return Err(Errno::NODATA);
    }
    size(fd, name)
}

/// # Errors
/// Returns `ENODATA` if `name` is an internal `user.voidport.*` attribute or not readable under
/// `rules`, or the host errno from `getxattr`.
pub fn get_xattr_checked(
    fd: BorrowedFd<'_>,
    rules: &XattrRules,
    name: &[u8],
    into: &mut [u8],
) -> Result<usize, Errno> {
    if is_internal_xattr(name) || !rules.readable(name) {
        return Err(Errno::NODATA);
    }
    get_into(fd, name, into)
}

/// # Errors
/// Returns `EPERM` if `name` is an internal `user.voidport.*` attribute or not writable under
/// `rules`, or the host errno from `setxattr`.
pub fn set_xattr_checked(
    fd: BorrowedFd<'_>,
    rules: &XattrRules,
    name: &[u8],
    value: &[u8],
    flags: XattrFlags,
) -> Result<(), Errno> {
    if is_internal_xattr(name) || !rules.writable(name) {
        return Err(Errno::PERM);
    }
    set(fd, name, value, flags)
}

/// # Errors
/// Returns `ENODATA` for hidden internal `user.voidport.*` attributes and for absent POSIX ACL
/// attributes (`system.posix_acl_{access,default}`) even on write-denied targets; `EPERM` for
/// write-denied attributes; or the host errno from `removexattr`.
pub fn remove_xattr_checked(
    fd: BorrowedFd<'_>,
    rules: &XattrRules,
    name: &[u8],
) -> Result<(), Errno> {
    if is_internal_xattr(name) {
        return Err(Errno::NODATA);
    }
    if !rules.writable(name) {
        if is_posix_acl(name) {
            if !rules.readable(name) {
                return Err(Errno::NODATA);
            }
            return size(fd, name).and(Err(Errno::PERM));
        }
        return Err(Errno::PERM);
    }
    remove(fd, name)
}

pub fn filter_guest_xattr_list<'a>(
    raw: &'a [u8],
    rules: &'a XattrRules,
) -> impl Iterator<Item = &'a [u8]> {
    raw.split(|&byte| byte == 0)
        .filter(|name| !name.is_empty() && !is_internal_xattr(name) && rules.readable(name))
}

/// # Errors
/// Returns the host errno from `listxattr` or `ENOMEM` on allocation failure.
pub fn list_xattr_checked(fd: BorrowedFd<'_>, rules: &XattrRules) -> Result<Vec<Vec<u8>>, Errno> {
    let raw = list(fd)?;
    let mut names = Vec::new();
    for name in filter_guest_xattr_list(&raw, rules) {
        let mut owned = try_vec_with_capacity(name.len()).map_err(|_| Errno::NOMEM)?;
        owned.extend_from_slice(name);
        try_push_vec(&mut names, owned).map_err(|_| Errno::NOMEM)?;
    }
    Ok(names)
}

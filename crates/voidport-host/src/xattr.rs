// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CStr;
use std::os::fd::{AsRawFd, BorrowedFd};

use linux_raw_sys::general::{__NR_getxattrat, NAME_MAX, XATTR_NAME_MAX, xattr_args};
use rustix::fs::{CWD, XattrFlags};
use rustix::io::Errno;
use voidport_actor::{try_push_vec, try_vec_with_capacity};

use crate::open::proc_path;
use crate::{c_int_of, last_errno, retry_eintr};

pub fn size(fd: BorrowedFd<'_>, name: &[u8]) -> Result<usize, Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::getxattr(path.as_str(), name, &mut [0u8; 0][..]))
}

pub fn get_into(fd: BorrowedFd<'_>, name: &[u8], into: &mut [u8]) -> Result<usize, Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::getxattr(path.as_str(), name, &mut *into))
}

pub(crate) fn get_alloc(fd: BorrowedFd<'_>, name: &[u8]) -> Result<Option<Vec<u8>>, Errno> {
    loop {
        let len = match size(fd, name) {
            Ok(len) => len,
            Err(Errno::NODATA) => return Ok(None),
            Err(err) => return Err(err),
        };
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut buf = try_vec_with_capacity::<u8>(len).map_err(|_| Errno::NOMEM)?;
        buf.resize(len, 0);
        match get_into(fd, name, &mut buf) {
            Ok(read) => {
                buf.truncate(read);
                return Ok(Some(buf));
            }
            Err(Errno::RANGE) => {}
            Err(Errno::NODATA) => return Ok(None),
            Err(err) => return Err(err),
        }
    }
}

pub fn get_child_alloc(
    parent_fd: BorrowedFd<'_>,
    child_name: &[u8],
    attr_name: &[u8],
    probe: ChildXattrProbe,
) -> Result<Option<Vec<u8>>, Errno> {
    loop {
        let len = match get_child_into(parent_fd, child_name, attr_name, &mut [], probe) {
            Ok(len) => len,
            Err(Errno::NODATA | Errno::NOENT) => return Ok(None),
            Err(err) => return Err(err),
        };
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut buf = try_vec_with_capacity::<u8>(len).map_err(|_| Errno::NOMEM)?;
        buf.resize(len, 0);
        match get_child_into(parent_fd, child_name, attr_name, &mut buf, probe) {
            Ok(read) => {
                buf.truncate(read);
                return Ok(Some(buf));
            }
            Err(Errno::RANGE) => {}
            Err(Errno::NODATA | Errno::NOENT) => return Ok(None),
            Err(err) => return Err(err),
        }
    }
}

const NAME_BUF_LEN: usize = NAME_MAX as usize + 1;
const XATTR_NAME_BUF_LEN: usize = XATTR_NAME_MAX as usize + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildXattrProbe {
    getxattrat: bool,
}

impl ChildXattrProbe {
    #[must_use]
    pub fn detect() -> Self {
        let supported = !matches!(
            raw_getxattrat(CWD, c".", c"user.voidport.mode", &mut []),
            Err(Errno::NOSYS | Errno::PERM)
        );
        Self {
            getxattrat: supported,
        }
    }

    #[must_use]
    pub const fn fallback() -> Self {
        Self { getxattrat: false }
    }

    #[must_use]
    pub const fn supports_getxattrat(self) -> bool {
        self.getxattrat
    }
}

fn stack_cstr<'a, const N: usize>(bytes: &[u8], buf: &'a mut [u8; N]) -> Option<&'a CStr> {
    buf.get_mut(..bytes.len())
        .filter(|_| bytes.len() < N)?
        .copy_from_slice(bytes);
    buf[bytes.len()] = 0;
    CStr::from_bytes_with_nul(&buf[..=bytes.len()]).ok()
}

fn raw_getxattrat(
    parent_fd: BorrowedFd<'_>,
    name_cstr: &CStr,
    attr_cstr: &CStr,
    into: &mut [u8],
) -> Result<usize, Errno> {
    let mut args = xattr_args {
        value: if into.is_empty() {
            0
        } else {
            into.as_mut_ptr().addr() as u64
        },
        size: u32::try_from(into.len()).unwrap_or(u32::MAX),
        flags: 0,
    };
    retry_eintr(|| {
        // SAFETY: `getxattrat` has no safe rustix wrapper and avoids `/proc/self/fd` path walks
        // per child entry; `parent_fd` is valid, `name_cstr` and `attr_cstr` are NUL-terminated,
        // and `args.value` points to `args.size <= into.len()` writable bytes in `into` (or 0 when
        // empty) while `args` lives for the synchronous syscall.
        let ret = unsafe {
            libc::syscall(
                libc::c_long::from(c_int_of(__NR_getxattrat)),
                parent_fd.as_raw_fd(),
                name_cstr.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
                attr_cstr.as_ptr(),
                &raw mut args,
                size_of::<xattr_args>(),
            )
        };
        if ret < 0 {
            return Err(last_errno());
        }
        usize::try_from(ret).map_err(|_| Errno::IO)
    })
}

fn try_getxattrat(
    parent_fd: BorrowedFd<'_>,
    name: &[u8],
    attr_name: &[u8],
    into: &mut [u8],
) -> Option<Result<usize, Errno>> {
    let (mut name_buf, mut attr_buf) = ([0u8; NAME_BUF_LEN], [0u8; XATTR_NAME_BUF_LEN]);
    let name_cstr = stack_cstr(name, &mut name_buf)?;
    let attr_cstr = stack_cstr(attr_name, &mut attr_buf)?;
    Some(raw_getxattrat(parent_fd, name_cstr, attr_cstr, into))
}

pub(crate) fn get_child_into(
    parent_fd: BorrowedFd<'_>,
    name: &[u8],
    attr_name: &[u8],
    into: &mut [u8],
    probe: ChildXattrProbe,
) -> Result<usize, Errno> {
    if name.is_empty() {
        return Err(Errno::NOENT);
    }
    if probe.supports_getxattrat()
        && let Some(res) = try_getxattrat(parent_fd, name, attr_name, into)
    {
        return res;
    }
    let extra = name.len().checked_add(2).ok_or(Errno::NAMETOOLONG)?;
    let mut buf = proc_path(parent_fd).into_bytes();
    buf.try_reserve(extra).map_err(|_| Errno::NOMEM)?;
    buf.push(b'/');
    buf.extend_from_slice(name);
    buf.push(0);
    let path = CStr::from_bytes_with_nul(&buf).map_err(|_| Errno::INVAL)?;
    retry_eintr(|| rustix::fs::lgetxattr(path, attr_name, &mut *into))
}

pub fn set(fd: BorrowedFd<'_>, name: &[u8], value: &[u8], flags: XattrFlags) -> Result<(), Errno> {
    let path = proc_path(fd);
    retry_eintr(|| rustix::fs::setxattr(path.as_str(), name, value, flags))
}

pub fn remove(fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), Errno> {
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

pub fn list_names(fd: BorrowedFd<'_>) -> Result<Vec<Vec<u8>>, Errno> {
    let raw = list(fd)?;
    let mut names = Vec::new();
    for name in raw.split(|&byte| byte == 0).filter(|name| !name.is_empty()) {
        let mut owned = try_vec_with_capacity(name.len()).map_err(|_| Errno::NOMEM)?;
        owned.extend_from_slice(name);
        try_push_vec(&mut names, owned).map_err(|_| Errno::NOMEM)?;
    }
    Ok(names)
}

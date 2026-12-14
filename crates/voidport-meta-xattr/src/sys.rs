// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};

use rustix::fs::XattrFlags;
use rustix::io::Errno;
use voidport_meta::{MetadataError, XattrIo};

#[derive(Clone, Copy, Debug)]
pub struct FdXattrIo<'a> {
    fd: BorrowedFd<'a>,
}

impl<'a> FdXattrIo<'a> {
    #[must_use]
    pub const fn new(fd: BorrowedFd<'a>) -> Self {
        Self { fd }
    }
}

impl XattrIo for FdXattrIo<'_> {
    fn get_xattr(&self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
        let path = proc_path(self.fd);
        get_xattr_at_path(path.as_str(), name)
    }

    fn set_xattr(&self, name: &CStr, value: &[u8]) -> Result<(), MetadataError> {
        let path = proc_path(self.fd);
        retry_eintr(|| rustix::fs::setxattr(path.as_str(), name, value, XattrFlags::empty()))
            .map_err(|err| map_errno(err, "write extended attribute"))
    }

    fn remove_xattr(&self, name: &CStr) -> Result<(), MetadataError> {
        let path = proc_path(self.fd);
        remove_xattr_at_path(path.as_str(), name)
    }
}

fn retry_eintr<T>(mut op: impl FnMut() -> Result<T, Errno>) -> Result<T, Errno> {
    loop {
        match op() {
            Err(Errno::INTR) => {}
            other => return other,
        }
    }
}

fn proc_path(fd: BorrowedFd<'_>) -> String {
    format!("/proc/self/fd/{}", fd.as_raw_fd())
}

pub(crate) fn map_errno(errno: Errno, operation: &'static str) -> MetadataError {
    match errno {
        Errno::OPNOTSUPP | Errno::NOSYS => MetadataError::Unsupported,
        Errno::ROFS => MetadataError::ReadOnly,
        Errno::ACCESS | Errno::PERM => MetadataError::PermissionDenied,
        Errno::NOSPC | Errno::DQUOT => MetadataError::NoSpace,
        Errno::TOOBIG => MetadataError::ValueTooLarge,
        other => MetadataError::Io {
            operation,
            source: io::Error::from_raw_os_error(other.raw_os_error()),
        },
    }
}

fn get_xattr_at_path(path: &str, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
    loop {
        let len = match retry_eintr(|| rustix::fs::getxattr(path, name, &mut [0u8; 0][..])) {
            Ok(len) => len,
            Err(Errno::NODATA) => return Ok(None),
            Err(err) => return Err(map_errno(err, "read extended attribute")),
        };
        if len == 0 {
            return Ok(Some(Vec::new()));
        }
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|_| map_errno(Errno::NOMEM, "read extended attribute"))?;
        buf.resize(len, 0);
        match retry_eintr(|| rustix::fs::getxattr(path, name, buf.as_mut_slice())) {
            Ok(read) => {
                buf.truncate(read);
                return Ok(Some(buf));
            }
            Err(Errno::RANGE) => {}
            Err(Errno::NODATA) => return Ok(None),
            Err(err) => return Err(map_errno(err, "read extended attribute")),
        }
    }
}

fn remove_xattr_at_path(path: &str, name: &CStr) -> Result<(), MetadataError> {
    match retry_eintr(|| rustix::fs::removexattr(path, name)) {
        Ok(()) | Err(Errno::NODATA) => Ok(()),
        Err(err) => Err(map_errno(err, "remove extended attribute")),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn maps_expected_errnos_to_typed_errors() {
        assert!(matches!(
            map_errno(Errno::OPNOTSUPP, "op"),
            MetadataError::Unsupported
        ));
        assert!(matches!(
            map_errno(Errno::NOSYS, "op"),
            MetadataError::Unsupported
        ));
        assert!(matches!(
            map_errno(Errno::ROFS, "op"),
            MetadataError::ReadOnly
        ));
        assert!(matches!(
            map_errno(Errno::ACCESS, "op"),
            MetadataError::PermissionDenied
        ));
        assert!(matches!(
            map_errno(Errno::PERM, "op"),
            MetadataError::PermissionDenied
        ));
        assert!(matches!(
            map_errno(Errno::NOSPC, "op"),
            MetadataError::NoSpace
        ));
        assert!(matches!(
            map_errno(Errno::DQUOT, "op"),
            MetadataError::NoSpace
        ));
        assert!(matches!(
            map_errno(Errno::TOOBIG, "op"),
            MetadataError::ValueTooLarge
        ));
        assert!(matches!(
            map_errno(Errno::NOENT, "read extended attribute"),
            MetadataError::Io {
                operation: "read extended attribute",
                ref source,
            } if source.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            map_errno(Errno::IO, "read extended attribute"),
            MetadataError::Io {
                operation: "read extended attribute",
                ..
            }
        ));
    }

    #[test]
    fn enoent_is_propagated_as_io_error_never_absent() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let missing = dir.path().join("does-not-exist");
        let missing_str = missing.to_str().ok_or("non-utf8 tempdir path")?;

        assert!(matches!(
            get_xattr_at_path(missing_str, c"user.voidport.meta"),
            Err(MetadataError::Io { ref source, .. })
                if source.kind() == io::ErrorKind::NotFound
        ));
        assert!(matches!(
            remove_xattr_at_path(missing_str, c"user.voidport.meta"),
            Err(MetadataError::Io { ref source, .. })
                if source.kind() == io::ErrorKind::NotFound
        ));
        Ok(())
    }
}

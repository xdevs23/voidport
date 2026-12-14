// SPDX-License-Identifier: AGPL-3.0-only

use std::any::Any;
use std::ffi::CStr;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};

use voidport_backend::{BackendObject, StorageError};
use voidport_host::{FdXattrIo, IntoSharedFd, SharedFd};
use voidport_meta::{MetadataError, XattrIo};

fn with_fd<T>(
    fd: Result<BorrowedFd<'_>, StorageError>,
    operation: &'static str,
    op: impl FnOnce(FdXattrIo<'_>) -> Result<T, MetadataError>,
) -> Result<T, MetadataError> {
    let fd = fd.map_err(|err| err.to_metadata_error(operation))?;
    op(FdXattrIo::new(fd))
}

macro_rules! impl_posix_object {
    ($ty:ty, |$self:ident| $fd:expr) => {
        impl XattrIo for $ty {
            fn get_xattr(&$self, name: &CStr) -> Result<Option<Vec<u8>>, MetadataError> {
                with_fd($fd, "read extended attribute", |io| io.get_xattr(name))
            }

            fn set_xattr(&$self, name: &CStr, value: &[u8]) -> Result<(), MetadataError> {
                with_fd($fd, "write extended attribute", |io| {
                    io.set_xattr(name, value)
                })
            }

            fn remove_xattr(&$self, name: &CStr) -> Result<(), MetadataError> {
                with_fd($fd, "remove extended attribute", |io| io.remove_xattr(name))
            }
        }

        impl BackendObject for $ty {
            fn xattr_io(&self) -> Option<&dyn XattrIo> {
                Some(self)
            }

            fn as_any(&self) -> &dyn Any {
                self
            }
        }
    };
}

#[derive(Clone, Debug)]
pub struct PosixObject(SharedFd);

impl PosixObject {
    #[must_use]
    pub fn new(fd: impl IntoSharedFd) -> Self {
        Self(fd.into_shared_fd())
    }

    pub fn borrow_fd(&self) -> Result<BorrowedFd<'_>, StorageError> {
        self.0.borrow_fd().ok_or(StorageError::BADF)
    }
}

impl_posix_object!(PosixObject, |self| self.borrow_fd());

#[derive(Debug)]
pub struct PosixOwnedObject(OwnedFd);

impl PosixOwnedObject {
    #[must_use]
    pub const fn new(fd: OwnedFd) -> Self {
        Self(fd)
    }

    #[must_use]
    pub fn into_fd(self) -> OwnedFd {
        self.0
    }

    #[must_use]
    pub fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl_posix_object!(PosixOwnedObject, |self| Ok(self.0.as_fd()));

pub(crate) fn downcast_fd(obj: &dyn BackendObject) -> Result<BorrowedFd<'_>, StorageError> {
    if let Some(shared) = obj.as_any().downcast_ref::<PosixObject>() {
        return shared.borrow_fd();
    }
    if let Some(owned) = obj.as_any().downcast_ref::<PosixOwnedObject>() {
        return Ok(owned.as_fd());
    }
    Err(StorageError::INVAL)
}

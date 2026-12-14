// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::CStr;
use std::os::fd::AsFd as _;
use std::sync::Arc;

use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, RenameFlags as RustixRenameFlags, Timespec, Timestamps,
    UTIME_NOW, UTIME_OMIT, XattrFlags as RustixXattrFlags, openat,
};
use voidport_actor::{try_push_vec, try_vec_with_capacity};
use voidport_backend::{
    BackendAttr, BackendCapabilities, BackendObject, BackendStatFs, DirChild, RenameFlags,
    SetTimestamps, StorageBackend, StorageError, TimeUpdate, XattrFlags,
};
use voidport_host::{
    ChildXattrProbe, DirReadError, FileOffset, HostAttr, chmod_fd, chown_fd, fstatfs, ftruncate,
    is_immutable_or_append_only, linkat_fd, mkdirat, mknodat, read_dir_chunk, readlink_fd,
    renameat_with, reopen, resolve_child_volume_id, resolve_volume_id, retry_eintr,
    storage_of_errno, symlinkat, unlinkat, utimens_fd, xattr as host_xattr,
};
use voidport_meta::NSEC_PER_SEC;
use voidport_rules::Name;

use crate::handles::{PosixObject, downcast_fd};

fn rustix_rename_flags(flags: RenameFlags) -> RustixRenameFlags {
    let mut out = RustixRenameFlags::empty();
    if flags.contains(RenameFlags::NOREPLACE) {
        out |= RustixRenameFlags::NOREPLACE;
    }
    if flags.contains(RenameFlags::EXCHANGE) {
        out |= RustixRenameFlags::EXCHANGE;
    }
    out
}

fn rustix_xattr_flags(flags: XattrFlags) -> RustixXattrFlags {
    let mut out = RustixXattrFlags::empty();
    if flags.contains(XattrFlags::CREATE) {
        out |= RustixXattrFlags::CREATE;
    }
    if flags.contains(XattrFlags::REPLACE) {
        out |= RustixXattrFlags::REPLACE;
    }
    out
}

fn rustix_timespec(update: TimeUpdate) -> Result<Timespec, StorageError> {
    match update {
        TimeUpdate::Omit => Ok(Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_OMIT,
        }),
        TimeUpdate::Now => Ok(Timespec {
            tv_sec: 0,
            tv_nsec: UTIME_NOW,
        }),
        TimeUpdate::Set { sec, nsec } => {
            if nsec >= NSEC_PER_SEC {
                return Err(StorageError::INVAL);
            }
            Ok(Timespec {
                tv_sec: sec,
                tv_nsec: i64::from(nsec),
            })
        }
    }
}

#[derive(Debug)]
pub struct PosixBackend {
    child_xattr: ChildXattrProbe,
}

impl Default for PosixBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl PosixBackend {
    #[must_use]
    pub fn new() -> Self {
        Self {
            child_xattr: ChildXattrProbe::detect(),
        }
    }
}

impl StorageBackend for PosixBackend {
    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::posix_linux()
    }

    fn stat(&self, obj: &dyn BackendObject) -> Result<BackendAttr, StorageError> {
        let fd = downcast_fd(obj)?;
        HostAttr::of(fd)
            .map(|attr| attr.to_backend_attr())
            .map_err(storage_of_errno)
    }

    fn stat_child(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
    ) -> Result<BackendAttr, StorageError> {
        let dir_fd = downcast_fd(dir)?;
        let name = Name::new(name).map_err(|_| StorageError::INVAL)?;
        HostAttr::of_child(dir_fd, &name)
            .map(|attr| attr.to_backend_attr())
            .map_err(storage_of_errno)
    }

    fn statfs(&self, obj: &dyn BackendObject) -> Result<BackendStatFs, StorageError> {
        let fd = downcast_fd(obj)?;
        let stat = fstatfs(fd).map_err(storage_of_errno)?;
        Ok(BackendStatFs {
            blocks: stat.f_blocks,
            bfree: stat.f_bfree,
            bavail: stat.f_bavail,
            files: stat.f_files,
            ffree: stat.f_ffree,
            bsize: u64::try_from(stat.f_bsize).map_err(|_| StorageError::OVERFLOW)?,
            namelen: u64::try_from(stat.f_namelen).map_err(|_| StorageError::OVERFLOW)?,
            frsize: u64::try_from(stat.f_frsize).map_err(|_| StorageError::OVERFLOW)?,
        })
    }

    fn volume_id(&self, obj: &dyn BackendObject, device: u64) -> Result<u64, StorageError> {
        let fd = downcast_fd(obj)?;
        resolve_volume_id(device, fd, None).map_err(storage_of_errno)
    }

    fn volume_id_child(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        device: u64,
    ) -> Result<u64, StorageError> {
        let dir_fd = downcast_fd(dir)?;
        let name = Name::new(name).map_err(|_| StorageError::INVAL)?;
        resolve_child_volume_id(device, dir_fd, &name).map_err(storage_of_errno)
    }

    fn is_immutable_or_append_only(&self, obj: &dyn BackendObject) -> Result<bool, StorageError> {
        let fd = downcast_fd(obj)?;
        is_immutable_or_append_only(fd).map_err(storage_of_errno)
    }

    fn readlink(&self, obj: &dyn BackendObject) -> Result<Vec<u8>, StorageError> {
        let fd = downcast_fd(obj)?;
        readlink_fd(fd).map_err(storage_of_errno)
    }

    fn chmod(&self, obj: &dyn BackendObject, mode: u32) -> Result<(), StorageError> {
        let fd = downcast_fd(obj)?;
        chmod_fd(fd, Mode::from_bits_truncate(mode)).map_err(storage_of_errno)
    }

    fn chown(
        &self,
        obj: &dyn BackendObject,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), StorageError> {
        let fd = downcast_fd(obj)?;
        chown_fd(fd, uid, gid).map_err(storage_of_errno)
    }

    fn utimens(&self, obj: &dyn BackendObject, times: SetTimestamps) -> Result<(), StorageError> {
        let fd = downcast_fd(obj)?;
        let host_times = Timestamps {
            last_access: rustix_timespec(times.atime)?,
            last_modification: rustix_timespec(times.mtime)?,
        };
        utimens_fd(fd, &host_times).map_err(storage_of_errno)
    }

    fn truncate(&self, obj: &dyn BackendObject, size: u64) -> Result<(), StorageError> {
        let fd = downcast_fd(obj)?;
        let length = FileOffset::try_from(size).map_err(storage_of_errno)?;
        ftruncate(fd, length).map_err(storage_of_errno)
    }

    fn mkdir(&self, dir: &dyn BackendObject, name: &[u8], mode: u32) -> Result<(), StorageError> {
        let dir_fd = downcast_fd(dir)?;
        mkdirat(dir_fd, name, Mode::from_bits_truncate(mode)).map_err(storage_of_errno)
    }

    fn mknod(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        mode: u32,
        rdev: u64,
    ) -> Result<(), StorageError> {
        let dir_fd = downcast_fd(dir)?;
        let file_type = FileType::from_raw_mode(mode);
        let perm = Mode::from_bits_truncate(mode);
        mknodat(dir_fd, name, file_type, perm, rdev).map_err(storage_of_errno)
    }

    fn symlink(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        target: &[u8],
    ) -> Result<(), StorageError> {
        let dir_fd = downcast_fd(dir)?;
        symlinkat(target, dir_fd, name).map_err(storage_of_errno)
    }

    fn link(
        &self,
        obj: &dyn BackendObject,
        dir: &dyn BackendObject,
        name: &[u8],
    ) -> Result<(), StorageError> {
        let target_fd = downcast_fd(obj)?;
        let dir_fd = downcast_fd(dir)?;
        linkat_fd(target_fd, dir_fd, name).map_err(storage_of_errno)
    }

    fn unlink(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        is_dir: bool,
    ) -> Result<(), StorageError> {
        let dir_fd = downcast_fd(dir)?;
        let flags = if is_dir {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        unlinkat(dir_fd, name, flags).map_err(storage_of_errno)
    }

    fn rename(
        &self,
        old_dir: &dyn BackendObject,
        old_name: &[u8],
        new_dir: &dyn BackendObject,
        new_name: &[u8],
        flags: RenameFlags,
    ) -> Result<(), StorageError> {
        let old_fd = downcast_fd(old_dir)?;
        let new_fd = downcast_fd(new_dir)?;
        renameat_with(
            old_fd,
            old_name,
            new_fd,
            new_name,
            rustix_rename_flags(flags),
        )
        .map_err(storage_of_errno)
    }

    fn size_xattr(&self, obj: &dyn BackendObject, name: &[u8]) -> Result<usize, StorageError> {
        let fd = downcast_fd(obj)?;
        host_xattr::size(fd, name).map_err(storage_of_errno)
    }

    fn get_xattr(
        &self,
        obj: &dyn BackendObject,
        name: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, StorageError> {
        let fd = downcast_fd(obj)?;
        host_xattr::get_into(fd, name, buf).map_err(storage_of_errno)
    }

    fn set_xattr(
        &self,
        obj: &dyn BackendObject,
        name: &[u8],
        value: &[u8],
        flags: XattrFlags,
    ) -> Result<(), StorageError> {
        let fd = downcast_fd(obj)?;
        host_xattr::set(fd, name, value, rustix_xattr_flags(flags)).map_err(storage_of_errno)
    }

    fn remove_xattr(&self, obj: &dyn BackendObject, name: &[u8]) -> Result<(), StorageError> {
        let fd = downcast_fd(obj)?;
        host_xattr::remove(fd, name).map_err(storage_of_errno)
    }

    fn list_xattr(&self, obj: &dyn BackendObject) -> Result<Vec<Vec<u8>>, StorageError> {
        let fd = downcast_fd(obj)?;
        host_xattr::list_names(fd).map_err(storage_of_errno)
    }

    fn read_child_xattr(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        xattr: &CStr,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        let dir_fd = downcast_fd(dir)?;
        host_xattr::get_child_alloc(dir_fd, name, xattr.to_bytes(), self.child_xattr)
            .map_err(storage_of_errno)
    }

    fn list_dir_children(&self, dir: &dyn BackendObject) -> Result<Vec<DirChild>, StorageError> {
        let fd = downcast_fd(dir)?;
        let dir_fd = reopen(fd, OFlags::RDONLY | OFlags::DIRECTORY).map_err(storage_of_errno)?;
        let mut raw_buf = Vec::new();
        let mut children = Vec::new();
        loop {
            let chunk = match read_dir_chunk(dir_fd.as_fd(), &mut raw_buf) {
                Ok(chunk) => chunk,
                Err(DirReadError::Errno(err)) => return Err(storage_of_errno(err)),
                Err(DirReadError::Oom(_)) => return Err(StorageError::NOMEM),
                Err(DirReadError::MalformedRecord) => return Err(StorageError::IO),
            };
            if chunk.is_empty() {
                break;
            }
            for raw in chunk {
                if raw.name == b"." || raw.name == b".." {
                    continue;
                }
                let name = Name::new(raw.name).map_err(|_| StorageError::INVAL)?;
                let child_attr = HostAttr::of_child(dir_fd.as_fd(), &name)
                    .map_err(storage_of_errno)?
                    .to_backend_attr();
                let mut owned_name =
                    try_vec_with_capacity(raw.name.len()).map_err(|_| StorageError::NOMEM)?;
                owned_name.extend_from_slice(raw.name);
                try_push_vec(
                    &mut children,
                    DirChild {
                        name: owned_name,
                        attr: child_attr,
                    },
                )
                .map_err(|_| StorageError::NOMEM)?;
            }
        }
        Ok(children)
    }

    fn open_child_dir(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
    ) -> Result<Arc<dyn BackendObject>, StorageError> {
        let dir_fd = downcast_fd(dir)?;
        let name = Name::new(name).map_err(|_| StorageError::INVAL)?;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let sub_fd = retry_eintr(|| openat(dir_fd, name.as_bytes(), flags, Mode::empty()))
            .map_err(storage_of_errno)?;
        Ok(Arc::new(PosixObject::new(Arc::new(sub_fd))))
    }
}

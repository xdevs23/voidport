// SPDX-License-Identifier: AGPL-3.0-only

use std::any::Any;
use std::ffi::CStr;
use std::fmt::Debug;
use std::sync::Arc;

use voidport_meta::XattrIo;

use crate::attr::BackendAttr;
use crate::capabilities::BackendCapabilities;
use crate::error::StorageError;
use crate::types::{BackendStatFs, DirChild, RenameFlags, SetTimestamps, XattrFlags};

pub trait BackendObject: Send + Sync + Debug + 'static {
    fn xattr_io(&self) -> Option<&dyn XattrIo>;

    fn as_any(&self) -> &dyn Any;
}

pub trait StorageBackend: Send + Sync + Debug {
    fn capabilities(&self) -> BackendCapabilities;

    fn stat(&self, obj: &dyn BackendObject) -> Result<BackendAttr, StorageError>;

    fn stat_child(&self, dir: &dyn BackendObject, name: &[u8])
    -> Result<BackendAttr, StorageError>;

    fn statfs(&self, obj: &dyn BackendObject) -> Result<BackendStatFs, StorageError>;

    fn volume_id(&self, obj: &dyn BackendObject, device: u64) -> Result<u64, StorageError>;

    fn volume_id_child(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        device: u64,
    ) -> Result<u64, StorageError>;

    fn is_immutable_or_append_only(&self, obj: &dyn BackendObject) -> Result<bool, StorageError>;

    fn readlink(&self, obj: &dyn BackendObject) -> Result<Vec<u8>, StorageError>;

    fn chmod(&self, obj: &dyn BackendObject, mode: u32) -> Result<(), StorageError>;

    fn chown(
        &self,
        obj: &dyn BackendObject,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), StorageError>;

    fn utimens(&self, obj: &dyn BackendObject, times: SetTimestamps) -> Result<(), StorageError>;

    fn truncate(&self, obj: &dyn BackendObject, size: u64) -> Result<(), StorageError>;

    fn mkdir(&self, dir: &dyn BackendObject, name: &[u8], mode: u32) -> Result<(), StorageError>;

    fn mknod(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        mode: u32,
        rdev: u64,
    ) -> Result<(), StorageError>;

    fn symlink(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        target: &[u8],
    ) -> Result<(), StorageError>;

    fn link(
        &self,
        obj: &dyn BackendObject,
        dir: &dyn BackendObject,
        name: &[u8],
    ) -> Result<(), StorageError>;

    fn unlink(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        is_dir: bool,
    ) -> Result<(), StorageError>;

    fn rename(
        &self,
        old_dir: &dyn BackendObject,
        old_name: &[u8],
        new_dir: &dyn BackendObject,
        new_name: &[u8],
        flags: RenameFlags,
    ) -> Result<(), StorageError>;

    fn size_xattr(&self, obj: &dyn BackendObject, name: &[u8]) -> Result<usize, StorageError>;

    fn get_xattr(
        &self,
        obj: &dyn BackendObject,
        name: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, StorageError>;

    fn set_xattr(
        &self,
        obj: &dyn BackendObject,
        name: &[u8],
        value: &[u8],
        flags: XattrFlags,
    ) -> Result<(), StorageError>;

    fn remove_xattr(&self, obj: &dyn BackendObject, name: &[u8]) -> Result<(), StorageError>;

    fn list_xattr(&self, obj: &dyn BackendObject) -> Result<Vec<Vec<u8>>, StorageError>;

    fn read_child_xattr(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
        xattr: &CStr,
    ) -> Result<Option<Vec<u8>>, StorageError>;

    fn list_dir_children(&self, dir: &dyn BackendObject) -> Result<Vec<DirChild>, StorageError>;

    fn open_child_dir(
        &self,
        dir: &dyn BackendObject,
        name: &[u8],
    ) -> Result<Arc<dyn BackendObject>, StorageError>;
}

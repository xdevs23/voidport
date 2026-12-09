// SPDX-License-Identifier: GPL-2.0

//! The differences between the supported kernels in the VFS.

/// The idmap of a mount, in the type that the VFS passes to inode operations
/// and that VFS functions accept. Linux 7.4 passes a pointer to a constant.
#[cfg(voidport_const_idmap)]
pub(crate) type Idmap = *const kernel::bindings::mnt_idmap;
/// The idmap of a mount, in the type that the VFS passes to inode operations
/// and that VFS functions accept.
#[cfg(not(voidport_const_idmap))]
pub(crate) type Idmap = *mut kernel::bindings::mnt_idmap;

// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Acquire, Atomic, Relaxed, Release};
use kernel::types::Opaque;

use crate::mapping::Mapping;
use crate::vfs::generated;

#[derive(Clone, Copy)]
pub(crate) struct Timestamp {
    pub(crate) sec: i64,
    pub(crate) nsec: u32,
}

kernel::static_assert!(size_of::<c_long>() > size_of::<u32>());

#[cfg(CONFIG_FS_POSIX_ACL)]
const ACL_DONT_CACHE: usize = usize::MAX - 2;

#[repr(transparent)]
pub(crate) struct Inode(Opaque<bindings::inode>);

impl Inode {
    /// # Safety
    ///
    /// `inode` is live for `'a`.
    pub(crate) unsafe fn from_raw<'a>(inode: *mut bindings::inode) -> &'a Self {
        // SAFETY: `inode` is live for `'a`, as the caller ensures, and `Self`
        // wraps it transparently.
        unsafe { &*inode.cast() }
    }

    fn as_ptr(&self) -> *mut bindings::inode {
        self.0.get()
    }

    pub(crate) fn mapping(&self) -> &Mapping {
        // SAFETY: the inode is live, and its mapping lives as long.
        unsafe { Mapping::from_raw((*self.as_ptr()).i_mapping) }
    }

    pub(crate) fn size(&self) -> bindings::loff_t {
        // SAFETY: the inode is live. Once it is published, the kernel stores
        // its size with `i_size_write`, a release store on 64-bit kernels.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).i_size) }.load(Acquire)
    }

    pub(crate) fn set_size(&self, size: bindings::loff_t) {
        // SAFETY: as in `size`.
        unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).i_size) }.store(size, Release);
    }

    pub(crate) fn is_sync(&self) -> bool {
        let inode = self.as_ptr();
        // SAFETY: the inode is live, and so is its superblock.
        let (mount_flags, flags) = unsafe { ((*(*inode).i_sb).s_flags, (*inode).i_flags) };
        mount_flags & crate::vfs::superblock_flag(generated::SB_SYNCHRONOUS) != 0
            || flags & bindings::S_SYNC != 0
    }

    pub(crate) fn set_times(&self, atime: Timestamp, mtime: Timestamp, ctime: Timestamp) {
        let inode = self.as_ptr();
        // SAFETY: the inode is live, and the kernel writes these fields with
        // `WRITE_ONCE`.
        unsafe {
            Atomic::from_ptr(&raw mut (*inode).i_atime_sec).store(atime.sec, Relaxed);
            Atomic::from_ptr(&raw mut (*inode).i_atime_nsec).store(atime.nsec, Relaxed);
            Atomic::from_ptr(&raw mut (*inode).i_mtime_sec).store(mtime.sec, Relaxed);
            Atomic::from_ptr(&raw mut (*inode).i_mtime_nsec).store(mtime.nsec, Relaxed);
        }
        let ctime = bindings::timespec64 {
            tv_sec: ctime.sec,
            tv_nsec: ctime.nsec as c_long,
        };
        // SAFETY: the inode is live.
        unsafe { bindings::inode_set_ctime_to_ts(inode, ctime) };
    }

    pub(crate) fn is_new(&self) -> bool {
        // SAFETY: the inode is live. The kernel changes its state with
        // `WRITE_ONCE`, and a lockless reader reads it with `READ_ONCE`, as
        // this one does.
        let state = unsafe { Atomic::from_ptr(&raw mut (*self.as_ptr()).i_state.__state) };
        state.load(Relaxed) & bindings::inode_state_flags_enum_I_NEW != 0
    }

    /// # Safety
    ///
    /// The inode is new, and this task holds it exclusively.
    pub(crate) unsafe fn uncache_acls(&self) {
        #[cfg(CONFIG_FS_POSIX_ACL)]
        {
            let dont_cache = core::ptr::without_provenance_mut(ACL_DONT_CACHE);
            // SAFETY: the inode is new and this task holds it exclusively,
            // as the caller ensures.
            unsafe {
                (*self.as_ptr()).i_acl = dont_cache;
                (*self.as_ptr()).i_default_acl = dont_cache;
            }
        }
    }
}

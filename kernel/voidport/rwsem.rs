// SPDX-License-Identifier: GPL-2.0

use core::marker::PhantomData;

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::types::NotThreadSafe;

use crate::node::VoidportInode;

pub(crate) struct Shared;
pub(crate) struct Exclusive;

pub(crate) trait LockMode {
    /// # Safety
    ///
    /// `semaphore` must be a live `rw_semaphore`.
    unsafe fn acquire(semaphore: *mut bindings::rw_semaphore) -> c_int;

    /// # Safety
    ///
    /// `semaphore` must be held by the current task in this mode.
    unsafe fn release(semaphore: *mut bindings::rw_semaphore);
}

impl LockMode for Shared {
    unsafe fn acquire(semaphore: *mut bindings::rw_semaphore) -> c_int {
        // SAFETY: the caller promises a live semaphore.
        unsafe { bindings::down_read_killable(semaphore) }
    }

    unsafe fn release(semaphore: *mut bindings::rw_semaphore) {
        // SAFETY: the caller promises this task holds the semaphore shared.
        unsafe { bindings::up_read(semaphore) };
    }
}

impl LockMode for Exclusive {
    unsafe fn acquire(semaphore: *mut bindings::rw_semaphore) -> c_int {
        // SAFETY: the caller promises a live semaphore.
        unsafe { bindings::down_write_killable(semaphore) }
    }

    unsafe fn release(semaphore: *mut bindings::rw_semaphore) {
        // SAFETY: the caller promises this task holds the semaphore exclusively.
        unsafe { bindings::up_write(semaphore) };
    }
}

pub(crate) struct InodeLock<'i, M: LockMode> {
    inode: VoidportInode<'i>,
    release_on_drop: bool,
    _mode: PhantomData<M>,
    _task: NotThreadSafe,
}

impl<'i, M: LockMode> InodeLock<'i, M> {
    pub(crate) fn lock(inode: VoidportInode<'i>) -> Result<Self> {
        // SAFETY: `inode` is a live voidport inode for `'i`, so its `i_rwsem`
        // lives at least as long as this guard.
        to_result(unsafe { M::acquire(&raw mut (*inode.raw()).i_rwsem) })?;
        Ok(Self {
            inode,
            release_on_drop: true,
            _mode: PhantomData,
            _task: NotThreadSafe,
        })
    }

    /// # Safety
    ///
    /// The VFS must already hold `inode`'s `i_rwsem` in mode `M` for at least
    /// the lifetime of the returned witness guard.
    pub(crate) unsafe fn held_by_vfs(inode: VoidportInode<'i>) -> Self {
        Self {
            inode,
            release_on_drop: false,
            _mode: PhantomData,
            _task: NotThreadSafe,
        }
    }
    pub(crate) fn inode(&self) -> VoidportInode<'i> {
        self.inode
    }
}

impl<M: LockMode> Drop for InodeLock<'_, M> {
    fn drop(&mut self) {
        if self.release_on_drop {
            // SAFETY: this guard acquired `i_rwsem` in mode `M` on this task.
            unsafe { M::release(&raw mut (*self.inode.raw()).i_rwsem) };
        }
    }
}

pub(crate) struct InvalidateLock<'i, M: LockMode> {
    inode: VoidportInode<'i>,
    _mode: PhantomData<M>,
    _task: NotThreadSafe,
}

impl<'i, M: LockMode> InvalidateLock<'i, M> {
    pub(crate) fn lock(inode: VoidportInode<'i>) -> Result<Self> {
        // SAFETY: `inode` is a live voidport inode for `'i`, whose mapping and
        // `invalidate_lock` live at least as long as this guard.
        to_result(unsafe { M::acquire(&raw mut (*(*inode.raw()).i_mapping).invalidate_lock) })?;
        Ok(Self {
            inode,
            _mode: PhantomData,
            _task: NotThreadSafe,
        })
    }

    pub(crate) fn inode(&self) -> VoidportInode<'i> {
        self.inode
    }

    pub(crate) fn same_inode(&self, other: VoidportInode<'_>) -> bool {
        core::ptr::eq(self.inode.raw(), other.raw())
    }
}

impl<'i> InvalidateLock<'i, Exclusive> {
    pub(crate) fn lock_uninterruptible(inode: VoidportInode<'i>) -> Self {
        // SAFETY: `inode` is a live voidport inode for `'i`, whose mapping and
        // `invalidate_lock` live at least as long as this guard.
        unsafe { bindings::down_write(&raw mut (*(*inode.raw()).i_mapping).invalidate_lock) };
        Self {
            inode,
            _mode: PhantomData,
            _task: NotThreadSafe,
        }
    }
}

impl<'i> InvalidateLock<'i, Shared> {
    pub(crate) fn try_shared(inode: VoidportInode<'i>) -> Option<Self> {
        // SAFETY: `inode` is a live voidport inode for `'i`, whose mapping and
        // `invalidate_lock` live as long.
        let semaphore = unsafe { &raw mut (*(*inode.raw()).i_mapping).invalidate_lock };
        // SAFETY: as above.
        (unsafe { bindings::down_read_trylock(semaphore) } != 0).then_some(Self {
            inode,
            _mode: PhantomData,
            _task: NotThreadSafe,
        })
    }
}

impl<M: LockMode> Drop for InvalidateLock<'_, M> {
    fn drop(&mut self) {
        // SAFETY: this guard acquired `invalidate_lock` in mode `M` on this task.
        unsafe { M::release(&raw mut (*(*self.inode.raw()).i_mapping).invalidate_lock) };
    }
}

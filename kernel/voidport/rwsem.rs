// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::types::NotThreadSafe;

#[derive(Clone, Copy)]
pub(crate) enum Hold {
    Shared,
    Exclusive,
}

/// A read-write semaphore of the kernel, held shared or exclusively until the
/// value is dropped. It cannot be moved to another task.
pub(crate) struct Locked {
    semaphore: *mut bindings::rw_semaphore,
    hold: Hold,
    _task: NotThreadSafe,
}

impl Locked {
    /// Acquires `semaphore`, or fails when a fatal signal ends the wait.
    ///
    /// # Safety
    ///
    /// `semaphore` is live for as long as the value.
    pub(crate) unsafe fn take(semaphore: *mut bindings::rw_semaphore, hold: Hold) -> Result<Self> {
        // SAFETY: the caller promises a live semaphore.
        to_result(unsafe {
            match hold {
                Hold::Shared => bindings::down_read_killable(semaphore),
                Hold::Exclusive => bindings::down_write_killable(semaphore),
            }
        })?;
        Ok(Self {
            semaphore,
            hold,
            _task: NotThreadSafe,
        })
    }

    /// Acquires the invalidate lock of the mapping of `inode`, which page
    /// cache fills hold shared.
    ///
    /// # Safety
    ///
    /// `inode` is live for as long as the value.
    pub(crate) unsafe fn invalidate(inode: *mut bindings::inode, hold: Hold) -> Result<Self> {
        // SAFETY: the caller promises a live inode, whose mapping lives as
        // long.
        unsafe { Self::take(&raw mut (*(*inode).i_mapping).invalidate_lock, hold) }
    }

    /// The invalidate lock of the mapping of `inode` held shared, or `None`
    /// while a task holds it exclusively or waits to. Never waits.
    ///
    /// # Safety
    ///
    /// `inode` is live for as long as the value.
    pub(crate) unsafe fn try_invalidate_shared(inode: *mut bindings::inode) -> Option<Self> {
        // SAFETY: the caller promises a live inode, whose mapping lives as
        // long.
        let semaphore = unsafe { &raw mut (*(*inode).i_mapping).invalidate_lock };
        // SAFETY: as above.
        (unsafe { bindings::down_read_trylock(semaphore) } != 0).then_some(Self {
            semaphore,
            hold: Hold::Shared,
            _task: NotThreadSafe,
        })
    }
}

impl Drop for Locked {
    fn drop(&mut self) {
        // SAFETY: this task acquired the semaphore as `hold` records.
        unsafe {
            match self.hold {
                Hold::Shared => bindings::up_read(self.semaphore),
                Hold::Exclusive => bindings::up_write(self.semaphore),
            }
        }
    }
}

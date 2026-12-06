// SPDX-License-Identifier: GPL-2.0

//! The waits of a fault of a mapping of a voidport file for the server.

pub(crate) mod pending;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;

use crate::direct::PageUnreadable;

/// How a fault that waits for the server holds the lock of its mapping.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FaultWait {
    /// The fault may not wait: it returns `VM_FAULT_RETRY` with its lock
    /// held, as `FAULT_FLAG_RETRY_NOWAIT` asks.
    Refused,
    /// The fault releases its lock for the wait and returns
    /// `VM_FAULT_RETRY`, and its retry runs with the lock held again.
    LockReleased,
    /// The fault keeps its lock while it waits: it is the retry of a fault
    /// that released it, or a fault that may not release it.
    LockHeld,
}

impl FaultWait {
    /// How the fault with `flags` waits.
    pub(crate) fn of(flags: bindings::fault_flag) -> Self {
        let allows_retry = flags & bindings::fault_flag_FAULT_FLAG_ALLOW_RETRY != 0;
        let retried = flags & bindings::fault_flag_FAULT_FLAG_TRIED != 0;
        if flags & bindings::fault_flag_FAULT_FLAG_RETRY_NOWAIT != 0 {
            Self::Refused
        } else if allows_retry && !retried {
            Self::LockReleased
        } else {
            Self::LockHeld
        }
    }
}

/// Releases the lock of the fault `vmf`, runs `wait` with the file of its
/// mapping kept open, and returns `VM_FAULT_RETRY`, so the fault runs again
/// with its lock held.
///
/// # Safety
///
/// `vmf` is a live fault whose [`FaultWait`] is [`FaultWait::LockReleased`],
/// which holds the lock of its mapping, and `file` is the file of that
/// mapping. `wait` touches neither the fault nor its mapping, which may end
/// once the lock is released.
pub(crate) unsafe fn retry_with_lock_released(
    vmf: *mut bindings::vm_fault,
    file: *mut bindings::file,
    wait: impl FnOnce(),
) -> bindings::vm_fault_t {
    // SAFETY: the caller promises a live fault that holds the lock of its
    // mapping and may give it up, and the file of that mapping, which the
    // reference keeps open once the lock, and with it the mapping, is
    // released.
    unsafe {
        bindings::get_file(file);
        crate::vfs::release_fault_lock(vmf);
    }
    wait();
    // SAFETY: the reference taken above.
    unsafe { bindings::fput(file) };
    bindings::vm_fault_reason_VM_FAULT_RETRY
}

/// The byte offset in the file of the page at `pgoff` of a mapping.
pub(crate) fn offset_of_page(pgoff: c_ulong) -> Option<u64> {
    u64::try_from(pgoff).ok()?.checked_mul(PAGE_SIZE as u64)
}

/// Why a fault maps no page.
#[derive(Clone, Copy)]
pub(crate) enum FaultFailure {
    /// The fault found no memory for what it allocates itself.
    OutOfMemory,
    /// The page could not be refreshed or read. A status of the server,
    /// `ENOMEM` among them, ends here, so it never makes the kernel reclaim
    /// memory and run the fault again.
    Unserved,
}

impl FaultFailure {
    /// The reason the fault returns.
    pub(crate) fn reason(self) -> bindings::vm_fault_t {
        match self {
            Self::OutOfMemory => bindings::vm_fault_reason_VM_FAULT_OOM,
            Self::Unserved => bindings::vm_fault_reason_VM_FAULT_SIGBUS,
        }
    }
}

impl From<PageUnreadable> for FaultFailure {
    fn from(unreadable: PageUnreadable) -> Self {
        match unreadable {
            PageUnreadable::OutOfMemory => Self::OutOfMemory,
            PageUnreadable::ReadFailed => Self::Unserved,
        }
    }
}

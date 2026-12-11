// SPDX-License-Identifier: GPL-2.0

pub(crate) mod pending;

use kernel::bindings;
use kernel::page::PAGE_SIZE;
use kernel::prelude::*;

use crate::direct::PageUnreadable;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FaultWait {
    Refused,
    LockReleased,
    LockHeld,
}

impl FaultWait {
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

pub(crate) fn offset_of_page(pgoff: c_ulong) -> Option<u64> {
    u64::try_from(pgoff).ok()?.checked_mul(PAGE_SIZE as u64)
}

#[derive(Clone, Copy)]
pub(crate) enum FaultFailure {
    OutOfMemory,
    Unserved,
}

impl FaultFailure {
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

// SPDX-License-Identifier: GPL-2.0

use core::ffi::CStr;
use core::ptr::NonNull;

use kernel::bindings;
use kernel::prelude::*;
use kernel::workqueue::Queue;

const DEFAULT_MAX_ACTIVE: c_int = 0;

pub struct OwnedWorkqueue(NonNull<bindings::workqueue_struct>);

// SAFETY: kernel workqueues are thread-safe to enqueue onto, drain, and destroy
// once drained and no work items remain.
unsafe impl Send for OwnedWorkqueue {}
// SAFETY: as above.
unsafe impl Sync for OwnedWorkqueue {}

impl OwnedWorkqueue {
    pub fn new(name: &'static CStr) -> Result<Self> {
        let tag = crate::alloc_tag::alloc_tag!(c"OwnedWorkqueue::new");
        // SAFETY: allocates an unbound memory-reclaim workqueue, or returns null.
        let workqueue = crate::alloc_tag::alloc_hooks(tag, || unsafe {
            bindings::alloc_workqueue_noprof(
                name.as_ptr().cast(),
                bindings::wq_flags_WQ_UNBOUND | bindings::wq_flags_WQ_MEM_RECLAIM,
                DEFAULT_MAX_ACTIVE,
            )
        });
        NonNull::new(workqueue).map(Self).ok_or(ENOMEM)
    }

    pub fn queue(&self) -> &Queue {
        // SAFETY: `self.0` is a live workqueue owned by `OwnedWorkqueue` for
        // at least as long as `&self`.
        unsafe { Queue::from_raw(self.0.as_ptr()) }
    }

    pub fn drain(&self) {
        // SAFETY: `self.0` is a live workqueue owned by `OwnedWorkqueue`.
        unsafe { bindings::drain_workqueue(self.0.as_ptr()) };
    }
}

impl Drop for OwnedWorkqueue {
    fn drop(&mut self) {
        // SAFETY: `self.0` was returned by `alloc_workqueue_noprof`, and the
        // owner guarantees `OwnedWorkqueue` is never dropped from inside one
        // of its own work items (which would deadlock `destroy_workqueue`).
        unsafe { bindings::destroy_workqueue(self.0.as_ptr()) };
    }
}

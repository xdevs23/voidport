// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::str::CStr;
use kernel::sync::{LockClassKey, MutexGuard};
use kernel::types::Opaque;

use crate::task::fatal_signal_pending;

#[pin_data]
pub(crate) struct KillableCondVar {
    #[pin]
    queue: Opaque<bindings::wait_queue_head>,
}

// SAFETY: a wait queue is a list under its own spin lock, which any task may
// join, leave and wake.
unsafe impl Send for KillableCondVar {}
// SAFETY: as above.
unsafe impl Sync for KillableCondVar {}

impl KillableCondVar {
    pub(crate) fn new(
        name: &'static CStr,
        class: Pin<&'static LockClassKey>,
    ) -> impl PinInit<Self> {
        let class = class.as_ptr();
        pin_init!(Self {
            queue <- Opaque::ffi_init(|slot: *mut bindings::wait_queue_head| {
                // SAFETY: `slot` is storage for a wait queue, which this
                // initializes, and `class` points at a static key.
                unsafe {
                    bindings::__init_waitqueue_head(
                        slot,
                        kernel::str::as_char_ptr_in_const_context(name),
                        class,
                    );
                }
            }),
        })
    }

    pub(crate) fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        self.sleep(guard, bindings::TASK_UNINTERRUPTIBLE)
    }

    pub(crate) fn wait_killable<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
    ) -> Result<MutexGuard<'a, T>> {
        let guard = self.sleep(guard, bindings::TASK_KILLABLE);
        if fatal_signal_pending() {
            return Err(ERESTARTSYS);
        }
        Ok(guard)
    }

    pub(crate) fn notify_all(&self) {
        // SAFETY: `new` initialized the queue, and the wake takes its lock.
        unsafe {
            bindings::__wake_up(
                self.queue.get(),
                bindings::TASK_NORMAL,
                0,
                core::ptr::null_mut(),
            );
        }
    }

    fn sleep<'a, T>(&self, guard: MutexGuard<'a, T>, state: c_uint) -> MutexGuard<'a, T> {
        let mutex = guard.lock_ref();
        let entry = Opaque::<bindings::wait_queue_entry>::uninit();
        // SAFETY: `init_wait` initializes the entry, which stays on this
        // stack frame until `finish_wait` removes it from the queue, which
        // `new` initialized.
        unsafe {
            bindings::init_wait(entry.get());
            bindings::prepare_to_wait(self.queue.get(), entry.get(), state.cast_signed());
        }
        drop(guard);
        // SAFETY: the task sleeps in the state that `prepare_to_wait` set,
        // and holds no spin lock.
        unsafe { bindings::schedule() };
        // SAFETY: the entry is the one `prepare_to_wait` added to the queue.
        unsafe { bindings::finish_wait(self.queue.get(), entry.get()) };
        mutex.lock()
    }
}

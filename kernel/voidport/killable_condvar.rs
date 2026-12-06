// SPDX-License-Identifier: GPL-2.0

//! A condition variable whose waits only a fatal signal ends early. The
//! interruptible wait of the condition variable of the kernel crate also
//! ends on a pending notification, such as the task work of `io_uring`, which
//! no signal mask blocks.

use kernel::bindings;
use kernel::prelude::*;
use kernel::str::CStr;
use kernel::sync::{LockClassKey, MutexGuard};
use kernel::types::Opaque;

use crate::task::fatal_signal_pending;

/// The tasks that wait until the state under a mutex changes. A waiter checks
/// the state under the mutex and waits while it does not suit it, and a task
/// that changes the state notifies every waiter.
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
    /// A condition variable whose lock lockdep names `name`, in the lock
    /// class `class`.
    pub(crate) fn new(
        name: &'static CStr,
        class: Pin<&'static LockClassKey>,
    ) -> impl PinInit<Self> {
        let class = core::ptr::from_ref(class.get_ref())
            .cast::<bindings::lock_class_key>()
            .cast_mut();
        pin_init!(Self {
            queue <- Opaque::ffi_init(|slot: *mut bindings::wait_queue_head| {
                // SAFETY: `slot` is storage for a wait queue, which this
                // initializes. The kernel crate on the 6.18 line exports no
                // accessor for the key of a lock class, and `LockClassKey`
                // is a transparent wrapper of that key on every supported
                // line, so `class` points at the key, which is static.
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

    /// Waits until a notification, which no signal ends, and returns the
    /// mutex of `guard` held again.
    pub(crate) fn wait<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        self.sleep(guard, bindings::TASK_UNINTERRUPTIBLE)
    }

    /// Waits until a notification or a fatal signal, and returns the mutex of
    /// `guard` held again. `ERESTARTSYS`, with the mutex released, when a
    /// fatal signal is pending.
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

    /// Wakes every task that waits.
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

    /// Sleeps in `state` until a notification, or until a signal that `state`
    /// lets wake the task, with the mutex of `guard` released. The task joins
    /// the queue before it releases the mutex, so a notification that follows
    /// a change of the state under the mutex wakes it.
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

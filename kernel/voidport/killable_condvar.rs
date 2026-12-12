// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::str::CStr;
use kernel::sync::{LockClassKey, MutexGuard};
use kernel::task::MAX_SCHEDULE_TIMEOUT;
use kernel::time::Jiffies;
use kernel::types::Opaque;
use voidport_transport::task::fatal_signal_pending;

pub(crate) enum TimeoutWait<'a, T> {
    Woken(MutexGuard<'a, T>),
    TimedOut(MutexGuard<'a, T>),
    Signalled,
}

pub(crate) enum IdleWait<'a, T> {
    Woken(MutexGuard<'a, T>),
    TimedOut(MutexGuard<'a, T>),
}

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

    pub(crate) fn wait_idle<'a, T>(&self, guard: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
        self.sleep(guard, bindings::TASK_IDLE)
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

    pub(crate) fn wait_interruptible<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
    ) -> Result<MutexGuard<'a, T>> {
        let guard = self.sleep(guard, bindings::TASK_INTERRUPTIBLE);
        if kernel::current!().signal_pending() {
            return Err(ERESTARTSYS);
        }
        Ok(guard)
    }

    pub(crate) fn wait_signalled<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        fatal_only: bool,
    ) -> (MutexGuard<'a, T>, bool) {
        let state = if fatal_only {
            bindings::TASK_KILLABLE
        } else {
            bindings::TASK_INTERRUPTIBLE
        };
        let guard = self.sleep(guard, state);
        let signalled = if fatal_only {
            fatal_signal_pending()
        } else {
            kernel::current!().signal_pending()
        };
        (guard, signalled)
    }

    pub(crate) fn wait_killable_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Jiffies,
    ) -> TimeoutWait<'a, T> {
        self.wait_timeout(guard, bindings::TASK_KILLABLE, timeout, fatal_signal_pending)
    }

    pub(crate) fn wait_interruptible_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Jiffies,
    ) -> TimeoutWait<'a, T> {
        self.wait_timeout(guard, bindings::TASK_INTERRUPTIBLE, timeout, || {
            kernel::current!().signal_pending()
        })
    }

    pub(crate) fn wait_idle_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Jiffies,
    ) -> IdleWait<'a, T> {
        let (guard, remaining) = self.sleep_timeout(guard, bindings::TASK_IDLE, timeout);
        if remaining == 0 {
            IdleWait::TimedOut(guard)
        } else {
            IdleWait::Woken(guard)
        }
    }

    fn wait_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        state: c_uint,
        timeout: Jiffies,
        signalled: impl FnOnce() -> bool,
    ) -> TimeoutWait<'a, T> {
        let (guard, remaining) = self.sleep_timeout(guard, state, timeout);
        if signalled() {
            return TimeoutWait::Signalled;
        }
        if remaining == 0 {
            TimeoutWait::TimedOut(guard)
        } else {
            TimeoutWait::Woken(guard)
        }
    }

    fn sleep_timeout<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        state: c_uint,
        timeout: Jiffies,
    ) -> (MutexGuard<'a, T>, c_long) {
        let jiffies = c_long::try_from(timeout).unwrap_or(MAX_SCHEDULE_TIMEOUT);
        self.sleep_with(guard, state, || {
            // SAFETY: the task sleeps in the state that `prepare_to_wait` set,
            // and holds no spin lock.
            unsafe { bindings::schedule_timeout(jiffies) }
        })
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
        self.sleep_with(guard, state, || {
            // SAFETY: the task sleeps in the state that `prepare_to_wait` set,
            // and holds no spin lock.
            unsafe { bindings::schedule() };
        })
        .0
    }

    fn sleep_with<'a, T, R>(
        &self,
        guard: MutexGuard<'a, T>,
        state: c_uint,
        park: impl FnOnce() -> R,
    ) -> (MutexGuard<'a, T>, R) {
        let mutex = guard.lock_ref();
        let entry = Opaque::<bindings::wait_queue_entry>::uninit();
        // SAFETY: `init_wait` initializes the entry, which stays on this
        // stack frame until `finish_wait` removes it from the queue, which
        // `new` initialized.
        unsafe {
            bindings::init_wait(entry.get());
            bindings::prepare_to_wait_exclusive(
                self.queue.get(),
                entry.get(),
                state.cast_signed(),
            );
        }
        drop(guard);
        let result = park();
        // SAFETY: the entry is the one `prepare_to_wait_exclusive` added to the queue.
        unsafe { bindings::finish_wait(self.queue.get(), entry.get()) };
        (mutex.lock(), result)
    }
}

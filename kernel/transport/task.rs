// SPDX-License-Identifier: GPL-2.0

use core::sync::atomic::{compiler_fence, Ordering};

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::task::Task;
use kernel::types::NotThreadSafe;

const SIGKILL_MASK: c_ulong = 1 << (bindings::SIGKILL - 1);

const SIG_KTHREAD_KERNEL: usize = 3;

pub(crate) fn allow_worker_cancel() {
    // SAFETY: a function pointer is valid at any address but zero, and the
    // signal code never calls this one.
    let handler =
        unsafe { core::mem::transmute::<usize, bindings::__sighandler_t>(SIG_KTHREAD_KERNEL) };
    // SAFETY: changes only the disposition of SIGKILL for the current task.
    unsafe { bindings::kernel_sigaction(bindings::SIGKILL as c_int, handler) };
}

pub struct Killable(NotThreadSafe);

pub fn current_killable() -> Option<Killable> {
    let task = Task::current_raw();
    // SAFETY: the current task is live while it runs. Its flags change on the
    // task itself, and its thread group never changes.
    let (flags, tgid) = unsafe { ((*task).flags, (*task).tgid) };
    let killable = flags & (bindings::PF_KTHREAD | bindings::PF_EXITING) == 0 && tgid != 1;
    killable.then_some(Killable(NotThreadSafe))
}

pub fn current_is_kernel_thread() -> bool {
    // SAFETY: the current task is live while it runs, and the flags of the
    // task change only on the task itself.
    let flags = unsafe { (*Task::current_raw()).flags };
    flags & bindings::PF_KTHREAD != 0
}

pub fn fatal_signal_pending() -> bool {
    let task = Task::current_raw();
    // SAFETY: the current task is live while it runs, and its thread flags
    // change only through atomic bit operations.
    let thread_flags =
        unsafe { Atomic::from_ptr(&raw mut (*task).thread_info.flags) }.load(Relaxed);
    // SAFETY: as above. The signal code changes the pending set under the
    // signal lock, which this read does not take, as the kernel's own
    // `fatal_signal_pending` does not either.
    let pending = unsafe { core::ptr::read_volatile(&raw const (*task).pending.signal.sig[0]) };
    thread_flags & (1 << bindings::TIF_SIGPENDING) != 0 && pending & SIGKILL_MASK != 0
}

pub struct NoFsScope(c_uint, NotThreadSafe);

const _: fn() = || {
    trait NotSend<A> {
        fn check() {}
    }
    impl<T: ?Sized> NotSend<()> for T {}
    impl<T: ?Sized + Send> NotSend<u8> for T {}
    let _ = <NoFsScope as NotSend<_>>::check;
    let _ = <Killable as NotSend<_>>::check;
    trait NotSync<A> {
        fn check() {}
    }
    impl<T: ?Sized> NotSync<()> for T {}
    impl<T: ?Sized + Sync> NotSync<u8> for T {}
    let _ = <NoFsScope as NotSync<_>>::check;
    let _ = <InitFsScope as NotSend<_>>::check;
};

impl NoFsScope {
    pub fn enter() -> Self {
        // SAFETY: the flags of the current task, which change on the task
        // itself.
        let added = unsafe {
            let flags = &raw mut (*Task::current_raw()).flags;
            let added = !*flags & bindings::PF_MEMALLOC_NOFS;
            *flags |= bindings::PF_MEMALLOC_NOFS;
            added
        };
        Self(added, NotThreadSafe)
    }
}

impl Drop for NoFsScope {
    fn drop(&mut self) {
        // SAFETY: NotThreadSafe confines the restore to the task that entered
        // the scope, whose flags change on the task itself.
        unsafe { (*Task::current_raw()).flags &= !self.0 };
    }
}

pub struct PagefaultDisabled(NotThreadSafe);

impl PagefaultDisabled {
    pub fn enter() -> Self {
        // SAFETY: the count of the current task, which changes only on the
        // task itself.
        unsafe { (*Task::current_raw()).pagefault_disabled += 1 };
        compiler_fence(Ordering::SeqCst);
        Self(NotThreadSafe)
    }
}

impl Drop for PagefaultDisabled {
    fn drop(&mut self) {
        compiler_fence(Ordering::SeqCst);
        // SAFETY: NotThreadSafe confines the restore to the task that raised
        // the count, which changes only on the task itself.
        unsafe { (*Task::current_raw()).pagefault_disabled -= 1 };
    }
}

pub(crate) fn with_init_root<T>(f: impl FnOnce() -> T) -> T {
    let _scope = InitFsScope::enter();
    f()
}

pub(crate) struct InitFsScope {
    saved: *mut bindings::fs_struct,
    _task: NotThreadSafe,
}

impl InitFsScope {
    fn enter() -> Self {
        let saved = with_task_lock(|task| {
            // SAFETY: `alloc_lock` is held for the current task, and
            // `userspace_init_fs` lives as long as the kernel.
            unsafe {
                let saved = (*task).fs;
                (*task).fs = voidport_bindings::userspace_init_fs.cast();
                saved
            }
        });
        Self {
            saved,
            _task: NotThreadSafe,
        }
    }
}

impl Drop for InitFsScope {
    fn drop(&mut self) {
        with_task_lock(|task| {
            // SAFETY: `NotThreadSafe` confines the drop to the task that entered
            // the scope, `alloc_lock` is held, and `self.saved` is the context
            // saved by that task.
            unsafe { (*task).fs = self.saved };
        });
    }
}

fn with_task_lock<T>(f: impl FnOnce(*mut bindings::task_struct) -> T) -> T {
    let task = Task::current_raw();
    // SAFETY: `task` is the current task, live while it runs, and `alloc_lock`
    // is the `task_lock` protecting `task->fs` against `/proc` readers.
    unsafe {
        let lock = &raw mut (*task).alloc_lock;
        bindings::spin_lock(lock);
        let result = f(task);
        bindings::spin_unlock(lock);
        result
    }
}

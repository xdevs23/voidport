// SPDX-License-Identifier: GPL-2.0
//! The state of the current task that the streams and the filesystem
//! change: its signals, its fatal signal wakeups, its filesystem reclaim and
//! its root directory.

use core::sync::atomic::{compiler_fence, Ordering};

use kernel::bindings;
use kernel::prelude::*;
use kernel::sync::atomic::{Atomic, Relaxed};
use kernel::task::Task;
use kernel::types::NotThreadSafe;

/// The bit of SIGKILL in the first word of a signal set, `sigmask(SIGKILL)`.
const SIGKILL_MASK: c_ulong = 1 << (bindings::SIGKILL - 1);

/// `SIG_KTHREAD_KERNEL` of `linux/signal.h` in kernels 7.3 and 7.4: a handler
/// value that the signal code compares and never calls. The macro is a cast
/// to a function pointer, which bindgen does not evaluate.
const SIG_KTHREAD_KERNEL: usize = 3;

/// Enables kernel-originated cancellation signals for the current I/O worker.
pub(crate) fn allow_worker_cancel() {
    // SAFETY: a function pointer is valid at any address but zero, and the
    // signal code never calls this one.
    let handler =
        unsafe { core::mem::transmute::<usize, bindings::__sighandler_t>(SIG_KTHREAD_KERNEL) };
    // SAFETY: changes only the disposition of SIGKILL for the current task.
    unsafe { bindings::kernel_sigaction(bindings::SIGKILL as c_int, handler) };
}

/// Proof that a fatal signal can end a killable wait of the task it was made
/// on. It cannot be moved to another task.
pub struct Killable(NotThreadSafe);

/// The proof that a fatal signal can end a killable wait of the current task.
/// `None` for a kernel thread, for a task that is already exiting and for the
/// initial task, since a fatal signal cannot wake them.
pub fn current_killable() -> Option<Killable> {
    let task = Task::current_raw();
    // SAFETY: the current task is live while it runs. Its flags change on the
    // task itself, and its thread group never changes.
    let (flags, tgid) = unsafe { ((*task).flags, (*task).tgid) };
    let killable = flags & (bindings::PF_KTHREAD | bindings::PF_EXITING) == 0 && tgid != 1;
    killable.then_some(Killable(NotThreadSafe))
}

/// Whether the current task is a kernel thread, such as a worker of a
/// workqueue, which a signal never wakes from a wait.
pub fn current_is_kernel_thread() -> bool {
    // SAFETY: the current task is live while it runs, and the flags of the
    // task change only on the task itself.
    let flags = unsafe { (*Task::current_raw()).flags };
    flags & bindings::PF_KTHREAD != 0
}

/// Whether a fatal signal is pending for the current task.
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

/// Blocks every signal but SIGKILL for the current task until it is dropped,
/// which restores the signal mask it found. It cannot be moved to another
/// task.
pub struct FatalSignalsOnly(bindings::sigset_t, NotThreadSafe);

impl FatalSignalsOnly {
    /// Blocks every signal but SIGKILL.
    pub fn enter() -> Self {
        let mut blocked = bindings::sigset_t::default();
        blocked.sig.fill(c_ulong::MAX);
        blocked.sig[0] = !SIGKILL_MASK;
        let mut saved = bindings::sigset_t::default();
        // SAFETY: changes only the signal mask of the current task, and
        // writes the mask it replaces into `saved`.
        unsafe { bindings::sigprocmask(bindings::SIG_BLOCK as c_int, &mut blocked, &mut saved) };
        Self(saved, NotThreadSafe)
    }
}

impl Drop for FatalSignalsOnly {
    fn drop(&mut self) {
        // SAFETY: NotThreadSafe restricts the restore to the task that saved
        // the mask, and `self.0` is that mask.
        unsafe {
            bindings::sigprocmask(
                bindings::SIG_SETMASK as c_int,
                &mut self.0,
                core::ptr::null_mut(),
            )
        };
    }
}

/// Prevents filesystem reclaim while this task owns a filesystem operation.
/// The saved task flags cannot be transferred to another task.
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
    /// Enter without allowing filesystem reclaim until the scope is dropped.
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

/// Makes a fault of the current task on a user address fail at once, as
/// `pagefault_disable` does, until it is dropped, so a copy to user memory
/// copies only what is mapped. It cannot be moved to another task.
pub struct PagefaultDisabled(NotThreadSafe);

impl PagefaultDisabled {
    /// Enter with faults on user addresses failing until the scope is
    /// dropped.
    pub fn enter() -> Self {
        // SAFETY: the count of the current task, which changes only on the
        // task itself.
        unsafe { (*Task::current_raw()).pagefault_disabled += 1 };
        // Orders the count before the accesses it covers, as the barrier of
        // `pagefault_disable` does.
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

/// Runs `f` with the root directory of init, PID 1, as the root directory of
/// the current task. Kernel threads start with an empty root directory, and
/// the kernel sets the root directory of init on them inside
/// `scoped_with_init_fs`.
pub(crate) fn with_init_root<T>(f: impl FnOnce() -> T) -> T {
    let _scope = InitFsScope::enter();
    f()
}

/// Sets the filesystem context of init on the current task until the value is
/// dropped. The value cannot move to another task.
pub(crate) struct InitFsScope {
    saved: *mut bindings::fs_struct,
    _task: NotThreadSafe,
}

impl InitFsScope {
    fn enter() -> Self {
        let fs = filesystem_context();
        // SAFETY: the current task is live while it runs, and only the task
        // itself replaces its filesystem context.
        let saved = unsafe { *fs };
        // SAFETY: as above. The context of init lives as long as the kernel.
        unsafe { core::ptr::write_volatile(fs, voidport_bindings::userspace_init_fs.cast()) };
        Self {
            saved,
            _task: NotThreadSafe,
        }
    }
}

impl Drop for InitFsScope {
    fn drop(&mut self) {
        // SAFETY: `NotThreadSafe` confines the drop to the task that entered
        // the scope, and `saved` is the context of that task. Only the task
        // itself replaces its filesystem context.
        unsafe { core::ptr::write_volatile(filesystem_context(), self.saved) };
    }
}

/// The field of the current task that points to its filesystem context.
fn filesystem_context() -> *mut *mut bindings::fs_struct {
    // SAFETY: the current task is live while it runs.
    unsafe { &raw mut (*Task::current_raw()).fs }
}

// SPDX-License-Identifier: GPL-2.0

use core::ptr::NonNull;

use kernel::bindings;
use kernel::error::{from_err_ptr, to_result};
use kernel::prelude::*;
use kernel::sync::aref::ARef;
use kernel::sync::{new_condvar, new_mutex, Arc, CondVar, Mutex};
use kernel::task::Task;

use crate::task::Killable;

pub struct Thread {
    task: ARef<Task>,
    exited: NonNull<bindings::completion>,
    cancel: KBox<dyn Fn() + Send>,
    data: *mut c_void,
    discard: unsafe fn(*mut c_void),
}

// SAFETY: the closure and cancellation callback are Send. The raw data pointer
// is used only by the worker or, after join proves it never ran, by the handle's holder.
unsafe impl Send for Thread {}

impl Thread {
    pub fn spawn<F, C>(name: &'static core::ffi::CStr, f: F, cancel: C) -> Result<Self>
    where
        F: FnOnce() + Send + 'static,
        C: Fn() + Send + 'static,
    {
        let cancel = KBox::new(cancel, GFP_KERNEL)? as KBox<dyn Fn() + Send>;
        let data = KBox::into_raw(KBox::new(f, GFP_KERNEL)?).cast::<c_void>();
        // SAFETY: the trampoline has the required signature and owns `data`
        // if invoked. `name` is a NUL-terminated static thread name.
        let task = unsafe {
            from_err_ptr(bindings::kthread_create_on_node(
                Some(trampoline::<F>),
                data,
                bindings::NUMA_NO_NODE,
                name.as_ptr().cast(),
            ))
        };
        let task = match task {
            Ok(task) => task,
            Err(error) => {
                // SAFETY: creation failed, so no worker can consume the box.
                unsafe { discard::<F>(data) };
                return Err(error);
            }
        };
        // SAFETY: successful kthread_create returns a non-null, live task that
        // cannot run its closure until woken. Task is a transparent wrapper of
        // task_struct. ARef::from takes an additional reference, not ownership
        // of the scheduler's reference.
        let task = ARef::from(unsafe { &*NonNull::new_unchecked(task).cast::<Task>().as_ptr() });
        // SAFETY: kthread_create initializes vfork_done to its exit completion
        // before returning. The unwoken task cannot clear that pointer yet.
        // The completion belongs to the kthread storage retained by our ARef.
        let exited = unsafe { NonNull::new_unchecked((*task.as_ptr()).vfork_done) };
        task.wake_up();
        Ok(Self {
            task,
            exited,
            cancel,
            data,
            discard: discard::<F>,
        })
    }

    pub fn wait_exited_killable(&self, _killable: &Killable) -> Result {
        // SAFETY: creation captures vfork_done before the task can run. It is
        // the completion in the task's kthread allocation, freed only with the
        // task, which our ARef retains. Thread is not Sync, and this borrow
        // excludes stop/drop, so no other handle consumes this completion. An
        // interrupted wait does not consume the token.
        to_result(unsafe { bindings::wait_for_completion_killable(self.exited.as_ptr()) })?;
        // SAFETY: as above. Restoring the token consumed by the wait lets a
        // later kthread_stop join too.
        unsafe { bindings::complete(self.exited.as_ptr()) };
        Ok(())
    }

    pub fn exited(&self) -> bool {
        // SAFETY: as in wait_exited_killable, the completion is in the kthread
        // storage that the task reference of this handle keeps alive.
        // completion_done only reads it, under the lock of the completion.
        unsafe { bindings::completion_done(self.exited.as_ptr()) }
    }

    pub fn allow_cancel() {
        crate::task::allow_worker_cancel();
    }

    pub fn signal(task: &ARef<Task>) {
        // SAFETY: the owned reference keeps the task allocation alive, even
        // after natural exit. send_sig borrows it for this call only.
        let result = unsafe { bindings::send_sig(bindings::SIGKILL as c_int, task.as_ptr(), 1) };
        if let Err(error) = to_result(result) {
            if result != -(bindings::ESRCH as c_int) {
                pr_warn!("voidport: failed to signal cancelled worker: {:?}\n", error);
            }
        }
    }

    pub fn should_stop() -> bool {
        // SAFETY: called on a kthread to read its own stop flag.
        unsafe { bindings::kthread_should_stop() }
    }

    pub fn cancel(&self) {
        (self.cancel)();
    }

    pub fn stop(self) {
        drop(self);
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        (self.cancel)();
        // SAFETY: our ARef keeps both task_struct and its kthread state alive
        // through the join. kthread_stop takes and drops a temporary reference;
        // it does not consume ours, which is released by ARef after this drop.
        let result = unsafe { bindings::kthread_stop(self.task.as_ptr()) };
        if result == -(bindings::EINTR as c_int) {
            // SAFETY: the trampoline always returns zero. -EINTR means the
            // kernel skipped it because stop won before threadfn invocation.
            // The joined task cannot access data, and its box is still ours.
            unsafe { (self.discard)(self.data) };
        }
    }
}

unsafe fn discard<F>(data: *mut c_void) {
    // SAFETY: the caller owns this unconsumed KBox<F> allocation exclusively.
    drop(unsafe { KBox::from_raw(data.cast::<F>()) });
}

unsafe extern "C" fn trampoline<F>(data: *mut c_void) -> c_int
where
    F: FnOnce() + Send + 'static,
{
    // SAFETY: spawn transfers this KBox<F> once, to this trampoline only.
    let f = unsafe { KBox::from_raw(data.cast::<F>()) };
    KBox::into_inner(f)();
    0
}

struct SlotState {
    task: Option<ARef<Task>>,
    cancelled: bool,
}

#[pin_data]
pub struct CancelSlot {
    #[pin]
    state: Mutex<SlotState>,
}

pub enum CancelRun<T> {
    Completed(T),
    Cancelled,
}

impl CancelSlot {
    pub fn init() -> impl PinInit<Self> {
        pin_init!(Self {
            state <- new_mutex!(SlotState {
                task: None,
                cancelled: false,
            }, "voidport::cancel_slot"),
        })
    }

    pub fn cancel(&self) {
        let mut state = self.state.lock();
        state.cancelled = true;
        if let Some(task) = &state.task {
            Thread::signal(task);
        }
    }

    pub fn run_current<T>(&self, work: impl FnOnce() -> T) -> CancelRun<T> {
        Thread::allow_cancel();
        {
            let mut state = self.state.lock();
            if state.cancelled {
                return CancelRun::Cancelled;
            }
            state.task = Some(ARef::from(&**kernel::current!()));
        }
        let result = work();
        let mut state = self.state.lock();
        state.task = None;
        if state.cancelled {
            CancelRun::Cancelled
        } else {
            CancelRun::Completed(result)
        }
    }
}

struct RunState<T> {
    done: bool,
    value: Option<T>,
}

#[pin_data]
struct Run<T> {
    #[pin]
    cancel: CancelSlot,
    #[pin]
    outcome: Mutex<RunState<T>>,
}

#[pin_data]
pub struct CancellableTask {
    #[pin]
    closed: Mutex<bool>,
    #[pin]
    changed: CondVar,
}

impl CancellableTask {
    pub fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                closed <- new_mutex!(false, "voidport::cancellable_task"),
                changed <- new_condvar!("voidport::cancellable_task_changed"),
            }),
            GFP_KERNEL,
        )
    }

    pub fn close(&self) {
        *self.closed.lock() = true;
        self.changed.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        *self.closed.lock()
    }

    pub fn run<T: Send + Unpin + 'static>(
        self: &Arc<Self>,
        name: &'static core::ffi::CStr,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T> {
        if *self.closed.lock() {
            return Err(EIO);
        }
        let run = Arc::pin_init(
            pin_init!(Run {
                cancel <- CancelSlot::init(),
                outcome <- new_mutex!(RunState {
                    done: false,
                    value: None,
                }, "voidport::cancellable_run"),
            }),
            GFP_KERNEL,
        )?;
        let (gate, worker_run, cancel_run) = (self.clone(), run.clone(), run.clone());
        let thread = Thread::spawn(
            name,
            move || {
                let _scope = crate::task::NoFsScope::enter();
                let value = match worker_run.cancel.run_current(work) {
                    CancelRun::Completed(value) => Some(value),
                    CancelRun::Cancelled => None,
                };
                {
                    let mut outcome = worker_run.outcome.lock();
                    outcome.value = value;
                    outcome.done = true;
                }
                let closed = gate.closed.lock();
                drop(closed);
                gate.changed.notify_all();
            },
            move || cancel_run.cancel.cancel(),
        )?;
        let mut closed = self.closed.lock();
        let failure = loop {
            if *closed {
                break Some(EIO);
            }
            if run.outcome.lock().done {
                break None;
            }
            if self.changed.wait_interruptible(&mut closed) {
                break Some(ERESTARTSYS);
            }
        };
        drop(closed);
        thread.stop();
        if let Some(error) = failure {
            return Err(error);
        }
        let result = run.outcome.lock().value.take().ok_or(EIO);
        result
    }
}

// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNodeReservation};
use kernel::sync::{new_mutex, Arc, ArcBorrow, Mutex};
use kernel::task::Task;

use super::retry_with_lock_released;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Faulter {
    task: usize,
    started: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Fault {
    faulter: Faulter,
    completed_faults: c_ulong,
    pgoff: c_ulong,
}

impl Fault {
    pub(crate) fn current(pgoff: c_ulong) -> Self {
        let task = Task::current_raw();
        // SAFETY: the current task is live while it runs, its start time never
        // changes, and only the task itself counts its faults.
        let (started, major, minor) =
            unsafe { ((*task).start_time, (*task).maj_flt, (*task).min_flt) };
        Self {
            faulter: Faulter {
                task: task.addr(),
                started,
            },
            completed_faults: major.wrapping_add(minor),
            pgoff,
        }
    }

    fn is_retried_by(&self, retry: &Self) -> bool {
        self.completed_faults == retry.completed_faults && self.pgoff == retry.pgoff
    }
}

struct Kept<T> {
    fault: Fault,
    result: T,
}

pub(crate) struct Room<T>(RBTreeNodeReservation<Faulter, Kept<T>>);

#[pin_data]
pub(crate) struct Pending<T> {
    #[pin]
    by_faulter: Mutex<RBTree<Faulter, Kept<T>>>,
}

impl<T: Send + Unpin> Pending<T> {
    pub(crate) fn new() -> Result<Arc<Self>> {
        Arc::pin_init(
            pin_init!(Self {
                by_faulter <- new_mutex!(RBTree::new(), "voidport::pending_faults"),
            }),
            GFP_KERNEL,
        )
    }

    pub(crate) fn room() -> Result<Room<T>> {
        RBTreeNodeReservation::new(GFP_KERNEL_ACCOUNT).map(Room)
    }

    pub(crate) fn take(&self, retry: &Fault) -> Option<T> {
        let kept = self.by_faulter.lock().remove(&retry.faulter)?;
        kept.fault.is_retried_by(retry).then_some(kept.result)
    }

    /// # Safety
    ///
    /// As [`retry_with_lock_released`] requires.
    pub(crate) unsafe fn work_with_lock_released(
        pending: ArcBorrow<'_, Self>,
        vmf: *mut bindings::vm_fault,
        file: *mut bindings::file,
        (fault, room): (Fault, Room<T>),
        work: impl FnOnce() -> T,
    ) -> bindings::vm_fault_t {
        let pending = Arc::from(pending);
        let keep_for_retry = || {
            let kept = Kept {
                fault,
                result: work(),
            };
            let untaken = pending
                .by_faulter
                .lock()
                .insert(room.0.into_node(fault.faulter, kept));
            drop(untaken);
        };
        // SAFETY: the caller upholds the contract of the release. The work
        // reaches the file and the results, which the reference keeps, and
        // not the mapping.
        let retry = unsafe { retry_with_lock_released(vmf, file, keep_for_retry) };
        retry | bindings::vm_fault_reason_VM_FAULT_MAJOR
    }

    /// # Safety
    ///
    /// `vma` is a new mapping that `f_op->mmap` is setting up, whose private
    /// data nothing else uses, and whose `vm_ops` call [`Self::open`] and
    /// [`Self::close`] with this `T`.
    pub(crate) unsafe fn attach(vma: *mut bindings::vm_area_struct, pending: Arc<Self>) {
        // SAFETY: the caller promises a mapping being set up, which nothing
        // else reads yet.
        unsafe { (*vma).vm_private_data = Arc::into_raw(pending).cast_mut().cast::<c_void>() };
    }

    /// # Safety
    ///
    /// `vma` is a live mapping whose private data [`Self::attach`] or
    /// [`Self::open`] set with this `T`.
    pub(crate) unsafe fn of<'a>(vma: *const bindings::vm_area_struct) -> ArcBorrow<'a, Self> {
        // SAFETY: the caller promises such a mapping, whose private data is a
        // reference that `close` gives up only as the mapping ends.
        unsafe { ArcBorrow::from_raw((*vma).vm_private_data.cast::<Self>()) }
    }

    /// # Safety
    ///
    /// `vma` is the new copy of a mapping whose private data
    /// [`Self::attach`] or [`Self::open`] set with this `T`.
    pub(crate) unsafe fn open(vma: *mut bindings::vm_area_struct) {
        // SAFETY: the caller promises such a copy, whose private data is a
        // reference of the mapping it copies.
        let pending = Arc::from(unsafe { Self::of(vma) });
        // SAFETY: as above. `close` gives up the reference of the copy.
        unsafe { (*vma).vm_private_data = Arc::into_raw(pending).cast_mut().cast::<c_void>() };
    }

    /// # Safety
    ///
    /// `vma` is a mapping that ends, whose private data [`Self::attach`] or
    /// [`Self::open`] set with this `T`.
    pub(crate) unsafe fn close(vma: *mut bindings::vm_area_struct) {
        // SAFETY: the caller promises such a mapping, whose reference
        // `attach` or `open` made.
        drop(unsafe { Arc::from_raw((*vma).vm_private_data.cast::<Self>()) });
    }
}

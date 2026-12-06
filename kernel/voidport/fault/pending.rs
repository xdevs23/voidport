// SPDX-License-Identifier: GPL-2.0

//! What a fault of a mapping did while it had the lock of the mapping
//! released, kept for the retry of that same fault.
//!
//! A fault that releases its lock returns `VM_FAULT_RETRY`, and the kernel
//! runs it again. The retry of a fault from a page table walk carries
//! `FAULT_FLAG_TRIED`, but the population of a range for `mlock`, `mlockall`
//! or `MAP_POPULATE` (`populate_vma_page_range` in `mm/gup.c`) runs each
//! retry as a first fault, which may release the lock again. So a fault
//! takes what it left itself before it looks at its flags, and every retry
//! of a fault that released its lock finds the result of the work it waited
//! for, whatever its flags.
//!
//! A result belongs to the task that faulted, to the page of the fault and
//! to the number of faults the task had completed when it faulted. A fault
//! that ends in `VM_FAULT_RETRY` completes none (`mm_account_fault` of
//! `mm/memory.c` counts neither `maj_flt` nor `min_flt` for it), so its retry
//! finds the same number, and every later fault of the task finds a larger
//! one. A task leaves at most one result in a mapping: the next fault of the
//! task in it takes that result when it is the retry, and drops it
//! otherwise. Another task, a copy that a fork made among them, never takes
//! it. The result of a task that died while it waited stays until the last
//! mapping that shares the store ends.

use kernel::bindings;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNodeReservation};
use kernel::sync::{new_mutex, Arc, ArcBorrow, Mutex};
use kernel::task::Task;

use super::retry_with_lock_released;

/// A task, told apart from a later task at the same address by the time it
/// started.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Faulter {
    task: usize,
    started: u64,
}

/// One fault of the current task, as its retry finds it again.
#[derive(Clone, Copy)]
pub(crate) struct Fault {
    faulter: Faulter,
    completed_faults: c_ulong,
    pgoff: c_ulong,
}

impl Fault {
    /// The fault of the current task at the page `pgoff` of a mapping.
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

/// The result of a fault, kept for its retry.
struct Kept<T> {
    fault: Fault,
    result: T,
}

/// Room for one result in a [`Pending`], allocated while the fault still
/// holds its lock, so the keeping of the result after the wait cannot fail.
pub(crate) struct Room<T>(RBTreeNodeReservation<Faulter, Kept<T>>);

/// The results that faults of a mapping left for their retries, one at most
/// for each task. The mapping and each copy of it that a fork or a split
/// makes share them, as they share the file.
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

    /// Room for one more result, charged to the memory group of the task.
    pub(crate) fn room() -> Result<Room<T>> {
        RBTreeNodeReservation::new(GFP_KERNEL_ACCOUNT).map(Room)
    }

    /// Takes the result that the fault `retry` left before it released its
    /// lock, and drops any other result its task left, which no fault of the
    /// task takes any more.
    pub(crate) fn take(&self, retry: &Fault) -> Option<T> {
        let kept = self.by_faulter.lock().remove(&retry.faulter)?;
        kept.fault.is_retried_by(retry).then_some(kept.result)
    }

    /// Releases the lock of `vmf`, the fault `fault` of a mapping of `file`
    /// whose results these are, runs `work` with the lock released, keeps
    /// what it returns for the retry of the fault, and returns
    /// `VM_FAULT_RETRY` with `VM_FAULT_MAJOR`, as a fault that waits for
    /// storage does.
    ///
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

    /// Makes `pending` the private data of `vma`, which [`Self::open`] and
    /// [`Self::close`] keep counted for each copy of the mapping.
    ///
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

    /// The results of `vma`, which live as long as the mapping.
    ///
    /// # Safety
    ///
    /// `vma` is a live mapping whose private data [`Self::attach`] or
    /// [`Self::open`] set with this `T`.
    pub(crate) unsafe fn of<'a>(vma: *const bindings::vm_area_struct) -> ArcBorrow<'a, Self> {
        // SAFETY: the caller promises such a mapping, whose private data is a
        // reference that `close` gives up only as the mapping ends.
        unsafe { ArcBorrow::from_raw((*vma).vm_private_data.cast::<Self>()) }
    }

    /// Counts the copy of a mapping that a fork, a split or a move made with
    /// the private data of the mapping, so the copy shares its results.
    ///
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

    /// Gives up the reference of a mapping that ends, which drops the results
    /// no fault took with the last mapping that shares them.
    ///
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

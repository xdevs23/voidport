// SPDX-License-Identifier: AGPL-3.0-only

use std::ffi::c_void;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::sync::Once;
use std::sync::atomic::{AtomicU32, Ordering};

use rustix::event::{EventfdFlags, eventfd};
use rustix::io::Errno;
use rustix::io_uring::{
    IORING_OFF_CQ_RING, IORING_OFF_SQ_RING, IORING_OFF_SQES, IoringEnterFlags, IoringFeatureFlags,
    IoringOp, IoringOpFlags, IoringRegisterFlags, IoringRegisterOp, IoringSetupFlags,
    IoringSqFlags, io_uring_cqe, io_uring_enter, io_uring_params, io_uring_probe,
    io_uring_probe_op, io_uring_register_with, io_uring_setup, io_uring_sqe,
};
use rustix::mm::{MapFlags, ProtFlags, mmap, munmap};

use crate::retry_eintr;

const MAX_PROBE_OPS: usize = (u8::MAX as usize) + 1;

const REQUIRED_OPCODES: [IoringOp; 7] = [
    IoringOp::Read,
    IoringOp::Write,
    IoringOp::Statx,
    IoringOp::Openat,
    IoringOp::Fsync,
    IoringOp::Close,
    IoringOp::AsyncCancel,
];

#[repr(C)]
struct ProbeBuffer {
    header: io_uring_probe,
    ops: [io_uring_probe_op; MAX_PROBE_OPS],
}

struct MmapRegion {
    ptr: NonNull<c_void>,
    len: usize,
}

impl MmapRegion {
    fn map(fd: BorrowedFd<'_>, len: usize, offset: u64) -> Result<Self, Errno> {
        // SAFETY: Unavoidable because Linux io_uring exposes ring memory exclusively
        // via `mmap` on the ring fd. `ptr` is null so the kernel selects a fresh
        // page-aligned mapping, `fd` is a valid io_uring descriptor, and `offset`
        // is a kernel-defined `IORING_OFF_*` constant.
        let raw = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                ProtFlags::READ | ProtFlags::WRITE,
                MapFlags::SHARED | MapFlags::POPULATE,
                fd,
                offset,
            )?
        };
        let ptr = NonNull::new(raw).ok_or(Errno::NOMEM)?;
        Ok(Self { ptr, len })
    }

    fn as_ptr(&self) -> *mut c_void {
        self.ptr.as_ptr()
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        // SAFETY: Unavoidable because `rustix::mm::munmap` is required to release
        // ring mappings created by `MmapRegion::map`. `self.ptr` and `self.len`
        // match the original `mmap` call, `MmapRegion` owns the mapping exclusively,
        // and no Rust references into the region exist during `Drop`.
        if let Err(err) = unsafe { munmap(self.ptr.as_ptr(), self.len) } {
            tracing::error!(error = %err, "io_uring munmap failed");
        }
    }
}

fn aligned_offset<T>(raw: u32) -> Result<usize, Errno> {
    let offset = usize::try_from(raw).map_err(|_| Errno::INVAL)?;
    if !offset.is_multiple_of(mem::align_of::<T>()) {
        return Err(Errno::INVAL);
    }
    Ok(offset)
}

pub(super) fn is_iowq_unsupported(err: Errno) -> bool {
    matches!(err, Errno::INVAL | Errno::NOSYS | Errno::OPNOTSUPP)
}

pub(super) fn log_iowq_unsupported_once(err: Errno) {
    static LOGGED: Once = Once::new();
    LOGGED.call_once(|| {
        tracing::debug!(
            error = %err,
            "IORING_REGISTER_IOWQ_MAX_WORKERS unsupported by kernel; continuing without worker cap"
        );
    });
}

fn log_iowq_register_failed_once(err: Errno) {
    static LOGGED: Once = Once::new();
    LOGGED.call_once(|| {
        tracing::warn!(
            error = %err,
            "IORING_REGISTER_IOWQ_MAX_WORKERS failed during setup; continuing without worker cap"
        );
    });
}

fn setup_ring_fd() -> Result<(OwnedFd, io_uring_params), Errno> {
    let page_bytes = rustix::param::page_size();
    let sqe_bytes = mem::size_of::<io_uring_sqe>();
    let desired = (page_bytes / sqe_bytes).max(1).next_power_of_two();
    let entries = u32::try_from(desired).map_err(|_| Errno::INVAL)?;

    let mut params = io_uring_params::default();
    params.flags = IoringSetupFlags::CLAMP;
    // SAFETY: Unavoidable because `io_uring_setup` is the raw kernel ring creation
    // syscall. `IoringSetupFlags::ATTACH_WQ` is not set so `wq_fd` is unused, and
    // `params` is properly initialized and exclusively borrowed.
    let ring_fd = match unsafe { io_uring_setup(entries, &mut params) } {
        Ok(fd) => fd,
        Err(Errno::INVAL) => {
            params = io_uring_params::default();
            // SAFETY: Unavoidable kernel syscall with empty setup flags and
            // exclusively borrowed initialized `params` (`ATTACH_WQ` unset).
            unsafe { io_uring_setup(entries, &mut params)? }
        }
        Err(err) => return Err(err),
    };
    if params.sq_entries == 0 || params.cq_entries == 0 {
        return Err(Errno::INVAL);
    }
    if !params.features.contains(IoringFeatureFlags::NODROP) {
        return Err(Errno::NOSYS);
    }
    probe_required_opcodes(ring_fd.as_fd())?;
    Ok((ring_fd, params))
}

fn probe_required_opcodes(ring_fd: BorrowedFd<'_>) -> Result<(), Errno> {
    let mut probe = ProbeBuffer {
        header: io_uring_probe::default(),
        ops: [io_uring_probe_op::default(); MAX_PROBE_OPS],
    };
    let nr_args = u32::try_from(MAX_PROBE_OPS).map_err(|_| Errno::INVAL)?;
    // SAFETY: Unavoidable because `io_uring_register_with(RegisterProbe)` is the
    // kernel opcode discovery syscall. `probe` is `#[repr(C)]` with `io_uring_probe`
    // immediately followed by `MAX_PROBE_OPS` `io_uring_probe_op` elements, matching
    // `nr_args`, and `ring_fd` is a valid open io_uring descriptor.
    let reg_res = unsafe {
        io_uring_register_with(
            ring_fd,
            IoringRegisterOp::RegisterProbe,
            IoringRegisterFlags::empty(),
            (&raw mut probe).cast::<c_void>(),
            nr_args,
        )
    };
    match reg_res {
        Ok(val) => debug_assert_eq!(val, 0),
        Err(_) => return Err(Errno::NOSYS),
    }

    let filled = usize::from(probe.header.ops_len).min(MAX_PROBE_OPS);
    for required in REQUIRED_OPCODES {
        let idx = usize::from(required as u8);
        let supported = idx < filled
            && probe.ops[idx].op == required
            && probe.ops[idx].flags.contains(IoringOpFlags::SUPPORTED);
        if !supported {
            return Err(Errno::NOSYS);
        }
    }
    Ok(())
}

fn map_ring_regions(
    ring_fd: BorrowedFd<'_>,
    params: &io_uring_params,
) -> Result<(MmapRegion, Option<MmapRegion>, MmapRegion), Errno> {
    let sq_entries = usize::try_from(params.sq_entries).map_err(|_| Errno::INVAL)?;
    let cq_entries = usize::try_from(params.cq_entries).map_err(|_| Errno::INVAL)?;
    let sq_array_off = aligned_offset::<u32>(params.sq_off.array)?;
    let cq_cqes_off = aligned_offset::<io_uring_cqe>(params.cq_off.cqes)?;

    let sq_ring_len = sq_entries
        .checked_mul(mem::size_of::<u32>())
        .and_then(|n| sq_array_off.checked_add(n))
        .ok_or(Errno::INVAL)?;
    let cq_ring_len = cq_entries
        .checked_mul(mem::size_of::<io_uring_cqe>())
        .and_then(|n| cq_cqes_off.checked_add(n))
        .ok_or(Errno::INVAL)?;
    let sqes_len = sq_entries
        .checked_mul(mem::size_of::<io_uring_sqe>())
        .ok_or(Errno::INVAL)?;

    let single_mmap = params.features.contains(IoringFeatureFlags::SINGLE_MMAP);
    let (sq_ring_map, cq_ring_map) = if single_mmap {
        let shared_len = sq_ring_len.max(cq_ring_len);
        let sq_map = MmapRegion::map(ring_fd, shared_len, IORING_OFF_SQ_RING)?;
        (sq_map, None)
    } else {
        let sq_map = MmapRegion::map(ring_fd, sq_ring_len, IORING_OFF_SQ_RING)?;
        let cq_map = MmapRegion::map(ring_fd, cq_ring_len, IORING_OFF_CQ_RING)?;
        (sq_map, Some(cq_map))
    };
    let sqes_map = MmapRegion::map(ring_fd, sqes_len, IORING_OFF_SQES)?;
    Ok((sq_ring_map, cq_ring_map, sqes_map))
}

pub(super) struct UringRing {
    sqes_map: MmapRegion,
    cq_ring_map: Option<MmapRegion>,
    sq_ring_map: MmapRegion,
    ring_fd: OwnedFd,
    sq_head_off: usize,
    sq_tail_off: usize,
    sq_flags_off: usize,
    sq_array_off: usize,
    sq_mask: u32,
    sq_entries: u32,
    cq_entries: usize,
    sq_tail_local: u32,
    unsubmitted: u32,
    cq_head_off: usize,
    cq_tail_off: usize,
    cq_cqes_off: usize,
    cq_mask: u32,
    cq_head_local: u32,
    iowq_supported: bool,
}

// SAFETY: Unavoidable because `UringRing` holds `NonNull<c_void>` ring mappings
// which are `!Send` by default. `UringRing` exclusively owns its io_uring fd and
// process-wide mmap regions (not `Sync`), and `IORING_SETUP_SINGLE_ISSUER` is
// unset, so moving it across threads with `&mut` ownership is sound.
unsafe impl Send for UringRing {}

impl UringRing {
    pub(super) fn setup_with_iowq_limits(
        initial_max_workers: [u32; 2],
    ) -> Result<(Self, OwnedFd), Errno> {
        let (ring_fd, params) = setup_ring_fd()?;
        let (sq_ring_map, cq_ring_map, sqes_map) = map_ring_regions(ring_fd.as_fd(), &params)?;

        let sq_head_off = aligned_offset::<AtomicU32>(params.sq_off.head)?;
        let sq_tail_off = aligned_offset::<AtomicU32>(params.sq_off.tail)?;
        let sq_mask_off = aligned_offset::<u32>(params.sq_off.ring_mask)?;
        let sq_flags_off = aligned_offset::<AtomicU32>(params.sq_off.flags)?;
        let sq_array_off = aligned_offset::<u32>(params.sq_off.array)?;
        let cq_head_off = aligned_offset::<AtomicU32>(params.cq_off.head)?;
        let cq_tail_off = aligned_offset::<AtomicU32>(params.cq_off.tail)?;
        let cq_mask_off = aligned_offset::<u32>(params.cq_off.ring_mask)?;
        let cq_cqes_off = aligned_offset::<io_uring_cqe>(params.cq_off.cqes)?;
        let cq_entries = usize::try_from(params.cq_entries).map_err(|_| Errno::INVAL)?;

        let event_fd = eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK)?;
        let raw_efd: RawFd = event_fd.as_raw_fd();
        // SAFETY: Unavoidable because `io_uring_register_with(RegisterEventfd)` is
        // the kernel syscall to bind completion wakeups. `raw_efd` is a live open
        // eventfd descriptor and the pointer refers to one `RawFd` (`nr_args = 1`).
        let reg_res = unsafe {
            io_uring_register_with(
                &ring_fd,
                IoringRegisterOp::RegisterEventfd,
                IoringRegisterFlags::empty(),
                (&raw const raw_efd).cast::<c_void>(),
                1,
            )?
        };
        debug_assert_eq!(reg_res, 0);

        let sq_base = sq_ring_map.as_ptr();
        let cq_base = cq_ring_map.as_ref().unwrap_or(&sq_ring_map).as_ptr();
        let sq_entries = params.sq_entries;
        let sq_entries_usize = usize::try_from(sq_entries).map_err(|_| Errno::INVAL)?;

        // SAFETY: Unavoidable because Linux io_uring exposes SQ ring headers and
        // index array inside raw mmap memory. All offsets came from `io_uring_params`,
        // passed `aligned_offset` and bounds validation in `map_ring_regions`.
        let (sq_mask, sq_tail_local) = unsafe {
            let tail = sq_base.byte_add(sq_tail_off).cast::<AtomicU32>();
            let array = sq_base.byte_add(sq_array_off).cast::<u32>();
            let mask = ptr::read(sq_base.byte_add(sq_mask_off).cast::<u32>());
            let tail_local = (*tail).load(Ordering::Acquire);
            for slot in 0..sq_entries_usize {
                let idx = u32::try_from(slot).map_err(|_| Errno::INVAL)?;
                ptr::write(array.add(slot), idx);
            }
            (mask, tail_local)
        };

        // SAFETY: Unavoidable because Linux io_uring exposes CQ ring headers inside
        // raw mmap memory; offsets passed `aligned_offset` and bounds checks above.
        let (cq_mask, cq_head_local) = unsafe {
            let head = cq_base.byte_add(cq_head_off).cast::<AtomicU32>();
            let mask = ptr::read(cq_base.byte_add(cq_mask_off).cast::<u32>());
            let head_local = (*head).load(Ordering::Acquire);
            (mask, head_local)
        };

        let mut ring = Self {
            sqes_map,
            cq_ring_map,
            sq_ring_map,
            ring_fd,
            sq_head_off,
            sq_tail_off,
            sq_flags_off,
            sq_array_off,
            sq_mask,
            sq_entries,
            cq_entries,
            sq_tail_local,
            unsubmitted: 0,
            cq_head_off,
            cq_tail_off,
            cq_cqes_off,
            cq_mask,
            cq_head_local,
            iowq_supported: true,
        };
        match ring.set_iowq_max_workers(initial_max_workers) {
            Ok(previous) => {
                tracing::trace!(
                    previous_bounded = previous[0],
                    previous_unbound = previous[1],
                    bounded = initial_max_workers[0],
                    unbound = initial_max_workers[1],
                    "registered io_uring io-wq max workers"
                );
            }
            Err(err) if is_iowq_unsupported(err) => {
                ring.iowq_supported = false;
                log_iowq_unsupported_once(err);
            }
            Err(err) => {
                ring.iowq_supported = false;
                log_iowq_register_failed_once(err);
            }
        }
        Ok((ring, event_fd))
    }

    pub(super) fn iowq_supported(&self) -> bool {
        self.iowq_supported
    }

    pub(super) fn set_iowq_max_workers(&self, max_workers: [u32; 2]) -> Result<[u32; 2], Errno> {
        let mut arg = max_workers;
        // SAFETY: Unavoidable because `io_uring_register_with(RegisterIowqMaxWorkers)`
        // is the raw kernel syscall for `IORING_REGISTER_IOWQ_MAX_WORKERS`. `self.ring_fd`
        // is a valid open io_uring descriptor and `arg` points to a valid writable
        // `[u32; 2]` buffer of `nr_args = 2`; the kernel reads `[bounded, unbounded]`
        // and writes back the previous limits (or `[0, 0]` if the calling task has no
        // `io_uring` task context yet).
        let reg_res = retry_eintr(|| unsafe {
            io_uring_register_with(
                &self.ring_fd,
                IoringRegisterOp::RegisterIowqMaxWorkers,
                IoringRegisterFlags::empty(),
                (&raw mut arg).cast::<c_void>(),
                2,
            )
        })?;
        debug_assert_eq!(reg_res, 0);
        Ok(arg)
    }

    fn sq_base(&self) -> *mut c_void {
        self.sq_ring_map.as_ptr()
    }

    fn cq_base(&self) -> *mut c_void {
        self.cq_ring_map
            .as_ref()
            .unwrap_or(&self.sq_ring_map)
            .as_ptr()
    }

    fn load_sq_head(&self) -> u32 {
        // SAFETY: Unavoidable raw ring read; `sq_head_off` passed alignment and
        // bounds checks against `self.sq_ring_map`, which stays mapped while `self`
        // is alive, and Acquire synchronizes with kernel SQ consumption.
        unsafe {
            (*self
                .sq_base()
                .byte_add(self.sq_head_off)
                .cast::<AtomicU32>())
            .load(Ordering::Acquire)
        }
    }

    pub(super) fn sq_entries(&self) -> u32 {
        self.sq_entries
    }

    pub(super) fn cq_entries(&self) -> usize {
        self.cq_entries
    }

    pub(super) fn unsubmitted(&self) -> u32 {
        self.unsubmitted
    }

    pub(super) fn has_sq_space(&self) -> bool {
        let head = self.load_sq_head();
        self.sq_tail_local.wrapping_sub(head) < self.sq_entries
    }

    pub(super) fn push_sqe(&mut self, sqe: io_uring_sqe) -> bool {
        if !self.has_sq_space() {
            return false;
        }
        let index = self.sq_tail_local & self.sq_mask;
        let Ok(slot) = usize::try_from(index) else {
            return false;
        };
        let sqes = self.sqes_map.as_ptr().cast::<io_uring_sqe>();
        let sq_base = self.sq_base();
        // SAFETY: Unavoidable raw ring write required by the io_uring SQ ABI.
        // `slot` is masked by `sq_mask = sq_entries - 1`, within both `self.sqes_map`
        // and the SQ array in `self.sq_ring_map`, and `has_sq_space()` verified the
        // kernel has finished reading any prior SQE in this slot.
        unsafe {
            ptr::write(sqes.add(slot), sqe);
            ptr::write(
                sq_base.byte_add(self.sq_array_off).cast::<u32>().add(slot),
                index,
            );
        }
        self.sq_tail_local = self.sq_tail_local.wrapping_add(1);
        self.unsubmitted = self.unsubmitted.saturating_add(1);
        true
    }

    fn publish_sq_tail(&self) {
        // SAFETY: Unavoidable raw ring atomic store required by the io_uring SQ ABI.
        // `sq_tail_off` is alignment-checked within `self.sq_ring_map`; Release
        // publishes all SQE and `sq_array` writes before `io_uring_enter`.
        unsafe {
            (*self
                .sq_base()
                .byte_add(self.sq_tail_off)
                .cast::<AtomicU32>())
            .store(self.sq_tail_local, Ordering::Release);
        }
    }

    pub(super) fn rollback_unconsumed(&mut self) -> (u32, u32) {
        let head = self.load_sq_head();
        let unconsumed = self.sq_tail_local.wrapping_sub(head).min(self.unsubmitted);
        let consumed = self.unsubmitted.saturating_sub(unconsumed);
        if unconsumed > 0 {
            self.sq_tail_local = self.sq_tail_local.wrapping_sub(unconsumed);
            self.publish_sq_tail();
        }
        self.unsubmitted = 0;
        (consumed, unconsumed)
    }

    pub(super) fn submit(&mut self) -> Result<u32, Errno> {
        if self.unsubmitted == 0 {
            return Ok(0);
        }
        self.publish_sq_tail();
        let to_submit = self.unsubmitted;
        // SAFETY: Unavoidable because `io_uring_enter` is the kernel submission
        // syscall. All staged SQEs reference immovable heap allocations and file
        // descriptors retained in `RingState::in_flight` until their CQEs arrive
        // (or leaked on fatal drain abort); `EXT_ARG` and `EXT_ARG_REG` are unset.
        let submitted = retry_eintr(|| unsafe {
            io_uring_enter(&self.ring_fd, to_submit, 0, IoringEnterFlags::empty())
        })?;
        self.unsubmitted = self.unsubmitted.saturating_sub(submitted);
        Ok(submitted)
    }

    pub(super) fn enter_getevents(&mut self, min_complete: u32) -> Result<u32, Errno> {
        if self.unsubmitted > 0 {
            self.publish_sq_tail();
        }
        let to_submit = self.unsubmitted;
        // SAFETY: Unavoidable because `io_uring_enter(GETEVENTS)` is the kernel
        // completion wait/flush syscall. Every in-flight SQE's memory and descriptors
        // stay alive in `in_flight` until reaped; `EXT_ARG` and `EXT_ARG_REG` are unset.
        let submitted = retry_eintr(|| unsafe {
            io_uring_enter(
                &self.ring_fd,
                to_submit,
                min_complete,
                IoringEnterFlags::GETEVENTS,
            )
        })?;
        self.unsubmitted = self.unsubmitted.saturating_sub(submitted);
        Ok(submitted)
    }

    pub(super) fn cq_overflow(&self) -> bool {
        // SAFETY: Unavoidable raw ring flag load; `sq_flags_off` is alignment-checked
        // within `self.sq_ring_map`, which remains mapped for the lifetime of `self`.
        let raw = unsafe {
            (*self
                .sq_base()
                .byte_add(self.sq_flags_off)
                .cast::<AtomicU32>())
            .load(Ordering::Acquire)
        };
        IoringSqFlags::from_bits_truncate(raw).contains(IoringSqFlags::CQ_OVERFLOW)
    }

    pub(super) fn reap_cqes(&mut self, mut on_cqe: impl FnMut(u64, i32)) -> usize {
        let cq_base = self.cq_base();
        // SAFETY: Unavoidable raw CQ tail load required by the io_uring CQ ABI.
        // `cq_tail_off` is alignment-checked within the mapped CQ ring; Acquire
        // ensures all CQE fields written prior to advancing `cq_tail` are visible.
        let tail = unsafe {
            (*cq_base.byte_add(self.cq_tail_off).cast::<AtomicU32>()).load(Ordering::Acquire)
        };
        let mut reaped = 0usize;
        while self.cq_head_local != tail {
            let index = self.cq_head_local & self.cq_mask;
            let Ok(slot) = usize::try_from(index) else {
                break;
            };
            // SAFETY: Unavoidable raw CQE read required by the io_uring CQ ABI.
            // `slot` is masked by `cq_mask = cq_entries - 1`, within the mapped
            // CQ ring, and `cq_head_local != tail` proves the kernel published this
            // CQE and will not reuse it until `cq_head` advances.
            let (user_data, res) = unsafe {
                let cqe = cq_base
                    .byte_add(self.cq_cqes_off)
                    .cast::<io_uring_cqe>()
                    .cast_const()
                    .add(slot);
                ((*cqe).user_data.u64_(), (*cqe).res)
            };
            self.cq_head_local = self.cq_head_local.wrapping_add(1);
            reaped += 1;
            on_cqe(user_data, res);
        }
        if reaped > 0 {
            // SAFETY: Unavoidable raw CQ head store required by the io_uring CQ ABI.
            // `cq_head_off` is alignment-checked within the mapped CQ ring; Release
            // signals to the kernel that all reaped CQE slots are free for reuse.
            unsafe {
                (*cq_base.byte_add(self.cq_head_off).cast::<AtomicU32>())
                    .store(self.cq_head_local, Ordering::Release);
            }
        }
        reaped
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::thread;

    use rustix::io::Errno;
    use rustix::io_uring::io_uring_sqe;

    use super::UringRing;

    fn submit_nop(ring: &mut UringRing) -> Result<(), Errno> {
        let mut sqe = io_uring_sqe::default();
        sqe.user_data.u64_ = 1;
        assert!(ring.push_sqe(sqe));
        assert_eq!(ring.enter_getevents(1)?, 1);
        let mut reaped = 0usize;
        let count = ring.reap_cqes(|user_data, res| {
            assert_eq!(user_data, 1);
            assert_eq!(res, 0);
            reaped += 1;
        });
        assert_eq!(count, 1);
        assert_eq!(reaped, 1);
        Ok(())
    }

    #[test]
    fn independent_rings_register_and_dynamically_update_iowq_limits()
    -> Result<(), Box<dyn std::error::Error>> {
        let initial = [4, 4];
        let (ring0, event_fd0) = UringRing::setup_with_iowq_limits(initial)?;
        let (ring1, event_fd1) = UringRing::setup_with_iowq_limits(initial)?;
        assert!(ring0.iowq_supported());
        assert!(ring1.iowq_supported());

        let barrier = Barrier::new(2);
        let run_ring = |mut ring: UringRing,
                        event_fd: std::os::fd::OwnedFd,
                        elevated: [u32; 2]|
         -> Result<(bool, bool), Errno> {
            submit_nop(&mut ring)?;
            assert_eq!(ring.set_iowq_max_workers([0, 0])?, initial);

            assert_eq!(ring.set_iowq_max_workers(elevated)?, initial);
            let first_leader = barrier.wait().is_leader();
            assert_eq!(ring.set_iowq_max_workers([0, 0])?, elevated);

            assert_eq!(ring.set_iowq_max_workers([1, 1])?, elevated);
            let second_leader = barrier.wait().is_leader();
            assert_eq!(ring.set_iowq_max_workers([0, 0])?, [1, 1]);

            assert_eq!(ring.set_iowq_max_workers(initial)?, [1, 1]);
            assert_eq!(ring.set_iowq_max_workers([0, 0])?, initial);

            drop((ring, event_fd));
            Ok((first_leader, second_leader))
        };

        thread::scope(|scope| {
            let h0 = scope.spawn(|| run_ring(ring0, event_fd0, [2, 3]));
            let h1 = scope.spawn(|| run_ring(ring1, event_fd1, [3, 2]));
            let (first0, second0) = h0.join().map_err(|_| "ring0 thread panicked")??;
            let (first1, second1) = h1.join().map_err(|_| "ring1 thread panicked")??;
            assert!(first0 ^ first1);
            assert!(second0 ^ second1);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }
}

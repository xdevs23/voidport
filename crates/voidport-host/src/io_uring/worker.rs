// SPDX-License-Identifier: AGPL-3.0-only

use std::collections::{HashMap, VecDeque};
use std::ffi::{CString, c_char, c_void};
use std::future;
use std::mem::{self, ManuallyDrop, MaybeUninit};
use std::ops::Range;
use std::os::fd::{FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use rustix::fs::{AtFlags, Mode, OFlags, Statx, StatxFlags};
use rustix::io::Errno;
use rustix::io_uring::{
    IoringAsyncCancelFlags, IoringFsyncFlags, IoringOp, io_uring_ptr, io_uring_sqe,
    io_uring_user_data,
};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use voidport_actor::{FairKey, FairQueue, HealthSnapshot};

use super::SharedFd;
use super::ring::{UringRing, is_iowq_unsupported, log_iowq_unsupported_once};

const CANCEL_USER_DATA: u64 = 0;

struct RawBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

// SAFETY: Unavoidable because raw pointers are `!Send`. `RawBuf` uniquely owns
// a `Vec<u8>` heap allocation, and `Vec<u8>` is `Send`.
unsafe impl Send for RawBuf {}

impl RawBuf {
    fn from_vec(buf: Vec<u8>) -> Self {
        let mut owned = ManuallyDrop::new(buf);
        Self {
            ptr: owned.as_mut_ptr(),
            len: owned.len(),
            cap: owned.capacity(),
        }
    }

    fn slice_mut_ptr(&self, range: &Range<usize>) -> *mut u8 {
        debug_assert!(range.start <= range.end && range.end <= self.len);
        // SAFETY: Unavoidable raw offset into the heap allocation owned by `RawBuf`;
        // `validate_range` verified `range.start <= range.end <= self.len`, so
        // `self.ptr.add(range.start)` stays within the allocated buffer.
        unsafe { self.ptr.add(range.start) }
    }

    fn slice_ptr(&self, range: &Range<usize>) -> *const u8 {
        debug_assert!(range.start <= range.end && range.end <= self.len);
        // SAFETY: Unavoidable raw offset into the heap allocation owned by `RawBuf`;
        // `validate_range` verified `range.start <= range.end <= self.len`.
        unsafe { self.ptr.cast_const().add(range.start) }
    }

    fn into_vec(self) -> Vec<u8> {
        let me = ManuallyDrop::new(self);
        // SAFETY: Unavoidable raw-parts reconstruction so the buffer remains at a
        // stable heap address with no live Rust references while the kernel accesses
        // it. `ptr`, `len`, and `cap` came from `Vec<u8>` in `from_vec`, `ManuallyDrop`
        // prevents double free, and callers invoke `into_vec` only after the CQE arrives
        // or the SQE was confirmed unconsumed by the kernel.
        unsafe { Vec::from_raw_parts(me.ptr, me.len, me.cap) }
    }
}

impl Drop for RawBuf {
    fn drop(&mut self) {
        // SAFETY: Unavoidable cleanup of the `Vec<u8>` raw parts created in `from_vec`.
        // `RingState` and `drain_off_executor` either wait for the matching CQE before
        // dropping `InFlightOp`, confirm the SQE was unconsumed, or call `mem::forget`
        // via `abandon_in_flight` on fatal drain abort so the kernel never touches freed memory.
        unsafe {
            drop(Vec::from_raw_parts(self.ptr, self.len, self.cap));
        }
    }
}

struct RawCString {
    ptr: *mut c_char,
}

// SAFETY: Unavoidable because raw pointers are `!Send`. `RawCString` uniquely
// owns a `CString` allocation, and `CString` is `Send`.
unsafe impl Send for RawCString {}

impl RawCString {
    fn from_cstring(path: CString) -> Self {
        Self {
            ptr: path.into_raw(),
        }
    }

    fn as_ptr(&self) -> *const c_char {
        self.ptr.cast_const()
    }

    fn into_cstring(self) -> CString {
        let me = ManuallyDrop::new(self);
        // SAFETY: Unavoidable raw-pointer reclamation for stable path storage across
        // kernel SQE execution. `ptr` came from `CString::into_raw`, `ManuallyDrop`
        // prevents double free, and the kernel has no live reference to `ptr`.
        unsafe { CString::from_raw(me.ptr) }
    }
}

impl Drop for RawCString {
    fn drop(&mut self) {
        // SAFETY: Unavoidable cleanup of `CString::into_raw`. `RingState` guarantees
        // no kernel SQE still references `ptr` when dropped (or `mem::forget`s it in
        // `abandon_in_flight` on fatal drain failure).
        unsafe {
            drop(CString::from_raw(self.ptr));
        }
    }
}

struct RawStatx {
    ptr: *mut MaybeUninit<Statx>,
}

// SAFETY: Unavoidable because raw pointers are `!Send`. `RawStatx` uniquely owns
// a boxed `MaybeUninit<Statx>`, and `Statx` is `Send`.
unsafe impl Send for RawStatx {}

impl RawStatx {
    fn new() -> Self {
        Self {
            ptr: Box::into_raw(Box::new(MaybeUninit::<Statx>::zeroed())),
        }
    }

    fn as_mut_ptr(&self) -> *mut Statx {
        self.ptr.cast::<Statx>()
    }

    /// # Safety
    ///
    /// The kernel must have successfully populated the `Statx` buffer (`cqe.res == 0`)
    /// and finished all writes to it before calling this method.
    unsafe fn into_init(self) -> Statx {
        let me = ManuallyDrop::new(self);
        // SAFETY: Unavoidable raw-pointer unboxing and `assume_init` after kernel
        // `IORING_OP_STATX` writes. `ptr` came from `Box::into_raw` in `RawStatx::new`,
        // `ManuallyDrop` prevents double free, and the caller verified `cqe.res >= 0`.
        unsafe {
            let boxed = Box::from_raw(me.ptr);
            *boxed.assume_init()
        }
    }
}

impl Drop for RawStatx {
    fn drop(&mut self) {
        // SAFETY: Unavoidable cleanup of `Box::into_raw` from `RawStatx::new`.
        // `RingState` only drops `RawStatx` after the kernel finishes the SQE
        // (or leaks it via `abandon_in_flight` on fatal drain abort).
        unsafe {
            drop(Box::from_raw(self.ptr));
        }
    }
}

pub(super) enum UringMessage {
    Op { fair_key: FairKey, op: UringOp },
    Shutdown,
}

pub(super) enum UringOp {
    Pread {
        fd: SharedFd,
        raw_fd: RawFd,
        offset: u64,
        buf: Vec<u8>,
        range: Range<usize>,
        reply: oneshot::Sender<(Vec<u8>, Result<usize, Errno>)>,
    },
    Pwrite {
        fd: SharedFd,
        raw_fd: RawFd,
        offset: u64,
        buf: Vec<u8>,
        range: Range<usize>,
        reply: oneshot::Sender<(Vec<u8>, Result<usize, Errno>)>,
    },
    Statx {
        dirfd: SharedFd,
        raw_fd: RawFd,
        path: CString,
        flags: AtFlags,
        mask: StatxFlags,
        reply: oneshot::Sender<Result<Statx, Errno>>,
    },
    Openat {
        dirfd: SharedFd,
        raw_fd: RawFd,
        path: CString,
        flags: OFlags,
        mode: Mode,
        reply: oneshot::Sender<Result<OwnedFd, Errno>>,
    },
    Fsync {
        fd: SharedFd,
        raw_fd: RawFd,
        datasync: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Close {
        fd: OwnedFd,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
}

struct InFlightEntry {
    fair_key: FairKey,
    op: InFlightOp,
}

enum InFlightOp {
    Pread {
        fd: SharedFd,
        raw_fd: RawFd,
        offset: u64,
        buf: RawBuf,
        range: Range<usize>,
        reply: oneshot::Sender<(Vec<u8>, Result<usize, Errno>)>,
    },
    Pwrite {
        fd: SharedFd,
        raw_fd: RawFd,
        offset: u64,
        buf: RawBuf,
        range: Range<usize>,
        reply: oneshot::Sender<(Vec<u8>, Result<usize, Errno>)>,
    },
    Statx {
        dirfd: SharedFd,
        raw_fd: RawFd,
        path: RawCString,
        flags: AtFlags,
        mask: StatxFlags,
        out: RawStatx,
        reply: oneshot::Sender<Result<Statx, Errno>>,
    },
    Openat {
        dirfd: SharedFd,
        raw_fd: RawFd,
        path: RawCString,
        flags: OFlags,
        mode: Mode,
        reply: oneshot::Sender<Result<OwnedFd, Errno>>,
    },
    Fsync {
        fd: SharedFd,
        raw_fd: RawFd,
        datasync: bool,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
    Close {
        raw_fd: RawFd,
        reply: oneshot::Sender<Result<(), Errno>>,
    },
}

fn sqe_transfer_len(len: usize) -> u32 {
    let max_i32 = i32::MAX.cast_unsigned();
    match u32::try_from(len) {
        Ok(n) => n.min(max_i32),
        Err(_) => max_i32,
    }
}

fn build_async_cancel_all_sqe() -> io_uring_sqe {
    let mut sqe = io_uring_sqe {
        opcode: IoringOp::AsyncCancel,
        fd: -1,
        user_data: io_uring_user_data::from_u64(CANCEL_USER_DATA),
        ..io_uring_sqe::default()
    };
    sqe.op_flags.cancel_flags = IoringAsyncCancelFlags::ANY | IoringAsyncCancelFlags::ALL;
    sqe
}

fn build_rw_sqe(
    mut sqe: io_uring_sqe,
    opcode: IoringOp,
    raw_fd: RawFd,
    offset: u64,
    addr: *mut c_void,
    len: usize,
) -> io_uring_sqe {
    sqe.opcode = opcode;
    sqe.fd = raw_fd;
    sqe.off_or_addr2.off = offset;
    sqe.addr_or_splice_off_in.addr = io_uring_ptr::new(addr);
    sqe.len.len = sqe_transfer_len(len);
    sqe
}

fn build_statx_sqe(
    mut sqe: io_uring_sqe,
    dirfd: SharedFd,
    raw_fd: RawFd,
    path: CString,
    flags: AtFlags,
    mask: StatxFlags,
    reply: oneshot::Sender<Result<Statx, Errno>>,
) -> (io_uring_sqe, InFlightOp) {
    let raw_path = RawCString::from_cstring(path);
    let out = RawStatx::new();
    sqe.opcode = IoringOp::Statx;
    sqe.fd = raw_fd;
    sqe.addr_or_splice_off_in.addr =
        io_uring_ptr::new(raw_path.as_ptr().cast_mut().cast::<c_void>());
    sqe.len.len = mask.bits();
    sqe.off_or_addr2.addr2 = io_uring_ptr::new(out.as_mut_ptr().cast::<c_void>());
    sqe.op_flags.statx_flags = flags;
    (
        sqe,
        InFlightOp::Statx {
            dirfd,
            raw_fd,
            path: raw_path,
            flags,
            mask,
            out,
            reply,
        },
    )
}

fn build_openat_sqe(
    mut sqe: io_uring_sqe,
    dirfd: SharedFd,
    raw_fd: RawFd,
    path: CString,
    flags: OFlags,
    mode: Mode,
    reply: oneshot::Sender<Result<OwnedFd, Errno>>,
) -> (io_uring_sqe, InFlightOp) {
    let raw_path = RawCString::from_cstring(path);
    sqe.opcode = IoringOp::Openat;
    sqe.fd = raw_fd;
    sqe.addr_or_splice_off_in.addr =
        io_uring_ptr::new(raw_path.as_ptr().cast_mut().cast::<c_void>());
    sqe.len.len = mode.bits();
    sqe.op_flags.open_flags = flags;
    (
        sqe,
        InFlightOp::Openat {
            dirfd,
            raw_fd,
            path: raw_path,
            flags,
            mode,
            reply,
        },
    )
}

fn build_sqe(id: u64, op: UringOp) -> (io_uring_sqe, InFlightOp) {
    let mut sqe = io_uring_sqe {
        user_data: io_uring_user_data::from_u64(id),
        ..io_uring_sqe::default()
    };

    match op {
        UringOp::Pread {
            fd,
            raw_fd,
            offset,
            buf,
            range,
            reply,
        } => {
            let raw_buf = RawBuf::from_vec(buf);
            let addr = raw_buf.slice_mut_ptr(&range).cast::<c_void>();
            let ready = build_rw_sqe(sqe, IoringOp::Read, raw_fd, offset, addr, range.len());
            let inflight = InFlightOp::Pread {
                fd,
                raw_fd,
                offset,
                buf: raw_buf,
                range,
                reply,
            };
            (ready, inflight)
        }
        UringOp::Pwrite {
            fd,
            raw_fd,
            offset,
            buf,
            range,
            reply,
        } => {
            let raw_buf = RawBuf::from_vec(buf);
            let addr = raw_buf.slice_ptr(&range).cast_mut().cast::<c_void>();
            let ready = build_rw_sqe(sqe, IoringOp::Write, raw_fd, offset, addr, range.len());
            let inflight = InFlightOp::Pwrite {
                fd,
                raw_fd,
                offset,
                buf: raw_buf,
                range,
                reply,
            };
            (ready, inflight)
        }
        UringOp::Statx {
            dirfd,
            raw_fd,
            path,
            flags,
            mask,
            reply,
        } => build_statx_sqe(sqe, dirfd, raw_fd, path, flags, mask, reply),
        UringOp::Openat {
            dirfd,
            raw_fd,
            path,
            flags,
            mode,
            reply,
        } => build_openat_sqe(sqe, dirfd, raw_fd, path, flags, mode, reply),
        UringOp::Fsync {
            fd,
            raw_fd,
            datasync,
            reply,
        } => {
            sqe.opcode = IoringOp::Fsync;
            sqe.fd = raw_fd;
            sqe.op_flags.fsync_flags = if datasync {
                IoringFsyncFlags::DATASYNC
            } else {
                IoringFsyncFlags::empty()
            };
            let inflight = InFlightOp::Fsync {
                fd,
                raw_fd,
                datasync,
                reply,
            };
            (sqe, inflight)
        }
        UringOp::Close { fd, reply } => {
            let raw_fd = fd.into_raw_fd();
            sqe.opcode = IoringOp::Close;
            sqe.fd = raw_fd;
            (sqe, InFlightOp::Close { raw_fd, reply })
        }
    }
}

fn send_reply<T>(reply: oneshot::Sender<T>, value: T) {
    if let Err(unsent) = reply.send(value) {
        drop(unsent);
    }
}

fn cqe_errno(res: i32) -> Errno {
    match res.checked_neg() {
        Some(positive) => Errno::from_raw_os_error(positive),
        None => Errno::IO,
    }
}

fn complete_rw(
    vec: Vec<u8>,
    range_len: usize,
    res: i32,
    reply: oneshot::Sender<(Vec<u8>, Result<usize, Errno>)>,
) {
    if res < 0 {
        send_reply(reply, (vec, Err(cqe_errno(res))));
    } else {
        let n = usize::try_from(res).map_or(0, |count| count.min(range_len));
        send_reply(reply, (vec, Ok(n)));
    }
}

fn complete_unit(res: i32, reply: oneshot::Sender<Result<(), Errno>>) {
    if res < 0 {
        send_reply(reply, Err(cqe_errno(res)));
    } else {
        send_reply(reply, Ok(()));
    }
}

fn complete_statx(out: RawStatx, res: i32, reply: oneshot::Sender<Result<Statx, Errno>>) {
    if res < 0 {
        drop(out);
        send_reply(reply, Err(cqe_errno(res)));
    } else {
        // SAFETY: Unavoidable extraction of kernel-written `Statx`; `cqe.res >= 0`
        // confirms `IORING_OP_STATX` completed and initialized `out`.
        let stat = unsafe { out.into_init() };
        send_reply(reply, Ok(stat));
    }
}

fn complete_openat(res: i32, reply: oneshot::Sender<Result<OwnedFd, Errno>>) {
    if res < 0 {
        send_reply(reply, Err(cqe_errno(res)));
    } else {
        // SAFETY: Unavoidable fd ownership adoption from io_uring CQE; `cqe.res >= 0`
        // is a newly opened descriptor returned exclusively by `IORING_OP_OPENAT`.
        let owned = unsafe { OwnedFd::from_raw_fd(res) };
        send_reply(reply, Ok(owned));
    }
}

fn requeue_interrupted_op(entry: InFlightEntry, res: i32, pending: &mut FairQueue<UringOp>) {
    let fair_key = entry.fair_key;
    let requeued = match entry.op {
        InFlightOp::Pread {
            fd,
            raw_fd,
            offset,
            buf,
            range,
            reply,
        } => UringOp::Pread {
            fd,
            raw_fd,
            offset,
            buf: buf.into_vec(),
            range,
            reply,
        },
        InFlightOp::Pwrite {
            fd,
            raw_fd,
            offset,
            buf,
            range,
            reply,
        } => UringOp::Pwrite {
            fd,
            raw_fd,
            offset,
            buf: buf.into_vec(),
            range,
            reply,
        },
        InFlightOp::Statx {
            dirfd,
            raw_fd,
            path,
            flags,
            mask,
            out,
            reply,
        } => {
            drop(out);
            UringOp::Statx {
                dirfd,
                raw_fd,
                path: path.into_cstring(),
                flags,
                mask,
                reply,
            }
        }
        InFlightOp::Openat {
            dirfd,
            raw_fd,
            path,
            flags,
            mode,
            reply,
        } => UringOp::Openat {
            dirfd,
            raw_fd,
            path: path.into_cstring(),
            flags,
            mode,
            reply,
        },
        InFlightOp::Fsync {
            fd,
            raw_fd,
            datasync,
            reply,
        } => UringOp::Fsync {
            fd,
            raw_fd,
            datasync,
            reply,
        },
        InFlightOp::Close { raw_fd: _, reply } => {
            complete_unit(res, reply);
            return;
        }
    };
    if let Err((err, op)) = pending.try_push_front(fair_key, requeued) {
        tracing::warn!(error = %err, "io_uring pending queue allocation failed");
        fail_pending_op(op, Errno::NOMEM);
    }
}

fn complete_op(
    entry: InFlightEntry,
    res: i32,
    allow_retry: bool,
    pending: &mut FairQueue<UringOp>,
) {
    if allow_retry && res < 0 && cqe_errno(res) == Errno::INTR {
        requeue_interrupted_op(entry, res, pending);
        return;
    }

    match entry.op {
        InFlightOp::Pread {
            buf, range, reply, ..
        }
        | InFlightOp::Pwrite {
            buf, range, reply, ..
        } => complete_rw(buf.into_vec(), range.len(), res, reply),
        InFlightOp::Statx { out, reply, .. } => complete_statx(out, res, reply),
        InFlightOp::Openat { reply, .. } => complete_openat(res, reply),
        InFlightOp::Fsync { reply, .. } | InFlightOp::Close { reply, .. } => {
            complete_unit(res, reply);
        }
    }
}

fn fail_pending_op(op: UringOp, err: Errno) {
    match op {
        UringOp::Pread { buf, reply, .. } | UringOp::Pwrite { buf, reply, .. } => {
            send_reply(reply, (buf, Err(err)));
        }
        UringOp::Statx { reply, .. } => send_reply(reply, Err(err)),
        UringOp::Openat { reply, .. } => send_reply(reply, Err(err)),
        UringOp::Fsync { reply, .. } | UringOp::Close { reply, .. } => send_reply(reply, Err(err)),
    }
}

fn fail_unsubmitted_op(op: InFlightOp, err: Errno) {
    match op {
        InFlightOp::Pread { buf, reply, .. } | InFlightOp::Pwrite { buf, reply, .. } => {
            send_reply(reply, (buf.into_vec(), Err(err)));
        }
        InFlightOp::Statx { reply, .. } => send_reply(reply, Err(err)),
        InFlightOp::Openat { reply, .. } => send_reply(reply, Err(err)),
        InFlightOp::Fsync { reply, .. } => send_reply(reply, Err(err)),
        InFlightOp::Close { raw_fd, reply } => {
            // SAFETY: Unavoidable cleanup of an unconsumed `IORING_OP_CLOSE` SQE;
            // `rollback_unconsumed` confirmed the kernel never accepted this SQE,
            // so `raw_fd` is still owned exclusively by userspace and must be closed once.
            unsafe {
                drop(OwnedFd::from_raw_fd(raw_fd));
            }
            send_reply(reply, Err(err));
        }
    }
}

fn abandon_in_flight(in_flight: HashMap<u64, InFlightEntry>) {
    for (_, entry) in in_flight {
        match entry.op {
            InFlightOp::Pread { fd, buf, reply, .. }
            | InFlightOp::Pwrite { fd, buf, reply, .. } => {
                send_reply(reply, (Vec::new(), Err(Errno::CANCELED)));
                mem::forget(buf);
                mem::forget(fd);
            }
            InFlightOp::Statx {
                dirfd,
                path,
                out,
                reply,
                ..
            } => {
                send_reply(reply, Err(Errno::CANCELED));
                mem::forget(path);
                mem::forget(out);
                mem::forget(dirfd);
            }
            InFlightOp::Openat {
                dirfd, path, reply, ..
            } => {
                send_reply(reply, Err(Errno::CANCELED));
                mem::forget(path);
                mem::forget(dirfd);
            }
            InFlightOp::Fsync { fd, reply, .. } => {
                send_reply(reply, Err(Errno::CANCELED));
                mem::forget(fd);
            }
            InFlightOp::Close { raw_fd: _, reply } => {
                send_reply(reply, Err(Errno::CANCELED));
            }
        }
    }
}

fn reap_map(
    ring: &mut UringRing,
    in_flight: &mut HashMap<u64, InFlightEntry>,
    pending: &mut FairQueue<UringOp>,
    allow_retry: bool,
) -> usize {
    let mut total = 0usize;
    let mut flushed_overflow = false;
    loop {
        let count = ring.reap_cqes(|user_data, res| {
            if let Some(entry) = in_flight.remove(&user_data) {
                complete_op(entry, res, allow_retry, pending);
            }
        });
        total += count;
        if count > 0 {
            flushed_overflow = false;
            continue;
        }
        if !flushed_overflow && ring.cq_overflow() {
            flushed_overflow = true;
            if let Err(err) = ring.enter_getevents(0) {
                tracing::error!(error = %err, "io_uring_enter cq overflow flush failed");
                break;
            }
            continue;
        }
        break;
    }
    total
}

fn drain_off_executor(mut ring: UringRing, mut in_flight: HashMap<u64, InFlightEntry>) {
    let mut empty_pending = FairQueue::new();
    if !in_flight.is_empty() && ring.has_sq_space() {
        let pushed = ring.push_sqe(build_async_cancel_all_sqe());
        debug_assert!(pushed);
    }

    while !in_flight.is_empty() {
        let reaped = reap_map(&mut ring, &mut in_flight, &mut empty_pending, false);
        if in_flight.is_empty() {
            break;
        }
        if reaped > 0 && ring.unsubmitted() == 0 {
            continue;
        }
        match ring.enter_getevents(1) {
            Ok(submitted) => {
                debug_assert!(submitted <= ring.sq_entries());
            }
            Err(Errno::AGAIN | Errno::BUSY) => {
                let more = reap_map(&mut ring, &mut in_flight, &mut empty_pending, false);
                if more == 0 {
                    thread::yield_now();
                }
            }
            Err(err) => {
                tracing::error!(error = %err, "io_uring_enter off-executor drain failed");
                break;
            }
        }
    }

    if !in_flight.is_empty() {
        tracing::error!(
            leaked_ops = in_flight.len(),
            "abandoning undrained io_uring buffers to prevent kernel UAF"
        );
        abandon_in_flight(in_flight);
    }
}

struct DrainPayload(Option<(UringRing, HashMap<u64, InFlightEntry>)>);

impl DrainPayload {
    fn run(mut self) {
        if let Some((ring, in_flight)) = self.0.take() {
            drain_off_executor(ring, in_flight);
        }
    }
}

impl Drop for DrainPayload {
    fn drop(&mut self) {
        if let Some((ring, in_flight)) = self.0.take() {
            abandon_in_flight(in_flight);
            drop(ring);
        }
    }
}

struct RingState {
    in_flight: HashMap<u64, InFlightEntry>,
    pending: FairQueue<UringOp>,
    staged_ids: VecDeque<u64>,
    next_id: u64,
    ring: Option<UringRing>,
}

impl RingState {
    fn new(ring: UringRing) -> Self {
        Self {
            in_flight: HashMap::new(),
            pending: FairQueue::new(),
            staged_ids: VecDeque::new(),
            next_id: 1,
            ring: Some(ring),
        }
    }

    fn enqueue_pending(&mut self, fair_key: FairKey, op: UringOp) {
        if let Err((err, op)) = self.pending.try_push(fair_key, op) {
            tracing::warn!(error = %err, "io_uring pending queue allocation failed");
            fail_pending_op(op, Errno::NOMEM);
        }
    }

    fn alloc_id(&mut self) -> u64 {
        loop {
            let candidate = self.next_id;
            self.next_id = self.next_id.wrapping_add(1);
            if candidate != CANCEL_USER_DATA && !self.in_flight.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    fn cancel_pending(&mut self) {
        while let Some(op) = self.pending.pop_front() {
            fail_pending_op(op, Errno::CANCELED);
        }
    }

    fn stage_async_cancel_all(&mut self) {
        let Some(ring) = self.ring.as_mut() else {
            return;
        };
        if !self.in_flight.is_empty() && ring.has_sq_space() {
            let pushed = ring.push_sqe(build_async_cancel_all_sqe());
            debug_assert!(pushed);
            self.staged_ids.push_back(CANCEL_USER_DATA);
        }
    }

    fn stage_pending(&mut self) {
        while !self.pending.is_empty() {
            let can_stage = self.ring.as_ref().is_some_and(|ring| {
                ring.has_sq_space() && self.in_flight.len() < ring.cq_entries()
            });
            if !can_stage {
                break;
            }
            let Some((fair_key, op)) = self.pending.pop_front_with_key() else {
                break;
            };
            let id = self.alloc_id();
            let (sqe, inflight) = build_sqe(id, op);
            let Some(ring) = self.ring.as_mut() else {
                fail_unsubmitted_op(inflight, Errno::CANCELED);
                break;
            };
            let pushed = ring.push_sqe(sqe);
            debug_assert!(pushed);
            let replaced = self.in_flight.insert(
                id,
                InFlightEntry {
                    fair_key,
                    op: inflight,
                },
            );
            debug_assert!(replaced.is_none());
            self.staged_ids.push_back(id);
        }
    }

    fn reap_completed(&mut self, allow_retry: bool) -> usize {
        let Some(ring) = self.ring.as_mut() else {
            return 0;
        };
        reap_map(ring, &mut self.in_flight, &mut self.pending, allow_retry)
    }

    fn reap_all(&mut self, allow_retry: bool) {
        let reaped = self.reap_completed(allow_retry);
        if reaped > 0 {
            tracing::trace!(reaped, "io_uring reaped completions");
        }
    }

    fn fail_unsubmitted_batch(&mut self, err: Errno) {
        let Some(ring) = self.ring.as_mut() else {
            return;
        };
        let (consumed, unconsumed) = ring.rollback_unconsumed();
        for _ in 0..consumed {
            let kept = self.staged_ids.pop_front();
            debug_assert!(kept.is_some());
        }
        for _ in 0..unconsumed {
            if let Some(id) = self.staged_ids.pop_front()
                && id != CANCEL_USER_DATA
                && let Some(entry) = self.in_flight.remove(&id)
            {
                fail_unsubmitted_op(entry.op, err);
            }
        }
        self.staged_ids.clear();
    }

    fn flush_and_reap(&mut self, allow_retry: bool) -> bool {
        loop {
            self.stage_pending();
            let unsubmitted = self.ring.as_ref().map_or(0, UringRing::unsubmitted);
            if unsubmitted > 0 {
                let submit_res = match self.ring.as_mut() {
                    Some(ring) => ring.submit(),
                    None => return false,
                };
                match submit_res {
                    Ok(submitted) => {
                        for _ in 0..submitted {
                            let popped = self.staged_ids.pop_front();
                            debug_assert!(popped.is_some());
                        }
                    }
                    Err(Errno::BUSY | Errno::AGAIN) => {
                        let reaped = self.reap_completed(allow_retry);
                        if reaped == 0 {
                            return true;
                        }
                        continue;
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "io_uring_enter submit failed");
                        self.fail_unsubmitted_batch(err);
                        return false;
                    }
                }
            }
            let reaped = self.reap_completed(allow_retry);
            let can_stage_more = !self.pending.is_empty()
                && self.ring.as_ref().is_some_and(|ring| {
                    ring.has_sq_space() && self.in_flight.len() < ring.cq_entries()
                });
            if reaped == 0 && !can_stage_more {
                return self.ring.as_ref().is_some_and(|r| r.unsubmitted() > 0);
            }
        }
    }
}

impl Drop for RingState {
    fn drop(&mut self) {
        self.cancel_pending();
        if self.in_flight.is_empty() {
            return;
        }
        let in_flight = mem::take(&mut self.in_flight);
        let Some(ring) = self.ring.take() else {
            abandon_in_flight(in_flight);
            return;
        };
        let payload = DrainPayload(Some((ring, in_flight)));
        let spawned = thread::Builder::new()
            .name("voidport-uring-drain".to_owned())
            .spawn(move || payload.run());
        if let Err(err) = spawned {
            tracing::error!(
                error = %err,
                "failed to spawn off-executor io_uring drain thread; abandoned buffers"
            );
        }
    }
}

fn drain_eventfd(guard: &mut AsyncFdReadyGuard<'_, OwnedFd>) {
    let mut buf = [0u8; mem::size_of::<u64>()];
    loop {
        match rustix::io::read(guard.get_inner(), &mut buf) {
            Ok(_) | Err(Errno::INTR) => {}
            Err(Errno::AGAIN) => {
                guard.clear_ready();
                return;
            }
            Err(err) => {
                tracing::error!(error = %err, "io_uring eventfd read failed");
                guard.clear_ready();
                return;
            }
        }
    }
}

pub(super) struct ShardExitGuard {
    remaining: Arc<AtomicUsize>,
    all_stopped: Arc<Notify>,
}

impl ShardExitGuard {
    pub(super) fn new(remaining: Arc<AtomicUsize>, all_stopped: Arc<Notify>) -> Self {
        Self {
            remaining,
            all_stopped,
        }
    }
}

impl Drop for ShardExitGuard {
    fn drop(&mut self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.all_stopped.notify_waiters();
        }
    }
}

struct IowqLimitWatcher {
    rx: Option<watch::Receiver<HealthSnapshot>>,
    last_workers: [u32; 2],
}

impl IowqLimitWatcher {
    fn new(rx: Option<watch::Receiver<HealthSnapshot>>, initial_workers: [u32; 2]) -> Self {
        Self {
            rx,
            last_workers: initial_workers,
        }
    }

    fn is_active(&self) -> bool {
        self.rx.is_some()
    }

    async fn next_snapshot(&mut self) -> Option<HealthSnapshot> {
        match self.rx.as_mut() {
            Some(rx) => match rx.changed().await {
                Ok(()) => Some(*rx.borrow_and_update()),
                Err(_) => None,
            },
            None => future::pending().await,
        }
    }

    fn apply_snapshot(&mut self, ring: &UringRing, snapshot: Option<HealthSnapshot>) {
        let Some(snapshot) = snapshot else {
            self.rx = None;
            return;
        };
        let next = snapshot.io_wq_max_workers();
        if next == self.last_workers {
            return;
        }
        match ring.set_iowq_max_workers(next) {
            Ok(previous) => {
                tracing::trace!(
                    previous_bounded = previous[0],
                    previous_unbound = previous[1],
                    bounded = next[0],
                    unbound = next[1],
                    "updated io_uring io-wq max workers"
                );
                self.last_workers = next;
            }
            Err(err) if is_iowq_unsupported(err) => {
                log_iowq_unsupported_once(err);
                self.rx = None;
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    bounded = next[0],
                    unbound = next[1],
                    "failed to update io_uring io-wq worker limit"
                );
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DrainOutcome {
    Empty,
    BatchLimitReached,
    Shutdown,
}

fn drain_incoming(
    rx: &mut mpsc::UnboundedReceiver<UringMessage>,
    state: &mut RingState,
) -> DrainOutcome {
    let max_batch = state.ring.as_ref().map_or(1, UringRing::cq_entries);
    let mut drained = 0usize;
    while drained < max_batch {
        match rx.try_recv() {
            Ok(UringMessage::Op { fair_key, op }) => {
                state.enqueue_pending(fair_key, op);
                drained += 1;
            }
            Ok(UringMessage::Shutdown) => {
                rx.close();
                return DrainOutcome::Shutdown;
            }
            Err(_) => return DrainOutcome::Empty,
        }
    }
    DrainOutcome::BatchLimitReached
}

pub(super) async fn ring_task(
    ring: UringRing,
    event_fd: AsyncFd<OwnedFd>,
    mut rx: mpsc::UnboundedReceiver<UringMessage>,
    exit_guard: ShardExitGuard,
    health_rx: Option<watch::Receiver<HealthSnapshot>>,
    initial_iowq_workers: [u32; 2],
) {
    let mut state = RingState::new(ring);
    let mut iowq_watcher = IowqLimitWatcher::new(health_rx, initial_iowq_workers);
    let mut explicit_shutdown = false;
    let mut needs_retry = false;

    loop {
        tokio::select! {
            biased;
            maybe_snapshot = iowq_watcher.next_snapshot(),
                if iowq_watcher.is_active() && state.ring.is_some() =>
            {
                if let Some(ring) = state.ring.as_ref() {
                    iowq_watcher.apply_snapshot(ring, maybe_snapshot);
                }
            }
            readable = event_fd.readable(), if !state.in_flight.is_empty() => {
                match readable {
                    Ok(mut guard) => {
                        drain_eventfd(&mut guard);
                        state.reap_all(true);
                        let drain = drain_incoming(&mut rx, &mut state);
                        explicit_shutdown = drain == DrainOutcome::Shutdown;
                        needs_retry = state.flush_and_reap(!explicit_shutdown)
                            || drain == DrainOutcome::BatchLimitReached;
                        if explicit_shutdown {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::error!(error = %err, "io_uring eventfd readable failed");
                        break;
                    }
                }
            }
            maybe_msg = rx.recv() => {
                match maybe_msg {
                    Some(UringMessage::Shutdown) => {
                        rx.close();
                        explicit_shutdown = true;
                        break;
                    }
                    Some(UringMessage::Op { fair_key, op }) => {
                        state.enqueue_pending(fair_key, op);
                        let drain = drain_incoming(&mut rx, &mut state);
                        explicit_shutdown = drain == DrainOutcome::Shutdown;
                        needs_retry = state.flush_and_reap(!explicit_shutdown)
                            || drain == DrainOutcome::BatchLimitReached;
                        if explicit_shutdown {
                            break;
                        }
                    }
                    None => break,
                }
            }
            () = tokio::task::yield_now(), if needs_retry => {
                let drain = drain_incoming(&mut rx, &mut state);
                explicit_shutdown = drain == DrainOutcome::Shutdown;
                needs_retry = state.flush_and_reap(!explicit_shutdown)
                    || drain == DrainOutcome::BatchLimitReached;
                if explicit_shutdown {
                    break;
                }
            }
        }
    }

    if explicit_shutdown {
        state.cancel_pending();
        state.stage_async_cancel_all();
    }

    while !state.pending.is_empty() || !state.in_flight.is_empty() {
        let retry = state.flush_and_reap(!explicit_shutdown);
        if state.pending.is_empty() && state.in_flight.is_empty() {
            break;
        }
        if retry {
            tokio::task::yield_now().await;
            continue;
        }
        match event_fd.readable().await {
            Ok(mut guard) => {
                drain_eventfd(&mut guard);
                state.reap_all(!explicit_shutdown);
            }
            Err(err) => {
                tracing::error!(error = %err, "io_uring eventfd shutdown wait failed");
                break;
            }
        }
    }

    drop(state);
    drop(event_fd);
    drop(exit_guard);
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::sync::Arc;

    use rustix::io::Errno;
    use tokio::sync::{mpsc, oneshot};
    use voidport_actor::FairKey;

    use super::{
        DrainOutcome, InFlightEntry, InFlightOp, RingState, SharedFd, UringMessage, UringOp,
        UringRing, complete_op, drain_incoming,
    };

    fn make_fsync_op(
        fd: &SharedFd,
        raw_fd: RawFd,
    ) -> (UringOp, oneshot::Receiver<Result<(), Errno>>) {
        let (reply, rx) = oneshot::channel();
        let op = UringOp::Fsync {
            fd: Arc::clone(fd),
            raw_fd,
            datasync: true,
            reply,
        };
        (op, rx)
    }

    #[test]
    fn ring_state_stages_pending_round_robin_and_preserves_key_on_eintr_requeue()
    -> Result<(), Box<dyn std::error::Error>> {
        let (ring, event_fd) = UringRing::setup_with_iowq_limits([1, 1])?;
        let sq_entries = usize::try_from(ring.sq_entries())?;
        let mut state = RingState::new(ring);

        let (read_end, write_end) = UnixStream::pair()?;
        let owned = OwnedFd::from(read_end);
        let raw_fd = owned.as_raw_fd();
        let fd: SharedFd = Arc::new(owned);

        let flood_count = sq_entries * 2;
        let mut receivers = Vec::with_capacity(flood_count + 2);
        for _ in 0..flood_count {
            let (op, rx) = make_fsync_op(&fd, raw_fd);
            state.enqueue_pending(FairKey::Session(1), op);
            receivers.push(rx);
        }
        for _ in 0..2 {
            let (op, rx) = make_fsync_op(&fd, raw_fd);
            state.enqueue_pending(FairKey::Session(2), op);
            receivers.push(rx);
        }

        state.stage_pending();
        assert_eq!(state.staged_ids.len(), sq_entries);

        let staged_keys: Vec<FairKey> = state
            .staged_ids
            .iter()
            .filter_map(|id| state.in_flight.get(id).map(|entry| entry.fair_key))
            .collect();
        assert_eq!(
            &staged_keys[..4],
            &[
                FairKey::Session(1),
                FairKey::Session(2),
                FairKey::Session(1),
                FairKey::Session(2),
            ]
        );

        let (eintr_s1_reply, mut eintr_s1_rx) = oneshot::channel();
        let interrupted_s1 = InFlightEntry {
            fair_key: FairKey::Session(1),
            op: InFlightOp::Fsync {
                fd: Arc::clone(&fd),
                raw_fd,
                datasync: true,
                reply: eintr_s1_reply,
            },
        };
        complete_op(interrupted_s1, -libc::EINTR, true, &mut state.pending);
        assert!(eintr_s1_rx.try_recv().is_err());

        let (eintr_reply, mut eintr_rx) = oneshot::channel();
        let interrupted = InFlightEntry {
            fair_key: FairKey::Session(7),
            op: InFlightOp::Fsync {
                fd: Arc::clone(&fd),
                raw_fd,
                datasync: true,
                reply: eintr_reply,
            },
        };
        complete_op(interrupted, -libc::EINTR, true, &mut state.pending);
        assert!(eintr_rx.try_recv().is_err());

        let (first_key, first_op) = state
            .pending
            .pop_front_with_key()
            .ok_or("expected requeued key 7 op")?;
        assert_eq!(first_key, FairKey::Session(7));
        super::fail_pending_op(first_op, Errno::CANCELED);
        assert_eq!(eintr_rx.try_recv(), Ok(Err(Errno::CANCELED)));

        let (second_key, second_op) = state
            .pending
            .pop_front_with_key()
            .ok_or("expected requeued key 1 op ahead of queued key 1 ops")?;
        assert_eq!(second_key, FairKey::Session(1));
        assert!(eintr_s1_rx.try_recv().is_err());
        super::fail_pending_op(second_op, Errno::CANCELED);
        assert_eq!(eintr_s1_rx.try_recv(), Ok(Err(Errno::CANCELED)));
        assert!(!state.pending.is_empty());

        while let Some((key, op)) = state.pending.pop_front_with_key() {
            assert_eq!(key, FairKey::Session(1));
            super::fail_pending_op(op, Errno::CANCELED);
        }

        state.fail_unsubmitted_batch(Errno::CANCELED);
        assert!(state.in_flight.is_empty());
        assert!(state.pending.is_empty());

        for mut rx in receivers {
            assert_eq!(rx.try_recv(), Ok(Err(Errno::CANCELED)));
        }

        drop(state);
        drop(event_fd);
        drop(write_end);
        Ok(())
    }

    #[test]
    fn drain_incoming_caps_batch_at_cq_entries() -> Result<(), Box<dyn std::error::Error>> {
        let (ring, event_fd) = UringRing::setup_with_iowq_limits([1, 1])?;
        let cq_entries = ring.cq_entries();
        let mut state = RingState::new(ring);

        let (read_end, write_end) = UnixStream::pair()?;
        let owned = OwnedFd::from(read_end);
        let raw_fd = owned.as_raw_fd();
        let fd: SharedFd = Arc::new(owned);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let overflow = 3usize;
        let mut receivers = Vec::with_capacity(cq_entries + overflow);
        for _ in 0..(cq_entries + overflow) {
            let (op, reply_rx) = make_fsync_op(&fd, raw_fd);
            tx.send(UringMessage::Op {
                fair_key: FairKey::Session(1),
                op,
            })?;
            receivers.push(reply_rx);
        }

        assert_eq!(
            drain_incoming(&mut rx, &mut state),
            DrainOutcome::BatchLimitReached
        );
        assert_eq!(state.pending.len(), cq_entries);

        assert_eq!(drain_incoming(&mut rx, &mut state), DrainOutcome::Empty);
        assert_eq!(state.pending.len(), cq_entries + overflow);

        tx.send(UringMessage::Shutdown)?;
        assert_eq!(drain_incoming(&mut rx, &mut state), DrainOutcome::Shutdown);

        state.cancel_pending();
        for mut reply_rx in receivers {
            assert_eq!(reply_rx.try_recv(), Ok(Err(Errno::CANCELED)));
        }

        drop(state);
        drop(event_fd);
        drop(write_end);
        Ok(())
    }
}

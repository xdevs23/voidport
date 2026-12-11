// SPDX-License-Identifier: AGPL-3.0-only

use std::io::IoSlice;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustix::io::{Errno, ReadWriteFlags};
use thiserror::Error;
use tokio::sync::mpsc;
use virtio_queue::DescriptorChain;
use vm_memory::{Bytes as _, GuestMemoryBackend as _, GuestMemoryMmap, VolatileSlice};
use voidport_actor::{OomError, try_reserve_vec, try_vec_with_capacity};

pub use super::memory::{AccessGate, AccessGuard, Areas, Mapped, MappedWriter};
use crate::wire::{FileOffset, WRITE_CALL_PIECES};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Unreached {
    #[error("virtqueue has stopped")]
    Stopped,
    #[error("descriptor chain references memory outside guest memory")]
    Outside,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    Host(Errno),
    Guest(Unreached),
}

impl From<Errno> for Failed {
    fn from(errno: Errno) -> Self {
        Self::Host(errno)
    }
}

enum Vector<G> {
    Empty,
    One(G, libc::iovec),
    Many(Vec<G>, Vec<libc::iovec>),
}

impl<G> Vector<G> {
    fn as_slice(&self) -> &[libc::iovec] {
        match self {
            Self::Empty => &[],
            Self::One(_, iovec) => std::slice::from_ref(iovec),
            Self::Many(_, iovecs) => iovecs,
        }
    }

    fn len(&self) -> usize {
        self.as_slice().iter().map(|iovec| iovec.iov_len).sum()
    }

    fn count(&self) -> Result<libc::c_int, Failed> {
        libc::c_int::try_from(self.as_slice().len()).map_err(|_| Failed::Host(Errno::INVAL))
    }

    fn push(&mut self, ptr: G, iov: libc::iovec, hint: usize) -> Result<(), OomError> {
        let cap = hint.clamp(2, WRITE_CALL_PIECES);
        match std::mem::replace(self, Self::Empty) {
            Self::Empty => *self = Self::One(ptr, iov),
            Self::One(p0, i0) => {
                let mut ps = try_vec_with_capacity(cap)?;
                let mut is = try_vec_with_capacity(cap)?;
                ps.extend([p0, ptr]);
                is.extend([i0, iov]);
                *self = Self::Many(ps, is);
            }
            Self::Many(mut ps, mut is) => {
                try_reserve_vec(&mut ps, 1)?;
                try_reserve_vec(&mut is, 1)?;
                ps.push(ptr);
                is.push(iov);
                *self = Self::Many(ps, is);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ChainFinish {
    pub(crate) head: u16,
    pub(crate) written: u32,
}

#[derive(Debug)]
pub(crate) struct ChainShared {
    pub(crate) gate: Arc<AccessGate>,
    pub(crate) finish_tx: mpsc::UnboundedSender<ChainFinish>,
    pub(crate) mapped: Mapped,
    pub(crate) ring_size: u16,
}

#[derive(Debug)]
pub struct Chain {
    shared: Arc<ChainShared>,
    head: u16,
    readable: Areas,
    writable: Areas,
    written: AtomicUsize,
    kept: AtomicBool,
}

impl Chain {
    pub(crate) fn new(
        shared: Arc<ChainShared>,
        chain: DescriptorChain<Arc<GuestMemoryMmap>>,
    ) -> Option<Self> {
        let head = chain.head_index();
        let mut out = Self {
            shared,
            head,
            readable: Areas::default(),
            writable: Areas::default(),
            written: AtomicUsize::new(0),
            kept: AtomicBool::new(false),
        };
        for descriptor in chain {
            let part = if descriptor.is_write_only() {
                &mut out.writable
            } else {
                &mut out.readable
            };
            if part
                .push(descriptor.addr(), descriptor.len() as usize)
                .is_err()
            {
                return None;
            }
        }
        Some(out)
    }

    #[must_use]
    pub fn ring_size(&self) -> u16 {
        self.shared.ring_size
    }

    #[must_use]
    pub const fn readable(&self) -> &Areas {
        &self.readable
    }

    #[must_use]
    pub const fn writable(&self) -> &Areas {
        &self.writable
    }

    #[must_use]
    pub fn accessible(&self) -> bool {
        let memory = self.shared.mapped.get();
        self.readable
            .as_slice()
            .iter()
            .chain(self.writable.as_slice())
            .all(|area| memory.check_range(area.start, area.len))
    }

    #[must_use]
    pub fn fits_one_call(&self, areas: &Areas, start: usize, len: usize) -> bool {
        let memory = self.shared.mapped.get();
        let slices: usize = areas
            .iter_range(start, len)
            .map(|area| memory.get_slices(area.start, area.len).count())
            .sum();
        slices <= WRITE_CALL_PIECES
    }

    pub fn keep(&self) {
        self.kept.store(true, Ordering::Release);
    }

    fn add_written(&self, count: usize) {
        if count > 0 {
            let prev = self.written.fetch_add(count, Ordering::AcqRel);
            debug_assert!(prev.checked_add(count).is_some());
        }
    }

    fn enter(&self) -> Result<(AccessGuard, Arc<GuestMemoryMmap>), Unreached> {
        let guard = self.shared.gate.try_enter().ok_or(Unreached::Stopped)?;
        Ok((guard, self.shared.mapped.get()))
    }

    pub fn copy_out_at(
        &self,
        areas: &Areas,
        start: usize,
        into: &mut [u8],
    ) -> Result<(), Unreached> {
        let (guard, memory) = self.enter()?;
        let mut at = 0usize;
        for area in areas.iter_range(start, into.len()) {
            memory
                .read_slice(&mut into[at..at + area.len], area.start)
                .map_err(|_| Unreached::Outside)?;
            at += area.len;
        }
        drop(guard);
        (at == into.len()).then_some(()).ok_or(Unreached::Outside)
    }

    pub fn copy_in_slices(
        &self,
        areas: &Areas,
        start: usize,
        parts: &[IoSlice<'_>],
    ) -> Result<usize, Unreached> {
        let (guard, memory) = self.enter()?;
        let (mut at, mut total) = (start, 0usize);
        let res = parts.iter().try_for_each(|part| {
            let bytes: &[u8] = part;
            let mut copied = 0usize;
            for area in areas.iter_range(at, bytes.len()) {
                memory
                    .write_slice(&bytes[copied..copied + area.len], area.start)
                    .map_err(|_| Unreached::Outside)?;
                copied += area.len;
                total += area.len;
            }
            if copied != bytes.len() {
                return Err(Unreached::Outside);
            }
            at += copied;
            Ok(())
        });
        drop(guard);
        self.add_written(total);
        res.map(|()| at)
    }

    fn vector<G>(
        memory: &GuestMemoryMmap,
        areas: &Areas,
        start: usize,
        len: usize,
        map: impl Fn(&VolatileSlice<'_, ()>) -> (G, libc::iovec),
    ) -> Result<Vector<G>, Failed> {
        let mut vector = Vector::Empty;
        let hint = areas.as_slice().len();
        for area in areas.iter_range(start, len) {
            for slice in memory.get_slices(area.start, area.len) {
                if vector.as_slice().len() == WRITE_CALL_PIECES {
                    return Ok(vector);
                }
                let (pointer, iovec) = map(&slice.map_err(|_| Failed::Guest(Unreached::Outside))?);
                vector
                    .push(pointer, iovec, hint)
                    .map_err(|_| Failed::Host(Errno::NOMEM))?;
            }
        }
        Ok(vector)
    }

    fn finish_io(ret: isize, total: usize) -> Result<(usize, usize), Failed> {
        if ret < 0 {
            return Err(Failed::Host(last_errno()));
        }
        Ok((
            usize::try_from(ret).map_err(|_| Failed::Host(Errno::IO))?,
            total,
        ))
    }

    pub fn read_file(
        &self,
        fd: BorrowedFd<'_>,
        offset: FileOffset,
        areas: &Areas,
        start: usize,
        len: usize,
    ) -> Result<(usize, usize), Failed> {
        let (guard, memory) = self.enter().map_err(Failed::Guest)?;
        let vector = Self::vector(&memory, areas, start, len, |slice| {
            let p = slice.ptr_guard_mut();
            let iov = libc::iovec {
                iov_base: p.as_ptr().cast(),
                iov_len: p.len(),
            };
            (p, iov)
        })?;
        let count = vector.count()?;
        // SAFETY: Guest RAM is concurrently mutable by the peer, so forming a Rust
        // `&mut [u8]` slice over it would violate Rust aliasing rules; passing raw
        // `VolatileSlice` pointers directly to `preadv(2)` avoids creating Rust
        // references. `fd` is valid for `BorrowedFd`, `memory` and the `PtrGuard`
        // entries in `vector` keep every slice mapped across the syscall, and
        // `count` equals `vector.as_slice().len()`.
        let ret = unsafe {
            libc::preadv(
                fd.as_raw_fd(),
                vector.as_slice().as_ptr(),
                count,
                offset.as_off_t(),
            )
        };
        let (asked, res) = (vector.len(), Self::finish_io(ret, vector.len()));
        drop((vector, memory, guard));
        let (read, _) = res?;
        self.add_written(read);
        Ok((read, asked))
    }

    pub fn write_file(
        &self,
        fd: BorrowedFd<'_>,
        offset: FileOffset,
        areas: &Areas,
        start: usize,
        len: usize,
        flags: ReadWriteFlags,
    ) -> Result<(usize, usize), Failed> {
        let (guard, memory) = self.enter().map_err(Failed::Guest)?;
        let vector = Self::vector(&memory, areas, start, len, |slice| {
            let p = slice.ptr_guard();
            let iov = libc::iovec {
                iov_base: p.as_ptr().cast_mut().cast(),
                iov_len: p.len(),
            };
            (p, iov)
        })?;
        let count = vector.count()?;
        let raw_flags =
            libc::c_int::try_from(flags.bits()).map_err(|_| Failed::Host(Errno::INVAL))?;
        // SAFETY: Guest RAM is concurrently mutable by the peer, so forming a Rust
        // `&[u8]` slice over it would risk a data race under Rust aliasing rules;
        // passing raw `VolatileSlice` pointers directly to `pwritev2(2)` avoids
        // creating Rust references. `fd` is valid for `BorrowedFd`, `memory` and the
        // `PtrGuard` entries in `vector` keep every slice mapped across the syscall,
        // `count` equals `vector.as_slice().len()`, and `pwritev2` only reads from the
        // iovecs.
        let ret = unsafe {
            libc::pwritev2(
                fd.as_raw_fd(),
                vector.as_slice().as_ptr(),
                count,
                offset.as_off_t(),
                raw_flags,
            )
        };
        let res = Self::finish_io(ret, vector.len());
        drop((vector, memory, guard));
        res
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        if self.shared.gate.is_closed() {
            return;
        }
        let written = if self.kept.load(Ordering::Acquire) {
            let count = self.written.load(Ordering::Acquire);
            u32::try_from(count).unwrap_or(u32::MAX)
        } else {
            0
        };
        if self
            .shared
            .finish_tx
            .send(ChainFinish {
                head: self.head,
                written,
            })
            .is_err()
        {
            tracing::trace!(head = self.head, "ring stopped before chain finished");
        }
    }
}

fn last_errno() -> Errno {
    Errno::from_raw_os_error(
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO),
    )
}

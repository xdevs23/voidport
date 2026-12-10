// SPDX-License-Identifier: AGPL-3.0-only

use std::ops::Range;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rustix::io::{Errno, ReadWriteFlags};
use thiserror::Error;
use tokio::sync::mpsc;
use virtio_queue::DescriptorChain;
use vm_memory::{
    Bytes as _, GuestMemoryBackend as _, GuestMemoryMmap, GuestMemoryResult, VolatileSlice,
};

pub use super::memory::{AccessGate, Area, Areas, Mapped, MappedWriter};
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

struct Vector<G> {
    _pointers: Vec<G>,
    iovecs: Vec<libc::iovec>,
}

impl<G> Vector<G> {
    fn len(&self) -> usize {
        self.iovecs.iter().map(|iovec| iovec.iov_len).sum()
    }

    fn count(&self) -> Result<libc::c_int, Failed> {
        libc::c_int::try_from(self.iovecs.len()).map_err(|_| Failed::Host(Errno::INVAL))
    }
}

#[derive(Debug)]
pub(crate) struct ChainFinish {
    pub(crate) memory: Arc<GuestMemoryMmap>,
    pub(crate) head: u16,
    pub(crate) written: u32,
}

#[derive(Debug)]
pub struct Chain {
    gate: Arc<AccessGate>,
    finish_tx: mpsc::UnboundedSender<ChainFinish>,
    mapped: Mapped,
    head: u16,
    readable: Areas,
    writable: Areas,
    written: AtomicUsize,
    kept: AtomicBool,
}

impl Chain {
    pub(crate) fn new(
        gate: Arc<AccessGate>,
        finish_tx: mpsc::UnboundedSender<ChainFinish>,
        mapped: Mapped,
        chain: DescriptorChain<Arc<GuestMemoryMmap>>,
    ) -> Self {
        let head = chain.head_index();
        let mut readable = Areas::default();
        let mut writable = Areas::default();
        for descriptor in chain {
            let part = if descriptor.is_write_only() {
                &mut writable
            } else {
                &mut readable
            };
            part.push(descriptor.addr(), descriptor.len() as usize);
        }
        Self {
            gate,
            finish_tx,
            mapped,
            head,
            readable,
            writable,
            written: AtomicUsize::new(0),
            kept: AtomicBool::new(false),
        }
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
        let memory = self.mapped.get();
        self.readable
            .0
            .iter()
            .chain(&self.writable.0)
            .all(|area| memory.check_range(area.start, area.len))
    }

    #[must_use]
    pub fn fits_one_call(&self, areas: &Areas) -> bool {
        let memory = self.mapped.get();
        let slices: usize = areas
            .0
            .iter()
            .map(|area| memory.get_slices(area.start, area.len).count())
            .sum();
        slices <= WRITE_CALL_PIECES
    }

    pub fn keep(&self) {
        self.kept.store(true, Ordering::Release);
    }

    /// # Errors
    /// Returns [`Unreached::Stopped`] if the queue stopped, or
    /// [`Unreached::Outside`] if the range falls outside mapped guest memory.
    pub fn copy_out(&self, areas: &Areas, into: &mut [u8]) -> Result<(), Unreached> {
        self.each_stretch(areas, into.len(), |memory, area, range| {
            memory.read_slice(&mut into[range], area.start)
        })
    }

    /// # Errors
    /// Returns [`Unreached::Stopped`] if the queue stopped, or
    /// [`Unreached::Outside`] if the range falls outside mapped guest memory.
    pub fn copy_in(&self, areas: &Areas, bytes: &[u8]) -> Result<(), Unreached> {
        self.each_stretch(areas, bytes.len(), |memory, area, range| {
            let len = range.len();
            memory.write_slice(&bytes[range], area.start)?;
            let _prev = self.written.fetch_add(len, Ordering::AcqRel);
            Ok(())
        })
    }

    fn each_stretch(
        &self,
        areas: &Areas,
        len: usize,
        mut visit: impl FnMut(&GuestMemoryMmap, Area, Range<usize>) -> GuestMemoryResult<()>,
    ) -> Result<(), Unreached> {
        let _guard = self.gate.try_enter().ok_or(Unreached::Stopped)?;
        let memory = self.mapped.get();
        let mut at = 0;
        for area in areas.slice(0, len).0 {
            visit(&memory, area, at..at + area.len).map_err(|_| Unreached::Outside)?;
            at += area.len;
        }
        if at == len {
            Ok(())
        } else {
            Err(Unreached::Outside)
        }
    }

    fn vector<G>(
        memory: &GuestMemoryMmap,
        areas: &Areas,
        map: impl Fn(&VolatileSlice<'_, ()>) -> (G, libc::iovec),
    ) -> Result<Vector<G>, Unreached> {
        let mut pointers = Vec::new();
        let mut iovecs = Vec::new();
        for area in &areas.0 {
            for slice in memory.get_slices(area.start, area.len) {
                if iovecs.len() == WRITE_CALL_PIECES {
                    return Ok(Vector {
                        _pointers: pointers,
                        iovecs,
                    });
                }
                let (pointer, iovec) = map(&slice.map_err(|_| Unreached::Outside)?);
                pointers.push(pointer);
                iovecs.push(iovec);
            }
        }
        Ok(Vector {
            _pointers: pointers,
            iovecs,
        })
    }

    /// # Errors
    /// Returns [`Failed::Guest`] if the queue stopped or guest ranges are
    /// invalid, or [`Failed::Host`] on host `preadv` failure.
    pub fn read_file(
        &self,
        fd: BorrowedFd<'_>,
        offset: FileOffset,
        areas: &Areas,
    ) -> Result<(usize, usize), Failed> {
        let _guard = self
            .gate
            .try_enter()
            .ok_or(Failed::Guest(Unreached::Stopped))?;
        let memory = self.mapped.get();
        let vector = Self::vector(&memory, areas, |slice| {
            let pointer = slice.ptr_guard_mut();
            let iovec = libc::iovec {
                iov_base: pointer.as_ptr().cast(),
                iov_len: pointer.len(),
            };
            (pointer, iovec)
        })
        .map_err(Failed::Guest)?;
        let count = vector.count()?;
        // SAFETY: Guest RAM is concurrently mutable by the peer, so forming a Rust
        // `&mut [u8]` slice over it would violate Rust aliasing rules; passing raw
        // `VolatileSlice` pointers directly to `preadv(2)` avoids creating Rust
        // references. `fd` is valid for `BorrowedFd`, `memory` and the `PtrGuard`
        // entries in `vector` keep every slice mapped across the syscall, and
        // `count` equals `vector.iovecs.len()`.
        let read = unsafe {
            libc::preadv(
                fd.as_raw_fd(),
                vector.iovecs.as_ptr(),
                count,
                offset.as_off_t(),
            )
        };
        let errno = (read < 0).then(last_errno);
        let asked = vector.len();
        drop(vector);
        drop(memory);
        if let Some(err) = errno {
            return Err(Failed::Host(err));
        }
        let read = usize::try_from(read).map_err(|_| Failed::Host(Errno::IO))?;
        let _prev = self.written.fetch_add(read, Ordering::AcqRel);
        Ok((read, asked))
    }

    /// # Errors
    /// Returns [`Failed::Guest`] if the queue stopped or guest ranges are
    /// invalid, or [`Failed::Host`] on host `pwritev2` failure.
    pub fn write_file(
        &self,
        fd: BorrowedFd<'_>,
        offset: FileOffset,
        areas: &Areas,
        flags: ReadWriteFlags,
    ) -> Result<(usize, usize), Failed> {
        let _guard = self
            .gate
            .try_enter()
            .ok_or(Failed::Guest(Unreached::Stopped))?;
        let memory = self.mapped.get();
        let vector = Self::vector(&memory, areas, |slice| {
            let pointer = slice.ptr_guard();
            let iovec = libc::iovec {
                iov_base: pointer.as_ptr().cast_mut().cast(),
                iov_len: pointer.len(),
            };
            (pointer, iovec)
        })
        .map_err(Failed::Guest)?;
        let count = vector.count()?;
        let raw_flags =
            libc::c_int::try_from(flags.bits()).map_err(|_| Failed::Host(Errno::INVAL))?;
        // SAFETY: Guest RAM is concurrently mutable by the peer, so forming a Rust
        // `&[u8]` slice over it would risk a data race under Rust aliasing rules;
        // passing raw `VolatileSlice` pointers directly to `pwritev2(2)` avoids
        // creating Rust references. `fd` is valid for `BorrowedFd`, `memory` and the
        // `PtrGuard` entries in `vector` keep every slice mapped across the syscall,
        // `count` equals `vector.iovecs.len()`, and `pwritev2` only reads from the
        // iovecs.
        let written = unsafe {
            libc::pwritev2(
                fd.as_raw_fd(),
                vector.iovecs.as_ptr(),
                count,
                offset.as_off_t(),
                raw_flags,
            )
        };
        let errno = (written < 0).then(last_errno);
        let offered = vector.len();
        drop(vector);
        drop(memory);
        if let Some(err) = errno {
            return Err(Failed::Host(err));
        }
        let written = usize::try_from(written).map_err(|_| Failed::Host(Errno::IO))?;
        Ok((written, offered))
    }
}

impl Drop for Chain {
    fn drop(&mut self) {
        if self.gate.is_closed() {
            return;
        }
        let written = if self.kept.load(Ordering::Acquire) {
            let count = self.written.load(Ordering::Acquire);
            u32::try_from(count).unwrap_or(u32::MAX)
        } else {
            0
        };
        let memory = self.mapped.get();
        if self
            .finish_tx
            .send(ChainFinish {
                memory,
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

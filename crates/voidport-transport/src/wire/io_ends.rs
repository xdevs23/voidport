// SPDX-License-Identifier: AGPL-3.0-only

use std::io::IoSlice;
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use rustix::io::{Errno, ReadWriteFlags};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::watch;
use voidport_actor::{IoPool, try_vec_with_capacity};
use voidport_host::{pread, pwrite, pwritev2, pwritev2_append};

use super::{
    Carried, End, Ending, FileOffset, Filled, PieceBuffer, Sink, Source, Taken, Then, Transfer,
};
use crate::callback::SharedFd;

#[derive(Debug)]
pub struct SocketSource<'r, R> {
    reader: &'r mut R,
    stop: watch::Receiver<bool>,
}

impl<'r, R: AsyncRead + Unpin + Send> SocketSource<'r, R> {
    #[must_use]
    pub fn new(reader: &'r mut R, stop: watch::Receiver<bool>) -> Self {
        Self { reader, stop }
    }
}

impl<R: AsyncRead + Unpin + Send> Source for SocketSource<'_, R> {
    async fn read(&mut self, mut buffer: PieceBuffer, len: usize) -> Result<Filled, End> {
        tokio::select! {
            biased;
            _ = self.stop.wait_for(|stopped| *stopped) => Err(End::stopping()),
            read = self.reader.read_exact(&mut buffer[..len]) => match read {
                Ok(_) => Ok(Filled {
                    buffer,
                    len,
                    then: Then::More,
                }),
                Err(error) => Err(End::Socket(error)),
            },
        }
    }
}

#[derive(Debug)]
pub struct FileSource {
    io_pool: IoPool,
    fd: SharedFd,
    transfer: Transfer,
    offset: Result<FileOffset, Errno>,
}

impl FileSource {
    #[must_use]
    pub const fn new(
        io_pool: IoPool,
        fd: SharedFd,
        transfer: Transfer,
        offset: FileOffset,
    ) -> Self {
        Self {
            io_pool,
            fd,
            transfer,
            offset: Ok(offset),
        }
    }
}

impl Source for FileSource {
    async fn read(&mut self, mut buffer: PieceBuffer, len: usize) -> Result<Filled, End> {
        let offset = self.offset.map_err(End::File)?;
        let fd = Arc::clone(&self.fd);
        let direct = self.transfer.is_direct();
        let (buffer, res) = self
            .io_pool
            .spawn(move || {
                let res = fd.borrow_fd().ok_or(Errno::BADF).and_then(|raw| {
                    let read = pread(raw, &mut buffer[..len], offset)?;
                    Ok((read, after_read(raw, direct, offset, len, read)?))
                });
                (buffer, res)
            })
            .await
            .map_err(|_| End::File(Errno::IO))?;
        let (read_len, then) = res.map_err(End::File)?;
        self.offset = offset.advanced(read_len);
        Ok(Filled {
            buffer,
            len: read_len,
            then,
        })
    }
}

/// # Errors
/// Returns `Errno` if `fstat` fails on a direct-I/O short read.
pub fn after_read(
    fd: BorrowedFd<'_>,
    direct: bool,
    offset: FileOffset,
    len: usize,
    read: usize,
) -> Result<Then, Errno> {
    if read == 0 {
        return Ok(Then::Exhausted);
    }
    if read == len || !direct {
        return Ok(Then::More);
    }
    let size = u64::try_from(rustix::fs::fstat(fd)?.st_size).map_err(|_| Errno::IO)?;
    Ok(if offset.advanced(read).is_ok_and(|end| end.get() < size) {
        Then::Stop
    } else {
        Then::Exhausted
    })
}

#[derive(Debug)]
pub struct FileSink {
    io_pool: IoPool,
    fd: SharedFd,
    transfer: Transfer,
    flags: ReadWriteFlags,
    offset: Result<FileOffset, Errno>,
}

impl FileSink {
    #[must_use]
    pub const fn new(
        io_pool: IoPool,
        fd: SharedFd,
        transfer: Transfer,
        flags: ReadWriteFlags,
        offset: FileOffset,
    ) -> Self {
        Self {
            io_pool,
            fd,
            transfer,
            flags,
            offset: Ok(offset),
        }
    }
}

impl Sink for FileSink {
    async fn write(&mut self, buffer: PieceBuffer, len: usize) -> Result<Taken, End> {
        let offset = self.offset.map_err(End::File)?;
        let fd = Arc::clone(&self.fd);
        let direct = self.transfer.is_direct();
        let flags = self.flags;
        let (buffer, res) = self
            .io_pool
            .spawn(move || {
                let written = fd
                    .borrow_fd()
                    .ok_or(Errno::BADF)
                    .and_then(|raw| write_piece(raw, direct, &buffer[..len], offset, flags));
                (buffer, written)
            })
            .await
            .map_err(|_| End::File(Errno::IO))?;
        let written = res.map_err(End::File)?;
        self.offset = offset.advanced(written);
        Ok(Taken {
            buffer,
            len: written,
        })
    }
}

fn write_piece(
    fd: BorrowedFd<'_>,
    direct: bool,
    piece: &[u8],
    offset: FileOffset,
    flags: ReadWriteFlags,
) -> Result<usize, Errno> {
    write_at(direct, piece.len(), offset, |done, at| {
        let rest = &piece[done..];
        let count = if flags.is_empty() {
            pwrite(fd, rest, at)?
        } else {
            pwritev2(fd, &[IoSlice::new(rest)], at, flags)?
        };
        Ok((count, rest.len()))
    })
}

/// # Errors
/// Returns the error from `call` if zero bytes were written before failing.
pub fn write_at<E: From<Errno>>(
    uncached: bool,
    len: usize,
    offset: FileOffset,
    mut call: impl FnMut(usize, FileOffset) -> Result<(usize, usize), E>,
) -> Result<usize, E> {
    let mut written = 0usize;
    while written < len {
        match offset
            .advanced(written)
            .map_err(E::from)
            .and_then(|at| call(written, at))
        {
            Ok((0, _)) => break,
            Ok((count, offered)) => {
                written += count;
                if count < offered && uncached {
                    break;
                }
            }
            Err(error) if written == 0 => return Err(error),
            Err(_) => break,
        }
    }
    Ok(written)
}

/// # Errors
/// Returns `Errno` if the first write fails.
pub fn write_collected(
    fd: BorrowedFd<'_>,
    direct: bool,
    pieces: &[PieceBuffer],
    offset: FileOffset,
    flags: ReadWriteFlags,
) -> Result<usize, Errno> {
    if flags.contains(ReadWriteFlags::APPEND) {
        let mut slices =
            try_vec_with_capacity::<IoSlice<'_>>(pieces.len()).map_err(|_| Errno::NOMEM)?;
        for piece in pieces {
            slices.push(IoSlice::new(piece));
        }
        return pwritev2_append(fd, &slices, flags);
    }
    let mut written = 0usize;
    for piece in pieces {
        match offset
            .advanced(written)
            .and_then(|at| write_piece(fd, direct, piece, at, flags))
        {
            Ok(count) => {
                written += count;
                if count < piece.len() {
                    break;
                }
            }
            Err(errno) if written == 0 => return Err(errno),
            Err(_) => break,
        }
    }
    Ok(written)
}

/// # Errors
/// Returns `Errno` if the transfer failed on the file side before moving bytes.
pub const fn written_or_errno(carried: &Carried) -> Result<u64, Errno> {
    match &carried.ending {
        Ending::Failed(End::File(errno)) if carried.moved == 0 => Err(*errno),
        Ending::Failed(End::Oom(_)) if carried.moved == 0 => Err(Errno::NOMEM),
        _ => Ok(carried.moved),
    }
}

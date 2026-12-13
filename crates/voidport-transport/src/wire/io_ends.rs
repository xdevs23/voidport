// SPDX-License-Identifier: AGPL-3.0-only

use std::io::IoSlice;
use std::os::fd::BorrowedFd;
use std::sync::Arc;

use rustix::io::{Errno, ReadWriteFlags};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio::sync::watch;
use voidport_actor::try_vec_with_capacity;
use voidport_host::{HostIo, pread, pwrite, pwritev2, pwritev2_append};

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
    host_io: HostIo,
    fd: SharedFd,
    transfer: Transfer,
    offset: Result<FileOffset, Errno>,
}

impl FileSource {
    #[must_use]
    pub const fn new(
        host_io: HostIo,
        fd: SharedFd,
        transfer: Transfer,
        offset: FileOffset,
    ) -> Self {
        Self {
            host_io,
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
        if !direct {
            let (storage, start, buf_len) = buffer.into_parts();
            let end = start.checked_add(len).ok_or(End::File(Errno::INVAL))?;
            let (storage, read_len) = self
                .host_io
                .pread_range(fd, offset.get(), storage, start..end)
                .await
                .map_err(End::File)?;
            let then = if read_len == 0 {
                Then::Exhausted
            } else {
                Then::More
            };
            self.offset = offset.advanced(read_len);
            return Ok(Filled {
                buffer: PieceBuffer::from_parts(storage, start, buf_len),
                len: read_len,
                then,
            });
        }
        let (buffer, res) = self
            .host_io
            .pool()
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
    host_io: HostIo,
    fd: SharedFd,
    transfer: Transfer,
    flags: ReadWriteFlags,
    offset: Result<FileOffset, Errno>,
}

impl FileSink {
    #[must_use]
    pub const fn new(
        host_io: HostIo,
        fd: SharedFd,
        transfer: Transfer,
        flags: ReadWriteFlags,
        offset: FileOffset,
    ) -> Self {
        Self {
            host_io,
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
        let direct = self.transfer.is_direct();
        let flags = self.flags;
        if !direct && flags.is_empty() {
            let (buffer, written) = write_piece_io(&self.host_io, &self.fd, buffer, len, offset)
                .await
                .map_err(End::File)?;
            self.offset = offset.advanced(written);
            return Ok(Taken {
                buffer,
                len: written,
            });
        }
        let fd = Arc::clone(&self.fd);
        let (buffer, res) = self
            .host_io
            .pool()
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
            buffer: Some(buffer),
            len: written,
        })
    }
}

async fn write_piece_io(
    host_io: &HostIo,
    fd: &SharedFd,
    buffer: PieceBuffer,
    len: usize,
    offset: FileOffset,
) -> Result<(Option<PieceBuffer>, usize), Errno> {
    let (mut storage, start, buf_len) = buffer.into_parts();
    let end = start.checked_add(len).ok_or(Errno::INVAL)?;
    let mut written = 0usize;
    while written < len {
        let at = match offset.advanced(written) {
            Ok(at) => at,
            Err(errno) if written == 0 => return Err(errno),
            Err(_) => break,
        };
        let (returned, res) = host_io
            .pwrite_range(Arc::clone(fd), at.get(), storage, start + written..end)
            .await;
        storage = returned;
        match res {
            Ok(0) => break,
            Ok(count) => written += count,
            Err(errno) if written == 0 => return Err(errno),
            Err(_) => break,
        }
    }
    let returned_buf = start
        .checked_add(buf_len)
        .is_some_and(|need| storage.len() >= need)
        .then(|| PieceBuffer::from_parts(storage, start, buf_len));
    Ok((returned_buf, written))
}

pub async fn write_collected_io(
    host_io: &HostIo,
    fd: &SharedFd,
    pieces: Vec<PieceBuffer>,
    offset: FileOffset,
) -> Result<usize, Errno> {
    let mut written = 0usize;
    for piece in pieces {
        let piece_len = piece.len();
        let at = match offset.advanced(written) {
            Ok(at) => at,
            Err(errno) if written == 0 => return Err(errno),
            Err(_) => break,
        };
        match write_piece_io(host_io, fd, piece, piece_len, at).await {
            Ok((_, count)) => {
                written += count;
                if count < piece_len {
                    break;
                }
            }
            Err(errno) if written == 0 => return Err(errno),
            Err(_) => break,
        }
    }
    Ok(written)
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

pub const fn written_or_errno(carried: &Carried) -> Result<u64, Errno> {
    match &carried.ending {
        Ending::Failed(End::File(errno)) if carried.moved == 0 => Err(*errno),
        Ending::Failed(End::Oom(_)) if carried.moved == 0 => Err(Errno::NOMEM),
        _ => Ok(carried.moved),
    }
}

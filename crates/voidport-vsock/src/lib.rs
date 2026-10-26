//! `tokio-vsock` reads and writes one buffer per call. Its owned split puts the
//! stream behind one mutex that both halves take on every poll. A socket is
//! split here by duplicating its descriptor. `read(2)` and `write(2)` affect the
//! socket itself. Two descriptors of one socket are therefore two independent
//! halves.

#![forbid(unsafe_code)]

use std::io::{self, IoSlice, IoSliceMut};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use rustix::net::Shutdown;
use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};

#[derive(Debug)]
pub struct ReadHalf(AsyncFd<OwnedFd>);

#[derive(Debug)]
pub struct WriteHalf(AsyncFd<OwnedFd>);

#[derive(Debug, thiserror::Error)]
pub enum SplitError {
    #[error("the socket could not be made nonblocking")]
    Nonblocking(#[source] io::Error),
    #[error("the descriptor of the socket could not be duplicated")]
    Duplicate(#[source] io::Error),
    #[error("a half of the socket could not be registered with the reactor")]
    Register(#[source] io::Error),
}

impl From<SplitError> for io::Error {
    fn from(error: SplitError) -> Self {
        let (SplitError::Nonblocking(source)
        | SplitError::Duplicate(source)
        | SplitError::Register(source)) = &error;
        Self::new(source.kind(), error)
    }
}

/// Makes the socket nonblocking. Each half uses its own duplicate of `socket`.
/// The caller closes `socket`.
///
/// # Errors
///
/// Returns the step that failed: making the socket nonblocking, duplicating
/// its descriptor or registering a half with the reactor.
pub fn split(socket: BorrowedFd<'_>) -> Result<(ReadHalf, WriteHalf), SplitError> {
    rustix::io::ioctl_fionbio(socket, true)
        .map_err(|error| SplitError::Nonblocking(error.into()))?;
    let half = |interest| {
        let duplicate = socket.try_clone_to_owned().map_err(SplitError::Duplicate)?;
        AsyncFd::with_interest(duplicate, interest).map_err(SplitError::Register)
    };
    Ok((
        ReadHalf(half(Interest::READABLE)?),
        WriteHalf(half(Interest::WRITABLE)?),
    ))
}

impl ReadHalf {
    /// # Errors
    ///
    /// Returns the error of `readv(2)`.
    pub async fn read_vectored(&mut self, parts: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        self.0
            .async_io(Interest::READABLE, |socket| {
                Ok(rustix::io::readv(socket, parts)?)
            })
            .await
    }
}

impl AsyncRead for ReadHalf {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut ready = ready!(self.0.poll_read_ready(context))?;
            let unfilled = buffer.initialize_unfilled();
            if let Ok(read) =
                ready.try_io(|socket| Ok(rustix::io::read(socket.get_ref(), &mut *unfilled)?))
            {
                buffer.advance(read?);
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for WriteHalf {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_write_vectored(context, &[IoSlice::new(bytes)])
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        parts: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        loop {
            let mut ready = ready!(self.0.poll_write_ready(context))?;
            if let Ok(written) =
                ready.try_io(|socket| Ok(rustix::io::writev(socket.get_ref(), parts)?))
            {
                return Poll::Ready(written);
            }
        }
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(rustix::net::shutdown(
            self.0.get_ref(),
            Shutdown::Write,
        )?))
    }
}

impl AsFd for WriteHalf {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.get_ref().as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::net::UnixStream;

    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn a_vectored_write_and_a_vectored_read_each_move_every_part_in_one_call() {
        let (near, far) = UnixStream::pair().expect("a socket pair");
        let (_, mut writer) = split(near.as_fd()).expect("the near halves");
        let (mut reader, _) = split(far.as_fd()).expect("the far halves");
        drop((near, far));

        let parts = [IoSlice::new(b"abc"), IoSlice::new(b"defg")];
        assert_eq!(writer.write_vectored(&parts).await.expect("written"), 7);
        let (mut first, mut second) = ([0u8; 3], [0u8; 8]);
        let read = reader
            .read_vectored(&mut [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)])
            .await
            .expect("read");
        assert_eq!((read, &first, &second[..4]), (7, b"abc", &b"defg"[..]));

        writer.shutdown().await.expect("shut down");
        assert_eq!(reader.read(&mut second).await.expect("the end"), 0);
    }
}

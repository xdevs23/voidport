// SPDX-License-Identifier: AGPL-3.0-only

use std::io::{self, IoSlice};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_vsock::VsockAddr;
use voidport_control::{ANY_PORT, VsockPort};
use voidport_socket::listen_at_system_maximum;
use voidport_vsock::{ReadHalf, WriteHalf};

use crate::stream::DataStream;

#[derive(Debug)]
pub struct Acceptor {
    inner: AsyncFd<::vsock::VsockListener>,
}

impl AsFd for Acceptor {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

impl Acceptor {
    /// # Errors
    /// Returns an `io::Error` if registering the descriptor fails.
    pub fn new(listener: ::vsock::VsockListener) -> io::Result<Self> {
        Ok(Self {
            inner: AsyncFd::new(listener)?,
        })
    }

    /// # Errors
    /// Returns an `io::Error` if `accept(2)` or splitting the socket fails.
    pub async fn accept(&self) -> io::Result<(Connection, VsockAddr)> {
        loop {
            let mut ready = self.inner.readable().await?;
            match ready.try_io(|listener| listener.get_ref().accept()) {
                Ok(Ok((socket, address))) => return Ok((Connection::new(&socket)?, address)),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => return Err(error),
                Err(_would_block) => {}
            }
        }
    }
}

/// # Errors
/// Returns an `io::Error` if binding, marking non-blocking, or setting listen
/// backlog fails.
pub fn bind(cid: u32, port: VsockPort) -> io::Result<::vsock::VsockListener> {
    let raw_port = match port {
        VsockPort::Any => ANY_PORT,
        VsockPort::Number(number) => number.get(),
    };
    let listener = ::vsock::VsockListener::bind_with_cid_port(cid, raw_port)?;
    listener.set_nonblocking(true)?;
    listen_at_system_maximum(&listener)?;
    Ok(listener)
}

#[derive(Debug)]
pub struct Connection {
    reader: ReadHalf,
    writer: WriteHalf,
}

impl Connection {
    /// # Errors
    /// Returns an `io::Error` if duplicating or registering either half fails.
    pub fn new(socket: &::vsock::VsockStream) -> io::Result<Self> {
        let (reader, writer) = voidport_vsock::split(socket.as_fd())?;
        Ok(Self { reader, writer })
    }

    /// # Errors
    /// Returns an `io::Error` if making non-blocking, duplicating, or registering either half fails.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Self> {
        let (reader, writer) = voidport_vsock::split(fd.as_fd())?;
        drop(fd);
        Ok(Self { reader, writer })
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().reader).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().writer).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.writer.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().writer).poll_shutdown(cx)
    }
}

impl DataStream for Connection {
    type Reader = ReadHalf;
    type Writer = WriteHalf;

    fn split(self) -> (Self::Reader, Self::Writer) {
        (self.reader, self.writer)
    }

    fn into_owned_fd(self) -> io::Result<OwnedFd> {
        let fd = self.writer.as_fd().try_clone_to_owned()?;
        drop(self);
        Ok(fd)
    }
}
